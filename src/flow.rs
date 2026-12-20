//! Flow-control protection: redundant branches and step counters.

use crate::gsbool::assert_bool;
use crate::handler::{Reason, glitch_trigger};
use crate::secval::SecU32;
use crate::volatile::{Volatile, barrier};

/// Redundant `if` / `else`.
///
/// ```
/// use glitchshield::{SecU32, gs_if};
///
/// // Preferred: a hardened condition (`GsBool`), never a plain `bool`.
/// let tries = SecU32::new(2);
/// let allowed = gs_if!((tries.eq_plain(3).not()) { true } else { false });
/// assert!(allowed);
///
/// // Plain `bool` condition.
/// let tries = 2u32;
/// let allowed = gs_if!((tries < 3) { true } else { false });
/// assert!(allowed);
/// ```
///
/// The condition, in parentheses, is either a [`GsBool`](crate::GsBool) or a plain
/// `bool` expression. The `else` block is optional. Like a regular `if`,
/// the macro is an expression, and `return` / `break` / `continue` inside
/// the **blocks** behave as usual.
///
/// # What it does
///
/// 1. The condition is evaluated a first time and its hardened encoding
///    is stored in a volatile slot.
/// 2. The condition is evaluated a **second time**, inside a closure that
///    went through an optimizer black box, and the *complement* of its
///    hardened encoding is stored in a second volatile slot.
/// 3. The branch is taken on the first slot. The arm that was taken
///    then requires the second slot to hold the complement of its own
///    encoding ([`Reason::Branch`]); the `else` arm, which is also where
///    anything that is not `TRUE` arrives, requires the first slot to
///    hold `FALSE` as well. A condition that is no encoding
///    ([`GsBool::UNKNOWN`](crate::GsBool::UNKNOWN), a corrupted word) therefore ends there.
///
/// A `GsBool` condition is never converted to a `bool`: the only plain
/// comparisons are the ones against the hardened encodings above.
///
/// # What it protects, and what it does not
///
/// * **Covered:** a skipped or inverted conditional branch, a corrupted
///   decision value, an invalid/undecided `GsBool`. A jump that lands
///   *inside* an arm, behind its check, is not: make the action need the
///   decision ([`FlowSig`](crate::FlowSig)).
/// * **`GsBool` condition:** the decision is as strong as whatever
///   produced the value ([`SecU32::eq`](crate::SecU32::eq),
///   [`ct::eq`](crate::ct::eq), ... are dual-domain themselves). This is
///   the form to use for security decisions.
/// * **`bool` condition:** the comparison is redundant only in *time*.
///   The black box makes the compiler reload the variables the condition
///   uses and recompute it, so one glitched compare instruction is caught
///   by the other evaluation. But both evaluations are the same
///   computation on the same inputs, in the same domain: a fault on an
///   input *before* the macro (or on a `bool` computed earlier and merely
///   named here) is replayed identically, and the same glitch repeated on
///   both compares passes. `core::hint::black_box` is also a best-effort
///   facility: check the generated code for your target.
///
/// # Restrictions
///
/// The condition is evaluated twice, so it must be side-effect-free and
/// stable. Its second evaluation runs in a closure, so it cannot contain
/// `return`, `break`, `continue`, `?` or `.await` (the blocks can).
#[macro_export]
macro_rules! gs_if {
    (($cond:expr) $then:block else $else:block) => {{
        let __gs_c = $crate::__private::branch_decide($cond);
        let mut __gs_nc = $crate::__private::branch_slot();
        $crate::__private::branch_recheck(&mut __gs_nc, || $cond);
        if $crate::__private::branch_taken(&__gs_c) {
            $crate::__private::branch_confirm_true(&__gs_nc);
            $then
        } else {
            $crate::__private::branch_confirm_false(&__gs_c, &__gs_nc);
            $else
        }
    }};
    (($cond:expr) $then:block) => {
        $crate::gs_if!(($cond) $then else {})
    };
}

/// Support code for [`gs_if!`]. Not part of the public API.
#[doc(hidden)]
pub mod __private {
    use crate::gsbool::GsBool;
    use crate::handler::{Reason, glitch_trigger};
    use crate::volatile::{Volatile, barrier};

    const TRUE: u32 = GsBool::TRUE.to_raw();
    const FALSE: u32 = GsBool::FALSE.to_raw();

    mod sealed {
        pub trait Sealed {}
        impl Sealed for bool {}
        impl Sealed for crate::gsbool::GsBool {}
    }

    /// What `gs_if!` accepts as a condition: `bool` or `GsBool`.
    pub trait Condition: sealed::Sealed + Copy {
        /// Reason reported when the encoding is neither TRUE nor FALSE.
        const INVALID: Reason;
        /// Hardened encoding of the condition.
        fn raw(self) -> u32;
        /// Complement of the hardened encoding.
        fn raw_complement(self) -> u32;
    }

    impl Condition for bool {
        const INVALID: Reason = Reason::Branch;
        #[inline(always)]
        fn raw(self) -> u32 {
            // branchless: mask in a volatile slot, then arithmetic
            crate::gsbool::encode_bool(self)
        }
        #[inline(always)]
        fn raw_complement(self) -> u32 {
            // Branchless, and in a different form from `raw`: the mask
            // is all-ones for `false` and selects from `!TRUE`.
            crate::gsbool::encode_bool_complement(self)
        }
    }

    impl Condition for GsBool {
        const INVALID: Reason = Reason::Bool;
        #[inline(always)]
        fn raw(self) -> u32 {
            self.to_raw()
        }
        #[inline(always)]
        fn raw_complement(self) -> u32 {
            !self.to_raw()
        }
    }

    /// Opaque volatile slot holding a branch decision.
    pub struct Slot(Volatile<u32>);

    /// A slot holding "no decision": fails every check until written.
    #[inline(always)]
    pub fn branch_slot() -> Slot {
        Slot(Volatile::new(GsBool::UNKNOWN.to_raw()))
    }

    /// First evaluation of the condition.
    #[inline(always)]
    pub fn branch_decide<C: Condition>(first: C) -> Slot {
        Slot(Volatile::new(first.raw()))
    }

    /// Second evaluation, stored complemented in `nc`, its own volatile
    /// slot, so the confirmations keep their own (inverted) immediates.
    /// Nothing is compared here: the arm that is taken checks it.
    ///
    /// The closure goes through `black_box`: the variables it captures
    /// escape, so the compiler has to reload them and recompute the
    /// condition instead of reusing the first result.
    #[inline(always)]
    pub fn branch_recheck<C: Condition>(nc: &mut Slot, second: impl FnOnce() -> C) {
        barrier();
        let second = core::hint::black_box(second);
        nc.0.set(second().raw_complement());
        barrier();
    }

    #[inline(always)]
    pub fn branch_taken(c: &Slot) -> bool {
        c.0.get() == TRUE
    }

    #[inline(always)]
    pub fn branch_confirm_true(nc: &Slot) {
        barrier();
        if nc.0.get() != !TRUE {
            glitch_trigger(Reason::Branch);
        }
        barrier();
    }

    #[inline(always)]
    pub fn branch_confirm_false(c: &Slot, nc: &Slot) {
        barrier();
        if c.0.get() != FALSE {
            glitch_trigger(Reason::Branch);
        }
        barrier();
        if nc.0.get() != !FALSE {
            glitch_trigger(Reason::Branch);
        }
        barrier();
    }
}

/// Step / sequence counter: can only be incremented and validated. Use it
/// to check that a loop ran the intended number of rounds or that a
/// sequence executed all its steps.
///
/// ```
/// use glitchshield::StepCounter;
///
/// let mut steps = StepCounter::new();
/// for _round in 0..10 {
///     // ... one round ...
///     steps.next();
/// }
/// steps.verify(10);
/// ```
///
/// # Loop-trip recipes
///
/// A loop whose exit condition depends on data (`while size > 0`) is a
/// classic short-circuit target: one glitched compare ends it early.
/// Compute the expected trip count *before* the loop, from values the
/// loop does not modify, count the rounds, and verify afterwards:
///
/// ```
/// use glitchshield::StepCounter;
///
/// let data = [0u8; 70];
/// let mut size = data.len();
/// let expected = size.div_ceil(32) as u32; // 32-byte blocks
///
/// let mut steps = StepCounter::new();
/// while size > 0 {
///     let n = size.min(32);
///     // ... absorb `n` bytes ...
///     size -= n;
///     steps.next(); // last statement of the body
/// }
/// steps.verify(expected);
/// ```
///
/// **What it does not prove.** The count proves that the loop ran that
/// many times; it cannot see a fault inside one body. If the loop
/// transforms a state round after round, and one round less is a
/// security problem, use [`counted_fold`], which binds the count to the
/// data.
#[derive(Debug)]
pub struct StepCounter {
    count: SecU32,
}

impl StepCounter {
    /// A counter at zero.
    pub const fn new() -> Self {
        Self {
            count: SecU32::new(0),
        }
    }

    /// Count one step.
    pub fn next(&mut self) {
        self.count.inc();
    }

    /// Trigger ([`Reason::Step`]) unless exactly `expected` steps were
    /// counted.
    pub fn verify(&self, expected: u32) {
        assert_bool(self.count.eq_plain(expected), Reason::Step);
    }
}

/// A loop that must run **exactly** `ROUNDS` times *and whose every
/// round must do its work*: `state = round(i, state)` for `i` in
/// `0..ROUNDS`, returning the final state.
///
/// A [`StepCounter`] proves that the loop ran the expected number of
/// times. It cannot see a fault inside one body: where the body is a
/// call (a hash, a cipher round, a key-stretching step), skipping that
/// one call, or the move of its result, in one iteration leaves a state
/// that went through one round less, with a correct count. Use this
/// function whenever the *number of rounds applied to the data* is what
/// matters (key stretching, iterated hashing, a wipe pattern applied
/// several times).
///
/// * The number of rounds is a constant of the type, not an argument:
///   the bound of the loop and the count that is expected at the end are
///   two different literals of the code (`ROUNDS`, and a tagged constant
///   computed from it at compile time), so that one corrupted immediate
///   or register cannot shorten the loop *and* its expectation.
/// * The state is kept twice, in two volatile slots, and **each round is
///   computed twice**, once from each copy. A tagged counter is advanced
///   after each of the two computations, by a different step. After the
///   loop the counter must hold its expected value and the two copies
///   must be equal ([`Reason::Step`]): a round that did not run on one
///   copy leaves that copy behind for good, and a jump over the body
///   leaves the counter behind.
///
/// **Cost:** `round` is called `2 * ROUNDS` times, and the state is
/// stored twice (`2 * size_of::<T>()` bytes of stack). `round` must be
/// deterministic and free of side effects that must not happen twice.
/// The doubling is what a skipped call costs to see; where only the
/// *count* matters, a [`StepCounter`] is the cheaper tool.
///
/// ```
/// use glitchshield::counted_fold;
///
/// fn mix(x: u32) -> u32 {
///     (x ^ (x >> 15)).wrapping_mul(0x2C1B_3C6D)
/// }
///
/// let password = 0x0403_0201;
/// let key = counted_fold::<12, _>(password, |_round, key| mix(key));
/// # let mut expected = password;
/// # for _ in 0..12 { expected = mix(expected); }
/// # assert_eq!(key, expected);
/// ```
///
/// Like every function that returns a plain value, its result is only
/// as good as the call: record a step of a [`FlowSig`](crate::FlowSig) in
/// the routine that contains the loop, and let the caller require it.
pub fn counted_fold<const ROUNDS: u32, T: Copy + PartialEq>(
    init: T,
    mut round: impl FnMut(u32, T) -> T,
) -> T {
    let mut first = Volatile::new(init);
    let mut second = Volatile::new(init);
    let mut count = Volatile::new(FOLD_START);
    let mut i = 0u32;
    while i < ROUNDS {
        first.set(round(i, first.get()));
        count.set(count.get().wrapping_add(FOLD_FIRST));
        barrier();
        second.set(round(i, second.get()));
        count.set(count.get().wrapping_add(FOLD_SECOND));
        barrier();
        i = i.wrapping_add(1);
    }
    if count.get()
        != const { FOLD_START.wrapping_add(ROUNDS.wrapping_mul(FOLD_FIRST.wrapping_add(FOLD_SECOND))) }
    {
        glitch_trigger(Reason::Step);
    }
    barrier();
    // The value that is returned is the one that was compared: a read
    // that did not happen leaves a register that fails the comparison,
    // not the initial state in the return register.
    let result = first.get();
    if result != second.get() {
        glitch_trigger(Reason::Step);
    }
    result
}

/// Start value of the counter of [`counted_fold`]: neither `0` nor a
/// small number.
const FOLD_START: u32 = 0x3C5A_0F00;
/// What the first computation of a round adds to it.
const FOLD_FIRST: u32 = 0x0001_0001;
/// What the second computation adds.
const FOLD_SECOND: u32 = 0x0010_0100;

impl Default for StepCounter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GsBool;
    use crate::testutil::panic_on_glitch;

    fn classify(x: u32) -> u32 {
        gs_if!((x > 10) {
            return 1;
        });
        gs_if!((x == 0) { 2 } else { 3 })
    }

    #[test]
    fn redundant_if() {
        panic_on_glitch();
        assert_eq!(classify(11), 1);
        assert_eq!(classify(0), 2);
        assert_eq!(classify(5), 3);
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn unstable_condition() {
        panic_on_glitch();
        let mut calls = 0;
        let mut flaky = || {
            calls += 1;
            calls == 1
        };
        gs_if!((flaky()) {});
    }

    #[test]
    fn hardened_condition() {
        panic_on_glitch();
        let a = SecU32::new(5);
        let b = SecU32::new(5);
        assert_eq!(gs_if!((a.eq(&b)) { 1 } else { 2 }), 1);
        assert_eq!(gs_if!((a.eq_plain(6)) { 1 } else { 2 }), 2);
        assert_eq!(gs_if!((GsBool::TRUE & !GsBool::FALSE) { 1 } else { 2 }), 1);
        let mut hit = false;
        gs_if!((GsBool::TRUE) { hit = true; });
        assert!(hit);
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn hardened_condition_unknown() {
        panic_on_glitch();
        let undecided = GsBool::UNKNOWN;
        gs_if!((undecided) {});
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn hardened_condition_corrupted() {
        panic_on_glitch();
        let flipped = GsBool::from_raw(GsBool::FALSE.to_raw() ^ 0x10);
        gs_if!((flipped) {} else {});
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn hardened_condition_unstable() {
        panic_on_glitch();
        let mut calls = 0;
        let mut flaky = || {
            calls += 1;
            GsBool::from_bool(calls == 1)
        };
        gs_if!((flaky()) {});
    }

    fn mix(x: u32) -> u32 {
        (x ^ (x >> 15)).wrapping_mul(0x2C1B_3C6D).wrapping_add(1)
    }

    #[test]
    fn fold_ok() {
        panic_on_glitch();
        let mut expected = 7u32;
        for _ in 0..12 {
            expected = mix(expected);
        }
        let mut calls = 0;
        let key = counted_fold::<12, _>(7u32, |_, k| {
            calls += 1;
            mix(k)
        });
        assert_eq!(key, expected);
        assert_eq!(calls, 24);
        assert_eq!(counted_fold::<0, _>(5u8, |_, x| x + 1), 5);
        // the round index is passed, and the state can be any `Copy` type
        assert_eq!(
            counted_fold::<4, _>([0u8; 2], |i, [a, b]| [a + i as u8, b + 1]),
            [6, 4]
        );
    }

    /// One round that did not do its work on one of the two copies (a
    /// skipped call, a result moved to the wrong place).
    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn fold_round_skipped() {
        panic_on_glitch();
        let mut calls = 0;
        let _ = counted_fold::<12, _>(7u32, |_, k| {
            calls += 1;
            if calls == 9 { k } else { mix(k) }
        });
    }

    #[test]
    fn steps_ok() {
        panic_on_glitch();
        let mut st = StepCounter::new();
        st.verify(0);
        for _ in 0..7 {
            st.next();
        }
        st.verify(7);
    }

    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn steps_skipped_round() {
        panic_on_glitch();
        let mut st = StepCounter::new();
        for _ in 0..6 {
            st.next();
        }
        st.verify(7);
    }
}
