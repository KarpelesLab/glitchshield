//! Flow-control protection: checked branches and step counters.

use crate::gsbool::assert_bool;
use crate::handler::{Reason, glitch_trigger};
use crate::secval::SecU32;
use crate::volatile::{Volatile, barrier};

/// `if` / `else` on a [`GsBool`](crate::GsBool), checked on both sides.
///
/// ```
/// use glitchshield::{SecU32, gs_if};
///
/// let tries = SecU32::new(2);
/// let allowed = gs_if!((tries.lt(3)) { true } else { false });
/// assert!(allowed);
/// ```
///
/// The condition, in parentheses, is a [`GsBool`](crate::GsBool); it is
/// evaluated once. The `else` block is optional. Like a regular `if`, the
/// macro is an expression, and `return` / `break` / `continue` inside the
/// blocks behave as usual.
///
/// A plain `bool` is not accepted: a `bool` is one bit, and nothing done
/// to it afterwards makes the comparison that produced it stronger.
/// Produce the decision with a hardened comparison
/// ([`SecU32::eq`](crate::SecU32::eq), [`SecBytes::eq`](crate::SecBytes::eq),
/// [`SecState::is`](crate::SecState::is), ...).
///
/// # What it does
///
/// The word of the condition is stored in one volatile slot and its
/// complement in another. The branch is taken on the first slot being
/// `TRUE`. The arm that was taken then requires the *second* slot to hold
/// the complement of its own encoding; the `else` arm, which is also
/// where anything that is not `TRUE` arrives, requires the first slot to
/// hold `FALSE` as well ([`Reason::Branch`]). A condition that is no
/// encoding ([`GsBool::UNKNOWN`](crate::GsBool::UNKNOWN), a corrupted
/// word) therefore ends there. The condition is never converted to a
/// `bool`.
///
/// # What it protects, and what it does not
///
/// * **Covered:** a skipped or inverted conditional branch, a corrupted
///   decision word, an invalid or undecided `GsBool`.
/// * **Not covered:** a jump that lands *inside* an arm, behind its
///   check. Make the action need the decision
///   ([`FlowSig`](crate::FlowSig)).
/// * The decision is as strong as whatever produced the `GsBool`.
#[macro_export]
macro_rules! gs_if {
    (($cond:expr) $then:block else $else:block) => {{
        let __gs_branch = $crate::__private::Branch::new($cond);
        if __gs_branch.taken() {
            __gs_branch.confirm_true();
            $then
        } else {
            __gs_branch.confirm_false();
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

    /// A branch decision: the word of the condition and its complement,
    /// each in a volatile slot of its own, so that the confirmations keep
    /// their own (inverted) immediates.
    pub struct Branch {
        c: Volatile<u32>,
        nc: Volatile<u32>,
    }

    impl Branch {
        #[inline(always)]
        pub fn new(cond: GsBool) -> Self {
            let c = Volatile::new(cond.to_raw());
            barrier();
            let nc = Volatile::new(!cond.to_raw());
            barrier();
            Self { c, nc }
        }

        #[inline(always)]
        pub fn taken(&self) -> bool {
            self.c.get() == TRUE
        }

        #[inline(always)]
        pub fn confirm_true(&self) {
            barrier();
            if self.nc.get() != !TRUE {
                glitch_trigger(Reason::Branch);
            }
            barrier();
        }

        #[inline(always)]
        pub fn confirm_false(&self) {
            barrier();
            if self.c.get() != FALSE {
                glitch_trigger(Reason::Branch);
            }
            barrier();
            if self.nc.get() != !FALSE {
                glitch_trigger(Reason::Branch);
            }
            barrier();
        }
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
        assert_bool(self.count.eq(expected), Reason::Step);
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
        let x = SecU32::new(x);
        gs_if!((x.gt(10)) {
            return 1;
        });
        gs_if!((x.eq(0)) { 2 } else { 3 })
    }

    #[test]
    fn branches() {
        panic_on_glitch();
        assert_eq!(classify(11), 1);
        assert_eq!(classify(0), 2);
        assert_eq!(classify(5), 3);
        assert_eq!(gs_if!((GsBool::TRUE & !GsBool::FALSE) { 1 } else { 2 }), 1);
        let mut hit = false;
        gs_if!((GsBool::TRUE) { hit = true; });
        assert!(hit);
    }

    /// The condition is evaluated once.
    #[test]
    fn condition_evaluated_once() {
        panic_on_glitch();
        let mut calls = 0;
        let mut decide = || {
            calls += 1;
            GsBool::TRUE
        };
        gs_if!((decide()) {});
        assert_eq!(calls, 1);
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn condition_unknown() {
        panic_on_glitch();
        let undecided = GsBool::UNKNOWN;
        gs_if!((undecided) {});
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn condition_corrupted() {
        panic_on_glitch();
        let flipped = GsBool::from_raw(GsBool::FALSE.to_raw() ^ 0x10);
        gs_if!((flipped) {} else {});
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
