//! Flow-control protection: redundant branches, secure switch tracking and
//! step counters.

use crate::consts::INCOH_SWITCH;
use crate::gsbool::{GsBool, assert_bool};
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
/// The condition, in parentheses, is either a [`GsBool`] or a plain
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
///    ([`GsBool::UNKNOWN`], a corrupted word) therefore ends there.
///
/// A `GsBool` condition is never converted to a `bool`: the only plain
/// comparisons are the ones against the hardened encodings above.
///
/// # What it protects, and what it does not
///
/// * **Covered:** a skipped or inverted conditional branch, a corrupted
///   decision value, an invalid/undecided `GsBool`. A jump that lands
///   *inside* an arm, behind its check, is not: make the action need the
///   decision ([`GsBool::unseal`], [`Permit`](crate::Permit)).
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

/// Secure switch tracking: proves that exactly the expected arm of a
/// `match` ran. One protected word (8 bytes).
///
/// ```
/// use glitchshield::{SecSwitch, consts::*, switch_default_attack};
///
/// const CMD_READ: u32 = ENUM_0;
/// const CMD_WIPE: u32 = ENUM_1;
/// const WIPE_COMMAND: u32 = 0x1101_A923; // what the wipe needs
/// const SEALED_WIPE: u32 = SecSwitch::seal(CMD_WIPE, WIPE_COMMAND);
///
/// fn start_wipe(_command: u32) { /* ... */ }
///
/// let cmd = CMD_WIPE;
/// let mut sw = SecSwitch::on(cmd); // before the `match`
/// match cmd {
///     CMD_READ => {
///         sw.enter(CMD_READ); // first statement of the arm
///         // ... effects ...
///     }
///     CMD_WIPE => {
///         sw.enter(CMD_WIPE);
///         start_wipe(sw.unseal(CMD_WIPE, SEALED_WIPE));
///     }
///     _ => switch_default_attack(),
/// }
/// sw.leave(cmd);
/// ```
///
/// # Entry check, then effects
///
/// A check after the `match` *detects* that the wrong arm ran (a branch
/// of the `match` whose target is one flipped bit away from another
/// arm), when that arm's effects have already happened. The form above
/// checks first:
///
/// * [`on`](Self::on) stores the selector, in protected storage, before
///   the `match` is made on it;
/// * [`enter`](Self::enter), at the top of every arm, requires the
///   stored selector to be the case of that arm (hardened comparison),
///   before any effect. It has to compare with the *stored* selector:
///   inside an arm, the compiler knows what the matched variable is and
///   folds any comparison on it;
/// * [`leave`](Self::leave), after the `match`, checks that the arm of
///   the selector was entered, exactly once.
///
/// A jump can also land *behind* the entry check. For an arm whose
/// effect is not authorized by anything else (a state, a
/// [`Permit`](crate::Permit)), keep what the effect needs sealed under
/// the case ([`seal`](Self::seal)) and take it from the tracker with
/// [`unseal`](Self::unseal): the word is computed from the stored
/// selector.
///
/// # Detect-afterwards form
///
/// [`new`](Self::new), [`case`](Self::case) in the arm and
/// [`end`](Self::end) after the `match` only record which arm ran: this
/// is upstream's form. It costs one comparison less per `match` and
/// does not stop the wrong arm from running.
///
/// ```
/// use glitchshield::{SecSwitch, consts::*, switch_default_attack};
///
/// const CMD_READ: u32 = ENUM_0;
/// const CMD_WRITE: u32 = ENUM_1;
///
/// let cmd = CMD_WRITE;
/// let mut sw = SecSwitch::new();
/// match cmd {
///     CMD_READ => sw.case(CMD_READ),
///     CMD_WRITE => sw.case(CMD_WRITE),
///     _ => switch_default_attack(),
/// }
/// sw.end(cmd);
/// ```
#[derive(Debug)]
pub struct SecSwitch {
    /// `INCOH_SWITCH`, the case recorded by `case`, the selector stored
    /// by `on`, or `case ^ ENTERED` after `enter`.
    marker: SecU32,
}

/// Mark of an entered arm, XORed into its case.
const ENTERED: u32 = 0x6C5A_93A5;

impl SecSwitch {
    /// A tracker in the "no case executed yet" state.
    pub const fn new() -> Self {
        Self {
            marker: SecU32::new(INCOH_SWITCH),
        }
    }

    /// Reset to the "no case executed yet" state.
    pub fn begin(&mut self) {
        self.marker.set(INCOH_SWITCH);
    }

    /// Record the executed case. Triggers ([`Reason::Switch`]) if another
    /// case was already recorded.
    pub fn case(&mut self, case_id: u32) {
        assert_bool(self.marker.eq_plain(INCOH_SWITCH), Reason::Switch);
        self.marker.set(case_id);
    }

    /// A tracker for a `match` on `selector`, which is stored now, before
    /// the `match`, in protected storage. To be used with
    /// [`enter`](Self::enter) and [`leave`](Self::leave).
    pub fn on(selector: u32) -> Self {
        Self {
            marker: SecU32::from(selector),
        }
    }

    /// Entry check of an arm, to call before any of its effects: trigger
    /// ([`Reason::Switch`]) unless the selector stored by
    /// [`on`](Self::on) is `case_id`, the case of the arm that is
    /// executing, and no arm was entered yet. Then record the entry.
    pub fn enter(&mut self, case_id: u32) {
        // LEVEL: standard (branch-target flips of the `match` into
        // another arm)
        assert_bool(self.marker.eq_plain(case_id), Reason::Switch);
        // From the stored selector, not from `case_id`: a jump that lands
        // here, behind the comparison, marks the case that was asked
        // for, which `unseal` and `leave` of this arm then refuse.
        self.marker ^= ENTERED;
    }

    /// Seal `word` under the case `case_id` (see
    /// [`unseal`](Self::unseal)). `const`: meant for compile time, so
    /// that `word` itself is nowhere in the image.
    #[must_use]
    pub const fn seal(case_id: u32, word: u32) -> u32 {
        word ^ case_id ^ ENTERED
    }

    /// Inside an arm, after [`enter`](Self::enter): trigger
    /// ([`Reason::Switch`]) unless the arm entered is `case_id`, and
    /// release the word sealed with [`seal`](Self::seal) under it. The
    /// result is computed from the **stored state**: code of this arm
    /// reached by a jump that did not go through `enter`, or while
    /// another case is selected, gets a wrong word.
    #[must_use = "the unsealed word is the point of the call"]
    pub fn unseal(&self, case_id: u32, sealed: u32) -> u32 {
        assert_bool(self.marker.eq_plain(case_id ^ ENTERED), Reason::Switch);
        sealed ^ self.marker.peek()
    }

    /// After the `match`: trigger ([`Reason::Switch`]) unless the arm of
    /// `selector` was entered ([`enter`](Self::enter)), then reset the
    /// tracker to the "no case executed yet" state of
    /// [`new`](Self::new).
    pub fn leave(&mut self, selector: u32) {
        assert_bool(self.marker.eq_plain(selector ^ ENTERED), Reason::Switch);
        self.marker.set(INCOH_SWITCH);
    }

    /// Check that `expected_case_id` is the case that ran, then reset the
    /// tracker so it can be reused.
    pub fn end(&mut self, expected_case_id: u32) {
        assert_bool(self.marker.eq_plain(expected_case_id), Reason::Switch);
        self.marker.set(INCOH_SWITCH);
    }

    /// Like [`end`](Self::end), accepting any of `valid_ids`.
    pub fn end_any(&mut self, valid_ids: &[u32]) {
        let mut found = GsBool::FALSE;
        for &id in valid_ids {
            found = found.or(self.marker.eq_plain(id));
        }
        assert_bool(found, Reason::Switch);
        self.marker.set(INCOH_SWITCH);
    }
}

impl Default for SecSwitch {
    fn default() -> Self {
        Self::new()
    }
}

/// For a `match` arm that can only be reached by an attack: calls the
/// handler unconditionally ([`Reason::Switch`]).
pub fn switch_default_attack() -> ! {
    // `glitch_trigger` already calls the handler twice and never returns.
    barrier();
    glitch_trigger(Reason::Switch)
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
/// For `for` loops, [`counted`] wraps the iterator and does the whole
/// thing, and [`track`](Self::track) counts into an existing counter.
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

    /// Reset to zero.
    pub fn reset(&mut self) {
        self.count.set(0);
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

    /// Wrap an iterator so that every item it yields counts one step.
    ///
    /// Nothing is verified automatically: call [`verify`](Self::verify)
    /// afterwards. Unlike [`counted`], this allows a legitimate `break`
    /// and one counter can accumulate the steps of several loops.
    ///
    /// ```
    /// use glitchshield::StepCounter;
    ///
    /// let mut steps = StepCounter::new();
    /// let mut sum = 0;
    /// for x in steps.track([1, 2, 3]) {
    ///     sum += x;
    /// }
    /// for x in steps.track(0..4) {
    ///     sum += x;
    /// }
    /// steps.verify(7);
    /// assert_eq!(sum, 12);
    /// ```
    pub fn track<I: IntoIterator>(&mut self, iter: I) -> Tracked<'_, I::IntoIter> {
        Tracked {
            inner: iter.into_iter(),
            steps: self,
        }
    }
}

/// Iterator returned by [`StepCounter::track`].
#[derive(Debug)]
pub struct Tracked<'a, I> {
    inner: I,
    steps: &'a mut StepCounter,
}

impl<I: Iterator> Iterator for Tracked<'_, I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<I::Item> {
        let item = self.inner.next()?;
        self.steps.next();
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

/// Guard a `for` loop that must run **exactly** `expected` times.
///
/// The returned iterator counts the items it yields in a [`StepCounter`]
/// and records that the underlying iterator was run to exhaustion. When
/// it is dropped, i.e. when the `for` loop is left by any path, it
/// triggers ([`Reason::Step`]) unless the loop was exhausted *and* the
/// count equals `expected`. A loop cut short by a glitch on its exit
/// test, or run on a corrupted bound, is therefore detected.
///
/// ```
/// use glitchshield::counted;
///
/// let key = [0x11u8; 16];
/// let mut acc = 0u8;
/// for byte in counted(&key, 16) {
///     acc ^= byte;
/// }
/// assert_eq!(acc, 0);
/// ```
///
/// Leaving the loop early with `break` or `return` triggers as well: use
/// [`StepCounter::track`] when early exits are legitimate.
///
/// **What it does not prove.** The check proves that the loop *header*
/// ran `expected + 1` times; it cannot see a fault inside one body. If
/// the loop transforms a state round after round, and one round less is
/// a security problem, use [`counted_fold`], which binds the count to
/// the data.
///
/// # Panics in the loop body
///
/// The check lives in `Drop`, so it also runs while a panic unwinds out
/// of the loop body (`panic = "unwind"` builds): the loop was left early,
/// and the handler is called ([`Reason::Step`]) *during the unwinding*.
/// A handler that returns then parks the thread in the containment loop;
/// a handler that panics aborts the process (double panic). With
/// `panic = "abort"`, as on embedded targets, none of this applies.
///
/// The cargo feature `unwind` (hosted builds only) skips the check while
/// the thread is panicking, so the original panic propagates; see "Drop
/// guards and panics" in the crate documentation for what that gives up.
pub fn counted<I: IntoIterator>(iter: I, expected: u32) -> Counted<I::IntoIter> {
    Counted {
        inner: iter.into_iter(),
        steps: StepCounter::new(),
        // run-time value: re-checked against a second copy
        expected: SecU32::from(expected),
        exhausted: SecU32::new(GsBool::FALSE.to_raw()),
    }
}

/// A loop that must run **exactly** `ROUNDS` times *and whose every
/// round must do its work*: `state = round(i, state)` for `i` in
/// `0..ROUNDS`, returning the final state.
///
/// [`counted`] proves that the loop header ran the expected number of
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
/// *count* matters, [`counted`] is the cheaper tool.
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
/// as good as the call: let the caller prove that the routine containing
/// the loop ran ([`CallStack::assert_ran`](crate::CallStack::assert_ran)).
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

/// Iterator returned by [`counted`]; verifies the trip count when
/// dropped.
#[derive(Debug)]
pub struct Counted<I> {
    inner: I,
    steps: StepCounter,
    expected: SecU32,
    /// Raw [`GsBool`]: `TRUE` once `inner` returned `None`.
    exhausted: SecU32,
}

impl<I> Counted<I> {
    /// End the guarded loop explicitly (same as dropping the iterator):
    /// triggers ([`Reason::Step`]) unless it ran exactly the expected
    /// number of times.
    pub fn finish(self) {}
}

impl<I: Iterator> Iterator for Counted<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<I::Item> {
        match self.inner.next() {
            Some(item) => {
                self.steps.next();
                Some(item)
            }
            None => {
                self.exhausted.set(GsBool::TRUE.to_raw());
                None
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<I> Drop for Counted<I> {
    fn drop(&mut self) {
        // Only ever true with the `unwind` feature, or in this crate's
        // own tests (whose handler panics: do not turn the unwinding of
        // a failed test into an abort).
        if crate::unwinding() {
            return;
        }
        assert_bool(GsBool::from_raw(self.exhausted.get()), Reason::Step);
        assert_bool(self.steps.count.eq(&self.expected), Reason::Step);
    }
}

impl Default for StepCounter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::*;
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

    #[test]
    fn tracked_loops() {
        panic_on_glitch();
        let mut st = StepCounter::new();
        let mut sum = 0;
        for x in st.track(1..=4) {
            sum += x;
        }
        for x in st.track([10, 20, 30]) {
            if x == 20 {
                break; // allowed: nothing is verified on drop
            }
            sum += x;
        }
        assert_eq!(sum, 20);
        st.verify(6);
    }

    #[test]
    fn counted_loop_ok() {
        panic_on_glitch();
        let mut sum = 0;
        for x in counted(0..10u32, 10) {
            sum += x;
        }
        assert_eq!(sum, 45);
        for _ in counted(core::iter::empty::<u8>(), 0) {}
        let mut it = counted([1u8, 2], 2);
        assert_eq!(it.size_hint(), (2, Some(2)));
        assert_eq!((it.next(), it.next(), it.next()), (Some(1), Some(2), None));
        it.finish();
    }

    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn counted_loop_short_circuited() {
        panic_on_glitch();
        for x in counted(0..10u32, 10) {
            if x == 7 {
                break; // what a glitched exit test looks like
            }
        }
    }

    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn counted_loop_never_entered() {
        panic_on_glitch();
        let it = counted(0..10u32, 10);
        it.finish();
    }

    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn counted_loop_corrupted_bound() {
        panic_on_glitch();
        // the range was built from a corrupted length
        for _ in counted(0..9u32, 10) {}
    }

    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn counted_loop_too_long() {
        panic_on_glitch();
        for _ in counted(0..11u32, 10) {}
    }

    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn counted_loop_exhausted_flag_corrupted() {
        panic_on_glitch();
        let mut it = counted(0..0u32, 0);
        assert_eq!(it.next(), None);
        it.exhausted.set(GsBool::TRUE.to_raw() ^ 1);
        it.finish();
    }

    /// The skip that `cfg(test)` and the `unwind` feature enable: a panic
    /// in the body of a guarded loop propagates as itself. (The default
    /// behaviour, without the skip, is covered by `tests/drop_guards.rs`.)
    #[test]
    fn counted_loop_body_panics() {
        panic_on_glitch();
        let caught = std::panic::catch_unwind(|| {
            for x in counted(0..10u32, 10) {
                if x == 3 {
                    std::panic::resume_unwind(std::boxed::Box::new("body"));
                }
            }
        });
        let payload = caught.expect_err("the body panicked");
        assert_eq!(payload.downcast_ref::<&str>().copied(), Some("body"));
    }

    #[test]
    fn switch_ok() {
        panic_on_glitch();
        let mut sw = SecSwitch::new();
        sw.case(ENUM_3);
        sw.end(ENUM_3);
        // reusable after end()
        sw.case(ENUM_4);
        sw.end_any(&[ENUM_3, ENUM_4]);
        sw.begin();
        sw.case(ENUM_5);
        sw.end(ENUM_5);
    }

    const SEALED: u32 = SecSwitch::seal(ENUM_4, 0x1101_A923);

    #[test]
    fn switch_entry_checked() {
        panic_on_glitch();
        assert_eq!(core::mem::size_of::<SecSwitch>(), 8);
        let mut sw = SecSwitch::on(ENUM_4);
        sw.enter(ENUM_4);
        assert_eq!(sw.unseal(ENUM_4, SEALED), 0x1101_A923);
        sw.leave(ENUM_4);
        // back to the state of `new()`
        sw.case(ENUM_3);
        sw.end(ENUM_3);
    }

    /// The arm of another case: refused before its effects.
    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_enter_wrong_arm() {
        panic_on_glitch();
        let mut sw = SecSwitch::on(ENUM_3);
        sw.enter(ENUM_4);
    }

    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_enter_twice() {
        panic_on_glitch();
        let mut sw = SecSwitch::on(ENUM_4);
        sw.enter(ENUM_4);
        sw.enter(ENUM_4);
    }

    /// A jump behind `enter`: the arm was not entered.
    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_unseal_without_enter() {
        panic_on_glitch();
        let sw = SecSwitch::on(ENUM_4);
        let _ = sw.unseal(ENUM_4, SEALED);
    }

    /// A jump behind the comparison of `enter` while another case is
    /// selected: the mark is made from the stored selector, so the word
    /// that the wrong arm computes from it is not its word.
    #[test]
    fn switch_mark_comes_from_the_selector() {
        panic_on_glitch();
        let mut sw = SecSwitch::on(ENUM_3);
        sw.marker ^= ENTERED;
        assert_ne!(SEALED ^ sw.marker.peek(), 0x1101_A923);
        sw.leave(ENUM_3);
    }

    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_unseal_other_case() {
        panic_on_glitch();
        let mut sw = SecSwitch::on(ENUM_3);
        sw.enter(ENUM_3);
        let _ = sw.unseal(ENUM_4, SEALED);
    }

    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_leave_without_enter() {
        panic_on_glitch();
        let mut sw = SecSwitch::on(ENUM_4);
        sw.leave(ENUM_4);
    }

    /// `case` on a tracker made with `on` is a misuse, and fails closed.
    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_case_after_on() {
        panic_on_glitch();
        let mut sw = SecSwitch::on(ENUM_4);
        sw.case(ENUM_4);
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
    #[should_panic(expected = "glitch: Switch")]
    fn switch_no_case_ran() {
        panic_on_glitch();
        let mut sw = SecSwitch::new();
        sw.end(ENUM_3);
    }

    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_two_cases_ran() {
        panic_on_glitch();
        let mut sw = SecSwitch::new();
        sw.case(ENUM_3);
        sw.case(ENUM_4);
    }

    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_wrong_case() {
        panic_on_glitch();
        let mut sw = SecSwitch::new();
        sw.case(ENUM_3);
        sw.end_any(&[ENUM_4, ENUM_5]);
    }

    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn switch_default() {
        panic_on_glitch();
        switch_default_attack();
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
        st.reset();
        st.verify(0);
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
