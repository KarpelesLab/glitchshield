//! Flow-control protection: redundant branches, secure switch tracking and
//! step counters.

use crate::consts::INCOH_SWITCH;
use crate::gsbool::{GsBool, assert_bool};
use crate::handler::{Reason, glitch_trigger};
use crate::secval::SecU32;
use crate::volatile::barrier;

/// Redundant `if` / `else`.
///
/// ```
/// use glitchshield::gs_if;
///
/// let tries = 2u32;
/// let allowed = gs_if!((tries < 3) {
///     true
/// } else {
///     false
/// });
/// assert!(allowed);
/// ```
///
/// The condition (a plain `bool` expression, in parentheses) is evaluated
/// **twice** and must be side-effect-free and stable. Each path re-verifies
/// the branch decision on the complemented value, with barriers, so a
/// glitched compare or branch is detected ([`Reason::Branch`]).
///
/// The `else` block is optional. Like a regular `if`, the macro is an
/// expression, and `return` / `break` / `continue` inside the blocks behave
/// as usual.
#[macro_export]
macro_rules! gs_if {
    (($cond:expr) $then:block else $else:block) => {{
        let __gs_c = $crate::__private::branch_decide($cond);
        let __gs_nc = $crate::__private::branch_recheck(&__gs_c, $cond);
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

    /// Opaque volatile slot holding a branch decision.
    pub struct Slot(Volatile<u32>);

    /// First evaluation of the condition.
    #[inline(always)]
    pub fn branch_decide(first: bool) -> Slot {
        Slot(Volatile::new(GsBool::from_bool(first).to_raw()))
    }

    /// Second evaluation must agree; returns the complemented decision in
    /// its own volatile slot, so the confirmations keep their own
    /// (inverted) immediates.
    #[inline(always)]
    pub fn branch_recheck(c: &Slot, second: bool) -> Slot {
        barrier();
        if GsBool::from_bool(second).to_raw() != c.0.get() {
            glitch_trigger(Reason::Branch);
        }
        barrier();
        let nc = Slot(Volatile::new(!c.0.get()));
        barrier();
        if c.0.get() != TRUE && c.0.get() != FALSE {
            glitch_trigger(Reason::Branch);
        }
        barrier();
        nc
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
/// `match` ran.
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
    marker: SecU32,
}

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
