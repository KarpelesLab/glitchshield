//! Path-bound authorization: accumulated along the legitimate path,
//! consumed at the point of use.

use crate::consts::INCOH_ARM;
use crate::flowsig::flowsig_expect;
use crate::gsbool::{GsBool, assert_bool};
use crate::handler::Reason;
use crate::secval::SecU32;
use crate::volatile::{Volatile, barrier};

const TRUE: u32 = GsBool::TRUE.to_raw();

/// An authorization that only the full, correct path can build, and that
/// is spent by the action it authorizes. One protected word (8 bytes).
///
/// # Why
///
/// A check placed in front of a sensitive action, however redundant, is
/// passed by a fault that does not go through it: a corrupted jump target
/// (one flipped bit in the offset of a call, a skipped `auipc` in front
/// of a `jalr`, a 16-bit instruction that one flipped bit turns into a
/// jump) lands *behind* the check, in the middle of the accepted branch
/// or of the function that acts.
/// [`GsBool::unseal`] answers this for one decision: the action needs a
/// word that only a `TRUE` flag releases. But a `GsBool` is one word that
/// any earlier comparison may have left in a register or a stack slot,
/// and code reached by a wild jump can find such a `TRUE`.
///
/// A `Permit` makes the released word depend on **everything that had to
/// happen first**:
///
/// * [`begin`](Self::begin) starts it, [`step`](Self::step) records a
///   step that was executed, [`grant`](Self::grant) records a hardened
///   decision. The state is a running signature
///   (`rotl(state, 5) ^ id`, like [`FlowSig`](crate::FlowSig)); a `TRUE`
///   decision folds as its bare step identifier, anything else leaves a
///   state that no expected value matches;
/// * [`unseal`](Self::unseal), in the function that acts, checks the
///   state against the expected final value ([`Reason::FlowSig`]),
///   computes the critical word from the **live state** (not from the
///   expected constant), and moves the state on (it folds
///   [`SPENT`](Self::SPENT)): the same authorization is spent once.
///
/// Code reached without the steps, with a refused decision, or a second
/// time, gets a detection and a wrong word.
///
/// An action made of several effects takes one word per effect, each
/// sealed under the state that the previous `unseal` leaves (add
/// [`SPENT`](Self::SPENT) to the list given to
/// [`expect`](Self::expect)): the order of the effects is then part of
/// what is checked, and none of them comes before the authorization.
///
/// ```
/// use glitchshield::{Permit, SecBytes, consts::*, gs_if};
///
/// // identifiers: Hamming-distant constants
/// const AUTH_INIT: u32 = ENUM_8;
/// const STEP_PAID: u32 = ENUM_9; // the attempt was counted
/// const STEP_PIN: u32 = ENUM_10; // the PIN compare said yes
///
/// // known at compile time: the state after the legitimate path...
/// const AUTH_UNLOCK: u32 = Permit::expect(AUTH_INIT, &[STEP_PAID, STEP_PIN]);
/// // ...and the command, which is nowhere in the image in clear
/// const UNLOCK_COMMAND: u32 = 0x3CA5_96C3;
/// const SEALED_UNLOCK: u32 = Permit::seal(AUTH_UNLOCK, UNLOCK_COMMAND);
///
/// static STORED_PIN: SecBytes<4> = SecBytes::new(*b"1234");
///
/// fn write_lock_register(_word: u32) { /* ... */ }
///
/// fn do_unlock(permit: &mut Permit) {
///     // wherever execution comes from, the command is only right if
///     // the permit holds the whole path
///     write_lock_register(permit.unseal(AUTH_UNLOCK, SEALED_UNLOCK));
/// }
///
/// let mut permit = Permit::new();
/// permit.begin(AUTH_INIT);
/// // ... decrement the try counter ...
/// permit.step(STEP_PAID);
/// let ok = STORED_PIN.eq_bytes(b"1234");
/// permit.grant(STEP_PIN, ok);
/// gs_if!((ok) {
///     do_unlock(&mut permit);
/// } else {
///     ok.assert_false();
/// });
/// ```
///
/// Keep the permit in the context structure that the sensitive function
/// receives (or in a `static` behind the lock of your platform), not in
/// a local of the function that decides: it has to be read from memory at
/// the point of use.
#[derive(Debug)]
pub struct Permit {
    state: SecU32,
}

impl Permit {
    /// What [`unseal`](Self::unseal) folds into the state after
    /// releasing a word, for the lists given to
    /// [`expect`](Self::expect).
    ///
    /// ```
    /// use glitchshield::{Permit, consts::*};
    ///
    /// const AUTH: u32 = Permit::expect(ENUM_8, &[ENUM_9]);
    /// const AUTH_THEN: u32 = Permit::expect(ENUM_8, &[ENUM_9, Permit::SPENT]);
    /// const SEALED_FIRST: u32 = Permit::seal(AUTH, 3);
    /// const SEALED_SECOND: u32 = Permit::seal(AUTH_THEN, 0x3CA5_96C3);
    ///
    /// let mut permit = Permit::new();
    /// permit.begin(ENUM_8);
    /// permit.step(ENUM_9);
    /// assert_eq!(permit.unseal(AUTH, SEALED_FIRST), 3);
    /// assert_eq!(permit.unseal(AUTH_THEN, SEALED_SECOND), 0x3CA5_96C3);
    /// ```
    pub const SPENT: u32 = 0x1B6C_E4D2;

    /// A permit that authorizes nothing.
    pub const fn new() -> Self {
        Self {
            state: SecU32::new(INCOH_ARM),
        }
    }

    /// Start accumulating from `init` (an identifier of the operation).
    /// Whatever was accumulated before is lost.
    pub fn begin(&mut self, init: u32) {
        self.state.set(init);
    }

    /// Record that the step `step_id` was executed.
    pub fn step(&mut self, step_id: u32) {
        self.state.fold_in(step_id);
    }

    /// Record a hardened decision under `step_id`: with
    /// [`GsBool::TRUE`], exactly like [`step`](Self::step); with any
    /// other word (`FALSE`, undecided, corrupted), the permit is left in
    /// a state that [`unseal`](Self::unseal) and [`check`](Self::check)
    /// refuse. Nothing is reported here: a refused decision is not an
    /// attack.
    pub fn grant(&mut self, step_id: u32, decision: GsBool) {
        // LEVEL: standard (a wild jump into the accepted branch finds
        // any earlier TRUE; it does not find the path)
        let d = Volatile::new(decision.to_raw());
        barrier();
        self.state.fold_in(step_id ^ d.get() ^ TRUE);
    }

    /// The state after starting from `init` and recording `steps` in
    /// order, every decision among them granted. For compile time.
    #[must_use]
    pub const fn expect(init: u32, steps: &[u32]) -> u32 {
        flowsig_expect(init, steps)
    }

    /// What a decision recorded under `step_id` folds as when it is a
    /// valid **refusal** ([`GsBool::FALSE`]), for [`expect`](Self::expect):
    /// the state of the refused path is as well defined as the state of
    /// the granted one, and the code that answers "no" can require it
    /// too ([`check`](Self::check)). A refusal that costs something (a
    /// try, a delay) must not be reachable without having paid for it.
    ///
    /// ```
    /// use glitchshield::{GsBool, Permit, consts::*};
    ///
    /// const REFUSED: u32 = Permit::expect(ENUM_8, &[ENUM_9, Permit::refused(ENUM_10)]);
    ///
    /// let mut permit = Permit::new();
    /// permit.begin(ENUM_8);
    /// permit.step(ENUM_9); // the attempt was counted
    /// permit.grant(ENUM_10, GsBool::FALSE); // wrong PIN
    /// permit.check(REFUSED); // ... and only then: "wrong PIN"
    /// ```
    #[must_use]
    pub const fn refused(step_id: u32) -> u32 {
        step_id ^ GsBool::FALSE.to_raw() ^ TRUE
    }

    /// Seal `word` under the expected state `expected` (see
    /// [`expect`](Self::expect)). For compile time, so that `word` itself
    /// is nowhere in the image.
    #[must_use]
    pub const fn seal(expected: u32, word: u32) -> u32 {
        word ^ expected
    }

    /// Trigger ([`Reason::FlowSig`]) unless the permit is in the state
    /// `expected`, without spending it: for the entry of a sensitive
    /// function whose action comes later.
    pub fn check(&self, expected: u32) {
        assert_bool(self.state.eq_plain(expected), Reason::FlowSig);
    }

    /// Spend the permit at the point of use: trigger
    /// ([`Reason::FlowSig`]) unless it is in the state `expected`, and
    /// release the word sealed with [`seal`](Self::seal) under the same
    /// value. The result is computed from the **stored state**, which
    /// then moves on (it folds [`SPENT`](Self::SPENT), from the stored
    /// state again): the same authorization cannot be used twice, and
    /// code reached behind the check leaves a state that nothing
    /// expects.
    #[must_use = "the unsealed word is the point of the call"]
    pub fn unseal(&mut self, expected: u32, sealed: u32) -> u32 {
        assert_bool(self.state.eq_plain(expected), Reason::FlowSig);
        let word = sealed ^ self.state.peek();
        self.state.fold_in(Self::SPENT);
        word
    }

    /// Withdraw the authorization (error paths, end of the operation).
    pub fn revoke(&mut self) {
        self.state.set(INCOH_ARM);
    }
}

impl Default for Permit {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::*;
    use crate::testutil::panic_on_glitch;

    const AUTH: u32 = Permit::expect(ENUM_8, &[ENUM_9, ENUM_10]);
    const WORD: u32 = 0x3CA5_96C3;
    const SEALED: u32 = Permit::seal(AUTH, WORD);

    fn accumulate(decision: GsBool) -> Permit {
        let mut p = Permit::new();
        p.begin(ENUM_8);
        p.step(ENUM_9);
        p.grant(ENUM_10, decision);
        p
    }

    #[test]
    fn granted_path() {
        panic_on_glitch();
        assert_eq!(core::mem::size_of::<Permit>(), 8);
        let mut p = accumulate(GsBool::TRUE);
        p.check(AUTH);
        assert_eq!(p.unseal(AUTH, SEALED), WORD);
        // the same accumulation is the flow-signature arithmetic
        assert_eq!(AUTH, flowsig_expect(ENUM_8, &[ENUM_9, ENUM_10]));
        let mut p = Permit::default();
        p.begin(ENUM_8);
        p.revoke();
    }

    /// What code reached behind the check computes from a refused
    /// permit: not the word, and far from it.
    #[test]
    fn refused_state_is_far() {
        panic_on_glitch();
        let p = accumulate(GsBool::FALSE);
        assert!((p.state.peek() ^ AUTH).count_ones() >= 8);
        let p = accumulate(GsBool::UNKNOWN);
        assert_ne!(p.state.peek(), AUTH);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn refused_decision() {
        panic_on_glitch();
        let mut p = accumulate(GsBool::FALSE);
        let _ = p.unseal(AUTH, SEALED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn skipped_step() {
        panic_on_glitch();
        let mut p = Permit::new();
        p.begin(ENUM_8);
        p.grant(ENUM_10, GsBool::TRUE);
        let _ = p.unseal(AUTH, SEALED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn spent_once() {
        panic_on_glitch();
        let mut p = accumulate(GsBool::TRUE);
        let _ = p.unseal(AUTH, SEALED);
        let _ = p.unseal(AUTH, SEALED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn never_begun() {
        panic_on_glitch();
        Permit::new().check(AUTH);
    }
}
