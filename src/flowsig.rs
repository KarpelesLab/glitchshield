//! Flow signature: a running signature of what was executed and decided,
//! checked against a value computed at compile time, or better, used to
//! release what the protected action needs.

use crate::gsbool::{GsBool, assert_bool};
use crate::handler::Reason;
use crate::secval::SecU32;
use crate::volatile::{Volatile, barrier};

const TRUE: u32 = GsBool::TRUE.to_raw();

use crate::consts::FLOW_START as START;

/// Signature update: `rotl(sig, 5) ^ id` (upstream's arithmetic).
const fn fold(sig: u32, id: u32) -> u32 {
    sig.rotate_left(5) ^ id
}

/// The signature of one operation: what was executed, in which order, and
/// what was decided on the way. One protected word (8 bytes).
///
/// # Why
///
/// A check placed in front of a sensitive action, however careful, is
/// passed by a fault that does not go through it: a corrupted jump target
/// (one flipped bit in the offset of a call, a 16-bit instruction that
/// one flipped bit turns into a branch) lands *behind* the check, in the
/// accepted branch or in the function that acts. A `FlowSig` makes the
/// action depend on **everything that had to happen first**:
///
/// * [`step`](Self::step) records a step that was executed, and
///   [`grant`](Self::grant) a hardened decision: a `TRUE` decision
///   records its step, anything else leaves a signature that nothing
///   expects;
/// * [`unseal`](Self::unseal), at the point of use, checks the signature
///   ([`Reason::FlowSig`]) and computes the word that the action needs
///   (a command, an address, a key-slot index) from the **stored
///   signature**, not from a constant: code reached without the steps,
///   or with a refused decision, gets a detection and a wrong word;
/// * [`verify`](Self::verify) is the check alone, for a sequence that
///   ends without such a word.
///
/// ```
/// use glitchshield::{FlowSig, Sealed, SecBytes, SecU32, consts::*, gs_if};
///
/// const PAID: u32 = ENUM_0; // step identifiers: Hamming-distant constants
/// const PIN_OK: u32 = ENUM_1;
/// /// The unlock command, which is nowhere in the image in clear.
/// const UNLOCK: Sealed = FlowSig::seal(&[PAID, PIN_OK], 0x3CA5_96C3);
///
/// static STORED_PIN: SecBytes<4> = SecBytes::new(*b"1234");
///
/// fn write_lock_register(_command: u32) { /* ... */ }
///
/// fn check_pin(tries: &mut SecU32, pin: &[u8]) {
///     let mut flow = FlowSig::new();
///     tries.eq_plain(0).assert_false();
///     tries.dec(); // the attempt is paid for before the compare
///     flow.step(PAID);
///     let ok = STORED_PIN.eq_bytes(pin);
///     flow.grant(PIN_OK, ok);
///     gs_if!((ok) {
///         // only right if the whole path was taken
///         write_lock_register(flow.unseal(UNLOCK));
///         tries.set(3);
///     } else {
///         ok.assert_false(); // a VALID refusal, or it is an attack
///     });
/// }
///
/// let mut tries = SecU32::new(3);
/// check_pin(&mut tries, b"1234");
/// ```
///
/// A signature belongs to one operation: create it where the operation
/// starts and pass it (`&mut`) to the functions that take part, down to
/// the one that acts. A callee that records its own step is thereby
/// proven to have run, and a `match` whose selector was recorded before
/// it is proven to be in the right arm:
///
/// ```
/// use glitchshield::{FlowSig, Reason, Sealed, glitch_trigger};
///
/// const CMD_PING: u32 = 0x11;
/// const CMD_RESET: u32 = 0x88;
/// const IN_PING: u32 = FlowSig::expect(&[CMD_PING]);
/// const RESET: Sealed = FlowSig::seal(&[CMD_RESET], 0x1101_A923);
///
/// fn start_reset(_command: u32) { /* ... */ }
///
/// fn dispatch(command: u32) {
///     let mut flow = FlowSig::new();
///     flow.step(command); // the selector, before the `match`
///     match command {
///         CMD_PING => flow.verify(IN_PING), // first statement of the arm
///         CMD_RESET => start_reset(flow.unseal(RESET)),
///         _ => glitch_trigger(Reason::Switch),
///     }
/// }
///
/// dispatch(CMD_PING);
/// ```
///
/// This reduces the faults that reach the action; it does not end them.
/// A fault that corrupts the plain word after it was unsealed, or the
/// action itself, is out of its reach.
#[derive(Debug)]
pub struct FlowSig {
    sig: SecU32,
}

/// A word sealed under the signature of the path that may use it: made
/// at compile time by [`FlowSig::seal`], opened by [`FlowSig::unseal`].
#[derive(Clone, Copy, Debug)]
pub struct Sealed {
    /// The signature of the path.
    expected: u32,
    /// `word ^ expected`.
    sealed: u32,
}

impl FlowSig {
    /// The signature of an operation that starts here.
    pub const fn new() -> Self {
        Self {
            sig: SecU32::new(START),
        }
    }

    /// Record that the step `id` was executed.
    pub fn step(&mut self, id: u32) {
        // One dual-domain computation and one store:
        //   value domain:       rotl(v, 5) ^ id
        //   complement domain:  !(rotl(!v, 5) ^ !id)
        self.sig.fold_in(id);
    }

    /// Record a hardened decision under `id`: with [`GsBool::TRUE`],
    /// exactly like [`step`](Self::step); with any other word (`FALSE`,
    /// undecided, corrupted), the signature becomes one that
    /// [`verify`](Self::verify) and [`unseal`](Self::unseal) refuse.
    /// Nothing is reported here: a refused decision is not an attack.
    ///
    /// For the path of a refusal, record the negated decision under
    /// another identifier, in the arm that refuses:
    /// `flow.grant(PIN_WRONG, !ok)`.
    pub fn grant(&mut self, id: u32, decision: GsBool) {
        let d = Volatile::new(decision.to_raw());
        barrier();
        self.sig.fold_in(id ^ d.get() ^ TRUE);
    }

    /// [`step`](Self::step) with a protected identifier, read in both
    /// domains (see [`SecState::record`](crate::SecState::record)).
    pub(crate) fn step_sec(&mut self, id: &SecU32) {
        self.sig.fold_in_sec(id);
    }

    /// The signature after `steps`, in order, every decision among them
    /// granted. For compile time.
    #[must_use]
    pub const fn expect(steps: &[u32]) -> u32 {
        let mut sig = START;
        let mut i = 0;
        while i < steps.len() {
            sig = fold(sig, steps[i]);
            i += 1;
        }
        sig
    }

    /// Trigger ([`Reason::FlowSig`]) unless the signature is `expected`
    /// (see [`expect`](Self::expect)): no step skipped, repeated or
    /// reordered, no decision refused.
    ///
    /// ```
    /// use glitchshield::{FlowSig, consts::*};
    ///
    /// const BOOT_OK: u32 = FlowSig::expect(&[ENUM_0, ENUM_1, ENUM_2]);
    ///
    /// let mut flow = FlowSig::new();
    /// // init_clocks();
    /// flow.step(ENUM_0);
    /// // verify_image();
    /// flow.step(ENUM_1);
    /// // load_image();
    /// flow.step(ENUM_2);
    /// flow.verify(BOOT_OK);
    /// ```
    pub fn verify(&self, expected: u32) {
        assert_bool(self.sig.eq_plain(expected), Reason::FlowSig);
    }

    /// Seal `word` under the path `steps`. For compile time, so that
    /// `word` itself is nowhere in the image.
    #[must_use]
    pub const fn seal(steps: &[u32], word: u32) -> Sealed {
        let expected = Self::expect(steps);
        Sealed {
            expected,
            sealed: word ^ expected,
        }
    }

    /// At the point of use: [`verify`](Self::verify) the path that
    /// `sealed` was made for, and release its word. The word is computed
    /// from the **stored signature**: code reached behind the check, on
    /// another path, computes a wrong one.
    #[must_use = "the unsealed word is the point of the call"]
    pub fn unseal(&self, sealed: Sealed) -> u32 {
        self.verify(sealed.expected);
        sealed.sealed ^ self.sig.peek()
    }
}

impl Default for FlowSig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::*;
    use crate::testutil::panic_on_glitch;

    const PATH: [u32; 2] = [ENUM_9, ENUM_10];
    const EXPECTED: u32 = FlowSig::expect(&PATH);
    const WORD: u32 = 0x3CA5_96C3;
    const SEALED: Sealed = FlowSig::seal(&PATH, WORD);

    fn accumulate(decision: GsBool) -> FlowSig {
        let mut flow = FlowSig::new();
        flow.step(ENUM_9);
        flow.grant(ENUM_10, decision);
        flow
    }

    #[test]
    fn expect_is_upstream_arithmetic() {
        #[allow(clippy::manual_rotate)] // spelled out like upstream's macro
        let step = |sig: u32, id: u32| ((sig << 5) | (sig >> 27)) ^ id;
        assert_eq!(EXPECTED, step(step(START, ENUM_9), ENUM_10));
        assert_eq!(FlowSig::expect(&[]), START);
    }

    #[test]
    fn granted_path() {
        panic_on_glitch();
        assert_eq!(core::mem::size_of::<FlowSig>(), 8);
        let flow = accumulate(GsBool::TRUE);
        flow.verify(EXPECTED);
        assert_eq!(flow.unseal(SEALED), WORD);
        // not spent: a second word of the same path
        assert_eq!(flow.unseal(FlowSig::seal(&PATH, 7)), 7);
        FlowSig::default().verify(FlowSig::expect(&[]));
    }

    /// What code reached behind the check computes from a refused
    /// decision: not the word, and far from it.
    #[test]
    fn refused_signature_is_far() {
        panic_on_glitch();
        let flow = accumulate(GsBool::FALSE);
        assert!((flow.sig.peek() ^ EXPECTED).count_ones() >= 8);
        let flow = accumulate(GsBool::UNKNOWN);
        assert_ne!(flow.sig.peek(), EXPECTED);
    }

    /// The path of a refusal: the negated decision, under its own step.
    #[test]
    fn refusal_path() {
        panic_on_glitch();
        let ok = GsBool::FALSE;
        let mut flow = FlowSig::new();
        flow.step(ENUM_9);
        flow.grant(ENUM_11, !ok);
        flow.verify(FlowSig::expect(&[ENUM_9, ENUM_11]));
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn refused_decision() {
        panic_on_glitch();
        let _ = accumulate(GsBool::FALSE).unseal(SEALED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn skipped_step() {
        panic_on_glitch();
        let mut flow = FlowSig::new();
        flow.grant(ENUM_10, GsBool::TRUE);
        let _ = flow.unseal(SEALED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn reordered_steps() {
        panic_on_glitch();
        let mut flow = FlowSig::new();
        flow.step(ENUM_10);
        flow.step(ENUM_9);
        flow.verify(EXPECTED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn nothing_recorded() {
        panic_on_glitch();
        FlowSig::new().verify(EXPECTED);
    }
}
