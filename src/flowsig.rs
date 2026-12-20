//! Flow signature: a running signature of the executed steps, compared at
//! the end with a value computed at compile time.

use crate::consts::INCOH_SIG;
use crate::gsbool::assert_bool;
use crate::handler::Reason;
use crate::secval::SecU32;

/// Signature update arithmetic: `rotl(sig, 5) ^ id`.
///
/// `const`, so expected signatures fold to constants.
#[inline]
pub const fn flowsig_step(sig: u32, id: u32) -> u32 {
    sig.rotate_left(5) ^ id
}

/// Expected signature after starting from `init` and executing `steps` in
/// order. Meant to be evaluated at compile time:
///
/// ```
/// use glitchshield::{consts::*, flowsig_expect};
///
/// const SIG_BOOT_OK: u32 = flowsig_expect(ENUM_8, &[ENUM_9, ENUM_10, ENUM_11]);
/// ```
pub const fn flowsig_expect(init: u32, steps: &[u32]) -> u32 {
    let mut sig = init;
    let mut i = 0;
    while i < steps.len() {
        sig = flowsig_step(sig, steps[i]);
        i += 1;
    }
    sig
}

/// Running flow signature.
///
/// Unlike the C library, which keeps a single global signature, the state
/// is an ordinary value owned by the application.
///
/// ```
/// use glitchshield::{FlowSig, consts::*, flowsig_expect};
///
/// const SIG_INIT: u32 = ENUM_8;
/// const STEP_CLOCKS: u32 = ENUM_9;
/// const STEP_VERIFY: u32 = ENUM_10;
/// const STEP_LOAD: u32 = ENUM_11;
/// const SIG_BOOT_OK: u32 = flowsig_expect(SIG_INIT, &[STEP_CLOCKS, STEP_VERIFY, STEP_LOAD]);
///
/// let mut sig = FlowSig::new();
/// sig.start(SIG_INIT);
/// // init_clocks();
/// sig.update(STEP_CLOCKS);
/// // verify_image();
/// sig.update(STEP_VERIFY);
/// // load_image();
/// sig.update(STEP_LOAD);
/// sig.verify(SIG_BOOT_OK); // no step skipped, repeated or reordered
/// ```
#[derive(Debug)]
pub struct FlowSig {
    sig: SecU32,
}

impl FlowSig {
    /// An inactive signature (holds an incoherent marker until
    /// [`start`](Self::start)).
    pub const fn new() -> Self {
        Self {
            sig: SecU32::new(INCOH_SIG),
        }
    }

    /// Begin a signed sequence from `init`.
    pub fn start(&mut self, init: u32) {
        self.sig.set(init);
    }

    /// Fold `step_id` into the signature.
    pub fn update(&mut self, step_id: u32) {
        // SecU32's dual-domain machinery does the cross-checking:
        //   value domain:       rotl(v, 5) ^ id
        //   complement domain:  !(rotl(!v, 5) ^ !id)  ==  !(rotl(v, 5) ^ id)
        // The step ID is a plain operand: its complement is kept in a
        // volatile slot of its own instead of being packed, from the one
        // argument, into a protected value that then looks verified.
        let rotated = &(&self.sig << 5) | &(&self.sig >> 27);
        self.sig = rotated.xor_plain(step_id);
    }

    /// Trigger ([`Reason::FlowSig`]) unless the signature equals
    /// `expected` (see [`flowsig_expect`]).
    pub fn verify(&self, expected: u32) {
        assert_bool(self.sig.eq_plain(expected), Reason::FlowSig);
    }

    /// Seal a word under an expected signature (see
    /// [`unseal`](Self::unseal)). `const`: meant for compile time.
    #[must_use]
    pub const fn seal(expected: u32, word: u32) -> u32 {
        word ^ expected
    }

    /// [`verify`](Self::verify), then release a word sealed with
    /// [`seal`](Self::seal) under the same `expected` signature. The
    /// result is computed from the **live signature**, not from
    /// `expected`: code reached by a path that did not execute the signed
    /// steps (for instance through a corrupted jump landing behind the
    /// `verify` call) gets a wrong word. See
    /// [`GsBool::unseal`](crate::GsBool::unseal) for the pattern.
    ///
    /// ```
    /// use glitchshield::{FlowSig, consts::*, flowsig_expect};
    ///
    /// const SIG_OK: u32 = flowsig_expect(ENUM_8, &[ENUM_9, ENUM_10]);
    /// const SEALED_KEY_SLOT: u32 = FlowSig::seal(SIG_OK, 7);
    ///
    /// let mut sig = FlowSig::new();
    /// sig.start(ENUM_8);
    /// sig.update(ENUM_9);
    /// sig.update(ENUM_10);
    /// assert_eq!(sig.unseal(SIG_OK, SEALED_KEY_SLOT), 7);
    /// ```
    #[must_use = "the unsealed word is the point of the call"]
    pub fn unseal(&self, expected: u32, sealed: u32) -> u32 {
        self.verify(expected);
        sealed ^ self.sig.get()
    }

    /// Stop and save the signature before calling code that is not part of
    /// the signed sequence. The live signature is scrambled meanwhile.
    #[must_use = "the saved signature must be passed back to `resume`"]
    pub fn suspend(&mut self) -> u32 {
        let saved = self.sig.get();
        self.sig.set(INCOH_SIG);
        saved
    }

    /// Restore a signature saved by [`suspend`](Self::suspend).
    pub fn resume(&mut self, saved: u32) {
        self.sig.set(saved);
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

    const EXPECTED: u32 = flowsig_expect(ENUM_8, &[ENUM_9, ENUM_10, ENUM_11]);

    #[test]
    fn expect_matches_upstream_arithmetic() {
        #[allow(clippy::manual_rotate)] // spelled out like upstream's macro
        let step = |sig: u32, id: u32| ((sig << 5) | (sig >> 27)) ^ id;
        assert_eq!(EXPECTED, step(step(step(ENUM_8, ENUM_9), ENUM_10), ENUM_11));
        assert_eq!(flowsig_expect(ENUM_8, &[]), ENUM_8);
    }

    #[test]
    fn sequence_ok_with_suspend() {
        panic_on_glitch();
        let mut sig = FlowSig::new();
        sig.start(ENUM_8);
        sig.update(ENUM_9);
        let saved = sig.suspend();
        sig.verify(INCOH_SIG);
        sig.resume(saved);
        sig.update(ENUM_10);
        sig.update(ENUM_11);
        sig.verify(EXPECTED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn unseal_on_wrong_path() {
        panic_on_glitch();
        let mut sig = FlowSig::new();
        sig.start(ENUM_8);
        sig.update(ENUM_9);
        let _ = sig.unseal(EXPECTED, FlowSig::seal(EXPECTED, 7));
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn skipped_step() {
        panic_on_glitch();
        let mut sig = FlowSig::new();
        sig.start(ENUM_8);
        sig.update(ENUM_9);
        sig.update(ENUM_11);
        sig.verify(EXPECTED);
    }

    #[test]
    #[should_panic(expected = "glitch: FlowSig")]
    fn reordered_steps() {
        panic_on_glitch();
        let mut sig = FlowSig::new();
        sig.start(ENUM_8);
        sig.update(ENUM_10);
        sig.update(ENUM_9);
        sig.update(ENUM_11);
        sig.verify(EXPECTED);
    }
}
