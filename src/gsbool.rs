//! Hardened booleans.

use core::fmt;
use core::ops;

use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier};

const TRUE: u32 = 0xF692_3C8A;
const FALSE: u32 = 0x72A7_D88C;
const UNKNOWN: u32 = 0x7558_5125;

/// A hardened boolean, stored on 32 bits.
///
/// [`TRUE`](Self::TRUE) and [`FALSE`](Self::FALSE) are two words at a large
/// Hamming distance from each other (and from `0`, `1` and `!0`), so
/// flipping a few bits of a `GsBool` yields an *invalid* value, which is
/// detected, instead of the opposite truth value.
///
/// This is deliberately a newtype over `u32` and not a Rust `enum`: a
/// corrupted value must be representable so that it can be caught.
///
/// The logical operations ([`not`](Self::not), [`and`](Self::and),
/// [`or`](Self::or), also available as `!a`, `a & b`, `a | b`) validate
/// their operands first and call the glitch handler with [`Reason::Bool`]
/// on [`UNKNOWN`](Self::UNKNOWN) or any corrupted value.
///
/// # Acting on a `GsBool`
///
/// Stay in the hardened domain as long as possible, and leave it through
/// one of the dual-checked exits:
///
/// * combine decisions with `&`, `|`, `!`, `^`, [`equals`](Self::equals),
///   or accumulate them in a latch with `&=` / `|=`;
/// * gate with [`assert_true`](Self::assert_true) /
///   [`assert_false`](Self::assert_false) (or the `*_with` variants to
///   choose the reason code), which only return on the expected value;
/// * branch with `gs_if!((flag.is_true()) { .. } else { .. })`: the macro
///   evaluates the condition twice and re-verifies the branch taken.
///
/// **Footguns.** `==` / `!=` on `GsBool` (from `PartialEq`) are plain,
/// single, non-redundant comparisons of the raw words, which do not
/// validate their operands: fine for tests and logging, never for a
/// security decision (use [`equals`](Self::equals) or the gates above).
/// Likewise the `bool` returned by [`is_true`](Self::is_true) /
/// [`is_false`](Self::is_false) is an ordinary one-bit value again: only
/// feed it to [`gs_if!`](crate::gs_if), never to a bare `if`.
///
/// ```
/// use glitchshield::{GsBool, SecU32, gs_if};
///
/// let (len, max) = (SecU32::new(16), SecU32::new(64));
///
/// // latch: every check must pass
/// let mut ok = GsBool::TRUE;
/// ok &= len.le(&max);
/// ok &= len.neq_plain(0);
///
/// let granted = gs_if!((ok.is_true()) { 1 } else { 0 });
/// assert_eq!(granted, 1);
/// ok.assert_true(); // final hardened verdict
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[must_use = "a hardened decision must be checked (assert_true, gs_if!, ...)"]
#[repr(transparent)]
pub struct GsBool(u32);

impl GsBool {
    /// Hardened "true" (`0xF6923C8A`).
    pub const TRUE: Self = Self(TRUE);
    /// Hardened "false" (`0x72A7D88C`).
    pub const FALSE: Self = Self(FALSE);
    /// "Not decided yet" initializer (`0x75585125`). Neither true nor
    /// false: using it in a decision triggers the handler.
    pub const UNKNOWN: Self = Self(UNKNOWN);

    /// Encode a plain `bool`.
    ///
    /// The input is a single bit: this conversion is only as strong as
    /// the computation that produced it. Prefer producers that return a
    /// `GsBool` directly (hardened comparisons, [`ct::eq`](crate::ct::eq),
    /// ...).
    #[inline(always)]
    pub const fn from_bool(b: bool) -> Self {
        if b { Self::TRUE } else { Self::FALSE }
    }

    /// Wrap a raw 32-bit word without validating it (e.g. a value read
    /// back from storage). Validation happens at the first use.
    #[inline(always)]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The raw 32-bit encoding.
    #[inline(always)]
    pub const fn to_raw(self) -> u32 {
        self.0
    }

    /// Dual-checked validation: `self` must be `TRUE` or `FALSE`, else the
    /// handler is called with [`Reason::Bool`].
    pub fn verify(self) {
        let c = Volatile::new(self.0);
        if c.get() != TRUE && c.get() != FALSE {
            glitch_trigger(Reason::Bool);
        }
        barrier();
        // The complement lives in its own volatile slot so the second
        // comparison keeps its own (inverted) immediates.
        let nc = Volatile::new(!c.get());
        barrier();
        if nc.get() != !TRUE && nc.get() != !FALSE {
            glitch_trigger(Reason::Bool);
        }
        barrier();
    }

    /// Hardened logical NOT.
    #[allow(clippy::should_implement_trait)] // `ops::Not` is implemented too
    pub fn not(self) -> Self {
        let c = Volatile::new(self.0);
        self.verify();
        let r = if c.get() == TRUE { FALSE } else { TRUE };
        barrier();
        let nc = Volatile::new(!c.get());
        barrier();
        // complement-domain cross-check of the decision
        if (r == FALSE) != (nc.get() == !TRUE) {
            glitch_trigger(Reason::Bool);
        }
        Self(r)
    }

    /// Hardened logical AND.
    pub fn and(self, other: Self) -> Self {
        let ca = Volatile::new(self.0);
        let cb = Volatile::new(other.0);
        self.verify();
        other.verify();
        let r = if ca.get() == TRUE && cb.get() == TRUE {
            TRUE
        } else {
            FALSE
        };
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        if (r == TRUE) != (na.get() == !TRUE && nb.get() == !TRUE) {
            glitch_trigger(Reason::Bool);
        }
        Self(r)
    }

    /// Hardened logical OR.
    pub fn or(self, other: Self) -> Self {
        let ca = Volatile::new(self.0);
        let cb = Volatile::new(other.0);
        self.verify();
        other.verify();
        let r = if ca.get() == TRUE || cb.get() == TRUE {
            TRUE
        } else {
            FALSE
        };
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        if (r == TRUE) != (na.get() == !TRUE || nb.get() == !TRUE) {
            glitch_trigger(Reason::Bool);
        }
        Self(r)
    }

    /// Hardened logical XOR: `TRUE` when the operands differ.
    pub fn xor(self, other: Self) -> Self {
        let ca = Volatile::new(self.0);
        let cb = Volatile::new(other.0);
        self.verify();
        other.verify();
        let r = if ca.get() != cb.get() { TRUE } else { FALSE };
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        // complement domain: the operands differ iff `!a ^ !b` is the
        // (constant) difference of the two encodings
        if (r == TRUE) != ((na.get() ^ nb.get()) == (TRUE ^ FALSE)) {
            glitch_trigger(Reason::Bool);
        }
        Self(r)
    }

    /// Hardened equality of two hardened booleans: `TRUE` when both are
    /// `TRUE` or both are `FALSE`. Unlike `==`, both operands are
    /// validated ([`Reason::Bool`] on [`UNKNOWN`](Self::UNKNOWN) or a
    /// corrupted value) and the decision is cross-checked in the
    /// complement domain.
    ///
    /// ```
    /// use glitchshield::GsBool;
    ///
    /// GsBool::TRUE.equals(GsBool::TRUE).assert_true();
    /// GsBool::FALSE.equals(GsBool::TRUE).assert_false();
    /// ```
    pub fn equals(self, other: Self) -> Self {
        let ca = Volatile::new(self.0);
        let cb = Volatile::new(other.0);
        self.verify();
        other.verify();
        let r = if ca.get() == cb.get() { TRUE } else { FALSE };
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        if (r == TRUE) != ((na.get() ^ nb.get()) == 0) {
            glitch_trigger(Reason::Bool);
        }
        Self(r)
    }

    /// Hardened gate: returns only if `self` is `TRUE` (dual-checked),
    /// else calls the handler with [`Reason::Branch`].
    pub fn assert_true(self) {
        assert_bool(self, Reason::Branch);
    }

    /// Hardened gate: returns only if `self` is `FALSE` (dual-checked),
    /// else calls the handler with [`Reason::Branch`].
    pub fn assert_false(self) {
        assert_not_bool(self, Reason::Branch);
    }

    /// [`assert_true`](Self::assert_true) with a caller-chosen reason
    /// code, e.g. `Reason::Step` for a custom sequence check.
    ///
    /// ```
    /// use glitchshield::{GsBool, Reason};
    ///
    /// GsBool::TRUE.assert_true_with(Reason::Step);
    /// ```
    pub fn assert_true_with(self, reason: Reason) {
        assert_bool(self, reason);
    }

    /// [`assert_false`](Self::assert_false) with a caller-chosen reason
    /// code.
    ///
    /// ```
    /// use glitchshield::{GsBool, Reason};
    ///
    /// GsBool::FALSE.assert_false_with(Reason::Switch);
    /// ```
    pub fn assert_false_with(self, reason: Reason) {
        assert_not_bool(self, reason);
    }

    /// Decode to a plain `bool` (`true` for `FALSE`), after validation
    /// and with a complement-domain cross-check of the decision. Same
    /// caveat as [`is_true`](Self::is_true): only use the result as a
    /// [`gs_if!`](crate::gs_if) condition.
    ///
    /// ```
    /// use glitchshield::{GsBool, gs_if};
    ///
    /// let denied = GsBool::FALSE;
    /// let n = gs_if!((denied.is_false()) { 1 } else { 2 });
    /// assert_eq!(n, 1);
    /// ```
    #[must_use]
    pub fn is_false(self) -> bool {
        let c = Volatile::new(self.0);
        self.verify();
        let r = c.get() == FALSE;
        barrier();
        let nc = Volatile::new(!c.get());
        barrier();
        if r != (nc.get() == !FALSE) {
            glitch_trigger(Reason::Bool);
        }
        r
    }

    /// Decode to a plain `bool`, after validation and with a
    /// complement-domain cross-check of the decision.
    ///
    /// The returned `bool` is an ordinary one-bit-away-from-wrong value
    /// again: never test it with a bare `if`. Use it as the condition of
    /// [`gs_if!`](crate::gs_if) (which evaluates it twice and re-verifies
    /// the branch), or skip the decoding altogether with
    /// [`assert_true`](Self::assert_true).
    #[must_use]
    pub fn is_true(self) -> bool {
        let c = Volatile::new(self.0);
        self.verify();
        let r = c.get() == TRUE;
        barrier();
        let nc = Volatile::new(!c.get());
        barrier();
        if r != (nc.get() == !TRUE) {
            glitch_trigger(Reason::Bool);
        }
        r
    }
}

/// Dual-checked "`b` must be `TRUE`" with a caller-chosen reason code.
pub(crate) fn assert_bool(b: GsBool, reason: Reason) {
    let c = Volatile::new(b.0);
    if c.get() != TRUE {
        glitch_trigger(reason);
    }
    barrier();
    let nc = Volatile::new(!c.get());
    barrier();
    if nc.get() != !TRUE {
        glitch_trigger(reason);
    }
    barrier();
}

/// Dual-checked "`b` must be `FALSE`" with a caller-chosen reason code.
pub(crate) fn assert_not_bool(b: GsBool, reason: Reason) {
    let c = Volatile::new(b.0);
    if c.get() != FALSE {
        glitch_trigger(reason);
    }
    barrier();
    let nc = Volatile::new(!c.get());
    barrier();
    if nc.get() != !FALSE {
        glitch_trigger(reason);
    }
    barrier();
}

/// Turn a decision computed twice (once in the value domain, once in the
/// complement domain) into a `GsBool`, cross-checking the two results.
///
/// The second decision is kept *inverted* in its own volatile slot, so the
/// two are never compared as the same bit pattern.
#[inline(always)]
pub(crate) fn dual_decision(value_domain: bool, complement_domain: bool, reason: Reason) -> GsBool {
    let r1 = Volatile::new(GsBool::from_bool(value_domain).0);
    let r2 = Volatile::new(!GsBool::from_bool(complement_domain).0);
    if r1.get() != !r2.get() {
        glitch_trigger(reason);
    }
    barrier();
    let res = r1.get();
    // Same property in a different form (`x + !x == !0`), so the two
    // checks do not compile to the same instruction sequence.
    if res.wrapping_add(r2.get()).wrapping_add(1) != 0 {
        glitch_trigger(reason);
    }
    GsBool(res)
}

impl Default for GsBool {
    /// [`GsBool::UNKNOWN`]: a default-initialized flag is not a decision.
    fn default() -> Self {
        Self::UNKNOWN
    }
}

impl From<bool> for GsBool {
    fn from(b: bool) -> Self {
        Self::from_bool(b)
    }
}

impl ops::Not for GsBool {
    type Output = Self;
    fn not(self) -> Self {
        GsBool::not(self)
    }
}

impl ops::BitAnd for GsBool {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        self.and(rhs)
    }
}

impl ops::BitOr for GsBool {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.or(rhs)
    }
}

impl ops::BitXor for GsBool {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self {
        self.xor(rhs)
    }
}

impl ops::BitAndAssign for GsBool {
    /// Latch: `ok &= check()` stays `TRUE` only while every check passes.
    fn bitand_assign(&mut self, rhs: Self) {
        *self = self.and(rhs);
    }
}

impl ops::BitOrAssign for GsBool {
    /// Latch: `seen |= check()` becomes `TRUE` once any check passes.
    fn bitor_assign(&mut self, rhs: Self) {
        *self = self.or(rhs);
    }
}

impl ops::BitXorAssign for GsBool {
    fn bitxor_assign(&mut self, rhs: Self) {
        *self = self.xor(rhs);
    }
}

impl fmt::Debug for GsBool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TRUE => f.write_str("GsBool::TRUE"),
            FALSE => f.write_str("GsBool::FALSE"),
            UNKNOWN => f.write_str("GsBool::UNKNOWN"),
            raw => write!(f, "GsBool(invalid {raw:#010x})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::panic_on_glitch;

    const T: GsBool = GsBool::TRUE;
    const F: GsBool = GsBool::FALSE;

    #[test]
    fn logic() {
        panic_on_glitch();
        T.verify();
        F.verify();
        assert_eq!(T.not(), F);
        assert_eq!(!F, T);
        assert_eq!([T & T, T & F, F & T, F & F], [T, F, F, F]);
        assert_eq!([T | T, T | F, F | T, F | F], [T, T, T, F]);
        T.assert_true();
        F.assert_false();
        assert!(T.is_true());
        assert!(!F.is_true());
        assert!(F.is_false());
        assert!(!T.is_false());
        assert_eq!([T ^ T, T ^ F, F ^ T, F ^ F], [F, T, T, F]);
        assert_eq!(
            [T.equals(T), T.equals(F), F.equals(T), F.equals(F)],
            [T, F, F, T]
        );
        T.assert_true_with(Reason::Step);
        F.assert_false_with(Reason::Step);

        let mut latch = T;
        latch &= T;
        assert_eq!(latch, T);
        latch &= F;
        latch &= T;
        assert_eq!(latch, F);
        latch |= F;
        assert_eq!(latch, F);
        latch |= T;
        latch |= F;
        assert_eq!(latch, T);
        latch ^= T;
        assert_eq!(latch, F);
        assert_eq!(GsBool::from(true), T);
        assert_eq!(GsBool::default(), GsBool::UNKNOWN);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn verify_unknown() {
        panic_on_glitch();
        GsBool::UNKNOWN.verify();
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn verify_one_bit_flip() {
        panic_on_glitch();
        GsBool::from_raw(TRUE ^ 1).verify();
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn verify_plain_one() {
        panic_on_glitch();
        GsBool::from_raw(1).verify();
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn and_unknown() {
        panic_on_glitch();
        let _ = T & GsBool::UNKNOWN;
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn assert_true_on_false() {
        panic_on_glitch();
        F.assert_true();
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn assert_false_on_true() {
        panic_on_glitch();
        T.assert_false();
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn equals_unknown() {
        panic_on_glitch();
        // `==` would say "equal"; the hardened comparison refuses.
        let _ = GsBool::UNKNOWN.equals(GsBool::UNKNOWN);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn xor_corrupted() {
        panic_on_glitch();
        let _ = T ^ GsBool::from_raw(FALSE ^ 0x8000_0000);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn latch_unknown() {
        panic_on_glitch();
        let mut latch = GsBool::default();
        latch &= T;
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn is_false_on_invalid() {
        panic_on_glitch();
        let _ = GsBool::from_raw(0).is_false();
    }

    #[test]
    #[should_panic(expected = "glitch: Step")]
    fn assert_true_with_reason() {
        panic_on_glitch();
        F.assert_true_with(Reason::Step);
    }

    #[test]
    #[should_panic(expected = "glitch: Switch")]
    fn assert_false_with_reason() {
        panic_on_glitch();
        T.assert_false_with(Reason::Switch);
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn assert_false_on_unknown() {
        panic_on_glitch();
        GsBool::UNKNOWN.assert_false();
    }
}
