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
/// `==` on `GsBool` is a plain, non-redundant comparison, convenient for
/// tests and logging; gate security decisions with
/// [`assert_true`](Self::assert_true), [`assert_false`](Self::assert_false)
/// or [`gs_if!`](crate::gs_if) instead.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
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

    /// Hardened gate: returns only if `self` is `TRUE` (dual-checked),
    /// else calls the handler with [`Reason::Branch`].
    pub fn assert_true(self) {
        assert_bool(self, Reason::Branch);
    }

    /// Hardened gate: returns only if `self` is `FALSE` (dual-checked),
    /// else calls the handler with [`Reason::Branch`].
    pub fn assert_false(self) {
        let c = Volatile::new(self.0);
        if c.get() != FALSE {
            glitch_trigger(Reason::Branch);
        }
        barrier();
        let nc = Volatile::new(!c.get());
        barrier();
        if nc.get() != !FALSE {
            glitch_trigger(Reason::Branch);
        }
        barrier();
    }

    /// Decode to a plain `bool`, after validation and with a
    /// complement-domain cross-check of the decision.
    ///
    /// The returned `bool` is an ordinary one-bit-away-from-wrong value
    /// again: prefer [`assert_true`](Self::assert_true) or
    /// [`gs_if!`](crate::gs_if) to act on a `GsBool`.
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
    if (res ^ r2.get()) != u32::MAX {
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
}
