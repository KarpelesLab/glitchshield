//! Hardened booleans.

use core::fmt;
use core::ops;

use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier, opaque};

const TRUE: u32 = 0xF692_3C8A;
const FALSE: u32 = 0x72A7_D88C;
const UNKNOWN: u32 = 0x7558_5125;
/// Difference of the two encodings: `x ^ DELTA` swaps `TRUE` and `FALSE`.
const DELTA: u32 = TRUE ^ FALSE;

/// All-ones if `x` is zero, zero otherwise: the top bit of
/// `(x - 1) & !x`, spread over the word.
///
/// The crate never turns a decision into a hardened constant with a
/// branch: `if d { TRUE } else { FALSE }` compiles to "branch, load
/// FALSE, jump, load TRUE", where skipping the jump or inverting the
/// branch yields a clean `TRUE`. The encodings are selected
/// arithmetically from full-width masks instead (see [`dual_select`]).
///
/// The masks themselves are pure arithmetic as well, on every target.
/// The two value barriers are what keeps them so: without the first the
/// optimizer reads the expression as the comparison `x == 0`, without the
/// second it reads `mask & constant` as a selection between two
/// constants, and a target without a flag-to-register instruction
/// (Thumb-1) then gets "compare, branch, move one of two registers", with
/// "zero" and "all ones" materialized once for both domains of a
/// decision (one flipped register number made both domains agree).
// LEVEL: standard
#[inline(always)]
pub(crate) fn mask_zero(x: u32) -> u32 {
    opaque(((opaque(x.wrapping_sub(1) & !x) as i32) >> 31) as u32)
}

/// All-ones if `x` is not zero, zero otherwise: the top bit of `x | -x`,
/// spread over the word. Deliberately another formula than
/// [`mask_zero`]: where both are used on the same question, they are two
/// estimates that one fault does not move together.
// LEVEL: standard
#[inline(always)]
pub(crate) fn mask_nonzero(x: u32) -> u32 {
    opaque(((opaque(x | x.wrapping_neg()) as i32) >> 31) as u32)
}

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
/// * branch with `gs_if!((flag) { .. } else { .. })`: the macro
///   evaluates the condition twice and re-verifies the branch taken;
/// * release what the protected action needs with
///   [`unseal`](Self::unseal), inside the function that acts: unlike a
///   check, this still holds when a corrupted jump lands behind the
///   checks.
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
    ///
    /// The encoding is selected arithmetically from a mask, not with a
    /// branch: there is no "load `TRUE`" block that a skipped jump could
    /// fall into.
    ///
    /// # `const`, and what it costs at run time
    ///
    /// This function is `const`, for hardened constants and `static`
    /// initializers, so it cannot use volatile storage. When it runs at
    /// run time, the only thing that keeps the optimizer from recognising
    /// the arithmetic and turning it back into "branch and load one of
    /// two constants" is [`core::hint::black_box`], which is best-effort
    /// by its own documentation. On the targets this crate is checked on
    /// (RV32, Thumb-1, Thumb-2 at opt-levels 1 to 3, `s` and `z`,
    /// see `asm-check/`) it compiles to a spill, a reload and an
    /// `and`/`xor`, without a branch.
    ///
    /// **For a `bool` computed at run time use `GsBool::from(b)`**
    /// (or `b.into()`): same result, with the mask kept in a volatile
    /// slot, which the optimizer must honour. `gs_if!` does so for a
    /// `bool` condition.
    ///
    /// ```
    /// use glitchshield::GsBool;
    ///
    /// const DEBUG_PORT_OPEN: GsBool = GsBool::from_bool(false); // compile time
    /// let lid_closed = GsBool::from(1 + 1 == 2); // run time
    /// (lid_closed & !DEBUG_PORT_OPEN).assert_true();
    /// ```
    #[inline(always)]
    pub const fn from_bool(b: bool) -> Self {
        let mask = core::hint::black_box(0u32.wrapping_sub(b as u32));
        Self(FALSE ^ (mask & DELTA))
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
    ///
    /// The two passes are structurally different, so that one fault
    /// repeated at the same point of each does not pass both:
    ///
    /// 1. value domain: the word is compared with the two encodings;
    /// 2. complement domain: the complemented word is *re-encoded*
    ///    without a branch (the complement of `TRUE` if it reads as true,
    ///    of `FALSE` in every other case) into a volatile slot, and must
    ///    be equal to that: an equality of two loaded words, with no
    ///    encoding in the comparison itself.
    pub fn verify(self) {
        let c = Volatile::new(self.0);
        if c.get() != TRUE && c.get() != FALSE {
            glitch_trigger(Reason::Bool);
        }
        barrier();
        // The complement lives in its own volatile slot so the second
        // pass keeps its own (inverted) immediates.
        let nc = Volatile::new(!c.get());
        barrier();
        // re-encoded from an arithmetic mask (see `mask_zero`): no branch
        let canon = Volatile::new(!FALSE ^ (mask_zero(nc.get() ^ !TRUE) & DELTA));
        barrier();
        if nc.get() != canon.get() {
            glitch_trigger(Reason::Bool);
        }
        barrier();
    }

    /// Hardened logical NOT.
    #[allow(clippy::should_implement_trait)] // `ops::Not` is implemented too
    pub fn not(self) -> Self {
        let c = Volatile::new(self.0);
        self.verify();
        // No decision at all: XOR with the difference of the two
        // encodings swaps them (and keeps an invalid word invalid).
        let r = Volatile::new(c.get() ^ DELTA);
        barrier();
        let nc = Volatile::new(!c.get());
        barrier();
        // complement domain: the same swap on the complemented operand
        let nr = Volatile::new(nc.get() ^ DELTA);
        finish(&r, &nr)
    }

    /// Hardened logical AND.
    pub fn and(self, other: Self) -> Self {
        let ca = Volatile::new(self.0);
        let cb = Volatile::new(other.0);
        self.verify();
        other.verify();
        // Bitwise on the encodings, no decision: where the encodings
        // agree the bit is kept, where only TRUE has the bit it takes
        // `a & b`, where only FALSE has it it takes `a | b`.
        let (a, b) = (ca.get(), cb.get());
        let r = Volatile::new((a & b) | (FALSE & (a | b)));
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        // complement domain: De Morgan form on the complemented operands
        let (a, b) = (na.get(), nb.get());
        let nr = Volatile::new((a | b) & (!FALSE | (a & b)));
        finish(&r, &nr)
    }

    /// Hardened logical OR.
    pub fn or(self, other: Self) -> Self {
        let ca = Volatile::new(self.0);
        let cb = Volatile::new(other.0);
        self.verify();
        other.verify();
        // Same construction as `and`, with the roles of the encodings
        // swapped.
        let (a, b) = (ca.get(), cb.get());
        let r = Volatile::new((a & b) | (TRUE & (a | b)));
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        let (a, b) = (na.get(), nb.get());
        let nr = Volatile::new((a | b) & (!TRUE | (a & b)));
        finish(&r, &nr)
    }

    /// Hardened logical XOR: `TRUE` when the operands differ.
    pub fn xor(self, other: Self) -> Self {
        let ca = Volatile::new(self.0);
        let cb = Volatile::new(other.0);
        self.verify();
        other.verify();
        // `a ^ b` is 0 for equal operands and DELTA for different ones:
        // adding it to FALSE gives the result without a decision.
        let r = Volatile::new(FALSE ^ (ca.get() ^ cb.get()));
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        // complement domain: `!a ^ !b` is the same difference, applied
        // to the complemented encoding
        let nr = Volatile::new(!FALSE ^ (na.get() ^ nb.get()));
        finish(&r, &nr)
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
        let r = Volatile::new(TRUE ^ (ca.get() ^ cb.get()));
        barrier();
        let na = Volatile::new(!ca.get());
        let nb = Volatile::new(!cb.get());
        barrier();
        let nr = Volatile::new(!TRUE ^ (na.get() ^ nb.get()));
        finish(&r, &nr)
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

    /// Seal a word under a `TRUE` decision: the result only turns back
    /// into `word` through [`unseal`](Self::unseal) on a `GsBool` that
    /// really holds `TRUE`. `const`: meant to be evaluated at compile
    /// time, so that `word` itself is nowhere in the image.
    #[must_use]
    pub const fn seal(word: u32) -> u32 {
        word ^ TRUE
    }

    /// Hardened gate that also releases a sealed word: returns only if
    /// `self` is `TRUE` (dual-checked, [`Reason::Branch`] otherwise), and
    /// the returned value is computed **from the stored decision**, not
    /// from a constant.
    ///
    /// # Why
    ///
    /// Every check placed *before* a sensitive action shares one blind
    /// spot: a fault that corrupts a jump target (one flipped bit in the
    /// offset of a call, a skipped `auipc`) can land *behind* the checks,
    /// directly on the action. If the action is "write this constant to
    /// that register", "jump to this address" or "use this key", it then
    /// simply runs.
    ///
    /// The countermeasure is to make the action unable to work without
    /// the decision. Keep the critical word (command value, address,
    /// key-slot index, mask of a key) sealed, and unseal it with the
    /// decision at the point of use, inside the function that performs
    /// the action:
    ///
    /// ```
    /// use glitchshield::{GsBool, ct};
    ///
    /// const UNLOCK_COMMAND: u32 = 0x3CA5_96C3;
    /// const SEALED_UNLOCK: u32 = GsBool::seal(UNLOCK_COMMAND);
    ///
    /// fn write_lock_register(_word: u32) { /* ... */ }
    ///
    /// fn do_unlock(ok: GsBool) {
    ///     // wherever execution comes from, the command is only right
    ///     // if `ok` holds TRUE here
    ///     write_lock_register(ok.unseal(SEALED_UNLOCK));
    /// }
    ///
    /// static REFERENCE: [u8; 4] = *b"1234";
    /// let entered = *b"1234";
    /// let ok = ct::eq_distinct(&entered, &REFERENCE);
    /// do_unlock(ok);
    /// assert_eq!(ok.unseal(SEALED_UNLOCK), UNLOCK_COMMAND);
    /// ```
    ///
    /// Reaching the action with a `FALSE` or undecided flag (or with
    /// whatever a wild jump left in the registers) produces a wrong word,
    /// several bits away from the right one, instead of the action.
    /// Pass the `GsBool` itself down to the function that acts; do not
    /// unseal early and carry the clear word around.
    /// [`FlowSig::unseal`](crate::FlowSig::unseal) does the same with the
    /// flow signature, and the two can be chained.
    #[must_use = "the unsealed word is the point of the call"]
    pub fn unseal(self, sealed: u32) -> u32 {
        let c = Volatile::new(self.0);
        assert_bool(self, Reason::Branch);
        barrier();
        // from the slot, not from the constant the check compared with
        let word = sealed ^ c.get();
        barrier();
        word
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
    assert_encoding(b, TRUE, reason);
}

/// Dual-checked "`b` must be `FALSE`" with a caller-chosen reason code.
pub(crate) fn assert_not_bool(b: GsBool, reason: Reason) {
    assert_encoding(b, FALSE, reason);
}

/// Dual-checked "`b` must hold `expected`", in two structurally
/// different passes (as `SecU32::verify` does):
///
/// 1. value domain: the word is compared with the encoding (a loaded
///    word against a constant);
/// 2. complement domain: a fresh read is XORed with the *complement* of
///    the encoding into a volatile slot, which must then read all-ones
///    (the constant is consumed by the XOR, the test is on its result).
///
/// The slot is what keeps the second pass in that form: without it the
/// compiler rewrites `(x ^ !E) == !0` into `x == E`, the first pass again.
#[inline(always)]
fn assert_encoding(b: GsBool, expected: u32, reason: Reason) {
    let c = Volatile::new(b.0);
    if c.get() != expected {
        glitch_trigger(reason);
    }
    barrier();
    let x = Volatile::new(c.get() ^ !expected);
    barrier();
    if x.get() != u32::MAX {
        glitch_trigger(reason);
    }
    barrier();
}

/// Run-time encoding of a plain `bool`: [`GsBool::from_bool`] with the
/// mask in a volatile slot instead of behind a `black_box`.
#[inline(always)]
pub(crate) fn encode_bool(b: bool) -> u32 {
    let sel = Volatile::new(0u32.wrapping_sub(b as u32) ^ SEL_T);
    barrier();
    FALSE ^ ((sel.get() ^ SEL_T) & DELTA)
}

/// Complement of the run-time encoding of a plain `bool`, in a different
/// form from [`encode_bool`]: the mask is all-ones for `false` and
/// selects from `!TRUE`.
#[inline(always)]
pub(crate) fn encode_bool_complement(b: bool) -> u32 {
    let sel = Volatile::new((b as u32).wrapping_sub(1) ^ SEL_F);
    barrier();
    !TRUE ^ ((sel.get() ^ SEL_F) & DELTA)
}

/// Masks of the selectors of a plain `bool` ([`encode_bool`]): the
/// selector is stored XORed with its mask, so that neither `0` nor `!0`
/// (what a load from the wrong place most likely returns) selects a valid
/// encoding. Each mask has some of the bits of `DELTA` set and some clear.
const SEL_T: u32 = 0x5AC3_3CA5;
const SEL_F: u32 = 0xA53C_C35A;
const _: () = assert!(SEL_T & DELTA != 0 && !SEL_T & DELTA != 0);
const _: () = assert!(SEL_F & DELTA != 0 && !SEL_F & DELTA != 0);

// ------------------------------------------------------------ selectors
//
// A decision is materialized from a SELECTOR: one word made of two
// half-width fields, one for "yes" and one for "no", exactly one of which
// is set. The two domains use opposite layouts:
//
//                    yes          no
//   value domain     0x0000FFFF   0xFFFF0000
//   complement       0xFFFF0000   0x0000FFFF
//
// `0` and `!0` are not selectors, and neither is a word with a partial
// field: all of them select a word that is no encoding, which `finish`
// refuses. The two fields are filled from two ESTIMATES of the same
// question (two masks, computed separately, by different formulas where
// the question allows it, each from its own read of the operands): a
// fault that moves one estimate leaves an invalid selector, not the
// opposite decision.

/// The half-width fields of a selector.
const SEL_HI: u32 = 0xFFFF_0000;
const SEL_LO: u32 = 0x0000_FFFF;
// Each field must move the encoding: `DELTA` has bits in both.
const _: () = assert!(DELTA & SEL_HI != 0 && DELTA & SEL_LO != 0);
/// What a value-domain selector is applied to: `MIX_V ^ (sel & DELTA)` is
/// `TRUE` for "yes" and `FALSE` for "no". Neither encoding itself.
const MIX_V: u32 = FALSE ^ (DELTA & SEL_HI);
/// Same for the complement domain: `!TRUE` for "yes", `!FALSE` for "no".
const MIX_C: u32 = !TRUE ^ (DELTA & SEL_HI);
const _: () = assert!(MIX_V ^ (SEL_LO & DELTA) == TRUE && MIX_V ^ (SEL_HI & DELTA) == FALSE);
const _: () = assert!(MIX_C ^ (SEL_HI & DELTA) == !TRUE && MIX_C ^ (SEL_LO & DELTA) == !FALSE);

/// Value-domain selector from two estimates: `yes` is all-ones when the
/// answer is "true", `no` is all-ones when it is "false".
#[inline(always)]
pub(crate) fn sel_value(yes: u32, no: u32) -> u32 {
    (no << 16) | (yes >> 16)
}

/// Complement-domain selector from two estimates (the other layout).
#[inline(always)]
pub(crate) fn sel_complement(yes: u32, no: u32) -> u32 {
    (yes << 16) | (no >> 16)
}

/// Materialize a decision from two independently computed selectors (see
/// above): `value` returns the selector of the value domain, `complement`
/// the one of the complement domain.
///
/// * The value-domain result is `MIX_V ^ (selector & DELTA)`, the
///   complement-domain result `MIX_C ^ (selector & DELTA)`: no branch,
///   and neither `TRUE` nor `FALSE` is ever loaded as a constant.
/// * The value-domain word is computed and stored before `complement` is
///   even called, so the two computations are not interleaved: one
///   corrupted instruction cannot touch both.
/// * The cross-checks run on the two **materialized** words, after they
///   exist: they must be exact complements (checked in two different
///   forms) and the complement-domain word must be a valid encoding.
/// * The returned word is recombined from both (`r & !nr`), so if the
///   checks themselves are skipped, two results that disagree give an
///   invalid `GsBool`, not the result of one of them.
#[inline(always)]
pub(crate) fn dual_select(
    value: impl FnOnce() -> u32,
    complement: impl FnOnce() -> u32,
    reason: Reason,
) -> GsBool {
    let r = Volatile::new(MIX_V ^ (value() & DELTA));
    barrier();
    let nr = Volatile::new(MIX_C ^ (complement() & DELTA));
    finish_with(&r, &nr, reason)
}

/// Hardened "is it zero?", asked in both domains: `x` yields the word of
/// the value domain, `nx` the one of the complement domain, and both are
/// zero when the answer is "true" (a difference, an accumulator XORed
/// with its expected value).
///
/// Each closure is called **twice**, and each call must read its
/// operands again: the first call feeds one estimate, the second one the
/// other.
#[inline(always)]
pub(crate) fn dual_zero(x: impl Fn() -> u32, nx: impl Fn() -> u32, reason: Reason) -> GsBool {
    dual_select(
        || {
            let no = mask_nonzero(x());
            // LEVEL: max. The second estimate, from a second read and by
            // the other formula: one skipped instruction in a mask
            // computation gives an invalid selector instead of the
            // opposite mask, so that one skip in each domain (model e) no
            // longer agrees on TRUE. Without it: `sel_value(!no, no)`.
            // About 5 instructions per domain.
            let yes = mask_zero(x());
            sel_value(yes, no)
        },
        || {
            let yes = mask_zero(nx());
            // LEVEL: max, as above.
            let no = mask_nonzero(nx());
            sel_complement(yes, no)
        },
        reason,
    )
}

/// Hardened "is it non-zero?": [`dual_zero`] with the roles of the two
/// estimates exchanged.
#[inline(always)]
pub(crate) fn dual_nonzero(x: impl Fn() -> u32, nx: impl Fn() -> u32, reason: Reason) -> GsBool {
    dual_select(
        || {
            let yes = mask_nonzero(x());
            // LEVEL: max, see `dual_zero`.
            let no = mask_zero(x());
            sel_value(yes, no)
        },
        || {
            let no = mask_zero(nx());
            // LEVEL: max, see `dual_zero`.
            let yes = mask_nonzero(nx());
            sel_complement(yes, no)
        },
        reason,
    )
}

/// Hardened decision from a predicate that is already a mask (all-ones
/// for "true", zero for "false"; an ordering computed as a borrow, for
/// instance): `value` in the value domain, `complement` the equivalent
/// predicate on the complemented operands.
///
/// Each closure is called **twice** and must read its operands again: the
/// "no" estimate is the complement of the second evaluation.
#[inline(always)]
pub(crate) fn dual_mask(
    value: impl Fn() -> u32,
    complement: impl Fn() -> u32,
    reason: Reason,
) -> GsBool {
    dual_select(
        || {
            let yes = value();
            // LEVEL: max. Second evaluation, see `dual_zero`. Without
            // it: `sel_value(yes, !yes)`.
            let no = !value();
            sel_value(yes, no)
        },
        || {
            let no = !complement();
            // LEVEL: max, as above.
            let yes = complement();
            sel_complement(yes, no)
        },
        reason,
    )
}

/// [`finish_with`] for the logical operators ([`Reason::Bool`]).
#[inline(always)]
fn finish(r: &Volatile<u32>, nr: &Volatile<u32>) -> GsBool {
    finish_with(r, nr, Reason::Bool)
}

/// Last step of every producer of a `GsBool`: `r` holds the result
/// computed in the value domain, `nr` its complement computed in the
/// complement domain. Both are checked *as stored*.
#[inline(always)]
fn finish_with(r: &Volatile<u32>, nr: &Volatile<u32>, reason: Reason) -> GsBool {
    barrier();
    if r.get() != !nr.get() {
        glitch_trigger(reason);
    }
    barrier();
    // validity, in the complement domain (keeps `TRUE` out of the
    // registers while the result is `FALSE`)
    if nr.get() != !TRUE && nr.get() != !FALSE {
        glitch_trigger(reason);
    }
    barrier();
    let res = r.get();
    // Same property as the first check in a different form
    // (`x + !x == !0`), so the two do not compile to the same
    // instruction sequence.
    if res.wrapping_add(nr.get()).wrapping_add(1) != 0 {
        glitch_trigger(reason);
    }
    GsBool(res & !nr.get())
}

impl Default for GsBool {
    /// [`GsBool::UNKNOWN`]: a default-initialized flag is not a decision.
    fn default() -> Self {
        Self::UNKNOWN
    }
}

impl From<bool> for GsBool {
    /// Run-time counterpart of [`GsBool::from_bool`]: the same branch-free
    /// encoding, with the selection mask read back from a volatile slot
    /// (not `const`, and not dependent on `black_box`).
    fn from(b: bool) -> Self {
        Self(encode_bool(b))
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
        assert_eq!(GsBool::from(false), F);
        assert_eq!(encode_bool_complement(true), !TRUE);
        assert_eq!(encode_bool_complement(false), !FALSE);
        assert_eq!(GsBool::default(), GsBool::UNKNOWN);
    }

    #[test]
    fn sealed_word() {
        panic_on_glitch();
        const WORD: u32 = 0x3CA5_96C3;
        const SEALED: u32 = GsBool::seal(WORD);
        assert_ne!(SEALED, WORD);
        assert_eq!(T.unseal(SEALED), WORD);
        // what a jump over the gate would compute from a FALSE flag
        assert!((SEALED ^ F.to_raw() ^ WORD).count_ones() >= 8);
    }

    #[test]
    #[should_panic(expected = "glitch: Branch")]
    fn unseal_on_false() {
        panic_on_glitch();
        let _ = F.unseal(GsBool::seal(1));
    }

    #[test]
    fn branchless_encoding() {
        panic_on_glitch();
        assert_eq!(GsBool::from_bool(true), T);
        assert_eq!(GsBool::from_bool(false), F);
        const C: GsBool = GsBool::from_bool(true);
        assert_eq!(C, T);
        assert_eq!(mask_zero(0), u32::MAX);
        assert_eq!(mask_nonzero(0), 0);
        for x in [1, 2, 0x80, 0x8000_0000, u32::MAX] {
            assert_eq!(mask_zero(x), 0);
            assert_eq!(mask_nonzero(x), u32::MAX);
        }
        for x in [0u32, 1, 0x80, 0x100, 0x8000_0000, u32::MAX] {
            let expected = GsBool::from_bool(x == 0);
            assert_eq!(dual_zero(|| x, || x, Reason::Bool), expected);
            assert_eq!(dual_nonzero(|| x, || x, Reason::Bool), expected.not());
            let m = mask_zero(x);
            assert_eq!(dual_mask(|| m, || m, Reason::Bool), expected);
        }
    }

    #[test]
    fn selectors() {
        panic_on_glitch();
        let (yes, no) = (u32::MAX, 0);
        assert_eq!(sel_value(yes, no), SEL_LO);
        assert_eq!(sel_value(no, yes), SEL_HI);
        assert_eq!(sel_complement(yes, no), SEL_HI);
        assert_eq!(sel_complement(no, yes), SEL_LO);
        assert_eq!(dual_select(|| SEL_LO, || SEL_HI, Reason::Bool), T);
        assert_eq!(dual_select(|| SEL_HI, || SEL_LO, Reason::Bool), F);
        // What one wrong estimate, a word from the wrong place or a
        // partial field selects is no encoding, in either domain.
        for bad in [0, u32::MAX, 0x0000_00FF, 0xFFFF_FF00, 0x00FF_FF00, 1] {
            for mix in [MIX_V, MIX_C] {
                let word = mix ^ (bad & DELTA);
                assert!(![TRUE, FALSE, !TRUE, !FALSE].contains(&word), "{bad:#010x}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "glitch: SecVal")]
    fn domains_disagree() {
        panic_on_glitch();
        let _ = dual_select(|| SEL_LO, || SEL_LO, Reason::SecVal);
    }

    /// One estimate of the value domain moved (what one skipped
    /// instruction in a mask computation does): "yes" and "no" at once.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn selector_with_both_fields() {
        panic_on_glitch();
        let _ = dual_select(|| u32::MAX, || SEL_LO, Reason::Ct);
    }

    /// Both domains with an invalid selector: still no decision.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn selector_corrupted() {
        panic_on_glitch();
        let _ = dual_select(|| 0, || u32::MAX, Reason::Ct);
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

    /// The second pass of `verify` alone (the first one skipped) must
    /// still reject everything but the two encodings.
    #[test]
    fn verify_second_pass_alone() {
        fn second_pass(raw: u32) -> bool {
            let nc = !raw;
            nc == !FALSE ^ (mask_zero(nc ^ !TRUE) & DELTA)
        }
        assert!(second_pass(TRUE));
        assert!(second_pass(FALSE));
        for raw in [0, 1, u32::MAX, UNKNOWN, DELTA, !TRUE, !FALSE] {
            assert!(!second_pass(raw), "{raw:#010x}");
        }
        for bit in 0..32 {
            assert!(!second_pass(TRUE ^ (1 << bit)));
            assert!(!second_pass(FALSE ^ (1 << bit)));
        }
    }

    /// Same for the gates: `(x ^ !E) == !0` only for `x == E`.
    #[test]
    fn assert_second_pass_alone() {
        for expected in [TRUE, FALSE] {
            assert_eq!(expected ^ !expected, u32::MAX);
            for other in [TRUE ^ FALSE ^ expected, 0, u32::MAX, UNKNOWN, !expected] {
                assert_ne!(other ^ !expected, u32::MAX);
            }
        }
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
