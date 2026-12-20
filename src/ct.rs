//! Constant-time primitives.
//!
//! They run in data-independent time (no early exit, no secret-dependent
//! branch) and compute their result in two complementary domains that are
//! cross-checked ([`Reason::Ct`] on divergence). The loops over byte
//! strings count their rounds in the word that accumulates their result,
//! so a loop cut short by a fault (which would turn a prefix match into a
//! match) gives a word that is not "equal".
//!
//! The comparisons never branch on their outcome to produce the
//! [`GsBool`]: each domain selects its encoding arithmetically and the
//! cross-check is made on the two finished words.
//!
//! The selection functions take their condition as a [`GsBool`]; an
//! invalid one triggers [`Reason::Bool`].
//!
//! # Comparing with a stored reference
//!
//! A comparison can only protect the operands it is given. What the
//! caller does to produce them (build a pointer, materialize a length,
//! pass an argument) happens before the first instruction of the library,
//! and one fault there hands it a wrong operand that it compares
//! honestly: two empty slices are equal, and so is a buffer with itself.
//!
//! For a secret of fixed length (PIN, token, MAC, hash), store the
//! reference as a [`SecBytes`](crate::SecBytes) and compare with
//! [`SecBytes::eq`](crate::SecBytes::eq) or
//! [`SecBytes::eq_bytes`](crate::SecBytes::eq_bytes): the length is then
//! a constant of the code, not an argument, and the reference carries a
//! check copy that erased or foreign memory does not have. [`eq`](fn@eq)
//! is the primitive for two buffers of which neither is a reference.

use crate::gsbool::{GsBool, dual_zero, mask_nonzero, mask_zero};
use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier, read_u8};

/// Start value of the accumulator of the first pass of a comparison.
/// Neither `0` nor `!0`; the low byte is clear for the differences.
const ACC: u32 = 0xC3A5_6900;
/// One round, above the difference byte.
const ROUND: u32 = 0x100;

/// The two passes of a byte-string comparison.
///
/// * Pass 1, value domain, forward: `first(i)` is the difference of
///   round `i` (zero for equal bytes). It is ORed into the low byte of a
///   tagged word whose upper bits count the rounds, in the same store.
/// * Pass 2, complement domain, backward, everything read and computed
///   again by `second(j)`: the complemented differences are ANDed, and
///   the upper bits count down from `!ACC`.
///
/// "Equal" is `ACC + expected * ROUND` for the first accumulator and its
/// complement for the second, never zero: a round whose store was
/// skipped, a loop cut short and an accumulator read from the wrong
/// place are all "different". `mismatch` (zero, or `0xFF` for operands
/// that cannot be equal) starts both accumulators.
///
/// `rounds` is the bound of the loops, `expected` the number of rounds
/// that an equal result needs: a constant of the code for
/// [`SecBytes`](crate::SecBytes), the other length for [`eq`](fn@eq).
#[inline(always)]
pub(crate) fn compare(
    rounds: usize,
    expected: usize,
    mismatch: u8,
    first: impl Fn(usize) -> u8,
    second: impl Fn(usize) -> u8,
) -> GsBool {
    let mut diff = Volatile::new(ACC | mismatch as u32);
    let mut i = 0usize;
    while i < rounds {
        diff.set((diff.get() | first(i) as u32).wrapping_add(ROUND));
        i = i.wrapping_add(1);
    }
    barrier();
    let mut ndiff = Volatile::new(!ACC ^ mismatch as u32);
    let mut j = rounds;
    while j > 0 {
        j = j.wrapping_sub(1);
        // (upper bits all ones: the round count is not touched)
        ndiff.set((ndiff.get() & !(second(j) as u32)).wrapping_sub(ROUND));
    }
    barrier();
    let equal = ACC.wrapping_add((expected as u32).wrapping_mul(ROUND));
    dual_zero(|| diff.get() ^ equal, || ndiff.get() ^ !equal, Reason::Ct)
}

/// Hardened, constant-time equality of two byte strings.
///
/// The lengths are public: strings of different lengths are different
/// (in time that depends on the lengths only). The contents are compared
/// in two passes over all bytes, see the [module documentation](self).
///
/// What it cannot see is whether it was given the right operands: a
/// corrupted length argument compares a prefix (two empty strings are
/// equal), a corrupted pointer compares other memory. For a reference of
/// fixed length use [`SecBytes`](crate::SecBytes), which closes both.
///
/// ```
/// use glitchshield::ct;
///
/// ct::eq(b"abc", b"abc").assert_true();
/// ct::eq(b"abc", b"abd").assert_false();
/// ct::eq(b"abc", b"abcd").assert_false();
/// ```
pub fn eq(a: &[u8], b: &[u8]) -> GsBool {
    let mismatch = mask_nonzero((a.len() ^ b.len()) as u32) as u8;
    compare(
        a.len(),
        b.len(),
        mismatch,
        |i| difference(a, b, i),
        |i| difference(a, b, i),
    )
}

/// `a[i] ^ b[i]`; a byte without a counterpart is a difference. Inlined
/// in both passes: at `-Oz` they would otherwise share one out-of-line
/// body.
#[inline(always)]
fn difference(a: &[u8], b: &[u8], i: usize) -> u8 {
    match (a.get(i), b.get(i)) {
        (Some(x), Some(y)) => read_u8(x) ^ read_u8(y),
        _ => 0xFF,
    }
}

/// Hardened equality of two 32-bit words: `a ^ b` in the value domain,
/// `!a ^ !b` on complemented copies in the complement domain, each
/// materialized without a branch, then cross-checked.
///
/// To compare with a value that the device stores, prefer
/// [`SecU32::eq_plain`](crate::SecU32::eq_plain) on a protected copy.
///
/// ```
/// use glitchshield::ct;
///
/// ct::eq_u32(7, 7).assert_true();
/// ct::eq_u32(7, 8).assert_false();
/// ```
pub fn eq_u32(a: u32, b: u32) -> GsBool {
    let (va, vb) = (Volatile::new(a), Volatile::new(b));
    barrier();
    let (na, nb) = (Volatile::new(!a), Volatile::new(!b));
    barrier();
    dual_zero(|| va.get() ^ vb.get(), || na.get() ^ nb.get(), Reason::Ct)
}

/// Hardened equality of two 64-bit words, as [`eq_u32`].
///
/// ```
/// use glitchshield::ct;
///
/// ct::eq_u64(1 << 40, 1 << 40).assert_true();
/// ct::eq_u64(1 << 40, 0).assert_false();
/// ```
pub fn eq_u64(a: u64, b: u64) -> GsBool {
    let (va, vb) = (Volatile::new(a), Volatile::new(b));
    barrier();
    let (na, nb) = (Volatile::new(!a), Volatile::new(!b));
    barrier();
    let fold = |d: u64| (d as u32) | ((d >> 32) as u32);
    dual_zero(
        || fold(va.get() ^ vb.get()),
        || fold(na.get() ^ nb.get()),
        Reason::Ct,
    )
}

// ------------------------------------------------------------ selection
//
// A selection is `(t & mt) | (f & mf)` with two masks of which exactly
// one is all-ones. The masks are derived twice, from two separately
// stored copies of the condition and by different formulas: the
// value-domain pair from `c` (`mt` = "c is TRUE", `mf` = "c is FALSE"),
// the complement-domain pair from `!c` (`mt` = "!c is not !FALSE",
// `mf` = "!c is not !TRUE"). Each mask is thereby bound to its meaning by
// its own encoding constant. The first pair makes the selection; the
// second one selects among the complements (or reads the result back),
// and the two results must agree. Two masks swapped in one domain, or a
// mask that is neither all-ones nor zero, break that agreement.
//
// For anything but an encoding the value-domain pair is (0, 0): one
// check of "exactly one" refuses an invalid condition.

const TRUE: u32 = GsBool::TRUE.to_raw();
const FALSE: u32 = GsBool::FALSE.to_raw();

/// The condition and its complement, each in a slot of its own.
#[inline(always)]
fn store_cond(cond: GsBool) -> (Volatile<u32>, Volatile<u32>) {
    let c = Volatile::new(cond.to_raw());
    barrier();
    let nc = Volatile::new(!cond.to_raw());
    barrier();
    (c, nc)
}

/// Value-domain masks `(mt, mf)`; an invalid condition calls the handler.
#[inline(always)]
fn value_masks(c: &Volatile<u32>) -> (u32, u32) {
    let mt = mask_zero(c.get() ^ TRUE);
    let mf = mask_zero(c.get() ^ FALSE);
    if (mt ^ mf) != u32::MAX {
        glitch_trigger(Reason::Bool);
    }
    barrier();
    (mt, mf)
}

/// Complement-domain masks `(mt, mf)`, by the other formulas.
#[inline(always)]
fn complement_masks(nc: &Volatile<u32>) -> (u32, u32) {
    (
        mask_nonzero(nc.get() ^ !FALSE),
        mask_nonzero(nc.get() ^ !TRUE),
    )
}

/// Constant-time selection: `if_true` when `cond` is TRUE, `if_false`
/// when it is FALSE, without a branch on `cond`. The complement of the
/// result is selected independently among the complements of the
/// operands, and the two must agree ([`Reason::Ct`]).
///
/// ```
/// use glitchshield::{GsBool, ct};
///
/// assert_eq!(ct::select_u32(GsBool::TRUE, 1, 2), 1);
/// assert_eq!(ct::select_u32(GsBool::FALSE, 1, 2), 2);
/// ```
pub fn select_u32(cond: GsBool, if_true: u32, if_false: u32) -> u32 {
    let (c, nc) = store_cond(cond);
    let (mt, mf) = value_masks(&c);
    let r = Volatile::new((if_true & mt) | (if_false & mf));
    barrier();
    let (mt, mf) = complement_masks(&nc);
    let nr = Volatile::new((!if_true & mt) | (!if_false & mf));
    barrier();
    if r.get() != !nr.get() {
        glitch_trigger(Reason::Ct);
    }
    r.get()
}

/// [`select_u32`] on 64-bit words.
///
/// ```
/// use glitchshield::{GsBool, ct};
///
/// assert_eq!(ct::select_u64(GsBool::TRUE, 1 << 40, 2), 1 << 40);
/// assert_eq!(ct::select_u64(GsBool::FALSE, 1 << 40, 2), 2);
/// ```
pub fn select_u64(cond: GsBool, if_true: u64, if_false: u64) -> u64 {
    let wide = |m: u32| (m as u64) | ((m as u64) << 32);
    let (c, nc) = store_cond(cond);
    let (mt, mf) = value_masks(&c);
    let r = Volatile::new((if_true & wide(mt)) | (if_false & wide(mf)));
    barrier();
    let (mt, mf) = complement_masks(&nc);
    let nr = Volatile::new((!if_true & wide(mt)) | (!if_false & wide(mf)));
    barrier();
    if r.get() != !nr.get() {
        glitch_trigger(Reason::Ct);
    }
    r.get()
}

/// Start value of the read-back accumulator of [`select_bytes`] and
/// [`cond_copy`] (low byte clear for the differences).
const BACK: u32 = 0x5A96_3C00;

/// The read-back accumulator must show `len` rounds and no difference.
#[inline(always)]
fn check_read_back(back: &Volatile<u32>, len: usize) {
    barrier();
    if back.get() != BACK.wrapping_add((len as u32).wrapping_mul(ROUND)) {
        glitch_trigger(Reason::Ct);
    }
    barrier();
}

/// Constant-time selection of a byte string: `out` receives `if_true`
/// when `cond` is TRUE and `if_false` when it is FALSE. The three slices
/// must have the same length ([`Reason::Ct`] otherwise).
///
/// A second pass reads `out` back and compares every byte with the
/// source that the complement-domain masks designate, counting its
/// rounds: a skipped store, a loop cut short and masks that do not select
/// the same source in both domains are detected ([`Reason::Ct`]).
///
/// The sources are whatever the caller passes: a pointer corrupted
/// before the call selects from other memory, in both passes.
///
/// ```
/// use glitchshield::{GsBool, ct};
///
/// let mut out = [0u8; 4];
/// ct::select_bytes(GsBool::TRUE, &mut out, b"abcd", b"wxyz");
/// assert_eq!(&out, b"abcd");
/// ```
pub fn select_bytes(cond: GsBool, out: &mut [u8], if_true: &[u8], if_false: &[u8]) {
    let (c, nc) = store_cond(cond);
    let len = out.len();
    if if_true.len() != len || if_false.len() != len {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    // The two sources must not be the same memory: what one corrupted
    // instruction of the caller makes of the pointer to the decoy.
    let (pt, pf) = (if_true.as_ptr() as usize, if_false.as_ptr() as usize);
    if pt.wrapping_sub(pf) < len || pf.wrapping_sub(pt) < len {
        glitch_trigger(Reason::Ct);
    }
    barrier();

    // Pass 1: the selection, with the value-domain masks.
    let (mt, mf) = value_masks(&c);
    for ((o, t), f) in out.iter_mut().zip(if_true).zip(if_false) {
        *o = (read_u8(t) & mt as u8) | (read_u8(f) & mf as u8);
    }
    barrier();

    // Pass 2: read back, with the complement-domain masks.
    let (mt, mf) = complement_masks(&nc);
    let mut back = Volatile::new(BACK);
    for ((o, t), f) in out.iter().zip(if_true).zip(if_false) {
        let o = read_u8(o);
        let d = ((o ^ read_u8(t)) & mt as u8) | ((o ^ read_u8(f)) & mf as u8);
        back.set((back.get() | d as u32).wrapping_add(ROUND));
    }
    check_read_back(&back, len);
}

/// Constant-time conditional copy: `dst` receives `src` when `cond` is
/// TRUE and is left unchanged (but rewritten) when it is FALSE. The
/// slices must have the same length ([`Reason::Ct`] otherwise).
///
/// A second pass reads `dst` back with the complement-domain masks, as
/// in [`select_bytes`].
///
/// ```
/// use glitchshield::{GsBool, ct};
///
/// let mut key = *b"old!";
/// ct::cond_copy(GsBool::FALSE, &mut key, b"new!");
/// assert_eq!(&key, b"old!");
/// ct::cond_copy(GsBool::TRUE, &mut key, b"new!");
/// assert_eq!(&key, b"new!");
/// ```
pub fn cond_copy(cond: GsBool, dst: &mut [u8], src: &[u8]) {
    let (c, nc) = store_cond(cond);
    let len = dst.len();
    if src.len() != len {
        glitch_trigger(Reason::Ct);
    }
    barrier();

    // Pass 1: the copy, with the value-domain masks.
    let (mt, mf) = value_masks(&c);
    for (d, s) in dst.iter_mut().zip(src) {
        let old = read_u8(d);
        *d = (read_u8(s) & mt as u8) | (old & mf as u8);
    }
    barrier();

    // Pass 2: read back. When copying, every byte must equal the source.
    let (cmt, cmf) = complement_masks(&nc);
    let mut back = Volatile::new(BACK);
    for (d, s) in dst.iter().zip(src) {
        let d = (read_u8(d) ^ read_u8(s)) & cmt as u8;
        back.set((back.get() | d as u32).wrapping_add(ROUND));
    }
    check_read_back(&back, len);
    // When not copying there is nothing to read back against: the masks
    // that pass 1 used must be the ones that the complement domain
    // derives (a mask corrupted in its register copies when it must not).
    if mt != cmt || mf != cmf {
        glitch_trigger(Reason::Ct);
    }
    barrier();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::panic_on_glitch;

    #[test]
    fn bytes() {
        panic_on_glitch();
        assert_eq!(eq(b"1234", b"1234"), GsBool::TRUE);
        assert_eq!(eq(b"1234", b"1235"), GsBool::FALSE);
        assert_eq!(eq(b"0234", b"1234"), GsBool::FALSE);
        assert_eq!(eq(b"", b""), GsBool::TRUE);
        assert_eq!(eq(b"123", b"1234"), GsBool::FALSE);
        assert_eq!(eq(b"", b"1"), GsBool::FALSE);
        assert_eq!(eq(b"1234", b"123"), GsBool::FALSE);
        assert_eq!(eq(b"1", b""), GsBool::FALSE);
        // every single differing bit, at every position
        let reference = [0x5Au8; 9];
        for i in 0..reference.len() {
            for bit in 0..8 {
                let mut other = reference;
                assert_eq!(eq(&other, &reference), GsBool::TRUE);
                other[i] ^= 1 << bit;
                assert_eq!(eq(&other, &reference), GsBool::FALSE);
                assert_eq!(eq(&reference, &other), GsBool::FALSE);
            }
        }
        // a long string: the round count does not reach the tag
        let long = [7u8; 300];
        assert_eq!(eq(&long, &long), GsBool::TRUE);
        assert_eq!(eq(&long, &long[..299]), GsBool::FALSE);
    }

    /// A pass that ran fewer rounds than an equal result needs.
    #[test]
    fn rounds_missing() {
        panic_on_glitch();
        let r = compare(3, 4, 0, |_| 0, |_| 0);
        assert_eq!(r, GsBool::FALSE);
        assert_eq!(compare(4, 4, 0, |_| 0, |_| 0), GsBool::TRUE);
        assert_eq!(compare(4, 4, 0xFF, |_| 0, |_| 0), GsBool::FALSE);
    }

    /// The two passes disagree.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn passes_disagree() {
        panic_on_glitch();
        let _ = compare(4, 4, 0, |_| 0, |j| (j == 2) as u8);
    }

    #[test]
    fn words() {
        panic_on_glitch();
        assert_eq!(eq_u32(7, 7), GsBool::TRUE);
        assert_eq!(eq_u32(7, 8), GsBool::FALSE);
        assert_eq!(eq_u32(0, u32::MAX), GsBool::FALSE);
        assert_eq!(select_u32(GsBool::TRUE, 1, 2), 1);
        assert_eq!(select_u32(GsBool::FALSE, 1, 2), 2);
        assert_eq!(select_u32(GsBool::TRUE, 0, 0), 0);
        assert_eq!(select_u32(GsBool::FALSE, u32::MAX, u32::MAX), u32::MAX);
    }

    #[test]
    fn wide_words() {
        panic_on_glitch();
        const HI: u64 = 1 << 40;
        assert_eq!(eq_u64(7, 7), GsBool::TRUE);
        assert_eq!(eq_u64(HI, HI), GsBool::TRUE);
        assert_eq!(eq_u64(u64::MAX, u64::MAX), GsBool::TRUE);
        assert_eq!(eq_u64(HI | 5, 5), GsBool::FALSE);
        assert_eq!(eq_u64(HI | 5, HI | 4), GsBool::FALSE);
        assert_eq!(eq_u64(0, u64::MAX), GsBool::FALSE);
        for (t, f) in [(HI | 1, 2), (0, u64::MAX), (u64::MAX, HI)] {
            assert_eq!(select_u64(GsBool::TRUE, t, f), t);
            assert_eq!(select_u64(GsBool::FALSE, t, f), f);
        }
    }

    #[test]
    fn byte_strings() {
        panic_on_glitch();
        let t = [1u8, 2, 3, 0xFF, 0];
        let f = [9u8, 8, 7, 0, 0xFF];
        let mut out = [0x5Au8; 5];
        select_bytes(GsBool::TRUE, &mut out, &t, &f);
        assert_eq!(out, t);
        select_bytes(GsBool::FALSE, &mut out, &t, &f);
        assert_eq!(out, f);
        select_bytes(GsBool::TRUE, &mut [], &[], &[]);

        cond_copy(GsBool::FALSE, &mut out, &t);
        assert_eq!(out, f);
        cond_copy(GsBool::TRUE, &mut out, &t);
        assert_eq!(out, t);
        cond_copy(GsBool::TRUE, &mut [], &[]);
    }

    #[test]
    fn mask_pairs() {
        for (raw, value, complement) in [
            (TRUE, (u32::MAX, 0), (u32::MAX, 0)),
            (FALSE, (0, u32::MAX), (0, u32::MAX)),
        ] {
            let (c, nc) = store_cond(GsBool::from_raw(raw));
            assert_eq!(
                (mask_zero(c.get() ^ TRUE), mask_zero(c.get() ^ FALSE)),
                value
            );
            assert_eq!(complement_masks(&nc), complement);
        }
        // not an encoding: nothing in the value domain, everything in the
        // complement domain
        let (_, nc) = store_cond(GsBool::from_raw(0x1234));
        assert_eq!(complement_masks(&nc), (u32::MAX, u32::MAX));
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn read_back_mismatch() {
        panic_on_glitch();
        let mut back = Volatile::new(BACK);
        back.set((back.get() | 1).wrapping_add(ROUND));
        check_read_back(&back, 1);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn read_back_cut_short() {
        panic_on_glitch();
        let mut back = Volatile::new(BACK);
        back.set(back.get().wrapping_add(ROUND));
        check_read_back(&back, 2);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn select_bytes_length_mismatch() {
        panic_on_glitch();
        select_bytes(GsBool::TRUE, &mut [0u8; 4], &[0u8; 4], &[0u8; 3]);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn cond_copy_length_mismatch() {
        panic_on_glitch();
        cond_copy(GsBool::TRUE, &mut [0u8; 4], &[0u8; 3]);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn select_bytes_invalid() {
        panic_on_glitch();
        select_bytes(GsBool::from_raw(0), &mut [0u8; 2], &[1, 2], &[3, 4]);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn cond_copy_invalid() {
        panic_on_glitch();
        cond_copy(GsBool::UNKNOWN, &mut [0u8; 2], &[1, 2]);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn select_u64_invalid() {
        panic_on_glitch();
        select_u64(GsBool::from_raw(0), 11, 22);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn select_invalid() {
        panic_on_glitch();
        select_u32(GsBool::from_raw(0x1234_5678), 11, 22);
    }
}
