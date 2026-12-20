//! Constant-time primitives.
//!
//! They run in data-independent time (no early exit, no secret-dependent
//! branch) and compute their result in two complementary domains that are
//! cross-checked ([`Reason::Ct`] on divergence). The loops over byte
//! strings count their rounds, so a loop cut short by a fault (which
//! would turn a prefix match into a match) is detected too.
//!
//! The comparisons never branch on their outcome to produce the
//! [`GsBool`]: each domain selects its encoding arithmetically and the
//! cross-check is made on the two finished words. To compare a candidate
//! with a reference, prefer [`eq_distinct`] to [`eq`].
//!
//! The selection functions take their condition as a [`GsBool`]; an
//! invalid one triggers [`Reason::Bool`].

use crate::gsbool::{GsBool, dual_masks, mask_nonzero, mask_zero};
use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier, read_u8};

/// Compare two byte strings in data-independent time.
///
/// Returns [`GsBool::TRUE`] if they are equal, [`GsBool::FALSE`]
/// otherwise. The *lengths* are not secret: slices of different lengths
/// compare unequal, after their common prefix has still been processed.
///
/// This is the counterpart of upstream's `gs_ct_memcmp`.
///
/// # How it resists faults
///
/// The comparison is done **twice, by two independent loops**:
///
/// 1. forward over `a`, in the value domain (`diff |= a[i] ^ b[i]`);
/// 2. backward over `b`, in the complement domain
///    (`ndiff &= !b[i] ^ a[i]`), on bytes that are read again.
///
/// Each loop has its own index, its own bound (the length of `a` for the
/// first, of `b` for the second), its own round counter (counting up in
/// the first, down from all-ones in the second) checked against a
/// volatile copy of that length, and its own evaluation of the length
/// mismatch. A fault in one loop (a skipped round, a corrupted bound,
/// index or pointer, a wrong byte loaded, a corrupted XOR) is not
/// replayed in the other, and the two accumulators are cross-checked
/// ([`Reason::Ct`]).
///
/// Each accumulator also counts its rounds in the same word, and in the
/// same store, as the differences it collects, and "equal" is a tagged
/// value that depends on the length: skipping the store of the one round
/// that saw the difference does not leave an "equal" accumulator behind,
/// and neither does a word loaded from the wrong place.
///
/// The result is then materialized without a branch, separately from each
/// accumulator, and the two materialized words are cross-checked again
/// (see `GsBool`'s producers).
///
/// # One thing it cannot see
///
/// A fault in the **caller** that makes both arguments designate the same
/// buffer (one flipped bit in the register number of the move that
/// passes a pointer is enough) turns the call into "compare the reference
/// with itself", which is honestly equal. When a candidate is checked
/// against a reference, which are never the same buffer, use
/// [`eq_distinct`]: it treats that situation as an attack.
pub fn eq(a: &[u8], b: &[u8]) -> GsBool {
    compare(a, b, false)
}

/// [`eq`] for two buffers that are known to be **different objects**: a
/// candidate (PIN, MAC, signature, hash) against its reference.
///
/// Same comparison and same result as [`eq`], except that being given the
/// *same address* with the same non-zero length on both sides calls the
/// handler ([`Reason::Ct`]) instead of returning `TRUE`. No honest check
/// of a candidate looks like that, while it is exactly what one flipped
/// bit in a pointer argument produces (the reference compared with
/// itself: always equal). The test is made on entry and again after the
/// two passes.
///
/// Two distinct buffers with equal contents, empty slices, and
/// overlapping slices at different addresses are compared normally.
/// Do **not** use it where the operands may legitimately be the same
/// object, e.g. two `const` byte strings (the compiler is free to merge
/// identical constants) or a reflexive `x == x`: use [`eq`] there.
///
/// ```
/// use glitchshield::ct;
///
/// static REFERENCE_PIN: [u8; 4] = *b"1234";
///
/// let entered = *b"1234"; // a buffer of its own
/// ct::eq_distinct(&entered, &REFERENCE_PIN).assert_true();
/// ct::eq_distinct(b"0000", &REFERENCE_PIN).assert_false();
/// ```
pub fn eq_distinct(candidate: &[u8], reference: &[u8]) -> GsBool {
    compare(candidate, reference, true)
}

/// Body of [`eq`] and [`eq_distinct`].
#[inline(always)]
fn compare(a: &[u8], b: &[u8], distinct: bool) -> GsBool {
    // Each length is kept in its own volatile slot: the loop bounds below
    // come from the arguments, the expected round counts from the slots.
    let la = Volatile::new(a.len());
    let lb = Volatile::new(b.len());
    if distinct {
        check_distinct(a, b, &la, &lb);
    }

    // Pass 1: value domain, forward over `a`. The accumulator is one
    // tagged word: the low byte is the OR of the differences, the upper
    // bits start at `ACC` and count the rounds, in the same store as the
    // byte's contribution. "Equal" is therefore `ACC + (len << 8)`, not
    // zero, and a round whose store was skipped is missing from it.
    // A length mismatch is folded in: all-ones in the low byte.
    let ld = la.get() ^ lb.get();
    let l = 0u8.wrapping_sub(((ld | ld.wrapping_neg()) >> (usize::BITS - 1)) as u8);
    let mut diff = Volatile::new(ACC | l as u32);
    let mut rounds = Rounds::new();
    let mut i = 0usize;
    while i < a.len() {
        // The lengths are public: a byte without a counterpart is a
        // difference.
        let d = match (a.get(i), b.get(i)) {
            (Some(x), Some(y)) => read_u8(x) ^ read_u8(y),
            _ => 0xFF,
        };
        diff.set((diff.get() | d as u32).wrapping_add(ROUND));
        rounds.next();
        i = i.wrapping_add(1);
    }
    rounds.verify(la.get());
    barrier();

    // Pass 2: complement domain, backward over `b`, everything read and
    // computed again: the low byte is the AND of the complemented
    // differences, the upper bits count down from `!ACC`.
    let ld = lb.get() ^ la.get();
    let l = 0u8.wrapping_sub(((ld | ld.wrapping_neg()) >> (usize::BITS - 1)) as u8);
    let mut ndiff = Volatile::new(!ACC ^ l as u32);
    let mut nrounds = RoundsDown::new();
    let mut j = b.len();
    while j > 0 {
        j = j.wrapping_sub(1);
        let nd = match (b.get(j), a.get(j)) {
            (Some(y), Some(x)) => !read_u8(y) ^ read_u8(x),
            _ => 0,
        };
        ndiff.set((ndiff.get() & (nd as u32 | !0xFF)).wrapping_sub(ROUND));
        nrounds.next();
    }
    nrounds.verify(lb.get());

    barrier();
    // The two accumulators must be complements of each other once the
    // round count of each pass is taken out (for equal lengths this is
    // simply `diff ^ ndiff == !0`).
    if (diff.get() ^ ndiff.get()) != (equal_acc(&la) ^ equal_nacc(&lb)) {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    if distinct {
        // again, on the registers the two passes just used
        check_distinct(a, b, &la, &lb);
    }
    // Branchless materialization, one domain per accumulator (each
    // against the length of its own pass), cross-checked on the
    // materialized words.
    dual_masks(
        || mask_zero(diff.get() ^ equal_acc(&la)),
        || mask_nonzero(ndiff.get() ^ equal_nacc(&lb)),
        Reason::Ct,
    )
}

/// What the value-domain accumulator holds after `len` rounds without a
/// difference.
#[inline(always)]
fn equal_acc(len: &Volatile<usize>) -> u32 {
    ACC.wrapping_add((len.get() as u32).wrapping_mul(ROUND))
}

/// What the complement-domain accumulator holds after `len` rounds
/// without a difference.
#[inline(always)]
fn equal_nacc(len: &Volatile<usize>) -> u32 {
    (!ACC).wrapping_sub((len.get() as u32).wrapping_mul(ROUND))
}

/// "No difference" value of the value-domain accumulator of the byte
/// compare (its complement in the other domain). Deliberately neither `0`
/// nor `!0`, with a clear low byte for the accumulated differences: a
/// word loaded from the wrong place does not read as "equal".
const ACC: u32 = 0xC3A5_6900;
/// One round, in the bits of the accumulator above the difference byte.
const ROUND: u32 = 0x100;
/// Same idea for the word compares: `a ^ b ^ EQ` in the value domain,
/// `!a ^ b ^ NEQ` in the complement domain.
const EQ: u32 = 0x3C96_A55A;
const NEQ: u32 = 0x695A_C3A5;

/// The two operands of a comparison must not be the very same buffer
/// (same address, same non-zero length): see [`eq_distinct`].
#[inline(always)]
fn check_distinct(a: &[u8], b: &[u8], la: &Volatile<usize>, lb: &Volatile<usize>) {
    // The black box makes each call re-read the pointers where they live
    // now, instead of reusing an earlier comparison.
    let pa = core::hint::black_box(a.as_ptr());
    let pb = core::hint::black_box(b.as_ptr());
    // One guard made of three conditions that must ALL hold: unlike an
    // `a || b` of two independent detections (see `check_clean`), nothing
    // is lost when the compiler tests it with a single branch. The
    // redundancy is in the two calls.
    if core::ptr::eq(pa, pb) && la.get() != 0 && la.get() == lb.get() {
        glitch_trigger(Reason::Ct);
    }
    barrier();
}

/// Branchless 32-bit equality with the same dual-domain cross-check.
///
/// The two domains work on separate volatile copies of the operands: the
/// value domain computes `a ^ b`, the complement domain `!a ^ b`.
pub fn eq_u32(a: u32, b: u32) -> GsBool {
    let (va, vb) = (Volatile::new(a), Volatile::new(b));
    let d = Volatile::new(va.get() ^ vb.get() ^ EQ);
    barrier();
    let nd = Volatile::new(!va.get() ^ vb.get() ^ NEQ); // independently recomputed
    barrier();
    if (d.get() ^ nd.get()) != !(EQ ^ NEQ) {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    dual_masks(
        || mask_zero(d.get() ^ EQ),
        || mask_nonzero(nd.get() ^ !NEQ),
        Reason::Ct,
    )
}

/// Branchless 64-bit equality with the same dual-domain cross-check.
///
/// ```
/// use glitchshield::ct;
///
/// ct::eq_u64(1 << 40, 1 << 40).assert_true();
/// ct::eq_u64(1 << 40, 0).assert_false();
/// ```
pub fn eq_u64(a: u64, b: u64) -> GsBool {
    const EQ64: u64 = (EQ as u64) << 32 | NEQ as u64;
    const NEQ64: u64 = (NEQ as u64) << 32 | EQ as u64;
    let (va, vb) = (Volatile::new(a), Volatile::new(b));
    let d = Volatile::new(va.get() ^ vb.get() ^ EQ64);
    barrier();
    let nd = Volatile::new(!va.get() ^ vb.get() ^ NEQ64); // independently recomputed
    barrier();
    if (d.get() ^ nd.get()) != !(EQ64 ^ NEQ64) {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    dual_masks(
        || {
            let d = d.get() ^ EQ64;
            mask_zero((d as u32) | ((d >> 32) as u32))
        },
        || {
            let nd = nd.get() ^ !NEQ64;
            mask_nonzero((nd as u32) | ((nd >> 32) as u32))
        },
        Reason::Ct,
    )
}

/// Loop-trip counter of the byte-string primitives: a volatile count of
/// the rounds, compared (twice) with the expected number afterwards.
struct Rounds(Volatile<usize>);

impl Rounds {
    #[inline(always)]
    fn new() -> Self {
        Self(Volatile::new(0))
    }

    #[inline(always)]
    fn next(&mut self) {
        self.0.set(self.0.get().wrapping_add(1));
    }

    #[inline(always)]
    fn verify(&self, expected: usize) {
        barrier();
        if self.0.get() != expected {
            glitch_trigger(Reason::Ct);
        }
        barrier();
        if !self.0.get() != !expected {
            glitch_trigger(Reason::Ct);
        }
    }
}

/// Loop-trip counter of the complement-domain pass: starts at all-ones
/// and counts down, so it holds the complement of the number of rounds.
struct RoundsDown(Volatile<usize>);

impl RoundsDown {
    #[inline(always)]
    fn new() -> Self {
        Self(Volatile::new(usize::MAX))
    }

    #[inline(always)]
    fn next(&mut self) {
        self.0.set(self.0.get().wrapping_sub(1));
    }

    #[inline(always)]
    fn verify(&self, expected: usize) {
        barrier();
        if (self.0.get() ^ expected) != usize::MAX {
            glitch_trigger(Reason::Ct);
        }
        barrier();
        if !self.0.get() != expected {
            glitch_trigger(Reason::Ct);
        }
    }
}

/// Selection masks of a hardened condition: `(mt, mf)` where `mt` is
/// all-ones iff `cond` is `TRUE` (decided in the value domain) and `mf`
/// is all-ones iff `cond` is `FALSE` (decided in the complement domain).
/// Exactly one of them is all-ones, else the handler is called.
///
/// Each mask is computed without a comparison and kept in a volatile
/// slot of its own, from which every use reads it again: the compiler
/// cannot recognise `(t & mt) | (f & mf)` as a selection and compile it
/// as a conditional jump on the condition.
#[inline(always)]
fn select_masks(cond: GsBool) -> (Volatile<u32>, Volatile<u32>) {
    let c = Volatile::new(cond.to_raw());
    cond.verify();
    let mt = Volatile::new(mask_zero(c.get() ^ GsBool::TRUE.to_raw()));
    barrier();
    let nc = Volatile::new(!c.get());
    barrier();
    let mf = Volatile::new(mask_zero(nc.get() ^ !GsBool::FALSE.to_raw()));
    barrier();
    if (mt.get() ^ mf.get()) != u32::MAX {
        glitch_trigger(Reason::Bool);
    }
    barrier();
    (mt, mf)
}

/// Branchless select: `if_true` when `cond` is `TRUE`, `if_false` when it
/// is `FALSE`, handler ([`Reason::Bool`]) for anything else.
///
/// The result is cross-checked against the same selection done on the
/// complemented inputs ([`Reason::Ct`]).
pub fn select_u32(cond: GsBool, if_true: u32, if_false: u32) -> u32 {
    let (mt, mf) = select_masks(cond);
    let r = Volatile::new((if_true & mt.get()) | (if_false & mf.get()));
    barrier();
    // complement domain: selecting among the complements gives !r
    let nr = Volatile::new((!if_true & mt.get()) | (!if_false & mf.get()));
    barrier();
    if r.get() != !nr.get() {
        glitch_trigger(Reason::Ct);
    }
    r.get()
}

/// 64-bit [`select_u32`].
///
/// ```
/// use glitchshield::{GsBool, ct};
///
/// assert_eq!(ct::select_u64(GsBool::TRUE, 1 << 40, 2), 1 << 40);
/// assert_eq!(ct::select_u64(GsBool::FALSE, 1 << 40, 2), 2);
/// ```
pub fn select_u64(cond: GsBool, if_true: u64, if_false: u64) -> u64 {
    let (mt, mf) = select_masks(cond);
    // each half of each domain reads the masks again
    let wide = |m: &Volatile<u32>| (m.get() as u64) | ((m.get() as u64) << 32);
    let r = Volatile::new((if_true & wide(&mt)) | (if_false & wide(&mf)));
    barrier();
    let nr = Volatile::new((!if_true & wide(&mt)) | (!if_false & wide(&mf)));
    barrier();
    if r.get() != !nr.get() {
        glitch_trigger(Reason::Ct);
    }
    r.get()
}

/// Constant-time byte-string select: fills `out` with `if_true` when
/// `cond` is `TRUE` and with `if_false` when it is `FALSE`
/// ([`Reason::Bool`] for anything else), touching every byte of the three
/// buffers the same way in both cases.
///
/// A second pass reads `out` back and checks it against the selected
/// source, and both passes count their rounds ([`Reason::Ct`]).
///
/// The three slices must have the same length. The lengths are not
/// secret, and a mismatch is a programming error that cannot be handled
/// in constant time: it calls the handler ([`Reason::Ct`]) rather than
/// panic or silently truncate.
///
/// ```
/// use glitchshield::{GsBool, ct};
///
/// let real_key = [0xAAu8; 4];
/// let dummy_key = [0x55u8; 4];
/// let mut key = [0u8; 4];
/// ct::select_bytes(GsBool::FALSE, &mut key, &real_key, &dummy_key);
/// assert_eq!(key, dummy_key);
/// ```
pub fn select_bytes(cond: GsBool, out: &mut [u8], if_true: &[u8], if_false: &[u8]) {
    let len = out.len();
    check_len(if_true.len(), len);
    check_len(if_false.len(), len);
    let (mt, mf) = select_masks(cond);
    let (mt, mf) = (ByteMask(&mt), ByteMask(&mf));

    let mut rounds = Rounds::new();
    for ((o, t), f) in out.iter_mut().zip(if_true).zip(if_false) {
        *o = (read_u8(t) & mt.get()) | (read_u8(f) & mf.get());
        rounds.next();
    }
    rounds.verify(len);

    // read back: every byte must equal the selected source
    let mut bad = Volatile::new(0u8);
    let mut rounds = Rounds::new();
    for ((o, t), f) in out.iter().zip(if_true).zip(if_false) {
        let o = read_u8(o);
        bad.set(bad.get() | ((o ^ read_u8(t)) & mt.get()) | ((o ^ read_u8(f)) & mf.get()));
        rounds.next();
    }
    rounds.verify(len);
    check_clean(&bad, mt.0, mf.0);
}

/// Constant-time conditional copy: copies `src` into `dst` when `cond` is
/// `TRUE`, leaves `dst` unchanged when it is `FALSE` ([`Reason::Bool`]
/// for anything else). Every byte of `dst` is read and rewritten in both
/// cases.
///
/// Same checks and same length rule as [`select_bytes`].
///
/// ```
/// use glitchshield::{GsBool, ct};
///
/// let mut session = [0u8; 4];
/// ct::cond_copy(GsBool::TRUE, &mut session, &[1, 2, 3, 4]);
/// assert_eq!(session, [1, 2, 3, 4]);
/// ct::cond_copy(GsBool::FALSE, &mut session, &[9, 9, 9, 9]);
/// assert_eq!(session, [1, 2, 3, 4]);
/// ```
pub fn cond_copy(cond: GsBool, dst: &mut [u8], src: &[u8]) {
    let len = dst.len();
    check_len(src.len(), len);
    let (mt, mf) = select_masks(cond);
    let (mt, mf) = (ByteMask(&mt), ByteMask(&mf));

    let mut rounds = Rounds::new();
    for (d, s) in dst.iter_mut().zip(src) {
        *d = (read_u8(s) & mt.get()) | (read_u8(d) & mf.get());
        rounds.next();
    }
    rounds.verify(len);

    // read back: when copying, every byte must equal the source
    let mut bad = Volatile::new(0u8);
    let mut rounds = Rounds::new();
    for (d, s) in dst.iter().zip(src) {
        bad.set(bad.get() | ((read_u8(d) ^ read_u8(s)) & mt.get()));
        rounds.next();
    }
    rounds.verify(len);
    check_clean(&bad, mt.0, mf.0);
}

/// Dual check of a public length.
fn check_len(len: usize, expected: usize) {
    let l = Volatile::new(len);
    if l.get() != expected {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    if !l.get() != !expected {
        glitch_trigger(Reason::Ct);
    }
    barrier();
}

/// A selection mask used byte by byte: every use is a fresh volatile
/// read of the word, truncated.
struct ByteMask<'a>(&'a Volatile<u32>);

impl ByteMask<'_> {
    #[inline(always)]
    fn get(&self) -> u8 {
        self.0.get() as u8
    }
}

/// End of a select/copy: the read-back found no difference, and the
/// masks are still exact complements.
///
/// Three separate guards, each behind its own barrier. They must not be
/// written as one `if a || b`: a compiler is free to evaluate that as a
/// single conditional-compare chain ending in ONE branch (Thumb-2 does,
/// at `-O3`), and skipping that one instruction then defeats every test
/// of the chain.
fn check_clean(bad: &Volatile<u8>, mt: &Volatile<u32>, mf: &Volatile<u32>) {
    barrier();
    if bad.get() != 0 {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    // again, on a complemented copy in a slot of its own
    let nbad = Volatile::new(!bad.get());
    barrier();
    if nbad.get() != 0xFF {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    if (mt.get() ^ mf.get()) != u32::MAX {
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
                assert_eq!(eq_distinct(&other, &reference), GsBool::TRUE);
                other[i] ^= 1 << bit;
                assert_eq!(eq(&other, &reference), GsBool::FALSE);
                assert_eq!(eq(&reference, &other), GsBool::FALSE);
                assert_eq!(eq_distinct(&reference, &other), GsBool::FALSE);
            }
        }
        // the same buffer is an ordinary operand of `eq`
        assert_eq!(eq(&reference, &reference), GsBool::TRUE);
        // same buffer, different lengths or empty: an ordinary compare
        assert_eq!(eq_distinct(&reference[..3], &reference[..4]), GsBool::FALSE);
        assert_eq!(eq_distinct(&reference[..0], &reference[..0]), GsBool::TRUE);
        // overlapping, at different addresses
        assert_eq!(eq_distinct(&reference[..4], &reference[1..5]), GsBool::TRUE);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn same_buffer() {
        panic_on_glitch();
        let pin = *b"1234";
        let _ = eq_distinct(&pin, &pin);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn rounds_down_mismatch() {
        panic_on_glitch();
        let mut r = RoundsDown::new();
        r.next();
        r.verify(2);
    }

    #[test]
    fn words() {
        panic_on_glitch();
        assert_eq!(eq_u32(7, 7), GsBool::TRUE);
        assert_eq!(eq_u32(7, 8), GsBool::FALSE);
        assert_eq!(eq_u32(0, u32::MAX), GsBool::FALSE);
        assert_eq!(select_u32(GsBool::TRUE, 11, 22), 11);
        assert_eq!(select_u32(GsBool::FALSE, 11, 22), 22);
    }

    #[test]
    fn wide_words() {
        panic_on_glitch();
        const HI: u64 = 1 << 32;
        assert_eq!(eq_u64(7, 7), GsBool::TRUE);
        assert_eq!(eq_u64(HI, HI), GsBool::TRUE);
        assert_eq!(eq_u64(u64::MAX, u64::MAX), GsBool::TRUE);
        // differences confined to one half
        assert_eq!(eq_u64(HI | 5, 5), GsBool::FALSE);
        assert_eq!(eq_u64(HI | 5, HI | 4), GsBool::FALSE);
        assert_eq!(eq_u64(0, u64::MAX), GsBool::FALSE);
        for (t, f) in [(11, 22), (u64::MAX, 0), (HI, 1), (0, 0), (HI | 1, HI | 1)] {
            assert_eq!(select_u64(GsBool::TRUE, t, f), t);
            assert_eq!(select_u64(GsBool::FALSE, t, f), f);
        }
        for (t, f) in [(u32::MAX, 0), (0, u32::MAX), (5, 5)] {
            assert_eq!(select_u32(GsBool::TRUE, t, f), t);
            assert_eq!(select_u32(GsBool::FALSE, t, f), f);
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
    #[should_panic(expected = "glitch: Ct")]
    fn rounds_mismatch() {
        panic_on_glitch();
        let mut r = Rounds::new();
        r.next();
        r.next();
        r.verify(3);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn readback_mismatch() {
        panic_on_glitch();
        check_clean(
            &Volatile::new(0x10),
            &Volatile::new(u32::MAX),
            &Volatile::new(0),
        );
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn masks_corrupted() {
        panic_on_glitch();
        check_clean(
            &Volatile::new(0),
            &Volatile::new(u32::MAX),
            &Volatile::new(0x01),
        );
    }

    #[test]
    fn clean() {
        panic_on_glitch();
        check_clean(
            &Volatile::new(0),
            &Volatile::new(0),
            &Volatile::new(u32::MAX),
        );
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn select_bytes_length_mismatch() {
        panic_on_glitch();
        select_bytes(GsBool::TRUE, &mut [0; 4], &[0; 4], &[0; 3]);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn cond_copy_length_mismatch() {
        panic_on_glitch();
        cond_copy(GsBool::FALSE, &mut [0; 4], &[0; 5]);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn select_bytes_invalid() {
        panic_on_glitch();
        select_bytes(GsBool::UNKNOWN, &mut [0; 1], &[1], &[2]);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn cond_copy_invalid() {
        panic_on_glitch();
        cond_copy(GsBool::from_raw(1), &mut [0; 1], &[1]);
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
        select_u32(GsBool::UNKNOWN, 11, 22);
    }
}
