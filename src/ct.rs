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
//! cross-check is made on the two finished words.
//!
//! The selection functions take their condition as a [`GsBool`]; an
//! invalid one triggers [`Reason::Bool`].
//!
//! # Which comparison
//!
//! A comparison can only protect the operands it is given. What the
//! caller does to produce them (build a pointer, materialize a constant,
//! pass an argument, make the call) happens before the first instruction
//! of the library, and one fault there hands it a wrong operand that it
//! compares honestly. The functions differ by how much of that they can
//! see:
//!
//! | To compare | Use | A corrupted operand that is detected |
//! |---|---|---|
//! | a candidate with a **stored reference** (PIN, token, MAC, hash) | [`RefBytes::eq`], [`RefU32::eq`] | the reference read from the wrong address (erased or foreign memory), both arguments made the same, the call made twice |
//! | a candidate with a reference that cannot be a `static` | [`eq_distinct`] | both arguments made the same buffer |
//! | two values of which neither is a reference | [`eq`], [`eq_u32`], [`eq_u64`] | none: see their documentation |
//!
//! ```
//! use glitchshield::ct::{RefBytes, RefU32};
//!
//! // The reference is stored with its own redundancy, once, at build time.
//! static PIN: RefBytes<4> = RefBytes::new(*b"1234");
//! static TOKEN: RefU32 = RefU32::new(0x0403_0201);
//!
//! let entered = *b"1234";
//! PIN.eq(&entered).assert_true();
//! PIN.eq(b"0000").assert_false();
//! TOKEN.eq(u32::from_le_bytes([1, 2, 3, 4])).assert_true();
//! ```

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
/// # What it cannot see
///
/// Faults in the **caller**, before the comparison starts:
///
/// * both arguments made to designate the same buffer (one flipped bit in
///   the register number of the move that passes a pointer is enough):
///   "compare the reference with itself" is honestly equal.
///   [`eq_distinct`] treats that situation as an attack;
/// * the pointer to the reference corrupted while it is built, so that it
///   designates other memory: erased flash, a neighbouring constant. A
///   candidate equal to what that memory holds (all zero, all ones) is
///   then honestly equal. [`RefBytes`] stores the reference with a
///   complemented copy and its length, and fails closed on such a read.
///
/// To check a candidate against a stored reference, use [`RefBytes::eq`].
pub fn eq(a: &[u8], b: &[u8]) -> GsBool {
    compare(a, b, b, Kind::Plain)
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
/// It does not see a reference pointer that designates *other* memory
/// (see [`eq`]): when the reference can be a `static`, prefer
/// [`RefBytes::eq`], which detects that as well as the same-buffer case.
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
    compare(candidate, reference, reference, Kind::Distinct)
}

/// What the two passes of [`compare`] are given.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// [`eq`]: both passes read `b`.
    Plain,
    /// [`eq_distinct`]: as `Plain`, and `a` must not be `b`.
    Distinct,
    /// [`RefBytes::eq`]: the second pass reads the complemented copy of
    /// the reference instead of complementing what it reads.
    Complemented,
}

/// Body of [`eq`], [`eq_distinct`] and [`RefBytes::eq`]: `a` against `b`
/// in the first pass, against `nb` in the second (`b` again, or the
/// stored complement of `b`).
#[inline(always)]
fn compare(a: &[u8], b: &[u8], nb: &[u8], kind: Kind) -> GsBool {
    let distinct = matches!(kind, Kind::Distinct);
    // What the second pass XORs into `nb[j] ^ a[j]` to get the complement
    // of the difference: nothing when `nb` already is the complement.
    let flip: u8 = if matches!(kind, Kind::Complemented) {
        0
    } else {
        0xFF
    };
    // Each length is kept in its own volatile slot: the loop bounds below
    // come from the arguments, the expected round counts from the slots.
    let la = Volatile::new(a.len());
    let lb = Volatile::new(nb.len());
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
        // LEVEL: max. The second `| d`: one skipped instruction per pass
        // (model e) no longer drops the difference of a round from both
        // accumulators. One instruction per byte.
        diff.set((diff.get() | d as u32).wrapping_add(ROUND) | d as u32);
        rounds.next();
        i = i.wrapping_add(1);
    }
    rounds.verify(la.get());
    barrier();

    // Pass 2: complement domain, backward over `nb`, everything read and
    // computed again: the low byte is the AND of the complemented
    // differences, the upper bits count down from `!ACC`.
    let ld = lb.get() ^ la.get();
    let l = 0u8.wrapping_sub(((ld | ld.wrapping_neg()) >> (usize::BITS - 1)) as u8);
    let mut ndiff = Volatile::new(!ACC ^ l as u32);
    let mut nrounds = RoundsDown::new();
    let mut j = nb.len();
    while j > 0 {
        j = j.wrapping_sub(1);
        let nd = match (nb.get(j), a.get(j)) {
            (Some(y), Some(x)) => read_u8(y) ^ read_u8(x) ^ flip,
            _ => 0,
        };
        // LEVEL: max. The second `& nd`: as in the first pass.
        let nd = nd as u32 | !0xFF;
        ndiff.set((ndiff.get() & nd).wrapping_sub(ROUND) & nd);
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
/// `!a ^ !b ^ !NEQ` in the complement domain.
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

/// A reference byte string (PIN, token, MAC key check value, hash) stored
/// **with its own redundancy**: the bytes, a complemented copy of them,
/// and the length in two tagged forms.
///
/// [`eq`](Self::eq) compares a candidate with it like [`eq`](fn@eq) does,
/// with one difference that matters: the first pass reads the bytes, the
/// second pass reads the *complemented copy*. A reference read from the
/// wrong place therefore does not compare equal to anything:
///
/// * a corrupted pointer to the reference (a flipped bit in the
///   instructions that build its address) designates memory that does not
///   hold a byte string followed by its complement: erased flash reads as
///   all zeros or all ones in both halves. The two passes disagree, or
///   the stored length is not `N`: the handler is called
///   ([`Reason::Ct`]), where [`eq`](fn@eq) and [`eq_distinct`] return
///   `TRUE` for the all-zero (all-ones) candidate;
/// * the candidate and the reference made the same buffer: the two passes
///   disagree as well;
/// * the call made twice on whatever the first one left in the argument
///   registers: the second one reads a reference that is not one.
///
/// The length `N` is part of the type: the expected length is a constant
/// of the code, compared with the two stored forms.
///
/// # Usage
///
/// Build it in a `static` (or a `const` context) with [`new`](Self::new),
/// so that the copies are computed by the compiler and the value never
/// exists at run time outside the object:
///
/// ```
/// use glitchshield::ct::RefBytes;
///
/// static REFERENCE_PIN: RefBytes<4> = RefBytes::new(*b"1234");
///
/// fn check(entered: &[u8]) -> glitchshield::GsBool {
///     REFERENCE_PIN.eq(entered)
/// }
///
/// check(b"1234").assert_true();
/// check(b"1235").assert_false();
/// check(b"123").assert_false(); // the lengths are public
/// ```
///
/// A reference that is only known at run time (read from storage) can be
/// built the same way; the redundancy then protects it from that point
/// on. The object has no interior mutability and can live in flash.
///
/// It is neither `Copy` nor `Clone`, and has no accessor for the bytes:
/// it exists to be compared with.
#[repr(C)]
pub struct RefBytes<const N: usize> {
    /// `N ^ LEN_TAG`.
    len: Volatile<usize>,
    value: [u8; N],
    /// `!value[i]`.
    check: [u8; N],
    /// `!(N ^ LEN_TAG)`.
    nlen: Volatile<usize>,
}

/// Tag of the stored length of a [`RefBytes`]: a zero-length reference is
/// not all-zero memory either.
const LEN_TAG: usize = 0x5A3C_96C3;

impl<const N: usize> RefBytes<N> {
    /// Length of the reference, in bytes.
    pub const LEN: usize = N;

    /// Store `value` with its redundancy.
    pub const fn new(value: [u8; N]) -> Self {
        let mut check = [0u8; N];
        let mut i = 0;
        while i < N {
            check[i] = !value[i];
            i += 1;
        }
        Self {
            len: Volatile::new(N ^ LEN_TAG),
            value,
            check,
            nlen: Volatile::new(!(N ^ LEN_TAG)),
        }
    }

    /// Compare `candidate` with the reference in data-independent time:
    /// [`GsBool::TRUE`] if they are equal, [`GsBool::FALSE`] otherwise
    /// (including when the lengths differ: they are not secret).
    ///
    /// Calls the handler ([`Reason::Ct`]) when the object does not hold a
    /// reference of `N` bytes with a matching complemented copy, which is
    /// what a corrupted `self` pointer looks like. See the
    /// [type](Self) for what this adds to [`eq`](fn@eq).
    pub fn eq(&self, candidate: &[u8]) -> GsBool {
        // The length that the object claims, in the value form, against
        // the constant of the code.
        if (self.len.get() ^ LEN_TAG) != N {
            glitch_trigger(Reason::Ct);
        }
        barrier();
        let r = compare_ref(candidate, &self.value, &self.check);
        barrier();
        // And in the complement form, read from the other end of the
        // object, after the passes.
        if self.nlen.get() != !(N ^ LEN_TAG) {
            glitch_trigger(Reason::Ct);
        }
        barrier();
        if self.len.get().wrapping_add(self.nlen.get()).wrapping_add(1) != 0 {
            glitch_trigger(Reason::Ct);
        }
        r
    }
}

/// The two passes of [`RefBytes::eq`], outside the generic function and
/// never inlined into it: one copy of the code for every length, and
/// loops that are not unrolled for each of them.
#[inline(never)]
fn compare_ref(candidate: &[u8], value: &[u8], check: &[u8]) -> GsBool {
    compare(candidate, value, check, Kind::Complemented)
}

/// Body of the 32-bit compares. Each domain has **its own copy of each
/// operand**: `va`, `vb` in the value domain, `na`, `nb` (the
/// complements, computed and stored separately) in the complement domain.
///
/// * A copy that received the wrong operand (one flipped bit in the
///   source register of its store), or none (a skipped or misdirected
///   store: the slot holds what the stack held), is not the complement
///   of its counterpart: checked before the copies are used.
///
/// `tag` is what the stored `nb` is XORed with ([`RefU32`]).
/// * The value domain computes `va ^ vb`, the complement domain
///   `na ^ nb`, from different slots: a load from the wrong slot hits one
///   domain, and the two finished words are cross-checked.
#[inline(always)]
fn eq_words(
    va: &Volatile<u32>,
    vb: &Volatile<u32>,
    na: &Volatile<u32>,
    nb: &Volatile<u32>,
    tag: u32,
) -> GsBool {
    barrier();
    if (va.get() ^ na.get()) != u32::MAX {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    if vb.get() != !(nb.get() ^ tag) {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    let d = Volatile::new(va.get() ^ vb.get() ^ EQ);
    barrier();
    let nd = Volatile::new(na.get() ^ nb.get() ^ tag ^ !NEQ); // independently recomputed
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

/// Branchless 32-bit equality with the same dual-domain cross-check.
///
/// Each domain works on its own volatile copies of the operands: the
/// value domain computes `a ^ b`, the complement domain `!a ^ !b` from
/// complements that are computed and stored separately, and the two
/// copies of an operand are checked against each other before they are
/// used: one fault on a store (wrong source register, wrong slot,
/// skipped) cannot make both domains see the same operand twice.
///
/// # What it cannot see
///
/// The operands are plain values: whatever the caller's registers hold
/// on entry is compared honestly. One fault in the caller that
///
/// * corrupts the constant being materialized for one operand (the
///   candidate that differs from the reference by that bit then matches),
/// * passes the same register for both operands, or
/// * makes the call run twice (a corrupted link register: the second run
///   compares what the first one left in the argument registers)
///
/// is out of its reach. When one operand is a stored reference, use
/// [`RefU32::eq`]: the reference is then read by the comparison itself,
/// from an object that carries its own redundancy. For protected
/// counters and state, see `SecU32`.
pub fn eq_u32(a: u32, b: u32) -> GsBool {
    let (va, vb) = (Volatile::new(a), Volatile::new(b));
    barrier();
    let (na, nb) = (Volatile::new(!a), Volatile::new(!b));
    eq_words(&va, &vb, &na, &nb, 0)
}

/// A 32-bit reference value (token, magic word, expected checksum) stored
/// **with its own redundancy**: the word and a tagged complement.
///
/// [`eq`](Self::eq) is [`eq_u32`] with the reference read by the
/// comparison itself: the value domain reads the word, the complement
/// domain reads the stored complement, and the two must match. Compared
/// with `eq_u32(candidate, REFERENCE)`:
///
/// * the reference is not materialized by the caller, where one flipped
///   bit of an immediate makes it equal to the candidate that differs by
///   that bit;
/// * a corrupted pointer to the object reads memory that is not a word
///   followed by its tagged complement (erased flash is all zeros or all
///   ones): the handler is called ([`Reason::Ct`]);
/// * the call made twice (a corrupted link register) runs the second
///   time on a pointer that the first run has overwritten, instead of
///   comparing two left-over registers;
/// * it is cheaper: the two copies of the reference already exist.
///
/// ```
/// use glitchshield::ct::RefU32;
///
/// static TOKEN: RefU32 = RefU32::new(0x0403_0201);
///
/// let received = u32::from_le_bytes([1, 2, 3, 4]);
/// TOKEN.eq(received).assert_true();
/// TOKEN.eq(received ^ 1).assert_false();
/// ```
///
/// The object has no interior mutability and can live in flash. It is
/// neither `Copy` nor `Clone`, and has no accessor for the value.
#[repr(C)]
pub struct RefU32 {
    value: Volatile<u32>,
    /// `!value ^ REF_TAG`.
    check: Volatile<u32>,
}

/// Tag of the complemented copy of a [`RefU32`]: a plain word next to
/// its plain complement is not one.
const REF_TAG: u32 = 0x0F69_A53C;

impl RefU32 {
    /// Store `value` with its redundancy.
    pub const fn new(value: u32) -> Self {
        Self {
            value: Volatile::new(value),
            check: Volatile::new(!value ^ REF_TAG),
        }
    }

    /// Compare `candidate` with the reference: [`GsBool::TRUE`] if they
    /// are equal, [`GsBool::FALSE`] otherwise, without a branch on the
    /// outcome.
    ///
    /// Calls the handler ([`Reason::Ct`]) when the object does not hold a
    /// word and its tagged complement, which is what a corrupted `self`
    /// pointer looks like. See the [type](Self).
    pub fn eq(&self, candidate: u32) -> GsBool {
        let va = Volatile::new(candidate);
        barrier();
        let na = Volatile::new(!candidate);
        // the two copies of the reference are the object itself
        eq_words(&va, &self.value, &na, &self.check, REF_TAG)
    }
}

/// Branchless 64-bit equality with the same dual-domain cross-check.
///
/// Same construction and same limits as [`eq_u32`].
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
    barrier();
    let (na, nb) = (Volatile::new(!a), Volatile::new(!b));
    barrier();
    if (va.get() ^ na.get()) != u64::MAX {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    if vb.get() != !nb.get() {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    let d = Volatile::new(va.get() ^ vb.get() ^ EQ64);
    barrier();
    let nd = Volatile::new(na.get() ^ nb.get() ^ !NEQ64); // independently recomputed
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

// ------------------------------------------------------------ selection
//
// A selection is `(t & mt) | (f & mf)` with two masks of which exactly
// one is all-ones. Two things went wrong with the masks under one fault
// (campaign, `select_protected`), and each has its answer here:
//
// * the two masks swapped (the last instruction of one applied to the
//   register of the other): "exactly one is all-ones" still holds. So
//   the masks are derived TWICE, from two separately stored copies of
//   the condition, by different formulas: the value-domain pair from `c`
//   (`mt` = "c is TRUE", `mf` = "c is FALSE"), the complement-domain pair
//   from `!c` (`mt` = "!c is not !FALSE", `mf` = "!c is not !TRUE").
//   Each mask is thereby bound to its meaning by its own encoding
//   constant. The first pair makes the selection, the second one
//   verifies it, and the pairs must agree mask by mask;
// * a mask stored into the slot of the other one: every slot holds its
//   mask XORed with a tag of its own, so that a mask read from another
//   slot is neither all-ones nor zero.
//
// The pairs also validate the condition, in both domains: for anything
// but an encoding the value-domain pair is (0, 0) and the
// complement-domain pair (!0, !0).

const TRUE: u32 = GsBool::TRUE.to_raw();
const FALSE: u32 = GsBool::FALSE.to_raw();

/// Tags of the four mask slots (value-domain pair, complement-domain
/// pair). The low byte of the XOR of two of them is neither `0x00` nor
/// `0xFF`: the byte loops use the low byte of a mask. They are small on
/// purpose: each fits the immediate of one instruction (`xori` on
/// RISC-V) instead of costing a 32-bit constant per use.
const TAG_VT: u32 = 0x696;
const TAG_VF: u32 = 0x5AA;
const TAG_CT: u32 = 0x4F0;
const TAG_CF: u32 = 0x3CC;

/// The condition in its two slots, each stored from the argument.
#[inline(always)]
fn store_cond(cond: GsBool) -> (Volatile<u32>, Volatile<u32>) {
    let c = Volatile::new(cond.to_raw());
    barrier();
    let nc = Volatile::new(!cond.to_raw());
    barrier();
    (c, nc)
}

/// Value-domain "true" mask, as stored: all-ones iff `c` is `TRUE`.
#[inline(always)]
fn vt_of(c: &Volatile<u32>) -> u32 {
    mask_zero(c.get() ^ TRUE) ^ TAG_VT
}

/// Value-domain "false" mask, as stored: all-ones iff `c` is `FALSE`.
#[inline(always)]
fn vf_of(c: &Volatile<u32>) -> u32 {
    mask_zero(c.get() ^ FALSE) ^ TAG_VF
}

/// Complement-domain "true" mask, as stored: all-ones iff `nc` is not
/// the complement of `FALSE`.
#[inline(always)]
fn ct_of(nc: &Volatile<u32>) -> u32 {
    mask_nonzero(nc.get() ^ !FALSE) ^ TAG_CT
}

/// Complement-domain "false" mask, as stored: all-ones iff `nc` is not
/// the complement of `TRUE`.
#[inline(always)]
fn cf_of(nc: &Volatile<u32>) -> u32 {
    mask_nonzero(nc.get() ^ !TRUE) ^ TAG_CF
}

/// The value-domain pair is exclusive ([`Reason::Bool`]: both masks are
/// zero when the condition is not an encoding).
#[inline(always)]
fn check_value_masks(vt: &Volatile<u32>, vf: &Volatile<u32>) {
    barrier();
    if (vt.get() ^ vf.get()) != !(TAG_VT ^ TAG_VF) {
        glitch_trigger(Reason::Bool);
    }
    barrier();
}

/// The two pairs agree, mask by mask, in two forms.
#[inline(always)]
fn check_masks_agree(
    vt: &Volatile<u32>,
    vf: &Volatile<u32>,
    ct: &Volatile<u32>,
    cf: &Volatile<u32>,
) {
    barrier();
    if (vt.get() ^ ct.get()) != (TAG_VT ^ TAG_CT) {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    if (vf.get() ^ TAG_VF) != (cf.get() ^ TAG_CF) {
        glitch_trigger(Reason::Ct);
    }
    barrier();
}

/// Branchless select: `if_true` when `cond` is `TRUE`, `if_false` when it
/// is `FALSE`, handler ([`Reason::Bool`]) for anything else.
///
/// The selection is made twice: in the value domain with masks derived
/// from the condition, and on the complemented inputs with masks derived
/// again, by other formulas, from a separately stored complement of the
/// condition. The two results and the two pairs of masks are
/// cross-checked ([`Reason::Ct`]). The masks validate the condition
/// themselves, in both domains.
pub fn select_u32(cond: GsBool, if_true: u32, if_false: u32) -> u32 {
    let (c, nc) = store_cond(cond);

    let vt = Volatile::new(vt_of(&c));
    barrier();
    let vf = Volatile::new(vf_of(&c));
    check_value_masks(&vt, &vf);
    let r = Volatile::new((if_true & (vt.get() ^ TAG_VT)) | (if_false & (vf.get() ^ TAG_VF)));
    barrier();

    // complement domain: selecting among the complements gives !r
    let ct = Volatile::new(ct_of(&nc));
    barrier();
    let cf = Volatile::new(cf_of(&nc));
    barrier();
    let nr = Volatile::new((!if_true & (ct.get() ^ TAG_CT)) | (!if_false & (cf.get() ^ TAG_CF)));

    check_masks_agree(&vt, &vf, &ct, &cf);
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
    let (c, nc) = store_cond(cond);

    // each half of each domain reads its mask again
    let wide =
        |m: &Volatile<u32>, tag: u32| ((m.get() ^ tag) as u64) | (((m.get() ^ tag) as u64) << 32);
    let vt = Volatile::new(vt_of(&c));
    barrier();
    let vf = Volatile::new(vf_of(&c));
    check_value_masks(&vt, &vf);
    let r = Volatile::new((if_true & wide(&vt, TAG_VT)) | (if_false & wide(&vf, TAG_VF)));
    barrier();

    let ct = Volatile::new(ct_of(&nc));
    barrier();
    let cf = Volatile::new(cf_of(&nc));
    barrier();
    let nr = Volatile::new((!if_true & wide(&ct, TAG_CT)) | (!if_false & wide(&cf, TAG_CF)));

    check_masks_agree(&vt, &vf, &ct, &cf);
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
/// source ([`Reason::Ct`]), with masks of its own: they are derived
/// again, by other formulas, from a separately stored complement of the
/// condition, and must agree with those of the first pass. Both passes
/// count their rounds.
///
/// The three slices must have the same length. The lengths are not
/// secret, and a mismatch is a programming error that cannot be handled
/// in constant time: it calls the handler ([`Reason::Ct`]) rather than
/// panic or silently truncate.
///
/// **`if_true` and `if_false` must not overlap** (unless they are
/// empty): that also calls the handler ([`Reason::Ct`]). Two alternatives
/// are never the same bytes in an honest call, while one flipped bit in
/// the address of the decoy, or in the register number of the move that
/// passes it, is enough to make it the real thing: both "alternatives"
/// are then the secret, and every check on the selection agrees.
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
    // LEVEL: max
    let kept_true = Volatile::new(address(if_true));
    let kept_false = Volatile::new(address(if_false));
    let (c, nc) = store_cond(cond);

    let len = out.len();
    check_len(if_true.len(), len);
    check_len(if_false.len(), len);
    check_apart(if_true, if_false);

    // Pass 1: the selection, with the value-domain masks.
    let vt = Volatile::new(vt_of(&c));
    barrier();
    let vf = Volatile::new(vf_of(&c));
    check_value_masks(&vt, &vf);
    let mut rounds = Rounds::new();
    for ((o, t), f) in out.iter_mut().zip(if_true).zip(if_false) {
        *o = (read_u8(t) & (vt.get() ^ TAG_VT) as u8) | (read_u8(f) & (vf.get() ^ TAG_VF) as u8);
        rounds.next();
    }
    rounds.verify(len);
    barrier();

    // LEVEL: max
    check_kept(if_true, &kept_true);
    check_kept(if_false, &kept_false);

    // Pass 2: read back. Every byte must equal the source that the
    // complement-domain masks designate.
    let ct = Volatile::new(ct_of(&nc));
    barrier();
    let cf = Volatile::new(cf_of(&nc));
    barrier();
    let mut bad = Volatile::new(0u8);
    let mut rounds = RoundsDown::new();
    for ((o, t), f) in out.iter().zip(if_true).zip(if_false) {
        let o = read_u8(o);
        bad.set(
            bad.get()
                | ((o ^ read_u8(t)) & (ct.get() ^ TAG_CT) as u8)
                | ((o ^ read_u8(f)) & (cf.get() ^ TAG_CF) as u8),
        );
        rounds.next();
    }
    rounds.verify(out.len());
    check_clean(&bad);
    check_masks_agree(&vt, &vf, &ct, &cf);
}

/// Constant-time conditional copy: copies `src` into `dst` when `cond` is
/// `TRUE`, leaves `dst` unchanged when it is `FALSE` ([`Reason::Bool`]
/// for anything else). Every byte of `dst` is read and rewritten in both
/// cases.
///
/// Same construction and same length rule as [`select_bytes`]: the
/// second pass, with its own masks, checks that every byte of `dst`
/// equals the source when copying ([`Reason::Ct`]). When not copying it
/// has nothing to compare `dst` with; what it then verifies is that both
/// pairs of masks say so.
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
    // LEVEL: max
    let kept_src = Volatile::new(address(src));
    let (c, nc) = store_cond(cond);

    let len = dst.len();
    check_len(src.len(), len);

    // Pass 1: the copy, with the value-domain masks.
    let vt = Volatile::new(vt_of(&c));
    barrier();
    let vf = Volatile::new(vf_of(&c));
    check_value_masks(&vt, &vf);
    let mut rounds = Rounds::new();
    for (d, s) in dst.iter_mut().zip(src) {
        let old = read_u8(d);
        *d = (read_u8(s) & (vt.get() ^ TAG_VT) as u8) | (old & (vf.get() ^ TAG_VF) as u8);
        rounds.next();
    }
    rounds.verify(len);
    barrier();

    // LEVEL: max
    check_kept(src, &kept_src);

    // Pass 2: read back, with the complement-domain masks. When copying,
    // every byte must equal the source.
    let ct = Volatile::new(ct_of(&nc));
    barrier();
    let cf = Volatile::new(cf_of(&nc));
    barrier();
    let mut bad = Volatile::new(0u8);
    let mut rounds = RoundsDown::new();
    for (d, s) in dst.iter().zip(src) {
        let now = read_u8(d);
        bad.set(bad.get() | ((now ^ read_u8(s)) & (ct.get() ^ TAG_CT) as u8));
        rounds.next();
    }
    rounds.verify(dst.len());
    check_clean(&bad);
    check_masks_agree(&vt, &vf, &ct, &cf);
}

/// Address of a source, as it is now in the registers.
#[inline(always)]
fn address(source: &[u8]) -> usize {
    core::hint::black_box(source.as_ptr()) as usize
}

/// LEVEL: max. A source pointer is still what it was on entry, where its
/// address was put aside in a volatile slot: a pointer register
/// corrupted while the first pass runs (model d: one flipped bit moves
/// the decoy pointer onto another secret) would otherwise serve both
/// passes, which then agree. Closes no single skip or instruction bit
/// flip. One slot (4 bytes of stack), one guard and about 5 instructions
/// per source.
#[inline(always)]
fn check_kept(source: &[u8], kept: &Volatile<usize>) {
    barrier();
    if address(source) != kept.get() {
        glitch_trigger(Reason::Ct);
    }
    barrier();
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

/// The two alternatives of a selection must not overlap: see
/// [`select_bytes`]. The lengths are equal when this is called, and two
/// empty slices never overlap.
#[inline(always)]
fn check_apart(x: &[u8], y: &[u8]) {
    // The black box makes each call re-read the pointers where they live
    // now, instead of reusing an earlier comparison.
    let px = core::hint::black_box(x.as_ptr()) as usize;
    let py = core::hint::black_box(y.as_ptr()) as usize;
    // `x` starts inside `y`, or `y` starts inside `x`: two separate
    // guards (see `check_clean`).
    if px.wrapping_sub(py) < y.len() {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    if py.wrapping_sub(px) < x.len() {
        glitch_trigger(Reason::Ct);
    }
    barrier();
}

/// End of a select/copy: the read-back found no difference.
///
/// Separate guards, each behind its own barrier. They must not be
/// written as one `if a || b`: a compiler is free to evaluate that as a
/// single conditional-compare chain ending in ONE branch (Thumb-2 does,
/// at `-O3`), and skipping that one instruction then defeats every test
/// of the chain.
fn check_clean(bad: &Volatile<u8>) {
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
        check_clean(&Volatile::new(0x10));
    }

    #[test]
    fn clean() {
        panic_on_glitch();
        check_clean(&Volatile::new(0));
    }

    #[test]
    fn mask_pairs() {
        panic_on_glitch();
        for (cond, t, f) in [(TRUE, u32::MAX, 0), (FALSE, 0, u32::MAX)] {
            let (c, nc) = (Volatile::new(cond), Volatile::new(!cond));
            assert_eq!(vt_of(&c) ^ TAG_VT, t);
            assert_eq!(vf_of(&c) ^ TAG_VF, f);
            assert_eq!(ct_of(&nc) ^ TAG_CT, t);
            assert_eq!(cf_of(&nc) ^ TAG_CF, f);
            let (vt, vf) = (Volatile::new(vt_of(&c)), Volatile::new(vf_of(&c)));
            let (ct, cf) = (Volatile::new(ct_of(&nc)), Volatile::new(cf_of(&nc)));
            check_value_masks(&vt, &vf);
            barrier();
            check_masks_agree(&vt, &vf, &ct, &cf);
        }
        // a mask read from the slot of another one is not a mask
        let tags = [TAG_VT, TAG_VF, TAG_CT, TAG_CF];
        for (i, a) in tags.iter().enumerate() {
            for b in &tags[i + 1..] {
                let low = (a ^ b) as u8;
                assert!(low != 0 && low != 0xFF);
                assert!(*a < 0x800 && *b < 0x800);
            }
        }
    }

    /// The two masks of the value domain swapped: exclusive, but not what
    /// the complement domain derived.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn masks_swapped() {
        panic_on_glitch();
        let nc = Volatile::new(!FALSE);
        let vt = Volatile::new(u32::MAX ^ TAG_VT);
        let vf = Volatile::new(TAG_VF);
        check_value_masks(&vt, &vf);
        let (ct, cf) = (Volatile::new(ct_of(&nc)), Volatile::new(cf_of(&nc)));
        check_masks_agree(&vt, &vf, &ct, &cf);
    }

    #[test]
    #[should_panic(expected = "glitch: Bool")]
    fn mask_in_the_wrong_slot() {
        panic_on_glitch();
        // the "false" mask of a FALSE condition, stored in the "true" slot
        let vt = Volatile::new(u32::MAX ^ TAG_VF);
        let vf = Volatile::new(TAG_VF);
        check_value_masks(&vt, &vf);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn word_copies_inconsistent() {
        panic_on_glitch();
        // the second operand stored in both value-domain slots
        let (va, vb) = (Volatile::new(7), Volatile::new(7));
        let (na, nb) = (Volatile::new(!8), Volatile::new(!7));
        let _ = eq_words(&va, &vb, &na, &nb, 0);
    }

    #[test]
    fn reference_word() {
        panic_on_glitch();
        static TOKEN: RefU32 = RefU32::new(0x0403_0201);
        assert_eq!(TOKEN.eq(0x0403_0201), GsBool::TRUE);
        assert_eq!(TOKEN.eq(0x0403_0200), GsBool::FALSE);
        assert_eq!(TOKEN.eq(0), GsBool::FALSE);
        for v in [0, 1, u32::MAX, REF_TAG, !REF_TAG] {
            let r = RefU32::new(v);
            assert_eq!(r.eq(v), GsBool::TRUE);
            assert_eq!(r.eq(!v), GsBool::FALSE);
            for bit in 0..32 {
                assert_eq!(r.eq(v ^ (1 << bit)), GsBool::FALSE);
            }
        }
    }

    /// What a corrupted pointer reads in erased memory: zero twice.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn reference_word_erased() {
        panic_on_glitch();
        let erased = RefU32 {
            value: Volatile::new(0),
            check: Volatile::new(0),
        };
        let _ = erased.eq(0);
    }

    /// A plain word next to its plain complement is not a reference.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn reference_word_untagged() {
        panic_on_glitch();
        let other = RefU32 {
            value: Volatile::new(5),
            check: Volatile::new(!5),
        };
        let _ = other.eq(5);
    }

    #[test]
    fn reference_bytes() {
        panic_on_glitch();
        static PIN: RefBytes<4> = RefBytes::new(*b"1234");
        assert_eq!(RefBytes::<4>::LEN, 4);
        assert_eq!(PIN.eq(b"1234"), GsBool::TRUE);
        assert_eq!(PIN.eq(b"1235"), GsBool::FALSE);
        assert_eq!(PIN.eq(b"0234"), GsBool::FALSE);
        assert_eq!(PIN.eq(b"123"), GsBool::FALSE);
        assert_eq!(PIN.eq(b"12345"), GsBool::FALSE);
        assert_eq!(PIN.eq(b""), GsBool::FALSE);
        assert_eq!(PIN.eq(&[0; 4]), GsBool::FALSE);
        assert_eq!(PIN.eq(&[0xFF; 4]), GsBool::FALSE);
        assert_eq!(RefBytes::new([]).eq(b""), GsBool::TRUE);
        assert_eq!(RefBytes::new([]).eq(b"1"), GsBool::FALSE);
        // every single differing bit, at every position
        let value = [0x5Au8, 0, 0xFF, 0xA5, 1, 2, 3, 4, 5];
        let reference = RefBytes::new(value);
        for i in 0..value.len() {
            for bit in 0..8 {
                let mut other = value;
                assert_eq!(reference.eq(&other), GsBool::TRUE);
                other[i] ^= 1 << bit;
                assert_eq!(reference.eq(&other), GsBool::FALSE);
            }
        }
    }

    /// What a corrupted pointer reads in erased memory, with the
    /// candidate that equals it.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn reference_bytes_erased() {
        panic_on_glitch();
        let erased = RefBytes::<4> {
            len: Volatile::new(0),
            value: [0; 4],
            check: [0; 4],
            nlen: Volatile::new(0),
        };
        let _ = erased.eq(&[0; 4]);
    }

    /// The same, were the lengths intact: the two passes disagree.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn reference_bytes_without_complement() {
        panic_on_glitch();
        let mut broken = RefBytes::new([0xFFu8; 4]);
        broken.check = [0xFF; 4];
        let _ = broken.eq(&[0xFF; 4]);
    }

    /// The candidate is the reference itself.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn reference_bytes_same_buffer() {
        panic_on_glitch();
        let reference = RefBytes::new(*b"1234");
        let _ = compare_ref(&reference.value, &reference.value, &reference.value);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn reference_bytes_wrong_length() {
        panic_on_glitch();
        let mut broken = RefBytes::new(*b"1234");
        broken.nlen = Volatile::new(!(5 ^ LEN_TAG));
        let _ = broken.eq(b"1234");
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn select_bytes_same_source() {
        panic_on_glitch();
        let key = [7u8; 4];
        select_bytes(GsBool::FALSE, &mut [0; 4], &key, &key);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn select_bytes_overlapping_sources() {
        panic_on_glitch();
        let keys = [7u8; 6];
        select_bytes(GsBool::TRUE, &mut [0; 4], &keys[2..], &keys[..4]);
    }

    #[test]
    fn select_bytes_adjacent_sources() {
        panic_on_glitch();
        let keys = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut out = [0u8; 4];
        select_bytes(GsBool::TRUE, &mut out, &keys[..4], &keys[4..]);
        assert_eq!(out, [1, 2, 3, 4]);
        select_bytes(GsBool::FALSE, &mut out, &keys[..4], &keys[4..]);
        assert_eq!(out, [5, 6, 7, 8]);
        select_bytes(GsBool::FALSE, &mut out, &keys[4..], &keys[..4]);
        assert_eq!(out, [1, 2, 3, 4]);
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
