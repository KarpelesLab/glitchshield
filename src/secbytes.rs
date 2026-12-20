//! Integrity-protected byte strings: a reference (PIN, MAC, hash) or a
//! candidate kept with a check copy.

use core::fmt;

use crate::gsbool::{GsBool, dual_masks, mask_nonzero, mask_zero};
use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier, read_u8};

/// Start value of the forward accumulators. Neither `0` nor `!0`, low
/// byte clear for the accumulated differences.
const ACC: u32 = 0x5A3C_9600;
/// One round, above the difference byte.
const ROUND: u32 = 0x100;
/// Start value of the backward accumulator of the comparison. Not the
/// complement of [`ACC`], and no simple function of it: the constants of
/// the two passes are then materialized separately, and one corrupted
/// immediate cannot move the "equal" value of both.
const NACC: u32 = 0x93C6_A5FF;
/// Start value of the backward accumulator of `verify`.
const SUM: u32 = 0xA5C3_69F0;
/// What one intact byte pair adds to it, on top of the pair's own
/// constant difference.
const PAIR: u32 = 0x0001_0000;
/// The check copy of a byte is `byte + TWEAK` (wrapping). Odd, so that
/// the relation is not symmetric: see the type documentation.
const TWEAK: u8 = 0x5B;

/// Check copy of a byte.
#[inline(always)]
const fn check_of(byte: u8) -> u8 {
    byte.wrapping_add(TWEAK)
}

/// A byte string of `N` bytes stored twice (the bytes, then a check copy
/// `byte + 0x5B` of each; `2 * N` bytes, no padding), for the
/// two operands of a sensitive comparison: the **reference** (stored PIN,
/// expected MAC or hash) and the **candidate** read from the outside.
///
/// # Why
///
/// [`ct::eq`](crate::ct::eq) hardens the comparison of two buffers. It
/// cannot know whether the buffers it is given are the right ones:
///
/// * one corrupted instruction in the caller (the `lui` / `addi` pair
///   that builds the address of the reference, or the register that
///   carries it) makes the reference pointer designate other memory. If
///   that memory holds a predictable value (erased flash, zeroed RAM),
///   the candidate equal to that value is accepted;
/// * one corrupted store while the candidate is read from its source
///   changes the candidate itself.
///
/// [`eq`](Self::eq) costs about what `ct::eq` costs and uses the
/// redundancy of the operands as its two domains: the first pass
/// compares the value copies, the second pass the check copies, and the
/// two results must agree ([`Reason::Ct`]). Memory that a corrupted
/// pointer designates only passes if it holds the candidate *and*, `N`
/// bytes further, its check copy; a candidate with one corrupted byte in
/// one copy is detected, not compared.
///
/// The check copy is not the plain complement that the integer types of
/// this crate use: with `!value`, the check copy followed by the value
/// would be a valid pair again (for the complemented string), and a
/// pointer displaced by `N` bytes finds exactly that wherever two copies
/// of a `SecBytes` are adjacent in memory. `x -> x + 0x5B` applied twice
/// never gives `x` back.
///
/// ```
/// use glitchshield::{SecBytes, gs_if};
///
/// static STORED_PIN: SecBytes<4> = SecBytes::new(*b"1234");
///
/// // each byte is read twice from its source (here: a closure standing
/// // for an input register)
/// let typed = *b"1234";
/// let candidate = SecBytes::<4>::from_fn(|i| typed[i]);
///
/// let ok = STORED_PIN.eq(&candidate);
/// gs_if!((ok) {
///     ok.assert_true();
///     // ...
/// } else {
///     ok.assert_false();
/// });
/// # ok.assert_true();
/// ```
///
/// The comparison is constant-time in the contents; the length is part
/// of the type.
///
/// A candidate that already sits in a plain buffer is compared with
/// [`eq_bytes`](Self::eq_bytes), which makes the protected copy itself.
/// Prefer [`from_fn`](Self::from_fn) at the place where the bytes enter
/// the device: a plain buffer is unprotected for as long as it lives.
pub struct SecBytes<const N: usize> {
    /// The bytes.
    value: [u8; N],
    /// Their check copies (`byte + TWEAK`).
    check: [u8; N],
}

impl<const N: usize> SecBytes<N> {
    /// A protected copy of `bytes`. `const`, so it can initialize a
    /// `static` or a `const`: this is the constructor for a reference
    /// known at build time.
    pub const fn new(bytes: [u8; N]) -> Self {
        let mut check = [0u8; N];
        let mut i = 0;
        while i < N {
            check[i] = check_of(bytes[i]);
            i += 1;
        }
        Self {
            value: bytes,
            check,
        }
    }

    /// Acquire `N` bytes from `source`, which is called **twice** for
    /// each index: once, in ascending order, for the value copy, then
    /// again, in descending order, for the check copy.
    ///
    /// This is the constructor for a candidate entering the device (bytes
    /// of an input register, of a receive buffer): one faulted read, one
    /// faulted store or a loop cut short leaves two copies that disagree,
    /// which [`eq`](Self::eq) and [`verify`](Self::verify) detect.
    /// Nothing is checked here. `source` must return the same byte both
    /// times; a source that cannot be read twice (a FIFO) has to be
    /// drained into a buffer first.
    ///
    /// ```
    /// use glitchshield::SecBytes;
    ///
    /// let rx = [0xDE, 0xAD, 0xBE, 0xEF];
    /// let mac = SecBytes::<4>::from_fn(|i| rx[i]);
    /// mac.eq_bytes(&[0xDE, 0xAD, 0xBE, 0xEF]).assert_true();
    /// ```
    pub fn from_fn(mut source: impl FnMut(usize) -> u8) -> Self {
        // Not a valid pair anywhere until both passes have run.
        let mut s = Self {
            value: [0u8; N],
            check: [0u8; N],
        };
        for (i, byte) in s.value.iter_mut().enumerate() {
            *byte = source(i);
        }
        barrier();
        for (i, byte) in s.check.iter_mut().enumerate().rev() {
            *byte = check_of(source(i));
        }
        barrier();
        s
    }

    /// Number of bytes (`N`).
    #[allow(clippy::len_without_is_empty)]
    pub const fn len(&self) -> usize {
        N
    }

    /// Check that every byte still has its check copy, twice and in two
    /// different forms ([`Reason::SecVal`] otherwise). For data at rest:
    /// [`eq`](Self::eq) does not need it.
    ///
    /// 1. forward: the differences `(value[i] + 0x5B) ^ check[i]` are
    ///    ORed into a tagged accumulator that also counts the rounds;
    /// 2. backward, on bytes that are read again: `check[i] - value[i]`
    ///    (as a byte), which is `0x5B` for an intact pair, is summed
    ///    with a per-round constant.
    ///
    /// Each accumulator is compared with the value that `N` intact
    /// rounds give: a skipped round, a loop cut short and a word loaded
    /// from the wrong place all fail.
    pub fn verify(&self) {
        let mut acc = Volatile::new(ACC);
        for (v, c) in self.value.iter().zip(self.check.iter()) {
            let d = check_of(read_u8(v)) ^ read_u8(c);
            acc.set((acc.get() | d as u32).wrapping_add(ROUND));
        }
        barrier();
        if acc.get() != Self::EQUAL {
            glitch_trigger(Reason::SecVal);
        }
        barrier();
        let mut sum = Volatile::new(SUM);
        for (v, c) in self.value.iter().zip(self.check.iter()).rev() {
            let pair = read_u8(c).wrapping_sub(read_u8(v)) as u32;
            sum.set(sum.get().wrapping_sub(pair).wrapping_sub(PAIR));
        }
        barrier();
        if sum.get() != SUM.wrapping_sub((N as u32).wrapping_mul(PAIR + TWEAK as u32)) {
            glitch_trigger(Reason::SecVal);
        }
        barrier();
    }

    /// What the forward accumulator holds after `N` rounds without a
    /// difference.
    const EQUAL: u32 = ACC.wrapping_add((N as u32).wrapping_mul(ROUND));
    /// Same for the backward accumulator of [`eq`](Self::eq).
    const NEQUAL: u32 = NACC.wrapping_sub((N as u32).wrapping_mul(ROUND));

    /// Hardened, constant-time equality with another protected byte
    /// string, which must be a **different object** (a candidate against
    /// its reference): comparing a `SecBytes` with itself is what a
    /// corrupted pointer argument produces, and calls the handler
    /// ([`Reason::Ct`]), as [`ct::eq_distinct`](crate::ct::eq_distinct)
    /// does.
    ///
    /// Two independent loops, as in [`ct::eq`](crate::ct::eq): forward
    /// over the **value** copies (`diff |= a[i] ^ b[i]`), then backward
    /// over the **check** copies (`ndiff &= !(ca[i] ^ cb[i])`). Each
    /// accumulator counts its rounds in the same word as the differences
    /// it collects, each is materialized without a branch, and the two
    /// materialized words are cross-checked ([`Reason::Ct`]). The second
    /// pass reads different memory from the first: this is what catches a
    /// reference pointer that designates something else (see the type
    /// documentation).
    pub fn eq(&self, other: &Self) -> GsBool {
        // LEVEL: standard (single faults: reference pointer, pointer
        // argument, candidate store)
        if core::ptr::eq(self, other) && N != 0 {
            glitch_trigger(Reason::Ct);
        }
        let mut diff = Volatile::new(ACC);
        for (a, b) in self.value.iter().zip(other.value.iter()) {
            let d = read_u8(a) ^ read_u8(b);
            diff.set((diff.get() | d as u32).wrapping_add(ROUND));
        }
        barrier();
        let mut ndiff = Volatile::new(NACC);
        for (ca, cb) in self.check.iter().zip(other.check.iter()).rev() {
            let nd = !(read_u8(ca) ^ read_u8(cb));
            ndiff.set((ndiff.get() & (nd as u32 | !0xFF)).wrapping_sub(ROUND));
        }
        barrier();
        dual_masks(
            || mask_zero(diff.get() ^ Self::EQUAL),
            || mask_nonzero(ndiff.get() ^ Self::NEQUAL),
            Reason::Ct,
        )
    }

    /// [`eq`](Self::eq) with a candidate held in a plain buffer, which
    /// must not be the storage of `self`: a protected copy of `candidate`
    /// is made first (each byte read twice).
    ///
    /// ```
    /// use glitchshield::SecBytes;
    ///
    /// static STORED_PIN: SecBytes<4> = SecBytes::new(*b"1234");
    ///
    /// STORED_PIN.eq_bytes(b"1234").assert_true();
    /// STORED_PIN.eq_bytes(b"0000").assert_false();
    /// ```
    pub fn eq_bytes(&self, candidate: &[u8; N]) -> GsBool {
        let copy = Self::from(candidate);
        self.eq(&copy)
    }

    /// Flip bits of one stored byte (fault simulation in this crate's
    /// tests): the value copy for `index < N`, else the check copy.
    #[cfg(test)]
    pub(crate) fn flip_raw(&mut self, index: usize, mask: u8) {
        if index < N {
            self.value[index] ^= mask;
        } else {
            self.check[index - N] ^= mask;
        }
    }
}

impl<const N: usize> From<&[u8; N]> for SecBytes<N> {
    /// Run-time constructor from a plain buffer: each byte is read
    /// twice, once per copy.
    fn from(bytes: &[u8; N]) -> Self {
        let mut s = Self {
            value: [0u8; N],
            check: [0u8; N],
        };
        for (dst, src) in s.value.iter_mut().zip(bytes.iter()) {
            *dst = read_u8(src);
        }
        barrier();
        for (dst, src) in s.check.iter_mut().zip(bytes.iter()).rev() {
            *dst = check_of(read_u8(src));
        }
        barrier();
        s
    }
}

impl<const N: usize> fmt::Debug for SecBytes<N> {
    /// Prints the length only: the content is typically a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecBytes<{N}>(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::panic_on_glitch;

    static REFERENCE: SecBytes<4> = SecBytes::new(*b"1234");

    #[test]
    fn compare() {
        panic_on_glitch();
        REFERENCE.verify();
        assert_eq!(REFERENCE.len(), 4);
        let right = SecBytes::<4>::from_fn(|i| b"1234"[i]);
        let wrong = SecBytes::<4>::from_fn(|i| b"1235"[i]);
        assert_eq!(REFERENCE.eq(&right), GsBool::TRUE);
        assert_eq!(REFERENCE.eq(&wrong), GsBool::FALSE);
        assert_eq!(REFERENCE.eq_bytes(b"1234"), GsBool::TRUE);
        assert_eq!(REFERENCE.eq_bytes(b"0234"), GsBool::FALSE);
        assert_eq!(REFERENCE.eq_bytes(&[0; 4]), GsBool::FALSE);
        assert_eq!(REFERENCE.eq_bytes(&[0xFF; 4]), GsBool::FALSE);
        let other = SecBytes::from(b"0000");
        other.verify();
        assert_eq!(REFERENCE.eq(&other), GsBool::FALSE);
        let empty = SecBytes::<0>::new([]);
        empty.verify();
        assert_eq!(empty.eq_bytes(&[]), GsBool::TRUE);
        assert_eq!(std::format!("{REFERENCE:?}"), "SecBytes<4>(..)");
    }

    #[test]
    fn from_fn_reads_each_byte_twice() {
        panic_on_glitch();
        let mut reads = [0u8; 4];
        let s = SecBytes::<4>::from_fn(|i| {
            reads[i] += 1;
            i as u8
        });
        assert_eq!(reads, [2; 4]);
        assert_eq!(s.eq_bytes(&[0, 1, 2, 3]), GsBool::TRUE);
    }

    /// The second pass of `verify` alone (the first one skipped) rejects
    /// a single corrupted byte, and all-zero or all-ones memory.
    #[test]
    fn verify_second_pass_alone() {
        fn second_pass(value: &[u8], check: &[u8]) -> bool {
            let mut sum = SUM;
            for (v, c) in value.iter().zip(check) {
                sum = sum
                    .wrapping_sub(c.wrapping_sub(*v) as u32)
                    .wrapping_sub(PAIR);
            }
            sum == SUM.wrapping_sub(value.len() as u32 * (PAIR + TWEAK as u32))
        }
        assert!(second_pass(&[1, 2, 3], &[0x5C, 0x5D, 0x5E]));
        assert!(!second_pass(&[1, 2, 3], &[0x5C, 0x5D, 0x5D]));
        assert!(!second_pass(&[0; 4], &[0; 4]));
        assert!(!second_pass(&[0xFF; 4], &[0xFF; 4]));
    }

    #[test]
    #[should_panic(expected = "glitch: SecVal")]
    fn unstable_source() {
        panic_on_glitch();
        let mut calls = 0u8;
        let s = SecBytes::<4>::from_fn(|_| {
            calls += 1;
            calls
        });
        s.verify();
    }

    /// One corrupted store while the candidate was read: the copy that
    /// now equals the reference does not make the candidate right.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn candidate_with_one_corrupted_copy() {
        panic_on_glitch();
        let mut candidate = SecBytes::from(b"1239");
        candidate.flip_raw(3, b'9' ^ b'4');
        let _ = REFERENCE.eq(&candidate);
    }

    #[test]
    #[should_panic(expected = "glitch: SecVal")]
    fn corrupted_value_byte() {
        panic_on_glitch();
        let mut s = SecBytes::new(*b"1234");
        s.flip_raw(2, 0x10);
        s.verify();
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn corrupted_check_byte() {
        panic_on_glitch();
        let mut s = SecBytes::new(*b"1234");
        s.flip_raw(4, 0x01);
        let _ = REFERENCE.eq(&s);
    }

    /// What a reference pointer that designates erased memory reads.
    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn zero_memory_is_not_a_reference() {
        panic_on_glitch();
        let zeroed = SecBytes::<4> {
            value: [0; 4],
            check: [0; 4],
        };
        let _ = zeroed.eq_bytes(&[0; 4]);
    }

    /// Two adjacent copies and a pointer displaced by `N`: the check
    /// copy followed by the next value copy is never a valid pair.
    #[test]
    fn displaced_view_is_not_a_pair() {
        for x in 0..=255u8 {
            assert_ne!(check_of(check_of(x)), x);
        }
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn compared_with_itself() {
        panic_on_glitch();
        let _ = REFERENCE.eq(&REFERENCE);
    }
}
