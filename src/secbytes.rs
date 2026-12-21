//! Integrity-protected byte strings: a reference (PIN, MAC, hash) or a
//! candidate kept with a check copy.

use core::fmt;

use crate::ct::compare;
use crate::gsbool::{GsBool, mask_nonzero};
use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier, read_u8};

/// Start value of the accumulator of `verify`. Neither `0` nor `!0`, low
/// byte clear for the accumulated differences.
const ACC: u32 = 0x5A3C_9600;
/// One round, above the difference byte.
const ROUND: u32 = 0x100;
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
/// # `eq` or `eq_bytes`
///
/// **Where your code reads the candidate from its source, read it with
/// [`from_fn`](Self::from_fn) and compare with [`eq`](Self::eq); where it
/// is handed to you in a buffer, compare with
/// [`eq_bytes`](Self::eq_bytes).** The difference is the candidate: a
/// plain buffer is unprotected for as long as it lives, and one faulted
/// store while it is filled, or one corrupted pointer to it, is compared
/// honestly. The fault campaign measures both (`campaign/README.md`,
/// "The candidate of a comparison"): the protected candidate costs about
/// 2 % of code and time and closes most of the single faults that the
/// plain buffer lets through.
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

    /// Check that every byte still has its check copy
    /// ([`Reason::SecVal`] otherwise). For data at rest:
    /// [`eq`](Self::eq) does not need it.
    ///
    /// The differences `(value[i] + 0x5B) ^ check[i]` are ORed into a
    /// tagged accumulator that also counts the rounds, and the result is
    /// compared with what `N` intact rounds give: a skipped round, a loop
    /// cut short and a word loaded from the wrong place all fail.
    pub fn verify(&self) {
        let mut acc = Volatile::new(ACC);
        for (v, c) in self.value.iter().zip(self.check.iter()) {
            let d = check_of(read_u8(v)) ^ read_u8(c);
            acc.set((acc.get() | d as u32).wrapping_add(ROUND));
        }
        barrier();
        if acc.get() != ACC.wrapping_add((N as u32).wrapping_mul(ROUND)) {
            glitch_trigger(Reason::SecVal);
        }
        barrier();
    }

    /// Hardened, constant-time equality with another protected byte
    /// string, which must be a **different object** (a candidate against
    /// its reference): comparing a `SecBytes` with itself is what a
    /// corrupted pointer argument produces, and calls the handler
    /// ([`Reason::Ct`]).
    ///
    /// Two independent loops, as in [`ct::eq`](crate::ct::eq): forward
    /// over the **value** copies, then backward over the **check**
    /// copies. Each accumulator counts its rounds in the same word as the
    /// differences it collects and must reach the value that `N` rounds
    /// give (`N` is a constant of the code here, not an argument); each
    /// is materialized without a branch, and the two materialized words
    /// are cross-checked ([`Reason::Ct`]). The second pass reads
    /// different memory from the first: this is what catches a reference
    /// pointer that designates something else (see the type
    /// documentation).
    pub fn eq(&self, other: &Self) -> GsBool {
        if core::ptr::eq(self, other) && N != 0 {
            glitch_trigger(Reason::Ct);
        }
        let pair = |x: Option<&u8>, y: Option<&u8>| match (x, y) {
            (Some(x), Some(y)) => read_u8(x) ^ read_u8(y),
            _ => 0xFF,
        };
        compare(
            N,
            N,
            0,
            |i| pair(self.value.get(i), other.value.get(i)),
            |j| pair(self.check.get(j), other.check.get(j)),
        )
    }

    /// [`eq`](Self::eq) with a candidate that already sits in a plain
    /// buffer (see the type documentation for the choice): the first pass
    /// compares it with the value copy, the second pass (its bytes read
    /// again) with the check copy. A candidate that is not
    /// `N` bytes long is different, whatever it holds: an empty or
    /// truncated slice never compares equal.
    ///
    /// ```
    /// use glitchshield::SecBytes;
    ///
    /// static STORED_PIN: SecBytes<4> = SecBytes::new(*b"1234");
    ///
    /// STORED_PIN.eq_bytes(b"1234").assert_true();
    /// STORED_PIN.eq_bytes(b"0000").assert_false();
    /// STORED_PIN.eq_bytes(b"").assert_false();
    /// ```
    pub fn eq_bytes(&self, candidate: &[u8]) -> GsBool {
        let mismatch = mask_nonzero((candidate.len() ^ N) as u32) as u8;
        compare(
            N,
            N,
            mismatch,
            |i| match (self.value.get(i), candidate.get(i)) {
                (Some(x), Some(y)) => read_u8(x) ^ read_u8(y),
                _ => 0xFF,
            },
            |j| match (self.check.get(j), candidate.get(j)) {
                (Some(c), Some(y)) => read_u8(c) ^ check_of(read_u8(y)),
                _ => 0xFF,
            },
        )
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
