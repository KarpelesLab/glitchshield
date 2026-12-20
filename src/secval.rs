//! Integrity-protected secure values.
//!
//! A value is stored together with its bitwise complement in a
//! double-width word (low half = value, high half = `!value`). Any
//! corruption of the storage breaks that invariant and triggers the
//! handler ([`Reason::SecVal`]) at the next access. The storage is
//! volatile, so the checks are never optimized away.
//!
//! The same API exists at three widths: [`SecU32`], [`SecU64`] and
//! [`SecUsize`]. A narrower value (a byte, a 16-bit field) goes in a
//! [`SecU32`].
//!
//! The two halves are two domains, and every operation works in both:
//! what is computed from the value half never meets what is computed
//! from the complement half until the result is used. A corrupted half
//! therefore does not need to be looked for before each operation: it
//! makes the two domains disagree where the value is decoded or where
//! it would change a decision, and that is where it is refused.
//!
//! * `verify()` checks the invariant (`value ^ complement == !0`).
//! * `get()` verifies then decodes. The result is a plain, unprotected
//!   integer: prefer the hardened comparisons below, which return a
//!   [`GsBool`], to `get()` followed by `==` / `<`.
//! * `eq` / `lt` / `le` / `gt` / `ge` decide twice, the second time on
//!   the complemented halves (`a < b` is evaluated as `!a > !b`), and
//!   cross-check the two decisions ([`Reason::SecVal`]): a corrupted
//!   operand that would change the answer is refused, one that does not
//!   is not looked for. No comparison instruction decides: an equality
//!   is the zero test of a difference, an ordering the borrow of a
//!   subtraction, both turned into masks by arithmetic.
//! * `in_range` is the canonical overflow-safe bounds check, evaluated
//!   in both domains.
//! * `+=`, `-=`, `^=`, `&=`, `|=`, `inc` and `dec` compute the result in
//!   the value domain from the value halves only and in the complement
//!   domain from the complement halves only, and store the two
//!   independent results as the new value/complement pair. Nothing is
//!   checked: a corrupted operand, or a fault in one of the two
//!   computations, leaves a pair that is not a value. `+=`, `-=`, `inc`
//!   and `dec` wrap modulo the width.
//!
//! The right-hand side of every one of them is either a plain integer or
//! a reference to a protected value ([`SecOperand`]): `tries.eq(0)`,
//! `tries.lt(&MAX_TRIES)`, `offset += 8`, `total += &part`.

use core::fmt;
use core::ops;

use crate::gsbool::{GsBool, dual_mask, dual_select, dual_zero, sel_complement, sel_value};
use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier, opaque};

/// Double-width storage word of [`SecUsize`].
#[cfg(target_pointer_width = "16")]
type UsizeStore = u32;
/// Double-width storage word of [`SecUsize`].
#[cfg(target_pointer_width = "32")]
type UsizeStore = u64;
/// Double-width storage word of [`SecUsize`].
#[cfg(target_pointer_width = "64")]
type UsizeStore = u128;

/// Type on which the orderings of [`SecUsize`] subtract: its upper half
/// (32 bits at least) is the borrow.
#[cfg(not(target_pointer_width = "64"))]
type UsizeWide = u64;
/// Type on which the orderings of [`SecUsize`] subtract: its upper half
/// is the borrow.
#[cfg(target_pointer_width = "64")]
type UsizeWide = u128;

mod sealed {
    pub trait Sealed {}
}

/// Right-hand side of an operation on a protected integer whose value
/// type is `V`: a plain `V` (an immediate, a bound, a value that was
/// just read) or a reference to the protected type.
///
/// Both forms give the operation one operand per domain. For a protected
/// value these are its two halves; for a plain one, the value and a
/// complement that is materialized in a volatile slot of its own, so
/// that the complement-domain computation really runs on complemented
/// data.
///
/// The trait is sealed: it is implemented for `u32` and `&SecU32`,
/// `u64` and `&SecU64`, `usize` and `&SecUsize`.
pub trait SecOperand<V>: sealed::Sealed {
    /// The operand of the value domain and the one of the complement
    /// domain.
    #[doc(hidden)]
    fn halves(self) -> (V, V);
}

macro_rules! secure_value {
    ($(#[$doc:meta])* $name:ident, $vt:ty, $st:ty, $wt:ty) => {
        $(#[$doc])*
        ///
        /// `get()` returns a plain integer, which is one bit-flip away
        /// from wrong again: decide with the hardened comparisons
        /// (`eq`, `lt`, `in_range`, ... returning a [`GsBool`]) and compute
        /// in place (`+=`, `inc`, ...) instead of decoding whenever
        /// possible.
        pub struct $name(Volatile<$st>);

        impl $name {
            const SHIFT: u32 = <$vt>::BITS;

            /// Create a protected value. `const`, so it can initialize a
            /// `static` or a `const`.
            ///
            /// Being `const`, it cannot use volatile storage: the
            /// complement is derived from the single input. That is free
            /// for a compile-time constant; for a value computed at run
            /// time prefer `From` / [`set`](Self::set), which take the
            /// complement from a second copy of the argument.
            #[inline]
            pub const fn new(value: $vt) -> Self {
                Self(Volatile::new((value as $st) | ((!value as $st) << Self::SHIFT)))
            }

            /// Flip bits of the stored double-width word (fault
            /// simulation in this crate's tests).
            #[cfg(test)]
            #[allow(dead_code)] // not used at every width
            pub(crate) fn flip_raw(&mut self, mask: $st) {
                self.0.set(self.0.get() ^ mask);
            }

            /// Value half (fresh volatile read).
            #[inline(always)]
            fn lo(&self) -> $vt {
                self.0.get() as $vt
            }

            /// Complement half (fresh volatile read).
            #[inline(always)]
            fn hi(&self) -> $vt {
                (self.0.get() >> Self::SHIFT) as $vt
            }

            #[inline(always)]
            fn pack(r: $vt, cr: $vt) -> $st {
                (r as $st) | ((cr as $st) << Self::SHIFT)
            }

            /// Build from two independently computed halves, then verify.
            #[inline(always)]
            fn from_halves(r: $vt, cr: $vt) -> Self {
                Self(Volatile::new(Self::pack(r, cr)))
            }

            /// Overwrite with two independently computed halves, then
            /// verify.
            #[inline(always)]
            fn store_halves(&mut self, r: $vt, cr: $vt) {
                self.0.set(Self::pack(r, cr));
            }

            /// Check the value/complement invariant
            /// (`value ^ complement == !0`, [`Reason::SecVal`] otherwise).
            pub fn verify(&self) {
                let raw = self.0.get();
                if ((raw >> Self::SHIFT) as $vt) ^ (raw as $vt) != <$vt>::MAX {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
            }

            /// Overwrite with a new value.
            ///
            /// The argument is duplicated in a volatile slot: the value
            /// half is written from the argument, the complement half
            /// from the copy.
            pub fn set(&mut self, value: $vt) {
                let arg = Volatile::new(value);
                barrier();
                self.0.set(Self::pack(value, !arg.get()));
            }

            /// Verify, then decode to a plain (unprotected) integer.
            #[must_use]
            pub fn get(&self) -> $vt {
                self.verify();
                self.lo()
            }

            /// Verified halves of a protected right-hand side.
            #[inline(always)]
            fn sec_operand(rhs: &Self) -> ($vt, $vt) {
                let v = rhs.lo();
                barrier();
                (v, rhs.hi())
            }

            /// Value and complement of a plain right-hand side. The
            /// complement is materialized in its own volatile slot, so the
            /// complement-domain computation really runs on complemented
            /// data and cannot be folded back into the value-domain one.
            #[inline(always)]
            fn plain_operand(plain: $vt) -> ($vt, $vt) {
                let p = Volatile::new(plain);
                let np = Volatile::new(!p.get());
                barrier();
                (p.get(), np.get())
            }

            /// A difference folded to 32 bits: zero iff `x` is.
            #[inline(always)]
            fn fold(x: $vt) -> u32 {
                let w = x as u64;
                (w as u32) | ((w >> 32) as u32)
            }

            /// All-ones if `a < b`, zero otherwise, without a
            /// comparison: the borrow of `a - b`, which is the upper
            /// half of the same subtraction made on a wider type. Pure
            /// arithmetic on every target (`subs` / `sbcs` on Thumb-1,
            /// where a comparison turned into a mask is a branch and two
            /// constants shared by both domains).
            // LEVEL: standard
            #[inline(always)]
            fn below(a: $vt, b: $vt) -> u32 {
                let d = (a as $wt).wrapping_sub(b as $wt);
                opaque((d >> (<$wt>::BITS / 2)) as u32)
            }

            /// Dual-domain equality with the halves of a right-hand
            /// side: `value ^ rhs` must be zero in the value domain,
            /// `complement ^ !rhs` in the complement domain.
            #[inline(always)]
            fn decide_eq(&self, (vb, cb): ($vt, $vt)) -> GsBool {
                dual_zero(
                    || Self::fold(self.lo() ^ vb),
                    || Self::fold(self.hi() ^ cb),
                    Reason::SecVal,
                )
            }

            /// Dual-domain decision: `value` on the value halves,
            /// `complement` (the equivalent predicate on complemented
            /// operands) on the complement halves, then cross-check. The
            /// predicates return a mask (all-ones for "true").
            #[inline(always)]
            fn decide(
                &self,
                (vb, cb): ($vt, $vt),
                value: impl FnOnce($vt, $vt) -> u32,
                complement: impl FnOnce($vt, $vt) -> u32,
            ) -> GsBool {
                dual_mask(
                    || value(self.lo(), vb),
                    // fresh volatile read, complement half; runs once the
                    // value-domain result is stored
                    || complement(self.hi(), cb),
                    Reason::SecVal,
                )
            }

            /// Hardened `self == rhs`.
            ///
            /// ```
            #[doc = concat!("use glitchshield::", stringify!($name), ";")]
            ///
            #[doc = concat!("let (a, b) = (", stringify!($name), "::new(3), ", stringify!($name), "::new(7));")]
            /// a.eq(3).assert_true();
            /// a.eq(&b).assert_false();
            /// ```
            pub fn eq(&self, rhs: impl SecOperand<$vt>) -> GsBool {
                self.decide_eq(rhs.halves())
            }

            /// Dual-domain overflow-safe range check on explicit halves.
            ///
            /// Value domain: `a >= b && s <= l && a - b <= l - s`.
            /// Complement domain, on complemented operands only:
            /// `!a <= !b && !s >= !l && !(a - b) >= !(l - s)` with
            /// `!(x - y) = !x - !y - 1`.
            #[inline(always)]
            fn range_halves(
                (a, na): ($vt, $vt),
                (s, ns): ($vt, $vt),
                (b, nb): ($vt, $vt),
                (l, nl): ($vt, $vt),
                reason: Reason,
            ) -> GsBool {
                // Each ordering is a borrow (`below`), and the three
                // conditions hold when none of the opposite orderings
                // does. One estimate per domain: the "no" field of the
                // selector is the complement of the "yes" field (a
                // second evaluation would be three more subtractions
                // per domain).
                dual_select(
                    || {
                        let yes = !(Self::below(a, b)
                            | Self::below(l, s)
                            | Self::below(l.wrapping_sub(s), a.wrapping_sub(b)));
                        sel_value(yes, !yes)
                    },
                    || {
                        let yes = !(Self::below(nb, na)
                            | Self::below(ns, nl)
                            | Self::below(
                                na.wrapping_sub(nb).wrapping_sub(1),
                                nl.wrapping_sub(ns).wrapping_sub(1),
                            ));
                        sel_complement(yes, !yes)
                    },
                    reason,
                )
            }

            /// Hardened, overflow-safe range check: is the access
            /// `[self, self + size)` inside the region
            /// `[base, base + limit)`?
            ///
            /// Evaluates `addr >= base && size <= limit && addr - base <=
            /// limit - size` (never `addr + size`, which can overflow),
            /// once on the operands and once, independently, on their
            /// complements; the two decisions are cross-checked
            /// ([`Reason::SecVal`] on divergence). A zero-sized access is
            /// in range for `base <= addr <= base + limit`.
            ///
            /// ```
            #[doc = concat!("use glitchshield::", stringify!($name), ";")]
            ///
            /// // region: 16 bytes at 100
            #[doc = concat!("let addr = ", stringify!($name), "::from(110);")]
            /// addr.in_range(6, 100, 16).assert_true();
            /// addr.in_range(7, 100, 16).assert_false();
            ///
            /// // any operand can be a protected value
            #[doc = concat!("static LIMIT: ", stringify!($name), " = ", stringify!($name), "::new(16);")]
            /// addr.in_range(6, 100, &LIMIT).assert_true();
            /// ```
            pub fn in_range(
                &self,
                size: impl SecOperand<$vt>,
                base: impl SecOperand<$vt>,
                limit: impl SecOperand<$vt>,
            ) -> GsBool {
                Self::range_halves(
                    Self::sec_operand(self),
                    size.halves(),
                    base.halves(),
                    limit.halves(),
                    Reason::SecVal,
                )
            }

            /// Dual-domain computation: `value` on the value halves,
            /// `complement` (the same operation expressed on complemented
            /// operands) on the complement halves. A fault in either
            /// breaks the cross-check or the stored invariant.
            #[inline(always)]
            fn compute(
                &self,
                (vb, cb): ($vt, $vt),
                value: impl FnOnce($vt, $vt) -> $vt,
                complement: impl FnOnce($vt, $vt) -> $vt,
            ) -> ($vt, $vt) {
                let r = value(self.lo(), vb);
                barrier();
                let cr = complement(self.hi(), cb);
                (r, cr)
            }

            /// Value half without verification, for a caller that has
            /// just checked the value with a hardened comparison.
            #[allow(dead_code)] // not used at every width
            #[inline(always)]
            pub(crate) fn peek(&self) -> $vt {
                self.lo()
            }

            /// In-place signature step `rotl(self, 5) ^ rhs`, as one
            /// dual-domain computation (`!(rotl(!v, 5) ^ !p)` on the
            /// complements) and one store.
            #[allow(dead_code)] // not used at every width
            pub(crate) fn fold_in(&mut self, rhs: impl SecOperand<$vt>) {
                let (r, cr) = self.compute(
                    rhs.halves(),
                    |va, p| va.rotate_left(5) ^ p,
                    |ca, cp| !(ca.rotate_left(5) ^ cp),
                );
                self.store_halves(r, cr);
            }

            /// Wrapping in-place increment.
            pub fn inc(&mut self) {
                // !(a+1) = !a - 1
                let (r, cr) =
                    self.compute((1, 1), |va, d| va.wrapping_add(d), |ca, d| ca.wrapping_sub(d));
                self.store_halves(r, cr);
            }

            /// Wrapping in-place decrement.
            pub fn dec(&mut self) {
                // !(a-1) = !a + 1
                let (r, cr) =
                    self.compute((1, 1), |va, d| va.wrapping_sub(d), |ca, d| ca.wrapping_add(d));
                self.store_halves(r, cr);
            }
        }

        impl sealed::Sealed for $vt {}
        impl sealed::Sealed for &$name {}

        impl SecOperand<$vt> for $vt {
            #[inline(always)]
            fn halves(self) -> ($vt, $vt) {
                $name::plain_operand(self)
            }
        }

        impl SecOperand<$vt> for &$name {
            #[inline(always)]
            fn halves(self) -> ($vt, $vt) {
                $name::sec_operand(self)
            }
        }

        impl From<$vt> for $name {
            /// Run-time constructor: like [`new`](Self::new), with the
            /// complement taken from a second copy of `value` (see
            /// [`set`](Self::set)).
            fn from(value: $vt) -> Self {
                let mut s = Self::new(value);
                s.set(value);
                s
            }
        }

        impl Clone for $name {
            /// Copies the value half and the complement half
            /// independently (no re-encoding from a single decoded
            /// value): a corrupted source gives a corrupted copy.
            fn clone(&self) -> Self {
                let lo = self.lo();
                barrier();
                let hi = self.hi();
                Self::from_halves(lo, hi)
            }
        }

        impl fmt::Debug for $name {
            /// Prints the value half without verifying (and so without
            /// triggering the handler).
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.lo()).finish()
            }
        }

        // Complement-domain identities (!x = MAX - x = -x - 1); the
        // complement closures only ever see complemented operands:
        //   !(a+b) = !a + !b + 1    !(a-b) = !a - !b - 1
        //   !(a^b) = !(!a ^ !b)     !(a&b) = !a | !b     !(a|b) = !a & !b
        secure_value!(@assign $name, $vt, AddAssign, add_assign,
            "Wrapping addition",
            |a, b| a.wrapping_add(b), |ca, cb| ca.wrapping_add(cb).wrapping_add(1));
        secure_value!(@assign $name, $vt, SubAssign, sub_assign,
            "Wrapping subtraction",
            |a, b| a.wrapping_sub(b), |ca, cb| ca.wrapping_sub(cb).wrapping_sub(1));
        secure_value!(@assign $name, $vt, BitXorAssign, bitxor_assign,
            "Bitwise XOR",
            |a, b| a ^ b, |ca, cb| !(ca ^ cb));
        secure_value!(@assign $name, $vt, BitAndAssign, bitand_assign,
            "Bitwise AND",
            |a, b| a & b, |ca, cb| ca | cb);
        secure_value!(@assign $name, $vt, BitOrAssign, bitor_assign,
            "Bitwise OR",
            |a, b| a | b, |ca, cb| ca & cb);

        // `a OP b` in the value domain is `!a REV !b` in the complement
        // domain.
        // (`below(x, y)` is the mask of `x < y`.)
        secure_value!(@cmp $name, $vt, lt, "<",
            |a, b| Self::below(a, b), |ca, cb| Self::below(cb, ca));
        secure_value!(@cmp $name, $vt, le, "<=",
            |a, b| !Self::below(b, a), |ca, cb| !Self::below(ca, cb));
        secure_value!(@cmp $name, $vt, gt, ">",
            |a, b| Self::below(b, a), |ca, cb| Self::below(ca, cb));
        secure_value!(@cmp $name, $vt, ge, ">=",
            |a, b| !Self::below(a, b), |ca, cb| !Self::below(cb, ca));

    };

    (@assign $name:ident, $vt:ty, $tra:ident, $tra_fn:ident, $what:literal,
     $value:expr, $complement:expr) => {
        impl<R: SecOperand<$vt>> ops::$tra<R> for $name {
            #[doc = concat!($what, ", in place: the two independently computed")]
            /// halves are written back to `self`.
            fn $tra_fn(&mut self, rhs: R) {
                let (r, cr) = self.compute(rhs.halves(), $value, $complement);
                self.store_halves(r, cr);
            }
        }
    };

    (@cmp $name:ident, $vt:ty, $m:ident, $op:literal, $value:expr, $complement:expr) => {
        impl $name {
            #[doc = concat!("Hardened `self ", $op, " rhs`.")]
            ///
            /// Evaluated on the value halves, then independently (reversed
            /// comparison) on the complement halves; the two decisions are
            /// cross-checked.
            ///
            /// ```
            #[doc = concat!("use glitchshield::{GsBool, ", stringify!($name), "};")]
            ///
            #[doc = concat!("let (a, b) = (", stringify!($name), "::new(3), ", stringify!($name), "::new(7));")]
            #[doc = concat!("assert_eq!(a.", stringify!($m), "(&b), GsBool::from_bool(3 ", $op, " 7));")]
            #[doc = concat!("assert_eq!(b.", stringify!($m), "(3), GsBool::from_bool(7 ", $op, " 3));")]
            /// ```
            pub fn $m(&self, rhs: impl SecOperand<$vt>) -> GsBool {
                self.decide(rhs.halves(), $value, $complement)
            }
        }
    };
}

secure_value!(
    /// Integrity-protected `u32`, stored as `value | !value << 32` in a `u64`.
    ///
    /// ```
    /// use glitchshield::{SecU32, gs_if};
    ///
    /// static MAX_TRIES: SecU32 = SecU32::new(3);
    ///
    /// let mut tries = SecU32::new(0);
    /// tries.inc();
    /// tries += 1; // plain operand, both domains
    /// tries.eq(2).assert_true();
    ///
    /// // hardened ordering instead of `tries.get() < MAX_TRIES.get()`
    /// gs_if!((tries.lt(&MAX_TRIES)) {
    ///     // one more attempt allowed
    /// } else {
    ///     unreachable!();
    /// });
    /// ```
    SecU32,
    u32,
    u64,
    u64
);
secure_value!(
    /// Integrity-protected `u64`, stored as `value | !value << 64` in a `u128`.
    ///
    /// ```
    /// use glitchshield::SecU64;
    ///
    /// let mut total = SecU64::new(u32::MAX as u64);
    /// total += 1;
    /// total.eq(1 << 32).assert_true();
    /// total.gt(u32::MAX as u64).assert_true();
    /// ```
    SecU64,
    u64,
    u128,
    u128
);
secure_value!(
    /// Integrity-protected `usize` (a length, an offset, an address),
    /// stored with its complement in a word twice as wide.
    ///
    /// ```
    /// use glitchshield::SecUsize;
    ///
    /// let buf = [0u8; 32];
    /// let mut offset = SecUsize::new(0);
    /// offset += 24;
    /// // may 8 bytes be read at `offset`?
    /// offset.in_range(8, 0, buf.len()).assert_true();
    /// offset.in_range(9, 0, buf.len()).assert_false();
    /// ```
    SecUsize,
    usize,
    UsizeStore,
    UsizeWide
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::panic_on_glitch;

    /// Plain reference for the range check, in a wider type (no overflow).
    fn range_ref(addr: u128, size: u128, base: u128, limit: u128) -> bool {
        addr >= base && addr + size <= base + limit
    }

    macro_rules! width_tests {
        ($mod:ident, $name:ident, $vt:ty) => {
            mod $mod {
                use super::*;

                const SAMPLES: [$vt; 10] = [
                    0,
                    1,
                    2,
                    0x5A,
                    <$vt>::MAX,
                    <$vt>::MAX - 1,
                    <$vt>::MAX / 2,
                    <$vt>::MAX / 2 + 1,
                    <$vt>::MAX / 3,
                    0xA5,
                ];

                fn b(x: bool) -> GsBool {
                    GsBool::from_bool(x)
                }

                #[test]
                fn ops_match_plain() {
                    panic_on_glitch();
                    for &x in &SAMPLES {
                        let a = $name::new(x);
                        assert_eq!(a.get(), x);
                        assert_eq!(a.clone().get(), x);
                        assert_eq!($name::from(x).get(), x);
                        a.eq(x).assert_true();
                        a.eq(x.wrapping_add(1)).assert_false();

                        let mut s = $name::from(x);
                        s.inc();
                        assert_eq!(s.get(), x.wrapping_add(1));
                        s.dec();
                        s.dec();
                        assert_eq!(s.get(), x.wrapping_sub(1));
                        s.set(x);
                        assert_eq!(s.get(), x);

                        for &y in &SAMPLES {
                            let c = $name::new(y);
                            assert_eq!(a.eq(&c), b(x == y));
                            assert_eq!(a.lt(&c), b(x < y));
                            assert_eq!(a.le(&c), b(x <= y));
                            assert_eq!(a.gt(&c), b(x > y));
                            assert_eq!(a.ge(&c), b(x >= y));
                            assert_eq!(a.eq(y), b(x == y));
                            assert_eq!(a.lt(y), b(x < y));
                            assert_eq!(a.le(y), b(x <= y));
                            assert_eq!(a.gt(y), b(x > y));
                            assert_eq!(a.ge(y), b(x >= y));

                            macro_rules! assign {
                                ($op:tt, $expected:expr) => {
                                    let mut s = a.clone();
                                    s $op &c;
                                    assert_eq!(s.get(), $expected);
                                    let mut s = a.clone();
                                    s $op y;
                                    assert_eq!(s.get(), $expected);
                                };
                            }
                            assign!(+=, x.wrapping_add(y));
                            assign!(-=, x.wrapping_sub(y));
                            assign!(^=, x ^ y);
                            assign!(&=, x & y);
                            assign!(|=, x | y);
                        }
                    }
                }

                #[test]
                fn range_checks() {
                    panic_on_glitch();
                    const R: [$vt; 9] = [
                        0,
                        1,
                        2,
                        0x10,
                        0x11,
                        <$vt>::MAX,
                        <$vt>::MAX - 1,
                        <$vt>::MAX - 0x10,
                        <$vt>::MAX / 2 + 1,
                    ];
                    for &addr in &R {
                        let sa = $name::new(addr);
                        for &size in &R {
                            let ss = $name::new(size);
                            for &base in &R {
                                let sb = $name::new(base);
                                for &limit in &R {
                                    let sl = $name::new(limit);
                                    let expected = b(range_ref(
                                        addr as u128,
                                        size as u128,
                                        base as u128,
                                        limit as u128,
                                    ));
                                    assert_eq!(
                                        sa.in_range(size, base, limit),
                                        expected,
                                        "{addr} {size} {base} {limit}"
                                    );
                                    assert_eq!(sa.in_range(&ss, &sb, &sl), expected);
                                }
                            }
                        }
                    }
                }

                #[test]
                fn debug() {
                    let a = $name::new(0x5A);
                    assert_eq!(std::format!("{a:?}"), concat!(stringify!($name), "(90)"));
                }

                fn flip_lo(a: &mut $name) {
                    a.0.set(a.0.get() ^ 1);
                }

                fn flip_hi(a: &mut $name) {
                    a.0.set(a.0.get() ^ (1 << $name::SHIFT));
                }

                /// The corruption a single protected value cannot see.
                fn flip_coherent(a: &mut $name) {
                    flip_lo(a);
                    flip_hi(a);
                }

                macro_rules! corrupt {
                    ($test:ident, $flip:ident, |$a:ident, $good:ident| $use:expr) => {
                        #[test]
                        #[should_panic(expected = "glitch: SecVal")]
                        fn $test() {
                            panic_on_glitch();
                            let mut $a = $name::new(0x5A);
                            #[allow(unused_mut)]
                            let mut $good = $name::new(3);
                            $flip(&mut $a);
                            let _ = $use;
                        }
                    };
                }

                // A corrupted pair is refused where it is decoded (`get`)
                // and wherever it would change a decision: the two
                // domains then disagree. It is not looked for anywhere
                // else: an operation carries it into its result.
                corrupt!(corrupted_value_half, flip_lo, |a, _g| a.get());
                corrupt!(corrupted_clone, flip_lo, |a, _g| a.clone().get());
                corrupt!(corrupted_eq_rhs, flip_hi, |a, _g| $name::new(0x5A).eq(&a));
                corrupt!(corrupted_eq, flip_lo, |a, _g| a.eq(0x5A));
                corrupt!(corrupted_lt, flip_lo, |a, _g| a.lt(&$name::new(0x5B)));
                corrupt!(corrupted_le_rhs, flip_hi, |a, _g| $name::new(0x5B).le(&a));
                corrupt!(corrupted_gt, flip_hi, |a, _g| a.gt(0x5A));
                corrupt!(corrupted_ge, flip_hi, |a, _g| a.ge(&$name::new(0x5B)));
                corrupt!(corrupted_add_assign, flip_lo, |a, g| {
                    a += &g;
                    a.get()
                });
                corrupt!(corrupted_add_assign_rhs, flip_lo, |a, g| {
                    g += &a;
                    g.get()
                });
                corrupt!(corrupted_sub_assign, flip_hi, |a, _g| {
                    a -= 1;
                    a.get()
                });
                corrupt!(corrupted_xor_assign, flip_lo, |a, _g| {
                    a ^= 1;
                    a.get()
                });
                corrupt!(corrupted_and_assign, flip_hi, |a, _g| {
                    a &= 1;
                    a.get()
                });
                corrupt!(corrupted_or_assign, flip_lo, |a, _g| {
                    a |= 2;
                    a.get()
                });
                corrupt!(corrupted_inc, flip_lo, |a, _g| {
                    a.inc();
                    a.get()
                });
                corrupt!(corrupted_dec, flip_hi, |a, _g| {
                    a.dec();
                    a.get()
                });
                corrupt!(corrupted_in_range, flip_lo, |a, _g| a.in_range(1, 0, 0x5B));
                corrupt!(corrupted_in_range_size, flip_hi, |a, _g| $name::new(0)
                    .in_range(&a, 0, 0x5A));
                corrupt!(corrupted_in_range_base, flip_lo, |a, _g| $name::new(0x5A)
                    .in_range(0, &a, 1));
                corrupt!(corrupted_in_range_limit, flip_hi, |a, _g| $name::new(0)
                    .in_range(0x5B, 0, &a));

                /// A decision that the corruption does not change is
                /// given, not refused; a result that the corruption
                /// cannot reach is correct.
                #[test]
                fn corruption_that_changes_nothing() {
                    panic_on_glitch();
                    let mut a = $name::new(0x5A);
                    flip_lo(&mut a);
                    a.eq(3).assert_false();
                    a.gt(3).assert_true();
                    a |= 1;
                    assert_eq!(a.get(), 0x5B);
                }

                #[test]
                #[should_panic(expected = "glitch: SecVal")]
                fn zeroed_storage() {
                    panic_on_glitch();
                    let mut a = $name::new(0);
                    a.0.set(0);
                    a.verify();
                }

                #[test]
                #[should_panic(expected = "glitch: SecVal")]
                fn all_ones_storage() {
                    panic_on_glitch();
                    let mut a = $name::new(0);
                    a.0.set(!0);
                    a.verify();
                }

                #[test]
                #[should_panic(expected = "glitch: SecVal")]
                fn swapped_halves() {
                    panic_on_glitch();
                    let mut a = $name::new(0x5A);
                    // every bit of both halves wrong, invariant intact:
                    // caught by the comparison with the expected value
                    a.0.set($name::new(!0x5A).0.get());
                    a.verify();
                    crate::gsbool::assert_bool(a.eq(0x5A), Reason::SecVal);
                }

                #[test]
                fn coherent_flip_defeats_single_copy() {
                    panic_on_glitch();
                    let mut a = $name::new(0x5A);
                    flip_coherent(&mut a);
                    // documents the limit of one copy: still "valid"
                    assert_eq!(a.get(), 0x5B);
                }
            }
        };
    }

    width_tests!(w32, SecU32, u32);
    width_tests!(w64, SecU64, u64);
    width_tests!(wsize, SecUsize, usize);
}
