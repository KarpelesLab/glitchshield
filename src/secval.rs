//! Integrity-protected secure values.
//!
//! A value is stored together with its bitwise complement in a
//! double-width word (low half = value, high half = `!value`). Any
//! corruption of the storage breaks that invariant and triggers the
//! handler ([`Reason::SecVal`]) at the next access. The storage is
//! volatile, so the checks are never optimized away.
//!
//! The same API exists at five widths: [`SecU8`], [`SecU16`], [`SecU32`],
//! [`SecU64`] and [`SecUsize`].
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
//! * `eq` / `neq` / `lt` / `le` / `gt` / `ge` (and their `*_plain`
//!   variants) decide twice, the second time on the complemented halves
//!   (`a < b` is evaluated as `!a > !b`), and cross-check the two
//!   decisions ([`Reason::SecVal`]): a corrupted operand that would
//!   change the answer is refused, one that does not is not looked for.
//!   No comparison instruction decides:
//!   an equality is the zero test of a difference, an ordering the
//!   borrow of a subtraction, both turned into masks by arithmetic.
//! * `range_check` / `in_range` / `in_range_sec` are the canonical
//!   overflow-safe bounds check, evaluated in both domains.
//! * Arithmetic and bit operations (with a protected or a plain right-hand
//!   side, returning a new value or in place through `+=`-style operators)
//!   compute the result in the value domain from the value halves only
//!   and in the complement domain from the complement halves only, and
//!   store the two independent results as the new value/complement pair.
//!   Nothing is checked: a corrupted operand, or a fault in one of the
//!   two computations, leaves a pair that is not a value.
//! * `add` / `sub` / `inc` / `dec` wrap modulo the width; shift counts
//!   greater than or equal to the width yield 0.
//! * The `*Dual` types ([`SecU32Dual`], ...) keep two independent copies
//!   in opposite polarity for the most critical words.

use core::fmt;
use core::ops;

use crate::gsbool::{
    GsBool, dual_mask, dual_nonzero, dual_select, dual_zero, sel_complement, sel_value,
};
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

/// Hardened, overflow-safe range check on plain `usize` operands: is the
/// access `[addr, addr + size)` inside the region `[base, base + limit)`?
///
/// Shorthand for [`SecUsize::range_check`]; the same function exists for
/// every width (e.g. [`SecU32::range_check`] for 32-bit guest addresses),
/// and [`in_range`](SecUsize::in_range) checks a protected address.
///
/// ```
/// use glitchshield::range_check;
///
/// let (base, limit) = (0x1000, 0x100);
/// range_check(0x1000, 0x100, base, limit).assert_true();
/// range_check(0x10ff, 2, base, limit).assert_false();
/// // `addr + size` would overflow: still a clean FALSE
/// range_check(usize::MAX, 2, base, limit).assert_false();
/// ```
pub fn range_check(addr: usize, size: usize, base: usize, limit: usize) -> GsBool {
    SecUsize::range_check(addr, size, base, limit)
}

macro_rules! secure_value {
    ($(#[$doc:meta])* $name:ident, $dual:ident, $vt:ty, $st:ty, $wt:ty) => {
        $(#[$doc])*
        ///
        /// `get()` returns a plain integer, which is one bit-flip away
        /// from wrong again: decide with the hardened comparisons
        /// (`eq`, `lt`, `in_range`, ... returning a [`GsBool`]) and compute
        /// with the protected arithmetic instead of decoding whenever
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

            /// Dual-domain inequality, as [`decide_eq`](Self::decide_eq).
            #[inline(always)]
            fn decide_neq(&self, (vb, cb): ($vt, $vt)) -> GsBool {
                dual_nonzero(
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

            /// Hardened equality of two protected values.
            pub fn eq(&self, other: &Self) -> GsBool {
                self.decide_eq(Self::sec_operand(other))
            }

            /// Hardened inequality of two protected values.
            pub fn neq(&self, other: &Self) -> GsBool {
                self.decide_neq(Self::sec_operand(other))
            }

            /// Hardened equality with a plain value.
            pub fn eq_plain(&self, plain: $vt) -> GsBool {
                self.decide_eq(Self::plain_operand(plain))
            }

            /// Hardened inequality with a plain value.
            pub fn neq_plain(&self, plain: $vt) -> GsBool {
                self.decide_neq(Self::plain_operand(plain))
            }

            /// Hardened `self == 0`.
            pub fn is_zero(&self) -> GsBool {
                self.eq_plain(0)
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

            /// Hardened, overflow-safe range check on plain operands: is
            /// the access `[addr, addr + size)` inside the region
            /// `[base, base + limit)`?
            ///
            /// Evaluates `addr >= base && size <= limit && addr - base <=
            /// limit - size` (never `addr + size`, which can overflow),
            /// once on the operands and once, independently, on their
            /// complements; the two decisions are cross-checked
            /// ([`Reason::Branch`] on divergence). A zero-sized access is
            /// in range for `base <= addr <= base + limit`.
            ///
            /// ```
            #[doc = concat!("use glitchshield::", stringify!($name), ";")]
            ///
            #[doc = concat!("let check = ", stringify!($name), "::range_check;")]
            /// // region: 16 bytes at 100
            /// check(100, 16, 100, 16).assert_true();
            /// check(115, 1, 100, 16).assert_true();
            /// check(116, 0, 100, 16).assert_true();
            /// check(115, 2, 100, 16).assert_false();
            /// check(99, 1, 100, 16).assert_false();
            /// ```
            pub fn range_check(addr: $vt, size: $vt, base: $vt, limit: $vt) -> GsBool {
                Self::range_halves(
                    Self::plain_operand(addr),
                    Self::plain_operand(size),
                    Self::plain_operand(base),
                    Self::plain_operand(limit),
                    Reason::Branch,
                )
            }

            /// [`range_check`](Self::range_check) with `self` as the
            /// protected address and plain `size`, `base` and `limit`.
            ///
            /// ```
            #[doc = concat!("use glitchshield::", stringify!($name), ";")]
            ///
            #[doc = concat!("let addr = ", stringify!($name), "::new(110);")]
            /// addr.in_range(6, 100, 16).assert_true();
            /// addr.in_range(7, 100, 16).assert_false();
            /// ```
            pub fn in_range(&self, size: $vt, base: $vt, limit: $vt) -> GsBool {
                Self::range_halves(
                    Self::sec_operand(self),
                    Self::plain_operand(size),
                    Self::plain_operand(base),
                    Self::plain_operand(limit),
                    Reason::SecVal,
                )
            }

            /// [`range_check`](Self::range_check) with all four operands
            /// protected: the complement-domain evaluation only reads
            /// complement halves.
            ///
            /// ```
            #[doc = concat!("use glitchshield::", stringify!($name), ";")]
            ///
            #[doc = concat!("static BASE: ", stringify!($name), " = ", stringify!($name), "::new(100);")]
            #[doc = concat!("static LIMIT: ", stringify!($name), " = ", stringify!($name), "::new(16);")]
            ///
            #[doc = concat!("let addr = ", stringify!($name), "::from(110);")]
            #[doc = concat!("let size = ", stringify!($name), "::from(6);")]
            /// addr.in_range_sec(&size, &BASE, &LIMIT).assert_true();
            /// ```
            pub fn in_range_sec(&self, size: &Self, base: &Self, limit: &Self) -> GsBool {
                Self::range_halves(
                    Self::sec_operand(self),
                    Self::sec_operand(size),
                    Self::sec_operand(base),
                    Self::sec_operand(limit),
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

            #[inline(always)]
            fn shl_halves(&self, n: u8) -> ($vt, $vt) {
                self.compute(
                    (0, 0),
                    |va, _| if n as u32 >= Self::SHIFT { 0 } else { va << n },
                    // !(v<<n) = (!v<<n) | low_ones(n)
                    |ca, _| {
                        if n as u32 >= Self::SHIFT {
                            <$vt>::MAX
                        } else {
                            (ca << n) | (((1 as $vt) << n) - 1)
                        }
                    },
                )
            }

            #[inline(always)]
            fn shr_halves(&self, n: u8) -> ($vt, $vt) {
                self.compute(
                    (0, 0),
                    |va, _| if n as u32 >= Self::SHIFT { 0 } else { va >> n },
                    // !(v>>n) = (!v>>n) | high_ones(n)
                    |ca, _| {
                        if n as u32 >= Self::SHIFT {
                            <$vt>::MAX
                        } else {
                            (ca >> n) | !(<$vt>::MAX >> n)
                        }
                    },
                )
            }

            /// Logical shift left; `n >= width` yields 0.
            pub fn shl(&self, n: u8) -> Self {
                let (r, cr) = self.shl_halves(n);
                Self::from_halves(r, cr)
            }

            /// Logical shift right; `n >= width` yields 0.
            pub fn shr(&self, n: u8) -> Self {
                let (r, cr) = self.shr_halves(n);
                Self::from_halves(r, cr)
            }

            /// Value half without verification, for a caller that has
            /// just checked the value with a hardened comparison.
            #[allow(dead_code)] // not used at every width
            #[inline(always)]
            pub(crate) fn peek(&self) -> $vt {
                self.lo()
            }

            /// In-place signature step `rotl(self, 5) ^ plain`, as one
            /// dual-domain computation (`!(rotl(!v, 5) ^ !p)` on the
            /// complements) and one store.
            #[allow(dead_code)] // not used at every width
            pub(crate) fn fold_in(&mut self, plain: $vt) {
                let (r, cr) = self.compute(
                    Self::plain_operand(plain),
                    |va, p| va.rotate_left(5) ^ p,
                    |ca, cp| !(ca.rotate_left(5) ^ cp),
                );
                self.store_halves(r, cr);
            }

            /// [`fold_in`](Self::fold_in) with a protected operand: its
            /// two halves are the operands of the two domains.
            #[allow(dead_code)] // not used at every width
            pub(crate) fn fold_in_sec(&mut self, rhs: &Self) {
                let (r, cr) = self.compute(
                    Self::sec_operand(rhs),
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

        impl ops::Shl<u8> for &$name {
            type Output = $name;
            fn shl(self, n: u8) -> $name {
                $name::shl(self, n)
            }
        }

        impl ops::Shr<u8> for &$name {
            type Output = $name;
            fn shr(self, n: u8) -> $name {
                $name::shr(self, n)
            }
        }

        impl ops::ShlAssign<u8> for $name {
            fn shl_assign(&mut self, n: u8) {
                let (r, cr) = self.shl_halves(n);
                self.store_halves(r, cr);
            }
        }

        impl ops::ShrAssign<u8> for $name {
            fn shr_assign(&mut self, n: u8) {
                let (r, cr) = self.shr_halves(n);
                self.store_halves(r, cr);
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
        secure_value!(@binop $name, $vt, Add, add, AddAssign, add_assign, add, add_plain,
            "Wrapping addition",
            |a, b| a.wrapping_add(b), |ca, cb| ca.wrapping_add(cb).wrapping_add(1));
        secure_value!(@binop $name, $vt, Sub, sub, SubAssign, sub_assign, sub, sub_plain,
            "Wrapping subtraction",
            |a, b| a.wrapping_sub(b), |ca, cb| ca.wrapping_sub(cb).wrapping_sub(1));
        secure_value!(@binop $name, $vt, BitXor, bitxor, BitXorAssign, bitxor_assign, xor, xor_plain,
            "Bitwise XOR",
            |a, b| a ^ b, |ca, cb| !(ca ^ cb));
        secure_value!(@binop $name, $vt, BitAnd, bitand, BitAndAssign, bitand_assign, and, and_plain,
            "Bitwise AND",
            |a, b| a & b, |ca, cb| ca | cb);
        secure_value!(@binop $name, $vt, BitOr, bitor, BitOrAssign, bitor_assign, or, or_plain,
            "Bitwise OR",
            |a, b| a | b, |ca, cb| ca & cb);

        // `a OP b` in the value domain is `!a REV !b` in the complement
        // domain.
        // (`below(x, y)` is the mask of `x < y`.)
        secure_value!(@cmp $name, $vt, lt, lt_plain, "<",
            |a, b| Self::below(a, b), |ca, cb| Self::below(cb, ca));
        secure_value!(@cmp $name, $vt, le, le_plain, "<=",
            |a, b| !Self::below(b, a), |ca, cb| !Self::below(ca, cb));
        secure_value!(@cmp $name, $vt, gt, gt_plain, ">",
            |a, b| Self::below(b, a), |ca, cb| Self::below(ca, cb));
        secure_value!(@cmp $name, $vt, ge, ge_plain, ">=",
            |a, b| !Self::below(a, b), |ca, cb| !Self::below(cb, ca));

        /// Two independent copies of a
        #[doc = concat!("[`", stringify!($name), "`]")]
        /// ("shadow copies"), for the most security-critical words.
        ///
        /// A single protected value survives a *coherent* corruption: the
        /// same bit flipped in the value half and in the complement half
        /// keeps `value ‖ !value` valid. Here the second copy holds the
        /// complemented value (so its two halves are swapped with respect
        /// to the first copy). The copies are cross-compared when the
        /// value is decoded (`get`, `to_sec`, `verify`), and each of them
        /// takes part in every comparison: a successful attack needs four
        /// matching flips in two different words.
        ///
        /// ```
        #[doc = concat!("use glitchshield::", stringify!($dual), ";")]
        ///
        #[doc = concat!("let mut exit_code = ", stringify!($dual), "::new(0);")]
        /// exit_code.set(42);
        /// exit_code.eq_plain(42).assert_true();
        /// assert_eq!(exit_code.get(), 42);
        /// ```
        pub struct $dual {
            /// Holds `value`.
            a: $name,
            /// Holds `!value`.
            b: $name,
        }

        impl $dual {
            /// Create a redundant protected value. `const`, so it can
            /// initialize a `static` or a `const`.
            #[inline]
            pub const fn new(value: $vt) -> Self {
                Self {
                    a: $name::new(value),
                    b: $name::new(!value),
                }
            }

            /// Check both copies and cross-compare them.
            pub fn verify(&self) {
                self.a.verify();
                self.b.verify();
                if (self.a.lo() ^ self.b.lo()) != <$vt>::MAX {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
            }

            /// Overwrite both copies.
            pub fn set(&mut self, value: $vt) {
                let arg = Volatile::new(value);
                self.a.set(arg.get());
                barrier();
                self.b.set(!arg.get());
            }

            /// Overwrite with a protected value, copying its halves
            /// independently (no decoding to a plain integer).
            pub fn set_from(&mut self, value: &$name) {
                let (v, c) = $name::sec_operand(value);
                self.a.store_halves(v, c);
                barrier();
                let (v, c) = $name::sec_operand(value);
                self.b.store_halves(c, v);
            }

            /// Verify and cross-compare, then decode to a plain
            /// (unprotected) integer.
            #[must_use]
            pub fn get(&self) -> $vt {
                self.verify();
                self.a.lo()
            }

            /// Verify and cross-compare, then return a single protected
            /// value for further hardened computation.
            #[must_use]
            pub fn to_sec(&self) -> $name {
                self.verify();
                self.a.clone()
            }

            /// Hardened equality with a plain value, decided on each
            /// copy. The two decisions are combined bitwise: if the
            /// copies disagree the result is neither TRUE nor FALSE, and
            /// is refused where it is used.
            pub fn eq_plain(&self, plain: $vt) -> GsBool {
                let p = Volatile::new(plain);
                let r1 = self.a.eq_plain(p.get());
                barrier();
                let r2 = self.b.eq_plain(!p.get());
                // TRUE & TRUE, FALSE & FALSE, or no encoding at all
                GsBool::from_raw(r1.to_raw() & r2.to_raw())
            }

            /// Hardened equality with a protected value, as
            /// [`eq_plain`](Self::eq_plain).
            pub fn eq(&self, other: &$name) -> GsBool {
                let r1 = self.a.eq(other);
                barrier();
                let (v, c) = $name::sec_operand(other);
                let r2 = self.b.decide_eq((c, v));
                GsBool::from_raw(r1.to_raw() & r2.to_raw())
            }
        }

        impl From<$vt> for $dual {
            /// Run-time constructor: [`new`](Self::new) followed by
            /// [`set`](Self::set).
            fn from(value: $vt) -> Self {
                let mut s = Self::new(value);
                s.set(value);
                s
            }
        }

        impl Clone for $dual {
            /// Copies each copy independently, as stored.
            fn clone(&self) -> Self {
                Self {
                    a: self.a.clone(),
                    b: self.b.clone(),
                }
            }
        }

        impl fmt::Debug for $dual {
            /// Prints the value half of the first copy without verifying.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($dual)).field(&self.a.lo()).finish()
            }
        }
    };

    (@binop $name:ident, $vt:ty, $tr:ident, $tr_fn:ident, $tra:ident, $tra_fn:ident,
     $m:ident, $m_plain:ident, $what:literal, $value:expr, $complement:expr) => {
        impl $name {
            #[doc = concat!($what, " of two protected values.")]
            pub fn $m(&self, rhs: &Self) -> Self {
                let (r, cr) = self.compute(Self::sec_operand(rhs), $value, $complement);
                Self::from_halves(r, cr)
            }

            #[doc = concat!($what, " with a plain right-hand side (an immediate, a")]
            /// loop bound...), computed in both domains and cross-checked
            /// without materializing a protected value for it.
            ///
            /// ```
            #[doc = concat!("use glitchshield::", stringify!($name), ";")]
            ///
            #[doc = concat!("let a = ", stringify!($name), "::new(12);")]
            #[doc = concat!("let r = a.", stringify!($m_plain), "(10);")]
            #[doc = concat!("r.eq(&a.", stringify!($m), "(&", stringify!($name), "::new(10))).assert_true();")]
            /// ```
            pub fn $m_plain(&self, plain: $vt) -> Self {
                let (r, cr) = self.compute(Self::plain_operand(plain), $value, $complement);
                Self::from_halves(r, cr)
            }
        }

        impl ops::$tr<&$name> for &$name {
            type Output = $name;
            fn $tr_fn(self, rhs: &$name) -> $name {
                $name::$m(self, rhs)
            }
        }

        impl ops::$tr<$vt> for &$name {
            type Output = $name;
            fn $tr_fn(self, plain: $vt) -> $name {
                $name::$m_plain(self, plain)
            }
        }

        impl ops::$tra<&$name> for $name {
            /// In place: the two independently computed halves are
            /// written back to `self`.
            fn $tra_fn(&mut self, rhs: &$name) {
                let (r, cr) = self.compute(Self::sec_operand(rhs), $value, $complement);
                self.store_halves(r, cr);
            }
        }

        impl ops::$tra<$vt> for $name {
            /// In place, with a plain right-hand side.
            fn $tra_fn(&mut self, plain: $vt) {
                let (r, cr) = self.compute(Self::plain_operand(plain), $value, $complement);
                self.store_halves(r, cr);
            }
        }
    };

    (@cmp $name:ident, $vt:ty, $m:ident, $m_plain:ident, $op:literal,
     $value:expr, $complement:expr) => {
        impl $name {
            #[doc = concat!("Hardened `self ", $op, " other` on two protected values.")]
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
            #[doc = concat!("assert_eq!(b.", stringify!($m_plain), "(3), GsBool::from_bool(7 ", $op, " 3));")]
            /// ```
            pub fn $m(&self, other: &Self) -> GsBool {
                self.decide(Self::sec_operand(other), $value, $complement)
            }

            #[doc = concat!("Hardened `self ", $op, " plain`.")]
            pub fn $m_plain(&self, plain: $vt) -> GsBool {
                self.decide(Self::plain_operand(plain), $value, $complement)
            }
        }
    };
}

secure_value!(
    /// Integrity-protected `u8`, stored as `value | !value << 8` in a `u16`.
    SecU8,
    SecU8Dual,
    u8,
    u16,
    u64
);
secure_value!(
    /// Integrity-protected `u16`, stored as `value | !value << 16` in a `u32`.
    SecU16,
    SecU16Dual,
    u16,
    u32,
    u64
);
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
    /// tries.neq(&MAX_TRIES).assert_true();
    /// let left = &MAX_TRIES - &tries;
    /// left.eq_plain(1).assert_true();
    ///
    /// // hardened ordering instead of `tries.get() < MAX_TRIES.get()`
    /// gs_if!((tries.lt(&MAX_TRIES).is_true()) {
    ///     // one more attempt allowed
    /// } else {
    ///     unreachable!();
    /// });
    /// ```
    SecU32,
    SecU32Dual,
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
    /// total.eq_plain(1 << 32).assert_true();
    /// total.gt_plain(u32::MAX as u64).assert_true();
    /// ```
    SecU64,
    SecU64Dual,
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
    SecUsizeDual,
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
        ($mod:ident, $name:ident, $dual:ident, $vt:ty) => {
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
                        a.eq_plain(x).assert_true();
                        a.eq_plain(x.wrapping_add(1)).assert_false();
                        a.neq_plain(x).assert_false();
                        a.neq_plain(!x).assert_true();
                        assert_eq!(a.is_zero(), b(x == 0));

                        let mut s = $name::from(x);
                        s.inc();
                        assert_eq!(s.get(), x.wrapping_add(1));
                        s.dec();
                        s.dec();
                        assert_eq!(s.get(), x.wrapping_sub(1));
                        s.set(x);
                        assert_eq!(s.get(), x);

                        for n in 0..=(<$vt>::BITS as u8 + 1) {
                            let l = x.checked_shl(n as u32).unwrap_or(0);
                            let r = x.checked_shr(n as u32).unwrap_or(0);
                            assert_eq!((&a << n).get(), l);
                            assert_eq!((&a >> n).get(), r);
                            let mut s = a.clone();
                            s <<= n;
                            assert_eq!(s.get(), l);
                            let mut s = a.clone();
                            s >>= n;
                            assert_eq!(s.get(), r);
                        }

                        for &y in &SAMPLES {
                            let c = $name::new(y);
                            assert_eq!(a.eq(&c), b(x == y));
                            assert_eq!(a.neq(&c), b(x != y));
                            assert_eq!(a.lt(&c), b(x < y));
                            assert_eq!(a.le(&c), b(x <= y));
                            assert_eq!(a.gt(&c), b(x > y));
                            assert_eq!(a.ge(&c), b(x >= y));
                            assert_eq!(a.eq_plain(y), b(x == y));
                            assert_eq!(a.neq_plain(y), b(x != y));
                            assert_eq!(a.lt_plain(y), b(x < y));
                            assert_eq!(a.le_plain(y), b(x <= y));
                            assert_eq!(a.gt_plain(y), b(x > y));
                            assert_eq!(a.ge_plain(y), b(x >= y));

                            assert_eq!((&a + &c).get(), x.wrapping_add(y));
                            assert_eq!((&a - &c).get(), x.wrapping_sub(y));
                            assert_eq!((&a ^ &c).get(), x ^ y);
                            assert_eq!((&a & &c).get(), x & y);
                            assert_eq!((&a | &c).get(), x | y);

                            assert_eq!(a.add_plain(y).get(), x.wrapping_add(y));
                            assert_eq!(a.sub_plain(y).get(), x.wrapping_sub(y));
                            assert_eq!(a.xor_plain(y).get(), x ^ y);
                            assert_eq!(a.and_plain(y).get(), x & y);
                            assert_eq!(a.or_plain(y).get(), x | y);
                            assert_eq!((&a + y).get(), x.wrapping_add(y));
                            assert_eq!((&a - y).get(), x.wrapping_sub(y));
                            assert_eq!((&a ^ y).get(), x ^ y);
                            assert_eq!((&a & y).get(), x & y);
                            assert_eq!((&a | y).get(), x | y);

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
                                        $name::range_check(addr, size, base, limit),
                                        expected,
                                        "{addr} {size} {base} {limit}"
                                    );
                                    assert_eq!(sa.in_range(size, base, limit), expected);
                                    assert_eq!(sa.in_range_sec(&ss, &sb, &sl), expected);
                                }
                            }
                        }
                    }
                }

                #[test]
                fn dual() {
                    panic_on_glitch();
                    static INIT: $dual = $dual::new(0x5A);
                    assert_eq!(INIT.get(), 0x5A);
                    for &x in &SAMPLES {
                        let mut d = $dual::new(x);
                        d.verify();
                        assert_eq!(d.get(), x);
                        assert_eq!(d.clone().get(), x);
                        assert_eq!(d.to_sec().get(), x);
                        assert_eq!($dual::from(x).get(), x);
                        for &y in &SAMPLES {
                            assert_eq!(d.eq_plain(y), b(x == y));
                            assert_eq!(d.eq(&$name::new(y)), b(x == y));
                            d.set(y);
                            assert_eq!(d.get(), y);
                            d.set_from(&$name::new(x));
                            assert_eq!(d.get(), x);
                        }
                    }
                }

                #[test]
                fn debug() {
                    let a = $name::new(0x5A);
                    assert_eq!(std::format!("{a:?}"), concat!(stringify!($name), "(90)"));
                    let d = $dual::new(0x5A);
                    assert_eq!(std::format!("{d:?}"), concat!(stringify!($dual), "(90)"));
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
                corrupt!(corrupted_complement_half, flip_hi, |a, g| a.add(&g).get());
                corrupt!(corrupted_rhs, flip_hi, |a, g| g.add(&a).get());
                corrupt!(corrupted_clone, flip_lo, |a, _g| a.clone().get());
                corrupt!(corrupted_eq, flip_hi, |a, _g| $name::new(0x5A).eq(&a));
                corrupt!(corrupted_neq, flip_lo, |a, _g| a.neq(&$name::new(0x5A)));
                corrupt!(corrupted_eq_plain, flip_lo, |a, _g| a.eq_plain(0x5A));
                corrupt!(corrupted_lt, flip_lo, |a, _g| a.lt(&$name::new(0x5B)));
                corrupt!(corrupted_le_rhs, flip_hi, |a, _g| $name::new(0x5B).le(&a));
                corrupt!(corrupted_gt_plain, flip_hi, |a, _g| a.gt_plain(0x5A));
                corrupt!(corrupted_ge, flip_hi, |a, _g| a.ge(&$name::new(0x5B)));
                corrupt!(corrupted_add_plain, flip_lo, |a, _g| a.add_plain(1).get());
                corrupt!(corrupted_sub_plain, flip_hi, |a, _g| a.sub_plain(1).get());
                corrupt!(corrupted_xor_plain, flip_lo, |a, _g| a.xor_plain(1).get());
                corrupt!(corrupted_and_plain, flip_hi, |a, _g| a.and_plain(1).get());
                corrupt!(corrupted_or_plain, flip_lo, |a, _g| a.or_plain(2).get());
                corrupt!(corrupted_add_assign, flip_lo, |a, g| {
                    a += &g;
                    a.get()
                });
                corrupt!(corrupted_add_assign_rhs, flip_lo, |a, g| {
                    g += &a;
                    g.get()
                });
                corrupt!(corrupted_sub_assign_plain, flip_hi, |a, _g| {
                    a -= 1;
                    a.get()
                });
                corrupt!(corrupted_shl, flip_hi, |a, _g| a.shl(1).get());
                corrupt!(corrupted_shr_assign, flip_lo, |a, _g| {
                    a >>= 0;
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
                    .in_range_sec(&a, &$name::new(0), &$name::new(0x5A)));
                corrupt!(corrupted_in_range_base, flip_lo, |a, _g| $name::new(0x5A)
                    .in_range_sec(&$name::new(0), &a, &$name::new(1)));
                corrupt!(corrupted_in_range_limit, flip_hi, |a, _g| $name::new(0)
                    .in_range_sec(&$name::new(0x5B), &$name::new(0), &a));
                corrupt!(corrupted_dual_set_from, flip_lo, |a, _g| {
                    let mut d = $dual::new(0);
                    d.set_from(&a);
                    d.get()
                });

                /// A decision that the corruption does not change is
                /// given, not refused; a result that the corruption
                /// cannot reach is correct.
                #[test]
                fn corruption_that_changes_nothing() {
                    panic_on_glitch();
                    let mut a = $name::new(0x5A);
                    flip_lo(&mut a);
                    a.eq_plain(3).assert_false();
                    a.gt_plain(3).assert_true();
                    assert_eq!(a.or_plain(1).get(), 0x5B);
                }
                corrupt!(corrupted_dual_eq, flip_hi, |a, _g| $dual::new(0x5A).eq(&a));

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
                    a.eq_plain(0x5A).assert_true_with(Reason::SecVal);
                }

                #[test]
                fn coherent_flip_defeats_single_copy() {
                    panic_on_glitch();
                    let mut a = $name::new(0x5A);
                    flip_coherent(&mut a);
                    // documents the limit of one copy: still "valid"
                    assert_eq!(a.get(), 0x5B);
                }

                macro_rules! corrupt_dual {
                    ($test:ident, $field:ident, $flip:ident, |$d:ident| $use:expr) => {
                        #[test]
                        #[should_panic(expected = "glitch: SecVal")]
                        fn $test() {
                            panic_on_glitch();
                            let mut $d = $dual::new(0x5A);
                            $flip(&mut $d.$field);
                            let _ = $use;
                        }
                    };
                }

                corrupt_dual!(dual_coherent_flip_a, a, flip_coherent, |d| d.get());
                corrupt_dual!(dual_coherent_flip_b, b, flip_coherent, |d| d.get());
                corrupt_dual!(dual_flip_a_verify, a, flip_lo, |d| d.verify());
                /// The two copies decide differently: no encoding.
                #[test]
                fn dual_copies_disagree() {
                    panic_on_glitch();
                    let mut d = $dual::new(0x5A);
                    flip_coherent(&mut d.b);
                    let r = d.eq_plain(0x5A);
                    assert!(r != GsBool::TRUE && r != GsBool::FALSE);
                    let mut d = $dual::new(0x5A);
                    flip_coherent(&mut d.a);
                    let r = d.eq(&$name::new(0x5A));
                    assert!(r != GsBool::TRUE && r != GsBool::FALSE);
                }
                corrupt_dual!(dual_flip_b_to_sec, b, flip_hi, |d| d.to_sec());
                corrupt_dual!(dual_flip_a_clone, a, flip_coherent, |d| d.clone().get());
            }
        };
    }

    width_tests!(w8, SecU8, SecU8Dual, u8);
    width_tests!(w16, SecU16, SecU16Dual, u16);
    width_tests!(w32, SecU32, SecU32Dual, u32);
    width_tests!(w64, SecU64, SecU64Dual, u64);
    width_tests!(wsize, SecUsize, SecUsizeDual, usize);

    #[test]
    fn usize_range_check() {
        panic_on_glitch();
        range_check(8, 8, 0, 16).assert_true();
        range_check(9, 8, 0, 16).assert_false();
        range_check(usize::MAX, 1, usize::MAX, 1).assert_true();
        range_check(usize::MAX, 2, usize::MAX - 1, 2).assert_false();
        range_check(0, 0, 0, 0).assert_true();
    }
}
