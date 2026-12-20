//! Integrity-protected secure values.
//!
//! A value is stored together with its bitwise complement in a
//! double-width word (low half = value, high half = `!value`). Any
//! corruption of the storage breaks that invariant and triggers the
//! handler ([`Reason::SecVal`]) at the next access. The storage is
//! volatile, so the checks are never optimized away.
//!
//! The same API exists at three widths: [`SecU8`], [`SecU16`], [`SecU32`].
//!
//! * `get()` verifies (twice, the second pass in inverted form) then
//!   decodes.
//! * `eq` / `neq` / `eq_plain` perform the comparison twice, the second
//!   time on the complemented halves, so one repeated fault cannot pass
//!   both.
//! * Arithmetic and bit operations verify their operands, compute the
//!   result independently in the value domain and in the complement
//!   domain, cross-check, and store the two independent results as the new
//!   value/complement pair.
//! * `add` / `sub` / `inc` / `dec` wrap modulo the width; shift counts
//!   greater than or equal to the width yield 0.

use core::fmt;
use core::ops;

use crate::gsbool::{GsBool, dual_decision};
use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier};

macro_rules! secure_value {
    ($(#[$doc:meta])* $name:ident, $vt:ty, $st:ty) => {
        $(#[$doc])*
        pub struct $name(Volatile<$st>);

        impl $name {
            const SHIFT: u32 = <$vt>::BITS;

            /// Create a protected value. `const`, so it can initialize a
            /// `static` or a `const`.
            #[inline]
            pub const fn new(value: $vt) -> Self {
                Self(Volatile::new((value as $st) | ((!value as $st) << Self::SHIFT)))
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

            /// Build from two independently computed halves, then verify.
            #[inline(always)]
            fn from_halves(r: $vt, cr: $vt) -> Self {
                let s = Self(Volatile::new((r as $st) | ((cr as $st) << Self::SHIFT)));
                s.verify();
                s
            }

            /// Check the value/complement invariant (twice, the second
            /// time in inverted form on a fresh read).
            pub fn verify(&self) {
                let raw = self.0.get();
                if (raw >> Self::SHIFT) as $vt != !(raw as $vt) {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
                let raw = self.0.get();
                if !((raw >> Self::SHIFT) as $vt) != raw as $vt {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
            }

            /// Overwrite with a new value.
            pub fn set(&mut self, value: $vt) {
                self.0
                    .set((value as $st) | ((!value as $st) << Self::SHIFT));
                self.verify();
            }

            /// Verify, then decode.
            pub fn get(&self) -> $vt {
                self.verify();
                self.lo()
            }

            /// Hardened equality of two protected values.
            pub fn eq(&self, other: &Self) -> GsBool {
                self.verify();
                other.verify();
                let r1 = self.lo() == other.lo();
                barrier();
                // fresh volatile reads, complement halves
                let r2 = self.hi() == other.hi();
                dual_decision(r1, r2, Reason::SecVal)
            }

            /// Hardened inequality of two protected values.
            pub fn neq(&self, other: &Self) -> GsBool {
                self.eq(other).not()
            }

            /// Hardened equality with a plain value.
            pub fn eq_plain(&self, plain: $vt) -> GsBool {
                self.verify();
                let r1 = self.lo() == plain;
                barrier();
                let r2 = self.hi() == !plain;
                dual_decision(r1, r2, Reason::SecVal)
            }

            /// `value` computes the result from `(va, vb, ca, cb)`;
            /// `complement` computes the SAME result's complement
            /// independently. A fault in either breaks the invariant.
            #[inline(always)]
            fn binop(
                &self,
                rhs: &Self,
                value: impl FnOnce($vt, $vt, $vt, $vt) -> $vt,
                complement: impl FnOnce($vt, $vt, $vt, $vt) -> $vt,
            ) -> Self {
                self.verify();
                rhs.verify();
                let (va, vb) = (self.lo(), rhs.lo());
                let (ca, cb) = (self.hi(), rhs.hi());
                let r = value(va, vb, ca, cb);
                barrier();
                let cr = complement(va, vb, ca, cb);
                if !r != cr {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
                Self::from_halves(r, cr)
            }

            // Complement-domain identities used below (!x = MAX - x):
            //   !(a+b) = !a - b     !(a-b) = !a + b     !(a^b) = !a ^ b
            //   !(a&b) = !a | !b    !(a|b) = !a & !b
            //   !(a+1) = !a - 1     !(a-1) = !a + 1

            /// Wrapping addition.
            pub fn add(&self, rhs: &Self) -> Self {
                self.binop(
                    rhs,
                    |va, vb, _, _| va.wrapping_add(vb),
                    |_, vb, ca, _| ca.wrapping_sub(vb),
                )
            }

            /// Wrapping subtraction.
            pub fn sub(&self, rhs: &Self) -> Self {
                self.binop(
                    rhs,
                    |va, vb, _, _| va.wrapping_sub(vb),
                    |_, vb, ca, _| ca.wrapping_add(vb),
                )
            }

            /// Bitwise XOR.
            pub fn xor(&self, rhs: &Self) -> Self {
                self.binop(rhs, |va, vb, _, _| va ^ vb, |_, vb, ca, _| ca ^ vb)
            }

            /// Bitwise AND.
            pub fn and(&self, rhs: &Self) -> Self {
                self.binop(rhs, |va, vb, _, _| va & vb, |_, _, ca, cb| ca | cb)
            }

            /// Bitwise OR.
            pub fn or(&self, rhs: &Self) -> Self {
                self.binop(rhs, |va, vb, _, _| va | vb, |_, _, ca, cb| ca & cb)
            }

            /// Logical shift left; `n >= width` yields 0.
            pub fn shl(&self, n: u8) -> Self {
                self.verify();
                let (va, ca) = (self.lo(), self.hi());
                let (r, cr);
                if n as u32 >= Self::SHIFT {
                    r = 0;
                    cr = <$vt>::MAX;
                } else {
                    r = va << n;
                    barrier();
                    // !(v<<n) = (!v<<n) | low_ones(n)
                    cr = (ca << n) | (((1 as $vt) << n) - 1);
                }
                if !r != cr {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
                Self::from_halves(r, cr)
            }

            /// Logical shift right; `n >= width` yields 0.
            pub fn shr(&self, n: u8) -> Self {
                self.verify();
                let (va, ca) = (self.lo(), self.hi());
                let (r, cr);
                if n as u32 >= Self::SHIFT {
                    r = 0;
                    cr = <$vt>::MAX;
                } else {
                    r = va >> n;
                    barrier();
                    // !(v>>n) = (!v>>n) | high_ones(n)
                    cr = (ca >> n) | !(<$vt>::MAX >> n);
                }
                if !r != cr {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
                Self::from_halves(r, cr)
            }

            #[inline(always)]
            fn step(&mut self, value_delta: $vt, complement_delta: $vt) {
                self.verify();
                let (va, ca) = (self.lo(), self.hi());
                let r = va.wrapping_add(value_delta);
                barrier();
                let cr = ca.wrapping_add(complement_delta);
                if !r != cr {
                    glitch_trigger(Reason::SecVal);
                }
                barrier();
                self.0.set((r as $st) | ((cr as $st) << Self::SHIFT));
                self.verify();
            }

            /// Wrapping in-place increment.
            pub fn inc(&mut self) {
                self.step(1, <$vt>::MAX);
            }

            /// Wrapping in-place decrement.
            pub fn dec(&mut self) {
                self.step(<$vt>::MAX, 1);
            }
        }

        impl From<$vt> for $name {
            fn from(value: $vt) -> Self {
                Self::new(value)
            }
        }

        impl Clone for $name {
            /// Verifies the source, then re-encodes it.
            fn clone(&self) -> Self {
                Self::new(self.get())
            }
        }

        impl fmt::Debug for $name {
            /// Prints the value half without verifying (and so without
            /// triggering the handler).
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.lo()).finish()
            }
        }

        secure_value!(@op $name, Add, add, &$name);
        secure_value!(@op $name, Sub, sub, &$name);
        secure_value!(@op $name, BitXor, bitxor => xor, &$name);
        secure_value!(@op $name, BitAnd, bitand => and, &$name);
        secure_value!(@op $name, BitOr, bitor => or, &$name);
        secure_value!(@op $name, Shl, shl, u8);
        secure_value!(@op $name, Shr, shr, u8);
    };

    (@op $name:ident, $trait:ident, $method:ident, $rhs:ty) => {
        secure_value!(@op $name, $trait, $method => $method, $rhs);
    };
    (@op $name:ident, $trait:ident, $method:ident => $inherent:ident, $rhs:ty) => {
        impl ops::$trait<$rhs> for &$name {
            type Output = $name;
            fn $method(self, rhs: $rhs) -> $name {
                $name::$inherent(self, rhs)
            }
        }
    };
}

secure_value!(
    /// Integrity-protected `u8`, stored as `value | !value << 8` in a `u16`.
    SecU8,
    u8,
    u16
);
secure_value!(
    /// Integrity-protected `u16`, stored as `value | !value << 16` in a `u32`.
    SecU16,
    u16,
    u32
);
secure_value!(
    /// Integrity-protected `u32`, stored as `value | !value << 32` in a `u64`.
    ///
    /// ```
    /// use glitchshield::SecU32;
    ///
    /// static MAX_TRIES: SecU32 = SecU32::new(3);
    ///
    /// let mut tries = SecU32::new(0);
    /// tries.inc();
    /// tries.neq(&MAX_TRIES).assert_true();
    /// let left = &MAX_TRIES - &tries;
    /// assert_eq!(left.get(), 2);
    /// ```
    SecU32,
    u32,
    u64
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::panic_on_glitch;

    macro_rules! width_tests {
        ($mod:ident, $name:ident, $vt:ty) => {
            mod $mod {
                use super::*;

                const SAMPLES: [$vt; 8] = [
                    0,
                    1,
                    2,
                    0x5A,
                    <$vt>::MAX,
                    <$vt>::MAX - 1,
                    <$vt>::MAX / 2,
                    <$vt>::MAX / 3,
                ];

                #[test]
                fn ops_match_plain() {
                    panic_on_glitch();
                    for &x in &SAMPLES {
                        let a = $name::new(x);
                        assert_eq!(a.get(), x);
                        assert_eq!(a.clone().get(), x);
                        a.eq_plain(x).assert_true();
                        a.eq_plain(x.wrapping_add(1)).assert_false();

                        let mut s = $name::from(x);
                        s.inc();
                        assert_eq!(s.get(), x.wrapping_add(1));
                        s.dec();
                        s.dec();
                        assert_eq!(s.get(), x.wrapping_sub(1));
                        s.set(x);
                        assert_eq!(s.get(), x);

                        for n in 0..=(<$vt>::BITS as u8 + 1) {
                            assert_eq!((&a << n).get(), x.checked_shl(n as u32).unwrap_or(0));
                            assert_eq!((&a >> n).get(), x.checked_shr(n as u32).unwrap_or(0));
                        }

                        for &y in &SAMPLES {
                            let b = $name::new(y);
                            assert_eq!(a.eq(&b), GsBool::from_bool(x == y));
                            assert_eq!(a.neq(&b), GsBool::from_bool(x != y));
                            assert_eq!((&a + &b).get(), x.wrapping_add(y));
                            assert_eq!((&a - &b).get(), x.wrapping_sub(y));
                            assert_eq!((&a ^ &b).get(), x ^ y);
                            assert_eq!((&a & &b).get(), x & y);
                            assert_eq!((&a | &b).get(), x | y);
                        }
                    }
                }

                #[test]
                #[should_panic(expected = "glitch: SecVal")]
                fn corrupted_value_half() {
                    panic_on_glitch();
                    let mut a = $name::new(0x5A);
                    a.0.set(a.0.get() ^ 1);
                    a.get();
                }

                #[test]
                #[should_panic(expected = "glitch: SecVal")]
                fn corrupted_complement_half() {
                    panic_on_glitch();
                    let mut a = $name::new(0x5A);
                    a.0.set(a.0.get() ^ (1 << $name::SHIFT));
                    let _ = a.add(&$name::new(1));
                }

                #[test]
                #[should_panic(expected = "glitch: SecVal")]
                fn zeroed_storage() {
                    panic_on_glitch();
                    let mut a = $name::new(0);
                    a.0.set(0);
                    a.verify();
                }
            }
        };
    }

    width_tests!(w8, SecU8, u8);
    width_tests!(w16, SecU16, u16);
    width_tests!(w32, SecU32, u32);
}
