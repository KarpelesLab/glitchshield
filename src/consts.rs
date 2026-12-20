//! Secure enum constants.
//!
//! Use them for security state machines, switch case markers, function
//! IDs, arm tokens and flow-signature step IDs:
//!
//! ```
//! use glitchshield::consts::*;
//!
//! const STATE_LOCKED: u32 = ENUM_1;
//! const STATE_UNLOCKED: u32 = ENUM_2;
//! ```
//!
//! All the constants of this crate (these, the [`GsBool`](crate::GsBool)
//! encodings and the internal "incoherent" markers) were generated
//! together by the original GlitchShield project. The test suite checks
//! that they keep a pairwise Hamming distance in `8..=24` (at least 12
//! among the booleans) and a popcount in `8..=24`, so no small number of
//! bit flips, and no full inversion, turns one valid value into another.

/// Secure enum constant 0.
pub const ENUM_0: u32 = 0x66A4_5941;
/// Secure enum constant 1.
pub const ENUM_1: u32 = 0x253A_0B9C;
/// Secure enum constant 2.
pub const ENUM_2: u32 = 0x6B23_576F;
/// Secure enum constant 3.
pub const ENUM_3: u32 = 0x8309_88B8;
/// Secure enum constant 4.
pub const ENUM_4: u32 = 0xC4C8_E39B;
/// Secure enum constant 5.
pub const ENUM_5: u32 = 0xAC3B_40FA;
/// Secure enum constant 6.
pub const ENUM_6: u32 = 0x5C20_B23F;
/// Secure enum constant 7.
pub const ENUM_7: u32 = 0x1D51_AD7A;
/// Secure enum constant 8.
pub const ENUM_8: u32 = 0x3FF1_98CA;
/// Secure enum constant 9.
pub const ENUM_9: u32 = 0x4B2B_4F09;
/// Secure enum constant 10.
pub const ENUM_10: u32 = 0x22F0_CA4A;
/// Secure enum constant 11.
pub const ENUM_11: u32 = 0x7ED0_EACD;
/// Secure enum constant 12.
pub const ENUM_12: u32 = 0x7339_3E62;
/// Secure enum constant 13.
pub const ENUM_13: u32 = 0xCC4B_6C75;
/// Secure enum constant 14.
pub const ENUM_14: u32 = 0x1B89_04F0;
/// Secure enum constant 15.
pub const ENUM_15: u32 = 0xD647_5095;

/// All sixteen secure enum constants, indexable.
pub const ENUMS: [u32; 16] = [
    ENUM_0, ENUM_1, ENUM_2, ENUM_3, ENUM_4, ENUM_5, ENUM_6, ENUM_7, ENUM_8, ENUM_9, ENUM_10,
    ENUM_11, ENUM_12, ENUM_13, ENUM_14, ENUM_15,
];

// Internal incoherent markers: values a piece of protected state holds
// while it means "nothing valid yet".

/// "No switch case executed yet".
pub(crate) const INCOH_SWITCH: u32 = 0x0C2E_0A7C;
/// "No completed protected call".
pub(crate) const INCOH_CALL: u32 = 0x8DB5_CD97;
/// "No call authorized".
pub(crate) const INCOH_ARM: u32 = 0xC5A3_0E53;
/// "No flow signature active".
pub(crate) const INCOH_SIG: u32 = 0x2388_988C;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GsBool;

    #[test]
    fn hamming_matrix() {
        let bools = [
            GsBool::TRUE.to_raw(),
            GsBool::FALSE.to_raw(),
            GsBool::UNKNOWN.to_raw(),
        ];
        let all = bools
            .iter()
            .chain(&ENUMS)
            .chain(&[INCOH_SWITCH, INCOH_CALL, INCOH_ARM, INCOH_SIG])
            .copied()
            .collect::<std::vec::Vec<u32>>();
        assert_eq!(all.len(), 23);

        for (i, a) in all.iter().enumerate() {
            // far from the all-zero and all-one bus-fault patterns
            assert!((8..=24).contains(&a.count_ones()), "popcount of {a:#010x}");
            for b in &all[i + 1..] {
                // HD <= 24 keeps every constant at distance >= 8 from every
                // other constant's complement.
                let hd = (a ^ b).count_ones();
                assert!((8..=24).contains(&hd), "HD({a:#010x}, {b:#010x}) = {hd}");
            }
        }
        // the boolean triple is extra-distant
        for (i, a) in bools.iter().enumerate() {
            for b in &bools[i + 1..] {
                assert!((a ^ b).count_ones() >= 12);
            }
        }
    }
}
