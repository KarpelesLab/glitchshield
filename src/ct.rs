//! Constant-time primitives.
//!
//! They run in data-independent time (no early exit, no secret-dependent
//! branch) and compute their result in two complementary domains that are
//! cross-checked ([`Reason::Ct`] on divergence).

use crate::gsbool::GsBool;
use crate::handler::{Reason, glitch_trigger};
use crate::volatile::{Volatile, barrier, read_u8};

/// Compare two byte strings in data-independent time.
///
/// Returns [`GsBool::TRUE`] if they are equal, [`GsBool::FALSE`]
/// otherwise. The *lengths* are not secret: slices of different lengths
/// compare unequal, after their common prefix has still been processed.
///
/// This is the counterpart of upstream's `gs_ct_memcmp`.
pub fn eq(a: &[u8], b: &[u8]) -> GsBool {
    // Fold a length mismatch into the accumulators: 1 if lengths differ.
    let ld = a.len() ^ b.len();
    let l = ((ld | ld.wrapping_neg()) >> (usize::BITS - 1)) as u8;

    let mut diff = Volatile::new(l); // value domain: OR of differences
    let mut ndiff = Volatile::new(!l); // complement domain: AND of !differences
    for (x, y) in a.iter().zip(b) {
        let d = read_u8(x) ^ read_u8(y);
        diff.set(diff.get() | d);
        ndiff.set(ndiff.get() & !d);
    }
    barrier();
    if !diff.get() != ndiff.get() {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    let res = GsBool::from_bool(diff.get() == 0);
    barrier();
    // complement-domain cross-check of the final mapping
    if (res.to_raw() == GsBool::TRUE.to_raw()) != (ndiff.get() == 0xFF) {
        glitch_trigger(Reason::Ct);
    }
    res
}

/// Branchless 32-bit equality with the same dual-domain cross-check.
pub fn eq_u32(a: u32, b: u32) -> GsBool {
    let d = Volatile::new(a ^ b);
    let nd = Volatile::new(!(a ^ b)); // independently recomputed
    barrier();
    if !d.get() != nd.get() {
        glitch_trigger(Reason::Ct);
    }
    barrier();
    let res = GsBool::from_bool(d.get() == 0);
    barrier();
    if (res.to_raw() == GsBool::TRUE.to_raw()) != (nd.get() == u32::MAX) {
        glitch_trigger(Reason::Ct);
    }
    res
}

/// Branchless select: `if_true` when `cond` is `TRUE`, `if_false` when it
/// is `FALSE`, handler ([`Reason::Bool`]) for anything else.
pub fn select_u32(cond: GsBool, if_true: u32, if_false: u32) -> u32 {
    let c = Volatile::new(cond.to_raw());
    cond.verify();
    // value-domain mask for "true", complement-domain mask for "false"
    let mt = 0u32.wrapping_sub((c.get() == GsBool::TRUE.to_raw()) as u32);
    barrier();
    let nc = Volatile::new(!c.get());
    barrier();
    let mf = 0u32.wrapping_sub((nc.get() == !GsBool::FALSE.to_raw()) as u32);
    // exactly one of the two masks must be all-ones
    if (mt ^ mf) != u32::MAX {
        glitch_trigger(Reason::Bool);
    }
    (if_true & mt) | (if_false & mf)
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
    #[should_panic(expected = "glitch: Bool")]
    fn select_invalid() {
        panic_on_glitch();
        select_u32(GsBool::UNKNOWN, 11, 22);
    }
}
