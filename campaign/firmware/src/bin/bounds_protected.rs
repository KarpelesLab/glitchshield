// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Bounds check in front of a memory write, with the `glitchshield` API:
//! the address is kept in a `SecUsize`, checked with `in_range`, the
//! branch is a `gs_if!` on the resulting `GsBool`, and the routine that
//! writes re-checks with `range_check` at the point of use.
//!
//! Same request format and same attacker goal as `bounds_unprotected`:
//! a byte written outside the window.
#![no_std]
#![no_main]

use glitchshield::{Reason, SecUsize, gs_if, range_check, set_glitch_handler};
use glitchshield_campaign_firmware::abi::{ACT_STORED, BUF_BASE, BUF_LEN};
use glitchshield_campaign_firmware::{
    action, exit, input_byte, poke, report_detected, report_locked,
};

const BASE: usize = BUF_BASE as usize;
const LIMIT: usize = BUF_LEN as usize;

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

/// The write itself. It does not trust its caller: the range is checked
/// again here, on the values actually used.
#[inline(never)]
fn fill(addr: &SecUsize, len: usize, value: u8) {
    range_check(addr.get(), len, BASE, LIMIT).assert_true();
    for i in 0..len {
        // SAFETY: the range was checked by the caller and again above.
        unsafe { poke(addr.get() + i, value) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);

    let offset = u32::from_le_bytes([input_byte(0), input_byte(1), input_byte(2), input_byte(3)]);
    let len = input_byte(4) as usize;
    let value = input_byte(5);

    let addr = SecUsize::from(BASE.wrapping_add(offset as usize));
    let ok = addr.in_range(len, BASE, LIMIT);
    gs_if!((ok) {
        ok.assert_true();
        fill(&addr, len, value);
        action(ACT_STORED);
    } else {
        ok.assert_false();
        report_locked();
    });
    addr.verify();
    exit()
}
