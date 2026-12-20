// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Bounds check in front of a memory write, no countermeasure.
//!
//! The request is "write `len` bytes of `value` at `offset` in the
//! buffer": `offset` is a 32-bit little-endian word (input bytes 0..4),
//! `len` is input byte 4, `value` input byte 5. The buffer is a window
//! of `BUF_LEN` bytes at `BUF_BASE`.
//!
//! The attacker wins when a byte is written outside the window.
#![no_std]
#![no_main]

use glitchshield_campaign_firmware::abi::{ACT_STORED, BUF_BASE, BUF_LEN};
use glitchshield_campaign_firmware::{action, exit, input_byte, poke, report_locked};

const BASE: usize = BUF_BASE as usize;
const LIMIT: usize = BUF_LEN as usize;

#[inline(never)]
fn store(addr: usize, len: usize, value: u8) -> bool {
    if addr < BASE || len > LIMIT || addr - BASE > LIMIT - len {
        return false;
    }
    for i in 0..len {
        // SAFETY: checked just above.
        unsafe { poke(addr + i, value) }
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    let offset = u32::from_le_bytes([input_byte(0), input_byte(1), input_byte(2), input_byte(3)]);
    let len = input_byte(4) as usize;
    let value = input_byte(5);

    if store(BASE.wrapping_add(offset as usize), len, value) {
        action(ACT_STORED);
    } else {
        report_locked();
    }
    exit()
}
