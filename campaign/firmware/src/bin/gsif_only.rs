// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Isolates one primitive: `gs_if!` on a condition over PLAIN values,
//! with nothing else around it. Not a recommended design; it measures
//! what the macro alone buys when the compare operands are ordinary
//! integers.
#![no_std]
#![no_main]

use glitchshield::{Reason, gs_if, set_glitch_handler};
use glitchshield_campaign_firmware::abi::{PIN_LEN, STORED_PIN};
use glitchshield_campaign_firmware::{exit, pin_byte, report_detected, report_locked, unlock};

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);

    let mut pin = [0u8; PIN_LEN];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = pin_byte(i);
    }
    let entered = u32::from_le_bytes(pin);
    let reference = u32::from_le_bytes(STORED_PIN);

    gs_if!((entered == reference) {
        unlock();
    } else {
        report_locked();
    });
    exit()
}
