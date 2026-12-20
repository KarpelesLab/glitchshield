// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0
//
// The scenario follows demos/pin_unprotected.c of GlitchShield by ZKNox
// (Apache-2.0), rewritten in Rust for a bare-metal target.

//! A textbook PIN verification with no countermeasure: plain try
//! counter, plain `bool` decision, early-exit compare, one branch in
//! front of the unlock.
#![no_std]
#![no_main]

use core::ptr;

use glitchshield_campaign_firmware::abi::{MAX_TRIES, PIN_LEN, STORED_PIN};
use glitchshield_campaign_firmware::{exit, pin_byte, report_locked, unlock};

static mut TRIES_LEFT: u32 = MAX_TRIES;

fn tries_left() -> u32 {
    // SAFETY: single-threaded firmware; the counter is device state, so
    // it is really read from memory.
    unsafe { ptr::read_volatile(&raw const TRIES_LEFT) }
}

fn set_tries_left(value: u32) {
    // SAFETY: as above.
    unsafe { ptr::write_volatile(&raw mut TRIES_LEFT, value) }
}

#[inline(never)]
fn verify(pin: &[u8; PIN_LEN]) -> bool {
    if tries_left() == 0 {
        return false;
    }
    set_tries_left(tries_left() - 1);

    let mut ok = true;
    for i in 0..PIN_LEN {
        if pin[i] != STORED_PIN[i] {
            ok = false;
            break;
        }
    }

    if ok {
        set_tries_left(MAX_TRIES);
    }
    ok
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    let mut pin = [0u8; PIN_LEN];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = pin_byte(i);
    }

    if verify(&pin) {
        unlock();
    } else {
        report_locked();
    }
    exit()
}
