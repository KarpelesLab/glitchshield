// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Retry counter, no countermeasure: the persistent try counter is read,
//! decremented and written back with plain code, then the PIN is
//! compared.
//!
//! The attacker wins by unlocking, and ALSO by learning that the PIN was
//! wrong without paying for the attempt (the counter in non-volatile
//! memory is not decremented): that makes the PIN brute-forceable.
#![no_std]
#![no_main]

use glitchshield_campaign_firmware::abi::{MAX_TRIES, PIN_LEN, STORED_PIN};
use glitchshield_campaign_firmware::{
    exit, nvm_read_tries, nvm_write_tries, pin_byte, report_locked, unlock,
};

#[inline(never)]
fn verify(pin: &[u8; PIN_LEN]) -> bool {
    let (tries, complement) = nvm_read_tries();
    if tries != !complement || tries == 0 {
        return false;
    }
    // count the attempt before comparing
    let left = tries - 1;
    nvm_write_tries(left, !left);

    let ok = pin == &STORED_PIN;
    if ok {
        nvm_write_tries(MAX_TRIES, !MAX_TRIES);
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
