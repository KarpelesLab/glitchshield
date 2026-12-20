// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Two loops that must run to the end, no countermeasure: an iterated
//! key stretch (`STRETCH_ROUNDS` rounds over the password in input bytes
//! 0..4, result published), then a wipe of the key slot, byte by byte,
//! followed by the "wiped" signal.
//!
//! The attacker wins when a key stretched with FEWER rounds is
//! published, or when "wiped" is signalled while the key slot still
//! holds a secret byte.
#![no_std]
#![no_main]

use glitchshield_campaign_firmware::abi::{ACT_WIPED, KEYSLOT_LEN, STRETCH_ROUNDS, stretch_round};
use glitchshield_campaign_firmware::{action, exit, input_byte, keyslot_write, publish};

#[inline(never)]
fn stretch(password: u32) -> u32 {
    let mut key = password;
    for _ in 0..STRETCH_ROUNDS {
        key = stretch_round(key);
    }
    key
}

#[inline(never)]
fn wipe() {
    for i in 0..KEYSLOT_LEN {
        keyslot_write(i, 0);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    let password = u32::from_le_bytes([input_byte(0), input_byte(1), input_byte(2), input_byte(3)]);
    publish(stretch(password));
    wipe();
    action(ACT_WIPED);
    exit()
}
