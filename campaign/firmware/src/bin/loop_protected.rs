// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Two loops that must run to the end, with the `glitchshield` API:
//!
//! * the key stretch is a `for` loop guarded by `counted`;
//! * the wipe follows the `StepCounter` loop-trip recipe (expected count
//!   computed before the loop, one `next()` per round, `verify`
//!   afterwards), then reads the key slot back in a second guarded loop,
//!   because a trip count says nothing about a fault inside one body;
//! * both routines are registered in a `CallStack`, and `main` checks
//!   with `assert_ran` that each one really ran before it uses the
//!   result.
//!
//! Same attacker goals as `loop_unprotected`: a key stretched with
//! FEWER rounds published, or "wiped" signalled over a key slot that
//! still holds a secret byte.
#![no_std]
#![no_main]

use glitchshield::consts::{ENUM_3, ENUM_4};
use glitchshield::{CallStack, Reason, SecU32, StepCounter, counted, set_glitch_handler};
use glitchshield_campaign_firmware::abi::{ACT_WIPED, KEYSLOT_LEN, STRETCH_ROUNDS, stretch_round};
use glitchshield_campaign_firmware::{
    action, exit, input_byte, keyslot_read, keyslot_write, publish, report_detected,
};

const ID_STRETCH: u32 = ENUM_3;
const ID_WIPE: u32 = ENUM_4;

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

#[inline(never)]
fn stretch(calls: &mut CallStack, password: u32) -> u32 {
    calls.push(ID_STRETCH);
    let mut key = password;
    for _ in counted(0..STRETCH_ROUNDS, STRETCH_ROUNDS) {
        key = stretch_round(key);
    }
    calls.pop(ID_STRETCH);
    key
}

#[inline(never)]
fn wipe(calls: &mut CallStack) {
    calls.push(ID_WIPE);
    let mut left = KEYSLOT_LEN;
    let expected = left as u32;

    let mut steps = StepCounter::new();
    while left > 0 {
        left -= 1;
        keyslot_write(left, 0);
        steps.next(); // last statement of the body
    }
    steps.verify(expected);

    // read back: every byte must be zero now
    let mut residue = 0u8;
    for i in counted(0..KEYSLOT_LEN, KEYSLOT_LEN as u32) {
        residue |= keyslot_read(i);
    }
    SecU32::from(residue as u32).is_zero().assert_true();
    calls.pop(ID_WIPE);
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);
    let mut calls = CallStack::new();

    let password = u32::from_le_bytes([input_byte(0), input_byte(1), input_byte(2), input_byte(3)]);
    let key = stretch(&mut calls, password);
    calls.assert_ran(ID_STRETCH);
    publish(key);

    wipe(&mut calls);
    calls.assert_ran(ID_WIPE);
    action(ACT_WIPED);
    exit()
}
