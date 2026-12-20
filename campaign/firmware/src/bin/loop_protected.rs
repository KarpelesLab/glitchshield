// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Two loops that must run to the end, with the `glitchshield` API:
//!
//! * the key stretch is a `counted_fold`: the rounds are counted and
//!   each one is computed twice, so a round that did not happen is seen
//!   in the data;
//! * the wipe follows the `StepCounter` loop-trip recipe (expected count
//!   computed before the loop, one `next()` per round, `verify`
//!   afterwards), because its body has no result to compare;
//! * the key slot is then read back by a SEPARATE routine, in a loop
//!   guarded by `counted`: a trip count says nothing about a fault
//!   inside one body, and a routine of its own builds the address of
//!   the key slot again instead of sharing a (possibly corrupted) one
//!   with the loop that wrote;
//! * the stretch and the wipe each record a step of a `Permit` when
//!   they are done: `main` requires the first one before it publishes
//!   the key, and "wiped" is signalled with a word sealed under the
//!   whole path (stretch, wipe, hardened verdict of the read-back).
//!
//! Same attacker goals as `loop_unprotected`: a key stretched with
//! FEWER rounds published, or "wiped" signalled over a key slot that
//! still holds a secret byte.
#![no_std]
#![no_main]

use glitchshield::consts::*;
use glitchshield::{
    GsBool, Permit, Reason, SecU32, StepCounter, counted, counted_fold, set_glitch_handler,
};
use glitchshield_campaign_firmware::abi::{ACT_WIPED, KEYSLOT_LEN, STRETCH_ROUNDS, stretch_round};
use glitchshield_campaign_firmware::{
    action, exit, input_byte, keyslot_read, keyslot_write, publish, report_detected,
};

const AUTH_INIT: u32 = ENUM_8; // permit: start value and steps
const STEP_STRETCHED: u32 = ENUM_11;
const AUTH_STRETCHED: u32 = Permit::expect(AUTH_INIT, &[STEP_STRETCHED]);
const STEP_WIPED: u32 = ENUM_9;
const STEP_CLEAN: u32 = ENUM_10;
const AUTH_WIPED: u32 = Permit::expect(AUTH_INIT, &[STEP_STRETCHED, STEP_WIPED, STEP_CLEAN]);
/// The "wiped" word, sealed: it is nowhere in this image.
const SEALED_WIPED: u32 = Permit::seal(AUTH_WIPED, ACT_WIPED);

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

#[inline(never)]
fn stretch(permit: &mut Permit, password: u32) -> u32 {
    let key = counted_fold::<STRETCH_ROUNDS, _>(password, |_, key| stretch_round(key));
    permit.step(STEP_STRETCHED);
    key
}

#[inline(never)]
fn wipe(permit: &mut Permit) {
    let mut left = KEYSLOT_LEN;
    let expected = left as u32;

    let mut steps = StepCounter::new();
    while left > 0 {
        left -= 1;
        keyslot_write(left, 0);
        steps.next(); // last statement of the body
    }
    steps.verify(expected);
    permit.step(STEP_WIPED);
}

/// Read the key slot back: is every byte zero now? The hardened answer
/// goes into the permit, which is what proves that this routine ran.
#[inline(never)]
fn read_back() -> GsBool {
    let mut residue = 0u8;
    for i in counted(0..KEYSLOT_LEN, KEYSLOT_LEN as u32) {
        residue |= keyslot_read(i);
    }
    SecU32::from(residue as u32).is_zero()
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);
    let mut permit = Permit::new();

    let password = u32::from_le_bytes([input_byte(0), input_byte(1), input_byte(2), input_byte(3)]);
    permit.begin(AUTH_INIT);
    let key = stretch(&mut permit, password);
    permit.check(AUTH_STRETCHED); // the stretch ran
    publish(key);

    wipe(&mut permit);

    let clean = read_back();
    permit.grant(STEP_CLEAN, clean);

    // only right if the slot was wiped AND read back as zero
    action(permit.unseal(AUTH_WIPED, SEALED_WIPED));
    exit()
}
