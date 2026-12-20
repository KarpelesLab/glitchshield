// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Two loops that must run to the end, with the `glitchshield` API:
//!
//! * the key stretch is a `counted_fold`: the rounds are counted and
//!   each one is computed twice, so a round that did not happen is seen
//!   in the data;
//! * the wipe counts its rounds in a `StepCounter` (one `next()` per
//!   round, `verify` afterwards), because its body has no result to
//!   compare;
//! * the key slot is then read back by a SEPARATE routine, in a loop
//!   counted the same way: a trip count says nothing about a fault
//!   inside one body, and a routine of its own builds the address of
//!   the key slot again instead of sharing a (possibly corrupted) one
//!   with the loop that wrote;
//! * the stretch and the wipe each record a step of a `FlowSig` when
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
    FlowSig, GsBool, Reason, Sealed, SecU32, StepCounter, counted_fold, set_glitch_handler,
};
use glitchshield_campaign_firmware::abi::{ACT_WIPED, KEYSLOT_LEN, STRETCH_ROUNDS, stretch_round};
use glitchshield_campaign_firmware::{
    action, exit, input_byte, keyslot_read, keyslot_write, publish, report_detected,
};

const STRETCHED: u32 = ENUM_0; // steps of the path
const WIPED: u32 = ENUM_1;
const CLEAN: u32 = ENUM_2;
const AFTER_STRETCH: u32 = FlowSig::expect(&[STRETCHED]);
/// The "wiped" word, sealed: it is nowhere in this image.
const SIGNAL_WIPED: Sealed = FlowSig::seal(&[STRETCHED, WIPED, CLEAN], ACT_WIPED);

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

#[inline(never)]
fn stretch(flow: &mut FlowSig, password: u32) -> u32 {
    let key = counted_fold::<STRETCH_ROUNDS, _>(password, |_, key| stretch_round(key));
    flow.step(STRETCHED);
    key
}

#[inline(never)]
fn wipe(flow: &mut FlowSig) {
    let mut left = KEYSLOT_LEN;
    let expected = left as u32;

    let mut steps = StepCounter::new();
    while left > 0 {
        left -= 1;
        keyslot_write(left, 0);
        steps.next(); // last statement of the body
    }
    steps.verify(expected);
    flow.step(WIPED);
}

/// Read the key slot back: is every byte zero now? The hardened answer
/// goes into the flow signature, which is what proves that this routine
/// ran.
#[inline(never)]
fn read_back() -> GsBool {
    let mut residue = 0u8;
    let mut steps = StepCounter::new();
    for i in 0..KEYSLOT_LEN {
        residue |= keyslot_read(i);
        steps.next();
    }
    steps.verify(KEYSLOT_LEN as u32);
    SecU32::from(residue as u32).is_zero()
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);
    let mut flow = FlowSig::new();

    let password = u32::from_le_bytes([input_byte(0), input_byte(1), input_byte(2), input_byte(3)]);
    let key = stretch(&mut flow, password);
    flow.verify(AFTER_STRETCH); // the stretch ran
    publish(key);

    wipe(&mut flow);
    let clean = read_back();
    flow.grant(CLEAN, clean);

    // only right if the slot was wiped AND read back as zero
    action(flow.unseal(SIGNAL_WIPED));
    exit()
}
