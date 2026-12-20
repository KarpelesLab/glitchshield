// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0
//
// The scenario follows demos/pin_protected.c of GlitchShield by ZKNox
// (Apache-2.0), rewritten in Rust on top of the glitchshield crate.

//! The PIN verification written with the basic, obvious API only, the
//! way a first-time user following the README's quick start would:
//!
//! * `StepCounter` over the PIN input loop,
//! * `SecU32` try counter, decremented before the compare,
//! * plain `ct::eq` for the compare, giving a `GsBool`,
//! * `gs_if!` on that `GsBool` + `assert_true` / `assert_false`,
//! * `FlowSig` over the whole path, as a check (`verify`),
//! * the shared `unlock()` helper, which hard-codes the command word.
//!
//! It does NOT use the two patterns that `pin_protected` adds (the
//! reference in a `SecBytes`, and the command sealed under the path with
//! `FlowSig::seal` / `unseal`). The difference between the two images is
//! what those patterns buy; this one is "the library alone".
#![no_std]
#![no_main]

use glitchshield::consts::*;
use glitchshield::{FlowSig, Reason, SecU32, StepCounter, ct, gs_if, set_glitch_handler};
use glitchshield_campaign_firmware::abi::{MAX_TRIES, PIN_LEN, STORED_PIN};
use glitchshield_campaign_firmware::{exit, pin_byte, report_detected, report_locked, unlock};

const STEP_DEC: u32 = ENUM_0; // steps of the flow signature
const STEP_CMP: u32 = ENUM_1;
const STEP_OK: u32 = ENUM_2;
const SIG_REJECTED: u32 = FlowSig::expect(&[STEP_DEC, STEP_CMP]);
const SIG_ACCEPTED: u32 = FlowSig::expect(&[STEP_DEC, STEP_CMP, STEP_OK]);

static REFERENCE_PIN: [u8; PIN_LEN] = STORED_PIN;

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

/// The sensitive action.
#[inline(never)]
fn do_unlock() {
    unlock();
}

#[inline(never)]
fn verify(tries: &mut SecU32, pin: &[u8; PIN_LEN]) {
    let mut flow = FlowSig::new();
    tries.eq_plain(0).assert_false(); // no tries left: refuse
    tries.dec(); // pay BEFORE comparing
    flow.step(STEP_DEC);
    let ok = ct::eq(pin, &REFERENCE_PIN);
    flow.step(STEP_CMP);
    gs_if!((ok) {
        ok.assert_true();
        flow.step(STEP_OK);
        flow.verify(SIG_ACCEPTED);
        do_unlock();
        tries.set(MAX_TRIES);
    } else {
        ok.assert_false(); // a VALID refusal, or it is an attack
        flow.verify(SIG_REJECTED);
        report_locked();
    });
    tries.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);
    let mut tries = SecU32::new(MAX_TRIES);

    let mut pin = [0u8; PIN_LEN];
    let mut steps = StepCounter::new();
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = pin_byte(i);
        steps.next();
    }
    steps.verify(PIN_LEN as u32);

    verify(&mut tries, &pin);
    exit()
}
