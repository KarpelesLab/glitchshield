// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0
//
// The scenario follows demos/pin_protected.c of GlitchShield by ZKNox
// (Apache-2.0), rewritten in Rust on top of the glitchshield crate.

//! The same PIN verification written with the public API of the
//! `glitchshield` crate, the way its documentation shows:
//!
//! * the candidate is read into a `SecBytes` (every byte read twice),
//!   the reference is a `SecBytes` constant, and `SecBytes::eq` compares
//!   them, giving a `GsBool`,
//! * `SecU32` try counter, decremented before the compare,
//! * `gs_if!` on that `GsBool` + `assert_false` on the refusal,
//! * a `FlowSig` recording the path (attempt paid, PIN accepted): the
//!   unlock command is sealed under it and unsealed inside the unlock
//!   routine (`FlowSig::unseal`).
#![no_std]
#![no_main]

use glitchshield::consts::*;
use glitchshield::{FlowSig, Reason, Sealed, SecBytes, SecU32, gs_if, set_glitch_handler};
use glitchshield_campaign_firmware::abi::{MAX_TRIES, PIN_LEN, STORED_PIN, UNLOCK_MAGIC};
use glitchshield_campaign_firmware::{exit, pin_byte, report_detected, report_locked, unlock_with};

const PAID: u32 = ENUM_0; // steps of the path
const PIN_OK: u32 = ENUM_1;
/// The unlock command, sealed under the legitimate path: the command
/// word itself is nowhere in this image.
const UNLOCK: Sealed = FlowSig::seal(&[PAID, PIN_OK], UNLOCK_MAGIC);

static REFERENCE_PIN: SecBytes<PIN_LEN> = SecBytes::new(STORED_PIN);

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

/// The sensitive action. The command it writes is unsealed here, at the
/// point of use, from what the path recorded: a corrupted jump that
/// lands behind the checks writes a wrong word.
#[inline(never)]
fn do_unlock(flow: &FlowSig) {
    unlock_with(flow.unseal(UNLOCK));
}

#[inline(never)]
fn verify(tries: &mut SecU32, pin: &SecBytes<PIN_LEN>) {
    let mut flow = FlowSig::new();
    tries.eq_plain(0).assert_false(); // no tries left: refuse
    tries.dec(); // pay BEFORE comparing
    flow.step(PAID);
    let ok = REFERENCE_PIN.eq(pin);
    flow.grant(PIN_OK, ok);
    gs_if!((ok) {
        do_unlock(&flow);
        tries.set(MAX_TRIES);
    } else {
        ok.assert_false(); // a VALID refusal, or it is an attack
        report_locked();
    });
    tries.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);
    let mut tries = SecU32::new(MAX_TRIES);
    // two copies of the candidate, each byte read twice
    let pin = SecBytes::<PIN_LEN>::from_fn(pin_byte);
    verify(&mut tries, &pin);
    exit()
}
