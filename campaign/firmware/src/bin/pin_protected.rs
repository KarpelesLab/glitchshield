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
//! * a `Permit` accumulated along the path (attempt paid, PIN accepted)
//!   and spent inside the unlock routine: the unlock command is sealed
//!   under it (`Permit::unseal`),
#![no_std]
#![no_main]

use glitchshield::consts::*;
use glitchshield::{Permit, Reason, SecBytes, SecU32, gs_if, set_glitch_handler};
use glitchshield_campaign_firmware::abi::{MAX_TRIES, PIN_LEN, STORED_PIN, UNLOCK_MAGIC};
use glitchshield_campaign_firmware::{exit, pin_byte, report_detected, report_locked, unlock_with};

const AUTH_INIT: u32 = ENUM_8; // permit: start value and steps
const STEP_PAID: u32 = ENUM_9;
const STEP_PIN: u32 = ENUM_10;
/// The permit after the legitimate path.
const AUTH_UNLOCK: u32 = Permit::expect(AUTH_INIT, &[STEP_PAID, STEP_PIN]);
/// The unlock command, sealed under that permit: the command word
/// itself is nowhere in this image.
const SEALED_UNLOCK: u32 = Permit::seal(AUTH_UNLOCK, UNLOCK_MAGIC);

static REFERENCE_PIN: SecBytes<PIN_LEN> = SecBytes::new(STORED_PIN);

struct Device {
    tries: SecU32,
    permit: Permit,
}

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

/// The sensitive action. It cannot work without the permit: the command
/// it writes is unsealed here, at the point of use, from what the path
/// accumulated, so a corrupted jump that lands behind the checks writes
/// a wrong word (see `Permit`).
#[inline(never)]
fn do_unlock(dev: &mut Device) {
    unlock_with(dev.permit.unseal(AUTH_UNLOCK, SEALED_UNLOCK));
}

#[inline(never)]
fn verify(dev: &mut Device, pin: &SecBytes<PIN_LEN>) {
    dev.permit.begin(AUTH_INIT);

    // refuse when no tries are left (dual-checked comparison)
    dev.tries.eq_plain(0).assert_false();

    // decrement BEFORE comparing: glitching the decrement away gains
    // nothing, the attempt is already paid for
    dev.tries.dec();
    dev.permit.step(STEP_PAID);

    let ok = REFERENCE_PIN.eq(pin);
    dev.permit.grant(STEP_PIN, ok);

    gs_if!((ok) {
        do_unlock(dev);
        dev.tries.set(MAX_TRIES);
    } else {
        // `ok` must be a VALID false: anything else is an attack, not a
        // wrong PIN
        ok.assert_false();
        report_locked();
    });

    // the counter must still be intact before we leave
    dev.tries.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);

    let mut dev = Device {
        tries: SecU32::new(MAX_TRIES),
        permit: Permit::new(),
    };

    // two copies of the candidate, each byte read twice
    let pin = SecBytes::<PIN_LEN>::from_fn(pin_byte);

    verify(&mut dev, &pin);
    exit()
}
