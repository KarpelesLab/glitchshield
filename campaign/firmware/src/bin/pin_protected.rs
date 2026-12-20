// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0
//
// The scenario follows demos/pin_protected.c of GlitchShield by ZKNox
// (Apache-2.0), rewritten in Rust on top of the glitchshield crate.

//! The same PIN verification written with the public API of the
//! `glitchshield` crate, the way an application would use it:
//!
//! * `StepCounter` over the PIN input loop,
//! * `SecU32` try counter, decremented before the compare,
//! * `ct::eq_distinct` for the compare (candidate against reference),
//!   giving a `GsBool`,
//! * `gs_if!` on that `GsBool` + `assert_true` / `assert_false`,
//! * `FlowSig` over the whole path,
//! * `CallStack` push/pop, `assert_ran`, and an armed token on the
//!   unlock routine,
//! * the unlock command sealed under the decision and unsealed
//!   (`GsBool::unseal`) inside the unlock routine.
#![no_std]
#![no_main]

use core::ptr;

use glitchshield::consts::*;
use glitchshield::{
    CallStack, FlowSig, GsBool, Reason, SecU32, StepCounter, ct, flowsig_expect, gs_if,
    set_glitch_handler,
};
use glitchshield_campaign_firmware::abi::{
    MAX_TRIES, MMIO_UNLOCK, PIN_LEN, STORED_PIN, UNLOCK_MAGIC,
};
use glitchshield_campaign_firmware::{exit, pin_byte, report_detected, report_locked};

const ID_VERIFY: u32 = ENUM_3; // function IDs
const ID_UNLOCK: u32 = ENUM_4;
const TOK_UNLOCK: u32 = ENUM_7; // arm token of the unlock routine
const SIG_INIT: u32 = ENUM_8; // flow-signature constants
const STEP_DEC: u32 = ENUM_9;
const STEP_CMP: u32 = ENUM_10;
const STEP_OK: u32 = ENUM_11;
const SIG_REJECTED: u32 = flowsig_expect(SIG_INIT, &[STEP_DEC, STEP_CMP]);
const SIG_ACCEPTED: u32 = flowsig_expect(SIG_INIT, &[STEP_DEC, STEP_CMP, STEP_OK]);

static REFERENCE_PIN: [u8; PIN_LEN] = STORED_PIN;

struct Device {
    tries: SecU32,
    calls: CallStack,
    sig: FlowSig,
}

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

/// The unlock command, sealed under the decision: the command word
/// itself is nowhere in this image.
const SEALED_UNLOCK: u32 = GsBool::seal(UNLOCK_MAGIC);

/// The protected action, with the command word supplied by the caller
/// (the shared `unlock()` helper hard-codes it).
#[inline(always)]
fn unlock_with(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_UNLOCK as usize as *mut u32, word) }
}

/// The sensitive action. It refuses to run unless its one legitimate
/// call site armed it just before, and it cannot work without the
/// decision: the command it writes is unsealed from `ok` here, at the
/// point of use, so a corrupted jump that lands behind the checks writes
/// a wrong word (see `GsBool::unseal`).
#[inline(never)]
fn do_unlock(dev: &mut Device, ok: GsBool) {
    dev.calls.push(ID_UNLOCK);
    dev.calls.disarm_verify(TOK_UNLOCK);
    unlock_with(ok.unseal(SEALED_UNLOCK));
    dev.calls.pop(ID_UNLOCK);
}

#[inline(never)]
fn verify(dev: &mut Device, pin: &[u8; PIN_LEN]) {
    dev.calls.push(ID_VERIFY);
    dev.sig.start(SIG_INIT);

    // refuse when no tries are left (dual-checked comparison)
    dev.tries.eq_plain(0).assert_false();

    // decrement BEFORE comparing: glitching the decrement away gains
    // nothing, the attempt is already paid for
    dev.tries.dec();
    dev.sig.update(STEP_DEC);

    let ok = ct::eq_distinct(pin, &REFERENCE_PIN);
    dev.sig.update(STEP_CMP);

    gs_if!((ok) {
        ok.assert_true();
        dev.sig.update(STEP_OK);
        dev.sig.verify(SIG_ACCEPTED);
        dev.calls.arm(TOK_UNLOCK);
        do_unlock(dev, ok);
        dev.calls.assert_ran(ID_UNLOCK);
        dev.tries.set(MAX_TRIES);
    } else {
        // `ok` must be a VALID false: anything else is an attack, not a
        // wrong PIN
        ok.assert_false();
        dev.sig.verify(SIG_REJECTED);
        report_locked();
    });

    // the counter must still be intact before we leave
    dev.tries.verify();
    dev.calls.pop(ID_VERIFY);
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);

    let mut dev = Device {
        tries: SecU32::new(MAX_TRIES),
        calls: CallStack::new(),
        sig: FlowSig::new(),
    };

    let mut pin = [0u8; PIN_LEN];
    let mut steps = StepCounter::new();
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = pin_byte(i);
        steps.next();
    }
    steps.verify(PIN_LEN as u32);

    verify(&mut dev, &pin);
    dev.calls.assert_ran(ID_VERIFY);
    exit()
}
