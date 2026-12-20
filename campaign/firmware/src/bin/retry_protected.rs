// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Retry counter with the `glitchshield` API. The persistent try counter
//! (a value word and its complement in non-volatile memory) is loaded
//! into a `SecU32Dual`, decremented through a `SecU32`, written back and
//! read back BEFORE the PIN is compared:
//!
//! * `SecU32Dual` / `SecU32` for the counter, hardened comparisons only,
//! * `CallStack` around the routine that pays for the attempt, with
//!   `assert_ran`, and `FlowSig` over the whole path,
//! * `ct::eq_distinct` + `gs_if!` for the PIN, the unlock command sealed
//!   under the decision,
//! * at the point of use (just before the verdict is given), the STORED
//!   counter is read again and must be below what was loaded.
//!
//! The attacker wins by unlocking, and ALSO by getting the "wrong PIN"
//! verdict while the stored counter was not decremented.
#![no_std]
#![no_main]

use glitchshield::consts::*;
use glitchshield::{
    CallStack, FlowSig, GsBool, Reason, SecU32, SecU32Dual, ct, flowsig_expect, gs_if,
    set_glitch_handler,
};
use glitchshield_campaign_firmware::abi::{MAX_TRIES, PIN_LEN, STORED_PIN, UNLOCK_MAGIC};
use glitchshield_campaign_firmware::{
    exit, nvm_read_tries, nvm_write_tries, pin_byte, report_detected, report_locked, unlock_with,
};

const ID_VERIFY: u32 = ENUM_3; // function IDs
const ID_PAY: u32 = ENUM_4;
const SIG_INIT: u32 = ENUM_8; // flow-signature constants
const STEP_PAID: u32 = ENUM_9;
const STEP_CMP: u32 = ENUM_10;
const STEP_OK: u32 = ENUM_11;
const SIG_REJECTED: u32 = flowsig_expect(SIG_INIT, &[STEP_PAID, STEP_CMP]);
const SIG_ACCEPTED: u32 = flowsig_expect(SIG_INIT, &[STEP_PAID, STEP_CMP, STEP_OK]);

static REFERENCE_PIN: [u8; PIN_LEN] = STORED_PIN;
const SEALED_UNLOCK: u32 = GsBool::seal(UNLOCK_MAGIC);

struct Device {
    tries: SecU32Dual,
    calls: CallStack,
    sig: FlowSig,
}

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

/// Load the stored counter. The two stored words must be complements.
fn load_tries(tries: &mut SecU32Dual) {
    let (value, complement) = nvm_read_tries();
    ct::eq_u32(value, !complement).assert_true();
    tries.set(value);
    tries.eq_plain(!complement).assert_true();
}

/// Write the counter back and check what the memory now holds.
fn store_tries(tries: &SecU32Dual) {
    let value = tries.get();
    nvm_write_tries(value, !value);
    let (stored, complement) = nvm_read_tries();
    tries.eq_plain(stored).assert_true();
    tries.eq_plain(!complement).assert_true();
}

/// Pay for the attempt: one try less, in memory.
#[inline(never)]
fn pay(dev: &mut Device) {
    dev.calls.push(ID_PAY);
    let mut left = dev.tries.to_sec();
    left.dec();
    dev.tries.set_from(&left);
    store_tries(&dev.tries);
    dev.calls.pop(ID_PAY);
}

/// The STORED counter must be intact and below `before`.
fn assert_paid(before: &SecU32) {
    let (stored, complement) = nvm_read_tries();
    ct::eq_u32(stored, !complement).assert_true();
    SecU32::from(stored).lt(before).assert_true();
}

#[inline(never)]
fn verify(dev: &mut Device, pin: &[u8; PIN_LEN]) {
    dev.calls.push(ID_VERIFY);
    dev.sig.start(SIG_INIT);
    load_tries(&mut dev.tries);

    // refuse when no tries are left
    dev.tries.eq_plain(0).assert_false();

    // pay for the attempt BEFORE comparing, and make sure it is paid
    let before: SecU32 = dev.tries.to_sec();
    pay(dev);
    dev.calls.assert_ran(ID_PAY);
    dev.tries.to_sec().lt(&before).assert_true();
    dev.sig.update(STEP_PAID);

    let ok = ct::eq_distinct(pin, &REFERENCE_PIN);
    dev.sig.update(STEP_CMP);

    gs_if!((ok) {
        ok.assert_true();
        dev.sig.update(STEP_OK);
        dev.sig.verify(SIG_ACCEPTED);
        dev.tries.set(MAX_TRIES);
        store_tries(&dev.tries);
        unlock_with(ok.unseal(SEALED_UNLOCK));
    } else {
        ok.assert_false();
        dev.sig.verify(SIG_REJECTED);
        // the verdict is only given for an attempt that was counted
        assert_paid(&before);
        report_locked();
    });
    dev.tries.verify();
    dev.calls.pop(ID_VERIFY);
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);

    let mut dev = Device {
        tries: SecU32Dual::new(0),
        calls: CallStack::new(),
        sig: FlowSig::new(),
    };

    let mut pin = [0u8; PIN_LEN];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = pin_byte(i);
    }

    verify(&mut dev, &pin);
    dev.calls.assert_ran(ID_VERIFY);
    exit()
}
