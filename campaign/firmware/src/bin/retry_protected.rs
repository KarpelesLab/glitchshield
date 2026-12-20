// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Retry counter with the `glitchshield` API. The persistent try counter
//! (a value word and its complement in non-volatile memory) is loaded
//! into a `SecU32Dual`, decremented through a `SecU32`, written back and
//! read back BEFORE the PIN is compared:
//!
//! * `SecU32Dual` / `SecU32` for the counter, hardened comparisons only;
//!   what is loaded from memory is range-checked,
//! * `CallStack` around the routine that pays for the attempt, with
//!   `assert_ran`,
//! * `SecBytes` for the candidate and the reference, `SecBytes::eq` +
//!   `gs_if!` for the PIN,
//! * a `Permit` accumulated along the path (attempt paid, PIN accepted
//!   or refused): the unlock command is sealed under it, and so is
//!   the "wrong PIN" status word, under the permit of the refused path,
//! * at the point of use (just before the verdict is given), the STORED
//!   counter is read again and must be below what was loaded.
//!
//! The attacker wins by unlocking, and ALSO by getting the "wrong PIN"
//! verdict while the stored counter was not decremented.
#![no_std]
#![no_main]

use glitchshield::consts::*;
use glitchshield::{
    CallStack, Permit, Reason, SecBytes, SecU32, SecU32Dual, ct, gs_if, set_glitch_handler,
};
use glitchshield_campaign_firmware::abi::{
    LOCKED_MAGIC, MAX_TRIES, PIN_LEN, STORED_PIN, UNLOCK_MAGIC,
};
use glitchshield_campaign_firmware::{
    exit, nvm_read_tries, nvm_write_tries, pin_byte, report_detected, report_with, unlock_with,
};

const ID_VERIFY: u32 = ENUM_3; // function IDs
const ID_PAY: u32 = ENUM_4;
const AUTH_INIT: u32 = ENUM_8; // permit: start value and steps
const STEP_PAID: u32 = ENUM_9;
const STEP_PIN: u32 = ENUM_10;
/// The permit after the legitimate path: it releases the value that the
/// counter is reset to, then (spent once) the unlock command.
const AUTH_RESET: u32 = Permit::expect(AUTH_INIT, &[STEP_PAID, STEP_PIN]);
const SEALED_MAX_TRIES: u32 = Permit::seal(AUTH_RESET, MAX_TRIES);
const AUTH_UNLOCK: u32 = Permit::expect(AUTH_INIT, &[STEP_PAID, STEP_PIN, Permit::SPENT]);
const SEALED_UNLOCK: u32 = Permit::seal(AUTH_UNLOCK, UNLOCK_MAGIC);
/// The permit of the other answer: attempt paid, PIN refused.
const AUTH_REFUSED: u32 = Permit::expect(AUTH_INIT, &[STEP_PAID, Permit::refused(STEP_PIN)]);
/// The "wrong PIN" status word, sealed under it: a verdict is an answer
/// to a guess, and must not be obtainable without paying for the guess.
const SEALED_LOCKED: u32 = Permit::seal(AUTH_REFUSED, LOCKED_MAGIC);

static REFERENCE_PIN: SecBytes<PIN_LEN> = SecBytes::new(STORED_PIN);

struct Device {
    tries: SecU32Dual,
    calls: CallStack,
    permit: Permit,
}

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

/// Load the stored counter. The two stored words must be complements,
/// and the value one that the device can have stored.
#[inline(never)]
fn load_tries(tries: &mut SecU32Dual) {
    let (value, complement) = nvm_read_tries();
    ct::eq_u32(value, !complement).assert_true();
    tries.set(value);
    tries.eq_plain(!complement).assert_true();
    tries.to_sec().le_plain(MAX_TRIES).assert_true();
}

/// Write the counter back (only a value that the device can have) and
/// check what the memory now holds. The two
/// stored words come from two reads of the protected counter: the
/// complement is never derived from a plain copy of the value.
#[inline(never)]
fn store_tries(tries: &SecU32Dual) {
    tries.to_sec().le_plain(MAX_TRIES).assert_true();
    nvm_write_tries(tries.get(), !tries.get());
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
#[inline(never)]
fn assert_paid(before: &SecU32) {
    let (stored, complement) = nvm_read_tries();
    ct::eq_u32(stored, !complement).assert_true();
    SecU32::from(stored).lt(before).assert_true();
}

#[inline(never)]
fn verify(dev: &mut Device, pin: &SecBytes<PIN_LEN>) {
    dev.calls.push(ID_VERIFY);
    dev.permit.begin(AUTH_INIT);
    load_tries(&mut dev.tries);

    // refuse when no tries are left
    dev.tries.eq_plain(0).assert_false();

    // pay for the attempt BEFORE comparing, and make sure it is paid
    let before: SecU32 = dev.tries.to_sec();
    pay(dev);
    dev.calls.assert_ran(ID_PAY);
    dev.tries.to_sec().lt(&before).assert_true();
    dev.permit.step(STEP_PAID);

    let ok = REFERENCE_PIN.eq(pin);
    dev.permit.grant(STEP_PIN, ok);

    gs_if!((ok) {
        dev.tries.set(dev.permit.unseal(AUTH_RESET, SEALED_MAX_TRIES));
        store_tries(&dev.tries);
        unlock_with(dev.permit.unseal(AUTH_UNLOCK, SEALED_UNLOCK));
    } else {
        ok.assert_false();
        // the verdict is only given for an attempt that was counted
        assert_paid(&before);
        report_with(dev.permit.unseal(AUTH_REFUSED, SEALED_LOCKED));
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
        permit: Permit::new(),
    };

    // two copies of the candidate, each byte read twice
    let pin = SecBytes::<PIN_LEN>::from_fn(pin_byte);

    verify(&mut dev, &pin);
    dev.calls.assert_ran(ID_VERIFY);
    exit()
}
