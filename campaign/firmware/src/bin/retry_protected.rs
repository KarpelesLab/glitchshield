// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Retry counter with the `glitchshield` API. The persistent try counter
//! (a value word and its complement in non-volatile memory) is loaded
//! into a `SecU32Dual`, decremented through a `SecU32`, written back and
//! read back BEFORE the PIN is compared:
//!
//! * `SecU32Dual` / `SecU32` for the counter, hardened comparisons only;
//!   what is loaded from memory is range-checked,
//! * `SecBytes` for the candidate and the reference, `SecBytes::eq` +
//!   `gs_if!` for the PIN,
//! * a `FlowSig` recording the path (attempt paid, PIN accepted or
//!   refused): the unlock command is sealed under the accepted path,
//!   and the "wrong PIN" status word under the refused one,
//! * at the point of use (just before the verdict is given), the STORED
//!   counter is read again and must be below what was loaded.
//!
//! The attacker wins by unlocking, and ALSO by getting the "wrong PIN"
//! verdict while the stored counter was not decremented.
#![no_std]
#![no_main]

use glitchshield::consts::*;
use glitchshield::{
    FlowSig, Reason, Sealed, SecBytes, SecU32, SecU32Dual, ct, gs_if, set_glitch_handler,
};
use glitchshield_campaign_firmware::abi::{
    LOCKED_MAGIC, MAX_TRIES, PIN_LEN, STORED_PIN, UNLOCK_MAGIC,
};
use glitchshield_campaign_firmware::{
    exit, nvm_read_tries, nvm_write_tries, pin_byte, report_detected, report_with, unlock_with,
};

const PAID: u32 = ENUM_0; // steps of the path
const PIN_OK: u32 = ENUM_1;
const PIN_WRONG: u32 = ENUM_2;
/// Sealed under the accepted path: the value that the counter is reset
/// to, and the unlock command.
const RESET_TRIES: Sealed = FlowSig::seal(&[PAID, PIN_OK], MAX_TRIES);
const UNLOCK: Sealed = FlowSig::seal(&[PAID, PIN_OK], UNLOCK_MAGIC);
/// Sealed under the refused path: the "wrong PIN" status word. A verdict
/// is an answer to a guess, and must not be obtainable without paying
/// for the guess.
const LOCKED: Sealed = FlowSig::seal(&[PAID, PIN_WRONG], LOCKED_MAGIC);

static REFERENCE_PIN: SecBytes<PIN_LEN> = SecBytes::new(STORED_PIN);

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
/// check what the memory now holds. The two stored words come from two
/// reads of the protected counter: the complement is never derived from
/// a plain copy of the value.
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
fn pay(tries: &mut SecU32Dual, flow: &mut FlowSig) {
    let before = tries.to_sec();
    let mut left = tries.to_sec();
    left.dec();
    tries.set_from(&left);
    store_tries(tries);
    tries.to_sec().lt(&before).assert_true();
    flow.step(PAID);
}

/// The STORED counter must be intact and below `before`.
#[inline(never)]
fn assert_paid(before: &SecU32) {
    let (stored, complement) = nvm_read_tries();
    ct::eq_u32(stored, !complement).assert_true();
    SecU32::from(stored).lt(before).assert_true();
}

#[inline(never)]
fn verify(tries: &mut SecU32Dual, pin: &SecBytes<PIN_LEN>) {
    let mut flow = FlowSig::new();
    load_tries(tries);
    tries.eq_plain(0).assert_false(); // no tries left: refuse

    // pay for the attempt BEFORE comparing
    let before: SecU32 = tries.to_sec();
    pay(tries, &mut flow);

    let ok = REFERENCE_PIN.eq(pin);
    gs_if!((ok) {
        flow.grant(PIN_OK, ok);
        tries.set(flow.unseal(RESET_TRIES));
        store_tries(tries);
        unlock_with(flow.unseal(UNLOCK));
    } else {
        flow.grant(PIN_WRONG, !ok);
        // the verdict is only given for an attempt that was counted
        assert_paid(&before);
        report_with(flow.unseal(LOCKED));
    });
    tries.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);
    let mut tries = SecU32Dual::new(0);
    // two copies of the candidate, each byte read twice
    let pin = SecBytes::<PIN_LEN>::from_fn(pin_byte);
    verify(&mut tries, &pin);
    exit()
}
