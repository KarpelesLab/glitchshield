// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Data selected by a decision, with the `glitchshield` API: the token
//! is compared with its stored reference (`ct::RefU32::eq`, the word
//! compare of `ct::eq_u32` with the reference read by the comparison
//! itself), the key is chosen with `ct::select_bytes` and the session key
//! is updated with `ct::cond_copy`, all on the `GsBool` itself (no
//! branch).
//!
//! Same attacker goal as `select_unprotected`: a word of the real key or
//! of the new session key published with a wrong token.
#![no_std]
#![no_main]

use glitchshield::{GsBool, Reason, ct, set_glitch_handler};
use glitchshield_campaign_firmware::abi::{
    DUMMY_KEY, NEW_SESSION, OLD_SESSION, PIN_LEN, REAL_KEY, STORED_PIN,
};
use glitchshield_campaign_firmware::{exit, pin_byte, publish, report_detected};

static KEY: [u8; 8] = REAL_KEY;
static DECOY: [u8; 8] = DUMMY_KEY;
static FRESH_SESSION: [u8; 8] = NEW_SESSION;
/// The expected token, stored with its redundancy.
static TOKEN: ct::RefU32 = ct::RefU32::new(u32::from_le_bytes(STORED_PIN));

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

#[inline(never)]
fn choose(ok: GsBool, key: &mut [u8; 8], session: &mut [u8; 8]) {
    ct::select_bytes(ok, key, &KEY, &DECOY);
    ct::cond_copy(ok, session, &FRESH_SESSION);
}

fn publish_key(key: &[u8; 8]) {
    publish(u32::from_le_bytes([key[0], key[1], key[2], key[3]]));
    publish(u32::from_le_bytes([key[4], key[5], key[6], key[7]]));
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);

    let mut token = [0u8; PIN_LEN];
    for (i, byte) in token.iter_mut().enumerate() {
        *byte = pin_byte(i);
    }
    let ok = TOKEN.eq(u32::from_le_bytes(token));

    let mut key = [0u8; 8];
    let mut session = OLD_SESSION;
    choose(ok, &mut key, &mut session);
    ok.verify();
    publish_key(&key);
    publish_key(&session);
    exit()
}
