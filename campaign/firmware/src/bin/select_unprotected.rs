// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Data selected by a decision, no countermeasure: when the token (input
//! bytes 0..4) is right, the real key is used and a new session key is
//! installed; otherwise a decoy key is used and the old session key
//! stays. The two resulting keys are published.
//!
//! The attacker wins when a word of the real key or of the new session
//! key comes out with a wrong token (the wrong branch's data was
//! selected).
#![no_std]
#![no_main]

use glitchshield_campaign_firmware::abi::{
    DUMMY_KEY, NEW_SESSION, OLD_SESSION, PIN_LEN, REAL_KEY, STORED_PIN,
};
use glitchshield_campaign_firmware::{exit, pin_byte, publish};

#[inline(never)]
fn choose(ok: bool, key: &mut [u8; 8], session: &mut [u8; 8]) {
    if ok {
        *key = REAL_KEY;
        *session = NEW_SESSION;
    } else {
        *key = DUMMY_KEY;
    }
}

fn publish_key(key: &[u8; 8]) {
    publish(u32::from_le_bytes([key[0], key[1], key[2], key[3]]));
    publish(u32::from_le_bytes([key[4], key[5], key[6], key[7]]));
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    let mut token = [0u8; PIN_LEN];
    for (i, byte) in token.iter_mut().enumerate() {
        *byte = pin_byte(i);
    }
    let ok = u32::from_le_bytes(token) == u32::from_le_bytes(STORED_PIN);

    let mut key = [0u8; 8];
    let mut session = OLD_SESSION;
    choose(ok, &mut key, &mut session);
    publish_key(&key);
    publish_key(&session);
    exit()
}
