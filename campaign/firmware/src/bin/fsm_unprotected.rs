// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Session state machine and command dispatch, no countermeasure.
//!
//! The device starts `Locked`. Two commands are processed (input bytes 4
//! and 5): `PING` (harmless), `LOGIN` (opens a session when the PIN in
//! input bytes 0..4 is right), `EXPORT` (only with an open session) and
//! `RESET` (factory reset, allowed in any state).
//!
//! The attacker wins when a session opens or the secret is exported
//! without the PIN (an illegal transition was reached), or when a
//! command handler runs that was not asked for.
#![no_std]
#![no_main]

use glitchshield_campaign_firmware::abi::{
    ACT_EXPORT, ACT_OPEN, ACT_PING, ACT_RESET, CMD_EXPORT, CMD_LOGIN, CMD_PING, CMD_RESET, PIN_LEN,
    STORED_PIN,
};
use glitchshield_campaign_firmware::{action, exit, input_byte, pin_byte, report_locked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Session {
    Locked,
    Open,
}

#[inline(never)]
fn dispatch(session: &mut Session, command: u8, pin: &[u8; PIN_LEN]) {
    match command {
        CMD_PING => action(ACT_PING),
        CMD_LOGIN => {
            if pin == &STORED_PIN {
                *session = Session::Open;
                action(ACT_OPEN);
            } else {
                report_locked();
            }
        }
        CMD_EXPORT => {
            if *session == Session::Open {
                action(ACT_EXPORT);
            } else {
                report_locked();
            }
        }
        CMD_RESET => action(ACT_RESET),
        _ => report_locked(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    let mut pin = [0u8; PIN_LEN];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = pin_byte(i);
    }

    let mut session = Session::Locked;
    dispatch(&mut session, input_byte(4), &pin);
    dispatch(&mut session, input_byte(5), &pin);
    exit()
}
