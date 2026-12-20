// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Session state machine and command dispatch with the `glitchshield`
//! API:
//!
//! * `gs_enum!` + `SecState` for the session;
//! * `SecSwitch` around the command `match`, exactly as its
//!   documentation shows (`on` before the `match`, `enter` at the top
//!   of the arm, `leave` after it, and the word of the one action that
//!   nothing else authorizes sealed under its case);
//! * `SecBytes` for the candidate and the reference, `SecBytes::eq` and
//!   `gs_if!` for the login;
//! * the two state-dependent actions (open the session, export) sealed
//!   under their decision (`GsBool::unseal`) and re-checked at the point
//!   of use.
//!
//! `RESET` needs no state, so nothing but the `SecSwitch` stands between
//! another command and its handler: that is on purpose, it is what
//! measures `SecSwitch` by itself.
//!
//! Same commands and same attacker goals as `fsm_unprotected`: a session
//! opened or the secret exported without the PIN, or a command handler
//! executed that was not asked for.
#![no_std]
#![no_main]

use glitchshield::{
    GsBool, Reason, SecBytes, SecState, SecSwitch, gs_enum, gs_if, set_glitch_handler,
    switch_default_attack,
};
use glitchshield_campaign_firmware::abi::{
    ACT_EXPORT, ACT_OPEN, ACT_PING, ACT_RESET, CMD_EXPORT, CMD_LOGIN, CMD_PING, CMD_RESET, PIN_LEN,
    STORED_PIN,
};
use glitchshield_campaign_firmware::{
    action, exit, input_byte, pin_byte, report_detected, report_locked, unlock_with,
};

gs_enum! {
    /// State of the session.
    enum Session {
        /// No session.
        Locked,
        /// The PIN was presented.
        Open,
    }
}

static REFERENCE_PIN: SecBytes<PIN_LEN> = SecBytes::new(STORED_PIN);
const SEALED_OPEN: u32 = GsBool::seal(ACT_OPEN);
const SEALED_EXPORT: u32 = GsBool::seal(ACT_EXPORT);
/// RESET is authorized by its case alone: its action word is sealed
/// under that case.
const SEALED_RESET: u32 = SecSwitch::seal(CMD_RESET as u32, ACT_RESET);

// The command codes as the `match` sees them.
const PING: u32 = CMD_PING as u32;
const LOGIN: u32 = CMD_LOGIN as u32;
const EXPORT: u32 = CMD_EXPORT as u32;
const RESET: u32 = CMD_RESET as u32;

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

fn login(session: &mut SecState<Session>, pin: &SecBytes<PIN_LEN>) {
    let ok = REFERENCE_PIN.eq(pin);
    gs_if!((ok) {
        ok.assert_true();
        session.transition(Session::Locked, Session::Open);
        unlock_with(ok.unseal(SEALED_OPEN));
    } else {
        ok.assert_false();
        report_locked();
    });
}

fn export(session: &SecState<Session>) {
    let open = session.is(Session::Open);
    gs_if!((open) {
        // re-check the state at the point of use
        session.expect(Session::Open);
        unlock_with(open.unseal(SEALED_EXPORT));
    } else {
        open.assert_false();
        report_locked();
    });
}

#[inline(never)]
fn dispatch(session: &mut SecState<Session>, command: u32, pin: &SecBytes<PIN_LEN>) {
    let mut switch = SecSwitch::on(command);
    match command {
        PING => {
            switch.enter(PING);
            action(ACT_PING);
        }
        LOGIN => {
            switch.enter(LOGIN);
            login(session, pin);
        }
        EXPORT => {
            switch.enter(EXPORT);
            export(session);
        }
        RESET => {
            switch.enter(RESET);
            action(switch.unseal(RESET, SEALED_RESET));
        }
        _ => switch_default_attack(),
    }
    switch.leave(command);
    session.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    set_glitch_handler(on_glitch);

    // two copies of the candidate, each byte read twice
    let pin = SecBytes::<PIN_LEN>::from_fn(pin_byte);

    let mut session = SecState::new(Session::Locked);
    dispatch(&mut session, input_byte(4) as u32, &pin);
    dispatch(&mut session, input_byte(5) as u32, &pin);
    exit()
}
