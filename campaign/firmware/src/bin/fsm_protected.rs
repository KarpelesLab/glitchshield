// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Session state machine and command dispatch with the `glitchshield`
//! API:
//!
//! * `gs_enum!` + `SecState` for the session;
//! * one `FlowSig` per command: the command byte is recorded before the
//!   `match`, and every arm takes the word of its action from the
//!   signature (`unseal`), so an arm reached for another command gets a
//!   detection and a wrong word;
//! * `SecBytes` for the candidate and the reference, `SecBytes::eq` and
//!   `gs_if!` for the login;
//! * the two state-dependent actions (open the session, export) record
//!   their decision in the same signature (`grant`): their words are
//!   sealed under "this command AND this decision".
//!
//! `RESET` needs no state, so nothing but the recorded command stands
//! between another command and its handler: that is on purpose, it is
//! what measures that use of the signature by itself.
//!
//! Same commands and same attacker goals as `fsm_unprotected`: a session
//! opened or the secret exported without the PIN, or a command handler
//! executed that was not asked for.
#![no_std]
#![no_main]

use glitchshield::{
    FlowSig, GsBool, Reason, Sealed, SecBytes, SecState, glitch_trigger, gs_enum, gs_if,
    set_glitch_handler,
};
use glitchshield_campaign_firmware::abi::{
    ACT_EXPORT, ACT_OPEN, ACT_PING, ACT_RESET, CMD_EXPORT, CMD_LOGIN, CMD_PING, CMD_RESET, PIN_LEN,
    STORED_PIN,
};
use glitchshield_campaign_firmware::{
    action, exit, input_byte, pin_byte, report_detected, report_locked,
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

// The command codes as the `match` sees them.
const PING: u32 = CMD_PING as u32;
const LOGIN: u32 = CMD_LOGIN as u32;
const EXPORT: u32 = CMD_EXPORT as u32;
const RESET: u32 = CMD_RESET as u32;

/// The action word of each command, sealed under its path.
const DO_PING: Sealed = FlowSig::seal(&[PING], ACT_PING);
const IN_LOGIN: u32 = FlowSig::expect(&[LOGIN]);
const IN_EXPORT: u32 = FlowSig::expect(&[EXPORT]);
const SEALED_OPEN: u32 = GsBool::seal(ACT_OPEN);
const SEALED_EXPORT: u32 = GsBool::seal(ACT_EXPORT);
const DO_RESET: Sealed = FlowSig::seal(&[RESET], ACT_RESET);

static REFERENCE_PIN: SecBytes<PIN_LEN> = SecBytes::new(STORED_PIN);

fn on_glitch(reason: Reason) {
    report_detected(reason.code())
}

fn login(flow: &mut FlowSig, session: &mut SecState<Session>, pin: &SecBytes<PIN_LEN>) {
    flow.verify(IN_LOGIN);
    let ok = REFERENCE_PIN.eq(pin);
    gs_if!((ok) {
        ok.assert_true();
        session.transition(Session::Locked, Session::Open);
        action(ok.unseal(SEALED_OPEN));
    } else {
        ok.assert_false();
        report_locked();
    });
}

fn export(flow: &mut FlowSig, session: &SecState<Session>) {
    flow.verify(IN_EXPORT);
    let open = session.is(Session::Open);
    gs_if!((open) {
        // re-check the state at the point of use
        session.expect(Session::Open);
        action(open.unseal(SEALED_EXPORT));
    } else {
        open.assert_false();
        report_locked();
    });
}

#[inline(never)]
fn dispatch(session: &mut SecState<Session>, command: u32, pin: &SecBytes<PIN_LEN>) {
    let mut flow = FlowSig::new();
    flow.step(command); // the selector, before the `match`
    match command {
        PING => action(flow.unseal(DO_PING)),
        LOGIN => login(&mut flow, session, pin),
        EXPORT => export(&mut flow, session),
        RESET => action(flow.unseal(DO_RESET)),
        _ => glitch_trigger(Reason::Switch),
    }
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
