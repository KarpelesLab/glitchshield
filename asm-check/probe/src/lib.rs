//! Probe functions for the assembly regression check.
//!
//! Each `gs_probe_*` function is a thin, externally visible wrapper around
//! ONE piece of the glitchshield API, with opaque inputs, so that the code
//! the optimizer generates for it can be inspected in isolation. The
//! expectations live in `../src/expect.rs`: when you add API to
//! glitchshield, add a wrapper here and a row there.
//!
//! Conventions: `GsBool` crosses the boundary as its raw `u32`, protected
//! state is passed by reference so its storage is opaque.
#![no_std]
// The wrappers are never called from C; `extern "C"` only gives them a
// simple, stable calling convention to read in the listings.
#![allow(improper_ctypes_definitions)]

use glitchshield::consts::{ENUM_0, ENUM_1};
use glitchshield::{
    CallStack, FlowSig, GsBool, SecSwitch, SecU32, StepCounter, ct, gs_if, switch_default_attack,
};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

// ---------------------------------------------------------------- handler

/// With the link-time handler the reaction is this function; it is opaque
/// to the optimizer only in so far as it is `inline(never)`.
#[cfg(feature = "link-handler")]
#[unsafe(no_mangle)]
#[inline(never)]
fn glitchshield_glitch_handler(reason: glitchshield::Reason) {
    core::hint::black_box(reason);
}

/// Registers an unknown handler, so that the protected pointer pair is
/// live data (never registering one would let LTO prove it constant).
#[cfg(not(feature = "link-handler"))]
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_set_handler(handler: fn(glitchshield::Reason)) {
    glitchshield::set_glitch_handler(handler);
}

// ---------------------------------------------------------------- GsBool

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_verify(b: u32) {
    GsBool::from_raw(b).verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_assert_true(b: u32) {
    GsBool::from_raw(b).assert_true();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_assert_false(b: u32) {
    GsBool::from_raw(b).assert_false();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_not(b: u32) -> u32 {
    GsBool::from_raw(b).not().to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_and(a: u32, b: u32) -> u32 {
    GsBool::from_raw(a).and(GsBool::from_raw(b)).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_or(a: u32, b: u32) -> u32 {
    GsBool::from_raw(a).or(GsBool::from_raw(b)).to_raw()
}

// ---------------------------------------------------------------- SecU32

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_verify(v: &SecU32) {
    v.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_set(v: &mut SecU32, value: u32) {
    v.set(value);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_get(v: &SecU32) -> u32 {
    v.get()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_inc(v: &mut SecU32) {
    v.inc();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_eq(a: &SecU32, b: &SecU32) -> u32 {
    a.eq(b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_eq_plain(a: &SecU32, plain: u32) -> u32 {
    a.eq_plain(plain).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_add(out: &mut SecU32, a: &SecU32, b: &SecU32) {
    *out = a.add(b);
}

// -------------------------------------------------------------------- ct

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_eq(a: &[u8], b: &[u8]) -> u32 {
    ct::eq(a, b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_eq_u32(a: u32, b: u32) -> u32 {
    ct::eq_u32(a, b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_select_u32(cond: u32, if_true: u32, if_false: u32) -> u32 {
    ct::select_u32(GsBool::from_raw(cond), if_true, if_false)
}

// ------------------------------------------------------------------ flow

/// `gs_if!` on a condition read from protected storage (the recommended
/// use): each evaluation of the condition re-reads and re-verifies it.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_if_secu32(tries: &SecU32, max: &SecU32) -> u32 {
    gs_if!((tries.get() <= max.get()) {
        0x1111_1111
    } else {
        0x2222_2222
    })
}

/// `gs_if!` on plain register values: the two evaluations of the
/// condition are the same pure expression and fold into one compare (a
/// documented weakness). The confirmations on the volatile decision slots
/// must survive nevertheless.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_if_plain(a: u32, b: u32) -> u32 {
    gs_if!((a <= b) {
        0x1111_1111
    } else {
        0x2222_2222
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_switch(cmd: u32) -> u32 {
    let mut sw = SecSwitch::new();
    let r = match cmd {
        ENUM_0 => {
            sw.case(ENUM_0);
            0x1111_1111
        }
        ENUM_1 => {
            sw.case(ENUM_1);
            0x2222_2222
        }
        _ => switch_default_attack(),
    };
    sw.end(cmd);
    r
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_switch_case(sw: &mut SecSwitch, case_id: u32) {
    sw.case(case_id);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_switch_end(sw: &mut SecSwitch, expected: u32) {
    sw.end(expected);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_step_verify(steps: &StepCounter, expected: u32) {
    steps.verify(expected);
}

// ------------------------------------------------------------- callstack

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_callstack_push(cs: &mut CallStack, func_id: u32) {
    cs.push(func_id);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_callstack_pop(cs: &mut CallStack, func_id: u32) {
    cs.pop(func_id);
}

// --------------------------------------------------------------- flowsig

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_flowsig_update(sig: &mut FlowSig, step_id: u32) {
    sig.update(step_id);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_flowsig_verify(sig: &FlowSig, expected: u32) {
    sig.verify(expected);
}
