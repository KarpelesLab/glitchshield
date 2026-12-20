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
//!
//! The checker also reads this file as text: a public function of
//! glitchshield that no wrapper here calls by name must be listed, with a
//! reason, in `UNPROBED` of `../src/expect.rs`.
#![no_std]
// The wrappers are never called from C; `extern "C"` only gives them a
// simple, stable calling convention to read in the listings.
#![allow(improper_ctypes_definitions)]

use glitchshield::consts::{ENUM_0, ENUM_1};
use glitchshield::{
    CallStack, FlowSig, GsBool, Jitter, Permit, Reason, SecBytes, SecState, SecSwitch, SecU32,
    SecU32Dual, SecU64, StepCounter, counted, counted_fold, ct, gs_enum, gs_if, range_check,
    switch_default_attack,
};

gs_enum! {
    /// State machine used by the `SecState` probes.
    pub enum Lock {
        Locked,
        Unlocked,
        Wiped,
    }
}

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

/// Makes `clear_glitch_handler` part of the image.
#[cfg(not(feature = "link-handler"))]
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_clear_handler() {
    glitchshield::clear_glitch_handler();
}

// ---------------------------------------------------------------- GsBool

/// The `const` encoder, at run time: only `black_box` keeps the mask
/// from being recognised.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_from_bool(b: bool) -> u32 {
    GsBool::from_bool(b).to_raw()
}

/// The run-time encoder (`From<bool>`): mask in a volatile slot.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_from(b: bool) -> u32 {
    GsBool::from(b).to_raw()
}

/// The same on a comparison, which is how a `bool` usually arises.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_from_compare(a: u32, b: u32) -> u32 {
    GsBool::from(a < b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_assert_true_with(b: u32) {
    GsBool::from_raw(b).assert_true_with(Reason::Step);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_assert_false_with(b: u32) {
    GsBool::from_raw(b).assert_false_with(Reason::Step);
}

/// The sealed word is a run-time value here; in an application it is a
/// constant computed by `GsBool::seal`.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_unseal(b: u32, sealed: u32) -> u32 {
    GsBool::from_raw(b).unseal(sealed)
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_is_true(b: u32) -> bool {
    GsBool::from_raw(b).is_true()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_is_false(b: u32) -> bool {
    GsBool::from_raw(b).is_false()
}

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

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_xor(a: u32, b: u32) -> u32 {
    GsBool::from_raw(a).xor(GsBool::from_raw(b)).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_bool_equals(a: u32, b: u32) -> u32 {
    GsBool::from_raw(a).equals(GsBool::from_raw(b)).to_raw()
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

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_add_plain(out: &mut SecU32, a: &SecU32, plain: u32) {
    *out = a.add_plain(plain);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_lt(a: &SecU32, b: &SecU32) -> u32 {
    a.lt(b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_le(a: &SecU32, b: &SecU32) -> u32 {
    a.le(b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_lt_plain(a: &SecU32, plain: u32) -> u32 {
    a.lt_plain(plain).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_in_range(addr: &SecU32, size: u32, base: u32, limit: u32) -> u32 {
    addr.in_range(size, base, limit).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_range_check(addr: usize, size: usize, base: usize, limit: usize) -> u32 {
    range_check(addr, size, base, limit).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_neq(a: &SecU32, b: &SecU32) -> u32 {
    a.neq(b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_is_zero(a: &SecU32) -> u32 {
    a.is_zero().to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_in_range_sec(
    addr: &SecU32,
    size: &SecU32,
    base: &SecU32,
    limit: &SecU32,
) -> u32 {
    addr.in_range_sec(size, base, limit).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_dec(v: &mut SecU32) {
    v.dec();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_sub(out: &mut SecU32, a: &SecU32, b: &SecU32) {
    *out = a.sub(b);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_xor_plain(out: &mut SecU32, a: &SecU32, plain: u32) {
    *out = a.xor_plain(plain);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_shl(out: &mut SecU32, a: &SecU32, n: u8) {
    *out = a.shl(n);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32_shr(out: &mut SecU32, a: &SecU32, n: u8) {
    *out = a.shr(n);
}

// ---------------------------------------------------- SecU64, SecU32Dual

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu64_verify(v: &SecU64) {
    v.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu64_add(out: &mut SecU64, a: &SecU64, b: &SecU64) {
    *out = a.add(b);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32dual_verify(v: &SecU32Dual) {
    v.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32dual_get(v: &SecU32Dual) -> u32 {
    v.get()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32dual_set(v: &mut SecU32Dual, value: u32) {
    v.set(value);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32dual_set_from(v: &mut SecU32Dual, value: &SecU32) {
    v.set_from(value);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32dual_to_sec(out: &mut SecU32, v: &SecU32Dual) {
    *out = v.to_sec();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32dual_eq(v: &SecU32Dual, other: &SecU32) -> u32 {
    v.eq(other).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secu32dual_eq_plain(v: &SecU32Dual, plain: u32) -> u32 {
    v.eq_plain(plain).to_raw()
}

// -------------------------------------------------------------------- ct

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_eq_distinct(candidate: &[u8], reference: &[u8]) -> u32 {
    ct::eq_distinct(candidate, reference).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_select_u64(cond: u32, if_true: u64, if_false: u64) -> u64 {
    ct::select_u64(GsBool::from_raw(cond), if_true, if_false)
}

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

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_eq_u64(a: u64, b: u64) -> u32 {
    ct::eq_u64(a, b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_select_bytes(cond: u32, out: &mut [u8], t: &[u8], f: &[u8]) {
    ct::select_bytes(GsBool::from_raw(cond), out, t, f);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_cond_copy(cond: u32, dst: &mut [u8], src: &[u8]) {
    ct::cond_copy(GsBool::from_raw(cond), dst, src);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_refu32_eq(reference: &ct::RefU32, candidate: u32) -> u32 {
    reference.eq(candidate).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_ct_refbytes_eq(reference: &ct::RefBytes<16>, candidate: &[u8]) -> u32 {
    reference.eq(candidate).to_raw()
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

/// `gs_if!` on plain register values. The condition is an ORDERING
/// comparison on purpose: every guard of the macro is an equality test,
/// so the ordering comparisons of the listing are exactly the evaluations
/// of the condition, and there must be two of them.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_if_plain(a: u32, b: u32) -> u32 {
    gs_if!((a <= b) {
        0x1111_1111
    } else {
        0x2222_2222
    })
}

/// `gs_if!` on a hardened condition: never converted to a `bool`.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_if_gsbool(cond: u32) -> u32 {
    gs_if!((GsBool::from_raw(cond)) {
        0x1111_1111
    } else {
        0x2222_2222
    })
}

/// A `for` loop guarded by `counted`: the trip count is verified when the
/// iterator is dropped.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_counted(data: &[u8], expected: u32) -> u32 {
    let mut acc = 0u32;
    for byte in counted(data, expected) {
        acc = acc.wrapping_add(*byte as u32);
    }
    acc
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
pub extern "C" fn gs_probe_switch_end_any(sw: &mut SecSwitch, a: u32, b: u32) {
    sw.end_any(&[a, b]);
}

/// The entry-checked form: selector stored before the `match`, `enter`
/// at the top of the arm, `leave` after it.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_switch_on(cmd: u32) -> u32 {
    let mut sw = SecSwitch::on(cmd);
    let r = match cmd {
        ENUM_0 => {
            sw.enter(ENUM_0);
            0x1111_1111
        }
        ENUM_1 => {
            sw.enter(ENUM_1);
            0x2222_2222
        }
        _ => switch_default_attack(),
    };
    sw.leave(cmd);
    r
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_switch_enter(sw: &mut SecSwitch, case_id: u32) {
    sw.enter(case_id);
}

/// The stored state releases the sealed word.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_switch_unseal(sw: &SecSwitch, case_id: u32, sealed: u32) -> u32 {
    sw.unseal(case_id, sealed)
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_switch_leave(sw: &mut SecSwitch, selector: u32) {
    sw.leave(selector);
}

/// One round of an opaque mixer, out of line: the body of the fold is a
/// call, the case `counted_fold` exists for.
#[inline(never)]
fn probe_round(x: u32) -> u32 {
    core::hint::black_box(x ^ (x >> 15)).wrapping_mul(0x2C1B_3C6D)
}

/// Every round is computed twice, from two copies of the state.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_counted_fold(rounds: u32, init: u32) -> u32 {
    counted_fold(rounds, init, |_, x| probe_round(x))
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_step_verify(steps: &StepCounter, expected: u32) {
    steps.verify(expected);
}

/// A loop counted into an existing counter: nothing is verified here.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_step_track(steps: &mut StepCounter, data: &[u8]) -> u32 {
    let mut acc = 0u32;
    for byte in steps.track(data) {
        acc = acc.wrapping_add(*byte as u32);
    }
    acc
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

/// `enter` pushes, `check` re-reads the top, dropping the guard pops.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_callstack_enter(cs: &mut CallStack, func_id: u32) {
    let mut guard = cs.enter(func_id);
    guard.check();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_callstack_expect_top(cs: &mut CallStack, func_id: u32) {
    cs.expect_top(func_id);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_callstack_assert_ran(cs: &mut CallStack, func_id: u32) {
    cs.assert_ran(func_id);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_callstack_disarm_verify(cs: &mut CallStack, token: u32) {
    cs.disarm_verify(token);
}

// -------------------------------------------------------------- SecState

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_verify(state: &SecState<Lock>) {
    state.verify();
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_is_any(state: &SecState<Lock>) -> u32 {
    state.is_any(&[Lock::Unlocked, Lock::Wiped]).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_eq(a: &SecState<Lock>, b: &SecState<Lock>) -> u32 {
    a.eq(b).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_expect_any(state: &SecState<Lock>) {
    state.expect_any(&[Lock::Unlocked, Lock::Wiped]);
}

/// Decoding for a `match`: the result is the variant's secure code.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_get(state: &SecState<Lock>) -> u32 {
    state.get() as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_set(state: &mut SecState<Lock>) {
    state.set(Lock::Wiped);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_transition_from_any(state: &mut SecState<Lock>) {
    state.transition_from_any(&[Lock::Locked, Lock::Unlocked], Lock::Wiped);
}

/// Returns the hardened decision itself (see `SecState::try_transition`).
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_try_transition(state: &mut SecState<Lock>) -> u32 {
    state.try_transition(Lock::Locked, Lock::Unlocked).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_is(state: &SecState<Lock>) -> u32 {
    state.is(Lock::Unlocked).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_expect(state: &SecState<Lock>) {
    state.expect(Lock::Unlocked);
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_state_transition(state: &mut SecState<Lock>) {
    state.transition(Lock::Locked, Lock::Unlocked);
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

/// The live signature releases the sealed word (a run-time value here).
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_flowsig_unseal(sig: &FlowSig, expected: u32, sealed: u32) -> u32 {
    sig.unseal(expected, sealed)
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_flowsig_suspend(sig: &mut FlowSig) -> u32 {
    sig.suspend()
}

// ---------------------------------------------------------------- permit

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_permit_step(permit: &mut Permit, step_id: u32) {
    permit.step(step_id);
}

/// The decision is folded into the state, not branched on.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_permit_grant(permit: &mut Permit, step_id: u32, decision: u32) {
    permit.grant(step_id, GsBool::from_raw(decision));
}

/// The stored state releases the sealed word, then moves on.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_permit_unseal(permit: &mut Permit, expected: u32, sealed: u32) -> u32 {
    permit.unseal(expected, sealed)
}

// -------------------------------------------------------------- secbytes

/// Each byte of the source is read twice.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secbytes_from_fn(out: &mut SecBytes<8>, source: &[u8; 8]) {
    *out = SecBytes::from_fn(|i| glitchshield_probe_read(source, i));
}

/// An opaque byte source.
#[inline(never)]
fn glitchshield_probe_read(source: &[u8; 8], index: usize) -> u8 {
    core::hint::black_box(source[index & 7])
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secbytes_verify(bytes: &SecBytes<8>) {
    bytes.verify();
}

/// Value copies, then check copies: two passes over different memory.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secbytes_eq(reference: &SecBytes<8>, candidate: &SecBytes<8>) -> u32 {
    reference.eq(candidate).to_raw()
}

#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_secbytes_eq_bytes(reference: &SecBytes<8>, candidate: &[u8; 8]) -> u32 {
    reference.eq_bytes(candidate).to_raw()
}

// ---------------------------------------------------------------- jitter

/// Not a check: here so that the busy loop survives (volatile counter)
/// and so that the remainder has no division-by-zero panic path.
#[unsafe(no_mangle)]
pub extern "C" fn gs_probe_jitter_delay(jitter: &mut Jitter) {
    jitter.delay();
}
