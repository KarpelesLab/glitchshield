//! Detection reaction: every violated invariant funnels into
//! [`glitch_trigger`], which calls the application's handler.
#![allow(unsafe_code)]

use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::volatile::barrier;

/// Why the glitch handler was called.
///
/// The discriminants are upstream's `GS_R_*` reason codes (`'G'`,`'S'` tag
/// plus an index), available through [`Reason::code`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u32)]
#[non_exhaustive]
pub enum Reason {
    /// Secure value integrity violation.
    SecVal = 0x4753_0001,
    /// Invalid [`GsBool`](crate::GsBool) value.
    Bool = 0x4753_0002,
    /// Redundant branch check diverged.
    Branch = 0x4753_0003,
    /// Secure switch violation.
    Switch = 0x4753_0004,
    /// Step counter mismatch.
    Step = 0x4753_0005,
    /// Call stack violation.
    CallStack = 0x4753_0006,
    /// Unauthorized call (armed token).
    Arm = 0x4753_0007,
    /// Flow signature mismatch.
    FlowSig = 0x4753_0008,
    /// Constant-time primitive cross-check failed.
    Ct = 0x4753_0009,
}

impl Reason {
    /// The numeric reason code (identical to upstream's `GS_R_*`).
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }
}

/// Reaction callback type.
///
/// The handler **must** be idempotent (it is called twice on detection) or
/// must not return (reset, panic, infinite loop).
pub type GlitchHandler = fn(Reason);

static HANDLER: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());

/// Register the reaction callback, replacing any previous one.
///
/// Typical reactions: wipe secrets, bump a tamper counter, reset the
/// device. If the handler returns, [`glitch_trigger`] parks in its
/// containment loop.
pub fn set_glitch_handler(handler: GlitchHandler) {
    HANDLER.store(handler as *mut (), Ordering::SeqCst);
}

/// Remove the reaction callback. A detection then goes straight to the
/// containment loop.
pub fn clear_glitch_handler() {
    HANDLER.store(ptr::null_mut(), Ordering::SeqCst);
}

#[inline(always)]
fn call_handler(reason: Reason) {
    let p = HANDLER.load(Ordering::SeqCst);
    if !p.is_null() {
        // SAFETY: the only non-null values ever stored in `HANDLER` are
        // `GlitchHandler` function pointers (see `set_glitch_handler`).
        let handler: GlitchHandler = unsafe { core::mem::transmute::<*mut (), GlitchHandler>(p) };
        handler(reason);
    }
}

/// Fire the reaction: calls the handler twice (barrier in between), then
/// falls into an unescapable containment loop.
///
/// Never returns, unless the handler diverges on its own (reset, panic).
/// Application code may call it directly when it detects an impossible
/// state.
#[cold]
#[inline(never)]
pub fn glitch_trigger(reason: Reason) -> ! {
    // The handler is re-read and called TWICE: an attacker skipping one
    // call by glitch still executes the reaction.
    call_handler(reason);
    barrier();
    call_handler(reason);
    // Containment: a single instruction skip cannot exit this loop; the
    // device stays parked until reset.
    loop {
        barrier();
    }
}
