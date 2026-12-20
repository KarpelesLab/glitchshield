// Copyright the glitchshield (Rust) contributors.
// Rust port of GlitchShield by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(test)]
extern crate std;

mod callstack;
pub mod consts;
pub mod ct;
mod flow;
mod flowsig;
mod gsbool;
mod handler;
mod jitter;
mod secenum;
mod secval;
mod volatile;

pub use callstack::{CallGuard, CallStack};
#[doc(hidden)]
pub use flow::__private;
pub use flow::{Counted, SecSwitch, StepCounter, Tracked, counted, switch_default_attack};
pub use flowsig::{FlowSig, flowsig_expect, flowsig_step};
pub use gsbool::GsBool;
pub use handler::{
    GlitchHandler, Reason, clear_glitch_handler, glitch_trigger, set_glitch_handler,
};
pub use jitter::Jitter;
pub use secval::{
    SecU8, SecU8Dual, SecU16, SecU16Dual, SecU32, SecU32Dual, SecU64, SecU64Dual, SecUsize,
    SecUsizeDual, range_check,
};
pub use secenum::{SecEnum, SecState};

#[cfg(test)]
pub(crate) mod testutil {
    /// Install a handler that panics, so `#[should_panic]` tests can
    /// observe a detection. Every test installs the same handler, so the
    /// shared global is not a problem under the parallel test runner.
    pub fn panic_on_glitch() {
        crate::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
    }
}
