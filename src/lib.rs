// Copyright the glitchshield (Rust) contributors.
// Rust port of GlitchShield by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
//!
//! ## Build configuration and usage patterns
//!
//! The countermeasures are written for, and measured on, **optimized**
//! builds: `campaign/` in the repository runs the compiled RV32 firmware
//! in a simulator and injects instruction skips and bit flips, at
//! opt-levels 1, 2, 3, `s` and `z`, with and without LTO.
//!
//! * **Unoptimized builds (`opt-level = 0`) are not a protected
//!   configuration.** Nothing is inlined there: every helper, including
//!   pieces of `core`, is an out-of-line call with its arguments going
//!   through single stack slots and registers, and the caller's constants
//!   are shared between arguments that optimized code materializes
//!   separately. Most single faults are still caught, some are not.
//! * A decision is only as good as its inputs. Compare a candidate with
//!   its reference using [`ct::eq_distinct`], branch with [`gs_if!`] on
//!   the [`GsBool`] itself (not on `flag == GsBool::TRUE`, which is a
//!   plain one-bit comparison again), and let the protected action take
//!   what it needs from the decision with [`GsBool::unseal`].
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
#[cfg(all(test, feature = "link-handler"))]
pub(crate) use handler::set_glitch_handler;
#[cfg(not(feature = "link-handler"))]
pub use handler::{GlitchHandler, clear_glitch_handler, set_glitch_handler};
pub use handler::{Reason, glitch_trigger};
pub use jitter::Jitter;
pub use secenum::{SecEnum, SecState};
pub use secval::{
    SecU8, SecU8Dual, SecU16, SecU16Dual, SecU32, SecU32Dual, SecU64, SecU64Dual, SecUsize,
    SecUsizeDual, range_check,
};

#[cfg(test)]
pub(crate) mod testutil {
    /// Install a handler that panics, so `#[should_panic]` tests can
    /// observe a detection. Every test installs the same handler, so the
    /// shared global is not a problem under the parallel test runner.
    pub fn panic_on_glitch() {
        crate::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
    }
}
