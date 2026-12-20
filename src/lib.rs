// Copyright the glitchshield (Rust) contributors.
// Rust port of GlitchShield by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
//!
//! ## Build configuration and usage patterns
//!
//! The countermeasures are written for, and measured on, **optimized**
//! builds: `campaign/` in the repository runs compiled firmware (RV32IMC
//! and ARMv6-M Thumb) in a simulator and injects instruction skips and
//! bit flips, at opt-levels 1, 2, 3, `s` and `z`, with and without LTO.
//! What it measures is a rate, not a guarantee: no software
//! countermeasure closes every fault, residual faults exist in every
//! configuration and move with the code layout, and the numbers are
//! published with the campaign.
//!
//! * **Unoptimized builds (`opt-level = 0`) are not a protected
//!   configuration.** Nothing is inlined there: every helper, including
//!   pieces of `core`, is an out-of-line call with its arguments going
//!   through single stack slots and registers, and the caller's constants
//!   are shared between arguments that optimized code materializes
//!   separately. Most single faults are still caught, some are not.
//! * A decision is only as good as its inputs. Keep a reference (PIN,
//!   MAC, hash) in a [`SecBytes`] and compare with [`SecBytes::eq`] or
//!   [`SecBytes::eq_bytes`], branch with [`gs_if!`] on
//!   the [`GsBool`] itself (not on `flag == GsBool::TRUE`, which is a
//!   plain one-bit comparison again), record the decision in a
//!   [`FlowSig`] and let the protected action take what it needs from
//!   the signature with [`FlowSig::unseal`].
//!
//! [`CallStack`]: #
//! [`counted`]: #
//! [`Counted`]: #
//! [`SecSwitch`]: #
//! [`CallStack::enter`]: #
//! [`CallStack::disarm_verify`]: #
//! [`CallGuard`]: #
#![no_std]

#[cfg(test)]
extern crate std;

pub mod consts;
pub mod ct;
mod flow;
mod flowsig;
mod gsbool;
mod handler;
mod jitter;
mod secbytes;
mod secenum;
mod secval;
mod volatile;

#[doc(hidden)]
pub use flow::__private;
pub use flow::{StepCounter, counted_fold};
pub use flowsig::{FlowSig, Sealed};
pub use gsbool::GsBool;
#[cfg(all(test, feature = "link-handler"))]
pub(crate) use handler::set_glitch_handler;
#[cfg(not(feature = "link-handler"))]
pub use handler::{GlitchHandler, clear_glitch_handler, set_glitch_handler};
pub use handler::{Reason, glitch_trigger};
pub use jitter::Jitter;
pub use secbytes::SecBytes;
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
