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
//!   plain one-bit comparison again), and let the protected action take
//!   what it needs from the decision with [`GsBool::unseal`].
//!
//! ## Drop guards and panics
//!
//! [`CallStack::enter`] and [`counted`] return guards that check in
//! `Drop`. A `no_std` crate cannot tell a normal scope exit from a panic
//! unwinding through the scope, so by default **the check runs in both
//! cases**:
//!
//! * With `panic = "abort"` (what embedded targets use) nothing unwinds
//!   and the question does not arise.
//! * With `panic = "unwind"`, a panic that leaves a guarded scope is
//!   handled as the early exit it is. A [`CallGuard`] pops its function
//!   as usual, so a consistent stack stays balanced and the panic goes
//!   on; a [`Counted`] loop that did not finish calls the glitch handler
//!   ([`Reason::Step`]). The handler then runs *during* the unwinding:
//!   if it returns, the thread parks in the containment loop for good,
//!   and if it panics, the process aborts (a panic in a destructor
//!   during unwinding). Either is a contained reaction; neither lets the
//!   original panic be caught.
//! * The cargo feature **`unwind`** (hosted builds: it links `std`) makes
//!   both guards skip their check while the thread is panicking, so that
//!   the original panic propagates and can be caught or reported, e.g.
//!   in the test suite of an application. It trades detection for that:
//!   a fault that diverts execution into a panic inside a guarded scope
//!   is no longer seen by the guard, and a `CallStack` is left unbalanced
//!   (later checks on it trigger; call [`CallStack::reset`] after
//!   catching such a panic). Do not enable it in production firmware,
//!   and, like `link-handler`, never from a library.
#![no_std]

#[cfg(any(test, feature = "unwind"))]
extern crate std;

mod callstack;
pub mod consts;
pub mod ct;
mod flow;
mod flowsig;
mod gsbool;
mod handler;
mod jitter;
mod permit;
mod secbytes;
mod secenum;
mod secval;
mod volatile;

pub use callstack::{CallGuard, CallStack};
#[doc(hidden)]
pub use flow::__private;
pub use flow::{
    Counted, SecSwitch, StepCounter, Tracked, counted, counted_fold, switch_default_attack,
};
pub use flowsig::{FlowSig, flowsig_expect, flowsig_step};
pub use gsbool::GsBool;
#[cfg(all(test, feature = "link-handler"))]
pub(crate) use handler::set_glitch_handler;
#[cfg(not(feature = "link-handler"))]
pub use handler::{GlitchHandler, clear_glitch_handler, set_glitch_handler};
pub use handler::{Reason, glitch_trigger};
pub use jitter::Jitter;
pub use permit::Permit;
pub use secbytes::SecBytes;
pub use secenum::{SecEnum, SecState};
pub use secval::{
    SecU8, SecU8Dual, SecU16, SecU16Dual, SecU32, SecU32Dual, SecU64, SecU64Dual, SecUsize,
    SecUsizeDual, range_check,
};

/// Whether the drop guards must skip their check because a panic is
/// unwinding through them: only detectable with `std` (feature `unwind`,
/// and this crate's own unit tests, whose handler panics). Always `false`
/// otherwise: see "Drop guards and panics" in the crate documentation.
#[inline(always)]
pub(crate) fn unwinding() -> bool {
    #[cfg(any(test, feature = "unwind"))]
    {
        std::thread::panicking()
    }
    #[cfg(not(any(test, feature = "unwind")))]
    {
        false
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Install a handler that panics, so `#[should_panic]` tests can
    /// observe a detection. Every test installs the same handler, so the
    /// shared global is not a problem under the parallel test runner.
    pub fn panic_on_glitch() {
        crate::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
    }
}
