// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! What the drop guards (`CallGuard`, `Counted`) do when a panic unwinds
//! through them, as documented under "Drop guards and panics" in the crate
//! documentation. This is an integration test because the library must be
//! built as its users get it: the unit tests are compiled with
//! `cfg(test)`, which always enables the skip.
//!
//! Run it both ways:
//!
//! ```text
//! cargo test --test drop_guards                    # default: the check runs
//! cargo test --test drop_guards --features unwind  # the check is skipped
//! ```
//!
//! Not built with `link-handler` (this file would have to define the
//! handler symbol) nor under Miri (a detection leaves a thread parked for
//! good, which Miri reports).
#![cfg(all(not(feature = "link-handler"), not(miri)))]

use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use glitchshield::consts::{ENUM_0, ENUM_1, ENUM_2};
use glitchshield::{CallStack, Reason, counted, set_glitch_handler};

/// How a scenario ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The glitch handler was called (first call).
    Detected(Reason),
    /// The scenario panicked with this payload and nothing was detected.
    Panicked(&'static str),
    /// The scenario returned.
    Completed,
}

thread_local! {
    /// Where the handler of this thread reports.
    static REPORT: RefCell<Option<Sender<Outcome>>> = const { RefCell::new(None) };
}

/// A handler that neither returns nor panics: both are legitimate, but
/// returning ends in the containment loop (a busy loop) and panicking
/// during an unwinding aborts the test process. It reports, then parks
/// its thread for good.
fn handler(reason: Reason) {
    REPORT.with(|report| {
        if let Some(tx) = report.borrow().as_ref() {
            let _ = tx.send(Outcome::Detected(reason));
        }
    });
    loop {
        std::thread::park();
    }
}

/// Run `scenario` on a thread of its own and wait for its outcome.
fn run(scenario: impl FnOnce() + Send + 'static) -> Outcome {
    set_glitch_handler(handler);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        REPORT.with(|report| *report.borrow_mut() = Some(tx.clone()));
        let outcome = match catch_unwind(AssertUnwindSafe(scenario)) {
            Ok(()) => Outcome::Completed,
            Err(payload) => {
                Outcome::Panicked(payload.downcast_ref::<&str>().copied().unwrap_or("?"))
            }
        };
        let _ = tx.send(outcome);
    });
    rx.recv_timeout(Duration::from_secs(60))
        .expect("the scenario neither ended nor was detected")
}

/// A panic that does not go through the panic hook (no noise on stderr).
fn panic_quietly() -> ! {
    resume_unwind(Box::new("body"))
}

#[test]
fn sanity() {
    assert_eq!(run(|| {}), Outcome::Completed);
    assert_eq!(run(|| panic_quietly()), Outcome::Panicked("body"));
    assert_eq!(
        run(|| for _ in counted(0..3u32, 4) {}),
        Outcome::Detected(Reason::Step)
    );
}

/// A panic in the body of a `counted` loop leaves the loop early.
#[test]
fn counted_loop_left_by_a_panic() {
    let outcome = run(|| {
        for x in counted(0..10u32, 10) {
            if x == 3 {
                panic_quietly();
            }
        }
    });
    if cfg!(feature = "unwind") {
        // the check is skipped while unwinding: the panic propagates
        assert_eq!(outcome, Outcome::Panicked("body"));
    } else {
        // default: an early exit like any other
        assert_eq!(outcome, Outcome::Detected(Reason::Step));
    }
}

/// A panic after the loop completed is not the loop's business.
#[test]
fn panic_after_a_completed_loop() {
    let outcome = run(|| {
        let mut it = counted(0..2u32, 2);
        while it.next().is_some() {}
        // `it` is exhausted and still alive
        let _keep = &it;
        panic_quietly();
    });
    assert_eq!(outcome, Outcome::Panicked("body"));
}

/// A panic unwinding through call guards on a consistent stack.
#[test]
fn call_guards_unwound_by_a_panic() {
    let outcome = run(|| {
        let mut cs: CallStack = CallStack::new();
        let caught = catch_unwind(AssertUnwindSafe(|| {
            let mut outer = cs.enter(ENUM_0);
            let _inner = outer.enter(ENUM_1);
            panic_quietly();
        }));
        assert!(caught.is_err());
        if cfg!(feature = "unwind") {
            // nothing was popped: the stack is stale until it is reset
            cs.expect_top(ENUM_1);
            cs.reset();
        } else {
            // default: popped innermost first, as on a normal return
            cs.assert_ran(ENUM_0);
        }
        // balanced (again): usable from the bottom
        cs.push(ENUM_2);
        cs.pop(ENUM_2);
        cs.assert_ran(ENUM_2);
    });
    assert_eq!(outcome, Outcome::Completed);
}

/// A panic unwinding through a call guard whose stack is NOT consistent
/// (a callee's return was skipped).
#[test]
fn call_guard_on_an_inconsistent_stack_unwound_by_a_panic() {
    let outcome = run(|| {
        let mut cs: CallStack = CallStack::new();
        let mut guard = cs.enter(ENUM_0);
        guard.push(ENUM_1);
        panic_quietly();
    });
    if cfg!(feature = "unwind") {
        assert_eq!(outcome, Outcome::Panicked("body"));
    } else {
        assert_eq!(outcome, Outcome::Detected(Reason::CallStack));
    }
}
