//! Detection reaction: every violated invariant funnels into
//! [`glitch_trigger`], which calls the application's handler.
//!
//! Two mutually exclusive ways of providing the handler exist:
//!
//! * **Run-time registration** (default): [`set_glitch_handler`] stores a
//!   function pointer in RAM. The pointer is integrity-protected: it is
//!   kept together with the bitwise complement of its address, and the
//!   pair is verified (twice, the second time in inverted form) before
//!   every call. A corrupted pair is never jumped to; the detection goes
//!   straight to the containment loop.
//! * **Link-time handler** (cargo feature `link-handler`): the library
//!   calls a function that the application defines under a fixed symbol
//!   name. No pointer lives in RAM at all, so there is nothing to corrupt.
//!   This mirrors upstream's weak `gs_glitch_handler` override.
#![allow(unsafe_code)]

use crate::volatile::barrier;

/// Why the glitch handler was called.
///
/// The discriminants are upstream's `GS_R_*` reason codes (`'G'`,`'S'` tag
/// plus an index), available through [`Reason::code`]. Codes above
/// `0x4753_0009` are additions of this port (upstream has no such
/// reason); the enum is `#[non_exhaustive]`, so a handler that matches on
/// it needs a wildcard arm.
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
    /// State-machine violation ([`SecState`](crate::SecState)): the
    /// machine is not in the state the caller requires (illegal
    /// transition, failed `expect`), or it holds a well-formed code that
    /// is not a state at all.
    ///
    /// **Addition of this port** (first code after upstream's last one):
    /// upstream has no state machine and no `GS_R_*` constant for it. A
    /// broken value/complement pair in the storage of a state is still
    /// [`Reason::SecVal`].
    State = 0x4753_000A,
}

impl Reason {
    /// The numeric reason code (identical to upstream's `GS_R_*` for the
    /// reasons upstream has).
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }
}

/// Containment: a single instruction skip cannot exit this loop; the
/// device stays parked until reset.
#[inline(always)]
fn contain() -> ! {
    loop {
        barrier();
    }
}

#[cfg(not(feature = "link-handler"))]
mod registered {
    //! Run-time registered handler, stored as `pointer` + `!address`.

    use super::{Reason, barrier, contain};

    /// Reaction callback type.
    ///
    /// The handler **must** be idempotent (it is called twice on detection) or
    /// must not return (reset, panic, infinite loop).
    ///
    /// Not available with the `link-handler` feature.
    pub type GlitchHandler = fn(Reason);

    /// Backing storage of the protected pair.
    pub(super) trait Cells {
        /// Read `(pointer, complement of its address)` from memory.
        fn load(&self) -> (*mut (), usize);
        /// Write the pair. The complement is written first, so that an
        /// interrupted update leaves a pair that fails verification
        /// (unless the new handler equals the old one).
        fn store(&self, ptr: *mut (), inv: usize);
    }

    /// Storage for targets with atomic pointers: sound under any
    /// concurrency.
    #[cfg(target_has_atomic = "ptr")]
    pub(super) mod atomic {
        use core::ptr;
        use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

        pub struct AtomicCells {
            ptr: AtomicPtr<()>,
            inv: AtomicUsize,
        }

        impl AtomicCells {
            pub const fn new() -> Self {
                Self {
                    ptr: AtomicPtr::new(ptr::null_mut()),
                    inv: AtomicUsize::new(usize::MAX),
                }
            }
        }

        impl super::Cells for AtomicCells {
            #[inline(always)]
            fn load(&self) -> (*mut (), usize) {
                (
                    self.ptr.load(Ordering::SeqCst),
                    self.inv.load(Ordering::SeqCst),
                )
            }

            #[inline(always)]
            fn store(&self, ptr: *mut (), inv: usize) {
                self.inv.store(inv, Ordering::SeqCst);
                self.ptr.store(ptr, Ordering::SeqCst);
            }
        }
    }

    /// Storage for targets without atomic pointers (no pointer-sized
    /// compare-and-swap: `thumbv6m`, `riscv32i`/`imc`, MSP430, AVR...):
    /// plain volatile accesses to an interior-mutable static.
    #[cfg(any(test, not(target_has_atomic = "ptr")))]
    pub(super) mod racy {
        use core::cell::UnsafeCell;
        use core::ptr;

        pub struct VolatileCells {
            ptr: UnsafeCell<*mut ()>,
            inv: UnsafeCell<usize>,
        }

        // SAFETY: this type is only used as a `static` on targets without
        // atomic pointers (and in single-threaded unit tests). All such
        // targets supported by rustc are single-core and have no threads,
        // so the only possible concurrency is an interrupt handler
        // preempting the main flow on the same core. Every access is a
        // single volatile load or store of one machine word (the pair is
        // never accessed through references), which such preemption
        // cannot tear; and a handler interrupted halfway through
        // `set_glitch_handler` sees a pair that fails verification, which
        // is contained. See the "Concurrency" section of
        // `set_glitch_handler`.
        unsafe impl Sync for VolatileCells {}

        impl VolatileCells {
            pub const fn new() -> Self {
                Self {
                    ptr: UnsafeCell::new(ptr::null_mut()),
                    inv: UnsafeCell::new(usize::MAX),
                }
            }
        }

        impl super::Cells for VolatileCells {
            #[inline(always)]
            fn load(&self) -> (*mut (), usize) {
                // SAFETY: both pointers come from live `UnsafeCell`s, are
                // aligned and initialized; no reference to their contents
                // ever exists (see the `Sync` impl for concurrency).
                unsafe {
                    (
                        ptr::read_volatile(self.ptr.get()),
                        ptr::read_volatile(self.inv.get()),
                    )
                }
            }

            #[inline(always)]
            fn store(&self, ptr: *mut (), inv: usize) {
                // SAFETY: as in `load`.
                unsafe {
                    ptr::write_volatile(self.inv.get(), inv);
                    ptr::write_volatile(self.ptr.get(), ptr);
                }
            }
        }
    }

    /// An integrity-protected, optional handler.
    pub(super) struct Slot<C: Cells>(pub(super) C);

    impl<C: Cells> Slot<C> {
        #[inline(always)]
        pub(super) fn set(&self, handler: Option<GlitchHandler>) {
            let ptr = match handler {
                Some(handler) => handler as *mut (),
                None => core::ptr::null_mut(),
            };
            self.0.store(ptr, !ptr.addr());
        }

        /// Verify the pair twice (the second time in inverted form, on a
        /// fresh read) and decode it. `corrupted` is the reaction to a
        /// pair that fails verification; it never returns, so a corrupted
        /// pointer can never be returned, let alone called.
        #[inline(always)]
        pub(super) fn get(&self, corrupted: fn() -> !) -> Option<GlitchHandler> {
            barrier();
            let (first, inv) = self.0.load();
            if first.addr() != !inv {
                corrupted();
            }
            barrier();
            let (ptr, inv) = self.0.load();
            if !ptr.addr() != inv {
                corrupted();
            }
            // The two reads must agree as well. Behind a barrier of its
            // own: two adjacent guards with the same reaction are an
            // `a || b` to the compiler, which may then test them with one
            // conditional-compare chain and a single branch.
            barrier();
            if ptr != first {
                corrupted();
            }
            barrier();
            if ptr.is_null() {
                None
            } else {
                // SAFETY: the only non-null pointers ever stored in a
                // `Slot` are `GlitchHandler` function pointers (see
                // `set`), and `ptr` was just checked against the stored
                // complement of its address, so it is one of them unless
                // a fault forged BOTH words consistently. Function and
                // data pointers have the same size and representation on
                // every target supported by this crate.
                Some(unsafe { core::mem::transmute::<*mut (), GlitchHandler>(ptr) })
            }
        }

        /// Verify, then call the handler if there is one.
        #[inline(always)]
        pub(super) fn call(&self, reason: Reason, corrupted: fn() -> !) {
            if let Some(handler) = self.get(corrupted) {
                handler(reason);
            }
        }
    }

    #[cfg(target_has_atomic = "ptr")]
    static HANDLER: Slot<atomic::AtomicCells> = Slot(atomic::AtomicCells::new());
    #[cfg(not(target_has_atomic = "ptr"))]
    static HANDLER: Slot<racy::VolatileCells> = Slot(racy::VolatileCells::new());

    /// Register the reaction callback, replacing any previous one.
    ///
    /// Typical reactions: wipe secrets, bump a tamper counter, reset the
    /// device. If the handler returns, [`glitch_trigger`](super::glitch_trigger)
    /// parks in its containment loop.
    ///
    /// # Integrity
    ///
    /// The pointer is stored together with the complement of its address
    /// and the pair is verified before each call. If a fault (or a stray
    /// write) corrupts either word, the handler is **not** called: the
    /// detection goes straight to the containment loop. Applications that
    /// must run their reaction even then, or that do not want a function
    /// pointer in RAM at all, should use the `link-handler` feature
    /// instead, with which this function does not exist.
    ///
    /// # Concurrency
    ///
    /// * On targets with atomic pointers (`cfg(target_has_atomic = "ptr")`)
    ///   the two words are atomics and this function may be called from
    ///   any context. The pair is not updated as a unit: a detection that
    ///   races with a registration **of a different handler** may observe
    ///   a half-updated pair and go to the containment loop without
    ///   calling either handler.
    /// * On targets without atomic pointers (`thumbv6m`, `riscv32imc`,
    ///   MSP430, AVR...) the two words are plain volatile statics. This is
    ///   sound under the assumption, true of every such target today, that
    ///   the program runs on a single core without threads. An interrupt
    ///   handler that preempts this function and detects a glitch gets the
    ///   same fail-safe behavior as above. If you port to a multi-core
    ///   system without atomics, register the handler before starting the
    ///   other cores, or use `link-handler`.
    ///
    /// In both cases the safe pattern is the obvious one: register the
    /// handler once, early at boot.
    pub fn set_glitch_handler(handler: GlitchHandler) {
        HANDLER.set(Some(handler));
    }

    /// Remove the reaction callback. A detection then goes straight to the
    /// containment loop.
    ///
    /// Not available with the `link-handler` feature. See
    /// [`set_glitch_handler`] for the concurrency rules.
    pub fn clear_glitch_handler() {
        HANDLER.set(None);
    }

    #[inline(always)]
    pub(super) fn call_handler(reason: Reason) {
        HANDLER.call(reason, contain);
    }
}

#[cfg(not(feature = "link-handler"))]
pub use registered::{GlitchHandler, clear_glitch_handler, set_glitch_handler};

#[cfg(not(feature = "link-handler"))]
use registered::call_handler;

#[cfg(feature = "link-handler")]
mod linked {
    //! Link-time handler: nothing in RAM.

    use super::Reason;

    // The application's reaction. See the documentation of
    // `glitch_trigger` for the contract.
    unsafe extern "Rust" {
        safe fn glitchshield_glitch_handler(reason: Reason);
    }

    #[inline(always)]
    pub(super) fn call_handler(reason: Reason) {
        // The declaration is `safe`: whoever defines the symbol does so
        // with `#[unsafe(no_mangle)]` and vouches for the signature.
        glitchshield_glitch_handler(reason);
    }

    /// No-op stand-in used by this crate's own unit tests (see
    /// `testutil::panic_on_glitch`); the panicking handler is linked in.
    #[cfg(test)]
    pub(crate) fn set_glitch_handler(_handler: fn(Reason)) {}

    /// Test builds of this crate provide the link-time handler themselves:
    /// it panics like the handler installed by `testutil::panic_on_glitch`
    /// in the default configuration.
    #[cfg(test)]
    mod test_handler {
        use crate::Reason;

        #[unsafe(no_mangle)]
        fn glitchshield_glitch_handler(reason: Reason) {
            panic!("glitch: {reason:?}");
        }
    }
}

#[cfg(feature = "link-handler")]
use linked::call_handler;
#[cfg(all(test, feature = "link-handler"))]
pub(crate) use linked::set_glitch_handler;

/// Fire the reaction: calls the handler twice (barrier in between), then
/// falls into an unescapable containment loop.
///
/// Never returns, unless the handler diverges on its own (reset, panic).
/// Application code may call it directly when it detects an impossible
/// state.
///
/// # Which handler
///
/// * By default, the handler registered with `set_glitch_handler`. It is
///   stored with the complement of its address and verified before each of
///   the two calls; without a handler, or if the stored pair is corrupted,
///   the reaction is the containment loop alone.
/// * With the cargo feature **`link-handler`**, `set_glitch_handler`,
///   `clear_glitch_handler` and `GlitchHandler` do not exist. Instead the
///   final binary **must** define the following function exactly once
///   (a missing definition is a link error, like a missing
///   `#[panic_handler]`):
///
///   ```ignore
///   #[unsafe(no_mangle)]
///   fn glitchshield_glitch_handler(reason: glitchshield::Reason) {
///       // wipe keys, bump a tamper counter, reset the device...
///   }
///   ```
///
///   The symbol is `glitchshield_glitch_handler`, with the Rust ABI and
///   exactly this signature (it may also return `!`-like by never
///   returning). The library calls it directly, so no function pointer
///   lives in RAM. This is the counterpart of overriding upstream's weak
///   `gs_glitch_handler`. Enable the feature from the application crate
///   only: a library enabling it forces every binary that links it to
///   provide the symbol.
///
/// In both cases the handler must be idempotent (it is called twice) or
/// must not return.
#[cold]
#[inline(never)]
pub fn glitch_trigger(reason: Reason) -> ! {
    // The handler is called TWICE (and, when registered at run time,
    // re-read and re-verified each time): an attacker skipping one call by
    // glitch still executes the reaction.
    call_handler(reason);
    barrier();
    call_handler(reason);
    contain()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_codes_match_upstream() {
        assert_eq!(Reason::SecVal.code(), 0x4753_0001);
        assert_eq!(Reason::Ct.code(), 0x4753_0009);
        // this port's additions continue the sequence
        assert_eq!(Reason::State.code(), 0x4753_000A);
    }

    #[test]
    #[should_panic(expected = "glitch: Ct")]
    fn trigger_reaches_the_handler() {
        crate::testutil::panic_on_glitch();
        glitch_trigger(Reason::Ct);
    }

    #[cfg(not(feature = "link-handler"))]
    mod slot {
        use core::panic::AssertUnwindSafe;
        use core::sync::atomic::{AtomicU32, Ordering};

        use super::super::registered::{Cells, GlitchHandler, Slot, atomic, racy};
        use crate::Reason;

        fn corrupted() -> ! {
            panic!("corrupted handler");
        }

        /// Runs the same scenario on both storage flavors. `calls` must be
        /// a counter private to the calling test.
        fn exercise<C: Cells>(slot: &Slot<C>, handler: GlitchHandler, calls: &AtomicU32) {
            // empty: valid, nothing to call
            assert!(slot.get(corrupted).is_none());
            slot.call(Reason::Bool, corrupted);
            assert_eq!(calls.load(Ordering::SeqCst), 0);

            slot.set(Some(handler));
            assert!(
                slot.get(corrupted)
                    .is_some_and(|h| core::ptr::fn_addr_eq(h, handler))
            );
            slot.call(Reason::Bool, corrupted);
            slot.call(Reason::Bool, corrupted);
            assert_eq!(calls.load(Ordering::SeqCst), 2);

            slot.set(None);
            assert!(slot.get(corrupted).is_none());
        }

        #[test]
        fn atomic_cells() {
            static CALLS: AtomicU32 = AtomicU32::new(0);
            fn handler(reason: Reason) {
                assert_eq!(reason, Reason::Bool);
                CALLS.fetch_add(1, Ordering::SeqCst);
            }
            exercise(&Slot(atomic::AtomicCells::new()), handler, &CALLS);
        }

        #[test]
        fn volatile_cells() {
            static CALLS: AtomicU32 = AtomicU32::new(0);
            fn handler(reason: Reason) {
                assert_eq!(reason, Reason::Bool);
                CALLS.fetch_add(1, Ordering::SeqCst);
            }
            exercise(&Slot(racy::VolatileCells::new()), handler, &CALLS);
        }

        fn never_called(_: Reason) {
            panic!("jumped through a corrupted pair");
        }

        /// Every single-bit fault on either word must be caught, and the
        /// handler must not be called.
        fn single_bit_faults<C: Cells>(make: impl Fn() -> Slot<C>) {
            for handler in [None, Some(never_called as GlitchHandler)] {
                for bit in 0..usize::BITS {
                    for on_ptr in [false, true] {
                        let slot = make();
                        slot.set(handler);
                        let (ptr, inv) = slot.0.load();
                        if on_ptr {
                            slot.0.store(ptr.map_addr(|a| a ^ (1 << bit)), inv);
                        } else {
                            slot.0.store(ptr, inv ^ (1 << bit));
                        }
                        let caught = std::panic::catch_unwind(AssertUnwindSafe(|| {
                            slot.call(Reason::Bool, corrupted);
                        }));
                        let msg = caught.expect_err("corruption not detected");
                        assert_eq!(
                            msg.downcast_ref::<&str>().copied(),
                            Some("corrupted handler")
                        );
                    }
                }
            }
        }

        #[test]
        fn corrupted_atomic_cells() {
            single_bit_faults(|| Slot(atomic::AtomicCells::new()));
        }

        #[test]
        fn corrupted_volatile_cells() {
            single_bit_faults(|| Slot(racy::VolatileCells::new()));
        }

        #[test]
        #[should_panic(expected = "corrupted handler")]
        fn zeroed_storage_is_corrupted() {
            // e.g. `.data` not initialized, or both words wiped
            let slot = Slot(racy::VolatileCells::new());
            slot.0.store(core::ptr::null_mut(), 0);
            slot.call(Reason::Bool, corrupted);
        }
    }
}
