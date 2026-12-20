//! Function-call protection: a protected stack of function IDs, a "last
//! completed call" latch and armed tokens.

use core::ops::{Deref, DerefMut};

use crate::consts::{INCOH_ARM, INCOH_CALL};
use crate::gsbool::assert_bool;
use crate::handler::{Reason, glitch_trigger};
use crate::secval::SecU32;
use crate::volatile::{Volatile, barrier};

/// Protected function-ID stack of depth `N` (16 by default, like
/// upstream's `GS_CALLSTACK_DEPTH`).
///
/// Unlike the C library, which keeps this state in globals, the state is
/// an ordinary value: create one (possibly in a `static` behind the lock
/// or cell of your platform) and pass it around.
///
/// * [`push`](Self::push) / [`pop`](Self::pop) bracket a protected
///   function; a skipped call, a skipped return or a rerouted call breaks
///   the pairing and triggers ([`Reason::CallStack`]).
///   [`enter`](Self::enter) does both with a scope guard.
/// * [`assert_ran`](Self::assert_ran) lets a caller prove that a callee
///   really completed.
/// * [`arm`](Self::arm) / [`disarm_verify`](Self::disarm_verify) protect a
///   sensitive function against unintended calls ([`Reason::Arm`]).
///
/// These are checks at the *entry* of a function. A fault that corrupts a
/// jump target can land in the middle of it, behind them: make the
/// sensitive action itself depend on the decision that authorizes it, by
/// passing the [`GsBool`](crate::GsBool) down and unsealing the critical
/// word with [`GsBool::unseal`](crate::GsBool::unseal) at the point of
/// use.
///
/// ```
/// use glitchshield::{CallStack, consts::*};
///
/// const ID_WIPE_KEYS: u32 = ENUM_5;
/// const TOK_WIPE_KEYS: u32 = ENUM_7;
///
/// fn wipe_keys(cs: &mut CallStack) {
///     cs.push(ID_WIPE_KEYS);
///     cs.disarm_verify(TOK_WIPE_KEYS); // only callable when authorized
///     // ... sensitive work ...
///     cs.pop(ID_WIPE_KEYS);
/// }
///
/// let mut cs: CallStack = CallStack::new();
/// cs.arm(TOK_WIPE_KEYS);
/// wipe_keys(&mut cs);
/// cs.assert_ran(ID_WIPE_KEYS); // the call was not skipped
/// ```
#[derive(Debug)]
pub struct CallStack<const N: usize = 16> {
    stack: [SecU32; N],
    top: SecU32,
    last: SecU32,
    armed: SecU32,
}

/// Dual bound check on a depth index freshly read from a secure value.
fn check_depth(t: u32, limit: u32) {
    let tc = Volatile::new(t);
    if tc.get() >= limit {
        glitch_trigger(Reason::CallStack);
    }
    barrier();
    if tc.get() < limit {
        barrier();
    } else {
        glitch_trigger(Reason::CallStack);
    }
}

impl<const N: usize> CallStack<N> {
    /// An empty stack, nothing armed, no completed call.
    pub const fn new() -> Self {
        Self {
            stack: [const { SecU32::new(INCOH_CALL) }; N],
            top: SecU32::new(0),
            last: SecU32::new(INCOH_CALL),
            armed: SecU32::new(INCOH_ARM),
        }
    }

    /// Bounds-checked slot access: dual check, then Rust's own bounds
    /// check as a third line that also triggers instead of panicking.
    fn slot(&mut self, index: u32) -> &mut SecU32 {
        check_depth(index, N as u32);
        match self.stack.get_mut(index as usize) {
            Some(slot) => slot,
            None => glitch_trigger(Reason::CallStack),
        }
    }

    /// Enter a protected function. Triggers if the stack is full.
    pub fn push(&mut self, func_id: u32) {
        let t = self.top.get();
        self.slot(t).set(func_id);
        self.top.inc();
    }

    /// Enter a protected function for the duration of a scope: pushes
    /// `func_id` now, and the returned [`CallGuard`] pops and checks it
    /// when dropped, on every exit path of the function.
    ///
    /// The guard dereferences to the stack, so it replaces the
    /// `&mut CallStack` it borrowed: pass `&mut guard` to callees and
    /// call the other methods on it.
    ///
    /// ```
    /// use glitchshield::{CallStack, consts::*};
    ///
    /// const ID_UNLOCK: u32 = ENUM_3;
    /// const ID_CHECK_PIN: u32 = ENUM_4;
    ///
    /// fn check_pin(cs: &mut CallStack, pin: &[u8]) -> bool {
    ///     let _guard = cs.enter(ID_CHECK_PIN);
    ///     if pin.is_empty() {
    ///         return false; // popped here...
    ///     }
    ///     pin == b"1234" // ...or here
    /// }
    ///
    /// fn unlock(cs: &mut CallStack, pin: &[u8]) -> bool {
    ///     let mut guard = cs.enter(ID_UNLOCK);
    ///     let ok = check_pin(&mut guard, pin); // nested protected call
    ///     guard.assert_ran(ID_CHECK_PIN); // it was not skipped
    ///     guard.check(); // and we are back in `unlock`
    ///     ok
    /// }
    ///
    /// let mut cs: CallStack = CallStack::new();
    /// assert!(unlock(&mut cs, b"1234"));
    /// cs.assert_ran(ID_UNLOCK);
    /// ```
    #[must_use = "the function is left as soon as the guard is dropped; bind it with `let _guard`"]
    pub fn enter(&mut self, func_id: u32) -> CallGuard<'_, N> {
        self.push(func_id);
        CallGuard {
            stack: self,
            // run-time value: re-checked against a second copy
            id: SecU32::from(func_id),
        }
    }

    /// Leave a protected function: `func_id` must be on top of the stack.
    /// Latches `func_id` as the last completed call.
    pub fn pop(&mut self, func_id: u32) {
        // t == 0 wraps to u32::MAX and is caught by the bound check
        let t = self.top.get().wrapping_sub(1);
        let slot = self.slot(t);
        assert_bool(slot.eq_plain(func_id), Reason::CallStack);
        slot.set(INCOH_CALL); // scramble the slot
        self.top.dec();
        self.last.set(func_id);
    }

    /// Check, without popping, that `func_id` is the function currently
    /// executing.
    pub fn expect_top(&mut self, func_id: u32) {
        let t = self.top.get().wrapping_sub(1);
        assert_bool(self.slot(t).eq_plain(func_id), Reason::CallStack);
    }

    /// Check that the last completed protected call was `func_id`, and
    /// consume that latch.
    pub fn assert_ran(&mut self, func_id: u32) {
        assert_bool(self.last.eq_plain(func_id), Reason::CallStack);
        self.last.set(INCOH_CALL);
    }

    /// Authorize one call of the function guarded by `token`.
    pub fn arm(&mut self, token: u32) {
        self.armed.set(token);
    }

    /// At the top of a guarded function: trigger ([`Reason::Arm`]) unless
    /// `token` was armed, then consume the authorization.
    pub fn disarm_verify(&mut self, token: u32) {
        assert_bool(self.armed.eq_plain(token), Reason::Arm);
        self.armed.set(INCOH_ARM);
    }

    /// Re-initialize the whole state (boot, or between test runs).
    pub fn reset(&mut self) {
        for slot in &mut self.stack {
            slot.set(INCOH_CALL);
        }
        self.top.set(0);
        self.last.set(INCOH_CALL);
        self.armed.set(INCOH_ARM);
    }
}

impl<const N: usize> Default for CallStack<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Scope guard returned by [`CallStack::enter`]: the protected function
/// is left ([`CallStack::pop`]) when the guard is dropped.
///
/// It dereferences (mutably) to the [`CallStack`] it borrows, so nested
/// protected calls take `&mut guard` where they expect `&mut CallStack`.
/// Everything a callee pushes must be popped again before the guard is
/// dropped, as with the explicit API; a callee's own guard guarantees it.
///
/// Like any `Drop`-based check, it is defeated by `core::mem::forget`
/// (the stack then stays unbalanced and the *caller's* pop triggers).
///
/// # Panics in the guarded function
///
/// The guard also pops when a panic unwinds through it (`panic =
/// "unwind"` builds): the guards are dropped innermost first, so a
/// consistent stack stays balanced and the panic continues. If the stack
/// is *not* consistent at that point, the pop calls the handler
/// ([`Reason::CallStack`]) during the unwinding: a handler that returns
/// parks the thread in the containment loop, one that panics aborts the
/// process. The cargo feature `unwind` (hosted builds only) skips the pop
/// while the thread is panicking instead, which lets the panic propagate
/// in every case but leaves the stack unbalanced: call
/// [`CallStack::reset`] after catching it. See "Drop guards and panics"
/// in the crate documentation.
#[derive(Debug)]
pub struct CallGuard<'a, const N: usize = 16> {
    stack: &'a mut CallStack<N>,
    id: SecU32,
}

impl<const N: usize> CallGuard<'_, N> {
    /// Check that the guarded function is still the one executing (see
    /// [`CallStack::expect_top`]), e.g. after a nested call returned.
    pub fn check(&mut self) {
        let id = self.id.get();
        self.stack.expect_top(id);
    }

    /// Leave the protected function now. Same as dropping the guard, but
    /// visible in the code.
    pub fn leave(self) {}
}

impl<const N: usize> Deref for CallGuard<'_, N> {
    type Target = CallStack<N>;

    fn deref(&self) -> &CallStack<N> {
        self.stack
    }
}

impl<const N: usize> DerefMut for CallGuard<'_, N> {
    fn deref_mut(&mut self) -> &mut CallStack<N> {
        self.stack
    }
}

impl<const N: usize> Drop for CallGuard<'_, N> {
    fn drop(&mut self) {
        // Only ever true with the `unwind` feature, or in this crate's
        // own tests (whose handler panics: do not turn the unwinding of
        // a failed test into an abort).
        if crate::unwinding() {
            return;
        }
        let id = self.id.get();
        self.stack.pop(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::*;
    use crate::testutil::panic_on_glitch;

    #[test]
    fn nested_calls() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.push(ENUM_0);
        cs.expect_top(ENUM_0);
        cs.push(ENUM_1);
        cs.expect_top(ENUM_1);
        cs.pop(ENUM_1);
        cs.assert_ran(ENUM_1);
        cs.pop(ENUM_0);
        cs.assert_ran(ENUM_0);
        cs.arm(ENUM_7);
        cs.disarm_verify(ENUM_7);
        cs.reset();
        cs.push(ENUM_2);
        cs.pop(ENUM_2);
    }

    fn leaf(cs: &mut CallStack, early: bool) -> u32 {
        let mut g = cs.enter(ENUM_2);
        g.check();
        if early {
            return 1;
        }
        g.arm(ENUM_7);
        g.disarm_verify(ENUM_7);
        2
    }

    fn middle(cs: &mut CallStack) -> u32 {
        let mut g = cs.enter(ENUM_1);
        let a = leaf(&mut g, true);
        g.assert_ran(ENUM_2);
        g.check();
        let b = leaf(&mut g, false);
        g.assert_ran(ENUM_2);
        a + b
    }

    #[test]
    fn guards_nest() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        assert_eq!(middle(&mut cs), 3);
        cs.assert_ran(ENUM_1);

        // guards nested in one scope, mixed with the explicit API
        let mut outer = cs.enter(ENUM_0);
        {
            let mut inner = outer.enter(ENUM_1);
            inner.check();
            inner.push(ENUM_2);
            inner.pop(ENUM_2);
            inner.leave();
        }
        outer.assert_ran(ENUM_1);
        outer.check();
        drop(outer);
        cs.assert_ran(ENUM_0);
        // balanced: the stack is empty again
        cs.push(ENUM_5);
        cs.expect_top(ENUM_5);
        cs.pop(ENUM_5);
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn guard_detects_unbalanced_callee() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        let mut g = cs.enter(ENUM_0);
        g.push(ENUM_1); // a callee whose return was skipped
        g.leave();
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn guard_check_detects_wrong_function() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        let mut g = cs.enter(ENUM_0);
        g.push(ENUM_1);
        g.check();
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn guard_detects_corrupted_slot() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        let g = cs.enter(ENUM_0);
        g.stack.stack[0].set(ENUM_3);
        g.leave();
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn forgotten_guard_is_caught_by_caller() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.push(ENUM_0);
        core::mem::forget(cs.enter(ENUM_1));
        cs.pop(ENUM_0);
    }

    /// The skip that `cfg(test)` and the `unwind` feature enable: the
    /// panic propagates as itself, and the stack is left unbalanced.
    /// (The default behaviour is covered by `tests/drop_guards.rs`.)
    #[test]
    fn guard_skips_the_pop_while_unwinding() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        let caught = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            let _guard = cs.enter(ENUM_0);
            std::panic::resume_unwind(std::boxed::Box::new("body"));
        }));
        let payload = caught.expect_err("the body panicked");
        assert_eq!(payload.downcast_ref::<&str>().copied(), Some("body"));
        // not popped: still the function "executing"
        cs.expect_top(ENUM_0);
        cs.reset();
        cs.push(ENUM_1);
        cs.pop(ENUM_1);
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn guard_overflow() {
        panic_on_glitch();
        let mut cs = CallStack::<1>::new();
        let mut g = cs.enter(ENUM_0);
        let _g2 = g.enter(ENUM_1);
    }

    #[test]
    fn full_depth() {
        panic_on_glitch();
        let mut cs = CallStack::<4>::new();
        for id in &ENUMS[..4] {
            cs.push(*id);
        }
        for id in ENUMS[..4].iter().rev() {
            cs.pop(*id);
        }
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn overflow() {
        panic_on_glitch();
        let mut cs = CallStack::<2>::new();
        cs.push(ENUM_0);
        cs.push(ENUM_1);
        cs.push(ENUM_2);
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn underflow() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.pop(ENUM_0);
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn mismatched_pop() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.push(ENUM_0);
        cs.pop(ENUM_1);
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn skipped_call() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.assert_ran(ENUM_0);
    }

    #[test]
    #[should_panic(expected = "glitch: CallStack")]
    fn latch_is_consumed() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.push(ENUM_0);
        cs.pop(ENUM_0);
        cs.assert_ran(ENUM_0);
        cs.assert_ran(ENUM_0);
    }

    #[test]
    #[should_panic(expected = "glitch: Arm")]
    fn unarmed_call() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.disarm_verify(ENUM_7);
    }

    #[test]
    #[should_panic(expected = "glitch: Arm")]
    fn authorization_is_single_use() {
        panic_on_glitch();
        let mut cs: CallStack = CallStack::new();
        cs.arm(ENUM_7);
        cs.disarm_verify(ENUM_7);
        cs.disarm_verify(ENUM_7);
    }
}
