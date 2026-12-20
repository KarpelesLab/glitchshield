//! Typed secure enums and integrity-protected state machines.

use core::fmt;
use core::marker::PhantomData;

use crate::gsbool::{GsBool, assert_bool, assert_not_bool};
use crate::handler::{Reason, glitch_trigger};
use crate::secval::SecU32;

/// Declare an enum whose variants are encoded with the crate's secure
/// constants ([`consts::ALL_ENUMS`](crate::consts::ALL_ENUMS), pairwise
/// Hamming distance of at least 8), for use with [`SecState`].
///
/// ```
/// use glitchshield::{SecEnum, SecState, gs_enum};
///
/// gs_enum! {
///     /// Life cycle of the device.
///     pub enum LifeCycle {
///         /// Factory state.
///         Blank,
///         /// Keys provisioned.
///         Provisioned,
///         /// End of life.
///         Dead,
///     }
/// }
///
/// static LIFE_CYCLE: SecState<LifeCycle> = LifeCycle::Blank.into_state();
///
/// assert_eq!(LifeCycle::Provisioned.code(), glitchshield::consts::ENUM_1);
/// LIFE_CYCLE.expect(LifeCycle::Blank);
/// ```
///
/// The macro generates:
///
/// * the `#[repr(u32)]` enum itself, with `Clone`, `Copy`, `PartialEq`,
///   `Eq` and `Debug`, the variants taking the constants in declaration
///   order (so at most 32 variants; more is a compile-time error);
/// * its [`SecEnum`] implementation;
/// * `const fn into_state(self) -> SecState<Self>`, usable to initialize a
///   `static`.
///
/// Variants cannot carry data or explicit discriminants. Attributes
/// (documentation, extra derives) are passed through.
#[macro_export]
macro_rules! gs_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident),+ $(,)?
        }
    ) => {
        $crate::gs_enum!(
            @build [$(#[$meta])*] [$vis] $name [] [0usize]
            $($(#[$vmeta])* $variant,)+
        );
    };
    (
        @build $meta:tt [$vis:vis] $name:ident [$($done:tt)*] [$idx:expr]
        $(#[$vmeta:meta])* $variant:ident, $($rest:tt)*
    ) => {
        $crate::gs_enum!(
            @build $meta [$vis] $name
            [$($done)* $(#[$vmeta])* $variant = $crate::consts::ALL_ENUMS[$idx],]
            [$idx + 1usize]
            $($rest)*
        );
    };
    (
        @build [$(#[$meta:meta])*] [$vis:vis] $name:ident
        [$($(#[$vmeta:meta])* $variant:ident = $code:expr,)*] [$idx:expr]
    ) => {
        $(#[$meta])*
        #[repr(u32)]
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        $vis enum $name {
            $($(#[$vmeta])* $variant = $code,)*
        }

        impl $crate::SecEnum for $name {
            const VARIANTS: &'static [Self] = &[$(Self::$variant),*];

            #[inline]
            fn code(self) -> u32 {
                self as u32
            }
        }

        impl $name {
            /// An integrity-protected state holding this variant.
            #[allow(dead_code)]
            $vis const fn into_state(self) -> $crate::SecState<Self> {
                $crate::SecState::__from_code(self as u32)
            }
        }
    };
}

/// An enum with secure (Hamming-distant) 32-bit codes. Implement it with
/// [`gs_enum!`](crate::gs_enum).
///
/// A manual implementation must list every variant exactly once in
/// [`VARIANTS`](Self::VARIANTS) and give each a distinct
/// [`code`](Self::code), ideally validated with
/// [`consts::well_separated`](crate::consts::well_separated). It cannot
/// cause memory unsafety, but [`SecState`] treats any code that is not in
/// `VARIANTS` as a fault.
pub trait SecEnum: Copy + 'static {
    /// Every variant of the enum.
    const VARIANTS: &'static [Self];

    /// The secure 32-bit code of this variant.
    fn code(self) -> u32;
}

/// Integrity-protected state of a state machine over the secure enum `E`.
///
/// The state is stored as the variant's secure code in a
/// [`SecU32`] (`value ‖ !value`, volatile). A fault therefore has to turn
/// one code into another one at Hamming distance 8 or more, *coherently*
/// in both halves, to go unnoticed; anything else triggers at the next
/// use: [`Reason::SecVal`] for a broken value/complement pair,
/// [`Reason::State`] for a stored code that is well-formed but is not a
/// variant of `E`.
///
/// Comparisons return a [`GsBool`] (feed it to [`gs_if!`](crate::gs_if)),
/// and [`transition`](Self::transition) only moves from the state the
/// caller says the machine must be in ([`Reason::State`] otherwise).
///
/// # Reason codes
///
/// | Situation | Reason |
/// |---|---|
/// | storage corrupted (`value ‖ !value` broken), or a new state that does not read back | [`Reason::SecVal`] |
/// | stored code is not a variant of `E` | [`Reason::State`] |
/// | [`expect`](Self::expect) / [`transition`](Self::transition) from the wrong state | [`Reason::State`] |
///
/// [`Reason::State`] is an addition of this port; earlier versions
/// reported `Reason::Switch` and `Reason::SecVal` here.
///
/// ```
/// use glitchshield::{SecState, gs_enum, gs_if};
///
/// gs_enum! {
///     enum Lock { Locked, Unlocked, Bricked }
/// }
///
/// fn try_unlock(lock: &mut SecState<Lock>, pin_ok: glitchshield::GsBool) {
///     gs_if!((pin_ok) {
///         lock.transition(Lock::Locked, Lock::Unlocked);
///     } else {
///         lock.set(Lock::Bricked);
///     });
/// }
///
/// let mut lock = SecState::new(Lock::Locked);
/// try_unlock(&mut lock, glitchshield::GsBool::TRUE);
/// lock.expect(Lock::Unlocked);
/// lock.is(Lock::Locked).assert_false();
///
/// // Leaving a state only if the machine is in it:
/// lock.try_transition(Lock::Locked, Lock::Bricked).assert_false();
/// lock.try_transition(Lock::Unlocked, Lock::Locked).assert_true();
///
/// // Decoding for a `match`; the codes stay Hamming-distant in the enum.
/// match lock.get() {
///     Lock::Locked => {}
///     Lock::Unlocked | Lock::Bricked => unreachable!(),
/// }
/// ```
pub struct SecState<E: SecEnum> {
    code: SecU32,
    _enum: PhantomData<E>,
}

impl<E: SecEnum> SecState<E> {
    /// A state machine starting in `initial`.
    ///
    /// Not `const` (it goes through the [`SecEnum`] trait): in a `static`
    /// or `const`, use the `into_state()` function that
    /// [`gs_enum!`](crate::gs_enum) generates on the enum.
    pub fn new(initial: E) -> Self {
        Self {
            code: SecU32::from(initial.code()),
            _enum: PhantomData,
        }
    }

    /// Support for [`gs_enum!`](crate::gs_enum). Not part of the public
    /// API.
    #[doc(hidden)]
    pub const fn __from_code(code: u32) -> Self {
        Self {
            code: SecU32::new(code),
            _enum: PhantomData,
        }
    }

    /// Check the storage integrity ([`Reason::SecVal`]) and that the
    /// stored code is a variant of `E` ([`Reason::State`]).
    pub fn verify(&self) {
        let mut valid = GsBool::FALSE;
        for v in E::VARIANTS {
            valid = valid.or(self.code.eq_plain(v.code()));
        }
        assert_bool(valid, Reason::State);
    }

    /// Hardened "is the machine in `state`?".
    ///
    /// A stored code that is none of the states is not `state` either:
    /// the answer is then FALSE, here and in [`is_any`](Self::is_any) and
    /// [`eq`](Self::eq). Where "not in `state`" grants something, ask
    /// for the state that grants it instead, or use
    /// [`expect`](Self::expect) / [`verify`](Self::verify), which refuse
    /// such a code.
    pub fn is(&self, state: E) -> GsBool {
        self.code.eq_plain(state.code())
    }

    /// Hardened "is the machine in one of `states`?".
    pub fn is_any(&self, states: &[E]) -> GsBool {
        let mut found = GsBool::FALSE;
        for s in states {
            found = found.or(self.code.eq_plain(s.code()));
        }
        found
    }

    /// Hardened equality of two state machines' states.
    pub fn eq(&self, other: &Self) -> GsBool {
        self.code.eq(&other.code)
    }

    /// Record the current state as a step of `flow`: the stored code
    /// itself, both halves, without a comparison. A word sealed under a
    /// path that contains `State::Variant as u32` at that place is then
    /// only released while the machine is in that state.
    pub fn record(&self, flow: &mut crate::FlowSig) {
        flow.step_sec(&self.code);
    }

    /// Trigger ([`Reason::State`]) unless the machine is in `state`.
    pub fn expect(&self, state: E) {
        assert_bool(self.is(state), Reason::State);
    }

    /// Trigger ([`Reason::State`]) unless the machine is in one of
    /// `states`.
    pub fn expect_any(&self, states: &[E]) {
        assert_bool(self.is_any(states), Reason::State);
    }

    /// Decode the current state, e.g. for a `match`.
    ///
    /// The returned enum is a plain value again, although its
    /// representation keeps the Hamming-distant codes. For an arm that
    /// acts, [`record`](Self::record) the state in the
    /// [`FlowSig`](crate::FlowSig) of the operation instead of trusting
    /// the `match`.
    pub fn get(&self) -> E {
        for &v in E::VARIANTS {
            crate::gs_if!((self.code.eq_plain(v.code())) {
                return v;
            });
        }
        // well-formed, but not a state
        glitch_trigger(Reason::State)
    }

    /// Move to `state` unconditionally.
    pub fn set(&mut self, state: E) {
        self.code.set(state.code());
    }

    /// Guarded transition: the machine must be in `from`
    /// ([`Reason::State`] otherwise), and moves to `to`.
    pub fn transition(&mut self, from: E, to: E) {
        self.expect(from);
        self.set(to);
    }

    /// Guarded transition from any of `from` to `to`.
    pub fn transition_from_any(&mut self, from: &[E], to: E) {
        self.expect_any(from);
        self.set(to);
    }

    /// Conditional transition: moves to `to` and returns
    /// [`GsBool::TRUE`] if the machine is in `from`; otherwise leaves it
    /// untouched and returns [`GsBool::FALSE`].
    ///
    /// The returned word is the hardened comparison itself, not a
    /// constant chosen by the branch: the comparison is made once for the
    /// answer and twice more by the redundant branch, and each arm
    /// requires the answer to agree with it ([`Reason::Branch`]).
    pub fn try_transition(&mut self, from: E, to: E) -> GsBool {
        let was = self.is(from);
        crate::gs_if!((self.is(from)) {
            assert_bool(was, Reason::Branch);
            self.set(to);
        } else {
            assert_not_bool(was, Reason::Branch);
        });
        was
    }
}

impl<E: SecEnum> fmt::Debug for SecState<E> {
    /// Prints the stored code without verifying (and so without
    /// triggering the handler).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecState").field(&self.code).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::*;
    use crate::testutil::panic_on_glitch;

    gs_enum! {
        /// Test machine.
        #[derive(Hash)]
        pub(crate) enum Lock {
            /// a
            Locked,
            Unlocked,
            #[allow(dead_code)]
            Bricked,
        }
    }

    gs_enum! {
        enum One { Only }
    }

    gs_enum! {
        enum Full {
            V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15,
            V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31
        }
    }

    static GLOBAL: SecState<Lock> = Lock::Unlocked.into_state();

    #[test]
    fn codes() {
        assert_eq!(Lock::Locked.code(), ENUM_0);
        assert_eq!(Lock::Unlocked as u32, ENUM_1);
        assert_eq!(Lock::Bricked.code(), ENUM_2);
        assert_eq!(Lock::VARIANTS.len(), 3);
        assert_eq!(One::VARIANTS, &[One::Only]);
        assert_eq!(Full::VARIANTS.len(), 32);
        for (v, code) in Full::VARIANTS.iter().zip(ALL_ENUMS) {
            assert_eq!(v.code(), code);
        }
        assert_eq!(Full::V31.code(), ENUM_31);
        let _ = (Full::V0, Full::V1, Full::V2, Full::V3, Full::V4, Full::V5);
    }

    #[test]
    fn machine() {
        panic_on_glitch();
        GLOBAL.expect(Lock::Unlocked);
        assert_eq!(GLOBAL.get(), Lock::Unlocked);

        let mut s = SecState::new(Lock::Locked);
        s.verify();
        assert_eq!(s.get(), Lock::Locked);
        assert_eq!(s.is(Lock::Locked), GsBool::TRUE);
        assert_eq!(s.is(Lock::Unlocked), GsBool::FALSE);
        assert_eq!(s.is_any(&[Lock::Unlocked, Lock::Locked]), GsBool::TRUE);
        assert_eq!(s.is_any(&[Lock::Unlocked, Lock::Bricked]), GsBool::FALSE);
        assert_eq!(s.is_any(&[]), GsBool::FALSE);
        assert_eq!(s.eq(&GLOBAL), GsBool::FALSE);

        s.transition(Lock::Locked, Lock::Unlocked);
        s.expect(Lock::Unlocked);
        assert_eq!(s.eq(&GLOBAL), GsBool::TRUE);
        assert_eq!(s.try_transition(Lock::Locked, Lock::Bricked), GsBool::FALSE);
        s.expect(Lock::Unlocked);
        assert_eq!(s.try_transition(Lock::Unlocked, Lock::Locked), GsBool::TRUE);
        s.expect_any(&[Lock::Locked, Lock::Bricked]);
        s.transition_from_any(&[Lock::Unlocked, Lock::Locked], Lock::Bricked);
        assert_eq!(s.get(), Lock::Bricked);
        s.set(Lock::Locked);
        assert_eq!(s.get(), Lock::Locked);

        let mut all = SecState::new(Full::V0);
        for &v in Full::VARIANTS {
            all.set(v);
            assert_eq!(all.get(), v);
        }
        assert_eq!(
            std::format!("{:?}", SecState::new(One::Only)),
            std::format!("SecState(SecU32({ENUM_0}))")
        );
    }

    #[test]
    #[should_panic(expected = "glitch: State")]
    fn illegal_transition() {
        panic_on_glitch();
        let mut s = SecState::new(Lock::Locked);
        s.transition(Lock::Unlocked, Lock::Bricked);
    }

    #[test]
    #[should_panic(expected = "glitch: State")]
    fn illegal_transition_any() {
        panic_on_glitch();
        let mut s = SecState::new(Lock::Locked);
        s.transition_from_any(&[Lock::Unlocked, Lock::Bricked], Lock::Locked);
    }

    #[test]
    #[should_panic(expected = "glitch: State")]
    fn unexpected_state() {
        panic_on_glitch();
        SecState::new(Lock::Locked).expect(Lock::Unlocked);
    }

    /// A well-formed secure value holding a code that is not a variant.
    fn foreign() -> SecState<Lock> {
        SecState::__from_code(ENUM_9)
    }

    #[test]
    #[should_panic(expected = "glitch: State")]
    fn invalid_code_get() {
        panic_on_glitch();
        foreign().get();
    }

    /// A code that is no state is none of the states: `is` and `eq`
    /// answer FALSE without looking for it. `verify`, `expect` and `get`
    /// are what refuses it.
    #[test]
    fn invalid_code_is_no_state() {
        panic_on_glitch();
        assert_eq!(foreign().is(Lock::Locked), GsBool::FALSE);
        assert_eq!(
            foreign().is_any(&[Lock::Locked, Lock::Unlocked]),
            GsBool::FALSE
        );
        assert_eq!(SecState::new(Lock::Locked).eq(&foreign()), GsBool::FALSE);
        assert_eq!(
            foreign().try_transition(Lock::Locked, Lock::Unlocked),
            GsBool::FALSE
        );
    }

    #[test]
    #[should_panic(expected = "glitch: State")]
    fn invalid_code_expect() {
        panic_on_glitch();
        foreign().expect(Lock::Locked);
    }

    /// One bit away from a state, coherently in both halves: well-formed,
    /// but not a state.
    #[test]
    #[should_panic(expected = "glitch: State")]
    fn one_bit_flip_in_both_halves() {
        panic_on_glitch();
        let s: SecState<Lock> = SecState::__from_code(ENUM_0 ^ 0x100);
        s.verify();
    }

    /// One bit flipped in the storage: the value/complement pair is
    /// broken, which is a secure-value violation, not a state one.
    #[test]
    #[should_panic(expected = "glitch: SecVal")]
    fn one_bit_flip_in_storage() {
        panic_on_glitch();
        let mut s = SecState::new(Lock::Locked);
        s.code.flip_raw(0x100);
        s.expect(Lock::Locked);
    }

    #[test]
    #[should_panic(expected = "glitch: SecVal")]
    fn one_bit_flip_in_complement() {
        panic_on_glitch();
        let mut s = SecState::new(Lock::Locked);
        s.code.flip_raw(1 << 40);
        let _ = s.try_transition(Lock::Locked, Lock::Unlocked);
    }

    #[test]
    fn try_transition_returns_the_decision() {
        panic_on_glitch();
        let mut s = SecState::new(Lock::Locked);
        s.try_transition(Lock::Unlocked, Lock::Bricked)
            .assert_false();
        s.expect(Lock::Locked);
        s.try_transition(Lock::Locked, Lock::Unlocked).assert_true();
        s.expect(Lock::Unlocked);
    }
}
