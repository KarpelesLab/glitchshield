//! Random timing jitter: desynchronizes the attacker's trigger-to-target
//! timing. It costs time by design; call it only around sensitive
//! operations.

use crate::volatile::{Volatile, barrier};

/// Source of random busy-wait delays.
///
/// The delay length comes from a small LCG, optionally stirred with an
/// application-provided entropy hook (TRNG, free-running timer, ADC
/// noise). Without a hook the sequence is deterministic for a given seed,
/// which an attacker can learn: provide one on real hardware.
///
/// ```
/// use glitchshield::Jitter;
///
/// let mut jitter = Jitter::new(0x1234_5678).with_max_iter(32);
/// jitter.delay();
/// // compare_pin();
/// jitter.delay();
/// ```
pub struct Jitter {
    lcg: Volatile<u32>,
    entropy: Option<fn() -> u32>,
    max_iter: u32,
}

impl Jitter {
    /// Default upper bound (exclusive) of the busy-loop length, like
    /// upstream's `GS_JITTER_MAX_ITER`.
    pub const DEFAULT_MAX_ITER: u32 = 64;

    /// Create a jitter source from a seed.
    pub const fn new(seed: u32) -> Self {
        Self {
            lcg: Volatile::new(seed),
            entropy: None,
            max_iter: Self::DEFAULT_MAX_ITER,
        }
    }

    /// Stir the output of `hook` into every delay.
    pub const fn with_entropy(mut self, hook: fn() -> u32) -> Self {
        self.entropy = Some(hook);
        self
    }

    /// Set the upper bound (exclusive) of the busy-loop length. Values
    /// below 1 are treated as 1 (no delay).
    pub const fn with_max_iter(mut self, max_iter: u32) -> Self {
        self.max_iter = if max_iter == 0 { 1 } else { max_iter };
        self
    }

    /// Re-seed the generator.
    pub fn seed(&mut self, seed: u32) {
        self.lcg.set(seed);
    }

    /// Busy-wait for a random number of iterations in `0..max_iter`.
    pub fn delay(&mut self) {
        let mut x = self.lcg.get();
        if let Some(hook) = self.entropy {
            x ^= hook();
        }
        // Numerical Recipes LCG
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.lcg.set(x);
        // volatile counter: the loop survives optimization
        // `max_iter` is never 0 (see `with_max_iter`); should a fault make
        // it so, there is no delay rather than a division panic
        let mut n = Volatile::new(x.checked_rem(self.max_iter).unwrap_or(0));
        while n.get() != 0 {
            n.set(n.get().wrapping_sub(1));
            barrier();
        }
    }
}

impl core::fmt::Debug for Jitter {
    /// Does not print the generator state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Jitter")
            .field("max_iter", &self.max_iter)
            .field("entropy", &self.entropy.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_and_advances() {
        let mut j = Jitter::new(1).with_entropy(|| 0xDEAD_BEEF).with_max_iter(0);
        let before = j.lcg.get();
        j.delay();
        assert_ne!(j.lcg.get(), before);
        let mut j = Jitter::new(1);
        for _ in 0..100 {
            j.delay();
        }
        j.seed(1);
        j.delay();
        assert_eq!(
            j.lcg.get(),
            1u32.wrapping_mul(1_664_525).wrapping_add(1_013_904_223)
        );
    }
}
