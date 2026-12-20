//! Low-level building blocks: volatile storage and the compiler barrier.
//!
//! This is one of the two modules of the crate allowed to use `unsafe`
//! (the other is the handler storage). Everything here is sound for any
//! `T: Copy`: the pointers handed to the volatile accessors always come
//! from live references.
#![allow(unsafe_code)]

use core::ptr;

/// A value that is always read from and written to memory.
///
/// Equivalent of a C `volatile` object: the compiler may neither cache a
/// read nor elide one, so two successive reads really are two loads and a
/// redundant check on them cannot be folded into a single one.
#[repr(transparent)]
pub struct Volatile<T: Copy>(T);

impl<T: Copy> Volatile<T> {
    #[inline(always)]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    #[inline(always)]
    pub fn get(&self) -> T {
        // SAFETY: `&self.0` is a valid, aligned, initialized `T`.
        unsafe { ptr::read_volatile(&self.0) }
    }

    #[inline(always)]
    pub fn set(&mut self, value: T) {
        // SAFETY: `&mut self.0` is a valid, aligned, exclusive `T`.
        unsafe { ptr::write_volatile(&mut self.0, value) }
    }
}

/// Volatile read of one byte of a caller-provided buffer.
#[inline(always)]
pub fn read_u8(byte: &u8) -> u8 {
    // SAFETY: `byte` is a valid reference.
    unsafe { ptr::read_volatile(byte) }
}

/// Compiler barrier: forces the compiler to rematerialize memory state, so
/// the two halves of a redundant check cannot be merged.
///
/// On architectures with stable inline assembly this is an empty `asm!`
/// block, which the compiler must assume reads and writes arbitrary memory
/// (the equivalent of upstream's `__asm__ volatile("" ::: "memory")`).
/// Elsewhere it falls back to `compiler_fence` + `black_box`, which is a
/// weaker, best-effort barrier.
#[inline(always)]
pub fn barrier() {
    #[cfg(all(
        not(miri),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "loongarch64",
        )
    ))]
    // SAFETY: the block contains no instruction; it only tells the
    // compiler that memory may have been read and written.
    unsafe {
        core::arch::asm!("", options(nostack, preserves_flags));
    }

    #[cfg(not(all(
        not(miri),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "loongarch64",
        )
    )))]
    {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(());
    }
}
