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

/// Value barrier: returns `x` in a register about which the optimizer
/// knows nothing (not that it is `x`, not which bits can be set).
///
/// The crate turns a difference into a full-width mask with plain
/// arithmetic (`(x | -x) >> 31` and the like). Left alone, the optimizer
/// recognises these idioms as the comparison they stand for, and a
/// target without a flag-to-register instruction (Thumb-1) then gets
/// "compare, branch, move one of two constants", with the constants of
/// both domains of a decision in the same two registers. Passing the
/// intermediate word through this barrier keeps the arithmetic as
/// written.
///
/// On x86, x86_64, arm, aarch64, riscv32 and riscv64 this is an empty
/// `asm!` block with one register operand: no instruction, no memory
/// access. Elsewhere it is [`core::hint::black_box`] (best effort; it
/// usually costs a spill and a reload).
#[inline(always)]
pub fn opaque(x: u32) -> u32 {
    #[cfg(all(
        not(miri),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
        )
    ))]
    {
        // Register-sized, so that no sub-register is named.
        let mut v = x as usize;
        // SAFETY: the block contains no instruction; it only makes the
        // compiler forget what the register holds.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) v, options(nomem, nostack, preserves_flags));
        }
        return v as u32;
    }

    #[allow(unreachable_code)]
    core::hint::black_box(x)
}

/// Compiler barrier: forces the compiler to rematerialize memory state, so
/// the two halves of a redundant check cannot be merged.
///
/// On every architecture where inline assembly is stable at this crate's
/// MSRV (x86, x86_64, arm, aarch64, arm64ec, riscv32, riscv64,
/// loongarch32, loongarch64, s390x, powerpc, powerpc64) this is an empty
/// `asm!` block, which the compiler must assume reads and writes arbitrary
/// memory (the equivalent of upstream's
/// `__asm__ volatile("" ::: "memory")`). Elsewhere (wasm, MIPS, AVR,
/// MSP430, SPARC, Xtensa..., and under Miri) it falls back to
/// `compiler_fence` + `black_box`, which is a weaker, best-effort barrier.
#[inline(always)]
pub fn barrier() {
    #[cfg(all(
        not(miri),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "arm64ec",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "loongarch32",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        )
    ))]
    {
        // SAFETY: the block contains no instruction; it only tells the
        // compiler that memory may have been read and written.
        unsafe {
            core::arch::asm!("", options(nostack, preserves_flags));
        }
        // Skips the fallback below, which exists only for the other
        // architectures (written this way so the list appears once).
        return;
    }

    #[allow(unreachable_code)]
    {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(());
    }
}
