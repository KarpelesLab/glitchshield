// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Platform layer of the simulated device: reset vector, memory-mapped
//! registers, panic handler. Shared by every firmware image.
#![no_std]

pub mod abi;
pub mod selftest_algo;

use core::arch::{asm, global_asm};
use core::ptr;

use abi::*;

// Reset vector: set the stack pointer, call `main`. `main` never returns;
// the trailing loop is there so that a fault cannot run off the end.
global_asm!(
    r#"
    .section .text._start, "ax"
    .globl _start
    .type _start, @function
_start:
    .option push
    .option norelax
    la sp, _stack_top
    .option pop
    call main
1:  j 1b
    .size _start, . - _start
"#
);

/// One byte of the PIN typed by the user.
#[inline(always)]
pub fn pin_byte(index: usize) -> u8 {
    // SAFETY: the four PIN registers are always readable.
    unsafe { ptr::read_volatile((MMIO_PIN as usize + (index & 3)) as *const u8) }
}

/// The protected action. Inlined into its caller on purpose: it stands
/// for work done by the function that calls it, not for a separate
/// routine that a corrupted jump could reach directly.
#[inline(always)]
pub fn unlock() {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_UNLOCK as usize as *mut u32, UNLOCK_MAGIC) }
}

/// Tell the user that the PIN was wrong.
#[inline(always)]
pub fn report_locked() {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_STATUS as usize as *mut u32, LOCKED_MAGIC) }
}

/// Reaction to a detected fault: report it, never come back.
pub fn report_detected(code: u32) -> ! {
    loop {
        // SAFETY: device register.
        unsafe { ptr::write_volatile(MMIO_DETECT as usize as *mut u32, code) }
    }
}

/// Emit one word on the debug port.
#[inline(always)]
pub fn debug_word(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_DEBUG as usize as *mut u32, word) }
}

/// Normal end of the run.
pub fn exit() -> ! {
    loop {
        // SAFETY: the simulator stops on `ecall`.
        unsafe { asm!("ecall") }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        // SAFETY: the simulator reports `ebreak` as a crash.
        unsafe { asm!("ebreak") }
    }
}
