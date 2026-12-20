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

/// One input byte (`index` 0..8); the first four are the PIN.
#[inline(always)]
pub fn input_byte(index: usize) -> u8 {
    // SAFETY: the input registers are always readable.
    unsafe { ptr::read_volatile((MMIO_PIN as usize + (index & (INPUT_LEN - 1))) as *const u8) }
}

/// The protected action. Inlined into its caller on purpose: it stands
/// for work done by the function that calls it, not for a separate
/// routine that a corrupted jump could reach directly.
#[inline(always)]
pub fn unlock() {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_UNLOCK as usize as *mut u32, UNLOCK_MAGIC) }
}

/// Write `word` to the action register: the protected action when the
/// caller supplies the command word itself, typically unsealed from its
/// decision (`GsBool::unseal`), so that the word is nowhere in the image.
/// Anything but a known action word is a bus error.
#[inline(always)]
pub fn unlock_with(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_UNLOCK as usize as *mut u32, word) }
}

/// An action of the device, visible to the simulator (one of the
/// `ACT_*` words). Same register as [`unlock_with`].
#[inline(always)]
pub fn action(word: u32) {
    unlock_with(word)
}

/// The persistent try counter as stored: `(value, complement)`.
#[inline(always)]
pub fn nvm_read_tries() -> (u32, u32) {
    let base = MMIO_TRIES as usize as *const u32;
    // SAFETY: device registers.
    unsafe { (ptr::read_volatile(base), ptr::read_volatile(base.add(1))) }
}

/// Store the persistent try counter: the value, then its complement.
#[inline(always)]
pub fn nvm_write_tries(value: u32, complement: u32) {
    let base = MMIO_TRIES as usize as *mut u32;
    // SAFETY: device registers.
    unsafe {
        ptr::write_volatile(base, value);
        ptr::write_volatile(base.add(1), complement);
    }
}

/// Publish a result word (derived key, selected key).
#[inline(always)]
pub fn publish(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_RESULT as usize as *mut u32, word) }
}

/// One byte of the key slot (`index` 0..8).
#[inline(always)]
pub fn keyslot_read(index: usize) -> u8 {
    // SAFETY: the key-slot registers are always readable.
    unsafe {
        ptr::read_volatile((MMIO_KEYSLOT as usize + (index & (KEYSLOT_LEN - 1))) as *const u8)
    }
}

/// Overwrite one byte of the key slot (`index` 0..8).
#[inline(always)]
pub fn keyslot_write(index: usize, value: u8) {
    // SAFETY: the key-slot registers are always writable.
    unsafe {
        ptr::write_volatile(
            (MMIO_KEYSLOT as usize + (index & (KEYSLOT_LEN - 1))) as *mut u8,
            value,
        )
    }
}

/// The memory write of the bounds scenario: one byte at `addr`.
///
/// # Safety
///
/// This is a raw write. The caller must have checked `addr` against the
/// window (`BUF_BASE`, `BUF_LEN`); that check is what the scenario
/// measures.
#[inline(always)]
pub unsafe fn poke(addr: usize, value: u8) {
    // SAFETY: the caller checked the address.
    unsafe { ptr::write_volatile(addr as *mut u8, value) }
}

/// Tell the user that the PIN was wrong (or the request refused).
#[inline(always)]
pub fn report_locked() {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_STATUS as usize as *mut u32, LOCKED_MAGIC) }
}

/// Write `word` to the status register: the "wrong PIN" report when the
/// caller supplies the status word itself, typically unsealed from the
/// path that leads to the refusal (`Permit::unseal`), so that the word is
/// nowhere in the image. Any other word says nothing.
#[inline(always)]
pub fn report_with(word: u32) {
    // SAFETY: device register.
    unsafe { ptr::write_volatile(MMIO_STATUS as usize as *mut u32, word) }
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
