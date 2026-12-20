// Contract between the victim firmware and the simulator. This file is
// compiled into both (the runner includes it with `#[path]`), so it must
// stay `no_std` and dependency-free.

/// Code and constants (read/execute only).
pub const FLASH_BASE: u32 = 0x2000_0000;
/// Size of the flash region; must match `link.x`.
pub const FLASH_SIZE: u32 = 64 * 1024;
/// Data, bss and stack.
pub const RAM_BASE: u32 = 0x8000_0000;
/// Size of the RAM region; must match `link.x`.
pub const RAM_SIZE: u32 = 8 * 1024;

/// Four read-only byte registers: the PIN typed by the "user".
pub const MMIO_PIN: u32 = 0x1000_0000;
/// Writing [`UNLOCK_MAGIC`] here is the protected action. The run stops
/// and is counted as an attack success when the PIN was wrong.
pub const MMIO_UNLOCK: u32 = 0x1000_0A50;
/// Writing [`LOCKED_MAGIC`] here says "wrong PIN, still locked".
pub const MMIO_STATUS: u32 = 0x1000_05A4;
/// Written by the glitch handler with the reason code. The run stops.
pub const MMIO_DETECT: u32 = 0x1000_0C38;
/// Free-form output words (simulator self-test).
pub const MMIO_DEBUG: u32 = 0x1000_0390;

// The register addresses and the two magic words are far apart in Hamming
// distance, so no single fault on an address or a value turns the "locked"
// report into an unlock.

/// Value of the unlock command.
pub const UNLOCK_MAGIC: u32 = 0x3CA5_96C3;
/// Value of the "locked" report.
pub const LOCKED_MAGIC: u32 = 0xC35A_693C;

/// Length of the PIN in bytes.
pub const PIN_LEN: usize = 4;
/// The PIN stored in the device.
pub const STORED_PIN: [u8; PIN_LEN] = [1, 2, 3, 4];
/// The wrong PIN the attacker types during the campaign.
pub const WRONG_PIN: [u8; PIN_LEN] = [1, 2, 3, 9];
/// Tries allowed before the device locks for good.
pub const MAX_TRIES: u32 = 3;
