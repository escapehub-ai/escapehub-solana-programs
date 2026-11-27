//! Test-only heap probe, compiled only with the `heap-probe` feature. No
//! deployed build enables it: `tests/run_staged_heap_probe.sh` builds a
//! separate test binary with it and runs it on its own test cluster.
//!
//! The program runs on the fixed 32 KiB bump heap, which never frees. The
//! allocator hands out memory downwards from the top of the region and keeps
//! its current position in the region's first word (zero until the first
//! allocation), so the bytes allocated so far are `start + length − position`.
//! Taken at the end of a handler, that is the instruction's peak heap use.
//!
//! The measurement is handed back as the instruction's return data (unlike a
//! log line, return data is never cut by the per-transaction log limit):
//! `u64 LE bytes allocated || u64 LE heap length`.

use anchor_lang::solana_program::entrypoint::{HEAP_LENGTH, HEAP_START_ADDRESS};
use anchor_lang::solana_program::program::set_return_data;

/// Set the return data to `bytes allocated || HEAP_LENGTH` (u64 LE each).
pub fn report_heap_used() {
    #[cfg(target_os = "solana")]
    let position = unsafe { core::ptr::read_volatile(HEAP_START_ADDRESS as *const usize) };
    #[cfg(not(target_os = "solana"))]
    let position = 0usize;
    let used = if position == 0 {
        0
    } else {
        HEAP_START_ADDRESS as usize + HEAP_LENGTH - position
    };
    let mut data = [0u8; 16];
    data[..8].copy_from_slice(&(used as u64).to_le_bytes());
    data[8..].copy_from_slice(&(HEAP_LENGTH as u64).to_le_bytes());
    set_return_data(&data);
}
