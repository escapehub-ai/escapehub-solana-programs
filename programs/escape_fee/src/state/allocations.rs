use anchor_lang::prelude::*;

/// A single fee allocation — recipient address and share in basis points.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, InitSpace)]
pub struct Allocation {
    /// Recipient wallet address.
    pub recipient: Pubkey,
    /// Share in basis points (e.g., 5000 = 50%).
    pub share_bps: u16,
}

/// Maximum number of allocation recipients per token.
pub const MAX_ALLOCATIONS: usize = 10;
