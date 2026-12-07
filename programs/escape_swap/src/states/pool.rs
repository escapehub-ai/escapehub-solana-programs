use crate::error::ErrorCode;
use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;

/// Seed of a pool's state PDA: `[POOL_SEED, global_config, base_mint]`.
pub const POOL_SEED: &str = "pool";
/// Seed of a pool's LP mint PDA: `[POOL_LP_MINT_SEED, pool_state]`. The LP
/// supply is minted and burned in full at pool creation (LP is never claimable).
pub const POOL_LP_MINT_SEED: &str = "pool_lp_mint";
/// Seed of a pool's vault PDAs: `[POOL_VAULT_SEED, pool_state, mint]`.
pub const POOL_VAULT_SEED: &str = "pool_vault";

/// A canonical EscapeSwap pool — created only by `initialize_canonical_pool`
/// at a coin's atomic graduation (no user-created pools). The two sides are stored in
/// lexicographic mint order (`token_0_mint < token_1_mint`); one side is the
/// coin (Token-2022 base) and the other is wrapped SOL (the quote).
///
/// Account layout (8-byte discriminator first, packed): token_0_vault @8,
/// token_1_vault @40, token_0_mint @72, token_1_mint @104, token_0_program
/// @136, token_1_program @168, auth_bump @200, mint_0_decimals @201,
/// mint_1_decimals @202, last_tier_index @203, canonical @204 — 205 bytes.
#[account(zero_copy(unsafe))]
#[repr(C, packed)]
#[derive(Default, Debug)]
pub struct PoolState {
    /// Vault holding side 0.
    pub token_0_vault: Pubkey,
    /// Vault holding side 1.
    pub token_1_vault: Pubkey,
    /// Mint of side 0.
    pub token_0_mint: Pubkey,
    /// Mint of side 1.
    pub token_1_mint: Pubkey,
    /// Token program owning side 0's mint.
    pub token_0_program: Pubkey,
    /// Token program owning side 1's mint.
    pub token_1_program: Pubkey,
    /// Bump of the vault-authority PDA `[AUTH_SEED]`.
    pub auth_bump: u8,
    /// Decimals of side 0's mint.
    pub mint_0_decimals: u8,
    /// Decimals of side 1's mint.
    pub mint_1_decimals: u8,
    /// Index of the fee tier last applied on a swap. Initialized to `u8::MAX`
    /// so the first swap always emits `PoolTierTransitionedEvent` (market-cap fee tier).
    pub last_tier_index: u8,
    /// True for every pool `initialize_canonical_pool` created. Swaps assert it
    /// so no account reached through any other path can trade (graduation-only pools).
    pub canonical: bool,
}

impl PoolState {
    pub const LEN: usize = 8 + 6 * 32 + 5;

    /// Writes a freshly created canonical pool: both sides (vaults, mints,
    /// their token programs and decimals), the vault-authority bump, the
    /// "no tier applied yet" sentinel and the canonical flag.
    pub fn initialize(
        &mut self,
        auth_bump: u8,
        token_0_vault: Pubkey,
        token_1_vault: Pubkey,
        token_0_mint: &InterfaceAccount<Mint>,
        token_1_mint: &InterfaceAccount<Mint>,
    ) {
        self.token_0_vault = token_0_vault;
        self.token_1_vault = token_1_vault;
        self.token_0_mint = token_0_mint.key();
        self.token_1_mint = token_1_mint.key();
        self.token_0_program = *token_0_mint.to_account_info().owner;
        self.token_1_program = *token_1_mint.to_account_info().owner;
        self.auth_bump = auth_bump;
        self.mint_0_decimals = token_0_mint.decimals;
        self.mint_1_decimals = token_1_mint.decimals;
        self.last_tier_index = u8::MAX;
        self.canonical = true;
    }

    /// The input and output vaults of a swap must be this pool's two vaults,
    /// one on each side (`InvalidVault` otherwise).
    pub fn require_vault_pair(&self, input_vault: Pubkey, output_vault: Pubkey) -> Result<()> {
        let (vault_0, vault_1) = (self.token_0_vault, self.token_1_vault);
        require!(
            (input_vault == vault_0 && output_vault == vault_1)
                || (input_vault == vault_1 && output_vault == vault_0),
            ErrorCode::InvalidVault
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    /// Size and offsets, pinned for off-chain decoders (offsets in the type
    /// doc include the 8-byte discriminator).
    #[test]
    fn layout_is_pinned() {
        assert_eq!(size_of::<PoolState>(), 197);
        assert_eq!(PoolState::LEN, 205);
        assert_eq!(PoolState::LEN, 8 + size_of::<PoolState>());
        assert_eq!(offset_of!(PoolState, token_0_vault), 0);
        assert_eq!(offset_of!(PoolState, token_1_vault), 32);
        assert_eq!(offset_of!(PoolState, token_0_mint), 64);
        assert_eq!(offset_of!(PoolState, token_1_mint), 96);
        assert_eq!(offset_of!(PoolState, token_0_program), 128);
        assert_eq!(offset_of!(PoolState, token_1_program), 160);
        assert_eq!(offset_of!(PoolState, auth_bump), 192);
        assert_eq!(offset_of!(PoolState, mint_0_decimals), 193);
        assert_eq!(offset_of!(PoolState, mint_1_decimals), 194);
        assert_eq!(offset_of!(PoolState, last_tier_index), 195);
        assert_eq!(offset_of!(PoolState, canonical), 196);
    }

    #[test]
    fn vault_pair_must_be_the_pools_two_vaults() {
        let (v0, v1, other) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        let pool = PoolState { token_0_vault: v0, token_1_vault: v1, ..PoolState::default() };
        pool.require_vault_pair(v0, v1).unwrap();
        pool.require_vault_pair(v1, v0).unwrap();
        for (input, output) in [(v0, v0), (v1, v1), (v0, other), (other, v1)] {
            assert_eq!(
                pool.require_vault_pair(input, output).unwrap_err(),
                ErrorCode::InvalidVault.into()
            );
        }
    }
}
