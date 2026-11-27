use anchor_lang::prelude::*;

use crate::state::Allocation;

/// One recipient's personal claimable balance inside a Sharing fee vault.
#[derive(AnchorSerialize, AnchorDeserialize, InitSpace, Clone, Copy, PartialEq, Eq)]
pub struct RecipientBalance {
    pub recipient: Pubkey,
    pub claimable: u64,
}

/// The COMPLETE per-coin Sharing state — the PER-RECIPIENT CLAIM model
/// (exact mirror of the EVM FeeSplitter): every deposit is immediately split
/// into personal balances by the CURRENT allocation shares, and each
/// recipient self-claims their own balance whenever they want. There is no
/// settle-before-edit — money credited to a person is theirs regardless of
/// later list changes.
///
/// One account holds the allocation LIST, the personal BALANCES, and the
/// admin lifecycle, so the list and the money it governs can never drift
/// apart, and `deposit_fee` needs no extra account to split (this vault is
/// already its destination).
/// PDA seeds: ["fee-vault", token_mint]
///
/// invariant: `lamports == rent_floor + Σ balances[i].claimable`
///
/// Account layout (8-byte discriminator first): token_mint @8, admin @40,
/// frozen @72, allocations Vec @73 (u32 length, then 34-byte entries
/// {recipient, share_bps u16}), balances Vec (u32 length, then 40-byte entries
/// {recipient, claimable u64}), bump. Allocated at its maximum, 822 bytes
/// ([`FeeVault::LEN`], the only size every context loads it at), so the
/// serialized state is followed by unused zero bytes up to that size.
#[account]
#[derive(InitSpace)]
pub struct FeeVault {
    /// The token mint this vault collects fees for.
    pub token_mint: Pubkey,
    /// Admin authorized to update the list (default = creator; transferable
    /// ONE-step — the current admin hands the admin role to another
    /// wallet; no acceptance by the new admin).
    pub admin: Pubkey,
    /// One-way freeze — once true the allocation list is permanently
    /// immutable (claims stay available forever).
    pub frozen: bool,
    /// The allocation entries (shares sum to 10000 bps, max 10).
    #[max_len(10)]
    pub allocations: Vec<Allocation>,
    /// Personal claimable balances, one entry per recipient holding money.
    /// Kept within the same 10-entry bound as the list: an allocation edit
    /// PAYS OUT any removed recipient's balance in the same instruction
    /// (leaver payout), so entries always correspond to current members.
    #[max_len(10)]
    pub balances: Vec<RecipientBalance>,
    /// PDA bump seed.
    pub bump: u8,
}

impl FeeVault {
    /// Account size: the discriminator and every field at its maximum.
    pub const LEN: usize = Self::DISCRIMINATOR.len() + Self::INIT_SPACE;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned for off-chain decoders (offsets in the type doc).
    #[test]
    fn layout_is_pinned() {
        assert_eq!(FeeVault::INIT_SPACE, 814);
        assert_eq!(FeeVault::LEN, 822);
        let vault = FeeVault {
            token_mint: Pubkey::new_from_array([1; 32]),
            admin: Pubkey::new_from_array([2; 32]),
            frozen: true,
            allocations: vec![Allocation { recipient: Pubkey::new_from_array([3; 32]), share_bps: 10_000 }],
            balances: vec![RecipientBalance { recipient: Pubkey::new_from_array([3; 32]), claimable: 5 }],
            bump: 9,
        };
        let mut data = Vec::new();
        vault.try_serialize(&mut data).unwrap();
        assert_eq!(&data[8..40], &[1; 32]);
        assert_eq!(&data[40..72], &[2; 32]);
        assert_eq!(data[72], 1);
        assert_eq!(&data[73..77], &1u32.to_le_bytes());
        assert_eq!(&data[77..109], &[3; 32]);
        assert_eq!(&data[109..111], &10_000u16.to_le_bytes());
        assert_eq!(&data[111..115], &1u32.to_le_bytes());
        assert_eq!(&data[115..147], &[3; 32]);
        assert_eq!(&data[147..155], &5u64.to_le_bytes());
        assert_eq!(data[155], 9);
        assert_eq!(data.len(), 156);
    }
}
