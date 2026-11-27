use anchor_lang::prelude::*;

/// How a coin's creator fee is routed. Chosen at coin creation and permanent.
#[derive(
    AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace,
)]
pub enum CreatorFeeRouting {
    /// The creator-fee slice is credited to the trader's per-user cashback accumulator.
    Cashback,
    /// Shareholder split — the recipient list, personal balances, and admin all
    /// live on the single `FeeVault` account.
    Sharing,
}

/// Per-coin creator-fee routing config (Cashback or Sharing, fixed at creation).
/// PDA seeds: ["routing_config", mint]
///
/// Created once by `init_routing_config` at coin creation and permanent for
/// both modes: no instruction writes or closes it.
///
/// `has_one = mint` on `deposit_fee` binds this config to its coin; the stored
/// `fee_vault` pubkey binds the Sharing destination so fees can never be
/// mis-credited to another coin's vault.
///
/// Account layout (8-byte discriminator first): mint @8, routing @40 (u8:
/// Cashback = 0, Sharing = 1), fee_vault @41, bump @73 — 74 bytes
/// ([`RoutingConfig::LEN`], the only size every context loads it at:
/// `crate::state::exact_size`).
#[account]
#[derive(InitSpace)]
pub struct RoutingConfig {
    /// The coin mint this routing applies to (has_one binding on deposit_fee).
    pub mint: Pubkey,
    /// Routing variant (permanent).
    pub routing: CreatorFeeRouting,
    /// Sharing destination (has_one binding); `Pubkey::default()` for Cashback.
    pub fee_vault: Pubkey,
    /// PDA bump seed.
    pub bump: u8,
}

impl RoutingConfig {
    /// Account size: the discriminator and the fields.
    pub const LEN: usize = Self::DISCRIMINATOR.len() + Self::INIT_SPACE;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned for off-chain decoders (offsets in the type doc).
    #[test]
    fn layout_is_pinned() {
        assert_eq!(RoutingConfig::INIT_SPACE, 66);
        assert_eq!(RoutingConfig::LEN, 74);
        let cfg = RoutingConfig {
            mint: Pubkey::new_from_array([1; 32]),
            routing: CreatorFeeRouting::Sharing,
            fee_vault: Pubkey::new_from_array([2; 32]),
            bump: 7,
        };
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();
        assert_eq!(data.len(), 74);
        assert_eq!(&data[8..40], &[1; 32]);
        assert_eq!(data[40], 1);
        assert_eq!(&data[41..73], &[2; 32]);
        assert_eq!(data[73], 7);
    }
}
