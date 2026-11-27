use anchor_lang::prelude::*;

use crate::state::{Allocation, CreatorFeeRouting, DepositSource};

// --- Fee-router configuration (on-chain audit trail of its installation) ---

/// Emitted once by `initialize_fee_router_config`: the two caller authorities
/// fixed for the life of the deployment.
#[event]
pub struct FeeRouterConfigInitialized {
    /// escape_curve's `cpi_authority` PDA (source `EscapeCurve`).
    pub escape_curve_cpi_authority: Pubkey,
    /// EscapeSwap's `cpi_authority` PDA (source `EscapeSwap`).
    pub escape_swap_cpi_authority: Pubkey,
    pub timestamp: i64,
}

// --- Money-core events ---

/// Emitted by `deposit_fee` on every successful creator-fee deposit.
/// `source` is the calling program's fixed source (escape_curve or EscapeSwap,
/// resolved from the signing `cpi_authority`); `routing` is the coin's routing
/// variant.
#[event]
pub struct CreatorFeeDeposited {
    pub mint: Pubkey,
    pub trader: Pubkey,
    pub source: DepositSource,
    pub routing: CreatorFeeRouting,
    pub amount: u64,
    /// Cashback: the trader accumulator's RUNNING accrued after this deposit
    /// (0 for Sharing — the per-claim model has no pooled total). Every
    /// event carries the whole truth, so an off-chain mirror can never
    /// drift: it keeps the newest value and a missed event heals at the very
    /// next one (the CashbackClaimed total_claimed pattern).
    pub destination_total_after: u64,
    /// Sharing: every credited recipient + their PERSONAL claimable balance
    /// after this deposit, in allocation order (empty for Cashback). The
    /// drift-proof mirror source for per-recipient balances — the exact
    /// analogue of the EVM splitter's Accrued(recipients, claimableAfter).
    pub sharing_recipients: Vec<Pubkey>,
    pub sharing_claimable_after: Vec<u64>,
    pub timestamp: i64,
}

/// Emitted whenever a Sharing recipient's personal balance is PAID OUT: by
/// their own `claim_sharing` (self-claim), or by `set_allocations` paying a
/// removed recipient's balance (leaver payout). claimable-after is zero by
/// construction in both cases — payouts always move the full balance.
#[event]
pub struct SharingClaimed {
    pub mint: Pubkey,
    pub recipient: Pubkey,
    pub amount: u64,
    pub timestamp: i64,
}

/// Emitted by `claim_cashback` when cashback SOL is paid to the bound user.
#[event]
pub struct CashbackClaimed {
    pub user: Pubkey,
    pub amount: u64,
    /// Total ever paid out after this claim.
    pub total_claimed: u64,
    pub timestamp: i64,
}

/// Emitted by `transfer_sharing_admin` when a per-coin sharing admin transfer
/// completes (one step, no accept).
#[event]
pub struct SharingAdminTransferred {
    pub token_mint: Pubkey,
    pub old_admin: Pubkey,
    pub new_admin: Pubkey,
    pub timestamp: i64,
}

/// Emitted by `freeze_sharing_admin` when a coin's allocation list is
/// permanently frozen.
#[event]
pub struct SharingAllocationsFrozen {
    pub token_mint: Pubkey,
    pub admin: Pubkey,
    pub timestamp: i64,
}

// --- Fee-panel indexing events (indexer-canonical reads, no PDA polling) ---

/// Emitted by `init_routing_config` when a coin's PERMANENT routing mode is
/// created at coin birth. This is the indexer's only source for a coin's fee
/// mode — the choice is immutable and the config PDA is created exactly once.
/// `creator` lets indexers seed the initial Sharing allocation state
/// `[(creator, 10000)]` from this single event (init never emits
/// `AllocationsUpdated`). The real creator is ALWAYS emitted for BOTH modes and is
/// never `Pubkey::default()`; it is simply unused for Cashback, where there is no
/// allocation state to seed.
#[event]
pub struct RoutingConfigInitialized {
    pub mint: Pubkey,
    pub creator: Pubkey,
    pub routing: CreatorFeeRouting,
    pub timestamp: i64,
}

/// Emitted by `set_allocations` with the FULL replacement list (wholesale
/// replace, never a delta), so indexers mirror allocation state from events
/// alone. Bounded: at most `MAX_ALLOCATIONS` (10) entries.
#[event]
pub struct AllocationsUpdated {
    pub token_mint: Pubkey,
    pub admin: Pubkey,
    pub allocations: Vec<Allocation>,
    pub timestamp: i64,
}

/// Borrowed serialization mirror of [`AllocationsUpdated`]: identical Borsh
/// layout, but it borrows the list stored on the vault instead of cloning it.
/// Byte equality with the owned event is pinned by
/// `tests::allocations_updated_ref_matches_event_bytes`.
#[derive(AnchorSerialize)]
pub struct AllocationsUpdatedRef<'a> {
    pub token_mint: &'a Pubkey,
    pub admin: &'a Pubkey,
    pub allocations: &'a [Allocation],
    pub timestamp: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_lang::Discriminator;

    /// Borsh field order of the installation event, pinned for off-chain
    /// decoders: the body is its fields' bytes concatenated in declaration
    /// order.
    #[test]
    fn fee_router_config_initialized_serializes_in_field_order() {
        let (b, c) = (Pubkey::new_unique(), Pubkey::new_unique());
        let ts: i64 = -7;
        let cat = |parts: &[&[u8]]| parts.concat();

        let init = FeeRouterConfigInitialized {
            escape_curve_cpi_authority: b,
            escape_swap_cpi_authority: c,
            timestamp: ts,
        };
        let bytes = borsh::to_vec(&init).unwrap();
        assert_eq!(bytes, cat(&[b.as_ref(), c.as_ref(), &ts.to_le_bytes()]));
        assert_eq!(bytes.len(), 72);
    }

    #[test]
    fn allocations_updated_ref_matches_event_bytes() {
        for n in 0..=10usize {
            let allocations: Vec<Allocation> = (0..n)
                .map(|i| Allocation { recipient: Pubkey::new_unique(), share_bps: 100 + i as u16 })
                .collect();
            let token_mint = Pubkey::new_unique();
            let admin = Pubkey::new_unique();
            let owned = AllocationsUpdated { token_mint, admin, allocations: allocations.clone(), timestamp: -3 };
            let borrowed = AllocationsUpdatedRef { token_mint: &token_mint, admin: &admin, allocations: &allocations, timestamp: -3 };
            assert_eq!(borsh::to_vec(&owned).unwrap(), borsh::to_vec(&borrowed).unwrap(), "n={n}");
            // The self-CPI payload carries the event's own discriminator.
            let data = crate::evcpi::event_instruction_data(AllocationsUpdated::DISCRIMINATOR, &borrowed).unwrap();
            assert_eq!(&data[..8], anchor_lang::event::EVENT_IX_TAG_LE);
            assert_eq!(&data[8..], anchor_lang::Event::data(&owned).as_slice());
            assert_eq!(data.capacity(), data.len(), "exact-size buffer n={n}");
        }
    }
}
