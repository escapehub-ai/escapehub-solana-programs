use anchor_lang::prelude::*;

/// Emitted once by `initialize_global_config`: the initial admin, the pinned
/// escape_curve GlobalConfig the swaps read the global stop from, and the
/// initial fee table and protocol-treasury list.
#[event]
pub struct GlobalConfigInitializedEvent {
    /// The initial admin — the program's upgrade authority that signed.
    pub admin: Pubkey,
    /// escape_curve's GlobalConfig PDA (`GlobalConfig.curve_global_config`).
    pub curve_global_config: Pubkey,
    /// The initial fee table, as stored.
    pub fee_tiers: Vec<crate::states::FeeTier>,
    /// The initial protocol-treasury list, as stored.
    pub protocol_treasuries: Vec<Pubkey>,
    /// Unix timestamp of the initialization.
    pub timestamp: i64,
}

/// Borrowed serialization mirror of [`GlobalConfigInitializedEvent`]:
/// identical Borsh layout, borrowing the stored table and list. Byte equality
/// is pinned by `tests::global_config_initialized_ref_matches_event_bytes`.
#[derive(AnchorSerialize)]
pub struct GlobalConfigInitializedRef<'a> {
    pub admin: &'a Pubkey,
    pub curve_global_config: &'a Pubkey,
    pub fee_tiers: &'a [crate::states::FeeTier],
    pub protocol_treasuries: &'a [Pubkey],
    pub timestamp: i64,
}

/// Emitted by `swap_base_input` / `swap_base_output` whenever the resolved
/// fee tier index differs from `PoolState.last_tier_index` at the moment
/// of the swap (market-cap fee tier): the on-chain audit record of a pool's tier
/// transition. EscapeHub's indexer ignores it — every swap's
/// `EscapeSwapSwapEvent` records the fees that swap paid and the market cap
/// that priced them, and quotes read the live fee table.
///
/// The sentinel `last_tier_index = u8::MAX` set in
/// `initialize_canonical_pool` guarantees the first swap on every
/// freshly-graduated pool emits this event regardless of which tier the
/// seeded reserves resolve to, so a pool's transition history always
/// starts with the tier the pool launched into.
///
/// `old_*_cbps` carry the centibps (1 cb = 0.0001% = 10⁻⁶ as a rate)
/// the previous tier was charging **as read from the current
/// `GlobalConfig.fee_tiers` table at this event's timestamp**. If the
/// admin retunes the table between two swaps (`update_fee_tiers`), the
/// previous tier's cbps as seen here reflect the *new*
/// table, not what the trader actually paid; the table in force at any
/// moment follows from `GlobalConfigInitializedEvent` and
/// `FeeTierTableUpdatedEvent`, which carry the complete table. On a
/// first-ever swap with `old_tier_index == u8::MAX`, all three
/// `old_*_cbps` are zero.
///
/// Unit choice: centibps (not basis points) — pump.fun's published
/// launch table includes sub-basis-point values (0.275%, 0.225%, …),
/// so `u16 bps` cannot encode it exactly. `u32 cbps` matches the
/// published precision verbatim AND collapses cleanly to the curve's
/// 10⁻⁶ rate scale (1 cbps == 1 rate-unit, no multiplier), so tier rates
/// feed the curve without any conversion.
///
/// `market_cap_quote_units` is the same `u128` value used to resolve the
/// tier, denominated in quote units (SOL lamports; wSOL is the only quote).
/// Stored as `u128` even though the resolution input is clamped to `u64`
/// — the raw product before division can transiently exceed `u64::MAX`
/// at very high market caps, and the record keeps the unclamped value.
#[event]
pub struct PoolTierTransitionedEvent {
    pub pool: Pubkey,
    pub old_tier_index: u8,
    pub new_tier_index: u8,
    pub old_creator_cbps: u32,
    pub new_creator_cbps: u32,
    pub old_protocol_cbps: u32,
    pub new_protocol_cbps: u32,
    pub old_lp_cbps: u32,
    pub new_lp_cbps: u32,
    pub market_cap_quote_units: u128,
    pub timestamp: i64,
}

/// Emitted by `swap_base_input` / `swap_base_output` on every successful
/// swap. Carries the post-trade snapshot the indexer projects into
/// its swap records plus the per-trade protocol-fee routing context:
/// the wSOL ATA's treasury owner that received `protocol_fee`, the
/// resolved tier index, the market-cap quote-units used to resolve the
/// tier, and the post-swap pool price for downstream OHLC consumers.
///
/// # Direction-aware fee semantics
///
/// EscapeSwap routes the protocol fee **always in quote** (wSOL)
/// to one of the allowlisted treasuries. The constant-product curve, by
/// contrast, charges its fees on the *input* side. The reconciliation:
///
/// * Buy (input = quote): the curve sees `trade_fee_rate = lp +
///   protocol`. `result.protocol_fee` is in quote (input). `protocol_fee`
///   on this event equals that value verbatim.
/// * Sell (input = base): the curve sees `trade_fee_rate = lp`
///   (LP only, stays in the input vault — LP fees remain in the pool). `result.protocol_fee`
///   is 0. `protocol_fee` on this event is computed off-curve as
///   `floor(gross_quote × protocol_cbps / 10⁶)`.
///
/// The swap's effective output is reduced by `protocol_fee` on sells
/// (the slice that goes to treasury) but not on buys (where the curve
/// already accounted for it). `amount_out` carries what the `payer`'s
/// output token account actually received in both cases.
///
/// `lp_fee` is reported in quote-equivalent units as `floor(gross_quote
/// × lp_cbps / 10⁶)` for indexer consistency. The actual on-chain LP
/// retention is in input currency (quote for buys, base for sells, the
/// LP-on-input model); this field is a reporting projection, not a
/// vault-balance delta.
///
/// # Encoding choices
///
/// `market_cap_quote_units` is `u128` to preserve the unclamped tier-
/// walk input value (the `u64` clamp in the resolver is a tier-table
/// indexing artifact; the indexer is better served by the raw product).
/// `price_after_scaled_1e9` is also `u128` to safely cover the entire
/// `u64 reserve × 10⁹` product without overflow gymnastics — the
/// indexer narrows for storage.
///
/// `slot` carries the Solana slot number for indexer ordering keys
/// (`(chain_id, tx_hash, instruction_index, inner_instruction_index,
/// log_index)` is the natural key an indexer can use for this event,
/// but `slot` lets per-pool time-series queries skip per-tx lookups).
#[event]
pub struct EscapeSwapSwapEvent {
    /// Canonical pool PDA (created at graduation) at
    /// `[POOL_SEED, global_config, base_mint]`.
    pub pool: Pubkey,
    /// The swap's trader: the optional trailing trader when the swap names one
    /// — a wallet the executing top-level instruction lists as a signer of the
    /// transaction — otherwise the `payer` signer
    /// (`creator_fee_bridge::resolve_trader`). It need not own the token
    /// accounts that traded with the pool: a router trading through its own
    /// token accounts signs `payer` with its program PDA, and the pool trades
    /// with the router's accounts.
    pub swapper: Pubkey,
    /// Base mint — the launchpad coin (a Token-2022 mint with the metadata
    /// extensions only).
    pub base_mint: Pubkey,
    /// `true` when the trader paid the quote mint and received base
    /// (= a buy); `false` when they paid base and received quote
    /// (= a sell). Direction is resolved from the input mint vs the
    /// `base_mint` pin on the `Swap` accounts struct.
    pub is_buy: bool,
    /// Input amount in input-side currency: what left the `payer`'s input
    /// token account (a router's own account on a routed swap, so not
    /// necessarily the trader's). For buys: quote (wSOL); for sells: base.
    /// Neither pool mint carries a transfer fee (metadata-only base; legacy SPL wSOL).
    pub amount_in: u64,
    /// Output amount in output-side currency: what the `payer`'s output
    /// token account received, after the protocol- and creator-fee
    /// deductions (sells only). For buys: base; for sells: net quote.
    pub amount_out: u64,
    /// Quote-leg amount of the swap, denominated in quote units
    /// (SOL lamports). For buys: the quote input. For sells: the
    /// curve's gross quote output before the protocol/creator split. The
    /// indexer computes `effective_fee_bps = (creator + protocol + lp) ×
    /// 10⁴ / gross_quote` from this and the per-fee fields.
    pub gross_quote: u64,
    /// Protocol fee transferred to `protocol_treasury` in quote units
    /// (wSOL). Direction-aware computation: for buys, equals the curve's
    /// `result.protocol_fee`; for sells, equals `floor(gross_quote ×
    /// protocol_cbps / 10⁶)` (off-curve floor).
    pub protocol_fee: u64,
    /// Creator fee in quote units, routed through the
    /// `escape_fee::deposit_fee` CPI (the coin's Cashback or Sharing mode).
    pub creator_fee: u64,
    /// LP fee reported in quote-equivalent units: `floor(gross_quote
    /// × lp_cbps / 10⁶)`. The actual on-chain LP retention may be in
    /// base for sells (the LP-on-input model); this is a reporting
    /// projection for indexer consistency, never used as a vault delta.
    /// Always `≥ 0` (LP fees stay in the pool).
    pub lp_fee: u64,
    /// Resolved tier index from the market-cap walk. Same value
    /// written into `pool_state.last_tier_index` post-swap; tier
    /// transitions land in a separate `PoolTierTransitionedEvent`.
    pub tier_index: u8,
    /// `u128` market cap in quote units used to resolve the tier.
    /// Carried unclamped (resolver clamps to `u64` for the walk; the
    /// upper bits remain meaningful for analytics on top-tier swaps
    /// that may transiently exceed `u64::MAX` quote-units).
    pub market_cap_quote_units: u128,
    /// Post-swap pool price in quote-per-base, scaled by 10⁹ for
    /// fixed-point indexer storage. Computed from the actual post-swap
    /// vault balances (= the values a frontend would observe by reading
    /// the vaults). `u128` to safely cover the entire `u64 × 10⁹`
    /// product without overflow.
    pub price_after_scaled_1e9: u128,
    /// Treasury wallet that received `protocol_fee`. Equals
    /// `protocol_fee_destination_ata.owner`, validated against the
    /// `GlobalConfig.protocol_treasuries` allowlist on entry to the
    /// handler. Per-treasury revenue analytics derive from
    /// this field without re-deriving the ATA.
    pub protocol_treasury: Pubkey,
    /// Solana slot at swap execution.
    pub slot: u64,
    /// Unix timestamp at swap execution.
    pub timestamp: i64,
}

/// Emitted by `update_fee_tiers` when the admin replaces the
/// market-cap-indexed fee table. Carries the complete new table, so
/// the table in force at any moment is reconstructable from events alone
/// (and `PoolTierTransitionedEvent`'s `old_*_cbps`, which read the current
/// table, can be joined against it by timestamp).
#[event]
pub struct FeeTierTableUpdatedEvent {
    /// The admin that signed the update.
    pub admin: Pubkey,
    /// The new table, as stored.
    pub fee_tiers: Vec<crate::states::FeeTier>,
    /// Unix timestamp of the update.
    pub timestamp: i64,
}

/// Borrowed serialization mirror of [`FeeTierTableUpdatedEvent`]: identical
/// Borsh layout, but it borrows the stored table instead of copying it onto
/// the program's never-freeing bump heap. Byte equality is pinned by
/// `tests::fee_tier_table_updated_ref_matches_event_bytes`.
#[derive(AnchorSerialize)]
pub struct FeeTierTableUpdatedRef<'a> {
    pub admin: &'a Pubkey,
    pub fee_tiers: &'a [crate::states::FeeTier],
    pub timestamp: i64,
}

/// Emitted by `propose_admin` (two-step admin transfer, step 1). Fixed-size (emitted by
/// `emit_fixed_event_cpi`).
#[event]
#[derive(InitSpace)]
pub struct AdminProposedEvent {
    /// The admin that signed the proposal.
    pub admin: Pubkey,
    /// The proposed next admin; the default (all-zero) key when the pending
    /// proposal was withdrawn.
    pub proposed_admin: Pubkey,
    /// Unix timestamp of the proposal.
    pub timestamp: i64,
}

/// Emitted by `accept_admin` (two-step admin transfer, step 2) when the admin role moves
/// to the proposed key. Fixed-size (emitted by `emit_fixed_event_cpi`).
#[event]
#[derive(InitSpace)]
pub struct AdminTransferredEvent {
    /// The admin before the transfer.
    pub previous_admin: Pubkey,
    /// The new admin — the pending admin that signed the acceptance.
    pub new_admin: Pubkey,
    /// Unix timestamp of the acceptance.
    pub timestamp: i64,
}

/// Emitted by `update_protocol_treasuries` with the complete new
/// protocol-treasury list, so the list in force at any moment is reconstructable
/// from events alone.
#[event]
pub struct ProtocolTreasuriesUpdatedEvent {
    /// The admin that signed the update.
    pub admin: Pubkey,
    /// The new list, as stored.
    pub protocol_treasuries: Vec<Pubkey>,
    /// Unix timestamp of the update.
    pub timestamp: i64,
}

/// Borrowed serialization mirror of [`ProtocolTreasuriesUpdatedEvent`]:
/// identical Borsh layout, borrowing the stored list. Byte equality is pinned
/// by `tests::protocol_treasuries_updated_ref_matches_event_bytes`.
#[derive(AnchorSerialize)]
pub struct ProtocolTreasuriesUpdatedRef<'a> {
    pub admin: &'a Pubkey,
    pub protocol_treasuries: &'a [Pubkey],
    pub timestamp: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::states::FeeTier;
    use anchor_lang::{Discriminator, Event};

    #[test]
    fn fee_tier_table_updated_ref_matches_event_bytes() {
        for n in [1usize, 25, 64] {
            let admin = Pubkey::new_unique();
            let tiers: Vec<FeeTier> = (0..n)
                .map(|i| FeeTier {
                    market_cap_lower_quote_units: i as u64 * 1_000,
                    market_cap_upper_quote_units: if i + 1 == n { u64::MAX } else { (i as u64 + 1) * 1_000 },
                    creator_fee_cbps: 5_000 - i as u32,
                    protocol_fee_cbps: 500,
                    lp_fee_cbps: (i % 2) as u32 * 2_000,
                })
                .collect();
            let owned = FeeTierTableUpdatedEvent { admin, fee_tiers: tiers.clone(), timestamp: -3 };
            let mirror = FeeTierTableUpdatedRef { admin: &admin, fee_tiers: &tiers, timestamp: -3 };
            let data = crate::evcpi::event_instruction_data(FeeTierTableUpdatedEvent::DISCRIMINATOR, &mirror).unwrap();
            assert_eq!(&data[..8], anchor_lang::event::EVENT_IX_TAG_LE, "n={n}");
            assert_eq!(&data[8..], owned.data().as_slice(), "n={n}");
            assert_eq!(data.capacity(), data.len(), "n={n}: exact-size buffer");
        }
    }

    /// A fixed-size event's stack-buffer body behind the tag + discriminator is
    /// the owned event's own `Event::data` bytes, in an exact-size buffer.
    fn assert_fixed<E: Event + Discriminator + AnchorSerialize, const N: usize>(event: &E, ctx: &str) {
        let body = crate::evcpi::fixed_event_body::<E, N>(event).unwrap();
        let data = crate::evcpi::event_bytes_instruction_data(E::DISCRIMINATOR, &body);
        assert_eq!(&data[..8], anchor_lang::event::EVENT_IX_TAG_LE, "{ctx}");
        assert_eq!(&data[8..], event.data().as_slice(), "{ctx}");
        assert_eq!(data.capacity(), data.len(), "{ctx}: exact-size buffer");
    }

    #[test]
    fn fixed_size_admin_events_serialize_exactly() {
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let proposed = AdminProposedEvent { admin: a, proposed_admin: b, timestamp: 11 };
        let withdrawn = AdminProposedEvent { admin: a, proposed_admin: Pubkey::default(), timestamp: -1 };
        let transferred = AdminTransferredEvent { previous_admin: a, new_admin: b, timestamp: 12 };
        assert_eq!(AdminProposedEvent::INIT_SPACE, 72);
        assert_eq!(AdminTransferredEvent::INIT_SPACE, 72);
        assert_fixed::<_, { AdminProposedEvent::INIT_SPACE }>(&proposed, "proposed");
        assert_fixed::<_, { AdminProposedEvent::INIT_SPACE }>(&withdrawn, "withdrawn");
        assert_fixed::<_, { AdminTransferredEvent::INIT_SPACE }>(&transferred, "transferred");
        // Any other buffer size fails closed.
        assert!(crate::evcpi::fixed_event_body::<_, 71>(&proposed).is_err());
        assert!(crate::evcpi::fixed_event_body::<_, 73>(&proposed).is_err());
    }

    #[test]
    fn global_config_initialized_ref_matches_event_bytes() {
        for (tiers_n, treasuries_n) in [(1usize, 1usize), (25, 4), (64, 16)] {
            let (admin, curve_global_config) = (Pubkey::new_unique(), Pubkey::new_unique());
            let tiers: Vec<FeeTier> = (0..tiers_n)
                .map(|i| FeeTier {
                    market_cap_lower_quote_units: i as u64 * 7,
                    market_cap_upper_quote_units: if i + 1 == tiers_n { u64::MAX } else { (i as u64 + 1) * 7 },
                    creator_fee_cbps: 9_000 - i as u32,
                    protocol_fee_cbps: 500,
                    lp_fee_cbps: 2_000,
                })
                .collect();
            let treasuries: Vec<Pubkey> = (0..treasuries_n).map(|_| Pubkey::new_unique()).collect();
            let owned = GlobalConfigInitializedEvent {
                admin,
                curve_global_config,
                fee_tiers: tiers.clone(),
                protocol_treasuries: treasuries.clone(),
                timestamp: -5,
            };
            let mirror = GlobalConfigInitializedRef {
                admin: &admin,
                curve_global_config: &curve_global_config,
                fee_tiers: &tiers,
                protocol_treasuries: &treasuries,
                timestamp: -5,
            };
            let data =
                crate::evcpi::event_instruction_data(GlobalConfigInitializedEvent::DISCRIMINATOR, &mirror).unwrap();
            let ctx = format!("{tiers_n} tiers, {treasuries_n} treasuries");
            assert_eq!(&data[..8], anchor_lang::event::EVENT_IX_TAG_LE, "{ctx}");
            assert_eq!(&data[8..], owned.data().as_slice(), "{ctx}");
            assert_eq!(data.capacity(), data.len(), "{ctx}: exact-size buffer");
            // Field order: admin, curve_global_config, then the two lists.
            let body = &data[16..];
            assert_eq!(&body[..32], admin.as_ref(), "{ctx}");
            assert_eq!(&body[32..64], curve_global_config.as_ref(), "{ctx}");
            assert_eq!(&body[64..68], &(tiers_n as u32).to_le_bytes(), "{ctx}");
        }
    }

    #[test]
    fn protocol_treasuries_updated_ref_matches_event_bytes() {
        for n in [1usize, 4, 16] {
            let admin = Pubkey::new_unique();
            let list: Vec<Pubkey> = (0..n).map(|_| Pubkey::new_unique()).collect();
            let owned = ProtocolTreasuriesUpdatedEvent { admin, protocol_treasuries: list.clone(), timestamp: 9 };
            let mirror = ProtocolTreasuriesUpdatedRef { admin: &admin, protocol_treasuries: &list, timestamp: 9 };
            let data =
                crate::evcpi::event_instruction_data(ProtocolTreasuriesUpdatedEvent::DISCRIMINATOR, &mirror).unwrap();
            assert_eq!(&data[..8], anchor_lang::event::EVENT_IX_TAG_LE, "n={n}");
            assert_eq!(&data[8..], owned.data().as_slice(), "n={n}");
            assert_eq!(data.capacity(), data.len(), "n={n}: exact-size buffer");
        }
    }
}
