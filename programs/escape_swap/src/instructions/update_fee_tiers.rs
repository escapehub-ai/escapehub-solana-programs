use crate::instructions::admin::GlobalConfigAuthority;
use crate::states::*;
use anchor_lang::prelude::*;
use anchor_lang::Discriminator;

/// Replace the market-cap-indexed fee table with `fee_tiers`
/// (the admin may retune the post-bonding tier rates). Signed by
/// the GlobalConfig admin ([`GlobalConfigAuthority`], authorized here).
///
/// The table is validated by the same [`validate_fee_tiers`] as at init
/// (non-empty, within [`MAX_FEE_TIERS`], first lower = 0, last upper =
/// `u64::MAX`, contiguous, and every tier's creator + protocol + LP total at
/// most [`MAX_TIER_CBPS_SUM`] = 1.8%), so no retune can ever exceed 1.8%. A
/// tier with `lp_fee_cbps = 0` is valid. Pools pick the new rates up on their
/// next swap; a tier-index change emits `PoolTierTransitionedEvent` as usual.
pub fn update_fee_tiers(ctx: Context<GlobalConfigAuthority>, fee_tiers: Vec<FeeTier>) -> Result<()> {
    let cfg = &mut ctx.accounts.global_config;
    cfg.require_admin(ctx.accounts.authority.key)?;
    validate_fee_tiers(&fee_tiers)?;
    cfg.fee_tiers = fee_tiers;
    // Serialized from a borrowed mirror: the table exists once on the heap.
    crate::evcpi::emit_event_cpi_as(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        FeeTierTableUpdatedEvent::DISCRIMINATOR,
        &FeeTierTableUpdatedRef {
            admin: &cfg.admin,
            fee_tiers: &cfg.fee_tiers,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}
