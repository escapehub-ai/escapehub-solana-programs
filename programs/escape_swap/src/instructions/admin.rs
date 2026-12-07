//! EscapeSwap admin surface: the instructions that mutate the
//! program-wide [`GlobalConfig`] after init. EscapeSwap holds exactly three —
//! the fee table (`update_fee_tiers`, in its own module, bounded by the
//! 1.8% per-tier maximum), two-step admin rotation (`propose_admin` →
//! `accept_admin`) and the allowlisted protocol-treasury list
//! (`update_protocol_treasuries`). Every one emits its event through the
//! program's self-CPI event path (`crate::evcpi`) for public auditability.
//! EscapeSwap holds no pause: swaps obey the single Solana global stop on
//! escape_curve's GlobalConfig.
//!
//! None of them touches pool liquidity, user balances or individual trades.
//!
//! All of them share ONE accounts context, [`GlobalConfigAuthority`]. Its
//! signer is authorized by the handler itself: every instruction but
//! `accept_admin` first requires the signer to be the admin
//! ([`GlobalConfig::require_admin`]); `accept_admin` requires it to be the
//! pending admin ([`GlobalConfig::accept_admin`]).

use crate::states::*;
use anchor_lang::prelude::*;
use anchor_lang::Discriminator;

/// Accounts of every GlobalConfig admin instruction.
#[derive(Accounts)]
pub struct GlobalConfigAuthority<'info> {
    /// The signing authority: the GlobalConfig admin (the two-step role; the initial
    /// admin is the program's deployer) for every admin instruction, the
    /// pending admin for `accept_admin`. Authorized by each handler before it
    /// changes anything.
    pub authority: Signer<'info>,

    /// The single program-wide [`GlobalConfig`] PDA, at its exact size.
    /// Allocated at init to its `InitSpace` maximum, so every admin write is
    /// serialized in place (no reallocation).
    #[account(
        mut,
        seeds = [GLOBAL_CONFIG_SEED.as_bytes()],
        bump = exact_size(&global_config)?.bump,
    )]
    pub global_config: Account<'info, GlobalConfig>,

    /// CHECK: SAFETY — this program's `__event_authority` PDA, seeds-verified;
    /// signs the self-CPI event (`crate::evcpi`).
    #[account(seeds = [crate::evcpi::EVENT_AUTHORITY_SEED], bump)]
    pub event_authority: UncheckedAccount<'info>,

    /// CHECK: SAFETY — this program, the self-CPI target; the event CPI fails
    /// unless it is present (the runtime resolves the callee from it).
    pub program: UncheckedAccount<'info>,
}

/// Two-step admin transfer, step 1: the admin proposes `new_admin` as its successor,
/// replacing any earlier proposal; the default (all-zero) key withdraws the
/// pending proposal. The role moves only when the proposed key accepts.
pub fn propose_admin(ctx: Context<GlobalConfigAuthority>, new_admin: Pubkey) -> Result<()> {
    let cfg = &mut ctx.accounts.global_config;
    cfg.require_admin(ctx.accounts.authority.key)?;
    cfg.propose_admin(new_admin);
    crate::evcpi::emit_fixed_event_cpi::<_, { AdminProposedEvent::INIT_SPACE }>(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &AdminProposedEvent {
            admin: cfg.admin,
            proposed_admin: new_admin,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

/// Two-step admin transfer, step 2: the pending admin accepts and becomes the admin; the
/// proposal is consumed.
pub fn accept_admin(ctx: Context<GlobalConfigAuthority>) -> Result<()> {
    let new_admin = ctx.accounts.authority.key();
    let previous_admin = ctx.accounts.global_config.accept_admin(&new_admin)?;
    crate::evcpi::emit_fixed_event_cpi::<_, { AdminTransferredEvent::INIT_SPACE }>(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &AdminTransferredEvent {
            previous_admin,
            new_admin,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

/// Replace the allowlisted wSOL protocol-treasury list (add, remove and
/// replace are one set-the-list operation), validated exactly as at init by
/// [`validate_protocol_treasuries`]. Swaps pick the new list up immediately.
pub fn update_protocol_treasuries(
    ctx: Context<GlobalConfigAuthority>,
    protocol_treasuries: Vec<Pubkey>,
) -> Result<()> {
    let cfg = &mut ctx.accounts.global_config;
    cfg.require_admin(ctx.accounts.authority.key)?;
    validate_protocol_treasuries(&protocol_treasuries)?;
    cfg.protocol_treasuries = protocol_treasuries;
    // Serialized from a borrowed mirror: the list exists once on the heap.
    crate::evcpi::emit_event_cpi_as(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        ProtocolTreasuriesUpdatedEvent::DISCRIMINATOR,
        &ProtocolTreasuriesUpdatedRef {
            admin: &cfg.admin,
            protocol_treasuries: &cfg.protocol_treasuries,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}
