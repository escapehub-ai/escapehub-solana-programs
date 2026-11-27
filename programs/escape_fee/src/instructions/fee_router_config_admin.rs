use anchor_lang::prelude::*;

use crate::errors::EscapeFeeError;
use crate::events::FeeRouterConfigInitialized;
use crate::program::EscapeFee;
use crate::program_ids::{caller_cpi_authority, ESCAPE_CURVE_PROGRAM_ID, ESCAPE_SWAP_PROGRAM_ID};
use crate::state::{FeeRouterConfig, FEE_ROUTER_CONFIG_SEED};

// ----------------------------------------------------------------------------
// initialize_fee_router_config — the program's upgrade authority installs the
// singleton config: the two fixed fee callers. The signer pays for the account
// and holds no role in it; no instruction writes the config afterwards.
// ----------------------------------------------------------------------------

#[derive(Accounts)]
pub struct InitializeFeeRouterConfig<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + FeeRouterConfig::INIT_SPACE,
        seeds = [FEE_ROUTER_CONFIG_SEED],
        bump,
    )]
    pub fee_router_config: Account<'info, FeeRouterConfig>,

    /// The deployer — pays for the config and holds no role in it. Gated to
    /// the program upgrade authority below to close the first-caller-wins
    /// front-running window: without it, any wallet could race the legitimate
    /// deploy transaction and install the singleton first.
    #[account(mut)]
    pub authority: Signer<'info>,

    /// escape_fee executable. `Program<EscapeFee>` validates the address ==
    /// `crate::ID`; the constraint ties it to `program_data`. It is also the
    /// target of the `FeeRouterConfigInitialized` event self-CPI.
    #[account(
        constraint = program.programdata_address()? == Some(program_data.key())
            @ EscapeFeeError::NotProgramUpgradeAuthority,
    )]
    pub program: Program<'info, EscapeFee>,

    /// BPF Loader Upgradeable `ProgramData` — holds the current upgrade
    /// authority, which must equal `authority`. With the upgrade authority
    /// revoked (`None`) this fails closed: the config is installed while the
    /// program is still upgradeable.
    #[account(
        constraint = program_data.upgrade_authority_address == Some(authority.key())
            @ EscapeFeeError::NotProgramUpgradeAuthority,
    )]
    pub program_data: Account<'info, ProgramData>,

    pub system_program: Program<'info, System>,

    /// CHECK: SAFETY — this program's `__event_authority` PDA, seeds-verified;
    /// signs the self-CPI event (`crate::evcpi`). Declared explicitly (not via
    /// `#[event_cpi]`) because `program` above already is the self-CPI target.
    #[account(seeds = [crate::evcpi::EVENT_AUTHORITY_SEED], bump)]
    pub event_authority: UncheckedAccount<'info>,
}

pub fn handler_initialize(ctx: Context<InitializeFeeRouterConfig>) -> Result<()> {
    let escape_curve_cpi_authority = caller_cpi_authority(&ESCAPE_CURVE_PROGRAM_ID);
    let escape_swap_cpi_authority = caller_cpi_authority(&ESCAPE_SWAP_PROGRAM_ID);

    let config = &mut ctx.accounts.fee_router_config;
    config.escape_curve_cpi_authority = escape_curve_cpi_authority;
    config.escape_swap_cpi_authority = escape_swap_cpi_authority;
    config.bump = ctx.bumps.fee_router_config;

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &FeeRouterConfigInitialized {
            escape_curve_cpi_authority,
            escape_swap_cpi_authority,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}
