use anchor_lang::prelude::*;

use crate::errors::EscapeCurveError;
use crate::events::CurveConfigInitialized;
use crate::instructions::graduate::pool_creation_rent_reserve;
use crate::state::{
    validate_curve_params, validate_protocol_treasuries, CurveParams, GlobalConfig, GLOBAL_CONFIG_SEED,
};

/// Every field is required and validated (`validate_curve_params`,
/// `validate_protocol_treasuries`); there is no partial or placeholder
/// configuration. The curve fields are the deployment's launch curve: every
/// coin is created with them and no instruction changes them afterwards
/// (different launch economics need a new canonical deployment).
#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct InitializeParams {
    /// Total token supply of each new coin (base units). Pump.fun parity:
    /// `1_000_000_000_000_000` (1B display × 1e6).
    pub initial_token_supply: u64,
    /// Initial virtual SOL reserve (lamports). Pump.fun parity:
    /// `30_000_000_000` (30 SOL).
    pub initial_virtual_sol: u64,
    /// Token decimals of each new coin (≤ 9). Pump.fun parity: 6.
    pub token_decimals: u8,
    /// Initial virtual token reserve (base units). Pump.fun parity:
    /// `1_073_000_000_000_000`. Must be `> initial_real_token_reserves`.
    pub initial_virtual_token_reserves: u64,
    /// Initial real (sellable) token reserve (base units). Pump.fun parity:
    /// `793_100_000_000_000`.
    pub initial_real_token_reserves: u64,
    /// LP reserve tokens held aside for AMM seeding (base units). Invariant:
    /// `initial_real_token_reserves + lp_reserve_tokens == initial_token_supply`.
    pub lp_reserve_tokens: u64,
    /// Protocol-treasury allowlist (where protocol fees are paid). Validated non-empty, within cap,
    /// no default key, no duplicates. Launches with 4 entries.
    pub protocol_treasuries: Vec<Pubkey>,
}

/// `initialize` emits its event as a self-CPI (`crate::evcpi`). The context
/// declares `event_authority` itself instead of using `#[event_cpi]`, whose
/// generated `program` account would collide with the `program` account the
/// upgrade-authority gate already declares (that account is this program, so
/// the self-CPI needs nothing more).
#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + GlobalConfig::INIT_SPACE,
        seeds = [GLOBAL_CONFIG_SEED],
        bump,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    #[account(mut)]
    pub authority: Signer<'info>,

    /// escape_curve program — ties the upgrade-authority gate to `program_data`.
    /// `Program<EscapeCurve>` validates the address == `crate::ID`.
    #[account(
        constraint = program.programdata_address()? == Some(program_data.key())
            @ EscapeCurveError::NotProgramUpgradeAuthority,
    )]
    pub program: Program<'info, crate::program::EscapeCurve>,

    /// BPF Loader Upgradeable `ProgramData` — must name `authority` as the
    /// current upgrade authority. Fails closed if the upgrade authority has
    /// been revoked (`None`), so config can only be installed while the
    /// program is still upgradeable (mirrors escape_fee).
    #[account(
        constraint = program_data.upgrade_authority_address == Some(authority.key())
            @ EscapeCurveError::NotProgramUpgradeAuthority,
    )]
    pub program_data: Account<'info, ProgramData>,

    pub system_program: Program<'info, System>,

    /// This program's `__event_authority` PDA — the signer of the
    /// `CurveConfigInitialized` self-CPI.
    /// CHECK: seeds-pinned; carries no data.
    #[account(seeds = [crate::evcpi::EVENT_AUTHORITY_SEED], bump)]
    pub event_authority: UncheckedAccount<'info>,
}

pub fn handler(ctx: Context<Initialize>, params: InitializeParams) -> Result<()> {
    let curve = CurveParams {
        initial_token_supply: params.initial_token_supply,
        initial_virtual_sol: params.initial_virtual_sol,
        token_decimals: params.token_decimals,
        initial_virtual_token_reserves: params.initial_virtual_token_reserves,
        initial_real_token_reserves: params.initial_real_token_reserves,
        lp_reserve_tokens: params.lp_reserve_tokens,
    };
    validate_curve_params(&curve, pool_creation_rent_reserve(&Rent::get()?)?)?;

    // The protocol-treasury allowlist must be usable from the first trade.
    validate_protocol_treasuries(&params.protocol_treasuries)?;

    let authority = ctx.accounts.authority.key();
    let config = &mut ctx.accounts.global_config;
    config.authority = authority;
    config.pending_authority = Pubkey::default();
    config.initial_token_supply = curve.initial_token_supply;
    config.initial_virtual_sol = curve.initial_virtual_sol;
    config.token_decimals = curve.token_decimals;
    // The deployment starts globally stopped: nothing can be created or traded
    // until `unpause` has verified the complete graduation and trading stack.
    config.paused = true;
    config.bump = ctx.bumps.global_config;
    config.initial_virtual_token_reserves = curve.initial_virtual_token_reserves;
    config.initial_real_token_reserves = curve.initial_real_token_reserves;
    config.lp_reserve_tokens = curve.lp_reserve_tokens;
    config.protocol_treasuries = params.protocol_treasuries;

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &CurveConfigInitialized {
            authority,
            initial_token_supply: curve.initial_token_supply,
            initial_virtual_sol: curve.initial_virtual_sol,
            token_decimals: curve.token_decimals,
            initial_virtual_token_reserves: curve.initial_virtual_token_reserves,
            initial_real_token_reserves: curve.initial_real_token_reserves,
            lp_reserve_tokens: curve.lp_reserve_tokens,
            protocol_treasuries: config.protocol_treasuries.clone(),
            paused: true,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}
