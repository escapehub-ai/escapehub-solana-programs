use anchor_lang::prelude::*;

use crate::errors::EscapeCurveError;
use crate::events::{
    CurveAuthorityProposed, CurveAuthorityTransferred, CurvePauseChanged, ProtocolTreasuriesUpdated,
};
use crate::state::{exact_size, validate_protocol_treasuries, GlobalConfig, GLOBAL_CONFIG_SEED};

// Every admin instruction emits its event as a self-CPI (`crate::evcpi`), so
// each accounts context carries `#[event_cpi]` (`event_authority` + `program`).
// Admin signers are read-only and never pay, so every admin action can be
// signed by a hardware wallet or a multisig vault. No admin instruction writes
// the launch curve: `initialize` installs it and it is fixed for the life of
// the deployment. Every context loads the GlobalConfig at its exact
// size (`crate::state::exact_size`).

// ---------------------------------------------------------------------------
// UpdateProtocolTreasuries (add/remove/replace the protocol-treasury list)
// ---------------------------------------------------------------------------

#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct UpdateProtocolTreasuriesParams {
    /// The full replacement treasury list. Add/remove/replace are all expressed
    /// as a single set-the-list operation, validated the same way as at init
    /// (non-empty, within cap, no default key, no duplicates).
    pub treasuries: Vec<Pubkey>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct UpdateProtocolTreasuries<'info> {
    #[account(
        mut,
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
        constraint = authority.key() == global_config.authority @ EscapeCurveError::Unauthorized,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    pub authority: Signer<'info>,
}

pub fn handler_update_protocol_treasuries(
    ctx: Context<UpdateProtocolTreasuries>,
    params: UpdateProtocolTreasuriesParams,
) -> Result<()> {
    validate_protocol_treasuries(&params.treasuries)?;

    let config = &mut ctx.accounts.global_config;
    config.protocol_treasuries = params.treasuries.clone();

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &ProtocolTreasuriesUpdated {
            authority: ctx.accounts.authority.key(),
            treasuries: params.treasuries,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

// ---------------------------------------------------------------------------
// Pause / Unpause — the ONE Solana global stop
// ---------------------------------------------------------------------------

/// Stop the whole deployment: `create`, `buy` (and so graduation) and `sell`
/// refuse with `Paused`, and EscapeSwap refuses every swap (it reads the same
/// flag). Needs nothing but the authority, so a stop can never be blocked.
#[event_cpi]
#[derive(Accounts)]
pub struct Pause<'info> {
    #[account(
        mut,
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    #[account(
        constraint = authority.key() == global_config.authority @ EscapeCurveError::Unauthorized,
    )]
    pub authority: Signer<'info>,
}

pub fn handler_pause(ctx: Context<Pause>) -> Result<()> {
    ctx.accounts.global_config.paused = true;
    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &CurvePauseChanged {
            authority: ctx.accounts.authority.key(),
            paused: true,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

/// Resume the whole deployment. The deployment gate: refused with
/// `StackNotReady` unless the complete graduation and trading stack exists
/// and names this stack (`require_stack_ready`), so no coin can be created or
/// traded before the pool program and the fee router are configured.
#[event_cpi]
#[derive(Accounts)]
pub struct Unpause<'info> {
    #[account(
        mut,
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    #[account(
        constraint = authority.key() == global_config.authority @ EscapeCurveError::Unauthorized,
    )]
    pub authority: Signer<'info>,

    /// EscapeSwap's GlobalConfig PDA (`[b"swap_config"]` under escape_swap).
    /// Its owner, size, discriminator, contents and curve binding are verified
    /// by `require_stack_ready`. Read raw rather than as a typed account: a
    /// typed EscapeSwap `GlobalConfig` would put a second type of that name
    /// into this program's IDL.
    /// CHECK: seeds-pinned here; verified by `require_stack_ready`.
    #[account(
        seeds = [escape_swap::states::GLOBAL_CONFIG_SEED.as_bytes()],
        bump,
        seeds::program = escape_swap::ID,
    )]
    pub escape_swap_global_config: UncheckedAccount<'info>,

    /// escape_fee's FeeRouterConfig PDA (`[b"fee_router"]` under escape_fee).
    /// Its owner, size, discriminator, contents and caller bindings are
    /// verified by `require_stack_ready`.
    /// CHECK: seeds-pinned here; verified by `require_stack_ready`.
    #[account(
        seeds = [escape_fee::state::FEE_ROUTER_CONFIG_SEED],
        bump,
        seeds::program = escape_fee::ID,
    )]
    pub fee_router_config: UncheckedAccount<'info>,
}

pub fn handler_unpause(ctx: Context<Unpause>) -> Result<()> {
    {
        let swap_config = &ctx.accounts.escape_swap_global_config;
        let fee_config = &ctx.accounts.fee_router_config;
        require_stack_ready(
            &ctx.accounts.global_config.key(),
            swap_config.owner,
            &swap_config.try_borrow_data()?,
            fee_config.owner,
            &fee_config.try_borrow_data()?,
        )?;
    }
    ctx.accounts.global_config.paused = false;
    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &CurvePauseChanged {
            authority: ctx.accounts.authority.key(),
            paused: false,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

/// The deployment gate behind `unpause`. Passes only when:
///
/// * the EscapeSwap GlobalConfig is owned by escape_swap, has exactly its
///   size, deserializes as its `GlobalConfig`, and pins THIS program's
///   GlobalConfig as the global stop its swaps read (`curve_global_config`) —
///   the graduation pool program is configured for this curve;
/// * the escape_fee FeeRouterConfig is owned by escape_fee, has exactly its
///   size, deserializes as its `FeeRouterConfig`, and fixes this program's and
///   EscapeSwap's `cpi_authority` PDAs as its two callers — creator-fee
///   routing works for coin creation, curve trades and pool trades.
///
/// Anything else — an account that does not exist yet, another program's
/// account, another size or layout, another stack — fails with
/// `StackNotReady`. The pool's quote mint is wSOL by construction on both
/// sides (`graduate::WSOL_MINT` is `escape_swap::QUOTE_MINT`).
pub(crate) fn require_stack_ready(
    curve_global_config: &Pubkey,
    swap_config_owner: &Pubkey,
    swap_config_data: &[u8],
    fee_config_owner: &Pubkey,
    fee_config_data: &[u8],
) -> Result<()> {
    require_keys_eq!(*swap_config_owner, escape_swap::ID, EscapeCurveError::StackNotReady);
    require!(
        swap_config_data.len() == escape_swap::states::GlobalConfig::LEN,
        EscapeCurveError::StackNotReady
    );
    let swap_config = escape_swap::states::GlobalConfig::try_deserialize(&mut &swap_config_data[..])
        .map_err(|_| error!(EscapeCurveError::StackNotReady))?;
    require_keys_eq!(
        swap_config.curve_global_config,
        *curve_global_config,
        EscapeCurveError::StackNotReady
    );

    require_keys_eq!(*fee_config_owner, escape_fee::ID, EscapeCurveError::StackNotReady);
    require!(
        fee_config_data.len() == escape_fee::state::FeeRouterConfig::LEN,
        EscapeCurveError::StackNotReady
    );
    let fee_config = escape_fee::state::FeeRouterConfig::try_deserialize(&mut &fee_config_data[..])
        .map_err(|_| error!(EscapeCurveError::StackNotReady))?;
    require_keys_eq!(
        fee_config.escape_curve_cpi_authority,
        escape_fee::caller_cpi_authority(&crate::ID),
        EscapeCurveError::StackNotReady
    );
    require_keys_eq!(
        fee_config.escape_swap_cpi_authority,
        escape_fee::caller_cpi_authority(&escape_swap::ID),
        EscapeCurveError::StackNotReady
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Two-step authority transfer: propose + accept
// ---------------------------------------------------------------------------

#[event_cpi]
#[derive(Accounts)]
pub struct ProposeAuthority<'info> {
    #[account(
        mut,
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    #[account(
        constraint = authority.key() == global_config.authority @ EscapeCurveError::Unauthorized,
    )]
    pub authority: Signer<'info>,
}

/// Propose `new_authority` as the next curve authority; the default key
/// withdraws a pending proposal. Nothing changes hands until the proposed key
/// signs `accept_authority`.
pub fn handler_propose_authority(
    ctx: Context<ProposeAuthority>,
    new_authority: Pubkey,
) -> Result<()> {
    ctx.accounts.global_config.pending_authority = new_authority;
    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &CurveAuthorityProposed {
            authority: ctx.accounts.authority.key(),
            pending_authority: new_authority,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

#[event_cpi]
#[derive(Accounts)]
pub struct AcceptAuthority<'info> {
    #[account(
        mut,
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
        constraint = global_config.pending_authority != Pubkey::default() @ EscapeCurveError::Unauthorized,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    #[account(
        constraint = new_authority.key() == global_config.pending_authority @ EscapeCurveError::Unauthorized,
    )]
    pub new_authority: Signer<'info>,
}

/// The proposed key takes over every curve admin power; the previous
/// authority keeps none.
pub fn handler_accept_authority(ctx: Context<AcceptAuthority>) -> Result<()> {
    let config = &mut ctx.accounts.global_config;
    let previous_authority = config.authority;
    config.authority = config.pending_authority;
    config.pending_authority = Pubkey::default();
    let new_authority = config.authority;

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &CurveAuthorityTransferred {
            previous_authority,
            new_authority,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use escape_fee::state::FeeRouterConfig;
    use escape_swap::states::{FeeTier, GlobalConfig as SwapGlobalConfig};

    fn curve_config_key() -> Pubkey {
        Pubkey::find_program_address(&[GLOBAL_CONFIG_SEED], &crate::ID).0
    }

    fn swap_config(curve_global_config: Pubkey) -> Vec<u8> {
        let cfg = SwapGlobalConfig {
            admin: Pubkey::new_unique(),
            curve_global_config,
            bump: 255,
            pending_admin: None,
            fee_tiers: vec![FeeTier {
                market_cap_lower_quote_units: 0,
                market_cap_upper_quote_units: u64::MAX,
                creator_fee_cbps: 3_000,
                protocol_fee_cbps: 9_000,
                lp_fee_cbps: 2_000,
            }],
            protocol_treasuries: vec![Pubkey::new_unique()],
        };
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();
        data.resize(8 + SwapGlobalConfig::INIT_SPACE, 0);
        data
    }

    fn fee_config(curve_authority: Pubkey, swap_authority: Pubkey) -> Vec<u8> {
        let cfg = FeeRouterConfig {
            escape_curve_cpi_authority: curve_authority,
            escape_swap_cpi_authority: swap_authority,
            bump: 254,
        };
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();
        data
    }

    fn ready_fee_config() -> Vec<u8> {
        fee_config(
            escape_fee::caller_cpi_authority(&crate::ID),
            escape_fee::caller_cpi_authority(&escape_swap::ID),
        )
    }

    fn check(swap_owner: &Pubkey, swap: &[u8], fee_owner: &Pubkey, fee: &[u8]) -> Result<()> {
        require_stack_ready(&curve_config_key(), swap_owner, swap, fee_owner, fee)
    }

    fn not_ready(r: Result<()>) {
        assert_eq!(r.unwrap_err(), EscapeCurveError::StackNotReady.into());
    }

    #[test]
    fn a_complete_stack_is_ready() {
        check(&escape_swap::ID, &swap_config(curve_config_key()), &escape_fee::ID, &ready_fee_config()).unwrap();
    }

    #[test]
    fn a_missing_escape_swap_config_is_not_ready() {
        let system = anchor_lang::system_program::ID;
        not_ready(check(&system, &[], &escape_fee::ID, &ready_fee_config()));
        // Allocated but never written (all zero): no discriminator.
        not_ready(check(&escape_swap::ID, &[0u8; 2418], &escape_fee::ID, &ready_fee_config()));
    }

    #[test]
    fn a_missing_fee_router_config_is_not_ready() {
        let swap = swap_config(curve_config_key());
        let fee = ready_fee_config();
        assert_eq!(fee.len(), 8 + FeeRouterConfig::INIT_SPACE);
        not_ready(check(&escape_swap::ID, &swap, &anchor_lang::system_program::ID, &[]));
        // Allocated but never written (all zero): no discriminator.
        not_ready(check(&escape_swap::ID, &swap, &escape_fee::ID, &vec![0u8; fee.len()]));
        // Truncated: the bump is missing.
        not_ready(check(&escape_swap::ID, &swap, &escape_fee::ID, &fee[..fee.len() - 1]));
    }

    /// Only the exact sizes pass: one byte more or less, or the 2,485-byte
    /// EscapeSwap GlobalConfig and 677-byte FeeRouterConfig sizes of the
    /// earlier layouts, fail — even when the bytes deserialize as a ready
    /// configuration.
    #[test]
    fn a_config_of_another_size_is_not_ready() {
        let swap = swap_config(curve_config_key());
        let fee = ready_fee_config();
        assert_eq!(swap.len(), SwapGlobalConfig::LEN);
        assert_eq!(fee.len(), FeeRouterConfig::LEN);
        for len in [swap.len() - 1, swap.len() + 1, 2_485] {
            let mut sized = swap.clone();
            sized.resize(len, 0);
            not_ready(check(&escape_swap::ID, &sized, &escape_fee::ID, &fee));
        }
        for len in [fee.len() + 1, 677] {
            let mut sized = fee.clone();
            sized.resize(len, 0);
            not_ready(check(&escape_swap::ID, &swap, &escape_fee::ID, &sized));
        }
    }

    #[test]
    fn another_programs_account_is_not_ready() {
        // EscapeSwap's GlobalConfig shares this program's GlobalConfig
        // discriminator: the owner check is what tells them apart.
        let swap = swap_config(curve_config_key());
        not_ready(check(&crate::ID, &swap, &escape_fee::ID, &ready_fee_config()));
        not_ready(check(&escape_fee::ID, &swap, &escape_fee::ID, &ready_fee_config()));
        not_ready(check(&escape_swap::ID, &swap, &escape_swap::ID, &ready_fee_config()));
        // A FeeRouterConfig's bytes are not an EscapeSwap GlobalConfig.
        not_ready(check(&escape_swap::ID, &ready_fee_config(), &escape_fee::ID, &ready_fee_config()));
    }

    #[test]
    fn a_stack_configured_for_another_curve_is_not_ready() {
        not_ready(check(
            &escape_swap::ID,
            &swap_config(Pubkey::new_unique()),
            &escape_fee::ID,
            &ready_fee_config(),
        ));
        let swap = swap_config(curve_config_key());
        let curve_authority = escape_fee::caller_cpi_authority(&crate::ID);
        let swap_authority = escape_fee::caller_cpi_authority(&escape_swap::ID);
        not_ready(check(
            &escape_swap::ID,
            &swap,
            &escape_fee::ID,
            &fee_config(Pubkey::new_unique(), swap_authority),
        ));
        not_ready(check(
            &escape_swap::ID,
            &swap,
            &escape_fee::ID,
            &fee_config(curve_authority, Pubkey::new_unique()),
        ));
        // Callers swapped.
        not_ready(check(
            &escape_swap::ID,
            &swap,
            &escape_fee::ID,
            &fee_config(swap_authority, curve_authority),
        ));
    }
}
