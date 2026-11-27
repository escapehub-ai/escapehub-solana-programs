use anchor_lang::prelude::*;
use anchor_spl::token_interface::Mint;

use crate::errors::EscapeFeeError;
use crate::events::RoutingConfigInitialized;
use crate::state::{
    exact_size, Allocation, CreatorFeeRouting, DepositSource, FeeRouterConfig, FeeVault,
    RoutingConfig, FEE_ROUTER_CONFIG_SEED,
};

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct InitRoutingConfigParams {
    /// The routing variant for this coin.
    pub routing: CreatorFeeRouting,
    /// The coin's creator: the Sharing admin and sole initial recipient, and
    /// `RoutingConfigInitialized`'s creator. Instruction data, not an account:
    /// only escape_curve can call this instruction (the caller proof), and it
    /// authenticates the creator before it does — `create` by the creator's
    /// transaction signature, `create_staged_and_buy` by the creator's launch
    /// signature. Never the default (all-zero) key.
    pub creator: Pubkey,
}

impl InitRoutingConfigParams {
    /// The coin's creator, refusing the default (all-zero) key.
    fn creator(&self) -> Result<Pubkey> {
        require_keys_neq!(self.creator, Pubkey::default(), EscapeFeeError::InvalidCreator);
        Ok(self.creator)
    }
}

/// Creates a coin's permanent `RoutingConfig` at coin creation. Only
/// escape_curve may call it: the signing `cpi_authority` must be escape_curve's
/// (`CallerNotAllowlisted` for any key that is not one of the two fixed
/// callers, `UnauthorizedCaller` for EscapeSwap's) — only the curve creates
/// coins.
///
/// For `Sharing`, also creates the `FeeVault` — the complete Sharing state
/// (allocation list seeded `[(creator, 10000)]`, `admin = creator`, empty
/// personal balances). For `Cashback`, no vault is created (the optional
/// account must be absent). The `payer` funds the created accounts and holds
/// no role in them.
#[event_cpi]
#[derive(Accounts)]
#[instruction(params: InitRoutingConfigParams)]
pub struct InitRoutingConfig<'info> {
    #[account(
        seeds = [FEE_ROUTER_CONFIG_SEED],
        bump = exact_size(&fee_router_config)?.bump,
    )]
    pub fee_router_config: Account<'info, FeeRouterConfig>,

    /// The calling program's `cpi_authority` PDA — must be escape_curve's. The
    /// `Signer` type plus the runtime's PDA-signing guarantee make this an
    /// unforgeable caller proof.
    pub caller_authority: Signer<'info>,

    #[account(
        init,
        payer = payer,
        space = 8 + RoutingConfig::INIT_SPACE,
        seeds = [b"routing_config", mint.key().as_ref()],
        bump,
    )]
    pub routing_config: Account<'info, RoutingConfig>,

    /// The coin mint — the discriminating PDA seed for all routing accounts.
    pub mint: InterfaceAccount<'info, Mint>,

    /// Sharing-only: the vault — the COMPLETE Sharing state (allocation list
    /// seeded `[(creator, 10000)]` + personal balances + admin lifecycle).
    /// Absent (None) for Cashback coins.
    #[account(
        init,
        payer = payer,
        space = 8 + FeeVault::INIT_SPACE,
        seeds = [b"fee-vault", mint.key().as_ref()],
        bump,
    )]
    pub fee_vault: Option<Account<'info, FeeVault>>,

    /// Pays the rent of the created accounts: the creator (`create`) or the
    /// first buyer (`create_staged_and_buy`). No role in the routing.
    #[account(mut)]
    pub payer: Signer<'info>,

    pub system_program: Program<'info, System>,
}

pub fn handler(
    ctx: Context<InitRoutingConfig>,
    params: InitRoutingConfigParams,
) -> Result<()> {
    // Caller proof: only escape_curve creates coins, so only its
    // `cpi_authority` may create routing configs.
    let caller_source = ctx
        .accounts
        .fee_router_config
        .caller_source(&ctx.accounts.caller_authority.key())?;
    require!(
        caller_source == DepositSource::EscapeCurve,
        EscapeFeeError::UnauthorizedCaller
    );

    let mint_key = ctx.accounts.mint.key();
    let creator_key = params.creator()?;
    let routing_config_bump = ctx.bumps.routing_config;

    // Resolve (and initialize) the Sharing destination before touching
    // routing_config so the optional-account borrows are disjoint and dropped.
    // The vault is the COMPLETE Sharing state (list + balances + admin).
    let fee_vault_key = match params.routing {
        CreatorFeeRouting::Cashback => {
            // Cashback coins have no vault — reject if the optional account
            // was supplied (avoids orphan account creation).
            require!(
                ctx.accounts.fee_vault.is_none(),
                EscapeFeeError::RoutingAccountsMismatch
            );
            Pubkey::default()
        }
        CreatorFeeRouting::Sharing => {
            require!(
                ctx.accounts.fee_vault.is_some(),
                EscapeFeeError::RoutingAccountsMismatch
            );

            // Canonical bump (re-derived to avoid optional-account ctx.bumps
            // typing ambiguity; equals the bump Anchor's `init` used).
            let vault_bump = Pubkey::find_program_address(
                &[b"fee-vault", mint_key.as_ref()],
                &crate::ID,
            )
            .1;

            let vault = ctx
                .accounts
                .fee_vault
                .as_mut()
                .ok_or(EscapeFeeError::RoutingAccountsMismatch)?;
            vault.token_mint = mint_key;
            vault.admin = creator_key;
            vault.frozen = false;
            vault.allocations = vec![Allocation {
                recipient: creator_key,
                share_bps: 10_000,
            }];
            vault.balances = Vec::new();
            vault.bump = vault_bump;
            vault.key()
        }
    };

    let routing_config = &mut ctx.accounts.routing_config;
    routing_config.mint = mint_key;
    routing_config.routing = params.routing;
    routing_config.fee_vault = fee_vault_key;
    routing_config.bump = routing_config_bump;

    // Indexer-canonical source for the coin's permanent fee mode (self-CPI event).
    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &RoutingConfigInitialized {
            mint: mint_key,
            creator: creator_key,
            routing: params.routing,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_creator_is_instruction_data_and_never_the_default_key() {
        let creator = Pubkey::new_unique();
        let params = InitRoutingConfigParams { routing: CreatorFeeRouting::Sharing, creator };
        assert_eq!(params.creator().unwrap(), creator);
        let default = InitRoutingConfigParams { routing: CreatorFeeRouting::Cashback, creator: Pubkey::default() };
        assert_eq!(default.creator().unwrap_err(), EscapeFeeError::InvalidCreator.into());
    }

    /// Borsh layout of the instruction data after the discriminator: the
    /// routing ordinal, then the creator.
    #[test]
    fn params_layout_is_pinned() {
        let creator = Pubkey::new_unique();
        let bytes = InitRoutingConfigParams { routing: CreatorFeeRouting::Sharing, creator }
            .try_to_vec()
            .unwrap();
        let mut want = vec![1u8];
        want.extend_from_slice(creator.as_ref());
        assert_eq!(bytes, want);
    }
}
