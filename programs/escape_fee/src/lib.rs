use anchor_lang::prelude::*;

#[cfg(not(feature = "no-idl"))]
compile_error!(
    "escape_fee is built without Anchor's on-chain IDL instructions: keep the `no-idl` feature enabled"
);

// This program's id on the network the build targets — devnet by default,
// mainnet with `--features mainnet` (src/program_ids.rs, the one place every
// EscapeHub program id is written).
crate::with_program_id!(escape_fee, declare_id);

pub mod errors;
pub mod evcpi;
pub mod events;
pub mod instructions;
pub mod program_ids;
pub mod state;

pub use program_ids::*;

use instructions::*;

// The program's security.txt (https://github.com/neodyme-labs/solana-security-txt),
// which explorers read for the security contact. Only the deployed program
// carries it: a crate depending on this one through `cpi` (`no-entrypoint`)
// never compiles a copy into its own binary.
#[cfg(not(feature = "no-entrypoint"))]
solana_security_txt::security_txt! {
    name: "Escape Fee",
    project_url: "https://escapehub.ai",
    contacts: "email:support@escapehub.ai",
    policy: "https://github.com/escapehub-ai/escapehub-solana-programs/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/escapehub-ai/escapehub-solana-programs"
}

#[program]
pub mod escape_fee {
    use super::*;

    /// Install the singleton `FeeRouterConfig`: the two fixed fee callers —
    /// escape_curve's and EscapeSwap's `cpi_authority` PDAs, derived here from
    /// the compile-time program ids. Signed by the program's upgrade authority,
    /// which pays for the account and holds no role in it. Runs once; nothing
    /// can change the callers afterwards.
    pub fn initialize_fee_router_config(ctx: Context<InitializeFeeRouterConfig>) -> Result<()> {
        instructions::fee_router_config_admin::handler_initialize(ctx)
    }

    /// Create a coin's permanent routing config at coin creation (CPI from
    /// escape_curve only).
    pub fn init_routing_config(
        ctx: Context<InitRoutingConfig>,
        params: InitRoutingConfigParams,
    ) -> Result<()> {
        instructions::init_routing_config::handler(ctx, params)
    }

    /// Creator-fee routing entry point (CPI from escape_curve or EscapeSwap).
    /// One instruction serves both routing variants.
    pub fn deposit_fee(ctx: Context<DepositFee>, params: DepositFeeParams) -> Result<()> {
        instructions::deposit_fee::handler(ctx, params)
    }

    /// Permissionless cashback claim — pays the bound user. It has no
    /// pause of its own.
    pub fn claim_cashback(ctx: Context<ClaimCashback>) -> Result<()> {
        instructions::claim_cashback::handler(ctx)
    }

    /// Self-claim of a Sharing recipient's PERSONAL balance (the EVM
    /// splitter's per-recipient claim semantics). Signer == recipient == the
    /// only possible payout target. It has no pause of its own.
    pub fn claim_sharing(ctx: Context<ClaimSharing>) -> Result<()> {
        instructions::claim_sharing::handler(ctx)
    }

    /// PLAIN list replace (per-claim model — no settle, balances personal).
    /// Only REMOVED recipients still holding a balance ride as
    /// `remaining_accounts` (leaver payout, current-balances order).
    pub fn set_allocations<'info>(
        ctx: Context<'_, '_, '_, 'info, SetAllocations<'info>>,
        params: SetAllocationsParams,
    ) -> Result<()> {
        instructions::set_allocations::handler(ctx, params)
    }

    /// ONE-STEP transfer (the current admin hands the admin role to another
    /// wallet) — no accept step, same semantics as the EVM
    /// splitter's transferOwnership.
    pub fn transfer_sharing_admin(
        ctx: Context<TransferSharingAdmin>,
        new_admin: Pubkey,
    ) -> Result<()> {
        instructions::sharing_admin::handler_transfer(ctx, new_admin)
    }

    /// One-way freeze of a coin's Sharing allocation list.
    pub fn freeze_sharing_admin(ctx: Context<FreezeSharingAdmin>) -> Result<()> {
        instructions::sharing_admin::handler_freeze(ctx)
    }
}
