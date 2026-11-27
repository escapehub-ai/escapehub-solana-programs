//! escape_curve ↔ escape_fee creator-fee routing CPI glue.
//!
//! This is the single place where escape_curve crosses the program boundary into
//! the `escape_fee` routing core. Centralizing the two CPI call shapes here keeps
//! the money-path glue in one reviewable file and out of the
//! curve/clamp/graduation math in `buy.rs` / `sell.rs` / `create.rs`.
//!
//! Both callees deliver their events as self-CPIs, so each CPI threads the
//! callee's `#[event_cpi]` account pair: escape_fee's `__event_authority` PDA
//! (passed through by the caller, validated by the callee's seeds constraint) and
//! the fee program itself.
//!
//! ## Caller proof (load-bearing)
//!
//! escape_curve authorizes both CPIs by signing with its `cpi_authority` PDA
//! (`seeds = [b"cpi_authority"]`, derived from escape_curve's own program id). The
//! runtime guarantees a PDA can be made a `Signer` only by the program whose
//! program-id derives it (`invoke_signed`), so the fee program's caller check
//! against escape_curve's `cpi_authority` is unforgeable. escape_fee pins
//! escape_curve's program id at compile time (`escape_fee::
//! ESCAPE_CURVE_PROGRAM_ID`, const-asserted against this program's id in
//! `lib.rs`) and stores the derived `cpi_authority` once, at
//! `initialize_fee_router_config`; the caller set can never change afterwards.
//!
//! ## Account hygiene
//!
//! The per-CPI accounts threaded from `buy`/`sell`/create are opaque
//! pass-throughs (`UncheckedAccount`) — they are FULLY validated by the callee
//! (`routing_config` via `seeds = [b"routing_config", mint]` + `has_one = mint`;
//! the single `creator_fee_destination` via the fee program's per-mode resolver,
//! which derives+matches the mode's PDA, checks owner/discriminator, binds Sharing
//! to `routing_config.fee_vault`, and prefund-safely lazy-inits Cashback). The
//! `create_routing_config_cpi` path also threads the optional `fee_vault` (a
//! separate init concern). escape_curve re-derives ONLY its own `cpi_authority`
//! (so it can `invoke_signed` with the right bump), which avoids duplicating
//! fee-program seed logic in escape_curve.

use anchor_lang::prelude::*;
use escape_fee::cpi::accounts::{DepositFee, InitRoutingConfig};
use escape_fee::instructions::deposit_fee::DepositFeeParams;
use escape_fee::instructions::init_routing_config::InitRoutingConfigParams;
use escape_fee::program::EscapeFee;
use escape_fee::state::{CreatorFeeRouting, DepositSource};

/// escape_curve's `cpi_authority` PDA seed — the unforgeable caller proof
/// escape_fee stores for this program. It is escape_fee's own seed constant, so
/// every context's `#[account(seeds = [CPI_AUTHORITY_SEED], bump)]`, every
/// `invoke_signed` here and escape_fee's derivation use the exact same bytes.
pub use escape_fee::CPI_AUTHORITY_SEED;

/// CPI `escape_fee::init_routing_config` to give a freshly-created coin
/// its `RoutingConfig` at birth (every coin always gets one; no
/// lazy/backfill branch). The routing is the CANONICAL `CreatorFeeRouting`
/// enum, threaded verbatim from the create params (never a bool — the create
/// interface must extend to future variants without an interface break, and
/// Borsh enum decoding rejects unknown ordinals fail-closed). `Cashback` ⇒ no
/// vault, the optional account MUST be `None`; `Sharing` ⇒ the callee creates
/// the `FeeVault` — the COMPLETE Sharing state (allocation list seeded
/// `[(creator, 10000)]` + personal balances + admin), so it MUST be `Some`
/// (the separate AllocationsConfig account is retired with the per-recipient
/// claim model).
///
/// The optional-account presence is asserted by the callee
/// (`RoutingAccountsMismatch`); escape_curve only forwards what the client supplied
/// for the chosen variant.
///
/// `payer` funds the routing accounts; `creator` is the coin's creator — the
/// Sharing admin and sole initial recipient, and `RoutingConfigInitialized`'s
/// creator. escape_fee takes the creator as instruction data because only
/// escape_curve can make this call (the caller proof above), and every caller
/// here authenticates the creator first: `create` passes its signing creator
/// as both, `create_staged_and_buy` the first buyer as `payer` and the creator
/// whose launch signature it has just verified.
#[allow(clippy::too_many_arguments)]
pub fn create_routing_config_cpi<'info>(
    fee_program: &Program<'info, EscapeFee>,
    fee_router_config: &UncheckedAccount<'info>,
    cpi_authority: &UncheckedAccount<'info>,
    cpi_authority_bump: u8,
    routing_config: &UncheckedAccount<'info>,
    mint: AccountInfo<'info>,
    fee_vault: &Option<UncheckedAccount<'info>>,
    payer: AccountInfo<'info>,
    creator: Pubkey,
    system_program: &Program<'info, System>,
    fee_event_authority: &UncheckedAccount<'info>,
    routing: CreatorFeeRouting,
) -> Result<()> {
    let signer_seeds: &[&[&[u8]]] = &[&[CPI_AUTHORITY_SEED, &[cpi_authority_bump]]];

    let cpi_accounts = InitRoutingConfig {
        fee_router_config: fee_router_config.to_account_info(),
        caller_authority: cpi_authority.to_account_info(),
        routing_config: routing_config.to_account_info(),
        mint,
        fee_vault: fee_vault.as_ref().map(|a| a.to_account_info()),
        payer,
        system_program: system_program.to_account_info(),
        event_authority: fee_event_authority.to_account_info(),
        program: fee_program.to_account_info(),
    };

    escape_fee::cpi::init_routing_config(
        CpiContext::new_with_signer(
            fee_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        ),
        InitRoutingConfigParams { routing, creator },
    )
}

/// CPI `escape_fee::deposit_fee` to route a trade's creator fee per the
/// coin's `RoutingConfig` variant. `trader` is both the lamport
/// payer and (for Cashback) the cashback identity. The fee program's resolver
/// resolves the variant from `routing_config` and validates the single
/// `creator_fee_destination` against it (Sharing fee vault / Cashback accumulator).
///
/// `source` is fixed to `DepositSource::EscapeCurve`: the fee program asserts it
/// equals escape_curve's authoritative allowlist-entry source
/// (`SourceCallerMismatch` otherwise) and DERIVES the effective routing source
/// from the entry regardless (the field is telemetry/event only).
///
/// Fee-mode decoupling: a SINGLE `creator_fee_destination` is threaded for every
/// routing mode (Sharing fee vault / Cashback accumulator / any future mode). The
/// fee program's resolver validates it per `routing_config.routing`; escape_curve
/// stays a blind forwarder and never grows an account per new fee mode.
///
/// Callers MUST guarantee `amount > 0` (the callee rejects `ZeroAmount`).
#[allow(clippy::too_many_arguments)]
pub fn deposit_creator_fee_cpi<'info>(
    fee_program: &Program<'info, EscapeFee>,
    fee_router_config: &UncheckedAccount<'info>,
    cpi_authority: &UncheckedAccount<'info>,
    cpi_authority_bump: u8,
    routing_config: &UncheckedAccount<'info>,
    mint: AccountInfo<'info>,
    creator_fee_destination: &UncheckedAccount<'info>,
    trader: AccountInfo<'info>,
    system_program: &Program<'info, System>,
    fee_event_authority: &UncheckedAccount<'info>,
    amount: u64,
) -> Result<()> {
    let signer_seeds: &[&[&[u8]]] = &[&[CPI_AUTHORITY_SEED, &[cpi_authority_bump]]];

    let cpi_accounts = DepositFee {
        fee_router_config: fee_router_config.to_account_info(),
        caller_authority: cpi_authority.to_account_info(),
        routing_config: routing_config.to_account_info(),
        mint,
        creator_fee_destination: creator_fee_destination.to_account_info(),
        trader,
        system_program: system_program.to_account_info(),
        event_authority: fee_event_authority.to_account_info(),
        program: fee_program.to_account_info(),
    };

    escape_fee::cpi::deposit_fee(
        CpiContext::new_with_signer(
            fee_program.to_account_info(),
            cpi_accounts,
            signer_seeds,
        ),
        DepositFeeParams {
            amount,
            source: DepositSource::EscapeCurve,
        },
    )
}
