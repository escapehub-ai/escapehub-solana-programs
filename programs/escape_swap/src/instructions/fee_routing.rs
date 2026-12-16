//! EscapeSwap ↔ escape_fee creator-fee routing CPI glue (per-coin Cashback or Sharing).
//!
//! This is the single place where EscapeSwap crosses the program boundary into
//! the `escape_fee` routing core. It mirrors escape_curve's `fee_routing.rs` so
//! the one CPI call shape lives in one reviewable file, out of the curve / tier
//! / protocol-fee math in `swap_base_input.rs` / `swap_base_output.rs`.
//!
//! ## Caller proof
//!
//! EscapeSwap authorizes the CPI by signing with **its own** `cpi_authority`
//! PDA (`seeds = [escape_fee::CPI_AUTHORITY_SEED]` under EscapeSwap's program
//! id) via `invoke_signed`. The runtime lets only the program a PDA derives
//! from make it a signer, so the proof is unforgeable. escape_fee accepts
//! exactly two callers, fixed at deployment — escape_curve's and EscapeSwap's
//! `cpi_authority` PDAs — and resolves this one to `DepositSource::EscapeSwap`.
//!
//! The fee program itself is pinned at compile time: the swap accounts type it
//! as `Program<EscapeFee>` (address == `escape_fee::ID`).
//!
//! ## Account hygiene
//!
//! The per-CPI accounts threaded from the swap handlers are opaque
//! pass-throughs (`UncheckedAccount`) — they are FULLY validated by the callee
//! (`fee_router_config` via its seeds and the fixed caller set; `routing_config`
//! via `seeds = [b"routing_config", mint]` + `has_one = mint`; the single
//! `creator_fee_destination` via the fee program's per-mode resolver, which
//! derives+matches the mode's PDA, checks owner/discriminator, binds Sharing to
//! `routing_config.fee_vault`, and prefund-safely lazy-inits Cashback).
//! EscapeSwap re-derives ONLY its own `cpi_authority` (so it can `invoke_signed`
//! with the right bump), which avoids duplicating fee-program seed logic here.

use anchor_lang::prelude::*;
use escape_fee::cpi::accounts::DepositFee;
use escape_fee::instructions::deposit_fee::DepositFeeParams;
use escape_fee::program::EscapeFee;
use escape_fee::state::DepositSource;

/// CPI `escape_fee::deposit_fee` to route a swap's creator-fee slice per
/// the coin's `RoutingConfig` variant (Cashback accumulator or Sharing
/// fee vault). `trader` is both the native-lamport payer and (for Cashback) the
/// cashback identity. The fee program resolves the variant from
/// `routing_config` and validates the single `creator_fee_destination` against
/// it.
///
/// `source` is `DepositSource::EscapeSwap`: the fee program asserts it equals
/// the source it resolves from the signing `cpi_authority`
/// (`SourceCallerMismatch` otherwise).
///
/// Callers MUST guarantee `amount > 0` (the callee rejects `ZeroAmount`).
///
/// `fee_event_authority` is escape_fee's `__event_authority` PDA: `deposit_fee`
/// delivers its `CreatorFeeDeposited` event as a self-CPI, so its `#[event_cpi]`
/// account pair (`event_authority`, `program` = the fee program itself) rides
/// along; the callee validates it.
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
    let signer_seeds: &[&[&[u8]]] = &[&[escape_fee::CPI_AUTHORITY_SEED, &[cpi_authority_bump]]];
    let fee_program = fee_program.to_account_info();

    let cpi_accounts = DepositFee {
        fee_router_config: fee_router_config.to_account_info(),
        caller_authority: cpi_authority.to_account_info(),
        routing_config: routing_config.to_account_info(),
        mint,
        creator_fee_destination: creator_fee_destination.to_account_info(),
        trader,
        system_program: system_program.to_account_info(),
        event_authority: fee_event_authority.to_account_info(),
        program: fee_program.clone(),
    };

    escape_fee::cpi::deposit_fee(
        CpiContext::new_with_signer(fee_program, cpi_accounts, signer_seeds),
        DepositFeeParams {
            amount,
            source: DepositSource::EscapeSwap,
        },
    )
}
