//! Exact-output swap with embedded market-cap tier resolution, per-trade
//! protocol-fee routing, and per-trade creator-fee routing (Cashback or
//! Sharing via escape_fee), on a canonical graduation pool.
//!
//! Mirrors `swap_base_input.rs`'s global-stop gate (the shared `Swap`
//! accounts struct), tier resolution, wSOL-only protocol-fee routing,
//! and wSOL-only creator-fee routing (same helper functions + the same
//! transient-unwrap creator-fee bridge), but feeds the resolved tier rates into
//! [`CurveCalculator::swap_base_output`] for the exact-output curve variant.
//! Locked-side / exact-output rule: the side the trader types is the locked
//! side and is delivered exactly — the trader's typed output amount arrives
//! in full (or up to 1 lamport higher from ceil rounding) — while the
//! input side absorbs the fees and the slippage budget (`max_amount_in`).
//!
//! Neither pool mint carries a transfer fee (see `swap_base_input`), so the
//! typed output is exactly what the token programs move to the trader.
//!
//! # Exact-output creator-fee handling
//!
//! The creator slice is carved ALWAYS in quote, symmetric with the protocol
//! slice. On an exact-output **buy** the curve carves it from the quote input
//! (`creator_fee_rate = creator_cbps`). On an exact-output **sell** the
//! gross-up below uses `protocol_cbps + creator_cbps` so the back-solved input
//! covers both quote slices, and the creator slice is computed off-curve as
//! `floor(gross × creator_cbps / 10⁶)` and routed through the transient unwrap.
//!
//! # Exact-output protocol-fee handling
//!
//! The wSOL-only routing model applies symmetrically in exact-output mode,
//! with one extra wrinkle: when the trader specifies a quote net output (a
//! sell), the curve must be told a *gross* output that includes the fee
//! slices so the back-solved input accounts for the full output flow.
//! Concretely:
//!
//! * **Exact-output buy (output = base):** Trader specifies `amount_out
//!   = X base`. The protocol fee is on the input (quote) side via the
//!   curve's `trade_fee_rate = lp + protocol`, so the `output_amount`
//!   argument to the curve is just `X` (no gross-up needed — the curve's
//!   `input_amount_with_fee` already includes the protocol slice).
//! * **Exact-output sell (output = quote):** Trader specifies `amount_out
//!   = Y quote`. Both the protocol and creator fees are on the output
//!   (quote) side off-curve, so we must gross-up before the curve call:
//!   `gross_quote_for_curve = ceil(Y / (1 - (protocol_cbps + creator_cbps)
//!   / 10⁶))` via [`Fees::calculate_pre_fee_amount`]. The curve runs with
//!   `trade_fee_rate = lp` only. After the curve, we transfer
//!   `gross_quote_for_curve - protocol_fee_quote - creator_fee_quote` to the
//!   trader, `protocol_fee_quote = floor(gross × protocol_cbps / 10⁶)` to the
//!   allowlisted treasury, and `creator_fee_quote = floor(gross × creator_cbps
//!   / 10⁶)` through the transient-unwrap bridge. The flooring direction
//!   guarantees `trader_receives ≥ Y` per the locked-side rule.

use super::swap_base_input::{
    enforce_destination_token_program, resolve_tier_and_emit_transition, split_reserves_by_side,
    Swap,
};
use crate::curve::calculator::CurveCalculator;
use crate::curve::fees::Fees;
use crate::error::ErrorCode;
use crate::states::EscapeSwapSwapEvent;
use crate::utils::token::*;
use anchor_lang::prelude::*;
use anchor_lang::solana_program;

pub fn swap_base_output(
    ctx: Context<Swap>,
    max_amount_in: u64,
    amount_out_received: u64,
) -> Result<()> {
    require_gt!(amount_out_received, 0);
    let pool_id = ctx.accounts.pool_state.key();
    let pool_state = &mut ctx.accounts.pool_state.load_mut()?;

    pool_state.require_vault_pair(ctx.accounts.input_vault.key(), ctx.accounts.output_vault.key())?;
    let total_input_token_amount = ctx.accounts.input_vault.amount;
    let total_output_token_amount = ctx.accounts.output_vault.amount;

    // Split reserves by base/quote side. `quote_reserve` is always the
    // non-base side regardless of trade direction, which is what the
    // market-cap math needs.
    let (base_reserve, quote_reserve, is_buy) = split_reserves_by_side(
        ctx.accounts.input_token_mint.key(),
        ctx.accounts.base_mint.key(),
        total_input_token_amount,
        total_output_token_amount,
    );

    enforce_destination_token_program(
        ctx.accounts.protocol_fee_destination_ata.to_account_info().owner,
        is_buy,
        ctx.accounts.input_token_program.key(),
        ctx.accounts.output_token_program.key(),
    )?;

    // Market cap → tier → rates. The helper emits the transition event when
    // the resolved index differs from the stored one; the new index is
    // written back into `pool_state.last_tier_index` here.
    let (tier_index, tier, market_cap_u128) = resolve_tier_and_emit_transition(
        pool_id,
        pool_state.last_tier_index,
        &ctx.accounts.global_config,
        base_reserve,
        quote_reserve,
        ctx.accounts.base_mint.supply,
        solana_program::clock::Clock::get()?.unix_timestamp,
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
    )?;
    pool_state.last_tier_index = tier_index;

    // Direction-aware curve fee rates. See
    // `FeeTier::to_raydium_fee_rates_for_direction` for the rationale —
    // buys take both LP + protocol on input (the curve gives the protocol
    // fee in quote natively); sells take LP only (the protocol fee is
    // computed in quote off-curve and transferred separately from the
    // output vault). `fund_fee_rate` is permanently 0.
    //
    // `creator_fee_rate` is direction-aware too — `creator_cbps` on a BUY (the
    // curve carves it from the quote input), `0` on a SELL (computed off-curve
    // from the gross quote output below). Quote is the only currency the
    // transient can unwrap to the native SOL `deposit_fee` requires. See
    // swap_base_input for the full rationale.
    let (trade_fee_rate, creator_fee_rate, protocol_fee_rate, fund_fee_rate) =
        tier.to_raydium_fee_rates_for_direction(is_buy)?;

    // Exact-output gross-up: for sells (output = quote), the trader's typed
    // `amount_out_received` is the NET they receive after BOTH the protocol
    // slice (→ treasury) AND the carved creator slice (→ the deposit_fee
    // bridge) are split off. The curve must be told a *gross* output that
    // covers both so the back-solved input accounts for the full output flow.
    // For buys (output = base), no gross-up is needed: the protocol fee is on
    // the quote input via the curve's `trade_fee_rate`, and the creator fee is
    // carved from the quote input by the curve's creator-fee mechanism
    // (`creator_fee_rate` above).
    //
    // Gross-up math (matches `Fees::calculate_pre_fee_amount`):
    //   gross = ceil(net × 10⁶ / (10⁶ − (protocol_cbps + creator_cbps)))
    // → gross − floor(gross × protocol_cbps/10⁶) − floor(gross × creator_cbps/10⁶) ≥ net
    // (the floor-favors-LP/trader rounding direction preserves the locked-side
    // "trader_receives ≥ amount_out_received" guarantee — proven below where the
    // two slices are floored out of `curve_output_amount`).
    //
    // No-op when protocol_cbps + creator_cbps == 0 (zero-fee tier) —
    // `calculate_pre_fee_amount` returns the post-fee amount unchanged.
    let sell_quote_fee_cbps: u64 = (tier.protocol_fee_cbps as u64)
        .checked_add(tier.creator_fee_cbps as u64)
        .ok_or_else(|| error!(ErrorCode::MathOverflow))?;
    let curve_output_amount_u128: u128 = if is_buy {
        u128::from(amount_out_received)
    } else {
        Fees::calculate_pre_fee_amount(u128::from(amount_out_received), sell_quote_fee_cbps)
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };
    let curve_output_amount_u64 = u64::try_from(curve_output_amount_u128)
        .map_err(|_| error!(ErrorCode::MathOverflow))?;

    let constant_before = u128::from(total_input_token_amount)
        .checked_mul(u128::from(total_output_token_amount))
        .ok_or_else(|| error!(ErrorCode::MathOverflow))?;

    let result = CurveCalculator::swap_base_output(
        curve_output_amount_u128,
        u128::from(total_input_token_amount),
        u128::from(total_output_token_amount),
        trade_fee_rate,
        creator_fee_rate,
        protocol_fee_rate,
        fund_fee_rate,
        /* is_creator_fee_on_input */ true,
    )
    .ok_or(ErrorCode::ZeroTradingTokens)?;

    let constant_after = u128::from(result.new_input_vault_amount)
        .checked_mul(u128::from(result.new_output_vault_amount))
        .ok_or_else(|| error!(ErrorCode::MathOverflow))?;

    let result_input_amount_u64 = u64::try_from(result.input_amount)
        .map_err(|_| error!(ErrorCode::MathOverflow))?;
    let result_output_amount_u64 = u64::try_from(result.output_amount)
        .map_err(|_| error!(ErrorCode::MathOverflow))?;
    // The curve's swap_base_output sets `result.output_amount =
    // output_amount` (the function arg) verbatim; pin that invariant so a
    // diverging curve change fails loudly.
    require_eq!(result_output_amount_u64, curve_output_amount_u64);

    // Per-trade protocol fee always denominated in quote (wSOL, the
    // only quote asset). For buys, the curve produces it in quote (= input currency)
    // — read result.protocol_fee directly. For sells, the curve produced 0
    // (protocol_fee_rate = 0 per the direction-aware dispatch); compute the
    // fee in quote off-curve as `floor(curve_output_amount × protocol_cbps /
    // 10⁶)`. The flooring direction matches `swap_base_input`'s — sub-cb
    // dust favors LP (the LP fee, which stays in the pool, is never negative).
    let protocol_fee_quote: u64 = if is_buy {
        u64::try_from(result.protocol_fee)
            .map_err(|_| error!(ErrorCode::MathOverflow))?
    } else {
        Fees::protocol_fee(curve_output_amount_u128, tier.protocol_fee_cbps as u64)
            .and_then(|p| u64::try_from(p).ok())
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };

    // Per-trade creator fee, ALWAYS in quote (wSOL), symmetric
    // with `protocol_fee_quote`. Buy: the curve carved it from the quote input
    // (creator_fee_rate = creator_cbps) — read `result.creator_fee`. Sell: the
    // curve produced 0; compute it off-curve as `floor(curve_output_amount ×
    // creator_cbps / 10⁶)` from the SAME grossed-up output the protocol slice
    // is floored from. By construction of the gross-up (rate = protocol_cbps +
    // creator_cbps) and floor rounding, `curve_output_amount −
    // protocol_fee_quote − creator_fee_quote ≥ amount_out_received`, so the
    // trader always nets at least their typed amount (locked-side rule).
    let creator_fee_quote: u64 = if is_buy {
        u64::try_from(result.creator_fee)
            .map_err(|_| error!(ErrorCode::MathOverflow))?
    } else {
        Fees::protocol_fee(curve_output_amount_u128, tier.creator_fee_cbps as u64)
            .and_then(|c| u64::try_from(c).ok())
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };

    require_gt!(result_input_amount_u64, 0);
    require_gte!(
        max_amount_in,
        result_input_amount_u64,
        ErrorCode::ExceededSlippage
    );

    // Output-vault → trader amount. For buys this is the curve's
    // `result.output_amount` (= `amount_out_received`, since the curve does
    // not gross-up the output param on this path). For sells it is the
    // grossed-up output minus the protocol slice (→ treasury) and the creator
    // slice (→ the deposit_fee bridge), all split off the SAME output vault,
    // so the curve-tracked `result.output_amount` equals the full vault delta
    // and the constant-product check below sees it.
    let amount_received_by_trader: u64 = if is_buy {
        result_output_amount_u64
    } else {
        result_output_amount_u64
            .checked_sub(protocol_fee_quote)
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
            .checked_sub(creator_fee_quote)
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };
    // Locked-side: trader receives at least the typed amount. Equality
    // is the common case; +1 lamport from ceil rounding in the
    // sell-side gross-up is allowed.
    require_gte!(
        amount_received_by_trader,
        amount_out_received,
        ErrorCode::ExceededSlippage
    );

    // Linear-scan the protocol-treasury allowlist for the destination
    // ATA's owner. Anchor cannot express a `Vec<Pubkey>` membership
    // constraint; the scan runs in the handler body. List capacity is
    // bounded by `MAX_PROTOCOL_TREASURIES` (16); ~16 pubkey equality
    // compares per swap is negligible CU. The wSOL-pin (mint == quote)
    // is enforced via Anchor constraint on the `protocol_fee_destination_ata`
    // account.
    let destination_treasury = ctx.accounts.protocol_fee_destination_ata.owner;
    let mut allowlist_match = false;
    for treasury in ctx.accounts.global_config.protocol_treasuries.iter() {
        if *treasury == destination_treasury {
            allowlist_match = true;
            break;
        }
    }
    require!(allowlist_match, ErrorCode::ProtocolTreasuryNotAllowlisted);

    // Hard runtime requires (see the same block in `swap_base_input`):
    // `fund_fee` is ALWAYS 0, and on a SELL the curve creator fee MUST be 0
    // (the slice is computed off-curve). Fail closed otherwise.
    require_eq!(result.fund_fee, 0, ErrorCode::UnexpectedCurveResultFee);
    if !is_buy {
        require_eq!(result.creator_fee, 0, ErrorCode::UnexpectedCurveResultFee);
    }

    require_gte!(constant_after, constant_before);

    // ---- Transfers, in order:
    //   1. trader → input_vault (`result.input_amount`).
    //   2. output_vault → trader (`amount_received_by_trader`; reduced for
    //      sells by the protocol and creator slices).
    //   3. quote_vault → treasury (`protocol_fee_quote`).
    //   4. quote_vault → transient → swapper → escape_fee (`creator_fee_quote`).
    // The quote vault is `input_vault` for buys and `output_vault` for sells.

    transfer_from_user_to_pool_vault(
        ctx.accounts.payer.to_account_info(),
        ctx.accounts.input_token_account.to_account_info(),
        ctx.accounts.input_vault.to_account_info(),
        ctx.accounts.input_token_mint.to_account_info(),
        ctx.accounts.input_token_program.to_account_info(),
        result_input_amount_u64,
        ctx.accounts.input_token_mint.decimals,
    )?;

    transfer_from_pool_vault_to_user(
        ctx.accounts.authority.to_account_info(),
        ctx.accounts.output_vault.to_account_info(),
        ctx.accounts.output_token_account.to_account_info(),
        ctx.accounts.output_token_mint.to_account_info(),
        ctx.accounts.output_token_program.to_account_info(),
        amount_received_by_trader,
        ctx.accounts.output_token_mint.decimals,
        &[&[crate::AUTH_SEED.as_bytes(), &[pool_state.auth_bump]]],
    )?;

    // Both the protocol fee AND the carved creator fee flow out of the QUOTE
    // vault — `input_vault` for buys (input = quote; the trader just deposited
    // `result.input_amount` there), `output_vault` for sells (output = quote;
    // the curve's grossed-up output is intact in the vault minus the trader
    // transfer above). Resolve the quote vault / mint / program / decimals once
    // for both transfers + the creator-fee unwrap below.
    let (quote_vault, quote_mint_ai, quote_token_program_ai, quote_decimals) = if is_buy {
        (
            ctx.accounts.input_vault.to_account_info(),
            ctx.accounts.input_token_mint.to_account_info(),
            ctx.accounts.input_token_program.to_account_info(),
            ctx.accounts.input_token_mint.decimals,
        )
    } else {
        (
            ctx.accounts.output_vault.to_account_info(),
            ctx.accounts.output_token_mint.to_account_info(),
            ctx.accounts.output_token_program.to_account_info(),
            ctx.accounts.output_token_mint.decimals,
        )
    };

    // Route the protocol fee to the validated treasury ATA. Skip when
    // 0 to save CU.
    if protocol_fee_quote > 0 {
        transfer_from_pool_vault_to_user(
            ctx.accounts.authority.to_account_info(),
            quote_vault.clone(),
            ctx.accounts.protocol_fee_destination_ata.to_account_info(),
            quote_mint_ai.clone(),
            quote_token_program_ai.clone(),
            protocol_fee_quote,
            quote_decimals,
            &[&[crate::AUTH_SEED.as_bytes(), &[pool_state.auth_bump]]],
        )?;
    }

    // Route the carved creator-fee slice (Cashback or Sharing) through
    // `escape_fee::deposit_fee` via the wSOL→native transient unwrap.
    // Identical mechanism to swap_base_input (carve → close → deposit); see that
    // file's creator-fee bridge block for the full conservation rationale. The
    // bridge + CPI is skipped when the carved slice is 0; the transient is
    // ALWAYS closed so the client-provided ephemeral account never leaks rent.
    {
        require_keys_eq!(
            *ctx.accounts
                .creator_fee_transient_wsol
                .to_account_info()
                .owner,
            quote_token_program_ai.key(),
            ErrorCode::CreatorFeeTransientTokenProgramMismatch
        );

        if creator_fee_quote > 0 {
            transfer_from_pool_vault_to_user(
                ctx.accounts.authority.to_account_info(),
                quote_vault.clone(),
                ctx.accounts.creator_fee_transient_wsol.to_account_info(),
                quote_mint_ai.clone(),
                quote_token_program_ai.clone(),
                creator_fee_quote,
                quote_decimals,
                &[&[crate::AUTH_SEED.as_bytes(), &[pool_state.auth_bump]]],
            )?;
        }

        close_token_account(
            ctx.accounts.payer.to_account_info(),
            ctx.accounts.creator_fee_transient_wsol.to_account_info(),
            ctx.accounts.payer.to_account_info(),
            quote_token_program_ai.clone(),
        )?;

        if creator_fee_quote > 0 {
            crate::instructions::fee_routing::deposit_creator_fee_cpi(
                &ctx.accounts.fee_program,
                &ctx.accounts.fee_router_config,
                &ctx.accounts.cpi_authority,
                ctx.bumps.cpi_authority,
                &ctx.accounts.routing_config,
                ctx.accounts.base_mint.to_account_info(),
                &ctx.accounts.creator_fee_destination,
                ctx.accounts.payer.to_account_info(),
                &ctx.accounts.system_program,
                &ctx.accounts.fee_event_authority,
                creator_fee_quote,
            )?;
        }
    }

    // ---- EscapeSwapSwapEvent payload. See `swap_base_input` for the
    // field-by-field documentation. `gross_quote` semantics: for buys, the
    // trader's quote input (= result.input_amount); for sells, the curve's
    // gross quote output (= curve_output_amount).
    let clock = Clock::get()?;
    let gross_quote = if is_buy {
        result_input_amount_u64
    } else {
        curve_output_amount_u64
    };
    let lp_fee_quote_reporting: u64 = Fees::protocol_fee(
        u128::from(gross_quote),
        tier.lp_fee_cbps as u64,
    )
    .and_then(|p| u64::try_from(p).ok())
    .ok_or_else(|| error!(ErrorCode::MathOverflow))?;
    let (post_swap_input_vault, post_swap_output_vault) = if is_buy {
        // Buy: input = quote → input_vault grew by result_input_amount, then
        // BOTH protocol_fee_quote and creator_fee_quote were transferred out.
        // output_vault shrank by result_output_amount. The LP slice stays in
        // the input vault as the next swap's quote reserve.
        (
            total_input_token_amount
                .checked_add(result_input_amount_u64)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?
                .checked_sub(protocol_fee_quote)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?
                .checked_sub(creator_fee_quote)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
            total_output_token_amount
                .checked_sub(result_output_amount_u64)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
        )
    } else {
        // Sell: input = base → input_vault grew by result_input_amount.
        // output_vault shrank by result_output_amount (gross — the trader,
        // treasury, and creator-fee shares all left the vault).
        (
            total_input_token_amount
                .checked_add(result_input_amount_u64)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
            total_output_token_amount
                .checked_sub(result_output_amount_u64)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
        )
    };
    let (quote_reserve_after, base_reserve_after) = if is_buy {
        (post_swap_input_vault, post_swap_output_vault)
    } else {
        (post_swap_output_vault, post_swap_input_vault)
    };
    let price_after_scaled_1e9: u128 = if base_reserve_after == 0 {
        0
    } else {
        u128::from(quote_reserve_after)
            .checked_mul(1_000_000_000u128)
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
            .checked_div(u128::from(base_reserve_after))
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &EscapeSwapSwapEvent {
            pool: pool_id,
            swapper: ctx.accounts.payer.key(),
            base_mint: ctx.accounts.base_mint.key(),
            is_buy,
            amount_in: result_input_amount_u64,
            amount_out: amount_received_by_trader,
            gross_quote,
            protocol_fee: protocol_fee_quote,
            creator_fee: creator_fee_quote,
            lp_fee: lp_fee_quote_reporting,
            tier_index,
            market_cap_quote_units: market_cap_u128,
            price_after_scaled_1e9,
            protocol_treasury: destination_treasury,
            slot: clock.slot,
            timestamp: clock.unix_timestamp,
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::states::FeeTier;

    // ---- Exact-output creator-fee MATH tests.
    //
    // SCOPE: MATH-ONLY, same caveat as the swap_base_input creator-fee tests —
    // these pin the exact-output arithmetic (the sell gross-up + locked-side
    // inequality, the buy creator carve from the quote input), NOT the
    // deposit_fee CPI boundary / wSOL-unwrap / account-mutability contract,
    // which the end-to-end program bench covers (real graduation → pool → swap
    // path).

    #[test]
    fn creator_fee_exact_output_sell_gross_up_preserves_locked_side() {
        // The exact-output sell grosses the typed net up by (protocol+creator)
        // cbps, then floors BOTH slices out of the gross. Locked-side rule:
        // trader-receive = gross − floor(gross·p/1e6) − floor(gross·c/1e6) ≥ net
        // for every (tier, net). Includes the zero-fee tier (gross == net) and
        // single-sided tiers (only protocol, only creator).
        let tiers: &[(u32, u32)] = &[
            (5_000, 5_000), // launch tier 0 (0.50 / 0.50)
            (500, 9_500),   // launch tier 1 shape (low protocol, high creator)
            (500, 750),     // a fractional-creator upper tier
            (0, 0),         // hypothetical zero-fee tier
            (5_000, 0),     // protocol-only
            (0, 5_000),     // creator-only
        ];
        let nets: &[u128] = &[1, 7, 999, 1_000_000, 123_456_789, 50_000_000_000];
        for &(protocol_cbps, creator_cbps) in tiers {
            let combined = (protocol_cbps + creator_cbps) as u64;
            for &net in nets {
                let gross = Fees::calculate_pre_fee_amount(net, combined).unwrap();
                let protocol_q = Fees::protocol_fee(gross, protocol_cbps as u64).unwrap();
                let creator_q = Fees::protocol_fee(gross, creator_cbps as u64).unwrap();
                assert!(
                    protocol_q + creator_q <= gross,
                    "fees exceed gross (tier {protocol_cbps}/{creator_cbps}, net {net})"
                );
                let trader = gross - protocol_q - creator_q;
                assert!(
                    trader >= net,
                    "locked-side violated: trader {trader} < net {net} (tier {protocol_cbps}/{creator_cbps})"
                );
            }
        }
    }

    #[test]
    fn creator_fee_exact_output_buy_creator_carved_in_quote_input() {
        // An exact-output BUY back-solves the QUOTE input to include the creator
        // fee: result.creator_fee > 0 and the fee decomposition holds
        // (creator + trade == total input fee; protocol re-based on the
        // non-creator trade slice).
        let tier = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 2_000,
        };
        let (trade, creator, protocol, fund) =
            tier.to_raydium_fee_rates_for_direction(true).unwrap();

        let out_base: u128 = 1_000_000_000_000; // exact base out
        let in_vault: u128 = 50_000_000_000; // quote reserve
        let out_vault: u128 = 800_000_000_000_000; // base reserve
        let r = CurveCalculator::swap_base_output(
            out_base, in_vault, out_vault, trade, creator, protocol, fund, /* is_creator_fee_on_input */ true,
        )
        .unwrap();

        assert!(r.creator_fee > 0, "exact-output buy must carve a non-zero creator fee from the quote input");
        assert_eq!(r.fund_fee, 0, "fund fee is always 0");

        // total_fee carved from the input = input_amount − amount that entered
        // the reserve (calculator.rs:173-182). creator + trade == total_fee.
        let input_swapped_into_reserve = r.new_input_vault_amount - in_vault;
        let total_fee = r.input_amount - input_swapped_into_reserve;
        assert_eq!(r.creator_fee + r.trade_fee, total_fee, "creator + trade == total input fee");
        let exp_protocol = Fees::protocol_fee(r.trade_fee, protocol).unwrap();
        assert_eq!(r.protocol_fee, exp_protocol, "protocol fee re-based on the non-creator trade slice");
    }
}
