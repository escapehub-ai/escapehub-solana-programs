use anchor_lang::prelude::*;

use crate::errors::EscapeFeeError;
use crate::events::CashbackClaimed;
use crate::state::{exact_size, UserCashbackAccumulator, USER_CASHBACK_SEED};

/// Permissionless cashback claim (Cashback mode). Anyone signs/pays gas; the payout
/// always lands in the bound `user` wallet — the cranker has no claim on the
/// funds. Payout is governed by `accrued - claimed` (fail-closed `checked_sub`),
/// NEVER by the raw lamport balance, so prefund grief is harmless. The claim
/// has no pause of its own.
#[event_cpi]
#[derive(Accounts)]
pub struct ClaimCashback<'info> {
    /// The per-user accumulator, at its exact size. Seed- and `has_one`-bound
    /// to `user`; the stored `bump` is validated against the canonical PDA.
    #[account(
        mut,
        seeds = [USER_CASHBACK_SEED, user.key().as_ref()],
        bump = exact_size(&user_cashback_accumulator)?.bump,
        has_one = user @ EscapeFeeError::Unauthorized,
    )]
    pub user_cashback_accumulator: Account<'info, UserCashbackAccumulator>,

    /// The cashback target — receives the payout. Does NOT sign (permissionless).
    #[account(mut)]
    pub user: SystemAccount<'info>,

    /// Whoever cranks the claim and pays the tx fee. Permissionless — proves a
    /// third party can settle a user's cashback.
    pub cranker: Signer<'info>,
}

pub fn handler(ctx: Context<ClaimCashback>) -> Result<()> {
    let accumulator = &ctx.accounts.user_cashback_accumulator;

    // Fail-closed difference read: an inconsistent counter
    // underflows to MathOverflow — no payout — rather than panicking/mispaying.
    let claimable = accumulator
        .accrued
        .checked_sub(accumulator.claimed)
        .ok_or(EscapeFeeError::MathOverflow)?;
    require!(claimable > 0, EscapeFeeError::NothingToClaim);

    // Preserve rent-exemption: never move the accumulator below its rent floor,
    // recomputed at runtime against the live account size.
    let accumulator_info = accumulator.to_account_info();
    let rent_floor = Rent::get()?.minimum_balance(accumulator_info.data_len());
    let accumulator_lamports = accumulator_info.lamports();
    let accumulator_after = accumulator_lamports
        .checked_sub(claimable)
        .ok_or(EscapeFeeError::MathOverflow)?;
    require!(
        accumulator_after >= rent_floor,
        EscapeFeeError::InsufficientVaultBalance
    );

    // Move lamports: debit the program-owned accumulator, credit the user.
    **accumulator_info.try_borrow_mut_lamports()? = accumulator_after;
    let user_info = ctx.accounts.user.to_account_info();
    let user_lamports = user_info.lamports();
    **user_info.try_borrow_mut_lamports()? = user_lamports
        .checked_add(claimable)
        .ok_or(EscapeFeeError::MathOverflow)?;

    let accumulator = &mut ctx.accounts.user_cashback_accumulator;
    accumulator.claimed = accumulator
        .claimed
        .checked_add(claimable)
        .ok_or(EscapeFeeError::MathOverflow)?;

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &CashbackClaimed {
            user: ctx.accounts.user.key(),
            amount: claimable,
            total_claimed: accumulator.claimed,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    Ok(())
}
