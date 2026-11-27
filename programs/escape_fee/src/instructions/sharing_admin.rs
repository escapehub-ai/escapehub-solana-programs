use anchor_lang::prelude::*;

use crate::errors::EscapeFeeError;
use crate::events::{SharingAdminTransferred, SharingAllocationsFrozen};
use crate::state::{exact_size, FeeVault};

// ----------------------------------------------------------------------------
// Per-coin sharing admin lifecycle (Sharing mode). ONE-STEP transfer + one-way
// freeze: the current admin can hand the admin role to another wallet, with
// no acceptance step by the new admin. The admin lifecycle lives on the FeeVault
// (the complete Sharing state). The sharing admin can only change/freeze the
// recipient list — personal balances are untouchable by the admin, and
// claims stay available forever, frozen or not.
// ----------------------------------------------------------------------------

// --- Transfer (one-step) ---

#[event_cpi]
#[derive(Accounts)]
pub struct TransferSharingAdmin<'info> {
    #[account(
        mut,
        seeds = [b"fee-vault", token_mint.key().as_ref()],
        bump = exact_size(&fee_vault)?.bump,
        constraint = !fee_vault.frozen @ EscapeFeeError::SharingFrozen,
        has_one = admin @ EscapeFeeError::Unauthorized,
    )]
    pub fee_vault: Account<'info, FeeVault>,

    /// CHECK: SAFETY — used ONLY as the PDA seed binding `fee_vault` to its
    /// coin. No data is read; a mismatched mint derives a different vault.
    pub token_mint: UncheckedAccount<'info>,

    /// Current sharing admin (`has_one = admin`).
    pub admin: Signer<'info>,
}

pub fn handler_transfer(
    ctx: Context<TransferSharingAdmin>,
    new_admin: Pubkey,
) -> Result<()> {
    // The zero pubkey is not a wallet — rejecting it keeps "hand to another
    // wallet" honest (an explicit renounce is what freeze is for).
    require!(
        new_admin != Pubkey::default(),
        EscapeFeeError::Unauthorized
    );
    let vault = &mut ctx.accounts.fee_vault;
    let old_admin = vault.admin;
    vault.admin = new_admin;

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &SharingAdminTransferred {
            token_mint: vault.token_mint,
            old_admin,
            new_admin,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    Ok(())
}

// --- Freeze (one-way) ---

#[event_cpi]
#[derive(Accounts)]
pub struct FreezeSharingAdmin<'info> {
    #[account(
        mut,
        seeds = [b"fee-vault", token_mint.key().as_ref()],
        bump = exact_size(&fee_vault)?.bump,
        constraint = !fee_vault.frozen @ EscapeFeeError::SharingFrozen,
        has_one = admin @ EscapeFeeError::Unauthorized,
    )]
    pub fee_vault: Account<'info, FeeVault>,

    /// CHECK: SAFETY — used ONLY as the PDA seed binding `fee_vault`.
    pub token_mint: UncheckedAccount<'info>,

    /// Current sharing admin (`has_one = admin`).
    pub admin: Signer<'info>,
}

pub fn handler_freeze(ctx: Context<FreezeSharingAdmin>) -> Result<()> {
    let vault = &mut ctx.accounts.fee_vault;
    vault.frozen = true;

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &SharingAllocationsFrozen {
            token_mint: vault.token_mint,
            admin: vault.admin,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    Ok(())
}
