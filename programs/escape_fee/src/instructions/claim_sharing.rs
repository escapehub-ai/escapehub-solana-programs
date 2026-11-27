use anchor_lang::prelude::*;

use crate::errors::EscapeFeeError;
use crate::events::SharingClaimed;
use crate::state::{exact_size, FeeVault};

/// Self-claim of a Sharing recipient's PERSONAL balance (the per-recipient
/// claim model — exact mirror of the EVM splitter's `claim()`). The signer is
/// the recipient and the only possible payout target; there is no
/// claim-for-someone-else path. Pays the FULL balance and prunes the entry
/// (claimable-after is zero by construction, so the event needs no running
/// total to be mirror-safe). The claim has no pause of its own.
#[event_cpi]
#[derive(Accounts)]
pub struct ClaimSharing<'info> {
    /// The coin's vault — the complete Sharing state (list + balances).
    #[account(
        mut,
        seeds = [b"fee-vault", token_mint.key().as_ref()],
        bump = exact_size(&fee_vault)?.bump,
    )]
    pub fee_vault: Account<'info, FeeVault>,

    /// CHECK: SAFETY — used ONLY as the PDA seed binding `fee_vault` to its
    /// coin. No data is read; a mismatched mint derives a different vault.
    pub token_mint: UncheckedAccount<'info>,

    /// The recipient: signer, fee payer, and the ONLY possible payout target.
    #[account(mut)]
    pub recipient: Signer<'info>,
}

pub fn handler(ctx: Context<ClaimSharing>) -> Result<()> {
    let recipient_key = ctx.accounts.recipient.key();
    let vault = &mut ctx.accounts.fee_vault;

    let idx = vault
        .balances
        .iter()
        .position(|b| b.recipient == recipient_key)
        .ok_or(EscapeFeeError::NothingToClaim)?;
    let amount = vault.balances[idx].claimable;
    require!(amount > 0, EscapeFeeError::NothingToClaim);

    // Prune the entry BEFORE moving lamports (checks-effects-interactions);
    // the vec shrinks, freeing the slot for future list members.
    vault.balances.remove(idx);

    // Rent floor recomputed at runtime against the live account. Prefund
    // grief is harmless: only the counter-governed personal balance moves,
    // so any surplus above floor + Σ balances stays in the vault.
    let vault_info = vault.to_account_info();
    let rent_floor = Rent::get()?.minimum_balance(vault_info.data_len());
    let vault_after = vault_info
        .lamports()
        .checked_sub(amount)
        .ok_or(EscapeFeeError::MathOverflow)?;
    require!(
        vault_after >= rent_floor,
        EscapeFeeError::InsufficientVaultBalance
    );

    **vault_info.try_borrow_mut_lamports()? = vault_after;
    let recipient_info = ctx.accounts.recipient.to_account_info();
    let recipient_after = recipient_info
        .lamports()
        .checked_add(amount)
        .ok_or(EscapeFeeError::MathOverflow)?;
    **recipient_info.try_borrow_mut_lamports()? = recipient_after;

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &SharingClaimed {
            mint: vault.token_mint,
            recipient: recipient_key,
            amount,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    Ok(())
}
