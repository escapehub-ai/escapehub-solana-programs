use anchor_lang::prelude::*;

use crate::errors::EscapeFeeError;
use crate::events::{AllocationsUpdated, AllocationsUpdatedRef, SharingClaimed};
use crate::state::{
    exact_size, Allocation, CreatorFeeRouting, FeeVault, RoutingConfig, MAX_ALLOCATIONS,
};

#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct SetAllocationsParams {
    /// The allocation entries. Shares must sum to 10000 bps.
    pub allocations: Vec<Allocation>,
}

/// Replaces a Sharing coin's allocation list. In the per-recipient claim
/// model this is a PLAIN EDIT: money already credited to personal balances
/// is untouched by list changes (same property as the EVM splitter), so
/// there is no settle step and no race against continuous deposits.
///
/// The ONE money movement here is the LEAVER PAYOUT: any recipient REMOVED
/// from the list who still holds a personal balance is paid that balance in
/// this same instruction (their wallets ride as remaining_accounts, one per
/// removed-with-balance recipient, writable). That keeps the balances vec
/// within the 10-entry allocation bound forever — deposits can never fail on
/// a full vec — while never touching a staying recipient's money.
#[event_cpi]
#[derive(Accounts)]
#[instruction(params: SetAllocationsParams)]
pub struct SetAllocations<'info> {
    /// The coin's vault — the COMPLETE Sharing state (list + balances +
    /// admin). Mutable: the list swaps and leaver balances pay out.
    #[account(
        mut,
        seeds = [b"fee-vault", token_mint.key().as_ref()],
        bump = exact_size(&fee_vault)?.bump,
    )]
    pub fee_vault: Account<'info, FeeVault>,

    /// Per-coin routing config — asserts this is a Sharing coin
    /// (`RoutingIsCashback` otherwise) and binds the vault.
    #[account(
        seeds = [b"routing_config", token_mint.key().as_ref()],
        bump = exact_size(&routing_config)?.bump,
        constraint = routing_config.fee_vault == fee_vault.key() @ EscapeFeeError::RoutingAccountsMismatch,
    )]
    pub routing_config: Account<'info, RoutingConfig>,

    /// The token mint this allocation applies to.
    /// CHECK: SAFETY — used ONLY as the PDA seed for `fee_vault`; the seeds
    /// constraint binds the vault to this exact mint.
    pub token_mint: UncheckedAccount<'info>,

    /// The sharing admin (default = creator). Must equal `fee_vault.admin`.
    pub creator: Signer<'info>,
    // (`#[event_cpi]` appends `event_authority` + `program` here.)
    // Remaining accounts: the wallets of REMOVED recipients that still hold
    // a personal balance (leaver payout), in the order they appear in the
    // CURRENT balances vec. Nothing else may ride here.
}

/// Validates allocation invariants:
/// 1. At least 1 allocation (non-empty)
/// 2. At most MAX_ALLOCATIONS (10)
/// 3. Every share_bps > 0 (no zero shares)
/// 4. No recipient is the zero/system pubkey (`Pubkey::default()`) — fees
///    credited to it can never be claimed (claim_sharing requires the recipient
///    to SIGN, and the system pubkey can never sign), so they would be
///    permanently stranded. Mirrors the EVM FeeSplitter's zero-address guard.
/// 5. Sum of share_bps == 10000 (uses u32 checked arithmetic to prevent overflow)
/// 6. All recipients are unique (no duplicates)
pub fn validate_allocations(allocations: &[Allocation]) -> Result<()> {
    require!(
        !allocations.is_empty(),
        EscapeFeeError::EmptyAllocations
    );
    require!(
        allocations.len() <= MAX_ALLOCATIONS,
        EscapeFeeError::TooManyAllocations
    );

    for alloc in allocations {
        require!(alloc.share_bps > 0, EscapeFeeError::ZeroShareNotAllowed);
        require!(
            alloc.recipient != Pubkey::default(),
            EscapeFeeError::ZeroRecipient
        );
    }

    // Use checked arithmetic for the sum to prevent overflow
    let total_bps = allocations
        .iter()
        .try_fold(0u32, |acc, a| acc.checked_add(a.share_bps as u32))
        .ok_or(EscapeFeeError::MathOverflow)?;
    require!(
        total_bps == 10_000,
        EscapeFeeError::AllocationsMustSumTo10000
    );

    for i in 0..allocations.len() {
        for j in (i + 1)..allocations.len() {
            require!(
                allocations[i].recipient != allocations[j].recipient,
                EscapeFeeError::DuplicateRecipient
            );
        }
    }

    Ok(())
}

pub fn handler<'info>(
    ctx: Context<'_, '_, '_, 'info, SetAllocations<'info>>,
    params: SetAllocationsParams,
) -> Result<()> {
    validate_allocations(&params.allocations)?;

    // Explicit typed rejection over silent ineffectiveness: a Cashback coin has no list.
    require!(
        matches!(
            ctx.accounts.routing_config.routing,
            CreatorFeeRouting::Sharing
        ),
        EscapeFeeError::RoutingIsCashback
    );

    // A frozen list is permanently immutable (the freeze is one-way).
    require!(
        !ctx.accounts.fee_vault.frozen,
        EscapeFeeError::SharingFrozen
    );
    // Gate on the admin field (admin == creator at init; transferable).
    require!(
        ctx.accounts.creator.key() == ctx.accounts.fee_vault.admin,
        EscapeFeeError::Unauthorized
    );

    // LEAVER PAYOUT: pay (and prune) the personal balances of recipients not
    // present in the NEW list. Their wallets must ride as remaining_accounts
    // 1:1 in current-balances order; each is key-matched and writable.
    let leavers: Vec<(Pubkey, u64)> = ctx
        .accounts
        .fee_vault
        .balances
        .iter()
        .filter(|b| {
            b.claimable > 0
                && !params
                    .allocations
                    .iter()
                    .any(|a| a.recipient == b.recipient)
        })
        .map(|b| (b.recipient, b.claimable))
        .collect();

    if !leavers.is_empty() {
        require!(
            ctx.remaining_accounts.len() == leavers.len(),
            EscapeFeeError::RoutingAccountsMismatch
        );
        for (i, (recipient, _)) in leavers.iter().enumerate() {
            let acct = &ctx.remaining_accounts[i];
            require!(acct.is_writable, EscapeFeeError::RecipientNotWritable);
            require!(
                acct.key() == *recipient,
                EscapeFeeError::NotAnAllocationRecipient
            );
        }

        let total: u64 = leavers
            .iter()
            .try_fold(0u64, |acc, (_, v)| acc.checked_add(*v))
            .ok_or(EscapeFeeError::MathOverflow)?;

        let vault_info = ctx.accounts.fee_vault.to_account_info();
        let rent_floor = Rent::get()?.minimum_balance(vault_info.data_len());
        let vault_after = vault_info
            .lamports()
            .checked_sub(total)
            .ok_or(EscapeFeeError::MathOverflow)?;
        require!(
            vault_after >= rent_floor,
            EscapeFeeError::InsufficientVaultBalance
        );

        **vault_info.try_borrow_mut_lamports()? = vault_after;
        for (i, (recipient, amount)) in leavers.iter().enumerate() {
            let acct = &ctx.remaining_accounts[i];
            let after = acct
                .lamports()
                .checked_add(*amount)
                .ok_or(EscapeFeeError::MathOverflow)?;
            **acct.try_borrow_mut_lamports()? = after;
            crate::evcpi::emit_event_cpi(
                &ctx.accounts.event_authority,
                ctx.bumps.event_authority,
                &SharingClaimed {
                    mint: ctx.accounts.fee_vault.token_mint,
                    recipient: *recipient,
                    amount: *amount,
                    timestamp: Clock::get()?.unix_timestamp,
                },
            )?;
        }
    } else {
        // No leaver money moves — no payout accounts may ride along.
        require!(
            ctx.remaining_accounts.is_empty(),
            EscapeFeeError::RoutingAccountsMismatch
        );
    }

    let vault = &mut ctx.accounts.fee_vault;
    vault
        .balances
        .retain(|b| params.allocations.iter().any(|a| a.recipient == b.recipient));
    vault.allocations = params.allocations;

    // Indexer-canonical mirror of the allocation state: the FULL replacement
    // list (wholesale, never a delta), serialized from a borrow of the stored list.
    crate::evcpi::emit_event_cpi_as(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        AllocationsUpdated::DISCRIMINATOR,
        &AllocationsUpdatedRef {
            token_mint: &vault.token_mint,
            admin: &vault.admin,
            allocations: &vault.allocations,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    Ok(())
}
