use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::{
    get_stack_height, TRANSACTION_LEVEL_STACK_HEIGHT,
};
use anchor_lang::system_program::{allocate, assign, transfer, Allocate, Assign, Transfer};
use anchor_spl::token_interface::Mint;

use crate::errors::EscapeFeeError;
use crate::events::CreatorFeeDeposited;
use crate::state::{
    exact_size, CreatorFeeRouting, DepositSource, FeeRouterConfig, FeeVault, RecipientBalance,
    RoutingConfig, UserCashbackAccumulator, FEE_ROUTER_CONFIG_SEED, MAX_ALLOCATIONS,
    USER_CASHBACK_SEED,
};

/// `deposit_fee` params — the contract escape_curve `buy`/`sell` and EscapeSwap
/// swaps both CPI.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct DepositFeeParams {
    /// Creator-fee lamports (computed by the caller).
    pub amount: u64,
    /// Declared source — **not authoritative**. Asserted equal to the source
    /// resolved from the signing `cpi_authority` (`SourceCallerMismatch` on
    /// mismatch); a caller cannot claim another program's source because a
    /// `cpi_authority` PDA can be made a signer only by its own program.
    pub source: DepositSource,
}

/// Creator-fee routing entry point. One instruction serves both routing
/// variants through a SINGLE `creator_fee_destination` account, which the
/// in-handler resolver validates per `routing_config.routing` (owner, PDA, bump,
/// discriminator, binding, and prefund-safe Cashback lazy-init).
///
/// The creator fee is native lamports moved by the System program (SOL is the
/// only quote asset), so no token program is threaded here.
#[event_cpi]
#[derive(Accounts)]
#[instruction(params: DepositFeeParams)]
pub struct DepositFee<'info> {
    /// #1 — singleton fee-router config (the two fixed caller authorities).
    #[account(
        seeds = [FEE_ROUTER_CONFIG_SEED],
        bump = exact_size(&fee_router_config)?.bump,
    )]
    pub fee_router_config: Account<'info, FeeRouterConfig>,

    /// #2 — the calling program's `cpi_authority` PDA, the unforgeable caller
    /// proof. Must be escape_curve's or EscapeSwap's; the matching caller's
    /// source is the effective source.
    pub caller_authority: Signer<'info>,

    /// #3 — per-coin routing config; `has_one = mint` binds it to the coin.
    #[account(
        seeds = [b"routing_config", mint.key().as_ref()],
        bump = exact_size(&routing_config)?.bump,
        has_one = mint,
    )]
    pub routing_config: Account<'info, RoutingConfig>,

    /// #4 — the coin mint; the discriminating PDA seed (Token / Token-2022).
    pub mint: InterfaceAccount<'info, Mint>,

    /// #5 — the SINGLE strict creator-fee destination (fee-mode decoupling). One
    /// account for every routing mode; the fee program's `resolve_and_credit_fee_
    /// destination` validates it per `routing_config.routing` (owner, PDA seeds,
    /// discriminator, Sharing→`routing_config.fee_vault` binding, and prefund-safe
    /// lazy init for Cashback). No Anchor `seeds`/`init` constraints here BY DESIGN
    /// — the resolver owns all validation, so a future fee mode adds a match arm,
    /// not an account on this struct or any caller. NEVER trusted blindly.
    /// CHECK: fully validated in-handler by the fee-destination resolver.
    #[account(mut)]
    pub creator_fee_destination: UncheckedAccount<'info>,

    /// #6 — pays `amount` and (Cashback) identifies the cashback target + pays its
    /// lazy-init rent.
    #[account(mut)]
    pub trader: Signer<'info>,

    /// #7 — SOL transfer + lazy init (allocate/assign).
    pub system_program: Program<'info, System>,
}

pub fn handler(ctx: Context<DepositFee>, params: DepositFeeParams) -> Result<()> {
    // (1) Defense-in-depth: `deposit_fee` may run only as a CPI. A top-level
    // (wallet-initiated) call sits at TRANSACTION_LEVEL_STACK_HEIGHT — reject it
    // so no wallet can ever directly drive the deposit path.
    require!(
        get_stack_height() > TRANSACTION_LEVEL_STACK_HEIGHT,
        EscapeFeeError::NotACpi
    );
    require!(params.amount > 0, EscapeFeeError::ZeroAmount);

    // (2) Caller proof. The effective source is resolved from the signing
    // `cpi_authority` — one of the two fixed callers or `CallerNotAllowlisted`
    // — and the declared `params.source` must agree with it.
    let effective_source = ctx
        .accounts
        .fee_router_config
        .caller_source(&ctx.accounts.caller_authority.key())?;
    require!(
        params.source == effective_source,
        EscapeFeeError::SourceCallerMismatch
    );

    let mint_key = ctx.accounts.mint.key();
    let trader_key = ctx.accounts.trader.key();
    let amount = params.amount;
    let routing = ctx.accounts.routing_config.routing;

    // (3) Resolve + credit the SINGLE creator_fee_destination per routing mode.
    // All per-mode validation (owner, PDA derivation+match, length+discriminator,
    // Sharing→routing_config.fee_vault binding, prefund-safe Cashback lazy-init)
    // lives in the resolver — one fail-closed chokepoint, replacing the two
    // Anchor-typed optional accounts. Future fee modes add a match arm there.
    let outcome = resolve_and_credit_fee_destination(
        routing,
        ctx.accounts.routing_config.fee_vault,
        &ctx.accounts.creator_fee_destination.to_account_info(),
        &ctx.accounts.trader.to_account_info(),
        &mint_key,
        &ctx.accounts.system_program.to_account_info(),
        amount,
    )?;

    // (4) Telemetry (self-CPI event). Every figure is a RUNNING total (mirror
    // doctrine): Cashback publishes
    // the trader accumulator's accrued-after in destination_total_after;
    // Sharing publishes every credited recipient's personal balance-after in
    // the parallel vectors (destination_total_after is 0 — there is no pooled
    // total in the per-claim model).
    let (destination_total_after, sharing_recipients, sharing_claimable_after) = match outcome {
        CreditOutcome::Cashback { accrued_after } => (accrued_after, Vec::new(), Vec::new()),
        CreditOutcome::Sharing {
            recipients,
            claimable_after,
        } => (0, recipients, claimable_after),
    };
    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &CreatorFeeDeposited {
            mint: mint_key,
            trader: trader_key,
            source: effective_source,
            routing,
            amount,
            destination_total_after,
            sharing_recipients,
            sharing_claimable_after,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    Ok(())
}

/// What the credit did — the event publishes these RUNNING figures so an
/// off-chain mirror can never drift (every event carries the whole truth).
#[derive(Debug)]
pub(crate) enum CreditOutcome {
    /// Sharing: the deposit was split into PERSONAL balances by the current
    /// allocation shares; every touched recipient's balance-after rides here.
    Sharing {
        recipients: Vec<Pubkey>,
        claimable_after: Vec<u64>,
    },
    /// Cashback: the trader's accumulator total after the credit.
    Cashback { accrued_after: u64 },
}

/// The SINGLE fail-closed resolver for the one `creator_fee_destination`
/// account every routing mode uses: it validates the account per routing mode,
/// credits the fee, and returns the running figures for the telemetry event.
/// A new fee mode is a new match arm here, with no account-list change in any
/// caller (escape_curve / EscapeSwap).
///
/// Sharing splits IMMEDIATELY into personal balances (entry-level floor,
/// remainder to the LAST entry — the EVM splitter's exact rule, for cross-chain
/// parity) held on the vault; recipients then self-claim (claim_sharing). There
/// is no pooled amount.
///
/// ORDER IS LOAD-BEARING: derive+match the expected PDA FIRST, then branch by
/// mode. A universal `owner == crate::ID` check first would wrongly reject a
/// valid first-time, system-owned Cashback PDA before lazy-init can run.
///
/// The checks done by hand here: owner, PDA seeds, stored bump, discriminator
/// (via the explicit length gate + `try_deserialize`, which validates the
/// 8-byte discriminator before reading any field and errors — never panics — on
/// a short buffer), and the prefund-tolerant lazy create (top-up + allocate +
/// assign, NOT bare `create_account`, which fails on a griefer-prefunded PDA).
fn resolve_and_credit_fee_destination<'info>(
    routing: CreatorFeeRouting,
    routing_fee_vault: Pubkey,
    destination: &AccountInfo<'info>,
    trader: &AccountInfo<'info>,
    mint_key: &Pubkey,
    system_program: &AccountInfo<'info>,
    amount: u64,
) -> Result<CreditOutcome> {
    let outcome: CreditOutcome;
    match routing {
        CreatorFeeRouting::Sharing => {
            // 1) Expected PDA, then key-match (wrong mode/PDA fails closed here).
            let (expected, bump) =
                Pubkey::find_program_address(&[b"fee-vault", mint_key.as_ref()], &crate::ID);
            require_keys_eq!(
                destination.key(),
                expected,
                EscapeFeeError::FeeDestinationPdaMismatch
            );
            // 2) The Sharing FeeVault MUST already exist (created by
            // init_routing_config). Owner + exact length + discriminator, in order.
            require_keys_eq!(
                *destination.owner,
                crate::ID,
                EscapeFeeError::InvalidFeeDestinationOwner
            );
            require!(
                destination.data_len() == FeeVault::LEN,
                EscapeFeeError::FeeDestinationTypeMismatch
            );
            // 3) Bind to routing_config's stored vault — even a legitimate caller
            // cannot mis-credit another coin's vault.
            require_keys_eq!(
                destination.key(),
                routing_fee_vault,
                EscapeFeeError::RoutingAccountsMismatch
            );
            // 4) Credit. Deserialize FIRST (validates the discriminator before any
            // field read or fund movement), split into PERSONAL balances in
            // memory, THEN transfer, then write back. Validating before the CPI
            // keeps the disc/length checks on the no-fund-moved side of the
            // operation (the data borrow is also dropped before the CPI — a
            // borrow held across `transfer` would alias).
            let mut vault = {
                let data = destination.try_borrow_data()?;
                FeeVault::try_deserialize(&mut &data[..])?
            };
            // Validate the stored bump against the canonical PDA bump
            // (symmetric with the Cashback path).
            require!(
                vault.bump == bump,
                EscapeFeeError::FeeDestinationPdaMismatch
            );
            require!(
                !vault.allocations.is_empty()
                    && vault.allocations.len() <= MAX_ALLOCATIONS,
                EscapeFeeError::RoutingAccountsMismatch
            );

            // Split by the CURRENT shares: entry-level floor(amount*bps/10000),
            // remainder to the LAST entry (the EVM splitter's exact rule).
            // Upsert each credited recipient's personal balance; the vec stays
            // within MAX_ALLOCATIONS because entries only exist for list
            // members (set_allocations pays out leavers when the list changes).
            let mut recipients: Vec<Pubkey> = Vec::with_capacity(vault.allocations.len());
            let mut claimable_after: Vec<u64> = Vec::with_capacity(vault.allocations.len());
            let mut distributed: u64 = 0;
            let allocations = vault.allocations.clone();
            for (i, alloc) in allocations.iter().enumerate() {
                let share = if i == allocations.len() - 1 {
                    amount
                        .checked_sub(distributed)
                        .ok_or(EscapeFeeError::MathOverflow)?
                } else {
                    let product = (amount as u128)
                        .checked_mul(alloc.share_bps as u128)
                        .ok_or(EscapeFeeError::MathOverflow)?;
                    let floor = (product / 10_000) as u64;
                    distributed = distributed
                        .checked_add(floor)
                        .ok_or(EscapeFeeError::MathOverflow)?;
                    floor
                };
                let after = match vault
                    .balances
                    .iter_mut()
                    .find(|b| b.recipient == alloc.recipient)
                {
                    Some(entry) => {
                        entry.claimable = entry
                            .claimable
                            .checked_add(share)
                            .ok_or(EscapeFeeError::MathOverflow)?;
                        entry.claimable
                    }
                    None => {
                        require!(
                            vault.balances.len() < MAX_ALLOCATIONS,
                            EscapeFeeError::RoutingAccountsMismatch
                        );
                        vault.balances.push(RecipientBalance {
                            recipient: alloc.recipient,
                            claimable: share,
                        });
                        share
                    }
                };
                // Duplicate recipients are rejected at set_allocations on this
                // chain, so entries here are unique — one row per recipient.
                recipients.push(alloc.recipient);
                claimable_after.push(after);
            }

            transfer(
                CpiContext::new(
                    system_program.clone(),
                    Transfer {
                        from: trader.clone(),
                        to: destination.clone(),
                    },
                ),
                amount,
            )?;
            {
                let mut data = destination.try_borrow_mut_data()?;
                let mut out: &mut [u8] = &mut data;
                vault.try_serialize(&mut out)?;
            }
            outcome = CreditOutcome::Sharing {
                recipients,
                claimable_after,
            };
        }
        CreatorFeeRouting::Cashback => {
            // 1) Expected PDA, then key-match.
            let (expected, bump) = Pubkey::find_program_address(
                &[USER_CASHBACK_SEED, trader.key().as_ref()],
                &crate::ID,
            );
            require_keys_eq!(
                destination.key(),
                expected,
                EscapeFeeError::FeeDestinationPdaMismatch
            );

            // Bind the trader key so its `.as_ref()` outlives the signer seeds.
            let trader_key = trader.key();
            let space = UserCashbackAccumulator::LEN;
            let is_system_owned = destination.owner == &anchor_lang::system_program::ID;
            let is_program_owned = destination.owner == &crate::ID;
            let data_len = destination.data_len();

            // 2) (owner × data_len) truth table — every combination not listed fails closed.
            if is_system_owned && data_len == 0 {
                // CLEAN lazy-init (prefund-tolerant): top-up rent → allocate → assign.
                // NOT bare create_account (which fails on a griefer-prefunded PDA).
                let rent = Rent::get()?;
                let needed = rent.minimum_balance(space);
                let current = destination.lamports();
                if current < needed {
                    transfer(
                        CpiContext::new(
                            system_program.clone(),
                            Transfer {
                                from: trader.clone(),
                                to: destination.clone(),
                            },
                        ),
                        needed - current,
                    )?;
                }
                let seeds: &[&[u8]] = &[USER_CASHBACK_SEED, trader_key.as_ref(), &[bump]];
                let signer: &[&[&[u8]]] = &[seeds];
                allocate(
                    CpiContext::new_with_signer(
                        system_program.clone(),
                        Allocate {
                            account_to_allocate: destination.clone(),
                        },
                        signer,
                    ),
                    space as u64,
                )?;
                assign(
                    CpiContext::new_with_signer(
                        system_program.clone(),
                        Assign {
                            account_to_assign: destination.clone(),
                        },
                        signer,
                    ),
                    &crate::ID,
                )?;
                // First-init write (accrued=0); credit happens in the shared step below.
                let init = UserCashbackAccumulator {
                    user: trader.key(),
                    accrued: 0,
                    claimed: 0,
                    initialized: true,
                    bump,
                };
                {
                    let mut data = destination.try_borrow_mut_data()?;
                    let mut out: &mut [u8] = &mut data;
                    init.try_serialize(&mut out)?;
                }
            } else if is_program_owned {
                // EXISTING accumulator: exact length + discriminator + bindings.
                require!(
                    data_len == space,
                    EscapeFeeError::FeeDestinationTypeMismatch
                );
                let data = destination.try_borrow_data()?;
                let acc = UserCashbackAccumulator::try_deserialize(&mut &data[..])?;
                require_keys_eq!(acc.user, trader.key(), EscapeFeeError::RoutingAccountsMismatch);
                require!(acc.initialized, EscapeFeeError::FeeDestinationTypeMismatch);
                require!(acc.bump == bump, EscapeFeeError::FeeDestinationPdaMismatch);
                // immutable borrow drops at end of scope before the shared credit.
            } else {
                // system-owned + data_len>0 (partial/corrupt), or any other owner.
                return err!(EscapeFeeError::FeeDestinationTypeMismatch);
            }

            // 3) Shared credit (init + existing): transfer, then read-modify-write.
            // A pre-fund can never inflate `accrued` — it is counter-governed, set
            // to exactly `amount` here on first deposit.
            transfer(
                CpiContext::new(
                    system_program.clone(),
                    Transfer {
                        from: trader.clone(),
                        to: destination.clone(),
                    },
                ),
                amount,
            )?;
            {
                let mut data = destination.try_borrow_mut_data()?;
                let mut acc = UserCashbackAccumulator::try_deserialize(&mut &data[..])?;
                acc.accrued = acc
                    .accrued
                    .checked_add(amount)
                    .ok_or(EscapeFeeError::MathOverflow)?;
                outcome = CreditOutcome::Cashback {
                    accrued_after: acc.accrued,
                };
                let mut out: &mut [u8] = &mut data;
                acc.try_serialize(&mut out)?;
            }
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod resolver_reject_tests {
    //! Forged-`AccountInfo` unit tests for the FAIL-CLOSED reject branches of
    //! `resolve_and_credit_fee_destination`. Every branch tested here returns
    //! `Err` BEFORE any CPI (transfer/allocate/assign), so it is exercisable
    //! without a validator.
    //!
    //! These states are deliberately UNREACHABLE from the on-chain benches:
    //! only this program can sign for its own PDAs, so no external actor can
    //! fabricate a malformed account at a correct fee-destination PDA. The
    //! resolver's owner/discriminator/length/user/bump checks are therefore
    //! defense-in-depth — and now under test (money-path: no fail-closed branch
    //! left untested just because the bench can't reach it).
    use super::*;
    use crate::state::Allocation;
    use anchor_lang::solana_program::account_info::AccountInfo;
    use anchor_lang::solana_program::pubkey::Pubkey;
    use anchor_lang::AccountSerialize;

    const SYS: Pubkey = anchor_lang::solana_program::system_program::ID;

    fn err_code(e: anchor_lang::error::Error) -> u32 {
        match e {
            anchor_lang::error::Error::AnchorError(ae) => ae.error_code_number,
            other => panic!("expected AnchorError, got {other:?}"),
        }
    }
    /// Canonical Anchor code number for one of our error variants.
    fn want(code: EscapeFeeError) -> u32 {
        err_code(anchor_lang::error::Error::from(code))
    }
    /// Anchor framework discriminator-mismatch code (proves the reject came from
    /// `try_deserialize`, NOT a custom pre-deserialize check — guards the
    /// "length first, then discriminator, before any CPI" ordering).
    fn disc_mismatch_code() -> u32 {
        u32::from(anchor_lang::error::ErrorCode::AccountDiscriminatorMismatch)
    }
    fn cashback_pda(trader: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[USER_CASHBACK_SEED, trader.as_ref()], &crate::ID)
    }
    fn fee_vault_pda(mint: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[b"fee-vault", mint.as_ref()], &crate::ID)
    }
    fn cashback_len() -> usize {
        UserCashbackAccumulator::LEN
    }
    fn fee_vault_len() -> usize {
        FeeVault::LEN
    }
    /// Serialize a `UserCashbackAccumulator` (discriminator + fields) into a
    /// fresh buffer of exactly the account length.
    fn serialized_cashback(user: Pubkey, bump: u8, initialized: bool) -> Vec<u8> {
        let acc = UserCashbackAccumulator {
            user,
            accrued: 0,
            claimed: 0,
            initialized,
            bump,
        };
        let mut buf = vec![0u8; cashback_len()];
        let mut cursor: &mut [u8] = &mut buf;
        acc.try_serialize(&mut cursor).unwrap();
        buf
    }

    /// Run the Cashback branch against a forged destination. `dest_data` is the
    /// account's data buffer; `dest_owner` its owner; `dest_key` its address.
    fn run_cashback(
        dest_key: &Pubkey,
        dest_owner: &Pubkey,
        dest_data: &mut [u8],
        trader_key: &Pubkey,
        routing_fee_vault: Pubkey,
    ) -> anchor_lang::Result<CreditOutcome> {
        let mut dest_lamports = 10_000_000u64;
        let (mut tl, mut sl) = (1u64, 1u64);
        let (mut td, mut sd): ([u8; 0], [u8; 0]) = ([], []);
        let mint = Pubkey::new_unique();
        let dest = AccountInfo::new(dest_key, false, true, &mut dest_lamports, dest_data, dest_owner, false, 0);
        let trader = AccountInfo::new(trader_key, true, true, &mut tl, &mut td, &SYS, false, 0);
        let sys = AccountInfo::new(&SYS, false, false, &mut sl, &mut sd, &SYS, true, 0);
        resolve_and_credit_fee_destination(
            CreatorFeeRouting::Cashback,
            routing_fee_vault,
            &dest,
            &trader,
            &mint,
            &sys,
            1_000,
        )
    }

    /// Run the Sharing branch against a forged destination.
    fn run_sharing(
        dest_key: &Pubkey,
        dest_owner: &Pubkey,
        dest_data: &mut [u8],
        mint: &Pubkey,
        routing_fee_vault: Pubkey,
    ) -> anchor_lang::Result<CreditOutcome> {
        let mut dest_lamports = 10_000_000u64;
        let trader_key = Pubkey::new_unique();
        let (mut tl, mut sl) = (1u64, 1u64);
        let (mut td, mut sd): ([u8; 0], [u8; 0]) = ([], []);
        let dest = AccountInfo::new(dest_key, false, true, &mut dest_lamports, dest_data, dest_owner, false, 0);
        let trader = AccountInfo::new(&trader_key, true, true, &mut tl, &mut td, &SYS, false, 0);
        let sys = AccountInfo::new(&SYS, false, false, &mut sl, &mut sd, &SYS, true, 0);
        resolve_and_credit_fee_destination(
            CreatorFeeRouting::Sharing,
            routing_fee_vault,
            &dest,
            &trader,
            mint,
            &sys,
            1_000,
        )
    }

    // ── Cashback reject branches ────────────────────────────────────────────

    #[test]
    fn cashback_wrong_mode_key_rejects() {
        // destination is NOT the derived cashback PDA → fails at the key match.
        let trader = Pubkey::new_unique();
        let not_pda = Pubkey::new_unique();
        let mut data = vec![0u8; cashback_len()];
        let e = run_cashback(&not_pda, &crate::ID, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationPdaMismatch));
    }

    #[test]
    fn cashback_correct_pda_wrong_owner_rejects() {
        let trader = Pubkey::new_unique();
        let (pda, _) = cashback_pda(&trader);
        let foreign_owner = Pubkey::new_unique(); // neither system nor crate::ID
        let mut data = vec![0u8; cashback_len()];
        let e = run_cashback(&pda, &foreign_owner, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationTypeMismatch));
    }

    #[test]
    fn cashback_system_owned_with_data_rejects() {
        // system-owned + data_len > 0 is the "partial/corrupt" truth-table cell.
        let trader = Pubkey::new_unique();
        let (pda, _) = cashback_pda(&trader);
        let mut data = vec![0u8; cashback_len()]; // non-zero length, system-owned
        let e = run_cashback(&pda, &SYS, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationTypeMismatch));
    }

    #[test]
    fn cashback_program_owned_too_short_rejects() {
        let trader = Pubkey::new_unique();
        let (pda, _) = cashback_pda(&trader);
        let mut data = vec![0u8; 8]; // shorter than 8 + INIT_SPACE
        let e = run_cashback(&pda, &crate::ID, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationTypeMismatch));
    }

    #[test]
    fn cashback_program_owned_longer_rejects() {
        // A correct accumulator for this trader followed by 32 more bytes —
        // the 90-byte size of the earlier layout: refused on its size alone.
        let trader = Pubkey::new_unique();
        let (pda, bump) = cashback_pda(&trader);
        let mut data = serialized_cashback(trader, bump, true);
        data.resize(90, 0);
        let e = run_cashback(&pda, &crate::ID, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationTypeMismatch));
    }

    #[test]
    fn cashback_program_owned_wrong_discriminator_rejects() {
        // Correct owner + length, but the discriminator is garbage → try_deserialize
        // must reject before any field is read (Anchor framework discriminator check).
        let trader = Pubkey::new_unique();
        let (pda, _) = cashback_pda(&trader);
        let mut data = vec![0u8; cashback_len()]; // correct length, zeroed (wrong) discriminator
        let e = run_cashback(&pda, &crate::ID, &mut data, &trader, Pubkey::default()).unwrap_err();
        // Must reject specifically on the DISCRIMINATOR (via try_deserialize), not a
        // custom pre-check — proves length-then-discriminator ordering before any CPI.
        assert_eq!(err_code(e), disc_mismatch_code());
    }

    #[test]
    fn cashback_right_disc_wrong_user_rejects() {
        let trader = Pubkey::new_unique();
        let (pda, bump) = cashback_pda(&trader);
        let wrong_user = Pubkey::new_unique();
        let mut data = serialized_cashback(wrong_user, bump, true);
        let e = run_cashback(&pda, &crate::ID, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::RoutingAccountsMismatch));
    }

    #[test]
    fn cashback_right_disc_wrong_bump_rejects() {
        let trader = Pubkey::new_unique();
        let (pda, bump) = cashback_pda(&trader);
        let wrong_bump = bump.wrapping_add(1);
        // user is correct so the user check passes; bump is wrong.
        let mut data = serialized_cashback(trader, wrong_bump, true);
        let e = run_cashback(&pda, &crate::ID, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationPdaMismatch));
    }

    #[test]
    fn cashback_right_disc_uninitialized_rejects() {
        // program-owned, correct user/bump, but initialized=false (never written by
        // a real init) → fail closed rather than treat as a valid accumulator.
        let trader = Pubkey::new_unique();
        let (pda, bump) = cashback_pda(&trader);
        let mut data = serialized_cashback(trader, bump, false);
        let e = run_cashback(&pda, &crate::ID, &mut data, &trader, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationTypeMismatch));
    }

    // ── Sharing reject branches ─────────────────────────────────────────────

    #[test]
    fn sharing_wrong_mode_key_rejects() {
        let mint = Pubkey::new_unique();
        let not_pda = Pubkey::new_unique();
        let mut data = vec![0u8; fee_vault_len()];
        let e = run_sharing(&not_pda, &crate::ID, &mut data, &mint, Pubkey::default()).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationPdaMismatch));
    }

    #[test]
    fn sharing_correct_pda_wrong_owner_rejects() {
        // The Sharing vault must already exist & be program-owned; a system-owned
        // (uninitialized) vault must fail closed — Sharing never lazy-creates.
        let mint = Pubkey::new_unique();
        let (pda, _) = fee_vault_pda(&mint);
        let mut data = vec![0u8; fee_vault_len()];
        let e = run_sharing(&pda, &SYS, &mut data, &mint, pda).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::InvalidFeeDestinationOwner));
    }

    #[test]
    fn sharing_correct_pda_wrong_length_rejects() {
        let mint = Pubkey::new_unique();
        let (pda, _) = fee_vault_pda(&mint);
        // Program-owned but too short, one byte too long, and the 886- and
        // 89-byte sizes of the earlier layouts.
        for len in [8, fee_vault_len() + 1, 886, 89] {
            let mut data = vec![0u8; len];
            let e = run_sharing(&pda, &crate::ID, &mut data, &mint, pda).unwrap_err();
            assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationTypeMismatch), "{len} bytes");
        }
    }

    #[test]
    fn sharing_correct_pda_wrong_discriminator_rejects() {
        // owner + length correct, discriminator garbage → try_deserialize rejects.
        let mint = Pubkey::new_unique();
        let (pda, _) = fee_vault_pda(&mint);
        let mut data = vec![0u8; fee_vault_len()];
        let e = run_sharing(&pda, &crate::ID, &mut data, &mint, pda).unwrap_err();
        // Specifically the discriminator check (try_deserialize), before the transfer.
        assert_eq!(err_code(e), disc_mismatch_code());
    }

    #[test]
    fn sharing_right_disc_wrong_bump_rejects() {
        // Well-formed FeeVault at the correct PDA, binding OK, but the stored bump
        // is wrong → must fail closed.
        let mint = Pubkey::new_unique();
        let (pda, bump) = fee_vault_pda(&mint);
        let vault = FeeVault {
            token_mint: mint,
            admin: Pubkey::new_unique(),
            frozen: false,
            allocations: vec![Allocation {
                recipient: Pubkey::new_unique(),
                share_bps: 10_000,
            }],
            balances: Vec::new(),
            bump: bump.wrapping_add(1),
        };
        let mut data = vec![0u8; fee_vault_len()];
        {
            let mut cursor: &mut [u8] = &mut data;
            vault.try_serialize(&mut cursor).unwrap();
        }
        let e = run_sharing(&pda, &crate::ID, &mut data, &mint, pda).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::FeeDestinationPdaMismatch));
    }

    #[test]
    fn sharing_binding_mismatch_rejects() {
        // A well-formed FeeVault at the correct PDA WITH the correct stored bump,
        // but routing_config.fee_vault points elsewhere → the binding check fails
        // closed. Using the *correct* derived bump (not 0) keeps this test faithful
        // to the binding-mismatch branch independent of the order of the binding vs
        // stored-bump checks: it must reject as RoutingAccountsMismatch, never as a
        // bump mismatch. (A stored bump of 0 would only coincidentally pass when the
        // derived bump is 0, and would mask the binding branch under a bump-first
        // ordering.)
        let mint = Pubkey::new_unique();
        let (pda, bump) = fee_vault_pda(&mint);
        let vault = FeeVault {
            token_mint: mint,
            admin: Pubkey::new_unique(),
            frozen: false,
            allocations: vec![Allocation {
                recipient: Pubkey::new_unique(),
                share_bps: 10_000,
            }],
            balances: Vec::new(),
            bump,
        };
        let mut data = vec![0u8; fee_vault_len()];
        {
            let mut cursor: &mut [u8] = &mut data;
            vault.try_serialize(&mut cursor).unwrap();
        }
        let other = Pubkey::new_unique(); // routing_config.fee_vault != the supplied PDA
        let e = run_sharing(&pda, &crate::ID, &mut data, &mint, other).unwrap_err();
        assert_eq!(err_code(e), want(EscapeFeeError::RoutingAccountsMismatch));
    }
}
