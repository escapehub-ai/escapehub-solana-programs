//! The creator-fee bridge both swap handlers run, the swap's trader, and the
//! transient wSOL account the bridge uses (slot #21).
//!
//! ## The bridge
//!
//! The creator slice of every swap is carved in quote (wSOL) and must reach
//! `escape_fee::deposit_fee`, which moves native SOL only. It is
//! unwrapped per trade:
//!   1. carve — the pool authority moves `creator_fee_quote` wSOL from the
//!      quote vault into the transient wSOL account (slot #21);
//!   2. unwrap — the transient is closed to the trader: closing a wSOL account
//!      credits its whole lamport balance (the carved fee and the account's
//!      rent) to the destination as native SOL;
//!   3. deposit — `deposit_fee` pulls exactly `creator_fee_quote` lamports from
//!      the trader into the coin's Cashback accumulator or Sharing fee vault.
//! The trader only passes the fee on: it receives the fee at the close, pays the
//! same amount to `deposit_fee`, and gets the transient's rent back. A swap that
//! carves no creator fee (a zero-creator tier) skips all three steps.
//!
//! ## The trader
//!
//! The swap's `payer` (slot #1) signs for the input token account. A router
//! that trades through token accounts of its own signs that slot with its
//! program PDA, which is not the person trading. To name that person, the
//! swap takes an optional trailing pair, the first two remaining accounts:
//! the trader, then the instructions sysvar (`resolve_trader`). When the pair
//! is omitted, the payer is the trader. When it is supplied, the named wallet
//! must be a writable signer of the swap and a signer of the top-level route
//! instruction, which the swap reads from the instructions sysvar. So no one
//! can name a wallet that did not sign, and no program can name a PDA it
//! signed for. A router that wants its user named must forward the user's
//! wallet as a signer of its route instruction.
//! The trader:
//!   * fronts the transient's rent and receives it back at the close,
//!   * receives the unwrapped fee and pays it to `deposit_fee` (its `trader`
//!     signer, so a Cashback coin's cashback is credited to it, and a first
//!     Cashback deposit's accumulator rent is paid by it),
//!   * is the `swapper` of the swap's `EscapeSwapSwapEvent`.
//! The named trader and the token accounts that trade with the pool are
//! separate. The input leaves, and the output arrives in, the token accounts
//! the `payer` controls — on a route through a router's own token accounts,
//! the router's. Naming a trader moves none of the swap's tokens to or from
//! it, and the trader need not own the token accounts that traded.
//!
//! ## The transient (slot #21)
//!
//! Slot #21 must be the trader's program-created account: the PDA
//! `[CREATOR_FEE_TRANSIENT_SEED, trader]` of this program, passed
//! uninitialized. Any other account is refused with error 6060
//! (`CreatorFeeTransientNotProgramCreated`) on every swap, including one that
//! carves no creator fee, so the whole swap fails and nothing it moved stays.
//! The swap creates the account (the trader pays the rent; any lamports
//! already sent to the address are swept to the trader first, so a prefund
//! cannot block it), initializes it as a wSOL account owned by the trader,
//! carves into it and closes it in the same instruction. Only this program
//! can sign for the address and the swap always closes it, so the account
//! never outlives the instruction. A swap that carves no creator fee (a
//! zero-creator tier) neither creates nor closes it.
//! A swap therefore needs no setup instruction, which a router sending one
//! swap instruction requires.
//!
//! `creator_fee_transient_address` derives the address and
//! `require_program_created_transient` compares slot #21 with it;
//! `run_creator_fee_bridge` calls that check before anything else.

use crate::error::ErrorCode;
use crate::instructions::Swap;
use crate::utils::token::{close_token_account, create_token_account, transfer_from_pool_vault_to_user};
use anchor_lang::prelude::*;

/// Seed of the program-created transient `[CREATOR_FEE_TRANSIENT_SEED, trader]`.
pub const CREATOR_FEE_TRANSIENT_SEED: &[u8] = b"creator_fee_transient";

/// The program-created transient address of `trader`, with its bump.
pub fn creator_fee_transient_address(trader: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[CREATOR_FEE_TRANSIENT_SEED, trader.as_ref()], &crate::ID)
}

/// The bump of `trader`'s program-created transient when `transient` is that
/// account; otherwise `CreatorFeeTransientNotProgramCreated`. The bridge signs
/// for the address with this bump.
fn require_program_created_transient(transient: &Pubkey, trader: &Pubkey) -> Result<u8> {
    let (program_created, bump) = creator_fee_transient_address(trader);
    require_keys_eq!(*transient, program_created, ErrorCode::CreatorFeeTransientNotProgramCreated);
    Ok(bump)
}

/// The swap's trader: the first remaining account when one is passed, otherwise
/// the `payer`.
///
/// A named trader is bound to the transaction, not only to the call:
///   1. it is a writable signer of this instruction (`TraderMustBeWritableSigner`);
///   2. the second remaining account is the instructions sysvar
///      (`TraderNeedsInstructionsSysvar`);
///   3. the executing top-level instruction — the router's own instruction when
///      the swap is called through CPI, this swap's when it is called directly —
///      lists the trader as a signer (`TraderMustSignTheTransaction`).
/// A calling program can add only signatures of its own PDAs (`invoke_signed`),
/// and the sysvar states signer status from the transaction message, so check
/// 3 refuses any trader a program signed for: the trader must be a signer of
/// the route instruction. If several wallets sign that instruction, any of
/// them is accepted as the trader, since the swap cannot tell which one is
/// meant. When the route instruction carries exactly one
/// wallet signer, that wallet is the only trader the swap accepts. A router
/// that wants its user named must forward the user's wallet as a signer of
/// its route instruction.
///
/// The trader need not own the token accounts that trade with the pool: those
/// stay the `payer`'s, and the trader is the `payer` only when none is named.
///
/// Without a named trader the trader is the `payer`, the account that signs for
/// the input token transfer.
pub(crate) fn resolve_trader<'info>(
    remaining_accounts: &[AccountInfo<'info>],
    payer: &AccountInfo<'info>,
) -> Result<AccountInfo<'info>> {
    let Some(trader) = remaining_accounts.first() else {
        return Ok(payer.clone());
    };
    require!(
        trader.is_signer && trader.is_writable,
        ErrorCode::TraderMustBeWritableSigner
    );
    let sysvar = remaining_accounts
        .get(1)
        .filter(|a| *a.key == solana_instructions_sysvar::ID)
        .ok_or(ErrorCode::TraderNeedsInstructionsSysvar)?;
    require!(
        top_level_instruction_signed_by(sysvar, trader.key)?,
        ErrorCode::TraderMustSignTheTransaction
    );
    Ok(trader.clone())
}

/// Whether the executing top-level instruction lists `key` as a signer.
fn top_level_instruction_signed_by(sysvar: &AccountInfo, key: &Pubkey) -> Result<bool> {
    let current = solana_instructions_sysvar::load_current_index_checked(sysvar)
        .map_err(|_| ErrorCode::TraderNeedsInstructionsSysvar)?;
    let instruction = solana_instructions_sysvar::load_instruction_at_checked(usize::from(current), sysvar)
        .map_err(|_| ErrorCode::TraderNeedsInstructionsSysvar)?;
    Ok(instruction.accounts.iter().any(|m| m.pubkey == *key && m.is_signer))
}

/// The quote side of the trade the bridge moves the creator fee out of.
pub(crate) struct QuoteSide<'info> {
    pub vault: AccountInfo<'info>,
    pub mint: AccountInfo<'info>,
    pub token_program: AccountInfo<'info>,
    pub decimals: u8,
}

/// Carve `creator_fee_quote` into the transient, unwrap it to the trader and
/// deposit it through `escape_fee::deposit_fee` (see the module docs).
pub(crate) fn run_creator_fee_bridge<'info>(
    accounts: &Swap<'info>,
    cpi_authority_bump: u8,
    pool_auth_bump: u8,
    trader: &AccountInfo<'info>,
    quote: &QuoteSide<'info>,
    creator_fee_quote: u64,
) -> Result<()> {
    let transient = accounts.creator_fee_transient_wsol.to_account_info();
    let trader_key = trader.key();
    // Checked before the zero-fee return, so a swap that carves no creator
    // fee is held to the same slot #21 rule as one that does.
    let bump = require_program_created_transient(&transient.key(), &trader_key)?;

    if creator_fee_quote == 0 {
        // Nothing to unwrap: the account is neither created nor closed.
        return Ok(());
    }

    let bump_seed = [bump];
    let seeds: &[&[u8]] = &[CREATOR_FEE_TRANSIENT_SEED, trader_key.as_ref(), &bump_seed];
    create_token_account(
        trader,
        trader,
        &transient,
        &quote.mint,
        &accounts.system_program.to_account_info(),
        &quote.token_program,
        seeds,
    )?;

    transfer_from_pool_vault_to_user(
        accounts.authority.to_account_info(),
        quote.vault.clone(),
        transient.clone(),
        quote.mint.clone(),
        quote.token_program.clone(),
        creator_fee_quote,
        quote.decimals,
        &[&[crate::AUTH_SEED.as_bytes(), &[pool_auth_bump]]],
    )?;

    // Closed to the trader, which signs as the account's owner: the carved
    // fee and the rent it fronted come back as native SOL.
    close_token_account(trader.clone(), transient, trader.clone(), quote.token_program.clone())?;

    crate::instructions::fee_routing::deposit_creator_fee_cpi(
        &accounts.fee_program,
        &accounts.fee_router_config,
        &accounts.cpi_authority,
        cpi_authority_bump,
        &accounts.routing_config,
        accounts.base_mint.to_account_info(),
        &accounts.creator_fee_destination,
        trader.clone(),
        &accounts.system_program,
        &accounts.fee_event_authority,
        creator_fee_quote,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QUOTE_MINT;
    use anchor_lang::solana_program::instruction::{AccountMeta, Instruction};
    use solana_instruction::{BorrowedAccountMeta, BorrowedInstruction};

    fn info<'a>(
        key: &'a Pubkey,
        signer: bool,
        writable: bool,
        lamports: &'a mut u64,
        data: &'a mut [u8],
        owner: &'a Pubkey,
    ) -> AccountInfo<'a> {
        AccountInfo::new(key, signer, writable, lamports, data, owner, false, 0)
    }

    fn error_code(err: anchor_lang::error::Error) -> u32 {
        match err {
            anchor_lang::error::Error::AnchorError(e) => e.error_code_number,
            other => panic!("expected an Anchor error, got {other:?}"),
        }
    }

    #[test]
    fn the_program_created_transient_is_per_trader_and_never_the_canonical_ata() {
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        assert_eq!(creator_fee_transient_address(&a), creator_fee_transient_address(&a));
        assert_ne!(creator_fee_transient_address(&a).0, creator_fee_transient_address(&b).0);
        assert_ne!(
            creator_fee_transient_address(&a).0,
            anchor_spl::associated_token::get_associated_token_address(&a, &QUOTE_MINT)
        );
    }

    #[test]
    fn without_a_trailing_account_the_trader_is_the_payer() {
        let (k, o) = (Pubkey::new_unique(), Pubkey::default());
        let (mut l, mut d): (u64, [u8; 0]) = (0, []);
        let payer = info(&k, true, true, &mut l, &mut d, &o);
        assert_eq!(resolve_trader(&[], &payer).unwrap().key(), k);
    }

    /// The instructions sysvar's data for `instructions`, executing `current`,
    /// as the runtime serializes it.
    fn sysvar_data(instructions: &[Instruction], current: u16) -> Vec<u8> {
        let borrowed: Vec<BorrowedInstruction> = instructions
            .iter()
            .map(|ix| BorrowedInstruction {
                program_id: &ix.program_id,
                accounts: ix
                    .accounts
                    .iter()
                    .map(|m| BorrowedAccountMeta { pubkey: &m.pubkey, is_signer: m.is_signer, is_writable: m.is_writable })
                    .collect(),
                data: &ix.data,
            })
            .collect();
        let mut data = solana_instructions_sysvar::construct_instructions_data(&borrowed);
        let n = data.len();
        data[n - 2..].copy_from_slice(&current.to_le_bytes());
        data
    }

    /// A router's top-level instruction naming `accounts`, behind a compute
    /// budget instruction, executing the router's.
    fn router_transaction(accounts: Vec<AccountMeta>) -> Vec<u8> {
        let budget = Instruction { program_id: Pubkey::new_unique(), accounts: vec![], data: vec![2, 0, 0, 0, 0] };
        let route = Instruction { program_id: Pubkey::new_unique(), accounts, data: vec![7; 24] };
        sysvar_data(&[budget, route], 1)
    }

    /// `resolve_trader` over a trailing trader (as the swap receives it: a
    /// writable signer of the instruction) and the sysvar `data`.
    fn resolve_named(trader: Pubkey, sysvar_key: Pubkey, mut data: Vec<u8>) -> Result<Pubkey> {
        let (pk, o) = (Pubkey::new_unique(), Pubkey::default());
        let owner = anchor_lang::solana_program::sysvar::ID;
        let (mut l1, mut l2, mut l3): (u64, u64, u64) = (0, 0, 1);
        let (mut d1, mut d2): ([u8; 0], [u8; 0]) = ([], []);
        let payer = info(&pk, true, true, &mut l1, &mut d1, &o);
        let remaining = [
            info(&trader, true, true, &mut l2, &mut d2, &o),
            info(&sysvar_key, false, false, &mut l3, &mut data, &owner),
        ];
        resolve_trader(&remaining, &payer).map(|a| a.key())
    }

    #[test]
    fn a_trailing_trader_who_signed_the_transaction_is_the_trader() {
        let (router_pda, user) = (Pubkey::new_unique(), Pubkey::new_unique());
        let data = router_transaction(vec![
            AccountMeta::new_readonly(router_pda, false),
            AccountMeta::new(user, true),
        ]);
        assert_eq!(resolve_named(user, solana_instructions_sysvar::ID, data).unwrap(), user);
    }

    #[test]
    fn a_trader_a_program_signed_for_is_refused() {
        // The router's PDA reaches the swap as a signer (the router's
        // invoke_signed), but the transaction carries no signature of it.
        let (router_pda, user) = (Pubkey::new_unique(), Pubkey::new_unique());
        let data = router_transaction(vec![
            AccountMeta::new(router_pda, false),
            AccountMeta::new(user, true),
        ]);
        let err = resolve_named(router_pda, solana_instructions_sysvar::ID, data).unwrap_err();
        assert_eq!(error_code(err), 6000 + ErrorCode::TraderMustSignTheTransaction as u32);
    }

    #[test]
    fn a_trader_the_executing_instruction_does_not_list_as_signer_is_refused() {
        // Signed in another instruction of the transaction only: the sysvar
        // states the executing instruction's accounts.
        let (other, user) = (Pubkey::new_unique(), Pubkey::new_unique());
        let first = Instruction { program_id: Pubkey::new_unique(), accounts: vec![AccountMeta::new(other, true)], data: vec![] };
        let route = Instruction { program_id: Pubkey::new_unique(), accounts: vec![AccountMeta::new(user, true)], data: vec![] };
        let data = sysvar_data(&[first, route], 1);
        let err = resolve_named(other, solana_instructions_sysvar::ID, data).unwrap_err();
        assert_eq!(error_code(err), 6000 + ErrorCode::TraderMustSignTheTransaction as u32);
    }

    #[test]
    fn a_trailing_trader_needs_the_instructions_sysvar_after_it() {
        let user = Pubkey::new_unique();
        let data = router_transaction(vec![AccountMeta::new(user, true)]);
        // Another account in the sysvar's place.
        let err = resolve_named(user, Pubkey::new_unique(), data).unwrap_err();
        assert_eq!(error_code(err), 6000 + ErrorCode::TraderNeedsInstructionsSysvar as u32);
        // No account after the trader.
        let (pk, o) = (Pubkey::new_unique(), Pubkey::default());
        let (mut l1, mut l2): (u64, u64) = (0, 0);
        let (mut d1, mut d2): ([u8; 0], [u8; 0]) = ([], []);
        let payer = info(&pk, true, true, &mut l1, &mut d1, &o);
        let remaining = [info(&user, true, true, &mut l2, &mut d2, &o)];
        let err = resolve_trader(&remaining, &payer).unwrap_err();
        assert_eq!(error_code(err), 6000 + ErrorCode::TraderNeedsInstructionsSysvar as u32);
    }

    #[test]
    fn a_trailing_account_that_did_not_sign_or_is_read_only_is_refused() {
        let (pk, tk, o) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::default());
        for (signer, writable) in [(false, true), (true, false), (false, false)] {
            let (mut l1, mut l2): (u64, u64) = (0, 0);
            let (mut d1, mut d2): ([u8; 0], [u8; 0]) = ([], []);
            let payer = info(&pk, true, true, &mut l1, &mut d1, &o);
            let trader = [info(&tk, signer, writable, &mut l2, &mut d2, &o)];
            let err = resolve_trader(&trader, &payer).unwrap_err();
            assert_eq!(error_code(err), 6000 + ErrorCode::TraderMustBeWritableSigner as u32);
        }
    }

    #[test]
    fn only_the_traders_program_created_account_is_accepted() {
        let trader = Pubkey::new_unique();
        let (program_created, bump) = creator_fee_transient_address(&trader);
        assert_eq!(require_program_created_transient(&program_created, &trader).unwrap(), bump);

        let refused = |transient: Pubkey| error_code(require_program_created_transient(&transient, &trader).unwrap_err());
        let not_program_created = 6000 + ErrorCode::CreatorFeeTransientNotProgramCreated as u32;
        // A random address, the trader's canonical wSOL ATA, another trader's
        // program-created account and the trader itself are all refused with
        // the same error.
        assert_eq!(refused(Pubkey::new_unique()), not_program_created);
        assert_eq!(
            refused(anchor_spl::associated_token::get_associated_token_address(&trader, &QUOTE_MINT)),
            not_program_created
        );
        assert_eq!(refused(creator_fee_transient_address(&Pubkey::new_unique()).0), not_program_created);
        assert_eq!(refused(trader), not_program_created);
    }

    #[test]
    fn error_codes_have_their_fixed_numbers() {
        // The numbers clients see for the curve-result fee check, the admin
        // check, the named-trader signature check and the creator-fee
        // transient check.
        assert_eq!(u32::from(ErrorCode::UnexpectedCurveResultFee), 6047);
        assert_eq!(u32::from(ErrorCode::NotAdmin), 6053);
        assert_eq!(u32::from(ErrorCode::TraderMustSignTheTransaction), 6059);
        assert_eq!(u32::from(ErrorCode::CreatorFeeTransientNotProgramCreated), 6060);
    }
}
