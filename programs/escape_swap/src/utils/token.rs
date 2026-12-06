use crate::error::ErrorCode;
use anchor_lang::{prelude::*, system_program};
use anchor_spl::token_2022::spl_token_2022::{
    self,
    extension::{BaseStateWithExtensions, ExtensionType, StateWithExtensions},
};
use anchor_spl::{
    token::TokenAccount,
    token_2022::{self},
    token_interface::{initialize_account3, InitializeAccount3},
};

pub fn transfer_from_user_to_pool_vault<'a>(
    authority: AccountInfo<'a>,
    from: AccountInfo<'a>,
    to_vault: AccountInfo<'a>,
    mint: AccountInfo<'a>,
    token_program: AccountInfo<'a>,
    amount: u64,
    mint_decimals: u8,
) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    token_2022::transfer_checked(
        CpiContext::new(
            token_program.to_account_info(),
            token_2022::TransferChecked {
                from,
                to: to_vault,
                authority,
                mint,
            },
        ),
        amount,
        mint_decimals,
    )
}

pub fn transfer_from_pool_vault_to_user<'a>(
    authority: AccountInfo<'a>,
    from_vault: AccountInfo<'a>,
    to: AccountInfo<'a>,
    mint: AccountInfo<'a>,
    token_program: AccountInfo<'a>,
    amount: u64,
    mint_decimals: u8,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    if amount == 0 {
        return Ok(());
    }
    token_2022::transfer_checked(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            token_2022::TransferChecked {
                from: from_vault,
                to,
                authority,
                mint,
            },
            signer_seeds,
        ),
        amount,
        mint_decimals,
    )
}

/// Close a token account, crediting its lamports (rent + any wrapped balance)
/// to `destination`. For a wSOL token account this is the creator-fee unwrap
/// step:
/// closing a wrapped-SOL account hands its lamports to the destination as
/// **native SOL**, so the carved creator-fee wSOL routed into a transient
/// swapper-owned wSOL account becomes native lamports the swapper can then pay
/// into `escape_fee::deposit_fee`. `authority` must be the account's
/// token-account authority AND a transaction signer (the swapper) — no
/// `invoke_signed`; the swapper's outer signature carries through the CPI.
pub fn close_token_account<'a>(
    authority: AccountInfo<'a>,
    token_account: AccountInfo<'a>,
    destination: AccountInfo<'a>,
    token_program: AccountInfo<'a>,
) -> Result<()> {
    token_2022::close_account(CpiContext::new(
        token_program,
        token_2022::CloseAccount {
            account: token_account,
            destination,
            authority,
        },
    ))
}

/// Issue a spl_token `MintTo` instruction.
pub fn token_mint_to<'a>(
    authority: AccountInfo<'a>,
    token_program: AccountInfo<'a>,
    mint: AccountInfo<'a>,
    destination: AccountInfo<'a>,
    amount: u64,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    token_2022::mint_to(
        CpiContext::new_with_signer(
            token_program,
            token_2022::MintTo {
                to: destination,
                authority,
                mint,
            },
            signer_seeds,
        ),
        amount,
    )
}

pub fn token_burn<'a>(
    authority: AccountInfo<'a>,
    token_program: AccountInfo<'a>,
    mint: AccountInfo<'a>,
    from: AccountInfo<'a>,
    amount: u64,
    signer_seeds: &[&[&[u8]]],
) -> Result<()> {
    token_2022::burn(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            token_2022::Burn {
                from,
                authority,
                mint,
            },
            signer_seeds,
        ),
        amount,
    )
}

/// Create and initialize a token account at a PDA of this program
/// (`signer_seeds`) — a pool vault, or a swap's program-created creator-fee
/// transient — sized for the mint's required account extensions and owned by
/// `token_program`, with `authority` as its owner. Rent comes from `payer`
/// after any pre-fund is drained to it (see [`create_or_allocate_account`]).
pub fn create_token_account<'a>(
    authority: &AccountInfo<'a>,
    payer: &AccountInfo<'a>,
    token_account: &AccountInfo<'a>,
    mint_account: &AccountInfo<'a>,
    system_program: &AccountInfo<'a>,
    token_program: &AccountInfo<'a>,
    signer_seeds: &[&[u8]],
) -> Result<()> {
    let space = {
        let mint_info = mint_account.to_account_info();
        if *mint_info.owner == token_2022::Token2022::id() {
            let mint_data = mint_info.try_borrow_data()?;
            let mint_state =
                StateWithExtensions::<spl_token_2022::state::Mint>::unpack(&mint_data)?;
            let mint_extensions = mint_state.get_extension_types()?;
            let required_extensions =
                ExtensionType::get_required_init_account_extensions(&mint_extensions);
            ExtensionType::try_calculate_account_len::<spl_token_2022::state::Account>(
                &required_extensions,
            )?
        } else {
            TokenAccount::LEN
        }
    };
    create_or_allocate_account(
        token_program.key,
        payer.to_account_info(),
        system_program.to_account_info(),
        token_account.to_account_info(),
        signer_seeds,
        space,
    )?;
    initialize_account3(CpiContext::new(
        token_program.to_account_info(),
        InitializeAccount3 {
            account: token_account.to_account_info(),
            mint: mint_account.to_account_info(),
            authority: authority.to_account_info(),
        },
    ))
}

/// Create the PDA `target_account` (`signer_seeds`) with `space` bytes, owned
/// by `program_id`, at exactly its rent-exempt minimum paid by `payer`.
///
/// Pre-fund immunity: the target is a derivable, still-uninitialized,
/// system-owned PDA, so anyone can `system_program::transfer` lamports to it
/// before pool creation. For a NATIVE (wSOL) vault that surplus would be
/// wrapped into the tradeable `amount` by `initialize_account3` and inflate the
/// opening price. Any pre-existing lamports are therefore swept back to the
/// payer (the escape_curve `curve_vault`, signed by THIS account's PDA seeds)
/// first, so the account is created FRESH at exactly the rent-exempt minimum →
/// `amount = 0`, and the caller's seed transfer is the only liquidity. The
/// escape_curve graduation caller snapshots each of these accounts (both
/// vaults and the pool state) and quarantines the drained surplus in
/// curve_vault (it is NOT re-swept into the pool). The Anchor-`init` accounts
/// (`lp_mint` / `caller_lp_token`) do not pass through here; a pre-fund there
/// only reduces the curve-paid rent top-up, so the caller quarantines just that
/// rent subsidy (`min(pre-fund, actual rent)`).
pub fn create_or_allocate_account<'a>(
    program_id: &Pubkey,
    payer: AccountInfo<'a>,
    system_program: AccountInfo<'a>,
    target_account: AccountInfo<'a>,
    signer_seeds: &[&[u8]],
    space: usize,
) -> Result<()> {
    let prefund = target_account.lamports();
    if prefund > 0 {
        system_program::transfer(
            CpiContext::new(
                system_program.clone(),
                system_program::Transfer {
                    from: target_account.clone(),
                    to: payer.clone(),
                },
            )
            .with_signer(&[signer_seeds]),
            prefund,
        )?;
    }

    let space_u64 = u64::try_from(space).map_err(|_| error!(ErrorCode::MathOverflow))?;
    system_program::create_account(
        CpiContext::new(
            system_program,
            system_program::CreateAccount {
                from: payer,
                to: target_account,
            },
        )
        .with_signer(&[signer_seeds]),
        Rent::get()?.minimum_balance(space),
        space_u64,
        program_id,
    )
}
