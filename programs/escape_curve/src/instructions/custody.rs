//! The curve's two custody accounts.
//!
//! * `curve_vault` — the system-owned SOL PDA `["curve-vault", mint]`. It holds
//!   the curve's tracked SOL reserve (`BondingCurve::sol_reserve`) plus a
//!   permanent RENT FLOOR of `Rent::minimum_balance(0)` that the coin's payer
//!   funds when the coin is created — the creator in `create`, the first buyer
//!   in `create_staged_and_buy`. The floor is never part of `sol_reserve` nor
//!   of any curve math or graduation threshold: buys only add to the vault,
//!   sells pay out at most `sol_reserve`, and graduation retains the floor (see
//!   `graduate::sweepable_residual`). The vault is therefore rent-exempt from the
//!   moment the coin exists until after graduation, so no amount of external dust
//!   (one lamport included) and no tiny trade can ever leave it in a rent-paying
//!   state — which the runtime would refuse, bricking the trade or the graduation.
//! * `token_vault` — the curve's canonical Token-2022 reserve ATA of
//!   (bonding_curve PDA, mint). It is the only account the curve's tokens live in:
//!   `create` mints the supply into it and every buy, sell and graduation moves
//!   tokens through it, so each of them binds the passed account to this exact
//!   address. Every token movement is a `transfer_checked` at the coin mint's own
//!   decimals ([`coin_decimals`]).

use anchor_lang::prelude::*;
use anchor_spl::associated_token::get_associated_token_address_with_program_id;
use anchor_spl::token_2022::spl_token_2022::{extension::StateWithExtensions, state::Mint};

use crate::errors::EscapeCurveError;

/// The curve_vault rent floor: the rent-exempt minimum of a zero-data account.
pub fn curve_vault_rent_floor(rent: &Rent) -> u64 {
    rent.minimum_balance(0)
}

/// Fund the curve_vault rent floor from the coin's payer (the creator in
/// `create`, the first buyer in `create_staged_and_buy`). Always the full
/// floor, whatever the vault already holds: anything present before the coin
/// exists came from outside the curve and is external dust, which graduation
/// quarantines rather than counting as the floor or the reserve.
#[inline(never)]
pub fn fund_curve_vault_rent_floor<'info>(
    payer: &AccountInfo<'info>,
    curve_vault: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
) -> Result<()> {
    let floor = curve_vault_rent_floor(&Rent::get()?);
    anchor_lang::system_program::transfer(
        CpiContext::new(
            system_program.clone(),
            anchor_lang::system_program::Transfer {
                from: payer.clone(),
                to: curve_vault.clone(),
            },
        ),
        floor,
    )
}

/// The curve's canonical token_vault: the Token-2022 associated token account of
/// (`bonding_curve`, `token_mint`).
#[inline(never)]
pub fn canonical_token_vault(bonding_curve: &Pubkey, token_mint: &Pubkey) -> Pubkey {
    get_associated_token_address_with_program_id(bonding_curve, token_mint, &anchor_spl::token_2022::ID)
}

/// A coin's decimals: its own Token-2022 mint's. `create` gives the
/// mint the deployment's fixed `GlobalConfig.token_decimals`; a trade
/// reads the decimals from the mint, never from the configuration.
#[inline(never)]
pub fn coin_decimals(mint: &AccountInfo) -> Result<u8> {
    require_keys_eq!(*mint.owner, anchor_spl::token_2022::ID, EscapeCurveError::InvalidTokenMint);
    let data = mint.try_borrow_data()?;
    Ok(StateWithExtensions::<Mint>::unpack(&data)?.base.decimals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_spl::token_2022::spl_token_2022::extension::{
        metadata_pointer::MetadataPointer, BaseStateWithExtensionsMut, ExtensionType,
        StateWithExtensionsMut,
    };
    use anchor_lang::solana_program::program_option::COption;

    /// A Token-2022 mint with the MetadataPointer extension, as `create` lays
    /// it out before the metadata TLV.
    fn packed_mint(decimals: u8) -> Vec<u8> {
        let len = ExtensionType::try_calculate_account_len::<Mint>(&[ExtensionType::MetadataPointer]).unwrap();
        let mut data = vec![0u8; len];
        let mut state = StateWithExtensionsMut::<Mint>::unpack_uninitialized(&mut data).unwrap();
        state.init_extension::<MetadataPointer>(true).unwrap();
        state.base = Mint {
            mint_authority: COption::None,
            supply: 1_000_000_000_000_000,
            decimals,
            is_initialized: true,
            freeze_authority: COption::None,
        };
        state.pack_base();
        state.init_account_type().unwrap();
        data
    }

    fn decimals_of(owner: &Pubkey, data: &mut [u8]) -> Result<u8> {
        let key = Pubkey::new_unique();
        let mut lamports = 1u64;
        let info = AccountInfo::new(&key, false, false, &mut lamports, data, owner, false, 0);
        coin_decimals(&info)
    }

    #[test]
    fn coin_decimals_reads_the_mints_own_decimals() {
        for decimals in [0u8, 6, 9] {
            let mut data = packed_mint(decimals);
            assert_eq!(decimals_of(&anchor_spl::token_2022::ID, &mut data).unwrap(), decimals);
        }
    }

    #[test]
    fn coin_decimals_refuses_anything_but_a_token_2022_mint() {
        let mut data = packed_mint(6);
        assert_eq!(
            decimals_of(&anchor_spl::token::ID, &mut data).unwrap_err(),
            EscapeCurveError::InvalidTokenMint.into()
        );
        // Not a mint (too short) under the right owner.
        assert!(decimals_of(&anchor_spl::token_2022::ID, &mut [0u8; 40]).is_err());
    }

    #[test]
    fn rent_floor_is_the_zero_data_rent_exempt_minimum() {
        let rent = Rent::default();
        let floor = curve_vault_rent_floor(&rent);
        assert_eq!(floor, rent.minimum_balance(0));
        assert!(rent.is_exempt(floor, 0), "the floor itself is rent-exempt");
        assert!(!rent.is_exempt(floor - 1, 0), "one lamport less is not");
        // Current mainnet parameters: (128 bytes of overhead) × 3,480 × 2.
        assert_eq!(floor, 890_880);
    }

    #[test]
    fn canonical_token_vault_is_the_token_2022_ata_of_the_curve() {
        let curve = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let (expected, _) = Pubkey::find_program_address(
            &[curve.as_ref(), anchor_spl::token_2022::ID.as_ref(), mint.as_ref()],
            &anchor_spl::associated_token::ID,
        );
        assert_eq!(canonical_token_vault(&curve, &mint), expected);
        // Bound to the owner, the mint and the Token-2022 program.
        assert_ne!(canonical_token_vault(&Pubkey::new_unique(), &mint), expected);
        assert_ne!(canonical_token_vault(&curve, &Pubkey::new_unique()), expected);
        assert_ne!(
            get_associated_token_address_with_program_id(&curve, &mint, &anchor_spl::token::ID),
            expected
        );
    }
}
