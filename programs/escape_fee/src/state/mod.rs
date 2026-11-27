pub mod allocations;
pub mod cashback;
pub mod fee_router_config;
pub mod fee_vault;
pub mod routing_config;

pub use allocations::*;
pub use cashback::*;
pub use fee_router_config::*;
pub use fee_vault::*;
pub use routing_config::*;

use anchor_lang::prelude::*;

use crate::errors::EscapeFeeError;

/// `account`'s data, once the account is exactly the size this program
/// allocates for its type: the discriminator and `T`'s fields at their maximum
/// (`AccountSizeMismatch` otherwise) — the size `deposit_fee` already requires
/// of the fee destinations it reads raw.
///
/// Every context that loads one of this program's stored accounts takes the
/// `bump` of its seeds constraint through here (`bump =
/// exact_size(&account)?.bump`), so an account of any other size is refused
/// before its address is verified or any of its fields is used, whatever its
/// bytes hold.
pub fn exact_size<'a, T>(account: &'a Account<'_, T>) -> Result<&'a T>
where
    T: AccountSerialize + AccountDeserialize + Discriminator + Space + Clone,
{
    let info: &AccountInfo = account.as_ref();
    require_eq!(
        info.data_len(),
        T::DISCRIMINATOR.len() + T::INIT_SPACE,
        EscapeFeeError::AccountSizeMismatch
    );
    Ok(&**account)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err_code(e: Error) -> u32 {
        match e {
            Error::AnchorError(ae) => ae.error_code_number,
            other => panic!("expected AnchorError, got {other:?}"),
        }
    }

    /// Serialized account data of `value`, allocated at `len` bytes.
    fn account_data<T: AccountSerialize>(value: &T, len: usize) -> Vec<u8> {
        let mut data = Vec::new();
        value.try_serialize(&mut data).unwrap();
        data.resize(len, 0);
        data
    }

    /// Load `data` as a `T` owned by this program (`Account::try_from`: owner,
    /// discriminator, Borsh prefix) and run the exact-size gate on it.
    fn gate<T>(data: &mut [u8]) -> Result<()>
    where
        T: AccountSerialize + AccountDeserialize + Discriminator + Space + Owner + Clone,
    {
        let key = Pubkey::new_unique();
        let owner = crate::ID;
        let mut lamports = 1u64;
        let info = AccountInfo::new(&key, false, false, &mut lamports, data, &owner, false, 0);
        let account = Account::<T>::try_from(&info)?;
        exact_size(&account).map(|_| ())
    }

    /// Accepted at exactly `len`; refused with `AccountSizeMismatch` at every
    /// size in `refused`, although each of those buffers starts with a valid
    /// serialization of `value`.
    fn pinned<T>(value: &T, len: usize, refused: &[usize])
    where
        T: AccountSerialize + AccountDeserialize + Discriminator + Space + Owner + Clone,
    {
        assert_eq!(T::DISCRIMINATOR.len() + T::INIT_SPACE, len);
        gate::<T>(&mut account_data(value, len)).unwrap();
        for &size in refused {
            let e = gate::<T>(&mut account_data(value, size)).unwrap_err();
            assert_eq!(
                err_code(e),
                err_code(EscapeFeeError::AccountSizeMismatch.into()),
                "{size} bytes"
            );
        }
    }

    /// Every stored type is loaded at exactly its allocated size: one byte
    /// more, and the sizes of the earlier layouts (FeeRouterConfig 677,
    /// RoutingConfig 171, FeeVault 886 and 89, UserCashbackAccumulator 90),
    /// are refused.
    #[test]
    fn exact_size_refuses_every_other_size() {
        pinned(
            &FeeRouterConfig {
                escape_curve_cpi_authority: Pubkey::new_unique(),
                escape_swap_cpi_authority: Pubkey::new_unique(),
                bump: 254,
            },
            FeeRouterConfig::LEN,
            &[FeeRouterConfig::LEN + 1, 677],
        );
        pinned(
            &RoutingConfig {
                mint: Pubkey::new_unique(),
                routing: CreatorFeeRouting::Sharing,
                fee_vault: Pubkey::new_unique(),
                bump: 255,
            },
            RoutingConfig::LEN,
            &[RoutingConfig::LEN + 1, 171],
        );
        // An empty vault (82 serialized bytes), so even the 89-byte size holds
        // a whole serialization.
        pinned(
            &FeeVault {
                token_mint: Pubkey::new_unique(),
                admin: Pubkey::new_unique(),
                frozen: false,
                allocations: Vec::new(),
                balances: Vec::new(),
                bump: 253,
            },
            FeeVault::LEN,
            &[FeeVault::LEN - 1, FeeVault::LEN + 1, 886, 89],
        );
        pinned(
            &UserCashbackAccumulator {
                user: Pubkey::new_unique(),
                accrued: 7,
                claimed: 3,
                initialized: true,
                bump: 252,
            },
            UserCashbackAccumulator::LEN,
            &[UserCashbackAccumulator::LEN + 1, 90],
        );
    }
}
