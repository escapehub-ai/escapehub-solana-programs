pub mod global_config;
pub mod bonding_curve;
pub mod whitelist;

pub use global_config::*;
pub use bonding_curve::*;
pub use whitelist::*;

use anchor_lang::prelude::*;

use crate::errors::EscapeCurveError;

/// Fails with `AccountSizeMismatch` unless `account`'s data is exactly `len`
/// bytes.
pub fn require_exact_size(account: &AccountInfo, len: usize) -> Result<()> {
    require_eq!(account.data_len(), len, EscapeCurveError::AccountSizeMismatch);
    Ok(())
}

/// `account`'s data, once the account is exactly the size this program
/// allocates for its type: the discriminator and `T`'s fields at their maximum
/// (`AccountSizeMismatch` otherwise).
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
    require_exact_size(account.as_ref(), T::DISCRIMINATOR.len() + T::INIT_SPACE)?;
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

    fn size_mismatch() -> u32 {
        err_code(EscapeCurveError::AccountSizeMismatch.into())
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
    fn gate<T>(data: &mut [u8]) -> Result<u8>
    where
        T: AccountSerialize + AccountDeserialize + Discriminator + Space + Owner + Clone,
        T: Bumped,
    {
        let key = Pubkey::new_unique();
        let owner = crate::ID;
        let mut lamports = 1u64;
        let info = AccountInfo::new(&key, false, false, &mut lamports, data, &owner, false, 0);
        let account = Account::<T>::try_from(&info)?;
        Ok(exact_size(&account)?.bump())
    }

    trait Bumped {
        fn bump(&self) -> u8;
    }
    impl Bumped for GlobalConfig {
        fn bump(&self) -> u8 {
            self.bump
        }
    }
    impl Bumped for BondingCurve {
        fn bump(&self) -> u8 {
            self.bump
        }
    }

    fn config() -> GlobalConfig {
        GlobalConfig {
            authority: Pubkey::new_unique(),
            pending_authority: Pubkey::default(),
            initial_token_supply: 1_000_000_000_000_000,
            initial_virtual_sol: 30_000_000_000,
            token_decimals: 6,
            paused: false,
            bump: 254,
            initial_virtual_token_reserves: 1_073_000_000_000_000,
            initial_real_token_reserves: 793_100_000_000_000,
            lp_reserve_tokens: 206_900_000_000_000,
            protocol_treasuries: vec![Pubkey::new_unique()],
        }
    }

    fn curve() -> BondingCurve {
        BondingCurve {
            token_mint: Pubkey::new_unique(),
            creator: Pubkey::new_unique(),
            sol_reserve: 1,
            token_reserve: 2,
            virtual_sol_reserve: 3,
            virtual_token_reserve: 4,
            is_graduated: false,
            bump: 253,
            curve_vault_bump: 252,
            lp_reserve_tokens: 5,
            whitelist_mode: 0,
            protocol_fee_bps: 70,
            creator_fee_bps: 50,
        }
    }

    #[test]
    fn exact_size_accepts_exactly_the_allocated_size() {
        assert_eq!(gate::<GlobalConfig>(&mut account_data(&config(), GlobalConfig::LEN)).unwrap(), 254);
        assert_eq!(gate::<BondingCurve>(&mut account_data(&curve(), BondingCurve::LEN)).unwrap(), 253);
    }

    /// A data prefix that deserializes as a valid account of the type is still
    /// refused at any other size — one byte more or less, or the 696-byte
    /// GlobalConfig and 252-byte BondingCurve sizes of the earlier layouts.
    #[test]
    fn exact_size_refuses_every_other_size() {
        for len in [GlobalConfig::LEN - 1, GlobalConfig::LEN + 1, 696] {
            let e = gate::<GlobalConfig>(&mut account_data(&config(), len)).unwrap_err();
            assert_eq!(err_code(e), size_mismatch(), "GlobalConfig of {len} bytes");
        }
        for len in [BondingCurve::LEN + 1, BondingCurve::LEN + 32, 252] {
            let e = gate::<BondingCurve>(&mut account_data(&curve(), len)).unwrap_err();
            assert_eq!(err_code(e), size_mismatch(), "BondingCurve of {len} bytes");
        }
    }

    #[test]
    fn require_exact_size_compares_the_data_length() {
        let key = Pubkey::new_unique();
        let owner = crate::ID;
        let (mut lamports, mut data) = (1u64, vec![0u8; 10]);
        let info = AccountInfo::new(&key, false, false, &mut lamports, &mut data, &owner, false, 0);
        require_exact_size(&info, 10).unwrap();
        for len in [0, 9, 11] {
            assert_eq!(err_code(require_exact_size(&info, len).unwrap_err()), size_mismatch());
        }
    }
}
