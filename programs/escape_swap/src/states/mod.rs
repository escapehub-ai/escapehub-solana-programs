pub mod pool;
pub use pool::*;

pub mod events;
pub use events::*;

pub mod global_config;
pub use global_config::*;

pub mod curve_pause;
pub use curve_pause::*;

use crate::error::ErrorCode;
use anchor_lang::prelude::*;

/// `account`'s data, once the account is exactly the size this program
/// allocates for its type: the discriminator and `T`'s fields at their maximum
/// (`AccountSizeMismatch` otherwise).
///
/// Every context that loads the [`GlobalConfig`] takes the `bump` of its seeds
/// constraint through here (`bump = exact_size(&global_config)?.bump`), so an
/// account of any other size is refused before its address is verified or any
/// of its fields is used, whatever its bytes hold. The swap context holds a
/// pool to [`PoolState::LEN`] with a constraint checked before the pool is
/// loaded.
pub fn exact_size<'a, T>(account: &'a Account<'_, T>) -> Result<&'a T>
where
    T: AccountSerialize + AccountDeserialize + Discriminator + Space + Clone,
{
    let info: &AccountInfo = account.as_ref();
    require_eq!(
        info.data_len(),
        T::DISCRIMINATOR.len() + T::INIT_SPACE,
        ErrorCode::AccountSizeMismatch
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

    fn config() -> GlobalConfig {
        GlobalConfig {
            admin: Pubkey::new_unique(),
            curve_global_config: derive_curve_global_config(),
            bump: 251,
            pending_admin: None,
            fee_tiers: vec![FeeTier {
                market_cap_lower_quote_units: 0,
                market_cap_upper_quote_units: u64::MAX,
                creator_fee_cbps: 3_000,
                protocol_fee_cbps: 9_000,
                lp_fee_cbps: 2_000,
            }],
            protocol_treasuries: vec![Pubkey::new_unique()],
        }
    }

    /// Load a GlobalConfig serialized into `len` bytes (`Account::try_from`:
    /// owner, discriminator, Borsh prefix) and run the exact-size gate on it.
    fn gate(len: usize) -> Result<u8> {
        let mut data = Vec::new();
        config().try_serialize(&mut data).unwrap();
        data.resize(len, 0);
        let key = Pubkey::new_unique();
        let owner = crate::ID;
        let mut lamports = 1u64;
        let info = AccountInfo::new(&key, false, false, &mut lamports, &mut data, &owner, false, 0);
        let account = Account::<GlobalConfig>::try_from(&info)?;
        Ok(exact_size(&account)?.bump)
    }

    /// The GlobalConfig is loaded at exactly [`GlobalConfig::LEN`]: one byte
    /// more or less, and the 2,485-byte size of the earlier layout, are refused
    /// although each buffer starts with a valid serialization.
    #[test]
    fn exact_size_refuses_every_other_size() {
        assert_eq!(gate(GlobalConfig::LEN).unwrap(), 251);
        for len in [GlobalConfig::LEN - 1, GlobalConfig::LEN + 1, 2_485] {
            assert_eq!(
                err_code(gate(len).unwrap_err()),
                err_code(ErrorCode::AccountSizeMismatch.into()),
                "{len} bytes"
            );
        }
    }
}
