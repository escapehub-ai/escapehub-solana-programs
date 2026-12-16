//! The ONE Solana global stop, as EscapeSwap observes it.
//!
//! EscapeHub's Solana deployment is either running or globally stopped. The
//! single flag lives on escape_curve's GlobalConfig (`paused`, owned and
//! toggled by escape_curve): while it is set, creation, bonding-curve buys and
//! sells, graduation and every EscapeSwap swap stop together. EscapeSwap has no
//! pause of its own — both swap instructions read this flag through the
//! read-only `curve_global_config` account and refuse with `GloballyPaused`
//! while it is set. Pool creation needs no read: its only caller is the
//! graduating escape_curve buy, which itself refuses while stopped.
//!
//! escape_swap cannot depend on the escape_curve crate (escape_curve depends
//! on escape_swap), so the account is read by its pinned byte layout. The
//! constants below are that layout's contract; escape_curve pins its own
//! `GlobalConfig` seed, discriminator, size and `paused` offset against them
//! in a unit test, so a drift breaks escape_curve's tests rather than the
//! stop.
use crate::error::ErrorCode;
use anchor_lang::prelude::*;

/// Seed of escape_curve's GlobalConfig PDA (`[b"curve_config"]` under
/// `escape_fee::ESCAPE_CURVE_PROGRAM_ID`).
pub const CURVE_GLOBAL_CONFIG_SEED: &[u8] = b"curve_config";

/// Anchor account discriminator of escape_curve's `GlobalConfig`:
/// `sha256("account:GlobalConfig")[..8]`.
pub const CURVE_GLOBAL_CONFIG_DISCRIMINATOR: [u8; 8] =
    [0x95, 0x08, 0x9c, 0xca, 0xa0, 0xfc, 0xb0, 0xd9];

/// Byte offset (discriminator included) of escape_curve's
/// `GlobalConfig.paused` — a Borsh `bool`: 0 = running, 1 = globally stopped.
pub const CURVE_GLOBAL_CONFIG_PAUSED_OFFSET: usize = 89;

/// The size of escape_curve's GlobalConfig — the only size it is allocated
/// at, and the only size the global stop is read from.
pub const CURVE_GLOBAL_CONFIG_LEN: usize = 631;

/// escape_curve's GlobalConfig PDA, derived from the compile-time escape_curve
/// program id. Computed once by `initialize_global_config` and stored as
/// `GlobalConfig.curve_global_config`.
pub fn derive_curve_global_config() -> Pubkey {
    Pubkey::find_program_address(&[CURVE_GLOBAL_CONFIG_SEED], &escape_fee::ESCAPE_CURVE_PROGRAM_ID).0
}

/// Reads the global stop from `info`, which must be escape_curve's GlobalConfig:
/// the key must equal `expected_key` (the pinned PDA) and the owner must be
/// escape_curve (`CurveGlobalConfigMismatch` otherwise); the data must be
/// exactly [`CURVE_GLOBAL_CONFIG_LEN`] bytes, carry the GlobalConfig
/// discriminator and hold a valid Borsh bool at the flag's offset
/// (`InvalidCurveGlobalConfig` otherwise — fail closed: anything that is not a
/// clear "running" or "stopped" refuses the swap). Returns `true` while
/// globally stopped.
pub fn read_curve_paused(info: &AccountInfo, expected_key: &Pubkey) -> Result<bool> {
    require_keys_eq!(*info.key, *expected_key, ErrorCode::CurveGlobalConfigMismatch);
    require_keys_eq!(
        *info.owner,
        escape_fee::ESCAPE_CURVE_PROGRAM_ID,
        ErrorCode::CurveGlobalConfigMismatch
    );
    let data = info.try_borrow_data()?;
    require!(
        data.len() == CURVE_GLOBAL_CONFIG_LEN
            && data[..8] == CURVE_GLOBAL_CONFIG_DISCRIMINATOR,
        ErrorCode::InvalidCurveGlobalConfig
    );
    match data[CURVE_GLOBAL_CONFIG_PAUSED_OFFSET] {
        0 => Ok(false),
        1 => Ok(true),
        _ => err!(ErrorCode::InvalidCurveGlobalConfig),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_lang::Discriminator;

    fn err_of(r: Result<bool>) -> Error {
        match r {
            Ok(v) => panic!("expected an error, got Ok({v})"),
            Err(e) => e,
        }
    }

    fn read(key: &Pubkey, owner: &Pubkey, data: &mut [u8], expected: &Pubkey) -> Result<bool> {
        let mut lamports = 1u64;
        let info = AccountInfo::new(key, false, false, &mut lamports, data, owner, false, 0);
        read_curve_paused(&info, expected)
    }

    fn curve_config(paused: u8) -> Vec<u8> {
        let mut data = vec![0u8; CURVE_GLOBAL_CONFIG_LEN];
        data[..8].copy_from_slice(&CURVE_GLOBAL_CONFIG_DISCRIMINATOR);
        data[CURVE_GLOBAL_CONFIG_PAUSED_OFFSET] = paused;
        data
    }

    /// Anchor derives an account discriminator from the type NAME alone
    /// (`sha256("account:<Name>")[..8]`), so EscapeSwap's own `GlobalConfig`
    /// carries the very bytes escape_curve's `GlobalConfig` does.
    #[test]
    fn discriminator_is_the_anchor_global_config_discriminator() {
        assert_eq!(
            CURVE_GLOBAL_CONFIG_DISCRIMINATOR,
            <crate::states::GlobalConfig as Discriminator>::DISCRIMINATOR
        );
    }

    #[test]
    fn pda_derives_from_the_pinned_curve_program() {
        let (pda, _) = Pubkey::find_program_address(
            &[CURVE_GLOBAL_CONFIG_SEED],
            &escape_fee::ESCAPE_CURVE_PROGRAM_ID,
        );
        assert_eq!(derive_curve_global_config(), pda);
    }

    #[test]
    fn reads_running_and_stopped() {
        let key = derive_curve_global_config();
        let owner = escape_fee::ESCAPE_CURVE_PROGRAM_ID;
        assert!(!read(&key, &owner, &mut curve_config(0), &key).unwrap());
        assert!(read(&key, &owner, &mut curve_config(1), &key).unwrap());
    }

    #[test]
    fn fails_closed_on_anything_else() {
        let key = derive_curve_global_config();
        let owner = escape_fee::ESCAPE_CURVE_PROGRAM_ID;
        let mismatch: Error = ErrorCode::CurveGlobalConfigMismatch.into();
        let invalid: Error = ErrorCode::InvalidCurveGlobalConfig.into();

        // Wrong account (a look-alike at another address).
        let other = Pubkey::new_unique();
        assert_eq!(err_of(read(&other, &owner, &mut curve_config(0), &key)), mismatch);
        // Right address, wrong owner (EscapeSwap's own GlobalConfig shares the
        // discriminator, so the owner check is load-bearing).
        assert_eq!(err_of(read(&key, &crate::ID, &mut curve_config(0), &key)), mismatch);
        assert_eq!(
            err_of(read(&key, &anchor_lang::system_program::ID, &mut [], &key)),
            mismatch
        );
        // Any size but the GlobalConfig's: too short to hold the flag, holding
        // the flag but one byte short, one byte long, and the 696-byte size of
        // the earlier layout — each with a clear "running" flag byte.
        for len in [
            CURVE_GLOBAL_CONFIG_PAUSED_OFFSET,
            CURVE_GLOBAL_CONFIG_PAUSED_OFFSET + 1,
            CURVE_GLOBAL_CONFIG_LEN - 1,
            CURVE_GLOBAL_CONFIG_LEN + 1,
            696,
        ] {
            let mut sized = curve_config(0);
            sized.resize(len, 0);
            assert_eq!(err_of(read(&key, &owner, &mut sized, &key)), invalid, "{len} bytes");
        }
        // Wrong discriminator.
        let mut wrong_disc = curve_config(0);
        wrong_disc[0] ^= 0xff;
        assert_eq!(err_of(read(&key, &owner, &mut wrong_disc, &key)), invalid);
        // A flag byte that is not a Borsh bool.
        for byte in [2u8, 0x80, 0xff] {
            assert_eq!(err_of(read(&key, &owner, &mut curve_config(byte), &key)), invalid);
        }
    }
}
