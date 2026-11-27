use anchor_lang::prelude::*;

use crate::errors::EscapeFeeError;

/// Seed of the [`FeeRouterConfig`] PDA: `[b"fee_router"]`. escape_curve's
/// deployment gate derives the same account from it.
pub const FEE_ROUTER_CONFIG_SEED: &[u8] = b"fee_router";

/// Which of the two fixed caller programs a fee deposit / routing-config
/// creation comes from. Serialized as a single `u8` (EscapeCurve = 0,
/// EscapeSwap = 1) inside `CreatorFeeDeposited.source`.
///
/// It is resolved from the signing `cpi_authority` (`FeeRouterConfig::
/// caller_source`), never trusted from the caller: a `cpi_authority` PDA can be
/// made a signer only by the program it derives from.
#[derive(
    AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace,
)]
pub enum DepositSource {
    /// The bonding-curve program (escape_curve) — the only source permitted to
    /// create per-coin routing configs.
    EscapeCurve,
    /// The post-graduation pool program (EscapeSwap) — deposit-only.
    EscapeSwap,
}

/// Singleton fee-router configuration: the two caller authorities fixed at
/// deployment.
/// PDA seeds: ["fee_router"] ([`FEE_ROUTER_CONFIG_SEED`])
///
/// The caller authorities are escape_curve's and EscapeSwap's `cpi_authority`
/// PDAs, derived by `initialize_fee_router_config` from the compile-time
/// program ids in `crate::program_ids`. No instruction writes them afterwards,
/// so the set of programs that can create routing configs or deposit creator
/// fees is fixed for the life of the deployment. The config names no admin and
/// carries no claim pause: no key holds a role over it.
///
/// Account layout (8-byte discriminator first): escape_curve_cpi_authority @8,
/// escape_swap_cpi_authority @40, bump @72 — 73 bytes ([`FeeRouterConfig::LEN`],
/// the only size every context loads it at: `crate::state::exact_size`).
#[account]
#[derive(InitSpace)]
pub struct FeeRouterConfig {
    /// escape_curve's `cpi_authority` PDA (source `EscapeCurve`).
    pub escape_curve_cpi_authority: Pubkey,
    /// EscapeSwap's `cpi_authority` PDA (source `EscapeSwap`).
    pub escape_swap_cpi_authority: Pubkey,
    /// PDA bump seed.
    pub bump: u8,
}

impl FeeRouterConfig {
    /// Account size: the discriminator and the fields.
    pub const LEN: usize = Self::DISCRIMINATOR.len() + Self::INIT_SPACE;

    /// The source of a fee-routing CPI signed by `caller` — the calling
    /// program's `cpi_authority` PDA. Any key other than the two fixed caller
    /// authorities fails closed with `CallerNotAllowlisted`.
    pub fn caller_source(&self, caller: &Pubkey) -> Result<DepositSource> {
        if *caller == self.escape_curve_cpi_authority {
            Ok(DepositSource::EscapeCurve)
        } else if *caller == self.escape_swap_cpi_authority {
            Ok(DepositSource::EscapeSwap)
        } else {
            err!(EscapeFeeError::CallerNotAllowlisted)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(curve: Pubkey, swap: Pubkey) -> FeeRouterConfig {
        FeeRouterConfig {
            escape_curve_cpi_authority: curve,
            escape_swap_cpi_authority: swap,
            bump: 255,
        }
    }

    #[test]
    fn caller_source_resolves_only_the_two_fixed_callers() {
        let (curve, swap) = (Pubkey::new_unique(), Pubkey::new_unique());
        let cfg = config(curve, swap);
        assert!(matches!(cfg.caller_source(&curve), Ok(DepositSource::EscapeCurve)));
        assert!(matches!(cfg.caller_source(&swap), Ok(DepositSource::EscapeSwap)));
        // A caller program's id is not its `cpi_authority`.
        for stranger in [
            Pubkey::new_unique(),
            Pubkey::default(),
            crate::ESCAPE_CURVE_PROGRAM_ID,
            crate::ESCAPE_SWAP_PROGRAM_ID,
        ] {
            let Err(e) = cfg.caller_source(&stranger) else {
                panic!("an unknown caller must be refused");
            };
            assert_eq!(e, EscapeFeeError::CallerNotAllowlisted.into());
        }
    }

    /// Pinned for off-chain decoders (offsets in the type doc).
    #[test]
    fn layout_is_pinned() {
        assert_eq!(FeeRouterConfig::INIT_SPACE, 65);
        let cfg = FeeRouterConfig {
            escape_curve_cpi_authority: Pubkey::new_from_array([3; 32]),
            escape_swap_cpi_authority: Pubkey::new_from_array([4; 32]),
            bump: 9,
        };
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();
        assert_eq!(data.len(), 73);
        assert_eq!(data.len(), FeeRouterConfig::LEN);
        assert_eq!(&data[..8], FeeRouterConfig::DISCRIMINATOR);
        assert_eq!(&data[8..40], &[3; 32]);
        assert_eq!(&data[40..72], &[4; 32]);
        assert_eq!(data[72], 9);
    }

    /// `DepositSource` is Borsh-serialized as its variant index inside
    /// `CreatorFeeDeposited.source`; the Go/TS decoders pin these ordinals.
    #[test]
    fn deposit_source_borsh_ordinals() {
        assert_eq!(DepositSource::EscapeCurve.try_to_vec().unwrap(), vec![0u8]);
        assert_eq!(DepositSource::EscapeSwap.try_to_vec().unwrap(), vec![1u8]);
        assert!(matches!(
            DepositSource::try_from_slice(&[0u8]).unwrap(),
            DepositSource::EscapeCurve
        ));
        assert!(matches!(
            DepositSource::try_from_slice(&[1u8]).unwrap(),
            DepositSource::EscapeSwap
        ));
    }
}
