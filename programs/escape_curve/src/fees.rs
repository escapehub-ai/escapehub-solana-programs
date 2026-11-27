//! The bonding-curve trade fee.
//!
//! Every coin pays a flat 0.70% protocol fee and a flat 0.50% creator fee on
//! the SOL side of each bonding-curve buy and sell. The two rates are fixed
//! when the coin launches: `create` copies [`CURVE_PROTOCOL_FEE_BPS`] and
//! [`CURVE_CREATOR_FEE_BPS`] into the coin's own `BondingCurve`, and `buy` /
//! `sell` compute the fee from those stored values only (`BondingCurve::
//! trade_fee`). No account, configuration or admin instruction reaches the
//! computation and no instruction writes a coin's stored rates after `create`,
//! so no EscapeHub admin function can change an existing coin's fee; different
//! rates need a new canonical deployment.

use anchor_lang::prelude::*;

use crate::errors::EscapeCurveError;

/// Bonding-curve protocol fee, in basis points (0.70%), paid to an allowlisted
/// protocol treasury.
#[constant]
pub const CURVE_PROTOCOL_FEE_BPS: u16 = 70;

/// Bonding-curve creator fee, in basis points (0.50%), routed through escape_fee per
/// the coin's Cashback / Sharing choice (its RoutingConfig, fixed at creation).
#[constant]
pub const CURVE_CREATOR_FEE_BPS: u16 = 50;

/// Basis-point denominator: 10,000 bps = 100%.
pub const FEE_BPS_DENOMINATOR: u64 = 10_000;

// A fee can never consume the whole trade amount.
const _: () = assert!(
    (CURVE_PROTOCOL_FEE_BPS as u64) + (CURVE_CREATOR_FEE_BPS as u64) < FEE_BPS_DENOMINATOR,
    "the bonding-curve fee must stay below 100%"
);

/// The two portions of one trade's fee, in lamports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurveTradeFee {
    pub protocol: u64,
    pub creator: u64,
}

impl CurveTradeFee {
    /// protocol + creator.
    pub fn total(&self) -> Result<u64> {
        self.protocol
            .checked_add(self.creator)
            .ok_or_else(|| error!(EscapeCurveError::MathOverflow))
    }
}

/// The fee of a trade of `amount` lamports at the given rates: each portion is
/// `floor(amount × bps / 10,000)`, floored separately.
pub fn curve_trade_fee(amount: u64, protocol_bps: u16, creator_bps: u16) -> Result<CurveTradeFee> {
    Ok(CurveTradeFee {
        protocol: bps_of(amount, protocol_bps)?,
        creator: bps_of(amount, creator_bps)?,
    })
}

fn bps_of(amount: u64, bps: u16) -> Result<u64> {
    let portion = (amount as u128)
        .checked_mul(bps as u128)
        .and_then(|v| v.checked_div(FEE_BPS_DENOMINATOR as u128))
        .ok_or_else(|| error!(EscapeCurveError::MathOverflow))?;
    u64::try_from(portion).map_err(|_| error!(EscapeCurveError::MathOverflow))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fee(amount: u64) -> CurveTradeFee {
        curve_trade_fee(amount, CURVE_PROTOCOL_FEE_BPS, CURVE_CREATOR_FEE_BPS).unwrap()
    }

    #[test]
    fn rates_are_the_bonding_curve_fee_rates() {
        assert_eq!(CURVE_PROTOCOL_FEE_BPS, 70);
        assert_eq!(CURVE_CREATOR_FEE_BPS, 50);
    }

    #[test]
    fn each_portion_is_floored_separately() {
        assert_eq!(fee(5_000_000), CurveTradeFee { protocol: 35_000, creator: 25_000 });
        assert_eq!(fee(5_000_000).total().unwrap(), 60_000);
        // 199 × 70 / 10,000 = 1.393 → 1; 199 × 50 / 10,000 = 0.995 → 0.
        assert_eq!(fee(199), CurveTradeFee { protocol: 1, creator: 0 });
        assert_eq!(fee(0), CurveTradeFee { protocol: 0, creator: 0 });
        assert_eq!(fee(1_000_000_000), CurveTradeFee { protocol: 7_000_000, creator: 5_000_000 });
    }

    #[test]
    fn the_largest_amount_does_not_overflow() {
        let f = fee(u64::MAX);
        assert_eq!(f.protocol, ((u64::MAX as u128) * 70 / 10_000) as u64);
        assert_eq!(f.creator, ((u64::MAX as u128) * 50 / 10_000) as u64);
        assert!(f.total().unwrap() < u64::MAX);
    }

    #[test]
    fn the_rates_passed_in_are_the_rates_applied() {
        // The computation reads only its arguments — a coin's stored rates.
        assert_eq!(
            curve_trade_fee(1_000_000, 100, 0).unwrap(),
            CurveTradeFee { protocol: 10_000, creator: 0 }
        );
        assert_eq!(
            curve_trade_fee(1_000_000, 0, 25).unwrap(),
            CurveTradeFee { protocol: 0, creator: 2_500 }
        );
    }
}
