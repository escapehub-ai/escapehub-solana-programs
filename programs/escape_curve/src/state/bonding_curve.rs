use anchor_lang::prelude::*;

use crate::fees::{curve_trade_fee, CurveTradeFee};

/// BondingCurve PDA — stores per-token bonding curve state.
/// Seeds: ["bonding-curve", token_mint.key()]
///
/// This account tracks the real and virtual reserves for the constant-product
/// bonding curve formula, the coin's own trade-fee rates, and the terminal
/// `is_graduated` flag. The curve-vault bump is stored here to avoid
/// re-derivation in downstream instructions (buy, sell — and the atomic
/// graduation folded into the curve-completing buy).
///
/// Account layout (8-byte discriminator first): token_mint @8, creator @40,
/// sol_reserve @72, token_reserve @80, virtual_sol_reserve @88,
/// virtual_token_reserve @96, is_graduated @104, bump @105,
/// curve_vault_bump @106, lp_reserve_tokens @107, whitelist_mode @115,
/// protocol_fee_bps @116, creator_fee_bps @118 — 120 bytes
/// ([`BondingCurve::LEN`], the only size every context loads it at:
/// `crate::state::exact_size`). Pinned by
/// `tests::bonding_curve_layout_is_pinned`.
#[account]
#[derive(InitSpace)]
pub struct BondingCurve {
    /// The SPL Token-2022 mint for this token.
    pub token_mint: Pubkey,

    /// Creator wallet address.
    pub creator: Pubkey,

    /// Tracked real SOL reserve (lamports): exactly the SOL trading moved into
    /// the curve vault. The vault also holds its rent floor (funded when the
    /// coin is created) and any external dust — neither is ever counted here.
    pub sol_reserve: u64,

    /// Real (sellable) token reserve in the token vault (base units).
    pub token_reserve: u64,

    /// Virtual SOL reserve for the constant-product formula (lamports).
    /// Starts at the configured `initial_virtual_sol` to set the initial price.
    pub virtual_sol_reserve: u64,

    /// Virtual token reserve for the constant-product formula (base units).
    /// Starts at the configured `initial_virtual_token_reserves`.
    pub virtual_token_reserve: u64,

    /// Terminal flag (atomic graduation). Set true in the SAME transaction that drains
    /// the curve's real token reserve to zero — the buy that graduates the
    /// coin (a creator's initial buy included) also creates the EscapeSwap
    /// pool, seeds it, mints and burns LP, all atomically. There is no
    /// separate `migrate` instruction and no graduated-but-unmigrated limbo
    /// state: once this flag is set the canonical pool exists and trading
    /// routes to the AMM.
    /// The curve PDA persists as a historical record; buys/sells fail closed
    /// against it (`AlreadyGraduated`).
    pub is_graduated: bool,

    /// PDA bump seed.
    pub bump: u8,

    /// CurveVault (SOL) PDA bump seed — stored to avoid re-derivation.
    pub curve_vault_bump: u8,

    /// Tokens held aside for LP seeding at graduation (base units).
    /// Pump.fun parity: at create time, the curve mints the full
    /// `GlobalConfig.initial_token_supply` to `token_vault` but only
    /// `token_reserve = initial_real_token_reserves` of those tokens are
    /// sellable on the curve. The remaining `lp_reserve_tokens` sit untouched
    /// in `token_vault` during the curve phase and are deposited into the
    /// EscapeSwap pool by the atomic graduation folded into the
    /// curve-completing buy.
    /// Invariant: `token_reserve + lp_reserve_tokens ==
    /// GlobalConfig.initial_token_supply` AT CREATE TIME; during buys, only
    /// `token_reserve` decreases.
    pub lp_reserve_tokens: u64,

    /// Buy-whitelist gate mode for this coin's bonding-curve phase. One of
    /// [`WHITELIST_MODE_OFF`](crate::state::WHITELIST_MODE_OFF) /
    /// [`WHITELIST_MODE_GATED`](crate::state::WHITELIST_MODE_GATED) /
    /// [`WHITELIST_MODE_OPENED`](crate::state::WHITELIST_MODE_OPENED).
    ///
    /// This is the AUTHORITATIVE, un-bypassable "is this coin gated?" flag that
    /// `buy` reads. It lives on the always-loaded curve (not on the optional
    /// [`Whitelist`](crate::state::Whitelist) PDA) so a third-party buy tx that
    /// simply omits the whitelist account cannot skip the gate.
    pub whitelist_mode: u8,

    /// This coin's bonding-curve protocol fee (basis points), copied from
    /// [`CURVE_PROTOCOL_FEE_BPS`](crate::fees::CURVE_PROTOCOL_FEE_BPS) at
    /// `create` and never written again.
    pub protocol_fee_bps: u16,

    /// This coin's bonding-curve creator fee (basis points), copied from
    /// [`CURVE_CREATOR_FEE_BPS`](crate::fees::CURVE_CREATOR_FEE_BPS) at
    /// `create` and never written again.
    pub creator_fee_bps: u16,
}

impl BondingCurve {
    /// Account size: the discriminator and the fields.
    pub const LEN: usize = Self::DISCRIMINATOR.len() + Self::INIT_SPACE;

    /// The fee of a trade of `amount` lamports on this coin, at the coin's own
    /// stored rates.
    pub fn trade_fee(&self, amount: u64) -> Result<CurveTradeFee> {
        curve_trade_fee(amount, self.protocol_fee_bps, self.creator_fee_bps)
    }
}

// CurveVault PDA — holds SOL for the bonding curve: the tracked `sol_reserve`
// plus the permanent rent floor funded when the coin is created (never counted
// in the reserve).
// Seeds: ["curve-vault", token_mint.key()]
// This is a system-owned PDA, not a data account.
// SOL is transferred in/out via system_program::transfer with PDA signer seeds.
// See `crate::instructions::custody`.

// TokenVault — holds the token reserve for the bonding curve.
// The canonical Token-2022 associated token account of (bonding curve PDA,
// token_mint); every buy, sell and graduation binds to this exact address.
// Tokens are transferred out via token_2022::transfer_checked signed by the
// bonding curve PDA. See `crate::instructions::custody`.

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_lang::Discriminator;

    /// The account size and the serialized offsets that off-chain readers
    /// decode by fixed position (the off-chain transaction builder's decoder,
    /// a client's whitelist-mode read, the creation-cost rent). A field
    /// added, removed or reordered here moves these offsets.
    #[test]
    fn bonding_curve_layout_is_pinned() {
        assert_eq!(BondingCurve::INIT_SPACE, 112);

        let curve = BondingCurve {
            token_mint: Pubkey::new_unique(),
            creator: Pubkey::new_unique(),
            sol_reserve: 11,
            token_reserve: 22,
            virtual_sol_reserve: 33,
            virtual_token_reserve: 44,
            is_graduated: true,
            bump: 253,
            curve_vault_bump: 252,
            lp_reserve_tokens: 55,
            whitelist_mode: 2,
            protocol_fee_bps: 70,
            creator_fee_bps: 50,
        };
        let mut data = Vec::new();
        curve.try_serialize(&mut data).unwrap();

        let u64_at = |off: usize| u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        let u16_at = |off: usize| u16::from_le_bytes(data[off..off + 2].try_into().unwrap());
        assert_eq!(&data[..8], BondingCurve::DISCRIMINATOR);
        assert_eq!(&data[8..40], curve.token_mint.as_ref());
        assert_eq!(&data[40..72], curve.creator.as_ref());
        assert_eq!(u64_at(72), 11);
        assert_eq!(u64_at(80), 22);
        assert_eq!(u64_at(88), 33);
        assert_eq!(u64_at(96), 44);
        assert_eq!(data[104..107], [1, 253, 252]);
        assert_eq!(u64_at(107), 55);
        assert_eq!(data[115], 2);
        assert_eq!(u16_at(116), 70);
        assert_eq!(u16_at(118), 50);
        assert_eq!(data.len(), 120);
        assert_eq!(data.len(), 8 + BondingCurve::INIT_SPACE);
        assert_eq!(data.len(), BondingCurve::LEN);
    }

    #[test]
    fn trade_fee_uses_the_coins_stored_rates() {
        let mut curve = BondingCurve {
            token_mint: Pubkey::new_unique(),
            creator: Pubkey::new_unique(),
            sol_reserve: 0,
            token_reserve: 0,
            virtual_sol_reserve: 0,
            virtual_token_reserve: 0,
            is_graduated: false,
            bump: 0,
            curve_vault_bump: 0,
            lp_reserve_tokens: 0,
            whitelist_mode: 0,
            protocol_fee_bps: crate::fees::CURVE_PROTOCOL_FEE_BPS,
            creator_fee_bps: crate::fees::CURVE_CREATOR_FEE_BPS,
        };
        assert_eq!(
            curve.trade_fee(5_000_000).unwrap(),
            CurveTradeFee { protocol: 35_000, creator: 25_000 }
        );
        // The rates come from the coin's account, not from the program's
        // current constants.
        curve.protocol_fee_bps = 100;
        curve.creator_fee_bps = 30;
        assert_eq!(
            curve.trade_fee(5_000_000).unwrap(),
            CurveTradeFee { protocol: 50_000, creator: 15_000 }
        );
    }
}
