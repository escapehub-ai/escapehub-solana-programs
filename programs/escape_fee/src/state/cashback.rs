use anchor_lang::prelude::*;

/// First seed of a [`UserCashbackAccumulator`] PDA:
/// `[b"user_cashback", user]`.
pub const USER_CASHBACK_SEED: &[u8] = b"user_cashback";

/// Per-user, cross-phase cashback accumulator (Cashback mode). ONE per user, shared by
/// the bonding curve and EscapeSwap. Holds cashback SOL as a data-bearing,
/// program-owned PDA; the `accrued`/`claimed` counters are authoritative.
///
/// Raw lamports may exceed `rent_floor + (accrued - claimed)` via prefund
/// grief, which is harmless: payout is governed by `accrued - claimed`
/// (fail-closed `checked_sub`), never by the raw lamport balance.
///
/// PDA seeds: ["user_cashback", user] ([`USER_CASHBACK_SEED`])
///
/// **No close instruction exists, by design** — once initialized the account
/// lives forever (cashback identity is permanent). This is the actual reinit-
/// attack mitigation: with no close, the discriminator can never
/// be cleared, so `deposit_fee`'s lazy-init branch can never re-fire to coerce a
/// fresh accumulator with an attacker-chosen `user`. Any close path MUST
/// re-evaluate this invariant.
///
/// Account layout (8-byte discriminator first): user @8, accrued @40,
/// claimed @48, initialized @56, bump @57 — 58 bytes
/// ([`UserCashbackAccumulator::LEN`], the only size `claim_cashback` and
/// `deposit_fee` accept).
#[account]
#[derive(InitSpace)]
pub struct UserCashbackAccumulator {
    /// The user this accumulator credits (has_one on claim_cashback).
    pub user: Pubkey,
    /// Total cashback ever credited (lamports).
    pub accrued: u64,
    /// Total cashback ever paid out (lamports).
    pub claimed: u64,
    /// Reinit guard for `deposit_fee`'s lazy init — set true on first init, never reset.
    pub initialized: bool,
    /// PDA bump seed.
    pub bump: u8,
}

impl UserCashbackAccumulator {
    /// Account size: the discriminator and the fields.
    pub const LEN: usize = Self::DISCRIMINATOR.len() + Self::INIT_SPACE;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned for off-chain decoders (offsets in the type doc).
    #[test]
    fn layout_is_pinned() {
        assert_eq!(UserCashbackAccumulator::INIT_SPACE, 50);
        assert_eq!(UserCashbackAccumulator::LEN, 58);
        let acc = UserCashbackAccumulator {
            user: Pubkey::new_from_array([1; 32]),
            accrued: 11,
            claimed: 4,
            initialized: true,
            bump: 3,
        };
        let mut data = Vec::new();
        acc.try_serialize(&mut data).unwrap();
        assert_eq!(data.len(), 58);
        assert_eq!(&data[8..40], &[1; 32]);
        assert_eq!(&data[40..48], &11u64.to_le_bytes());
        assert_eq!(&data[48..56], &4u64.to_le_bytes());
        assert_eq!(&data[56..58], &[1, 3]);
    }
}
