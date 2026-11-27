//! Optional bonding-curve buy whitelist (fully on-chain address list).
//!
//! Two pieces cooperate to make the gate un-bypassable:
//!
//! 1. **`whitelist_mode` byte on the always-present
//!    [`BondingCurve`](crate::state::BondingCurve)**. This is the AUTHORITATIVE
//!    "is this coin gated?" flag that `buy` reads. It lives on the curve — NOT on
//!    the optional [`Whitelist`] PDA — precisely because a third-party tx builder
//!    (anyone may build a buy) could otherwise omit the optional PDA account and the
//!    gate would silently never run. The curve is loaded on every buy
//!    regardless, so the mode read is free and cannot be dropped.
//!
//! 2. **Per-coin [`Whitelist`] PDA** holding the plain `Vec<Pubkey>`. Created
//!    ONLY for whitelisted coins (non-whitelisted coins have no such account and
//!    pay no rent for one). The list is public on-chain data (full
//!    transparency; the indexer reads it directly). On a gated buy the PDA is
//!    passed READ-ONLY and scanned linearly; the buyer supplies nothing else.

use anchor_lang::prelude::*;

/// No whitelist — an ordinary public coin. No [`Whitelist`] PDA exists.
pub const WHITELIST_MODE_OFF: u8 = 0;
/// Whitelist enforced on buys. A whitelisted coin is `Gated` from birth (there is
/// never a public window a sniper could use).
pub const WHITELIST_MODE_GATED: u8 = 1;
/// The creator opened the coin to the public — permanent and one-way, never
/// re-locked. The buy gate no longer applies and the [`Whitelist`] PDA may be
/// closed (rent → creator).
pub const WHITELIST_MODE_OPENED: u8 = 2;

/// Per-coin buy-whitelist PDA. Seeds: `["whitelist", token_mint]`.
///
/// The address list is an **unbounded** `Vec<Pubkey>` — the account is sized at
/// creation from the inline list length via [`Whitelist::space_for`], NOT via
/// `#[max_len]`/`InitSpace`. The only on-chain cap is the creation-transaction
/// packet budget; the product cap is enforced by first-party clients only,
/// so there is deliberately no hardcoded maximum in the program.
///
/// Account layout: discriminator @0, token_mint @8, creator @40, bump @72,
/// addresses @73 (u32 length) with entries from @77 — `77 + 32 n` bytes, the
/// only size every reader accepts for a list of `n`
/// ([`Whitelist::exact_address_count`]).
#[account]
pub struct Whitelist {
    /// The coin this whitelist gates. Redundant with the PDA seeds (which already
    /// bind it to the mint) — kept for defense-in-depth and indexer convenience.
    pub token_mint: Pubkey,

    /// Creator wallet. Rent payer at creation and the sole close destination:
    /// [`close_whitelist`](crate::instructions) returns the rent here once the
    /// gate is moot (opened to the public or graduated).
    pub creator: Pubkey,

    /// PDA bump seed.
    pub bump: u8,

    /// Authorized buyer addresses. Plain on-chain data (full transparency).
    ///
    /// The program does NOT dedupe this list or reject the creator's own address
    /// (the creator is auto-exempt via the curve, so including them only wastes a
    /// slot) — deduping and dropping the creator is a client-side concern.
    /// Duplicates have no security or correctness impact on-chain.
    pub addresses: Vec<Pubkey>,
}

impl Whitelist {
    /// Fixed (non-`Vec`) portion of the account, **including** the 8-byte Anchor
    /// discriminator: disc(8) + token_mint(32) + creator(32) + bump(1) = 73.
    pub const FIXED_LEN: usize = 8 + 32 + 32 + 1;

    /// Total account bytes required to store `n` addresses:
    /// `FIXED_LEN + 4 (Borsh Vec length prefix) + 32 * n`.
    ///
    /// Passed as the Anchor `init` `space` for the whitelist PDA — the account is
    /// sized exactly to the inline list, never to a hardcoded maximum.
    pub const fn space_for(n: usize) -> usize {
        Self::FIXED_LEN + 4 + 32 * n
    }

    /// Byte offset of `token_mint` in the account data (after the discriminator).
    pub const TOKEN_MINT_OFFSET: usize = 8;
    /// Byte offset of `creator`.
    pub const CREATOR_OFFSET: usize = Self::TOKEN_MINT_OFFSET + 32;
    /// Byte offset of `bump` (right after `creator`).
    pub const BUMP_OFFSET: usize = Self::CREATOR_OFFSET + 32;
    /// Byte offset of the Borsh `u32` length prefix of `addresses`.
    pub const LEN_OFFSET: usize = Self::FIXED_LEN;
    /// Byte offset of the first stored address.
    pub const ADDRESSES_OFFSET: usize = Self::FIXED_LEN + 4;

    /// Read the fixed header of a Whitelist account IN PLACE — no copy of the
    /// address list. Performs the checks `Account<Whitelist>` would (owner =
    /// this program, 8-byte discriminator), with the same Anchor error codes,
    /// then requires the exact size of the stored list
    /// ([`Whitelist::exact_address_count`], `AccountSizeMismatch`), so
    /// instructions that only need the header (`close_whitelist`,
    /// `open_and_close_whitelist`) never deserialize the O(N) list onto the
    /// program's fixed 32 KiB, never-freeing bump heap.
    pub fn read_header(info: &AccountInfo) -> Result<WhitelistHeader> {
        use anchor_lang::error::ErrorCode;
        // Same checks, order and codes as `Account<Whitelist>::try_from`.
        if *info.owner == anchor_lang::system_program::ID && info.lamports() == 0 {
            return err!(ErrorCode::AccountNotInitialized);
        }
        require_keys_eq!(*info.owner, crate::ID, ErrorCode::AccountOwnedByWrongProgram);
        let data = info.try_borrow_data()?;
        let header = Self::parse_header(&data)?;
        Self::exact_address_count(&data)?;
        Ok(header)
    }

    /// The number of addresses raw Whitelist data stores, once the data is
    /// exactly [`Whitelist::space_for`] that many — the only size `create`
    /// allocates for the list (`AccountSizeMismatch` otherwise, including data
    /// too short to carry the length prefix).
    pub fn exact_address_count(data: &[u8]) -> Result<usize> {
        use crate::errors::EscapeCurveError;
        let prefix = data
            .get(Self::LEN_OFFSET..Self::ADDRESSES_OFFSET)
            .ok_or(EscapeCurveError::AccountSizeMismatch)?;
        let mut len = [0u8; 4];
        len.copy_from_slice(prefix);
        let count = u32::from_le_bytes(len) as usize;
        let size = count
            .checked_mul(32)
            .and_then(|bytes| bytes.checked_add(Self::ADDRESSES_OFFSET));
        require!(size == Some(data.len()), EscapeCurveError::AccountSizeMismatch);
        Ok(count)
    }

    /// The header fields of raw Whitelist account data (discriminator-checked).
    pub fn parse_header(data: &[u8]) -> Result<WhitelistHeader> {
        use anchor_lang::error::ErrorCode;
        require!(data.len() >= Self::TOKEN_MINT_OFFSET, ErrorCode::AccountDiscriminatorNotFound);
        require!(
            &data[..Self::TOKEN_MINT_OFFSET] == <Self as anchor_lang::Discriminator>::DISCRIMINATOR,
            ErrorCode::AccountDiscriminatorMismatch
        );
        require!(data.len() >= Self::ADDRESSES_OFFSET, ErrorCode::AccountDidNotDeserialize);
        let key_at = |offset: usize| {
            let mut k = [0u8; 32];
            k.copy_from_slice(&data[offset..offset + 32]);
            Pubkey::new_from_array(k)
        };
        Ok(WhitelistHeader {
            token_mint: key_at(Self::TOKEN_MINT_OFFSET),
            creator: key_at(Self::CREATOR_OFFSET),
            bump: data[Self::BUMP_OFFSET],
        })
    }

    /// The stored PDA bump, for the `bump = …` seeds constraint of the
    /// header-only whitelist instructions (owner-, discriminator- and
    /// size-checked: [`Whitelist::read_header`]).
    pub fn stored_bump(info: &AccountInfo) -> Result<u8> {
        Ok(Self::read_header(info)?.bump)
    }

    /// Zero-copy membership check over a Whitelist account's RAW data — the gated
    /// buy's hot path. Deserializing `Account<Whitelist>` would copy the whole
    /// `Vec<Pubkey>` onto the program's fixed 32 KiB, never-freeing bump heap on
    /// every gated buy (heap and CU O(N)); this verifies the discriminator and
    /// the stored mint binding (`WhitelistModeInvalid`) and the exact size of
    /// the stored list (`AccountSizeMismatch`) in place, and scans the 32-byte
    /// entries directly out of the account data (heap O(1)). Fails closed on any
    /// malformed layout. Creator-exemption is handled by the caller against
    /// `bonding_curve.creator` (the creator is never required to appear in this
    /// list).
    pub fn raw_is_member(data: &[u8], mint: &Pubkey, candidate: &Pubkey) -> Result<bool> {
        use crate::errors::EscapeCurveError;
        let header = Self::parse_header(data)
            .map_err(|_| error!(EscapeCurveError::WhitelistModeInvalid))?;
        require_keys_eq!(header.token_mint, *mint, EscapeCurveError::WhitelistModeInvalid);
        Self::exact_address_count(data)?;
        let needle = candidate.as_ref();
        Ok(data[Self::ADDRESSES_OFFSET..].chunks_exact(32).any(|entry| entry == needle))
    }
}

/// The fixed-size header of a [`Whitelist`] account, read without touching the
/// address list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhitelistHeader {
    pub token_mint: Pubkey,
    pub creator: Pubkey,
    pub bump: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account_bytes(mint: Pubkey, creator: Pubkey, bump: u8, addresses: Vec<Pubkey>) -> Vec<u8> {
        let wl = Whitelist { token_mint: mint, creator, bump, addresses };
        let mut out = Vec::new();
        wl.try_serialize(&mut out).unwrap();
        out
    }

    #[test]
    fn header_offsets_match_the_borsh_layout() {
        assert_eq!(
            (Whitelist::FIXED_LEN, Whitelist::BUMP_OFFSET, Whitelist::LEN_OFFSET, Whitelist::ADDRESSES_OFFSET),
            (73, 72, 73, 77)
        );
        assert_eq!(Whitelist::space_for(80), 77 + 32 * 80);
        let (mint, creator) = (Pubkey::new_unique(), Pubkey::new_unique());
        for n in [0usize, 1, 104] {
            let list: Vec<Pubkey> = (0..n).map(|_| Pubkey::new_unique()).collect();
            let data = account_bytes(mint, creator, 253, list.clone());
            assert_eq!(data.len(), Whitelist::space_for(n));
            assert_eq!(&data[..8], <Whitelist as anchor_lang::Discriminator>::DISCRIMINATOR);
            assert_eq!(&data[8..40], mint.as_ref());
            assert_eq!(&data[40..72], creator.as_ref());
            assert_eq!(data[72], 253);
            let h = Whitelist::parse_header(&data).unwrap();
            assert_eq!(h, WhitelistHeader { token_mint: mint, creator, bump: 253 });
            assert_eq!(
                u32::from_le_bytes(data[Whitelist::LEN_OFFSET..Whitelist::ADDRESSES_OFFSET].try_into().unwrap()),
                n as u32
            );
            if let Some(first) = list.first() {
                assert_eq!(&data[77..109], first.as_ref());
            }
        }
    }

    #[test]
    fn parse_header_fails_closed() {
        let data = account_bytes(Pubkey::new_unique(), Pubkey::new_unique(), 1, vec![]);
        assert!(Whitelist::parse_header(&data[..Whitelist::ADDRESSES_OFFSET - 1]).is_err());
        let mut bad_disc = data;
        bad_disc[0] ^= 1;
        assert!(Whitelist::parse_header(&bad_disc).is_err());
    }

    #[test]
    fn raw_is_member_matches_layout() {
        let mint = Pubkey::new_unique();
        let list: Vec<Pubkey> = (0..70).map(|_| Pubkey::new_unique()).collect();
        let data = account_bytes(mint, Pubkey::new_unique(), 254, list.clone());
        for k in &list {
            assert!(Whitelist::raw_is_member(&data, &mint, k).unwrap());
        }
        assert!(!Whitelist::raw_is_member(&data, &mint, &Pubkey::new_unique()).unwrap());
        // wrong mint binding, truncated data, a lying length prefix and a wrong
        // discriminator all fail closed
        assert!(Whitelist::raw_is_member(&data, &Pubkey::new_unique(), &list[0]).is_err());
        assert!(Whitelist::raw_is_member(&data[..data.len() - 1], &mint, &list[0]).is_err());
        let mut bad = data.clone();
        bad[Whitelist::LEN_OFFSET..Whitelist::ADDRESSES_OFFSET].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Whitelist::raw_is_member(&bad, &mint, &list[0]).is_err());
        let mut bad_disc = data;
        bad_disc[0] ^= 1;
        assert!(Whitelist::raw_is_member(&bad_disc, &mint, &list[0]).is_err());
    }

    fn size_mismatch(r: Result<impl std::fmt::Debug>) {
        use crate::errors::EscapeCurveError;
        assert_eq!(r.unwrap_err(), EscapeCurveError::AccountSizeMismatch.into());
    }

    /// `77 + 32 n` for the stored `n` is the only accepted size: one byte more
    /// or less, a length prefix that does not match the data, and the
    /// `78 + 32 n` size of the earlier layout (a `version` byte after the
    /// creator) are all refused with `AccountSizeMismatch` — by the header
    /// reader of the close instructions and by the buy gate alike.
    #[test]
    fn exact_address_count_is_the_only_accepted_size() {
        let mint = Pubkey::new_unique();
        for n in [0usize, 1, 80] {
            let list: Vec<Pubkey> = (0..n).map(|_| Pubkey::new_unique()).collect();
            let data = account_bytes(mint, Pubkey::new_unique(), 253, list);
            assert_eq!(Whitelist::exact_address_count(&data).unwrap(), n);

            let mut longer = data.clone();
            longer.push(0);
            size_mismatch(Whitelist::exact_address_count(&longer));
            size_mismatch(Whitelist::raw_is_member(&longer, &mint, &Pubkey::new_unique()));
            if n > 0 {
                size_mismatch(Whitelist::exact_address_count(&data[..data.len() - 1]));
                size_mismatch(Whitelist::raw_is_member(&data[..data.len() - 32], &mint, &Pubkey::new_unique()));
            }
        }
        size_mismatch(Whitelist::exact_address_count(&[0u8; Whitelist::ADDRESSES_OFFSET - 1]));

        // The earlier layout: token_mint, creator, version, bump, addresses —
        // 78 + 32 n bytes, which is never 77 + 32 m.
        let list: Vec<Pubkey> = (0..4).map(|_| Pubkey::new_unique()).collect();
        let mut earlier = account_bytes(mint, Pubkey::new_unique(), 255, list.clone());
        earlier.insert(Whitelist::BUMP_OFFSET, 1);
        assert_eq!(earlier.len(), 78 + 32 * 4);
        size_mismatch(Whitelist::exact_address_count(&earlier));
        size_mismatch(Whitelist::raw_is_member(&earlier, &mint, &list[0]));
    }
}
