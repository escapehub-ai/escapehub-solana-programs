//! # Event Discriminators
//!
//! Anchor computes event discriminators as: `sha256("event:<EventName>")[0..8]`
//! (pinned by `tests::discriminators_are_pinned`).
//!
//! | Event                      | Discriminator (hex)  |
//! |----------------------------|----------------------|
//! | TokenCreated               | `ec1329ff824e93ac`   |
//! | TradeEvent                 | `bddb7fd34ee661ee`   |
//! | GraduationEvent            | `0af6df7f30629537`   |
//! | ProtocolTreasuriesUpdated  | `ebbe4ad7cf1118ee`   |
//! | WhitelistCreated           | `68f3dc3832e4a4b3`   |
//! | WhitelistOpenedToPublic    | `874e0b9a31f9783b`   |
//! | WhitelistClosed            | `4536e0a9bbf9a628`   |
//! | CurveConfigInitialized     | `8571c716ca6f0aae`   |
//! | CurvePauseChanged          | `e430fb8ec4aed91e`   |
//! | CurveAuthorityProposed     | `319826e64402eecc`   |
//! | CurveAuthorityTransferred  | `bc4c7d670a7572e8`   |
//!
//! To compute a hex value, run:
//! ```bash
//! echo -n "event:TokenCreated" | sha256sum | head -c 16
//! ```
//!
//! Transport: every event is delivered as a self-CPI into this program
//! (`crate::evcpi`) — an inner instruction whose data is
//! `EVENT_IX_TAG_LE ++ discriminator ++ Borsh(event)`, signed by the
//! `["__event_authority"]` PDA. The indexer decodes events from the inner
//! instructions of `getTransaction()` / the streaming transaction feed; they are
//! never truncated.
//!
//! The admin events (`CurveConfigInitialized`, `CurvePauseChanged`,
//! `CurveAuthorityProposed`, `CurveAuthorityTransferred`,
//! `ProtocolTreasuriesUpdated`) are the on-chain audit trail of every admin
//! operation; each carries the complete resulting state of what it changed.
use anchor_lang::prelude::*;

/// Emitted by `create`: the new coin's identity and metadata, and the curve it
/// launches on — exactly what `create` minted and stored in the coin's mint and
/// `BondingCurve`. A coin's curve, decimals and fee rates never change after
/// `create`, and the launch curve is the one `initialize` installed, fixed for
/// the life of the deployment, so this event alone describes a coin's
/// launch economics.
///
/// The curve parameters carry the names and the order of
/// `CurveConfigInitialized`, the configuration they were copied from; the fee
/// rates are the coin's own stored bonding-curve fee rates. Field order is pinned by
/// `tests::token_created_layout_is_pinned`.
#[event]
pub struct TokenCreated {
    pub mint: Pubkey,
    pub creator: Pubkey,
    pub name: String,
    pub symbol: String,
    pub uri: String,
    /// Total supply minted at create (base units): the curve's sellable reserve
    /// plus the LP reserve.
    pub initial_token_supply: u64,
    /// The curve's starting virtual SOL reserve (lamports).
    pub initial_virtual_sol: u64,
    /// The coin mint's decimals.
    pub token_decimals: u8,
    /// The curve's starting virtual token reserve (base units).
    pub initial_virtual_token_reserves: u64,
    /// The curve's sellable token reserve at create (base units).
    pub initial_real_token_reserves: u64,
    /// Tokens held aside for the graduation pool (base units).
    pub lp_reserve_tokens: u64,
    /// The coin's bonding-curve protocol fee rate (basis points).
    pub protocol_fee_bps: u16,
    /// The coin's bonding-curve creator fee rate (basis points).
    pub creator_fee_bps: u16,
    pub timestamp: i64,
}

/// Borrowed serialization mirror of [`TokenCreated`]: identical Borsh layout,
/// but it borrows the decoded name / symbol / URI instead of owning copies (the
/// program's fixed 32 KiB bump heap never frees). Byte equality is pinned by
/// `tests::token_created_ref_matches_event_bytes`.
#[derive(AnchorSerialize)]
pub struct TokenCreatedRef<'a> {
    pub mint: &'a Pubkey,
    pub creator: &'a Pubkey,
    pub name: &'a str,
    pub symbol: &'a str,
    pub uri: &'a str,
    pub initial_token_supply: u64,
    pub initial_virtual_sol: u64,
    pub token_decimals: u8,
    pub initial_virtual_token_reserves: u64,
    pub initial_real_token_reserves: u64,
    pub lp_reserve_tokens: u64,
    pub protocol_fee_bps: u16,
    pub creator_fee_bps: u16,
    pub timestamp: i64,
}

/// Emitted on every buy or sell trade on the bonding curve.
#[event]
pub struct TradeEvent {
    pub mint: Pubkey,
    pub trader: Pubkey,
    pub is_buy: bool,
    pub sol_amount: u64,
    pub token_amount: u64,
    pub fee: u64,
    pub sol_reserve: u64,
    pub token_reserve: u64,
    pub timestamp: i64,
}

/// Emitted by the curve-completing buy when the coin graduates — the
/// one graduation event. Graduation is atomic: the same instruction creates
/// the EscapeSwap canonical pool, seeds it and burns the LP. There is no
/// separate migrate instruction or event.
///
/// `pool` + `base_reserve` + `quote_reserve` are the FINAL post-sweep pool
/// reserves, read AFTER the graduation residual sweep — the authoritative
/// opening state of the pool.
#[event]
pub struct GraduationEvent {
    pub mint: Pubkey,
    pub sol_reserve: u64,
    pub token_reserve: u64,
    pub creator: Pubkey,
    /// Canonical EscapeSwap pool PDA created in this same tx.
    pub pool: Pubkey,
    /// Final pool base-token reserve (post-sweep).
    pub base_reserve: u64,
    /// Final pool quote (wSOL) reserve (post-sweep) — the authoritative seed.
    pub quote_reserve: u64,
    pub timestamp: i64,
}

/// Emitted once by `initialize`: the complete installed configuration — among
/// it the launch curve, fixed for the life of the deployment. A
/// deployment always starts globally stopped (`paused` is true).
#[event]
pub struct CurveConfigInitialized {
    pub authority: Pubkey,
    pub initial_token_supply: u64,
    pub initial_virtual_sol: u64,
    pub token_decimals: u8,
    pub initial_virtual_token_reserves: u64,
    pub initial_real_token_reserves: u64,
    pub lp_reserve_tokens: u64,
    pub protocol_treasuries: Vec<Pubkey>,
    pub paused: bool,
    pub timestamp: i64,
}

/// Emitted by `pause` and `unpause`: the global stop's resulting state.
#[event]
pub struct CurvePauseChanged {
    pub authority: Pubkey,
    pub paused: bool,
    pub timestamp: i64,
}

/// Emitted by `propose_authority`. `pending_authority` is the proposed next
/// authority; the default (all-zero) key means a pending proposal was
/// withdrawn.
#[event]
pub struct CurveAuthorityProposed {
    pub authority: Pubkey,
    pub pending_authority: Pubkey,
    pub timestamp: i64,
}

/// Emitted by `accept_authority`: the authority moved from
/// `previous_authority` to `new_authority`, which now holds every curve admin
/// power alone.
#[event]
pub struct CurveAuthorityTransferred {
    pub previous_authority: Pubkey,
    pub new_authority: Pubkey,
    pub timestamp: i64,
}

/// Emitted when the admin updates the protocol-treasury allowlist (the list of
/// wallets protocol fees may be paid to). Carries the new full list, so the list in force at any moment
/// is reconstructable from events alone (the on-chain audit trail).
#[event]
pub struct ProtocolTreasuriesUpdated {
    pub authority: Pubkey,
    pub treasuries: Vec<Pubkey>,
    pub timestamp: i64,
}

/// Emitted when a coin is created WITH a buy whitelist. Carries the full
/// address list so the indexer records exactly who is whitelisted for pre-sign
/// membership UX (mirrors `ProtocolTreasuriesUpdated`'s `Vec<Pubkey>` shape).
#[event]
pub struct WhitelistCreated {
    pub mint: Pubkey,
    pub creator: Pubkey,
    pub addresses: Vec<Pubkey>,
    pub timestamp: i64,
}

/// Borrowed serialization mirror of [`WhitelistCreated`]: identical Borsh layout
/// (`Pubkey`, `Pubkey`, `u32`-prefixed `[Pubkey]`, `i64`), but it borrows the
/// list stored in the whitelist account instead of owning a copy. Byte equality
/// is pinned by `tests::whitelist_created_ref_matches_event_bytes`.
#[derive(AnchorSerialize)]
pub struct WhitelistCreatedRef<'a> {
    pub mint: &'a Pubkey,
    pub creator: &'a Pubkey,
    pub addresses: &'a [Pubkey],
    pub timestamp: i64,
}

/// Emitted when the creator opens a gated coin to the public — a
/// permanent, one-way transition. After this the buy gate no longer applies.
#[event]
pub struct WhitelistOpenedToPublic {
    pub mint: Pubkey,
    pub creator: Pubkey,
    pub timestamp: i64,
}

/// Emitted when the whitelist PDA is closed and its rent returned to the creator
/// — only permitted once the gate is moot (opened-to-public or graduated), so
/// closing it can never silently drop an active gate.
#[event]
pub struct WhitelistClosed {
    pub mint: Pubkey,
    pub creator: Pubkey,
    pub timestamp: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_lang::{Discriminator, Event};

    /// The self-CPI payload of a borrowed mirror must be the owned event's own
    /// `Event::data` bytes behind the event-CPI tag, in an exact-size buffer.
    fn assert_mirror<E: Event + Discriminator, B: AnchorSerialize>(owned: &E, mirror: &B, ctx: &str) {
        let data = crate::evcpi::event_instruction_data(E::DISCRIMINATOR, mirror).unwrap();
        assert_eq!(&data[..8], anchor_lang::event::EVENT_IX_TAG_LE, "{ctx}");
        assert_eq!(&data[8..], owned.data().as_slice(), "{ctx}");
        assert_eq!(data.capacity(), data.len(), "{ctx}: exact-size buffer");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The discriminator table in the module doc.
    #[test]
    fn discriminators_are_pinned() {
        let table: [(&[u8], &str); 11] = [
            (TokenCreated::DISCRIMINATOR, "ec1329ff824e93ac"),
            (TradeEvent::DISCRIMINATOR, "bddb7fd34ee661ee"),
            (GraduationEvent::DISCRIMINATOR, "0af6df7f30629537"),
            (ProtocolTreasuriesUpdated::DISCRIMINATOR, "ebbe4ad7cf1118ee"),
            (WhitelistCreated::DISCRIMINATOR, "68f3dc3832e4a4b3"),
            (WhitelistOpenedToPublic::DISCRIMINATOR, "874e0b9a31f9783b"),
            (WhitelistClosed::DISCRIMINATOR, "4536e0a9bbf9a628"),
            (CurveConfigInitialized::DISCRIMINATOR, "8571c716ca6f0aae"),
            (CurvePauseChanged::DISCRIMINATOR, "e430fb8ec4aed91e"),
            (CurveAuthorityProposed::DISCRIMINATOR, "319826e64402eecc"),
            (CurveAuthorityTransferred::DISCRIMINATOR, "bc4c7d670a7572e8"),
        ];
        for (disc, want) in table {
            assert_eq!(hex(disc), want);
        }
    }

    /// Borsh field order of the admin events (what the indexer decodes).
    #[test]
    fn admin_event_layouts_are_pinned() {
        let authority = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let treasury = Pubkey::new_unique();

        let initialized = CurveConfigInitialized {
            authority,
            initial_token_supply: 1,
            initial_virtual_sol: 2,
            token_decimals: 6,
            initial_virtual_token_reserves: 3,
            initial_real_token_reserves: 4,
            lp_reserve_tokens: 5,
            protocol_treasuries: vec![treasury],
            paused: true,
            timestamp: 9,
        };
        let mut want = authority.to_bytes().to_vec();
        for v in [1u64, 2] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        want.push(6);
        for v in [3u64, 4, 5] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        want.extend_from_slice(&1u32.to_le_bytes());
        want.extend_from_slice(treasury.as_ref());
        want.push(1);
        want.extend_from_slice(&9i64.to_le_bytes());
        assert_eq!(initialized.try_to_vec().unwrap(), want);

        let pause = CurvePauseChanged { authority, paused: false, timestamp: 9 };
        let mut want = authority.to_bytes().to_vec();
        want.push(0);
        want.extend_from_slice(&9i64.to_le_bytes());
        assert_eq!(pause.try_to_vec().unwrap(), want);

        let proposed = CurveAuthorityProposed { authority, pending_authority: other, timestamp: 9 };
        let transferred =
            CurveAuthorityTransferred { previous_authority: authority, new_authority: other, timestamp: 9 };
        let mut want = authority.to_bytes().to_vec();
        want.extend_from_slice(other.as_ref());
        want.extend_from_slice(&9i64.to_le_bytes());
        assert_eq!(proposed.try_to_vec().unwrap(), want);
        assert_eq!(transferred.try_to_vec().unwrap(), want);
    }

    #[test]
    fn whitelist_created_ref_matches_event_bytes() {
        for n in [1usize, 61, 62, 63, 125, 126, 300] {
            let mint = Pubkey::new_unique();
            let creator = Pubkey::new_unique();
            let list: Vec<Pubkey> = (0..n).map(|_| Pubkey::new_unique()).collect();
            let owned = WhitelistCreated { mint, creator, addresses: list.clone(), timestamp: -7 };
            let mirror = WhitelistCreatedRef { mint: &mint, creator: &creator, addresses: &list, timestamp: -7 };
            assert_mirror(&owned, &mirror, &format!("n={n}"));
        }
    }

    #[test]
    fn token_created_ref_matches_event_bytes() {
        for (name, symbol, uri) in [
            ("N", "S", ""),
            ("A coin name that is 32 bytes lng", "TENCHARSXY", "https://example.invalid/m.json"),
            ("Ünïcødé", "€", &*"u".repeat(3_000)),
        ] {
            let mint = Pubkey::new_unique();
            let creator = Pubkey::new_unique();
            let owned = TokenCreated {
                mint,
                creator,
                name: name.to_string(),
                symbol: symbol.to_string(),
                uri: uri.to_string(),
                initial_token_supply: 1_000_000_000_000_000,
                initial_virtual_sol: 30_000_000_000,
                token_decimals: 6,
                initial_virtual_token_reserves: 1_073_000_000_000_000,
                initial_real_token_reserves: 793_100_000_000_000,
                lp_reserve_tokens: 206_900_000_000_000,
                protocol_fee_bps: 70,
                creator_fee_bps: 50,
                timestamp: 1_700_000_000,
            };
            let mirror = TokenCreatedRef {
                mint: &mint,
                creator: &creator,
                name,
                symbol,
                uri,
                initial_token_supply: 1_000_000_000_000_000,
                initial_virtual_sol: 30_000_000_000,
                token_decimals: 6,
                initial_virtual_token_reserves: 1_073_000_000_000_000,
                initial_real_token_reserves: 793_100_000_000_000,
                lp_reserve_tokens: 206_900_000_000_000,
                protocol_fee_bps: 70,
                creator_fee_bps: 50,
                timestamp: 1_700_000_000,
            };
            assert_mirror(&owned, &mirror, name);
        }
    }

    /// Borsh field order of `TokenCreated` (what the indexer decodes): the
    /// identity and metadata, the curve parameters in
    /// `CurveConfigInitialized`'s order, the two fee rates, the timestamp.
    #[test]
    fn token_created_layout_is_pinned() {
        let mint = Pubkey::new_unique();
        let creator = Pubkey::new_unique();
        let event = TokenCreated {
            mint,
            creator,
            name: "Nm".to_string(),
            symbol: "S".to_string(),
            uri: "u:".to_string(),
            initial_token_supply: 1,
            initial_virtual_sol: 2,
            token_decimals: 9,
            initial_virtual_token_reserves: 3,
            initial_real_token_reserves: 4,
            lp_reserve_tokens: 5,
            protocol_fee_bps: 70,
            creator_fee_bps: 50,
            timestamp: -7,
        };
        let mut want = mint.to_bytes().to_vec();
        want.extend_from_slice(creator.as_ref());
        for s in ["Nm", "S", "u:"] {
            want.extend_from_slice(&(s.len() as u32).to_le_bytes());
            want.extend_from_slice(s.as_bytes());
        }
        for v in [1u64, 2] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        want.push(9);
        for v in [3u64, 4, 5] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        want.extend_from_slice(&70u16.to_le_bytes());
        want.extend_from_slice(&50u16.to_le_bytes());
        want.extend_from_slice(&(-7i64).to_le_bytes());
        assert_eq!(event.try_to_vec().unwrap(), want);
    }
}
