//! Vanity `hub` mint — PDA derivation, on-chain enforcement, and the locked
//! seed layout of every coin mint.
//!
//! Every EscapeHub Solana mint is a program-derived address of this program,
//! found by grinding a non-secret nonce until the derived address ends in `hub`.
//! No mint private key is ever generated — a PDA has none. The client grinds the
//! nonce and supplies (nonce, bump); this program re-derives the address and is
//! the AUTHORITY for the guarantee: it rejects any create whose mint is not the
//! derived PDA or whose address does not end in `hub`, then creates the mint
//! itself via `invoke_signed`.
//!
//! ── Locked seed layout — byte-identical across the JS grinder, this program,
//!    and the Go verifier. A one-byte mismatch makes every create fail. ──
//!
//!   seeds = [ b"mint", b"v1", creator(32), nonce.to_le_bytes()(8) ]  + bump
//!
//!   * domain tag b"mint"  — namespaces this PDA among the program's PDAs
//!   * scheme    b"v1"     — the seed-scheme tag, a fixed part of the layout
//!   * creator            — the creator wallet's 32-byte public key
//!   * nonce              — u64, little-endian, used IDENTICALLY as the 4th seed
//!                          AND as the instruction argument
//!   * bump               — the off-curve bump byte (the grinder uses 255)
//!
//! ── Staged-launch seed layout (`create_staged_and_buy`) — byte-identical across
//!    the grinder, this program and the Go verifier (golden vectors). ──
//!
//!   seeds = [ b"mint", b"staged", creator(32), launch_hash(32), nonce.to_le_bytes()(8) ] + [255]
//!
//!   * scheme    b"staged" — the staged domain. Its pre-image differs from the
//!                          `v1` one at the 5th byte and in length, so neither
//!                          instruction can ever create a mint at an address of
//!                          the other (equal addresses would be a SHA-256
//!                          collision)
//!   * launch_hash        — `staged_launch::staged_launch_hash`: the creator, the
//!                          fee routing and the exact name, symbol and URI, so the
//!                          address commits to every launch parameter
//!   * nonce              — u64, little-endian; clients take the first nonce from
//!                          0 whose address is valid and ends in `hub`
//!   * bump               — fixed at 255: exactly one address per (creator,
//!                          launch, nonce)

use anchor_lang::prelude::*;

use crate::errors::EscapeCurveError;

/// Domain-separation seed: ASCII `mint`.
pub const MINT_SEED_PREFIX: &[u8] = b"mint";
/// Seed-scheme tag: ASCII `v1`.
pub const MINT_SEED_VERSION: &[u8] = b"v1";
/// Seed-scheme tag of a staged launch's mint: ASCII `staged`.
pub const STAGED_MINT_SEED_TAG: &[u8] = b"staged";
/// The bump of every staged mint. Fixed, so a (creator, launch, nonce) has one
/// address only; for an off-curve result 255 is also the canonical bump.
pub const STAGED_MINT_BUMP: u8 = 255;

/// 58³ — isolates the last three base58 digits of an address.
pub const BASE58_RADIX_CUBED: u64 = 58 * 58 * 58; // 195_112
/// The residue a 32-byte address (big-endian) must equal mod 58³ for its base58
/// string to END in `hub`: base58 digits h=40, u=52, b=34 → 40·58² + 52·58 + 34.
/// A unit test re-derives this from the base58 alphabet; the JS grinder and Go
/// verifier carry the identical 137_610.
pub const BASE58_SUFFIX_RESIDUE: u64 = 137_610;

/// Build the mint PDA signer seeds (without the bump) for `invoke_signed`.
/// `nonce_le` must be the caller-held `nonce.to_le_bytes()` so the borrow lives
/// for the returned slice's lifetime.
#[inline(always)]
pub fn mint_signer_seeds<'a>(creator: &'a Pubkey, nonce_le: &'a [u8; 8], bump: &'a [u8; 1]) -> [&'a [u8]; 5] {
    [MINT_SEED_PREFIX, MINT_SEED_VERSION, creator.as_ref(), nonce_le, bump]
}

/// True iff the address's base58 string ends in `hub`.
///
/// The last three base58 characters are the three least-significant base58
/// digits of the address read as a big-endian integer, i.e. the value mod 58³.
/// base58 is positional over the whole 256-bit number, so this fold is the
/// cheapest faithful check — no full base58 encode (expensive in CU).
#[inline(always)]
pub fn address_ends_in_hub(key: &Pubkey) -> bool {
    let mut residue: u64 = 0;
    for &b in key.as_ref().iter() {
        residue = (residue * 256 + b as u64) % BASE58_RADIX_CUBED;
    }
    residue == BASE58_SUFFIX_RESIDUE
}

/// Re-derive the mint PDA from (creator, nonce, bump) and fail closed unless the
/// supplied `token_mint` is exactly that PDA and its address ends in `hub`.
///
/// This is the on-chain guarantee. Anyone calling the program directly (bypassing
/// the client grind) is rejected here. Defense-in-depth: `invoke_signed` in
/// `create_token_and_curve` independently fails if `token_mint` is not the PDA of
/// these seeds, but this gives a precise error before the CPI.
pub fn enforce_mint_pda(
    creator: &Pubkey,
    token_mint: &Pubkey,
    nonce: u64,
    bump: u8,
) -> Result<()> {
    let nonce_le = nonce.to_le_bytes();
    let bump_arr = [bump];
    let derived = Pubkey::create_program_address(
        &mint_signer_seeds(creator, &nonce_le, &bump_arr),
        &crate::ID,
    )
    .map_err(|_| EscapeCurveError::InvalidMintPda)?;

    require_keys_eq!(*token_mint, derived, EscapeCurveError::InvalidMintPda);
    require!(address_ends_in_hub(token_mint), EscapeCurveError::MintSuffixNotHub);
    Ok(())
}

/// Build a staged mint's PDA signer seeds (bump included) for `invoke_signed`.
/// `nonce_le` and `bump` must be caller-held so the borrows live for the
/// returned slice's lifetime.
#[inline(always)]
pub fn staged_mint_signer_seeds<'a>(
    creator: &'a Pubkey,
    launch_hash: &'a [u8; 32],
    nonce_le: &'a [u8; 8],
    bump: &'a [u8; 1],
) -> [&'a [u8]; 6] {
    [MINT_SEED_PREFIX, STAGED_MINT_SEED_TAG, creator.as_ref(), launch_hash, nonce_le, bump]
}

/// Re-derive the staged mint of (creator, launch_hash, nonce) at the fixed
/// [`STAGED_MINT_BUMP`] and fail closed unless `token_mint` is exactly that
/// PDA and ends in `hub`. The `create_staged_and_buy` accounts constraint is
/// the primary check; this is the handler's defense-in-depth re-derivation,
/// as `enforce_mint_pda` is for `create`.
pub fn enforce_staged_mint_pda(
    creator: &Pubkey,
    launch_hash: &[u8; 32],
    nonce: u64,
    token_mint: &Pubkey,
) -> Result<()> {
    let nonce_le = nonce.to_le_bytes();
    let bump = [STAGED_MINT_BUMP];
    let derived = Pubkey::create_program_address(
        &staged_mint_signer_seeds(creator, launch_hash, &nonce_le, &bump),
        &crate::ID,
    )
    .map_err(|_| EscapeCurveError::InvalidStagedMint)?;

    require_keys_eq!(*token_mint, derived, EscapeCurveError::InvalidStagedMint);
    require!(address_ends_in_hub(token_mint), EscapeCurveError::MintSuffixNotHub);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid (off-curve) staged mint and the first nonce from 0 that yields one.
    fn first_valid_staged_mint(creator: &Pubkey, launch_hash: &[u8; 32]) -> (u64, Pubkey) {
        (0u64..)
            .find_map(|nonce| {
                let nonce_le = nonce.to_le_bytes();
                let bump = [STAGED_MINT_BUMP];
                Pubkey::create_program_address(
                    &staged_mint_signer_seeds(creator, launch_hash, &nonce_le, &bump),
                    &crate::ID,
                )
                .ok()
                .map(|mint| (nonce, mint))
            })
            .unwrap()
    }

    #[test]
    fn hub_residue_is_derived_from_the_base58_alphabet() {
        const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let digit = |c: u8| ALPHABET.iter().position(|&a| a == c).unwrap() as u64;
        assert_eq!(digit(b'h') * 58 * 58 + digit(b'u') * 58 + digit(b'b'), BASE58_SUFFIX_RESIDUE);
        for _ in 0..2_000 {
            let key = Pubkey::new_unique();
            assert_eq!(address_ends_in_hub(&key), key.to_string().ends_with("hub"), "{key}");
        }
    }

    #[test]
    fn staged_seeds_are_the_locked_layout() {
        let creator = Pubkey::new_unique();
        let launch_hash = [7u8; 32];
        let nonce_le = 0x0123_4567_89ab_cdefu64.to_le_bytes();
        let bump = [STAGED_MINT_BUMP];
        let seeds = staged_mint_signer_seeds(&creator, &launch_hash, &nonce_le, &bump);
        assert_eq!(seeds, [&b"mint"[..], b"staged", creator.as_ref(), &launch_hash, &nonce_le, &[255]]);
        // The pre-image: 4 + 6 + 32 + 32 + 8 + 1 seed bytes, the program id and
        // the PDA marker (the grinder hashes exactly these 136 bytes).
        assert_eq!(seeds.iter().map(|s| s.len()).sum::<usize>() + 32 + 21, 136);
    }

    #[test]
    fn enforce_staged_mint_pda_accepts_only_the_derived_hub_address() {
        let creator = Pubkey::new_unique();
        let launch_hash = [9u8; 32];
        let (nonce, mint) = first_valid_staged_mint(&creator, &launch_hash);
        if address_ends_in_hub(&mint) {
            enforce_staged_mint_pda(&creator, &launch_hash, nonce, &mint).unwrap();
        } else {
            assert_eq!(
                enforce_staged_mint_pda(&creator, &launch_hash, nonce, &mint).unwrap_err(),
                EscapeCurveError::MintSuffixNotHub.into()
            );
        }
        // Another creator, another launch hash, another nonce or another address.
        assert_eq!(
            enforce_staged_mint_pda(&Pubkey::new_unique(), &launch_hash, nonce, &mint).unwrap_err(),
            EscapeCurveError::InvalidStagedMint.into()
        );
        assert_eq!(
            enforce_staged_mint_pda(&creator, &[8u8; 32], nonce, &mint).unwrap_err(),
            EscapeCurveError::InvalidStagedMint.into()
        );
        assert_eq!(
            enforce_staged_mint_pda(&creator, &launch_hash, nonce, &Pubkey::new_unique()).unwrap_err(),
            EscapeCurveError::InvalidStagedMint.into()
        );
        let other = (nonce + 1..)
            .find(|n| {
                let nonce_le = n.to_le_bytes();
                Pubkey::create_program_address(
                    &staged_mint_signer_seeds(&creator, &launch_hash, &nonce_le, &[STAGED_MINT_BUMP]),
                    &crate::ID,
                )
                .is_ok()
            })
            .unwrap();
        assert_eq!(
            enforce_staged_mint_pda(&creator, &launch_hash, other, &mint).unwrap_err(),
            EscapeCurveError::InvalidStagedMint.into()
        );
    }

    #[test]
    fn an_on_curve_staged_address_is_refused() {
        let creator = Pubkey::new_unique();
        let launch_hash = [3u8; 32];
        let on_curve = (0u64..)
            .find(|n| {
                let nonce_le = n.to_le_bytes();
                Pubkey::create_program_address(
                    &staged_mint_signer_seeds(&creator, &launch_hash, &nonce_le, &[STAGED_MINT_BUMP]),
                    &crate::ID,
                )
                .is_err()
            })
            .unwrap();
        assert_eq!(
            enforce_staged_mint_pda(&creator, &launch_hash, on_curve, &Pubkey::new_unique()).unwrap_err(),
            EscapeCurveError::InvalidStagedMint.into()
        );
    }

    #[test]
    fn staged_and_v1_domains_are_disjoint() {
        // The same creator and nonce never derive the same address in both
        // schemes, at any bump.
        let creator = Pubkey::new_unique();
        let launch_hash = [1u8; 32];
        for nonce in 0u64..64 {
            let nonce_le = nonce.to_le_bytes();
            let staged = Pubkey::create_program_address(
                &staged_mint_signer_seeds(&creator, &launch_hash, &nonce_le, &[STAGED_MINT_BUMP]),
                &crate::ID,
            );
            for bump in 0..=u8::MAX {
                let v1 = Pubkey::create_program_address(&mint_signer_seeds(&creator, &nonce_le, &[bump]), &crate::ID);
                if let (Ok(a), Ok(b)) = (&staged, &v1) {
                    assert_ne!(a, b, "nonce {nonce} bump {bump}");
                }
            }
        }
    }
}
