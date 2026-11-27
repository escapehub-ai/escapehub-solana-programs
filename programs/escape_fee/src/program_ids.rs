//! The program ids of EscapeHub's three Solana programs — the one place a
//! program id is written — and the two programs allowed to route creator fees
//! through escape_fee.
//!
//! **The network is chosen at build time.** One source tree builds the
//! programs for one network: Solana devnet by default, Solana mainnet with the
//! `mainnet` cargo feature (`cargo build-sbf --features mainnet`; the
//! `mainnet` feature of escape_curve and of escape_swap turns this crate's on).
//! The `with_program_id!` tables below hold each network's three ids, and the
//! build's network selects one table. Every program declares its own id
//! through it (`with_program_id!(<program>, declare_id)`) and escape_fee pins
//! its two callers through it, so every id a build compiles in — a program's
//! own and every cross-program one — is the same network's: no build carries
//! two networks' ids, and nothing selects a network at runtime.
//!
//! escape_fee is the root of the programs' dependency graph (escape_curve and
//! escape_swap both depend on it), so the tables live here. They hand out
//! literals, not constants: `declare_id!` prints its literal as the IDL's
//! `address` when the IDL is built.
//!
//! Off-chain clients (transaction builders, indexers) do not compile these
//! tables in: they keep their own per-network copy of the three ids and read
//! it at runtime. Those copies are checked against the tables here outside
//! this repository, which holds each copy equal to its network's table here;
//! within the programs themselves, these tables are the only place a program
//! id is written.
//!
//! The fee callers are fixed at deployment: exactly escape_curve (coin
//! creation, bonding-curve trades) and EscapeSwap (post-graduation trades).
//! `initialize_fee_router_config` derives each one's `cpi_authority` PDA from
//! the ids below and stores the two authorities once, and no instruction can
//! change them afterwards. Each of the two programs const-asserts that the id
//! pinned here equals its own declared id (`same_pubkey`).
use anchor_lang::prelude::*;

/// Solana devnet — the default build: the programs deployed on devnet.
///
/// `with_program_id!(<program>, <macro>)` expands to `<macro>! { "<id>" }`
/// with the build's network's id of `<program>`.
#[cfg(not(feature = "mainnet"))]
#[macro_export]
macro_rules! with_program_id {
    (escape_curve, $then:ident) => { $then! { "EscapeCu75SSPg24kyh7R6NvwgMUT8QEpCLY6kKHYCeD" } };
    (escape_fee, $then:ident) => { $then! { "EscapeFezQneK4bXRhcaBW19qQNj2xLJpaJX9pouM6C1" } };
    (escape_swap, $then:ident) => { $then! { "EscapeSwCMQocQoabyGaXDyN1BmhCR6orUV7kmxFRmY" } };
}

/// Solana mainnet — `--features mainnet`: the programs run under the same
/// three ids as on devnet. What keeps the two networks apart is the signing
/// domain each build hashes a staged launch under (escape_curve's
/// `STAGED_LAUNCH_DOMAIN` names the build's network), so a creator signature
/// made on one network never names a coin on the other.
#[cfg(feature = "mainnet")]
#[macro_export]
macro_rules! with_program_id {
    (escape_curve, $then:ident) => { $then! { "EscapeCu75SSPg24kyh7R6NvwgMUT8QEpCLY6kKHYCeD" } };
    (escape_fee, $then:ident) => { $then! { "EscapeFezQneK4bXRhcaBW19qQNj2xLJpaJX9pouM6C1" } };
    (escape_swap, $then:ident) => { $then! { "EscapeSwCMQocQoabyGaXDyN1BmhCR6orUV7kmxFRmY" } };
}

/// escape_curve — the bonding-curve program: creates every coin's routing
/// config (`init_routing_config`) and deposits bonding-curve creator fees.
pub const ESCAPE_CURVE_PROGRAM_ID: Pubkey = crate::with_program_id!(escape_curve, pubkey);

/// EscapeSwap — the post-graduation pool program: deposits pool creator fees.
pub const ESCAPE_SWAP_PROGRAM_ID: Pubkey = crate::with_program_id!(escape_swap, pubkey);

/// Seed of a caller program's `cpi_authority` PDA — the signer that proves a
/// fee-routing CPI comes from that program. Both callers sign with
/// `[CPI_AUTHORITY_SEED]` under their own program id.
pub const CPI_AUTHORITY_SEED: &[u8] = b"cpi_authority";

/// Compile-time pubkey equality, for the callers' `const` id assertions.
pub const fn same_pubkey(a: &Pubkey, b: &Pubkey) -> bool {
    let (a, b) = (a.as_array(), b.as_array());
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(
    !same_pubkey(&ESCAPE_CURVE_PROGRAM_ID, &ESCAPE_SWAP_PROGRAM_ID),
    "escape_curve and escape_swap must be distinct programs"
);
const _: () = assert!(
    !same_pubkey(&ESCAPE_CURVE_PROGRAM_ID, &crate::ID_CONST)
        && !same_pubkey(&ESCAPE_SWAP_PROGRAM_ID, &crate::ID_CONST),
    "escape_fee cannot be one of its own callers"
);

/// The `cpi_authority` PDA a caller program signs fee-routing CPIs with.
pub fn caller_cpi_authority(program_id: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[CPI_AUTHORITY_SEED], program_id).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_pubkey_is_byte_equality() {
        let a = Pubkey::new_unique();
        let b = Pubkey::new_unique();
        assert!(same_pubkey(&a, &a));
        assert!(!same_pubkey(&a, &b));
        let mut last = a.to_bytes();
        last[31] ^= 1;
        assert!(!same_pubkey(&a, &Pubkey::new_from_array(last)));
    }

    #[test]
    fn caller_authorities_are_the_callers_cpi_authority_pdas() {
        for program in [ESCAPE_CURVE_PROGRAM_ID, ESCAPE_SWAP_PROGRAM_ID] {
            let (pda, _) = Pubkey::find_program_address(&[b"cpi_authority"], &program);
            assert_eq!(caller_cpi_authority(&program), pda);
        }
        assert_ne!(
            caller_cpi_authority(&ESCAPE_CURVE_PROGRAM_ID),
            caller_cpi_authority(&ESCAPE_SWAP_PROGRAM_ID)
        );
    }
}
