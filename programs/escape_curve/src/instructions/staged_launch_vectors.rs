//! Golden vectors of the staged launch, generated from this program's own
//! implementation: `tests/vectors/staged_launch.json`. The Go
//! backend and the TypeScript client assert against the same file, so the
//! launch hash, the staged mint, the signed message, the creator-signature
//! instruction and the instruction data are byte-identical everywhere.
//!
//! The test pins the committed file; regenerate it with
//!
//! ```text
//! ESCAPEHUB_WRITE_STAGED_LAUNCH_VECTORS=1 cargo test --manifest-path programs/escape_curve/Cargo.toml staged_launch_vectors
//! ```
//!
//! The creator keys are TEST-ONLY: each is derived from a fixed public label,
//! so anyone can sign with it. They must never hold funds or be used outside
//! tests. The signatures are RFC 8032 Ed25519 (deterministic), computed here
//! with curve25519-dalek and checked with `verify_strict` semantics (canonical
//! S, no small-order point).

use anchor_lang::prelude::*;
use anchor_lang::{Discriminator, InstructionData};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::{clamp_integer, Scalar};
use escape_fee::state::CreatorFeeRouting;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};

use crate::instructions::create_staged_and_buy::CreateStagedAndBuyParams;
use crate::instructions::mint_pda::{
    address_ends_in_hub, staged_mint_signer_seeds, BASE58_RADIX_CUBED, BASE58_SUFFIX_RESIDUE,
    STAGED_MINT_BUMP,
};
use crate::instructions::staged_launch::{
    check_creator_signature_instruction, staged_launch_hash, staged_launch_hash_in, StagedLaunch,
    ED25519_MESSAGE_OFFSET, ED25519_OWN_INSTRUCTION, ED25519_PUBLIC_KEY_OFFSET, ED25519_SIGNATURE_OFFSET,
    STAGED_LAUNCH_DOMAIN, STAGED_LAUNCH_DOMAIN_DEVNET, STAGED_LAUNCH_DOMAIN_MAINNET,
};

const VECTORS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors/staged_launch.json");
const WRITE_ENV: &str = "ESCAPEHUB_WRITE_STAGED_LAUNCH_VECTORS";

/// Labels the TEST-ONLY creator seeds are derived from (`sha256(label)`).
const CREATOR_A_LABEL: &str = "escapehub staged-launch golden vector creator A (TEST-ONLY, publicly known, never fund)";
const CREATOR_B_LABEL: &str = "escapehub staged-launch golden vector creator B (TEST-ONLY, publicly known, never fund)";

struct Case {
    label: &'static str,
    creator_label: &'static str,
    name: String,
    symbol: String,
    uri: String,
    fee_routing: CreatorFeeRouting,
    sol_amount: u64,
    min_tokens_out: u64,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            label: "cashback, typical details",
            creator_label: CREATOR_A_LABEL,
            name: "EscapeHub Test Coin".to_string(),
            symbol: "EHTEST".to_string(),
            uri: "https://example.invalid/metadata/escapehub-test-coin.json".to_string(),
            fee_routing: CreatorFeeRouting::Cashback,
            sol_amount: 100_000_000,
            min_tokens_out: 1,
        },
        Case {
            label: "sharing, the first-party bounds: 32-byte name, 10-byte symbol, 75-byte URI",
            creator_label: CREATOR_B_LABEL,
            name: "A coin name that is 32 bytes lng".to_string(),
            symbol: "TENCHARSXY".to_string(),
            uri: format!("https://example.invalid/{}", "m".repeat(51)),
            fee_routing: CreatorFeeRouting::Sharing,
            sol_amount: 2_500_000_000,
            min_tokens_out: 12_345_678_901,
        },
        Case {
            label: "sharing, multi-byte UTF-8 and characters JSON escapes",
            creator_label: CREATOR_A_LABEL,
            name: "Ünïcødé «coin» \"q\" \\".to_string(),
            symbol: "€$".to_string(),
            uri: "ipfs://bafkreiexample/ü.json".to_string(),
            fee_routing: CreatorFeeRouting::Sharing,
            sol_amount: 1,
            min_tokens_out: 0,
        },
        // Within the first-party bounds (23 / 7 / 38 bytes): a literal `\u000A`
        // beside a line feed, every line break (LF, VT, FF, CR, NEL, U+2028,
        // U+2029), a tab, other C0 controls, DEL, C1 controls, backslashes and
        // multi-byte UTF-8 — in the name, the symbol and the URI.
        Case {
            label: "cashback, escaped values: control characters, line breaks and backslashes in the name, symbol and URI",
            creator_label: CREATOR_B_LABEL,
            name: "Esc\\u000A\n\t\r\u{0b}\u{0c}\u{85}\u{2028}\u{2029}\\".to_string(),
            symbol: "S\u{1c}\u{7f}\u{9f}é".to_string(),
            uri: "https://example.invalid/\u{1d}\u{1e}\u{1f}\u{01}\u{80}ü\\.json".to_string(),
            fee_routing: CreatorFeeRouting::Cashback,
            sol_amount: 50_000_000,
            min_tokens_out: 1_000,
        },
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn routing_name(routing: CreatorFeeRouting) -> &'static str {
    match routing {
        CreatorFeeRouting::Cashback => "cashback",
        CreatorFeeRouting::Sharing => "sharing",
    }
}

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// RFC 8032 Ed25519 public key of a 32-byte seed.
fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(&[seed]);
    let a = Scalar::from_bytes_mod_order(clamp_integer(h[..32].try_into().unwrap()));
    EdwardsPoint::mul_base(&a).compress().to_bytes()
}

/// RFC 8032 Ed25519 signature of `message` by `seed` (deterministic).
fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let h = sha512(&[seed]);
    let a = Scalar::from_bytes_mod_order(clamp_integer(h[..32].try_into().unwrap()));
    let public = EdwardsPoint::mul_base(&a).compress().to_bytes();
    let r = Scalar::from_bytes_mod_order_wide(&sha512(&[&h[32..], message]));
    let big_r = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let k = Scalar::from_bytes_mod_order_wide(&sha512(&[&big_r, &public, message]));
    let s = r + k * a;
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&big_r);
    signature[32..].copy_from_slice(&s.to_bytes());
    signature
}

/// Ed25519 verification with the precompile's `verify_strict` rules: S
/// canonical, neither the public key nor R of small order, `[S]B = R + [k]A`.
fn ed25519_verify_strict(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some(a) = CompressedEdwardsY(*public).decompress() else { return false };
    let r_bytes: [u8; 32] = signature[..32].try_into().unwrap();
    let Some(r) = CompressedEdwardsY(r_bytes).decompress() else { return false };
    if a.is_small_order() || r.is_small_order() {
        return false;
    }
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(signature[32..].try_into().unwrap())) else {
        return false;
    };
    let k = Scalar::from_bytes_mod_order_wide(&sha512(&[&r_bytes, public, message]));
    EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a), &s).compress().to_bytes() == r_bytes
}

/// The first nonce from 0 whose bump-255 staged address is a valid (off-curve)
/// PDA ending in `hub` — the nonce every client takes, so a launch's mint is
/// reproducible. The PDA pre-image is hashed directly (the residue test is the
/// cheap filter); a suffix hit is confirmed off-curve by
/// `create_program_address`, the program's own derivation.
fn first_staged_hub_nonce(creator: &Pubkey, launch_hash: &[u8; 32]) -> (u64, Pubkey) {
    const PDA_MARKER: &[u8] = b"ProgramDerivedAddress";
    let bump = [STAGED_MINT_BUMP];
    for nonce in 0u64.. {
        let nonce_le = nonce.to_le_bytes();
        let seeds = staged_mint_signer_seeds(creator, launch_hash, &nonce_le, &bump);
        let mut parts: Vec<&[u8]> = seeds.to_vec();
        parts.push(crate::ID.as_ref());
        parts.push(PDA_MARKER);
        let digest = solana_sha256_hasher::hashv(&parts).to_bytes();
        let residue = digest.iter().fold(0u64, |r, &b| (r * 256 + b as u64) % BASE58_RADIX_CUBED);
        if residue != BASE58_SUFFIX_RESIDUE {
            continue;
        }
        if let Ok(mint) = Pubkey::create_program_address(&seeds, &crate::ID) {
            assert_eq!(mint.to_bytes(), digest);
            return (nonce, mint);
        }
    }
    unreachable!("the u64 nonce space holds a hub mint")
}

/// The canonical creator-signature instruction data.
fn ed25519_instruction_data(public: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> Vec<u8> {
    let mut data = vec![1u8, 0];
    for v in [
        ED25519_SIGNATURE_OFFSET as u16,
        ED25519_OWN_INSTRUCTION,
        ED25519_PUBLIC_KEY_OFFSET as u16,
        ED25519_OWN_INSTRUCTION,
        ED25519_MESSAGE_OFFSET as u16,
        u16::try_from(message.len()).unwrap(),
        ED25519_OWN_INSTRUCTION,
    ] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    data.extend_from_slice(public);
    data.extend_from_slice(signature);
    data.extend_from_slice(message);
    data
}

/// One case's vector under a network's launch-hash domain. Only the build's own
/// domain also runs the program's on-chain check (`check_creator_signature_instruction`
/// compares the message against the build's mint derivation); the other network's
/// vector is computed with the same functions under its domain.
fn vector(case: &Case, domain: &[u8]) -> Value {
    let seed: [u8; 32] = solana_sha256_hasher::hash(case.creator_label.as_bytes()).to_bytes();
    let public = ed25519_public_key(&seed);
    let creator = Pubkey::new_from_array(public);
    let launch_hash = staged_launch_hash_in(domain, &creator, case.fee_routing, &case.name, &case.symbol, &case.uri);
    if domain == STAGED_LAUNCH_DOMAIN {
        assert_eq!(launch_hash, staged_launch_hash(&creator, case.fee_routing, &case.name, &case.symbol, &case.uri));
    }
    let (nonce, mint) = first_staged_hub_nonce(&creator, &launch_hash);
    assert!(address_ends_in_hub(&mint) && mint.to_string().ends_with("hub"), "{mint}");

    let launch = StagedLaunch {
        creator: &creator,
        mint: &mint,
        name: &case.name,
        symbol: &case.symbol,
        uri: &case.uri,
        fee_routing: case.fee_routing,
    };
    let message = launch.message();
    assert!(launch.matches_message(&message));
    let signature = ed25519_sign(&seed, &message);
    assert!(ed25519_verify_strict(&public, &message, &signature), "{}", case.label);
    let ed25519_data = ed25519_instruction_data(&public, &signature, &message);
    check_creator_signature_instruction(&solana_sdk_ids::ed25519_program::ID, 0, &ed25519_data, &launch).unwrap();

    let instruction_data = crate::instruction::CreateStagedAndBuy {
        params: CreateStagedAndBuyParams {
            creator,
            name: case.name.clone(),
            symbol: case.symbol.clone(),
            uri: case.uri.clone(),
            fee_routing: case.fee_routing,
            nonce,
            sol_amount: case.sol_amount,
            min_tokens_out: case.min_tokens_out,
        },
    }
    .data();

    json!({
        "label": case.label,
        "creator_test_only_seed_hex": hex(&seed),
        "creator_test_only_seed_label": case.creator_label,
        "creator": creator.to_string(),
        "name": case.name,
        "symbol": case.symbol,
        "uri": case.uri,
        "fee_routing": routing_name(case.fee_routing),
        "launch_hash_hex": hex(&launch_hash),
        "nonce": nonce.to_string(),
        "nonce_le_hex": hex(&nonce.to_le_bytes()),
        "mint": mint.to_string(),
        "mint_hex": hex(mint.as_ref()),
        "message_utf8": String::from_utf8(message.clone()).unwrap(),
        "message_hex": hex(&message),
        "signature_hex": hex(&signature),
        "ed25519_instruction_data_hex": hex(&ed25519_data),
        "create_staged_and_buy": {
            "sol_amount": case.sol_amount.to_string(),
            "min_tokens_out": case.min_tokens_out.to_string(),
            "instruction_data_hex": hex(&instruction_data),
        },
    })
}

fn vectors() -> Value {
    json!({
        "_comment": [
            "Staged launch golden vectors, generated from escape_curve's own implementation by",
            "programs/escape_curve/src/instructions/staged_launch_vectors.rs (regenerate: ESCAPEHUB_WRITE_STAGED_LAUNCH_VECTORS=1",
            "cargo test --manifest-path programs/escape_curve/Cargo.toml staged_launch_vectors). The Go backend and the",
            "TypeScript client assert against this file. Every creator key here is TEST-ONLY: its seed is sha256 of the",
            "public label beside it, so anyone can sign with it — never fund it, never use it outside tests."
        ],
        "program_id": crate::ID.to_string(),
        "ed25519_program_id": solana_sdk_ids::ed25519_program::ID.to_string(),
        "instructions_sysvar_id": solana_instructions_sysvar::ID.to_string(),
        "create_staged_and_buy_discriminator_hex": hex(crate::instruction::CreateStagedAndBuy::DISCRIMINATOR),
        "network": "devnet",
        "launch_hash_domain": String::from_utf8(STAGED_LAUNCH_DOMAIN_DEVNET.to_vec()).unwrap(),
        "launch_hash_layout": "sha256(domain || creator(32) || fee_routing(1: 0 cashback, 1 sharing) || u32le(len name) || name || u32le(len symbol) || symbol || u32le(len uri) || uri); domain = \"escapehub:staged-launch:<network>\", the network the program is built for (devnet by default, mainnet with the mainnet feature)",
        "mint_seeds_layout": "create_program_address([\"mint\", \"staged\", creator(32), launch_hash(32), u64le(nonce)(8), [255]], program_id); the nonce is the first from 0 whose address is off-curve and ends in \"hub\"",
        "message_layout": "\"EscapeHub token launch\\nToken: <mint base58>\\nName: <name>\\nSymbol: <symbol>\\nMetadata: <uri>\\nCreator fees: <Cashback|Sharing>\" (UTF-8, no trailing newline); name, symbol and uri escaped: a backslash as \\\\, every control code point (U+0000-U+001F, U+007F-U+009F) and U+2028, U+2029 as \\u and four upper-case hex digits, every other code point as its UTF-8 bytes",
        "ed25519_instruction_layout": "u8 1, u8 0, u16le 48, u16le 0xFFFF, u16le 16, u16le 0xFFFF, u16le 112, u16le len(message), u16le 0xFFFF, public key(32), signature(64), message; no accounts; the transaction's last instruction",
        "vectors": cases().iter().map(|c| vector(c, STAGED_LAUNCH_DOMAIN_DEVNET)).collect::<Vec<_>>(),
        // Devnet and mainnet run under the same program ids (one id per program
        // on both networks); only the domain separates their launches. The mainnet
        // vectors are the same cases under the mainnet domain and the same
        // program id: every launch hash, mint, message and signature differs.
        "mainnet": {
            "network": "mainnet",
            "program_id": crate::ID.to_string(),
            "launch_hash_domain": String::from_utf8(STAGED_LAUNCH_DOMAIN_MAINNET.to_vec()).unwrap(),
            "vectors": cases().iter().map(|c| vector(c, STAGED_LAUNCH_DOMAIN_MAINNET)).collect::<Vec<_>>(),
        },
    })
}

#[test]
fn every_launch_names_a_different_mint_on_each_network() {
    let v = vectors();
    let devnet = v["vectors"].as_array().unwrap();
    let mainnet = v["mainnet"]["vectors"].as_array().unwrap();
    assert_eq!(devnet.len(), mainnet.len());
    for (d, m) in devnet.iter().zip(mainnet) {
        for key in ["launch_hash_hex", "mint", "message_hex", "signature_hex"] {
            assert_ne!(d[key], m[key], "{}: {key} is the same on devnet and mainnet", d["label"]);
        }
    }
}

#[test]
fn staged_launch_vectors_are_the_programs_own() {
    let computed = vectors();
    if std::env::var(WRITE_ENV).as_deref() == Ok("1") {
        let text = serde_json::to_string_pretty(&computed).unwrap() + "\n";
        std::fs::write(VECTORS_PATH, text).unwrap();
    }
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(VECTORS_PATH)
            .unwrap_or_else(|e| panic!("{VECTORS_PATH}: {e} — run with {WRITE_ENV}=1 to generate it")),
    )
    .unwrap();
    assert_eq!(committed, computed, "{VECTORS_PATH} is stale — regenerate it with {WRITE_ENV}=1");
}

#[test]
fn the_rfc8032_signer_reproduces_the_rfc_test_vector() {
    // RFC 8032 §7.1, TEST 1 (empty message).
    let seed: [u8; 32] = core::array::from_fn(|i| {
        u8::from_str_radix(&"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"[2 * i..2 * i + 2], 16)
            .unwrap()
    });
    assert_eq!(
        hex(&ed25519_public_key(&seed)),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let signature = ed25519_sign(&seed, b"");
    assert_eq!(
        hex(&signature),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    let public = ed25519_public_key(&seed);
    assert!(ed25519_verify_strict(&public, b"", &signature));
    let mut forged = signature;
    forged[63] ^= 1;
    assert!(!ed25519_verify_strict(&public, b"", &forged));
    assert!(!ed25519_verify_strict(&public, b"x", &signature));
}
