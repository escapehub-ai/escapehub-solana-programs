//! Staged launch — the creator's signature over one exact coin.
//!
//! A staged launch is a public coin whose creator signs its details off-chain,
//! for free, and whose FIRST BUYER creates it on-chain: `create_staged_and_buy`
//! creates the coin and makes that buyer's purchase in one instruction. The
//! creator never signs a transaction, pays nothing and is never an account of
//! it; the creator's signature is the material that proves the coin is theirs.
//!
//! ## What the signature binds
//!
//! The creator signs the UTF-8 [launch message](StagedLaunch::matches_message)
//! with their wallet key. It names the staged mint, and the mint is a PDA of
//! this program over (creator, [`staged_launch_hash`], nonce)
//! (`mint_pda::staged_mint_signer_seeds`): so the signature commits to this
//! program, the creator and every launch parameter — the name, symbol, metadata
//! URI and fee routing are hashed into the address and also stated in the text.
//! One mint can be created once, so a signature creates at most one coin.
//!
//! **The signature is bound to one network.** The launch hash's domain tag
//! names the network the program is built for ([`STAGED_LAUNCH_DOMAIN`]:
//! `escapehub:staged-launch:devnet` for the default build,
//! `escapehub:staged-launch:mainnet` for the `mainnet` build). The programs run
//! under the same program ids on devnet and mainnet (one id per program on
//! every network), so without the network in the hash a creator's devnet
//! signature would name the same mint, and create the same coin, on mainnet.
//! With it the same launch has a different staged mint on each network, and a
//! signature names exactly one of them.
//!
//! The text states the name, symbol and URI escaped (a backslash as `\\`,
//! every control character and the line and paragraph separators as `\u` and
//! four upper-case hex digits), so a value can never add, split or end a line
//! of the text the creator's wallet shows: the message has exactly its six
//! lines whatever the coin is called. The escaping is injective, so the text
//! still names exactly one set of details; the launch hash and the
//! instruction carry the strings' raw bytes.
//!
//! ## How the program checks it
//!
//! The creator signature is the transaction's LAST Ed25519 instruction after
//! the executing top-level instruction (`last_ed25519_after_current`): of the
//! top-level instructions that follow the one executing this check, the last
//! one whose program is the Ed25519 program. Other instructions may stand
//! anywhere around it — a wallet's own checks before and after (Lighthouse
//! assertions), an instruction between the purchase and the signature, one
//! after the signature — but no other Ed25519 instruction may follow it: the
//! last one is the one checked. That instruction must be the Ed25519 program's
//! signature-verification instruction in exactly one canonical layout
//! ([`check_creator_signature_instruction`]): one signature whose public key,
//! signature and message all live in that instruction's own data
//! (`u16::MAX` instruction indexes, fixed offsets 16 / 48 / 112, nothing after
//! the message, no accounts). With that layout the bytes the program reads
//! here are exactly the bytes the precompile verifies. This instruction does
//! not re-check the signature: the precompile instruction runs later in the
//! same transaction and a failed verification fails the whole transaction.
//!
//! Every transaction whose last instruction is the creator signature — the
//! shape EscapeHub builds — is accepted as before: the executing instruction
//! is never an Ed25519 instruction (a precompile invokes no program), so that
//! last instruction is the first one the backwards scan meets.
//!
//! The precompile instruction is read through the instructions sysvar, which
//! always describes the transaction's top-level instructions; the executing
//! index it records is the top-level one. So a program that reaches
//! `create_staged_and_buy` by CPI (a program or multisig wallet as first
//! buyer) is checked the same way, and the creator signature must follow that
//! program's own top-level instruction.
//!
//! Heap: the scan reads the sysvar in place and allocates nothing; the only
//! allocation is the copy of the precompile instruction the sysvar read makes
//! (`load_instruction_at_checked`); the message is compared in place against
//! the launch details — escaped while they are compared — and the mint's
//! base58 text, which is encoded into a stack buffer.

use anchor_lang::prelude::*;
use solana_sha256_hasher::hashv;
use escape_fee::state::CreatorFeeRouting;

use crate::errors::EscapeCurveError;

/// Domain tag of the launch hash on Solana devnet (the default build).
pub const STAGED_LAUNCH_DOMAIN_DEVNET: &[u8] = b"escapehub:staged-launch:devnet";

/// Domain tag of the launch hash on Solana mainnet (the `mainnet` build).
pub const STAGED_LAUNCH_DOMAIN_MAINNET: &[u8] = b"escapehub:staged-launch:mainnet";

/// Domain tag of [`staged_launch_hash`]: the network this program is built for
/// (the `mainnet` cargo feature, the same switch that selects the program ids
/// in escape_fee's `program_ids.rs`). Every off-chain copy of the launch hash
/// — the Go backend, the web app, the E2E harness — picks the domain by the
/// chain it acts on, and the shared vectors (`tests/vectors/staged_launch.json`)
/// pin both domains.
#[cfg(not(feature = "mainnet"))]
pub const STAGED_LAUNCH_DOMAIN: &[u8] = STAGED_LAUNCH_DOMAIN_DEVNET;
#[cfg(feature = "mainnet")]
pub const STAGED_LAUNCH_DOMAIN: &[u8] = STAGED_LAUNCH_DOMAIN_MAINNET;

/// The launch message's first line and the label of its second (the mint).
const MESSAGE_HEADER_AND_TOKEN_LABEL: &[u8] = b"EscapeHub token launch\nToken: ";
const MESSAGE_NAME_LABEL: &[u8] = b"\nName: ";
const MESSAGE_SYMBOL_LABEL: &[u8] = b"\nSymbol: ";
const MESSAGE_METADATA_LABEL: &[u8] = b"\nMetadata: ";
const MESSAGE_CREATOR_FEES_LABEL: &[u8] = b"\nCreator fees: ";

/// The hex digits of a `\u` escape: upper case.
const ESCAPE_HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// The Ed25519 signature-verification instruction's canonical layout: a
/// 16-byte header for one signature, then the public key, the signature and
/// the message, in that order, all in this instruction's own data.
pub const ED25519_PUBLIC_KEY_OFFSET: usize = 16;
pub const ED25519_SIGNATURE_OFFSET: usize = 48;
pub const ED25519_MESSAGE_OFFSET: usize = 112;
/// The instruction-index value meaning "this instruction's own data".
pub const ED25519_OWN_INSTRUCTION: u16 = u16::MAX;

/// Borsh ordinal of a fee routing: the byte `staged_launch_hash` commits to.
fn fee_routing_byte(fee_routing: CreatorFeeRouting) -> u8 {
    match fee_routing {
        CreatorFeeRouting::Cashback => 0,
        CreatorFeeRouting::Sharing => 1,
    }
}

/// The launch message's fee-routing value.
fn fee_routing_label(fee_routing: CreatorFeeRouting) -> &'static [u8] {
    match fee_routing {
        CreatorFeeRouting::Cashback => b"Cashback",
        CreatorFeeRouting::Sharing => b"Sharing",
    }
}

/// The launch hash a staged mint commits to:
///
/// ```text
/// sha256( domain || creator(32) || fee_routing(1)
///         || u32le(len name) || name || u32le(len symbol) || symbol || u32le(len uri) || uri )
/// ```
///
/// with `domain` = [`STAGED_LAUNCH_DOMAIN`], the build's network's tag. The
/// length prefixes make it injective over the three strings.
pub fn staged_launch_hash(
    creator: &Pubkey,
    fee_routing: CreatorFeeRouting,
    name: &str,
    symbol: &str,
    uri: &str,
) -> [u8; 32] {
    staged_launch_hash_in(STAGED_LAUNCH_DOMAIN, creator, fee_routing, name, symbol, uri)
}

/// [`staged_launch_hash`] under an explicit network domain — the program uses
/// only the build's own; the vector generator uses both.
pub fn staged_launch_hash_in(
    domain: &[u8],
    creator: &Pubkey,
    fee_routing: CreatorFeeRouting,
    name: &str,
    symbol: &str,
    uri: &str,
) -> [u8; 32] {
    let routing = [fee_routing_byte(fee_routing)];
    let name_len = (name.len() as u32).to_le_bytes();
    let symbol_len = (symbol.len() as u32).to_le_bytes();
    let uri_len = (uri.len() as u32).to_le_bytes();
    hashv(&[
        domain,
        creator.as_ref(),
        &routing,
        &name_len,
        name.as_bytes(),
        &symbol_len,
        symbol.as_bytes(),
        &uri_len,
        uri.as_bytes(),
    ])
    .to_bytes()
}

/// How a launch message value writes a code point it escapes.
enum Escape {
    /// A backslash, written `\\`.
    Backslash,
    /// A control code point or U+2028 / U+2029, written `\u` and the four
    /// upper-case hex digits of this code point.
    Hex(u16),
}

/// The escape of the code point that starts at `value[at]`, and that code
/// point's UTF-8 length — `None` when the message writes it as is.
///
/// `value` is valid UTF-8 (a Borsh `String`), so a byte below 0x80 is a code
/// point of its own and 0xC2 and 0xE2 only ever start one: the escaped code
/// points are exactly a backslash, the bytes 0x00–0x1F and 0x7F, the sequences
/// C2 80 – C2 9F (U+0080–U+009F, whose second byte is the code point) and
/// E2 80 A8 / E2 80 A9 (U+2028 / U+2029).
#[inline(always)]
fn escape_at(value: &[u8], at: usize) -> Option<(Escape, usize)> {
    match value[at] {
        b'\\' => Some((Escape::Backslash, 1)),
        b @ (0x00..=0x1F | 0x7F) => Some((Escape::Hex(u16::from(b)), 1)),
        0xC2 => match value.get(at + 1) {
            Some(&b @ 0x80..=0x9F) => Some((Escape::Hex(u16::from(b)), 2)),
            _ => None,
        },
        0xE2 => match (value.get(at + 1), value.get(at + 2)) {
            (Some(0x80), Some(&b @ (0xA8 | 0xA9))) => Some((Escape::Hex(0x2000 | u16::from(b & 0x3F)), 3)),
            _ => None,
        },
        _ => None,
    }
}

/// `signed` without `escape` at its start — `None` when it does not start
/// with exactly that escape. Compared byte by byte: no call, no copy.
#[inline(always)]
fn strip_escape(signed: &[u8], escape: Escape) -> Option<&[u8]> {
    match escape {
        Escape::Backslash => match signed.split_first_chunk::<2>() {
            Some((&[b'\\', b'\\'], rest)) => Some(rest),
            _ => None,
        },
        Escape::Hex(code_point) => {
            let (written, rest) = signed.split_first_chunk::<6>()?;
            let digit = |shift: u16| ESCAPE_HEX_DIGITS[usize::from((code_point >> shift) & 0xF)];
            (written[0] == b'\\'
                && written[1] == b'u'
                && written[2] == digit(12)
                && written[3] == digit(8)
                && written[4] == digit(4)
                && written[5] == digit(0))
            .then_some(rest)
        }
    }
}

/// `signed` without the escaped text of `value` at its start — `None` when it
/// does not start with exactly that text. Every run of bytes written as is is
/// compared as one slice and every escape byte by byte; nothing is allocated.
fn strip_escaped<'a>(signed: &'a [u8], value: &str) -> Option<&'a [u8]> {
    let value = value.as_bytes();
    let mut rest = signed;
    let mut run = 0;
    let mut at = 0;
    while at < value.len() {
        let Some((escape, utf8_len)) = escape_at(value, at) else {
            at += 1;
            continue;
        };
        if run < at {
            rest = rest.strip_prefix(&value[run..at])?;
        }
        rest = strip_escape(rest, escape)?;
        at += utf8_len;
        run = at;
    }
    rest.strip_prefix(&value[run..])
}

/// The coin a creator signature is for.
pub struct StagedLaunch<'a> {
    pub creator: &'a Pubkey,
    pub mint: &'a Pubkey,
    pub name: &'a str,
    pub symbol: &'a str,
    pub uri: &'a str,
    pub fee_routing: CreatorFeeRouting,
}

impl StagedLaunch<'_> {
    /// True iff `signed` is exactly this launch's message — UTF-8 lines
    /// separated by `\n`, no trailing newline:
    ///
    /// ```text
    /// EscapeHub token launch
    /// Token: <staged mint, base58>
    /// Name: <name, escaped>
    /// Symbol: <symbol, escaped>
    /// Metadata: <uri, escaped>
    /// Creator fees: <Cashback|Sharing>
    /// ```
    ///
    /// A value is written escaped: a backslash as `\\`; every control code
    /// point (Unicode `Cc`: U+0000–U+001F, U+007F–U+009F) and the line and
    /// paragraph separators U+2028 and U+2029 as `\u` and exactly four
    /// upper-case hex digits (a line feed is `\u000A`); every other code point
    /// as its UTF-8 bytes. No escaped value holds a line break, a backslash
    /// only ever starts an escape, and only these exact escapes match.
    ///
    /// Compared segment by segment in place, each value escaped as it is
    /// compared; nothing is allocated.
    #[inline(never)]
    pub fn matches_message(&self, signed: &[u8]) -> bool {
        let mut mint_base58 = [0u8; 44];
        let mint_len = five8::encode_32(self.mint.as_array(), &mut mint_base58) as usize;
        signed
            .strip_prefix(MESSAGE_HEADER_AND_TOKEN_LABEL)
            .and_then(|rest| rest.strip_prefix(&mint_base58[..mint_len]))
            .and_then(|rest| rest.strip_prefix(MESSAGE_NAME_LABEL))
            .and_then(|rest| strip_escaped(rest, self.name))
            .and_then(|rest| rest.strip_prefix(MESSAGE_SYMBOL_LABEL))
            .and_then(|rest| strip_escaped(rest, self.symbol))
            .and_then(|rest| rest.strip_prefix(MESSAGE_METADATA_LABEL))
            .and_then(|rest| strip_escaped(rest, self.uri))
            .and_then(|rest| rest.strip_prefix(MESSAGE_CREATOR_FEES_LABEL))
            .and_then(|rest| rest.strip_prefix(fee_routing_label(self.fee_routing)))
            .is_some_and(<[u8]>::is_empty)
    }

    /// This launch's message as bytes (host side: the golden vectors and the
    /// tests sign it; the program only compares).
    #[cfg(test)]
    pub fn message(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MESSAGE_HEADER_AND_TOKEN_LABEL);
        out.extend_from_slice(self.mint.to_string().as_bytes());
        out.extend_from_slice(MESSAGE_NAME_LABEL);
        out.extend_from_slice(escaped(self.name).as_bytes());
        out.extend_from_slice(MESSAGE_SYMBOL_LABEL);
        out.extend_from_slice(escaped(self.symbol).as_bytes());
        out.extend_from_slice(MESSAGE_METADATA_LABEL);
        out.extend_from_slice(escaped(self.uri).as_bytes());
        out.extend_from_slice(MESSAGE_CREATOR_FEES_LABEL);
        out.extend_from_slice(fee_routing_label(self.fee_routing));
        out
    }
}

/// A launch message value, escaped (host side) — the escape rule written over
/// code points, independently of the comparator's byte scan, so each checks
/// the other.
#[cfg(test)]
fn escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                out.push_str(&format!("\\u{:04X}", u32::from(c)))
            }
            c => out.push(c),
        }
    }
    out
}

/// Check one instruction as the creator signature of `launch`: the Ed25519
/// program, no accounts, and `data` in the canonical layout (all u16 little
/// endian):
///
/// ```text
/// [0]        num_signatures              = 1
/// [1]        padding                     = 0
/// [2..4]     signature_offset            = 48
/// [4..6]     signature_instruction_index = 0xFFFF
/// [6..8]     public_key_offset           = 16
/// [8..10]    public_key_instruction_index= 0xFFFF
/// [10..12]   message_data_offset         = 112
/// [12..14]   message_data_size           = M
/// [14..16]   message_instruction_index   = 0xFFFF
/// [16..48]   public key — the creator
/// [48..112]  signature  — verified by the precompile, not here
/// [112..]    message    — exactly the launch message; data length 112 + M
/// ```
pub fn check_creator_signature_instruction(
    program_id: &Pubkey,
    account_count: usize,
    data: &[u8],
    launch: &StagedLaunch,
) -> Result<()> {
    require_keys_eq!(
        *program_id,
        solana_sdk_ids::ed25519_program::ID,
        EscapeCurveError::CreatorSignatureMissing
    );
    require!(account_count == 0, EscapeCurveError::CreatorSignatureMalformed);
    require!(data.len() >= ED25519_MESSAGE_OFFSET, EscapeCurveError::CreatorSignatureMalformed);
    let u16_at = |offset: usize| u16::from_le_bytes([data[offset], data[offset + 1]]);
    require!(
        data[0] == 1
            && data[1] == 0
            && u16_at(2) as usize == ED25519_SIGNATURE_OFFSET
            && u16_at(4) == ED25519_OWN_INSTRUCTION
            && u16_at(6) as usize == ED25519_PUBLIC_KEY_OFFSET
            && u16_at(8) == ED25519_OWN_INSTRUCTION
            && u16_at(10) as usize == ED25519_MESSAGE_OFFSET
            && u16_at(14) == ED25519_OWN_INSTRUCTION
            && data.len() == ED25519_MESSAGE_OFFSET + u16_at(12) as usize,
        EscapeCurveError::CreatorSignatureMalformed
    );
    require!(
        data[ED25519_PUBLIC_KEY_OFFSET..ED25519_SIGNATURE_OFFSET] == launch.creator.as_ref()[..],
        EscapeCurveError::CreatorSignatureWrongSigner
    );
    require!(
        launch.matches_message(&data[ED25519_MESSAGE_OFFSET..]),
        EscapeCurveError::CreatorSignatureMismatch
    );
    Ok(())
}

/// The little-endian `u16` at `at` of the instructions sysvar's data, or
/// `None` past its end.
fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// The program id of top-level instruction `index`, read in place from the
/// instructions sysvar's data — `None` when any read falls outside it. The
/// sysvar's layout (`solana_instructions_sysvar::construct_instructions_data`):
///
/// ```text
/// [0..2]              u16 instruction count n
/// [2 + 2i .. 4 + 2i]  u16 offset of instruction i, for i < n
/// at that offset:     u16 account count k, k × (meta byte, pubkey) = 33 bytes
///                     each, the program id (32), u16 data length, the data
/// [len - 2 .. len]    u16 index of the executing top-level instruction
/// ```
///
/// The caller keeps `index` below the instruction count.
fn program_id_at(data: &[u8], index: usize) -> Option<&[u8]> {
    let start = usize::from(u16_at(data, 2usize.checked_add(index.checked_mul(2)?)?)?);
    let account_count = usize::from(u16_at(data, start)?);
    let at = start.checked_add(2)?.checked_add(account_count.checked_mul(33)?)?;
    data.get(at..at.checked_add(32)?)
}

/// The index of the transaction's last Ed25519 instruction after the
/// executing top-level instruction: the instructions after it are scanned
/// from the last one backwards and the scan stops at the first Ed25519
/// instruction. `None` when there is none, or when any read falls outside the
/// data. Reads in place; allocates nothing.
fn last_ed25519_after_current(data: &[u8]) -> Option<usize> {
    if data.len() < 4 {
        return None;
    }
    let count = usize::from(u16_at(data, 0)?);
    let current = usize::from(u16_at(data, data.len() - 2)?);
    for index in (current.checked_add(1)?..count).rev() {
        if program_id_at(data, index)? == solana_sdk_ids::ed25519_program::ID.as_ref() {
            return Some(index);
        }
    }
    None
}

/// Verify that the transaction's last Ed25519 instruction after the executing
/// top-level instruction (`last_ed25519_after_current`) is the creator
/// signature of `launch` ([`check_creator_signature_instruction`]), read from
/// the instructions sysvar (`load_instruction_at_checked` refuses any other
/// account). No such instruction, or a sysvar read that falls outside its
/// data, fails as a missing signature.
#[inline(never)]
pub fn verify_creator_signature(instructions_sysvar: &AccountInfo, launch: &StagedLaunch) -> Result<()> {
    require_keys_eq!(
        *instructions_sysvar.key,
        solana_instructions_sysvar::ID,
        EscapeCurveError::CreatorSignatureMissing
    );
    let index = {
        let data = instructions_sysvar.try_borrow_data()?;
        last_ed25519_after_current(&data)
    }
    .ok_or(EscapeCurveError::CreatorSignatureMissing)?;
    let signature = solana_instructions_sysvar::load_instruction_at_checked(index, instructions_sysvar)
        .map_err(|_| EscapeCurveError::CreatorSignatureMissing)?;
    check_creator_signature_instruction(
        &signature.program_id,
        signature.accounts.len(),
        &signature.data,
        launch,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_lang::solana_program::instruction::{AccountMeta, Instruction};
    use solana_instruction::{BorrowedAccountMeta, BorrowedInstruction};

    const ED25519: Pubkey = solana_sdk_ids::ed25519_program::ID;

    fn launch<'a>(creator: &'a Pubkey, mint: &'a Pubkey) -> StagedLaunch<'a> {
        StagedLaunch {
            creator,
            mint,
            name: "Staged Coin",
            symbol: "STG",
            uri: "https://example.invalid/staged.json",
            fee_routing: CreatorFeeRouting::Sharing,
        }
    }

    /// The canonical creator-signature instruction data for `message` (the
    /// signature bytes are opaque here: the precompile verifies them).
    fn canonical_data(creator: &Pubkey, message: &[u8]) -> Vec<u8> {
        let mut data = Vec::with_capacity(ED25519_MESSAGE_OFFSET + message.len());
        data.extend_from_slice(&[1, 0]);
        for v in [
            ED25519_SIGNATURE_OFFSET as u16,
            ED25519_OWN_INSTRUCTION,
            ED25519_PUBLIC_KEY_OFFSET as u16,
            ED25519_OWN_INSTRUCTION,
            ED25519_MESSAGE_OFFSET as u16,
            message.len() as u16,
            ED25519_OWN_INSTRUCTION,
        ] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        data.extend_from_slice(creator.as_ref());
        data.extend_from_slice(&[0x5a; 64]);
        data.extend_from_slice(message);
        data
    }

    fn check(data: &[u8], launch: &StagedLaunch) -> Result<()> {
        check_creator_signature_instruction(&ED25519, 0, data, launch)
    }

    #[test]
    fn domain_tags_name_the_network() {
        assert_eq!(STAGED_LAUNCH_DOMAIN_DEVNET, b"escapehub:staged-launch:devnet");
        assert_eq!(STAGED_LAUNCH_DOMAIN_MAINNET, b"escapehub:staged-launch:mainnet");
        #[cfg(not(feature = "mainnet"))]
        assert_eq!(STAGED_LAUNCH_DOMAIN, STAGED_LAUNCH_DOMAIN_DEVNET);
        #[cfg(feature = "mainnet")]
        assert_eq!(STAGED_LAUNCH_DOMAIN, STAGED_LAUNCH_DOMAIN_MAINNET);
    }

    #[test]
    fn the_same_launch_hashes_differently_on_each_network() {
        let creator = Pubkey::new_unique();
        let devnet = staged_launch_hash_in(STAGED_LAUNCH_DOMAIN_DEVNET, &creator, CreatorFeeRouting::Sharing, "Name", "SYM", "ipfs://x");
        let mainnet = staged_launch_hash_in(STAGED_LAUNCH_DOMAIN_MAINNET, &creator, CreatorFeeRouting::Sharing, "Name", "SYM", "ipfs://x");
        assert_ne!(devnet, mainnet, "a devnet signature would name the mainnet mint");
        assert_eq!(
            staged_launch_hash(&creator, CreatorFeeRouting::Sharing, "Name", "SYM", "ipfs://x"),
            staged_launch_hash_in(STAGED_LAUNCH_DOMAIN, &creator, CreatorFeeRouting::Sharing, "Name", "SYM", "ipfs://x")
        );
    }

    #[test]
    fn launch_hash_is_the_documented_preimage() {
        let creator = Pubkey::new_unique();
        let mut preimage = STAGED_LAUNCH_DOMAIN.to_vec();
        preimage.extend_from_slice(creator.as_ref());
        preimage.push(1);
        for s in ["Name", "SYM", "ipfs://x"] {
            preimage.extend_from_slice(&(s.len() as u32).to_le_bytes());
            preimage.extend_from_slice(s.as_bytes());
        }
        assert_eq!(
            staged_launch_hash(&creator, CreatorFeeRouting::Sharing, "Name", "SYM", "ipfs://x"),
            solana_sha256_hasher::hash(&preimage).to_bytes()
        );
    }

    #[test]
    fn launch_hash_commits_to_every_parameter() {
        let creator = Pubkey::new_unique();
        let base = staged_launch_hash(&creator, CreatorFeeRouting::Cashback, "ab", "c", "u");
        let variants = [
            staged_launch_hash(&Pubkey::new_unique(), CreatorFeeRouting::Cashback, "ab", "c", "u"),
            staged_launch_hash(&creator, CreatorFeeRouting::Sharing, "ab", "c", "u"),
            staged_launch_hash(&creator, CreatorFeeRouting::Cashback, "abc", "c", "u"),
            staged_launch_hash(&creator, CreatorFeeRouting::Cashback, "ab", "C", "u"),
            staged_launch_hash(&creator, CreatorFeeRouting::Cashback, "ab", "c", "u2"),
            // The same bytes split differently between the strings.
            staged_launch_hash(&creator, CreatorFeeRouting::Cashback, "a", "bc", "u"),
            staged_launch_hash(&creator, CreatorFeeRouting::Cashback, "ab", "", "cu"),
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(*v, base, "variant {i}");
        }
    }

    #[test]
    fn fee_routing_byte_is_the_borsh_ordinal() {
        for routing in [CreatorFeeRouting::Cashback, CreatorFeeRouting::Sharing] {
            assert_eq!(vec![fee_routing_byte(routing)], routing.try_to_vec().unwrap());
        }
    }

    #[test]
    fn message_is_the_documented_text() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let want = format!(
            "EscapeHub token launch\nToken: {mint}\nName: Staged Coin\nSymbol: STG\nMetadata: https://example.invalid/staged.json\nCreator fees: Sharing"
        );
        assert_eq!(l.message(), want.as_bytes());
        assert!(l.matches_message(want.as_bytes()));
        let cashback = StagedLaunch { fee_routing: CreatorFeeRouting::Cashback, ..launch(&creator, &mint) };
        assert!(cashback.message().ends_with(b"\nCreator fees: Cashback"));
        assert!(cashback.matches_message(&cashback.message()));
    }

    /// Every escaped code point: the C0 controls, DEL, the C1 controls and
    /// the line and paragraph separators.
    fn escaped_code_points() -> impl Iterator<Item = char> {
        (0x00..=0x1F)
            .chain(0x7F..=0x9F)
            .chain([0x2028, 0x2029])
            .map(|c| char::from_u32(c).unwrap())
    }

    /// The six values of a message's lines, as text.
    fn lines(message: &[u8]) -> Vec<String> {
        std::str::from_utf8(message).unwrap().split('\n').map(str::to_string).collect()
    }

    // A name, symbol or URI with control characters or line separators is
    // signed escaped — never refused: any text a coin may carry can be
    // launched, and the signed message still has exactly its six lines.
    #[test]
    fn message_escapes_every_control_and_separator_and_the_backslash_in_every_value() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let mut cases: Vec<(char, String)> =
            escaped_code_points().map(|c| (c, format!("\\u{:04X}", u32::from(c)))).collect();
        cases.push(('\\', "\\\\".to_string()));
        assert_eq!(cases.len(), 32 + 33 + 2 + 1);
        for (c, escape) in cases {
            let value = format!("a{c}b");
            let l = StagedLaunch { name: &value, symbol: &value, uri: &value, ..launch(&creator, &mint) };
            let message = l.message();
            assert!(l.matches_message(&message), "U+{:04X}", u32::from(c));
            let want = format!("a{escape}b");
            assert_eq!(
                lines(&message)[2..5],
                [format!("Name: {want}"), format!("Symbol: {want}"), format!("Metadata: {want}")],
                "U+{:04X}",
                u32::from(c)
            );
        }
        // A line feed is exactly `\u000A`; a tab, `\u0009`; NEL, `\u0085`.
        for (value, want) in [("\n", "\\u000A"), ("\t", "\\u0009"), ("\u{85}", "\\u0085"), ("\u{2028}", "\\u2028")] {
            assert_eq!(escaped(value), want);
        }
    }

    #[test]
    fn every_other_code_point_is_its_utf8_bytes() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        // Multi-byte UTF-8, and the neighbours of every escaped range: U+00A0
        // (C2 A0), U+2027 and U+202A (E2 80 A7 / AA), zero-width and bidi
        // format characters (not controls), and a `u` and hex digits.
        let value = "Ünïcødé «coin» \"q\" € 😀 \u{a0}\u{2027}\u{202a}\u{200b}\u{feff} u000A";
        assert_eq!(escaped(value), value);
        let l = StagedLaunch { name: value, symbol: value, uri: value, ..launch(&creator, &mint) };
        assert!(l.matches_message(&l.message()));
        assert_eq!(lines(&l.message())[2], format!("Name: {value}"));
    }

    #[test]
    fn an_escaped_message_has_its_six_lines_and_no_raw_control_or_separator_in_a_value() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let every: String = escaped_code_points().chain(['\\']).collect();
        let l = StagedLaunch { name: &every, symbol: &every, uri: &every, ..launch(&creator, &mint) };
        let message = l.message();
        assert!(l.matches_message(&message));
        let lines = lines(&message);
        assert_eq!(lines.len(), 6);
        for value in &lines[2..5] {
            assert!(
                !value.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
                "{value:?}"
            );
        }
        // The raw (unescaped) text is never this launch's message.
        let raw = format!(
            "EscapeHub token launch\nToken: {mint}\nName: {every}\nSymbol: {every}\nMetadata: {every}\nCreator fees: Sharing"
        );
        assert!(!l.matches_message(raw.as_bytes()));
    }

    #[test]
    fn escaping_is_injective() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        // A literal `\u000A` and a line feed; a literal `\\` and one backslash;
        // a backslash spelled as a `\u` escape and a backslash; one backslash
        // and two.
        for (left, right) in [("a\\u000Ab", "a\nb"), ("a\\\\b", "a\\b"), ("a\\u005Cb", "a\\b"), ("\\", "\\\\")] {
            let l = StagedLaunch { name: left, ..launch(&creator, &mint) };
            let r = StagedLaunch { name: right, ..launch(&creator, &mint) };
            assert_ne!(l.message(), r.message(), "{left:?} / {right:?}");
            assert!(!l.matches_message(&r.message()), "{left:?} / {right:?}");
            assert!(!r.matches_message(&l.message()), "{left:?} / {right:?}");
        }
    }

    #[test]
    fn only_the_canonical_escape_matches() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        // (name, its escaped line, texts that must not match it)
        let cases: [(&str, &str, &[&str]); 5] = [
            ("a\nb", "a\\u000Ab", &["a\nb", "a\\u000ab", "a\\nb", "a\\x0Ab", "a\\U000Ab", "a\\u{A}b", "a\\u0Ab", "a\\u00000Ab"]),
            ("a\u{1c}b", "a\\u001Cb", &["a\u{1c}b", "a\\u001cb", "a\\u1Cb"]),
            ("a\u{9f}b", "a\\u009Fb", &["a\u{9f}b", "a\\u009fb", "a\\u00C2\\u009Fb"]),
            ("a\\b", "a\\\\b", &["a\\b", "a\\u005Cb", "a\\\\\\b"]),
            ("aAb", "aAb", &["a\\u0041b", "a\\Ab"]),
        ];
        for (name, line, refused) in cases {
            let l = StagedLaunch { name, ..launch(&creator, &mint) };
            let text = String::from_utf8(l.message()).unwrap();
            assert!(text.contains(&format!("\nName: {line}\n")), "{name:?}");
            for other in refused {
                let forged = text.replace(&format!("\nName: {line}\n"), &format!("\nName: {other}\n"));
                assert_ne!(forged, text, "{name:?} / {other:?}");
                assert!(!l.matches_message(forged.as_bytes()), "{name:?} must not match {other:?}");
            }
        }
    }

    /// The comparator's byte scan and the code-point escaper agree on every
    /// value of up to three code points drawn from the escaped classes, their
    /// neighbours and plain text — runs and escapes at the start, the end and
    /// side by side.
    #[test]
    fn the_byte_scan_agrees_with_the_code_point_escaper() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let alphabet = [
            'a', 'u', '0', 'é', '€', '😀', '\\', '\0', '\t', '\n', '\r', '\u{1f}', '\u{7f}', '\u{80}', '\u{85}', '\u{9f}',
            '\u{a0}', '\u{2027}', '\u{2028}', '\u{2029}', '\u{202a}',
        ];
        let mut values = vec![String::new()];
        let mut longest = vec![String::new()];
        for _ in 0..3 {
            longest = longest.iter().flat_map(|v| alphabet.iter().map(move |c| format!("{v}{c}"))).collect();
            values.extend(longest.iter().cloned());
        }
        assert_eq!(values.len(), 1 + 21 + 21 * 21 + 21 * 21 * 21);
        for value in &values {
            let l = StagedLaunch { name: value, symbol: value, uri: value, ..launch(&creator, &mint) };
            let message = l.message();
            assert!(l.matches_message(&message), "{value:?}");
            assert_eq!(lines(&message).len(), 6, "{value:?}");
            if escaped(value) != *value {
                let raw = String::from_utf8(message).unwrap().replace(&escaped(value), value);
                assert!(!l.matches_message(raw.as_bytes()), "the raw {value:?} must not match");
            }
        }
    }

    #[test]
    fn message_matching_is_exact() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let good = l.message();
        let text = String::from_utf8(good.clone()).unwrap();
        let tampered: Vec<Vec<u8>> = vec![
            text.replace("EscapeHub token launch", "EscapeHub token launch!").into_bytes(),
            text.replace(&mint.to_string(), &Pubkey::new_unique().to_string()).into_bytes(),
            text.replace("Name: Staged Coin", "Name: Staged Coins").into_bytes(),
            text.replace("Symbol: STG", "Symbol: STX").into_bytes(),
            text.replace("staged.json", "other.json").into_bytes(),
            text.replace("Creator fees: Sharing", "Creator fees: Cashback").into_bytes(),
            text.replace("\nName", "\r\nName").into_bytes(),
            format!("{text}\n").into_bytes(),
            format!(" {text}").into_bytes(),
            good[..good.len() - 1].to_vec(),
            text.replace("\nSymbol: STG", "").into_bytes(),
            Vec::new(),
        ];
        for (i, t) in tampered.iter().enumerate() {
            assert_ne!(*t, good, "variant {i} must differ");
            assert!(!l.matches_message(t), "variant {i} must not match");
        }
    }

    #[test]
    fn canonical_instruction_is_accepted() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        check(&canonical_data(&creator, &l.message()), &l).unwrap();
    }

    #[test]
    fn every_header_field_is_pinned() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let good = canonical_data(&creator, &l.message());
        // (byte offset, replacement value) for every header byte the layout fixes.
        let mutations: [(usize, u8); 16] = [
            (0, 0),
            (0, 2),
            (1, 1),
            (2, 47),
            (3, 1),
            (4, 0),
            (5, 0),
            (6, 15),
            (7, 1),
            (8, 0),
            (9, 0x7f),
            (10, 111),
            (11, 1),
            (12, good[12].wrapping_add(1)),
            (14, 1),
            (15, 0),
        ];
        for (offset, value) in mutations {
            let mut bad = good.clone();
            assert_ne!(bad[offset], value, "byte {offset} must change");
            bad[offset] = value;
            assert_eq!(
                check(&bad, &l).unwrap_err(),
                EscapeCurveError::CreatorSignatureMalformed.into(),
                "byte {offset} = {value}"
            );
        }
        // A message-size field one short, with the data trimmed to match, is a
        // different (truncated) message, not a layout fault.
        let mut short = good.clone();
        short.pop();
        let size = (l.message().len() - 1) as u16;
        short[12..14].copy_from_slice(&size.to_le_bytes());
        assert_eq!(check(&short, &l).unwrap_err(), EscapeCurveError::CreatorSignatureMismatch.into());
    }

    #[test]
    fn trailing_truncated_or_extra_signature_data_is_refused() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let good = canonical_data(&creator, &l.message());
        let mut trailing = good.clone();
        trailing.push(0);
        let cases: Vec<Vec<u8>> = vec![trailing, good[..good.len() - 1].to_vec(), good[..111].to_vec(), Vec::new()];
        for (i, bad) in cases.iter().enumerate() {
            assert_eq!(check(bad, &l).unwrap_err(), EscapeCurveError::CreatorSignatureMalformed.into(), "case {i}");
        }
    }

    #[test]
    fn accounts_or_another_program_are_refused() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let good = canonical_data(&creator, &l.message());
        assert_eq!(
            check_creator_signature_instruction(&ED25519, 1, &good, &l).unwrap_err(),
            EscapeCurveError::CreatorSignatureMalformed.into()
        );
        for program in [
            solana_sdk_ids::secp256k1_program::ID,
            solana_sdk_ids::secp256r1_program::ID,
            crate::ID,
            Pubkey::new_unique(),
        ] {
            assert_eq!(
                check_creator_signature_instruction(&program, 0, &good, &l).unwrap_err(),
                EscapeCurveError::CreatorSignatureMissing.into(),
                "{program}"
            );
        }
    }

    #[test]
    fn another_signer_or_message_is_refused() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        assert_eq!(
            check(&canonical_data(&Pubkey::new_unique(), &l.message()), &l).unwrap_err(),
            EscapeCurveError::CreatorSignatureWrongSigner.into()
        );
        let other_mint = Pubkey::new_unique();
        let other = launch(&creator, &other_mint);
        assert_eq!(
            check(&canonical_data(&creator, &other.message()), &l).unwrap_err(),
            EscapeCurveError::CreatorSignatureMismatch.into()
        );
    }

    /// The instructions sysvar's data for a transaction of `instructions`,
    /// built by the runtime's own serializer, with `current` as the index of
    /// the executing instruction.
    fn sysvar_data(instructions: &[Instruction], current: u16) -> Vec<u8> {
        let borrowed: Vec<BorrowedInstruction> = instructions
            .iter()
            .map(|ix| BorrowedInstruction {
                program_id: &ix.program_id,
                accounts: ix
                    .accounts
                    .iter()
                    .map(|m| BorrowedAccountMeta { pubkey: &m.pubkey, is_signer: m.is_signer, is_writable: m.is_writable })
                    .collect(),
                data: &ix.data,
            })
            .collect();
        let mut data = solana_instructions_sysvar::construct_instructions_data(&borrowed);
        let n = data.len();
        data[n - 2..].copy_from_slice(&current.to_le_bytes());
        data
    }

    fn verify_data(mut data: Vec<u8>, sysvar_key: &Pubkey, l: &StagedLaunch) -> Result<()> {
        let mut lamports = 1u64;
        let owner = solana_sdk_ids::sysvar::ID;
        let info = AccountInfo::new(sysvar_key, false, false, &mut lamports, &mut data, &owner, false, 0);
        verify_creator_signature(&info, l)
    }

    fn verify_with(instructions: &[Instruction], current: u16, sysvar_key: &Pubkey, l: &StagedLaunch) -> Result<()> {
        verify_data(sysvar_data(instructions, current), sysvar_key, l)
    }

    /// The instructions of a first purchase and its neighbours, for one launch.
    struct Shapes {
        /// `create_staged_and_buy` (only its program and position matter here).
        staged: Instruction,
        /// The creator's canonical signature.
        signature: Instruction,
        /// A program wallet's top-level instruction that reaches the purchase by CPI.
        cpi: Instruction,
        /// An instruction of another program with no accounts (a memo).
        memo: Instruction,
        /// The signature's exact bytes under another program.
        signature_under_memo: Instruction,
        /// A Lighthouse-shaped wallet check: another program, one writable
        /// account, a lamports assertion (`[6, 4, 1, 0, u64 0, 0]`).
        wallet_check: Instruction,
        /// A valid Ed25519 instruction of another key over another message.
        other_ed25519: Instruction,
    }

    fn shapes(creator: &Pubkey, l: &StagedLaunch) -> Shapes {
        let mut check = vec![6, 4, 1, 0];
        check.extend_from_slice(&0u64.to_le_bytes());
        check.push(0);
        let lighthouse = Pubkey::new_unique();
        let memo = Pubkey::new_unique();
        Shapes {
            staged: Instruction {
                program_id: crate::ID,
                accounts: vec![AccountMeta::new(Pubkey::new_unique(), true), AccountMeta::new(Pubkey::new_unique(), false)],
                data: vec![1, 2, 3],
            },
            signature: Instruction { program_id: ED25519, accounts: vec![], data: canonical_data(creator, &l.message()) },
            cpi: Instruction {
                program_id: Pubkey::new_unique(),
                accounts: vec![AccountMeta::new_readonly(crate::ID, false), AccountMeta::new(Pubkey::new_unique(), false)],
                data: vec![9; 40],
            },
            memo: Instruction { program_id: memo, accounts: vec![], data: b"memo".to_vec() },
            signature_under_memo: Instruction { program_id: memo, accounts: vec![], data: canonical_data(creator, &l.message()) },
            wallet_check: Instruction {
                program_id: lighthouse,
                accounts: vec![AccountMeta::new(Pubkey::new_unique(), false)],
                data: check,
            },
            other_ed25519: Instruction {
                program_id: ED25519,
                accounts: vec![],
                data: canonical_data(&Pubkey::new_unique(), b"another message"),
            },
        }
    }

    /// A wallet's checks around our two instructions, as Phantom adds them:
    /// 13 before, our instructions unchanged and adjacent, 2 after.
    fn phantom_shape(s: &Shapes) -> (Vec<Instruction>, u16) {
        let mut ixs = vec![s.wallet_check.clone(); 13];
        ixs.push(s.staged.clone());
        ixs.push(s.signature.clone());
        ixs.extend([s.wallet_check.clone(), s.wallet_check.clone()]);
        (ixs, 13)
    }

    #[test]
    fn the_signature_is_the_last_ed25519_instruction_after_the_executing_one() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let s = shapes(&creator, &l);
        let sysvar = solana_instructions_sysvar::ID;

        let (phantom, phantom_current) = phantom_shape(&s);
        let accepted: Vec<(&str, Vec<Instruction>, u16)> = vec![
            ("[staged, signature] (the shape EscapeHub builds)", vec![s.staged.clone(), s.signature.clone()], 0),
            ("[other, staged, signature]", vec![s.memo.clone(), s.staged.clone(), s.signature.clone()], 1),
            ("13 wallet checks, staged, signature, 2 wallet checks", phantom, phantom_current),
            ("[staged, wallet check, signature]", vec![s.staged.clone(), s.wallet_check.clone(), s.signature.clone()], 0),
            ("[staged, signature, memo]", vec![s.staged.clone(), s.signature.clone(), s.memo.clone()], 0),
            ("[cpi caller, signature, memo]", vec![s.cpi.clone(), s.signature.clone(), s.memo.clone()], 0),
            ("[other Ed25519, staged, signature]", vec![s.other_ed25519.clone(), s.staged.clone(), s.signature.clone()], 1),
            ("[staged, other Ed25519, signature]", vec![s.staged.clone(), s.other_ed25519.clone(), s.signature.clone()], 0),
        ];
        for (case, ixs, current) in accepted {
            verify_with(&ixs, current, &sysvar, &l).unwrap_or_else(|e| panic!("{case}: {e:?}"));
        }

        let missing: Vec<(&str, Vec<Instruction>, u16)> = vec![
            ("[staged] — no signature", vec![s.staged.clone()], 0),
            ("[signature, staged] — the signature before the executing instruction", vec![s.signature.clone(), s.staged.clone()], 1),
            (
                "[staged, the signature's bytes under another program]",
                vec![s.staged.clone(), s.signature_under_memo.clone()],
                0,
            ),
            (
                "[staged, signature under another program, wallet checks]",
                vec![s.staged.clone(), s.signature_under_memo.clone(), s.wallet_check.clone(), s.wallet_check.clone()],
                0,
            ),
            ("the executing index is the last (c = n - 1)", vec![s.staged.clone(), s.signature.clone()], 1),
            ("the executing index past the end", vec![s.staged.clone(), s.signature.clone()], 2),
            ("the executing index u16::MAX", vec![s.staged.clone(), s.signature.clone()], u16::MAX),
        ];
        for (case, ixs, current) in missing {
            assert_eq!(
                verify_with(&ixs, current, &sysvar, &l).unwrap_err(),
                EscapeCurveError::CreatorSignatureMissing.into(),
                "{case}"
            );
        }

        // Any account other than the instructions sysvar.
        assert_eq!(
            verify_with(&[s.staged.clone(), s.signature.clone()], 0, &Pubkey::new_unique(), &l).unwrap_err(),
            EscapeCurveError::CreatorSignatureMissing.into()
        );
    }

    #[test]
    fn a_later_ed25519_instruction_is_the_one_checked() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let s = shapes(&creator, &l);
        let sysvar = solana_instructions_sysvar::ID;
        let mut trailing = canonical_data(&creator, &l.message());
        trailing.push(0);
        let other_mint = Pubkey::new_unique();
        for (case, later, error) in [
            ("a non-canonical layout", trailing, EscapeCurveError::CreatorSignatureMalformed),
            ("another key", canonical_data(&Pubkey::new_unique(), &l.message()), EscapeCurveError::CreatorSignatureWrongSigner),
            (
                "the creator over another launch",
                canonical_data(&creator, &launch(&creator, &other_mint).message()),
                EscapeCurveError::CreatorSignatureMismatch,
            ),
        ] {
            let later = Instruction { program_id: ED25519, accounts: vec![], data: later };
            for (shape, ixs, current) in [
                ("[staged, signature, later]", vec![s.staged.clone(), s.signature.clone(), later.clone()], 0u16),
                (
                    "[staged, signature, wallet check, later, wallet check]",
                    vec![s.staged.clone(), s.signature.clone(), s.wallet_check.clone(), later.clone(), s.wallet_check.clone()],
                    0,
                ),
            ] {
                assert_eq!(verify_with(&ixs, current, &sysvar, &l).unwrap_err(), error.into(), "{case}: {shape}");
            }
        }
    }

    #[test]
    fn a_truncated_or_out_of_bounds_sysvar_is_a_missing_signature() {
        let creator = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let l = launch(&creator, &mint);
        let s = shapes(&creator, &l);
        let sysvar = solana_instructions_sysvar::ID;
        let (phantom, current) = phantom_shape(&s);
        let offset_of = |data: &[u8], i: usize| usize::from(u16::from_le_bytes([data[2 + 2 * i], data[3 + 2 * i]]));
        for (good, signature_index) in
            [(sysvar_data(&[s.staged.clone(), s.signature.clone()], 0), 1), (sysvar_data(&phantom, current), 14)]
        {
            verify_data(good.clone(), &sysvar, &l).unwrap();
            let count = usize::from(u16::from_le_bytes([good[0], good[1]]));
            // Where the signature instruction's bytes end: the next
            // instruction's offset, or the executing index after the last.
            let signature_end =
                if signature_index + 1 < count { offset_of(&good, signature_index + 1) } else { good.len() - 2 };
            // Every truncation that cuts into what the check reads is a
            // missing signature; no truncation panics.
            for len in 0..good.len() {
                let result = verify_data(good[..len].to_vec(), &sysvar, &l);
                if len < signature_end {
                    assert_eq!(
                        result.unwrap_err(),
                        EscapeCurveError::CreatorSignatureMissing.into(),
                        "truncated to {len} of {} bytes",
                        good.len()
                    );
                }
            }
            let last_offset = 2 + 2 * (count - 1);
            let mut corrupt: Vec<(&str, Vec<u8>)> = Vec::new();
            // The last instruction's offset past the end, or onto its own entry.
            for (label, offset) in [("past the end", u16::MAX), ("at the end", good.len() as u16 - 2)] {
                let mut d = good.clone();
                d[last_offset..last_offset + 2].copy_from_slice(&offset.to_le_bytes());
                corrupt.push((label, d));
            }
            // An instruction count whose offset table runs past the data.
            let mut d = good.clone();
            d[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
            corrupt.push(("count u16::MAX", d));
            // The last instruction's account count reaching past the data.
            let mut d = good.clone();
            let start = usize::from(u16::from_le_bytes([good[last_offset], good[last_offset + 1]]));
            d[start..start + 2].copy_from_slice(&u16::MAX.to_le_bytes());
            corrupt.push(("account count u16::MAX", d));
            for (label, d) in corrupt {
                assert_eq!(
                    verify_data(d, &sysvar, &l).unwrap_err(),
                    EscapeCurveError::CreatorSignatureMissing.into(),
                    "{label}"
                );
            }
        }
    }

    /// splitmix64: a deterministic generator for the property test.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn pubkey(&mut self) -> Pubkey {
            let mut bytes = [0u8; 32];
            for chunk in bytes.chunks_mut(8) {
                chunk.copy_from_slice(&self.next().to_le_bytes());
            }
            Pubkey::new_from_array(bytes)
        }
    }

    /// The reference reading of the same rule through the runtime's own
    /// deserializer (`load_instruction_at_checked`).
    fn reference_last_ed25519_after_current(data: &[u8]) -> Option<usize> {
        let mut copy = data.to_vec();
        let mut lamports = 1u64;
        let key = solana_instructions_sysvar::ID;
        let owner = solana_sdk_ids::sysvar::ID;
        let info = AccountInfo::new(&key, false, false, &mut lamports, &mut copy, &owner, false, 0);
        let count = usize::from(u16::from_le_bytes([data[0], data[1]]));
        let current = usize::from(solana_instructions_sysvar::load_current_index_checked(&info).unwrap());
        (current + 1..count).rev().find(|&i| {
            solana_instructions_sysvar::load_instruction_at_checked(i, &info).unwrap().program_id == ED25519
        })
    }

    #[test]
    fn the_in_place_reading_is_the_runtimes_on_random_sysvars() {
        let mut rng = Rng(0x5EED_5EED);
        for round in 0..2_000 {
            let count = rng.below(24) as usize;
            let instructions: Vec<Instruction> = (0..count)
                .map(|_| Instruction {
                    program_id: if rng.below(3) == 0 { ED25519 } else { rng.pubkey() },
                    accounts: (0..rng.below(40))
                        .map(|_| AccountMeta { pubkey: rng.pubkey(), is_signer: rng.below(2) == 0, is_writable: rng.below(2) == 0 })
                        .collect(),
                    data: (0..rng.below(300)).map(|_| rng.next() as u8).collect(),
                })
                .collect();
            let current = rng.below(count as u64 + 2) as u16;
            let data = sysvar_data(&instructions, current);
            let key = solana_instructions_sysvar::ID;
            let owner = solana_sdk_ids::sysvar::ID;
            let mut copy = data.clone();
            let mut lamports = 1u64;
            let info = AccountInfo::new(&key, false, false, &mut lamports, &mut copy, &owner, false, 0);
            for (i, ix) in instructions.iter().enumerate() {
                let loaded = solana_instructions_sysvar::load_instruction_at_checked(i, &info).unwrap();
                assert_eq!(loaded.program_id, ix.program_id, "round {round}: instruction {i}");
                assert_eq!(program_id_at(&data, i), Some(ix.program_id.as_ref()), "round {round}: instruction {i}");
            }
            assert_eq!(
                last_ed25519_after_current(&data),
                reference_last_ed25519_after_current(&data),
                "round {round}: {count} instructions, current {current}"
            );
            // A truncated copy never panics, and whatever index it names is
            // an Ed25519 instruction after the executing one of the full data.
            let cut = rng.below(data.len() as u64) as usize;
            if let Some(i) = last_ed25519_after_current(&data[..cut]) {
                let current_of_cut = usize::from(u16::from_le_bytes([data[cut - 2], data[cut - 1]]));
                assert!(
                    i > current_of_cut && instructions[i].program_id == ED25519,
                    "round {round}: cut {cut} named {i}"
                );
            }
        }
    }
}
