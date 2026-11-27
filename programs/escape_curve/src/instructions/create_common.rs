//! Token + curve creation body shared by `create` and `create_staged_and_buy`.
//!
//! The body separates who PAYS for the coin's accounts from who the coin's
//! CREATOR is: in `create` they are the same signing wallet; in
//! `create_staged_and_buy` the first buyer pays and the creator is the wallet
//! whose launch signature the instruction has verified.
//!
//! ## Token authorities (given up at creation)
//!
//! A created coin is not an EscapeHub-managed object: creation leaves nobody —
//! EscapeHub, the curve or the creator — able to mint, rename, change the
//! metadata or freeze it. The Token-2022 sequence:
//!
//! 1. MetadataPointer `Initialize` with authority **None** (the pointer to the
//!    mint itself can never be moved);
//! 2. `InitializeMint2` with the curve PDA as mint authority and **no** freeze
//!    authority;
//! 3. token-metadata `Initialize` (name, symbol, URI) — signed by the curve PDA
//!    as mint authority, which makes it the initial update authority;
//! 4. `MintTo` of the full supply into the curve's token vault;
//! 5. token-metadata `UpdateAuthority` → **None** (immutable metadata);
//! 6. `SetAuthority(MintTokens)` → **None** (fixed supply).
//!
//! The curve PDA holds the mint authority and the metadata update authority
//! only inside this one instruction, because steps 3–4 need its signature.
//! Token-2022 refuses every later attempt to set or use either authority, so
//! the revocation is irreversible.
//!
//! ## Heap discipline
//!
//! escape_curve runs on the fixed 32 KiB bump heap, which never frees, and the
//! metadata strings are caller-controlled (only name ≤ 32 and symbol ≤ 10 bytes
//! are bounded on-chain; the URI is bounded only by the transaction size). So
//! the body never copies the strings — they live in the handler's decoded
//! parameters — and everything built from them is borrowed or exact-size:
//! the metadata TLV size is computed arithmetically, the Token-2022 metadata
//! `Initialize` instruction data is built in one exact-size buffer, and
//! `TokenCreated` is serialized from a borrowed mirror.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::{AccountMeta, Instruction};
use anchor_lang::system_program;
use anchor_spl::{
    associated_token::AssociatedToken,
    token_2022,
    token_2022_extensions::{metadata_pointer_initialize, MetadataPointerInitialize},
};
use spl_pod::optional_keys::OptionalNonZeroPubkey;
use spl_token_2022::{extension::ExtensionType, instruction::AuthorityType, state::Mint as MintState};

use crate::errors::EscapeCurveError;
use crate::events::{TokenCreated, TokenCreatedRef};
use crate::fees::{CURVE_CREATOR_FEE_BPS, CURVE_PROTOCOL_FEE_BPS};
use crate::state::{BondingCurve, GlobalConfig};

/// Validate token name and symbol constraints.
pub fn validate_create_params(name: &str, symbol: &str) -> Result<()> {
    require!(!name.is_empty(), EscapeCurveError::NameEmpty);
    require!(!symbol.is_empty(), EscapeCurveError::SymbolEmpty);
    require!(name.len() <= 32, EscapeCurveError::NameTooLong);
    require!(symbol.len() <= 10, EscapeCurveError::SymbolTooLong);
    Ok(())
}

/// Instruction discriminator of the SPL token-metadata interface `Initialize`
/// instruction: `sha256("spl_token_metadata_interface:initialize_account")[..8]`
/// (pinned against `spl_token_metadata_interface::instruction::initialize` by
/// `tests::metadata_initialize_data_matches_interface`).
const TOKEN_METADATA_INITIALIZE_DISCRIMINATOR: [u8; 8] =
    [0xd2, 0xe1, 0x1e, 0xa2, 0x58, 0xb8, 0x4d, 0x8d];

/// Size of the `TokenMetadata` TLV entry for (name, symbol, uri), as
/// `spl_token_metadata_interface::state::TokenMetadata::tlv_size_of` computes
/// it: the TLV base (8-byte discriminator + 4-byte length) plus the Borsh body —
/// `update_authority` (32) + `mint` (32) + three `u32`-prefixed strings + an
/// empty `additional_metadata` vec (4). Arithmetic, so no `TokenMetadata` (with
/// owned string copies) is ever built. Pinned by
/// `tests::metadata_tlv_size_matches_interface`.
fn token_metadata_tlv_size(name: &str, symbol: &str, uri: &str) -> Result<usize> {
    const FIXED: usize = 8 + 4 + 32 + 32 + 4 + 4 + 4 + 4;
    FIXED
        .checked_add(name.len())
        .and_then(|v| v.checked_add(symbol.len()))
        .and_then(|v| v.checked_add(uri.len()))
        .ok_or_else(|| error!(EscapeCurveError::MathOverflow))
}

/// `Initialize` instruction data (discriminator + Borsh name/symbol/uri) in one
/// exact-size buffer.
fn token_metadata_initialize_data(name: &str, symbol: &str, uri: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(8 + 12 + name.len() + symbol.len() + uri.len());
    data.extend_from_slice(&TOKEN_METADATA_INITIALIZE_DISCRIMINATOR);
    for s in [name, symbol, uri] {
        data.extend_from_slice(&(s.len() as u32).to_le_bytes());
        data.extend_from_slice(s.as_bytes());
    }
    data
}

/// Create the mint account at its PDA, signed with the mint seeds: `space`
/// bytes owned by Token-2022, holding at least `lamports`, of which the payer
/// pays what the address does not already hold.
///
/// Prefund-tolerant. The mint address is public as soon as the create is
/// broadcast — a staged launch's address long before that — and the System
/// Program's `CreateAccount` refuses an address that already holds lamports,
/// so a transfer landed there first would otherwise make the create fail. An
/// address holding no lamports is created with one `CreateAccount` (a single
/// CPI, which keeps the largest create bundle's instruction trace within its
/// margin). An address that already holds lamports is topped up by the payer
/// with only the shortfall, then allocated and assigned to Token-2022 under
/// the mint seeds — the sequence Anchor's `init` (bonding curve, whitelist,
/// routing accounts) and the associated token program (token vault) run for
/// the other accounts creation makes. Either way the mint ends up owned by
/// Token-2022, `space` bytes long and holding `max(prefund, lamports)`.
///
/// The prefund can only be lamports: allocating or assigning the address needs
/// the mint seeds, which only this program signs with.
#[inline(never)]
fn create_mint_account<'info>(
    payer: &AccountInfo<'info>,
    token_mint: &UncheckedAccount<'info>,
    system_program: &Program<'info, System>,
    mint_signer_seeds: &[&[u8]],
    lamports: u64,
    space: u64,
) -> Result<()> {
    let prefund = token_mint.lamports();
    if prefund == 0 {
        return system_program::create_account(
            CpiContext::new_with_signer(
                system_program.to_account_info(),
                system_program::CreateAccount {
                    from: payer.clone(),
                    to: token_mint.to_account_info(),
                },
                &[mint_signer_seeds],
            ),
            lamports,
            space,
            &spl_token_2022::id(),
        );
    }
    let shortfall = lamports.saturating_sub(prefund);
    if shortfall > 0 {
        system_program::transfer(
            CpiContext::new(
                system_program.to_account_info(),
                system_program::Transfer {
                    from: payer.clone(),
                    to: token_mint.to_account_info(),
                },
            ),
            shortfall,
        )?;
    }
    system_program::allocate(
        CpiContext::new_with_signer(
            system_program.to_account_info(),
            system_program::Allocate {
                account_to_allocate: token_mint.to_account_info(),
            },
            &[mint_signer_seeds],
        ),
        space,
    )?;
    system_program::assign(
        CpiContext::new_with_signer(
            system_program.to_account_info(),
            system_program::Assign {
                account_to_assign: token_mint.to_account_info(),
            },
            &[mint_signer_seeds],
        ),
        &spl_token_2022::id(),
    )
}

/// Token creation body of `create` and `create_staged_and_buy`.
///
/// Creates a Token-2022 mint with the metadata extension at the PDA of
/// `mint_signer_seeds` (bump included), mints the full supply into the token
/// vault, gives up the mint and metadata authorities (module doc), initializes
/// the bonding curve with this coin's fixed curve parameters and fee rates, and
/// emits `TokenCreated` carrying that supply, the mint's decimals and the
/// stored curve and fee rates. `payer` funds the mint and the token vault;
/// `creator` is recorded as the coin's creator in its curve and in
/// `TokenCreated`. `token_program` is the Token-2022 program. Not inlined:
/// both creating instructions share one copy of the body.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn create_token_and_curve<'info>(
    global_config: &Account<'info, GlobalConfig>,
    payer: &AccountInfo<'info>,
    creator: &Pubkey,
    token_mint: &UncheckedAccount<'info>,
    mint_signer_seeds: &[&[u8]],
    bonding_curve: &mut Account<'info, BondingCurve>,
    token_vault: &UncheckedAccount<'info>,
    token_program: &AccountInfo<'info>,
    associated_token_program: &Program<'info, AssociatedToken>,
    system_program: &Program<'info, System>,
    bonding_curve_bump: u8,
    curve_vault_bump: u8,
    name: &str,
    symbol: &str,
    uri: &str,
    event_authority: &AccountInfo<'info>,
    event_authority_bump: u8,
) -> Result<()> {
    let decimals = global_config.token_decimals;
    let bonding_curve_key = bonding_curve.key();

    // ---------------------------------------------------------------
    // 1. Create Token-2022 mint with metadata extension
    // ---------------------------------------------------------------

    // Space for the mint account with MetadataPointer extension.
    let mint_space = ExtensionType::try_calculate_account_len::<MintState>(&[
        ExtensionType::MetadataPointer,
    ])
    .map_err(|_| ProgramError::InvalidAccountData)?;

    // Metadata TLV space.
    let metadata_space = token_metadata_tlv_size(name, symbol, uri)?;

    // Total space for rent calculation: mint + metadata TLV.
    // Fund enough lamports for the full size so the metadata initialize
    // can realloc without additional funding.
    let total_space = mint_space
        .checked_add(metadata_space)
        .ok_or(ProgramError::InvalidAccountData)?;

    let rent = Rent::get()?;
    let lamports_needed = rent.minimum_balance(total_space);

    // Create the mint account at the derived PDA (`create_mint_account`). The
    // mint is a PDA of THIS program (no keypair) — the program signs for it
    // with the locked mint seeds, and the runtime enforces that token_mint is
    // exactly the PDA of these seeds, so a forged token_mint cannot be created.
    // InitializeMint2 performs an exact size check against declared extensions,
    // so the account must be exactly mint_space at mint init time; the metadata
    // initialize reallocs to add the metadata using the extra lamports.
    create_mint_account(
        payer,
        token_mint,
        system_program,
        mint_signer_seeds,
        lamports_needed,
        mint_space as u64,
    )?;

    // Initialize the metadata pointer extension: it points to the mint itself
    // and has NO authority, so the pointer can never be moved.
    metadata_pointer_initialize(
        CpiContext::new(
            token_program.to_account_info(),
            MetadataPointerInitialize {
                token_program_id: token_program.to_account_info(),
                mint: token_mint.to_account_info(),
            },
        ),
        None,
        Some(token_mint.key()),
    )?;

    // Initialize the mint: the curve PDA is the mint authority for the rest of
    // this instruction only (the metadata `Initialize` and the supply mint
    // need its signature); there is no freeze authority.
    let ix_init_mint = spl_token_2022::instruction::initialize_mint2(
        &spl_token_2022::id(),
        &token_mint.key(),
        &bonding_curve_key,
        None,
        decimals,
    )?;
    anchor_lang::solana_program::program::invoke(
        &ix_init_mint,
        &[
            token_program.to_account_info(),
            token_mint.to_account_info(),
        ],
    )?;

    // Initialize the token metadata (name, symbol, uri) — the Token-2022
    // token-metadata interface `Initialize`: accounts [metadata (w) = mint,
    // update_authority = curve, mint, mint_authority (signer) = curve], data
    // built exact-size from the borrowed strings. The curve's update authority
    // is given up in step 4 below.
    let mint_key = token_mint.key();
    let signer_seeds: &[&[u8]] = &[
        b"bonding-curve",
        mint_key.as_ref(),
        &[bonding_curve_bump],
    ];

    let ix_init_metadata = Instruction {
        program_id: token_program.key(),
        accounts: vec![
            AccountMeta::new(mint_key, false),
            AccountMeta::new_readonly(bonding_curve_key, false),
            AccountMeta::new_readonly(mint_key, false),
            AccountMeta::new_readonly(bonding_curve_key, true),
        ],
        data: token_metadata_initialize_data(name, symbol, uri),
    };
    anchor_lang::solana_program::program::invoke_signed(
        &ix_init_metadata,
        &[
            token_program.to_account_info(),
            token_mint.to_account_info(),
            bonding_curve.to_account_info(),
        ],
        &[signer_seeds],
    )?;

    // ---------------------------------------------------------------
    // 2. Create TokenVault ATA (Token-2022 associated token account)
    // ---------------------------------------------------------------

    anchor_spl::associated_token::create(CpiContext::new(
        associated_token_program.to_account_info(),
        anchor_spl::associated_token::Create {
            payer: payer.clone(),
            associated_token: token_vault.to_account_info(),
            authority: bonding_curve.to_account_info(),
            mint: token_mint.to_account_info(),
            system_program: system_program.to_account_info(),
            token_program: token_program.to_account_info(),
        },
    ))?;

    // ---------------------------------------------------------------
    // 3. Mint full initial_token_supply to TokenVault.
    //
    // Pump.fun parity:
    //   supply = initial_token_supply (e.g. 1B with 6 decimals)
    //   token_reserve (curve sellable) = initial_real_token_reserves (e.g. 793.1M)
    //   lp_reserve_tokens (held aside for AMM) = lp_reserve_tokens (e.g. 206.9M)
    //   virtual_token_reserve = initial_virtual_token_reserves (e.g. 1.073B)
    //
    // `initialize` validates these (`validate_curve_params`) — all non-zero,
    // real + lp == supply, and virtual > real — and no instruction writes
    // them afterwards (the launch curve is fixed for the deployment).
    //
    // The token_vault receives the whole supply; the curve can only sell
    // `token_reserve` worth. The remaining `lp_reserve_tokens` sit untouched
    // until the atomic graduation (the curve-completing buy) deposits
    // them into the EscapeSwap pool.
    // ---------------------------------------------------------------

    let initial_token_supply = global_config.initial_token_supply;
    let real_token_reserve = global_config.initial_real_token_reserves;
    let virtual_token_reserve_init = global_config.initial_virtual_token_reserves;
    let lp_reserve_tokens = global_config.lp_reserve_tokens;

    // Defense-in-depth re-check of the validated config invariants.
    require!(
        real_token_reserve
            .checked_add(lp_reserve_tokens)
            .ok_or(EscapeCurveError::MathOverflow)?
            == initial_token_supply,
        EscapeCurveError::InvalidConfig
    );
    require!(
        virtual_token_reserve_init > real_token_reserve,
        EscapeCurveError::InvalidConfig
    );

    token_2022::mint_to(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            token_2022::MintTo {
                mint: token_mint.to_account_info(),
                to: token_vault.to_account_info(),
                authority: bonding_curve.to_account_info(),
            },
            &[signer_seeds],
        ),
        initial_token_supply,
    )?;

    // ---------------------------------------------------------------
    // 4. Give up every token authority (module doc): the metadata update
    //    authority first (it needs the curve's signature as the current update
    //    authority), then the mint authority. Both become None for good.
    // ---------------------------------------------------------------

    let ix_revoke_metadata_authority = spl_token_metadata_interface::instruction::update_authority(
        &token_program.key(),
        &mint_key,
        &bonding_curve_key,
        OptionalNonZeroPubkey::default(),
    );
    anchor_lang::solana_program::program::invoke_signed(
        &ix_revoke_metadata_authority,
        &[
            token_program.to_account_info(),
            token_mint.to_account_info(),
            bonding_curve.to_account_info(),
        ],
        &[signer_seeds],
    )?;

    token_2022::set_authority(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            token_2022::SetAuthority {
                current_authority: bonding_curve.to_account_info(),
                account_or_mint: token_mint.to_account_info(),
            },
            &[signer_seeds],
        ),
        AuthorityType::MintTokens,
        None,
    )?;

    // ---------------------------------------------------------------
    // 5. Initialize BondingCurve account — the coin's fixed curve and its
    //    bonding-curve fee rates, which no instruction writes again.
    // ---------------------------------------------------------------

    bonding_curve.token_mint = token_mint.key();
    bonding_curve.creator = *creator;
    bonding_curve.sol_reserve = 0;
    bonding_curve.token_reserve = real_token_reserve;
    bonding_curve.virtual_sol_reserve = global_config.initial_virtual_sol;
    bonding_curve.virtual_token_reserve = virtual_token_reserve_init;
    bonding_curve.is_graduated = false;
    bonding_curve.bump = bonding_curve_bump;
    bonding_curve.curve_vault_bump = curve_vault_bump;
    bonding_curve.lp_reserve_tokens = lp_reserve_tokens;
    // Default to no buy whitelist. A whitelisted create overrides this to
    // WHITELIST_MODE_GATED after the curve exists.
    bonding_curve.whitelist_mode = crate::state::WHITELIST_MODE_OFF;
    bonding_curve.protocol_fee_bps = CURVE_PROTOCOL_FEE_BPS;
    bonding_curve.creator_fee_bps = CURVE_CREATOR_FEE_BPS;

    // ---------------------------------------------------------------
    // 6. Emit TokenCreated (self-CPI, from a borrowed mirror): the coin as
    //    created — its supply and decimals, and the curve and fee rates
    //    stored in its BondingCurve above.
    // ---------------------------------------------------------------

    crate::evcpi::emit_event_cpi_as(
        event_authority,
        event_authority_bump,
        TokenCreated::DISCRIMINATOR,
        &TokenCreatedRef {
            mint: &mint_key,
            creator,
            name,
            symbol,
            uri,
            initial_token_supply,
            initial_virtual_sol: bonding_curve.virtual_sol_reserve,
            token_decimals: decimals,
            initial_virtual_token_reserves: bonding_curve.virtual_token_reserve,
            initial_real_token_reserves: bonding_curve.token_reserve,
            lp_reserve_tokens: bonding_curve.lp_reserve_tokens,
            protocol_fee_bps: bonding_curve.protocol_fee_bps,
            creator_fee_bps: bonding_curve.creator_fee_bps,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use spl_token_metadata_interface::state::TokenMetadata;

    const CASES: &[(usize, usize, usize)] = &[(1, 1, 0), (32, 10, 75), (7, 3, 200), (32, 10, 3_300)];

    fn strings(n: usize, s: usize, u: usize) -> (String, String, String) {
        ("N".repeat(n), "S".repeat(s), "u".repeat(u))
    }

    #[test]
    fn metadata_tlv_size_matches_interface() {
        for &(n, s, u) in CASES {
            let (name, symbol, uri) = strings(n, s, u);
            let md = TokenMetadata {
                update_authority: spl_pod::optional_keys::OptionalNonZeroPubkey::try_from(Some(
                    Pubkey::new_unique(),
                ))
                .unwrap(),
                mint: Pubkey::new_unique(),
                name: name.clone(),
                symbol: symbol.clone(),
                uri: uri.clone(),
                additional_metadata: vec![],
            };
            assert_eq!(
                token_metadata_tlv_size(&name, &symbol, &uri).unwrap(),
                md.tlv_size_of().unwrap(),
                "({n},{s},{u})"
            );
        }
    }

    #[test]
    fn metadata_initialize_data_matches_interface() {
        for &(n, s, u) in CASES {
            let (name, symbol, uri) = strings(n, s, u);
            let (program, mint, curve) = (spl_token_2022::id(), Pubkey::new_unique(), Pubkey::new_unique());
            let reference = spl_token_metadata_interface::instruction::initialize(
                &program,
                &mint,
                &curve,
                &mint,
                &curve,
                name.clone(),
                symbol.clone(),
                uri.clone(),
            );
            let data = token_metadata_initialize_data(&name, &symbol, &uri);
            assert_eq!(data, reference.data, "({n},{s},{u})");
            assert_eq!(data.capacity(), data.len(), "exact-size buffer ({n},{s},{u})");
            // Account metas: [metadata (w), update_authority, mint, mint_authority (s)].
            let metas: Vec<(bool, bool)> =
                reference.accounts.iter().map(|m| (m.is_writable, m.is_signer)).collect();
            assert_eq!(metas, vec![(true, false), (false, false), (false, false), (false, true)]);
        }
    }

    /// The metadata revocation `create` sends: `UpdateAuthority` to the
    /// all-zero key (`OptionalNonZeroPubkey` None), signed by the curve PDA as
    /// the current update authority — the exact state EscapeSwap's pool
    /// creation requires of a graduating coin.
    #[test]
    fn metadata_revocation_sets_no_update_authority() {
        let (program, mint, curve) = (spl_token_2022::id(), Pubkey::new_unique(), Pubkey::new_unique());
        let ix = spl_token_metadata_interface::instruction::update_authority(
            &program,
            &mint,
            &curve,
            OptionalNonZeroPubkey::default(),
        );
        assert_eq!(ix.program_id, program);
        let metas: Vec<(Pubkey, bool, bool)> =
            ix.accounts.iter().map(|m| (m.pubkey, m.is_writable, m.is_signer)).collect();
        assert_eq!(metas, vec![(mint, true, false), (curve, false, true)]);
        assert_eq!(ix.data.len(), 8 + 32);
        assert_eq!(&ix.data[8..], &[0u8; 32]);
        assert_eq!(Option::<Pubkey>::from(OptionalNonZeroPubkey::default()), None);
    }
}
