//! Permissioned canonical-pool initialization (graduation-only pools,
//! Token-2022 metadata-only base mint, LP burned at creation).
//!
//! This is the only path through which a pool comes into existence on
//! EscapeSwap. The single permitted **authority** is the bonding-curve PDA
//! on `escape_curve` — at coin graduation it CPIs into this instruction with
//! `invoke_signed`, the bonding-curve seeds satisfy our authority check,
//! and the new pool's reserves are seeded with the curve's residual
//! liquidity (the atomic-graduation contract). Its only caller is the
//! graduating escape_curve `buy`, which refuses while the deployment is
//! globally stopped, so this instruction reads no stop flag itself.
//!
//! Rent payment is a separate concern from authorization. The
//! bonding-curve PDA is a program-owned data account (owner =
//! `escape_curve`) and therefore cannot be a System Program `from` for
//! `system_program::create_account` — it would fail at runtime on every
//! `init = ...` allocation. The accounts struct therefore splits
//! `caller_authority` (the bonding-curve PDA, creation gate, token-account
//! authority) from `curve_vault` (the `escape_curve` `["curve-vault",
//! base_mint]` PDA — system-owned, holds the curve's accumulated SOL,
//! pays rent for every newly-allocated account on this handler, and is the
//! source of the native quote seed). Both PDAs are signed by the
//! escape_curve curve-completing `buy` (atomic graduation — there is
//! no separate migrate instruction) in a single `invoke_signed` call (two
//! signer-seed entries in one CPI). No human wallet pays for the pool —
//! curve liquidity funds pool rent and the quote reserve directly: the
//! quote seed moves as native lamports from `curve_vault` into the pool's
//! native wSOL `quote_vault`, which is then `sync_native`ed, matching the
//! launchpad's "curve SOL becomes pool SOL" invariant with zero detour.
//! Both PDAs are re-derived in the handler body under the compile-time
//! escape_curve program id (`escape_fee::ESCAPE_CURVE_PROGRAM_ID`, which
//! escape_curve const-asserts against its own `declare_id!`).
//!
//! After creating the vaults, the LP mint and the curve's LP ATA and seeding
//! the reserves, the LP supply is minted, burned in full, and both the
//! `MintTokens` and `FreezeAccount` authorities on the LP mint are closed to
//! `None` — the "liquidity permanently locked" guarantee.
//!
//! The base mint is required to be Token-2022, must carry **both**
//! the `MetadataPointer` and `TokenMetadata` extensions (presence is
//! contractual — a launchpad coin without metadata is invalid), the
//! MetadataPointer must self-point to the mint (the "metadata on the
//! mint only" rule — indirection would let an attacker swap the
//! metadata account post-pool-init), no other extensions are permitted,
//! and every authority over the coin must already be revoked: no mint
//! authority, no freeze authority, no metadata-pointer authority and no
//! metadata update authority (a created coin keeps no privileged
//! authority anyone could later use). The quote mint is pinned to wrapped SOL
//! (the only quote asset). The pool state's `canonical` flag is set true so only pools
//! created through this handler can be traded against.
//!
//! `last_tier_index` is initialized to `u8::MAX` so the first swap is
//! guaranteed to emit a `PoolTierTransitionedEvent` regardless of which tier
//! the initial reserves resolve to.
//!
//! This instruction emits no event: escape_curve's `GraduationEvent`, emitted
//! by the same graduating buy, carries the pool and its post-sweep reserves.

use crate::curve::CurveCalculator;
use crate::error::ErrorCode;
use crate::states::*;
use crate::utils::*;
use crate::QUOTE_MINT;
use anchor_lang::{
    accounts::interface_account::InterfaceAccount,
    prelude::*,
    solana_program::program_pack::Pack,
};
use anchor_spl::{
    associated_token::AssociatedToken,
    token_2022::{
        self,
        spl_token_2022::{
            self,
            extension::{
                metadata_pointer::MetadataPointer, BaseStateWithExtensions, ExtensionType,
                StateWithExtensions,
            },
            instruction::AuthorityType,
        },
        Token2022,
    },
    token_2022_extensions::spl_token_metadata_interface::state::TokenMetadata,
    token_interface::{Mint, TokenAccount, TokenInterface},
};

/// Bonding-curve PDA seed on `escape_curve` (`["bonding-curve", mint]`).
/// EscapeSwap derives the same PDA under `escape_fee::ESCAPE_CURVE_PROGRAM_ID`
/// to validate the caller.
const ESCAPE_CURVE_BONDING_CURVE_SEED: &[u8] = b"bonding-curve";

/// Curve-vault PDA seed on `escape_curve` (`["curve-vault", mint]`,
/// system-owned, holds the curve's accumulated SOL). EscapeSwap derives the
/// same PDA under `escape_fee::ESCAPE_CURVE_PROGRAM_ID` to validate the rent
/// payer.
const ESCAPE_CURVE_CURVE_VAULT_SEED: &[u8] = b"curve-vault";

#[derive(Accounts)]
pub struct InitializeCanonicalPool<'info> {
    /// Bonding-curve PDA on `escape_curve`, signed via `invoke_signed` by
    /// the curve program at graduation. We re-derive the expected PDA in
    /// the handler body under the compile-time escape_curve program id —
    /// rejecting any non-curve signer with `CallerNotBondingCurvePda`
    /// (no user-created pools). Not `mut`: this account is a program-owned data PDA
    /// (owner = `escape_curve`), so it cannot be the System Program payer
    /// for `init = ...` allocations — that role is held by `curve_vault`
    /// below. It is, however, the `token::authority` of
    /// `caller_base_account` / `caller_lp_token` (the bonding curve
    /// actually OWNS those ATAs) and the burn authority for the atomic LP
    /// burn.
    pub caller_authority: Signer<'info>,

    /// `escape_curve` curve-vault PDA — system-owned, holds the curve's
    /// accumulated SOL. Funds rent for every `init = ...` account on
    /// this struct (`lp_mint`, `caller_lp_token`) and for the
    /// manually-allocated `pool_state` / `base_vault` / `quote_vault`, and
    /// is the source of the native quote seed (`init_quote_amount`
    /// lamports into `quote_vault`). Anchor's `payer = curve_vault`
    /// ultimately CPIs into `system_program::create_account` with this
    /// account as `from`, which the System Program accepts because
    /// `curve_vault` is (a) system-owned and (b) a signer in this context —
    /// `is_signer` is inherited from the escape_curve curve-completing
    /// `buy`'s outer `invoke_signed` (atomic graduation), which passes
    /// both the bonding-curve PDA seeds and the curve-vault PDA seeds in the
    /// same call so both PDAs are signers throughout this instruction.
    ///
    /// Re-derived in the handler body under the compile-time escape_curve
    /// program id. `mut` because the account is debited by the inner System
    /// Program CPI. No "cranker reimbursement" indirection — curve liquidity
    /// pays pool rent directly.
    ///
    /// `owner == system_program::ID` is a hard constraint here:
    /// `Signer<'info>` only verifies `is_signer`, not account ownership.
    /// `system_program::create_account` rejects program-owned accounts
    /// as `from`, so a non-system-owned `curve_vault` would fail deep
    /// inside Anchor's `init` expansion with a confusing inner-CPI error.
    /// Catching the mismatch up front with a typed error variant is
    /// defense-in-depth.
    #[account(
        mut,
        constraint = *curve_vault.to_account_info().owner
            == anchor_lang::solana_program::system_program::ID
            @ ErrorCode::CurveVaultNotSystemOwned,
    )]
    pub curve_vault: Signer<'info>,

    /// Program-wide [`GlobalConfig`] PDA (fee table, treasuries, admin), at its exact
    /// size. Read-only here: its key seeds the pool-state PDA.
    #[account(
        seeds = [GLOBAL_CONFIG_SEED.as_bytes()],
        bump = exact_size(&global_config)?.bump,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    /// Pool / vault / LP-mint authority PDA at `[AUTH_SEED]`. Signs the
    /// LP `mint_to` and the post-burn `set_authority(None)` close-out via
    /// `invoke_signed` with `[AUTH_SEED, bump]`.
    /// CHECK: address verified by Anchor seeds; AccountInfo because the
    /// PDA holds no data of its own.
    #[account(
        seeds = [crate::AUTH_SEED.as_bytes()],
        bump,
    )]
    pub authority: UncheckedAccount<'info>,

    /// Pool state PDA — one canonical pool per base mint. The quote mint is
    /// always wrapped SOL, so it is not part of the seed: the base
    /// mint alone uniquely identifies the pool. Allocated manually in the
    /// handler (zero-copy `PoolState` is not Anchor-initable via `init`).
    /// CHECK: address verified by Anchor seeds; manual allocation +
    /// `AccountLoad::try_from_unchecked` follow.
    #[account(
        mut,
        seeds = [
            POOL_SEED.as_bytes(),
            global_config.key().as_ref(),
            base_mint.key().as_ref(),
        ],
        bump,
    )]
    pub pool_state: UncheckedAccount<'info>,

    /// Base mint — the new coin. Token-2022 program-owned;
    /// extension- (metadata-only) and authority- (all revoked) validated in
    /// the handler body (`validate_canonical_base_mint`).
    ///
    /// Owner binding: the mint's owning program is required to match the
    /// `base_token_program` threaded into this CPI. Without this binding
    /// a caller could pass a Token-owned mint while threading a
    /// Token-2022 program (or vice-versa), causing downstream transfer
    /// CPIs to fail with a confusing error. The owner constraint catches the
    /// mismatch at the account-parse boundary; in-body validation then
    /// enforces that the owner is specifically Token-2022.
    #[account(
        constraint = *base_mint.to_account_info().owner == base_token_program.key()
            @ ErrorCode::BaseMintProgramMismatch,
    )]
    pub base_mint: Box<InterfaceAccount<'info, Mint>>,

    /// Quote mint — wrapped SOL, a legacy SPL Token mint wired through
    /// the `quote_token_program` Interface. Owner binding mirrors
    /// `base_mint` — the mint's owning program must match the threaded
    /// `quote_token_program`.
    #[account(
        address = QUOTE_MINT @ ErrorCode::QuoteMintMismatch,
        constraint = *quote_mint.to_account_info().owner == quote_token_program.key()
            @ ErrorCode::QuoteMintProgramMismatch,
    )]
    pub quote_mint: Box<InterfaceAccount<'info, Mint>>,

    /// LP mint at `[POOL_LP_MINT_SEED, pool_state]`. Created under the
    /// Token-2022 program (zero extensions; the metadata
    /// extension is for the coin's base mint, not for LP). Both
    /// authorities (MintTokens, FreezeAccount) are set to the program
    /// authority PDA at init so that the handler can immediately close
    /// them via `set_authority(None)` post-burn (permanent LP lock).
    #[account(
        init,
        seeds = [
            POOL_LP_MINT_SEED.as_bytes(),
            pool_state.key().as_ref(),
        ],
        bump,
        mint::decimals = 9,
        mint::authority = authority,
        mint::freeze_authority = authority,
        payer = curve_vault,
        mint::token_program = lp_token_program,
    )]
    pub lp_mint: Box<InterfaceAccount<'info, Mint>>,

    /// Bonding-curve PDA's base-token ATA. Source of the held-back base
    /// tokens transferred into the pool's base vault at graduation
    /// (atomic graduation). Authority must match the caller PDA — Anchor enforces
    /// via the `token::authority` constraint.
    #[account(
        mut,
        token::mint = base_mint,
        token::authority = caller_authority,
    )]
    pub caller_base_account: Box<InterfaceAccount<'info, TokenAccount>>,

    /// Caller's LP ATA, init'd by Anchor under the Token-2022 program
    /// (matching the LP mint). The full initial LP supply is minted here
    /// then burned in the same instruction; this account ends with
    /// `amount == 0` and stays open so the close-out audit trail is
    /// observable on-chain.
    #[account(
        init,
        payer = curve_vault,
        associated_token::mint = lp_mint,
        associated_token::authority = caller_authority,
        associated_token::token_program = lp_token_program,
    )]
    pub caller_lp_token: Box<InterfaceAccount<'info, TokenAccount>>,

    /// Pool's base-side vault PDA. Manually allocated in the handler
    /// with extension-aware sizing (see `utils::token::create_token_account`).
    /// CHECK: address verified by Anchor seeds; manual allocation
    /// follows.
    #[account(
        mut,
        seeds = [
            POOL_VAULT_SEED.as_bytes(),
            pool_state.key().as_ref(),
            base_mint.key().as_ref(),
        ],
        bump,
    )]
    pub base_vault: UncheckedAccount<'info>,

    /// Pool's quote-side vault PDA. Same allocation pattern as
    /// `base_vault`; legacy-SPL sized because wSOL is legacy.
    /// CHECK: address verified by Anchor seeds; manual allocation
    /// follows.
    #[account(
        mut,
        seeds = [
            POOL_VAULT_SEED.as_bytes(),
            pool_state.key().as_ref(),
            quote_mint.key().as_ref(),
        ],
        bump,
    )]
    pub quote_vault: UncheckedAccount<'info>,

    /// LP mint's program — pinned to Token-2022 (`Program`
    /// rather than `Interface` because Anchor verifies the address
    /// against `Token2022::ID`; LP is never a legacy SPL mint).
    pub lp_token_program: Program<'info, Token2022>,

    /// Base-side token program. `Interface<TokenInterface>` even though
    /// the base mint must be Token-2022 — this lets Anchor
    /// route token CPIs against the actual owner of the base mint, with
    /// the Token-2022-ness enforced by the in-body extension validator.
    pub base_token_program: Interface<'info, TokenInterface>,

    /// Quote-side token program — the legacy SPL Token program that owns the
    /// wSOL mint (the owner binding on `quote_mint` pins it).
    pub quote_token_program: Interface<'info, TokenInterface>,

    /// Anchor uses this for the `caller_lp_token` ATA init.
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

/// Validates a base-mint candidate against the full Token-2022,
/// metadata-only, all-authorities-revoked contract:
///
/// 1. Owner must be the Token-2022 program (`BaseMintNotToken2022`).
/// 2. The mint must carry **both** the `MetadataPointer` and
///    `TokenMetadata` extensions. A plain Token-2022 mint with zero
///    extensions is rejected (`MissingMetadataPointer` /
///    `MissingTokenMetadata`) — every launchpad coin must
///    expose name/symbol/uri via the Token-2022 metadata extension,
///    and a coin without metadata is invalid by product contract.
/// 3. Any other extension — `TransferFeeConfig`,
///    `InterestBearingConfig`, `ScaledUiAmount`, `PermanentDelegate`,
///    `TransferHook`, `NonTransferable`, `DefaultAccountState`,
///    `ConfidentialTransferMint`, `MintCloseAuthority`,
///    `GroupPointer`, `GroupMemberPointer`, etc. — is rejected with
///    `UnsupportedTokenExtension`.
/// 4. The `MetadataPointer.metadata_address` must point at the mint
///    itself (`MetadataPointerNotSelfPointing`). The rule is "metadata on
///    the mint only — no Metaplex metadata account, no indirection";
///    an off-mint pointer would let an attacker swap the metadata
///    account post-pool-init and rewrite the coin's display
///    name/symbol/uri without changing the on-chain mint.
/// 5. Every authority over the coin is revoked (`BaseMintAuthorityNotRevoked`):
///    mint authority `None` (the supply is fixed), freeze authority `None`,
///    `MetadataPointer.authority` `None`, and `TokenMetadata.update_authority`
///    `None` (the all-zero key — the first 32 bytes of the TokenMetadata
///    value). A coin's creation permanently gives up these
///    authorities.
///
/// escape_curve guarantees points 1–5 at coin creation; this handler enforces
/// them again at pool creation so EscapeSwap stays safe under independent
/// audit and no escape_curve bug can leak into the pool.
fn validate_canonical_base_mint(mint_info: &AccountInfo<'_>) -> Result<()> {
    require!(
        *mint_info.owner == spl_token_2022::ID,
        ErrorCode::BaseMintNotToken2022
    );
    let mint_data = mint_info.try_borrow_data()?;
    let mint = StateWithExtensions::<spl_token_2022::state::Mint>::unpack(&mint_data)?;

    let mut has_metadata_pointer = false;
    let mut has_token_metadata = false;
    for extension in mint.get_extension_types()? {
        match extension {
            ExtensionType::MetadataPointer => has_metadata_pointer = true,
            ExtensionType::TokenMetadata => has_token_metadata = true,
            _ => return err!(ErrorCode::UnsupportedTokenExtension),
        }
    }
    require!(has_metadata_pointer, ErrorCode::MissingMetadataPointer);
    require!(has_token_metadata, ErrorCode::MissingTokenMetadata);

    let pointer = mint.get_extension::<MetadataPointer>()?;
    let metadata_address: Option<Pubkey> = pointer.metadata_address.into();
    require!(
        metadata_address == Some(*mint_info.key),
        ErrorCode::MetadataPointerNotSelfPointing
    );

    let pointer_authority: Option<Pubkey> = pointer.authority.into();
    // TokenMetadata is Borsh-encoded; its first field is the 32-byte
    // `update_authority` (an `OptionalNonZeroPubkey`: all-zero = None).
    let metadata = mint.get_extension_bytes::<TokenMetadata>()?;
    let update_authority_revoked = metadata
        .get(..32)
        .is_some_and(|key| key.iter().all(|byte| *byte == 0));
    require!(
        mint.base.mint_authority.is_none()
            && mint.base.freeze_authority.is_none()
            && pointer_authority.is_none()
            && update_authority_revoked,
        ErrorCode::BaseMintAuthorityNotRevoked
    );

    Ok(())
}

pub fn initialize_canonical_pool(
    ctx: Context<InitializeCanonicalPool>,
    init_base_amount: u64,
    init_quote_amount: u64,
) -> Result<()> {
    // No user-created pools: only the coin's bonding-curve PDA on escape_curve may create
    // its canonical pool.
    let (expected_caller, _caller_bump) = Pubkey::find_program_address(
        &[
            ESCAPE_CURVE_BONDING_CURVE_SEED,
            ctx.accounts.base_mint.key().as_ref(),
        ],
        &escape_fee::ESCAPE_CURVE_PROGRAM_ID,
    );
    require_keys_eq!(
        ctx.accounts.caller_authority.key(),
        expected_caller,
        ErrorCode::CallerNotBondingCurvePda
    );

    // Rent-payer authorization: `curve_vault` must be the matching
    // `["curve-vault", base_mint]` PDA on escape_curve. Without this binding,
    // an attacker who somehow induced the bonding-curve PDA to sign could
    // route rent debits to an arbitrary system-owned PDA they control and
    // drain its SOL. The check pins curve_vault to the exact base-mint-bound
    // curve custody whose bonding curve owns `caller_base_account` — so the
    // rent-debit and quote-seed source is necessarily the same launchpad's
    // SOL custody.
    let (expected_curve_vault, _vault_bump) = Pubkey::find_program_address(
        &[
            ESCAPE_CURVE_CURVE_VAULT_SEED,
            ctx.accounts.base_mint.key().as_ref(),
        ],
        &escape_fee::ESCAPE_CURVE_PROGRAM_ID,
    );
    require_keys_eq!(
        ctx.accounts.curve_vault.key(),
        expected_curve_vault,
        ErrorCode::CurveVaultPdaMismatch
    );

    // Strict Token-2022 metadata-only base mint with
    // every authority revoked.
    validate_canonical_base_mint(&ctx.accounts.base_mint.to_account_info())?;

    // Defense-in-depth: both reserves must be strictly positive.
    // A pool seeded with a zero side cannot price or swap. The bonding
    // curve guarantees positive reserves at its atomic graduation; this
    // is a fail-closed restatement.
    require!(
        init_base_amount > 0 && init_quote_amount > 0,
        ErrorCode::InitialReservesZero
    );

    // ---- Vault allocation: manual allocation + extension-aware sizing
    // inside `create_token_account`. The vaults are PDAs derived from
    // (pool_state, mint), signed by the program with the matching seeds.
    // Rent is funded by `curve_vault` (not `caller_authority`): the
    // bonding-curve PDA is `escape_curve`-owned and ineligible as a
    // System Program `from`; the curve_vault PDA is system-owned and
    // holds the curve's accumulated SOL.
    //
    // Every manually allocated account (both vaults and the pool state)
    // first drains any pre-funded lamports back to `curve_vault`, so the
    // curve pays each account's FULL rent and the native wSOL quote vault
    // starts at `amount = 0` (a pre-fund wrapped into its `amount` would
    // inflate the opening price). The escape_curve graduation caller
    // snapshots and quarantines each drained pre-fund so it is never
    // re-swept into the pool.
    create_token_account(
        &ctx.accounts.authority.to_account_info(),
        &ctx.accounts.curve_vault.to_account_info(),
        &ctx.accounts.base_vault.to_account_info(),
        &ctx.accounts.base_mint.to_account_info(),
        &ctx.accounts.system_program.to_account_info(),
        &ctx.accounts.base_token_program.to_account_info(),
        &[
            POOL_VAULT_SEED.as_bytes(),
            ctx.accounts.pool_state.key().as_ref(),
            ctx.accounts.base_mint.key().as_ref(),
            &[ctx.bumps.base_vault][..],
        ],
    )?;
    create_token_account(
        &ctx.accounts.authority.to_account_info(),
        &ctx.accounts.curve_vault.to_account_info(),
        &ctx.accounts.quote_vault.to_account_info(),
        &ctx.accounts.quote_mint.to_account_info(),
        &ctx.accounts.system_program.to_account_info(),
        &ctx.accounts.quote_token_program.to_account_info(),
        &[
            POOL_VAULT_SEED.as_bytes(),
            ctx.accounts.pool_state.key().as_ref(),
            ctx.accounts.quote_mint.key().as_ref(),
            &[ctx.bumps.quote_vault][..],
        ],
    )?;

    // ---- Pool state allocation. The `PoolState` is zero-copy, so we
    // allocate the account manually and then bind an `AccountLoad`
    // wrapper for `load_init()`. Funded by `curve_vault` for the same
    // reason the vaults are.
    create_or_allocate_account(
        &crate::id(),
        ctx.accounts.curve_vault.to_account_info(),
        ctx.accounts.system_program.to_account_info(),
        ctx.accounts.pool_state.to_account_info(),
        &[
            POOL_SEED.as_bytes(),
            ctx.accounts.global_config.key().as_ref(),
            ctx.accounts.base_mint.key().as_ref(),
            &[ctx.bumps.pool_state][..],
        ],
        PoolState::LEN,
    )?;
    let pool_state_loader = AccountLoad::<PoolState>::try_from_unchecked(
        &crate::id(),
        &ctx.accounts.pool_state.to_account_info(),
    )?;

    // ---- Seed liquidity. Base: transfer the curve's held-back base tokens
    // into the base vault (`transfer_checked` for Token-2022, mint + decimals
    // threaded through the helper). Quote: move `init_quote_amount` NATIVE
    // lamports from the signer `curve_vault` into the native wSOL quote
    // vault and `sync_native` it — the vault was created fresh at exactly
    // its rent-exempt minimum above (pre-fund drained), so its wrapped
    // `amount` becomes exactly `init_quote_amount`.
    transfer_from_user_to_pool_vault(
        ctx.accounts.caller_authority.to_account_info(),
        ctx.accounts.caller_base_account.to_account_info(),
        ctx.accounts.base_vault.to_account_info(),
        ctx.accounts.base_mint.to_account_info(),
        ctx.accounts.base_token_program.to_account_info(),
        init_base_amount,
        ctx.accounts.base_mint.decimals,
    )?;
    anchor_lang::system_program::transfer(
        CpiContext::new(
            ctx.accounts.system_program.to_account_info(),
            anchor_lang::system_program::Transfer {
                from: ctx.accounts.curve_vault.to_account_info(),
                to: ctx.accounts.quote_vault.to_account_info(),
            },
        ),
        init_quote_amount,
    )?;
    anchor_spl::token_interface::sync_native(CpiContext::new(
        ctx.accounts.quote_token_program.to_account_info(),
        anchor_spl::token_interface::SyncNative {
            account: ctx.accounts.quote_vault.to_account_info(),
        },
    ))?;

    // ---- Re-read the vault balances the transfers produced: they are the
    // authoritative opening reserves (fail closed if either is empty).
    let base_vault_balance = spl_token_2022::extension::StateWithExtensions::<
        spl_token_2022::state::Account,
    >::unpack(&ctx.accounts.base_vault.to_account_info().try_borrow_data()?)?
    .base
    .amount;
    let quote_vault_balance = spl_token_2022::extension::StateWithExtensions::<
        spl_token_2022::state::Account,
    >::unpack(
        &ctx.accounts.quote_vault.to_account_info().try_borrow_data()?,
    )?
    .base
    .amount;
    CurveCalculator::validate_supply(base_vault_balance, quote_vault_balance)?;

    // ---- LP mint. `liquidity = sqrt(reserve_0 * reserve_1)` is the
    // standard constant-product initial LP supply formula. We mint it
    // to the caller's LP ATA so the burn that follows is a normal SPL
    // burn against an authority that already signed (the curve PDA).
    let liquidity = U128::from(base_vault_balance)
        .checked_mul(quote_vault_balance.into())
        .ok_or(ErrorCode::MathOverflow)?
        .integer_sqrt()
        .as_u64();
    require_gt!(liquidity, 0, ErrorCode::InitLpAmountTooLess);

    token_mint_to(
        ctx.accounts.authority.to_account_info(),
        ctx.accounts.lp_token_program.to_account_info(),
        ctx.accounts.lp_mint.to_account_info(),
        ctx.accounts.caller_lp_token.to_account_info(),
        liquidity,
        &[&[crate::AUTH_SEED.as_bytes(), &[ctx.bumps.authority]]],
    )?;

    // ---- LP burn (LP is never claimable). Burn the entire freshly-minted
    // supply from the caller's ATA, signed by the curve PDA. After this
    // the LP mint's supply is 0 and stays 0 because the authority is
    // closed below.
    token_burn(
        ctx.accounts.caller_authority.to_account_info(),
        ctx.accounts.lp_token_program.to_account_info(),
        ctx.accounts.lp_mint.to_account_info(),
        ctx.accounts.caller_lp_token.to_account_info(),
        liquidity,
        &[],
    )?;

    // ---- Close the LP mint's `MintTokens` authority. After
    // this CPI succeeds, no signer anywhere — the GlobalConfig admin
    // included — can ever mint new LP. Per the SPL Token-2022 contract,
    // once the mint authority is set to `None` it cannot be re-enabled.
    token_2022::set_authority(
        CpiContext::new_with_signer(
            ctx.accounts.lp_token_program.to_account_info(),
            token_2022::SetAuthority {
                account_or_mint: ctx.accounts.lp_mint.to_account_info(),
                current_authority: ctx.accounts.authority.to_account_info(),
            },
            &[&[crate::AUTH_SEED.as_bytes(), &[ctx.bumps.authority]]],
        ),
        AuthorityType::MintTokens,
        None,
    )?;

    // ---- Close the LP mint's `FreezeAccount` authority (no freeze power,
    // defense-in-depth). The LP mint was initialised with
    // freeze_authority = program authority PDA specifically so we can
    // close it here. After this CPI, no signer can freeze any LP token
    // account — protecting the on-chain trail of the burn.
    token_2022::set_authority(
        CpiContext::new_with_signer(
            ctx.accounts.lp_token_program.to_account_info(),
            token_2022::SetAuthority {
                account_or_mint: ctx.accounts.lp_mint.to_account_info(),
                current_authority: ctx.accounts.authority.to_account_info(),
            },
            &[&[crate::AUTH_SEED.as_bytes(), &[ctx.bumps.authority]]],
        ),
        AuthorityType::FreezeAccount,
        None,
    )?;

    // ---- Verify the LP-mint post-state is the promised permanent lock. The
    // `Mint` deserialization re-reads the on-chain account after the
    // burn + two `set_authority` CPIs landed, so any silent failure
    // surfaces here as a hard reject. Each clause gets its own error
    // variant so a failure is diagnosable from the program-log line alone.
    let lp_mint_post = {
        let lp_mint_info = ctx.accounts.lp_mint.to_account_info();
        let lp_mint_data = lp_mint_info.try_borrow_data()?;
        spl_token_2022::state::Mint::unpack(
            &lp_mint_data[..spl_token_2022::state::Mint::LEN],
        )?
    };
    require!(lp_mint_post.supply == 0, ErrorCode::LpSupplyNonZero);
    require!(
        lp_mint_post.mint_authority.is_none(),
        ErrorCode::LpMintAuthorityNotClosed
    );
    require!(
        lp_mint_post.freeze_authority.is_none(),
        ErrorCode::LpFreezeAuthorityNotClosed
    );

    // ---- Initialize the pool state. The two sides are stored in
    // lexicographic mint order (`token_0 < token_1`), so resolve base/quote
    // to that ordering here.
    let base_is_token_0 =
        ctx.accounts.base_mint.key() < ctx.accounts.quote_mint.key();
    let (
        token_0_mint_account,
        token_1_mint_account,
        token_0_vault_key,
        token_1_vault_key,
    ) = if base_is_token_0 {
        (
            &ctx.accounts.base_mint,
            &ctx.accounts.quote_mint,
            ctx.accounts.base_vault.key(),
            ctx.accounts.quote_vault.key(),
        )
    } else {
        (
            &ctx.accounts.quote_mint,
            &ctx.accounts.base_mint,
            ctx.accounts.quote_vault.key(),
            ctx.accounts.base_vault.key(),
        )
    };

    let mut pool_state = pool_state_loader.load_init()?;
    pool_state.initialize(
        ctx.bumps.authority,
        token_0_vault_key,
        token_1_vault_key,
        token_0_mint_account,
        token_1_mint_account,
    );

    Ok(())
}
