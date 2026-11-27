//! Exact-input swap with embedded market-cap tier resolution and per-trade
//! protocol- and creator-fee routing (Cashback or Sharing via escape_fee),
//! on a canonical graduation pool.
//!
//! Every swap on EscapeSwap walks the program-wide [`GlobalConfig`]
//! fee-tier table on every call: compute `market_cap = quote_reserve *
//! base_mint.supply / base_reserve` in `u128`, linear-scan
//! [`GlobalConfig::fee_tiers`] for the matching half-open interval, and
//! feed the matched tier's rates into [`CurveCalculator::swap_base_input`].
//!
//! # wSOL-only protocol-fee routing
//!
//! The protocol-fee slice of every swap is transferred **per-trade** to
//! one of the allowlisted treasury wallets' wSOL ATAs. The SDK picks the
//! treasury uniformly at random per swap and threads its wSOL ATA in as
//! `protocol_fee_destination_ata`; the program only validates
//! (`mint == QUOTE_MINT`, `owner ∈ protocol_treasuries`) and transfers.
//!
//! The constant-product curve takes its fees from the *input* side, so the
//! currency reconciliation is direction-aware:
//!
//! * **Buy (input = quote):** the curve receives `trade_fee_rate
//!   = lp + protocol`. `result.protocol_fee` is in quote (= input
//!   currency); the handler transfers it straight out of `input_vault`
//!   to the treasury ATA. The LP fee stays in the input vault (LP fees
//!   remain in the pool).
//! * **Sell (input = base):** the curve receives `trade_fee_rate
//!   = lp` only. `result.protocol_fee` is 0. The handler computes the
//!   protocol fee in quote off-curve as `floor(result.output_amount ×
//!   protocol_cbps / 10⁶)`, transfers it from `output_vault` to the
//!   treasury ATA, and reduces the trader's net quote receive by the
//!   same amount. The LP fee stays in the input vault (= base),
//!   so LP fees remain in the pool.
//!
//! Trader's effective headline cost in both directions ≈ `(lp + protocol
//! + creator) × quote_leg / 10⁶`, modulo small bid/ask rounding from the
//! LP-on-input model.
//!
//! # wSOL-only creator-fee routing
//!
//! The creator slice is carved ALWAYS in quote (wSOL) — exactly like the
//! protocol slice — and routed per trade through `escape_fee::deposit_fee`.
//! On a buy the curve carves it from the quote input (`result.creator_fee`);
//! on a sell it is computed off-curve from the gross quote output. Because
//! `deposit_fee` moves native SOL only, the carved wSOL is unwrapped
//! per trade through a transient swapper-owned wSOL account (`close_account`
//! → native SOL) before the CPI pulls it from the swapper. See the
//! `creator_fee_quote` computation and the creator-fee bridge block in the
//! handler.
//!
//! # Hard gates enforced before the swap math runs
//!
//!   * The ONE Solana global stop — `curve_global_config` must be
//!     escape_curve's GlobalConfig and its `paused` flag clear
//!     (`GloballyPaused`); it stops buys and sells together.
//!   * `pool_state.canonical` — rejects any pool not created via
//!     `initialize_canonical_pool` (the atomic graduation).
//!   * `base_mint` matches the pool's non-quote side and is not wSOL —
//!     guards against a caller swapping in an unrelated mint to spoof
//!     market cap.
//!   * `base_reserve > 0` / `base_mint.supply > 0` — defense-in-depth
//!     against degenerate pool states reaching the tier resolver.
//!   * `protocol_fee_destination_ata.mint == QUOTE_MINT` — fees in wSOL only.
//!   * `protocol_fee_destination_ata.owner ∈ protocol_treasuries` —
//!     treasury allowlist; linear scan in handler body.
//!
//! Neither pool mint carries a transfer fee — the base mint is validated
//! metadata-only at pool creation (a Token-2022 mint's extension set
//! is fixed at its initialization) and wSOL is legacy SPL — so every amount
//! below is exactly what the token programs move.
//!
//! On every successful swap, the resolved tier index is compared against
//! `pool_state.last_tier_index`; if different (always true on the first
//! swap thanks to `initialize_canonical_pool`'s `u8::MAX` sentinel), a
//! [`PoolTierTransitionedEvent`] is emitted and the field is updated.
//! Every swap then emits an [`EscapeSwapSwapEvent`] carrying the
//! quote-denominated fee breakdown and the treasury that received the
//! protocol fee.

use crate::curve::calculator::CurveCalculator;
use crate::curve::fees::Fees;
use crate::error::ErrorCode;
use crate::states::*;
use crate::utils::token::*;
use crate::QUOTE_MINT;
use anchor_lang::prelude::*;
use anchor_lang::solana_program;
use anchor_spl::token_interface::{Mint, TokenAccount, TokenInterface};
use escape_fee::program::EscapeFee;

#[derive(Accounts)]
pub struct Swap<'info> {
    /// The user performing the swap.
    ///
    /// `mut`: the swapper is the `deposit_fee` `trader` — it pays the
    /// carved creator fee in native SOL (and, on a first-time Cashback deposit,
    /// the per-user accumulator rent) — and is the `close_account` destination
    /// for the transient wSOL unwrap, so its lamports change on every
    /// creator-fee-bearing swap.
    #[account(mut)]
    pub payer: Signer<'info>,

    /// CHECK: see SAFETY note below — Anchor's safety lint and the
    /// program_autofixer keyword scan accept either marker; using both
    /// satisfies both tools without ambiguity.
    ///
    /// SAFETY: This is the program's vault- and LP-mint-authority PDA
    /// at `[AUTH_SEED]`. It holds no data of its own — it is a pure
    /// signer-by-seeds account, used only as the `authority` field on
    /// SPL token transfers (signed via `invoke_signed` with
    /// `[AUTH_SEED, bump]` further down in the handler). It is
    /// therefore intentionally typed as `UncheckedAccount`:
    ///
    /// * `Account<'info, T>` is not applicable — there is no `T`; the
    ///   PDA carries no on-chain data structure.
    /// * `Signer<'info>` is not applicable either — the PDA is not a
    ///   signer in the outer transaction; the program signs as the PDA
    ///   internally via `invoke_signed`.
    /// * A `Program` / `Sysvar` wrapper is obviously inapplicable.
    ///
    /// Anchor's `seeds = [AUTH_SEED]` constraint validates the PDA
    /// address at every call (the `bump` field is captured into
    /// `ctx.bumps.authority` and used for the inner CPIs), so the
    /// address invariant is enforced even though the type itself
    /// opts out of typed validation. No discriminator or data layout
    /// to check.
    #[account(
        seeds = [
            crate::AUTH_SEED.as_bytes(),
        ],
        bump,
    )]
    pub authority: UncheckedAccount<'info>,

    /// The program-wide [`GlobalConfig`] singleton (seeds-pinned
    /// `[b"swap_config"]`, at its exact size): the market-cap fee tier table,
    /// the treasury allowlist and the pinned `curve_global_config` key.
    #[account(
        seeds = [GLOBAL_CONFIG_SEED.as_bytes()],
        bump = exact_size(&global_config)?.bump,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    /// escape_curve's GlobalConfig — the holder of the ONE Solana global stop.
    /// Read-only. [`read_curve_paused`] requires the key to equal
    /// `global_config.curve_global_config` and the owner to be escape_curve,
    /// validates the discriminator, length and flag byte (fail closed), and
    /// the swap is refused with `GloballyPaused` while the flag is set.
    ///
    /// CHECK: SAFETY — fully validated by `read_curve_paused` in the
    /// constraint below (key, owner, discriminator, length, flag byte).
    #[account(
        constraint = !read_curve_paused(&curve_global_config, &global_config.curve_global_config)?
            @ ErrorCode::GloballyPaused,
    )]
    pub curve_global_config: UncheckedAccount<'info>,

    /// The program account of the pool in which the swap will be performed.
    ///
    /// Exactly [`PoolState::LEN`] bytes, the size `initialize_canonical_pool`
    /// allocates (checked before the account is loaded), and `canonical =
    /// true` is enforced as a constraint so a pool reached through any path
    /// other than `initialize_canonical_pool` (graduation only) cannot be traded.
    /// Defense-in-depth on the launchpad-only invariant.
    #[account(
        mut,
        constraint = pool_state.as_ref().data_len() == PoolState::LEN @ ErrorCode::AccountSizeMismatch,
        constraint = pool_state.load()?.canonical @ ErrorCode::PoolNotCanonical,
    )]
    pub pool_state: AccountLoader<'info, PoolState>,

    /// The user token account for input token.
    ///
    /// Owner-bound to `input_token_program` so a caller cannot thread a
    /// Token-2022 program against a legacy SPL Token account (or vice
    /// versa) — Anchor's `InterfaceAccount<TokenAccount>` only checks
    /// that the owner is *one of* the recognized token programs, not
    /// that it matches the specific program threaded for this trade.
    /// Without the binding a wrong-program mismatch surfaces as a
    /// confusing inner-CPI failure deep in the swap math after fees
    /// have already burned. Symmetric to the `base_mint` /
    /// `quote_mint` owner constraints of `initialize_canonical_pool`.
    #[account(
        mut,
        constraint = *input_token_account.to_account_info().owner == input_token_program.key()
            @ ErrorCode::InputTokenProgramMismatch,
    )]
    pub input_token_account: Box<InterfaceAccount<'info, TokenAccount>>,

    /// The user token account for output token. Owner-bound to
    /// `output_token_program` — same rationale as `input_token_account`.
    #[account(
        mut,
        constraint = *output_token_account.to_account_info().owner == output_token_program.key()
            @ ErrorCode::OutputTokenProgramMismatch,
    )]
    pub output_token_account: Box<InterfaceAccount<'info, TokenAccount>>,

    /// The vault token account for input token. Owner-bound to
    /// `input_token_program` — same rationale as the user-side accounts.
    #[account(
        mut,
        constraint = input_vault.key() == pool_state.load()?.token_0_vault || input_vault.key() == pool_state.load()?.token_1_vault,
        constraint = *input_vault.to_account_info().owner == input_token_program.key()
            @ ErrorCode::InputTokenProgramMismatch,
    )]
    pub input_vault: Box<InterfaceAccount<'info, TokenAccount>>,

    /// The vault token account for output token. Owner-bound to
    /// `output_token_program` — same rationale as the user-side accounts.
    #[account(
        mut,
        constraint = output_vault.key() == pool_state.load()?.token_0_vault || output_vault.key() == pool_state.load()?.token_1_vault,
        constraint = *output_vault.to_account_info().owner == output_token_program.key()
            @ ErrorCode::OutputTokenProgramMismatch,
    )]
    pub output_vault: Box<InterfaceAccount<'info, TokenAccount>>,

    /// SPL program for input token transfers
    pub input_token_program: Interface<'info, TokenInterface>,

    /// SPL program for output token transfers
    pub output_token_program: Interface<'info, TokenInterface>,

    /// The mint of input token. Owner-bound to `input_token_program` —
    /// same defense-in-depth rationale as the input ATAs above; closes
    /// the "mint owned by one program, accounts owned by another"
    /// confusion the inner SPL CPIs would surface as a cryptic revert.
    #[account(
        address = input_vault.mint,
        constraint = *input_token_mint.to_account_info().owner == input_token_program.key()
            @ ErrorCode::InputTokenProgramMismatch,
    )]
    pub input_token_mint: Box<InterfaceAccount<'info, Mint>>,

    /// The mint of output token. Owner-bound to `output_token_program`.
    #[account(
        address = output_vault.mint,
        constraint = *output_token_mint.to_account_info().owner == output_token_program.key()
            @ ErrorCode::OutputTokenProgramMismatch,
    )]
    pub output_token_mint: Box<InterfaceAccount<'info, Mint>>,

    /// Base mint of the pool — the launchpad coin (a Token-2022 mint).
    /// Required as a separate account (rather than derived from
    /// `input_token_mint` / `output_token_mint`) so the handler has
    /// direct, unambiguous access to `base_mint.supply` for the
    /// market-cap math regardless of trade direction. The two
    /// constraints together pin it to the non-quote side of the
    /// canonical pool:
    ///   1. Not wSOL — rules out a caller spoofing the base side by
    ///      passing the quote mint.
    ///   2. Equal to one of the pool's token mints — rules out a
    ///      caller passing an unrelated mint to inject a fake supply
    ///      number into the market-cap formula.
    /// Together with the wSOL quote pin in `initialize_canonical_pool`
    /// (which guarantees the pool has exactly one non-quote side), the
    /// resolved `base_mint` is unique.
    #[account(
        constraint = base_mint.key() != QUOTE_MINT
            @ ErrorCode::InvalidBaseMint,
        constraint = base_mint.key() == pool_state.load()?.token_0_mint
            || base_mint.key() == pool_state.load()?.token_1_mint
            @ ErrorCode::InvalidBaseMint,
    )]
    pub base_mint: Box<InterfaceAccount<'info, Mint>>,

    /// Protocol-fee destination ATA — the per-trade routing target.
    /// The trader's SDK threads in one of N allowlisted treasury wallets'
    /// wSOL ATAs, picked uniformly at random per swap (SDK responsibility;
    /// the program does not pick).
    ///
    /// Validation:
    ///   * `mint == QUOTE_MINT` — pins to wSOL, defending against a caller
    ///     routing the protocol fee to a base-token account and bypassing
    ///     the "quote-side (wSOL) fees only" model. Enforced via Anchor
    ///     constraint with `ProtocolFeeDestinationMintMismatch`.
    ///   * `owner ∈ global_config.protocol_treasuries` — Anchor cannot
    ///     express a `Vec<Pubkey>` membership constraint, so the linear
    ///     scan lives in the handler body. Rejected with
    ///     `ProtocolTreasuryNotAllowlisted` on miss.
    ///
    /// Token-program binding: the handler requires the destination ATA's
    /// owning program to equal the direction-resolved quote token program
    /// (`enforce_destination_token_program`) — `input_token_program` for
    /// buys, `output_token_program` for sells.
    ///
    /// `mut` because the per-trade protocol-fee transfer credits this
    /// ATA.
    #[account(
        mut,
        constraint = protocol_fee_destination_ata.mint == QUOTE_MINT
            @ ErrorCode::ProtocolFeeDestinationMintMismatch,
    )]
    pub protocol_fee_destination_ata: Box<InterfaceAccount<'info, TokenAccount>>,

    // ----------------------------------------------------------------------
    // Creator-fee routing CPI into escape_fee::deposit_fee (Cashback or
    // Sharing per coin). The carved creator-fee slice (always in quote / wSOL — see the
    // handler's direction-aware extraction) is unwrapped to native SOL through
    // `creator_fee_transient_wsol` and deposited via `deposit_fee`. The callee
    // accounts are opaque pass-throughs (the fee program fully validates them
    // via its own seeds / has_one); EscapeSwap re-derives only its own
    // `cpi_authority`.
    // ----------------------------------------------------------------------
    /// escape_fee executable — the `deposit_fee` CPI target, pinned at
    /// compile time (`Program<EscapeFee>` requires address == `escape_fee::ID`).
    pub fee_program: Program<'info, EscapeFee>,

    /// CHECK: SAFETY — escape_fee's FeeRouterConfig singleton; opaque
    /// pass-through. The fee program fully validates it (seeds =
    /// [b"fee_router"], exact size + discriminator) and checks
    /// `caller_authority` against the two callers fixed in it; EscapeSwap
    /// asserts nothing on it.
    pub fee_router_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — EscapeSwap's `cpi_authority` PDA, seeds-pinned
    /// ([escape_fee::CPI_AUTHORITY_SEED]) + bump-verified; carries no data; it
    /// is the unforgeable caller proof and signs the deposit_fee CPI via
    /// invoke_signed (escape_fee resolves it to source EscapeSwap).
    #[account(seeds = [escape_fee::CPI_AUTHORITY_SEED], bump)]
    pub cpi_authority: UncheckedAccount<'info>,

    /// CHECK: SAFETY — per-coin RoutingConfig (selects the Cashback/Sharing
    /// deposit variant); opaque pass-through. The fee program validates it
    /// (seeds = [b"routing_config", base_mint] + has_one = mint). It already
    /// exists — escape_curve creates it at coin birth; EscapeSwap only deposits.
    pub routing_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — the single creator-fee destination for any routing mode
    /// (fee-mode decoupling); opaque pass-through. The fee program's resolver
    /// validates it per `routing_config.routing` (owner / PDA / discriminator /
    /// Sharing→`routing_config.fee_vault` binding / prefund-safe Cashback lazy-init
    /// seeded [b"user_cashback", swapper]).
    #[account(mut)]
    pub creator_fee_destination: UncheckedAccount<'info>,

    /// Transient swapper-owned wSOL token account ("carve in wSOL, unwrap per
    /// trade"). The carved creator-fee wSOL slice is moved here from the quote
    /// vault and then `close_account`d back to the swapper, crediting it as
    /// **native SOL** (1:1) so `deposit_fee` can pull it natively.
    ///
    /// Created (and signed for) by the client as a FRESH ephemeral account per
    /// trade. Because the handler **unconditionally** `close_account`s this
    /// account, its freshness is ENFORCED here, not assumed — otherwise a client
    /// could pass a populated (or canonical) payer-owned wSOL account and have it
    /// unwrapped / destroyed. Four constraints pin it:
    ///   * `mint == QUOTE_MINT` — it is a wSOL account.
    ///   * `owner == payer` — owned by the swapper (who authorizes the close and
    ///     receives the native SOL).
    ///   * `amount == 0` — FRESH/empty, so `close_account` can ONLY ever unwrap
    ///     the carved fee just transferred in, never a pre-existing balance a
    ///     client smuggled in (`CreatorFeeTransientNotEmpty`).
    ///   * `key != payer's canonical wSOL ATA` — belt-and-suspenders so a
    ///     malformed client cannot have its persistent canonical wSOL ATA closed
    ///     out from under it. wSOL is legacy SPL, so the canonical ATA derives
    ///     under the legacy token program.
    /// The owning token program is additionally re-checked direction-aware in the
    /// handler (must match the quote-side program). Always closed by the handler
    /// (even on a zero-fee tier) so no rent leaks. A fresh ephemeral keypair (not
    /// a persistent PDA) means no front-run / griefing surface.
    #[account(
        mut,
        constraint = creator_fee_transient_wsol.mint == QUOTE_MINT
            @ ErrorCode::CreatorFeeTransientMintMismatch,
        constraint = creator_fee_transient_wsol.owner == payer.key()
            @ ErrorCode::CreatorFeeTransientOwnerMismatch,
        constraint = creator_fee_transient_wsol.amount == 0
            @ ErrorCode::CreatorFeeTransientNotEmpty,
        constraint = creator_fee_transient_wsol.key()
            != anchor_spl::associated_token::get_associated_token_address(
                &payer.key(),
                &QUOTE_MINT,
            )
            @ ErrorCode::CreatorFeeTransientIsCanonicalAta,
    )]
    pub creator_fee_transient_wsol: Box<InterfaceAccount<'info, TokenAccount>>,

    /// System program — `deposit_fee`'s native-SOL transfer + (first-time)
    /// Cashback accumulator init.
    pub system_program: Program<'info, System>,

    /// CHECK: SAFETY — escape_fee's `__event_authority` PDA, pass-through for
    /// the `deposit_fee` CPI's self-CPI event; validated by the callee.
    pub fee_event_authority: UncheckedAccount<'info>,

    // The self-CPI event accounts are declared explicitly (same names, seeds
    // and order as `#[event_cpi]` generates) as 8-byte `UncheckedAccount`s:
    // the macro's by-value `AccountInfo` fields overflow this struct's 4 KiB
    // SBF `try_accounts` stack frame.
    /// CHECK: SAFETY — this program's `__event_authority` PDA, seeds-verified;
    /// signs the self-CPI events (`crate::evcpi`).
    #[account(seeds = [crate::evcpi::EVENT_AUTHORITY_SEED], bump)]
    pub event_authority: UncheckedAccount<'info>,

    /// CHECK: SAFETY — this program, the self-CPI target; the event CPI fails
    /// unless it is present (the runtime resolves the callee from it).
    pub program: UncheckedAccount<'info>,
}

/// Resolves the fee tier for the current pool state and, on transition,
/// emits [`PoolTierTransitionedEvent`]. Returns the resolved
/// `(tier_index, tier, market_cap_u128)`; the caller is responsible for
/// writing `tier_index` into `pool_state.last_tier_index` once it has
/// released any conflicting borrows. Split into a free function so
/// `swap_base_input` and `swap_base_output` share one implementation.
///
/// Market cap math: `market_cap = quote_reserve × base_supply /
/// base_reserve`. The numerator fits in `u128` for every plausible
/// reserve / supply pair (worst case ~10^11 lamports × ~10^15 raw
/// supply = 10^26, ~6 orders below `u128::MAX`). The clamp to `u64` on
/// the resolver-input side is justified by:
///   * Fee-tier boundaries are denominated in `u64` quote units.
///   * No realistic market cap reaches `u64::MAX` (it would imply
///     ~1.8 × 10^10 SOL valuation — astronomical).
///   * The unclamped `u128` market-cap value is preserved in the
///     emitted [`PoolTierTransitionedEvent`] and [`EscapeSwapSwapEvent`].
pub(crate) fn resolve_tier_and_emit_transition<'info>(
    pool_id: Pubkey,
    last_tier_index: u8,
    global_config: &GlobalConfig,
    base_reserve: u64,
    quote_reserve: u64,
    base_supply: u64,
    block_unix_timestamp: i64,
    event_authority: &AccountInfo<'info>,
    event_authority_bump: u8,
) -> Result<(u8, FeeTier, u128)> {
    require!(base_reserve > 0, ErrorCode::EmptyPoolReserves);
    // The tier market-cap formula is `quote × supply / base`. If either
    // reserve side is zero the formula is meaningless: a zero quote
    // reserve would resolve every pool to the lowest tier regardless of
    // base supply (and a zero quote side cannot be priced or swapped to
    // begin with). The `EmptyPoolReserves` error message commits to
    // "both sides non-zero"; this re-asserts it explicitly so the
    // assertion matches its message.
    require!(quote_reserve > 0, ErrorCode::EmptyPoolReserves);
    require!(base_supply > 0, ErrorCode::EmptyBaseMintSupply);

    let market_cap_u128 = (quote_reserve as u128)
        .checked_mul(base_supply as u128)
        .ok_or_else(|| error!(ErrorCode::MathOverflow))?
        .checked_div(base_reserve as u128)
        .ok_or_else(|| error!(ErrorCode::EmptyPoolReserves))?;
    let market_cap_quote_units = if market_cap_u128 > u64::MAX as u128 {
        u64::MAX
    } else {
        market_cap_u128 as u64
    };

    let (tier_index, tier) = global_config.resolve_fee_tier(market_cap_quote_units)?;

    if last_tier_index != tier_index {
        // `last_tier_index == u8::MAX` is the `initialize_canonical_pool`
        // sentinel meaning "no swap has resolved a tier yet"; emit zeros
        // for the old slice so consumers can recognize the first-ever
        // transition without out-of-band knowledge.
        let (old_creator_cbps, old_protocol_cbps, old_lp_cbps) = if last_tier_index == u8::MAX {
            (0u32, 0u32, 0u32)
        } else {
            // Reading the previous tier from the *current* table is
            // approximate if the admin retuned the table between
            // swaps — see [`PoolTierTransitionedEvent`] docs. Zero
            // fallback if the index points past the (shrunk) table.
            global_config
                .fee_tiers
                .get(last_tier_index as usize)
                .map(|t| (t.creator_fee_cbps, t.protocol_fee_cbps, t.lp_fee_cbps))
                .unwrap_or((0, 0, 0))
        };
        crate::evcpi::emit_event_cpi(
            event_authority,
            event_authority_bump,
            &PoolTierTransitionedEvent {
                pool: pool_id,
                old_tier_index: last_tier_index,
                new_tier_index: tier_index,
                old_creator_cbps,
                new_creator_cbps: tier.creator_fee_cbps,
                old_protocol_cbps,
                new_protocol_cbps: tier.protocol_fee_cbps,
                old_lp_cbps,
                new_lp_cbps: tier.lp_fee_cbps,
                market_cap_quote_units: market_cap_u128,
                timestamp: block_unix_timestamp,
            },
        )?;
    }

    Ok((tier_index, tier, market_cap_u128))
}

/// Identify the base- and quote-side trading reserves from the
/// direction-agnostic `(input, output)` reserves the caller already has.
///
/// Returns `(base_reserve, quote_reserve, is_buy)` where `is_buy` is
/// true when quote is on the input side (the trader is paying quote to
/// receive base — i.e. buying the launchpad coin). The base/quote
/// identification leans on the `input_token_mint` vs `base_mint` key
/// comparison, which is well-defined because the `Swap` account
/// constraints pin `base_mint` to the non-quote side of the pool.
pub(crate) fn split_reserves_by_side(
    input_token_mint: Pubkey,
    base_mint: Pubkey,
    total_input_token_amount: u64,
    total_output_token_amount: u64,
) -> (u64, u64, bool) {
    let input_is_base = input_token_mint == base_mint;
    if input_is_base {
        // Sell: base in, quote out.
        (total_input_token_amount, total_output_token_amount, false)
    } else {
        // Buy: quote in, base out.
        (total_output_token_amount, total_input_token_amount, true)
    }
}

/// Hard runtime binding for the protocol-fee destination ATA's owning token
/// program against the trade direction's quote-side program. Called from both
/// swap handlers after `is_buy` is resolved: the `mint == QUOTE_MINT`
/// constraint pins the mint identity, not the owning program of an
/// `InterfaceAccount`.
pub(crate) fn enforce_destination_token_program(
    destination_owner_program: &Pubkey,
    is_buy: bool,
    input_token_program: Pubkey,
    output_token_program: Pubkey,
) -> Result<()> {
    let expected = if is_buy {
        input_token_program
    } else {
        output_token_program
    };
    require_keys_eq!(
        *destination_owner_program,
        expected,
        ErrorCode::ProtocolFeeDestinationTokenProgramMismatch
    );
    Ok(())
}

pub fn swap_base_input(ctx: Context<Swap>, amount_in: u64, minimum_amount_out: u64) -> Result<()> {
    require_gt!(amount_in, 0);
    let pool_id = ctx.accounts.pool_state.key();
    let pool_state = &mut ctx.accounts.pool_state.load_mut()?;

    pool_state.require_vault_pair(ctx.accounts.input_vault.key(), ctx.accounts.output_vault.key())?;
    let total_input_token_amount = ctx.accounts.input_vault.amount;
    let total_output_token_amount = ctx.accounts.output_vault.amount;

    // Split reserves by base/quote side. `quote_reserve` is always the
    // non-base side regardless of trade direction, which is what the
    // market-cap math needs.
    let (base_reserve, quote_reserve, is_buy) = split_reserves_by_side(
        ctx.accounts.input_token_mint.key(),
        ctx.accounts.base_mint.key(),
        total_input_token_amount,
        total_output_token_amount,
    );

    enforce_destination_token_program(
        ctx.accounts.protocol_fee_destination_ata.to_account_info().owner,
        is_buy,
        ctx.accounts.input_token_program.key(),
        ctx.accounts.output_token_program.key(),
    )?;

    // Market cap → tier → rates. The helper emits the transition event when
    // the resolved index differs from the stored one; the new index is
    // written back into `pool_state.last_tier_index` here.
    let (tier_index, tier, market_cap_u128) = resolve_tier_and_emit_transition(
        pool_id,
        pool_state.last_tier_index,
        &ctx.accounts.global_config,
        base_reserve,
        quote_reserve,
        ctx.accounts.base_mint.supply,
        solana_program::clock::Clock::get()?.unix_timestamp,
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
    )?;
    pool_state.last_tier_index = tier_index;

    // Direction-aware curve fee rates. See
    // `FeeTier::to_raydium_fee_rates_for_direction` for the rationale —
    // buys take both LP + protocol on input (the curve gives the protocol
    // fee in quote natively); sells take LP only (the protocol fee is
    // computed in quote off-curve and transferred separately from the
    // output vault). `fund_fee_rate` is permanently 0.
    //
    // `creator_fee_rate` is direction-aware too — `creator_cbps` on a BUY,
    // `0` on a SELL. Feeding it into the curve with the creator fee taken on
    // the input makes the creator fee land ALWAYS in quote (wSOL): on a buy
    // the curve carves it from the quote input → `result.creator_fee`; on a
    // sell the rate is 0 so the curve carves nothing from the base input and
    // the creator slice is computed off-curve from the gross quote output
    // below. Quote is the only currency the transient can unwrap to the
    // native SOL `deposit_fee` requires.
    let (trade_fee_rate, creator_fee_rate, protocol_fee_rate, fund_fee_rate) =
        tier.to_raydium_fee_rates_for_direction(is_buy)?;

    // Every multiplication and u128 → u64 narrowing on the live swap path
    // is checked and fails closed.
    let constant_before = u128::from(total_input_token_amount)
        .checked_mul(u128::from(total_output_token_amount))
        .ok_or_else(|| error!(ErrorCode::MathOverflow))?;

    let result = CurveCalculator::swap_base_input(
        u128::from(amount_in),
        u128::from(total_input_token_amount),
        u128::from(total_output_token_amount),
        trade_fee_rate,
        creator_fee_rate,
        protocol_fee_rate,
        fund_fee_rate,
        /* is_creator_fee_on_input */ true,
    )
    .ok_or(ErrorCode::ZeroTradingTokens)?;

    let constant_after = u128::from(result.new_input_vault_amount)
        .checked_mul(u128::from(result.new_output_vault_amount))
        .ok_or_else(|| error!(ErrorCode::MathOverflow))?;
    let result_input_amount_u64 = u64::try_from(result.input_amount)
        .map_err(|_| error!(ErrorCode::MathOverflow))?;
    require_eq!(result_input_amount_u64, amount_in);
    let result_output_amount_u64 = u64::try_from(result.output_amount)
        .map_err(|_| error!(ErrorCode::MathOverflow))?;

    // Per-trade protocol fee always denominated in quote (wSOL, the
    // only quote asset). For buys, the curve already produced it in quote (= input
    // currency) — read result.protocol_fee directly. For sells, the curve
    // produced 0 (protocol_fee_rate = 0 per the direction-aware dispatch
    // above); compute the fee in quote off-curve as
    // `floor(gross_quote_output × protocol_cbps / 10⁶)` using the same
    // `Fees::protocol_fee` flooring the curve uses internally — keeps the
    // rounding direction consistent (sub-cb dust always favors LP, whose
    // fee stays in the pool).
    let protocol_fee_quote: u64 = if is_buy {
        u64::try_from(result.protocol_fee)
            .map_err(|_| error!(ErrorCode::MathOverflow))?
    } else {
        Fees::protocol_fee(result.output_amount, tier.protocol_fee_cbps as u64)
            .and_then(|p| u64::try_from(p).ok())
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };

    // Per-trade creator fee, ALWAYS denominated in quote
    // (wSOL), symmetric with `protocol_fee_quote`. For buys, the curve carved
    // it from the quote input (creator_fee_rate = creator_cbps) — read
    // `result.creator_fee` directly. For sells, the curve produced 0
    // (creator_fee_rate = 0 per the direction-aware dispatch); compute the
    // fee in quote off-curve as
    // `floor(gross_quote_output × creator_cbps / 10⁶)` using the same
    // `Fees::protocol_fee` flooring semantics as the protocol slice — sub-cb
    // dust favors LP, and on a sell the creator + protocol slices are
    // both carved from the same gross quote output.
    let creator_fee_quote: u64 = if is_buy {
        u64::try_from(result.creator_fee)
            .map_err(|_| error!(ErrorCode::MathOverflow))?
    } else {
        Fees::protocol_fee(result.output_amount, tier.creator_fee_cbps as u64)
            .and_then(|c| u64::try_from(c).ok())
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };

    // Output-vault → trader amount. For buys this is the curve's full
    // output. For sells it is the curve's gross quote output minus the
    // protocol slice (→ treasury) and the creator slice (→ the deposit_fee
    // bridge) — both are split off the SAME output vault, so total quote
    // leaving the vault on a sell equals `result.output_amount` and the
    // constant-product check below still holds against the curve-tracked
    // reserve.
    let amount_received_by_trader = if is_buy {
        result_output_amount_u64
    } else {
        result_output_amount_u64
            .checked_sub(protocol_fee_quote)
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
            .checked_sub(creator_fee_quote)
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };
    require_gt!(amount_received_by_trader, 0);
    require_gte!(
        amount_received_by_trader,
        minimum_amount_out,
        ErrorCode::ExceededSlippage
    );

    // Linear-scan the protocol-treasury allowlist for the destination
    // ATA's owner. Anchor cannot express a `Vec<Pubkey>` membership
    // constraint; the scan runs in the handler body. List capacity is
    // bounded by `MAX_PROTOCOL_TREASURIES` (16); ~16 pubkey equality
    // compares per swap is negligible CU. The wSOL-pin (mint == quote)
    // is enforced via Anchor constraint on the `protocol_fee_destination_ata`
    // account; this check completes the treasury-allowlist contract.
    let destination_treasury = ctx.accounts.protocol_fee_destination_ata.owner;
    let mut allowlist_match = false;
    for treasury in ctx.accounts.global_config.protocol_treasuries.iter() {
        if *treasury == destination_treasury {
            allowlist_match = true;
            break;
        }
    }
    require!(allowlist_match, ErrorCode::ProtocolTreasuryNotAllowlisted);

    // Hard runtime requires (never `debug_assert!`, which release builds
    // strip): `fund_fee` must ALWAYS be 0 (EscapeSwap has no fund fee), and
    // the curve `creator_fee` — expected non-zero on a BUY, where it is
    // carved from the quote input and routed below — MUST be 0 on a SELL,
    // where the creator slice is computed off-curve. A non-zero value here
    // would be an amount with no transfer path; fail closed instead.
    require_eq!(result.fund_fee, 0, ErrorCode::UnexpectedCurveResultFee);
    if !is_buy {
        require_eq!(result.creator_fee, 0, ErrorCode::UnexpectedCurveResultFee);
    }

    require_gte!(constant_after, constant_before);

    // ---- Transfers, in order:
    //   1. trader → input_vault (`amount_in` in input currency).
    //   2. output_vault → trader (`amount_received_by_trader`; reduced for
    //      sells by the protocol and creator slices).
    //   3. quote_vault → treasury (`protocol_fee_quote`).
    //   4. quote_vault → transient → swapper → escape_fee (`creator_fee_quote`).
    // The quote vault is `input_vault` for buys and `output_vault` for sells.

    transfer_from_user_to_pool_vault(
        ctx.accounts.payer.to_account_info(),
        ctx.accounts.input_token_account.to_account_info(),
        ctx.accounts.input_vault.to_account_info(),
        ctx.accounts.input_token_mint.to_account_info(),
        ctx.accounts.input_token_program.to_account_info(),
        amount_in,
        ctx.accounts.input_token_mint.decimals,
    )?;

    transfer_from_pool_vault_to_user(
        ctx.accounts.authority.to_account_info(),
        ctx.accounts.output_vault.to_account_info(),
        ctx.accounts.output_token_account.to_account_info(),
        ctx.accounts.output_token_mint.to_account_info(),
        ctx.accounts.output_token_program.to_account_info(),
        amount_received_by_trader,
        ctx.accounts.output_token_mint.decimals,
        &[&[crate::AUTH_SEED.as_bytes(), &[pool_state.auth_bump]]],
    )?;

    // Both the protocol fee AND the carved creator fee flow out of the QUOTE
    // vault — `input_vault` for buys (input = quote; the trader just
    // deposited `amount_in` there) and `output_vault` for sells (output =
    // quote; the sell took protocol_fee_rate = 0 + creator_fee_rate = 0
    // inside the curve so the gross quote output is intact in the vault).
    // Resolve the quote vault / mint / program / decimals once for both
    // transfers + the creator-fee unwrap below. A zero protocol fee skips its
    // transfer entirely (saves CU on a tier where protocol_cbps is 0).
    let (quote_vault, quote_mint_ai, quote_token_program_ai, quote_decimals) = if is_buy {
        (
            ctx.accounts.input_vault.to_account_info(),
            ctx.accounts.input_token_mint.to_account_info(),
            ctx.accounts.input_token_program.to_account_info(),
            ctx.accounts.input_token_mint.decimals,
        )
    } else {
        (
            ctx.accounts.output_vault.to_account_info(),
            ctx.accounts.output_token_mint.to_account_info(),
            ctx.accounts.output_token_program.to_account_info(),
            ctx.accounts.output_token_mint.decimals,
        )
    };

    if protocol_fee_quote > 0 {
        transfer_from_pool_vault_to_user(
            ctx.accounts.authority.to_account_info(),
            quote_vault.clone(),
            ctx.accounts.protocol_fee_destination_ata.to_account_info(),
            quote_mint_ai.clone(),
            quote_token_program_ai.clone(),
            protocol_fee_quote,
            quote_decimals,
            &[&[crate::AUTH_SEED.as_bytes(), &[pool_state.auth_bump]]],
        )?;
    }

    // Route the carved creator-fee slice (Cashback or Sharing) through
    // `escape_fee::deposit_fee`. The slice is in quote (wSOL);
    // `deposit_fee` moves NATIVE SOL only, so it is unwrapped per
    // trade ("carve in wSOL, unwrap per trade"):
    //   (1) carve: move `creator_fee_quote` wSOL from the quote vault into the
    //       transient swapper-owned wSOL account (pool authority signs);
    //   (2) unwrap: `close_account` the transient back to the swapper — closing a
    //       wSOL account credits its lamports (wrapped balance + rent) to the
    //       owner as native SOL;
    //   (3) deposit: CPI `deposit_fee`, which pulls exactly `creator_fee_quote`
    //       native lamports from the swapper (`trader`) into the coin's cashback
    //       accumulator (Cashback) or fee_vault (Sharing).
    // Conservation is exact: wSOL is 1:1 with SOL and the swapper is a pure
    // native pass-through (it receives the carved fee on close and pays it on
    // deposit; the transient rent it funded client-side is refunded on close),
    // so its net change equals exactly the carved fee deducted from the trade.
    // No CPI return-data is read on the swap path → no return-data ordering
    // hazard. The whole bridge + CPI is skipped when the carved slice is 0; the
    // transient itself is ALWAYS closed so the client-provided ephemeral account
    // never leaks its rent.
    {
        // Direction-aware owning-program check on the transient, symmetric to the
        // protocol-fee destination check: the carve transfer + the close both run
        // under the quote-side token program, so the transient must be owned by
        // it (a wSOL account can only be owned by the legacy SPL Token program,
        // the quote side — this pins it explicitly with a clear error rather
        // than a cryptic inner-CPI revert).
        require_keys_eq!(
            *ctx.accounts
                .creator_fee_transient_wsol
                .to_account_info()
                .owner,
            quote_token_program_ai.key(),
            ErrorCode::CreatorFeeTransientTokenProgramMismatch
        );

        if creator_fee_quote > 0 {
            transfer_from_pool_vault_to_user(
                ctx.accounts.authority.to_account_info(),
                quote_vault.clone(),
                ctx.accounts.creator_fee_transient_wsol.to_account_info(),
                quote_mint_ai.clone(),
                quote_token_program_ai.clone(),
                creator_fee_quote,
                quote_decimals,
                &[&[crate::AUTH_SEED.as_bytes(), &[pool_state.auth_bump]]],
            )?;
        }

        // Always close (even on a zero-fee tier) so the ephemeral transient never
        // leaks rent; the swapper signs as the account authority.
        close_token_account(
            ctx.accounts.payer.to_account_info(),
            ctx.accounts.creator_fee_transient_wsol.to_account_info(),
            ctx.accounts.payer.to_account_info(),
            quote_token_program_ai.clone(),
        )?;

        if creator_fee_quote > 0 {
            crate::instructions::fee_routing::deposit_creator_fee_cpi(
                &ctx.accounts.fee_program,
                &ctx.accounts.fee_router_config,
                &ctx.accounts.cpi_authority,
                ctx.bumps.cpi_authority,
                &ctx.accounts.routing_config,
                ctx.accounts.base_mint.to_account_info(),
                &ctx.accounts.creator_fee_destination,
                ctx.accounts.payer.to_account_info(),
                &ctx.accounts.system_program,
                &ctx.accounts.fee_event_authority,
                creator_fee_quote,
            )?;
        }
    }

    // ---- EscapeSwapSwapEvent payload. An indexer projects this into
    // its swap records for the EscapeSwap venue. All
    // quote-denominated fee fields are computed at this point —
    // protocol_fee from the direction-aware dispatch above; lp_fee
    // synthesized from `gross_quote × lp_cbps / 10⁶` for indexer
    // consistency (the actual on-chain LP retention is in input
    // currency, which differs between buy and sell — the LP-on-input
    // model). `creator_fee` is the quote-denominated slice routed through
    // `escape_fee::deposit_fee`, symmetric with `protocol_fee`.
    //
    // `price_after_scaled_1e9` reflects the ACTUAL post-swap vault
    // balances (= what a frontend reading the vaults would see). The LP
    // fee that stayed in the input vault is part of the new trading
    // reserve for the next swap.
    let clock = Clock::get()?;
    let gross_quote = if is_buy {
        amount_in
    } else {
        result_output_amount_u64
    };
    let lp_fee_quote_reporting: u64 = Fees::protocol_fee(
        u128::from(gross_quote),
        tier.lp_fee_cbps as u64,
    )
    .and_then(|p| u64::try_from(p).ok())
    .ok_or_else(|| error!(ErrorCode::MathOverflow))?;
    let (post_swap_input_vault, post_swap_output_vault) = if is_buy {
        // Buy: input = quote → input_vault grew by amount_in, then BOTH
        // protocol_fee_quote and creator_fee_quote were transferred out.
        // output_vault shrank by `result.output_amount`. The LP slice stays
        // in the input vault and is part of the next swap's quote reserve.
        (
            total_input_token_amount
                .checked_add(amount_in)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?
                .checked_sub(protocol_fee_quote)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?
                .checked_sub(creator_fee_quote)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
            total_output_token_amount
                .checked_sub(result_output_amount_u64)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
        )
    } else {
        // Sell: input = base → input_vault grew by amount_in.
        // output_vault shrank by `result.output_amount` (gross — the trader,
        // treasury and creator-fee shares all left the vault).
        (
            total_input_token_amount
                .checked_add(amount_in)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
            total_output_token_amount
                .checked_sub(result_output_amount_u64)
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?,
        )
    };
    let (quote_reserve_after, base_reserve_after) = if is_buy {
        (post_swap_input_vault, post_swap_output_vault)
    } else {
        (post_swap_output_vault, post_swap_input_vault)
    };
    // `price_after = quote_reserve / base_reserve` scaled by 10⁹. Use
    // u128 throughout — `u64 × 10⁹` overflows u64 at high reserves but
    // sits well inside u128.
    let price_after_scaled_1e9: u128 = if base_reserve_after == 0 {
        // Cannot happen on a live pool that just successfully swapped
        // (the constant-product check above would have failed earlier),
        // but defense-in-depth: report 0 rather than panic on divide-by-zero.
        0
    } else {
        u128::from(quote_reserve_after)
            .checked_mul(1_000_000_000u128)
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
            .checked_div(u128::from(base_reserve_after))
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?
    };

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &EscapeSwapSwapEvent {
            pool: pool_id,
            swapper: ctx.accounts.payer.key(),
            base_mint: ctx.accounts.base_mint.key(),
            is_buy,
            amount_in,
            amount_out: amount_received_by_trader,
            gross_quote,
            protocol_fee: protocol_fee_quote,
            creator_fee: creator_fee_quote,
            lp_fee: lp_fee_quote_reporting,
            tier_index,
            market_cap_quote_units: market_cap_u128,
            price_after_scaled_1e9,
            protocol_treasury: destination_treasury,
            slot: clock.slot,
            timestamp: clock.unix_timestamp,
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(byte: u8) -> Pubkey {
        Pubkey::new_from_array([byte; 32])
    }

    #[test]
    fn split_reserves_buy_routes_quote_to_input_base_to_output() {
        // Buy: input is quote, output is base. Caller's
        // (input, output) trading-reserve pair is (quote_reserve,
        // base_reserve); the helper must invert it so the
        // (base_reserve, quote_reserve) returned by the helper matches
        // the market-cap formula's expectations.
        let input_mint = pk(1); // quote (treat as wSOL)
        let base_mint = pk(2);
        let total_input = 5_000_000; // quote reserve
        let total_output = 1_000_000_000; // base reserve

        let (base_reserve, quote_reserve, is_buy) = split_reserves_by_side(
            input_mint, base_mint, total_input, total_output,
        );

        assert_eq!(base_reserve, 1_000_000_000);
        assert_eq!(quote_reserve, 5_000_000);
        assert!(is_buy);
    }

    #[test]
    fn split_reserves_sell_routes_base_to_input_quote_to_output() {
        // Sell: input is base, output is quote. The helper must
        // preserve the (input, output) pair unchanged.
        let base_mint = pk(2);
        let input_mint = base_mint; // sell from base side
        let total_input = 1_000_000_000;
        let total_output = 5_000_000;

        let (base_reserve, quote_reserve, is_buy) = split_reserves_by_side(
            input_mint, base_mint, total_input, total_output,
        );

        assert_eq!(base_reserve, 1_000_000_000);
        assert_eq!(quote_reserve, 5_000_000);
        assert!(!is_buy);
    }

    /// Build a minimal `GlobalConfig` with the given tiers and otherwise
    /// zeroed fields. The `resolve_tier_and_emit_transition` helper only
    /// reads `fee_tiers`; the rest is filler for unit-test isolation.
    fn cfg_with_tiers(tiers: Vec<FeeTier>) -> GlobalConfig {
        GlobalConfig {
            admin: Pubkey::default(),
            curve_global_config: Pubkey::default(),
            bump: 0,
            pending_admin: None,
            fee_tiers: tiers,
            protocol_treasuries: vec![],
        }
    }

    #[test]
    fn resolve_tier_rejects_zero_quote_reserve() {
        // The market-cap formula `quote × supply / base` is meaningless
        // at `quote_reserve == 0` (it forces market cap to 0, which
        // would always pin a graduated pool to the lowest tier). The
        // EmptyPoolReserves assertion must catch this on the quote side as
        // well as the base side.
        let cfg = cfg_with_tiers(vec![FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 2_000,
        }]);
        let pool_id = pk(99);
        // The reserve check fails before any event is emitted, so the
        // event-authority account is never touched.
        let (ea_key, ea_owner) = (pk(1), pk(2));
        let (mut ea_lamports, mut ea_data) = (0u64, [0u8; 0]);
        let event_authority = AccountInfo::new(
            &ea_key, false, false, &mut ea_lamports, &mut ea_data, &ea_owner, false, 0,
        );
        let res = resolve_tier_and_emit_transition(
            pool_id,
            u8::MAX,
            &cfg,
            /* base_reserve */ 1_000_000_000,
            /* quote_reserve */ 0,
            /* base_supply */ 1_000_000_000_000,
            /* timestamp */ 0,
            &event_authority,
            255,
        );
        assert!(
            res.is_err(),
            "zero quote_reserve must be rejected even when base_reserve and base_supply are non-zero"
        );
    }

    #[test]
    fn enforce_destination_token_program_matches_input_program_on_buy() {
        // On a buy, the destination ATA's
        // owning program must equal the input token program (= quote
        // side). Matching → ok; mismatch → reject with
        // ProtocolFeeDestinationTokenProgramMismatch.
        let input_program = pk(1);
        let output_program = pk(2);
        // Destination owned by the quote/input program → accept.
        let ok = enforce_destination_token_program(
            &input_program,
            /* is_buy */ true,
            input_program,
            output_program,
        );
        assert!(ok.is_ok());
        // Destination owned by the wrong program on a buy → reject.
        let bad = enforce_destination_token_program(
            &output_program,
            /* is_buy */ true,
            input_program,
            output_program,
        );
        assert!(bad.is_err(), "buy with destination owned by output_token_program must reject");
    }

    #[test]
    fn enforce_destination_token_program_matches_output_program_on_sell() {
        // On a sell, the destination ATA's
        // owning program must equal the output token program (= quote
        // side). Mirror of the buy test.
        let input_program = pk(1);
        let output_program = pk(2);
        let ok = enforce_destination_token_program(
            &output_program,
            /* is_buy */ false,
            input_program,
            output_program,
        );
        assert!(ok.is_ok());
        let bad = enforce_destination_token_program(
            &input_program,
            /* is_buy */ false,
            input_program,
            output_program,
        );
        assert!(bad.is_err(), "sell with destination owned by input_token_program must reject");
    }

    // ---- Creator-fee MATH tests.
    //
    // SCOPE: these pin the pure arithmetic the swap handlers compose from the
    // `CurveCalculator` + `Fees` + `FeeTier` primitives — the creator-fee carve
    // direction, the off-curve floor, the protocol-fee re-basing, and exact fee
    // conservation. They are deliberately **MATH-ONLY**: they do NOT exercise
    // the deposit_fee CPI boundary, the wSOL→native transient unwrap, the
    // account-mutability/privilege-extension contract, or the caller proof.
    // That on-chain surface is covered by the end-to-end program bench (the
    // real graduation → pool → swap path). Do not read a green run here as
    // on-chain conservation coverage.

    /// Launch fee table, tier 0 (0.50% creator / 0.50% protocol / 0.20% lp).
    fn launch_tier_0() -> FeeTier {
        FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 2_000,
        }
    }

    #[test]
    fn creator_fee_buy_carved_in_quote_from_input() {
        // MATH-ONLY: a BUY feeds creator_cbps into the curve with
        // is_creator_fee_on_input = true, so the creator fee is carved from the
        // QUOTE input (= result.creator_fee) and the protocol fee is re-based on
        // the genuine non-creator (protocol+lp) trade slice — no double-charge.
        let tier = launch_tier_0();
        let (trade, creator, protocol, fund) =
            tier.to_raydium_fee_rates_for_direction(true).unwrap();
        assert_eq!(creator, 5_000, "buy must feed creator_cbps as the curve creator rate");

        let input: u128 = 1_000_000_000; // 1 wSOL quote in
        let in_vault: u128 = 50_000_000_000; // quote reserve
        let out_vault: u128 = 800_000_000_000_000; // base reserve
        let r = CurveCalculator::swap_base_input(
            input, in_vault, out_vault, trade, creator, protocol, fund, /* is_creator_fee_on_input */ true,
        )
        .unwrap();

        // Expected decomposition (calculator.rs:108-117 + fees.rs).
        let total_fee = Fees::trading_fee(input, trade + creator).unwrap();
        let exp_creator = Fees::split_creator_fee(total_fee, trade, creator).unwrap();
        let exp_trade = total_fee - exp_creator;
        let exp_protocol = Fees::protocol_fee(exp_trade, protocol).unwrap();

        assert_eq!(r.creator_fee, exp_creator, "creator fee carved from quote input");
        assert!(r.creator_fee > 0, "buy creator fee must be non-zero for this tier");
        assert_eq!(r.protocol_fee, exp_protocol, "protocol fee re-based on the non-creator slice");
        assert_eq!(r.fund_fee, 0, "fund fee is always 0");
        // Fee conservation: the full carved fee leaves the input; the reserve
        // grows by exactly `input - total_fee`; creator + trade == total_fee.
        assert_eq!(r.creator_fee + r.trade_fee, total_fee, "no fee double-counted or dropped");
        assert_eq!(r.new_input_vault_amount, in_vault + (input - total_fee));
    }

    #[test]
    fn creator_fee_sell_zero_on_curve_then_offcurve_floor_in_quote() {
        // MATH-ONLY: a SELL feeds creator rate 0 to the curve (so the curve
        // carves NOTHING from the base input), and the creator slice is computed
        // off-curve as floor(gross_quote_output × creator_cbps / 1e6) — the same
        // flooring as the protocol slice. Both slices are a strict fraction of
        // the gross output, so the trader-receive subtraction never underflows.
        let tier = launch_tier_0();
        let (trade, creator_rate, protocol_rate, fund) =
            tier.to_raydium_fee_rates_for_direction(false).unwrap();
        assert_eq!(creator_rate, 0, "sell must feed creator rate 0 to the curve");
        assert_eq!(protocol_rate, 0, "sell must feed protocol rate 0 to the curve");
        assert_eq!(trade, tier.lp_fee_cbps as u64, "sell curve trade fee is lp-only");

        let input_base: u128 = 5_000_000_000_000; // base in
        let in_vault: u128 = 800_000_000_000_000; // base reserve
        let out_vault: u128 = 50_000_000_000; // quote reserve
        let r = CurveCalculator::swap_base_input(
            input_base, in_vault, out_vault, trade, creator_rate, protocol_rate, fund, true,
        )
        .unwrap();
        assert_eq!(r.creator_fee, 0, "curve must carve no creator fee on a sell");
        assert_eq!(r.protocol_fee, 0, "curve must carve no protocol fee on a sell");

        // Off-curve quote slices (handler: Fees::protocol_fee(result.output_amount, cbps)).
        let creator_q = Fees::protocol_fee(r.output_amount, tier.creator_fee_cbps as u64).unwrap();
        let protocol_q = Fees::protocol_fee(r.output_amount, tier.protocol_fee_cbps as u64).unwrap();
        assert_eq!(creator_q, r.output_amount * 5_000 / 1_000_000, "creator slice = floor(output*cbps/1e6)");
        assert!(creator_q > 0, "creator slice must be non-zero for this tier/size");
        assert!(
            protocol_q + creator_q < r.output_amount,
            "both quote slices are a strict fraction of the gross output (trader-receive cannot underflow)"
        );
    }
}
