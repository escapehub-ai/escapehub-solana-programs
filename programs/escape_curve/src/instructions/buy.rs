use anchor_lang::prelude::*;
use anchor_spl::associated_token::AssociatedToken;
use anchor_spl::token_2022::{self, Token2022, TransferChecked};
use anchor_spl::token_interface::TokenInterface;

use crate::errors::EscapeCurveError;
use crate::events::{GraduationEvent, TradeEvent};
use crate::instructions::graduate::{self, GraduationAccounts};
use crate::math;
use crate::state::{exact_size, BondingCurve, GlobalConfig, GLOBAL_CONFIG_SEED};

#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct BuyParams {
    /// SOL amount to spend (lamports). A curve-exhausting buy spends only what
    /// the remaining reserve costs; the rest is never debited.
    pub sol_amount: u64,
    /// Minimum tokens the buyer receives (slippage protection) — enforced on
    /// every buy, including one that exhausts the curve.
    pub min_tokens_out: u64,
}

/// Buy accounts. Graduation is atomic, so the AMM-pool account set is present on EVERY buy
/// (uniform call shape, derivable from the mint): ignored on normal buys,
/// executed on the one that drains the curve. The pool accounts the callee
/// CREATES don't exist before graduation, so they are `UncheckedAccount`
/// pass-throughs — the `escape_swap::initialize_canonical_pool` callee fully
/// validates each via its own seeds / `token::*` constraints.
///
/// Events are self-CPIs (`crate::evcpi`): `#[event_cpi]` appends this program's
/// `event_authority` + `program`, and escape_fee's event authority rides along
/// for the `deposit_fee` callee's own event.
#[event_cpi]
#[derive(Accounts)]
pub struct Buy<'info> {
    /// Global config — the protocol-treasury allowlist; buys (and so graduation)
    /// are refused while the deployment is globally stopped.
    #[account(
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
        constraint = !global_config.paused @ EscapeCurveError::Paused,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    #[account(
        mut,
        seeds = [b"bonding-curve", bonding_curve.token_mint.as_ref()],
        bump = exact_size(&bonding_curve)?.bump,
        constraint = !bonding_curve.is_graduated @ EscapeCurveError::AlreadyGraduated,
    )]
    pub bonding_curve: Box<Account<'info, BondingCurve>>,

    /// CurveVault PDA — receives SOL from buyer; funds pool rent and the native
    /// quote seed at graduation. Holds the tracked reserve plus the rent floor
    /// (`crate::instructions::custody`).
    /// CHECK: PDA validated by seeds.
    #[account(
        mut,
        seeds = [b"curve-vault", bonding_curve.token_mint.as_ref()],
        bump = bonding_curve.curve_vault_bump,
    )]
    pub curve_vault: UncheckedAccount<'info>,

    /// TokenVault — the curve's canonical Token-2022 reserve ATA of
    /// (bonding_curve, token_mint), the only account the reserve lives in. Also
    /// the curve's `caller_base_account` at graduation (no drain — passed
    /// straight through).
    /// CHECK: address-bound to the canonical ATA; transfer_checked moves the tokens.
    #[account(
        mut,
        address = crate::instructions::custody::canonical_token_vault(
            &bonding_curve.key(),
            &bonding_curve.token_mint,
        ) @ EscapeCurveError::InvalidTokenVault,
    )]
    pub token_vault: UncheckedAccount<'info>,

    /// Buyer's token account (Token-2022 ATA).
    /// CHECK: Validated by transfer_checked CPI (owner, mint checks).
    #[account(mut)]
    pub buyer_token_account: UncheckedAccount<'info>,

    /// Buyer wallet — pays SOL.
    #[account(mut)]
    pub buyer: Signer<'info>,

    /// Token-2022 mint for transfer_checked / pool base mint.
    /// CHECK: Validated by transfer_checked CPI and bonding_curve.token_mint constraint.
    #[account(
        mut,
        constraint = token_mint.key() == bonding_curve.token_mint @ EscapeCurveError::InvalidTokenMint,
    )]
    pub token_mint: UncheckedAccount<'info>,

    /// Protocol-fee recipient — must be an allowlisted treasury. The
    /// SDK picks one at random per trade; the program validates membership
    /// in-body (`global_config.is_protocol_treasury`) because Anchor cannot
    /// express `Vec<Pubkey>` membership as an account constraint.
    /// CHECK: membership-validated in the handler.
    #[account(mut)]
    pub fee_recipient: UncheckedAccount<'info>,

    /// escape_fee — creator-fee routing CPI target (`deposit_fee`).
    pub fee_program: Program<'info, escape_fee::program::EscapeFee>,

    // --- Creator-fee routing (the fee program credits the coin's
    // routing destination). ---
    /// CHECK: SAFETY — FeeRouterConfig singleton allowlist; opaque pass-through.
    pub fee_router_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — escape_curve's cpi_authority PDA, seeds-pinned
    /// ([b"cpi_authority"]) + bump-verified; signs the deposit_fee CPI.
    #[account(seeds = [crate::instructions::fee_routing::CPI_AUTHORITY_SEED], bump)]
    pub cpi_authority: UncheckedAccount<'info>,

    /// CHECK: SAFETY — per-coin RoutingConfig; fee program validates it.
    pub routing_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — the single creator-fee destination for any routing mode
    /// (fee-mode decoupling); the fee program's resolver validates it per
    /// `routing_config.routing` (owner / PDA / discriminator / binding / lazy-init).
    #[account(mut)]
    pub creator_fee_destination: UncheckedAccount<'info>,

    // ─────────────── Atomic graduation (EscapeSwap pool) ───────────────
    // Uniform on every buy; only the curve-draining buy uses them. All callee-
    // created accounts are UncheckedAccount (they do not exist before
    // graduation); `escape_swap::initialize_canonical_pool` validates each.
    pub escape_swap_program: Program<'info, escape_swap::program::EscapeSwap>,

    /// CHECK: EscapeSwap GlobalConfig; callee validates seeds/bump.
    pub escape_swap_global_config: UncheckedAccount<'info>,

    /// CHECK: EscapeSwap vault/LP-mint authority PDA; callee validates seeds.
    pub escape_swap_authority: UncheckedAccount<'info>,

    /// CHECK: canonical pool state PDA; created + validated by the callee.
    #[account(mut)]
    pub pool_state: UncheckedAccount<'info>,

    /// CHECK: LP mint PDA; init'd then burned to 0 by the callee (the LP is never claimable).
    #[account(mut)]
    pub lp_mint: UncheckedAccount<'info>,

    /// CHECK: curve PDA's LP ATA; init'd by the callee, ends at amount 0.
    #[account(mut)]
    pub curve_lp_token: UncheckedAccount<'info>,

    /// CHECK: pool base vault PDA; created + validated by the callee.
    #[account(mut)]
    pub base_vault: UncheckedAccount<'info>,

    /// CHECK: pool quote vault PDA; created + validated by the callee.
    #[account(mut)]
    pub quote_vault: UncheckedAccount<'info>,

    /// WSOL mint (pool quote side; wSOL is the only quote asset). Pinned to the canonical wSOL mint.
    /// CHECK: address-pinned below; re-validated callee-side (EscapeSwap's
    /// `QUOTE_MINT`).
    #[account(
        address = graduate::WSOL_MINT @ EscapeCurveError::InvalidWsolMint,
    )]
    pub wsol_mint: UncheckedAccount<'info>,

    /// Quote-side token program — legacy SPL Token (wSOL is a legacy SPL mint).
    pub quote_token_program: Interface<'info, TokenInterface>,

    /// Token-2022 program (token reserve transfer + LP-mint/base-side at graduation).
    pub token_2022_program: Program<'info, Token2022>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,

    /// Per-coin buy-whitelist PDA — passed READ-ONLY on gated buys so the
    /// handler can scan membership. `None` for non-whitelisted coins (mode `Off`
    /// or `OpenedToPublic`). Seeds-pinned to this coin's mint (canonical bump,
    /// re-derived, since the optional account cannot reference its own stored
    /// bump). The curve's `whitelist_mode` (not this account's presence) decides
    /// whether the gate runs, so a gated buy that omits it fails closed in the
    /// handler (`MissingWhitelistAccount`) — the account is never load-bearing
    /// for bypass. Typed as `UncheckedAccount` because the gate scans the raw
    /// account bytes in place (`Whitelist::raw_is_member`: owner, discriminator,
    /// stored-mint binding and exact size are verified there) instead of
    /// deserializing the whole list onto the heap.
    /// CHECK: seeds-pinned here; owner / discriminator / mint binding verified in
    /// `enforce_buy_gate`.
    #[account(
        seeds = [crate::instructions::whitelist::WHITELIST_SEED_PREFIX, bonding_curve.token_mint.as_ref()],
        bump,
    )]
    pub whitelist: Option<UncheckedAccount<'info>>,

    /// CHECK: SAFETY — escape_fee's `__event_authority` PDA, pass-through for the
    /// `deposit_fee` CPI's self-CPI event; validated by the callee.
    pub fee_event_authority: UncheckedAccount<'info>,
}

pub fn handler(ctx: Context<Buy>, params: BuyParams) -> Result<()> {
    let accounts = ctx.accounts;
    execute_buy(
        BuyCore {
            global_config: &accounts.global_config,
            bonding_curve: &mut accounts.bonding_curve,
            curve_vault: &accounts.curve_vault,
            token_vault: &accounts.token_vault,
            buyer_token_account: &accounts.buyer_token_account,
            buyer: &accounts.buyer,
            token_mint: &accounts.token_mint,
            fee_recipient: &accounts.fee_recipient,
            fee_program: &accounts.fee_program,
            fee_router_config: &accounts.fee_router_config,
            cpi_authority: &accounts.cpi_authority,
            cpi_authority_bump: ctx.bumps.cpi_authority,
            routing_config: &accounts.routing_config,
            creator_fee_destination: &accounts.creator_fee_destination,
            escape_swap_program: &accounts.escape_swap_program,
            escape_swap_global_config: &accounts.escape_swap_global_config,
            escape_swap_authority: &accounts.escape_swap_authority,
            pool_state: &accounts.pool_state,
            lp_mint: &accounts.lp_mint,
            curve_lp_token: &accounts.curve_lp_token,
            base_vault: &accounts.base_vault,
            quote_vault: &accounts.quote_vault,
            wsol_mint: &accounts.wsol_mint,
            quote_token_program: &accounts.quote_token_program,
            token_2022_program: &accounts.token_2022_program,
            associated_token_program: &accounts.associated_token_program,
            system_program: &accounts.system_program,
            whitelist: accounts.whitelist.as_ref(),
            fee_event_authority: &accounts.fee_event_authority,
            event_authority: &accounts.event_authority,
            event_authority_bump: ctx.bumps.event_authority,
        },
        params.sol_amount,
        params.min_tokens_out,
    )?;
    Ok(())
}

/// One buy's accounts, whichever instruction makes the buy: `buy`, and the
/// first purchase `create_staged_and_buy` makes of the coin it has just
/// created. Both run the same buy through [`execute_buy`]; each instruction's
/// accounts context validates these accounts before.
pub(crate) struct BuyCore<'a, 'info> {
    pub global_config: &'a GlobalConfig,
    pub bonding_curve: &'a mut Account<'info, BondingCurve>,
    pub curve_vault: &'a UncheckedAccount<'info>,
    pub token_vault: &'a UncheckedAccount<'info>,
    pub buyer_token_account: &'a UncheckedAccount<'info>,
    pub buyer: &'a Signer<'info>,
    pub token_mint: &'a UncheckedAccount<'info>,
    pub fee_recipient: &'a UncheckedAccount<'info>,
    pub fee_program: &'a Program<'info, escape_fee::program::EscapeFee>,
    pub fee_router_config: &'a UncheckedAccount<'info>,
    pub cpi_authority: &'a UncheckedAccount<'info>,
    pub cpi_authority_bump: u8,
    pub routing_config: &'a UncheckedAccount<'info>,
    pub creator_fee_destination: &'a UncheckedAccount<'info>,
    pub escape_swap_program: &'a Program<'info, escape_swap::program::EscapeSwap>,
    pub escape_swap_global_config: &'a UncheckedAccount<'info>,
    pub escape_swap_authority: &'a UncheckedAccount<'info>,
    pub pool_state: &'a UncheckedAccount<'info>,
    pub lp_mint: &'a UncheckedAccount<'info>,
    pub curve_lp_token: &'a UncheckedAccount<'info>,
    pub base_vault: &'a UncheckedAccount<'info>,
    pub quote_vault: &'a UncheckedAccount<'info>,
    pub wsol_mint: &'a UncheckedAccount<'info>,
    pub quote_token_program: &'a Interface<'info, TokenInterface>,
    pub token_2022_program: &'a Program<'info, Token2022>,
    pub associated_token_program: &'a Program<'info, AssociatedToken>,
    pub system_program: &'a Program<'info, System>,
    pub whitelist: Option<&'a UncheckedAccount<'info>>,
    pub fee_event_authority: &'a UncheckedAccount<'info>,
    pub event_authority: &'a AccountInfo<'info>,
    pub event_authority_bump: u8,
}

/// A buy of `sol_amount` lamports with the buyer's `min_tokens_out` floor —
/// the body of `buy`, shared with `create_staged_and_buy`'s first purchase.
/// Returns the tokens the buyer received (base units).
#[inline(never)]
pub(crate) fn execute_buy<'info>(
    mut core: BuyCore<'_, 'info>,
    sol_amount: u64,
    min_tokens_out: u64,
) -> Result<u64> {
    // 1. Validate non-zero
    require!(sol_amount > 0, EscapeCurveError::ZeroAmount);

    // 1b. The protocol-fee recipient must be an allowlisted treasury.
    require!(
        core.global_config.is_protocol_treasury(&core.fee_recipient.key()),
        EscapeCurveError::ProtocolTreasuryNotAllowlisted
    );

    // 1c. Buy-whitelist gate — enforced BEFORE the fee computation and any
    // value movement, so a rejected non-member pays only the network
    // transaction fee. No-op for non-gated coins; creator is always exempt.
    crate::instructions::whitelist::enforce_buy_gate(
        &**core.bonding_curve,
        core.whitelist,
        &core.buyer.key(),
    )?;

    let curve = &**core.bonding_curve;

    // 2. Trade fee (protocol + creator split) at this coin's own stored rates,
    // fixed in its curve account at create, on the buyer's typed SOL.
    let fee = curve.trade_fee(sol_amount)?;
    let protocol_fee_amount = fee.protocol;
    let creator_fee_amount = fee.creator;
    let total_fee_amount = fee.total()?;

    let sol_after_fee_full = sol_amount
        .checked_sub(total_fee_amount)
        .ok_or(EscapeCurveError::MathOverflow)?;

    // 3. Calculate tokens out from the curve at the buyer's full typed
    // SOL (before any clamp).
    let tokens_out_uncapped = math::calculate_buy_tokens(
        curve.virtual_sol_reserve,
        curve.virtual_token_reserve,
        sol_after_fee_full,
    )
    .map_err(|_| EscapeCurveError::MathOverflow)?;

    // 4. Pump.fun-style clamp: a buy can never receive more tokens than the
    // curve's remaining sellable inventory (`token_reserve`). When the cap
    // binds — the curve-exhausting buy — reverse-compute the EXACT SOL for
    // `token_reserve` tokens (rounding in protocol's favor) and refund the
    // unused portion by under-debiting; fees scale proportionally.
    let clamp_active = tokens_out_uncapped > curve.token_reserve;
    let (tokens_out, effective_sol_after_fee, effective_protocol_fee, effective_creator_fee) =
        if clamp_active {
            let capped_tokens = curve.token_reserve;
            require!(capped_tokens > 0, EscapeCurveError::InsufficientFunds);
            let exact_sol = math::calculate_sol_for_exact_tokens(
                curve.virtual_sol_reserve,
                curve.virtual_token_reserve,
                capped_tokens,
            )
            .map_err(|_| EscapeCurveError::MathOverflow)?;
            let exact_sol_clamped = exact_sol.min(sol_after_fee_full);
            let prop_protocol_fee = (protocol_fee_amount as u128)
                .checked_mul(exact_sol_clamped as u128)
                .ok_or(EscapeCurveError::MathOverflow)?
                .checked_div(sol_after_fee_full as u128)
                .ok_or(EscapeCurveError::MathOverflow)? as u64;
            let prop_creator_fee = (creator_fee_amount as u128)
                .checked_mul(exact_sol_clamped as u128)
                .ok_or(EscapeCurveError::MathOverflow)?
                .checked_div(sol_after_fee_full as u128)
                .ok_or(EscapeCurveError::MathOverflow)? as u64;
            (capped_tokens, exact_sol_clamped, prop_protocol_fee, prop_creator_fee)
        } else {
            (
                tokens_out_uncapped,
                sol_after_fee_full,
                protocol_fee_amount,
                creator_fee_amount,
            )
        };

    // 5. Slippage check — on BOTH paths. `min_tokens_out` is the buyer's floor
    // on what they receive; a curve-exhausting buy receives only what remains
    // (its unused SOL refunded by under-debiting) and is held to exactly the
    // same floor, so a front-runner who leaves less than the buyer's minimum in
    // the reserve makes the buy revert instead of filling it short.
    require!(
        tokens_out >= min_tokens_out,
        EscapeCurveError::SlippageExceeded
    );

    // Curve invariant: tokens_out never exceeds remaining reserve.
    require!(
        tokens_out <= curve.token_reserve,
        EscapeCurveError::InsufficientFunds
    );

    // 6. Transfer EFFECTIVE SOL from buyer to curve_vault
    anchor_lang::system_program::transfer(
        CpiContext::new(
            core.system_program.to_account_info(),
            anchor_lang::system_program::Transfer {
                from: core.buyer.to_account_info(),
                to: core.curve_vault.to_account_info(),
            },
        ),
        effective_sol_after_fee,
    )?;

    // 7a. Transfer protocol portion of fee from buyer to the treasury.
    if effective_protocol_fee > 0 {
        anchor_lang::system_program::transfer(
            CpiContext::new(
                core.system_program.to_account_info(),
                anchor_lang::system_program::Transfer {
                    from: core.buyer.to_account_info(),
                    to: core.fee_recipient.to_account_info(),
                },
            ),
            effective_protocol_fee,
        )?;
    }

    // 7b. Route the creator portion of the fee through the fee
    // program per the coin's RoutingConfig variant, paid by the buyer.
    if effective_creator_fee > 0 {
        crate::instructions::fee_routing::deposit_creator_fee_cpi(
            core.fee_program,
            core.fee_router_config,
            core.cpi_authority,
            core.cpi_authority_bump,
            core.routing_config,
            core.token_mint.to_account_info(),
            core.creator_fee_destination,
            core.buyer.to_account_info(),
            core.system_program,
            core.fee_event_authority,
            effective_creator_fee,
        )?;
    }

    // 8. Transfer tokens from token_vault to buyer (PDA signer), at the coin
    // mint's own decimals.
    let token_mint_key = core.bonding_curve.token_mint;
    let bump = core.bonding_curve.bump;
    let signer_seeds: &[&[&[u8]]] = &[&[b"bonding-curve", token_mint_key.as_ref(), &[bump]]];
    let decimals = crate::instructions::custody::coin_decimals(core.token_mint)?;

    token_2022::transfer_checked(
        CpiContext::new_with_signer(
            core.token_2022_program.to_account_info(),
            TransferChecked {
                from: core.token_vault.to_account_info(),
                mint: core.token_mint.to_account_info(),
                to: core.buyer_token_account.to_account_info(),
                authority: core.bonding_curve.to_account_info(),
            },
            signer_seeds,
        ),
        tokens_out,
        decimals,
    )?;

    // 9. Update bonding curve reserves with the EFFECTIVE amount
    {
        let curve = &mut **core.bonding_curve;
        curve.sol_reserve = curve
            .sol_reserve
            .checked_add(effective_sol_after_fee)
            .ok_or(EscapeCurveError::MathOverflow)?;
        curve.token_reserve = curve
            .token_reserve
            .checked_sub(tokens_out)
            .ok_or(EscapeCurveError::MathOverflow)?;
        curve.virtual_sol_reserve = curve
            .virtual_sol_reserve
            .checked_add(effective_sol_after_fee)
            .ok_or(EscapeCurveError::MathOverflow)?;
        curve.virtual_token_reserve = curve
            .virtual_token_reserve
            .checked_sub(tokens_out)
            .ok_or(EscapeCurveError::MathOverflow)?;
    }

    // 10. Emit TradeEvent — values reflect what actually executed (clamped on
    // curve-exhausting buys); `fee` is protocol + creator.
    let total_effective_fee = effective_protocol_fee
        .checked_add(effective_creator_fee)
        .ok_or(EscapeCurveError::MathOverflow)?;
    crate::evcpi::emit_event_cpi(
        core.event_authority,
        core.event_authority_bump,
        &TradeEvent {
            mint: core.bonding_curve.token_mint,
            trader: core.buyer.key(),
            is_buy: true,
            sol_amount: effective_sol_after_fee,
            token_amount: tokens_out,
            fee: total_effective_fee,
            sol_reserve: core.bonding_curve.sol_reserve,
            token_reserve: core.bonding_curve.token_reserve,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;

    // 11. Atomic graduation: when the curve sells out its real token
    // reserve, the SAME transaction creates the EscapeSwap pool, seeds it, mints
    // + burns LP. The clamp above guarantees `token_reserve` never goes
    // negative; the buyer that hits zero is the graduating buyer.
    if core.bonding_curve.token_reserve == 0 && !core.bonding_curve.is_graduated {
        graduate_now(&mut core)?;
    }

    Ok(tokens_out)
}

/// Run the atomic graduation tail: flip the terminal flag, CPI the EscapeSwap
/// pool creation + dust-immune seed, then emit GraduationEvent carrying
/// the FINAL post-sweep pool reserves. Split out so the account-info
/// plumbing for the CPI stays out of the hot buy path.
#[inline(never)]
fn graduate_now<'info>(accounts: &mut BuyCore<'_, 'info>) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    let mint = accounts.bonding_curve.token_mint;
    let sol_reserve = accounts.bonding_curve.sol_reserve;
    let token_reserve = accounts.bonding_curve.token_reserve;
    let creator = accounts.bonding_curve.creator;
    let lp_reserve_tokens = accounts.bonding_curve.lp_reserve_tokens;
    let bc_bump = accounts.bonding_curve.bump;
    let cv_bump = accounts.bonding_curve.curve_vault_bump;
    let event_authority_bump = accounts.event_authority_bump;

    accounts.bonding_curve.is_graduated = true;

    let event_authority = accounts.event_authority.to_account_info();
    let bonding_curve_ai = accounts.bonding_curve.to_account_info();
    let curve_vault_ai = accounts.curve_vault.to_account_info();
    let token_vault_ai = accounts.token_vault.to_account_info();
    let token_mint_ai = accounts.token_mint.to_account_info();
    let wsol_mint_ai = accounts.wsol_mint.to_account_info();
    let curve_lp_token_ai = accounts.curve_lp_token.to_account_info();
    let escape_swap_program_ai = accounts.escape_swap_program.to_account_info();
    let escape_swap_global_config_ai = accounts.escape_swap_global_config.to_account_info();
    let escape_swap_authority_ai = accounts.escape_swap_authority.to_account_info();
    let pool_state_ai = accounts.pool_state.to_account_info();
    let lp_mint_ai = accounts.lp_mint.to_account_info();
    let base_vault_ai = accounts.base_vault.to_account_info();
    let quote_vault_ai = accounts.quote_vault.to_account_info();
    let token_2022_program_ai = accounts.token_2022_program.to_account_info();
    let quote_token_program_ai = accounts.quote_token_program.to_account_info();
    let associated_token_program_ai = accounts.associated_token_program.to_account_info();
    let system_program_ai = accounts.system_program.to_account_info();

    let accts = GraduationAccounts {
        bonding_curve: &bonding_curve_ai,
        curve_vault: &curve_vault_ai,
        token_vault: &token_vault_ai,
        token_mint: &token_mint_ai,
        wsol_mint: &wsol_mint_ai,
        curve_lp_token: &curve_lp_token_ai,
        escape_swap_program: &escape_swap_program_ai,
        escape_swap_global_config: &escape_swap_global_config_ai,
        escape_swap_authority: &escape_swap_authority_ai,
        pool_state: &pool_state_ai,
        lp_mint: &lp_mint_ai,
        base_vault: &base_vault_ai,
        quote_vault: &quote_vault_ai,
        token_2022_program: &token_2022_program_ai,
        quote_token_program: &quote_token_program_ai,
        associated_token_program: &associated_token_program_ai,
        system_program: &system_program_ai,
    };
    let reserves = graduate::execute_atomic_graduation(
        &accts,
        mint,
        bc_bump,
        cv_bump,
        lp_reserve_tokens,
        sol_reserve, // tracked authoritative curve SOL (exact seed, never the vault balance)
    )?;

    // GraduationEvent carries the FINAL post-sweep pool reserves so the
    // indexer prices the pool authoritatively.
    crate::evcpi::emit_event_cpi(
        &event_authority,
        event_authority_bump,
        &GraduationEvent {
            mint,
            sol_reserve,
            token_reserve,
            creator,
            pool: reserves.pool,
            base_reserve: reserves.base_reserve,
            quote_reserve: reserves.quote_reserve,
            timestamp: now,
        },
    )?;
    Ok(())
}
