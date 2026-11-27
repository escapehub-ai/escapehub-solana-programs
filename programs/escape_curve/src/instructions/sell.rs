use anchor_lang::prelude::*;
use anchor_spl::token_2022::{self, Token2022, TransferChecked};

use crate::errors::EscapeCurveError;
use crate::events::TradeEvent;
use crate::math;
use crate::state::{exact_size, BondingCurve, GlobalConfig, GLOBAL_CONFIG_SEED};

#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct SellParams {
    /// Token amount to sell (base units).
    pub token_amount: u64,
    /// Minimum SOL expected (slippage protection, lamports).
    pub min_sol_out: u64,
}

/// Sell accounts. Events are self-CPIs (`crate::evcpi`): `#[event_cpi]` appends
/// this program's `event_authority` + `program`, and escape_fee's event
/// authority rides along for the `deposit_fee` callee's own event.
#[event_cpi]
#[derive(Accounts)]
pub struct Sell<'info> {
    /// Global config — the protocol-treasury allowlist; sells are refused while
    /// the deployment is globally stopped (buys and sells stop together).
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
    pub bonding_curve: Account<'info, BondingCurve>,

    /// CurveVault PDA — sends SOL to seller. Pays out at most the tracked
    /// reserve, so its rent floor (`crate::instructions::custody`) always stays.
    /// CHECK: PDA validated by seeds.
    #[account(
        mut,
        seeds = [b"curve-vault", bonding_curve.token_mint.as_ref()],
        bump = bonding_curve.curve_vault_bump,
    )]
    pub curve_vault: UncheckedAccount<'info>,

    /// TokenVault — the curve's canonical Token-2022 reserve ATA of
    /// (bonding_curve, token_mint); receives the seller's tokens. Address-bound:
    /// a sold token that did not land in the reserve would be paid for without
    /// ever returning to the curve.
    /// CHECK: address-bound to the canonical ATA; transfer_checked moves the tokens.
    #[account(
        mut,
        address = crate::instructions::custody::canonical_token_vault(
            &bonding_curve.key(),
            &bonding_curve.token_mint,
        ) @ EscapeCurveError::InvalidTokenVault,
    )]
    pub token_vault: UncheckedAccount<'info>,

    /// Seller's token account (Token-2022 ATA).
    /// CHECK: Validated by transfer_checked CPI (owner, mint checks).
    #[account(mut)]
    pub seller_token_account: UncheckedAccount<'info>,

    /// Seller wallet — receives SOL.
    #[account(mut)]
    pub seller: Signer<'info>,

    /// Token-2022 mint for transfer_checked.
    /// CHECK: Validated by transfer_checked CPI and bonding_curve.token_mint constraint.
    #[account(
        mut,
        constraint = token_mint.key() == bonding_curve.token_mint @ EscapeCurveError::InvalidTokenMint,
    )]
    pub token_mint: UncheckedAccount<'info>,

    /// Protocol-fee recipient — must be an allowlisted treasury. The
    /// SDK picks one at random per trade; the program validates membership
    /// in-body (Anchor cannot express `Vec<Pubkey>` membership).
    /// CHECK: membership-validated in the handler.
    #[account(mut)]
    pub fee_recipient: UncheckedAccount<'info>,

    /// escape_fee — creator-fee routing CPI target (`deposit_fee`).
    pub fee_program: Program<'info, escape_fee::program::EscapeFee>,

    // --- Creator-fee routing. The seller is the trader/payer: the
    // curve routes gross−protocol to the seller, then deposit_fee skims the
    // creator fee FROM the seller into the coin's cashback accumulator
    // (Cashback) or fee_vault (Sharing). ---
    /// CHECK: SAFETY — FeeRouterConfig singleton allowlist; opaque pass-through.
    /// The fee program fully validates it (seeds = [b"fee_router"], exact size
    /// + discriminator); escape_curve asserts nothing on it.
    pub fee_router_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — escape_curve's cpi_authority PDA, seeds-pinned
    /// ([b"cpi_authority"]) + bump-verified; carries no data; it is the
    /// unforgeable caller proof and signs the deposit_fee CPI via invoke_signed.
    #[account(seeds = [crate::instructions::fee_routing::CPI_AUTHORITY_SEED], bump)]
    pub cpi_authority: UncheckedAccount<'info>,

    /// CHECK: SAFETY — per-coin RoutingConfig (selects the deposit variant);
    /// opaque pass-through. The fee program validates it (seeds =
    /// [b"routing_config", mint] + has_one = mint).
    pub routing_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — the single creator-fee destination for any routing mode
    /// (fee-mode decoupling); the fee program's resolver validates it per
    /// `routing_config.routing` (owner / PDA / discriminator / binding / lazy-init,
    /// the latter seeded [b"user_cashback", seller] and paid by the seller).
    #[account(mut)]
    pub creator_fee_destination: UncheckedAccount<'info>,

    pub token_2022_program: Program<'info, Token2022>,
    pub system_program: Program<'info, System>,

    /// CHECK: SAFETY — escape_fee's `__event_authority` PDA, pass-through for the
    /// `deposit_fee` CPI's self-CPI event; validated by the callee.
    pub fee_event_authority: UncheckedAccount<'info>,
}

pub fn handler(ctx: Context<Sell>, params: SellParams) -> Result<()> {
    let curve = &ctx.accounts.bonding_curve;

    // 1. Validate non-zero
    require!(params.token_amount > 0, EscapeCurveError::ZeroAmount);

    // 1b. The protocol-fee recipient must be an allowlisted treasury.
    require!(
        ctx.accounts
            .global_config
            .is_protocol_treasury(&ctx.accounts.fee_recipient.key()),
        EscapeCurveError::ProtocolTreasuryNotAllowlisted
    );

    // 2. Calculate SOL out from bonding curve
    let gross_sol_out = math::calculate_sell_sol(
        curve.virtual_sol_reserve,
        curve.virtual_token_reserve,
        params.token_amount,
    )
    .map_err(|_| EscapeCurveError::MathOverflow)?;

    // 3. Ensure reserve has liquidity
    require!(
        ctx.accounts.bonding_curve.sol_reserve > 0,
        EscapeCurveError::InsufficientLiquidity
    );

    // 4. Cap gross_sol_out to sol_reserve (handles integer rounding in constant product math)
    let gross_sol_out = gross_sol_out.min(ctx.accounts.bonding_curve.sol_reserve);

    // 5. Trade fee (protocol + creator split) at this coin's own stored rates,
    // fixed in its curve account at create, on the capped gross SOL out.
    let fee = ctx.accounts.bonding_curve.trade_fee(gross_sol_out)?;
    let protocol_fee_amount = fee.protocol;
    let creator_fee_amount = fee.creator;
    let total_fee_amount = fee.total()?;

    let sol_to_seller = gross_sol_out
        .checked_sub(total_fee_amount)
        .ok_or(EscapeCurveError::MathOverflow)?;

    // 6. Slippage check
    require!(
        sol_to_seller >= params.min_sol_out,
        EscapeCurveError::SlippageExceeded
    );

    // 7. Transfer tokens from seller to token_vault, at the coin mint's own
    // decimals.
    let decimals = crate::instructions::custody::coin_decimals(&ctx.accounts.token_mint)?;
    token_2022::transfer_checked(
        CpiContext::new(
            ctx.accounts.token_2022_program.to_account_info(),
            TransferChecked {
                from: ctx.accounts.seller_token_account.to_account_info(),
                mint: ctx.accounts.token_mint.to_account_info(),
                to: ctx.accounts.token_vault.to_account_info(),
                authority: ctx.accounts.seller.to_account_info(),
            },
        ),
        params.token_amount,
        decimals,
    )?;

    // 8. Route gross−protocol to the seller (PDA signer). This equals
    // `sol_to_seller + creator_fee`: the seller receives the creator fee here
    // and immediately pays it back via the deposit_fee CPI below (step 9b), so
    // the seller's NET settles to exactly `sol_to_seller` (= gross − protocol −
    // creator). Paying the seller first is what lets the seller (the trader) be
    // the deposit_fee payer / cashback identity without the curve_vault
    // PDA having to drive the routing CPI.
    let seller_gross = gross_sol_out
        .checked_sub(protocol_fee_amount)
        .ok_or(EscapeCurveError::MathOverflow)?;

    let token_mint_key = ctx.accounts.bonding_curve.token_mint;
    let vault_bump = ctx.accounts.bonding_curve.curve_vault_bump;
    let vault_signer_seeds: &[&[&[u8]]] = &[&[
        b"curve-vault",
        token_mint_key.as_ref(),
        &[vault_bump],
    ]];

    anchor_lang::system_program::transfer(
        CpiContext::new_with_signer(
            ctx.accounts.system_program.to_account_info(),
            anchor_lang::system_program::Transfer {
                from: ctx.accounts.curve_vault.to_account_info(),
                to: ctx.accounts.seller.to_account_info(),
            },
            vault_signer_seeds,
        ),
        seller_gross,
    )?;

    // 9a. Transfer protocol portion from curve_vault to fee_recipient
    // (unchanged). curve_vault out across steps 8 + 9a == gross_sol_out exactly.
    if protocol_fee_amount > 0 {
        anchor_lang::system_program::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.system_program.to_account_info(),
                anchor_lang::system_program::Transfer {
                    from: ctx.accounts.curve_vault.to_account_info(),
                    to: ctx.accounts.fee_recipient.to_account_info(),
                },
                vault_signer_seeds,
            ),
            protocol_fee_amount,
        )?;
    }

    // 9b. Skim the creator fee FROM the seller (trader = seller)
    // through the fee program, routed per the coin's RoutingConfig variant
    // (cashback accumulator or sharing fee_vault). The seller was just paid
    // `seller_gross` (step 8) which includes this fee, so their net is
    // `sol_to_seller`.
    //
    // Money-path invariants (creator-fee routing):
    //   * The slippage `require!` above is bound to `sol_to_seller` (the FINAL
    //     net gross−protocol−creator), NOT the intermediate `seller_gross` — a
    //     `min_sol_out` satisfiable by the pre-skim amount but violated by the
    //     net is rejected.
    //   * `> 0` guard: deposit_fee rejects `ZeroAmount`.
    if creator_fee_amount > 0 {
        crate::instructions::fee_routing::deposit_creator_fee_cpi(
            &ctx.accounts.fee_program,
            &ctx.accounts.fee_router_config,
            &ctx.accounts.cpi_authority,
            ctx.bumps.cpi_authority,
            &ctx.accounts.routing_config,
            ctx.accounts.token_mint.to_account_info(),
            &ctx.accounts.creator_fee_destination,
            ctx.accounts.seller.to_account_info(),
            &ctx.accounts.system_program,
            &ctx.accounts.fee_event_authority,
            creator_fee_amount,
        )?;
    }

    // 10. Update bonding curve reserves
    let curve = &mut ctx.accounts.bonding_curve;
    curve.sol_reserve = curve
        .sol_reserve
        .checked_sub(gross_sol_out)
        .ok_or(EscapeCurveError::MathOverflow)?;
    curve.token_reserve = curve
        .token_reserve
        .checked_add(params.token_amount)
        .ok_or(EscapeCurveError::MathOverflow)?;
    curve.virtual_sol_reserve = curve
        .virtual_sol_reserve
        .checked_sub(gross_sol_out)
        .ok_or(EscapeCurveError::MathOverflow)?;
    curve.virtual_token_reserve = curve
        .virtual_token_reserve
        .checked_add(params.token_amount)
        .ok_or(EscapeCurveError::MathOverflow)?;

    // 11. Emit TradeEvent (self-CPI). fee = protocol + creator (sum).
    let trade = TradeEvent {
        mint: curve.token_mint,
        trader: ctx.accounts.seller.key(),
        is_buy: false,
        sol_amount: sol_to_seller,
        token_amount: params.token_amount,
        fee: total_fee_amount,
        sol_reserve: curve.sol_reserve,
        token_reserve: curve.token_reserve,
        timestamp: Clock::get()?.unix_timestamp,
    };
    crate::evcpi::emit_event_cpi(&ctx.accounts.event_authority, ctx.bumps.event_authority, &trade)?;

    Ok(())
}
