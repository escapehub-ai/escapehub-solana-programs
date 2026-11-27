//! `create_staged_and_buy` — a staged launch's first purchase, which creates
//! the coin.
//!
//! The creator signs the launch off-chain (`staged_launch`); whoever buys
//! first creates the coin exactly as signed and buys in the same instruction.
//! The purchase is part of the instruction, not of a transaction bundle, so it
//! is enforced on-chain for every caller — a wallet signing the transaction or
//! a program wallet calling through CPI alike — and nobody can create a staged
//! coin without buying it: the first purchase must deliver at least one base
//! unit of the coin, or nothing is created.
//!
//! The first buyer (`payer`) pays every account the coin needs, the
//! curve-vault rent floor included, plus the purchase; the creator pays
//! nothing, signs no transaction and is never an account here. The coin is a
//! public coin (no whitelist) and is created by the same body as `create`
//! (`create_common`), so its mint, metadata, curve, authorities, fee rates and
//! routing are exactly what `create` would produce for that creator; the first
//! purchase is the same buy as `buy` (`buy::execute_buy`), including the
//! atomic graduation when it completes the curve.
//!
//! Events: `TokenCreated` and `RoutingConfigInitialized` name the creator,
//! `TradeEvent` the first buyer, `GraduationEvent` follows a completing buy —
//! the events of a `create` followed by a `buy`.
//!
//! A second attempt to create the same coin fails at the bonding curve's
//! `init` (the account exists), atomically: a race loser creates and buys
//! nothing.

use anchor_lang::prelude::*;
use anchor_spl::associated_token::AssociatedToken;
use anchor_spl::token_2022::Token2022;
use anchor_spl::token_interface::TokenInterface;

use escape_fee::state::CreatorFeeRouting;

use crate::errors::EscapeCurveError;
use crate::instructions::buy::{execute_buy, BuyCore};
use crate::instructions::create_common::{create_token_and_curve, validate_create_params};
use crate::instructions::graduate;
use crate::instructions::mint_pda::{
    address_ends_in_hub, enforce_staged_mint_pda, staged_mint_signer_seeds, MINT_SEED_PREFIX,
    STAGED_MINT_BUMP, STAGED_MINT_SEED_TAG,
};
use crate::instructions::staged_launch::{staged_launch_hash, verify_creator_signature, StagedLaunch};
use crate::state::{exact_size, BondingCurve, GlobalConfig, GLOBAL_CONFIG_SEED};

/// Parameters of `create_staged_and_buy`: the staged launch the creator signed
/// and the first buyer's purchase.
#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct CreateStagedAndBuyParams {
    /// The coin's creator — identity only: the key of the launch signature,
    /// recorded as the coin's creator. Never a signer or an account of this
    /// instruction. Never the default (all-zero) key.
    pub creator: Pubkey,
    /// Token name (1–32 bytes), as signed.
    pub name: String,
    /// Token symbol (1–10 bytes), as signed.
    pub symbol: String,
    /// Metadata URI, as signed.
    pub uri: String,
    /// Creator-fee routing, as signed — the canonical
    /// `CreatorFeeRouting` enum (Borsh u8: 0 = Cashback, 1 = Sharing).
    pub fee_routing: CreatorFeeRouting,
    /// The staged mint's nonce: the mint is the PDA
    /// `["mint","staged",creator,launch_hash,nonce_le]` + `[255]`.
    pub nonce: u64,
    /// The purchase (lamports), > 0: what the first buyer spends, exactly as
    /// `buy`'s `sol_amount`. It must buy at least one base unit of the coin
    /// (`ZeroAmount` otherwise).
    pub sol_amount: u64,
    /// The first buyer's minimum tokens out, enforced exactly as in `buy`.
    pub min_tokens_out: u64,
}

/// Accounts of `create_staged_and_buy`: the accounts `create` makes and the
/// accounts `buy` reads, with the first buyer as the only signer, and the
/// instructions sysvar for the creator signature. Events are self-CPIs
/// (`crate::evcpi`); escape_fee's event authority rides along for its callees'
/// events.
#[event_cpi]
#[derive(Accounts)]
#[instruction(params: CreateStagedAndBuyParams)]
pub struct CreateStagedAndBuy<'info> {
    /// Global config — the new coin's curve parameters and decimals, and the
    /// protocol-treasury allowlist; refused while the deployment is globally
    /// stopped.
    #[account(
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
        constraint = !global_config.paused @ EscapeCurveError::Paused,
    )]
    pub global_config: Box<Account<'info, GlobalConfig>>,

    /// The first buyer: pays every account the coin needs (the curve-vault
    /// rent floor included) and the purchase, receives the tokens, and is the
    /// trader of the purchase (its Cashback identity on a Cashback coin).
    #[account(mut)]
    pub payer: Signer<'info>,

    /// The staged mint — a PDA of this program at
    /// `["mint","staged",creator,launch_hash,nonce_le]` + `[255]`, ending in
    /// `hub` (`mint_pda`). The launch hash covers the creator, the fee routing,
    /// the name, the symbol and the URI, so a mint can be created only with
    /// the exact details its address commits to. Anchor validates it in the
    /// accounts pass (`ConstraintSeeds`, `MintSuffixNotHub`); the handler
    /// re-derives it and creates it via `invoke_signed`.
    /// CHECK: address is seeds-pinned + `hub`-suffix-constrained; created here.
    #[account(
        mut,
        seeds = [
            MINT_SEED_PREFIX,
            STAGED_MINT_SEED_TAG,
            params.creator.as_ref(),
            &staged_launch_hash(&params.creator, params.fee_routing, &params.name, &params.symbol, &params.uri),
            &params.nonce.to_le_bytes(),
        ],
        bump = STAGED_MINT_BUMP,
        constraint = address_ends_in_hub(&token_mint.key()) @ EscapeCurveError::MintSuffixNotHub,
    )]
    pub token_mint: UncheckedAccount<'info>,

    /// BondingCurve PDA — initialized in this instruction, paid by the first
    /// buyer. Its `init` refuses an existing curve: the second creation of a
    /// staged coin fails here.
    #[account(
        init,
        payer = payer,
        space = 8 + BondingCurve::INIT_SPACE,
        seeds = [b"bonding-curve", token_mint.key().as_ref()],
        bump,
    )]
    pub bonding_curve: Box<Account<'info, BondingCurve>>,

    /// CurveVault PDA — the system-owned SOL vault; its rent floor is funded
    /// by the first buyer (`crate::instructions::custody`), then it receives
    /// the purchase.
    /// CHECK: PDA derived from known seeds; used as a system-owned SOL vault.
    #[account(
        mut,
        seeds = [b"curve-vault", token_mint.key().as_ref()],
        bump,
    )]
    pub curve_vault: UncheckedAccount<'info>,

    /// TokenVault — the curve's canonical Token-2022 reserve ATA of
    /// (bonding_curve, token_mint), created here; the purchase is paid out of
    /// it.
    /// CHECK: address-bound to the canonical ATA (`InvalidTokenVault`, as in
    /// `buy`); created via the associated token program's `Create`
    /// (non-idempotent: an existing account fails the create).
    #[account(
        mut,
        address = crate::instructions::custody::canonical_token_vault(
            &bonding_curve.key(),
            &token_mint.key(),
        ) @ EscapeCurveError::InvalidTokenVault,
    )]
    pub token_vault: UncheckedAccount<'info>,

    /// The first buyer's Token-2022 ATA of the coin, created in the handler
    /// once the mint exists; receives the purchase.
    /// CHECK: address-bound to the payer's canonical Token-2022 ATA of the
    /// coin (`ConstraintAddress` otherwise); created via the associated token
    /// program's `Create`.
    #[account(
        mut,
        address = anchor_spl::associated_token::get_associated_token_address_with_program_id(
            &payer.key(),
            &token_mint.key(),
            &anchor_spl::token_2022::ID,
        ),
    )]
    pub buyer_token_account: UncheckedAccount<'info>,

    // --- Per-coin creator-fee routing (created at birth, then the
    // first purchase's creator fee) ---
    /// CHECK: SAFETY — escape_curve's cpi_authority PDA, seeds-pinned
    /// ([b"cpi_authority"]) + bump-verified; carries no data; the unforgeable
    /// caller proof that signs the escape_fee CPIs via invoke_signed.
    #[account(seeds = [crate::instructions::fee_routing::CPI_AUTHORITY_SEED], bump)]
    pub cpi_authority: UncheckedAccount<'info>,

    /// escape_fee — target of the init_routing_config and deposit_fee CPIs.
    pub fee_program: Program<'info, escape_fee::program::EscapeFee>,

    /// CHECK: SAFETY — FeeRouterConfig singleton allowlist; opaque pass-through.
    /// The fee program fully validates it (seeds = [b"fee_router"], exact size).
    pub fee_router_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — per-coin RoutingConfig, created by the fee program
    /// (`init`, payer = the first buyer; seeds = [b"routing_config", mint]),
    /// then read by its deposit. Opaque pass-through; validated by the callee.
    #[account(mut)]
    pub routing_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — Sharing fee vault, created by the fee program for the
    /// Sharing variant only (`None` for Cashback). Created + validated by the
    /// callee.
    #[account(mut)]
    pub fee_vault: Option<UncheckedAccount<'info>>,

    /// Protocol-fee recipient — must be an allowlisted treasury,
    /// validated in the buy (`global_config.is_protocol_treasury`).
    /// CHECK: membership-validated in the buy.
    #[account(mut)]
    pub fee_recipient: UncheckedAccount<'info>,

    /// CHECK: SAFETY — the single creator-fee destination of the purchase: the
    /// coin's fee vault (Sharing) or the first buyer's Cashback accumulator;
    /// the fee program's resolver validates it per routing mode.
    #[account(mut)]
    pub creator_fee_destination: UncheckedAccount<'info>,

    // ─────────────── Atomic graduation (EscapeSwap pool) ───────────────
    // Exactly `buy`'s graduation set; only a first purchase that completes the
    // curve uses it. `escape_swap::initialize_canonical_pool` validates each.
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

    /// Token-2022 program — the coin's mint, metadata, vaults and transfers.
    pub token_2022_program: Program<'info, Token2022>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,

    /// CHECK: SAFETY — escape_fee's `__event_authority` PDA, pass-through for the
    /// escape_fee callees' self-CPI events; validated by the callees.
    pub fee_event_authority: UncheckedAccount<'info>,

    /// The instructions sysvar — the creator signature is the transaction's
    /// last Ed25519 instruction after this one's top-level instruction
    /// (`staged_launch`).
    /// CHECK: address-pinned to the instructions sysvar; read in
    /// `verify_creator_signature`.
    #[account(address = solana_instructions_sysvar::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
}

pub fn handler(ctx: Context<CreateStagedAndBuy>, params: CreateStagedAndBuyParams) -> Result<()> {
    // 1. The launch details and the purchase.
    validate_create_params(&params.name, &params.symbol)?;
    require_keys_neq!(params.creator, Pubkey::default(), EscapeCurveError::InvalidCreator);
    require!(params.sol_amount > 0, EscapeCurveError::ZeroAmount);

    // 2. The staged mint. The PRIMARY enforcement is the `token_mint` account
    // constraint; this re-derivation is defense in depth, as in `create`.
    let launch_hash =
        staged_launch_hash(&params.creator, params.fee_routing, &params.name, &params.symbol, &params.uri);
    let mint_key = ctx.accounts.token_mint.key();
    enforce_staged_mint_pda(&params.creator, &launch_hash, params.nonce, &mint_key)?;

    // 3. The creator's signature over exactly this launch.
    verify_creator_signature(
        &ctx.accounts.instructions_sysvar,
        &StagedLaunch {
            creator: &params.creator,
            mint: &mint_key,
            name: &params.name,
            symbol: &params.symbol,
            uri: &params.uri,
            fee_routing: params.fee_routing,
        },
    )?;

    let accounts = ctx.accounts;

    // 4. The coin, created by `create`'s body: the first buyer pays, the
    // creator is recorded. No whitelist — the curve stays WHITELIST_MODE_OFF.
    let nonce_le = params.nonce.to_le_bytes();
    let bump = [STAGED_MINT_BUMP];
    let mint_signer_seeds = staged_mint_signer_seeds(&params.creator, &launch_hash, &nonce_le, &bump);
    create_token_and_curve(
        &accounts.global_config,
        &accounts.payer,
        &params.creator,
        &accounts.token_mint,
        &mint_signer_seeds,
        &mut accounts.bonding_curve,
        &accounts.token_vault,
        &accounts.token_2022_program.to_account_info(),
        &accounts.associated_token_program,
        &accounts.system_program,
        ctx.bumps.bonding_curve,
        ctx.bumps.curve_vault,
        &params.name,
        &params.symbol,
        &params.uri,
        &accounts.event_authority,
        ctx.bumps.event_authority,
    )?;

    // 5. The curve_vault's permanent rent floor, paid by the first buyer and
    // never counted in `sol_reserve` (`create` has the creator pay it).
    crate::instructions::custody::fund_curve_vault_rent_floor(
        &accounts.payer.to_account_info(),
        &accounts.curve_vault.to_account_info(),
        &accounts.system_program.to_account_info(),
    )?;

    // 6. The coin's creator-fee RoutingConfig, funded by the first
    // buyer and naming the creator — the creator whose signature step 3 has
    // verified.
    crate::instructions::fee_routing::create_routing_config_cpi(
        &accounts.fee_program,
        &accounts.fee_router_config,
        &accounts.cpi_authority,
        ctx.bumps.cpi_authority,
        &accounts.routing_config,
        accounts.token_mint.to_account_info(),
        &accounts.fee_vault,
        accounts.payer.to_account_info(),
        params.creator,
        &accounts.system_program,
        &accounts.fee_event_authority,
        params.fee_routing,
    )?;

    // 7. The first buyer's Token-2022 account of the new coin.
    anchor_spl::associated_token::create(CpiContext::new(
        accounts.associated_token_program.to_account_info(),
        anchor_spl::associated_token::Create {
            payer: accounts.payer.to_account_info(),
            associated_token: accounts.buyer_token_account.to_account_info(),
            authority: accounts.payer.to_account_info(),
            mint: accounts.token_mint.to_account_info(),
            system_program: accounts.system_program.to_account_info(),
            token_program: accounts.token_2022_program.to_account_info(),
        },
    ))?;

    // 8. The first purchase: `buy`'s body, the first buyer as the buyer. The
    // coin is public, so the whitelist gate passes without an account.
    let tokens_out = execute_buy(
        BuyCore {
            global_config: &accounts.global_config,
            bonding_curve: &mut accounts.bonding_curve,
            curve_vault: &accounts.curve_vault,
            token_vault: &accounts.token_vault,
            buyer_token_account: &accounts.buyer_token_account,
            buyer: &accounts.payer,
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
            whitelist: None,
            fee_event_authority: &accounts.fee_event_authority,
            event_authority: &accounts.event_authority,
            event_authority_bump: ctx.bumps.event_authority,
        },
        params.sol_amount,
        params.min_tokens_out,
    )?;

    // 9. The purchase bought the coin: a first purchase that delivers no base
    // unit of it fails, and the coin's creation with it.
    require_tokens_bought(tokens_out)?;

    #[cfg(feature = "heap-probe")]
    crate::heap_probe::report_heap_used();

    Ok(())
}

/// A staged coin is created only by a purchase of it: the first
/// purchase must deliver at least one base unit of the coin, or the whole
/// instruction — the coin's creation included — fails with `ZeroAmount`. A
/// positive `sol_amount` alone does not guarantee it: on a launch curve where
/// one lamport buys less than one base unit, a dust purchase buys none. (`buy`
/// keeps accepting such a buy of an existing coin.)
fn require_tokens_bought(tokens_out: u64) -> Result<()> {
    require!(tokens_out > 0, EscapeCurveError::ZeroAmount);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Borsh field order of the instruction arguments (the interface the Go
    /// builder and the client validator encode and decode).
    #[test]
    fn params_layout_is_pinned() {
        let creator = Pubkey::new_unique();
        let params = CreateStagedAndBuyParams {
            creator,
            name: "Nm".to_string(),
            symbol: "S".to_string(),
            uri: "u:".to_string(),
            fee_routing: CreatorFeeRouting::Sharing,
            nonce: 0x0102_0304_0506_0708,
            sol_amount: 9,
            min_tokens_out: 10,
        };
        let mut want = creator.to_bytes().to_vec();
        for s in ["Nm", "S", "u:"] {
            want.extend_from_slice(&(s.len() as u32).to_le_bytes());
            want.extend_from_slice(s.as_bytes());
        }
        want.push(1);
        for v in [0x0102_0304_0506_0708u64, 9, 10] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(params.try_to_vec().unwrap(), want);
    }

    /// A first purchase that buys no base unit of the coin is refused
    /// (`ZeroAmount`), and one that buys a single unit is not. The case is
    /// reachable on a valid deployment: `initialize` accepts this 0-decimal
    /// launch curve, on whose fresh curve 27 lamports (no fee at that size)
    /// buy nothing and 28 buy one base unit.
    #[test]
    fn a_first_purchase_must_buy_a_base_unit() {
        use crate::fees::{curve_trade_fee, CURVE_CREATOR_FEE_BPS, CURVE_PROTOCOL_FEE_BPS};
        use crate::instructions::graduate::pool_creation_rent_reserve;
        use crate::state::{validate_curve_params, CurveParams};

        let curve = CurveParams {
            initial_token_supply: 1_000_000_000,
            initial_virtual_sol: 30_000_000_000,
            token_decimals: 0,
            initial_virtual_token_reserves: 1_073_000_000,
            initial_real_token_reserves: 793_100_000,
            lp_reserve_tokens: 206_900_000,
        };
        validate_curve_params(&curve, pool_creation_rent_reserve(&Rent::default()).unwrap()).unwrap();
        // What a first purchase of `lamports` buys on the fresh curve, as
        // `execute_buy` computes it.
        let tokens_for = |lamports: u64| {
            let fee = curve_trade_fee(lamports, CURVE_PROTOCOL_FEE_BPS, CURVE_CREATOR_FEE_BPS).unwrap();
            crate::math::calculate_buy_tokens(
                curve.initial_virtual_sol,
                curve.initial_virtual_token_reserves,
                lamports - fee.total().unwrap(),
            )
            .unwrap()
        };
        assert_eq!(tokens_for(27), 0);
        assert_eq!(tokens_for(28), 1);
        assert_eq!(
            require_tokens_bought(tokens_for(27)).unwrap_err(),
            EscapeCurveError::ZeroAmount.into()
        );
        require_tokens_bought(tokens_for(28)).unwrap();
    }

    /// The instruction's discriminator, `sha256("global:create_staged_and_buy")[..8]`.
    #[test]
    fn discriminator_is_pinned() {
        use anchor_lang::Discriminator;
        let want = &solana_sha256_hasher::hash(b"global:create_staged_and_buy").to_bytes()[..8];
        assert_eq!(crate::instruction::CreateStagedAndBuy::DISCRIMINATOR, want);
    }
}
