use anchor_lang::prelude::*;

#[cfg(not(feature = "no-idl"))]
compile_error!(
    "escape_curve is built without Anchor's on-chain IDL instructions: keep the `no-idl` feature enabled"
);

// This program's id on the network the build targets — devnet by default,
// mainnet with `--features mainnet` (escape_fee's src/program_ids.rs, the one
// place every EscapeHub program id is written).
escape_fee::with_program_id!(escape_curve, declare_id);

// escape_fee accepts routing-config creation and creator-fee deposits only from
// the two programs it pins at compile time; this program must be the
// escape_curve it pins.
const _: () = assert!(
    escape_fee::same_pubkey(&escape_fee::ESCAPE_CURVE_PROGRAM_ID, &ID_CONST),
    "escape_fee pins a different escape_curve program id"
);

pub mod state;
pub mod instructions;
pub mod events;
pub mod evcpi;
pub mod errors;
pub mod fees;
pub mod math;
#[cfg(feature = "heap-probe")]
pub mod heap_probe;

pub use fees::{CURVE_CREATOR_FEE_BPS, CURVE_PROTOCOL_FEE_BPS};

use instructions::*;

// The program's security.txt (https://github.com/neodyme-labs/solana-security-txt),
// which explorers read for the security contact. Only the deployed program
// carries it: a crate depending on this one through `cpi` (`no-entrypoint`)
// never compiles a copy into its own binary.
#[cfg(not(feature = "no-entrypoint"))]
solana_security_txt::security_txt! {
    name: "Escape Curve",
    project_url: "https://escapehub.ai",
    contacts: "email:support@escapehub.ai",
    policy: "https://github.com/escapehub-ai/escapehub-solana-programs/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/escapehub-ai/escapehub-solana-programs"
}

#[program]
pub mod escape_curve {
    use super::*;

    /// Install the curve configuration (once, signed by the program's upgrade
    /// authority): the launch curve every coin of this deployment is created
    /// with — fixed for the life of the deployment; different launch economics
    /// need a new canonical deployment — and the protocol-treasury
    /// list. The deployment starts globally STOPPED: creation and trading stay
    /// impossible until the authority runs `unpause`, which verifies that the
    /// complete graduation and trading stack exists.
    pub fn initialize(ctx: Context<Initialize>, params: InitializeParams) -> Result<()> {
        instructions::initialize::handler(ctx, params)
    }

    /// Create a coin (mint + metadata + curve + routing config, optional buy
    /// whitelist). The coin's mint authority and its metadata and
    /// metadata-pointer authorities are given up before the instruction
    /// returns, and its bonding-curve fee is fixed in its curve account. A
    /// creator's optional initial buy is the ordinary `buy` instruction in the
    /// same transaction: `[create, create-idempotent the creator's Token-2022
    /// ATA, buy]` — each instruction runs on its own heap.
    pub fn create(ctx: Context<CreateToken>, params: CreateParams) -> Result<()> {
        instructions::create::handler(ctx, params)
    }

    /// Create a staged launch's coin and make its first purchase, in one
    /// instruction. The creator signed the launch off-chain; that
    /// Ed25519 signature is the transaction's last Ed25519 instruction after
    /// this one's top-level instruction. The signer
    /// (`payer`) is the first buyer: it pays every account the coin needs and
    /// the purchase, and receives the tokens; the creator signs nothing on
    /// chain and pays nothing. The coin is public (no whitelist) and is
    /// created exactly as `create` creates it; the purchase is the same buy as
    /// `buy`, graduating the coin when it completes the curve, and must buy at
    /// least one base unit of the coin — without it nothing is created.
    pub fn create_staged_and_buy(
        ctx: Context<CreateStagedAndBuy>,
        params: CreateStagedAndBuyParams,
    ) -> Result<()> {
        instructions::create_staged_and_buy::handler(ctx, params)
    }

    pub fn buy(ctx: Context<Buy>, params: BuyParams) -> Result<()> {
        instructions::buy::handler(ctx, params)
    }

    pub fn sell(ctx: Context<Sell>, params: SellParams) -> Result<()> {
        instructions::sell::handler(ctx, params)
    }

    /// Add/remove/replace the protocol-treasury allowlist (sets the full list).
    pub fn update_protocol_treasuries(
        ctx: Context<UpdateProtocolTreasuries>,
        params: UpdateProtocolTreasuriesParams,
    ) -> Result<()> {
        instructions::admin::handler_update_protocol_treasuries(ctx, params)
    }

    /// The ONE Solana global stop: creation, bonding-curve buys and sells,
    /// graduation and every EscapeSwap swap stop together.
    pub fn pause(ctx: Context<Pause>) -> Result<()> {
        instructions::admin::handler_pause(ctx)
    }

    /// Resume the whole deployment. Refused unless the EscapeSwap
    /// GlobalConfig and the escape_fee FeeRouterConfig exist and name this
    /// stack.
    pub fn unpause(ctx: Context<Unpause>) -> Result<()> {
        instructions::admin::handler_unpause(ctx)
    }

    /// Two-step transfer, step 1 — propose the next curve authority (the default key
    /// withdraws a pending proposal).
    pub fn propose_authority(ctx: Context<ProposeAuthority>, new_authority: Pubkey) -> Result<()> {
        instructions::admin::handler_propose_authority(ctx, new_authority)
    }

    /// Two-step transfer, step 2 — the proposed key accepts and becomes the curve authority.
    pub fn accept_authority(ctx: Context<AcceptAuthority>) -> Result<()> {
        instructions::admin::handler_accept_authority(ctx)
    }

    /// Buy whitelist — creator reclaims the whitelist PDA rent once the gate is moot
    /// (opened-to-public or graduated).
    pub fn close_whitelist(ctx: Context<CloseWhitelist>) -> Result<()> {
        instructions::whitelist::handler_close_whitelist(ctx)
    }

    /// Buy whitelist — atomic open-to-public + rent reclaim for a gated coin: both
    /// state transitions in ONE instruction (the only open path), emitting the
    /// WhitelistOpenedToPublic + WhitelistClosed events.
    pub fn open_and_close_whitelist(ctx: Context<OpenAndCloseWhitelist>) -> Result<()> {
        instructions::whitelist::handler_open_and_close_whitelist(ctx)
    }
}
