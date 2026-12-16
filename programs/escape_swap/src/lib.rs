pub mod curve;
pub mod error;
pub mod evcpi;
pub mod instructions;
pub mod states;
pub mod utils;
use anchor_lang::prelude::*;
use instructions::*;

#[cfg(not(feature = "no-idl"))]
compile_error!(
    "escape_swap is built without Anchor's on-chain IDL instructions: keep the `no-idl` feature enabled"
);

// This program's id on the network the build targets — devnet by default,
// mainnet with `--features mainnet` (escape_fee's src/program_ids.rs, the one
// place every EscapeHub program id is written).
escape_fee::with_program_id!(escape_swap, declare_id);

// escape_fee accepts creator-fee deposits only from the two programs it pins at
// compile time; this program must be the EscapeSwap it pins.
const _: () = assert!(
    escape_fee::same_pubkey(&escape_fee::ESCAPE_SWAP_PROGRAM_ID, &ID_CONST),
    "escape_fee pins a different escape_swap program id"
);

/// Seed of the vault- and LP-mint-authority PDA `[AUTH_SEED]`.
pub const AUTH_SEED: &str = "vault_and_lp_mint_auth_seed";

/// The quote mint of every EscapeSwap pool: wrapped SOL (the only quote asset). Protocol and
/// creator fees are always taken in it.
pub const QUOTE_MINT: Pubkey = anchor_spl::token::spl_token::native_mint::ID;

// The program's security.txt (https://github.com/neodyme-labs/solana-security-txt),
// which explorers read for the security contact. Only the deployed program
// carries it: a crate depending on this one through `cpi` (`no-entrypoint`)
// never compiles a copy into its own binary.
#[cfg(not(feature = "no-entrypoint"))]
solana_security_txt::security_txt! {
    name: "EscapeSwap",
    project_url: "https://escapehub.ai",
    contacts: "email:support@escapehub.ai",
    policy: "https://github.com/escapehub-ai/escapehub-solana-programs/blob/main/SECURITY.md",
    preferred_languages: "en",
    source_code: "https://github.com/escapehub-ai/escapehub-solana-programs"
}

#[program]
pub mod escape_swap {
    use super::*;

    /// Initialize the program-wide [`GlobalConfig`] PDA, which holds
    /// the market-cap-indexed fee tier table, the protocol-treasury
    /// allowlist, the admin, and the pinned escape_curve GlobalConfig the
    /// swaps read the global stop from (derived here from the compile-time
    /// escape_curve program id).
    ///
    /// The program's BPF Loader Upgradeable upgrade authority is the only
    /// permitted signer (enforced by the `program` / `program_data`
    /// constraints on [`InitializeGlobalConfig`]) and becomes the initial
    /// admin; the fixed `[b"swap_config"]` seed also causes every subsequent
    /// invocation to fail inside Anchor's `init`. Emits
    /// `GlobalConfigInitializedEvent`.
    pub fn initialize_global_config(
        ctx: Context<InitializeGlobalConfig>,
        params: InitializeGlobalConfigParams,
    ) -> Result<()> {
        instructions::initialize_global_config(ctx, params)
    }

    /// Atomic launchpad-graduation pool creation: the curve-completing buy
    /// creates and seeds the coin's one canonical pool in the same instruction.
    ///
    /// Permissioned: the only legal signer is the coin's bonding-curve PDA on
    /// escape_curve (`["bonding-curve", base_mint]` under the compile-time
    /// escape_curve program id), which calls in via `invoke_signed` from the
    /// graduating escape_curve `buy` (atomic graduation). That buy is
    /// also why this instruction needs no global-stop read: it refuses while
    /// the deployment is globally stopped.
    ///
    /// The handler: validates the caller PDA (`CallerNotBondingCurvePda`);
    /// requires a Token-2022 base mint carrying exactly the self-pointing
    /// MetadataPointer + TokenMetadata extensions (metadata-only) with every
    /// mint, freeze, metadata-pointer and metadata-update authority revoked;
    /// pins the quote mint to wrapped SOL; creates both vaults, the
    /// LP mint and the curve's LP ATA; seeds the reserves; mints the initial
    /// LP supply, burns all of it and closes both LP-mint authorities to
    /// `None` (permanent liquidity lock).
    ///
    /// The pool state is initialized with `canonical = true` and
    /// `last_tier_index = u8::MAX`, so the first swap emits a
    /// `PoolTierTransitionedEvent` regardless of which tier the seeded
    /// reserves resolve to.
    ///
    /// This handler is the ONLY pool-creation path. The program
    /// exposes no liquidity deposit/withdraw, no fee-collection and no
    /// per-pool admin surface: LP is burned at birth, the protocol
    /// fee is paid per trade to an allowlisted treasury, the creator fee is
    /// routed per trade through `escape_fee` (Cashback or Sharing), the admin
    /// cannot withdraw liquidity, and the market-cap fee table lives in
    /// `GlobalConfig`.
    ///
    /// * `init_base_amount` — base tokens (the coin) the curve transfers into
    ///   the pool's base vault from `caller_base_account`.
    /// * `init_quote_amount` — lamports moved from the signer `curve_vault`
    ///   into the pool's native wSOL quote vault (then `sync_native`ed).
    pub fn initialize_canonical_pool(
        ctx: Context<InitializeCanonicalPool>,
        init_base_amount: u64,
        init_quote_amount: u64,
    ) -> Result<()> {
        instructions::initialize_canonical_pool(ctx, init_base_amount, init_quote_amount)
    }

    /// Exact-input swap: `amount_in` of the input token for at least
    /// `minimum_amount_out` of the output token. Refused with
    /// `GloballyPaused` while EscapeHub's Solana deployment is globally
    /// stopped.
    ///
    /// An optional pair of remaining accounts may follow the fixed accounts:
    /// the swap's named trader, a writable signer of the route instruction,
    /// then the instructions sysvar. The token accounts that trade with the
    /// pool stay the `payer`'s (see [`instructions::creator_fee_bridge`]).
    pub fn swap_base_input<'info>(
        ctx: Context<'_, '_, 'info, 'info, Swap<'info>>,
        amount_in: u64,
        minimum_amount_out: u64,
    ) -> Result<()> {
        instructions::swap_base_input(ctx, amount_in, minimum_amount_out)
    }

    /// Exact-output swap: exactly `amount_out` of the output token for at
    /// most `max_amount_in` of the input token. Refused with
    /// `GloballyPaused` while EscapeHub's Solana deployment is globally
    /// stopped. Takes the same optional trailing trader as `swap_base_input`.
    pub fn swap_base_output<'info>(
        ctx: Context<'_, '_, 'info, 'info, Swap<'info>>,
        max_amount_in: u64,
        amount_out: u64,
    ) -> Result<()> {
        instructions::swap_base_output(ctx, max_amount_in, amount_out)
    }

    /// Replace the market-cap-indexed fee table (the admin retunes the
    /// post-graduation tier rates, never above the 1.8%
    /// per-tier total). Admin-signed; validated like the init table; emits
    /// `FeeTierTableUpdatedEvent` with the new table.
    pub fn update_fee_tiers(ctx: Context<GlobalConfigAuthority>, fee_tiers: Vec<states::FeeTier>) -> Result<()> {
        instructions::update_fee_tiers(ctx, fee_tiers)
    }

    /// Propose the next admin (two-step transfer, step 1). Admin-signed; replaces
    /// any earlier proposal, and the default (all-zero) key withdraws the
    /// pending one. Emits `AdminProposedEvent`.
    pub fn propose_admin(ctx: Context<GlobalConfigAuthority>, new_admin: Pubkey) -> Result<()> {
        instructions::propose_admin(ctx, new_admin)
    }

    /// Accept a pending admin proposal (two-step transfer, step 2). Signed by the
    /// proposed key, which becomes the admin. Emits `AdminTransferredEvent`.
    pub fn accept_admin(ctx: Context<GlobalConfigAuthority>) -> Result<()> {
        instructions::accept_admin(ctx)
    }

    /// Replace the allowlisted wSOL protocol-treasury list. Admin-signed;
    /// validated like the init list. Emits `ProtocolTreasuriesUpdatedEvent`
    /// with the new list.
    pub fn update_protocol_treasuries(
        ctx: Context<GlobalConfigAuthority>,
        protocol_treasuries: Vec<Pubkey>,
    ) -> Result<()> {
        instructions::update_protocol_treasuries(ctx, protocol_treasuries)
    }
}
