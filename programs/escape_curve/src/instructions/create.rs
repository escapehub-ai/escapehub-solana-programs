use anchor_lang::prelude::*;
use anchor_spl::{
    associated_token::AssociatedToken,
    token_interface::TokenInterface,
};

use escape_fee::state::CreatorFeeRouting;

use crate::errors::EscapeCurveError;
use crate::instructions::create_common::{validate_create_params, create_token_and_curve};
use crate::state::{exact_size, BondingCurve, GlobalConfig, GLOBAL_CONFIG_SEED};

/// Parameters for the create instruction.
#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct CreateParams {
    /// Token name (max 32 chars, stored in Token-2022 metadata extension).
    pub name: String,
    /// Token symbol (max 10 chars, stored in Token-2022 metadata extension).
    pub symbol: String,
    /// Metadata URI (e.g., Arweave/IPFS link to JSON).
    pub uri: String,
    /// Creator-fee routing variant for this coin, fixed at creation — the CANONICAL
    /// `CreatorFeeRouting` enum (Borsh u8 ordinal: 0 = Cashback, 1 = Sharing),
    /// NEVER a bool: the interface must extend to future variants without a
    /// break, and there is deliberately NO default — the building dapp must
    /// choose, and unknown ordinals fail Borsh decoding (fail closed).
    /// `Cashback` rebates trade creator fees to each trader's accumulator;
    /// `Sharing` collects them in the coin's `FeeVault`, seeded
    /// `[(creator, 10000)]`, adjustable later via the fee program's
    /// `set_allocations`. Permanent either way. Every coin gets a
    /// `RoutingConfig` at creation — there is no lazy/backfill path.
    pub fee_routing: CreatorFeeRouting,
    /// Vanity-`hub` mint nonce (every coin mint ends in `hub`). The client grinds
    /// this until `["mint","v1",creator,nonce]` derives a `hub`-suffixed,
    /// off-curve PDA. Used identically as the 4th mint seed (u64 little-endian)
    /// and re-derived on-chain; never secret.
    pub nonce: u64,
    /// The off-curve bump completing the mint PDA derivation (the grinder uses
    /// the canonical bump). Passed so the program re-derives with a single hash.
    pub mint_bump: u8,
    /// Optional bonding-curve buy whitelist — the inline authorized-buyer addresses.
    /// Empty ⇒ an ordinary public coin (no whitelist PDA is created). Non-empty ⇒
    /// the coin is gated from birth: these addresses are stored verbatim in the
    /// per-coin `Whitelist` PDA and the curve's `whitelist_mode` is set to
    /// `Gated`. The program stores the list AS-IS (no dedupe, no dropping the
    /// creator — that is a client-side concern). Bounded only by the
    /// creation-tx packet budget (measured off-chain), never a program constant.
    pub whitelist: Vec<Pubkey>,
}

/// What the `CreateToken` accounts context needs from the instruction data: the
/// mint-PDA derivation inputs and the whitelist length (for the PDA's exact
/// size). It decodes the Borsh PREFIX of [`CreateParams`] — everything up to
/// and including the whitelist's `u32` length prefix — SKIPPING the metadata
/// strings and never touching the addresses, so the accounts pass allocates
/// nothing (the program's 32 KiB bump heap never frees; the handler's decode
/// of `CreateParams` is then the only copy of the strings and the list). Same
/// wire bytes and IDL as decoding `CreateParams`; pinned by
/// `tests::accounts_args_is_params_prefix`.
pub struct CreateAccountsArgs {
    pub nonce: u64,
    pub mint_bump: u8,
    /// Borsh `u32` length prefix of `CreateParams::whitelist`.
    pub whitelist_len: u32,
}

impl AnchorDeserialize for CreateAccountsArgs {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        skip_borsh_string(reader)?; // name
        skip_borsh_string(reader)?; // symbol
        skip_borsh_string(reader)?; // uri
        let _fee_routing = CreatorFeeRouting::deserialize_reader(reader)?;
        Ok(Self {
            nonce: u64::deserialize_reader(reader)?,
            mint_bump: u8::deserialize_reader(reader)?,
            whitelist_len: u32::deserialize_reader(reader)?,
        })
    }
}

/// Decode-only: Anchor's generated `#[instruction]` wrapper also derives
/// `AnchorSerialize`, which cannot be honoured for skipped strings, so
/// serialization fails closed. It is never invoked.
impl AnchorSerialize for CreateAccountsArgs {
    fn serialize<W: std::io::Write>(&self, _writer: &mut W) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "CreateAccountsArgs is decode-only",
        ))
    }
}

#[cfg(feature = "idl-build")]
impl anchor_lang::IdlBuild for CreateAccountsArgs {}

/// Consume one Borsh `String` (u32 length + bytes) without allocating.
fn skip_borsh_string<R: std::io::Read>(reader: &mut R) -> std::io::Result<()> {
    let mut remaining = u32::deserialize_reader(reader)? as usize;
    let mut chunk = [0u8; 128];
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        reader.read_exact(&mut chunk[..n])?;
        remaining -= n;
    }
    Ok(())
}

/// Accounts for the create instruction. Events are self-CPIs (`crate::evcpi`):
/// `#[event_cpi]` appends this program's `event_authority` + `program`, and
/// escape_fee's event authority rides along for the `init_routing_config`
/// callee's own event.
#[event_cpi]
#[derive(Accounts)]
#[instruction(params: CreateAccountsArgs)]
pub struct CreateToken<'info> {
    /// Global config — provides the new coin's curve parameters and decimals;
    /// creation is refused while the deployment is globally stopped.
    #[account(
        seeds = [GLOBAL_CONFIG_SEED],
        bump = exact_size(&global_config)?.bump,
        constraint = !global_config.paused @ EscapeCurveError::Paused,
    )]
    pub global_config: Account<'info, GlobalConfig>,

    /// Creator wallet — pays for account creation.
    #[account(mut)]
    pub creator: Signer<'info>,

    /// New Token-2022 mint — a PDA of this program at the locked vanity-`hub`
    /// seed layout `["mint","v1",creator,nonce_le]` + `mint_bump`. NOT a signer
    /// and NOT a keypair. Anchor validates the address against these seeds + the
    /// `hub` suffix constraint in the accounts pass, before the handler creates
    /// anything (Anchor runs the `bonding_curve` `init` before access
    /// constraints, so a refused address reverts that init with the rest of
    /// the transaction). A mismatched (nonce, bump) yields
    /// `create_program_address` on-curve/mismatch → Anchor's ConstraintSeeds; a
    /// wrong-suffix address → `MintSuffixNotHub`. The program then creates +
    /// initializes the mint itself via `invoke_signed` in
    /// `create_token_and_curve`.
    /// CHECK: address is seeds-pinned + `hub`-suffix-constrained; created here.
    #[account(
        mut,
        seeds = [
            crate::instructions::mint_pda::MINT_SEED_PREFIX,
            crate::instructions::mint_pda::MINT_SEED_VERSION,
            creator.key().as_ref(),
            &params.nonce.to_le_bytes(),
        ],
        bump = params.mint_bump,
        constraint = crate::instructions::mint_pda::address_ends_in_hub(&token_mint.key())
            @ EscapeCurveError::MintSuffixNotHub,
    )]
    pub token_mint: UncheckedAccount<'info>,

    /// BondingCurve PDA — initialized in this instruction.
    #[account(
        init,
        payer = creator,
        space = 8 + BondingCurve::INIT_SPACE,
        seeds = [b"bonding-curve", token_mint.key().as_ref()],
        bump,
    )]
    pub bonding_curve: Account<'info, BondingCurve>,

    /// CurveVault PDA — holds SOL. System account, not data account. `create`
    /// funds its rent floor from the creator (`crate::instructions::custody`).
    /// CHECK: PDA derived from known seeds; used as a system-owned SOL vault.
    #[account(
        mut,
        seeds = [b"curve-vault", token_mint.key().as_ref()],
        bump,
    )]
    pub curve_vault: UncheckedAccount<'info>,

    /// TokenVault — the curve's canonical Token-2022 reserve ATA of
    /// (bonding_curve, token_mint), created here.
    /// CHECK: created via the associated token program's `Create`, which refuses
    /// any address other than the derived ATA (non-idempotent: an existing
    /// account fails the create).
    #[account(mut)]
    pub token_vault: UncheckedAccount<'info>,

    // --- Per-coin creator-fee routing config (created at birth) ---
    /// CHECK: SAFETY — escape_curve's cpi_authority PDA, seeds-pinned
    /// ([b"cpi_authority"]) + bump-verified; carries no data; the unforgeable
    /// caller proof that signs the init_routing_config CPI via invoke_signed.
    #[account(seeds = [crate::instructions::fee_routing::CPI_AUTHORITY_SEED], bump)]
    pub cpi_authority: UncheckedAccount<'info>,

    /// escape_fee — target of the init_routing_config CPI.
    pub fee_program: Program<'info, escape_fee::program::EscapeFee>,

    /// CHECK: SAFETY — FeeRouterConfig singleton allowlist; opaque pass-through.
    /// The fee program fully validates it (seeds = [b"fee_router"], exact size).
    pub fee_router_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — per-coin RoutingConfig, created by the fee program
    /// (`init`, payer = creator; seeds = [b"routing_config", mint]). Opaque
    /// pass-through; created + validated entirely by the callee.
    #[account(mut)]
    pub routing_config: UncheckedAccount<'info>,

    /// CHECK: SAFETY — Sharing fee vault (the COMPLETE Sharing state: list +
    /// personal balances + admin), created by the fee program for the Sharing
    /// variant only (`None` for Cashback). Created + validated by the callee.
    #[account(mut)]
    pub fee_vault: Option<UncheckedAccount<'info>>,

    pub token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,

    /// Per-coin buy-whitelist PDA. Initialized here ONLY when `params.whitelist`
    /// is non-empty; `None` (the Anchor optional-account sentinel) for public
    /// coins. Sized EXACTLY to the inline list (unbounded — no `#[max_len]`), so
    /// the only cap is the creation-tx packet budget. `payer =
    /// creator` (already a required signer above), which is what authenticates
    /// the list as the creator's (only the creator can attach one). Seeds-pinned to
    /// the mint declared above.
    #[account(
        init,
        payer = creator,
        space = crate::state::Whitelist::space_for(params.whitelist_len as usize),
        seeds = [crate::instructions::whitelist::WHITELIST_SEED_PREFIX, token_mint.key().as_ref()],
        bump,
    )]
    pub whitelist: Option<Account<'info, crate::state::Whitelist>>,

    /// CHECK: SAFETY — escape_fee's `__event_authority` PDA, pass-through for the
    /// `init_routing_config` CPI's self-CPI event; validated by the callee.
    pub fee_event_authority: UncheckedAccount<'info>,
}

pub fn handler(ctx: Context<CreateToken>, mut params: CreateParams) -> Result<()> {
    validate_create_params(&params.name, &params.symbol)?;

    // Vanity-`hub` guarantee: the PRIMARY enforcement is the `token_mint`
    // account constraint (seeds + bump + `hub` suffix), which Anchor checks in
    // the accounts pass. This call is redundant defense-in-depth — it re-derives
    // the same PDA in the handler body so the invariant holds even if the
    // account constraint were ever weakened in a future edit.
    let creator_key = ctx.accounts.creator.key();
    crate::instructions::mint_pda::enforce_mint_pda(
        &creator_key,
        &ctx.accounts.token_mint.key(),
        params.nonce,
        params.mint_bump,
    )?;

    // The creator signs, pays and is recorded as the coin's creator.
    let mint_nonce_le = params.nonce.to_le_bytes();
    let mint_bump_arr = [params.mint_bump];
    let mint_signer_seeds =
        crate::instructions::mint_pda::mint_signer_seeds(&creator_key, &mint_nonce_le, &mint_bump_arr);
    create_token_and_curve(
        &ctx.accounts.global_config,
        &ctx.accounts.creator,
        &creator_key,
        &ctx.accounts.token_mint,
        &mint_signer_seeds,
        &mut ctx.accounts.bonding_curve,
        &ctx.accounts.token_vault,
        &ctx.accounts.token_program.to_account_info(),
        &ctx.accounts.associated_token_program,
        &ctx.accounts.system_program,
        ctx.bumps.bonding_curve,
        ctx.bumps.curve_vault,
        &params.name,
        &params.symbol,
        &params.uri,
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
    )?;

    // The curve_vault's permanent rent floor, paid by the creator and never
    // counted in `sol_reserve`: the vault is rent-exempt before the first buy,
    // so no trade, no dust and no graduation can ever leave it rent-paying.
    crate::instructions::custody::fund_curve_vault_rent_floor(
        &ctx.accounts.creator.to_account_info(),
        &ctx.accounts.curve_vault.to_account_info(),
        &ctx.accounts.system_program.to_account_info(),
    )?;

    // Every coin gets a creator-fee RoutingConfig at birth (no
    // lazy/backfill path). CPI the fee program, signing as escape_curve's
    // cpi_authority. The mint exists by now (created above), so the callee's
    // `InterfaceAccount<Mint>` deserialization succeeds.
    crate::instructions::fee_routing::create_routing_config_cpi(
        &ctx.accounts.fee_program,
        &ctx.accounts.fee_router_config,
        &ctx.accounts.cpi_authority,
        ctx.bumps.cpi_authority,
        &ctx.accounts.routing_config,
        ctx.accounts.token_mint.to_account_info(),
        &ctx.accounts.fee_vault,
        ctx.accounts.creator.to_account_info(),
        creator_key,
        &ctx.accounts.system_program,
        &ctx.accounts.fee_event_authority,
        params.fee_routing,
    )?;

    // If the creator supplied a whitelist, store it in the per-coin PDA
    // (created above via `init`) and flip the curve into `Gated`. Empty ⇒ public
    // coin (asserts the PDA account is absent). Runs after the curve exists.
    let mint_key = ctx.accounts.token_mint.key();
    crate::instructions::whitelist::populate_whitelist(
        ctx.accounts.whitelist.as_mut(),
        &mut ctx.accounts.bonding_curve,
        mint_key,
        creator_key,
        ctx.bumps.whitelist,
        core::mem::take(&mut params.whitelist),
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_args_is_params_prefix() {
        for (n, uri_len) in [(0usize, 0usize), (1, 75), (62, 75), (104, 3_300), (300, 1)] {
            let p = CreateParams {
                name: "N".repeat(32),
                symbol: "S".repeat(10),
                uri: "u".repeat(uri_len),
                fee_routing: CreatorFeeRouting::Sharing,
                nonce: 0x0123_4567_89ab_cdef,
                mint_bump: 254,
                whitelist: (0..n).map(|_| Pubkey::new_unique()).collect(),
            };
            let bytes = p.try_to_vec().unwrap();
            let mut rest: &[u8] = &bytes;
            let a = CreateAccountsArgs::deserialize(&mut rest).unwrap();
            assert_eq!(rest.len(), 32 * n, "prefix must stop at the first address (n={n})");
            assert_eq!((a.nonce, a.mint_bump, a.whitelist_len as usize), (p.nonce, p.mint_bump, n));
        }
    }

    #[test]
    fn accounts_args_rejects_truncated_or_invalid_prefix() {
        let p = CreateParams {
            name: "N".into(),
            symbol: "S".into(),
            uri: "u".repeat(300),
            fee_routing: CreatorFeeRouting::Cashback,
            nonce: 7,
            mint_bump: 255,
            whitelist: vec![],
        };
        let bytes = p.try_to_vec().unwrap();
        // Truncated inside the URI.
        assert!(CreateAccountsArgs::deserialize(&mut &bytes[..100]).is_err());
        // Unknown routing ordinal fails closed.
        let routing_at = 4 + 1 + 4 + 1 + 4 + 300;
        let mut bad = bytes.clone();
        bad[routing_at] = 9;
        assert!(CreateAccountsArgs::deserialize(&mut bad.as_slice()).is_err());
    }
}
