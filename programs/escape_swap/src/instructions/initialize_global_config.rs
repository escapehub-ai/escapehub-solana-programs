use crate::error::ErrorCode;
use crate::program::EscapeSwap;
use crate::states::*;
use anchor_lang::prelude::*;
use anchor_lang::Discriminator;

/// Parameters for [`initialize_global_config`].
///
/// The PDA can only be created once because its seeds are fixed at
/// `[b"swap_config"]`; every subsequent call to this instruction fails
/// inside Anchor's `init` with `AccountAlreadyInUse`. After init the admin
/// surface (`instructions::admin`, `update_fee_tiers`) mutates the admin,
/// fee-table and treasury fields.
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct InitializeGlobalConfigParams {
    /// Initial market-cap-indexed fee table. Validated against
    /// [`validate_fee_tiers`] (incl. the 1.8% per-tier maximum); rejected
    /// at init if malformed.
    pub fee_tiers: Vec<FeeTier>,
    /// Initial protocol-treasury wallet allowlist. Validated
    /// against [`validate_protocol_treasuries`]; rejected at init if
    /// empty, oversized, containing duplicates or the default address.
    pub protocol_treasuries: Vec<Pubkey>,
}

#[derive(Accounts)]
pub struct InitializeGlobalConfig<'info> {
    /// Program upgrade authority. Becomes the initial `admin` on the
    /// PDA (the initial admin is the canonical program
    /// deployer; subsequent rotation goes through the two-step
    /// `propose_admin` / `accept_admin` flow).
    ///
    /// The deployer is verified to equal the BPF Loader Upgradeable
    /// upgrade authority for this program via the `program` /
    /// `program_data` constraints below. This closes the
    /// first-caller-wins front-running window that Anchor's `init`
    /// alone would leave open: without this gate, any wallet that
    /// observed the legitimate deployer's pending init tx could race
    /// a competing init in front of it and permanently capture the
    /// admin role on the program-wide PDA.
    #[account(mut)]
    pub deployer: Signer<'info>,

    /// The single program-wide [`GlobalConfig`] PDA (fee table, treasuries, admin).
    ///
    /// Allocated to the [`InitSpace`]-derived maximum so the admin
    /// `update_fee_tiers` / `update_protocol_treasuries` / `propose_admin`
    /// writes can grow the stored vectors up to [`MAX_FEE_TIERS`] /
    /// [`MAX_PROTOCOL_TREASURIES`] and set `pending_admin` without
    /// reallocation.
    #[account(
        init,
        payer = deployer,
        space = 8 + GlobalConfig::INIT_SPACE,
        seeds = [GLOBAL_CONFIG_SEED.as_bytes()],
        bump,
    )]
    pub global_config: Account<'info, GlobalConfig>,

    /// EscapeSwap program executable account. Anchor's
    /// [`Program<'info, EscapeSwap>`] wrapper validates the passed
    /// account address against `crate::ID`, ensuring we cannot be
    /// tricked into linking some other program's `ProgramData` to
    /// authorize init here. The `programdata_address` constraint then
    /// ties this executable to the `program_data` account below. It is
    /// also the target of the `GlobalConfigInitializedEvent` self-CPI.
    #[account(
        constraint = program.programdata_address()?
            == Some(program_data.key())
            @ ErrorCode::NotProgramUpgradeAuthority,
    )]
    pub program: Program<'info, EscapeSwap>,

    /// BPF Loader Upgradeable `ProgramData` for this program. Holds the
    /// current upgrade-authority pubkey, which must equal `deployer`.
    /// With the upgrade authority revoked (`None`) this fails closed: the
    /// GlobalConfig is installed while the program is still upgradeable.
    #[account(
        constraint = program_data.upgrade_authority_address
            == Some(deployer.key())
            @ ErrorCode::NotProgramUpgradeAuthority,
    )]
    pub program_data: Account<'info, ProgramData>,

    pub system_program: Program<'info, System>,

    /// CHECK: SAFETY — this program's `__event_authority` PDA, seeds-verified;
    /// signs the self-CPI event (`crate::evcpi`). Declared explicitly (not via
    /// `#[event_cpi]`) because `program` above already is the self-CPI target.
    #[account(seeds = [crate::evcpi::EVENT_AUTHORITY_SEED], bump)]
    pub event_authority: UncheckedAccount<'info>,
}

pub fn initialize_global_config(
    ctx: Context<InitializeGlobalConfig>,
    params: InitializeGlobalConfigParams,
) -> Result<()> {
    validate_fee_tiers(&params.fee_tiers)?;
    validate_protocol_treasuries(&params.protocol_treasuries)?;

    let cfg = &mut ctx.accounts.global_config;
    cfg.admin = ctx.accounts.deployer.key();
    cfg.curve_global_config = derive_curve_global_config();
    cfg.bump = ctx.bumps.global_config;
    cfg.pending_admin = None;
    cfg.fee_tiers = params.fee_tiers;
    cfg.protocol_treasuries = params.protocol_treasuries;

    // Serialized from a borrowed mirror: the table and list exist once on the
    // heap.
    crate::evcpi::emit_event_cpi_as(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        GlobalConfigInitializedEvent::DISCRIMINATOR,
        &GlobalConfigInitializedRef {
            admin: &cfg.admin,
            curve_global_config: &cfg.curve_global_config,
            fee_tiers: &cfg.fee_tiers,
            protocol_treasuries: &cfg.protocol_treasuries,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}
