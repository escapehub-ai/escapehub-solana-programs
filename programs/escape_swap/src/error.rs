/// Errors of the EscapeSwap program.
use anchor_lang::prelude::*;

#[error_code]
pub enum ErrorCode {
    // ---- Curve math ----
    #[msg("Pool reserve is empty")]
    EmptySupply,
    #[msg("Exceeds desired slippage limit")]
    ExceededSlippage,
    #[msg("Swap results in zero trading tokens")]
    ZeroTradingTokens,
    #[msg("Input and output vaults must be the pool's two vaults")]
    InvalidVault,
    #[msg("Initial LP amount is zero")]
    InitLpAmountTooLess,
    #[msg("Math overflow")]
    MathOverflow,

    // ---- GlobalConfig market-cap fee table / protocol-treasury list ----
    #[msg("Fee tier list must contain at least one tier")]
    EmptyFeeTiers,
    #[msg("Fee tier list exceeds the program-allocated maximum")]
    TooManyFeeTiers,
    #[msg("First fee tier must start at market cap 0")]
    FeeTierFirstLowerNotZero,
    #[msg("Last fee tier must extend to u64::MAX")]
    FeeTierLastUpperNotMax,
    #[msg("Fee tier lower bound must be strictly less than its upper bound")]
    FeeTierLowerNotBelowUpper,
    #[msg("Fee tiers must be contiguous and sorted ascending")]
    FeeTierNotContiguous,
    #[msg("Fee tier creator + protocol + lp exceeds the 1.8% maximum")]
    FeeTierCbpsSumExceedsCap,
    #[msg("Protocol treasury list must contain at least one entry")]
    EmptyProtocolTreasuries,
    #[msg("Protocol treasury list exceeds the program-allocated maximum")]
    TooManyProtocolTreasuries,
    #[msg("Protocol treasury list contains a duplicate entry")]
    DuplicateProtocolTreasury,
    #[msg("Protocol treasury list contains the default (all-zero) address")]
    DefaultProtocolTreasury,
    #[msg("Signer is not the program upgrade authority or program is not upgradeable")]
    NotProgramUpgradeAuthority,

    // ---- initialize_canonical_pool (atomic graduation; Token-2022 base, wSOL quote) ----
    #[msg("Caller authority is not the escape_curve bonding-curve PDA for the supplied base mint")]
    CallerNotBondingCurvePda,
    #[msg("curve_vault is not the escape_curve ['curve-vault', base_mint] PDA")]
    CurveVaultPdaMismatch,
    #[msg("curve_vault must be owned by the System Program to be a valid rent payer")]
    CurveVaultNotSystemOwned,
    #[msg("Quote mint must be wrapped SOL")]
    QuoteMintMismatch,
    #[msg("Base mint must be a Token-2022 mint")]
    BaseMintNotToken2022,
    #[msg("Base mint carries a Token-2022 extension outside the metadata-only allowlist")]
    UnsupportedTokenExtension,
    #[msg("Base mint is missing the required Token-2022 MetadataPointer extension")]
    MissingMetadataPointer,
    #[msg("Base mint is missing the required Token-2022 TokenMetadata extension")]
    MissingTokenMetadata,
    #[msg("Base mint MetadataPointer must self-point to the mint")]
    MetadataPointerNotSelfPointing,
    #[msg("Base mint still has a mint, freeze, metadata-pointer or metadata-update authority")]
    BaseMintAuthorityNotRevoked,
    #[msg("Base mint's owning program does not match the threaded base_token_program")]
    BaseMintProgramMismatch,
    #[msg("Quote mint's owning program does not match the threaded quote_token_program")]
    QuoteMintProgramMismatch,
    #[msg("Initial pool reserves must be non-zero on both sides")]
    InitialReservesZero,
    #[msg("LP mint supply is non-zero after the atomic graduation burn")]
    LpSupplyNonZero,
    #[msg("LP mint authority was not closed to None after the atomic graduation burn")]
    LpMintAuthorityNotClosed,
    #[msg("LP freeze authority was not closed to None after the atomic graduation burn")]
    LpFreezeAuthorityNotClosed,

    // ---- Swaps (fee tiers, treasury allowlist, global stop) ----
    #[msg("EscapeHub Solana trading is globally paused")]
    GloballyPaused,
    #[msg("curve_global_config is not escape_curve's GlobalConfig PDA")]
    CurveGlobalConfigMismatch,
    #[msg("curve_global_config data is not a valid escape_curve GlobalConfig")]
    InvalidCurveGlobalConfig,
    #[msg("Pool was not created via initialize_canonical_pool")]
    PoolNotCanonical,
    #[msg("Base mint must be the non-quote side of the canonical pool")]
    InvalidBaseMint,
    #[msg("Pool reserves are empty; tier resolution requires both sides non-zero")]
    EmptyPoolReserves,
    #[msg("Base mint supply is zero; tier resolution requires a non-zero supply")]
    EmptyBaseMintSupply,
    #[msg("No fee tier matched the computed market cap (GlobalConfig invariant violated)")]
    NoMatchingTier,
    #[msg("input_token_mint / input_token_account / input_vault owner does not match the threaded input_token_program")]
    InputTokenProgramMismatch,
    #[msg("output_token_mint / output_token_account / output_vault owner does not match the threaded output_token_program")]
    OutputTokenProgramMismatch,
    #[msg("protocol_fee_destination_ata mint must be wrapped SOL")]
    ProtocolFeeDestinationMintMismatch,
    #[msg("protocol_fee_destination_ata owner is not in GlobalConfig.protocol_treasuries allowlist")]
    ProtocolTreasuryNotAllowlisted,
    #[msg("protocol_fee_destination_ata owning program does not match the direction-resolved quote_token_program")]
    ProtocolFeeDestinationTokenProgramMismatch,
    #[msg("Curve result fee field non-zero where EscapeSwap requires zero (fund_fee always 0; creator_fee 0 on sells where it is computed off-curve)")]
    UnexpectedCurveResultFee,
    #[msg("creator_fee_transient_wsol mint must be wrapped SOL; the carved creator fee is unwrapped to native SOL through it")]
    CreatorFeeTransientMintMismatch,
    #[msg("creator_fee_transient_wsol must be owned (token-account authority) by the swapper so close_account credits the carved fee back as native SOL")]
    CreatorFeeTransientOwnerMismatch,
    #[msg("creator_fee_transient_wsol owning token program must match the direction-resolved quote token program")]
    CreatorFeeTransientTokenProgramMismatch,
    #[msg("creator_fee_transient_wsol must be a fresh zero-balance account; close_account must only ever unwrap the carved fee, never pre-existing swapper wSOL")]
    CreatorFeeTransientNotEmpty,
    #[msg("creator_fee_transient_wsol must not be the swapper's canonical wSOL ATA; it is closed per trade, so pass a fresh ephemeral account")]
    CreatorFeeTransientIsCanonicalAta,

    // ---- Admin (fee tiers, two-step admin transfer, treasury list) ----
    #[msg("Signer is not the GlobalConfig admin")]
    NotAdmin,
    #[msg("No admin transfer is pending")]
    NoPendingAdmin,
    #[msg("Signer is not the pending GlobalConfig admin")]
    NotPendingAdmin,

    // ---- Stored accounts ----
    #[msg("Account data is not the exact size of its account type")]
    AccountSizeMismatch,

    // ---- The swap's named trader ----
    #[msg("The trader named after the swap's accounts must be a writable signer of the transaction")]
    TraderMustBeWritableSigner,
    #[msg("A named trader must be followed by the instructions sysvar")]
    TraderNeedsInstructionsSysvar,
    #[msg("The named trader must sign the transaction itself: the executing top-level instruction must list it as a signer")]
    TraderMustSignTheTransaction,
}
