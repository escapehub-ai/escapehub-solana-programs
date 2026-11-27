use anchor_lang::prelude::*;

/// escape_curve errors. Anchor numbers them `6000 + index` in declaration
/// order; the full table is pinned by `tests::error_codes_are_pinned`, because
/// off-chain code matches several codes by number.
#[error_code]
pub enum EscapeCurveError {
    // --- Auth & Access ---
    #[msg("Unauthorized — caller is not the authority")]
    Unauthorized,
    #[msg("Caller is not the program upgrade authority")]
    NotProgramUpgradeAuthority,

    // --- Input Validation ---
    #[msg("Amount must be greater than zero")]
    ZeroAmount,
    #[msg("Invalid token decimals — must be between 0 and 9")]
    InvalidTokenDecimals,
    #[msg("Token name exceeds maximum length of 32 characters")]
    NameTooLong,
    #[msg("Token symbol exceeds maximum length of 10 characters")]
    SymbolTooLong,
    #[msg("Token name must not be empty")]
    NameEmpty,
    #[msg("Token symbol must not be empty")]
    SymbolEmpty,
    #[msg("Invalid token mint — does not match bonding curve")]
    InvalidTokenMint,
    #[msg("Invalid WSOL mint address")]
    InvalidWsolMint,
    #[msg("Invalid mint PDA — does not match the address derived from (creator, nonce, bump)")]
    InvalidMintPda,
    #[msg("Mint address does not end in the required `hub` suffix")]
    MintSuffixNotHub,

    // --- Protocol treasuries (the protocol-fee recipient allowlist) ---
    #[msg("Protocol treasury list must not be empty")]
    EmptyProtocolTreasuries,
    #[msg("Protocol treasury list exceeds the maximum allowed entries")]
    TooManyProtocolTreasuries,
    #[msg("Duplicate protocol treasury in the list")]
    DuplicateProtocolTreasury,
    #[msg("Protocol treasury list must not contain the default (all-zero) address")]
    DefaultProtocolTreasury,
    #[msg("Protocol fee recipient is not in the treasury allowlist")]
    ProtocolTreasuryNotAllowlisted,

    // --- Insufficient Funds ---
    #[msg("Insufficient funds in reserve")]
    InsufficientFunds,
    #[msg("Insufficient liquidity for this trade")]
    InsufficientLiquidity,

    // --- Slippage ---
    #[msg("Slippage tolerance exceeded — output less than minimum")]
    SlippageExceeded,

    // --- Global stop ---
    #[msg("Creation and trading are paused")]
    Paused,

    // --- Graduation (atomic, inside the curve-completing buy) ---
    #[msg("Token has already graduated")]
    AlreadyGraduated,
    #[msg("Graduation invariant violated — token_vault balance is below lp_reserve_tokens")]
    GraduationInvariant,

    // --- Math ---
    #[msg("Math overflow in calculation")]
    MathOverflow,

    // --- Config ---
    #[msg("Invalid config — the curve parameters cannot launch a tradable, graduating coin")]
    InvalidConfig,

    // --- Whitelist (optional bonding-curve buy whitelist) ---
    #[msg("Buyer is not on this coin's whitelist")]
    NotWhitelisted,
    #[msg("Whitelist account state is inconsistent with the requested operation")]
    WhitelistModeInvalid,
    #[msg("Whitelist account is required for a gated buy but was not provided")]
    MissingWhitelistAccount,
    #[msg("Whitelist is already open to the public — the transition is one-way")]
    WhitelistAlreadyPublic,
    #[msg("Whitelist cannot be closed while it is still gating buys")]
    WhitelistNotClosable,

    // --- Custody ---
    #[msg("Token vault is not the curve's canonical Token-2022 reserve account")]
    InvalidTokenVault,
    #[msg("curve_vault does not hold its rent floor above the tracked reserve")]
    CurveVaultFloorMissing,

    // --- Deployment gate ---
    #[msg("The EscapeSwap or escape_fee configuration this curve requires is missing or names another program")]
    StackNotReady,

    // --- Staged launch (create_staged_and_buy) ---
    #[msg("Coin creator must not be the default (all-zero) address")]
    InvalidCreator,
    #[msg("Token mint is not the staged mint of this creator, these launch details and this nonce")]
    InvalidStagedMint,
    #[msg("No Ed25519 creator-signature instruction follows this instruction in the transaction")]
    CreatorSignatureMissing,
    #[msg("The creator-signature instruction is not in the canonical single-signature layout")]
    CreatorSignatureMalformed,
    #[msg("The creator signature is not signed by the coin's creator")]
    CreatorSignatureWrongSigner,
    #[msg("The creator signature does not sign this launch's exact message")]
    CreatorSignatureMismatch,

    // --- Stored accounts ---
    #[msg("Account data is not the exact size of its account type")]
    AccountSizeMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;
    use EscapeCurveError::*;

    #[test]
    fn error_codes_are_pinned() {
        let table = [
            (Unauthorized, 6000),
            (NotProgramUpgradeAuthority, 6001),
            (ZeroAmount, 6002),
            (InvalidTokenDecimals, 6003),
            (NameTooLong, 6004),
            (SymbolTooLong, 6005),
            (NameEmpty, 6006),
            (SymbolEmpty, 6007),
            (InvalidTokenMint, 6008),
            (InvalidWsolMint, 6009),
            (InvalidMintPda, 6010),
            (MintSuffixNotHub, 6011),
            (EmptyProtocolTreasuries, 6012),
            (TooManyProtocolTreasuries, 6013),
            (DuplicateProtocolTreasury, 6014),
            (DefaultProtocolTreasury, 6015),
            (ProtocolTreasuryNotAllowlisted, 6016),
            (InsufficientFunds, 6017),
            (InsufficientLiquidity, 6018),
            (SlippageExceeded, 6019),
            (Paused, 6020),
            (AlreadyGraduated, 6021),
            (GraduationInvariant, 6022),
            (MathOverflow, 6023),
            (InvalidConfig, 6024),
            (NotWhitelisted, 6025),
            (WhitelistModeInvalid, 6026),
            (MissingWhitelistAccount, 6027),
            (WhitelistAlreadyPublic, 6028),
            (WhitelistNotClosable, 6029),
            (InvalidTokenVault, 6030),
            (CurveVaultFloorMissing, 6031),
            (StackNotReady, 6032),
            (InvalidCreator, 6033),
            (InvalidStagedMint, 6034),
            (CreatorSignatureMissing, 6035),
            (CreatorSignatureMalformed, 6036),
            (CreatorSignatureWrongSigner, 6037),
            (CreatorSignatureMismatch, 6038),
            (AccountSizeMismatch, 6039),
        ];
        for (error, code) in table {
            let name = error.name();
            assert_eq!(u32::from(error), code, "{name}");
        }
    }
}
