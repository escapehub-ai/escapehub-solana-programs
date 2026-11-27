use anchor_lang::prelude::*;

/// escape_fee errors. Anchor numbers them `6000 + index` in declaration order;
/// the full table is pinned by `tests::error_codes_are_pinned`, because
/// off-chain code matches codes by number.
#[error_code]
pub enum EscapeFeeError {
    #[msg("Unauthorized — caller is not the authority")]
    Unauthorized,

    #[msg("Math overflow")]
    MathOverflow,

    #[msg("Too many allocations — maximum is 10")]
    TooManyAllocations,

    #[msg("Allocations cannot be empty")]
    EmptyAllocations,

    #[msg("Allocation shares must sum to exactly 10000 basis points")]
    AllocationsMustSumTo10000,

    #[msg("Duplicate recipient in allocations")]
    DuplicateRecipient,

    #[msg("Zero share is not allowed")]
    ZeroShareNotAllowed,

    #[msg("Caller is not an allocation recipient")]
    NotAnAllocationRecipient,

    #[msg("Nothing to claim — all entitled fees already claimed")]
    NothingToClaim,

    #[msg("Amount must be greater than zero")]
    ZeroAmount,

    #[msg("Vault balance insufficient for remaining claims")]
    InsufficientVaultBalance,

    #[msg("Caller is not authorized for this operation")]
    UnauthorizedCaller,

    #[msg("Caller is not one of the two programs fixed at deployment (escape_curve, escape_swap)")]
    CallerNotAllowlisted,

    #[msg("Instruction must be invoked via CPI")]
    NotACpi,

    #[msg("Routing is Cashback — sharing operation rejected")]
    RoutingIsCashback,

    #[msg("Supplied accounts do not match the routing variant")]
    RoutingAccountsMismatch,

    #[msg("Sharing allocations are frozen and immutable")]
    SharingFrozen,

    #[msg("Declared deposit source does not match the caller's fixed source")]
    SourceCallerMismatch,

    #[msg("A leaver-payout recipient account is not writable")]
    RecipientNotWritable,

    #[msg("Signer is not the program upgrade authority")]
    NotProgramUpgradeAuthority,

    #[msg("creator_fee_destination is not owned by the expected program")]
    InvalidFeeDestinationOwner,

    #[msg("creator_fee_destination does not match the PDA derived for the routing mode")]
    FeeDestinationPdaMismatch,

    #[msg("creator_fee_destination has the wrong size/discriminator/state for the routing mode")]
    FeeDestinationTypeMismatch,

    /// Mirrors the EVM FeeSplitter's zero-address guard.
    #[msg("Allocation recipient must not be the zero/system pubkey — credited fees would be permanently unclaimable")]
    ZeroRecipient,

    #[msg("Coin creator must not be the default (all-zero) address")]
    InvalidCreator,

    #[msg("Account data is not the exact size of its account type")]
    AccountSizeMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;
    use EscapeFeeError::*;

    #[test]
    fn error_codes_are_pinned() {
        let table = [
            (Unauthorized, 6000),
            (MathOverflow, 6001),
            (TooManyAllocations, 6002),
            (EmptyAllocations, 6003),
            (AllocationsMustSumTo10000, 6004),
            (DuplicateRecipient, 6005),
            (ZeroShareNotAllowed, 6006),
            (NotAnAllocationRecipient, 6007),
            (NothingToClaim, 6008),
            (ZeroAmount, 6009),
            (InsufficientVaultBalance, 6010),
            (UnauthorizedCaller, 6011),
            (CallerNotAllowlisted, 6012),
            (NotACpi, 6013),
            (RoutingIsCashback, 6014),
            (RoutingAccountsMismatch, 6015),
            (SharingFrozen, 6016),
            (SourceCallerMismatch, 6017),
            (RecipientNotWritable, 6018),
            (NotProgramUpgradeAuthority, 6019),
            (InvalidFeeDestinationOwner, 6020),
            (FeeDestinationPdaMismatch, 6021),
            (FeeDestinationTypeMismatch, 6022),
            (ZeroRecipient, 6023),
            (InvalidCreator, 6024),
            (AccountSizeMismatch, 6025),
        ];
        for (error, code) in table {
            let name = error.name();
            assert_eq!(u32::from(error), code, "{name}");
        }
    }
}
