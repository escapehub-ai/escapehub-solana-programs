/// Bonding curve math error variants.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MathError {
    ZeroAmount,
    Overflow,
    InsufficientReserve,
}

/// Calculate tokens received for a given SOL input amount.
///
/// Constant product formula:
///   k = virtual_sol_reserve * virtual_token_reserve
///   new_virtual_sol = virtual_sol_reserve + sol_amount
///   new_virtual_token = floor(k / new_virtual_sol) + 1
///   tokens_out = virtual_token_reserve - new_virtual_token
///
/// This matches Pump.fun style buy-side rounding, which protects the pool by
/// rounding against the buyer on the reserve side.
///
/// All arithmetic uses checked operations to prevent overflow.
pub fn calculate_buy_tokens(
    virtual_sol_reserve: u64,
    virtual_token_reserve: u64,
    sol_amount: u64,
) -> Result<u64, MathError> {
    if sol_amount == 0 {
        return Err(MathError::ZeroAmount);
    }

    // k = virtual_sol * virtual_token (use u128 to prevent overflow)
    let k = (virtual_sol_reserve as u128)
        .checked_mul(virtual_token_reserve as u128)
        .ok_or(MathError::Overflow)?;

    // new_virtual_sol = virtual_sol + sol_amount
    let new_virtual_sol = (virtual_sol_reserve as u128)
        .checked_add(sol_amount as u128)
        .ok_or(MathError::Overflow)?;

    // new_virtual_token = floor(k / new_virtual_sol) + 1
    let mut new_virtual_token = k
        .checked_div(new_virtual_sol)
        .ok_or(MathError::Overflow)?;
    if new_virtual_token < virtual_token_reserve as u128 {
        new_virtual_token = new_virtual_token
            .checked_add(1)
            .ok_or(MathError::Overflow)?;
    }

    // tokens_out = virtual_token - new_virtual_token
    let tokens_out = (virtual_token_reserve as u128)
        .checked_sub(new_virtual_token)
        .ok_or(MathError::InsufficientReserve)?;

    // Safe to cast back — tokens_out <= virtual_token_reserve which is u64
    Ok(tokens_out as u64)
}

/// Calculate SOL received for a given token input amount.
///
/// Reverse constant product formula:
///   k = virtual_sol_reserve * virtual_token_reserve
///   new_virtual_token = virtual_token_reserve + token_amount
///   new_virtual_sol = k / new_virtual_token
///   sol_out = virtual_sol_reserve - new_virtual_sol
///
/// All arithmetic uses checked operations to prevent overflow.
pub fn calculate_sell_sol(
    virtual_sol_reserve: u64,
    virtual_token_reserve: u64,
    token_amount: u64,
) -> Result<u64, MathError> {
    if token_amount == 0 {
        return Err(MathError::ZeroAmount);
    }

    // k = virtual_sol * virtual_token (use u128)
    let k = (virtual_sol_reserve as u128)
        .checked_mul(virtual_token_reserve as u128)
        .ok_or(MathError::Overflow)?;

    // new_virtual_token = virtual_token + token_amount
    let new_virtual_token = (virtual_token_reserve as u128)
        .checked_add(token_amount as u128)
        .ok_or(MathError::Overflow)?;

    // new_virtual_sol = k / new_virtual_token
    let new_virtual_sol = k
        .checked_div(new_virtual_token)
        .ok_or(MathError::Overflow)?;

    // sol_out = virtual_sol - new_virtual_sol
    let sol_out = (virtual_sol_reserve as u128)
        .checked_sub(new_virtual_sol)
        .ok_or(MathError::InsufficientReserve)?;

    Ok(sol_out as u64)
}

/// Inverse of `calculate_buy_tokens` — compute the EXACT SOL input
/// that produces a given `tokens_out` against the curve. Used by the
/// pump.fun-style clamp path: when a buyer's typed SOL would overshoot
/// the curve's remaining sellable inventory, we clamp `tokens_out` at
/// `real_token_reserves` and reverse this formula to compute the
/// minimal SOL the buyer must actually pay. The unused portion of
/// their typed SOL is refunded by under-debiting.
///
/// Derivation (inverse of constant product):
///   k = virtual_sol * virtual_token
///   new_virtual_token = virtual_token - tokens_out
///   new_virtual_sol = ceil(k / new_virtual_token)
///   sol_in = new_virtual_sol - virtual_sol
///
/// Rounds in protocol's favor (ceiling on new_virtual_sol) so the
/// buyer never gets free tokens due to integer truncation.
///
/// Returns `MathError::InsufficientReserve` if `tokens_out >= virtual_token`
/// (buyer cannot buy more tokens than the virtual reserve holds) or
/// `MathError::ZeroAmount` if `tokens_out == 0`.
pub fn calculate_sol_for_exact_tokens(
    virtual_sol_reserve: u64,
    virtual_token_reserve: u64,
    tokens_out: u64,
) -> Result<u64, MathError> {
    if tokens_out == 0 {
        return Err(MathError::ZeroAmount);
    }
    if tokens_out >= virtual_token_reserve {
        return Err(MathError::InsufficientReserve);
    }

    // k = virtual_sol * virtual_token (u128 to prevent overflow)
    let k = (virtual_sol_reserve as u128)
        .checked_mul(virtual_token_reserve as u128)
        .ok_or(MathError::Overflow)?;

    // new_virtual_token = virtual_token - tokens_out
    let new_virtual_token = (virtual_token_reserve as u128)
        .checked_sub(tokens_out as u128)
        .ok_or(MathError::Overflow)?;

    // Ceiling division: ceil(k / new_virtual_token) = (k + d - 1) / d
    let new_virtual_sol = k
        .checked_add(new_virtual_token.checked_sub(1).ok_or(MathError::Overflow)?)
        .ok_or(MathError::Overflow)?
        .checked_div(new_virtual_token)
        .ok_or(MathError::Overflow)?;

    // sol_in = new_virtual_sol - virtual_sol
    let sol_in = new_virtual_sol
        .checked_sub(virtual_sol_reserve as u128)
        .ok_or(MathError::Overflow)?;

    // Bounds check: must fit in u64 (real-world curves stay well below 2^64).
    if sol_in > u64::MAX as u128 {
        return Err(MathError::Overflow);
    }

    Ok(sol_in as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_amount_returns_error() {
        let result = calculate_buy_tokens(30_000_000_000, 1_000_000_000_000, 0);
        assert_eq!(result, Err(MathError::ZeroAmount));
    }

    #[test]
    fn test_basic_buy_calculation() {
        // 30 SOL virtual, 1T tokens virtual, buy 1 SOL
        // k = 30e9 * 1e12 = 30e21
        // new_sol = 31e9
        // new_token = floor(30e21 / 31e9) + 1 = 967_741_935_484
        // tokens_out = 1_000_000_000_000 - 967_741_935_484 = 32_258_064_516
        let result = calculate_buy_tokens(30_000_000_000, 1_000_000_000_000, 1_000_000_000);
        assert!(result.is_ok());
        let tokens = result.unwrap();
        assert_eq!(tokens, 32_258_064_516);
    }

    #[test]
    fn test_small_buy() {
        // Buy 0.001 SOL (1M lamports)
        let result = calculate_buy_tokens(30_000_000_000, 1_000_000_000_000, 1_000_000);
        assert!(result.is_ok());
        let tokens = result.unwrap();
        assert!(tokens > 0);
        // Should get roughly proportional tokens for small amount
        assert!(tokens < 1_000_000_000_000); // less than total supply
    }

    #[test]
    fn test_large_buy_reduces_output() {
        // Buying more SOL should give proportionally fewer tokens per SOL (curve)
        let small = calculate_buy_tokens(30_000_000_000, 1_000_000_000_000, 1_000_000_000).unwrap();
        let large = calculate_buy_tokens(30_000_000_000, 1_000_000_000_000, 10_000_000_000).unwrap();

        // 10x SOL should give less than 10x tokens (constant product curve)
        assert!(large < small * 10);
        assert!(large > small); // but still more tokens overall
    }

    #[test]
    fn test_tokens_out_never_exceeds_reserve() {
        // Even with massive input, tokens_out <= virtual_token_reserve
        let result = calculate_buy_tokens(30_000_000_000, 1_000_000_000_000, u64::MAX);
        assert!(result.is_ok());
        let tokens = result.unwrap();
        assert!(tokens <= 1_000_000_000_000);
    }

    // ---------- calculate_sell_sol tests ----------

    #[test]
    fn test_sell_zero_amount_returns_error() {
        let result = calculate_sell_sol(30_000_000_000, 1_000_000_000_000, 0);
        assert_eq!(result, Err(MathError::ZeroAmount));
    }

    #[test]
    fn test_basic_sell_calculation() {
        // After buying 1 SOL (net of fee) into 30 SOL virtual / 1T tokens:
        // virtual_sol = 30_990_000_000, virtual_token = 968_054_211_036
        // Sell back the tokens we got: 31_945_788_964
        // k = 30_990_000_000 * 968_054_211_036
        // new_token = 968_054_211_036 + 31_945_788_964 = 1_000_000_000_000
        // new_sol = k / 1_000_000_000_000
        // sol_out = 30_990_000_000 - new_sol
        // This should approximately return ~990_000_000 (the original SOL input minus rounding)
        let result = calculate_sell_sol(
            30_990_000_000,
            968_054_211_036,
            31_945_788_964,
        );
        assert!(result.is_ok());
        let sol_out = result.unwrap();
        // Should be close to 990_000_000 but slightly less due to integer rounding
        assert!(sol_out > 0);
        assert!(sol_out <= 990_000_000);
    }

    #[test]
    fn test_sell_small_amount() {
        // Sell a small number of tokens
        let result = calculate_sell_sol(30_000_000_000, 1_000_000_000_000, 1_000_000);
        assert!(result.is_ok());
        let sol_out = result.unwrap();
        assert!(sol_out > 0);
        assert!(sol_out < 30_000_000_000); // less than total virtual sol
    }

    #[test]
    fn test_sell_large_reduces_output_per_token() {
        // Selling more tokens gives proportionally less SOL per token (curve)
        let small = calculate_sell_sol(30_000_000_000, 1_000_000_000_000, 1_000_000_000).unwrap();
        let large = calculate_sell_sol(30_000_000_000, 1_000_000_000_000, 10_000_000_000).unwrap();

        // 10x tokens should give less than 10x SOL
        assert!(large < small * 10);
        assert!(large > small); // but still more SOL overall
    }

    #[test]
    fn test_sell_sol_out_never_exceeds_virtual_sol() {
        // Even with massive token input, sol_out <= virtual_sol_reserve
        let result = calculate_sell_sol(30_000_000_000, 1_000_000_000_000, u64::MAX);
        assert!(result.is_ok());
        let sol_out = result.unwrap();
        assert!(sol_out <= 30_000_000_000);
    }

    // ---------- calculate_sol_for_exact_tokens tests ----------

    #[test]
    fn test_exact_tokens_zero_returns_error() {
        let result = calculate_sol_for_exact_tokens(30_000_000_000, 1_000_000_000_000, 0);
        assert_eq!(result, Err(MathError::ZeroAmount));
    }

    #[test]
    fn test_exact_tokens_at_or_above_virtual_token_fails() {
        let result = calculate_sol_for_exact_tokens(30_000_000_000, 1_000_000_000_000, 1_000_000_000_000);
        assert_eq!(result, Err(MathError::InsufficientReserve));
        let result = calculate_sol_for_exact_tokens(30_000_000_000, 1_000_000_000_000, 1_000_000_000_001);
        assert_eq!(result, Err(MathError::InsufficientReserve));
    }

    #[test]
    fn test_exact_tokens_inverse_consistency() {
        // calculate_buy_tokens(virtual_sol, virtual_token, sol_in) → tokens_out
        // calculate_sol_for_exact_tokens(virtual_sol, virtual_token, tokens_out) → sol_in'
        // Inverse must satisfy: sol_in' >= sol_in - 1 (ceiling rounds up by at most 1)
        // and sol_in' <= sol_in (the inverse should not exceed the original).
        // Together: sol_in' is in {sol_in - 1, sol_in} typically.
        let virtual_sol = 30_000_000_000u64;
        let virtual_token = 1_000_000_000_000u64;
        for sol_in in [1_000_000u64, 100_000_000, 1_000_000_000, 10_000_000_000] {
            let tokens_out = calculate_buy_tokens(virtual_sol, virtual_token, sol_in).unwrap();
            if tokens_out == 0 {
                continue;
            }
            let sol_in_inverse =
                calculate_sol_for_exact_tokens(virtual_sol, virtual_token, tokens_out).unwrap();
            // Inverse rounds in protocol's favor: sol_in_inverse >= what was
            // actually charged for those tokens, but should not exceed sol_in
            // by more than rounding error.
            assert!(
                sol_in_inverse <= sol_in,
                "sol_in_inverse {} > sol_in {} for tokens_out {}",
                sol_in_inverse,
                sol_in,
                tokens_out
            );
            // Sanity: re-running calculate_buy_tokens with sol_in_inverse must
            // yield at least the same tokens_out (otherwise we'd undercharge).
            let tokens_check =
                calculate_buy_tokens(virtual_sol, virtual_token, sol_in_inverse).unwrap();
            assert!(
                tokens_check >= tokens_out,
                "tokens_check {} < tokens_out {} for sol_in_inverse {}",
                tokens_check,
                tokens_out,
                sol_in_inverse
            );
        }
    }

    #[test]
    fn test_exact_tokens_basic() {
        // From pump.fun-style: 30 SOL virtual, 1.073B virtual tokens.
        // Buying 793.1M tokens (curve sellable exhaustion) should require ~85 SOL.
        let virtual_sol = 30_000_000_000u64;
        let virtual_token = 1_073_000_000_000_000u64;
        let tokens_out = 793_100_000_000_000u64;
        let sol_in = calculate_sol_for_exact_tokens(virtual_sol, virtual_token, tokens_out).unwrap();
        // Expected ~85 SOL = 85_000_000_000 lamports
        // Exact: k = 30e9 × 1.073e15 = 3.219e25
        //        new_virtual_token = 1.073e15 - 7.931e14 = 2.799e14
        //        new_virtual_sol = ceil(3.219e25 / 2.799e14) = ~115e9
        //        sol_in = 115e9 - 30e9 = ~85e9 lamports
        assert!(sol_in >= 84_900_000_000 && sol_in <= 85_100_000_000,
            "sol_in {} not in expected ~85 SOL range", sol_in);
    }

    #[test]
    fn test_buy_sell_round_trip_consistency() {
        // Buy tokens, then sell them back — should get approximately the same SOL
        let virtual_sol: u64 = 30_000_000_000;
        let virtual_token: u64 = 1_000_000_000_000;
        let sol_in: u64 = 1_000_000_000;

        let tokens = calculate_buy_tokens(virtual_sol, virtual_token, sol_in).unwrap();

        // After buy: new_virtual_sol = virtual_sol + sol_in, new_virtual_token = virtual_token - tokens
        let new_virtual_sol = virtual_sol + sol_in;
        let new_virtual_token = virtual_token - tokens;

        let sol_out = calculate_sell_sol(new_virtual_sol, new_virtual_token, tokens).unwrap();

        // Due to integer division rounding, sol_out <= sol_in
        assert!(sol_out <= sol_in);
        // But should be very close (within 1 lamport for reasonable amounts)
        assert!(sol_in - sol_out <= 1);
    }
}
