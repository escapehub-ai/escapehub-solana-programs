//! The Uniswap invariant: constant-product (x · y = k) swaps.

use crate::utils::CheckedCeilDiv;

/// Constant-product curve math.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConstantProductCurve;

impl ConstantProductCurve {
    /// Output for `input_amount` of the input token (fees already removed):
    /// `delta_y = (delta_x · y) / (x + delta_x)`, floored. `None` on overflow or
    /// an empty pool (`x + delta_x == 0`).
    pub fn swap_base_input_without_fees(
        input_amount: u128,
        input_vault_amount: u128,
        output_vault_amount: u128,
    ) -> Option<u128> {
        let numerator = input_amount.checked_mul(output_vault_amount)?;
        let denominator = input_vault_amount.checked_add(input_amount)?;
        numerator.checked_div(denominator)
    }

    /// Input (fees excluded) that buys exactly `output_amount` of the output
    /// token: `delta_x = (x · delta_y) / (y − delta_y)`, rounded up. `None` on
    /// overflow or when `output_amount` is at or above the output reserve.
    pub fn swap_base_output_without_fees(
        output_amount: u128,
        input_vault_amount: u128,
        output_vault_amount: u128,
    ) -> Option<u128> {
        let numerator = input_vault_amount.checked_mul(output_amount)?;
        let denominator = output_vault_amount.checked_sub(output_amount)?;
        numerator.checked_ceil_div(denominator)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::curve::calculator::test::check_curve_value_from_swap,
        proptest::prelude::*,
    };

    fn test_truncation(
        source_amount: u128,
        swap_source_amount: u128,
        swap_destination_amount: u128,
        expected_source_amount_swapped: u128,
        expected_destination_amount_swapped: u128,
    ) {
        let invariant = swap_source_amount * swap_destination_amount;
        let destination_amount_swapped = ConstantProductCurve::swap_base_input_without_fees(
            source_amount,
            swap_source_amount,
            swap_destination_amount,
        )
        .unwrap();
        assert_eq!(source_amount, expected_source_amount_swapped);
        assert_eq!(
            destination_amount_swapped,
            expected_destination_amount_swapped
        );
        let new_invariant = (swap_source_amount + source_amount)
            * (swap_destination_amount - destination_amount_swapped);
        assert!(new_invariant >= invariant);
    }

    #[test]
    fn constant_product_swap_rounding() {
        let tests: &[(u128, u128, u128, u128, u128)] = &[
            // spot: 10 * 70b / ~4m = 174,999.99
            (10, 4_000_000, 70_000_000_000, 10, 174_999),
            // spot: 20 * 1 / 3.000 = 6.6667 (source can be 18 to get 6 dest.)
            (20, 30_000 - 20, 10_000, 20, 6),
            // spot: 19 * 1 / 2.999 = 6.3334 (source can be 18 to get 6 dest.)
            (19, 30_000 - 20, 10_000, 19, 6),
            // spot: 18 * 1 / 2.999 = 6.0001
            (18, 30_000 - 20, 10_000, 18, 6),
            // spot: 10 * 3 / 2.0010 = 14.99
            (10, 20_000, 30_000, 10, 14),
            // spot: 10 * 3 / 2.0001 = 14.999
            (10, 20_000 - 9, 30_000, 10, 14),
            // spot: 10 * 3 / 2.0000 = 15
            (10, 20_000 - 10, 30_000, 10, 15),
            // spot: 100 * 3 / 6.001 = 49.99 (source can be 99 to get 49 dest.)
            (100, 60_000, 30_000, 100, 49),
            // spot: 99 * 3 / 6.001 = 49.49
            (99, 60_000, 30_000, 99, 49),
            // spot: 98 * 3 / 6.001 = 48.99 (source can be 97 to get 48 dest.)
            (98, 60_000, 30_000, 98, 48),
        ];
        for (
            source_amount,
            swap_source_amount,
            swap_destination_amount,
            expected_source_amount,
            expected_destination_amount,
        ) in tests.iter()
        {
            test_truncation(
                *source_amount,
                *swap_source_amount,
                *swap_destination_amount,
                *expected_source_amount,
                *expected_destination_amount,
            );
        }
    }

    /// Degenerate inputs fail closed (`None`) instead of panicking.
    #[test]
    fn degenerate_inputs_return_none() {
        // Empty pool on the input side with a zero input: 0 / 0.
        assert_eq!(ConstantProductCurve::swap_base_input_without_fees(0, 0, 10), None);
        // Overflowing numerator.
        assert_eq!(
            ConstantProductCurve::swap_base_input_without_fees(u128::MAX, 1, 2),
            None
        );
        // Exact output at or above the output reserve.
        assert_eq!(ConstantProductCurve::swap_base_output_without_fees(10, 5, 10), None);
        assert_eq!(ConstantProductCurve::swap_base_output_without_fees(11, 5, 10), None);
        assert_eq!(
            ConstantProductCurve::swap_base_output_without_fees(9, 5, 10),
            Some(45)
        );
    }

    proptest! {
        #[test]
        fn curve_value_does_not_decrease_from_swap(
            source_token_amount in 1..u64::MAX,
            swap_source_amount in 1..u64::MAX,
            swap_destination_amount in 1..u64::MAX,
        ) {
            check_curve_value_from_swap(
                source_token_amount as u128,
                swap_source_amount as u128,
                swap_destination_amount as u128,
            );
        }
    }
}
