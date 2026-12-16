//! Swap-fee regression fences for the tier → Raydium-rate → curve pipeline:
//!
//! * the locked launch fee-tier table produces results byte-identical to the
//!   pre-guard curve math (a digest over a buy/sell × exact-in/exact-out ×
//!   amount × pool grid, plus explicit golden samples);
//! * an `lp_fee_cbps = 0` tier is technically valid: buys, sells, exact-in and
//!   exact-out all execute (no zero-denominator revert in `split_creator_fee`)
//!   and conserve every unit.
#![cfg(test)]

use crate::curve::calculator::{CurveCalculator, SwapResult};
use crate::curve::fees::Fees;
use crate::states::FeeTier;

/// The launch market-cap fee-tier table (SOL bands), in centibps.
fn launch_tiers() -> Vec<FeeTier> {
    const SOL: u64 = 1_000_000_000;
    let rows: &[(u64, u64, u32, u32, u32)] = &[
        (0, 420, 5_000, 5_000, 2_000),
        (420, 1_470, 9_500, 500, 2_000),
        (1_470, 2_460, 9_000, 500, 2_000),
        (2_460, 3_440, 8_500, 500, 2_000),
        (3_440, 4_420, 8_000, 500, 2_000),
        (4_420, 9_820, 7_500, 500, 2_000),
        (9_820, 14_740, 7_000, 500, 2_000),
        (14_740, 19_650, 6_500, 500, 2_000),
        (19_650, 24_560, 6_000, 500, 2_000),
        (24_560, 29_470, 5_500, 500, 2_000),
        (29_470, 34_380, 5_000, 500, 2_000),
        (34_380, 39_300, 4_500, 500, 2_000),
        (39_300, 44_210, 4_000, 500, 2_000),
        (44_210, 49_120, 3_500, 500, 2_000),
        (49_120, 54_030, 3_000, 500, 2_000),
        (54_030, 58_940, 2_750, 500, 2_000),
        (58_940, 63_860, 2_500, 500, 2_000),
        (63_860, 68_770, 2_250, 500, 2_000),
        (68_770, 73_681, 2_000, 500, 2_000),
        (73_681, 78_590, 1_750, 500, 2_000),
        (78_590, 83_500, 1_500, 500, 2_000),
        (83_500, 88_400, 1_250, 500, 2_000),
        (88_400, 93_330, 1_000, 500, 2_000),
        (93_330, 98_240, 750, 500, 2_000),
        (98_240, 0, 500, 500, 2_000),
    ];
    rows.iter()
        .map(|(lo, hi, c, p, l)| tier(lo * SOL, if *hi == 0 { u64::MAX } else { hi * SOL }, *c, *p, *l))
        .collect()
}

fn tier(lower: u64, upper: u64, creator: u32, protocol: u32, lp: u32) -> FeeTier {
    FeeTier {
        market_cap_lower_quote_units: lower,
        market_cap_upper_quote_units: upper,
        creator_fee_cbps: creator,
        protocol_fee_cbps: protocol,
        lp_fee_cbps: lp,
    }
}

/// (base_reserve, quote_reserve): the graduation seed of a launch coin and a
/// deeper pool.
const POOLS: &[(u128, u128)] = &[(206_900_000_000_000, 84_996_077_897), (100_000_000_000_000, 500_000_000_000)];
const AMOUNTS: &[u128] = &[1, 7, 1_000, 123_457, 10_000_000, 1_000_000_000, 85_000_000_000];

fn encode(r: &Option<SwapResult>) -> Vec<u8> {
    match r {
        None => b"none".to_vec(),
        Some(r) => [
            r.new_input_vault_amount,
            r.new_output_vault_amount,
            r.input_amount,
            r.output_amount,
            r.trade_fee,
            r.protocol_fee,
            r.fund_fee,
            r.creator_fee,
        ]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect(),
    }
}

/// FNV-1a over length-framed chunks — a stable, dependency-free fingerprint.
fn fingerprint(chunks: &[Vec<u8>]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for c in chunks {
        for b in c.iter().chain(&(c.len() as u64).to_le_bytes()) {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h
}

/// Every (tier, direction, pool, amount, creator-fee side) result, in order.
fn grid(tiers: &[FeeTier]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for t in tiers {
        for is_buy in [true, false] {
            let (trade, creator, protocol, fund) = t.to_raydium_fee_rates_for_direction(is_buy).unwrap();
            for &(base, quote) in POOLS {
                let (in_vault, out_vault) = if is_buy { (quote, base) } else { (base, quote) };
                for &a in AMOUNTS {
                    for on_input in [true, false] {
                        out.push(encode(&CurveCalculator::swap_base_input(
                            a, in_vault, out_vault, trade, creator, protocol, fund, on_input,
                        )));
                        if a < out_vault {
                            out.push(encode(&CurveCalculator::swap_base_output(
                                a, in_vault, out_vault, trade, creator, protocol, fund, on_input,
                            )));
                        }
                    }
                }
            }
        }
    }
    out
}

/// Fingerprint of `grid(launch_tiers())` computed with the curve math BEFORE the
/// zero-combined-rate guard in `Fees::split_creator_fee` existed. The guard only
/// fires when `trade_rate + creator_rate == 0`, which no launch-table row produces, so
/// the locked launch table must reproduce it exactly.
const LAUNCH_GRID_FINGERPRINT: u64 = 2_801_536_659_662_795_193;

#[test]
fn launch_table_results_are_unchanged() {
    let tiers = launch_tiers();
    let g = grid(&tiers);
    assert!(g.iter().all(|r| r.as_slice() != b"none"), "every launch-table swap executes");
    assert_eq!(fingerprint(&g), LAUNCH_GRID_FINGERPRINT);

    // Explicit golden samples (pre-guard values), lowest and top tier.
    let (b, q) = (206_900_000_000_000u128, 84_996_077_897u128);
    let (tr, cr, pr, fr) = tiers[0].to_raydium_fee_rates_for_direction(true).unwrap();
    let r = CurveCalculator::swap_base_input(1_000_000_000, q, b, tr, cr, pr, fr, true).unwrap();
    assert_eq!(
        (r.output_amount, r.trade_fee, r.protocol_fee, r.creator_fee, r.new_input_vault_amount, r.new_output_vault_amount),
        (2_377_384_336_724, 7_000_000, 4_999_995, 5_000_000, 85_984_077_897, 204_522_615_663_276)
    );
    let r = CurveCalculator::swap_base_output(1_000_000_000_000, q, b, tr, cr, pr, fr, true).unwrap();
    assert_eq!(
        (r.input_amount, r.trade_fee, r.protocol_fee, r.creator_fee),
        (417_816_509, 2_924_717, 2_089_081, 2_089_082)
    );
    let (tr, cr, pr, fr) = tiers[0].to_raydium_fee_rates_for_direction(false).unwrap();
    let r = CurveCalculator::swap_base_input(1_000_000_000_000, b, q, tr, cr, pr, fr, true).unwrap();
    assert_eq!((r.output_amount, r.trade_fee, r.protocol_fee, r.creator_fee), (408_017_805, 2_000_000_000, 0, 0));
    let r = CurveCalculator::swap_base_output(1_000_000_000, b, q, tr, cr, pr, fr, true).unwrap();
    assert_eq!((r.input_amount, r.trade_fee, r.protocol_fee, r.creator_fee), (2_468_146_542_662, 4_936_293_086, 0, 0));
    let (tr, cr, pr, fr) = tiers[24].to_raydium_fee_rates_for_direction(true).unwrap();
    let r = CurveCalculator::swap_base_input(1_000_000_000, q, b, tr, cr, pr, fr, true).unwrap();
    assert_eq!(
        (r.output_amount, r.trade_fee, r.protocol_fee, r.creator_fee),
        (2_398_789_589_169, 2_500_000, 500_000, 500_000)
    );
}

#[test]
fn split_creator_fee_is_the_plain_floor_for_every_launch_rate() {
    for t in launch_tiers() {
        let (trade, creator, _, _) = t.to_raydium_fee_rates_for_direction(true).unwrap();
        for total in [0u128, 1, 999, 7_000_000, 123_456_789_012] {
            let expected = total * creator as u128 / (trade + creator) as u128;
            assert_eq!(Fees::split_creator_fee(total, trade, creator), Some(expected));
        }
    }
}

#[test]
fn split_creator_fee_with_zero_combined_rate_is_zero() {
    assert_eq!(Fees::split_creator_fee(0, 0, 0), Some(0));
    // No fee is ever charged at a zero combined rate; a zero share is the only
    // consistent answer for any input.
    assert_eq!(Fees::split_creator_fee(12_345, 0, 0), Some(0));
    assert_eq!(Fees::split_creator_fee(10, u64::MAX, 1), None, "rate overflow stays fail-closed");
}

/// Conservation for one result: every input unit is either added to the pool's
/// accounted reserve or taken as a fee, every output unit leaves the pool, and
/// the constant product never decreases.
fn assert_conserves(r: &SwapResult, in_vault: u128, out_vault: u128, on_input: bool, ctx: &str) {
    let into_pool = r.new_input_vault_amount - in_vault;
    let out_of_pool = out_vault - r.new_output_vault_amount;
    if on_input {
        assert_eq!(r.input_amount, into_pool + r.trade_fee + r.creator_fee, "{ctx}: input split");
        assert_eq!(r.output_amount, out_of_pool, "{ctx}: output");
    } else {
        assert_eq!(r.input_amount, into_pool + r.trade_fee, "{ctx}: input split");
        assert_eq!(r.output_amount + r.creator_fee, out_of_pool, "{ctx}: output split");
    }
    assert!(r.protocol_fee <= r.trade_fee, "{ctx}: protocol ⊆ trade fee");
    assert_eq!(r.fund_fee, 0, "{ctx}: no fund fee");
    assert!(
        r.new_input_vault_amount * r.new_output_vault_amount >= in_vault * out_vault,
        "{ctx}: k never decreases"
    );
}

#[test]
fn zero_lp_tiers_execute_every_direction_and_conserve() {
    let full = |c, p, l| tier(0, u64::MAX, c, p, l);
    let zero_lp_tiers = [
        full(5_000, 5_000, 0), // creator + protocol only
        full(0, 5_000, 0),     // protocol only
        full(5_000, 0, 0),     // creator only
        full(0, 0, 0),         // fee-free
    ];
    for t in zero_lp_tiers {
        for is_buy in [true, false] {
            let (trade, creator, protocol, fund) = t.to_raydium_fee_rates_for_direction(is_buy).unwrap();
            if !is_buy {
                // The sell leg charges LP only on-curve; with lp = 0 that is nothing.
                assert_eq!((trade, creator, protocol, fund), (0, 0, 0, 0));
            }
            for &(base, quote) in POOLS {
                let (in_vault, out_vault) = if is_buy { (quote, base) } else { (base, quote) };
                for &a in AMOUNTS {
                    for on_input in [true, false] {
                        let ctx = format!(
                            "tier c{}/p{}/l0 buy={is_buy} amount={a} on_input={on_input}",
                            t.creator_fee_cbps, t.protocol_fee_cbps
                        );
                        let r = CurveCalculator::swap_base_input(
                            a, in_vault, out_vault, trade, creator, protocol, fund, on_input,
                        )
                        .unwrap_or_else(|| panic!("{ctx}: exact-in must not revert"));
                        assert_conserves(&r, in_vault, out_vault, on_input, &ctx);
                        if !is_buy {
                            assert_eq!((r.trade_fee, r.creator_fee, r.protocol_fee), (0, 0, 0), "{ctx}");
                        }
                        if a < out_vault {
                            let r = CurveCalculator::swap_base_output(
                                a, in_vault, out_vault, trade, creator, protocol, fund, on_input,
                            )
                            .unwrap_or_else(|| panic!("{ctx}: exact-out must not revert"));
                            assert_eq!(r.output_amount, a, "{ctx}: exact output delivered");
                            assert_conserves(&r, in_vault, out_vault, on_input, &ctx);
                            if !is_buy {
                                assert_eq!((r.trade_fee, r.creator_fee, r.protocol_fee), (0, 0, 0), "{ctx}");
                            }
                        }
                    }
                }
            }
        }
    }
}
