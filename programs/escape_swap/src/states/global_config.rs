use crate::error::ErrorCode;
use anchor_lang::prelude::*;

/// Seed for the program-wide GlobalConfig PDA. The single PDA at
/// `[b"swap_config"]` is the on-chain home for the post-graduation fee
/// tier table (market-cap indexed), the protocol-treasury allowlist and the
/// admin authority.
pub const GLOBAL_CONFIG_SEED: &str = "swap_config";

/// Maximum number of fee tiers stored in [`GlobalConfig`]. The launch
/// table has 25 entries; the account is allocated for this maximum, so an
/// `update_fee_tiers` table of up to 64 rows fits in place.
pub const MAX_FEE_TIERS: usize = 64;

/// Maximum number of protocol-treasury wallets stored in [`GlobalConfig`].
/// The list launches with 4 entries, with 4 → 8 → 16 as the expected
/// operational expansion path; this cap matches the top of that
/// path.
pub const MAX_PROTOCOL_TREASURIES: usize = 16;

/// HARD MAXIMUM total post-graduation fee per tier: creator + protocol + LP
/// may sum to at most 18_000 centibps = 1.8%. Enforced on
/// every table write — at `initialize_global_config` and at every
/// `update_fee_tiers` — and re-checked on every swap before a tier's rates
/// reach the curve math, so no table and no swap can ever exceed 1.8%. The
/// launch fee table tops out at 12_000 cbps (1.200%, lowest tier).
///
/// Unit: centibps (1 cb = 0.0001%); see [`FeeTier`].
pub const MAX_TIER_CBPS_SUM: u32 = 18_000;

/// A single market-cap-indexed fee tier.
///
/// EscapeSwap's swap path resolves the tier on every trade by computing
/// `market_cap = quote_reserve * base_mint.supply / base_reserve` and
/// walking [`GlobalConfig::fee_tiers`] in order. The matched tier's
/// `creator_fee_cbps` is routed via CPI into `escape_fee`
/// (Cashback or Sharing); `protocol_fee_cbps` is transferred in-band to
/// one of the allowlisted treasury ATAs; `lp_fee_cbps` accrues
/// inside the pool reserves (never claimable: the LP is burned at
/// pool creation).
///
/// **Unit choice (centibps, not basis points).** Pump.fun's published
/// fee schedule (mirrored verbatim by the launch table) includes sub-basis-point
/// values — 0.275%, 0.225%, 0.175%, 0.125%, 0.075% on five of the
/// 25 launch tiers. A `u16 bps` encoding (1 bp = 0.01%) cannot
/// represent these exactly; the smallest representable creator-fee
/// step would be 1 bp = 0.01%, but the table carries 2.5 bp steps in the
/// upper tiers (e.g. 0.300% → 0.275% → 0.250% creator across rows
/// 15/16/17). Storing in **centibps** (1 cb = 0.0001% = 10⁻⁶ as a
/// rate, **100× finer than bps**) encodes every launch-table row exactly
/// (0.275% → 2_750 cb) AND collapses cleanly to Raydium's 10⁻⁶
/// fee-rate scale (1 cb ≡ 1 rate unit, no multiplier). `u32` is far
/// wider than the 1.8% cap ([`MAX_TIER_CBPS_SUM`]) but the natural Rust
/// width for the storage, and tier rates feed the curve math without
/// any conversion.
///
/// Boundary semantics: a tier matches when
/// `market_cap_lower_quote_units <= market_cap < market_cap_upper_quote_units`.
/// The launch table is contiguous from 0 to `u64::MAX` (enforced at
/// every admin write by [`validate_fee_tiers`]), so every possible
/// `u64` market-cap value resolves to exactly one tier with no gaps or
/// overlaps.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, InitSpace, Debug, PartialEq, Eq)]
pub struct FeeTier {
    /// Inclusive lower bound on market cap. Denominated in quote units
    /// (SOL lamports; wSOL is the only quote asset).
    pub market_cap_lower_quote_units: u64,
    /// Exclusive upper bound on market cap. The final tier's upper
    /// is `u64::MAX` (treated inclusively at the saturation boundary).
    pub market_cap_upper_quote_units: u64,
    /// Creator-fee centibps (1 cb = 0.0001%). Routed via
    /// `escape_fee::deposit_fee` CPI (Cashback or Sharing, per the
    /// coin's routing configuration fixed at creation).
    pub creator_fee_cbps: u32,
    /// Protocol-fee centibps. Transferred in-band to one of
    /// [`GlobalConfig::protocol_treasuries`].
    pub protocol_fee_cbps: u32,
    /// LP-fee centibps. Stays inside the pool reserves.
    pub lp_fee_cbps: u32,
}

/// Program-wide configuration for EscapeSwap.
///
/// Drives fee tier resolution in swap, the protocol-treasury
/// allowlist and the admin authority (two-step rotation). EscapeSwap has
/// no pause of its own: swaps obey the ONE Solana global stop, the `paused`
/// flag of escape_curve's GlobalConfig (see [`crate::states::curve_pause`]),
/// whose address is pinned here as `curve_global_config`.
///
/// Initialized exactly once via [`initialize_global_config`]; the fixed
/// `[b"swap_config"]` seeds guarantee Anchor's `init` rejects every
/// subsequent attempt. The admin surface mutates it in place: the fee
/// table (`update_fee_tiers`), the admin itself (`propose_admin` →
/// `accept_admin`) and the protocol-treasury list
/// (`update_protocol_treasuries`). `curve_global_config` and `bump` have
/// no writer after init. The account is allocated at its `InitSpace` maximum,
/// so every admin write fits without reallocation.
///
/// Account layout (8-byte discriminator first): admin @8,
/// curve_global_config @40, bump @72, pending_admin @73 (`Option<Pubkey>`: tag
/// byte, then 32 bytes when `Some`), then fee_tiers (u32 length + 28-byte
/// entries) and protocol_treasuries (u32 length + 32-byte entries). Allocated
/// at its maximum, 2,418 bytes ([`GlobalConfig::LEN`], the only size every
/// context loads it at: [`crate::states::exact_size`]), so the serialized
/// state is followed by unused zero bytes.
#[account]
#[derive(InitSpace)]
pub struct GlobalConfig {
    /// Authority that can mutate every admin-mutable field on this PDA.
    /// Rotation is a two-step `propose_admin` → `accept_admin`.
    pub admin: Pubkey,
    /// escape_curve's GlobalConfig PDA (`[b"curve_config"]` under
    /// `escape_fee::ESCAPE_CURVE_PROGRAM_ID`), derived once at init. Every
    /// swap reads the global `paused` flag from exactly this account.
    pub curve_global_config: Pubkey,
    /// PDA bump for `[b"swap_config"]`.
    pub bump: u8,
    /// Holds the proposed next admin between `propose_admin` and
    /// `accept_admin`. `None` outside of an active rotation.
    pub pending_admin: Option<Pubkey>,
    /// Market-cap-indexed fee table. Always validated by
    /// [`validate_fee_tiers`] on admin write.
    #[max_len(MAX_FEE_TIERS)]
    pub fee_tiers: Vec<FeeTier>,
    /// Allowlist of protocol-treasury wallet addresses. The
    /// trader's submitted protocol-fee destination ATA must have an
    /// owner equal to one entry in this list. The on-chain program
    /// only validates; the SDK side performs the uniform random pick.
    /// Replaced by `update_protocol_treasuries`.
    #[max_len(MAX_PROTOCOL_TREASURIES)]
    pub protocol_treasuries: Vec<Pubkey>,
}

impl GlobalConfig {
    /// Account size: the discriminator and every field at its maximum.
    pub const LEN: usize = Self::DISCRIMINATOR.len() + Self::INIT_SPACE;

    /// Fails unless `signer` is the admin — the authorization every admin
    /// instruction except `accept_admin` performs before changing anything.
    pub fn require_admin(&self, signer: &Pubkey) -> Result<()> {
        require!(*signer == self.admin, ErrorCode::NotAdmin);
        Ok(())
    }

    /// Two-step admin transfer, step 1: propose `proposed` as the next admin, replacing any
    /// earlier proposal. The default (all-zero) key withdraws the pending
    /// proposal — the same convention as escape_curve's `propose_authority`.
    pub fn propose_admin(&mut self, proposed: Pubkey) {
        self.pending_admin = (proposed != Pubkey::default()).then_some(proposed);
    }

    /// Two-step admin transfer, step 2: `signer` accepts the pending proposal and becomes
    /// the admin; the proposal is consumed. Only the pending admin can accept.
    /// Returns the previous admin.
    pub fn accept_admin(&mut self, signer: &Pubkey) -> Result<Pubkey> {
        let Some(pending) = self.pending_admin else {
            return err!(ErrorCode::NoPendingAdmin);
        };
        require!(*signer == pending, ErrorCode::NotPendingAdmin);
        self.pending_admin = None;
        Ok(core::mem::replace(&mut self.admin, pending))
    }
}

impl FeeTier {
    /// Convert a tier's cbps fields into the four fee-rate values
    /// `CurveCalculator::swap_base_{input,output}` expects. The Raydium
    /// calculator's fee fields use the 10⁻⁶ scale (1 rate-unit = 10⁻⁶
    /// of input). EscapeSwap's storage unit is **centibps**
    /// (1 cb = 0.0001% = 10⁻⁶ as a rate), so the rate conversion is the
    /// identity — no multiplier. The "protocol fee rate" is a fraction
    /// of the trade fee (the non-creator slice), not a fraction of the
    /// input. Our tier model is denominated in absolute input cbps for
    /// every slice (creator, protocol, LP), so the mapping is:
    ///
    /// * `trade_fee_rate = protocol_cbps + lp_cbps` — the non-creator
    ///   slice charged on input. Of this, the curve internally splits
    ///   off protocol via `protocol_fee_rate`; the remainder stays in
    ///   pool reserves as LP fee (never claimable: the LP is burned).
    /// * `creator_fee_rate = creator_cbps` — the creator slice on input
    ///   (EscapeSwap always calls the curve with `is_creator_fee_on_input =
    ///   true`).
    /// * `protocol_fee_rate = protocol_cbps × 10⁶ / (protocol_cbps + lp_cbps)`
    ///   — the protocol's share of `trade_fee`, scaled to the curve's
    ///   10⁻⁶ denominator. Floor-division means a sub-lamport remainder
    ///   benefits LP (i.e. stays in pool reserves) rather than protocol
    ///   — desirable for the "LP fee always >= 0" invariant.
    /// * `fund_fee_rate = 0` — EscapeSwap has no fund fee.
    ///
    /// At protocol+lp == 0 (a zero-fee tier — accepted by
    /// `validate_fee_tiers` since the cap is an upper bound, not a lower
    /// bound) both `trade_fee_rate` and `protocol_fee_rate` collapse to 0
    /// cleanly.
    ///
    /// Returns `(trade_fee_rate, creator_fee_rate, protocol_fee_rate, fund_fee_rate)`.
    ///
    /// # Rounding semantics (audit note)
    ///
    /// **Rate conversion is exact.** Centibps already lives in the curve's
    /// 10⁻⁶ scale (1 cb = 10⁻⁶), so `creator_fee_rate = creator_cbps`
    /// and `trade_fee_rate = protocol_cbps + lp_cbps` are identity-cast
    /// `u32 → u64` with no precision loss whatsoever.
    ///
    /// `protocol_fee_rate` is `protocol_cbps × 10⁶ /
    /// (protocol_cbps + lp_cbps)` — for tiers where the divisor does
    /// not evenly divide `10⁶` (e.g. the 50/50/20 launch tier where the
    /// divisor is 7000 cbps → 10⁶ / 7000 ≈ 142.857…), the rate itself
    /// is floor-truncated and that truncation is the only rounding
    /// present at rate-derivation time.
    ///
    /// **Amount-level rounding follows Raydium and can favor LP by
    /// sub-cb dust.** The truncated `protocol_fee_rate` then flows
    /// through Raydium's `CurveCalculator::swap_base_{input,output}`
    /// fee math, which does its own ceil/floor steps on the per-swap
    /// amounts. Worked example for tier (creator=5000 cb, protocol=5000
    /// cb, lp=2000 cb) at `input_amount = 100_000_000`:
    /// `trade_fee = ceil(100_000_000 × 7_000 / 10⁶) = 700_000`,
    /// `protocol_fee = floor(700_000 × 714_285 / 10⁶) = 499_999`
    /// (vs. exact 500_000 ⇒ LP gains 1 lamport, protocol loses 1).
    /// `creator_fee = ceil(100_000_000 × 5_000 / 10⁶) = 500_000`
    /// (unaffected). The pool's invariant is "LP fee always ≥ 0", which
    /// the floor-favors-LP direction preserves. We do NOT claim "zero
    /// rounding" anywhere in the pipeline; rate-conversion is exact,
    /// amount-level rounding inherits Raydium semantics.
    pub fn to_raydium_fee_rates(&self) -> Result<(u64, u64, u64, u64)> {
        // Centibps is already Raydium's 10⁻⁶ scale; widening cast only.
        let creator_fee_rate = self.creator_fee_cbps as u64;
        let non_creator_cbps = (self.protocol_fee_cbps as u64)
            .checked_add(self.lp_fee_cbps as u64)
            .ok_or(error!(ErrorCode::MathOverflow))?;

        // Defense-in-depth: re-verify the 1.8% per-tier cap at the point
        // where tier rates actually flow into the swap math. The validator
        // (`validate_fee_tiers`) enforces this invariant on every admin
        // write, but the helper accepts a raw `FeeTier` value and must
        // not trust that the validator ran. Fails closed with the same
        // error variant the validator uses so log readers can correlate.
        let total_cbps = non_creator_cbps
            .checked_add(creator_fee_rate)
            .ok_or(error!(ErrorCode::MathOverflow))?;
        require!(
            total_cbps <= MAX_TIER_CBPS_SUM as u64,
            ErrorCode::FeeTierCbpsSumExceedsCap
        );

        let trade_fee_rate = non_creator_cbps;
        let protocol_fee_rate = if non_creator_cbps == 0 {
            0
        } else {
            (self.protocol_fee_cbps as u64)
                .checked_mul(1_000_000)
                .ok_or(error!(ErrorCode::MathOverflow))?
                .checked_div(non_creator_cbps)
                .ok_or(error!(ErrorCode::MathOverflow))?
        };
        Ok((trade_fee_rate, creator_fee_rate, protocol_fee_rate, 0))
    }

    /// Direction-aware curve fee rates for the wSOL-only protocol-fee model
    /// (paid per trade to an allowlisted treasury).
    ///
    /// EscapeSwap routes the protocol fee **always in quote** (wSOL)
    /// to a treasury ATA off the [`GlobalConfig::protocol_treasuries`]
    /// allowlist. The constant-product curve, by contrast, charges its fees
    /// on the *input* side. The reconciliation:
    ///
    /// * `is_buy = true` (input = quote): the curve's input is already
    ///   the quote currency, so the curve can compute the protocol fee
    ///   in quote natively. Returns `(trade_fee_rate = lp + protocol,
    ///   _, protocol_fee_rate = protocol's share of trade_fee, _)` —
    ///   identical to [`Self::to_raydium_fee_rates`]. The swap transfers
    ///   `result.protocol_fee` straight out of the input vault.
    ///
    /// * `is_buy = false` (input = base): the curve's input is base, so
    ///   the curve cannot produce a quote-denominated protocol fee.
    ///   Returns `(trade_fee_rate = lp, _, protocol_fee_rate = 0, _)` —
    ///   the curve takes only LP on input (which stays in the input
    ///   vault — the LP-on-input accumulation model). The swap
    ///   then computes the protocol fee in quote off-curve as
    ///   `floor(result.output_amount × protocol_cbps / 10⁶)` and
    ///   transfers it out of the output vault, reducing the trader's
    ///   net quote output by the same amount.
    ///
    /// Trader's headline cost remains `(creator + protocol + lp) ×
    /// quote_leg / 10⁶` modulo small bid/ask rounding from the
    /// LP-on-input model — acceptable because the table mirrors pump.fun's
    /// launch table and the underlying tier rates are identical.
    ///
    /// The returned `creator_fee_rate` (2nd element) is direction-aware:
    /// `creator_cbps` on a buy (the curve carves the creator fee from the
    /// quote input) and `0` on a sell (the slice is computed off-curve from the
    /// quote output). See `swap_base_input` / `swap_base_output`.
    /// `fund_fee_rate` is permanently 0 — EscapeSwap has no fund fee.
    ///
    /// Defense-in-depth: re-runs the per-tier cap check on the
    /// sell-direction branch too. The buy-direction branch inherits
    /// the same check from [`Self::to_raydium_fee_rates`].
    pub fn to_raydium_fee_rates_for_direction(
        &self,
        is_buy: bool,
    ) -> Result<(u64, u64, u64, u64)> {
        if is_buy {
            self.to_raydium_fee_rates()
        } else {
            // Defense-in-depth: same per-tier cap check that lives
            // inside `to_raydium_fee_rates`. The validator
            // (`validate_fee_tiers`) enforces this on every admin
            // write; this helper must not trust that.
            let total_cbps = (self.creator_fee_cbps as u64)
                .checked_add(self.protocol_fee_cbps as u64)
                .and_then(|s| s.checked_add(self.lp_fee_cbps as u64))
                .ok_or_else(|| error!(ErrorCode::MathOverflow))?;
            require!(
                total_cbps <= MAX_TIER_CBPS_SUM as u64,
                ErrorCode::FeeTierCbpsSumExceedsCap
            );
            Ok((self.lp_fee_cbps as u64, 0, 0, 0))
        }
    }
}

impl GlobalConfig {
    /// Linear-scan the [`Self::fee_tiers`] vec for the unique tier whose
    /// half-open interval `[lower, upper)` contains `market_cap_quote_units`.
    /// Returns `(tier_index, FeeTier)` on success.
    ///
    /// The launch table has 25 tiers and grows to at most
    /// [`MAX_FEE_TIERS`]; linear scan over that range is ~25 integer
    /// comparisons per swap (negligible CU compared to the curve math
    /// and SPL transfers downstream). Binary search would be marginally
    /// faster at the upper bound but is harder to audit by hand, so we
    /// keep the scan straightforward.
    ///
    /// Saturation: [`validate_fee_tiers`] guarantees `last.upper ==
    /// u64::MAX`. Under the half-open semantic this leaves the single
    /// value `market_cap == u64::MAX` unmatched; we treat it inclusively
    /// at the top tier so every `u64` resolves. In practice no real
    /// market cap reaches `u64::MAX` (it would imply roughly `1.8 × 10^10`
    /// SOL of valuation), but the explicit handling closes the boundary
    /// gap the doc comment on [`FeeTier`] promises.
    ///
    /// **The saturation branch fails closed on a malformed table.**
    /// `validate_fee_tiers` has guarantees this resolver trusts at
    /// runtime, but a future admin-handler bug, a malicious admin
    /// migration, or a PDA corruption could let a table land on-chain
    /// where the last tier's upper is not `u64::MAX` or where the
    /// `market_cap == u64::MAX` value does not actually fall in the
    /// last tier's `[lower, upper]` envelope. In either case the
    /// saturation branch must NOT silently return the last tier (which
    /// would let a malformed table pin every high-cap swap to whatever
    /// bps that last row happens to carry). Both pre-conditions are
    /// re-checked here; if either fails, the swap aborts with
    /// `NoMatchingTier` — the same fail-closed default the linear-scan
    /// path falls through to.
    ///
    /// `NoMatchingTier` is unreachable when [`validate_fee_tiers`] has
    /// run cleanly on every admin write (it has — both at init and at
    /// every future `update_fee_tiers`). It remains as a fail-closed
    /// default against a hypothetical admin handler bug that lets a
    /// malformed table land on-chain.
    pub fn resolve_fee_tier(&self, market_cap_quote_units: u64) -> Result<(u8, FeeTier)> {
        require!(!self.fee_tiers.is_empty(), ErrorCode::EmptyFeeTiers);
        for (i, tier) in self.fee_tiers.iter().enumerate() {
            if market_cap_quote_units >= tier.market_cap_lower_quote_units
                && market_cap_quote_units < tier.market_cap_upper_quote_units
            {
                // `i` is bounded by MAX_FEE_TIERS (64); cast to u8 is
                // lossless. The cap is enforced by `validate_fee_tiers`.
                return Ok((i as u8, *tier));
            }
        }
        // Top-tier saturation closure — only valid if the last tier's
        // upper bound is `u64::MAX` AND `u64::MAX` actually falls inside
        // (or at the inclusive top of) that tier's window. Re-check both
        // here so a malformed table cannot fail open.
        //
        // `iter().enumerate().last()` is used in place of
        // `self.fee_tiers[len - 1]` to avoid the unchecked
        // `len() - 1` subtraction the autofixer (correctly) flags as a
        // panic vector. The earlier `is_empty()` guard already proved
        // non-empty, but the iterator form needs no such proof and
        // collapses to the same machine code.
        if market_cap_quote_units == u64::MAX {
            if let Some((last_idx, last)) = self.fee_tiers.iter().enumerate().last() {
                if last.market_cap_upper_quote_units == u64::MAX
                    && u64::MAX >= last.market_cap_lower_quote_units
                {
                    return Ok((last_idx as u8, *last));
                }
            }
        }
        err!(ErrorCode::NoMatchingTier)
    }
}

/// Validates a fee-tier table against the tier-table invariants. Run on every
/// admin write — at first-time init and in `update_fee_tiers` — so the
/// swap-time tier resolution can safely assume the table is well-formed.
///
/// Invariants:
/// 1. Non-empty (an empty list would leave swaps unable to resolve a tier).
/// 2. Length within [`MAX_FEE_TIERS`] (Anchor allocation cap).
/// 3. First tier's lower bound is `0`.
/// 4. Last tier's upper bound is `u64::MAX`.
/// 5. Each tier's lower bound is strictly less than its upper bound.
/// 6. Tiers are contiguous and ascending — `tiers[i].upper == tiers[i+1].lower`.
/// 7. Each tier's `creator + protocol + lp` centibps sum is at most
///    [`MAX_TIER_CBPS_SUM`] (1.8%).
///
/// Together (3) + (4) + (5) + (6) guarantee every `u64` market-cap value
/// maps to exactly one tier with no gaps or overlaps; (7) caps total
/// trader cost at any single tier at 1.8%.
pub fn validate_fee_tiers(tiers: &[FeeTier]) -> Result<()> {
    require!(!tiers.is_empty(), ErrorCode::EmptyFeeTiers);
    require!(tiers.len() <= MAX_FEE_TIERS, ErrorCode::TooManyFeeTiers);

    require!(
        tiers[0].market_cap_lower_quote_units == 0,
        ErrorCode::FeeTierFirstLowerNotZero
    );
    require!(
        tiers[tiers.len() - 1].market_cap_upper_quote_units == u64::MAX,
        ErrorCode::FeeTierLastUpperNotMax
    );

    for tier in tiers.iter() {
        require!(
            tier.market_cap_lower_quote_units < tier.market_cap_upper_quote_units,
            ErrorCode::FeeTierLowerNotBelowUpper
        );

        // u32 + u32 + u32 fits in u64; checked arithmetic on a widened
        // accumulator catches overflow before the cap comparison even if
        // a malicious or buggy admin write supplies extreme cbps values
        // close to u32::MAX.
        let cbps_sum = (tier.creator_fee_cbps as u64)
            .checked_add(tier.protocol_fee_cbps as u64)
            .and_then(|s| s.checked_add(tier.lp_fee_cbps as u64))
            .ok_or_else(|| error!(ErrorCode::MathOverflow))?;
        require!(
            cbps_sum <= MAX_TIER_CBPS_SUM as u64,
            ErrorCode::FeeTierCbpsSumExceedsCap
        );
    }

    for window in tiers.windows(2) {
        require!(
            window[0].market_cap_upper_quote_units == window[1].market_cap_lower_quote_units,
            ErrorCode::FeeTierNotContiguous
        );
    }

    Ok(())
}

/// Validates the protocol-treasury allowlist against the allowlist
/// invariants. Run on every admin write (init and
/// `update_protocol_treasuries`) so the swap-side allowlist check can
/// safely assume a usable list.
///
/// Invariants:
/// 1. Non-empty (an empty list would route every swap's protocol fee nowhere).
/// 2. Length within [`MAX_PROTOCOL_TREASURIES`] (Anchor allocation cap).
/// 3. No default (all-zero) address: nobody can sign for it, so every fee
///    routed there would be lost.
/// 4. No duplicate entries (duplicates would skew the SDK-side uniform
///    random pick of a treasury per swap and serve no purpose).
pub fn validate_protocol_treasuries(treasuries: &[Pubkey]) -> Result<()> {
    require!(
        !treasuries.is_empty(),
        ErrorCode::EmptyProtocolTreasuries
    );
    require!(
        treasuries.len() <= MAX_PROTOCOL_TREASURIES,
        ErrorCode::TooManyProtocolTreasuries
    );
    require!(
        treasuries.iter().all(|t| *t != Pubkey::default()),
        ErrorCode::DefaultProtocolTreasury
    );

    for i in 0..treasuries.len() {
        for j in (i + 1)..treasuries.len() {
            require!(
                treasuries[i] != treasuries[j],
                ErrorCode::DuplicateProtocolTreasury
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Focused 4-row test fixture for resolver-math tests
    /// (boundary semantics, half-open intervals, saturation closure,
    /// realistic post-graduation lookups). Carries the first 3 launch
    /// tiers verbatim (0–420, 420–1470, 1470–2460 SOL) plus a
    /// fake saturation tier covering everything above. This is NOT a
    /// faithful encoding of the launch table in full — it deliberately omits 22
    /// rows because resolver math only needs a contiguous `[0,
    /// u64::MAX)` table to exercise its boundary semantics. The full
    /// 25-row launch table is materialized separately in
    /// [`launch_fee_tiers_full`] and validated end-to-end by
    /// [`validate_fee_tiers_accepts_full_launch_table`].
    ///
    /// Values are in centibps (1 cb = 0.0001%); see [`FeeTier`].
    fn launch_fee_tiers_fixture() -> Vec<FeeTier> {
        // The quote unit is the SOL lamport (10^9 per SOL). Tier
        // boundaries from the launch table (SOL) → lamports.
        const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
        vec![
            // 0 – 420 SOL — launch-table row 1 (the lowest tier).
            FeeTier {
                market_cap_lower_quote_units: 0,
                market_cap_upper_quote_units: 420 * LAMPORTS_PER_SOL,
                creator_fee_cbps: 5_000,
                protocol_fee_cbps: 5_000,
                lp_fee_cbps: 2_000,
            },
            // 420 – 1,470 SOL
            FeeTier {
                market_cap_lower_quote_units: 420 * LAMPORTS_PER_SOL,
                market_cap_upper_quote_units: 1_470 * LAMPORTS_PER_SOL,
                creator_fee_cbps: 9_500,
                protocol_fee_cbps: 500,
                lp_fee_cbps: 2_000,
            },
            // 1,470 – 2,460 SOL
            FeeTier {
                market_cap_lower_quote_units: 1_470 * LAMPORTS_PER_SOL,
                market_cap_upper_quote_units: 2_460 * LAMPORTS_PER_SOL,
                creator_fee_cbps: 9_000,
                protocol_fee_cbps: 500,
                lp_fee_cbps: 2_000,
            },
            // Saturation tier — covers everything above; fake values
            // for resolver-math testing only, NOT a launch-table row.
            FeeTier {
                market_cap_lower_quote_units: 2_460 * LAMPORTS_PER_SOL,
                market_cap_upper_quote_units: u64::MAX,
                creator_fee_cbps: 500,
                protocol_fee_cbps: 500,
                lp_fee_cbps: 2_000,
            },
        ]
    }

    /// Build the **full 25-row launch tier table** verbatim (the
    /// pump.fun-mirroring launch fee schedule, SOL bands). Every row is
    /// encoded in centibps without rounding — the schema choice (`u32 cbps`)
    /// was made specifically so this materialization can be exact.
    ///
    /// Used by [`validate_fee_tiers_accepts_full_launch_table`] to
    /// prove the on-chain validator accepts the locked production
    /// launch table. If the launch schedule ever adds, removes, or
    /// reshapes a row, this helper must be updated to match — that
    /// update is a deliberate sync point between the fee schedule and
    /// the implementation.
    fn launch_fee_tiers_full() -> Vec<FeeTier> {
        const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
        // Tier rows in ascending market-cap order. Each row:
        //   (lower_SOL, upper_SOL, creator_cbps, protocol_cbps, lp_cbps).
        // Centibps = percent × 10_000 (so 0.275% = 2_750 cb, 0.050%
        // = 500 cb). Total cbps per row = creator + protocol + lp.
        // Every row's total stays under MAX_TIER_CBPS_SUM (18_000 cb =
        // 1.8%); the launch table tops out at 12_000 cb total (1.200%, lowest
        // tier).
        let rows: &[(u64, u64, u32, u32, u32)] = &[
            //  0 – 420            0.500 / 0.500 / 0.200 — row 1.
            (0,         420,    5_000, 5_000, 2_000),
            //  420 – 1,470        0.950 / 0.050 / 0.200
            (420,       1_470,  9_500,   500, 2_000),
            //  1,470 – 2,460      0.900 / 0.050 / 0.200
            (1_470,     2_460,  9_000,   500, 2_000),
            //  2,460 – 3,440      0.850 / 0.050 / 0.200
            (2_460,     3_440,  8_500,   500, 2_000),
            //  3,440 – 4,420      0.800 / 0.050 / 0.200
            (3_440,     4_420,  8_000,   500, 2_000),
            //  4,420 – 9,820      0.750 / 0.050 / 0.200
            (4_420,     9_820,  7_500,   500, 2_000),
            //  9,820 – 14,740     0.700 / 0.050 / 0.200
            (9_820,    14_740,  7_000,   500, 2_000),
            //  14,740 – 19,650    0.650 / 0.050 / 0.200
            (14_740,   19_650,  6_500,   500, 2_000),
            //  19,650 – 24,560    0.600 / 0.050 / 0.200
            (19_650,   24_560,  6_000,   500, 2_000),
            //  24,560 – 29,470    0.550 / 0.050 / 0.200
            (24_560,   29_470,  5_500,   500, 2_000),
            //  29,470 – 34,380    0.500 / 0.050 / 0.200
            (29_470,   34_380,  5_000,   500, 2_000),
            //  34,380 – 39,300    0.450 / 0.050 / 0.200
            (34_380,   39_300,  4_500,   500, 2_000),
            //  39,300 – 44,210    0.400 / 0.050 / 0.200
            (39_300,   44_210,  4_000,   500, 2_000),
            //  44,210 – 49,120    0.350 / 0.050 / 0.200
            (44_210,   49_120,  3_500,   500, 2_000),
            //  49,120 – 54,030    0.300 / 0.050 / 0.200
            (49_120,   54_030,  3_000,   500, 2_000),
            //  54,030 – 58,940    0.275 / 0.050 / 0.200  — fractional row.
            (54_030,   58_940,  2_750,   500, 2_000),
            //  58,940 – 63,860    0.250 / 0.050 / 0.200
            (58_940,   63_860,  2_500,   500, 2_000),
            //  63,860 – 68,770    0.225 / 0.050 / 0.200  — fractional row.
            (63_860,   68_770,  2_250,   500, 2_000),
            //  68,770 – 73,681    0.200 / 0.050 / 0.200
            (68_770,   73_681,  2_000,   500, 2_000),
            //  73,681 – 78,590    0.175 / 0.050 / 0.200  — fractional row.
            (73_681,   78_590,  1_750,   500, 2_000),
            //  78,590 – 83,500    0.150 / 0.050 / 0.200
            (78_590,   83_500,  1_500,   500, 2_000),
            //  83,500 – 88,400    0.125 / 0.050 / 0.200  — fractional row.
            (83_500,   88_400,  1_250,   500, 2_000),
            //  88,400 – 93,330    0.100 / 0.050 / 0.200
            (88_400,   93_330,  1_000,   500, 2_000),
            //  93,330 – 98,240    0.075 / 0.050 / 0.200  — fractional row.
            (93_330,   98_240,    750,   500, 2_000),
            //  98,240 – u64::MAX  0.050 / 0.050 / 0.200  (the "98,240+" band).
            // Upper is u64::MAX directly rather than (X * LAMPORTS_PER_SOL)
            // so the launch-table contiguity closure to the saturation
            // boundary is preserved.
            (98_240,         0,    500,   500, 2_000),
        ];

        rows.iter()
            .map(|(lo, hi, creator, protocol, lp)| FeeTier {
                market_cap_lower_quote_units: lo * LAMPORTS_PER_SOL,
                market_cap_upper_quote_units: if *hi == 0 {
                    u64::MAX
                } else {
                    hi * LAMPORTS_PER_SOL
                },
                creator_fee_cbps: *creator,
                protocol_fee_cbps: *protocol,
                lp_fee_cbps: *lp,
            })
            .collect()
    }

    /// Build a `GlobalConfig` instance with the launch tier fixture and
    /// otherwise-zeroed fields for unit-test isolation. The other fields
    /// are not exercised by `resolve_fee_tier`; only `fee_tiers` matters.
    fn config_with_tiers(tiers: Vec<FeeTier>) -> GlobalConfig {
        GlobalConfig {
            admin: Pubkey::default(),
            curve_global_config: Pubkey::default(),
            bump: 0,
            pending_admin: None,
            fee_tiers: tiers,
            protocol_treasuries: vec![],
        }
    }

    #[test]
    fn resolve_lowest_tier_at_zero_market_cap() {
        // Lower-bound saturation: market_cap == 0 must resolve to the
        // first tier (the bonding-curve-to-AMM handoff point at graduation).
        let cfg = config_with_tiers(launch_fee_tiers_fixture());
        let (idx, tier) = cfg.resolve_fee_tier(0).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(tier.creator_fee_cbps, 5_000);
        assert_eq!(tier.protocol_fee_cbps, 5_000);
        assert_eq!(tier.lp_fee_cbps, 2_000);
    }

    #[test]
    fn resolve_lowest_tier_just_below_upper_boundary() {
        // Boundary semantic: `market_cap < upper` matches lower tier.
        let cfg = config_with_tiers(launch_fee_tiers_fixture());
        let mc = 420u64 * 1_000_000_000 - 1;
        let (idx, _) = cfg.resolve_fee_tier(mc).unwrap();
        assert_eq!(idx, 0, "{}lamports must stay in tier 0", mc);
    }

    #[test]
    fn resolve_second_tier_at_lower_boundary() {
        // Boundary semantic: `market_cap == upper_of_lower` crosses to
        // the next tier (since upper is exclusive on the lower tier and
        // contiguous-equal to next tier's lower bound).
        let cfg = config_with_tiers(launch_fee_tiers_fixture());
        let mc = 420u64 * 1_000_000_000;
        let (idx, tier) = cfg.resolve_fee_tier(mc).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(tier.creator_fee_cbps, 9_500);
    }

    #[test]
    fn resolve_top_tier_at_u64_max_saturation() {
        // Saturation closure: u64::MAX falls outside every half-open
        // interval but is explicitly closed at the top tier so every
        // u64 input resolves.
        let cfg = config_with_tiers(launch_fee_tiers_fixture());
        let (idx, _) = cfg.resolve_fee_tier(u64::MAX).unwrap();
        assert_eq!(idx, 3, "saturation must land on the last tier");
    }

    #[test]
    fn resolve_handles_realistic_post_graduation_market_caps() {
        // Spot-check a few plausible values from the launch fee table
        // to ensure the resolver does what the SOL-denominated tier
        // boundaries imply.
        let cfg = config_with_tiers(launch_fee_tiers_fixture());
        // 100 SOL market cap → tier 0
        let (idx, _) = cfg.resolve_fee_tier(100u64 * 1_000_000_000).unwrap();
        assert_eq!(idx, 0);
        // 500 SOL market cap → tier 1
        let (idx, _) = cfg.resolve_fee_tier(500u64 * 1_000_000_000).unwrap();
        assert_eq!(idx, 1);
        // 2,000 SOL market cap → tier 2
        let (idx, _) = cfg.resolve_fee_tier(2_000u64 * 1_000_000_000).unwrap();
        assert_eq!(idx, 2);
    }

    #[test]
    fn resolve_saturation_fails_closed_on_malformed_last_tier() {
        // The saturation branch must NOT silently return the last tier if
        // the table's last `upper` is anything other than `u64::MAX`; this
        // test pins the fail-closed behavior.
        //
        // Constructing the fixture: a single tier with `upper` that is
        // NOT `u64::MAX`. We sidestep `validate_fee_tiers` (which would
        // reject this) by writing directly into `fee_tiers` — the
        // resolver must defend itself even when the validator did not
        // run (PDA corruption, a future admin handler bug, etc.).
        let malformed = vec![FeeTier {
            market_cap_lower_quote_units: 0,
            // Deliberately not u64::MAX — invalid per validate_fee_tiers.
            market_cap_upper_quote_units: 1_000_000_000,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 2_000,
        }];
        let cfg = config_with_tiers(malformed);
        let res = cfg.resolve_fee_tier(u64::MAX);
        assert!(
            res.is_err(),
            "saturation branch must fail closed (NoMatchingTier) on a malformed last-tier upper bound"
        );
    }

    #[test]
    fn resolve_rejects_empty_fee_tiers() {
        // Defense-in-depth: `validate_fee_tiers` rejects empty tables on
        // every admin write, but a redundant guard here means an
        // empty-table state (if it ever landed) does not silently
        // pass-through with `u8::MAX` or similar.
        let cfg = config_with_tiers(vec![]);
        assert!(cfg.resolve_fee_tier(0).is_err());
    }

    #[test]
    fn to_raydium_fee_rates_lowest_tier_matches_launch_table_arithmetic() {
        // Lowest launch tier (0.500% / 0.500% / 0.200% → 5000/5000/2000
        // cbps). Expected curve rates: trade=7000, creator=5000,
        // protocol=floor(5000*10^6/7000)=714_285, fund=0 — centibps IS the
        // curve's 10⁻⁶ scale, so the conversion is an identity cast.
        let tier = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: 420 * 1_000_000_000,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 2_000,
        };
        let (trade, creator, protocol, fund) = tier.to_raydium_fee_rates().unwrap();
        assert_eq!(trade, 7_000);
        assert_eq!(creator, 5_000);
        assert_eq!(protocol, 714_285);
        assert_eq!(fund, 0);
    }

    #[test]
    fn to_raydium_fee_rates_high_tier_divides_cleanly() {
        // Launch tier 2 (0.950% / 0.050% / 0.200% → 9500/500/2000 cbps):
        // non_creator_cbps = 2500, protocol_fee_rate = 500*10^6/2500
        // = 200_000 — clean integer, no rounding. The tier-shape
        // guarantee for every launch tier above the lowest:
        // protocol_cbps = 500 always, lp_cbps = 2000 always, so the
        // divisor 10⁶/2500 = 400 yields integer results for every
        // protocol_fee_cbps in {500}.
        let tier = FeeTier {
            market_cap_lower_quote_units: 420 * 1_000_000_000,
            market_cap_upper_quote_units: 1_470 * 1_000_000_000,
            creator_fee_cbps: 9_500,
            protocol_fee_cbps: 500,
            lp_fee_cbps: 2_000,
        };
        let (trade, creator, protocol, fund) = tier.to_raydium_fee_rates().unwrap();
        assert_eq!(trade, 2_500);
        assert_eq!(creator, 9_500);
        assert_eq!(protocol, 200_000);
        assert_eq!(fund, 0);
    }

    #[test]
    fn to_raydium_fee_rates_fractional_launch_row_encodes_exactly() {
        // The five fractional-bps launch rows that motivated the cbps
        // refactor. This one is row 16 (54,030–58,940 SOL): 0.275% /
        // 0.050% / 0.200%, which in u16 bps would have required 27.5
        // (impossible) but in u32 cbps encodes as 2750 / 500 / 2000
        // exactly. Asserts the encoding lands and the Raydium-rate
        // conversion math handles it without rounding the tier itself.
        let tier = FeeTier {
            market_cap_lower_quote_units: 54_030 * 1_000_000_000,
            market_cap_upper_quote_units: 58_940 * 1_000_000_000,
            creator_fee_cbps: 2_750,
            protocol_fee_cbps: 500,
            lp_fee_cbps: 2_000,
        };
        let (trade, creator, protocol, fund) = tier.to_raydium_fee_rates().unwrap();
        assert_eq!(trade, 2_500);
        assert_eq!(creator, 2_750);
        assert_eq!(protocol, 200_000);
        assert_eq!(fund, 0);
    }

    #[test]
    fn to_raydium_fee_rates_zero_tier_returns_all_zero() {
        // All-zero tier (hypothetical promotional/free tier; not in the
        // launch fee table but accepted by `validate_fee_tiers` since
        // the cbps-cap is an upper bound, not a lower bound). Must not
        // divide-by-zero on the protocol rate.
        let tier = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: 0,
            protocol_fee_cbps: 0,
            lp_fee_cbps: 0,
        };
        let (trade, creator, protocol, fund) = tier.to_raydium_fee_rates().unwrap();
        assert_eq!(trade, 0);
        assert_eq!(creator, 0);
        assert_eq!(protocol, 0);
        assert_eq!(fund, 0);
    }

    #[test]
    fn to_raydium_fee_rates_lp_only_tier_routes_all_trade_fee_to_lp() {
        // LP-only tier (creator=0, protocol=0, lp=2000 cb):
        // `trade_fee_rate` covers only the LP slice;
        // `protocol_fee_rate` is 0 so the full trade_fee remains in
        // pool reserves (LP fees stay in the pool).
        let tier = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: 0,
            protocol_fee_cbps: 0,
            lp_fee_cbps: 2_000,
        };
        let (trade, creator, protocol, fund) = tier.to_raydium_fee_rates().unwrap();
        assert_eq!(trade, 2_000);
        assert_eq!(creator, 0);
        assert_eq!(protocol, 0);
        assert_eq!(fund, 0);
    }

    #[test]
    fn to_raydium_fee_rates_protocol_only_tier_routes_full_trade_fee_to_protocol() {
        // protocol-only tier (lp=0): `protocol_fee_rate` should be
        // 1_000_000 (= 100% of trade_fee). Confirms the floor-division
        // edge: protocol_cbps == non_creator_cbps gives an exact match.
        let tier = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: 0,
            protocol_fee_cbps: 3_000,
            lp_fee_cbps: 0,
        };
        let (trade, creator, protocol, fund) = tier.to_raydium_fee_rates().unwrap();
        assert_eq!(trade, 3_000);
        assert_eq!(creator, 0);
        assert_eq!(protocol, 1_000_000);
        assert_eq!(fund, 0);
    }

    /// A single full-range tier with the given rates (used at and around the 1.8% cap).
    fn cap_tier(creator: u32, protocol: u32, lp: u32) -> FeeTier {
        FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: creator,
            protocol_fee_cbps: protocol,
            lp_fee_cbps: lp,
        }
    }

    #[test]
    fn total_fee_cap_is_one_point_eight_percent() {
        assert_eq!(MAX_TIER_CBPS_SUM, 18_000, "1.8% in centibps");
        let at_cap = [cap_tier(9_000, 7_000, 2_000), cap_tier(18_000, 0, 0), cap_tier(0, 0, 18_000)];
        for tier in at_cap {
            validate_fee_tiers(&[tier]).expect("a 1.8% tier is valid");
            tier.to_raydium_fee_rates_for_direction(true).expect("buy at the cap");
            tier.to_raydium_fee_rates_for_direction(false).expect("sell at the cap");
        }
        let over_cap = [
            cap_tier(9_000, 7_000, 2_001),
            cap_tier(18_001, 0, 0),
            cap_tier(0, 18_001, 0),
            cap_tier(0, 0, 18_001),
            cap_tier(u32::MAX, u32::MAX, u32::MAX),
        ];
        for tier in over_cap {
            assert_eq!(
                validate_fee_tiers(&[tier]).unwrap_err(),
                ErrorCode::FeeTierCbpsSumExceedsCap.into(),
                "no table write may exceed 1.8%"
            );
            for is_buy in [true, false] {
                assert_eq!(
                    tier.to_raydium_fee_rates_for_direction(is_buy).unwrap_err(),
                    ErrorCode::FeeTierCbpsSumExceedsCap.into(),
                    "no swap may charge over 1.8% (is_buy={is_buy})"
                );
            }
        }
    }

    #[test]
    fn to_raydium_fee_rates_rejects_over_cap_tier() {
        // Defense-in-depth fence: `to_raydium_fee_rates` must NOT trust
        // that its input `FeeTier` was validated; an over-cap tier fails
        // closed before its rates flow into `CurveCalculator`, with the
        // same `FeeTierCbpsSumExceedsCap` the validator uses.
        let over_cap = cap_tier(9_001, 9_000, 0);
        let res = over_cap.to_raydium_fee_rates();
        assert!(
            res.is_err(),
            "to_raydium_fee_rates must reject a tier whose cbps sum exceeds the cap, regardless of whether validate_fee_tiers ran"
        );
    }

    // ---- Direction-aware fee-rate dispatch. The wSOL-only
    // protocol-fee model requires curve fee rates to differ per trade
    // direction; these tests pin the contract
    // `to_raydium_fee_rates_for_direction` honors.

    #[test]
    fn to_raydium_fee_rates_for_direction_buy_matches_to_raydium_fee_rates() {
        // Buys take both LP + protocol on input, and the curve computes the
        // protocol fee in quote (the input currency) directly, so the buy
        // direction is exactly `to_raydium_fee_rates`.
        let tier = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: 420 * 1_000_000_000,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 2_000,
        };
        let buy_rates = tier.to_raydium_fee_rates_for_direction(true).unwrap();
        let input_rates = tier.to_raydium_fee_rates().unwrap();
        assert_eq!(buy_rates, input_rates);
    }

    #[test]
    fn to_raydium_fee_rates_for_direction_sell_returns_lp_only() {
        // The sell direction must return `(lp_cbps, 0, 0, 0)` so the
        // curve charges only LP on input (= base, stays in input vault
        // in the pool). The protocol-fee slice is computed off-curve from
        // the gross quote output and transferred from the output vault to
        // the treasury — `protocol_fee_rate` in the returned tuple MUST
        // therefore be 0 so the curve does not double-charge protocol fees
        // on the base side.
        //
        // Launch tier 1 (the 0–420 SOL row): 50/50/20
        // cb (creator/protocol/lp). The sell-path returned tuple must
        // expose only the 2000 lp_cbps, with creator+protocol zeroed.
        let tier = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: 420 * 1_000_000_000,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 2_000,
        };
        let (trade, creator, protocol, fund) = tier
            .to_raydium_fee_rates_for_direction(false)
            .unwrap();
        assert_eq!(trade, 2_000, "trade_fee_rate must be lp_cbps only");
        assert_eq!(creator, 0);
        assert_eq!(protocol, 0, "protocol_fee_rate MUST be 0 to prevent base-side double-charge");
        assert_eq!(fund, 0);
    }

    #[test]
    fn to_raydium_fee_rates_for_direction_sell_rejects_over_cap_tier() {
        // Defense-in-depth: even on the sell-direction branch (which
        // does not call `to_raydium_fee_rates`), an over-cap tier must be
        // rejected before its `lp_cbps` flows into `CurveCalculator`.
        // 9_001 + 9_000 + 0 = 18_001 cb > MAX_TIER_CBPS_SUM (18_000 cb).
        let over_cap = cap_tier(9_001, 9_000, 0);
        let res = over_cap.to_raydium_fee_rates_for_direction(false);
        assert!(
            res.is_err(),
            "sell-direction must reject over-cap tier even though only lp_cbps would surface",
        );
    }

    #[test]
    fn to_raydium_fee_rates_for_direction_sell_zero_lp_tier_returns_all_zero() {
        // Edge case: a tier with `lp_cbps = 0` (not in the launch
        // table but accepted by the validator) on the sell direction must
        // return all-zero rates. The curve then does a fee-free swap on the
        // base side; the swap still computes and transfers the protocol fee
        // in quote off-curve.
        let lp_zero = FeeTier {
            market_cap_lower_quote_units: 0,
            market_cap_upper_quote_units: u64::MAX,
            creator_fee_cbps: 5_000,
            protocol_fee_cbps: 5_000,
            lp_fee_cbps: 0,
        };
        let (trade, creator, protocol, fund) = lp_zero
            .to_raydium_fee_rates_for_direction(false)
            .unwrap();
        assert_eq!(trade, 0);
        assert_eq!(creator, 0);
        assert_eq!(protocol, 0);
        assert_eq!(fund, 0);
    }

    #[test]
    fn validate_fee_tiers_accepts_full_launch_table() {
        // Build the full 25-row launch table verbatim and assert
        // the on-chain validator accepts it: proof that the locked
        // production launch table satisfies every invariant
        // `validate_fee_tiers` enforces — non-empty, length within
        // MAX_FEE_TIERS, first lower = 0, last upper = u64::MAX, each
        // lower < upper, contiguous-ascending, per-tier cbps sum ≤
        // MAX_TIER_CBPS_SUM (1.8%). The five fractional rows the table
        // inherits from pump.fun (0.275/0.225/0.175/0.125/0.075% creator)
        // encode exactly in u32 cbps.
        let tiers = launch_fee_tiers_full();
        assert_eq!(
            tiers.len(),
            25,
            "the launch table is 25 rows; helper must materialize all of them"
        );
        validate_fee_tiers(&tiers).expect(
            "the launch table must satisfy every validate_fee_tiers invariant; \
             if this fails after a launch fee schedule change, sync `launch_fee_tiers_full` \
             with the new schedule and re-run",
        );
    }

    /// Size and fixed offsets, pinned for off-chain decoders: admin 32 +
    /// curve_global_config 32 + bump 1 + pending_admin 1+32 + fee_tiers
    /// 4+64·28 + protocol_treasuries 4+16·32.
    #[test]
    fn global_config_layout_is_pinned() {
        assert_eq!(GlobalConfig::INIT_SPACE, 2_410);
        assert_eq!(GlobalConfig::LEN, 2_418);
        assert_eq!(FeeTier::INIT_SPACE, 28);

        let cfg = GlobalConfig {
            admin: Pubkey::new_from_array([1; 32]),
            curve_global_config: Pubkey::new_from_array([2; 32]),
            bump: 7,
            pending_admin: Some(Pubkey::new_from_array([3; 32])),
            fee_tiers: vec![FeeTier {
                market_cap_lower_quote_units: 0,
                market_cap_upper_quote_units: u64::MAX,
                creator_fee_cbps: 5,
                protocol_fee_cbps: 6,
                lp_fee_cbps: 7,
            }],
            protocol_treasuries: vec![Pubkey::new_from_array([4; 32])],
        };
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();
        assert_eq!(&data[..8], GlobalConfig::DISCRIMINATOR);
        assert_eq!(&data[8..40], &[1; 32]);
        assert_eq!(&data[40..72], &[2; 32]);
        assert_eq!(data[72], 7);
        assert_eq!(data[73], 1, "pending_admin Some tag");
        assert_eq!(&data[74..106], &[3; 32]);
        assert_eq!(&data[106..110], &1u32.to_le_bytes());
        assert_eq!(&data[110..118], &0u64.to_le_bytes());
        assert_eq!(&data[118..126], &u64::MAX.to_le_bytes());
        assert_eq!(&data[126..138], &[5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0]);
        assert_eq!(&data[138..142], &1u32.to_le_bytes());
        assert_eq!(&data[142..174], &[4; 32]);
        assert_eq!(data.len(), 174);
    }

    /// Every admin write of the largest possible state still fits the
    /// allocation: a pending admin (the widest `Option`), a full fee table and
    /// a full treasury list.
    #[test]
    fn largest_admin_state_serializes_within_the_allocation() {
        let mut cfg = config_with_tiers(vec![
            FeeTier {
                market_cap_lower_quote_units: 0,
                market_cap_upper_quote_units: u64::MAX,
                creator_fee_cbps: 1,
                protocol_fee_cbps: 1,
                lp_fee_cbps: 1,
            };
            MAX_FEE_TIERS
        ]);
        cfg.protocol_treasuries = (0..MAX_PROTOCOL_TREASURIES).map(|_| Pubkey::new_unique()).collect();
        cfg.propose_admin(Pubkey::new_unique());
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();
        assert_eq!(data.len(), 8 + GlobalConfig::INIT_SPACE);
    }

    #[test]
    fn admin_rotation_two_step() {
        let admin = Pubkey::new_unique();
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let mut cfg = config_with_tiers(launch_fee_tiers_fixture());
        cfg.admin = admin;

        // Nothing pending: nobody can accept.
        assert_eq!(cfg.accept_admin(&a).unwrap_err(), ErrorCode::NoPendingAdmin.into());

        // Propose A; only A can accept.
        cfg.propose_admin(a);
        assert_eq!(cfg.pending_admin, Some(a));
        assert_eq!(cfg.accept_admin(&b).unwrap_err(), ErrorCode::NotPendingAdmin.into());
        assert_eq!(cfg.accept_admin(&admin).unwrap_err(), ErrorCode::NotPendingAdmin.into());
        assert_eq!(cfg.admin, admin, "a rejected accept changes nothing");

        // A newer proposal makes the older one stale.
        cfg.propose_admin(b);
        assert_eq!(cfg.accept_admin(&a).unwrap_err(), ErrorCode::NotPendingAdmin.into());

        // Withdrawing (default key) clears the proposal.
        cfg.propose_admin(Pubkey::default());
        assert_eq!(cfg.pending_admin, None);
        assert_eq!(cfg.accept_admin(&b).unwrap_err(), ErrorCode::NoPendingAdmin.into());

        // Only the admin passes the admin gate; a proposal grants nothing yet.
        cfg.propose_admin(b);
        cfg.require_admin(&admin).unwrap();
        assert_eq!(cfg.require_admin(&b).unwrap_err(), ErrorCode::NotAdmin.into());

        // Accept: the role moves and the proposal is consumed.
        assert_eq!(cfg.accept_admin(&b).unwrap(), admin, "returns the previous admin");
        assert_eq!(cfg.admin, b);
        assert_eq!(cfg.pending_admin, None);
        assert_eq!(cfg.accept_admin(&b).unwrap_err(), ErrorCode::NoPendingAdmin.into());
        cfg.require_admin(&b).unwrap();
        assert_eq!(cfg.require_admin(&admin).unwrap_err(), ErrorCode::NotAdmin.into());
    }

    #[test]
    fn validate_protocol_treasuries_rules() {
        let keys = |n: usize| -> Vec<Pubkey> { (0..n).map(|_| Pubkey::new_unique()).collect() };
        validate_protocol_treasuries(&keys(1)).unwrap();
        validate_protocol_treasuries(&keys(MAX_PROTOCOL_TREASURIES)).unwrap();
        assert_eq!(
            validate_protocol_treasuries(&[]).unwrap_err(),
            ErrorCode::EmptyProtocolTreasuries.into()
        );
        assert_eq!(
            validate_protocol_treasuries(&keys(MAX_PROTOCOL_TREASURIES + 1)).unwrap_err(),
            ErrorCode::TooManyProtocolTreasuries.into()
        );
        let mut with_default = keys(4);
        with_default[3] = Pubkey::default();
        assert_eq!(
            validate_protocol_treasuries(&with_default).unwrap_err(),
            ErrorCode::DefaultProtocolTreasury.into()
        );
        let mut duplicated = keys(4);
        duplicated[3] = duplicated[1];
        assert_eq!(
            validate_protocol_treasuries(&duplicated).unwrap_err(),
            ErrorCode::DuplicateProtocolTreasury.into()
        );
    }
}
