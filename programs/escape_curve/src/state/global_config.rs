use anchor_lang::prelude::*;

use crate::errors::EscapeCurveError;

/// Seed of the [`GlobalConfig`] PDA: `[b"curve_config"]`.
pub const GLOBAL_CONFIG_SEED: &[u8] = b"curve_config";

/// Hard cap on the number of protocol-treasury wallets stored in
/// [`GlobalConfig`] (protocol fees are paid to them). The launch list has 4 entries and documents
/// 4 → 8 → 16 as the expected operational expansion path; this cap matches
/// the top of that path AND EscapeSwap's own `MAX_PROTOCOL_TREASURIES`, so
/// the curve and the AMM share one ceiling.
pub const MAX_PROTOCOL_TREASURIES: usize = 16;

/// The curve deployment's configuration. PDA `[b"curve_config"]`.
///
/// The launch curve — `initial_token_supply`, `initial_virtual_sol`,
/// `token_decimals`, `initial_virtual_token_reserves`,
/// `initial_real_token_reserves`, `lp_reserve_tokens` — is written once by
/// `initialize` and is fixed for the life of the deployment: no instruction
/// writes it afterwards, every coin is created with it, and different launch
/// economics need a new canonical deployment.
///
/// Account layout (8-byte discriminator first): authority @8,
/// pending_authority @40, initial_token_supply @72, initial_virtual_sol @80,
/// token_decimals @88, paused @89 ([`GlobalConfig::PAUSED_OFFSET`]), bump
/// @90, initial_virtual_token_reserves @91, initial_real_token_reserves @99,
/// lp_reserve_tokens @107, protocol_treasuries @115 (u32 length + 32-byte
/// entries). Allocated at its maximum, 631 bytes ([`GlobalConfig::LEN`]) —
/// the only size every context loads it at (`crate::state::exact_size`).
///
/// `paused` sits at a fixed offset because EscapeSwap reads it from the raw
/// account bytes on every swap (`escape_swap::states::curve_pause`); the
/// layout is pinned against EscapeSwap's constants by
/// `tests::escape_swap_reads_the_global_stop`.
#[account]
#[derive(InitSpace)]
pub struct GlobalConfig {
    /// Authority that performs every curve admin action.
    pub authority: Pubkey,

    /// Pending authority for the two-step transfer (zero = none).
    pub pending_authority: Pubkey,

    /// Total token supply minted into each coin's token vault at `create`
    /// (base units). Pump.fun parity: `1_000_000_000_000_000` (1B display with
    /// 6 decimals).
    pub initial_token_supply: u64,

    /// Each coin's initial virtual SOL reserve (lamports), which anchors the
    /// constant-product formula. Pump.fun parity: `30_000_000_000` (30 SOL).
    pub initial_virtual_sol: u64,

    /// Decimals of each coin's mint. Pump.fun parity: 6. Read only by
    /// `create`: a coin's trades use its own mint's decimals.
    pub token_decimals: u8,

    /// The ONE Solana global stop. While true, `create`, `buy` (and so
    /// graduation) and `sell` refuse with `Paused`, and EscapeSwap refuses
    /// every swap. `initialize` installs it true; only `unpause` clears it.
    pub paused: bool,

    /// PDA bump seed.
    pub bump: u8,

    /// Each coin's initial **virtual** token reserve — sets the curve's
    /// starting marginal price together with `initial_virtual_sol`. Pump.fun
    /// parity: `1_073_000_000_000_000` (1.073B). Strictly greater than
    /// `initial_real_token_reserves`.
    pub initial_virtual_token_reserves: u64,

    /// Each coin's initial **real** token reserve — the amount sellable on
    /// the curve. Pump.fun parity: `793_100_000_000_000` (793.1M). When it
    /// reaches 0, the coin graduates.
    pub initial_real_token_reserves: u64,

    /// Tokens each coin holds aside at create for LP seeding at graduation.
    /// Pump.fun parity: `206_900_000_000_000` (206.9M). Invariant:
    /// `initial_real_token_reserves + lp_reserve_tokens == initial_token_supply`.
    pub lp_reserve_tokens: u64,

    /// Allowlist of protocol-treasury wallet addresses. On every
    /// trade the program validates the passed protocol-fee recipient is a
    /// member of this list (Anchor cannot express `Vec<Pubkey>` membership
    /// as an account constraint, so trade handlers scan it in-body — mirrors
    /// EscapeSwap's `swap_base_input`). The SDK performs the uniform random
    /// pick per trade; the program only validates.
    #[max_len(MAX_PROTOCOL_TREASURIES)]
    pub protocol_treasuries: Vec<Pubkey>,
}

impl GlobalConfig {
    /// Account size: the discriminator and every field at its maximum.
    pub const LEN: usize = Self::DISCRIMINATOR.len() + Self::INIT_SPACE;

    /// Byte offset (discriminator included) of [`GlobalConfig::paused`].
    pub const PAUSED_OFFSET: usize = 89;

    /// True if `candidate` is one of the allowlisted protocol treasuries
    /// (the protocol-fee recipients). Linear scan — the list is capped at
    /// [`MAX_PROTOCOL_TREASURIES`] (16), so this is ~16 pubkey compares,
    /// negligible CU. Mirrors EscapeSwap's swap-side allowlist scan.
    pub fn is_protocol_treasury(&self, candidate: &Pubkey) -> bool {
        self.protocol_treasuries.iter().any(|t| t == candidate)
    }

    /// The launch curve every coin of this deployment is created with.
    pub fn curve_params(&self) -> CurveParams {
        CurveParams {
            initial_token_supply: self.initial_token_supply,
            initial_virtual_sol: self.initial_virtual_sol,
            token_decimals: self.token_decimals,
            initial_virtual_token_reserves: self.initial_virtual_token_reserves,
            initial_real_token_reserves: self.initial_real_token_reserves,
            lp_reserve_tokens: self.lp_reserve_tokens,
        }
    }
}

/// The parameters a coin's curve launches with — the deployment's
/// launch curve, fixed when the deployment is initialized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurveParams {
    pub initial_token_supply: u64,
    pub initial_virtual_sol: u64,
    pub token_decimals: u8,
    pub initial_virtual_token_reserves: u64,
    pub initial_real_token_reserves: u64,
    pub lp_reserve_tokens: u64,
}

/// Validate the launch curve before `initialize` stores it: every coin it
/// launches must be buyable and must be able to graduate.
///
/// 1. `token_decimals ≤ 9` (`InvalidTokenDecimals`).
/// 2. Supply, virtual SOL, real reserve and LP reserve are all non-zero.
/// 3. `real + lp == supply` — the vault's supply is exactly the sellable
///    reserve plus the graduation LP seed.
/// 4. `virtual_token > real` — selling the whole real reserve is a finite
///    move along the curve.
/// 5. The SOL the curve collects by selling its whole real reserve exceeds
///    `pool_rent_reserve`, the rent buffer graduation reserves for the pool
///    accounts, so the graduation seed is positive.
///
/// Rules 2–5 fail with `InvalidConfig`.
pub fn validate_curve_params(p: &CurveParams, pool_rent_reserve: u64) -> Result<()> {
    require!(p.token_decimals <= 9, EscapeCurveError::InvalidTokenDecimals);
    require!(
        p.initial_token_supply > 0
            && p.initial_virtual_sol > 0
            && p.initial_real_token_reserves > 0
            && p.lp_reserve_tokens > 0,
        EscapeCurveError::InvalidConfig
    );
    require!(
        p.initial_real_token_reserves.checked_add(p.lp_reserve_tokens) == Some(p.initial_token_supply),
        EscapeCurveError::InvalidConfig
    );
    require!(
        p.initial_virtual_token_reserves > p.initial_real_token_reserves,
        EscapeCurveError::InvalidConfig
    );
    let graduation_sol = crate::math::calculate_sol_for_exact_tokens(
        p.initial_virtual_sol,
        p.initial_virtual_token_reserves,
        p.initial_real_token_reserves,
    )
    .map_err(|_| error!(EscapeCurveError::InvalidConfig))?;
    require!(graduation_sol > pool_rent_reserve, EscapeCurveError::InvalidConfig);
    Ok(())
}

/// Validate the protocol-treasury allowlist against the invariants below.
/// Run on every admin write so the trade-side membership scan can assume a
/// usable list. Mirrors EscapeSwap's `validate_protocol_treasuries`:
///
/// 1. Non-empty (an empty list would route every trade's protocol fee nowhere).
/// 2. Length within [`MAX_PROTOCOL_TREASURIES`] (Anchor allocation cap).
/// 3. No default (all-zero) address: nobody can sign for it, so every fee
///    routed there would be lost.
/// 4. No duplicate entries (duplicates would skew the SDK-side uniform
///    random pick and serve no purpose).
pub fn validate_protocol_treasuries(treasuries: &[Pubkey]) -> Result<()> {
    require!(
        !treasuries.is_empty(),
        EscapeCurveError::EmptyProtocolTreasuries
    );
    require!(
        treasuries.len() <= MAX_PROTOCOL_TREASURIES,
        EscapeCurveError::TooManyProtocolTreasuries
    );
    require!(
        treasuries.iter().all(|t| *t != Pubkey::default()),
        EscapeCurveError::DefaultProtocolTreasury
    );

    for i in 0..treasuries.len() {
        for j in (i + 1)..treasuries.len() {
            require!(
                treasuries[i] != treasuries[j],
                EscapeCurveError::DuplicateProtocolTreasury
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anchor_lang::Discriminator;

    fn keys(n: usize) -> Vec<Pubkey> {
        (0..n).map(|_| Pubkey::new_unique()).collect()
    }

    fn rejects(list: &[Pubkey], want: EscapeCurveError) {
        assert_eq!(validate_protocol_treasuries(list).unwrap_err(), want.into());
    }

    #[test]
    fn validate_protocol_treasuries_rules() {
        validate_protocol_treasuries(&keys(1)).unwrap();
        validate_protocol_treasuries(&keys(4)).unwrap();
        validate_protocol_treasuries(&keys(MAX_PROTOCOL_TREASURIES)).unwrap();

        rejects(&[], EscapeCurveError::EmptyProtocolTreasuries);
        rejects(&keys(MAX_PROTOCOL_TREASURIES + 1), EscapeCurveError::TooManyProtocolTreasuries);
        let mut with_default = keys(3);
        with_default[1] = Pubkey::default();
        rejects(&with_default, EscapeCurveError::DefaultProtocolTreasury);
        let mut duplicated = keys(3);
        duplicated[2] = duplicated[0];
        rejects(&duplicated, EscapeCurveError::DuplicateProtocolTreasury);
    }

    fn sample(paused: bool, treasuries: Vec<Pubkey>) -> GlobalConfig {
        GlobalConfig {
            authority: Pubkey::new_unique(),
            pending_authority: Pubkey::new_unique(),
            initial_token_supply: 1_000_000_000_000_000,
            initial_virtual_sol: 30_000_000_000,
            token_decimals: 6,
            paused,
            bump: 254,
            initial_virtual_token_reserves: 1_073_000_000_000_000,
            initial_real_token_reserves: 793_100_000_000_000,
            lp_reserve_tokens: 206_900_000_000_000,
            protocol_treasuries: treasuries,
        }
    }

    /// The account allocation: `8 + INIT_SPACE`, as `initialize` creates it.
    fn allocated(cfg: &GlobalConfig) -> Vec<u8> {
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();
        data.resize(8 + GlobalConfig::INIT_SPACE, 0);
        data
    }

    /// The account size and the serialized offsets that off-chain readers
    /// decode by fixed position (the off-chain transaction builder's decoder
    /// of this account, and the operator tooling). A
    /// field added, removed or reordered here moves these offsets, and every
    /// fixed-offset reader with them. authority 32 + pending_authority 32 +
    /// 2 × u64 + 3 × u8 + 3 × u64 + protocol_treasuries 4+16·32.
    #[test]
    fn global_config_layout_is_pinned() {
        assert_eq!(GlobalConfig::INIT_SPACE, 623);
        assert_eq!(GlobalConfig::LEN, 631);

        let treasury = Pubkey::new_unique();
        let cfg = sample(true, vec![treasury]);
        let mut data = Vec::new();
        cfg.try_serialize(&mut data).unwrap();

        let u64_at = |off: usize| u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        assert_eq!(&data[..8], GlobalConfig::DISCRIMINATOR);
        assert_eq!(&data[8..40], cfg.authority.as_ref());
        assert_eq!(&data[40..72], cfg.pending_authority.as_ref());
        assert_eq!(u64_at(72), cfg.initial_token_supply);
        assert_eq!(u64_at(80), cfg.initial_virtual_sol);
        assert_eq!(data[88..91], [6, 1, 254]);
        assert_eq!(data[GlobalConfig::PAUSED_OFFSET], 1);
        assert_eq!(u64_at(91), cfg.initial_virtual_token_reserves);
        assert_eq!(u64_at(99), cfg.initial_real_token_reserves);
        assert_eq!(u64_at(107), cfg.lp_reserve_tokens);
        assert_eq!(data[115..119], 1u32.to_le_bytes());
        assert_eq!(&data[119..151], treasury.as_ref());
        assert_eq!(data.len(), 151);
        assert_eq!(allocated(&cfg).len(), 631);

        let mut running = Vec::new();
        sample(false, vec![treasury]).try_serialize(&mut running).unwrap();
        assert_eq!(running[GlobalConfig::PAUSED_OFFSET], 0);
    }

    /// EscapeSwap reads the global stop from this account's raw bytes on every
    /// swap, by the layout constants it exports. Pin this program's PDA seed,
    /// discriminator, account size and `paused` offset to them, and prove
    /// EscapeSwap's own reader reads this program's serialized account
    /// correctly.
    #[test]
    fn escape_swap_reads_the_global_stop() {
        use escape_swap::states::{
            derive_curve_global_config, read_curve_paused, CURVE_GLOBAL_CONFIG_DISCRIMINATOR,
            CURVE_GLOBAL_CONFIG_LEN, CURVE_GLOBAL_CONFIG_PAUSED_OFFSET, CURVE_GLOBAL_CONFIG_SEED,
        };

        assert_eq!(CURVE_GLOBAL_CONFIG_SEED, GLOBAL_CONFIG_SEED);
        assert_eq!(CURVE_GLOBAL_CONFIG_DISCRIMINATOR, GlobalConfig::DISCRIMINATOR);
        assert_eq!(CURVE_GLOBAL_CONFIG_PAUSED_OFFSET, GlobalConfig::PAUSED_OFFSET);
        assert_eq!(CURVE_GLOBAL_CONFIG_LEN, GlobalConfig::LEN);

        let (pda, _) = Pubkey::find_program_address(&[GLOBAL_CONFIG_SEED], &crate::ID);
        assert_eq!(derive_curve_global_config(), pda);

        for (paused, treasuries) in [(true, keys(1)), (false, keys(1)), (true, keys(16)), (false, keys(16))] {
            let mut data = allocated(&sample(paused, treasuries));
            let mut lamports = 1u64;
            let owner = crate::ID;
            let info = AccountInfo::new(&pda, false, false, &mut lamports, &mut data, &owner, false, 0);
            assert_eq!(read_curve_paused(&info, &pda).unwrap(), paused);
        }
    }

    fn launch() -> CurveParams {
        sample(false, vec![]).curve_params()
    }

    /// The graduation rent buffer at the current rent parameters (~0.013 SOL).
    fn rent_reserve() -> u64 {
        crate::instructions::graduate::pool_creation_rent_reserve(&Rent::default()).unwrap()
    }

    fn invalid(p: CurveParams, want: EscapeCurveError) {
        assert_eq!(validate_curve_params(&p, rent_reserve()).unwrap_err(), want.into(), "{p:?}");
    }

    #[test]
    fn launch_and_bench_configs_are_valid() {
        validate_curve_params(&launch(), rent_reserve()).unwrap();
        // The program bench's test-scale curve: 1/1000 of the launch supply on
        // a 0.03 SOL virtual anchor — it sells out for ~0.085 SOL.
        let bench = CurveParams {
            initial_token_supply: 1_000_000_000_000,
            initial_virtual_sol: 30_000_000,
            token_decimals: 6,
            initial_virtual_token_reserves: 1_073_000_000_000,
            initial_real_token_reserves: 793_100_000_000,
            lp_reserve_tokens: 206_900_000_000,
        };
        validate_curve_params(&bench, rent_reserve()).unwrap();
        for decimals in [0u8, 9] {
            validate_curve_params(&CurveParams { token_decimals: decimals, ..launch() }, rent_reserve()).unwrap();
        }
    }

    #[test]
    fn invalid_configs_are_refused() {
        let l = launch();
        invalid(CurveParams { token_decimals: 10, ..l }, EscapeCurveError::InvalidTokenDecimals);
        invalid(CurveParams { initial_token_supply: 0, ..l }, EscapeCurveError::InvalidConfig);
        invalid(CurveParams { initial_virtual_sol: 0, ..l }, EscapeCurveError::InvalidConfig);
        invalid(CurveParams { initial_real_token_reserves: 0, ..l }, EscapeCurveError::InvalidConfig);
        invalid(CurveParams { lp_reserve_tokens: 0, ..l }, EscapeCurveError::InvalidConfig);
        // The retired single-reserve shape: everything sellable, no LP seed.
        invalid(
            CurveParams { initial_real_token_reserves: l.initial_token_supply, lp_reserve_tokens: 0, ..l },
            EscapeCurveError::InvalidConfig,
        );
        // The retired all-zero bootstrap shape.
        invalid(
            CurveParams {
                initial_token_supply: 0,
                initial_virtual_sol: 0,
                token_decimals: 6,
                initial_virtual_token_reserves: 0,
                initial_real_token_reserves: 0,
                lp_reserve_tokens: 0,
            },
            EscapeCurveError::InvalidConfig,
        );
        // real + lp ≠ supply (both directions), and an overflowing sum.
        invalid(CurveParams { lp_reserve_tokens: l.lp_reserve_tokens + 1, ..l }, EscapeCurveError::InvalidConfig);
        invalid(CurveParams { lp_reserve_tokens: l.lp_reserve_tokens - 1, ..l }, EscapeCurveError::InvalidConfig);
        invalid(
            CurveParams { initial_real_token_reserves: u64::MAX, lp_reserve_tokens: 1, ..l },
            EscapeCurveError::InvalidConfig,
        );
        // virtual token reserve must be strictly above the real reserve.
        invalid(
            CurveParams { initial_virtual_token_reserves: l.initial_real_token_reserves, ..l },
            EscapeCurveError::InvalidConfig,
        );
        invalid(
            CurveParams { initial_virtual_token_reserves: l.initial_real_token_reserves - 1, ..l },
            EscapeCurveError::InvalidConfig,
        );
    }

    #[test]
    fn graduation_sol_must_exceed_the_pool_rent_reserve() {
        // A curve whose whole real reserve sells for at most the rent buffer
        // could never seed its pool.
        let tiny = CurveParams {
            initial_token_supply: 1_000_000,
            initial_virtual_sol: 1_000,
            token_decimals: 6,
            initial_virtual_token_reserves: 2_000_000,
            initial_real_token_reserves: 800_000,
            lp_reserve_tokens: 200_000,
        };
        // 1_000 × 2_000_000 / 1_200_000 − 1_000 → 667 lamports to sell out.
        let graduation_sol = crate::math::calculate_sol_for_exact_tokens(1_000, 2_000_000, 800_000).unwrap();
        assert_eq!(graduation_sol, 667);
        validate_curve_params(&tiny, graduation_sol - 1).unwrap();
        assert_eq!(
            validate_curve_params(&tiny, graduation_sol).unwrap_err(),
            EscapeCurveError::InvalidConfig.into()
        );
        invalid(tiny, EscapeCurveError::InvalidConfig);
    }
}
