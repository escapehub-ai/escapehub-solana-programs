//! Atomic graduation — the tail of the curve-completing `buy`.
//!
//! When a buy drains the curve's real token reserve to zero, the SAME
//! transaction creates the coin's canonical pool on EscapeSwap (our AMM) via a
//! single CPI into `escape_swap::initialize_canonical_pool`, seeds it with the
//! curve's held-back base tokens + accumulated SOL, mints the initial LP, and
//! burns it — all atomically, so the LP is never claimable. There is **no** standalone
//! `migrate` instruction, no keeper, no permissionless cranker, and no
//! "graduated-but-unmigrated" limbo state.
//!
//! ## Who signs
//!
//! The bonding-curve PDA is `caller_authority` (pool-creation gate + base/LP token
//! authority) and the system-owned `curve_vault` PDA is the rent payer and the
//! source of the native quote seed. Both are signed in ONE `invoke_signed` (two
//! seed sets) — `curve_vault` because the System Program rejects the
//! program-owned `bonding_curve` data PDA as a `create_account` / `transfer`
//! source.
//!
//! ## SOL accounting (no fee, residual → pool)
//!
//! The pool's quote (wSOL) seed is `curve SOL − runtime rent for the new pool
//! accounts`, with **no flat migration fee and no treasury skim** (pump.fun
//! charges no migration fee). The exact rent is hard to predict from
//! escape_curve, so we reserve a conservative runtime-computed buffer
//! (`pool_creation_rent_reserve`, ≥ actual) and hand the rest to the callee as
//! the quote seed: the callee moves it as NATIVE lamports from `curve_vault`
//! into its freshly created native wSOL `quote_vault` and `sync_native`s it
//! (there is no curve-side wSOL account). The CPI debits the *actual* rent from
//! `curve_vault`; we then sweep the post-CPI `curve_vault` residual **into the
//! pool's quote vault**. The buffer therefore cancels out: the pool seed settles
//! to exactly `curve SOL − actual rent` (the curve's own residual belongs to the
//! AMM seed). Only that legitimate residual is swept; any EXTERNAL
//! pre-fund of the predictable `curve_vault` / pool-account PDAs is deliberately
//! left behind (quarantined) in `curve_vault` so it can never inflate the pool's
//! opening price — see the Step 0 snapshot + Step 3 quarantine.
//!
//! ## The curve_vault rent floor
//!
//! `curve_vault` also holds its permanent rent floor (`custody`): the
//! rent-exempt minimum the coin's creation funds — paid by the creation's
//! payer: the creator inside `create`, the first buyer inside
//! `create_staged_and_buy` — never part of the tracked reserve. Graduation
//! retains it — the vault ends at exactly `floor + quarantine` — so the vault
//! stays rent-exempt after the sweep and no amount of dust can make the
//! graduating transaction fail its rent check. The floor is neither seeded nor
//! counted as dust: of the lamports above the tracked reserve, the first
//! `floor` are the floor and only the rest is dust. Every curve funds its floor
//! when its coin is created, so a vault holding less than the floor above its
//! tracked reserve violates that invariant and graduation fails closed
//! (`CurveVaultFloorMissing`) — it never takes pool liquidity to make up a
//! missing floor.

use anchor_lang::prelude::*;
use anchor_spl::token_2022::spl_token_2022;
use anchor_spl::token_interface::{self, SyncNative};

use crate::errors::EscapeCurveError;
use crate::instructions::custody;

/// Native SOL mint (wSOL) — the quote mint of every EscapeSwap pool (the only quote asset).
/// So11111111111111111111111111111111111111112
pub const WSOL_MINT: Pubkey = escape_swap::QUOTE_MINT;

/// Conservative upper bound on an SPL token account's size (a Token-2022
/// account with `ImmutableOwner` is ~170 bytes; 256 is a safe ceiling).
const TOKEN_ACCOUNT_LEN_MAX: usize = 256;
/// Conservative upper bound on an SPL mint's size (a zero-extension Token-2022
/// mint is 82 bytes; 256 is a safe ceiling).
const MINT_LEN_MAX: usize = 256;

/// The graduation account set, grouped so the buy handler's call site stays
/// small. Everything is `AccountInfo` so the struct is independent of how the
/// caller's accounts context types each account.
pub struct GraduationAccounts<'a, 'info> {
    /// Bonding-curve data PDA — `caller_authority` (the only pool creator) + base/LP token
    /// authority. Signed via `invoke_signed` with `bonding-curve` seeds.
    pub bonding_curve: &'a AccountInfo<'info>,
    /// System-owned curve SOL custody PDA — the CPI's rent payer and native
    /// quote-seed source. Signed via `invoke_signed` with `curve-vault` seeds.
    pub curve_vault: &'a AccountInfo<'info>,
    /// Curve's Token-2022 reserve ATA = the callee's `caller_base_account`.
    pub token_vault: &'a AccountInfo<'info>,
    /// Base mint (the launchpad coin).
    pub token_mint: &'a AccountInfo<'info>,
    /// wSOL mint (the pool quote side).
    pub wsol_mint: &'a AccountInfo<'info>,
    /// Curve PDA's LP ATA — minted then burned to 0 by the callee.
    pub curve_lp_token: &'a AccountInfo<'info>,
    pub escape_swap_program: &'a AccountInfo<'info>,
    pub escape_swap_global_config: &'a AccountInfo<'info>,
    pub escape_swap_authority: &'a AccountInfo<'info>,
    pub pool_state: &'a AccountInfo<'info>,
    pub lp_mint: &'a AccountInfo<'info>,
    pub base_vault: &'a AccountInfo<'info>,
    pub quote_vault: &'a AccountInfo<'info>,
    /// Token-2022 program (LP mint program + base-side token program).
    pub token_2022_program: &'a AccountInfo<'info>,
    /// Legacy SPL Token program (wSOL is legacy — quote side).
    pub quote_token_program: &'a AccountInfo<'info>,
    pub associated_token_program: &'a AccountInfo<'info>,
    pub system_program: &'a AccountInfo<'info>,
}

/// Transfer system-program lamports from a PDA to an account, signed by the
/// PDA seeds.
#[inline(never)]
fn transfer_lamports_from_pda<'info>(
    system_program: &AccountInfo<'info>,
    from_pda: &AccountInfo<'info>,
    to: &AccountInfo<'info>,
    signer_seeds: &[&[&[u8]]],
    amount: u64,
) -> Result<()> {
    anchor_lang::system_program::transfer(
        CpiContext::new_with_signer(
            system_program.clone(),
            anchor_lang::system_program::Transfer {
                from: from_pda.clone(),
                to: to.clone(),
            },
            signer_seeds,
        ),
        amount,
    )
}

/// Conservatively over-estimate the rent `initialize_canonical_pool` will
/// consume from `curve_vault` for the five accounts it allocates (pool_state,
/// lp_mint, caller_lp_token, base_vault, quote_vault).
/// Computed at runtime from the `Rent` sysvar — never hardcoded.
/// Over-estimation is SAFE: the post-CPI residual is swept into the pool's
/// quote vault, so the pool seed settles to exactly `curve SOL − actual rent`
/// regardless of the buffer. Config validation requires every curve's
/// sell-out SOL to exceed it (`state::validate_curve_params`), so every coin
/// can graduate.
pub(crate) fn pool_creation_rent_reserve(rent: &Rent) -> Result<u64> {
    rent.minimum_balance(escape_swap::states::PoolState::LEN)
        .checked_add(rent.minimum_balance(MINT_LEN_MAX)) // lp_mint
        .and_then(|v| v.checked_add(rent.minimum_balance(TOKEN_ACCOUNT_LEN_MAX))) // caller_lp_token
        .and_then(|v| v.checked_add(rent.minimum_balance(TOKEN_ACCOUNT_LEN_MAX))) // base_vault
        .and_then(|v| v.checked_add(rent.minimum_balance(TOKEN_ACCOUNT_LEN_MAX))) // quote_vault
        .ok_or(EscapeCurveError::MathOverflow.into())
}

/// Final on-chain pool reserves after the atomic graduation seed + sweep.
/// The escape_curve-side `GraduationEvent` carries these so the indexer prices the
/// pool from the AUTHORITATIVE post-sweep balances.
pub struct GraduationReserves {
    pub pool: Pubkey,
    pub base_reserve: u64,
    pub quote_reserve: u64,
}

/// How a graduation splits the SOL `curve_vault` holds at entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GraduationSolPlan {
    /// Native quote seed handed to the pool-creation CPI.
    pub sol_for_pool: u64,
    /// External dust on `curve_vault`: whatever it holds above the tracked
    /// reserve AND the rent floor. Quarantined, never seeded.
    pub curve_vault_dust: u64,
}

/// Plan the graduation SOL from `curve_vault`'s balance at entry.
///
/// The lamports above the tracked reserve are the rent floor first, then
/// external dust. The seed is `tracked − rent_reserve`, so the pool settles
/// (after the residual sweep) to exactly `tracked − actual pool rent`. The
/// floor is funded when the coin is created (`create` or
/// `create_staged_and_buy`) and never part of the reserve, so the vault always
/// holds at least `tracked + floor`; a vault that does not violates that
/// invariant and the plan fails closed (`CurveVaultFloorMissing`).
pub(crate) fn plan_graduation_sol(
    cv_balance_at_entry: u64,
    tracked_sol_reserve: u64,
    rent_floor: u64,
    rent_reserve: u64,
) -> Result<GraduationSolPlan> {
    // Defense-in-depth: curve_vault always holds at least the tracked reserve —
    // every tracked lamport came from a real transfer into this PDA. Guards
    // against a logic error seeding more than is present.
    let above_tracked = cv_balance_at_entry
        .checked_sub(tracked_sol_reserve)
        .ok_or(EscapeCurveError::InsufficientFunds)?;
    let curve_vault_dust = above_tracked
        .checked_sub(rent_floor)
        .ok_or(EscapeCurveError::CurveVaultFloorMissing)?;
    require!(
        tracked_sol_reserve > rent_reserve,
        EscapeCurveError::InsufficientFunds
    );
    Ok(GraduationSolPlan {
        sol_for_pool: tracked_sol_reserve - rent_reserve,
        curve_vault_dust,
    })
}

/// The part of the post-CPI `curve_vault` balance that belongs to the pool
/// seed: everything above the quarantined external SOL and the rent floor.
/// `curve_vault` keeps exactly `quarantine + rent_floor`.
pub(crate) fn sweepable_residual(cv_after: u64, quarantine: u64, rent_floor: u64) -> Result<u64> {
    let retained = quarantine
        .checked_add(rent_floor)
        .ok_or(EscapeCurveError::MathOverflow)?;
    Ok(cv_after.saturating_sub(retained))
}

/// Read an SPL / Token-2022 token account's `amount` (works for both the legacy
/// wSOL quote vault and the Token-2022 base vault).
fn token_account_amount(info: &AccountInfo<'_>) -> Result<u64> {
    let data = info.try_borrow_data()?;
    Ok(
        spl_token_2022::extension::StateWithExtensions::<spl_token_2022::state::Account>::unpack(
            &data,
        )?
        .base
        .amount,
    )
}

/// Execute the atomic graduation. Called from the graduation tail of `buy` once
/// `token_reserve` has hit zero. `lp_reserve_tokens` is the held-back base amount
/// seeded into the pool (the curve's `lp_reserve_tokens`, which is exactly what
/// `token_vault` holds at this point). `tracked_sol_reserve` is the curve's
/// authoritative `sol_reserve` — the ONLY SOL that may seed the pool ("no
/// more, no less"); external dust on the predictable `curve_vault` PDA or on any
/// pool account the callee creates is quarantined, never seeded. Returns the
/// final post-sweep pool reserves.
#[inline(never)]
pub fn execute_atomic_graduation<'info>(
    accts: &GraduationAccounts<'_, 'info>,
    token_mint_key: Pubkey,
    bc_bump: u8,
    cv_bump: u8,
    lp_reserve_tokens: u64,
    tracked_sol_reserve: u64,
) -> Result<GraduationReserves> {
    // wSOL mint pin (the only quote asset). The callee re-validates against
    // its own `QUOTE_MINT`; this is the escape_curve front line.
    require_keys_eq!(
        accts.wsol_mint.key(),
        WSOL_MINT,
        EscapeCurveError::InvalidWsolMint
    );

    // Defense-in-depth: token_vault must be the curve's canonical Token-2022
    // reserve ATA of (bonding_curve, token_mint). The buy's account context
    // binds it first; the callee's `token::authority`/`token::mint` checks bind
    // it again.
    require_keys_eq!(
        accts.token_vault.key(),
        custody::canonical_token_vault(accts.bonding_curve.key, &token_mint_key),
        EscapeCurveError::InvalidTokenVault
    );

    // The held-back LP reserve must be fully present in token_vault. Deposit
    // EXACTLY `lp_reserve_tokens` — `token_vault` is a public ATA, so a griefer
    // could dust it; an exact deposit makes any surplus the griefer's loss
    // (stranded), never skewing the pool's initial base liquidity.
    require!(lp_reserve_tokens > 0, EscapeCurveError::InsufficientFunds);
    let token_vault_balance = token_account_amount(accts.token_vault)?;
    require!(
        token_vault_balance >= lp_reserve_tokens,
        EscapeCurveError::GraduationInvariant
    );

    // PDA signer seeds.
    let cv_bump_arr = [cv_bump];
    let bc_bump_arr = [bc_bump];
    let cv_seeds: &[&[u8]] = &[b"curve-vault", token_mint_key.as_ref(), &cv_bump_arr];
    let bc_seeds: &[&[u8]] = &[b"bonding-curve", token_mint_key.as_ref(), &bc_bump_arr];

    // ── Step 0: dust quarantine snapshots (exact pool seed).
    // The pool must be seeded with EXACTLY the curve's tracked SOL minus the
    // runtime rent — "no more, no less". But `curve_vault` is a system-owned PDA
    // at a derivable address, so anyone can pre-fund it before the draining buy.
    // We seed from the AUTHORITATIVE tracked `tracked_sol_reserve`
    // (= curve.sol_reserve), never from the raw lamport balance, and we compute
    // how much EXTERNAL dust is present so the post-CPI residual sweep can leave
    // it behind (quarantined in curve_vault) rather than inject it into the pool.
    // We do NOT hard-reject dust: the PDA address is public, so a
    // revert-on-dust would be a trivial DoS (grief every graduation with 1
    // lamport). Quarantine, don't reject. The dust is what the vault holds
    // above the tracked reserve AND its rent floor (`plan_graduation_sol`).
    let rent = Rent::get()?;
    let rent_floor = custody::curve_vault_rent_floor(&rent);
    let cv_balance_at_entry = accts.curve_vault.lamports();
    // External leak vectors on the callee-created accounts (pool exactness).
    // EVERY account the escape_swap CPI creates is a derivable, still-uninitialized,
    // system-owned PDA → anyone can pre-fund it. Two ways a pre-fund could reach
    // the pool: (a) a NATIVE (wSOL) vault wraps the pre-fund into its tradeable
    // `amount` (the quote_vault); (b) for ANY account, a pre-fund reduces the
    // curve's rent top-up, and the freed rent would be swept into the pool at
    // Step 3 (the rent-subsidy leak). We close BOTH uniformly: snapshot the
    // pre-existing lamports of EVERY callee-created account HERE (pre-CPI) and
    // quarantine the right amount in Step 3.
    //   - base_vault / quote_vault / pool_state are created by the callee's
    //     prefund-safe helper: it drains their pre-fund into curve_vault DURING
    //     the CPI (after the cv_balance_at_entry snapshot above, so the plan's
    //     curve_vault_dust does NOT capture it) and creates them fresh at full
    //     rent → the drained pre-fund is held back here in FULL.
    //   - lp_mint / caller_lp_token use Anchor `init`, which in this Anchor
    //     version tops up only the rent shortfall (prefund-TOLERANT → no DoS).
    //     Their pre-fund stays on the account as dead over-rent and never enters
    //     curve_vault; the ONLY external SOL the curve keeps is the rent it was
    //     spared paying = min(pre-fund, the account's actual rent), so Step 3
    //     quarantines exactly that rent-subsidy (capped at the account's REAL
    //     post-CPI rent — not the over-estimate). Quarantining the full pre-fund
    //     instead would over-hold the legitimate rent buffer and under-seed the
    //     pool; the capped term makes the pool settle to EXACTLY
    //     tracked − actual_rent for any pre-fund.
    // QUARANTINE, never hard-reject (the addresses are public → revert-on-prefund
    // is a trivial graduation DoS).
    let quote_vault_preexisting = accts.quote_vault.lamports();
    let base_vault_preexisting = accts.base_vault.lamports();
    let pool_state_preexisting = accts.pool_state.lamports();
    let lp_mint_preexisting = accts.lp_mint.lamports();
    let lp_token_preexisting = accts.curve_lp_token.lamports();

    // ── Step 1: size the quote seed from the TRACKED reserve, not the raw vault
    // balance. seed = tracked_sol_reserve − rent_reserve, where rent_reserve is
    // a conservative runtime over-estimate of the rent the callee will debit
    // from curve_vault (the plan fails closed when the vault lacks its rent
    // floor). The residual sweep (Step 3)
    // reconciles the buffer back into the pool, while leaving the quarantined
    // external SOL and the rent floor behind, so the pool ends at exactly
    // `tracked_sol_reserve − actual_rent`.
    let plan = plan_graduation_sol(
        cv_balance_at_entry,
        tracked_sol_reserve,
        rent_floor,
        pool_creation_rent_reserve(&rent)?,
    )?;
    let sol_for_pool = plan.sol_for_pool;
    // The FULL `sol_for_pool` is seeded. The callee DRAINS any pre-funded
    // quote_vault back into curve_vault and creates the vault fresh (amount = 0)
    // before the native seed transfer, so the curve's seed is the only quote
    // liquidity regardless of any pre-fund. Because `sol_for_pool > 0` always
    // holds (`plan_graduation_sol` requires the reserve to exceed the rent
    // buffer), `init_quote_amount > 0` always → the callee's
    // InitialReservesZero check can never trip → graduation stays live for ANY
    // pre-fund (no DoS). The drained pre-fund lands in curve_vault DURING the CPI
    // (after the entry snapshots), so Step 3 holds it back via the
    // `quote_vault_preexisting` quarantine term.

    // ── Step 2: CPI `escape_swap::initialize_canonical_pool`. ONE
    // `invoke_signed` carries both PDA seed sets — bonding_curve satisfies
    // EscapeSwap's `caller_authority` gate and signs the base/LP transfers + the LP
    // burn; curve_vault signs as the rent payer and as the source of the
    // `sol_for_pool` native quote seed. The callee creates the pool + vaults +
    // LP mint, seeds liquidity, mints then BURNS all LP, and closes both LP
    // authorities, all in this instruction. Errors propagate verbatim.
    let signer: &[&[&[u8]]] = &[bc_seeds, cv_seeds];
    let cpi_accounts = escape_swap::cpi::accounts::InitializeCanonicalPool {
        caller_authority: accts.bonding_curve.clone(),
        curve_vault: accts.curve_vault.clone(),
        global_config: accts.escape_swap_global_config.clone(),
        authority: accts.escape_swap_authority.clone(),
        pool_state: accts.pool_state.clone(),
        base_mint: accts.token_mint.clone(),
        quote_mint: accts.wsol_mint.clone(),
        lp_mint: accts.lp_mint.clone(),
        caller_base_account: accts.token_vault.clone(),
        caller_lp_token: accts.curve_lp_token.clone(),
        base_vault: accts.base_vault.clone(),
        quote_vault: accts.quote_vault.clone(),
        lp_token_program: accts.token_2022_program.clone(),
        base_token_program: accts.token_2022_program.clone(),
        quote_token_program: accts.quote_token_program.clone(),
        associated_token_program: accts.associated_token_program.clone(),
        system_program: accts.system_program.clone(),
    };
    escape_swap::cpi::initialize_canonical_pool(
        CpiContext::new_with_signer(
            accts.escape_swap_program.clone(),
            cpi_accounts,
            signer,
        ),
        lp_reserve_tokens, // init_base_amount
        sol_for_pool,      // init_quote_amount (native lamports from curve_vault)
    )?;

    // ── Step 3: sweep ONLY the legitimate residual INTO the pool's quote vault
    // (the residual belongs to the AMM seed). The legitimate residual is the
    // unused rent buffer (`rent_reserve` over-estimate minus the actual rent the
    // callee debited), derived from the curve's own SOL. We leave behind
    // `quarantine` = every lamport that came from OUTSIDE the curve, so no
    // external SOL — direct (wrapped into the native quote vault) or indirect (a
    // pre-fund that freed rent the curve would otherwise have paid) — ever
    // inflates the pool's opening price.
    //
    // Two account classes contribute to the quarantine differently:
    //   - DRAINED accounts (quote_vault, base_vault, pool_state): the callee drains
    //     their FULL pre-fund into curve_vault (after the entry snapshot) and
    //     creates them fresh at full rent, so the entire pre-fund lands in
    //     curve_vault → quarantine the FULL pre-existing amount.
    //   - ANCHOR-`init` accounts (lp_mint, caller_lp_token): NOT drained. Anchor
    //     tops up only the rent SHORTFALL, so a pre-fund offsets the curve's
    //     top-up by at most the account's rent-exempt minimum; any excess strands
    //     ON the account as dead over-rent and never reaches curve_vault (so it
    //     can never reach the pool). The ONLY external SOL the curve "kept" is the
    //     rent subsidy = min(pre-fund, actual_rent) → quarantine exactly that. Cap
    //     at the account's ACTUAL rent-exempt minimum read from its REAL post-CPI
    //     data length (this captures the LP ATA's ImmutableOwner extension
    //     exactly) — NOT the MINT_LEN_MAX/TOKEN_ACCOUNT_LEN_MAX over-estimates,
    //     which would over-quarantine for pre-funds between the real rent and the
    //     ceiling and re-introduce the under-seed.
    //
    // With these terms the sweepable residual equals exactly the curve's own
    // unused rent buffer, so the pool settles to EXACTLY `tracked − actual_rent`
    // for any pre-fund of any callee account; the external surplus is stranded
    // (quarantined) in curve_vault next to the rent floor, which the vault keeps
    // too (`sweepable_residual`), ending at exactly `floor + quarantine` —
    // rent-exempt whatever the dust. The saturating subtraction there is a
    // defense-in-depth floor that never fires under correct operation.
    // QUARANTINE, never hard-reject — the addresses are public, so
    // revert-on-prefund would be a trivial graduation DoS.
    let lp_mint_q = lp_mint_preexisting.min(rent.minimum_balance(accts.lp_mint.data_len()));
    let lp_token_q =
        lp_token_preexisting.min(rent.minimum_balance(accts.curve_lp_token.data_len()));
    let quarantine = plan
        .curve_vault_dust
        .checked_add(quote_vault_preexisting) // drained → full
        .and_then(|v| v.checked_add(base_vault_preexisting)) // drained → full
        .and_then(|v| v.checked_add(pool_state_preexisting)) // drained → full
        .and_then(|v| v.checked_add(lp_mint_q)) // init → rent-subsidy only
        .and_then(|v| v.checked_add(lp_token_q)) // init → rent-subsidy only
        .ok_or(EscapeCurveError::MathOverflow)?;
    let sweepable = sweepable_residual(accts.curve_vault.lamports(), quarantine, rent_floor)?;
    if sweepable > 0 {
        transfer_lamports_from_pda(
            accts.system_program,
            accts.curve_vault,
            accts.quote_vault,
            &[cv_seeds],
            sweepable,
        )?;
        token_interface::sync_native(CpiContext::new(
            accts.quote_token_program.clone(),
            SyncNative {
                account: accts.quote_vault.clone(),
            },
        ))?;
    }

    // ── Step 4: read the FINAL post-sweep pool reserves so the escape_curve
    // GraduationEvent prices the pool from the authoritative balances.
    let base_reserve = token_account_amount(accts.base_vault)?;
    let quote_reserve = token_account_amount(accts.quote_vault)?;
    Ok(GraduationReserves {
        pool: accts.pool_state.key(),
        base_reserve,
        quote_reserve,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Rent::minimum_balance(0)` at the current parameters.
    const FLOOR: u64 = 890_880;
    /// Over-estimating pool-account rent buffer and the pool accounts' actual
    /// rent (shapes only — the plan is exact for any buffer ≥ actual rent).
    const RENT_RESERVE: u64 = 12_000_000;
    const ACTUAL_RENT: u64 = 9_000_000;
    const TRACKED: u64 = 85_000_000_000;
    const DUSTS: [u64; 7] = [0, 1, FLOOR - 1, FLOOR, FLOOR + 1, 2 * FLOOR + 7, 10_000_000_000];

    /// The SOL flow of one graduation, as `execute_atomic_graduation` runs it:
    /// the CPI debits the seed and the actual rent (reduced by the rent subsidy
    /// of pre-funded Anchor-`init` accounts) from curve_vault and drains the
    /// pre-funds of the drained accounts into it; the sweep then moves the
    /// residual. Returns (pool quote seed, curve_vault after the sweep).
    fn graduate(cv_at_entry: u64, drained_prefund: u64, init_rent_subsidy: u64) -> (u64, u64) {
        let plan = plan_graduation_sol(cv_at_entry, TRACKED, FLOOR, RENT_RESERVE).unwrap();
        let cv_after = cv_at_entry - plan.sol_for_pool - (ACTUAL_RENT - init_rent_subsidy) + drained_prefund;
        let quarantine = plan.curve_vault_dust + drained_prefund + init_rent_subsidy;
        let sweep = sweepable_residual(cv_after, quarantine, FLOOR).unwrap();
        (plan.sol_for_pool + sweep, cv_after - sweep)
    }

    #[test]
    fn floor_funded_vault_seeds_exactly_and_keeps_floor_plus_dust() {
        for dust in DUSTS {
            let (seed, cv_end) = graduate(TRACKED + FLOOR + dust, 0, 0);
            assert_eq!(seed, TRACKED - ACTUAL_RENT, "dust {dust}: seed == tracked − actual rent");
            assert_eq!(cv_end, FLOOR + dust, "dust {dust}: vault keeps floor + quarantined dust");
            let plan = plan_graduation_sol(TRACKED + FLOOR + dust, TRACKED, FLOOR, RENT_RESERVE).unwrap();
            assert_eq!(plan.curve_vault_dust, dust, "the floor is never counted as dust");
            assert_eq!(plan.sol_for_pool, TRACKED - RENT_RESERVE, "the floor is never seeded");
        }
    }

    #[test]
    fn floor_funded_vault_with_pool_account_prefunds_stays_exact() {
        for dust in DUSTS {
            let (seed, cv_end) = graduate(TRACKED + FLOOR + dust, 5_000_000_000, 1_461_600);
            assert_eq!(seed, TRACKED - ACTUAL_RENT, "dust {dust}: prefunds never reach the seed");
            assert_eq!(cv_end, FLOOR + dust + 5_000_000_000 + 1_461_600, "dust {dust}");
        }
    }

    #[test]
    fn vault_without_its_full_floor_fails_closed() {
        // Anything short of `tracked + floor` violates the rent-floor invariant:
        // graduation refuses, never seeding less to make up the floor.
        for missing in [1, FLOOR / 2, FLOOR - 1, FLOOR] {
            assert_eq!(
                plan_graduation_sol(TRACKED + FLOOR - missing, TRACKED, FLOOR, RENT_RESERVE).unwrap_err(),
                EscapeCurveError::CurveVaultFloorMissing.into(),
                "floor short by {missing}"
            );
        }
        // Exactly the floor above the reserve is the smallest valid vault.
        let plan = plan_graduation_sol(TRACKED + FLOOR, TRACKED, FLOOR, RENT_RESERVE).unwrap();
        assert_eq!(plan, GraduationSolPlan { sol_for_pool: TRACKED - RENT_RESERVE, curve_vault_dust: 0 });
    }

    #[test]
    fn plan_rejects_a_vault_below_its_tracked_reserve() {
        assert_eq!(
            plan_graduation_sol(TRACKED - 1, TRACKED, FLOOR, RENT_RESERVE).unwrap_err(),
            EscapeCurveError::InsufficientFunds.into()
        );
    }

    #[test]
    fn plan_requires_the_reserve_to_exceed_the_rent_buffer() {
        assert_eq!(
            plan_graduation_sol(RENT_RESERVE + FLOOR, RENT_RESERVE, FLOOR, RENT_RESERVE).unwrap_err(),
            EscapeCurveError::InsufficientFunds.into()
        );
        let plan = plan_graduation_sol(RENT_RESERVE + 1 + FLOOR, RENT_RESERVE + 1, FLOOR, RENT_RESERVE).unwrap();
        assert_eq!(plan.sol_for_pool, 1);
    }

    #[test]
    fn sweep_never_takes_the_floor_or_the_quarantine() {
        assert_eq!(sweepable_residual(FLOOR + 10, 10, FLOOR).unwrap(), 0);
        assert_eq!(sweepable_residual(FLOOR + 10 + 3, 10, FLOOR).unwrap(), 3);
        assert_eq!(sweepable_residual(FLOOR - 1, 0, FLOOR).unwrap(), 0);
        assert_eq!(
            sweepable_residual(u64::MAX, u64::MAX, FLOOR).unwrap_err(),
            EscapeCurveError::MathOverflow.into()
        );
    }
}
