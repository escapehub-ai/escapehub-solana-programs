//! Optional bonding-curve buy whitelist.
//!
//! This module holds the shared whitelist logic used by `create` and the buy
//! gate, plus the two standalone whitelist state-transition instructions:
//!
//! * [`populate_whitelist`] — writes the inline `Vec<Pubkey>` into the per-coin
//!   [`Whitelist`] PDA and flips the curve into [`WHITELIST_MODE_GATED`]. Called
//!   from `create` (creator-signed — the creator's signature is what
//!   authenticates the list as theirs).
//! * [`enforce_buy_gate`] — the pre-fee membership check in `buy`.
//! * [`close_whitelist`] — creator-only rent reclaim, permitted only once the gate
//!   is moot (opened-to-public or graduated).
//! * `open_and_close_whitelist` — the creator's one-way exit for a still-gated
//!   coin: open to the public + reclaim rent atomically (the ONLY open path; the
//!   list itself is permanent indexed history off-chain via `WhitelistCreated`).
//!
//! The authoritative "is this coin gated?" flag is `bonding_curve.whitelist_mode`
//! (on the always-loaded curve), NOT the presence of the optional [`Whitelist`]
//! account — see `state/whitelist.rs` for why (anti-bypass).
//!
//! Heap discipline: the program runs on a fixed 32 KiB bump heap that never
//! frees, so the list is never copied. `create` moves its decoded list into the
//! account and emits `WhitelistCreated` from a borrow of it; the buy gate scans
//! the raw account bytes; close / open-and-close read only the fixed header.

use anchor_lang::prelude::*;

use crate::errors::EscapeCurveError;
use crate::events::{
    WhitelistClosed, WhitelistCreated, WhitelistCreatedRef, WhitelistOpenedToPublic,
};
use crate::state::{
    exact_size, BondingCurve, Whitelist, WHITELIST_MODE_GATED, WHITELIST_MODE_OPENED,
};

/// PDA seed prefix for the per-coin whitelist. Seeds: `["whitelist", token_mint]`.
/// Byte-identical to the backend Go builder and the frontend derivation.
pub const WHITELIST_SEED_PREFIX: &[u8] = b"whitelist";

/// Create-path helper: populate the whitelist PDA from the inline address list
/// and gate the curve, or assert the coin is public.
///
/// Enforces the Some ⇔ non-empty invariant fail-closed:
/// * empty list  ⇒ the whitelist account must be `None`  (public coin — no PDA);
/// * non-empty    ⇒ the whitelist account must be `Some` (a gated coin's PDA).
///
/// The program does NOT dedupe the list or strip the creator's own address
/// (that is a client-side concern); it only rejects a wholly empty
/// gated coin (which would be `Off` anyway). `whitelist_bump` is Anchor's
/// derived bump for the optional seeded account (present iff the account is).
///
/// `addresses` is taken BY VALUE: the handler's decoded list is MOVED into the
/// account (Anchor serializes it into the PDA at exit) and `WhitelistCreated` is
/// emitted from a borrow of that same list — the list exists exactly once on the
/// heap.
pub fn populate_whitelist(
    whitelist: Option<&mut Account<Whitelist>>,
    bonding_curve: &mut Account<BondingCurve>,
    mint: Pubkey,
    creator: Pubkey,
    whitelist_bump: Option<u8>,
    addresses: Vec<Pubkey>,
    event_authority: &AccountInfo<'_>,
    event_authority_bump: u8,
) -> Result<()> {
    if addresses.is_empty() {
        // Public coin: there must be NO whitelist account (else the client tried
        // to init a PDA for a coin it also declared public — fail closed).
        require!(whitelist.is_none(), EscapeCurveError::WhitelistModeInvalid);
        return Ok(());
    }

    // Whitelisted coin: the PDA must be present (Anchor init'd it because the
    // client passed a real account, not the `None` sentinel).
    let wl = whitelist.ok_or(EscapeCurveError::MissingWhitelistAccount)?;
    let bump = whitelist_bump.ok_or(EscapeCurveError::WhitelistModeInvalid)?;

    wl.token_mint = mint;
    wl.creator = creator;
    wl.bump = bump;
    wl.addresses = addresses;

    // Authoritative gate flag on the always-present curve (anti-bypass).
    bonding_curve.whitelist_mode = WHITELIST_MODE_GATED;

    // The full list rides the self-CPI event (permanent on-chain history).
    crate::evcpi::emit_event_cpi_as(
        event_authority,
        event_authority_bump,
        WhitelistCreated::DISCRIMINATOR,
        &WhitelistCreatedRef {
            mint: &mint,
            creator: &creator,
            addresses: &wl.addresses,
            timestamp: Clock::get()?.unix_timestamp,
        },
    )
}

/// The gated-buy membership gate. Called at the TOP of `buy::handler` — before
/// the fee computation and before any SOL/token movement — so a rejected buyer
/// pays nothing beyond the network transaction fee.
///
/// * `Off` / `OpenedToPublic` → anyone may buy (returns immediately).
/// * `Gated` → the creator is always exempt (read straight off the curve, no
///   extra account); any other buyer must appear in the whitelist PDA's list.
///
/// A gated coin MUST carry its whitelist PDA: because the curve's mode (not the
/// account's presence) is authoritative, a buy that omits the account fails
/// closed here with [`EscapeCurveError::MissingWhitelistAccount`] rather than
/// silently skipping the gate. The gate is inherently bonding-curve-only —
/// `buy`/`sell` already reject post-graduation via the `!is_graduated` account
/// constraint, and the AMM has no whitelist notion.
pub fn enforce_buy_gate(
    bonding_curve: &BondingCurve,
    whitelist: Option<&UncheckedAccount>,
    buyer: &Pubkey,
) -> Result<()> {
    if bonding_curve.whitelist_mode != WHITELIST_MODE_GATED {
        return Ok(());
    }
    if *buyer == bonding_curve.creator {
        return Ok(());
    }
    let wl = whitelist.ok_or(EscapeCurveError::MissingWhitelistAccount)?;
    // The account is seeds-pinned to ["whitelist", mint] by the Buy context. It
    // must be THIS program's initialized Whitelist (owner + discriminator) of
    // exactly the size of its stored list and — defense-in-depth — its stored
    // mint must equal the curve's. Membership is scanned in place (heap O(1)).
    require_keys_eq!(*wl.owner, crate::ID, EscapeCurveError::WhitelistModeInvalid);
    let data = wl.try_borrow_data()?;
    require!(
        Whitelist::raw_is_member(&data, &bonding_curve.token_mint, buyer)?,
        EscapeCurveError::NotWhitelisted
    );
    Ok(())
}

/// Close the whitelist PDA to `creator` (the `close = creator` sequence:
/// lamports → creator, owner → System Program, data → 0 bytes).
fn close_to_creator<'info>(whitelist: &AccountInfo<'info>, creator: &AccountInfo<'info>) -> Result<()> {
    let creator_after = creator
        .lamports()
        .checked_add(whitelist.lamports())
        .ok_or(EscapeCurveError::MathOverflow)?;
    **creator.try_borrow_mut_lamports()? = creator_after;
    **whitelist.try_borrow_mut_lamports()? = 0;
    whitelist.assign(&anchor_lang::solana_program::system_program::ID);
    whitelist.resize(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// close_whitelist — creator-only rent reclaim, only once the gate is moot
// ---------------------------------------------------------------------------

/// Accounts for [`handler_close_whitelist`]. Closes the whitelist PDA and returns
/// its rent to the creator. The curve is read to confirm the gate is moot; it is
/// not modified. The whitelist is read header-only (`Whitelist::read_header`:
/// owner + discriminator + exact size + stored bump/creator) — the address
/// list is never deserialized.
#[event_cpi]
#[derive(Accounts)]
pub struct CloseWhitelist<'info> {
    #[account(
        seeds = [b"bonding-curve", bonding_curve.token_mint.as_ref()],
        bump = exact_size(&bonding_curve)?.bump,
        constraint = creator.key() == bonding_curve.creator @ EscapeCurveError::Unauthorized,
    )]
    pub bonding_curve: Box<Account<'info, BondingCurve>>,

    /// CHECK: owner, discriminator and exact size verified by
    /// `Whitelist::stored_bump` inside the seeds constraint; creator binding
    /// verified in the handler.
    #[account(
        mut,
        seeds = [WHITELIST_SEED_PREFIX, bonding_curve.token_mint.as_ref()],
        bump = Whitelist::stored_bump(&whitelist)?,
    )]
    pub whitelist: UncheckedAccount<'info>,

    #[account(mut)]
    pub creator: Signer<'info>,
}

pub fn handler_close_whitelist(ctx: Context<CloseWhitelist>) -> Result<()> {
    let curve = &ctx.accounts.bonding_curve;
    let header = Whitelist::read_header(&ctx.accounts.whitelist)?;
    require_keys_eq!(
        header.creator,
        ctx.accounts.creator.key(),
        EscapeCurveError::Unauthorized
    );

    // Reclaim rent ONLY once the gate is moot: after the creator opened it to the
    // public, or after graduation (post-grad buys already fail closed). Refuse
    // while still actively gating pre-graduation, so a close can never be used to
    // silently drop an active gate.
    let moot = curve.whitelist_mode == WHITELIST_MODE_OPENED || curve.is_graduated;
    require!(moot, EscapeCurveError::WhitelistNotClosable);

    crate::evcpi::emit_event_cpi(
        &ctx.accounts.event_authority,
        ctx.bumps.event_authority,
        &WhitelistClosed {
            mint: curve.token_mint,
            creator: ctx.accounts.creator.key(),
            timestamp: Clock::get()?.unix_timestamp,
        },
    )?;
    close_to_creator(&ctx.accounts.whitelist, &ctx.accounts.creator)
}

// ---------------------------------------------------------------------------
// open_and_close_whitelist — creator-only, atomic Gated → OpenedToPublic + rent
// reclaim in a single instruction
// ---------------------------------------------------------------------------

/// Accounts for [`handler_open_and_close_whitelist`]: the mutable curve (the
/// mode lives there) + the whitelist PDA (closed to the creator, read
/// header-only) + the creator signer — the same constraint set as
/// [`CloseWhitelist`] plus the mode write.
#[event_cpi]
#[derive(Accounts)]
pub struct OpenAndCloseWhitelist<'info> {
    #[account(
        mut,
        seeds = [b"bonding-curve", bonding_curve.token_mint.as_ref()],
        bump = exact_size(&bonding_curve)?.bump,
        constraint = creator.key() == bonding_curve.creator @ EscapeCurveError::Unauthorized,
    )]
    pub bonding_curve: Box<Account<'info, BondingCurve>>,

    /// CHECK: owner, discriminator and exact size verified by
    /// `Whitelist::stored_bump` inside the seeds constraint; creator binding
    /// verified in the handler.
    #[account(
        mut,
        seeds = [WHITELIST_SEED_PREFIX, bonding_curve.token_mint.as_ref()],
        bump = Whitelist::stored_bump(&whitelist)?,
    )]
    pub whitelist: UncheckedAccount<'info>,

    #[account(mut)]
    pub creator: Signer<'info>,
}

/// The creator's one-way exit for a currently-gated coin: flips the curve to
/// [`WHITELIST_MODE_OPENED`] and reclaims the whitelist PDA rent in ONE
/// instruction, so the two transitions can never land separately.
///
/// Gated-only by design: the close half's "gate is moot" precondition is
/// satisfied by construction (this instruction just opened it), and a coin
/// that GRADUATED while still gated reclaims via the standalone
/// [`CloseWhitelist`]. Emits WhitelistOpenedToPublic then WhitelistClosed (in
/// that order), so indexers observe both state transitions.
pub fn handler_open_and_close_whitelist(ctx: Context<OpenAndCloseWhitelist>) -> Result<()> {
    let header = Whitelist::read_header(&ctx.accounts.whitelist)?;
    require_keys_eq!(
        header.creator,
        ctx.accounts.creator.key(),
        EscapeCurveError::Unauthorized
    );

    let curve = &mut ctx.accounts.bonding_curve;

    // Pre-graduation only: a coin that graduated while still gated reclaims via
    // the standalone close, which never rewrites the mode. Allowing the combo
    // here would flip the historical record to "opened by the creator" for a
    // coin the market opened by graduating — falsified history (a close never
    // rewrites the gate mode).
    require!(!curve.is_graduated, EscapeCurveError::AlreadyGraduated);
    // One-way, gated-only: only a currently-gated coin can be opened, and the
    // transition can never be reversed or replayed (re-locking after people
    // bought in would be a bait-and-switch).
    require!(
        curve.whitelist_mode == WHITELIST_MODE_GATED,
        EscapeCurveError::WhitelistAlreadyPublic
    );
    curve.whitelist_mode = WHITELIST_MODE_OPENED;

    let timestamp = Clock::get()?.unix_timestamp;
    let opened = WhitelistOpenedToPublic {
        mint: curve.token_mint,
        creator: curve.creator,
        timestamp,
    };
    let closed = WhitelistClosed {
        mint: curve.token_mint,
        creator: ctx.accounts.creator.key(),
        timestamp,
    };
    crate::evcpi::emit_event_cpi(&ctx.accounts.event_authority, ctx.bumps.event_authority, &opened)?;
    crate::evcpi::emit_event_cpi(&ctx.accounts.event_authority, ctx.bumps.event_authority, &closed)?;
    close_to_creator(&ctx.accounts.whitelist, &ctx.accounts.creator)
}
