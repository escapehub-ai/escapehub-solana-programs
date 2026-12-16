//! Event transport: every event of this program is delivered as a self-CPI in
//! Anchor's `event-cpi` wire format. The event travels as the instruction data of
//! a CPI into THIS program, signed by its `__event_authority` PDA:
//!
//! ```text
//! data = EVENT_IX_TAG_LE (e4 45 a5 2e 51 cb 9a 1d) ++ Event::DISCRIMINATOR ++ Borsh(event)
//! ```
//!
//! Anchor's generated `__event_dispatch` (feature `event-cpi`) accepts the call
//! only when the authority signs and equals `PDA(["__event_authority"])`, so an
//! event inner instruction of this program is unforgeable by any other caller.
//! Inner-instruction data is part of the transaction's execution record and is
//! never truncated, unlike `Program data:` log lines under the 10,000-byte
//! per-transaction log cap.
//!
//! The helper builds ONE exact-size buffer (a counting writer sizes the body
//! without allocating) and invokes with a borrowed account slice, so emitting an
//! event costs exactly its own bytes on the program's fixed, never-freeing bump
//! heap — unlike Anchor's `emit_cpi!`, which holds three copies. Events of
//! fixed-size fields only take `emit_fixed_event_cpi`: their body is serialized
//! into an exact-size stack buffer and the instruction data built by one shared
//! routine, which keeps each such event small in the program image.
use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::{AccountMeta, Instruction};
use anchor_lang::solana_program::program::invoke_signed;

/// Seed of the `__event_authority` PDA (Anchor's `#[event_cpi]` convention).
pub const EVENT_AUTHORITY_SEED: &[u8] = b"__event_authority";

/// Emit `event` as a self-CPI signed by the `__event_authority` PDA (`bump`).
#[inline(never)]
pub fn emit_event_cpi<'info, E: AnchorSerialize + anchor_lang::Discriminator>(
    event_authority: &AccountInfo<'info>,
    bump: u8,
    event: &E,
) -> Result<()> {
    emit_event_cpi_as(event_authority, bump, E::DISCRIMINATOR, event)
}

/// Emit an event whose body is serialized from a BORROWED mirror: `body` must
/// have exactly the Borsh layout of the event type that owns `discriminator`
/// (pinned per mirror by a host unit test). Used where the owned event would
/// need copies of strings or lists that already live elsewhere on the heap.
#[inline(never)]
pub fn emit_event_cpi_as<'info, B: AnchorSerialize>(
    event_authority: &AccountInfo<'info>,
    bump: u8,
    discriminator: &[u8],
    body: &B,
) -> Result<()> {
    invoke_event(event_authority, bump, event_instruction_data(discriminator, body)?)
}

/// Emit an event whose Borsh body is exactly `N` bytes — an event of
/// fixed-size fields only (keys, integers, bools; `N` is its `INIT_SPACE`).
/// The body is serialized into a stack buffer and the instruction data built by
/// one shared non-generic routine, so each such event adds only its own small
/// serializer to the program image. A body of any other size fails closed.
#[inline(never)]
pub fn emit_fixed_event_cpi<'info, E: AnchorSerialize + anchor_lang::Discriminator, const N: usize>(
    event_authority: &AccountInfo<'info>,
    bump: u8,
    event: &E,
) -> Result<()> {
    let body = fixed_event_body::<E, N>(event)?;
    invoke_event(event_authority, bump, event_bytes_instruction_data(E::DISCRIMINATOR, &body))
}

/// The Borsh body of a fixed-size event: exactly `N` bytes, or an error.
pub fn fixed_event_body<E: AnchorSerialize, const N: usize>(event: &E) -> Result<[u8; N]> {
    let mut body = [0u8; N];
    let mut rest: &mut [u8] = &mut body;
    event
        .serialize(&mut rest)
        .map_err(|_| error!(anchor_lang::error::ErrorCode::InstructionDidNotSerialize))?;
    let unwritten = rest.len();
    require!(
        unwritten == 0,
        anchor_lang::error::ErrorCode::InstructionDidNotSerialize
    );
    Ok(body)
}

/// `EVENT_IX_TAG_LE ++ discriminator ++ body` (an already serialized body) in
/// one exact-size buffer.
#[inline(never)]
pub fn event_bytes_instruction_data(discriminator: &[u8], body: &[u8]) -> Vec<u8> {
    let tag = anchor_lang::event::EVENT_IX_TAG_LE;
    let mut data = Vec::with_capacity(tag.len() + discriminator.len() + body.len());
    data.extend_from_slice(tag);
    data.extend_from_slice(discriminator);
    data.extend_from_slice(body);
    data
}

/// `EVENT_IX_TAG_LE ++ discriminator ++ Borsh(body)` in one exact-size buffer.
pub fn event_instruction_data<B: AnchorSerialize>(discriminator: &[u8], body: &B) -> Result<Vec<u8>> {
    let tag = anchor_lang::event::EVENT_IX_TAG_LE;
    let mut body_len = SerializedLen(0);
    body.serialize(&mut body_len)
        .map_err(|_| error!(anchor_lang::error::ErrorCode::InstructionDidNotSerialize))?;
    let mut data = Vec::with_capacity(tag.len() + discriminator.len() + body_len.0);
    data.extend_from_slice(tag);
    data.extend_from_slice(discriminator);
    body.serialize(&mut data)
        .map_err(|_| error!(anchor_lang::error::ErrorCode::InstructionDidNotSerialize))?;
    Ok(data)
}

/// Byte-counting writer: sizes a Borsh body without allocating.
struct SerializedLen(usize);

impl std::io::Write for SerializedLen {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Invoke the event self-CPI with prebuilt instruction data.
#[inline(never)]
fn invoke_event<'info>(event_authority: &AccountInfo<'info>, bump: u8, data: Vec<u8>) -> Result<()> {
    let ix = Instruction {
        program_id: crate::ID,
        accounts: vec![AccountMeta::new_readonly(*event_authority.key, true)],
        data,
    };
    invoke_signed(
        &ix,
        core::slice::from_ref(event_authority),
        &[&[EVENT_AUTHORITY_SEED, &[bump]]],
    )?;
    Ok(())
}
