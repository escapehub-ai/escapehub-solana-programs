pub mod swap_base_input;
pub use swap_base_input::*;

pub mod swap_base_output;
pub use swap_base_output::*;

pub mod initialize_global_config;
pub use initialize_global_config::*;

pub mod initialize_canonical_pool;
pub use initialize_canonical_pool::*;

pub mod admin;
pub use admin::*;

pub mod update_fee_tiers;
pub use update_fee_tiers::*;

// Creator-fee routing CPI glue (to escape_fee). Referenced via the full
// path `crate::instructions::fee_routing::deposit_creator_fee_cpi` from the swap
// handlers — NOT glob-exported (mirrors escape_curve's mod.rs, and keeps the CPI
// helper out of `instructions::*`).
pub mod fee_routing;

// The creator-fee bridge both swap handlers run, the swap's trader and the two
// accepted transient forms. Referenced by full path, not glob-exported.
pub mod creator_fee_bridge;
