//! What every Skeletal picker shares: the COSMIC popup now, the GNOME and
//! Plasma popups and `skel pick` later (UI-1: no logic in the shells).
//!
//! - [`Index`] searches item metadata from `item.list` (CLI-6, R-Q5: under
//!   50 ms with 10k items).
//! - [`preview`] decides what the fixed-size preview pane shows for an item
//!   (design P2: top 4 fields per type plus one special slot).
//!
//! Works on metadata only. `item.list` never carries values, so neither
//! does anything here.
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

mod preview;
mod search;

pub use preview::{Action, Preview, Row, Shown, Special, preview};
pub use search::{Hit, Index};
