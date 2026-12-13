//! NetPulse – zero-freeze network monitor and per-app firewall for Windows.
//!
//! Crate layout:
//! - [`model`], [`search`], [`history`], [`format`]: pure, platform-independent logic
//! - `sys` (private): all FFI; the only module exempt from the crate-wide lint
//! - [`core`]: OS telemetry built on `sys` (IP Helper, ToolHelp, ETW, DNS, icons)
//! - [`firewall`]: per-app blocking worker on top of the WFP wrapper in `sys`
//! - [`ui`]: the eframe/egui dashboard
//! - [`cli`]: `--dump-*` diagnostic commands

#![deny(unsafe_code)]

#[cfg(not(windows))]
compile_error!("NetPulse targets Windows only (IP Helper, ETW and WFP APIs).");

pub mod cli;
pub mod core;
pub mod firewall;
pub mod format;
pub mod history;
pub mod model;
pub mod search;
pub mod ui;

#[allow(unsafe_code)]
mod sys;
