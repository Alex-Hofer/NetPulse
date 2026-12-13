//! NetPulse – zero-freeze network monitor and per-app firewall for Windows.
//!
//! Crate layout:
//! - [`model`], [`search`], [`history`], [`format`]: pure, platform-independent logic
//! - [`core`]: OS telemetry (IP Helper, ToolHelp, ETW, DNS, icons)
//! - [`firewall`]: Windows Filtering Platform blocking
//! - [`ui`]: the eframe/egui dashboard
//! - [`cli`]: `--dump-*` diagnostic commands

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
