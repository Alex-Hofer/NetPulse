//! The only module of the crate that contains `unsafe` code.
//!
//! Every submodule wraps one Win32 area behind a safe function. The crate root denies
//! `unsafe_code`; this module is the single `allow`. Rules for code in here:
//!
//! - each `unsafe` block has a `// SAFETY:` comment naming the invariant it relies on;
//! - raw pointers, handles and out-parameters never leave a wrapper: callers get owned
//!   Rust values (`Vec`, `String`, `Result`) or RAII guards;
//! - no domain logic (grouping, byte-order conversion, filtering): that stays in `core`
//!   and `firewall`, where it is plain safe Rust and unit tested.

pub mod handle;
pub mod icons;
pub mod iphlp;
pub mod privilege;
pub mod process;
pub mod wfp;
