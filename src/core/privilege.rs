//! Elevation detection, self-relaunch as Administrator, console attachment.

pub use crate::sys::privilege::{
    RelaunchError, attach_parent_console, is_elevated, relaunch_as_admin,
};
