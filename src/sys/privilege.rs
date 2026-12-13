//! Token elevation, relaunch through UAC, parent-console attachment.

use std::io;

use thiserror::Error;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, w};

use super::handle::OwnedHandle;

/// `ShellExecuteW` reports success with a pseudo-`HINSTANCE` greater than this value.
const SHELL_EXECUTE_MAX_ERROR: usize = 32;

/// True if the current process runs with an elevated (Administrator) token.
pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let token = OwnedHandle(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: the buffer is a properly sized TOKEN_ELEVATION struct.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

#[derive(Debug, Error)]
pub enum RelaunchError {
    #[error("cannot determine executable path: {0}")]
    CurrentExe(#[from] io::Error),
    #[error("elevation was cancelled or failed")]
    Declined,
}

/// Starts a new elevated instance of this executable (UAC prompt).
/// On success the caller should exit.
pub fn relaunch_as_admin() -> Result<(), RelaunchError> {
    let exe = std::env::current_exe()?;
    let exe = HSTRING::from(exe.as_os_str());
    // SAFETY: all string arguments are valid NUL-terminated wide strings for the call.
    let rc = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            &exe,
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if rc.0 as usize > SHELL_EXECUTE_MAX_ERROR {
        Ok(())
    } else {
        Err(RelaunchError::Declined)
    }
}

/// Attaches to the parent console (GUI-subsystem builds) so CLI output is visible.
pub fn attach_parent_console() {
    // SAFETY: plain FFI call; failure (no parent console, already attached) is harmless.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn relaunch_error_display() {
        assert_eq!(
            super::RelaunchError::Declined.to_string(),
            "elevation was cancelled or failed"
        );
        let io = std::io::Error::other("boom");
        assert!(super::RelaunchError::from(io).to_string().contains("boom"));
    }

    #[test]
    fn elevation_check_does_not_panic() {
        // Value depends on how the test runner was started; only the call path matters.
        let _ = super::is_elevated();
    }
}
