//! Elevation detection, self-relaunch as Administrator, console attachment.

use std::io;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, w};

use super::process::OwnedHandle;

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

/// Starts a new elevated instance of this executable (UAC prompt).
/// On success the caller should exit.
pub fn relaunch_as_admin() -> io::Result<()> {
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
    // ShellExecute returns a value > 32 on success.
    if rc.0 as usize > 32 {
        Ok(())
    } else {
        Err(io::Error::other("elevation was cancelled or failed"))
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
    fn elevation_check_does_not_panic() {
        // Value depends on how the test runner was started; only the call path matters.
        let _ = super::is_elevated();
    }
}
