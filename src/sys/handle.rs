//! RAII wrapper for Win32 kernel handles.

use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// Owns a handle returned by a successful Win32 call and closes it on drop.
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle was returned by a successful Win32 call and is closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}
