//! PID → process name and executable path.
//!
//! Names come from a ToolHelp snapshot (works for every process, no rights needed).
//! Full paths come from `QueryFullProcessImageNameW` and are cached per `(pid, name)`
//! so a recycled PID never inherits the previous owner's path.

use std::collections::HashMap;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use crate::model::ProcessInfo;

/// Owns a Win32 handle and closes it on drop.
pub(crate) struct OwnedHandle(pub HANDLE);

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

fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// Returns `pid → exe name` for every running process.
pub fn snapshot_names() -> HashMap<u32, String> {
    let mut map = HashMap::with_capacity(512);
    // SAFETY: plain FFI call; the returned handle is owned by `OwnedHandle`.
    let snap = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(h) => OwnedHandle(h),
        Err(_) => return map,
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry.dwSize` is initialised as required; `snap.0` is a valid snapshot.
    let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) }.is_ok();
    while ok {
        map.insert(entry.th32ProcessID, wide_to_string(&entry.szExeFile));
        // SAFETY: same as above.
        ok = unsafe { Process32NextW(snap.0, &mut entry) }.is_ok();
    }
    map
}

/// Full Win32 path of the process image, or `None` if access is denied.
pub fn image_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    // SAFETY: FFI call; ownership of the handle moves into `OwnedHandle`.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = OwnedHandle(handle);
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` has `len` writable u16 slots; `len` is updated with the written count.
    unsafe {
        QueryFullProcessImageNameW(
            handle.0,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()?;
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Working set (resident RAM) of the current process in bytes.
pub fn own_working_set() -> Option<u64> {
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: pseudo-handle of the current process; `counters.cb` is set as required.
    unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) }.ok()?;
    Some(counters.WorkingSetSize as u64)
}

/// Caches process lookups across collector ticks.
#[derive(Default)]
pub struct ProcessCache {
    names: HashMap<u32, String>,
    /// `(pid, name)` → path. `None` = tried and failed (don't retry every tick).
    paths: HashMap<(u32, String), Option<String>>,
}

impl ProcessCache {
    /// Refreshes the PID → name table. Call once per tick.
    pub fn refresh(&mut self) {
        self.names = snapshot_names();
        // Drop cached paths of processes that are gone.
        let names = &self.names;
        self.paths
            .retain(|(pid, name), _| names.get(pid).is_some_and(|n| n == name));
    }

    pub fn lookup(&mut self, pid: u32) -> ProcessInfo {
        let Some(name) = self.names.get(&pid).cloned() else {
            return ProcessInfo::unknown(pid);
        };
        let path = self
            .paths
            .entry((pid, name.clone()))
            .or_insert_with(|| image_path(pid))
            .clone();
        let name = if pid == 0 {
            ProcessInfo::unknown(0).name
        } else {
            name
        };
        ProcessInfo { pid, name, path }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_string_stops_at_nul() {
        let mut buf = [0u16; 16];
        for (i, c) in "abc.exe".encode_utf16().enumerate() {
            buf[i] = c;
        }
        assert_eq!(wide_to_string(&buf), "abc.exe");
    }

    #[test]
    fn own_process_resolves() {
        let pid = std::process::id();
        let mut cache = ProcessCache::default();
        cache.refresh();
        let info = cache.lookup(pid);
        assert!(info.name.to_lowercase().ends_with(".exe"), "{info:?}");
        let path = info.path.expect("own path is always readable");
        assert!(path.to_lowercase().ends_with(&info.name.to_lowercase()));
    }

    #[test]
    fn system_pids_have_names() {
        let mut cache = ProcessCache::default();
        cache.refresh();
        assert_eq!(cache.lookup(4).name, "System");
        assert!(cache.lookup(4).path.is_none());
    }
}
