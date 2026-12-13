//! PID → process name and executable path.
//!
//! Names come from a ToolHelp snapshot (works for every process, no rights needed).
//! Full paths come from `QueryFullProcessImageNameW` and are cached per `(pid, name)`
//! so a recycled PID never inherits the previous owner's path.

use std::collections::HashMap;

use crate::model::ProcessInfo;
use crate::sys::process::{image_path, snapshot_names};

pub use crate::sys::process::own_working_set;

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
