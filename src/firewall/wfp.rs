//! Windows Filtering Platform: per-application outbound blocking.
//!
//! Every object is created inside a **dynamic** session (`FWPM_SESSION_FLAG_DYNAMIC`).
//! The Base Filtering Engine deletes all of them when the session ends — on
//! `FwpmEngineClose0` *or when this process dies for any reason*. NetPulse can
//! therefore never leave a permanent network lockout behind.

use thiserror::Error;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCPROW_LH, MIB_TCPROW_LH_0, SetTcpEntry,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_MATCH_EQUAL, FWPM_CONDITION_ALE_APP_ID,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::core::sockets;

const SUBLAYER_WEIGHT: u16 = 0x7fff;

/// Filter IDs for one blocked application (IPv4 and IPv6 connect layers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRule {
    pub v4: u64,
    pub v6: u64,
}

/// `FWP_E_ACCESS_DENIED`
const FWP_E_ACCESS_DENIED: u32 = 0x8032_0042;

#[derive(Debug, Error)]
pub enum WfpError {
    #[error("requires Administrator (access denied)")]
    AccessDenied,
    #[error("{call} failed: {} (0x{code:08X})", win32_message(*.code))]
    Api { call: &'static str, code: u32 },
    #[error("cannot create sublayer key: {0}")]
    SublayerKey(windows::core::Error),
}

/// System text for a Win32/WFP status code.
fn win32_message(code: u32) -> String {
    let hr = if code & 0x8000_0000 != 0 {
        windows::core::HRESULT(code as i32)
    } else {
        windows::Win32::Foundation::WIN32_ERROR(code).to_hresult()
    };
    let msg = hr.message();
    let msg = msg.trim();
    if msg.is_empty() {
        "unknown error".into()
    } else {
        msg.into()
    }
}

/// Maps a status code from the Fwpm function `call` to a typed result.
fn check(call: &'static str, code: u32) -> Result<(), WfpError> {
    match code {
        0 => Ok(()),
        c if c == ERROR_ACCESS_DENIED.0 || c == FWP_E_ACCESS_DENIED => Err(WfpError::AccessDenied),
        code => Err(WfpError::Api { call, code }),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// An open WFP engine handle in a dynamic session. Not `Send`: lives on one thread.
///
/// Each session registers its **own** sublayer under a fresh random key. A fixed, shared
/// key breaks as soon as two sessions exist (two NetPulse instances, or parallel tests):
/// the second session would put its filters into a sublayer owned by the first dynamic
/// session, and BFE then rejects deleting them with `FWP_E_WRONG_SESSION` (0x8032000C).
pub struct WfpEngine {
    handle: HANDLE,
    sublayer: GUID,
}

impl WfpEngine {
    /// Opens the engine in a dynamic session and registers NetPulse's sublayer.
    pub fn open() -> Result<Self, WfpError> {
        let mut name = wide("NetPulse dynamic session");
        let mut desc = wide("Temporary per-app blocks; removed automatically when NetPulse exits");
        let mut session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        session.displayData.name = PWSTR(name.as_mut_ptr());
        session.displayData.description = PWSTR(desc.as_mut_ptr());

        let mut handle = HANDLE::default();
        // SAFETY: `session` and its strings outlive the call; `handle` is an out-pointer.
        check("FwpmEngineOpen0", unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        })?;
        let engine = Self {
            handle,
            sublayer: GUID::new().map_err(WfpError::SublayerKey)?,
        };

        let mut sl_name = wide("NetPulse");
        let mut sl_desc = wide("NetPulse per-application block rules (this session only)");
        let mut sublayer = FWPM_SUBLAYER0 {
            subLayerKey: engine.sublayer,
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        sublayer.displayData.name = PWSTR(sl_name.as_mut_ptr());
        sublayer.displayData.description = PWSTR(sl_desc.as_mut_ptr());
        // SAFETY: valid engine handle; `sublayer` and its strings outlive the call.
        // On error the engine is closed by Drop.
        check("FwpmSubLayerAdd0", unsafe {
            FwpmSubLayerAdd0(engine.handle, &sublayer, None)
        })?;
        Ok(engine)
    }

    /// Key of this session's private sublayer.
    pub fn sublayer_key(&self) -> GUID {
        self.sublayer
    }

    /// Blocks new outbound connections (IPv4 + IPv6) of the executable at `path`.
    /// Both filters are added in one transaction: either both exist or neither.
    pub fn block_app(&mut self, path: &str) -> Result<BlockRule, WfpError> {
        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: `app_id` receives an engine-allocated blob, freed below.
        check("FwpmGetAppIdFromFileName0", unsafe {
            FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut app_id)
        })?;

        // SAFETY: valid engine handle.
        let result = check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(self.handle, 0)
        })
        .and_then(|()| {
            let added = self
                .add_block_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, app_id, path)
                .and_then(|v4| {
                    self.add_block_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, app_id, path)
                        .map(|v6| BlockRule { v4, v6 })
                });
            match added {
                Ok(rule) => {
                    // SAFETY: a transaction is open on this handle.
                    check("FwpmTransactionCommit0", unsafe {
                        FwpmTransactionCommit0(self.handle)
                    })?;
                    Ok(rule)
                }
                Err(e) => {
                    // SAFETY: a transaction is open on this handle.
                    unsafe {
                        let _ = FwpmTransactionAbort0(self.handle);
                    }
                    Err(e)
                }
            }
        });

        // SAFETY: `app_id` was allocated by FwpmGetAppIdFromFileName0; the engine copied it.
        unsafe {
            let mut p = app_id.cast::<core::ffi::c_void>();
            FwpmFreeMemory0(&mut p);
        }
        result
    }

    fn add_block_filter(
        &self,
        layer: GUID,
        app_id: *mut FWP_BYTE_BLOB,
        path: &str,
    ) -> Result<u64, WfpError> {
        let file = path.rsplit('\\').next().unwrap_or(path);
        let mut name = wide(&format!("NetPulse block: {file}"));
        let mut desc = wide("Dynamic outbound block created by NetPulse");

        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
            },
        };
        let mut filter = FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: self.sublayer,
            numFilterConditions: 1,
            filterCondition: &mut condition,
            ..Default::default()
        };
        filter.displayData.name = PWSTR(name.as_mut_ptr());
        filter.displayData.description = PWSTR(desc.as_mut_ptr());
        filter.weight.r#type = FWP_EMPTY; // let BFE assign the weight
        filter.action.r#type = FWP_ACTION_BLOCK;

        let mut id = 0u64;
        // SAFETY: every pointer inside `filter` refers to locals that outlive the call.
        check("FwpmFilterAdd0", unsafe {
            FwpmFilterAdd0(self.handle, &filter, None, Some(&mut id))
        })?;
        Ok(id)
    }

    /// Removes both filters of a block rule.
    pub fn unblock(&mut self, rule: BlockRule) -> Result<(), WfpError> {
        // SAFETY: valid engine handle; deleting an unknown ID just returns an error code.
        let a = unsafe { FwpmFilterDeleteById0(self.handle, rule.v4) };
        // SAFETY: as above.
        let b = unsafe { FwpmFilterDeleteById0(self.handle, rule.v6) };
        check("FwpmFilterDeleteById0", a).and(check("FwpmFilterDeleteById0", b))
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        // SAFETY: handle came from FwpmEngineOpen0 and is closed exactly once.
        // Closing the dynamic session removes every filter and the sublayer.
        unsafe {
            let _ = FwpmEngineClose0(self.handle);
        }
    }
}

/// Resets established IPv4 TCP connections owned by `pids` (admin only).
/// ALE_AUTH_CONNECT only stops *new* connections; this ends the existing ones.
/// Returns how many connections were reset.
pub fn reset_tcp_connections(pids: &[u32]) -> usize {
    let Ok(rows) = sockets::tcp4_rows() else {
        return 0;
    };
    rows.iter()
        .filter(|r| pids.contains(&r.dwOwningPid) && r.dwState == MIB_TCP_STATE_ESTAB.0 as u32)
        .filter(|r| {
            let row = MIB_TCPROW_LH {
                Anonymous: MIB_TCPROW_LH_0 {
                    State: MIB_TCP_STATE_DELETE_TCB,
                },
                dwLocalAddr: r.dwLocalAddr,
                dwLocalPort: r.dwLocalPort,
                dwRemoteAddr: r.dwRemoteAddr,
                dwRemotePort: r.dwRemotePort,
            };
            // SAFETY: `row` is a fully initialised MIB_TCPROW_LH.
            unsafe { SetTcpEntry(&row) == 0 }
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::privilege::is_elevated;

    #[test]
    fn access_denied_message() {
        for code in [5, 0x8032_0042] {
            let err = check("FwpmEngineOpen0", code).unwrap_err();
            assert!(matches!(err, WfpError::AccessDenied));
            assert_eq!(err.to_string(), "requires Administrator (access denied)");
        }
    }

    #[test]
    fn api_error_names_call_and_code() {
        assert!(check("FwpmFilterAdd0", 0).is_ok());
        let err = check("FwpmFilterAdd0", 0x8032_0009).unwrap_err();
        assert!(matches!(
            err,
            WfpError::Api {
                call: "FwpmFilterAdd0",
                code: 0x8032_0009
            }
        ));
        let text = err.to_string();
        assert!(text.starts_with("FwpmFilterAdd0 failed: "), "{text}");
        assert!(text.ends_with("(0x80320009)"), "{text}");
    }

    /// Regression test for `FWP_E_WRONG_SESSION` (0x8032000C): two live sessions must
    /// own separate sublayers, and closing one must not break the other's unblock.
    #[test]
    fn concurrent_sessions_are_independent() {
        let (Ok(mut a), Ok(mut b)) = (WfpEngine::open(), WfpEngine::open()) else {
            assert!(!is_elevated(), "elevated runner must be able to open WFP");
            return;
        };
        assert_ne!(a.sublayer_key(), b.sublayer_key());
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_string_lossy();
        let (Ok(rule_a), Ok(rule_b)) = (a.block_app(&exe), b.block_app(&exe)) else {
            assert!(
                !is_elevated(),
                "elevated runner must be able to add filters"
            );
            return;
        };
        a.unblock(rule_a).expect("session A unblocks its own rule");
        drop(a); // ends session A while B still has a live rule
        b.unblock(rule_b)
            .expect("session B unblocks after A is gone");
    }

    /// Exercises the real WFP path when the test runner is elevated; otherwise asserts the
    /// graceful failure. Blocks a non-existent-network test binary path only.
    #[test]
    fn engine_open_or_graceful_denial() {
        let exe = std::env::current_exe().unwrap();
        let result = WfpEngine::open().and_then(|mut engine| {
            let rule = engine.block_app(&exe.to_string_lossy())?;
            engine.unblock(rule)?;
            Ok(rule)
        });
        if is_elevated() {
            let rule = result.expect("elevated block/unblock must succeed");
            assert!(rule.v4 != 0 && rule.v6 != 0);
        } else {
            let err = result.expect_err("standard user must not be able to add filters");
            assert!(!err.to_string().is_empty());
        }
    }
}
