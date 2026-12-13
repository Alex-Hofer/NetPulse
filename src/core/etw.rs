//! Per-process byte accounting from the `Microsoft-Windows-Kernel-Network` ETW provider.
//!
//! The ETW callback runs on the trace's processing thread and only adds the event's
//! `size` to a per-PID counter. The collector calls [`EtwMonitor::take`] once per tick,
//! which swaps the map out and yields exactly the bytes of that interval.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{UserTrace, stop_trace_by_name};
use thiserror::Error;

/// `{7DD42A49-5329-4832-8DFD-43D979153A88}`
const KERNEL_NETWORK: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;
const KEYWORD_IPV4: u64 = 0x10;
const KEYWORD_IPV6: u64 = 0x20;
pub const SESSION_NAME: &str = "NetPulse-KernelNetwork";

/// Send/receive event IDs for TCP/UDP over IPv4/IPv6.
const SEND_IDS: [u16; 4] = [10, 26, 42, 58];
const RECV_IDS: [u16; 4] = [11, 27, 43, 59];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ByteCounts {
    pub up: u64,
    pub down: u64,
}

/// Direction of a Kernel-Network event, `None` for IDs we do not account.
pub fn direction(event_id: u16) -> Option<bool> {
    if SEND_IDS.contains(&event_id) {
        Some(true)
    } else if RECV_IDS.contains(&event_id) {
        Some(false)
    } else {
        None
    }
}

/// True when either endpoint is a loopback address (127.0.0.0/8, `::1`, or the
/// IPv4-mapped form `::ffff:127.x.x.x`). A loopback flow has both endpoints on
/// loopback and emits a send AND a receive event for the same PID, so it would be
/// counted twice. Checking either side keeps this independent of whether `daddr`
/// means remote or destination on receive events. Unknown fields never match.
pub fn is_loopback_flow(saddr: Option<IpAddr>, daddr: Option<IpAddr>) -> bool {
    let is_loop = |a: IpAddr| a.to_canonical().is_loopback();
    saddr.is_some_and(is_loop) || daddr.is_some_and(is_loop)
}

/// Adds one event to the counter map. Split out of the callback for unit tests.
pub fn account(map: &mut HashMap<u32, ByteCounts>, pid: u32, size: u32, is_send: bool) {
    let entry = map.entry(pid).or_default();
    if is_send {
        entry.up += u64::from(size);
    } else {
        entry.down += u64::from(size);
    }
}

/// Why the real-time session could not be started.
#[derive(Debug, Error)]
pub enum EtwError {
    #[error("requires Administrator (ETW real-time session access denied)")]
    AccessDenied,
    #[error("ETW session failed: {0}")]
    Session(String),
}

impl EtwError {
    /// Classifies ferrisetw's error text; its error type has no stable variants to match.
    fn from_raw(raw: &str) -> Self {
        if raw.contains("AccessDenied") || raw.contains("(5)") || raw.contains("0x80070005") {
            Self::AccessDenied
        } else {
            Self::Session(raw.to_owned())
        }
    }
}

pub struct EtwMonitor {
    trace: Option<UserTrace>,
    counters: Arc<Mutex<HashMap<u32, ByteCounts>>>,
    events: Arc<AtomicU64>,
}

impl EtwMonitor {
    /// Starts the real-time session. Fails with a readable reason when not elevated.
    pub fn start() -> Result<Self, EtwError> {
        // A previous instance that crashed leaves its real-time session behind.
        let _ = stop_trace_by_name(SESSION_NAME);

        let counters: Arc<Mutex<HashMap<u32, ByteCounts>>> = Arc::default();
        let events = Arc::new(AtomicU64::new(0));
        let cb_counters = Arc::clone(&counters);
        let cb_events = Arc::clone(&events);

        let callback = move |record: &EventRecord, locator: &SchemaLocator| {
            let Some(is_send) = direction(record.event_id()) else {
                return;
            };
            let Ok(schema) = locator.event_schema(record) else {
                return;
            };
            let parser = Parser::create(record, &schema);
            let size: u32 = parser.try_parse("size").unwrap_or(0);
            // Payload PID is authoritative: receive events often run in DPC context
            // where the header PID belongs to an unrelated interrupted thread.
            let pid: u32 = parser
                .try_parse("PID")
                .unwrap_or_else(|_| record.process_id());
            if size == 0 {
                return;
            }
            let saddr: Option<IpAddr> = parser.try_parse::<IpAddr>("saddr").ok();
            let daddr: Option<IpAddr> = parser.try_parse::<IpAddr>("daddr").ok();
            if is_loopback_flow(saddr, daddr) {
                return;
            }
            cb_events.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut map) = cb_counters.lock() {
                account(&mut map, pid, size, is_send);
            }
        };

        let ids: Vec<u16> = SEND_IDS.iter().chain(RECV_IDS.iter()).copied().collect();
        let provider = Provider::by_guid(KERNEL_NETWORK)
            .any(KEYWORD_IPV4 | KEYWORD_IPV6)
            .add_filter(EventFilter::ByEventIds(ids))
            .add_callback(callback)
            .build();

        let trace = UserTrace::new()
            .named(SESSION_NAME.to_owned())
            .enable(provider)
            .start_and_process()
            .map_err(|e| EtwError::from_raw(&format!("{e:?}")))?;

        Ok(Self {
            trace: Some(trace),
            counters,
            events,
        })
    }

    /// Returns and resets the byte counts accumulated since the last call.
    pub fn take(&self) -> HashMap<u32, ByteCounts> {
        self.counters
            .lock()
            .map(|mut m| std::mem::take(&mut *m))
            .unwrap_or_default()
    }

    /// Total number of accounted events since start (diagnostics).
    pub fn event_count(&self) -> u64 {
        self.events.load(Ordering::Relaxed)
    }
}

impl Drop for EtwMonitor {
    fn drop(&mut self) {
        if let Some(trace) = self.trace.take() {
            let _ = trace.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_map_to_directions() {
        for id in SEND_IDS {
            assert_eq!(direction(id), Some(true));
        }
        for id in RECV_IDS {
            assert_eq!(direction(id), Some(false));
        }
        assert_eq!(direction(12), None);
        assert_eq!(direction(0), None);
    }

    #[test]
    fn accounting_accumulates_per_pid() {
        let mut map = HashMap::new();
        account(&mut map, 10, 1500, true);
        account(&mut map, 10, 500, true);
        account(&mut map, 10, 64, false);
        account(&mut map, 11, 1, false);
        assert_eq!(map[&10], ByteCounts { up: 2000, down: 64 });
        assert_eq!(map[&11], ByteCounts { up: 0, down: 1 });
    }

    #[test]
    fn loopback_flows_are_detected() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert!(is_loopback_flow(ip("127.0.0.1"), ip("127.0.0.1")));
        assert!(is_loopback_flow(ip("127.0.0.1"), ip("10.0.0.5")));
        assert!(is_loopback_flow(ip("10.0.0.5"), ip("127.0.0.53")));
        assert!(is_loopback_flow(ip("::1"), ip("::1")));
        assert!(is_loopback_flow(ip("::ffff:127.0.0.1"), None));
        assert!(!is_loopback_flow(ip("192.168.1.20"), ip("203.0.113.5")));
        assert!(!is_loopback_flow(None, None));
    }

    #[test]
    fn access_denied_is_explained() {
        let denied = EtwError::from_raw(
            "EtwNativeError(IoError(Os { code: 5, kind: PermissionDenied, message: \"AccessDenied\" }))",
        );
        assert!(matches!(denied, EtwError::AccessDenied));
        assert_eq!(
            denied.to_string(),
            "requires Administrator (ETW real-time session access denied)"
        );
        let other = EtwError::from_raw("weird");
        assert!(matches!(other, EtwError::Session(_)));
        assert_eq!(other.to_string(), "ETW session failed: weird");
    }
}
