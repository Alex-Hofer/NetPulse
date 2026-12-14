//! Plain data types shared between worker threads and the UI.
//!
//! Nothing in here touches Win32; every type is `Send + Sync` and cheap to clone.

use std::net::SocketAddr;

use serde::Serialize;

/// Transport protocol of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

/// TCP connection state as reported by the IP Helper API (`MIB_TCP_STATE`).
/// UDP sockets are stateless and use [`SocketState::Stateless`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Stateless,
    Unknown,
}

impl SocketState {
    /// Maps the raw `MIB_TCP_STATE` value (1..=12) to a state.
    pub fn from_mib(value: u32) -> Self {
        match value {
            1 => Self::Closed,
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynReceived,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            _ => Self::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Closed => "CLOSED",
            Self::Listen => "LISTEN",
            Self::SynSent => "SYN_SENT",
            Self::SynReceived => "SYN_RCVD",
            Self::Established => "ESTABLISHED",
            Self::FinWait1 => "FIN_WAIT1",
            Self::FinWait2 => "FIN_WAIT2",
            Self::CloseWait => "CLOSE_WAIT",
            Self::Closing => "CLOSING",
            Self::LastAck => "LAST_ACK",
            Self::TimeWait => "TIME_WAIT",
            Self::DeleteTcb => "DELETE_TCB",
            Self::Stateless => "—",
            Self::Unknown => "?",
        }
    }
}

/// One row of the OS socket tables.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct SocketEntry {
    pub protocol: Protocol,
    pub local: SocketAddr,
    /// `None` for UDP and for listening TCP sockets.
    pub remote: Option<SocketAddr>,
    pub state: SocketState,
    pub pid: u32,
}

impl SocketEntry {
    /// True if the socket talks to a concrete remote peer that is not on this machine.
    pub fn is_outbound_remote(&self) -> bool {
        match self.remote {
            Some(addr) => {
                let ip = addr.ip();
                !ip.is_unspecified() && !ip.is_loopback() && self.state != SocketState::Listen
            }
            None => false,
        }
    }
}

/// What we know about a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    /// Full Win32 path of the executable, if the process could be opened.
    pub path: Option<String>,
}

impl ProcessInfo {
    pub fn unknown(pid: u32) -> Self {
        let name = match pid {
            0 => "System Idle Process".to_owned(),
            4 => "System".to_owned(),
            _ => format!("pid {pid}"),
        };
        Self {
            pid,
            name,
            path: None,
        }
    }
}

/// A socket enriched with process and DNS data. Used by the CLI dump and the UI.
#[derive(Debug, Clone, Serialize)]
pub struct Connection {
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub remote_host: Option<String>,
    pub state: SocketState,
    pub pid: u32,
}

/// Availability of ETW-based bandwidth accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "reason", rename_all = "snake_case")]
pub enum EtwStatus {
    Starting,
    Running,
    Unavailable(String),
}

impl EtwStatus {
    pub fn is_running(&self) -> bool {
        matches!(self, EtwStatus::Running)
    }
}

/// All sockets of one executable, aggregated across its processes.
#[derive(Debug, Clone, Serialize)]
pub struct AppSummary {
    /// Stable grouping key (lower-cased path, or `name:<exe>` when the path is unknown).
    pub key: String,
    pub name: String,
    pub path: Option<String>,
    pub pids: Vec<u32>,
    pub connections: Vec<Connection>,
    pub tcp_count: usize,
    pub udp_count: usize,
    pub established: usize,
    pub listening: usize,
    /// Bytes per second over the last tick (0 when ETW is unavailable).
    pub up_bps: f64,
    pub down_bps: f64,
    /// Bytes since NetPulse started.
    pub total_up: u64,
    pub total_down: u64,
    #[serde(skip)]
    pub history_up: Vec<f32>,
    #[serde(skip)]
    pub history_down: Vec<f32>,
    /// Distinct remote peers, domain if resolved else IP, most frequent first.
    pub remote_hosts: Vec<String>,
    /// Lower-cased text used by the fuzzy search.
    #[serde(skip)]
    pub search_text: String,
}

impl AppSummary {
    pub fn has_outbound(&self) -> bool {
        self.connections.iter().any(|c| {
            c.remote
                .is_some_and(|r| !r.ip().is_unspecified() && !r.ip().is_loopback())
        })
    }

    pub fn is_listen_only(&self) -> bool {
        self.established == 0 && !self.has_outbound()
    }

    pub fn total_rate(&self) -> f64 {
        self.up_bps + self.down_bps
    }
}

/// Machine-wide totals for the header.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Totals {
    pub apps: usize,
    pub tcp: usize,
    pub udp: usize,
    pub established: usize,
    pub up_bps: f64,
    pub down_bps: f64,
}

/// Immutable view of the system, produced by the collector once per tick.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub seq: u64,
    pub apps: Vec<AppSummary>,
    pub totals: Totals,
    pub etw: EtwStatus,
    pub elevated: bool,
    /// How long the collector needed for this tick.
    pub collect_ms: f32,
    /// Working set of the NetPulse process itself, in bytes.
    pub self_memory: u64,
    pub warnings: Vec<String>,
    #[serde(skip)]
    pub taken_at: Option<std::time::Instant>,
}

impl Snapshot {
    pub fn empty(elevated: bool) -> Self {
        Self {
            seq: 0,
            apps: Vec::new(),
            totals: Totals::default(),
            etw: EtwStatus::Starting,
            elevated,
            collect_ms: 0.0,
            self_memory: 0,
            warnings: Vec::new(),
            taken_at: None,
        }
    }
}

/// Events the collector pushes to the UI (in addition to snapshots).
#[derive(Debug, Clone)]
pub enum AppEvent {
    /// An executable that had no outbound connection before made its first one.
    FirstConnect {
        key: String,
        name: String,
        path: Option<String>,
        remote: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn state_mapping_covers_mib_range() {
        assert_eq!(SocketState::from_mib(2), SocketState::Listen);
        assert_eq!(SocketState::from_mib(5), SocketState::Established);
        assert_eq!(SocketState::from_mib(12), SocketState::DeleteTcb);
        assert_eq!(SocketState::from_mib(99), SocketState::Unknown);
    }

    #[test]
    fn outbound_detection_ignores_loopback_and_listen() {
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 50000);
        let mut entry = SocketEntry {
            protocol: Protocol::Tcp,
            local,
            remote: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)),
            state: SocketState::Established,
            pid: 42,
        };
        assert!(entry.is_outbound_remote());
        entry.remote = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443));
        assert!(!entry.is_outbound_remote());
        entry.remote = None;
        assert!(!entry.is_outbound_remote());
    }

    #[test]
    fn unknown_process_names() {
        assert_eq!(ProcessInfo::unknown(4).name, "System");
        assert_eq!(ProcessInfo::unknown(1234).name, "pid 1234");
    }
}
