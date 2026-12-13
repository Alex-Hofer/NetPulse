//! The collector: one tick per interval turns OS tables into an immutable [`Snapshot`].
//!
//! Runs on its own thread (see [`spawn`]) or synchronously for the CLI.

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use crossbeam_channel::{Receiver, Sender, bounded};

use super::dns::DnsResolver;
use super::etw::{ByteCounts, EtwMonitor};
use super::process::ProcessCache;
use super::sockets;
use crate::history::Ring;
use crate::model::{
    AppEvent, AppSummary, Connection, EtwStatus, ProcessInfo, Protocol, Snapshot, SocketEntry,
    SocketState, Totals,
};
use crate::search::build_search_text;

/// Apps without sockets or traffic are forgotten after this long.
const EVICT_AFTER: Duration = Duration::from_secs(120);
const MAX_HOSTS: usize = 6;

/// Grouping key for an executable.
pub fn app_key(info: &ProcessInfo) -> String {
    match &info.path {
        Some(p) => p.to_lowercase(),
        None => format!("name:{}", info.name.to_lowercase()),
    }
}

struct AppState {
    up: Ring,
    down: Ring,
    total_up: u64,
    total_down: u64,
    last_seen: Instant,
}

impl AppState {
    fn new(now: Instant) -> Self {
        Self {
            up: Ring::default(),
            down: Ring::default(),
            total_up: 0,
            total_down: 0,
            last_seen: now,
        }
    }
}

#[derive(Default)]
struct AppBuilder {
    name: String,
    path: Option<String>,
    pids: Vec<u32>,
    connections: Vec<Connection>,
    bytes: ByteCounts,
    host_freq: HashMap<String, usize>,
}

pub struct Collector {
    processes: ProcessCache,
    dns: DnsResolver,
    etw: Option<EtwMonitor>,
    etw_status: EtwStatus,
    apps: HashMap<String, AppState>,
    seen_outbound: HashSet<String>,
    baseline_done: bool,
    last_sockets: Vec<SocketEntry>,
    seq: u64,
    elevated: bool,
    last_tick: Instant,
}

impl Collector {
    /// Creates a collector. ETW is attempted only when `enable_etw` is set; failure is
    /// recorded as [`EtwStatus::Unavailable`] and everything else keeps working.
    pub fn new(dns: DnsResolver, elevated: bool, enable_etw: bool) -> Self {
        let (etw, etw_status) = if enable_etw {
            match EtwMonitor::start() {
                Ok(m) => (Some(m), EtwStatus::Running),
                Err(err) => (None, EtwStatus::Unavailable(err.to_string())),
            }
        } else {
            (
                None,
                EtwStatus::Unavailable("disabled (run as Administrator to enable)".into()),
            )
        };
        Self {
            processes: ProcessCache::default(),
            dns,
            etw,
            etw_status,
            apps: HashMap::new(),
            seen_outbound: HashSet::new(),
            baseline_done: false,
            last_sockets: Vec::new(),
            seq: 0,
            elevated,
            last_tick: Instant::now(),
        }
    }

    pub fn etw_status(&self) -> &EtwStatus {
        &self.etw_status
    }

    /// Performs one collection pass. Returns the snapshot and any first-connect events.
    pub fn tick(&mut self) -> (Snapshot, Vec<AppEvent>) {
        let started = Instant::now();
        let elapsed = started
            .duration_since(self.last_tick)
            .as_secs_f64()
            .max(0.001);
        self.last_tick = started;
        let mut warnings = Vec::new();

        self.processes.refresh();
        let sockets = match sockets::enumerate() {
            Ok(s) => {
                self.last_sockets = s;
                &self.last_sockets
            }
            Err(e) => {
                warnings.push(format!("socket enumeration failed: {e}"));
                &self.last_sockets
            }
        };
        let traffic = self.etw.as_ref().map(EtwMonitor::take).unwrap_or_default();

        // ---- group sockets and traffic by executable ----
        let mut pid_info: HashMap<u32, ProcessInfo> = HashMap::new();
        let mut builders: HashMap<String, AppBuilder> = HashMap::new();
        for s in sockets {
            let b = builder_mut(&mut builders, &mut pid_info, &mut self.processes, s.pid);
            let remote_host = s.remote.and_then(|r| self.dns.lookup(r.ip()));
            if s.is_outbound_remote() {
                let label = remote_host
                    .clone()
                    .unwrap_or_else(|| s.remote.map(|r| r.ip().to_string()).unwrap_or_default());
                *b.host_freq.entry(label).or_default() += 1;
            }
            b.connections.push(Connection {
                protocol: s.protocol,
                local: s.local,
                remote: s.remote,
                remote_host,
                state: s.state,
                pid: s.pid,
            });
        }
        for (pid, bytes) in &traffic {
            let b = builder_mut(&mut builders, &mut pid_info, &mut self.processes, *pid);
            b.bytes.up += bytes.up;
            b.bytes.down += bytes.down;
        }

        // ---- build summaries, update histories ----
        let now = Instant::now();
        let etw_running = self.etw_status.is_running();
        let mut apps = Vec::with_capacity(builders.len());
        let mut events = Vec::new();
        for (key, b) in builders {
            let state = self
                .apps
                .entry(key.clone())
                .or_insert_with(|| AppState::new(now));
            state.last_seen = now;
            let up_bps = b.bytes.up as f64 / elapsed;
            let down_bps = b.bytes.down as f64 / elapsed;
            state.total_up += b.bytes.up;
            state.total_down += b.bytes.down;
            state.up.push(up_bps as f32);
            state.down.push(down_bps as f32);

            let mut hosts: Vec<(String, usize)> = b.host_freq.into_iter().collect();
            hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let remote_hosts: Vec<String> = hosts.into_iter().map(|(h, _)| h).collect();

            let tcp_count = b
                .connections
                .iter()
                .filter(|c| c.protocol == Protocol::Tcp)
                .count();
            let udp_count = b.connections.len() - tcp_count;
            let established = b
                .connections
                .iter()
                .filter(|c| c.state == SocketState::Established)
                .count();
            let listening = b
                .connections
                .iter()
                .filter(|c| c.state == SocketState::Listen)
                .count();

            let ips: Vec<String> = b
                .connections
                .iter()
                .filter_map(|c| c.remote.map(|r| r.ip().to_string()))
                .collect();
            let search_text = build_search_text(
                &b.name,
                b.path.as_deref(),
                remote_hosts
                    .iter()
                    .map(String::as_str)
                    .chain(ips.iter().map(String::as_str)),
            );

            let summary = AppSummary {
                key: key.clone(),
                name: b.name,
                path: b.path,
                pids: b.pids,
                connections: b.connections,
                tcp_count,
                udp_count,
                established,
                listening,
                up_bps: if etw_running { up_bps } else { 0.0 },
                down_bps: if etw_running { down_bps } else { 0.0 },
                total_up: state.total_up,
                total_down: state.total_down,
                history_up: state.up.to_padded_vec(),
                history_down: state.down.to_padded_vec(),
                remote_hosts: remote_hosts.into_iter().take(MAX_HOSTS).collect(),
                search_text,
            };

            if summary.has_outbound()
                && self.seen_outbound.insert(key.clone())
                && self.baseline_done
            {
                events.push(AppEvent::FirstConnect {
                    key,
                    name: summary.name.clone(),
                    path: summary.path.clone(),
                    remote: summary.remote_hosts.first().cloned().unwrap_or_default(),
                });
            }
            apps.push(summary);
        }
        self.baseline_done = true;
        self.apps
            .retain(|_, s| now.duration_since(s.last_seen) < EVICT_AFTER);

        sort_default(&mut apps);
        let totals = Totals {
            apps: apps.len(),
            tcp: apps.iter().map(|a| a.tcp_count).sum(),
            udp: apps.iter().map(|a| a.udp_count).sum(),
            established: apps.iter().map(|a| a.established).sum(),
            up_bps: apps.iter().map(|a| a.up_bps).sum(),
            down_bps: apps.iter().map(|a| a.down_bps).sum(),
        };

        self.seq += 1;
        let snapshot = Snapshot {
            seq: self.seq,
            apps,
            totals,
            etw: self.etw_status.clone(),
            elevated: self.elevated,
            collect_ms: started.elapsed().as_secs_f32() * 1000.0,
            self_memory: super::process::own_working_set().unwrap_or(0),
            warnings,
            taken_at: Some(started),
        };
        (snapshot, events)
    }
}

/// Returns the builder of the app owning `pid`, creating it on first sight.
fn builder_mut<'a>(
    builders: &'a mut HashMap<String, AppBuilder>,
    pid_info: &mut HashMap<u32, ProcessInfo>,
    processes: &mut ProcessCache,
    pid: u32,
) -> &'a mut AppBuilder {
    let info = pid_info.entry(pid).or_insert_with(|| processes.lookup(pid));
    let b = builders.entry(app_key(info)).or_insert_with(|| AppBuilder {
        name: info.name.clone(),
        path: info.path.clone(),
        ..Default::default()
    });
    if !b.pids.contains(&pid) {
        b.pids.push(pid);
    }
    b
}

/// Default order: busiest first, then most connections, then name.
pub fn sort_default(apps: &mut [AppSummary]) {
    apps.sort_by(|a, b| {
        b.total_rate()
            .total_cmp(&a.total_rate())
            .then_with(|| b.established.cmp(&a.established))
            .then_with(|| b.connections.len().cmp(&a.connections.len()))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

/// Handle to the background collector thread.
pub struct CollectorHandle {
    pub snapshot: Arc<ArcSwap<Snapshot>>,
    pub events: Receiver<AppEvent>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CollectorHandle {
    /// Signals the thread to stop and waits for it (drops the ETW session cleanly).
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Callback used to wake the UI after a new snapshot was published.
pub type Waker = Box<dyn Fn() + Send + 'static>;

/// Starts the collector thread for the real system.
pub fn spawn(
    interval: Duration,
    elevated: bool,
    waker: Option<Waker>,
) -> io::Result<CollectorHandle> {
    // Built here so a failed worker spawn is reported to the caller, not lost in the thread.
    let dns = DnsResolver::new(4)?;
    spawn_source(
        interval,
        Snapshot::empty(elevated),
        move || {
            // Created on the worker thread so the ETW session lives and dies with it.
            let mut collector = Collector::new(dns, elevated, elevated);
            move || collector.tick()
        },
        waker,
    )
}

/// Starts a collector thread driven by an arbitrary snapshot source.
///
/// `make_source` runs on the worker thread; the closure it returns is called once per
/// `interval` and produces the next snapshot plus any events.
pub fn spawn_source<S, F>(
    interval: Duration,
    initial: Snapshot,
    make_source: F,
    waker: Option<Waker>,
) -> io::Result<CollectorHandle>
where
    F: FnOnce() -> S + Send + 'static,
    S: FnMut() -> (Snapshot, Vec<AppEvent>),
{
    let snapshot = Arc::new(ArcSwap::from_pointee(initial));
    let (tx, rx): (Sender<AppEvent>, Receiver<AppEvent>) = bounded(64);
    let shutdown = Arc::new(AtomicBool::new(false));

    let snap = Arc::clone(&snapshot);
    let stop = Arc::clone(&shutdown);
    let thread = thread::Builder::new()
        .name("collector".into())
        .spawn(move || {
            let mut source = make_source();
            while !stop.load(Ordering::SeqCst) {
                let tick_start = Instant::now();
                let (s, events) = source();
                snap.store(Arc::new(s));
                for e in events {
                    let _ = tx.try_send(e);
                }
                if let Some(w) = &waker {
                    w();
                }
                // Sleep in small steps so shutdown is prompt.
                while !stop.load(Ordering::SeqCst) && tick_start.elapsed() < interval {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        })?;

    Ok(CollectorHandle {
        snapshot,
        events: rx,
        shutdown,
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_prefers_path() {
        let with_path = ProcessInfo {
            pid: 1,
            name: "Code.exe".into(),
            path: Some("C:\\Apps\\Code.exe".into()),
        };
        assert_eq!(app_key(&with_path), "c:\\apps\\code.exe");
        let without = ProcessInfo {
            pid: 2,
            name: "svchost.exe".into(),
            path: None,
        };
        assert_eq!(app_key(&without), "name:svchost.exe");
    }

    #[test]
    fn live_tick_produces_grouped_apps() {
        let dns = DnsResolver::with_backend(1, Arc::new(|_| None)).unwrap();
        let mut c = Collector::new(dns, false, false);
        let (s1, ev1) = c.tick();
        assert_eq!(s1.seq, 1);
        assert!(!s1.apps.is_empty());
        assert!(
            ev1.is_empty(),
            "first tick is the baseline and never alerts"
        );
        // Keys are unique after grouping.
        let keys: HashSet<_> = s1.apps.iter().map(|a| a.key.clone()).collect();
        assert_eq!(keys.len(), s1.apps.len());
        // Totals add up.
        let conns: usize = s1.apps.iter().map(|a| a.connections.len()).sum();
        assert_eq!(conns, s1.totals.tcp + s1.totals.udp);
        let (s2, _) = c.tick();
        assert_eq!(s2.seq, 2);
        assert!(matches!(s2.etw, EtwStatus::Unavailable(_)));
    }
}
