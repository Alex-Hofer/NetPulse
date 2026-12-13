//! Command-line diagnostics: verify the telemetry core without the GUI.

use std::io::{self, Write};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use thiserror::Error;

use crate::core::collector::Collector;
use crate::core::demo::DemoSource;
use crate::core::dns::DnsResolver;
use crate::core::privilege;
use crate::core::process::ProcessCache;
use crate::core::sockets::{self, SocketError};
use crate::model::{Protocol, Snapshot, SocketState};

pub const USAGE: &str = "\
NetPulse – network monitor and per-app firewall for Windows

USAGE:
    netpulse                         Start the dashboard
    netpulse --demo                  Start the dashboard with synthetic data (no OS access)
    netpulse --dump-connections      Print every socket with process info as JSON
             [--resolve]             ...and wait up to 3 s for reverse DNS names
             [--compact]             ...single-line JSON
    netpulse --dump-apps             Print per-application summary as JSON
             [--sample <secs>]       ...measure traffic for N seconds (ETW, admin only)
             [--demo]                ...use the synthetic demo data (3 ticks, deterministic)
             [--compact]
    netpulse --help | --version
";

/// Everything a CLI run can fail with; [`CliError::exit_code`] maps it to a process status.
#[derive(Debug, Error)]
pub enum CliError {
    /// Bad command line; the caller prints [`USAGE`] next to the message.
    #[error("{0}")]
    Usage(String),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Socket(#[from] SocketError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("window could not be opened: {0}")]
    Ui(#[from] eframe::Error),
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        match self {
            CliError::Usage(_) => 2,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Gui {
        demo: bool,
    },
    DumpConnections {
        resolve: bool,
        compact: bool,
    },
    DumpApps {
        sample_secs: u64,
        compact: bool,
        demo: bool,
    },
    Help,
    Version,
}

/// Parses `std::env::args().skip(1)`.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, CliError> {
    let args: Vec<String> = args.into_iter().collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let compact = has("--compact");
    for a in &args {
        let known = [
            "--dump-connections",
            "--dump-apps",
            "--resolve",
            "--compact",
            "--demo",
            "--sample",
            "--help",
            "-h",
            "--version",
            "-V",
        ];
        if a.starts_with('-') && !known.contains(&a.as_str()) {
            return Err(CliError::Usage(format!("unknown option '{a}'")));
        }
    }
    if has("--help") || has("-h") {
        return Ok(Command::Help);
    }
    if has("--version") || has("-V") {
        return Ok(Command::Version);
    }
    if has("--dump-connections") {
        if has("--demo") {
            return Err(CliError::Usage(
                "--demo cannot be combined with --dump-connections".into(),
            ));
        }
        return Ok(Command::DumpConnections {
            resolve: has("--resolve"),
            compact,
        });
    }
    if has("--dump-apps") {
        let demo = has("--demo");
        if demo && has("--sample") {
            return Err(CliError::Usage(
                "--demo cannot be combined with --sample".into(),
            ));
        }
        let sample_secs = match args.iter().position(|a| a == "--sample") {
            Some(i) => args
                .get(i + 1)
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| (1..=600).contains(v))
                .ok_or_else(|| {
                    CliError::Usage("--sample expects a number of seconds (1-600)".into())
                })?,
            None => 0,
        };
        return Ok(Command::DumpApps {
            sample_secs,
            compact,
            demo,
        });
    }
    if let Some(a) = args.iter().find(|a| *a != "--demo") {
        return Err(CliError::Usage(format!("unexpected argument '{a}'")));
    }
    Ok(Command::Gui {
        demo: has("--demo"),
    })
}

#[derive(Serialize)]
struct ConnectionRow {
    pid: u32,
    process: String,
    path: Option<String>,
    protocol: Protocol,
    local: String,
    remote: Option<String>,
    remote_host: Option<String>,
    state: SocketState,
}

#[derive(Serialize)]
struct Dump<T: Serialize> {
    generated_by: &'static str,
    elevated: bool,
    count: usize,
    elapsed_ms: f64,
    items: T,
}

fn write_json<T: Serialize>(value: &T, compact: bool) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    if compact {
        serde_json::to_writer(&mut out, value)?;
    } else {
        serde_json::to_writer_pretty(&mut out, value)?;
    }
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

pub fn dump_connections(resolve: bool, compact: bool) -> Result<(), CliError> {
    let start = Instant::now();
    let entries = sockets::enumerate()?;
    let mut procs = ProcessCache::default();
    procs.refresh();

    let dns = DnsResolver::new(8)?;
    if resolve {
        for e in &entries {
            if let Some(r) = e.remote {
                dns.lookup(r.ip());
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while dns.pending() > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
    }

    let rows: Vec<ConnectionRow> = entries
        .iter()
        .map(|e| {
            let info = procs.lookup(e.pid);
            ConnectionRow {
                pid: e.pid,
                process: info.name,
                path: info.path,
                protocol: e.protocol,
                local: e.local.to_string(),
                remote: e.remote.map(|r| r.to_string()),
                remote_host: if resolve {
                    e.remote.and_then(|r| dns.lookup(r.ip()))
                } else {
                    None
                },
                state: e.state,
            }
        })
        .collect();

    write_json(
        &Dump {
            generated_by: concat!("netpulse ", env!("CARGO_PKG_VERSION")),
            elevated: privilege::is_elevated(),
            count: rows.len(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            items: rows,
        },
        compact,
    )
}

/// Number of simulated seconds `--dump-apps --demo` runs before printing.
const DEMO_DUMP_TICKS: usize = 3;

pub fn dump_apps(sample_secs: u64, compact: bool) -> Result<(), CliError> {
    let start = Instant::now();
    let elevated = privilege::is_elevated();
    let dns = DnsResolver::with_backend(4, Arc::new(|ip| dns_lookup::lookup_addr(&ip).ok()))?;
    let mut collector = Collector::new(dns, elevated, sample_secs > 0 && elevated);
    let (mut snapshot, _) = collector.tick();
    if sample_secs > 0 {
        thread::sleep(Duration::from_secs(sample_secs));
        snapshot = collector.tick().0;
    }
    if sample_secs > 0 && !elevated {
        eprintln!("note: traffic sampling needs an elevated terminal; rates are 0");
    }
    write_apps(&snapshot, elevated, start, compact)
}

/// Prints the demo snapshot after [`DEMO_DUMP_TICKS`] simulated seconds; no OS access.
pub fn dump_apps_demo(compact: bool) -> Result<(), CliError> {
    let start = Instant::now();
    let mut source = DemoSource::new();
    let mut snapshot = Snapshot::empty(true);
    for _ in 0..DEMO_DUMP_TICKS {
        snapshot = source.tick().0;
    }
    write_apps(&snapshot, snapshot.elevated, start, compact)
}

fn write_apps(
    snapshot: &Snapshot,
    elevated: bool,
    start: Instant,
    compact: bool,
) -> Result<(), CliError> {
    write_json(
        &Dump {
            generated_by: concat!("netpulse ", env!("CARGO_PKG_VERSION")),
            elevated,
            count: snapshot.apps.len(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            items: serde_json::json!({
                "etw": snapshot.etw,
                "totals": snapshot.totals,
                "apps": snapshot.apps,
            }),
        },
        compact,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, CliError> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn parses_modes() {
        assert_eq!(p(&[]).unwrap(), Command::Gui { demo: false });
        assert_eq!(p(&["--demo"]).unwrap(), Command::Gui { demo: true });
        assert_eq!(p(&["--help"]).unwrap(), Command::Help);
        assert_eq!(
            p(&["--dump-connections", "--resolve"]).unwrap(),
            Command::DumpConnections {
                resolve: true,
                compact: false
            }
        );
        assert_eq!(
            p(&["--dump-apps", "--sample", "5", "--compact"]).unwrap(),
            Command::DumpApps {
                sample_secs: 5,
                compact: true,
                demo: false
            }
        );
    }

    #[test]
    fn demo_dump_apps_is_accepted_in_any_order() {
        let expected = Command::DumpApps {
            sample_secs: 0,
            compact: true,
            demo: true,
        };
        assert_eq!(
            p(&["--dump-apps", "--demo", "--compact"]).unwrap(),
            expected
        );
        assert_eq!(
            p(&["--compact", "--demo", "--dump-apps"]).unwrap(),
            expected
        );
    }

    #[test]
    fn demo_with_sample_or_dump_connections_is_a_usage_error() {
        for args in [
            &["--dump-apps", "--demo", "--sample", "3"][..],
            &["--dump-connections", "--demo"][..],
        ] {
            let err = p(args).unwrap_err();
            assert!(matches!(err, CliError::Usage(_)), "{args:?}");
            assert_eq!(err.exit_code(), 2);
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(p(&["--frobnicate"]).is_err());
        assert!(p(&["--dump-apps", "--sample"]).is_err());
        assert!(p(&["--dump-apps", "--sample", "0"]).is_err());
        assert!(p(&["stray"]).is_err());
    }

    #[test]
    fn usage_errors_exit_with_2_and_others_with_1() {
        let usage = p(&["--frobnicate"]).unwrap_err();
        assert!(matches!(usage, CliError::Usage(_)));
        assert_eq!(usage.exit_code(), 2);
        assert_eq!(usage.to_string(), "unknown option '--frobnicate'");

        let io = CliError::from(io::Error::other("boom"));
        assert_eq!(io.exit_code(), 1);
        let socket = CliError::from(SocketError::TableKeptGrowing);
        assert_eq!(socket.exit_code(), 1);
        assert_eq!(socket.to_string(), "socket table kept growing");
        let json = CliError::from(serde_json::from_str::<u8>("x").unwrap_err());
        assert_eq!(json.exit_code(), 1);
    }
}
