//! Synthetic data source for `netpulse --demo`.
//!
//! Produces the same [`Snapshot`] shape as the real collector without touching the OS:
//! no socket tables, no process list, no DNS, no ETW. Every remote address comes from a
//! documentation range (RFC 5737 / RFC 3849), so screenshots never contain real hosts.
//! The generator is deterministic: a fixed-seed PRNG drives the noise.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use crate::core::collector::sort_default;
use crate::history::{HISTORY_LEN, Ring};
use crate::model::{
    AppEvent, AppSummary, Connection, EtwStatus, Protocol, Snapshot, SocketState, Totals,
};
use crate::search::build_search_text;

const MAX_HOSTS: usize = 6;
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;
/// The tick at which `curl.exe` shows up and triggers the first-connect alert.
const CURL_TICK: u64 = 3;

const LOCAL_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
const LOCAL_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20);

/// Tiny xorshift64* generator; good enough for visual noise.
struct Rng(u64);

impl Rng {
    fn next_f64(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (v >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// How an app's traffic behaves over time (bytes per second).
struct Profile {
    down: f64,
    up: f64,
    /// Angular frequency of the slow wave (rad per tick).
    wave: f64,
    phase: f64,
    /// Noise amplitude as a fraction of the base rate.
    noise: f64,
    /// `(period, length, offset, extra_down, extra_up)`: periodic bursts.
    burst: Option<(u64, u64, u64, f64, f64)>,
}

struct ConnSpec {
    protocol: Protocol,
    local_port: u16,
    remote: Option<(IpAddr, u16)>,
    host: Option<&'static str>,
    state: SocketState,
    pid_idx: usize,
}

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn tcp(
    local_port: u16,
    ip: IpAddr,
    port: u16,
    host: &'static str,
    state: SocketState,
    pid_idx: usize,
) -> ConnSpec {
    ConnSpec {
        protocol: Protocol::Tcp,
        local_port,
        remote: Some((ip, port)),
        host: Some(host),
        state,
        pid_idx,
    }
}

fn udp(local_port: u16, pid_idx: usize) -> ConnSpec {
    ConnSpec {
        protocol: Protocol::Udp,
        local_port,
        remote: None,
        host: None,
        state: SocketState::Stateless,
        pid_idx,
    }
}

fn listen(local_port: u16, pid_idx: usize) -> ConnSpec {
    ConnSpec {
        protocol: Protocol::Tcp,
        local_port,
        remote: None,
        host: None,
        state: SocketState::Listen,
        pid_idx,
    }
}

struct AppDef {
    name: &'static str,
    path: Option<&'static str>,
    pids: &'static [u32],
    profile: Profile,
    conns: Vec<ConnSpec>,
    /// First tick at which the app exists (1 = from the start).
    appears_at: u64,
}

fn definitions() -> Vec<AppDef> {
    use SocketState::{Established as Est, TimeWait as Tw};
    vec![
        AppDef {
            name: "msedge.exe",
            path: Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            pids: &[4120, 4388, 5012],
            profile: Profile {
                down: 1_200_000.0,
                up: 70_000.0,
                wave: 0.21,
                phase: 0.0,
                noise: 0.25,
                burst: Some((19, 5, 4, 1_100_000.0, 50_000.0)),
            },
            conns: vec![
                tcp(51234, v4(203, 0, 113, 10), 443, "cdn.example.net", Est, 0),
                tcp(51236, v4(203, 0, 113, 11), 443, "cdn.example.net", Est, 1),
                tcp(
                    51240,
                    v4(198, 51, 100, 20),
                    443,
                    "media.example.net",
                    Est,
                    1,
                ),
                tcp(
                    51241,
                    v4(198, 51, 100, 21),
                    443,
                    "media.example.net",
                    Est,
                    1,
                ),
                tcp(51250, v4(203, 0, 113, 50), 443, "api.example.com", Est, 0),
                tcp(51255, v4(203, 0, 113, 10), 443, "cdn.example.net", Est, 2),
                tcp(
                    51260,
                    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x50).into(),
                    443,
                    "static.example.net",
                    Est,
                    2,
                ),
                tcp(51198, v4(203, 0, 113, 10), 443, "cdn.example.net", Tw, 1),
                tcp(51201, v4(198, 51, 100, 20), 443, "media.example.net", Tw, 1),
                udp(52114, 0),
                udp(52118, 2),
            ],
            appears_at: 1,
        },
        AppDef {
            name: "firefox.exe",
            path: Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            pids: &[6240, 6312],
            profile: Profile {
                down: 260_000.0,
                up: 20_000.0,
                wave: 0.33,
                phase: 1.3,
                noise: 0.3,
                burst: Some((31, 3, 11, 600_000.0, 12_000.0)),
            },
            conns: vec![
                tcp(52010, v4(198, 51, 100, 30), 443, "cdn.example.net", Est, 0),
                tcp(52012, v4(198, 51, 100, 31), 443, "api.example.com", Est, 1),
                tcp(
                    52015,
                    v4(198, 51, 100, 32),
                    443,
                    "media.example.net",
                    Est,
                    1,
                ),
                tcp(52003, v4(198, 51, 100, 30), 443, "cdn.example.net", Tw, 0),
                udp(52020, 0),
            ],
            appears_at: 1,
        },
        AppDef {
            name: "Spotify.exe",
            path: Some(r"C:\Program Files\Spotify\Spotify.exe"),
            pids: &[7100, 7188],
            profile: Profile {
                down: 40_000.0,
                up: 2_500.0,
                wave: 0.07,
                phase: 0.6,
                noise: 0.1,
                burst: None,
            },
            conns: vec![
                tcp(53100, v4(203, 0, 113, 80), 443, "media.example.net", Est, 0),
                tcp(53104, v4(203, 0, 113, 81), 443, "api.example.com", Est, 0),
                udp(57621, 1),
            ],
            appears_at: 1,
        },
        AppDef {
            name: "steam.exe",
            path: Some(r"C:\Program Files (x86)\Steam\steam.exe"),
            pids: &[8404],
            profile: Profile {
                down: 3_000.0,
                up: 1_000.0,
                wave: 0.15,
                phase: 2.1,
                noise: 0.5,
                burst: Some((37, 4, 15, 1_800_000.0, 30_000.0)),
            },
            conns: vec![
                tcp(
                    54200,
                    v4(198, 51, 100, 140),
                    443,
                    "content.example.net",
                    Est,
                    0,
                ),
                tcp(
                    54203,
                    v4(198, 51, 100, 141),
                    27036,
                    "api.example.com",
                    Est,
                    0,
                ),
                udp(27036, 0),
            ],
            appears_at: 1,
        },
        AppDef {
            name: "svchost.exe",
            path: Some(r"C:\Windows\System32\svchost.exe"),
            pids: &[1204, 1688, 2240],
            profile: Profile {
                down: 9_000.0,
                up: 2_000.0,
                wave: 0.11,
                phase: 0.9,
                noise: 0.4,
                burst: None,
            },
            conns: vec![
                tcp(
                    54300,
                    v4(192, 0, 2, 44),
                    443,
                    "telemetry.example.com",
                    Est,
                    0,
                ),
                tcp(
                    54302,
                    v4(198, 51, 100, 77),
                    443,
                    "update.example.org",
                    Est,
                    1,
                ),
                tcp(
                    54306,
                    v4(198, 51, 100, 77),
                    443,
                    "update.example.org",
                    Tw,
                    1,
                ),
                listen(135, 2),
                udp(123, 2),
                udp(5353, 1),
            ],
            appears_at: 1,
        },
        AppDef {
            name: "System",
            path: None,
            pids: &[4],
            profile: Profile {
                down: 1_500.0,
                up: 800.0,
                wave: 0.19,
                phase: 3.0,
                noise: 0.4,
                burst: None,
            },
            conns: vec![
                tcp(54400, v4(192, 0, 2, 10), 445, "files.example.net", Est, 0),
                listen(445, 0),
            ],
            appears_at: 1,
        },
        AppDef {
            name: "powershell.exe",
            path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            pids: &[9320],
            profile: Profile {
                down: 90_000.0,
                up: 4_000.0,
                wave: 0.4,
                phase: 0.4,
                noise: 0.3,
                burst: Some((43, 6, 0, 450_000.0, 3_000.0)),
            },
            conns: vec![tcp(
                54500,
                v4(198, 51, 100, 77),
                443,
                "update.example.org",
                Est,
                0,
            )],
            appears_at: 1,
        },
        AppDef {
            name: "explorer.exe",
            path: Some(r"C:\Windows\explorer.exe"),
            pids: &[3480],
            profile: Profile {
                down: 6_000.0,
                up: 1_000.0,
                wave: 0.13,
                phase: 1.7,
                noise: 0.35,
                burst: None,
            },
            conns: vec![
                tcp(54600, v4(203, 0, 113, 90), 443, "cdn.example.net", Est, 0),
                tcp(54601, v4(203, 0, 113, 91), 443, "api.example.com", Tw, 0),
            ],
            appears_at: 1,
        },
        AppDef {
            name: "curl.exe",
            path: Some(r"C:\Windows\System32\curl.exe"),
            pids: &[10112],
            profile: Profile {
                down: 850_000.0,
                up: 6_000.0,
                wave: 0.5,
                phase: 0.2,
                noise: 0.2,
                burst: None,
            },
            conns: vec![tcp(
                54700,
                v4(203, 0, 113, 50),
                443,
                "api.example.com",
                Est,
                0,
            )],
            appears_at: CURL_TICK,
        },
    ]
}

struct DemoApp {
    def: AppDef,
    key: String,
    up: Ring,
    down: Ring,
    total_up: u64,
    total_down: u64,
}

impl DemoApp {
    fn new(def: AppDef) -> Self {
        let key = match def.path {
            Some(p) => p.to_lowercase(),
            None => format!("name:{}", def.name.to_lowercase()),
        };
        Self {
            def,
            key,
            up: Ring::default(),
            down: Ring::default(),
            total_up: 0,
            total_down: 0,
        }
    }

    /// Advances the app by one second at time `t`.
    fn step(&mut self, t: u64, rng: &mut Rng) -> (f64, f64) {
        let p = &self.def.profile;
        let wave = 1.0 + 0.5 * (t as f64 * p.wave + p.phase).sin();
        let (mut down, mut up) = (p.down * wave, p.up * wave);
        down += p.down * p.noise * (rng.next_f64() * 2.0 - 1.0);
        up += p.up * p.noise * (rng.next_f64() * 2.0 - 1.0);
        if let Some((period, len, offset, extra_down, extra_up)) = p.burst
            && (t + offset) % period < len
        {
            down += extra_down;
            up += extra_up;
        }
        let (down, up) = (down.max(0.0), up.max(0.0));
        self.down.push(down as f32);
        self.up.push(up as f32);
        self.total_down += down as u64;
        self.total_up += up as u64;
        (up, down)
    }

    fn summary(&self, up_bps: f64, down_bps: f64) -> AppSummary {
        let connections: Vec<Connection> = self
            .def
            .conns
            .iter()
            .map(|c| {
                let remote = c.remote.map(|(ip, port)| SocketAddr::new(ip, port));
                let local_ip = match remote {
                    Some(r) if r.is_ipv6() => IpAddr::V6(LOCAL_V6),
                    Some(_) => IpAddr::V4(LOCAL_V4),
                    None if c.state == SocketState::Listen => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    None => IpAddr::V4(LOCAL_V4),
                };
                Connection {
                    protocol: c.protocol,
                    local: SocketAddr::new(local_ip, c.local_port),
                    remote,
                    remote_host: c.host.map(str::to_owned),
                    state: c.state,
                    pid: self.def.pids[c.pid_idx.min(self.def.pids.len() - 1)],
                }
            })
            .collect();

        let mut freq: HashMap<String, usize> = HashMap::new();
        for c in &connections {
            if let Some(r) = c.remote
                && !r.ip().is_unspecified()
                && c.state != SocketState::Listen
            {
                let label = c.remote_host.clone().unwrap_or_else(|| r.ip().to_string());
                *freq.entry(label).or_default() += 1;
            }
        }
        let mut hosts: Vec<(String, usize)> = freq.into_iter().collect();
        hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let remote_hosts: Vec<String> = hosts.into_iter().map(|(h, _)| h).collect();

        let count = |f: &dyn Fn(&Connection) -> bool| connections.iter().filter(|c| f(c)).count();
        let tcp_count = count(&|c| c.protocol == Protocol::Tcp);
        let udp_count = connections.len() - tcp_count;
        let established = count(&|c| c.state == SocketState::Established);
        let listening = count(&|c| c.state == SocketState::Listen);

        let ips: Vec<String> = connections
            .iter()
            .filter_map(|c| c.remote.map(|r| r.ip().to_string()))
            .collect();
        let search_text = build_search_text(
            self.def.name,
            self.def.path,
            remote_hosts
                .iter()
                .map(String::as_str)
                .chain(ips.iter().map(String::as_str)),
        );

        AppSummary {
            key: self.key.clone(),
            name: self.def.name.to_owned(),
            path: self.def.path.map(str::to_owned),
            pids: self.def.pids.to_vec(),
            connections,
            tcp_count,
            udp_count,
            established,
            listening,
            up_bps,
            down_bps,
            total_up: self.total_up,
            total_down: self.total_down,
            history_up: self.up.to_padded_vec(),
            history_down: self.down.to_padded_vec(),
            remote_hosts: remote_hosts.into_iter().take(MAX_HOSTS).collect(),
            search_text,
        }
    }
}

/// Deterministic synthetic snapshot generator.
pub struct DemoSource {
    apps: Vec<DemoApp>,
    rng: Rng,
    /// Number of completed `tick` calls.
    ticks: u64,
    /// Simulated seconds; starts after the pre-filled history.
    t: u64,
}

impl Default for DemoSource {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoSource {
    /// Creates the source with 60 s of history already recorded, so the very first
    /// frame shows full sparklines.
    pub fn new() -> Self {
        let mut source = Self {
            apps: definitions().into_iter().map(DemoApp::new).collect(),
            rng: Rng(SEED),
            ticks: 0,
            t: 0,
        };
        for _ in 0..HISTORY_LEN {
            source.t += 1;
            for app in source.apps.iter_mut().filter(|a| a.def.appears_at <= 1) {
                app.step(source.t, &mut source.rng);
            }
        }
        source
    }

    /// Produces the next snapshot (one simulated second) and any events.
    pub fn tick(&mut self) -> (Snapshot, Vec<AppEvent>) {
        self.ticks += 1;
        self.t += 1;
        let (t, ticks) = (self.t, self.ticks);

        let mut apps = Vec::with_capacity(self.apps.len());
        let mut events = Vec::new();
        for app in self.apps.iter_mut().filter(|a| a.def.appears_at <= ticks) {
            let (up, down) = app.step(t, &mut self.rng);
            let summary = app.summary(up, down);
            if app.def.appears_at == ticks && ticks > 1 {
                events.push(AppEvent::FirstConnect {
                    key: summary.key.clone(),
                    name: summary.name.clone(),
                    path: summary.path.clone(),
                    remote: summary.remote_hosts.first().cloned().unwrap_or_default(),
                });
            }
            apps.push(summary);
        }

        sort_default(&mut apps);
        let totals = Totals {
            apps: apps.len(),
            tcp: apps.iter().map(|a| a.tcp_count).sum(),
            udp: apps.iter().map(|a| a.udp_count).sum(),
            established: apps.iter().map(|a| a.established).sum(),
            up_bps: apps.iter().map(|a| a.up_bps).sum(),
            down_bps: apps.iter().map(|a| a.down_bps).sum(),
        };
        let snapshot = Snapshot {
            seq: ticks,
            apps,
            totals,
            etw: EtwStatus::Running,
            elevated: true,
            collect_ms: 0.3,
            self_memory: crate::core::process::own_working_set().unwrap_or(0),
            warnings: Vec::new(),
            taken_at: Some(Instant::now()),
        };
        (snapshot, events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_documentation_range(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                matches!(
                    (o[0], o[1], o[2]),
                    (203, 0, 113) | (198, 51, 100) | (192, 0, 2)
                )
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                s[0] == 0x2001 && s[1] == 0x0db8
            }
        }
    }

    #[test]
    fn deterministic_across_instances() {
        let (mut a, mut b) = (DemoSource::new(), DemoSource::new());
        for _ in 0..6 {
            let (sa, _) = a.tick();
            let (sb, _) = b.tick();
            assert_eq!(sa.seq, sb.seq);
            assert_eq!(sa.apps.len(), sb.apps.len());
            for (x, y) in sa.apps.iter().zip(&sb.apps) {
                assert_eq!(x.key, y.key);
                assert_eq!(x.up_bps, y.up_bps);
                assert_eq!(x.down_bps, y.down_bps);
                assert_eq!(x.total_down, y.total_down);
                assert_eq!(x.history_down, y.history_down);
                assert_eq!(
                    format!("{:?}", x.connections),
                    format!("{:?}", y.connections)
                );
            }
        }
    }

    #[test]
    fn three_ticks_give_identical_names_and_rates() {
        let run = || {
            let mut s = DemoSource::new();
            let mut last = None;
            for _ in 0..3 {
                last = Some(s.tick().0);
            }
            let snap = last.unwrap();
            snap.apps
                .iter()
                .map(|a| (a.name.clone(), a.up_bps, a.down_bps))
                .collect::<Vec<_>>()
        };
        let (a, b) = (run(), run());
        assert!(a.iter().any(|(name, ..)| name == "curl.exe"));
        assert_eq!(a, b);
    }

    #[test]
    fn remote_addresses_are_documentation_ranges() {
        let mut s = DemoSource::new();
        for _ in 0..5 {
            let (snap, _) = s.tick();
            for c in snap.apps.iter().flat_map(|a| &a.connections) {
                if let Some(r) = c.remote {
                    assert!(in_documentation_range(r.ip()), "{r} is not reserved");
                }
            }
        }
    }

    #[test]
    fn first_connect_fires_exactly_once() {
        let mut s = DemoSource::new();
        let mut fired = Vec::new();
        for tick in 1..=10 {
            let (snap, events) = s.tick();
            for e in events {
                let AppEvent::FirstConnect { name, remote, .. } = e;
                fired.push((tick, name, remote));
            }
            let expected_apps = if tick < CURL_TICK { 8 } else { 9 };
            assert_eq!(snap.apps.len(), expected_apps, "tick {tick}");
        }
        assert_eq!(
            fired,
            vec![(3, "curl.exe".to_owned(), "api.example.com".to_owned())]
        );
    }

    #[test]
    fn histories_are_full_from_the_first_frame() {
        let mut s = DemoSource::new();
        for _ in 0..4 {
            let (snap, _) = s.tick();
            for a in &snap.apps {
                assert_eq!(a.history_up.len(), HISTORY_LEN, "{}", a.name);
                assert_eq!(a.history_down.len(), HISTORY_LEN, "{}", a.name);
            }
        }
        let (first, _) = DemoSource::new().tick();
        let edge = first.apps.iter().find(|a| a.name == "msedge.exe").unwrap();
        assert!(edge.history_down.iter().all(|v| *v > 0.0));
    }

    #[test]
    fn snapshot_is_consistent_and_admin_like() {
        let mut s = DemoSource::new();
        let (snap, _) = s.tick();
        assert_eq!(snap.etw, EtwStatus::Running);
        assert!(snap.elevated);
        assert!(
            snap.apps
                .iter()
                .all(|a| a.up_bps >= 0.0 && a.down_bps >= 0.0)
        );
        let conns: usize = snap.apps.iter().map(|a| a.connections.len()).sum();
        assert_eq!(conns, snap.totals.tcp + snap.totals.udp);
        assert!(snap.apps.iter().any(|a| a.path.is_none()));
        assert!(snap.apps.iter().any(|a| a.listening > 0));
        assert!(
            snap.apps
                .iter()
                .flat_map(|a| &a.connections)
                .any(|c| c.state == SocketState::TimeWait)
        );
    }
}
