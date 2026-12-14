# NetPulse – Architecture

NetPulse is a native Windows 11 network monitor and per-application firewall.
It shows which program talks to which host, how fast, and lets you cut an app off
the network with one click. The research behind every decision is in
[`docs/RESEARCH.md`](docs/RESEARCH.md); the decisions themselves are recorded as
[ADRs](docs/adr/README.md).

## Goals and budgets

| Budget | Target | How |
|---|---|---|
| UI frame time | < 4 ms (60+ FPS headroom) | UI renders an immutable snapshot, no I/O, no locks held by I/O |
| UI never freezes | 0 blocking calls on UI thread | all OS work on worker threads |
| Idle CPU | ~0 % | repaint only on new snapshot or input |
| RAM | < 25 MB working set target; **not met**: 76 MB measured, dominated by GPU driver mappings ([ADR 0002](docs/adr/0002-eframe-egui-glow.md)) | `glow` renderer, bounded caches, 60-sample histories |
| Safety | no permanent firewall change | WFP dynamic session |

## Thread model

```mermaid
flowchart LR
    subgraph OS["Windows APIs"]
        IPH["IP Helper<br/>GetExtendedTcpTable / UdpTable"]
        TH["ToolHelp32 + QueryFullProcessImageNameW"]
        ETW["ETW<br/>Microsoft-Windows-Kernel-Network"]
        DNS["getnameinfo (reverse DNS)"]
        SHELL["SHGetFileInfoW + GDI"]
        WFP["WFP / BFE<br/>dynamic session"]
    end

    subgraph Workers
        C["collector thread<br/>1 Hz tick"]
        E["ETW consumer thread<br/>(ferrisetw)"]
        R["DNS pool (4 threads)"]
        I["icon thread"]
        F["firewall thread<br/>owns engine HANDLE"]
    end

    UI["UI thread (eframe/egui, glow)"]

    IPH --> C
    TH --> C
    ETW --> E -- "Mutex&lt;HashMap&lt;pid,bytes&gt;&gt; (swap per tick)" --> C
    C -- "bounded try_send(IpAddr)" --> R --> DNS
    R -- "RwLock&lt;HashMap&lt;IpAddr,Name&gt;&gt; cache" --> C
    C -- "ArcSwap&lt;Snapshot&gt; + request_repaint()" --> UI
    C -- "bounded channel: AppEvent::FirstConnect" --> UI
    UI -- "IconRequest(path)" --> I --> SHELL
    I -- "IconReady(rgba)" --> UI
    UI -- "FirewallCommand::Block/Unblock" --> F --> WFP
    F -- "FirewallEvent" --> UI
```

| Thread | Owns | Talks to UI via | Blocking calls allowed |
|---|---|---|---|
| UI | `NetPulseApp`, textures, view state | – | none |
| collector | process cache, per-app history, first-seen set | `ArcSwap<Snapshot>`, `Sender<AppEvent>` | IP Helper, ToolHelp, OpenProcess |
| ETW consumer | real-time trace session | indirectly (counters) | `ProcessTrace` (blocks by design) |
| DNS pool ×4 | nothing (stateless) | indirectly (cache) | `getnameinfo` (may take seconds) |
| icon | – | `Sender<IconReady>` | Shell/GDI |
| firewall | WFP engine `HANDLE` (not `Send`) | `Sender<FirewallEvent>` | `Fwpm*` RPC calls |

Rules:

1. Snapshots are immutable `Arc<Snapshot>`. The collector builds a new one each tick
   and swaps it in with `ArcSwap::store`; the UI does `load_full()` (one atomic op).
   There is no lock the UI could wait on.
2. All channels are bounded. Producers use `try_send` and drop on overflow (a missed
   DNS request is re-sent next tick; a missed alert is preferable to a frozen worker).
3. Shutdown: when the window closes, `NetPulseApp::shutdown` (from `on_exit` or `Drop`)
   stops the collector, which sets its shutdown flag and drops the ETW session (stopping
   the trace), and the firewall thread, which closes the engine (removing all dynamic
   filters). A crash skips this: WFP cleans up anyway, and the next start stops the
   stale ETW session by name.

Rationale: [ADR 0001](docs/adr/0001-immutable-snapshots-arcswap.md) (snapshots and
channels), [ADR 0004](docs/adr/0004-etw-kernel-network.md) (ETW),
[ADR 0005](docs/adr/0005-block-semantics.md) and
[ADR 0003](docs/adr/0003-wfp-session-sublayer-key.md) (firewall).

## Privilege-aware design

| Feature | Standard user | Administrator |
|---|---|---|
| Connection list, PID, exe name | ✅ | ✅ |
| Full exe path + icon | most processes | ✅ all |
| Reverse DNS, search, filter | ✅ | ✅ |
| First-connect alert | ✅ | ✅ |
| Live ↑/↓ rate + sparklines (ETW) | ❌ shows "—" + reason | ✅ |
| 1-click block (WFP) | ❌ button disabled, "Restart as admin" | ✅ |

Elevation is detected once at startup (`GetTokenInformation(TokenElevation)`).
The header shows an `ADMIN` or `STANDARD` badge; in Standard mode a button calls
`ShellExecuteW("runas", self)` and exits on success. The binary embeds no elevation
manifest, so Windows starts it with the caller's token (`asInvoker`) and double-clicking
never triggers UAC.

## Data model

```text
SocketEntry   { protocol, local: SocketAddr, remote: Option<SocketAddr>, state, pid }
ProcessInfo   { pid, name, path: Option<String> }
Connection    { protocol, local, remote, remote_host: Option<String>, state, pid }
AppSummary    { key, name, path, pids, connections, counts, up_bps, down_bps,
                total_up, total_down, history_up[60], history_down[60],
                remote_hosts (top N), search_text }
Snapshot      { seq, apps: Vec<AppSummary>, totals, etw: EtwStatus, elevated,
                collect_ms, self_memory, warnings }
```

- **App key** = lower-cased full path when known, otherwise `name:<exe>` (lower-cased).
  Several PIDs of the same exe (e.g. browser processes) group into one app.
- **History** is a fixed 60-slot ring per app (`[f32; 60]` ×2 ≈ 480 B/app), kept in the
  collector and copied into the snapshot. Apps that disappear are evicted after
  120 s without sockets or traffic (`EVICT_AFTER`).
- **search_text** is precomputed by the collector (lower-cased name, path, hosts, IPs,
  ports, protocols) so filtering in the UI is a pure string scan.

## Module layout

```text
src/
  main.rs            argument dispatch, exit codes, console attach (denies unsafe)
  lib.rs             crate root; denies unsafe, one exception: `mod sys`
  cli.rs             argument parsing, --dump-* modes, CliError
  model.rs           plain data types shared by all threads (no Win32 types)
  search.rs          fuzzy matcher + query parser (pure, unit tested)
  history.rs         fixed-size ring buffer for sparklines (pure, tested)
  format.rs          byte/rate formatting (pure, tested)
  sys/               private; the only module with `unsafe`: safe wrappers over FFI
    handle.rs        OwnedHandle (RAII for kernel handles)
    iphlp.rs         GetExtendedTcp/UdpTable -> raw rows, SetTcpEntry, SocketError
    process.rs       ToolHelp snapshot, QueryFullProcessImageNameW, working set
    privilege.rs     token elevation, relaunch via UAC, parent-console attach
    icons.rs         COM init, SHGetFileInfoW/GDI -> RGBA
    wfp.rs           WfpEngine (dynamic session, per-session sublayer), BlockRule, WfpError
  core/
    sockets.rs       raw rows -> SocketEntry (byte-order helpers, safe)
    process.rs       PID -> name/path cache on top of sys::process
    privilege.rs     re-exports sys::privilege
    dns.rs           reverse-DNS worker pool + cache
    etw.rs           ferrisetw Kernel-Network consumer -> per-PID byte counters (safe API only)
    collector.rs     the 1 Hz loop: grouping, rates, first-seen, publish
    icons.rs         icon worker thread on top of sys::icons
    demo.rs          deterministic synthetic data source for --demo
  firewall/
    mod.rs           command/event types, worker thread, IPv4 TCP reset
  ui/
    mod.rs           eframe::App implementation
    theme.rs         dark palette + egui style
    widgets.rs       sparkline, badges, chips
tests/
  cli.rs             integration tests: run the real binary
scripts/
  e2e.ps1            end-to-end checks incl. admin cleanup checks
  bench.ps1          startup / memory / CPU measurement
  capture-window.ps1 window screenshot helper
docs/
  RESEARCH.md, EXTENSIONS-RESEARCH.md, adr/
```

`model`, `search`, `history` and `format` contain no `unsafe` and no Win32 types; they
are fully covered by unit tests. Every `unsafe` block lives under `src/sys/` and carries a
`SAFETY:` comment. The crate root denies `unsafe_code`; the only `allow` is on `mod sys`
([ADR 0006](docs/adr/0006-unsafe-in-private-sys-module.md)). `sys` returns owned Rust values
or RAII guards and holds no domain logic, so grouping, byte-order conversion and filtering
stay in safe, unit-tested code.

Check:

```powershell
grep -rn unsafe src --include=*.rs   # only src/sys/ plus the lint attributes in lib.rs and main.rs
```

## Error handling

Each failing area has a typed error (`thiserror`), see
[ADR 0007](docs/adr/0007-typed-errors-and-strict-lints.md). Clippy denies `unwrap`,
`expect`, `panic` and undocumented `unsafe` outside tests.

| Error | Where | Meaning |
|---|---|---|
| `SocketError` | `sys::iphlp` (re-exported by `core::sockets`) | IP Helper query failed or the table kept growing |
| `EtwError` | `core::etw` | access denied or session failure |
| `WfpError` | `sys::wfp` | `AccessDenied`, `Api { call, code }`, `SublayerKey` |
| `RelaunchError` | `sys::privilege` | executable path unknown or elevation declined |
| `CliError` | `cli` | wraps the above plus usage, I/O, JSON and window errors |

Exit codes of the binary: `0` success, `2` usage error (bad arguments; usage text is
printed), `1` any other failure. Messages go to stderr as `error: <message>`.

Degradation per worker (no worker failure takes the window down):

- **Collector:** a failed socket query adds a string to `Snapshot::warnings` and the previous
  socket list keeps rendering; one failed tick never clears the screen.
- **ETW:** failure is a state (`EtwStatus::Unavailable(reason)`), not a popup. Rates show
  "-" with the reason; everything else keeps working.
- **Firewall:** errors come back as `FirewallEvent::Error { key, message }` and render as a
  toast; the app row's toggle does not flip. If the worker cannot start, the UI shows
  "Firewall unavailable".
- **DNS / icons:** bounded queues drop on overflow; a failed icon is reported as an empty
  image so the UI stops waiting.
- **Process lookup:** an unreadable path yields `None` and is cached, not retried every tick.

## Testing strategy

| Layer | Where | What it proves |
|---|---|---|
| Unit | `#[cfg(test)]` next to the code (56 tests) | pure logic (search, formatting, history, byte order, error display, event mapping) and live smoke tests of the Win32 wrappers (socket enumeration, own process, icons, WFP) |
| Integration | `tests/cli.rs` (7 tests) | the real binary: exit codes, usage text, version equals `CARGO_PKG_VERSION`, JSON shape, deterministic `--dump-apps --demo` with documentation-range hosts only |
| End to end | `scripts/e2e.ps1 [-SkipBuild] [-NoGui]` | release binary: CLI checks, GUI start/close with `--demo`; as Administrator also the WFP/ETW tests, ETW rates, and cleanup checks |
| Coverage | `cargo llvm-cov` (CI job `coverage`) | line coverage summary and `lcov.info` artifact; no external upload service |
| Supply chain | `cargo deny check` (`deny.toml`, CI job `cargo-deny`) | RustSec advisories, license allow list, bans, sources |

Details:

- Tests that need Administrator assert both branches by `is_elevated()`, so the same test
  passes as a standard user (graceful denial) and as admin (real filters).
- The admin section of `e2e.ps1` runs `cargo test --release --lib -- firewall sys::wfp`
  (including `concurrent_sessions_are_independent`), `--dump-apps --sample 3` expecting ETW
  `running`, and then checks that closing the GUI leaves nothing behind: no
  `NetPulse-KernelNetwork` session in `logman query -ets` and no `NetPulse block` filter in
  `netsh wfp show filters`.
- CI cannot elevate. It runs fmt, clippy, tests, the release build, `e2e.ps1 -SkipBuild -NoGui`,
  cargo-deny and coverage; the admin section is run by the maintainer before a release.
- Gate before every commit: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`.

## Decisions

Architecture decision records are in [`docs/adr/`](docs/adr/README.md).
