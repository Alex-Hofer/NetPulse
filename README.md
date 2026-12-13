# NetPulse

[![CI](https://github.com/Alex-Hofer/netpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/Alex-Hofer/netpulse/actions/workflows/ci.yml)
![Platform: Windows 11](https://img.shields.io/badge/platform-Windows%2011-0078D6)
![Rust](https://img.shields.io/badge/rust-stable-orange)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

A native Windows 11 network monitor and per-app firewall in Rust: live connections grouped by application, with one-click temporary blocking.

![NetPulse dashboard](docs/screenshot.png)

*Screenshot taken with `netpulse --demo` (synthetic data from documentation IP ranges).*

## Why

NetPulse replaces two Windows tools that each do half the job and do it awkwardly.

**Resource Monitor (`resmon.exe`), Network tab**

| Pain point | What NetPulse does |
|---|---|
| Connections are listed per process and per socket. There is no grouping by application, so a browser with 20 processes is 20 scattered rows. | Sockets are grouped by executable path. All PIDs of one program form one row with connection counts, top remote hosts and a per-app expandable table. |
| No live per-app rate history. You see a number, not a trend. | Every app keeps a 60-sample history of upload and download and draws a sparkline. |
| No search or filter beyond ticking a few process checkboxes. | One search box: fuzzy text over name, path, domain and IP, plus `:443`, `tcp`/`udp` and `pid:1234` tokens. `Ctrl+F` focuses it. |
| Sluggish refresh and a UI that stalls while Windows resolves names or walks tables. | The UI thread does no I/O. A collector thread publishes an immutable snapshot once per second, reverse DNS runs on its own bounded pool, and the window repaints only when a new snapshot arrives. |
| Per-process throughput is available only through `perfmon.exe` or ETW tooling, which need elevation and manual setup. | Connection listing, process mapping, DNS and search work as a standard user. Rates come from an ETW session that starts automatically when the app is elevated, and the UI shows why they are missing when it is not. |

**Windows Defender Firewall (`wf.msc`)**

| Pain point | What NetPulse does |
|---|---|
| Rules live in a separate console, far from the traffic they affect. | The Block button sits on the app row in the live view. |
| No one-click block from a live view. Creating a rule means choosing program, direction, action and profile in a wizard. | One click adds block filters for that executable (IPv4 and IPv6, outbound connect) and resets its existing IPv4 TCP connections. |
| Rules are persistent. A wrong rule on a system component or your browser can lock you out until you find and delete it. | Blocks are held in a WFP dynamic session. They disappear when NetPulse exits or crashes, so a mistake costs one restart. |
| You find out about a new program phoning home only by reading logs. | A first-connect banner appears when an executable that was not present at startup opens an outbound connection, with Block and Dismiss buttons. |

## Features

| Feature | Standard user | Administrator |
|---|---|---|
| Connections for TCP and UDP over IPv4 and IPv6, with owning PID | yes | yes |
| Grouping by executable, exe name, connection counts | yes | yes |
| Full executable path and icon | most processes | all processes |
| Reverse DNS names (async, cached) | yes | yes |
| Search and filter (fuzzy, `:port`, `tcp`/`udp`, `pid:N`) | yes | yes |
| Sort by activity, download, upload, connections, name; hide listen-only | yes | yes |
| First-connect banner | yes | yes |
| Live upload/download rates and sparklines (ETW) | no, shown as "-" with a reason | yes |
| One-click block / unblock (WFP) | no, button disabled with a tooltip | yes |
| Reset of existing IPv4 TCP connections of a blocked app | no | yes |
| Status bar: snapshot age, collector time, frame time, RAM | yes | yes |

In Standard mode the header shows a `STANDARD` badge and a **Restart as admin** button that relaunches the binary through UAC. The executable manifest stays `asInvoker`, so starting NetPulse never triggers a UAC prompt by itself.

## Architecture

Six threads, no shared state the UI can wait on. Workers own their data and hand finished results to the UI through bounded channels or an `ArcSwap` snapshot. Details and the rationale for each choice are in [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/RESEARCH.md](docs/RESEARCH.md).

```mermaid
flowchart LR
    subgraph OS["Windows APIs"]
        IPH["IP Helper<br/>GetExtendedTcpTable / UdpTable"]
        TH["ToolHelp32 +<br/>QueryFullProcessImageNameW"]
        ETW["ETW<br/>Microsoft-Windows-Kernel-Network"]
        DNS["getnameinfo<br/>reverse DNS"]
        SHELL["SHGetFileInfoW + GDI"]
        WFP["WFP / BFE<br/>dynamic session"]
        TCPSET["SetTcpEntry"]
    end

    subgraph Workers["Worker threads"]
        C["collector<br/>1 Hz tick"]
        E["ETW consumer<br/>ferrisetw"]
        R["DNS pool<br/>4 threads"]
        I["icon worker"]
        F["firewall worker<br/>owns engine HANDLE"]
    end

    UI["UI thread<br/>eframe / egui, glow"]

    IPH --> C
    TH --> C
    ETW --> E
    E -- "Mutex&lt;HashMap&lt;pid, bytes&gt;&gt;<br/>swapped once per tick" --> C
    C -- "bounded try_send(IpAddr)" --> R
    R --> DNS
    R -- "RwLock cache" --> C
    C -- "ArcSwap&lt;Snapshot&gt;<br/>+ request_repaint" --> UI
    C -- "bounded channel<br/>AppEvent::FirstConnect" --> UI
    UI -- "IconRequest(path)" --> I
    I --> SHELL
    I -- "IconReady(rgba)" --> UI
    UI -- "FirewallCommand<br/>Block / Unblock" --> F
    F --> WFP
    F --> TCPSET
    F -- "FirewallEvent" --> UI
```

Rules the design follows:

1. The UI thread performs no Win32 calls except one-shot ones on click, such as relaunching elevated.
2. Channels are bounded. Producers use `try_send` and drop on overflow: a missed DNS request is retried next tick, and a dropped alert is better than a stalled worker.
3. A snapshot is an immutable `Arc<Snapshot>`. The UI loads it with one atomic operation each frame.
4. Every slow dependency (DNS, icons, WFP, ETW) has its own thread, so one stall cannot delay another.

## Safety model of the firewall

The firewall is built so that a bug or a bad click cannot leave a permanent lockout.

- **Dynamic session.** The WFP engine is opened with `FWPM_SESSION_FLAG_DYNAMIC`. The Base Filtering Engine deletes every object created in that session when the engine handle is closed or when the owning process dies, including a crash or a kill from Task Manager.
- **Own sublayer.** All filters live in a NetPulse sublayer with a fixed key, so they are identifiable and never mixed with Defender Firewall rules.
- **One transaction per block.** The IPv4 and IPv6 filters for an app are added in a single WFP transaction. If either fails, the transaction is aborted and nothing is left half-applied.
- **Match by application.** Filters use `FWPM_CONDITION_ALE_APP_ID` on `ALE_AUTH_CONNECT_V4` and `_V6`, so they apply to one executable and only to new outbound connections.
- **Existing connections.** After adding the filters, established IPv4 TCP connections of the app are reset with `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`.
- **Nothing persistent.** NetPulse never writes `FWPM_FILTER_FLAG_PERSISTENT` filters and never touches `INetFwPolicy2` rules. Blocks are session-only by design.
- **Failures are visible.** WFP errors come back as an event and render as a toast; the row's toggle does not flip. A standard user gets "requires Administrator" instead of a silent no-op.

## Performance

Design budgets: UI frame time under 4 ms, no blocking call on the UI thread, about 0% CPU when idle, working set under 25 MB. These are targets taken from [ARCHITECTURE.md](ARCHITECTURE.md), not measurements.

Measured with `scripts/bench.ps1 -IncludeResmon` from an Administrator PowerShell (release build,
60 s per app, Windows 11, 16 logical cores, NVIDIA GPU). `resmon.exe` is only a launcher for
`perfmon.exe /res`; the script measures that process.

| Metric | NetPulse (release build) | Resource Monitor (`perfmon /res`) |
|---|---|---|
| Startup to first window (ms) | **133** | 453 |
| Working set 10 s after start (MB) | **75.6** | 92.8 |
| Working set at end of run (MB) | **76.2** | 93.0 |
| Private bytes at end of run (MB) | 84.2 | **66.7** |
| Average CPU over the run (%) | **0.16** | 0.39 |
| Threads | 19 | 21 |
| Binary size | 5.6 MB, self-contained | 136 KB launcher + system DLLs (not comparable) |

NetPulse starts about 3.4× faster, keeps a smaller working set and uses less than half the CPU
while showing more (per-app grouping, live per-app rates, search). Resource Monitor has fewer
private bytes, because most of its code lives in shared system DLLs.

**About the 25 MB budget:** it is not met on this machine. Most of the working set is the
GPU driver, not NetPulse: once the OpenGL context exists, the NVIDIA driver maps
`nvgpucomp64.dll` (~94 MB mapped) and `nvoglv64.dll` (~46 MB mapped). The executable itself is
5.6 MB. Expect different numbers on other GPUs and drivers.

To reproduce:

```powershell
cargo build --release
powershell -ExecutionPolicy Bypass -File scripts\bench.ps1 -IncludeResmon
```

See the header of [scripts/bench.ps1](scripts/bench.ps1) for the available parameters.

## Build and run

Prerequisites:

- Rust stable, MSVC toolchain (`x86_64-pc-windows-msvc`), Rust 1.85 or newer
- Visual Studio Build Tools with the "Desktop development with C++" workload
- Windows 10 or 11 SDK

```powershell
cargo build --release
.\target\release\netpulse.exe
```

Run it normally for Standard mode. For rates and blocking, start it with "Run as administrator", or click **Restart as admin** in the header.

Command-line diagnostics (no GUI, JSON on stdout):

```powershell
# every socket with PID, process name, path, state
netpulse --dump-connections --compact

# same, waiting up to 3 s for reverse DNS names
netpulse --dump-connections --resolve

# per-application summary
netpulse --dump-apps

# per-application summary with 5 s of traffic sampling (elevated terminal)
netpulse --dump-apps --sample 5 --compact

# dashboard with synthetic data (no OS access, no firewall changes)
netpulse --demo

netpulse --help
netpulse --version
```

Quality gate:

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Supply chain, coverage and end-to-end checks:

```powershell
cargo deny check                  # advisories, licenses, bans, sources (deny.toml)
cargo llvm-cov --summary-only     # line coverage (needs cargo-llvm-cov and llvm-tools-preview)
.\scripts\e2e.ps1                 # CLI, GUI smoke test; run as admin for the ETW/WFP cleanup checks
```

`--dump-connections` was compared against `netstat -ano` on a live machine: all 38 established IPv4 connections appeared in both outputs.

## Project layout

```text
src/
  main.rs            CLI parsing, --dump-* modes, GUI launch, shutdown
  lib.rs             crate root
  cli.rs             argument parsing and JSON dump modes
  model.rs           plain data types shared by all threads
  search.rs          fuzzy matcher and query parser
  history.rs         fixed-size ring buffer for sparklines
  format.rs          byte and rate formatting
  core/
    sockets.rs       GetExtendedTcpTable / GetExtendedUdpTable
    process.rs       ToolHelp + QueryFullProcessImageNameW, cached
    dns.rs           reverse-DNS worker pool and cache
    etw.rs           Kernel-Network ETW consumer, per-PID byte counters
    privilege.rs     elevation check, relaunch as admin
    collector.rs     1 Hz loop: grouping, rates, first-seen, snapshot publish
    icons.rs         HICON to RGBA worker
  firewall/
    mod.rs           command/event types and worker thread
    wfp.rs           WFP dynamic session, app-id filters, TCP reset
  ui/
    mod.rs           eframe::App implementation
    theme.rs         dark palette
    widgets.rs       sparkline, badges
docs/RESEARCH.md     API and crate choices with rejected alternatives
ARCHITECTURE.md      thread model, data model, budgets
TASKS.md             milestones and backlog
scripts/             benchmark and screenshot helpers
```

`model`, `search`, `history` and `format` contain no `unsafe` and no Win32 types. Every `unsafe` block lives in `core::*` or `firewall::wfp` and has a `SAFETY:` comment.

## Limitations

- Existing IPv6 connections are not reset when an app is blocked. Windows has no IPv6 equivalent of `SetTcpEntry`, so they end on their next reconnect. New IPv6 connections are blocked.
- ETW rates need Administrator or membership in the Performance Log Users group. Without it the app runs in Standard mode and shows no rates.
- Blocks are session-only by design. They are removed when NetPulse exits.
- Blocks apply to outbound connection attempts only. Inbound traffic is not filtered.
- Rates are per process, not per connection.
- Windows only. The code targets Windows 10 and 11 APIs; it does not build on other platforms.
- The admin paths of ETW and WFP are implemented, but their manual check in an elevated session is still pending (see [TASKS.md](TASKS.md)). The standard-user path was verified: blocking returns "requires Administrator".

## Roadmap

Ideas from the TASKS.md backlog, not committed:

- GeoIP and ASN column from a bundled MaxMind-compatible database
- Opt-in persistent rules (`FWPM_FILTER_FLAG_PERSISTENT`) with a panic reset
- Per-connection byte counters from the ETW `daddr` / `dport` fields
- Tray icon and toast notifications
- Code signing and an MSI installer

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
