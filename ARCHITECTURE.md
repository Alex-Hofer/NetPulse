# NetPulse – Architecture

NetPulse is a native Windows 11 network monitor and per-application firewall.
It shows which program talks to which host, how fast, and lets you cut an app off
the network with one click. The research behind every decision is in
[`docs/RESEARCH.md`](docs/RESEARCH.md).

## Goals and budgets

| Budget | Target | How |
|---|---|---|
| UI frame time | < 4 ms (60+ FPS headroom) | UI renders an immutable snapshot, no I/O, no locks held by I/O |
| UI never freezes | 0 blocking calls on UI thread | all OS work on worker threads |
| Idle CPU | ~0 % | repaint only on new snapshot or input |
| RAM | < 25 MB working set target (app-owned memory; measured 75 MB total incl. ~GPU driver mappings, see README) | `glow` renderer, bounded caches, 60-sample histories |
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
3. Shutdown: the UI drops; `main` sets the shutdown flag, the collector drops the ETW
   session (stopping the trace), the firewall thread closes the engine (removing all
   dynamic filters). A crash skips this — WFP cleans up anyway, and the next start
   stops the stale ETW session by name.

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
`ShellExecuteW("runas", self)` and exits on success. The binary manifest stays
`asInvoker`, so double-clicking never triggers UAC.

## Data model

```text
SocketEntry   { protocol, local: SocketAddr, remote: Option<SocketAddr>, state, pid }
ProcessInfo   { pid, name, path: Option<String> }
Connection    { protocol, local, remote, remote_host: Option<String>, state, pid }
AppSummary    { key, name, path, pids, connections, counts, up_bps, down_bps,
                total_up, total_down, history_up[60], history_down[60],
                remote_hosts (top N), search_text }
Snapshot      { seq, apps: Vec<AppSummary>, totals, etw: EtwStatus, elevated,
                collect_ms }
```

- **App key** = lower-cased full path when known, otherwise `name|pid` fallback.
  Several PIDs of the same exe (e.g. browser processes) group into one app.
- **History** is a fixed 60-slot ring per app (`[f32; 60]` ×2 ≈ 480 B/app), kept in the
  collector and copied into the snapshot. Apps that disappear are evicted after
  60 s without sockets.
- **search_text** is precomputed by the collector (lower-cased name, path, hosts, IPs,
  ports, protocols) so filtering in the UI is a pure string scan.

## Module layout

```text
src/
  main.rs            CLI parsing, --dump-* modes, GUI launch, shutdown/join
  lib.rs             crate root, re-exports
  model.rs           plain data types shared by all threads (no Win32 types)
  search.rs          fuzzy matcher + query parser (pure, unit tested)
  history.rs         fixed-size ring buffer for sparklines (pure, tested)
  format.rs          byte/rate formatting (pure, tested)
  core/
    mod.rs
    sockets.rs       GetExtendedTcpTable / GetExtendedUdpTable
    process.rs       ToolHelp + QueryFullProcessImageNameW + cache
    dns.rs           reverse-DNS worker pool + cache
    etw.rs           ferrisetw Kernel-Network consumer → per-PID byte counters
    privilege.rs     elevation check, relaunch as admin, console attach
    collector.rs     the 1 Hz loop: grouping, rates, first-seen, publish
    icons.rs         HICON → RGBA worker
  firewall/
    mod.rs           command/event types + worker thread
    wfp.rs           WFP dynamic session, app-id filters, TCP reset
  ui/
    mod.rs           eframe::App implementation
    theme.rs         dark palette + egui style
    widgets.rs       sparkline, badges, chips
```

`model`, `search`, `history`, `format` contain no `unsafe` and no Win32 types; they
are fully covered by unit tests. Every `unsafe` block lives in `core::*` or
`firewall::wfp` and carries a `SAFETY:` comment.

## Error handling

- Win32 failures in the collector are logged into the snapshot's `warnings` and the
  previous data keeps rendering; one failed tick never clears the screen.
- Firewall errors come back as `FirewallEvent::Error { app, message }` and render as a
  red toast; the app row's toggle does not flip.
- ETW failure is a state (`EtwStatus`), not an error popup.
