# NetPulse – Task Plan

Each milestone ends with the quality gate:

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Milestone 0 – Setup

- [x] Rust toolchain (stable MSVC), MSVC build tools 14.43, Windows SDK 10.0.26100
- [x] `cargo init --name netpulse`, git repository
- [x] `docs/RESEARCH.md`, `ARCHITECTURE.md`, `TASKS.md`

## Milestone 1 – Core telemetry & process mapper

- [x] `model.rs` shared types, `format.rs`, `history.rs` (+ tests)
- [x] `core::sockets` TCP/UDP × IPv4/IPv6 enumeration with owning PID (+ byte-order tests)
- [x] `core::process` PID → name (ToolHelp) and path (QueryFullProcessImageNameW), cached by (pid, name)
- [x] `core::dns` reverse DNS pool, bounded queue, never blocks caller (+ tests)
- [x] `core::privilege` elevation check
- [x] `core::etw` Kernel-Network consumer with graceful `Unavailable` state
- [x] `core::collector` 1 Hz loop, grouping by executable, rates, history, snapshot publish
- [x] CLI: `--dump-connections [--resolve] [--compact]`, `--dump-apps [--sample N]`
- [x] Live tests: `core::sockets::live_enumeration_works`, `core::process` resolves own PID and system PIDs

## Milestone 2 – GPU dashboard

- [x] Dark theme, header with mode badge, ETW status, totals
- [x] App list grouped by executable: icon, name, path, hosts, counts, ↑/↓, sparkline
- [x] Expandable per-app connection table
- [x] Fuzzy search (name, domain, IP, `:port`, `tcp`/`udp`, `pid:N`), Ctrl+F focus
- [x] Sort modes, "hide listening-only" filter
- [x] Icon worker → textures
- [x] Status bar: snapshot age, collector time, frame time, RAM

## Milestone 3 – Firewall & first-connect alert

- [x] `sys::wfp` dynamic session (originally `firewall::wfp`), sublayer, V4+V6 ALE connect block, unblock
- [x] Reset existing IPv4 TCP connections of a blocked app
- [x] Firewall worker thread + command/event channels
- [x] Block toggle per app, disabled with tooltip in Standard mode, "Restart as admin"
- [x] First-connect banner (baseline at startup, alert for new executables afterwards)

## Milestone 4 – Portfolio polish

- [x] README: problem statement, features, Mermaid diagram, metrics, build/run, admin notes
- [x] `scripts/bench.ps1` for RAM/startup comparison vs `resmon.exe`
- [x] Screenshot in `docs/screenshot.png`
- [x] NetPulse metrics in the README from a `scripts/bench.ps1` run
- [x] resmon.exe column (`bench.ps1 -IncludeResmon`, elevated; script follows `perfmon.exe /res`)
- [x] `--demo` mode (synthetic data, documentation IP ranges, no firewall access) + screenshot retaken with it
- [x] GitHub Actions CI (`.github/workflows/ci.yml`: fmt, clippy, test, release artifact on windows-latest)
- [x] WFP block/unblock verified in an elevated `cargo test` run (incl. two concurrent sessions)
- [x] Manual GUI check as admin: Block on chrome.exe stops page loads, Unblock restores them
- [x] ETW live rates verified in an elevated session (`--dump-apps --sample 5`: status running, 14/43 apps with traffic)
- [x] Loopback traffic is counted as both up and down for the same PID (e.g. `esrv_svc.exe`); filter by `daddr` loopback in the ETW callback (fixed: skipped in ETW callback; verified elevated: esrv_svc.exe 8 KB/s → 0)
- [ ] Code signing + MSI (out of scope for v0.1)

## Milestone 5 – Quality

- [x] Typed errors (`CliError`, `SocketError`, `WfpError`) with exit codes; clippy denies `unwrap`/`expect`/`panic` and undocumented `unsafe`
- [x] Integration tests (`tests/cli.rs`) run the real binary: exit codes, usage, JSON shape, deterministic `--dump-apps --demo`
- [x] `--dump-apps --demo`: headless, deterministic snapshot after 3 simulated seconds
- [x] `scripts/e2e.ps1`: CLI checks, GUI smoke test, admin cleanup checks (ETW session, WFP filters); CI runs it with `-SkipBuild -NoGui`
- [x] `cargo deny check` (`deny.toml`: RustSec advisories, license allow list, bans, sources) locally and as CI job `supply-chain`
- [x] Coverage report with `cargo llvm-cov` (local summary, CI job `coverage` with step summary and `lcov.info` artifact; no external upload service)
- [x] Architecture boundary: all FFI in the private `src/sys/` module; crate root denies `unsafe_code` (`grep -rn unsafe src` matches only `src/sys/` and the lint attributes)
- [x] ADRs in `docs/adr/` (0001-0008) with an index
- [x] `CHANGELOG.md` (Keep a Changelog), version 0.2.0

## Backlog (ideas, not committed)

- GeoIP / ASN column from a bundled MaxMind-compatible DB
- Persistent rules (opt-in, `FWPM_FILTER_FLAG_PERSISTENT`, with a "panic" reset)
- Per-connection byte counters via ETW `daddr/dport` fields
- Tray icon + toast notifications
