# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-13

### Added

- Typed errors (`SocketError`, `EtwError`, `WfpError`, `RelaunchError`, `CliError`) with
  process exit codes: 2 for usage errors, 1 for other failures.
- Strict clippy lints: `unwrap_used`, `expect_used`, `panic` and `undocumented_unsafe_blocks`
  are denied outside tests.
- Integration tests (`tests/cli.rs`) that run the real binary.
- `scripts/e2e.ps1`: CLI checks, GUI smoke test and, as Administrator, WFP/ETW tests with
  cleanup checks (no ETW session, no WFP filter left behind).
- `--dump-apps --demo`: headless, deterministic snapshot after 3 simulated seconds.
- `cargo-deny` policy (`deny.toml`) and CI job; coverage CI job with `cargo llvm-cov`.
- Architecture decision records in `docs/adr/` (0001-0008).
- `ARCHITECTURE.md`: sections on error handling and testing strategy.

### Changed

- All `unsafe` and FFI code now lives in the private `src/sys/` module. The crate root
  denies `unsafe_code`; `sys` is the only exception.
- Each WFP session registers its own sublayer under a random key instead of one fixed key.
- The admin section of `e2e.ps1` runs the tests of `firewall` and `sys::wfp`.

### Fixed

- `FWP_E_WRONG_SESSION` (0x8032000C) when two WFP sessions were open at once
  (regression test `concurrent_sessions_are_independent`).
- Loopback traffic was counted as both upload and download in ETW rates.
- `scripts/bench.ps1` measured the `resmon.exe` launcher, which exits at once, instead of
  the `perfmon.exe` process it starts.

## [0.1.0] - 2026-12-13

Initial release.

### Added

- Live TCP and UDP connections over IPv4 and IPv6 with owning process, grouped by executable.
- egui/glow dashboard: per-app sparklines, expandable connection tables, fuzzy search
  (`:port`, `tcp`/`udp`, `pid:N`), sorting, status bar.
- Reverse DNS on a bounded worker pool; icon extraction on its own thread.
- Per-process upload/download rates from the `Microsoft-Windows-Kernel-Network` ETW provider
  (Administrator), with a graceful "unavailable" state otherwise.
- One-click per-app block through a WFP dynamic session (outbound connect, IPv4 and IPv6)
  plus reset of existing IPv4 TCP connections; blocks end when NetPulse exits.
- First-connect banner for executables that appear after startup.
- Restart-as-admin button; manifest stays `asInvoker`.
- `--dump-connections`, `--dump-apps [--sample N]`, `--demo`, `--help`, `--version`.
- `scripts/bench.ps1` and GitHub Actions CI (fmt, clippy, test, release artifact).

[0.2.0]: https://github.com/Alex-Hofer/netpulse/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Alex-Hofer/netpulse/releases/tag/v0.1.0
