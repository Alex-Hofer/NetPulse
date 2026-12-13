# 0008. Deterministic demo mode

Status: Accepted

## Context

Screenshots of live data leak the user's process names, paths and hosts. Tests that depend
on the real machine are flaky: the process list and traffic differ per run, and CI runners
have no admin rights and no GUI session. The firewall must never be touched by a demo.

## Decision

- `netpulse --demo` runs the real UI against `core::demo`, a generator that produces the
  same `Snapshot` shape as the collector without any OS access: no socket tables, no
  process list, no DNS, no ETW, no firewall worker.
- The generator is deterministic. A fixed-seed xorshift64* PRNG (`SEED` constant) drives the
  noise, and events are tied to tick numbers (for example `curl.exe` appears at tick 3 and
  triggers the first-connect banner).
- All remote addresses come from documentation ranges (RFC 5737: `192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`; RFC 3849: `2001:db8::/32`) and hosts use
  `*.example.*` names. Executables are ones present on every Windows install so real
  icons load.
- `netpulse --dump-apps --demo` prints the snapshot after 3 simulated seconds as JSON.
  It is headless; names and rates are identical across runs, only timings and
  the process's own memory differ.
- Uses: the README screenshot, `tests/cli.rs` (`dump_apps_demo_is_deterministic`: identical rates across runs, only
  documentation-range remotes) and
  `scripts/e2e.ps1` (GUI smoke test with `--demo`, `--dump-apps --demo` check).

## Consequences

- Public screenshots and CI runs contain no personal data and need no privileges.
- The UI code path is exercised without Windows telemetry, so UI regressions can be caught
  on a runner.
- Demo output proves rendering and serialisation, not telemetry accuracy. The real collector
  is covered by live tests (`live_enumeration_works`) and the admin section of the e2e script.
- The generator must be kept in step with `Snapshot` changes; a type change fails to compile,
  a semantic change does not.
- A xorshift generator is not cryptographic; it is only visual noise.

## Alternatives considered

- **Record and replay real data:** realistic, but needs scrubbing and still leaks structure.
- **Mock traits for every OS call:** thorough, but adds an abstraction layer to every worker
  for the sake of one test double.
- **Random data without a seed:** screenshots and tests would differ per run.
- **Screenshots from a real session with manual redaction:** error prone and not repeatable.
