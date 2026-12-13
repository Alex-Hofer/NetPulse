# 0007. Typed errors with thiserror and deny-level lints

Status: Accepted

## Context

Version 0.1 returned `Result<_, String>` from argument parsing and `io::Result` from the
socket and WFP code. Each worker also fails differently: a socket query may fail on one tick and work on the next,
ETW may be unavailable for the whole run, WFP may be denied for a standard user. Strings
and `io::Error` cannot be matched on, and a panic in a worker thread silently stops that worker.

## Decision

- Each failing area has its own enum derived with `thiserror`: `SocketError`, `EtwError`,
  `WfpError`, `RelaunchError`, `CliError`. Variants carry the failing call and the Win32
  code where there is one (`WfpError::Api { call, code }` prints the system message and
  `0x%08X`).
- `CliError::exit_code()` maps errors to process status: usage errors exit 2, everything
  else 1. `main` prints `error: <message>` to stderr and returns that code.
- Degradation instead of failure inside workers: collector errors become `warnings` in the
  snapshot and the previous sockets keep rendering; ETW failure is `EtwStatus::Unavailable`;
  firewall errors become `FirewallEvent::Error` shown as a toast.
- `Cargo.toml` sets clippy `unwrap_used`, `expect_used`, `panic` and
  `undocumented_unsafe_blocks` to `deny`. Tests are exempt (`allow-unwrap-in-tests` and
  related options in `clippy.toml`).
- CI runs `cargo clippy --all-targets -- -D warnings`, so these lints block merges.

## Consequences

- Error paths are explicit in signatures and covered by unit tests (display strings, exit
  codes) and integration tests (`tests/cli.rs`).
- Code that cannot fail needs a visible justification instead of `unwrap` (guard clauses,
  `?`, `let ... else`).
- `thiserror` is a small compile-time dependency; error types stay plain enums.
- There is no `anyhow` context chain. Where an error crosses a layer boundary it is wrapped
  with `#[from]` and keeps its own message.
- `panic = "abort"` in the release profile means an escaped panic ends the process; the
  deny lints exist to keep that from being reachable in normal operation.

## Alternatives considered

- **`anyhow` everywhere:** convenient, but callers cannot match on the cause, and the CLI
  needs stable exit codes.
- **`Box<dyn Error>`:** same problem, plus no exhaustive matching.
- **`Result<_, String>`:** nothing to match on, easy to lose the error code.
- **Lints as `warn`:** regressions would need review attention instead of failing CI.
