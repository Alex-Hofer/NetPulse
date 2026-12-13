# 0006. Confine unsafe code to a private `sys` module instead of a workspace

Status: Accepted

## Context

Windows system access is FFI: raw pointers, out-parameters, handles and size-negotiating
calls. Before this change `unsafe` blocks were spread over `core::sockets`, `core::process`,
`core::privilege`, `core::icons` and `firewall::wfp`, mixed with domain logic such as
grouping and byte-order conversion. A reviewer had to read every module to find the unsafe
surface, and a change to domain code could accidentally add a new unsafe block.

[docs/EXTENSIONS-RESEARCH.md](../EXTENSIONS-RESEARCH.md) (item 8) proposes a workspace of small
crates with `#![forbid(unsafe_code)]` in the core crate.

## Decision

- All FFI lives in `src/sys/` (`handle`, `iphlp`, `process`, `privilege`, `icons`, `wfp`).
  Each function is a safe wrapper that documents its invariants; raw pointers and
  out-parameters never leave it. Callers receive `Vec`, `String`, `Result` or RAII guards.
- `lib.rs` has `#![deny(unsafe_code)]`; the single exception is `#[allow(unsafe_code)] mod sys;`.
  `main.rs` denies it as well. `mod sys` is private, so it is not part of the public API.
- Domain logic stays outside: `core::sockets` turns raw rows into `SocketEntry`,
  `core::process` keeps the cache, `firewall` keeps the command worker.
- Clippy `undocumented_unsafe_blocks = deny` forces a `// SAFETY:` comment on every block.
- Check: `grep -rn "unsafe" src --include=*.rs` matches only `src/sys/` and the lint attributes.

## Consequences

- The unsafe surface is one directory (about 35 blocks) that can be audited alone.
- `core`, `firewall`, `ui` and `cli` cannot introduce `unsafe` without a visible `allow`.
- Some Win32 types (`MIB_*ROW_OWNER_PID`) still appear in `core::sockets`, because `sys`
  returns the raw rows and the byte-order helpers stay testable in safe code.
- Unit tests that need unsafe (row layout test) live next to the code in `sys`.
- No new crate boundary, so no extra `Cargo.toml` files, no public wrapper API to version.

## Alternatives considered

- **Multi-crate workspace (`netpulse-sys`, `netpulse-core`, ...):** `forbid(unsafe_code)`
  would be enforced by the compiler across crates, but it adds manifests, a public API to
  keep stable and slower iteration for one binary with no external consumers. Revisit if
  crates are published or reused.
- **Keep unsafe next to its domain code:** fewer files, but no single audit surface.
- **`windows` crate safe wrappers only:** many functions used here have no safe form.
- **`#![forbid(unsafe_code)]` on the root:** impossible with a nested `allow`; `deny` plus
  one explicit exception is the closest equivalent.
