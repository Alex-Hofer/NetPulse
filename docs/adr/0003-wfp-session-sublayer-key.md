# 0003. WFP dynamic session with a per-session random sublayer key

Status: Accepted

## Context

Blocks are implemented as Windows Filtering Platform filters. NetPulse opens the engine
with `FWPM_SESSION_FLAG_DYNAMIC`, so the Base Filtering Engine (BFE) deletes everything
created in the session when the handle closes or the process dies. A bug cannot leave a
permanent lockout ([docs/RESEARCH.md](../RESEARCH.md), section 3).

The first version registered one sublayer under a **fixed, hard-coded GUID** so the filters
were easy to find. With two live sessions (two NetPulse instances, or parallel `cargo test`
threads) the second session's `FwpmSubLayerAdd0` collided with the sublayer that belongs
to the first dynamic session. Filters added by the second session then lived in a sublayer
owned by the first; deleting them failed with `FWP_E_WRONG_SESSION` (`0x8032000C`).
The bug only shows with admin rights, because only then are filters actually added.

## Decision

- Every `WfpEngine::open()` generates its own sublayer key with `GUID::new()` and registers
  that sublayer in its own session. Failure to create the key is `WfpError::SublayerKey`.
- `FWP_E_ALREADY_EXISTS` is never treated as success.
- The two filters of one block (`ALE_AUTH_CONNECT_V4` and `_V6`) go in one transaction.
- Regression test `concurrent_sessions_are_independent` (`src/sys/wfp.rs`): opens two engines,
  asserts different sublayer keys, blocks the same executable in both, unblocks in A,
  drops A, then unblocks in B. It asserts the graceful failure when not elevated.

## Consequences

- Sessions are fully independent: ending one never affects another's filters.
- Filters are no longer found by a constant key. They are identified by name
  (`NetPulse block: <exe>`), which is what `scripts/e2e.ps1` greps for in
  `netsh wfp show filters` to prove cleanup.
- Each session adds one sublayer to BFE for its lifetime; it disappears with the session.

## Alternatives considered

- **Fixed key, ignore `FWP_E_ALREADY_EXISTS`:** hides the error and leaves the wrong-session
  problem for the delete path.
- **Fixed key, check for existing sublayer and refuse a second instance:** needs a named
  mutex or similar, and does not help parallel tests.
- **Add filters to the built-in default sublayer:** no key to manage, but filters are
  mixed with system objects and harder to audit.
- **Persistent sublayer owned by a service:** see ADR 0005; not chosen for session-only blocks.
