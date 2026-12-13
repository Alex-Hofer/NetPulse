# 0005. Block = outbound connect filters + IPv4 TCP reset; session-only

Status: Accepted

## Context

"Block this app" must be one click, reversible, and must not be able to lock the user out
of the machine. WFP ALE layers decide when a socket establishes a connection or accepts one.
They do not touch flows that already exist.

## Decision

- A block adds two filters matching `FWPM_CONDITION_ALE_APP_ID` (from
  `FwpmGetAppIdFromFileName0`) with action `FWP_ACTION_BLOCK` at
  `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `FWPM_LAYER_ALE_AUTH_CONNECT_V6`, in one transaction.
  Only outbound connection attempts of that executable are stopped.
- Because ALE connect filters ignore established flows, the firewall worker then resets the
  app's established **IPv4 TCP** connections with `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`
  (admin only). The matching rows come from `GetExtendedTcpTable` filtered by PID.
- Windows has **no IPv6 equivalent** of `SetTcpEntry`. Existing IPv6 connections end on their
  next reconnect, and new ones are blocked. This is a documented limitation in the README.
- Blocks are **session-only by default**: they live in the dynamic session (ADR 0003) and
  vanish when NetPulse exits or crashes. NetPulse writes no `FWPM_FILTER_FLAG_PERSISTENT`
  filters and no `INetFwPolicy2` rules.
- Persistence may be added later only as an explicit opt-in setting, together with a
  reset command that removes every persistent NetPulse object
  ([docs/EXTENSIONS-RESEARCH.md](../EXTENSIONS-RESEARCH.md), item 2).

## Consequences

- A wrong click on a system component or the browser costs one restart, not a manual cleanup
  in `wf.msc`.
- Blocks do not survive reboots or restarts of NetPulse. Users who want permanent rules still
  need Defender Firewall.
- Inbound traffic is not filtered; rates and blocks are per executable path, not per connection.
- The reset of IPv4 TCP is best effort: a failing `SetTcpEntry` is not fatal.
  `FirewallEvent::Blocked` reports how many connections were actually reset.

## Alternatives considered

- **`INetFwPolicy2` COM rules:** persistent by design, clutter in `wf.msc`, lockout risk.
- **Persistent WFP filters by default:** same lockout risk; needs a recovery path first.
- **Kernel callout driver:** could drop in-flight packets, but needs signing and brings BSOD risk.
