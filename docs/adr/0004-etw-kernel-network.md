# 0004. ETW Microsoft-Windows-Kernel-Network for per-process bytes

Status: Accepted

## Context

Windows has no plain API for "bytes sent and received per process". `GetPerTcpConnectionEStats`
is TCP-only and must be enabled per socket; `GetIfTable2` is per adapter. The data exists
in Event Tracing for Windows ([docs/RESEARCH.md](../RESEARCH.md), section 2).

## Decision

- Start a real-time user session (`ferrisetw::UserTrace`, session name
  `NetPulse-KernelNetwork`) on provider `Microsoft-Windows-Kernel-Network`
  `{7DD42A49-5329-4832-8DFD-43D979153A88}`, keywords IPv4 `0x10` and IPv6 `0x20`.
  Kernel-side filtering keeps only event IDs 10/11, 26/27, 42/43, 58/59 (send/receive).
- Read the **payload `PID`**, not the event header PID: receive events often run in DPC
  context where the header PID is whichever thread was interrupted.
- **Skip loopback flows** (`saddr` or `daddr` is `127.0.0.0/8`, `::1` or `::ffff:127.x`).
  A loopback flow emits a send and a receive event for the same PID. Before the fix,
  `esrv_svc.exe` showed 8 KB/s that was pure loopback IPC; afterwards 0.
- The callback only adds `size` to a per-PID counter; the collector swaps the map out once
  per tick, so each take is exactly one interval.
- ETW needs Administrator (or Performance Log Users). On access denied the monitor reports
  `EtwStatus::Unavailable(reason)`; the app keeps running and the UI shows "-" with the
  reason. It is a state, not an error dialog.
- Real-time sessions outlive a crashed controller, so startup calls
  `stop_trace_by_name("NetPulse-KernelNetwork")` first. `scripts/e2e.ps1` checks
  `logman query -ets` after closing the GUI as admin.

## Consequences

- Live rates exist only when elevated. Everything else works as standard user.
- Rates are per process, not per connection, and sum the `size` field of the events,
  which is not a wire-level byte count.
- The loopback filter also hides real traffic between local processes; that is intended
  (not network traffic) but should be remembered when comparing with other tools.
- The `ferrisetw` crate encapsulates the unsafe property and TDH parsing, so `etw.rs`
  contains no `unsafe` code.

## Alternatives considered

- **`GetPerTcpConnectionEStats`:** TCP only, per-socket enablement, admin required.
- **NT Kernel Logger (`EVENT_TRACE_FLAG_NETWORK_TCPIP`):** one global session that other
  tools fight over.
- **Raw `windows` ETW APIs:** works, but about 600 lines of property handling that
  `ferrisetw` already provides.
- **`krabsetw`:** C++ library without a maintained Rust binding.
- **Packet capture (WinDivert/Npcap):** needs a driver and shows packets, not process attribution.
