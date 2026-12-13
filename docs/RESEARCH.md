# Technical Research Notes

Research done before the architecture was fixed. Each section lists the API/crate
chosen, the alternatives considered, and the trade-off that decided it.
Versions are the latest stable releases on crates.io at the time of writing
(December 2026).

| Crate | Version | Why |
|---|---|---|
| `windows` | 0.101 | Official Microsoft projection, typed structs/GUIDs for IP Helper, WFP, Shell, GDI |
| `ferrisetw` | 1.2 | Safe ETW consumer (StartTrace/EnableTraceEx2/ProcessTrace + TDH schema cache) |
| `eframe` / `egui` | 0.38 | GPU UI (OpenGL via `glow`), immediate mode, best fit for live tables |
| `crossbeam-channel` | 0.5 | Bounded MPMC channels between workers and UI |
| `arc-swap` | 1.9 | Lock-free publication of immutable snapshots to the UI thread |
| `dns-lookup` | 4 | Thin wrapper over `getnameinfo` for reverse DNS (runs on worker threads only) |

---

## 1. Socket-to-process enumeration

**Chosen:** `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and
`GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` for `AF_INET` and `AF_INET6`
(`Win32::NetworkManagement::IpHelper`).

- One call per family returns every endpoint with its owning PID. No admin needed.
- Call pattern: first call with a null buffer returns `ERROR_INSUFFICIENT_BUFFER`
  and the required size; allocate, call again, retry if the table grew in between.
- Addresses and ports are in **network byte order**: the port lives in the low
  16 bits of a `u32` (`u16::from_be(dw as u16)`), the IPv4 address bytes are the
  in-memory bytes of the `u32` (`Ipv4Addr::from(dw.to_ne_bytes())`).
- The buffer is a C flexible array (`table: [ROW; 1]`) → read rows with
  `std::slice::from_raw_parts` over `dwNumEntries`, using an 8-byte aligned buffer
  (`Vec<u64>`).

**PID → executable:**

- `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` gives the image *name* of every
  process, including protected ones, without any access rights. One snapshot per
  collector tick (~1–2 ms).
- `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`
  gives the full path. Works for most user processes as a standard user and for
  almost everything when elevated. Results are cached by `(pid, name)` so PID reuse
  invalidates the cache entry.
- PID 0 = "System Idle" (TIME_WAIT sockets), PID 4 = "System" (kernel, e.g. SMB).

**App icons:** `SHGetFileInfoW(SHGFI_ICON | SHGFI_LARGEICON)` → `HICON` →
`GetIconInfo` + `GetDIBits` (32 bpp, top-down BGRA) → RGBA texture. Done on a
dedicated icon thread, never on the UI thread.

Alternatives rejected: `netstat`/PowerShell parsing (slow, spawns processes);
`GetTcpTable2` (no PID for UDP); `NtQuerySystemInformation` handle walking (undocumented).

## 2. Real-time per-process bandwidth (ETW)

Windows has no non-ETW API that reports "bytes sent/received by PID".
`GetPerTcpConnectionEStats` is TCP-only, needs admin per connection and must be
enabled per socket; `GetIfTable2` is per adapter.

**Chosen:** a real-time ETW user session consuming the manifest provider
`Microsoft-Windows-Kernel-Network` `{7DD42A49-5329-4832-8DFD-43D979153A88}` via
`ferrisetw::UserTrace`.

| Event ID | Meaning |
|---|---|
| 10 / 11 | TCP send / receive, IPv4 |
| 26 / 27 | TCP send / receive, IPv6 |
| 42 / 43 | UDP send / receive, IPv4 |
| 58 / 59 | UDP send / receive, IPv6 |

- Payload fields used: `PID` and `size`. The payload `PID` is preferred over the
  event header PID because receive events often fire in DPC context where the
  header PID belongs to whatever thread was interrupted.
- Loopback flows (`saddr`/`daddr` loopback) are skipped so local IPC is not counted twice
  (a loopback flow emits both a send and a receive event for the same PID).
- Kernel-side filtering with `EventFilter::ByEventIds` so only these 8 IDs reach
  user mode.
- The callback only does `HashMap<pid, (up, down)> += size` under a short mutex.
  The collector *swaps the map out* once per tick (`std::mem::take`), so each
  swap yields exactly the bytes of that interval: no subtraction, no wrap-around.
- Real-time sessions outlive a crashed controller. The app therefore calls
  `stop_trace_by_name("NetPulse-KernelNetwork")` before starting its own session.

**Privilege fallback:** creating a real-time session requires Administrator (or the
*Performance Log Users* group). Without it `StartTraceW` fails with
`ERROR_ACCESS_DENIED`; the app records `EtwStatus::Unavailable(reason)`, keeps
running in "Standard" mode, and the UI shows "—" instead of rates with a tooltip
explaining why. Socket enumeration, process mapping, DNS and search work unchanged.

Alternatives: `krabsetw` (C++ with .NET/C++ API, no maintained Rust binding);
raw `windows` ETW APIs (works, but ~600 lines of unsafe property/TDH handling that
`ferrisetw` already encapsulates); NT Kernel Logger with `EVENT_TRACE_FLAG_NETWORK_TCPIP`
(single global session that other tools fight over).

## 3. 1-click per-process blocking (WFP)

**Chosen:** Windows Filtering Platform user-mode management API
(`Win32::NetworkManagement::WindowsFilteringPlatform`, `fwpuclnt.dll`).

1. `FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine)` with
   `session.flags = FWPM_SESSION_FLAG_DYNAMIC`.
2. `FwpmSubLayerAdd0` – a private sublayer so our filters are easy to identify.
3. `FwpmGetAppIdFromFileName0(path)` → `FWP_BYTE_BLOB` (the NT device path form of
   the executable that the ALE layers match on).
4. `FwpmFilterAdd0` twice: `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `..._V6`, one
   condition `FWPM_CONDITION_ALE_APP_ID == blob`, action `FWP_ACTION_BLOCK`.
5. `FwpmFreeMemory0` on the blob (the engine keeps its own copy).
6. Unblock = `FwpmFilterDeleteById0` for both filter IDs.

**Safety:** with `FWPM_SESSION_FLAG_DYNAMIC`, every object added in the session is
deleted by the Base Filtering Engine when the session ends. The session ends when
the engine handle is closed *or the owning process dies* (crash, kill, power loss
of the process). A bug can therefore never leave a permanent lockout behind; the
rules exist exactly as long as NetPulse runs.

ALE_AUTH_CONNECT is evaluated when a socket *establishes* a connection, so
already-open flows keep working. After adding the filter the app resets the
app's existing IPv4 TCP connections with `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`
(admin only; Windows has no IPv6 equivalent, those die on their next reconnect).

The engine `HANDLE` is not `Send`, so a dedicated firewall thread owns it and
receives `FirewallCommand`s over a channel.

Alternatives: `INetFwPolicy2` COM rules (persistent by design → lockout risk,
visible clutter in wf.msc); the `wfp` crate (nice builder, but young and hides the
exact calls this project wants to show).

## 4. GUI framework

| Criterion | egui / eframe 0.38 | iced 0.14 | gpui 0.3 |
|---|---|---|---|
| Windows 11 stability | Mature, widely shipped | Good | Windows backend newest, still maturing |
| Compile time (clean) | Fast (few deps with `glow`) | Medium | Slow (large dep tree) |
| Custom dark styling | `Visuals`/`Style`, per-widget colors | Theme + per-widget styles | Tailwind-like styling |
| High-frequency tables | Immediate mode: redraw = current state, no diffing | `view` rebuild + diff per message | Entity notify model |
| Sparklines | `Painter::line` in a few lines | Canvas widget | Custom element |
| Threading model | `Context` is `Send+Sync`, `request_repaint()` from any thread | Subscriptions/Tasks | Async executors |

**Decision: `eframe`/`egui` with the `glow` (OpenGL) renderer.**
Immediate mode maps one-to-one onto "render the latest snapshot": the UI thread
just loads an `Arc<Snapshot>` each frame. Published benchmarks (2026) put egui at or
near the top for page switch and filter latency at thousands of rows. `glow` is
chosen over `wgpu` because the DX12/Vulkan device and pipeline caches of `wgpu`
add tens of MB of RAM, which conflicts with the memory budget, and an OpenGL
context is plenty for 2D quads.
Repaint is event driven: the collector calls `ctx.request_repaint()` once per tick,
so an idle window costs ~0 % CPU instead of spinning at 60 FPS.

## 5. Reference study

- **Sniffnet** (iced): early versions let capture threads mutate an
  `Arc<Mutex<InfoTraffic>>` that the GUI also locked; the author later moved to
  sending messages from backend threads to the UI update loop because shared
  mutable state was coupling the two. Lesson: workers *own* their state and only
  hand finished results across a channel.
- **rustyfiles** / Zed-style "zero freeze" apps: the render thread never does I/O,
  never waits on a lock held by I/O, and treats every OS call as potentially slow.
- **winglass** (Rust + Tauri process monitor): confirms the Kernel-Network event IDs
  and the `PID`-field-over-header-PID detail; uses a 1 Hz snapshot of ETW counters.

Resulting rules for NetPulse:

1. The UI thread performs **zero** Win32 calls except one-shot ones on click
   (e.g. `ShellExecuteW` to relaunch elevated).
2. Workers communicate through **bounded** channels (`try_send`; drop on full,
   never block the producer) or through `ArcSwap` snapshots.
3. Every slow thing (DNS, icons, WFP, ETW) has its own thread so one stall cannot
   delay another.
