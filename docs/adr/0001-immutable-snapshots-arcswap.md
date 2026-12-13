# 0001. Immutable snapshots via ArcSwap and bounded channels

Status: Accepted

## Context

NetPulse must never freeze its window. Every OS call it makes can block for a
noticeable time: `GetExtendedTcpTable` on a busy machine, `getnameinfo` for reverse DNS
(seconds), `Fwpm*` calls (RPC to the Base Filtering Engine), shell icon extraction.

The usual first design is shared state behind a `Mutex`: workers write, the UI thread
reads. Sniffnet started that way (`Arc<Mutex<InfoTraffic>>` locked by capture threads
and the GUI) and later moved to messages from the backend to the update loop, because the
shared lock coupled UI latency to backend work ([docs/RESEARCH.md](../RESEARCH.md), section 5).

## Decision

- The collector thread owns all mutable state (process cache, histories, first-seen set).
  Once per second it builds a new `Snapshot` and publishes it as `Arc<Snapshot>` with
  `ArcSwap::store`. The UI calls `load_full()` each frame: one atomic operation, no lock.
- Everything else crosses thread boundaries through bounded `crossbeam` channels
  (`AppEvent`, `FirewallCommand`/`FirewallEvent`, icon requests/results, DNS requests).
  Producers use `try_send` and drop on overflow; no producer ever blocks on a consumer.
- Each slow subsystem (DNS pool, icons, ETW, firewall) has its own thread.
- Two small locks remain, both outside the UI path and never held across I/O: the ETW
  per-PID byte map (swapped out with `mem::take` once per tick) and the DNS cache
  (`RwLock`, read by the collector).
- The UI repaints only when a new snapshot arrives (`request_repaint`), so idle CPU is ~0 %.

## Consequences

- The UI thread cannot wait on I/O or on a lock held by I/O. Frame time depends only on
  the snapshot size.
- Snapshots are copies (histories are copied each tick, about 480 B per app). That is
  cheap at the sizes seen (tens of apps) and buys a simple ownership story.
- A dropped message is a possible cost: a missed DNS request is retried next tick, but a
  dropped first-connect alert is lost. The channel sizes are chosen so this needs a stalled UI.
- Data can be up to one tick (1 s) old. The status bar shows the snapshot age.

## Alternatives considered

- **`Arc<Mutex<State>>` shared with the UI:** simplest to write, but the UI waits whenever a
  worker holds the lock, and holding it across an OS call freezes the window.
- **`RwLock<Snapshot>`:** readers still block while a writer holds it, and writer starvation
  depends on the platform implementation.
- **Unbounded channels:** a stalled consumer would grow memory without limit; bounded plus
  drop makes the failure visible and local.
- **Async runtime (tokio):** the blocking Win32 calls would need `spawn_blocking` anyway,
  and the dependency adds binary size and RAM for no gain here.
