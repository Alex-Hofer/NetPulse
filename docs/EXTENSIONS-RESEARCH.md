# Extension research (December 2026)

Candidate extensions for NetPulse after v0.1. Each one is scored by user value (what
competing tools offer and what users ask for), CV signal (what Rust and systems hiring
guides screen for), and effort (estimates for one developer, in hours).

## Ranking

| # | Extension | User value | CV signal | Effort (h) | Feasible in user mode |
|---|---|---|---|---|---|
| 1 | Engineering-quality pack: cargo-deny/audit in CI, coverage badge, criterion benchmarks, proptest, ADRs + threat model | – | **Highest** | 25–45 | yes |
| 2 | Persistent rules + config file + `--reset` emergency command | high | high | 20–35 | yes |
| 3 | Tray icon + Windows toast notifications (Block/Allow buttons) | high | medium | 18–28 | yes |
| 4 | Accurate domain names via ETW `Microsoft-Windows-DNS-Client` (instead of reverse DNS) | high | **high, rare** | 15–25 | yes (admin) |
| 5 | Traffic history over days/weeks (SQLite, rollups, charts) | high | medium-high | 25–40 | yes |
| 6 | "Ask before connect" (default-block + prompt, user-mode variant) + ADR on why no driver | high | high | 30–50 | partly |
| 7 | Elevated Windows service + unprivileged UI over named pipe (privilege separation) | high | **highest security signal** | 40–70 | yes |
| 8 | Workspace split: small crates with documented `unsafe` wrappers (`#![forbid(unsafe_code)]` in core) | – | high | 20–40 | yes |
| 9 | MSI installer, winget, free code signing (SignPath Foundation) | high | medium | 18–32 | yes |
| 10 | Country / ASN per connection (DB-IP Lite or IPinfo Lite, offline MMDB) | medium | low-medium, high demo value | 8–16 | yes |
| 11 | Threat-intel flags (abuse.ch Feodo, Spamhaus DROP) | medium | medium | 10–18 | yes |
| 12 | Rule editor: IP/CIDR/port/protocol conditions, time-limited rules | high | medium | 20–30 | yes |
| 13 | Upload limit per app via Windows QoS policy (download needs a driver) | medium | low-medium | 15–25 | partly |
| 14 | Export: CSV/JSON, Prometheus endpoint | low | medium (infra) | 6–12 | yes |
| 15 | Upstream PR to a dependency (ferrisetw, windows-rs, tray-icon) | – | high | 5–20 per PR | yes |

Not recommended: a kernel callout driver (needed for a true pending "ask" prompt and for
download throttling; costs an EV certificate plus signing, and brings BSOD risk), and
per-app PCAP capture (shallow, overlaps with Wireshark).

## Dependencies between items

- 6 needs 2 (persistent permits) and 3 (prompt surface).
- 7 is easier after 2 (the service owns the rules).
- 8 makes 1 easier (fuzz/property tests on pure crates).
- 12 builds on 2.

## Competitor feature gaps (what NetPulse lacks)

| Feature | Found in |
|---|---|
| Ask-to-connect prompt with Allow/Deny | Little Snitch, GlassWire Premium, Portmaster, OpenSnitch, NetLimiter, simplewall, WFC |
| Persistent rules | all compared firewalls |
| Rule editor (IP/CIDR/port/domain/country) | simplewall, NetLimiter, Little Snitch, OpenSnitch, Portmaster |
| Time-limited rules | Little Snitch, OpenSnitch, TinyWall, WFC |
| Learning / silent mode | Little Snitch, TinyWall, WFC |
| Tray + notifications | GlassWire, WFC, Portmaster, Sniffnet, simplewall |
| Long-term history | GlassWire, NetLimiter, Little Snitch (12 months), Portmaster (paid) |
| Blocked/allowed log with "create rule from log" | simplewall, WFC, NetLimiter, Little Snitch |
| Blocklists | Portmaster, OpenSnitch, Little Snitch, TinyWall |
| GeoIP / ASN / map | GlassWire, Little Snitch, Sniffnet, NetLimiter |
| Signed installer, autostart, updates | GlassWire, Sniffnet (SignPath), simplewall, TinyWall, Portmaster |

Popularity reference (GitHub stars at time of research): Sniffnet 43.5k, System Informer
16.7k, OpenSnitch 14.4k, Portmaster 14.2k, simplewall 9.4k, TinyWall 0.9k.

## What hiring managers look for (summary)

- Work samples with concrete detail, plus **written reasoning** (design docs, ADRs).
  Source: Oxide RFD 3, https://rfd.shared.oxide.computer/rfd/0003
- Most Rust jobs are senior-level. Use the project to show systems depth, and apply to
  adjacent roles (C/C++, security, systems) too.
  Sources: https://corrode.dev/blog/hiring-rust-engineers/ ,
  https://hackingwithrust.com/what-next/how-to-get-a-job-with-rust/
- Concrete signals: documented `unsafe`/FFI invariants, typed errors instead of `unwrap`,
  tests beyond the happy path, benchmarks ("measured, not assumed"), merged PRs in other
  people's code, a few deep finished projects rather than many shallow ones.
  Sources: https://rustify.rs/articles/rust-portfolio-projects-get-hired-2026 ,
  https://underdog.io/blog/what-hiring-managers-look-for-on-github ,
  https://supersourcing.com/blog/hire-rust-developers/

## Main sources per topic

- WFP persistent filters: https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0
- Callout drivers / pend operations: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/types-of-callouts
- Net events (drop notifications): https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventsubscribe0
- Desktop toasts need an AUMID shortcut: https://learn.microsoft.com/en-us/windows/win32/shell/enable-desktop-toast-with-appusermodelid
- DNS-Client ETW usage in production code: https://github.com/coroot/coroot-node-agent/blob/v1.38.3/windows/nettracer/etw.go
- Windows service crate: https://github.com/mullvad/windows-service-rs
- QoS throttling: https://learn.microsoft.com/en-us/powershell/module/netqos/new-netqospolicy
- GeoLite2 EULA: https://www.maxmind.com/en/geolite/eula ; DB-IP Lite: https://db-ip.com/db/download/ip-to-country-lite
- Competitors: obdev.at (Little Snitch), glasswire.com, github.com/safing/portmaster,
  github.com/henrypp/simplewall, tinywall.pados.hu, binisoft.org/wfc, netlimiter.com,
  github.com/GyulyVGC/sniffnet, github.com/evilsocket/opensnitch, github.com/winsiderss/systeminformer
