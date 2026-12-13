# Architecture decision records

Short records of decisions that shaped NetPulse, in MADR style: context, decision,
consequences, alternatives. A record is not edited after the fact; a changed decision gets
a new number and the old one is marked `Superseded by ...`.

| # | Title | Status |
|---|---|---|
| [0001](0001-immutable-snapshots-arcswap.md) | Immutable snapshots via ArcSwap and bounded channels | Accepted |
| [0002](0002-eframe-egui-glow.md) | eframe/egui with the glow renderer; RAM trade-off | Accepted |
| [0003](0003-wfp-session-sublayer-key.md) | WFP dynamic session with a per-session random sublayer key | Accepted |
| [0004](0004-etw-kernel-network.md) | ETW Kernel-Network for per-process bytes | Accepted |
| [0005](0005-block-semantics.md) | Block = outbound connect filters + IPv4 TCP reset; session-only | Accepted |
| [0006](0006-unsafe-in-private-sys-module.md) | Confine unsafe code to a private `sys` module | Accepted |
| [0007](0007-typed-errors-and-strict-lints.md) | Typed errors with thiserror and deny-level lints | Accepted |
| [0008](0008-deterministic-demo-mode.md) | Deterministic demo mode | Accepted |

Related: [ARCHITECTURE.md](../../ARCHITECTURE.md), [docs/RESEARCH.md](../RESEARCH.md),
[docs/EXTENSIONS-RESEARCH.md](../EXTENSIONS-RESEARCH.md).
