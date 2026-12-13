# 0002. eframe/egui with the glow renderer; RAM trade-off

Status: Accepted

## Context

The dashboard shows a table of apps that is redrawn from a fresh snapshot every second,
with sparklines, expandable rows and a search box. Requirements: native Windows look
is not needed, dark custom styling is; frame time under 4 ms; low idle CPU; a RAM
target of 25 MB working set was set as a design budget.

Candidates ([docs/RESEARCH.md](../RESEARCH.md), section 4): egui/eframe 0.38, iced 0.14, gpui 0.3.

## Decision

Use `eframe`/`egui` with the `glow` (OpenGL) backend and `default_features = false`
(only `default_fonts` and `glow` enabled).

- Immediate mode maps directly onto "render the latest snapshot": no widget tree to diff,
  no message plumbing between snapshot and view.
- `Context` is `Send + Sync`, so workers call `request_repaint()` from their own threads.
- `glow` was preferred over `wgpu`: the DX12/Vulkan device and pipeline caches of `wgpu`
  add tens of MB of resident memory, and plain 2D quads do not need them.

## Consequences

- The 25 MB budget is **not met**. Measured with `scripts/bench.ps1` (release build, 60 s,
  Windows 11, NVIDIA GPU): working set 75.6 MB after 10 s and 76.2 MB at the end, private
  bytes 84.2 MB. Most of this is the GPU driver that the OpenGL context pulls in
  (`nvgpucomp64.dll` about 94 MB mapped, `nvoglv64.dll` about 46 MB mapped); the executable
  is 5.6 MB. Other GPUs and drivers will give other numbers.
- The README therefore reports app-owned memory and driver memory separately and does not
  claim the budget. The comparison point, Resource Monitor (`perfmon /res`), measures 92.8 MB.
- Startup to first window is 133 ms and idle CPU 0.16 % because repaints are event driven.
- egui has no native text rendering or accessibility tree comparable to Win32 controls.
  Fonts are the bundled defaults, which lack arrow and triangle glyphs (words or painted
  icons are used instead).
- The OpenGL dependency means a machine without a usable OpenGL 2+ driver cannot run the GUI.
  The CLI modes (`--dump-*`) do not depend on it.

## Alternatives considered

- **iced:** retained model with `view` rebuilds and diffing per message; good, but more
  plumbing for a table that is replaced wholesale each tick.
- **gpui:** Windows backend still maturing, large dependency tree, slow clean builds.
- **egui with `wgpu`:** better GPU portability, higher RAM and slower startup.
- **Win32/WinUI controls:** lowest RAM, but a large amount of unsafe UI glue and no custom
  sparklines without GDI work; poor fit for a portfolio project centred on safe Rust.
