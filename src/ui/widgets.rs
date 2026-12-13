//! Small custom widgets: sparkline, badge, chip.

use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, RichText, Sense, Stroke, Ui, Vec2};

use super::theme;

/// Download as bars, upload as a line, shared vertical scale.
pub fn sparkline(ui: &mut Ui, size: Vec2, down: &[f32], up: &[f32]) -> egui::Response {
    let (response, painter) = ui.allocate_painter(size, Sense::hover());
    let rect = response.rect;
    painter.rect_filled(rect, CornerRadius::same(4), theme::BG);

    let n = down.len().max(up.len()).max(2);
    // A floor of 1 KB/s keeps idle noise from filling the whole height.
    let max = down
        .iter()
        .chain(up.iter())
        .copied()
        .fold(1024.0f32, f32::max);
    let inner = rect.shrink(2.0);
    let step = inner.width() / (n - 1) as f32;
    let y = |v: f32| inner.bottom() - (v / max).clamp(0.0, 1.0) * inner.height();

    let bar_w = (step * 0.7).max(1.0);
    for (i, v) in down.iter().enumerate() {
        if *v > 0.0 {
            let x = inner.left() + i as f32 * step;
            let top = y(*v).min(inner.bottom() - 1.0);
            painter.rect_filled(
                Rect::from_min_max(
                    Pos2::new(x - bar_w / 2.0, top),
                    Pos2::new(x + bar_w / 2.0, inner.bottom()),
                ),
                CornerRadius::ZERO,
                theme::DOWN.gamma_multiply(0.55),
            );
        }
    }
    if up.iter().any(|v| *v > 0.0) {
        let pts: Vec<Pos2> = up
            .iter()
            .enumerate()
            .map(|(i, v)| Pos2::new(inner.left() + i as f32 * step, y(*v)))
            .collect();
        painter.line(pts, Stroke::new(1.4, theme::UP));
    }
    response
}

/// Rounded colored label, e.g. `ADMIN`.
pub fn badge(ui: &mut Ui, text: &str, color: Color32) -> egui::Response {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.18))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.7)))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).strong().size(11.5))
        })
        .response
}

/// Subtle chip used for counts. A non-clickable button keeps the row height intact
/// inside right-to-left layouts (a `Frame` would stretch to the row height).
pub fn chip(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(theme::MUTED).size(11.5))
            .fill(theme::CARD_HOVER)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(5))
            .sense(Sense::hover()),
    )
}

/// Expand/collapse triangle painted with egui's own icon (no font glyph needed).
pub fn expander(ui: &mut Ui, open: bool) -> egui::Response {
    let (_, response) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
    egui::collapsing_header::paint_default_icon(ui, if open { 1.0 } else { 0.0 }, &response);
    response
}

/// Placeholder glyph for apps without an icon (system processes).
pub fn fallback_icon(ui: &mut Ui, size: f32, name: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(6), theme::CARD_HOVER);
    let letter = name
        .chars()
        .next()
        .unwrap_or('?')
        .to_ascii_uppercase()
        .to_string();
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        letter,
        egui::FontId::proportional(size * 0.5),
        theme::MUTED,
    );
}

/// 32×32 RGBA window icon drawn procedurally (a pulse ring), no asset file needed.
pub fn window_icon() -> egui::IconData {
    const S: usize = 32;
    let mut rgba = vec![0u8; S * S * 4];
    let c = (S as f32 - 1.0) / 2.0;
    for yy in 0..S {
        for xx in 0..S {
            let d = ((xx as f32 - c).powi(2) + (yy as f32 - c).powi(2)).sqrt();
            let i = (yy * S + xx) * 4;
            let (r, g, b, a) = if d < 15.5 && d > 11.5 {
                (0x4c, 0xc2, 0xff, 255)
            } else if d <= 11.5 {
                (0x13, 0x16, 0x1d, 255)
            } else {
                (0, 0, 0, 0)
            };
            rgba[i..i + 4].copy_from_slice(&[r, g, b, a]);
        }
    }
    // Pulse zig-zag across the middle.
    let pts = [(6, 16), (11, 16), (14, 9), (18, 23), (21, 16), (26, 16)];
    for w in pts.windows(2) {
        let ((x0, y0), (x1, y1)) = (w[0], w[1]);
        let steps = 40;
        for s in 0..=steps {
            let t = s as f32 / steps as f32;
            let x = (x0 as f32 + (x1 - x0) as f32 * t).round() as usize;
            let y = (y0 as f32 + (y1 - y0) as f32 * t).round() as usize;
            for (dx, dy) in [(0, 0), (1, 0), (0, 1)] {
                let i = ((y + dy).min(S - 1) * S + (x + dx).min(S - 1)) * 4;
                rgba[i..i + 4].copy_from_slice(&[0x3d, 0xdc, 0x84, 255]);
            }
        }
    }
    egui::IconData {
        rgba,
        width: S as u32,
        height: S as u32,
    }
}
