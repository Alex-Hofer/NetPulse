//! Dark palette and egui style.

use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};

pub const BG: Color32 = Color32::from_rgb(0x0e, 0x10, 0x15);
pub const PANEL: Color32 = Color32::from_rgb(0x13, 0x16, 0x1d);
pub const CARD: Color32 = Color32::from_rgb(0x18, 0x1c, 0x25);
pub const CARD_HOVER: Color32 = Color32::from_rgb(0x1e, 0x23, 0x2f);
pub const BORDER: Color32 = Color32::from_rgb(0x26, 0x2c, 0x3a);
pub const TEXT: Color32 = Color32::from_rgb(0xe6, 0xe9, 0xef);
pub const MUTED: Color32 = Color32::from_rgb(0x8a, 0x93, 0xa6);
pub const ACCENT: Color32 = Color32::from_rgb(0x4c, 0xc2, 0xff);
pub const DOWN: Color32 = Color32::from_rgb(0x4c, 0xc2, 0xff);
pub const UP: Color32 = Color32::from_rgb(0xff, 0x9f, 0x43);
pub const GOOD: Color32 = Color32::from_rgb(0x3d, 0xdc, 0x84);
pub const WARN: Color32 = Color32::from_rgb(0xff, 0xb0, 0x2e);
pub const BAD: Color32 = Color32::from_rgb(0xff, 0x5c, 0x5c);

pub fn apply(ctx: &egui::Context) {
    let mut v = Visuals::dark();
    v.panel_fill = PANEL;
    v.window_fill = PANEL;
    v.extreme_bg_color = BG;
    v.faint_bg_color = CARD;
    v.text_edit_bg_color = Some(CARD);
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.inactive.weak_bg_fill = CARD_HOVER;
    v.widgets.inactive.bg_fill = CARD_HOVER;
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x2a, 0x31, 0x42);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(0x33, 0x3b, 0x50);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = CornerRadius::same(6);
    }
    ctx.set_visuals(v);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 4.0);
        style.interaction.tooltip_delay = 0.25;
    });
}
