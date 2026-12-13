//! The eframe/egui dashboard.
//!
//! The UI thread never calls into the OS for data. Each frame it loads the latest
//! `Arc<Snapshot>` (one atomic operation), drains a few bounded channels, and draws.

pub mod theme;
pub mod widgets;

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use crossbeam_channel::Receiver;
use eframe::egui::{
    self, Align, Color32, CornerRadius, Key, Layout, Margin, RichText, Stroke, TextureHandle,
    TextureOptions, Vec2,
};

use crate::core::collector::{self, CollectorHandle};
use crate::core::demo::DemoSource;
use crate::core::icons::{self, IconWorker};
use crate::core::privilege;
use crate::firewall::{self, FirewallCommand, FirewallEvent, FirewallHandle};
use crate::format;
use crate::model::{AppEvent, AppSummary, EtwStatus, Snapshot, SocketState};
use crate::search::Query;

const ALERT_TTL: Duration = Duration::from_secs(20);
const TOAST_TTL: Duration = Duration::from_secs(6);
const MAX_CONN_ROWS: usize = 250;
const ICON_SIZE: f32 = 28.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortMode {
    Activity,
    Download,
    Upload,
    Connections,
    Name,
}

impl SortMode {
    const ALL: [SortMode; 5] = [
        SortMode::Activity,
        SortMode::Download,
        SortMode::Upload,
        SortMode::Connections,
        SortMode::Name,
    ];

    fn label(self) -> &'static str {
        match self {
            SortMode::Activity => "Activity",
            SortMode::Download => "Download",
            SortMode::Upload => "Upload",
            SortMode::Connections => "Connections",
            SortMode::Name => "Name",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FwState {
    Pending,
    Blocked,
}

struct Alert {
    key: String,
    name: String,
    path: Option<String>,
    remote: String,
    created: Instant,
}

struct Toast {
    text: String,
    color: Color32,
    created: Instant,
}

enum Action {
    Toggle(String),
    Block {
        key: String,
        path: String,
        pids: Vec<u32>,
    },
    Unblock(String),
    DismissAlert(String),
    RelaunchAdmin,
}

pub struct NetPulseApp {
    collector: Option<CollectorHandle>,
    firewall: Option<FirewallHandle>,
    snapshot: Arc<ArcSwap<Snapshot>>,
    events: Receiver<AppEvent>,
    /// `None` when the worker thread could not start; rows then render without icons.
    icons: Option<IconWorker>,
    textures: HashMap<String, Option<TextureHandle>>,
    search: String,
    query: Query,
    sort: SortMode,
    hide_listen_only: bool,
    expanded: HashSet<String>,
    fw_state: HashMap<String, FwState>,
    alerts: VecDeque<Alert>,
    toasts: VecDeque<Toast>,
    elevated: bool,
    demo: bool,
    frame_ms: f32,
}

impl NetPulseApp {
    pub fn new(cc: &eframe::CreationContext<'_>, elevated: bool, demo: bool) -> io::Result<Self> {
        theme::apply(&cc.egui_ctx);
        // Demo mode behaves like an elevated session so the admin features are visible.
        let elevated = elevated || demo;
        let ctx = cc.egui_ctx.clone();
        let waker: collector::Waker = Box::new(move || ctx.request_repaint());
        let collector = if demo {
            collector::spawn_source(
                Duration::from_secs(1),
                Snapshot::empty(true),
                || {
                    let mut source = DemoSource::new();
                    move || source.tick()
                },
                Some(waker),
            )?
        } else {
            collector::spawn(Duration::from_secs(1), elevated, Some(waker))?
        };
        // Demo mode never talks to the real firewall.
        let mut firewall_error = None;
        let firewall = if demo {
            None
        } else {
            let ctx = cc.egui_ctx.clone();
            firewall::spawn(Box::new(move || ctx.request_repaint()))
                .inspect_err(|e| firewall_error = Some(e.to_string()))
                .ok()
        };
        let ctx = cc.egui_ctx.clone();
        let icons = icons::spawn(Box::new(move || ctx.request_repaint())).ok();
        let mut app = Self {
            snapshot: Arc::clone(&collector.snapshot),
            events: collector.events.clone(),
            collector: Some(collector),
            firewall,
            icons,
            textures: HashMap::new(),
            search: String::new(),
            query: Query::default(),
            sort: SortMode::Activity,
            hide_listen_only: true,
            expanded: HashSet::new(),
            fw_state: HashMap::new(),
            alerts: VecDeque::new(),
            toasts: VecDeque::new(),
            elevated,
            demo,
            frame_ms: 0.0,
        };
        if let Some(err) = firewall_error {
            app.toast(format!("Firewall unavailable: {err}"), theme::WARN);
        }
        Ok(app)
    }

    fn toast(&mut self, text: impl Into<String>, color: Color32) {
        self.toasts.push_back(Toast {
            text: text.into(),
            color,
            created: Instant::now(),
        });
        while self.toasts.len() > 3 {
            self.toasts.pop_front();
        }
    }

    /// Drains worker channels (non-blocking).
    fn pump(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                AppEvent::FirstConnect {
                    key,
                    name,
                    path,
                    remote,
                } => {
                    self.alerts.retain(|a| a.key != key);
                    self.alerts.push_front(Alert {
                        key,
                        name,
                        path,
                        remote,
                        created: Instant::now(),
                    });
                    self.alerts.truncate(20);
                }
            }
        }

        let fw_events: Vec<FirewallEvent> = self
            .firewall
            .as_ref()
            .map(|f| f.events.try_iter().collect())
            .unwrap_or_default();
        for ev in fw_events {
            match ev {
                FirewallEvent::Blocked {
                    key,
                    reset_connections,
                } => {
                    let name = short_name(&key);
                    self.fw_state.insert(key, FwState::Blocked);
                    let extra = if reset_connections > 0 {
                        format!(", {reset_connections} open connection(s) reset")
                    } else {
                        String::new()
                    };
                    self.toast(format!("Blocked {name}{extra}"), theme::BAD);
                }
                FirewallEvent::Unblocked { key } => {
                    let name = short_name(&key);
                    self.fw_state.remove(&key);
                    self.toast(format!("Unblocked {name}"), theme::GOOD);
                }
                FirewallEvent::Error { key, message } => {
                    self.fw_state.remove(&key);
                    self.toast(format!("Firewall: {message}"), theme::WARN);
                }
            }
        }

        while let Some(Ok(Some(img))) = self.icons.as_ref().map(|w| w.results.try_recv()) {
            let tex = (!img.rgba.is_empty()).then(|| {
                ctx.load_texture(
                    format!("icon:{}", img.path),
                    egui::ColorImage::from_rgba_unmultiplied([img.width, img.height], &img.rgba),
                    TextureOptions::LINEAR,
                )
            });
            self.textures.insert(img.path, tex);
        }

        let now = Instant::now();
        self.alerts
            .retain(|a| now.duration_since(a.created) < ALERT_TTL);
        self.toasts
            .retain(|t| now.duration_since(t.created) < TOAST_TTL);
    }

    fn icon_for(&mut self, path: Option<&str>) -> Option<egui::TextureId> {
        let path = path?;
        match self.textures.get(path) {
            Some(Some(t)) => Some(t.id()),
            Some(None) => None,
            None => {
                let queued = self
                    .icons
                    .as_ref()
                    .is_some_and(|w| w.requests.try_send(path.to_owned()).is_ok());
                if queued {
                    self.textures.insert(path.to_owned(), None);
                }
                None
            }
        }
    }

    fn apply(&mut self, actions: Vec<Action>, ctx: &egui::Context) {
        for a in actions {
            match a {
                Action::Toggle(key) => {
                    if !self.expanded.remove(&key) {
                        self.expanded.insert(key);
                    }
                }
                Action::Block { key, .. } if self.demo => {
                    let name = short_name(&key);
                    self.fw_state.insert(key, FwState::Blocked);
                    self.toast(format!("Blocked {name} (demo)"), theme::BAD);
                }
                Action::Unblock(key) if self.demo => {
                    let name = short_name(&key);
                    self.fw_state.remove(&key);
                    self.toast(format!("Unblocked {name} (demo)"), theme::GOOD);
                }
                Action::Block { key, path, pids } => {
                    let sent = self.firewall.as_ref().is_some_and(|f| {
                        f.send(FirewallCommand::Block {
                            key: key.clone(),
                            path,
                            pids,
                        })
                    });
                    if sent {
                        self.fw_state.insert(key, FwState::Pending);
                    }
                }
                Action::Unblock(key) => {
                    let sent = self
                        .firewall
                        .as_ref()
                        .is_some_and(|f| f.send(FirewallCommand::Unblock { key: key.clone() }));
                    if sent {
                        self.fw_state.insert(key, FwState::Pending);
                    }
                }
                Action::DismissAlert(key) => self.alerts.retain(|a| a.key != key),
                Action::RelaunchAdmin => match privilege::relaunch_as_admin() {
                    Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                    Err(e) => self.toast(e.to_string(), theme::WARN),
                },
            }
        }
    }

    fn shutdown(&mut self) {
        if let Some(c) = self.collector.take() {
            c.stop();
        }
        if let Some(f) = self.firewall.take() {
            f.stop();
        }
    }

    // ------------------------------------------------------------------ header

    fn header(&mut self, ui: &mut egui::Ui, snap: &Snapshot, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("NetPulse")
                    .size(19.0)
                    .strong()
                    .color(theme::ACCENT),
            );
            ui.add_space(6.0);
            if snap.elevated {
                widgets::badge(ui, "ADMIN", theme::GOOD).on_hover_text(
                    "Elevated: live per-app bandwidth (ETW) and 1-click blocking (WFP) are active.",
                );
            } else {
                widgets::badge(ui, "STANDARD", theme::WARN).on_hover_text(
                    "Standard user: connections, DNS and search work.\n\
                     Bandwidth (ETW) and blocking (WFP) need Administrator.",
                );
            }
            match &snap.etw {
                EtwStatus::Running => {
                    widgets::badge(ui, "ETW LIVE", theme::ACCENT)
                        .on_hover_text("Microsoft-Windows-Kernel-Network real-time session");
                }
                EtwStatus::Starting => {
                    widgets::badge(ui, "ETW …", theme::MUTED);
                }
                EtwStatus::Unavailable(reason) => {
                    widgets::badge(ui, "ETW OFF", theme::MUTED).on_hover_text(reason.as_str());
                }
            }
            if self.demo {
                widgets::badge(ui, "DEMO", theme::WARN)
                    .on_hover_text("Synthetic data, no system access");
            }
            if !self.elevated
                && ui
                    .button(RichText::new("Restart as admin").color(theme::WARN))
                    .on_hover_text(
                        "Relaunch elevated (UAC prompt) to enable bandwidth and blocking",
                    )
                    .clicked()
            {
                actions.push(Action::RelaunchAdmin);
            }

            ui.add_space(12.0);
            let t = &snap.totals;
            if snap.etw.is_running() {
                ui.label(
                    RichText::new(format!("Down {}", format::rate(t.down_bps)))
                        .color(theme::DOWN)
                        .strong(),
                );
                ui.label(
                    RichText::new(format!("Up {}", format::rate(t.up_bps)))
                        .color(theme::UP)
                        .strong(),
                );
            }
            ui.label(
                RichText::new(format!(
                    "{} apps · {} established · {} TCP · {} UDP",
                    t.apps, t.established, t.tcp, t.udp
                ))
                .color(theme::MUTED),
            );
        });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Search app, domain, IP · :443 · tcp/udp · pid:1234   (Ctrl+F)")
                    .desired_width(420.0),
            );
            if ui.input(|i| i.modifiers.command && i.key_pressed(Key::F)) {
                resp.request_focus();
            }
            if resp.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
                self.search.clear();
            }
            if resp.changed() || ui.input(|i| i.key_pressed(Key::Escape)) {
                self.query = Query::parse(&self.search);
            }
            egui::ComboBox::from_id_salt("sort")
                .selected_text(format!("Sort: {}", self.sort.label()))
                .show_ui(ui, |ui| {
                    for m in SortMode::ALL {
                        ui.selectable_value(&mut self.sort, m, m.label());
                    }
                });
            ui.toggle_value(&mut self.hide_listen_only, "Hide listen-only")
                .on_hover_text("Hide apps that only have listening/idle sockets and no traffic");
        });
    }

    // ------------------------------------------------------------------ alerts

    fn alerts_ui(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if self.alerts.is_empty() {
            return;
        }
        let extra = self.alerts.len().saturating_sub(3);
        let alerts: Vec<(String, String, Option<String>, String)> = self
            .alerts
            .iter()
            .take(3)
            .map(|a| {
                (
                    a.key.clone(),
                    a.name.clone(),
                    a.path.clone(),
                    a.remote.clone(),
                )
            })
            .collect();
        for (key, name, path, remote) in alerts {
            egui::Frame::new()
                .fill(theme::ACCENT.gamma_multiply(0.10))
                .stroke(Stroke::new(1.0, theme::ACCENT.gamma_multiply(0.6)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        widgets::badge(ui, "NEW", theme::ACCENT);
                        ui.label(RichText::new(&name).strong());
                        ui.label(
                            RichText::new("made its first outbound connection").color(theme::MUTED),
                        );
                        if !remote.is_empty() {
                            ui.label(RichText::new(format!("to {remote}")).color(theme::TEXT));
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Dismiss").clicked() {
                                actions.push(Action::DismissAlert(key.clone()));
                            }
                            let can_block = self.elevated && path.is_some();
                            let resp = ui.add_enabled(
                                can_block,
                                egui::Button::new(RichText::new("Block").color(theme::BAD)),
                            );
                            let resp = if can_block {
                                resp
                            } else {
                                resp.on_disabled_hover_text(
                                    "Requires Administrator and a known executable path",
                                )
                            };
                            if resp.clicked()
                                && let Some(p) = path.clone()
                            {
                                actions.push(Action::Block {
                                    key: key.clone(),
                                    path: p,
                                    pids: Vec::new(),
                                });
                                actions.push(Action::DismissAlert(key.clone()));
                            }
                        });
                    });
                });
        }
        if extra > 0 {
            ui.label(
                RichText::new(format!("+{extra} more new apps"))
                    .color(theme::MUTED)
                    .size(11.0),
            );
        }
        ui.add_space(4.0);
    }

    // ------------------------------------------------------------------ app rows

    fn app_row(
        &mut self,
        ui: &mut egui::Ui,
        app: &AppSummary,
        etw: bool,
        actions: &mut Vec<Action>,
    ) {
        let expanded = self.expanded.contains(&app.key);
        let fw = self.fw_state.get(&app.key).copied();
        let blocked = fw == Some(FwState::Blocked);
        let icon = self.icon_for(app.path.as_deref());

        let stroke = if blocked {
            Stroke::new(1.0, theme::BAD.gamma_multiply(0.8))
        } else {
            Stroke::new(1.0, theme::BORDER)
        };
        egui::Frame::new()
            .fill(theme::CARD)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let total_w = ui.available_width();
                let right_w = 470.0f32.min(total_w * 0.55);
                ui.horizontal(|ui| {
                    if widgets::expander(ui, expanded)
                        .on_hover_text("Show connections")
                        .clicked()
                    {
                        actions.push(Action::Toggle(app.key.clone()));
                    }
                    match icon {
                        Some(id) => {
                            ui.add(egui::Image::new((id, Vec2::splat(ICON_SIZE))));
                        }
                        None => widgets::fallback_icon(ui, ICON_SIZE, &app.name),
                    }

                    let left_w = (total_w - right_w - ICON_SIZE - 40.0).max(120.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, 46.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(left_w);
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(&app.name).strong().size(14.5))
                                        .truncate(),
                                );
                                if blocked {
                                    widgets::badge(ui, "BLOCKED", theme::BAD);
                                }
                            });
                            let path = app
                                .path
                                .as_deref()
                                .unwrap_or("path unavailable (protected process – run as admin)");
                            ui.add(
                                egui::Label::new(
                                    RichText::new(path).color(theme::MUTED).size(11.0),
                                )
                                .truncate(),
                            );
                            if !app.remote_hosts.is_empty() {
                                let hosts = app
                                    .remote_hosts
                                    .iter()
                                    .take(3)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join("  ·  ");
                                let more = app.remote_hosts.len().saturating_sub(3);
                                let text = if more > 0 {
                                    format!("{hosts}  +{more}")
                                } else {
                                    hosts
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(text).color(theme::TEXT).size(11.5),
                                    )
                                    .truncate(),
                                );
                            }
                        },
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        self.block_button(ui, app, fw, actions);
                        ui.add_space(4.0);
                        if etw {
                            ui.allocate_ui_with_layout(
                                Vec2::new(92.0, 36.0),
                                Layout::top_down(Align::Max),
                                |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Down {}",
                                            format::rate(app.down_bps)
                                        ))
                                        .color(theme::DOWN)
                                        .size(12.0),
                                    );
                                    ui.label(
                                        RichText::new(format!("Up {}", format::rate(app.up_bps)))
                                            .color(theme::UP)
                                            .size(12.0),
                                    );
                                },
                            );
                            widgets::sparkline(
                                ui,
                                Vec2::new(130.0, 32.0),
                                &app.history_down,
                                &app.history_up,
                            )
                            .on_hover_text(format!(
                                "Last 60 s · total down {} up {}",
                                format::bytes(app.total_down),
                                format::bytes(app.total_up)
                            ));
                        } else {
                            ui.label(RichText::new("—").color(theme::MUTED))
                                .on_hover_text("Live bandwidth needs Administrator (ETW)");
                        }
                        widgets::chip(ui, &format!("{} conn", app.connections.len()))
                            .on_hover_text(format!(
                                "{} TCP ({} established, {} listening) · {} UDP · PIDs {:?}",
                                app.tcp_count,
                                app.established,
                                app.listening,
                                app.udp_count,
                                app.pids
                            ));
                    });
                });

                if expanded {
                    ui.add_space(4.0);
                    ui.separator();
                    connections_grid(ui, app);
                }
            });
    }

    fn block_button(
        &self,
        ui: &mut egui::Ui,
        app: &AppSummary,
        fw: Option<FwState>,
        actions: &mut Vec<Action>,
    ) {
        let size = Vec2::new(86.0, 26.0);
        match fw {
            Some(FwState::Pending) => {
                ui.add_enabled(false, egui::Button::new("…").min_size(size));
            }
            Some(FwState::Blocked) => {
                let b = egui::Button::new(RichText::new("Unblock").color(Color32::WHITE).strong())
                    .fill(theme::BAD.gamma_multiply(0.85))
                    .min_size(size);
                if ui.add(b).on_hover_text("Remove the block rule").clicked() {
                    actions.push(Action::Unblock(app.key.clone()));
                }
            }
            None => {
                let reason = if !self.elevated {
                    Some("Requires Administrator – use “Restart as admin”")
                } else if app.path.is_none() {
                    Some("Executable path unknown (system/kernel process)")
                } else {
                    None
                };
                let b = egui::Button::new(RichText::new("Block").color(theme::BAD)).min_size(size);
                let resp = ui.add_enabled(reason.is_none(), b);
                match reason {
                    Some(r) => {
                        resp.on_disabled_hover_text(r);
                    }
                    None => {
                        if resp
                            .on_hover_text("Block outbound IPv4/IPv6 connections of this executable until NetPulse exits")
                            .clicked()
                            && let Some(path) = &app.path
                        {
                            actions.push(Action::Block {
                                key: app.key.clone(),
                                path: path.clone(),
                                pids: app.pids.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
}

fn short_name(key: &str) -> String {
    key.rsplit(['\\', ':']).next().unwrap_or(key).to_owned()
}

fn connections_grid(ui: &mut egui::Ui, app: &AppSummary) {
    let mut conns: Vec<_> = app.connections.iter().collect();
    conns.sort_by_key(|c| {
        (
            match c.state {
                SocketState::Established => 0,
                SocketState::Listen => 2,
                SocketState::Stateless => 3,
                _ => 1,
            },
            c.remote.map(|r| r.port()).unwrap_or(0),
        )
    });
    egui::Grid::new(("conns", app.key.as_str()))
        .striped(true)
        .num_columns(6)
        .spacing([18.0, 3.0])
        .show(ui, |ui| {
            for h in ["Proto", "Local", "Remote", "Host", "State", "PID"] {
                ui.label(RichText::new(h).color(theme::MUTED).size(11.0).strong());
            }
            ui.end_row();
            for c in conns.iter().take(MAX_CONN_ROWS) {
                let mono = |s: String| RichText::new(s).monospace().size(11.5);
                ui.label(mono(c.protocol.as_str().to_uppercase()));
                ui.label(mono(c.local.to_string()));
                ui.label(mono(
                    c.remote
                        .map(|r| r.to_string())
                        .unwrap_or_else(|| "—".into()),
                ));
                ui.label(RichText::new(c.remote_host.clone().unwrap_or_default()).size(11.5));
                let color = match c.state {
                    SocketState::Established => theme::GOOD,
                    SocketState::Listen => theme::ACCENT,
                    _ => theme::MUTED,
                };
                ui.label(RichText::new(c.state.label()).color(color).size(11.0));
                ui.label(mono(c.pid.to_string()));
                ui.end_row();
            }
        });
    if conns.len() > MAX_CONN_ROWS {
        ui.label(
            RichText::new(format!("… {} more", conns.len() - MAX_CONN_ROWS))
                .color(theme::MUTED)
                .size(11.0),
        );
    }
}

impl eframe::App for NetPulseApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let started = Instant::now();
        let ctx = ui.ctx().clone();
        self.pump(&ctx);
        let snap = self.snapshot.load_full();
        let mut actions = Vec::new();

        egui::Panel::top("header")
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ui, |ui| self.header(ui, &snap, &mut actions));

        let etw = snap.etw.is_running();
        let mut rows: Vec<(&AppSummary, i32)> = snap
            .apps
            .iter()
            .filter(|a| !(self.hide_listen_only && a.is_listen_only() && a.total_rate() == 0.0))
            .filter_map(|a| {
                if self.query.is_empty() {
                    Some((a, 0))
                } else {
                    self.query.score(a).map(|s| (a, s))
                }
            })
            .collect();
        match self.sort {
            SortMode::Activity if !self.query.is_empty() => {
                rows.sort_by_key(|r| std::cmp::Reverse(r.1))
            }
            SortMode::Activity => {} // collector order
            SortMode::Download => rows.sort_by(|a, b| b.0.down_bps.total_cmp(&a.0.down_bps)),
            SortMode::Upload => rows.sort_by(|a, b| b.0.up_bps.total_cmp(&a.0.up_bps)),
            SortMode::Connections => rows.sort_by_key(|r| std::cmp::Reverse(r.0.connections.len())),
            SortMode::Name => rows.sort_by_key(|a| a.0.name.to_lowercase()),
        }

        let shown = rows.len();
        egui::Panel::bottom("status")
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(Margin::symmetric(14, 5)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let age = snap.taken_at.map(|t| t.elapsed().as_secs_f32()).unwrap_or(0.0);
                    ui.label(
                        RichText::new(format!(
                            "snapshot #{} · {:.1}s ago · collect {:.1} ms · UI {:.2} ms · RAM {} · {}/{} apps shown",
                            snap.seq,
                            age,
                            snap.collect_ms,
                            self.frame_ms,
                            format::bytes(snap.self_memory),
                            shown,
                            snap.apps.len()
                        ))
                        .color(theme::MUTED)
                        .size(11.0),
                    );
                    for w in &snap.warnings {
                        ui.label(RichText::new(w).color(theme::WARN).size(11.0));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        for t in self.toasts.iter().rev() {
                            ui.label(RichText::new(&t.text).color(t.color).size(11.5));
                        }
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(Margin::symmetric(12, 10)),
            )
            .show(ui, |ui| {
                self.alerts_ui(ui, &mut actions);
                if snap.seq == 0 {
                    ui.centered_and_justified(|ui| {
                        ui.label(RichText::new("Collecting…").color(theme::MUTED))
                    });
                    return;
                }
                if rows.is_empty() {
                    ui.label(
                        RichText::new("No apps match the current filter.").color(theme::MUTED),
                    );
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (app, _) in &rows {
                            self.app_row(ui, app, etw, &mut actions);
                            ui.add_space(5.0);
                        }
                    });
            });

        self.apply(actions, &ctx);
        if !self.alerts.is_empty() || !self.toasts.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        self.frame_ms = started.elapsed().as_secs_f32() * 1000.0;
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.shutdown();
    }
}

impl Drop for NetPulseApp {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Opens the main window. Blocks until it is closed.
pub fn run(elevated: bool, demo: bool) -> Result<(), eframe::Error> {
    let title = if demo {
        "NetPulse — Demo"
    } else if elevated {
        "NetPulse — Administrator"
    } else {
        "NetPulse"
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size([1200.0, 780.0])
            .with_min_inner_size([860.0, 480.0])
            .with_icon(widgets::window_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "NetPulse",
        options,
        Box::new(move |cc| Ok(Box::new(NetPulseApp::new(cc, elevated, demo)?))),
    )
}

#[cfg(test)]
mod tests {
    use super::short_name;

    #[test]
    fn short_name_from_key() {
        assert_eq!(short_name("c:\\program files\\app\\app.exe"), "app.exe");
        assert_eq!(short_name("name:svchost.exe"), "svchost.exe");
    }
}
