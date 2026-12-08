//! Linux desktop StatusNotifierItem + DBusMenu tray UI (`zbus` + embedded PNG).
//! Strictly a thin observer and action forwarder: all pairing, config, and
//! systemd lifecycle ownership remain in existing Styx core/service commands.
use super::runtime_status::{RuntimeStatusSnapshot, read_for_pid, runtime_styx_dir};
use futures_util::StreamExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    pin::Pin,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, RwLock};
use tokio_util::sync::CancellationToken;
use zbus::{
    Connection,
    fdo::{DBusProxy, RequestNameFlags, RequestNameReply},
    interface,
    object_server::SignalEmitter,
    zvariant::{OwnedObjectPath, OwnedValue, Structure, Value as ZValue},
};

const ICON_PNG: &[u8] = include_bytes!("../../../../../assets/brand/styx-custom-mcp-icon.png");
const ICON_SIZE: usize = 32;
const SNI_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const KDE_WATCHER: &str = "org.kde.StatusNotifierWatcher";
const FDO_WATCHER: &str = "org.freedesktop.StatusNotifierWatcher";

const MENU_HEADER_STATE: i32 = 1;
const MENU_HEADER_GATEWAY: i32 = 2;
const MENU_HEADER_CAPS: i32 = 3;
const MENU_HEADER_DETAIL: i32 = 4;
const MENU_SEP_1: i32 = 5;
const MENU_TOGGLE_SERVICE: i32 = 6;
const MENU_COPY_STATUS: i32 = 7;
const MENU_OPEN_LOGS: i32 = 8;
const MENU_SEP_2: i32 = 9;
const MENU_QUIT_TRAY: i32 = 10;
const MENU_QUIT_STYX: i32 = 11;

pub type TrayFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub trait TrayBackend: Send + Sync + 'static {
    fn root_path(&self) -> &Path;
    fn observe_status(&self) -> TrayFuture<Result<Value, String>>;
    fn set_services_running(&self, start: bool) -> TrayFuture<Result<(), String>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayVisualState {
    Connected,
    Connecting,
    Stopped,
    Attention,
}

impl TrayVisualState {
    pub fn sni_status(self) -> &'static str {
        match self {
            Self::Attention => "NeedsAttention",
            Self::Connected | Self::Connecting | Self::Stopped => "Active",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Connected => "Connected",
            Self::Connecting => "Connecting / Reconnecting",
            Self::Stopped => "Stopped (Paused)",
            Self::Attention => "Attention",
        }
    }

    fn badge_rgba(self) -> [u8; 4] {
        match self {
            Self::Connected => [0x22, 0xC5, 0x5E, 0xFF],
            Self::Connecting => [0xF5, 0x9E, 0x0B, 0xFF],
            Self::Stopped => [0x9C, 0xA3, 0xAF, 0xFF],
            Self::Attention => [0xEF, 0x44, 0x44, 0xFF],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraySnapshot {
    pub visual_state: TrayVisualState,
    pub configured: bool,
    pub device_label: String,
    pub role: String,
    pub gateway_origin: String,
    pub capabilities: Vec<&'static str>,
    pub detail_reason: Option<String>,
    pub service_running: bool,
    pub host_unit: Option<String>,
    pub gateway_unit: Option<String>,
    pub busy_action: Option<&'static str>,
}

impl TraySnapshot {
    pub fn title(&self) -> String {
        if !self.configured {
            return "Styx (Not Set Up)".into();
        }
        format!(
            "Styx — {} ({})",
            self.device_label,
            self.visual_state.label()
        )
    }

    pub fn tooltip_title(&self) -> String {
        if !self.configured {
            return "Styx".into();
        }
        format!("Styx — {}", self.device_label)
    }

    pub fn tooltip_body(&self) -> String {
        if !self.configured {
            return "Not configured. Run `styx setup` in a terminal to pair this computer."
                .to_owned();
        }
        let caps = if self.capabilities.is_empty() {
            "none".to_owned()
        } else {
            self.capabilities.join(", ")
        };
        let mut lines = vec![
            format!("State: {}", self.visual_state.label()),
            format!("Gateway: {}", self.gateway_origin),
            format!("Capabilities: {caps}"),
        ];
        if let Some(reason) = &self.detail_reason {
            lines.push(format!("Detail: {reason}"));
        }
        lines.join("\n")
    }

    pub fn summary_text(&self) -> String {
        format!("{}\n{}", self.tooltip_title(), self.tooltip_body())
    }
}

#[derive(Clone)]
pub struct DesktopEnv {
    pub has_dbus_env: bool,
    pub has_runtime_bus: bool,
    pub has_wayland: bool,
    pub has_x11: bool,
    pub has_desktop_env: bool,
}

impl DesktopEnv {
    pub fn detect_current() -> Self {
        let runtime_bus = runtime_styx_dir()
            .and_then(|d| d.parent().map(|p| p.join("bus")))
            .is_some_and(|b| b.exists());
        Self {
            has_dbus_env: std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
                .is_some_and(|v| !v.is_empty()),
            has_runtime_bus: runtime_bus,
            has_wayland: std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()),
            has_x11: std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()),
            has_desktop_env: std::env::var_os("XDG_CURRENT_DESKTOP").is_some_and(|v| !v.is_empty())
                || std::env::var_os("DESKTOP_SESSION").is_some_and(|v| !v.is_empty()),
        }
    }

    pub fn can_connect_session_bus(&self) -> bool {
        self.has_dbus_env || self.has_runtime_bus
    }

    pub fn has_graphical_hints(&self) -> bool {
        self.has_wayland || self.has_x11 || self.has_desktop_env
    }
}

fn is_fatal_or_attention_connection_reason(event: Option<&str>, reason: Option<&str>) -> bool {
    if matches!(event, Some("connection_result_unknown")) {
        return true;
    }
    let Some(r) = reason else {
        return false;
    };
    !matches!(r, "gateway_wss_unavailable")
}

pub fn snapshot_from_observations(
    observed: &Value,
    runtime_mirror: Option<&RuntimeStatusSnapshot>,
    busy_action: Option<&'static str>,
) -> TraySnapshot {
    let role = observed["role"].as_str().unwrap_or("unknown").to_owned();
    if role == "not_configured" {
        return TraySnapshot {
            visual_state: TrayVisualState::Stopped,
            configured: false,
            device_label: "Styx".into(),
            role,
            gateway_origin: "not configured".into(),
            capabilities: Vec::new(),
            detail_reason: Some("run styx setup".into()),
            service_running: false,
            host_unit: None,
            gateway_unit: None,
            busy_action,
        };
    }

    let label = observed["label"].as_str().unwrap_or("computer").to_owned();
    let gateway_origin = observed["gateway"]["origin"]
        .as_str()
        .or_else(|| {
            observed["gateway"]["origins"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
        })
        .or_else(|| observed["gateway"]["state"].as_str())
        .unwrap_or("unavailable")
        .to_owned();

    let mut capabilities = Vec::new();
    if observed["this_computer"].is_object() {
        capabilities.push("commands");
        if observed["this_computer"]["browser"] == true {
            capabilities.push("browser");
        }
        if observed["this_computer"]["computer"] == true {
            capabilities.push("computer");
        }
    }

    let host_os = &observed["services"]["host"]["os"];
    let gw_os = &observed["services"]["gateway"]["os"];
    let host_unit = host_os["unit"].as_str().map(str::to_owned);
    let gateway_unit = gw_os["unit"].as_str().map(str::to_owned);

    let host_active = host_os["active"].as_str();
    let gw_active = gw_os["active"].as_str();
    let any_active = matches!(host_active, Some("active" | "activating"))
        || matches!(gw_active, Some("active" | "activating"));
    let any_failed = host_active == Some("failed") || gw_active == Some("failed");

    let (visual_state, detail_reason) = if any_failed {
        let mut detail = Vec::new();
        if host_active == Some("failed") {
            detail.push("host service failed");
        }
        if gw_active == Some("failed") {
            detail.push("gateway service failed");
        }
        (TrayVisualState::Attention, Some(detail.join(", ")))
    } else if !any_active {
        (TrayVisualState::Stopped, None)
    } else if host_active == Some("activating") || gw_active == Some("activating") {
        (
            TrayVisualState::Connecting,
            Some("service activating".into()),
        )
    } else if let Some(mirror) = runtime_mirror {
        if let Some(att_ev) = mirror.attention_event.as_deref() {
            let detail = match mirror.attention_reason.as_deref() {
                Some(reason) => format!("{att_ev}: {reason}"),
                None => att_ev.to_owned(),
            };
            (TrayVisualState::Attention, Some(detail))
        } else {
            let ev = mirror.connection_event.as_deref();
            let reason = mirror.connection_reason.as_deref();
            match ev {
                Some("connected") => (TrayVisualState::Connected, None),
                Some("connecting" | "reconnecting" | "configuration_pending") => {
                    (TrayVisualState::Connecting, reason.map(str::to_owned))
                }
                Some("disconnected") | Some("connection_result_unknown") => {
                    if is_fatal_or_attention_connection_reason(ev, reason) {
                        (
                            TrayVisualState::Attention,
                            reason.map(str::to_owned).or_else(|| ev.map(str::to_owned)),
                        )
                    } else {
                        (TrayVisualState::Connecting, reason.map(str::to_owned))
                    }
                }
                Some("stopping" | "stopped") => (TrayVisualState::Stopped, None),
                _ => (TrayVisualState::Connected, None),
            }
        }
    } else {
        (TrayVisualState::Connected, None)
    };

    TraySnapshot {
        visual_state,
        configured: true,
        device_label: label,
        role,
        gateway_origin,
        capabilities,
        detail_reason,
        service_running: any_active,
        host_unit,
        gateway_unit,
        busy_action,
    }
}

type Pixmap = (i32, i32, Vec<u8>);

struct CachedIcons {
    connected: Pixmap,
    connecting: Pixmap,
    stopped: Pixmap,
    attention: Pixmap,
}

impl CachedIcons {
    fn build() -> Self {
        let base = decode_and_scale_icon(ICON_PNG, ICON_SIZE);
        Self {
            connected: composite_badge(&base, ICON_SIZE, TrayVisualState::Connected.badge_rgba()),
            connecting: composite_badge(&base, ICON_SIZE, TrayVisualState::Connecting.badge_rgba()),
            stopped: composite_badge(&base, ICON_SIZE, TrayVisualState::Stopped.badge_rgba()),
            attention: composite_badge(&base, ICON_SIZE, TrayVisualState::Attention.badge_rgba()),
        }
    }

    fn for_state(&self, state: TrayVisualState) -> Pixmap {
        match state {
            TrayVisualState::Connected => self.connected.clone(),
            TrayVisualState::Connecting => self.connecting.clone(),
            TrayVisualState::Stopped => self.stopped.clone(),
            TrayVisualState::Attention => self.attention.clone(),
        }
    }
}

fn decode_and_scale_icon(png_bytes: &[u8], target: usize) -> Vec<[u8; 4]> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let Ok(mut reader) = decoder.read_info() else {
        return vec![[0x3B, 0x82, 0xF6, 0xFF]; target * target];
    };
    let mut buf = vec![0u8; reader.output_buffer_size().unwrap_or(target * target * 4)];
    let Ok(info) = reader.next_frame(&mut buf) else {
        return vec![[0x3B, 0x82, 0xF6, 0xFF]; target * target];
    };
    let src_w = info.width as usize;
    let src_h = info.height as usize;
    if src_w == 0 || src_h == 0 {
        return vec![[0x3B, 0x82, 0xF6, 0xFF]; target * target];
    }
    let bpp = match info.color_type {
        png::ColorType::Rgba => 4,
        png::ColorType::Rgb => 3,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Grayscale => 1,
        png::ColorType::Indexed => return vec![[0x3B, 0x82, 0xF6, 0xFF]; target * target],
    };
    let sample = |x: usize, y: usize| -> [u8; 4] {
        let idx = (y * src_w + x) * bpp;
        match bpp {
            4 => [buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]],
            3 => [buf[idx], buf[idx + 1], buf[idx + 2], 0xFF],
            2 => [buf[idx], buf[idx], buf[idx], buf[idx + 1]],
            _ => [buf[idx], buf[idx], buf[idx], 0xFF],
        }
    };
    let mut out = vec![[0u8; 4]; target * target];
    for dy in 0..target {
        let y0 = dy * src_h / target;
        let y1 = ((dy + 1) * src_h / target).max(y0 + 1).min(src_h);
        for dx in 0..target {
            let x0 = dx * src_w / target;
            let x1 = ((dx + 1) * src_w / target).max(x0 + 1).min(src_w);
            let mut sum = [0u32; 4];
            let mut count = 0u32;
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let px = sample(sx, sy);
                    sum[0] += px[0] as u32;
                    sum[1] += px[1] as u32;
                    sum[2] += px[2] as u32;
                    sum[3] += px[3] as u32;
                    count += 1;
                }
            }
            out[dy * target + dx] = [
                (sum[0] / count) as u8,
                (sum[1] / count) as u8,
                (sum[2] / count) as u8,
                (sum[3] / count) as u8,
            ];
        }
    }
    out
}

fn composite_badge(base: &[[u8; 4]], size: usize, color: [u8; 4]) -> Pixmap {
    let mut argb = Vec::with_capacity(size * size * 4);
    let cx = (size as f32) - 6.5;
    let cy = (size as f32) - 6.5;
    let r_fill = 4.6_f32;
    let r_ring = 5.9_f32;
    let dark = [0x11u8, 0x18, 0x27, 0xFF];
    for y in 0..size {
        for x in 0..size {
            let mut px = base[y * size + x];
            let dx = (x as f32) + 0.5 - cx;
            let dy = (y as f32) + 0.5 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist <= r_fill {
                px = color;
            } else if dist <= r_ring {
                px = dark;
            }
            // SNI IconPixmap uses network byte order ARGB32.
            argb.extend_from_slice(&[px[3], px[0], px[1], px[2]]);
        }
    }
    (size as i32, size as i32, argb)
}

#[derive(Clone, Debug)]
struct MenuItemSpec {
    id: i32,
    label: String,
    enabled: bool,
    visible: bool,
    separator: bool,
}

fn build_menu_items(snap: &TraySnapshot) -> Vec<MenuItemSpec> {
    let toggle_label = match snap.busy_action {
        Some("starting") => "Starting Styx…".to_owned(),
        Some("stopping") => "Stopping Styx…".to_owned(),
        _ if snap.service_running => "Stop Styx (Pause)".to_owned(),
        _ => "Start Styx".to_owned(),
    };
    let toggle_enabled = snap.configured && snap.busy_action.is_none();
    let caps = if snap.capabilities.is_empty() {
        "none".to_owned()
    } else {
        snap.capabilities.join(", ")
    };
    let mut items = vec![
        MenuItemSpec {
            id: MENU_HEADER_STATE,
            label: if snap.configured {
                format!("{} · {}", snap.device_label, snap.visual_state.label())
            } else {
                "Styx · Not Configured".into()
            },
            enabled: false,
            visible: true,
            separator: false,
        },
        MenuItemSpec {
            id: MENU_HEADER_GATEWAY,
            label: format!("Gateway: {}", snap.gateway_origin),
            enabled: false,
            visible: snap.configured,
            separator: false,
        },
        MenuItemSpec {
            id: MENU_HEADER_CAPS,
            label: format!("Capabilities: {caps}"),
            enabled: false,
            visible: snap.configured,
            separator: false,
        },
    ];
    if let Some(detail) = &snap.detail_reason {
        items.push(MenuItemSpec {
            id: MENU_HEADER_DETAIL,
            label: format!("Detail: {detail}"),
            enabled: false,
            visible: true,
            separator: false,
        });
    }
    items.extend([
        MenuItemSpec {
            id: MENU_SEP_1,
            label: String::new(),
            enabled: true,
            visible: true,
            separator: true,
        },
        MenuItemSpec {
            id: MENU_TOGGLE_SERVICE,
            label: toggle_label,
            enabled: toggle_enabled,
            visible: true,
            separator: false,
        },
        MenuItemSpec {
            id: MENU_COPY_STATUS,
            label: "Copy Status Summary".into(),
            enabled: true,
            visible: true,
            separator: false,
        },
        MenuItemSpec {
            id: MENU_OPEN_LOGS,
            label: "Open Logs".into(),
            enabled: snap.host_unit.is_some() || snap.gateway_unit.is_some(),
            visible: true,
            separator: false,
        },
        MenuItemSpec {
            id: MENU_SEP_2,
            label: String::new(),
            enabled: true,
            visible: true,
            separator: true,
        },
        MenuItemSpec {
            id: MENU_QUIT_TRAY,
            label: "Hide Tray (Keep Styx Running)".into(),
            enabled: snap.busy_action.is_none(),
            visible: true,
            separator: false,
        },
        MenuItemSpec {
            id: MENU_QUIT_STYX,
            label: if snap.busy_action == Some("quitting") {
                "Quitting Styx…".into()
            } else {
                "Quit Styx".into()
            },
            enabled: snap.busy_action.is_none(),
            visible: true,
            separator: false,
        },
    ]);
    items
}

fn item_properties(spec: &MenuItemSpec, filter: &[String]) -> HashMap<String, OwnedValue> {
    let want = |name: &str| filter.is_empty() || filter.iter().any(|f| f == name);
    let mut props: HashMap<String, OwnedValue> = HashMap::new();
    if spec.separator {
        if want("type") {
            props.insert(
                "type".into(),
                OwnedValue::from(zbus::zvariant::Str::from("separator")),
            );
        }
        if want("visible") {
            props.insert("visible".into(), OwnedValue::from(spec.visible));
        }
        return props;
    }
    if want("label") {
        props.insert(
            "label".into(),
            OwnedValue::from(zbus::zvariant::Str::from(spec.label.as_str())),
        );
    }
    if want("enabled") {
        props.insert("enabled".into(), OwnedValue::from(spec.enabled));
    }
    if want("visible") {
        props.insert("visible".into(), OwnedValue::from(spec.visible));
    }
    props
}

fn root_properties(filter: &[String]) -> HashMap<String, OwnedValue> {
    let want = |name: &str| filter.is_empty() || filter.iter().any(|f| f == name);
    let mut props = HashMap::new();
    if want("children-display") {
        props.insert(
            "children-display".into(),
            OwnedValue::from(zbus::zvariant::Str::from("submenu")),
        );
    }
    props
}

type MenuNode = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

fn build_layout_tree(
    snap: &TraySnapshot,
    parent_id: i32,
    recursion_depth: i32,
    property_names: &[String],
) -> MenuNode {
    let items = build_menu_items(snap);
    if parent_id != 0 {
        if let Some(item) = items.into_iter().find(|item| item.id == parent_id) {
            return (item.id, item_properties(&item, property_names), Vec::new());
        }
        return (parent_id, HashMap::new(), Vec::new());
    }
    let children = if recursion_depth == 0 {
        Vec::new()
    } else {
        items
            .iter()
            .filter(|item| item.visible)
            .map(|item| {
                let s = Structure::from((
                    item.id,
                    item_properties(item, property_names),
                    Vec::<OwnedValue>::new(),
                ));
                OwnedValue::try_from(ZValue::Structure(s)).expect("owned menu node")
            })
            .collect()
    };
    (0, root_properties(property_names), children)
}

#[derive(Clone)]
struct TrayController {
    backend: Arc<dyn TrayBackend>,
    snapshot: Arc<RwLock<TraySnapshot>>,
    icons: Arc<CachedIcons>,
    revision: Arc<std::sync::atomic::AtomicU32>,
    refresh_now: Arc<Notify>,
    stop: CancellationToken,
    action_in_flight: Arc<AtomicBool>,
}

impl TrayController {
    async fn refresh(&self, conn: &Connection) -> bool {
        let Ok(observed) = self.backend.observe_status().await else {
            return false;
        };
        let busy = self
            .snapshot
            .read()
            .await
            .busy_action
            .filter(|_| self.action_in_flight.load(Ordering::Acquire));
        let host_pid = observed["services"]["host"]["os"]["main_pid"]
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0);
        let mirror =
            host_pid.and_then(|pid| read_for_pid(&self.backend.root_path().join("host"), pid));
        let next = snapshot_from_observations(&observed, mirror.as_ref(), busy);
        let changed = {
            let mut cur = self.snapshot.write().await;
            if *cur == next {
                false
            } else {
                *cur = next;
                true
            }
        };
        if changed {
            self.emit_all_changed(conn).await;
        }
        changed
    }

    async fn emit_all_changed(&self, conn: &Connection) {
        let snap = self.snapshot.read().await.clone();
        let rev = self.revision.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(sni_emitter) = SignalEmitter::new(conn, SNI_PATH) {
            let _ = StatusNotifierItem::new_title(&sni_emitter).await;
            let _ = StatusNotifierItem::new_icon(&sni_emitter).await;
            let _ = StatusNotifierItem::new_attention_icon(&sni_emitter).await;
            let _ = StatusNotifierItem::new_tool_tip(&sni_emitter).await;
            let _ =
                StatusNotifierItem::new_status(&sni_emitter, snap.visual_state.sni_status()).await;
        }
        if let Ok(menu_emitter) = SignalEmitter::new(conn, MENU_PATH) {
            let _ = DbusMenu::layout_updated(&menu_emitter, rev, 0).await;
        }
    }

    async fn quit_styx(&self, conn: Option<&Connection>) {
        if self
            .action_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let configured = self.snapshot.read().await.configured;
        if !configured {
            self.action_in_flight.store(false, Ordering::Release);
            self.stop.cancel();
            return;
        }
        {
            let mut s = self.snapshot.write().await;
            s.busy_action = Some("quitting");
        }
        if let Some(c) = conn {
            self.emit_all_changed(c).await;
        }
        let res = self.backend.set_services_running(false).await;
        self.action_in_flight.store(false, Ordering::Release);
        match res {
            Ok(()) => {
                self.stop.cancel();
            }
            Err(err) => {
                {
                    let mut s = self.snapshot.write().await;
                    s.busy_action = None;
                    s.detail_reason = Some(err);
                    s.visual_state = TrayVisualState::Attention;
                }
                if let Some(c) = conn {
                    self.refresh(c).await;
                    self.emit_all_changed(c).await;
                }
                self.refresh_now.notify_one();
            }
        }
    }

    fn handle_menu_click(&self, conn: Connection, id: i32) {
        match id {
            MENU_TOGGLE_SERVICE => {
                if self
                    .action_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return;
                }
                let ctrl = self.clone();
                tokio::spawn(async move {
                    let should_start = !ctrl.snapshot.read().await.service_running;
                    {
                        let mut s = ctrl.snapshot.write().await;
                        s.busy_action = Some(if should_start { "starting" } else { "stopping" });
                    }
                    ctrl.emit_all_changed(&conn).await;
                    let res = ctrl.backend.set_services_running(should_start).await;
                    ctrl.action_in_flight.store(false, Ordering::Release);
                    {
                        let mut s = ctrl.snapshot.write().await;
                        s.busy_action = None;
                        if let Err(err) = res {
                            s.detail_reason = Some(err);
                            s.visual_state = TrayVisualState::Attention;
                        }
                    }
                    ctrl.refresh(&conn).await;
                    ctrl.emit_all_changed(&conn).await;
                    ctrl.refresh_now.notify_one();
                });
            }
            MENU_COPY_STATUS => {
                let ctrl = self.clone();
                tokio::spawn(async move {
                    let text = ctrl.snapshot.read().await.summary_text();
                    copy_to_clipboard_best_effort(&text).await;
                });
            }
            MENU_OPEN_LOGS => {
                let ctrl = self.clone();
                tokio::spawn(async move {
                    let snap = ctrl.snapshot.read().await.clone();
                    let unit = snap.host_unit.or(snap.gateway_unit);
                    if let Some(unit) = unit {
                        open_recent_logs_best_effort(&unit).await;
                    }
                });
            }
            MENU_QUIT_TRAY => {
                self.stop.cancel();
            }
            MENU_QUIT_STYX => {
                let ctrl = self.clone();
                tokio::spawn(async move {
                    ctrl.quit_styx(Some(&conn)).await;
                });
            }
            _ => {}
        }
    }
}

struct StatusNotifierItem {
    ctrl: TrayController,
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl StatusNotifierItem {
    #[zbus(property, name = "Category")]
    fn category(&self) -> &'static str {
        "ApplicationStatus"
    }

    #[zbus(property, name = "Id")]
    fn id(&self) -> &'static str {
        "styx"
    }

    #[zbus(property, name = "Title")]
    async fn title(&self) -> String {
        self.ctrl.snapshot.read().await.title()
    }

    #[zbus(property, name = "Status")]
    async fn status(&self) -> &'static str {
        self.ctrl.snapshot.read().await.visual_state.sni_status()
    }

    #[zbus(property, name = "WindowId")]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property, name = "IconName")]
    fn icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property, name = "IconPixmap")]
    async fn icon_pixmap(&self) -> Vec<Pixmap> {
        let state = self.ctrl.snapshot.read().await.visual_state;
        vec![self.ctrl.icons.for_state(state)]
    }

    #[zbus(property, name = "IconThemePath")]
    fn icon_theme_path(&self) -> &'static str {
        ""
    }

    #[zbus(property, name = "OverlayIconName")]
    fn overlay_icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property, name = "OverlayIconPixmap")]
    fn overlay_icon_pixmap(&self) -> Vec<Pixmap> {
        Vec::new()
    }

    #[zbus(property, name = "AttentionIconName")]
    fn attention_icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property, name = "AttentionIconPixmap")]
    async fn attention_icon_pixmap(&self) -> Vec<Pixmap> {
        vec![self.ctrl.icons.for_state(TrayVisualState::Attention)]
    }

    #[zbus(property, name = "AttentionMovieName")]
    fn attention_movie_name(&self) -> &'static str {
        ""
    }

    #[zbus(property, name = "ToolTip")]
    async fn tool_tip(&self) -> (String, Vec<Pixmap>, String, String) {
        let snap = self.ctrl.snapshot.read().await;
        (
            String::new(),
            Vec::new(),
            snap.tooltip_title(),
            snap.tooltip_body(),
        )
    }

    #[zbus(property, name = "ItemIsMenu")]
    fn item_is_menu(&self) -> bool {
        true
    }

    #[zbus(property, name = "Menu")]
    fn menu(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(MENU_PATH).expect("static menu path")
    }

    #[zbus(name = "ContextMenu")]
    fn context_menu(&self, _x: i32, _y: i32) {
        self.ctrl.refresh_now.notify_one();
    }

    #[zbus(name = "Activate")]
    fn activate(&self, _x: i32, _y: i32) {
        self.ctrl.refresh_now.notify_one();
    }

    #[zbus(name = "SecondaryActivate")]
    fn secondary_activate(&self, _x: i32, _y: i32) {
        self.ctrl.refresh_now.notify_one();
    }

    #[zbus(name = "Scroll")]
    fn scroll(&self, _delta: i32, _orientation: &str) {}

    #[zbus(signal, name = "NewTitle")]
    async fn new_title(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal, name = "NewIcon")]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal, name = "NewAttentionIcon")]
    async fn new_attention_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal, name = "NewToolTip")]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal, name = "NewStatus")]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

struct DbusMenu {
    ctrl: TrayController,
    conn: Connection,
}

#[interface(name = "com.canonical.dbusmenu")]
impl DbusMenu {
    #[zbus(property, name = "Version")]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property, name = "TextDirection")]
    fn text_direction(&self) -> &'static str {
        "ltr"
    }

    #[zbus(property, name = "Status")]
    fn status(&self) -> &'static str {
        "normal"
    }

    #[zbus(property, name = "IconThemePath")]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(name = "AboutToShow")]
    async fn about_to_show(&self, _id: i32) -> bool {
        self.ctrl.refresh(&self.conn).await
    }

    #[zbus(name = "AboutToShowGroup")]
    async fn about_to_show_group(&self, ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        if self.ctrl.refresh(&self.conn).await {
            (ids, Vec::new())
        } else {
            (Vec::new(), Vec::new())
        }
    }

    #[zbus(name = "GetLayout")]
    async fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: Vec<String>,
    ) -> (u32, MenuNode) {
        let rev = self.ctrl.revision.load(Ordering::Acquire);
        let snap = self.ctrl.snapshot.read().await;
        (
            rev,
            build_layout_tree(&snap, parent_id, recursion_depth, &property_names),
        )
    }

    #[zbus(name = "GetGroupProperties")]
    async fn get_group_properties(
        &self,
        ids: Vec<i32>,
        property_names: Vec<String>,
    ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
        let snap = self.ctrl.snapshot.read().await;
        let items = build_menu_items(&snap);
        ids.into_iter()
            .filter_map(|id| {
                if id == 0 {
                    Some((0, root_properties(&property_names)))
                } else {
                    items
                        .iter()
                        .find(|i| i.id == id)
                        .map(|i| (id, item_properties(i, &property_names)))
                }
            })
            .collect()
    }

    #[zbus(name = "GetProperty")]
    async fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedValue> {
        let snap = self.ctrl.snapshot.read().await;
        let filter = [name.clone()];
        let props = if id == 0 {
            root_properties(&filter)
        } else if let Some(item) = build_menu_items(&snap).into_iter().find(|i| i.id == id) {
            item_properties(&item, &filter)
        } else {
            return Err(zbus::fdo::Error::InvalidArgs("unknown menu id".into()));
        };
        props
            .into_values()
            .next()
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs("unknown menu property".into()))
    }

    #[zbus(name = "Event")]
    fn event(&self, id: i32, event_id: &str, _data: OwnedValue, _timestamp: u32) {
        if event_id == "clicked" {
            self.ctrl.handle_menu_click(self.conn.clone(), id);
        }
    }

    #[zbus(name = "EventGroup")]
    fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
        for (id, event_id, _, _) in events {
            if event_id == "clicked" {
                self.ctrl.handle_menu_click(self.conn.clone(), id);
            }
        }
        Vec::new()
    }

    #[zbus(signal, name = "LayoutUpdated")]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

async fn copy_to_clipboard_best_effort(text: &str) {
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    for (bin, args) in candidates {
        let Ok(mut child) = tokio::process::Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(text.as_bytes()).await;
            drop(stdin);
        }
        if matches!(
            tokio::time::timeout(Duration::from_secs(2), child.wait()).await,
            Ok(Ok(status)) if status.success()
        ) {
            return;
        }
    }
}

async fn open_recent_logs_best_effort(unit: &str) {
    if unit.is_empty()
        || !unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
    {
        return;
    }
    let Some(dir) = runtime_styx_dir() else {
        return;
    };
    if fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .is_err()
    {
        return;
    }
    let Ok(output) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new("/usr/bin/journalctl")
            .args(["--user", "-u", unit, "-n", "200", "--no-pager"])
            .stdin(Stdio::null())
            .output(),
    )
    .await
    else {
        return;
    };
    let Ok(output) = output else {
        return;
    };
    let log_path = dir.join("recent-logs.txt");
    let _ = fs::remove_file(&log_path);
    let write_ok = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&log_path)
        .and_then(|mut f| f.write_all(&output.stdout));
    if write_ok.is_err() {
        return;
    }
    let _ = tokio::process::Command::new("xdg-open")
        .arg(&log_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

async fn register_with_watcher(conn: &Connection, service_name: &str) {
    for (dest, path) in [
        (KDE_WATCHER, "/StatusNotifierWatcher"),
        (FDO_WATCHER, "/StatusNotifierWatcher"),
    ] {
        let Ok(proxy) = zbus::Proxy::new(conn, dest, path, dest).await else {
            continue;
        };
        let _ = proxy
            .call_method("RegisterStatusNotifierItem", &(service_name,))
            .await;
    }
}

async fn has_any_watcher(dbus: &DBusProxy<'_>) -> bool {
    for name in [KDE_WATCHER, FDO_WATCHER] {
        if let Ok(bus_name) = zbus::names::BusName::try_from(name)
            && matches!(dbus.name_has_owner(bus_name).await, Ok(true))
        {
            return true;
        }
    }
    false
}

fn instance_bus_name(root: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(root.as_os_str().as_encoded_bytes());
    let hex = hex::encode(hasher.finalize());
    format!("io.styx.Tray.r{}", &hex[..12])
}

/// Run the native Linux SNI tray loop. In headless environments without a session
/// bus or graphical desktop session, returns `Ok(())` cleanly without failing.
pub async fn run(backend: Arc<dyn TrayBackend>, stop: CancellationToken) -> Result<(), String> {
    let env = DesktopEnv::detect_current();
    if !env.can_connect_session_bus() {
        return Ok(());
    }
    let Ok(conn) = Connection::session().await else {
        return Ok(());
    };
    let Ok(dbus) = DBusProxy::new(&conn).await else {
        return Ok(());
    };
    if !env.has_graphical_hints() && !has_any_watcher(&dbus).await {
        let _ = conn.close().await;
        return Ok(());
    }

    let initial_observed = backend
        .observe_status()
        .await
        .unwrap_or_else(|_| serde_json::json!({"role":"not_configured"}));
    let initial = snapshot_from_observations(&initial_observed, None, None);

    let ctrl = TrayController {
        backend: backend.clone(),
        snapshot: Arc::new(RwLock::new(initial)),
        icons: Arc::new(CachedIcons::build()),
        revision: Arc::new(std::sync::atomic::AtomicU32::new(1)),
        refresh_now: Arc::new(Notify::new()),
        stop: stop.clone(),
        action_in_flight: Arc::new(AtomicBool::new(false)),
    };

    if conn
        .object_server()
        .at(SNI_PATH, StatusNotifierItem { ctrl: ctrl.clone() })
        .await
        .is_err()
    {
        return Err("tray_sni_export_failed".into());
    }
    if conn
        .object_server()
        .at(
            MENU_PATH,
            DbusMenu {
                ctrl: ctrl.clone(),
                conn: conn.clone(),
            },
        )
        .await
        .is_err()
    {
        return Err("tray_menu_export_failed".into());
    }

    // Single-instance guard per Styx root: exit cleanly if already running.
    let guard_name = instance_bus_name(backend.root_path());
    match dbus
        .request_name(
            guard_name
                .as_str()
                .try_into()
                .map_err(|_| "tray_bus_name_invalid".to_owned())?,
            RequestNameFlags::DoNotQueue.into(),
        )
        .await
    {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {}
        _ => {
            let _ = conn.close().await;
            return Ok(());
        }
    }

    let sni_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
    if let Ok(bus_name) = sni_name.as_str().try_into() {
        let _ = dbus
            .request_name(bus_name, RequestNameFlags::DoNotQueue.into())
            .await;
    }

    let _ = ctrl.refresh(&conn).await;
    register_with_watcher(&conn, &sni_name).await;

    // Watch StatusNotifierWatcher restarts (e.g. Quickshell/Waybar reload) and re-register.
    let watcher_conn = conn.clone();
    let watcher_stop = stop.clone();
    let watcher_sni_name = sni_name.clone();
    let watcher_task = tokio::spawn(async move {
        let Ok(mut stream) = dbus.receive_name_owner_changed().await else {
            return;
        };
        loop {
            let next = tokio::select! {
                biased;
                _ = watcher_stop.cancelled() => break,
                item = stream.next() => item,
            };
            let Some(signal) = next else { break };
            if let Ok(args) = signal.args()
                && matches!(args.name.as_str(), KDE_WATCHER | FDO_WATCHER)
                && !args.new_owner.as_ref().is_none_or(|o| o.is_empty())
            {
                register_with_watcher(&watcher_conn, &watcher_sni_name).await;
            }
        }
    });

    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = ctrl.refresh_now.notified() => {
                ctrl.refresh(&conn).await;
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                ctrl.refresh(&conn).await;
            }
        }
    }

    stop.cancel();
    let _ = watcher_task.await;
    let _ = conn.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tray_snapshot_maps_all_four_visual_states_and_attention_reasons() {
        let not_cfg = json!({"role": "not_configured"});
        let s0 = snapshot_from_observations(&not_cfg, None, None);
        assert_eq!(s0.visual_state, TrayVisualState::Stopped);
        assert!(!s0.configured);

        let base_active = json!({
            "role": "join",
            "label": "niuda",
            "gateway": {"origin": "https://10.0.38.8:22027", "state": "remote_hub"},
            "this_computer": {"device_id": "styx-1", "browser": true, "computer": true},
            "services": {
                "host": {"state": "observed", "os": {"active": "active", "main_pid": 42, "unit": "styx-native-x-host.service"}},
                "gateway": {"state": "not_configured"}
            }
        });
        let connected = RuntimeStatusSnapshot {
            schema: 1,
            pid: 42,
            start_time: 1,
            connection_event: Some("connected".into()),
            connection_reason: None,
            attention_event: None,
            attention_reason: None,
            updated_at_ms: 1,
        };
        let s_conn = snapshot_from_observations(&base_active, Some(&connected), None);
        assert_eq!(s_conn.visual_state, TrayVisualState::Connected);
        assert_eq!(s_conn.capabilities, vec!["commands", "browser", "computer"]);
        assert!(s_conn.tooltip_body().contains("https://10.0.38.8:22027"));
        assert!(s_conn.service_running);

        let reconnecting = RuntimeStatusSnapshot {
            connection_event: Some("reconnecting".into()),
            connection_reason: Some("gateway_wss_unavailable".into()),
            ..connected.clone()
        };
        let s_reconn = snapshot_from_observations(&base_active, Some(&reconnecting), None);
        assert_eq!(s_reconn.visual_state, TrayVisualState::Connecting);

        let desktop_attention = RuntimeStatusSnapshot {
            connection_event: Some("connected".into()),
            attention_event: Some("computer_unavailable".into()),
            attention_reason: Some("desktop_session_not_ready".into()),
            ..connected.clone()
        };
        let s_att1 = snapshot_from_observations(&base_active, Some(&desktop_attention), None);
        assert_eq!(s_att1.visual_state, TrayVisualState::Attention);
        assert_eq!(s_att1.visual_state.sni_status(), "NeedsAttention");
        assert!(
            s_att1
                .detail_reason
                .as_deref()
                .unwrap()
                .contains("desktop_session_not_ready")
        );

        let gw_fail = RuntimeStatusSnapshot {
            connection_event: Some("disconnected".into()),
            connection_reason: Some("gateway_connect_failed".into()),
            ..connected
        };
        let s_att2 = snapshot_from_observations(&base_active, Some(&gw_fail), None);
        assert_eq!(s_att2.visual_state, TrayVisualState::Attention);

        let mut paused = base_active.clone();
        paused["services"]["host"]["os"]["active"] = json!("inactive");
        let s_paused = snapshot_from_observations(&paused, None, None);
        assert_eq!(s_paused.visual_state, TrayVisualState::Stopped);
        assert!(!s_paused.service_running);
    }

    #[test]
    fn menu_layout_includes_expected_actions_and_semantic_quit_label() {
        let snap = TraySnapshot {
            visual_state: TrayVisualState::Connected,
            configured: true,
            device_label: "niuda".into(),
            role: "join".into(),
            gateway_origin: "https://10.0.38.8:22027".into(),
            capabilities: vec!["commands", "browser", "computer"],
            detail_reason: None,
            service_running: true,
            host_unit: Some("styx-native-123-host.service".into()),
            gateway_unit: None,
            busy_action: None,
        };
        let (_, root_props, children) = build_layout_tree(&snap, 0, -1, &[]);
        assert!(root_props.contains_key("children-display"));
        assert!(!children.is_empty());

        let items = build_menu_items(&snap);
        let toggle = items.iter().find(|i| i.id == MENU_TOGGLE_SERVICE).unwrap();
        assert_eq!(toggle.label, "Stop Styx (Pause)");
        assert!(toggle.enabled);

        let hide_tray = items.iter().find(|i| i.id == MENU_QUIT_TRAY).unwrap();
        assert_eq!(hide_tray.label, "Hide Tray (Keep Styx Running)");
        assert!(hide_tray.enabled);

        let quit = items.iter().find(|i| i.id == MENU_QUIT_STYX).unwrap();
        assert_eq!(quit.label, "Quit Styx");
        assert!(quit.enabled);

        let mut busy = snap;
        busy.busy_action = Some("quitting");
        let busy_items = build_menu_items(&busy);
        assert!(
            !busy_items
                .iter()
                .find(|i| i.id == MENU_TOGGLE_SERVICE)
                .unwrap()
                .enabled
        );
        assert!(
            !busy_items
                .iter()
                .find(|i| i.id == MENU_QUIT_TRAY)
                .unwrap()
                .enabled
        );
        let busy_quit = busy_items.iter().find(|i| i.id == MENU_QUIT_STYX).unwrap();
        assert_eq!(busy_quit.label, "Quitting Styx…");
        assert!(!busy_quit.enabled);
    }

    struct MockQuitBackend {
        root: std::path::PathBuf,
        result: Result<(), String>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl TrayBackend for MockQuitBackend {
        fn root_path(&self) -> &Path {
            &self.root
        }
        fn observe_status(&self) -> TrayFuture<Result<Value, String>> {
            Box::pin(async { Ok(json!({"role": "not_configured"})) })
        }
        fn set_services_running(&self, start: bool) -> TrayFuture<Result<(), String>> {
            assert!(!start);
            self.calls.fetch_add(1, Ordering::AcqRel);
            let res = self.result.clone();
            Box::pin(async move { res })
        }
    }

    fn test_controller(
        backend: Arc<MockQuitBackend>,
        configured: bool,
    ) -> (TrayController, CancellationToken) {
        let stop = CancellationToken::new();
        let snap = TraySnapshot {
            visual_state: if configured {
                TrayVisualState::Connected
            } else {
                TrayVisualState::Stopped
            },
            configured,
            device_label: "niuda".into(),
            role: if configured { "join" } else { "not_configured" }.into(),
            gateway_origin: "https://10.0.38.8:22027".into(),
            capabilities: vec!["commands"],
            detail_reason: None,
            service_running: configured,
            host_unit: None,
            gateway_unit: None,
            busy_action: None,
        };
        let ctrl = TrayController {
            backend,
            snapshot: Arc::new(RwLock::new(snap)),
            icons: Arc::new(CachedIcons::build()),
            revision: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            refresh_now: Arc::new(Notify::new()),
            stop: stop.clone(),
            action_in_flight: Arc::new(AtomicBool::new(false)),
        };
        (ctrl, stop)
    }

    #[tokio::test]
    async fn quit_styx_stops_services_before_cancelling_tray() {
        let backend = Arc::new(MockQuitBackend {
            root: std::path::PathBuf::from("/tmp"),
            result: Ok(()),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let (ctrl, stop) = test_controller(backend.clone(), true);
        ctrl.quit_styx(None).await;
        assert_eq!(backend.calls.load(Ordering::Acquire), 1);
        assert!(stop.is_cancelled());
    }

    #[tokio::test]
    async fn quit_styx_keeps_tray_open_with_attention_when_stop_fails() {
        let backend = Arc::new(MockQuitBackend {
            root: std::path::PathBuf::from("/tmp"),
            result: Err("quit_process_exit_unconfirmed".into()),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let (ctrl, stop) = test_controller(backend.clone(), true);
        ctrl.quit_styx(None).await;
        assert_eq!(backend.calls.load(Ordering::Acquire), 1);
        assert!(!stop.is_cancelled());
        let snap = ctrl.snapshot.read().await;
        assert_eq!(snap.visual_state, TrayVisualState::Attention);
        assert_eq!(
            snap.detail_reason.as_deref(),
            Some("quit_process_exit_unconfirmed")
        );
        assert_eq!(snap.busy_action, None);
    }

    #[tokio::test]
    async fn quit_styx_when_unconfigured_exits_tray_without_service_stop() {
        let backend = Arc::new(MockQuitBackend {
            root: std::path::PathBuf::from("/tmp"),
            result: Ok(()),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let (ctrl, stop) = test_controller(backend.clone(), false);
        ctrl.quit_styx(None).await;
        assert_eq!(backend.calls.load(Ordering::Acquire), 0);
        assert!(stop.is_cancelled());
    }

    #[test]
    fn embedded_icon_renders_valid_32x32_argb32_pixmaps_for_all_states() {
        let icons = CachedIcons::build();
        for state in [
            TrayVisualState::Connected,
            TrayVisualState::Connecting,
            TrayVisualState::Stopped,
            TrayVisualState::Attention,
        ] {
            let (w, h, bytes) = icons.for_state(state);
            assert_eq!((w, h), (ICON_SIZE as i32, ICON_SIZE as i32));
            assert_eq!(bytes.len(), ICON_SIZE * ICON_SIZE * 4);
        }
        assert_ne!(
            icons.for_state(TrayVisualState::Connected).2,
            icons.for_state(TrayVisualState::Attention).2
        );
    }

    #[test]
    fn headless_env_without_bus_degrades_gracefully() {
        let headless = DesktopEnv {
            has_dbus_env: false,
            has_runtime_bus: false,
            has_wayland: false,
            has_x11: false,
            has_desktop_env: false,
        };
        assert!(!headless.can_connect_session_bus());
        assert!(!headless.has_graphical_hints());
    }
}
