#[path = "book_lock.rs"]
pub(crate) mod book_lock;

use crate::translations::TranslationRegistry;
use tcp_core::models::ChartEventKind;
use crate::sbom::{inspect_external_components, load_embedded_sbom, ExternalComponentInfo, SbomPackage};
use crate::theme_win11::{configure_win11_fonts, FluentPalette};
use crate::views::about_sbom::render_about_sbom;
use crate::views::icons::country_name;
use crate::views::monitor::{
    render_circuits, render_log, render_relays, render_status, CircuitSortBy,
    CircuitsViewParams, LogViewParams, OnionooFetchState, QuickExitAction,
    RelaysViewParams, ScanMode,
    StatusViewParams, TorHealth,
};
use crate::views::settings::{
    render_settings_page, HsDescLogEntry, OnionAuthDraft, SettingsAction, SettingsViewParams,
};
use crate::views::NavPage;
use crate::widgets::{hamburger_button, nav_rail_item, title_search_button};
use eframe::egui;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc::{self as std_mpsc, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tcp_core::config::{
    AppConfig, ControlAuthMode, FilterTemplateStore, ListsConfig, NodeRole, OnionooRoute,
    RecommendUpdateMode, ServerMode, TorReleaseChannel,
};
use tcp_core::control::{run_control_client, ControlCommand, ControlEvent};
use tcp_core::models::{
    CircuitInfo, RouterFlags, RouterInfo, StreamInfo, TorProcessState, TorVersion, TrafficHistory,
};
use tcp_core::parsers::parse_consensus_file;
use tcp_core::scanner::{scan_relays_tcp, ScanOptions, ScanResult, ScanTarget};
use tcp_core::tools::{
    append_log_line, cleanup_old_logs, log_file_path_for_mode, read_log_tail, evaluate_exit_countries, reset_guards_in_state_file,
    ExitCountryQuality, GeoIpDb,
};
use tcp_core::torrc::generate_torrc;
use tcp_core::version_check::{
    check_online_tor_release, evaluate_against_consensus, VersionCheckResult,
};
use crate::platform::notify::show_notification;
use crate::platform::process::TorProcessHandle;
use crate::platform::profile::{ProfileLock, ProfilePaths};
use crate::platform::theme::{query_system_theme, set_native_menu_theme};
use crate::platform::tor_binary::detect_tor_version;
use crate::platform::SystemTheme;
use tokio::runtime::Runtime;
use tokio::sync::mpsc as tokio_mpsc;
use tray_icon::menu::{CheckMenuItem, IconMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatusKind {
    Disconnected,
    Connecting,
    Connected,
    /// Running, but Tor is dormant (no circuits are built until something connects).
    Dormant,
    Error,
}

impl TrayStatusKind {
    pub fn from_state(state: &TorProcessState, dormant: bool) -> Self {
        match state {
            TorProcessState::Stopped => Self::Disconnected,
            TorProcessState::Starting | TorProcessState::Bootstrapping { .. } => Self::Connecting,
            TorProcessState::Running if dormant => Self::Dormant,
            TorProcessState::Running => Self::Connected,
            TorProcessState::Error(_) => Self::Error,
        }
    }

    /// Its icon: only the frame differs. Source: `docs/ui-design.zh-TW.md` 7.1.
    fn ico(self) -> &'static [u8] {
        match self {
            Self::Disconnected => include_bytes!("../../../assets/tor-off.ico"),
            Self::Connecting => include_bytes!("../../../assets/tor-busy.ico"),
            Self::Connected => include_bytes!("../../../assets/tor-ok.ico"),
            Self::Dormant => include_bytes!("../../../assets/tor-idle.ico"),
            Self::Error => include_bytes!("../../../assets/tor-error.ico"),
        }
    }

    fn tooltip(self) -> &'static str {
        match self {
            Self::Disconnected => crate::i18n::tr("app.tooltip.tor_control_panel_disconnected"),
            Self::Connecting => crate::i18n::tr("app.tooltip.tor_control_panel_connecting"),
            Self::Connected => crate::i18n::tr("app.tooltip.tor_control_panel_connected"),
            Self::Dormant => crate::i18n::tr("app.tooltip.tor_control_panel_dormant"),
            Self::Error => crate::i18n::tr("app.tooltip.tor_control_panel_connection_error"),
        }
    }
}

/// One image of an `.ico` file: its size in pixels and its bytes.
type IcoImage = (u32, &'static [u8]);

/// The images of an `.ico` file.
fn ico_images(ico: &'static [u8]) -> impl Iterator<Item = IcoImage> {
    let count = ico.get(4..6).map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
    (0..count).filter_map(move |i| {
        let entry = ico.get(6 + i * 16..22 + i * 16)?;
        let field = |at: usize| u32::from_le_bytes([entry[at], entry[at + 1], entry[at + 2], entry[at + 3]]) as usize;
        let px = if entry[0] == 0 { 256 } else { u32::from(entry[0]) };
        Some((px, ico.get(field(12)..field(12).checked_add(field(8))?)?))
    })
}

/// The icon of a state for `want` pixels. Images are never scaled: without one of that
/// size it is the nearest, the smaller of two equally near ones.
fn status_icon(status: TrayStatusKind, want: u32) -> Option<IcoImage> {
    ico_images(status.ico()).min_by_key(|(px, _)| (px.abs_diff(want), *px))
}

/// RGBA pixels of an image from `ico_images`.
fn ico_rgba((px, image): IcoImage) -> Option<Vec<u8>> {
    // The decoder reads only the largest image of a file: give it a file with this one.
    let side = (px % 256) as u8;
    let mut file = vec![0, 0, 1, 0, 1, 0, side, side, 0, 0, 1, 0, 32, 0];
    file.extend(u32::try_from(image.len()).ok()?.to_le_bytes());
    file.extend(22u32.to_le_bytes());
    file.extend(image);
    let decoded = image::load_from_memory_with_format(&file, image::ImageFormat::Ico).ok()?.into_rgba8();
    (decoded.dimensions() == (px, px)).then(|| decoded.into_raw())
}

/// The tray icon of a state for `want` pixels.
fn tray_status_icon(status: TrayStatusKind, want: u32) -> Option<Icon> {
    let image = status_icon(status, want)?;
    Icon::from_rgba(ico_rgba(image)?, image.0, image.0).ok()
}

/// The state and the sizes the icons outside the window are shown with.
#[derive(Default)]
struct ShownIcons {
    /// The tooltip is kept as shown: it changes with the language too.
    tray: Option<(TrayStatusKind, u32, &'static str)>,
    window: Option<(TrayStatusKind, (u32, u32))>,
    /// Setting one failed (Explorer restarting, for example): not before this time again.
    retry_at: Option<Instant>,
    /// Failing without a break since then, and whether the log already says so.
    failing: Option<(Instant, bool)>,
}

/// Failing for this long is no Explorer restart: the log says so, once.
const ICONS_FAILING_NOTE: Duration = Duration::from_secs(30);

/// The program's icon as on the taskbar (its frame has the colour of the connection
/// state), drawn pixel for pixel in the size nearest to `side`; the texture is kept until
/// the state or scale changes.
fn paint_app_icon(ui: &egui::Ui, center: egui::Pos2, side: f32, status: TrayStatusKind) {
    let ppp = ui.ctx().pixels_per_point();
    let want = (side * ppp).round().max(1.0) as u32;
    let Some((px, image)) = status_icon(status, want) else { return };
    let id = egui::Id::new("title_app_icon");
    let kept: Option<(TrayStatusKind, u32, egui::TextureHandle)> = ui.ctx().data(|d| d.get_temp(id));
    let tex = match kept {
        Some((s, p, tex)) if s == status && p == px => tex,
        _ => {
            let Some(rgba) = ico_rgba((px, image)) else { return };
            let n = px as usize;
            let img = egui::ColorImage::from_rgba_unmultiplied([n, n], &rgba);
            let tex = ui.ctx().load_texture("title_app_icon", img, egui::TextureOptions::NEAREST);
            ui.ctx().data_mut(|d| d.insert_temp(id, (status, px, tex.clone())));
            tex
        }
    };
    let size = px as f32 / ppp;
    let snap = |v: f32| ((v - size * 0.5) * ppp).round() / ppp;
    let rect = egui::Rect::from_min_size(egui::pos2(snap(center.x), snap(center.y)), egui::Vec2::splat(size));
    let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
    ui.painter().image(tex.id(), rect, uv, egui::Color32::WHITE);
}

const TRAY_ID_SHOW: &str = "tray_show";
/// Connection detail lines in the tray menu (open the main window when clicked).
const TRAY_ID_INFO: &str = "tray_info";
const TRAY_ID_TOGGLE_TOR: &str = "tray_toggle_tor";
const TRAY_ID_NEWNYM: &str = "tray_newnym";
const TRAY_ID_PAGE_STATUS: &str = "tray_page_status";
const TRAY_ID_PAGE_CIRCUITS: &str = "tray_page_circuits";
const TRAY_ID_PAGE_RELAYS: &str = "tray_page_relays";
const TRAY_ID_PAGE_LOG: &str = "tray_page_log";
const TRAY_ID_PAGE_SETTINGS: &str = "tray_page_settings";
const TRAY_ID_EXIT_AUTO: &str = "tray_exit_auto";
const TRAY_ID_EXIT_CC_PREFIX: &str = "tray_exit_cc:";
const TRAY_ID_EXIT: &str = "tray_exit";
/// "Bookmarks" while they are locked: opens the main window and starts unlocking.
const TRAY_ID_BOOKMARKS_UNLOCK: &str = "tray_bm_unlock";
/// A bookmark in the tray menu: the prefix and its index in the list.
const TRAY_ID_BOOKMARK_PREFIX: &str = "tray_bm:";

/// Fewer observed hours than this (7 days) in the last 30 days: the Onionoo uptime
/// baseline is refreshed, at most once a month.
const UPTIME_MIN_OBSERVED_HOURS: usize = 7 * 24;

/// Most log lines kept in memory when the line limit is switched off.
const LOG_HARD_CAP: usize = 100_000;

/// Answer of a decoy lookup: the relays that were wanted, and what Onionoo returned.
type DecoyLookupResult = (Vec<String>, Result<HashMap<String, tcp_core::metrics::OnionooRelayIntel>, String>);

pub struct TcpApp {
    rt: Runtime,
    profile: ProfilePaths,
    _lock: Option<ProfileLock>,
    exe_dir: PathBuf,
    tor_dir: PathBuf,
    pt_dir: PathBuf,
    cfg: AppConfig,
    allow_exit: bool,
    notified_connected: bool,
    bridges_text: String,
    bridge_cache: tcp_core::bridges::BridgeCache,
    i18n: TranslationRegistry,
    bridge_file_status: String,

    sys_theme: SystemTheme,
    palette: FluentPalette,
    last_theme_poll: Instant,
    hwnd_raw: Option<isize>,

    active_page: NavPage,
    sidebar_collapsed: bool,
    /// The pane's form for the window's width, and whether it is open over the content
    /// (narrow windows only).
    nav_mode: crate::shell_layout::NavMode,
    nav_pane_open: bool,
    /// The title bar search is unfolded from its button (narrow windows only).
    title_search_open: bool,
    anim_page: NavPage,
    /// Level shown (page and settings sub-page) and, while it slides out, the one before
    /// it; +1 slides left (to a sub-page), -1 right (to a parent).
    anim_level: (NavPage, Option<crate::views::SettingsSub>),
    level_prev: Option<(NavPage, Option<crate::views::SettingsSub>)>,
    level_dir: f32,
    /// The next level change goes back (slides the other way) whatever the depth.
    level_back: bool,
    /// Page opened from the outbound center, which offers the way back to it.
    outbound_return: Option<crate::views::outbound::Level>,
    page_anim_start: f64,
    tor_state: TorProcessState,
    tor_proc: Option<TorProcessHandle>,
    tor_log_rx: Option<Receiver<String>>,
    ctrl_event_rx: Option<tokio_mpsc::Receiver<ControlEvent>>,
    ctrl_cmd_tx: Option<tokio_mpsc::Sender<ControlCommand>>,

    logs: Vec<String>,
    log_auto_scroll: bool,
    log_level_filter: String,
    /// Execution log view: 0 = all, 1 = Tor, 2 = onion services.
    log_source: usize,
    log_filter: String,
    tor_started_at: Option<Instant>,
    /// Bootstrap progress of the current Tor run (connection assist).
    boot_watch: BootstrapWatch,
    traffic: TrafficHistory,
    traffic_period_secs: usize,
    show_dl_curve: bool,
    show_ul_curve: bool,
    circuits: HashMap<String, CircuitInfo>,
    streams: HashMap<String, StreamInfo>,
    stream_closed_at: HashMap<String, Instant>,
    /// Programs named in the log for sending Tor traffic through Tor.
    refused_sources: crate::live_status::RefusedSources,
    selected_circuit_id: Option<String>,
    circuit_manual_selection: bool,
    circuit_view: crate::views::monitor::CircuitView,
    /// Title bar search of the circuit list.
    circuit_search: String,
    circuit_sort: CircuitSortBy,
    circuits_show_port_with_ip: bool,
    routers: Vec<RouterInfo>,

    relay_search: String,
    relay_role: crate::views::monitor::RelayRoleFilter,
    relay_country_filter: String,
    relay_min_bw_mb: u32,
    relay_flag_fast: bool,
    relay_flag_stable: bool,
    relay_flag_conflux: bool,
    inspected_relay: Option<String>,
    circuit_inspected_relay: Option<String>,
    onionoo_cache: HashMap<String, OnionooFetchState>,
    relay_jump_target_fp: Option<String>,
    pending_jump_country: Option<String>,
    attempted_circuit_scan_fps: HashSet<String>,
    scan_rx: Option<tokio_mpsc::Receiver<ScanResult>>,
    scan_total: usize,
    scan_done: usize,
    scan_label: String,
    last_auto_rotate: Option<Instant>,
    last_full_scan: Option<Instant>,
    last_partial_scan: Option<Instant>,
    partial_scan_cursor: usize,

    version_check: VersionCheckResult,
    version_rx: Option<Receiver<VersionCheckResult>>,
    /// Program update: what the settings page shows, and the running check / download.
    app_update: crate::self_update::UpdateState,
    app_update_rx: Option<Receiver<crate::self_update::UpdateState>>,
    /// The running check was the daily automatic one (notify only when it finds something).
    app_update_auto: bool,
    last_checked_channel: TorReleaseChannel,
    retried_version_check_after_boot: bool,

    onion_draft: OnionAuthDraft,
    template_store: FilterTemplateStore,
    template_name_draft: String,
    selected_template_idx: usize,
    upnp_status: String,
    filter_search: String,
    filter_only_selected: bool,
    last_always_on_top: bool,
    exit_ip: String,
    exit_country: String,
    /// The exits carrying connections now (see `active_exits`).
    active_exits: Vec<crate::views::monitor::ActiveExit>,
    sbom_crates: Vec<SbomPackage>,
    sbom_externals: Vec<ExternalComponentInfo>,
    sbom_search: String,
    sbom_export_status: String,

    tray_icon: Option<TrayIcon>,
    /// Start with Windows as last written to the registry (None: not checked yet), and
    /// whether Task Manager turned the entry off.
    autostart_applied: Option<bool>,
    autostart_blocked: bool,
    /// Started at sign-in: go to the tray (or minimize) once the window exists.
    autostart_hide_pending: bool,
    opened_at: Instant,
    /// Relays page grouping last saved to (or loaded from) the settings.
    relay_list_ui_saved: Option<crate::views::monitor::RelayListUiState>,
    ui_folds_loaded: bool,
    /// Last normal window size and place, and when it was written.
    window_geom: Option<WindowGeometry>,
    window_geom_saved_at: Option<Instant>,
    /// The window is hidden in the tray.
    in_tray: bool,
    /// "Find a setting" query (title bar) and whether its index was built for it.
    settings_query: String,
    settings_index_built: bool,
    shown_icons: ShownIcons,
    tray_rx: std::sync::mpsc::Receiver<MenuEvent>,
    tray_click_rx: std::sync::mpsc::Receiver<()>,
    shared_hwnd: Arc<AtomicIsize>,
    last_tray_restore: Option<Instant>,
    quick_exit_country: Option<String>,
    pending_quick_exit_apply: bool,
    exit_country_qualities: Vec<ExitCountryQuality>,
    last_exit_quality_sig: (usize, usize, usize, bool),
    last_tray_menu_sig: String,
    save_banner: String,
    /// Tor's own status (GETINFO), refreshed every 10 s while connected.
    health: TorHealth,
    health_rx: Option<(GetInfoReplyRx, Instant)>,
    last_health_poll: Option<Instant>,
    /// Outbound lookups made by the panel (status page log).
    /// No local GeoIP database: tor cannot apply country entries, and relay countries
    /// come only from Onionoo data.
    geoip_missing: bool,
    /// Session answer to "look up the public IP via third-party services?" (None = not asked).
    direct_ip_lookup_ok: Option<bool>,
    direct_ip_dialog_open: bool,
    /// Pending automatic self-check retry (tor did not know its address yet).
    self_check_retry_at: Option<Instant>,
    self_check_retries: u8,
    /// Last ORPort reachability state seen (0 none, 1 ok, 2 failed).
    last_reach_sig: u8,
    /// Pending `GETINFO address` for the server self-check, with its start time.
    self_check_addr_rx: Option<(GetInfoReplyRx, Instant)>,
    /// Last known public IPv4 and when it was learned (unix). Kept across restarts so
    /// the server self-check can use it while a freshly restarted tor does not know
    /// its address yet.
    public_ip_cache: Option<(std::net::Ipv4Addr, u64)>,
    /// `GETINFO address` sent after bootstrap to refresh `public_ip_cache`.
    ip_probe_rx: Option<(GetInfoReplyRx, Instant)>,
    /// The running self-check looks the IP up with third-party services.
    self_check_third_party: bool,
    /// Relay scan results kept across restarts.
    scan_cache: tcp_core::scanner::ScanDiskCache,
    scan_cache_dirty: bool,
    /// Last Onionoo background batch (unix), persisted with the Onionoo cache.
    onionoo_last_batch_unix: u64,
    /// Last complete Onionoo relay list (unix time, 0 = never) and its size.
    onionoo_full_unix: u64,
    onionoo_full_bytes: u64,
    /// `Last-Modified` of the last complete list (conditional requests).
    onionoo_last_modified: String,
    /// Relays waiting for the running Onionoo download (shown as "not listed" if it
    /// does not bring them).
    onionoo_pending: HashSet<String>,
    /// The uptime part of the last complete download failed.
    onionoo_uptime_error: Option<String>,
    /// Progress of the running complete download, and when it started.
    onionoo_progress: Option<(std::sync::Arc<tcp_core::metrics::OnionooProgress>, Instant)>,
    /// Bytes received on the network for the last complete list (compressed).
    onionoo_full_wire_bytes: u64,
    /// When the 1-month uptime was last downloaded completely (0 = never).
    onionoo_uptime_unix: u64,
    /// Relay families read from Tor's own directory files, and the running load.
    tor_families: Option<std::sync::Arc<tcp_core::tor_family::TorFamilies>>,
    /// Country weight / AS concentration rankings from the relay data.
    relay_ranking: std::sync::Arc<tcp_core::ranking::RelayRanking>,
    /// Relay uptime recorded from Tor's hourly consensuses.
    uptime_tracker: tcp_core::uptime_tracker::UptimeTracker,
    /// Running decoy lookup for relays missing from every list: (asked relays, answer).
    onionoo_lookup_rx: Option<std_mpsc::Receiver<DecoyLookupResult>>,
    /// Relays waiting for the next decoy lookup (one runs at a time).
    onionoo_lookup_queue: Vec<String>,
    /// When each cached Onionoo entry was fetched (unix), for expiry.
    onionoo_cache_time: HashMap<String, u64>,
    /// "Picks need the relay data" dialog, and the choice waiting for the download.
    onionoo_gate_prompt: Option<crate::views::strategy::OnionooGate>,
    onionoo_gate_pending: Option<crate::views::strategy::OnionooGate>,
    /// The user allowed the download (picks, advanced pages or the rankings): keep
    /// trying until the first complete download is in, even while Tor is not ready.
    onionoo_wanted: bool,
    /// Since when the window has been hidden or minimized (None = on screen), and the
    /// memory trims done since then.
    background_since: Option<Instant>,
    background_trims: u8,
    /// Mirrors whether the window is hidden to the tray / not visible, read by the
    /// `"tray-wake"` daemon thread so background Tor status updates reach the tray icon.
    window_hidden: Arc<AtomicBool>,
    wake_shutdown: Arc<AtomicBool>,
    /// Control-port events drained in the last poll (busy Tor: poll sooner).
    last_ctrl_events: usize,
    tor_families_rx: Option<std_mpsc::Receiver<Result<tcp_core::tor_family::TorFamilies, String>>>,
    /// Last download of newly listed relays: time and relays added.
    onionoo_new_unix: u64,
    onionoo_new_count: usize,
    /// Bytes received by the last incremental update.
    onionoo_new_wire_bytes: u64,
    onionoo_new_bytes: u64,
    /// Last uptime starting-data download: bytes received and unpacked size.
    onionoo_uptime_wire_bytes: u64,
    onionoo_uptime_bytes: u64,
    /// The running download is the uptime starting data.
    onionoo_running_uptime: bool,
    /// Last automatic start of an uptime download (failures wait 10 minutes).
    last_onionoo_uptime_at: Option<Instant>,
    /// Error of the last Onionoo download, shown on the data card.
    onionoo_last_error: Option<String>,
    /// Banner text currently shown as a top toast, and when it appeared (egui time).
    toast_text: String,
    toast_since: f64,
    /// Lists that already hold `{cc}` codes when the user fills in recommendations:
    /// `[(role label, country count)]`; `Some` while the question dialog is open.
    recommend_country_prompt: Option<Vec<(&'static str, usize)>>,
    /// Trade-off text shown before applying a lower-anonymity strategy.
    strategy_confirm: Option<String>,
    /// Warnings, network liveness, guard changes and relay state reported by tor.
    live: crate::live_status::TorLiveStatus,
    /// Passive connection diagnostics, anomaly banner, and speed wizard engine.
    diagnostics: crate::diagnostics::DiagnosticsEngine,
    /// Temporary onion services of this control connection (see `start_ephemeral`).
    ephemeral: Vec<tcp_core::ephemeral::EphemeralService>,
    /// An onion service (saved or temporary) ran during this session.
    onion_seen: bool,
    /// When "New circuit" can be used again (Tor acts on NEWNYM about every 10 s).
    newnym_ready_at: Option<Instant>,
    /// Circuits seen carrying connections (to mark new ones on the traffic chart).
    circs_with_streams: HashSet<String>,
    /// Last dormant state reported by Tor (to mark changes on the traffic chart).
    last_dormant: Option<bool>,
    /// Last time the exits in use were refreshed.
    last_exit_refresh: Option<Instant>,
    ephemeral_rx: Option<tokio_mpsc::Receiver<Result<tcp_core::ephemeral::EphemeralService, String>>>,
    /// Private key of a client made for a temporary service, shown once.
    ephemeral_new_client_key: Option<(String, zeroize::Zeroizing<String>)>,
    /// That key while the service is being published.
    ephemeral_pending_key: Option<zeroize::Zeroizing<String>>,
    /// Counts of the strategy being applied (kept as the applied counts once done).
    strategy_pending_counts: Option<tcp_core::config::StrategyCounts>,
    /// Last system notification per security warning (kind + port), for the repeat interval.
    security_notified: HashMap<String, Instant>,
    port_conflicts: Vec<(String, u16, String)>,
    open_ports_dialog_on_conflict: bool,
    last_ctrl_connect_attempt: Option<Instant>,
    server_check_running: bool,
    server_check_report: Option<tcp_core::tools::ServerSelfCheckReport>,
    server_check_rx: Option<Receiver<tcp_core::tools::ServerSelfCheckReport>>,
    server_reachability: Option<Result<String, String>>,
    last_server_mode_seen: tcp_core::config::ServerMode,
    hs_desc_logs: Vec<HsDescLogEntry>,
    hs_prom_metrics: Option<tcp_core::metrics::HsPrometheusMetrics>,
    hs_prom_last_fetch: Option<Instant>,
    hs_prom_tx: Sender<Result<tcp_core::metrics::HsPrometheusMetrics, String>>,
    hs_prom_rx: Receiver<Result<tcp_core::metrics::HsPrometheusMetrics, String>>,
    hs_prom_error: Option<String>,
    safe_relay_groups: tcp_core::tools::SafeRelayGroups,
    onionoo_batch_running: bool,
    onionoo_batch_tx: Sender<Result<tcp_core::metrics::OnionooFullList, String>>,
    onionoo_batch_rx: Receiver<Result<tcp_core::metrics::OnionooFullList, String>>,
    last_onionoo_batch_at: Option<Instant>,
    /// Built-in bridges fetched from Moat (replaces the compiled-in snapshot).
    builtin_cache: tcp_core::moat::BuiltinBridgesCache,
    moat_view: crate::views::settings::MoatView,
    moat_rx: Option<Receiver<MoatJobResult>>,
    /// The automatic built-in update was considered this session.
    moat_auto_checked: bool,
    fallback_view: crate::views::settings::FallbackView,
    fallback_rx: Option<Receiver<Result<tcp_core::fallback_dirs::FallbackList, String>>>,
    /// The age of the fallback directories was checked after connecting.
    fallback_auto_checked: bool,
    /// Address book icons (host → texture) and their download state.
    bm_icons: HashMap<String, egui::TextureHandle>,
    bm_icon_state: HashMap<String, BmIconState>,
    bm_icon_tx: Sender<(String, Result<(), String>)>,
    bm_icon_rx: Receiver<(String, Result<(), String>)>,
    /// Control port password of this Tor run (never stored unless "fixed").
    session_ctrl_password: zeroize::Zeroizing<String>,
    /// Upstream proxy credentials sent over the control port instead of torrc.
    session_proxy_conf: Option<Vec<(String, String)>>,
    /// Shown once at start: what happened to the secret settings.
    secrets_notice: Option<String>,
    acl_rx: Option<std_mpsc::Receiver<Result<(), String>>>,
    /// The running Tor Browser was started from the address book (with `--allow-remote`).
    tb_started_here: bool,
    /// Primary Tor Browser child process spawned from this panel (when launched fresh).
    tb_child: Option<std::process::Child>,
    /// Exit polling is active only after Tor Browser starts browsing until it closes.
    tb_monitoring: bool,
    /// Rate-limits idle `parent.lock` probes before activating `tb_monitoring`.
    tb_probe_cooldown: Option<Instant>,
    /// Last time Tor Browser liveness was polled while `tb_monitoring` is active.
    tb_last_poll: Option<Instant>,
    /// Open second-level page of General / Network.
    settings_sub: Option<crate::views::SettingsSub>,
    /// The page shown last (to notice leaving the strategy page).
    nav_last: (NavPage, Option<crate::views::SettingsSub>),
    /// Hosts whose icon was asked for by hand (fetched even with auto-download off).
    bm_icon_force: HashSet<String>,
    /// The bridges given to the running Tor (to match its GUARD events).
    active_bridges: Vec<String>,
    /// A bridge in use reached its failure limit: replace it (rate-limited).
    bridge_rotate_due: bool,
    last_bridge_rotation: Option<Instant>,
    /// Site waiting for the "opens outside Tor" confirmation.
    bm_direct_pending: Option<String>,
    /// Master password work in progress (Windows verification, security key, KDF).
    bm_lock_rx: Option<Receiver<book_lock::Outcome>>,
    bm_lock_msg: Option<(String, bool)>,
    /// Last use of the address book (it locks itself after 10 idle minutes).
    bm_last_use: Instant,
    /// Security keys registered for a locked address book.
    bm_lock_keys: Vec<tcp_core::vault::KeyInfo>,
    /// A master password opens the locked address book.
    bm_lock_has_password: bool,
    bm_keys_supported: bool,
    /// ".onion of this site" lookups through Tor: (address, onion or error).
    bm_detect_tx: Sender<(String, Result<Option<String>, String>)>,
    bm_detect_rx: Receiver<(String, Result<Option<String>, String>)>,
    /// Address book status checks: host → status; onion id → (host, started).
    bm_status: HashMap<String, crate::views::bookmarks::BmStatus>,
    bm_hs_pending: HashMap<String, (String, Instant)>,
    /// Host → .onion address announced through Onion-Location.
    bm_onion_hints: HashMap<String, String>,
    bm_probe_tx: Sender<(String, tcp_core::favicon::SiteProbe)>,
    bm_probe_rx: Receiver<(String, tcp_core::favicon::SiteProbe)>,
    bm_onion_tx: Sender<(String, tcp_core::favicon::OnionReach)>,
    bm_onion_rx: Receiver<(String, tcp_core::favicon::OnionReach)>,
    /// Client authorization keys handed to the running tor.
    pushed_auth_ids: HashSet<String>,
    /// Connection assist state.
    assist: AssistState,
    assist_candidates: Vec<tcp_core::moat::MoatSetting>,
    assist_override: Option<Vec<String>>,
    /// Built-in kind of the bridges the assist tries (None: bridges given by Moat).
    assist_kind: Option<String>,
    /// Per-program isolation state last sent on the control connection.
    app_iso_sent: Option<(bool, tcp_core::app_isolation::IsoOptions)>,
    assist_label: String,
    assist_waiting_moat: bool,
    assist_success_prompt: Option<(String, Vec<String>, Option<String>)>,
}

/// Connection assist: when Tor cannot connect, try Moat's recommended bridges in turn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AssistState {
    Idle,
    Querying,
    Trying { idx: usize },
    /// Tried this session (succeeded or exhausted); not started again automatically.
    Finished,
}

/// Bootstrap progress the connection assist watches: the highest percent reached and
/// when it last rose.
#[derive(Clone, Copy)]
struct BootstrapWatch {
    percent: u8,
    since: Instant,
}

/// Bootstrap percent of "handshake with a relay done": the network lets Tor through.
const BOOTSTRAP_HANDSHAKE_DONE: u8 = 15;

impl BootstrapWatch {
    fn new(now: Instant) -> Self {
        Self { percent: 0, since: now }
    }

    fn update(&mut self, percent: u8, now: Instant) {
        if percent > self.percent {
            self.percent = percent;
            self.since = now;
        }
    }

    /// The assist steps in only when Tor has not finished a handshake with any relay
    /// and its progress has stood still for `limit`; a slow download after the
    /// handshake is not a blocked network.
    fn needs_assist(&self, limit: Duration, now: Instant) -> bool {
        self.percent < BOOTSTRAP_HANDSHAKE_DONE && now.saturating_duration_since(self.since) >= limit
    }
}

#[derive(Clone, Copy)]
enum BmIconState {
    Pending,
    /// Failed; retried after a while.
    Failed(Instant),
}

/// Result of a background Moat request.
enum MoatJobResult {
    Builtin(Result<std::collections::BTreeMap<String, Vec<String>>, String>, &'static str),
    Settings(Result<Vec<tcp_core::moat::MoatSetting>, String>, String),
    Map(Result<std::collections::BTreeMap<String, Vec<String>>, String>),
}

/// Start-up note about a file that could not be read; `what` is the text key of its name.
fn broken_file_note(what: &'static str, path: &std::path::Path, reason: &str) -> String {
    let kept = tcp_core::secrets::broken_path(path);
    crate::trf!(
        "app.file.broken",
        what = crate::i18n::tr(what),
        reason = reason,
        kept = kept.file_name().unwrap_or_default().to_string_lossy()
    )
}

impl TcpApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        profile: ProfilePaths,
        lock: Option<ProfileLock>,
        exe_dir: PathBuf,
    ) -> Self {
        configure_win11_fonts(&cc.egui_ctx);
        let sys_theme = query_system_theme();
        set_native_menu_theme(sys_theme.dark_mode);
        let palette = FluentPalette::from_system(sys_theme);
        palette.apply_to_ctx(&cc.egui_ctx);

        let hwnd_raw = extract_hwnd(cc);
        if let Some(h) = hwnd_raw {
            crate::platform::window::apply_backdrop(h, sys_theme.dark_mode);
        }

        let tor_dir = resolve_tor_dir(&exe_dir);
        let pt_dir = resolve_pt_dir(&tor_dir);
        // Secret settings (secrets.dat) are protected with Windows DPAPI.
        tcp_core::secrets::set_codec(tcp_core::secrets::SecretCodec {
            protect: crate::platform::secrets::protect,
            unprotect: crate::platform::secrets::unprotect,
        });
        let first_run = !profile.settings_file.exists();
        let (mut cfg, settings_broken) = AppConfig::load_resilient(&profile.settings_file);
        let saved_language = (!first_run && settings_broken.is_none()).then_some(cfg.general.language.as_str());
        cfg.general.language =
            crate::i18n::startup_language(saved_language, crate::platform::locale::display_language_is_chinese());
        // In use from here on: the messages and the bookmarks made below are in it too.
        let i18n = TranslationRegistry::load(&exe_dir.join("Data").join("Translations"));
        crate::i18n::set_current(i18n.get(&cfg.general.language).adv);
        let secrets_notice = match cfg.secrets_status.clone() {
            tcp_core::secrets::SecretsStatus::Ok => None,
            tcp_core::secrets::SecretsStatus::Unreadable { reason, kept } => Some(crate::trf!(
                "app.secrets.unreadable",
                reason = reason,
                kept = kept.display()
            )),
            tcp_core::secrets::SecretsStatus::Missing => Some(crate::i18n::tr("app.secrets.missing").to_string()),
            tcp_core::secrets::SecretsStatus::ReadFailed { reason } => Some(crate::trf!("app.secrets.read_failed", reason = reason)),
        };
        // A damaged settings file is kept beside the new one and reported.
        let secrets_notice = match (settings_broken, secrets_notice) {
            (Some(reason), prev) => {
                let msg = crate::trf!("app.settings.broken", reason = reason);
                Some(match prev {
                    Some(p) => format!("{msg}\n\n{p}"),
                    None => msg,
                })
            }
            (None, prev) => prev,
        };
        let mut startup_notes: Vec<String> = secrets_notice.into_iter().collect();
        let bridges_text = cfg.network.bridges.join("\n");
        let cache_path = profile.profile_dir.join(tcp_core::profile::BRIDGE_CACHE_FILE);
        let (mut bridge_cache, broken) = tcp_core::bridges::BridgeCache::load_resilient(&cache_path);
        startup_notes.extend(broken.map(|e| broken_file_note("backup.item.bridge_queue", &cache_path, &e)));
        if bridge_cache.ensure_added_timestamps(&cfg.network.bridges) {
            if let Err(e) = bridge_cache.save_atomic(&cache_path) {
                startup_notes.push(crate::trf!("app.save_and_apply_config.save_failed", e = e));
            }
        }

        let tor_exe = tor_dir.join(crate::platform::TOR_EXE_NAME);
        let detected_ver = if tor_exe.exists() {
            detect_tor_version(&tor_exe)
        } else {
            None
        };
        let mut version_check = VersionCheckResult {
            current_version: detected_ver,
            ..Default::default()
        };
        if detected_ver.is_none() {
            version_check.status_message = crate::trf!("app.new.tor_exe_not_found", a0 = tor_dir.display());
        }

        let sbom_crates = load_embedded_sbom();
        let sbom_externals = inspect_external_components(&exe_dir, &tor_dir);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            // The async work is network waiting (control port, scans): two workers are
            // enough, and idle threads cost memory in a program that stays resident.
            .worker_threads(2)
            .build()
            .expect("Failed to build Tokio runtime");

        let tray_icon = build_tray(&[], &cfg.filter.favorite_countries, None);
        let (tray_tx, tray_rx) = std::sync::mpsc::channel::<MenuEvent>();
        let (tray_click_tx, tray_click_rx) = std::sync::mpsc::channel::<()>();
        let shared_hwnd = Arc::new(AtomicIsize::new(hwnd_raw.unwrap_or(0)));
        let tray_ctx = cc.egui_ctx.clone();
        let menu_hwnd = Arc::clone(&shared_hwnd);
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            let needs_show = matches!(
                event.id.as_ref(),
                TRAY_ID_SHOW
                    | TRAY_ID_PAGE_STATUS
                    | TRAY_ID_PAGE_CIRCUITS
                    | TRAY_ID_PAGE_RELAYS
                    | TRAY_ID_PAGE_LOG
                    | TRAY_ID_PAGE_SETTINGS
                    | TRAY_ID_BOOKMARKS_UNLOCK
            );
            let _ = tray_tx.send(event);
            let hwnd = resolve_tray_hwnd(&menu_hwnd);
            if needs_show {
                crate::platform::window::restore_window_from_tray(hwnd);
                tray_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            crate::platform::window::wake_hidden_window(hwnd);
            tray_ctx.request_repaint();
        })));
        let click_hwnd = Arc::clone(&shared_hwnd);
        let click_ctx = cc.egui_ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                let _ = tray_click_tx.send(());
                let hwnd = resolve_tray_hwnd(&click_hwnd);
                crate::platform::window::restore_window_from_tray(hwnd);
                crate::platform::window::wake_hidden_window(hwnd);
                click_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                click_ctx.request_repaint();
            }
        }));
        let window_hidden = Arc::new(AtomicBool::new(false));
        let wake_shutdown = Arc::new(AtomicBool::new(false));
        {
            let wake_ctx = cc.egui_ctx.clone();
            let wake_hwnd = Arc::clone(&shared_hwnd);
            let wake_hidden = Arc::clone(&window_hidden);
            let wake_stop = Arc::clone(&wake_shutdown);
            let _ = std::thread::Builder::new().name("tray-wake".into()).spawn(move || {
                while !wake_stop.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(400));
                    if wake_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let hwnd = resolve_tray_hwnd(&wake_hwnd);
                    if hwnd != 0
                        && (wake_hidden.load(Ordering::Acquire)
                            || !crate::platform::power::window_shown(hwnd))
                    {
                        crate::platform::window::wake_hidden_window(hwnd);
                        wake_ctx.request_repaint();
                    }
                }
            });
        }
        let last_checked_channel = cfg.general.tor_release_channel;
        let templates_path = profile.profile_dir.join(tcp_core::profile::FILTER_TEMPLATES_FILE);
        let (template_store, broken) = FilterTemplateStore::load_resilient(&templates_path);
        startup_notes.extend(broken.map(|e| broken_file_note("backup.item.filter_templates", &templates_path, &e)));
        if !cfg.general.log_write_file {
            cfg.general.log_auto_clear_on_start = true;
        } else {
            let _ = cleanup_old_logs(&profile.profile_dir, cfg.general.log_auto_delete_hours);
        }
        let panel_log = log_file_path_for_mode(&profile.profile_dir, cfg.general.log_split_mode);
        let initial_logs: Vec<String> = if !cfg.general.log_write_file {
            Vec::new()
        } else if cfg.general.log_auto_clear_on_start {
            let _ = std::fs::remove_file(&panel_log);
            Vec::new()
        } else {
            read_log_tail(&panel_log, cfg.general.max_log_lines.max(200))
        };

        let (hs_prom_tx, hs_prom_rx) = std_mpsc::channel();
        let (onionoo_batch_tx, onionoo_batch_rx) = std_mpsc::channel();
        let (bm_icon_tx, bm_icon_rx) = std_mpsc::channel();
        let (bm_probe_tx, bm_probe_rx) = std_mpsc::channel();
        let (bm_detect_tx, bm_detect_rx) = std_mpsc::channel();
        let (bm_onion_tx, bm_onion_rx) = std_mpsc::channel();
        let last_server_mode_seen = cfg.server.mode;
        let mut app = Self {
            rt,
            profile,
            _lock: lock,
            exe_dir,
            tor_dir,
            pt_dir,
            cfg,
            allow_exit: false,
            notified_connected: false,
            bridges_text,
            bridge_cache,
            i18n,
            bridge_file_status: String::new(),
            sys_theme,
            palette,
            last_theme_poll: Instant::now(),
            hwnd_raw,
            active_page: NavPage::Status,
            sidebar_collapsed: false,
            nav_mode: crate::shell_layout::NavMode::Expanded,
            nav_pane_open: false,
            title_search_open: false,
            anim_page: NavPage::Status,
            anim_level: (NavPage::Status, None),
            level_prev: None,
            level_dir: 1.0,
            level_back: false,
            outbound_return: None,
            page_anim_start: 0.0,
            tor_state: TorProcessState::Stopped,
            tor_proc: None,
            tor_log_rx: None,
            ctrl_event_rx: None,
            ctrl_cmd_tx: None,
            logs: initial_logs,
            log_auto_scroll: true,
            log_level_filter: "ALL".to_string(),
            log_source: 0,
            log_filter: String::new(),
            tor_started_at: None,
            boot_watch: BootstrapWatch::new(Instant::now()),
            traffic: TrafficHistory::default(),
            traffic_period_secs: 300,
            show_dl_curve: true,
            show_ul_curve: true,
            circuits: HashMap::new(),
            streams: HashMap::new(),
            stream_closed_at: HashMap::new(),
            refused_sources: Default::default(),
            selected_circuit_id: None,
            circuit_manual_selection: false,
            circuit_view: crate::views::monitor::CircuitView::default(),
            circuit_search: String::new(),
            circuit_sort: CircuitSortBy::Id,
            circuits_show_port_with_ip: true,
            routers: Vec::new(),
            relay_search: String::new(),
            relay_role: crate::views::monitor::RelayRoleFilter::All,
            relay_country_filter: "ALL".to_string(),
            relay_min_bw_mb: 0,
            relay_flag_fast: false,
            relay_flag_stable: false,
            relay_flag_conflux: false,
            inspected_relay: None,
            circuit_inspected_relay: None,
            onionoo_cache: HashMap::new(),
            relay_jump_target_fp: None,
            pending_jump_country: None,
            attempted_circuit_scan_fps: HashSet::new(),
            scan_rx: None,
            scan_total: 0,
            scan_done: 0,
            scan_label: String::new(),
            last_auto_rotate: None,
            last_full_scan: None,
            last_partial_scan: None,
            partial_scan_cursor: 0,
            version_check,
            version_rx: None,
            app_update: crate::self_update::UpdateState::Idle,
            app_update_rx: None,
            app_update_auto: false,
            last_checked_channel,
            retried_version_check_after_boot: false,
            onion_draft: OnionAuthDraft::default(),
            template_store,
            template_name_draft: String::new(),
            selected_template_idx: 0,
            upnp_status: String::new(),
            filter_search: String::new(),
            filter_only_selected: false,
            last_always_on_top: false,
            exit_ip: String::new(),
            exit_country: String::new(),
            active_exits: Vec::new(),
            sbom_crates,
            sbom_externals,
            sbom_search: String::new(),
            sbom_export_status: String::new(),
            tray_icon,
            autostart_applied: None,
            relay_list_ui_saved: None,
            ui_folds_loaded: false,
            window_geom: None,
            window_geom_saved_at: None,
            in_tray: false,
            settings_query: String::new(),
            settings_index_built: false,
            autostart_blocked: false,
            opened_at: Instant::now(),
            autostart_hide_pending: std::env::args().any(|a| a == crate::platform::autostart::AUTOSTART_ARG),
            shown_icons: ShownIcons::default(),
            tray_rx,
            tray_click_rx,
            shared_hwnd,
            last_tray_restore: None,
            quick_exit_country: None,
            pending_quick_exit_apply: false,
            exit_country_qualities: Vec::new(),
            last_exit_quality_sig: (0, 0, 0, false),
            last_tray_menu_sig: String::new(),
            save_banner: String::new(),
            health: TorHealth::default(),
            health_rx: None,
            last_health_poll: None,
            geoip_missing: false,
            direct_ip_lookup_ok: None,
            direct_ip_dialog_open: false,
            self_check_retry_at: None,
            self_check_retries: 0,
            last_reach_sig: 0,
            self_check_addr_rx: None,
            public_ip_cache: None,
            ip_probe_rx: None,
            self_check_third_party: false,
            scan_cache: Default::default(),
            scan_cache_dirty: false,
            onionoo_last_batch_unix: 0,
            onionoo_full_unix: 0,
            onionoo_full_bytes: 0,
            onionoo_last_modified: String::new(),
            onionoo_pending: HashSet::new(),
            onionoo_uptime_error: None,
            onionoo_progress: None,
            onionoo_full_wire_bytes: 0,
            onionoo_uptime_unix: 0,
            tor_families: None,
            relay_ranking: Default::default(),
            uptime_tracker: Default::default(),
            onionoo_lookup_rx: None,
            onionoo_lookup_queue: Vec::new(),
            onionoo_cache_time: HashMap::new(),
            onionoo_gate_prompt: None,
            onionoo_gate_pending: None,
            onionoo_wanted: false,
            background_since: None,
            background_trims: 0,
            window_hidden,
            wake_shutdown,
            last_ctrl_events: 0,
            tor_families_rx: None,
            onionoo_new_unix: 0,
            onionoo_new_count: 0,
            onionoo_new_wire_bytes: 0,
            onionoo_new_bytes: 0,
            onionoo_uptime_wire_bytes: 0,
            onionoo_uptime_bytes: 0,
            onionoo_running_uptime: false,
            last_onionoo_uptime_at: None,
            onionoo_last_error: None,
            toast_text: String::new(),
            toast_since: 0.0,
            recommend_country_prompt: None,
            strategy_confirm: None,
            live: Default::default(),
            diagnostics: Default::default(),
            ephemeral: Vec::new(),
            onion_seen: false,
            newnym_ready_at: None,
            circs_with_streams: HashSet::new(),
            last_dormant: None,
            last_exit_refresh: None,
            ephemeral_rx: None,
            ephemeral_new_client_key: None,
            ephemeral_pending_key: None,
            strategy_pending_counts: None,
            security_notified: HashMap::new(),
            port_conflicts: Vec::new(),
            open_ports_dialog_on_conflict: false,
            last_ctrl_connect_attempt: None,
            server_check_running: false,
            server_check_report: None,
            server_check_rx: None,
            server_reachability: None,
            last_server_mode_seen,
            hs_desc_logs: Vec::new(),
            hs_prom_metrics: None,
            hs_prom_last_fetch: None,
            hs_prom_tx,
            hs_prom_rx,
            hs_prom_error: None,
            safe_relay_groups: tcp_core::tools::SafeRelayGroups::default(),
            onionoo_batch_running: false,
            onionoo_batch_tx,
            onionoo_batch_rx,
            last_onionoo_batch_at: None,
            builtin_cache: tcp_core::moat::BuiltinBridgesCache::default(),
            moat_view: crate::views::settings::MoatView::default(),
            moat_rx: None,
            moat_auto_checked: false,
            fallback_view: crate::views::settings::FallbackView::default(),
            fallback_rx: None,
            fallback_auto_checked: false,
            bm_icons: HashMap::new(),
            bm_icon_state: HashMap::new(),
            bm_icon_tx,
            bm_icon_rx,
            session_ctrl_password: zeroize::Zeroizing::new(String::new()),
            session_proxy_conf: None,
            secrets_notice: (!startup_notes.is_empty()).then(|| startup_notes.join("\n\n")),
            acl_rx: None,
            tb_started_here: false,
            tb_child: None,
            tb_monitoring: false,
            tb_probe_cooldown: None,
            tb_last_poll: None,
            settings_sub: None,
            nav_last: (NavPage::Status, None),
            bm_icon_force: HashSet::new(),
            active_bridges: Vec::new(),
            bridge_rotate_due: false,
            last_bridge_rotation: None,
            bm_direct_pending: None,
            bm_lock_rx: None,
            bm_lock_msg: None,
            bm_last_use: Instant::now(),
            bm_lock_keys: Vec::new(),
            bm_lock_has_password: true,
            bm_keys_supported: false,
            bm_detect_tx,
            bm_detect_rx,
            bm_status: HashMap::new(),
            bm_hs_pending: HashMap::new(),
            bm_onion_hints: HashMap::new(),
            bm_probe_tx,
            bm_probe_rx,
            bm_onion_tx,
            bm_onion_rx,
            pushed_auth_ids: HashSet::new(),
            assist: AssistState::Idle,
            assist_candidates: Vec::new(),
            assist_override: None,
            assist_kind: None,
            app_iso_sent: None,
            assist_label: String::new(),
            assist_waiting_moat: false,
            assist_success_prompt: None,
        };
        app.restrict_profile_acl();
        app.init_book_lock();
        app.seed_official_bookmarks();

        app.builtin_cache = tcp_core::moat::BuiltinBridgesCache::load(&app.builtin_cache_path());
        app.fallback_view.cache = tcp_core::fallback_dirs::FallbackCache::load(&app.fallback_cache_path());
        app.load_scan_cache();
        app.public_ip_cache = load_public_ip_cache(&app.public_ip_cache_path());
        app.uptime_tracker = tcp_core::uptime_tracker::UptimeTracker::load(&app.uptime_tracker_path());
        app.try_load_consensus();
        app.refresh_exit_country_qualities();
        app.load_onionoo_disk_cache();
        // Strategy edits that were never applied are not kept across restarts.
        app.cfg.strategy.revert_unapplied();
        app.recompute_safe_relay_groups(false);
        app.rebuild_tray_menu_if_needed();
        if app.cfg.general.check_tor_updates_on_start {
            // Opt-in only (user accepted the risk notice): direct HTTPS request.
            app.trigger_online_version_check(&cc.egui_ctx, false);
        }
        let resumed = crate::display_reset::resumed();
        if resumed.is_some() {
            app.push_log(crate::i18n::tr("app.display_reset").to_string());
        }
        // After a display reset Tor goes on as it was, whatever the setting for a normal start.
        if resumed.map_or(app.cfg.general.auto_connect_on_start, |r| r.start_tor) {
            app.start_tor();
        }
        app
    }

    /// Reads the Onionoo cache from disk (at start and after a restore).
    fn load_onionoo_disk_cache(&mut self) {
        let now = tcp_core::clock::unix_now_u64();
        let (disk, status) = tcp_core::metrics::OnionooDiskCache::load_with_status(&self.onionoo_cache_path(), now);
        let msg = match status {
            tcp_core::metrics::CacheLoadStatus::Missing => crate::i18n::tr("app.onionoo.cache_missing").to_string(),
            tcp_core::metrics::CacheLoadStatus::Loaded { kept, expired } => {
                crate::trf!("app.onionoo.cache_loaded", kept = kept, expired = expired)
            }
            tcp_core::metrics::CacheLoadStatus::Unreadable(e) => crate::trf!("app.onionoo.cache_unreadable", e = e),
        };
        self.push_log(format!("[TCP] {msg}"));
        self.onionoo_last_batch_unix = disk.full_unix;
        // Only a complete list counts: older partial lookups are replaced soon.
        self.onionoo_full_unix = if disk.full_unix <= now && now - disk.full_unix < tcp_core::metrics::OnionooDiskCache::MAX_AGE_SECS { disk.full_unix } else { 0 };
        self.onionoo_full_bytes = disk.full_bytes;
        self.onionoo_full_wire_bytes = disk.full_wire_bytes;
        self.onionoo_new_unix = if self.onionoo_full_unix > 0 { disk.incr_unix } else { 0 };
        self.onionoo_new_count = disk.incr_count as usize;
        self.onionoo_new_wire_bytes = disk.incr_wire_bytes;
        self.onionoo_new_bytes = disk.incr_bytes;
        self.onionoo_uptime_wire_bytes = disk.uptime_wire_bytes;
        self.onionoo_uptime_bytes = disk.uptime_bytes;
        // Uptime is kept in the entries; without entries it has to be fetched again.
        self.onionoo_uptime_unix = if disk.entries.is_empty() { 0 } else { disk.uptime_unix };
        self.onionoo_last_modified = disk.full_last_modified.clone();
        for (hex, (fetched, mut intel)) in disk.entries {
            self.onionoo_cache_time.insert(hex.clone(), fetched);
            // Caches from before the local record kept Onionoo's graph as the shown value.
            if intel.uptime_onionoo.is_empty() && !intel.uptime_1_month.is_empty() {
                intel.uptime_onionoo = std::mem::take(&mut intel.uptime_1_month);
            }
            self.onionoo_cache
                .insert(hex, OnionooFetchState::Loaded(Box::new(intel)));
        }
        self.apply_local_uptime();
        self.apply_onionoo_countries();
    }

    /// After a restore: reads again what is kept in memory from the restored files.
    fn reload_restored(&mut self, ctx: &egui::Context, items: &[tcp_core::backup::Item]) {
        use tcp_core::backup::Item;
        for item in items {
            match item {
                Item::FilterTemplates => {
                    self.template_store = FilterTemplateStore::load_or_default(&self.profile.profile_dir.join(tcp_core::profile::FILTER_TEMPLATES_FILE));
                }
                Item::BridgeQueue => self.bridge_cache = tcp_core::bridges::BridgeCache::load(&self.bridge_cache_path()),
                Item::BuiltinBridges => self.builtin_cache = tcp_core::moat::BuiltinBridgesCache::load(&self.builtin_cache_path()),
                Item::NodeDetails => {
                    self.onionoo_cache.clear();
                    self.onionoo_cache_time.clear();
                    self.load_onionoo_disk_cache();
                }
                Item::Consensus => self.try_load_consensus(),
                Item::AddressBook => {
                    // The entries, their icons or the master password may all have changed.
                    self.bm_icons.clear();
                    self.bm_icon_state.clear();
                    self.bm_icon_force.clear();
                    self.bm_status.clear();
                    self.bm_onion_hints.clear();
                    crate::views::bookmarks::forget_ui_state(ctx);
                    self.init_book_lock();
                }
                _ => {}
            }
        }
    }

    fn try_load_consensus(&mut self) {
        let consensus_path = self.profile.tor_data_dir.join("cached-microdesc-consensus");
        if consensus_path.exists() {
            if let Ok(data) = parse_consensus_file(&consensus_path) {
                self.spawn_tor_families_load();
                if let Some(va) = data.valid_after.filter(|t| *t > 0) {
                    let hour = va as u64 / 3600;
                    let fps: Vec<String> = data
                        .routers
                        .iter()
                        .filter_map(|r| tcp_core::metrics::fingerprint_to_hex40(&r.fingerprint))
                        .collect();
                    if self.uptime_tracker.record(hour, fps.iter().map(String::as_str)) {
                        if !self.cfg.general.avoid_disk_writes {
                            let _ = self.uptime_tracker.save(&self.uptime_tracker_path());
                        }
                        self.apply_local_uptime();
                    }
                }
                let mut routers = data.routers;
                let geo4 = self.find_geoip_file("geoip");
                let geo6 = self.find_geoip_file("geoip6");
                self.geoip_missing = geo4.is_none();
                if self.geoip_missing {
                    self.push_log(
                        crate::i18n::tr("app.try_load_consensus.tcp_no_geoip_file_found_relay").to_string(),
                    );
                }
                let geo_db = GeoIpDb::load_from_paths(geo4.as_deref(), geo6.as_deref());
                geo_db.populate_routers(&mut routers);
                self.routers = routers;
                self.apply_onionoo_countries();
                self.apply_scan_cache();
                self.attempted_circuit_scan_fps.clear();
                self.refresh_active_exits();
                self.refresh_exit_country_qualities();
                self.recompute_safe_relay_groups(true);
                self.rebuild_tray_menu_if_needed();
                if self.version_check.current_version.is_none() {
                    let tor_exe = self.tor_dir.join(crate::platform::TOR_EXE_NAME);
                    if tor_exe.exists() {
                        self.version_check.current_version = detect_tor_version(&tor_exe);
                    }
                }
                if let Some(cur) = self.version_check.current_version {
                    let (ok, latest) = evaluate_against_consensus(cur, &data.client_versions);
                    self.version_check.consensus_recommended = ok;
                    self.version_check.latest_consensus_version = latest;
                } else {
                    self.version_check.consensus_recommended = None;
                    self.version_check.latest_consensus_version = None;
                }
                let full_interval =
                    Duration::from_secs(self.cfg.scanner.full_scan_interval_hours.max(1) as u64 * 3600);
                let full_scan_due = self.last_full_scan.is_none_or(|t| t.elapsed() >= full_interval);
                if self.cfg.scanner.auto_scan_new_nodes
                    && full_scan_due
                    && self.scan_rx.is_none()
                    && self.relay_scan_allowed()
                    && (self.cfg.scanner.enable_detect_alive || self.cfg.scanner.enable_ping_measure)
                {
                    let mode = self.configured_scan_mode();
                    self.spawn_scan(
                        mode,
                        self.cfg.scanner.enable_detect_alive,
                        self.cfg.scanner.enable_ping_measure,
                    );
                    let now = Instant::now();
                    self.last_full_scan = Some(now);
                    self.scan_cache.last_full_scan_unix = tcp_core::clock::unix_now_u64();
                    self.last_partial_scan = Some(now);
                }
            }
        }
    }

    /// Fills missing `country_code` entries on consensus routers from loaded Onionoo intel
    /// so maps, country filters, and active exits work even when Tor's local GeoIP file is absent.
    fn apply_onionoo_countries(&mut self) {
        let mut filled = 0usize;
        for r in &mut self.routers {
            if r.country_code.is_empty() {
                if let Some(hex) = tcp_core::metrics::fingerprint_to_hex40(&r.fingerprint) {
                    if let Some(OnionooFetchState::Loaded(intel)) = self.onionoo_cache.get(&hex) {
                        if let Some(cc) = intel.country.as_deref().filter(|c| c.len() == 2 && *c != "??") {
                            r.country_code = cc.to_ascii_lowercase();
                            filled += 1;
                        }
                    }
                }
            }
        }
        if filled > 0 {
            self.refresh_active_exits();
            self.refresh_exit_country_qualities();
            self.rebuild_tray_menu_if_needed();
        }
    }

    fn build_relay_security_intel_map(&self) -> HashMap<String, tcp_core::tools::RelaySecurityIntel> {
        let mut map = HashMap::new();
        let as_share: HashMap<&str, f64> =
            self.relay_ranking.by_as.iter().map(|r| (r.key.as_str(), r.weight)).collect();
        for (hex, state) in &self.onionoo_cache {
            if let OnionooFetchState::Loaded(intel) = state {
                let uptime_1m_pct = if intel.uptime_1_month.is_empty() {
                    None
                } else {
                    let avg = intel.uptime_1_month.iter().copied().sum::<f32>()
                        / (intel.uptime_1_month.len() as f32);
                    Some(avg * 100.0)
                };
                let family_key = intel.family_key.clone();
                let as_weight = intel.as_number.as_deref().and_then(|a| as_share.get(a).copied());
                map.insert(
                    hex.clone(),
                    tcp_core::tools::RelaySecurityIntel {
                        as_number: intel.as_number.clone(),
                        as_name: intel.as_name.clone(),
                        family_key,
                        uptime_1m_pct,
                        recommended_version: intel.recommended_version,
                        as_weight,
                    },
                );
            }
        }
        map
    }

    fn recompute_safe_relay_groups(&mut self, auto_apply: bool) {
        if self.routers.is_empty() {
            self.safe_relay_groups = tcp_core::tools::SafeRelayGroups::default();
            return;
        }
        {
            let refs: HashMap<String, &tcp_core::metrics::OnionooRelayIntel> = self
                .onionoo_cache
                .iter()
                .filter_map(|(k, st)| match st {
                    OnionooFetchState::Loaded(i) => Some((k.clone(), &**i)),
                    _ => None,
                })
                .collect();
            self.relay_ranking = std::sync::Arc::new(tcp_core::ranking::build(&self.routers, &refs));
        }
        // After the ranking: each relay carries its AS's network share.
        let intel_map = self.build_relay_security_intel_map();
        let (scanner, lists) = self.recommendation_inputs();
        let groups = tcp_core::tools::build_safe_relay_groups(&self.routers, &scanner, &lists, &intel_map);
        self.safe_relay_groups = groups;
        if auto_apply {
            self.maybe_auto_update_recommendations();
        }
    }

    /// Automatic recommendation update (mode "Auto"), at most once per configured interval.
    fn maybe_auto_update_recommendations(&mut self) {
        if self.cfg.scanner.recommend_update != RecommendUpdateMode::Auto {
            return;
        }
        let now = tcp_core::clock::unix_now_u64();
        let interval = self.cfg.scanner.recommend_update_interval_hours.max(1) as u64 * 3600;
        let last = self.cfg.lists.recommend.last_update_unix;
        if last != 0 && now.saturating_sub(last) < interval {
            return;
        }
        self.update_recommendations(false);
    }

    /// Replaces the recommender's own entries in the entry / middle / exit lists with the
    /// current recommendation. Entries added or removed by hand are left alone.
    /// Recommender inputs. While a node-selection strategy that narrows relays is in
    /// charge (advanced mode off), recommendations follow the strategy's scope instead of
    /// the `{cc}` codes in the lists (which a "within scope" strategy removes).
    fn recommendation_inputs(&self) -> (tcp_core::config::ScannerConfig, ListsConfig) {
        use tcp_core::config::StrategyRefine;
        let st = &self.cfg.strategy;
        if st.advanced_mode || !st.applied || st.refine == StrategyRefine::None {
            return (self.cfg.scanner.clone(), self.cfg.lists.clone());
        }
        crate::views::strategy::strategy_reco_inputs(&self.cfg, &self.routers)
    }

    /// "Apply strategy": confirm first when anonymity drops below the highest level.
    /// Handles the node data card (scans, guard and DNS maintenance, Onionoo update).
    fn handle_node_measure(&mut self, a: crate::views::monitor::NodeMeasureActions, _ctx: &egui::Context) {

        if let Some(mode) = a.scan_mode {
            self.spawn_scan(
                mode,
                self.cfg.scanner.enable_detect_alive,
                self.cfg.scanner.enable_ping_measure,
            );
        }
        if a.ping_now {
            if self.cfg.scanner.enable_ping_measure {
                self.spawn_scan(ScanMode::InUse, false, true);
            } else {
                self.save_banner = crate::i18n::tr("app.page_contents.enable_ping_measurement_off_turn_under").to_string();
            }
        }
        if a.alive_now {
            if self.cfg.scanner.enable_detect_alive {
                self.spawn_scan(ScanMode::InUse, true, false);
            } else {
                self.save_banner = crate::i18n::tr("app.page_contents.enable_live_relay_detection_off_turn").to_string();
            }
        }
        if a.stop_scan {
            self.scan_rx = None;
            self.push_log(crate::i18n::tr("app.page_contents.tcp_background_relay_scan_stopped").to_string());
        }
        if let Some(kind) = a.reset_guards_kind {
            // The state file only (takes effect while Tor is stopped); DROPGUARDS would drop
            // the current guards whatever `kind` is.
            let state_file = self.profile.tor_data_dir.join("state");
            match reset_guards_in_state_file(&state_file, kind) {
                Ok(removed) => {
                    let msg = crate::trf!("app.page_contents.reset_entries", a0 = kind.label(), removed = removed);
                    self.push_log(format!("[TCP] {msg}"));
                }
                Err(e) => {
                    self.push_log(crate::trf!("app.page_contents.tcp_guard_reset_failed", e = e));
                }
            }
        }
        if a.clear_dns {
            if let Some(tx) = &self.ctrl_cmd_tx {
                let _ = tx.try_send(ControlCommand::ClearDnsCache);
                self.push_log(crate::i18n::tr("app.page_contents.tcp_dns_cache_clear_requested_cleardnscache").to_string());
            }
        }
        if a.drop_timeouts {
            if let Some(tx) = &self.ctrl_cmd_tx {
                let _ = tx.try_send(ControlCommand::DropTimeouts);
                self.push_log(crate::i18n::tr("maint.drop_timeouts_log").to_string());
            }
        }
        if a.drop_guards {
            if let Some(tx) = &self.ctrl_cmd_tx {
                let _ = tx.try_send(ControlCommand::DropGuards);
                self.push_log(crate::i18n::tr("app.page_contents.tcp_guard_reset_requested_dropguards").to_string());
            }
        }
        if a.clear_ping_cache {
            for r in &mut self.routers {
                r.ping_ms = None;
                r.port_alive = None;
            }
            self.attempted_circuit_scan_fps.clear();
            self.push_log(crate::i18n::tr("app.page_contents.tcp_relay_ping_liveness_cache_cleared").to_string());
        }
    }

    fn request_strategy_apply(&mut self, ctx: &egui::Context) {
        let pv = crate::views::strategy::preview(ctx, &self.cfg, &self.routers);
        let bridges = self.cfg.network.use_bridges;
        let middle_now = if pv.middle_ccs.is_empty() { pv.middle_total } else { pv.middle_avail };
        let counts = tcp_core::config::StrategyCounts {
            entry: pv.entry_avail,
            middle: middle_now,
            exit: pv.exit_avail,
            level: pv.level,
        };
        self.strategy_pending_counts = Some(counts);
        let (lvl, _) = crate::views::strategy::level_label(pv.level);
        // Compared with what is in effect now: warn only when applying lowers anonymity
        // or the number of usable relays. Without a previous apply: compared with Tor's
        // defaults (every relay usable).
        let body = match self.cfg.strategy.applied_counts.filter(|_| self.cfg.strategy.applied) {
            Some(prev) => {
                let lower = pv.level > prev.level
                    || (!bridges && counts.entry < prev.entry)
                    || counts.exit < prev.exit
                    || counts.middle < prev.middle;
                if !lower {
                    self.apply_node_strategy();
                    return;
                }
                let entry = if bridges {
                    crate::i18n::tr("strategy.confirm.entry_bridges").to_string()
                } else {
                    crate::trf!("strategy.confirm.entry_change", from = prev.entry, to = counts.entry)
                };
                let middle = if counts.middle == prev.middle {
                    String::new()
                } else {
                    format!("\n{}", crate::trf!("strategy.confirm.middle_change", from = prev.middle, to = counts.middle))
                };
                let (prev_lvl, _) = crate::views::strategy::level_label(prev.level);
                crate::trf!(
                    "strategy.confirm.body_change",
                    from_level = prev_lvl,
                    level = lvl,
                    entry = entry,
                    exit_from = prev.exit,
                    exit_to = counts.exit,
                    middle = middle
                )
            }
            None => {
                if pv.level == 0 {
                    self.apply_node_strategy();
                    return;
                }
                let entry = if bridges {
                    crate::i18n::tr("strategy.confirm.entry_bridges").to_string()
                } else {
                    crate::trf!("strategy.confirm.entry", total = pv.entry_total, avail = pv.entry_avail)
                };
                let middle = if pv.middle_ccs.is_empty() {
                    String::new()
                } else {
                    format!("\n{}", crate::trf!("strategy.confirm.middle", total = pv.middle_total, avail = pv.middle_avail))
                };
                crate::trf!(
                    "strategy.confirm.body",
                    level = lvl,
                    entry = entry,
                    exit_total = pv.exit_total,
                    exit_avail = pv.exit_avail,
                    middle = middle
                )
            }
        };
        self.strategy_confirm = Some(body);
    }

    fn show_strategy_confirm(&mut self, ctx: &egui::Context) {
        let Some(body) = self.strategy_confirm.clone() else {
            return;
        };
        let palette = self.palette;
        if let Some(ok) = crate::widgets::fluent_confirm_dialog(
            ctx,
            &palette,
            egui::Id::new("strategy_confirm_dialog"),
            crate::i18n::tr("strategy.confirm.title"),
            &body,
            crate::i18n::tr("strategy.confirm.apply"),
            crate::i18n::tr("app.recommend_cc_prompt.cancel"),
        ) {
            self.strategy_confirm = None;
            if ok {
                self.apply_node_strategy();
            }
        }
    }

    /// Writes the entry / middle / exit lists for the current strategy in one go, replaces
    /// the country entries of the exclude list (other exclude entries stay) and restarts
    /// Tor to apply them.
    fn apply_node_strategy(&mut self) {
        use tcp_core::config::{StrategyRefine, StrategyScope};
        let st = self.cfg.strategy.clone();
        let needs_consensus = st.refine != StrategyRefine::None
            || !matches!(st.scope, StrategyScope::Any | StrategyScope::Custom);
        if needs_consensus && self.routers.is_empty() {
            self.save_banner = crate::i18n::tr("strategy.no_consensus").to_string();
            return;
        }
        let (e_cc, x_cc) = crate::views::strategy::scope_countries(&st, &self.routers);
        let as_cc = |v: &[String]| v.iter().map(|c| format!("{{{c}}}")).collect::<Vec<_>>();
        {
            let l = &mut self.cfg.lists;
            l.clear_role(NodeRole::Entry);
            l.clear_role(NodeRole::Middle);
            l.clear_role(NodeRole::Exit);
        }
        match st.refine {
            StrategyRefine::None => {
                self.cfg.lists.entry_nodes = as_cc(&e_cc);
                self.cfg.lists.exit_nodes = as_cc(&x_cc);
                self.cfg.scanner.recommend_update = RecommendUpdateMode::Off;
            }
            StrategyRefine::WithinScope | StrategyRefine::GlobalPlusScope => {
                // Mark applied first so recommendation_inputs() follows the strategy.
                self.cfg.strategy.applied = true;
                let adv = self.cfg.strategy.advanced_mode;
                self.cfg.strategy.advanced_mode = false;
                self.recompute_safe_relay_groups(false);
                self.cfg.strategy.advanced_mode = adv;
                let g = self.safe_relay_groups.clone();
                if !self.cfg.network.use_bridges {
                    self.cfg.lists.apply_recommendation(NodeRole::Entry, &g.guard_fps);
                }
                self.cfg.lists.apply_recommendation(NodeRole::Exit, &g.exit_fps);
                if st.refine == StrategyRefine::GlobalPlusScope {
                    self.cfg.lists.entry_nodes.extend(as_cc(&e_cc));
                    self.cfg.lists.exit_nodes.extend(as_cc(&x_cc));
                }
                self.cfg.lists.recommend.last_update_unix = tcp_core::clock::unix_now_u64();
                // Guards should not change behind the user's back: refresh only on request.
                self.cfg.scanner.recommend_update = RecommendUpdateMode::Manual;
            }
        }
        if self.cfg.network.use_bridges {
            self.cfg.lists.entry_nodes.clear();
        }
        let middle = crate::views::strategy::scope_middle(&st);
        let exclude = crate::views::strategy::exclude_list_with_countries(&st, &self.cfg.lists.exclude_nodes);
        let l = &mut self.cfg.lists;
        l.middle_nodes = as_cc(&middle);
        l.exclude_nodes = exclude;
        if !st.exclude_countries.is_empty() {
            l.use_exclude_nodes = true;
        }
        l.use_entry_nodes = !l.entry_nodes.is_empty();
        l.use_middle_nodes = !l.middle_nodes.is_empty();
        l.use_exit_nodes = !l.exit_nodes.is_empty();
        self.cfg.strategy.applied = true;
        self.cfg.strategy.applied_sig = self.cfg.lists.selection_signature();
        self.cfg.strategy.applied_choice = Some(self.cfg.strategy.choice());
        if let Some(c) = self.strategy_pending_counts.take() {
            self.cfg.strategy.applied_counts = Some(c);
        }
        self.recompute_safe_relay_groups(false);
        self.diagnostics.note_strategy_changed(&self.circuits);
        self.push_log(crate::i18n::tr("strategy.applied_log").to_string());
        self.save_and_apply_config();
    }

    /// "Update recommendations" button: if the lists also contain country codes (and the
    /// recommender is not limited to them), ask first, because tor uses the union.
    /// Happy Families: `tor --keygen-family` into `<DataDirectory>\keys` (tor's default
    /// KeyDirectory), then fills in FamilyId.
    fn generate_family_key(&mut self) {
        let name: String = self
            .cfg
            .server
            .nickname
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(19)
            .collect();
        let name = if name.is_empty() { "family".to_string() } else { format!("{name}_family") };
        let key_dir = self.profile.tor_data_dir.join("keys");
        match crate::platform::tor_binary::keygen_family(&self.tor_dir.join(crate::platform::TOR_EXE_NAME), &key_dir, &name) {
            Ok(id) => {
                self.cfg.server.family_id = id;
                self.save_settings();
                let msg = crate::trf!(
                    "app.family_key.generated",
                    file = format!("{name}.secret_family_key"),
                    dir = key_dir.display()
                );
                self.push_log(format!("[TCP] {msg}"));
            }
            Err(e) => {
                let msg = crate::trf!("app.family_key.failed", e = e);
                self.push_log(format!("[TCP] {msg}"));
                self.save_banner = msg;
            }
        }
    }

    /// "Picks need the relay data" dialog: explains the first download and the
    /// updates after it; only on confirmation is the data downloaded and, once it is
    /// in, the choice applied. Cancelling leaves the choice unselected.
    fn show_onionoo_gate_prompt(&mut self, ctx: &egui::Context) {
        let Some(gate) = self.onionoo_gate_prompt else { return };
        let palette = self.palette;
        let mut choice: Option<bool> = None;
        let hours = self.cfg.general.onionoo_update_hours;
        let route = if self.cfg.general.onionoo_route == OnionooRoute::ViaTor {
            crate::i18n::tr("app.onionoo_batch_enrich.via_tor")
        } else {
            crate::i18n::tr("app.onionoo_batch_enrich.direct")
        };
        crate::widgets::fluent_content_dialog(
            ctx,
            &palette,
            egui::Id::new("onionoo_gate_dlg"),
            crate::i18n::tr("gate.title"),
            560.0,
            |ui| {
                ui.add(egui::Label::new(egui::RichText::new(crate::i18n::tr("gate.why")).size(13.0)).wrap());
                ui.add_space(8.0);
                ui.label(egui::RichText::new(crate::i18n::tr("gate.first_title")).strong().size(13.0));
                ui.add(egui::Label::new(egui::RichText::new(crate::trf!("gate.first_body", route = route)).size(12.5)).wrap());
                ui.add_space(8.0);
                ui.label(egui::RichText::new(crate::i18n::tr("gate.later_title")).strong().size(13.0));
                ui.add(egui::Label::new(egui::RichText::new(crate::trf!("gate.later_body", h = hours)).size(12.5)).wrap());
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(egui::RichText::new(crate::i18n::tr("gate.cancel_note")).size(12.0).color(palette.text_secondary))
                        .wrap(),
                );
            },
            |ui| {
                if let Some(c) = crate::views::settings::win11_dialog_footer_buttons(
                    ui,
                    &palette,
                    egui::Id::new("onionoo_gate_ft"),
                    crate::i18n::tr("gate.download"),
                    crate::i18n::tr("gate.cancel"),
                ) {
                    choice = Some(c);
                }
            },
        );
        match choice {
            Some(true) => {
                self.onionoo_gate_prompt = None;
                // The choice takes effect now; its contents fill in when the data is in.
                match gate {
                    crate::views::strategy::OnionooGate::Refine(rf) => self.cfg.strategy.refine = rf,
                    crate::views::strategy::OnionooGate::Advanced => {
                        self.cfg.strategy.advanced_mode = true;
                        self.cfg.lists.use_exclude_exit_nodes = !self.cfg.lists.exclude_exit_nodes.is_empty();
                    }
                    crate::views::strategy::OnionooGate::CountryWeights => self.cfg.filter.show_country_weights = true,
                    crate::views::strategy::OnionooGate::AsGroups => crate::views::monitor::set_relay_group_by_as(ctx),
                }
                self.cfg.general.enable_onionoo_api = true;
                self.save_settings();
                self.onionoo_wanted = true;
                self.onionoo_gate_pending = Some(gate);
                if !self.onionoo_batch_running {
                    // A fresh complete download, uptime baseline included.
                    self.onionoo_uptime_unix = 0;
                    if matches!(self.tor_state, TorProcessState::Running) && self.onionoo_proxy().is_ok() {
                        self.spawn_onionoo_batch_enrich(ctx, true);
                    }
                }
                self.save_banner = if self.onionoo_batch_running {
                    crate::i18n::tr("gate.downloading").to_string()
                } else {
                    crate::i18n::tr("gate.need_tor").to_string()
                };
            }
            Some(false) => self.onionoo_gate_prompt = None,
            None => {}
        }
    }

    /// The download for a gated choice finished: apply it, or report why not.
    fn finish_onionoo_gate(&mut self, ok: bool) {
        if self.onionoo_gate_pending.take().is_none() {
            return;
        }
        if ok && self.onionoo_ready() {
            self.push_log(format!("[TCP] {}", crate::i18n::tr("gate.enabled")));
        } else {
            self.save_banner = crate::i18n::tr("gate.failed").to_string();
        }
    }

    /// Banner and log line after a recompute the user asked for.
    fn announce_recomputed(&mut self) {
        let g = &self.safe_relay_groups;
        let msg = crate::trf!(
            "monitor.relays.recomputed",
            g = g.guard_fps.len(),
            m = g.middle_fps.len(),
            e = g.exit_fps.len()
        );
        self.push_log(format!("[TCP] {msg}"));
    }

    fn request_manual_recommendation_update(&mut self) {
        let strategy_managed = !self.cfg.strategy.advanced_mode && self.cfg.strategy.applied;
        if !strategy_managed && !self.cfg.scanner.auto_select_filter_countries_only {
            let l = &self.cfg.lists;
            let mut with_cc: Vec<(&'static str, usize)> = Vec::new();
            if !self.cfg.network.use_bridges {
                with_cc.push((crate::i18n::tr("app.recommend_cc_prompt.entry"), ListsConfig::countries_in(&l.entry_nodes).len()));
            }
            with_cc.push((crate::i18n::tr("app.recommend_cc_prompt.middle"), ListsConfig::countries_in(&l.middle_nodes).len()));
            with_cc.push((crate::i18n::tr("app.recommend_cc_prompt.exit"), ListsConfig::countries_in(&l.exit_nodes).len()));
            with_cc.retain(|(_, n)| *n > 0);
            if !with_cc.is_empty() {
                self.recommend_country_prompt = Some(with_cc);
                return;
            }
        }
        self.update_recommendations(true);
    }

    fn show_recommend_country_prompt(&mut self, ctx: &egui::Context) {
        let Some(lists) = self.recommend_country_prompt.clone() else {
            return;
        };
        let palette = self.palette;
        let summary = lists
            .iter()
            .map(|(name, n)| crate::trf!("app.recommend_cc_prompt.list_count", list = name, n = n))
            .collect::<Vec<_>>()
            .join(crate::i18n::tr("settings.filter.text"));
        // 0 = remove codes and fill, 1 = keep codes and fill, 2 = cancel
        let mut choice: Option<u8> = None;
        crate::widgets::fluent_content_dialog(
            ctx,
            &palette,
            egui::Id::new("recommend_cc_prompt"),
            crate::i18n::tr("app.recommend_cc_prompt.title"),
            520.0,
            |ui| {
                ui.label(egui::RichText::new(crate::trf!("app.recommend_cc_prompt.lists_have_countries", lists = summary)).size(13.0));
                ui.add_space(6.0);
                ui.label(egui::RichText::new(crate::i18n::tr("app.recommend_cc_prompt.union_explained")).size(13.0));
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(crate::i18n::tr("app.recommend_cc_prompt.choices_explained"))
                        .size(12.5)
                        .color(palette.text_secondary),
                );
            },
            |ui| {
                ui.horizontal(|ui| {
                    if crate::widgets::fluent_primary_button(ui, &palette, egui::Id::new("rcc_remove"), crate::i18n::tr("app.recommend_cc_prompt.remove_and_fill"), 150.0).clicked() {
                        choice = Some(0);
                    }
                    ui.add_space(8.0);
                    if crate::widgets::fluent_button(ui, &palette, egui::Id::new("rcc_keep"), crate::i18n::tr("app.recommend_cc_prompt.keep_and_fill"), 150.0).clicked() {
                        choice = Some(1);
                    }
                    ui.add_space(8.0);
                    if crate::widgets::fluent_button(ui, &palette, egui::Id::new("rcc_cancel"), crate::i18n::tr("app.recommend_cc_prompt.cancel"), 100.0).clicked() {
                        choice = Some(2);
                    }
                });
            },
        );
        let Some(c) = choice else {
            return;
        };
        self.recommend_country_prompt = None;
        if c == 0 {
            let is_cc = |e: &String| !ListsConfig::countries_in(std::slice::from_ref(e)).is_empty();
            if !self.cfg.network.use_bridges {
                self.cfg.lists.entry_nodes.retain(|e| !is_cc(e));
            }
            self.cfg.lists.middle_nodes.retain(|e| !is_cc(e));
            self.cfg.lists.exit_nodes.retain(|e| !is_cc(e));
        }
        if c <= 1 {
            self.update_recommendations(true);
        }
    }

    /// Writes the current picks into the node lists. `manual`: the user asked (the
    /// picks shown are written as they are; nothing is recomputed first).
    fn update_recommendations(&mut self, manual: bool) {
        if self.cfg.scanner.recommend_update == RecommendUpdateMode::Off && !manual {
            return;
        }
        let g = self.safe_relay_groups.clone();
        if g.guard_fps.is_empty() && g.middle_fps.is_empty() && g.exit_fps.is_empty() {
            if manual {
                self.save_banner = crate::i18n::tr("app.update_recommendations.no_relays_match_recommendation_criteria_load").to_string();
            }
            return;
        }
        let mut total = tcp_core::config::RecommendApplyStats::default();
        // A strategy never restricts middle relays.
        let strategy_managed = !self.cfg.strategy.advanced_mode
            && self.cfg.strategy.applied
            && self.cfg.strategy.refine != tcp_core::config::StrategyRefine::None;
        let mut roles: Vec<(NodeRole, &[String])> = if strategy_managed {
            vec![(NodeRole::Exit, &g.exit_fps)]
        } else {
            vec![(NodeRole::Middle, &g.middle_fps), (NodeRole::Exit, &g.exit_fps)]
        };
        if !self.cfg.network.use_bridges {
            roles.insert(0, (NodeRole::Entry, &g.guard_fps));
        }
        for (role, picks) in roles {
            let st = self.cfg.lists.apply_recommendation(role, picks);
            total.added += st.added;
            total.removed += st.removed;
            total.newly_dismissed += st.newly_dismissed;
        }
        self.cfg.lists.recommend.last_update_unix = tcp_core::clock::unix_now_u64();
        if strategy_managed {
            // Refreshed within the strategy, so the lists still match it.
            self.cfg.strategy.applied_sig = self.cfg.lists.selection_signature();
        }
        self.save_settings();
        let msg = crate::trf!("app.update_recommendations.recommendations_updated_added_removed_manually_added", a0 = if manual { "" } else { crate::i18n::tr("app.update_recommendations.automatic") }, a1 = total.added, a2 = total.removed, a3 = if total.newly_dismissed > 0 {
                crate::trf!("app.update_recommendations.recommendations_you_removed_by_hand_remembered", a0 = total.newly_dismissed)
            } else {
                String::new()
            });
        self.push_log(format!("[TCP] {msg}"));
    }

    /// Whether direct TCP scans of public relays are allowed right now (bridges set,
    /// or tried by the connection assist, rule them out).
    fn relay_scan_allowed(&self) -> bool {
        !(self.cfg.network.use_bridges || self.assist_override.is_some()) || self.cfg.scanner.allow_scan_with_bridges
    }

    /// SOCKS proxy URL for Onionoo, `None` for a direct connection, or `Err` when the
    /// lookup must not run now (Tor not connected while "via Tor" is selected).
    fn onionoo_proxy(&self) -> Result<Option<String>, &'static str> {
        match self.cfg.general.onionoo_route {
            OnionooRoute::Direct => Ok(None),
            OnionooRoute::ViaTor => {
                if matches!(self.tor_state, TorProcessState::Running) {
                    Ok(Some(format!("socks5://127.0.0.1:{}", self.cfg.network.socks_port)))
                } else {
                    Err(crate::i18n::tr("app.onionoo_proxy.onionoo_set_query_through_tor_only"))
                }
            }
        }
    }

    fn scan_cache_path(&self) -> PathBuf {
        self.profile.profile_dir.join("scan_cache.json")
    }

    fn public_ip_cache_path(&self) -> PathBuf {
        self.profile.profile_dir.join("public_ip_cache.json")
    }

    /// Scan results stay valid for one full-scan interval.
    fn load_scan_cache(&mut self) {
        let now = tcp_core::clock::unix_now_u64();
        let max_age = self.cfg.scanner.full_scan_interval_hours.max(1) as u64 * 3600;
        self.scan_cache = tcp_core::scanner::ScanDiskCache::load(&self.scan_cache_path(), now, max_age);
        let last = self.scan_cache.last_full_scan_unix;
        if last > 0 && now >= last && now - last < max_age {
            let ago = Instant::now().checked_sub(Duration::from_secs(now - last));
            self.last_full_scan = ago;
            self.last_partial_scan = ago;
        }
    }

    fn apply_scan_cache(&mut self) {
        if self.scan_cache.entries.is_empty() {
            return;
        }
        // Values of entry (guard) relays only: earlier versions also measured middles
        // and exits, and those values mean nothing (they are not read).
        for r in self.routers.iter_mut().filter(|r| r.flags.contains(RouterFlags::GUARD)) {
            if let Some(c) = self.scan_cache.entries.get(&tcp_core::scanner::ScanDiskCache::key(&r.fingerprint)) {
                if r.port_alive.is_none() {
                    r.port_alive = c.alive;
                }
                if r.ping_ms.is_none() {
                    r.ping_ms = c.ping_ms;
                }
            }
        }
    }

    fn save_scan_cache(&mut self) {
        if !self.scan_cache_dirty || self.cfg.general.avoid_disk_writes {
            return;
        }
        // Drop relays that left the consensus.
        if !self.routers.is_empty() {
            let present: std::collections::HashSet<String> = self
                .routers
                .iter()
                .map(|r| tcp_core::scanner::ScanDiskCache::key(&r.fingerprint))
                .collect();
            self.scan_cache.entries.retain(|k, _| present.contains(k));
        }
        if self.scan_cache.save(&self.scan_cache_path()).is_ok() {
            self.scan_cache_dirty = false;
        }
    }

    /// Remembers the public IPv4 for later server self-checks.
    fn remember_public_ip(&mut self, ip: std::net::Ipv4Addr) {
        let now = tcp_core::clock::unix_now_u64();
        self.public_ip_cache = Some((ip, now));
        if !self.cfg.general.avoid_disk_writes {
            let _ = save_public_ip_cache(&self.public_ip_cache_path(), ip, now);
        }
    }

    /// Cached public IPv4 if learned within the last day, with its age in seconds.
    fn fresh_cached_public_ip(&self) -> Option<(std::net::Ipv4Addr, u64)> {
        let now = tcp_core::clock::unix_now_u64();
        self.public_ip_cache
            .filter(|(_, at)| *at <= now && now - *at < 24 * 3600)
            .map(|(ip, at)| (ip, now - at))
    }

    /// After bootstrap: ask the local tor for its public address (no network traffic)
    /// and keep it for the server self-check.
    fn probe_public_ip_from_tor(&mut self) {
        if self.ip_probe_rx.is_some() {
            return;
        }
        if let Some(tx) = self.ctrl_cmd_tx.clone() {
            let (rtx, rrx) = tokio_mpsc::channel(1);
            if tx.try_send(ControlCommand::GetInfo(vec!["address".to_string()], rtx)).is_ok() {
                self.ip_probe_rx = Some((rrx, Instant::now()));
            }
        }
    }

    fn poll_public_ip_probe(&mut self) {
        let Some((rx, started)) = self.ip_probe_rx.as_mut() else {
            return;
        };
        let got = match rx.try_recv() {
            Ok(pairs) => pairs
                .into_iter()
                .find(|(k, _)| k == "address")
                .and_then(|(_, v)| v.trim().parse::<std::net::Ipv4Addr>().ok()),
            Err(tokio_mpsc::error::TryRecvError::Empty) if started.elapsed() < Duration::from_secs(4) => return,
            Err(_) => None,
        };
        self.ip_probe_rx = None;
        if let Some(ip) = got {
            self.remember_public_ip(ip);
        }
    }

    fn onionoo_cache_path(&self) -> PathBuf {
        self.profile.profile_dir.join(tcp_core::profile::ONIONOO_CACHE_FILE)
    }

    fn save_onionoo_disk_cache(&mut self) {
        if self.cfg.general.avoid_disk_writes {
            return;
        }
        let t = self.onionoo_full_unix;
        let mut disk = tcp_core::metrics::OnionooDiskCache {
            last_batch_unix: self.onionoo_last_batch_unix,
            full_unix: t,
            full_bytes: self.onionoo_full_bytes,
            full_last_modified: self.onionoo_last_modified.clone(),
            full_wire_bytes: self.onionoo_full_wire_bytes,
            uptime_unix: self.onionoo_uptime_unix,
            incr_unix: self.onionoo_new_unix,
            incr_count: self.onionoo_new_count as u64,
            incr_wire_bytes: self.onionoo_new_wire_bytes,
            incr_bytes: self.onionoo_new_bytes,
            uptime_wire_bytes: self.onionoo_uptime_wire_bytes,
            uptime_bytes: self.onionoo_uptime_bytes,
            ..Default::default()
        };
        for (hex, state) in &self.onionoo_cache {
            if let OnionooFetchState::Loaded(intel) = state {
                let fetched = self.onionoo_cache_time.get(hex).copied().unwrap_or(t);
                disk.entries.insert(hex.clone(), (fetched, (**intel).clone()));
            }
        }
        if let Err(e) = disk.save(&self.onionoo_cache_path()) {
            self.push_log(crate::trf!("app.onionoo.cache_save_failed", e = e));
        }
    }

    fn uptime_tracker_path(&self) -> PathBuf {
        self.profile.profile_dir.join("relay_uptime.json")
    }

    /// Hours of the last 30 days for which a consensus was recorded.
    fn uptime_observed_hours(&self) -> usize {
        let now_hour = tcp_core::clock::unix_now_u64() / 3600;
        self.uptime_tracker.observed_hours(now_hour)
    }

    /// Shown uptime = local record, with the Onionoo baseline for unobserved days.
    fn apply_local_uptime(&mut self) {
        let now = tcp_core::clock::unix_now_u64();
        let base_end = self.onionoo_uptime_unix;
        for (hex, st) in self.onionoo_cache.iter_mut() {
            if let OnionooFetchState::Loaded(intel) = st {
                intel.uptime_1_month = self.uptime_tracker.month_series(hex, now, &intel.uptime_onionoo, base_end);
            }
        }
    }

    /// Relays missing from the complete list and from the newly listed ones: one
    /// lookup naming them together with random decoys (three times as many, at least
    /// 12), in random order, so the request does not show which relay was wanted.
    fn spawn_onionoo_decoy_lookup(&mut self, ctx: &egui::Context, wanted: Vec<String>) {
        if wanted.is_empty() {
            return;
        }
        if self.onionoo_lookup_rx.is_some() {
            for hex in wanted {
                if !self.onionoo_lookup_queue.contains(&hex) {
                    self.onionoo_cache.insert(hex.clone(), OnionooFetchState::Loading);
                    self.onionoo_lookup_queue.push(hex);
                }
            }
            return;
        }
        let proxy = match self.onionoo_proxy() {
            Ok(p) => p,
            Err(msg) => {
                for hex in wanted {
                    self.onionoo_cache.insert(hex, OnionooFetchState::Error(msg.to_string()));
                }
                return;
            }
        };
        let pool: Vec<String> = self
            .routers
            .iter()
            .filter_map(|r| tcp_core::metrics::fingerprint_to_hex40(&r.fingerprint))
            .collect();
        let ask = tcp_core::metrics::mix_with_decoys(&wanted, pool);
        let route = if proxy.is_some() { crate::i18n::tr("app.onionoo_batch_enrich.via_tor") } else { crate::i18n::tr("app.onionoo_batch_enrich.direct") };
        self.log_query(
            crate::i18n::tr("app.onionoo_batch_enrich.onionoo_relay_data"),
            &crate::trf!("app.onionoo_batch_enrich.onionoo_torproject_org_relays_random_ones", a0 = ask.len()),
            route,
        );
        self.push_log(crate::trf!("app.onionoo.log_decoy_lookup", route = route, n = ask.len(), d = ask.len() - wanted.len()));
        for hex in &wanted {
            self.onionoo_cache.insert(hex.clone(), OnionooFetchState::Loading);
        }
        let with_family = !self.tor_families.as_ref().is_some_and(|f| f.usable());
        let (tx, rx) = std_mpsc::channel();
        self.onionoo_lookup_rx = Some(rx);
        let rctx = ctx.clone();
        std::thread::spawn(move || {
            let res = tcp_core::metrics::fetch_onionoo_lookup(&ask, proxy.as_deref(), with_family);
            let _ = tx.send((wanted, res));
            rctx.request_repaint();
        });
    }

    /// Takes the decoy lookup's answer: every relay in it is kept (decoys included,
    /// they are ordinary list entries), the wanted ones not in it are marked missing.
    fn poll_onionoo_decoy_lookup(&mut self) {
        let Some(rx) = self.onionoo_lookup_rx.as_ref() else { return };
        let (wanted, res) = match rx.try_recv() {
            Ok(v) => v,
            Err(std_mpsc::TryRecvError::Empty) => return,
            Err(std_mpsc::TryRecvError::Disconnected) => {
                self.onionoo_lookup_rx = None;
                return;
            }
        };
        self.onionoo_lookup_rx = None;
        match res {
            Ok(found) => {
                let n = found.len();
                let now = tcp_core::clock::unix_now_u64();
                for (hex, mut intel) in found {
                    // Keep the uptime baseline an earlier complete download brought.
                    if let Some(OnionooFetchState::Loaded(prev)) = self.onionoo_cache.get(&hex) {
                        if intel.uptime_onionoo.is_empty() {
                            intel.uptime_onionoo = prev.uptime_onionoo.clone();
                        }
                    }
                    self.onionoo_cache_time.insert(hex.clone(), now);
                    self.onionoo_cache.insert(hex, OnionooFetchState::Loaded(Box::new(intel)));
                }
                for hex in wanted {
                    if !matches!(self.onionoo_cache.get(&hex), Some(OnionooFetchState::Loaded(_))) {
                        self.onionoo_cache.insert(hex, OnionooFetchState::Error(crate::i18n::tr("app.onionoo.not_in_list").to_string()));
                    }
                }
                self.push_log(crate::trf!("app.onionoo.log_decoy_done", n = n));
                self.apply_tor_families();
                self.apply_local_uptime();
                self.apply_onionoo_countries();
                self.save_onionoo_disk_cache();
                self.recompute_safe_relay_groups(false);
            }
            Err(e) => {
                self.push_log(crate::trf!("app.poll_background.onionoo_batch_lookup_failed", err = e));
                for hex in wanted {
                    self.onionoo_cache.insert(hex, OnionooFetchState::Error(e.clone()));
                }
            }
        }
    }

    /// Reads the relay families from Tor's own directory files in the background.
    fn spawn_tor_families_load(&mut self) {
        if self.tor_families_rx.is_some() {
            return;
        }
        let dir = self.profile.tor_data_dir.clone();
        let (tx, rx) = std_mpsc::channel();
        self.tor_families_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(tcp_core::tor_family::load(&dir));
        });
    }

    /// Takes the finished family load.
    fn poll_tor_families(&mut self) {
        let Some(rx) = self.tor_families_rx.as_ref() else { return };
        let res = match rx.try_recv() {
            Ok(r) => r,
            Err(std_mpsc::TryRecvError::Empty) => return,
            Err(std_mpsc::TryRecvError::Disconnected) => {
                self.tor_families_rx = None;
                return;
            }
        };
        self.tor_families_rx = None;
        match res {
            Ok(f) => {
                let was_usable = self.tor_families.as_ref().is_some_and(|x| x.usable());
                if f.usable() && !was_usable {
                    self.push_log(crate::trf!(
                        "app.tor_family.loaded",
                        n = f.relays_with_md,
                        total = f.relays_in_consensus,
                        fam = f.family.values().filter(|x| x.effective > 0).count()
                    ));
                }
                self.tor_families = Some(std::sync::Arc::new(f));
                if self.apply_tor_families() {
                    self.recompute_safe_relay_groups(false);
                }
            }
            Err(_) => {
                // Not downloaded yet (first start): Onionoo's family fields are used.
            }
        }
    }

    /// Puts Tor's own families into the Onionoo entries. Returns whether anything changed.
    fn apply_tor_families(&mut self) -> bool {
        let Some(f) = self.tor_families.clone().filter(|f| f.usable()) else { return false };
        let mut changed = false;
        for (hex, st) in self.onionoo_cache.iter_mut() {
            if let OnionooFetchState::Loaded(intel) = st {
                if !f.covered.contains(hex) {
                    continue;
                }
                let fam = f.family.get(hex).cloned().unwrap_or_default();
                if intel.family_effective != fam.effective || intel.family_alleged != fam.alleged || intel.family_key != fam.key {
                    intel.family_effective = fam.effective;
                    intel.family_alleged = fam.alleged;
                    intel.family_key = fam.key;
                    changed = true;
                }
            }
        }
        changed
    }

    /// Writes the running Onionoo download's retries and finished parts to the log.
    fn log_onionoo_progress_notes(&mut self) {
        use tcp_core::metrics::{OnionooNote, OnionooStage};
        let Some((p, _)) = self.onionoo_progress.as_ref() else { return };
        let pages = p.snapshot().pages;
        for n in p.take_notes() {
            let line = match n {
                OnionooNote::Retry { stage: OnionooStage::Details, attempt, wait_secs, error, .. } => {
                    crate::trf!("app.onionoo.log_retry_details", wait = wait_secs, n = attempt, e = error)
                }
                OnionooNote::Retry { page, attempt, wait_secs, error, .. } => {
                    crate::trf!("app.onionoo.log_retry_uptime", page = page, wait = wait_secs, n = attempt, e = error)
                }
                OnionooNote::DetailsDone { relays, bytes, uptime_next: true } => crate::trf!(
                    "app.onionoo.log_details_done",
                    count = relays,
                    size = crate::views::monitor::format_bytes(bytes)
                ),
                OnionooNote::DetailsDone { relays, bytes, uptime_next: false } => crate::trf!(
                    "app.onionoo.log_details_done_no_uptime",
                    count = relays,
                    size = crate::views::monitor::format_bytes(bytes)
                ),
                OnionooNote::UptimePage { page, relays } => crate::trf!(
                    "app.onionoo.log_uptime_page",
                    page = page,
                    pages = pages.max(page),
                    count = relays
                ),
            };
            self.push_log(line);
        }
    }

    fn onionoo_view(&self) -> crate::views::monitor::OnionooView {
        crate::views::monitor::OnionooView {
            enable: self.cfg.general.enable_onionoo_api,
            running: self.onionoo_batch_running,
            via_tor: self.cfg.general.onionoo_route == OnionooRoute::ViaTor,
            last_update_unix: self.onionoo_full_unix,
            enriched: self.safe_relay_groups.stats.onionoo_enriched_count,
            list_count: self.onionoo_cache.values().filter(|st| matches!(st, OnionooFetchState::Loaded(_))).count(),
            bytes: self.onionoo_full_bytes,
            error: self.onionoo_last_error.clone(),
            uptime_error: self.onionoo_uptime_error.clone(),
            auto_update: self.cfg.general.onionoo_auto_update,
            update_hours: self.cfg.general.onionoo_update_hours,
            new_unix: self.onionoo_new_unix,
            new_count: self.onionoo_new_count,
            new_wire_bytes: self.onionoo_new_wire_bytes,
            new_bytes: self.onionoo_new_bytes,
            full_refresh_days: self.cfg.general.onionoo_full_days,
            running_uptime: self.onionoo_running_uptime,
            uptime_auto: self.cfg.general.onionoo_uptime_auto,
            uptime_wire_bytes: self.onionoo_uptime_wire_bytes,
            uptime_bytes: self.onionoo_uptime_bytes,
            uptime_min_hours: UPTIME_MIN_OBSERVED_HOURS,
            progress: self.onionoo_progress.as_ref().map(|(p, _)| p.snapshot()),
            wire_bytes: self.onionoo_full_wire_bytes,
            uptime_unix: self.onionoo_uptime_unix,
            uptime_observed_hours: self.uptime_observed_hours(),
            in_use: self.onionoo_features_in_use(),
            family_from_tor: self.tor_families.as_ref().filter(|f| f.usable()).map(|f| f.relays_with_md),
            elapsed_secs: self.onionoo_progress.as_ref().map_or(0, |(_, t)| t.elapsed().as_secs()),
        }
    }

    /// Seconds between automatic incremental updates (relays first seen recently).
    fn onionoo_interval_secs(&self) -> u64 {
        u64::from(self.cfg.general.onionoo_update_hours.clamp(6, 24)) * 3600
    }

    /// The automatic Onionoo download is due (stale or never downloaded). Failed
    /// attempts wait 10 minutes before the next try.
    /// Picks (strategy refinement) or the advanced relay pages are in use: only then is
    /// the complete relay list downloaded automatically.
    fn onionoo_features_in_use(&self) -> bool {
        self.cfg.strategy.advanced_mode || self.cfg.strategy.refine != tcp_core::config::StrategyRefine::None
    }

    /// The first complete download (relay list and uptime baseline) is done.
    fn onionoo_ready(&self) -> bool {
        self.onionoo_full_unix > 0 && self.onionoo_uptime_unix > 0
    }

    /// Ready / downloading / missing, as the views show it.
    fn onionoo_data_state(&self) -> crate::views::monitor::OnionooDataState {
        use crate::views::monitor::OnionooDataState;
        if self.onionoo_ready() {
            OnionooDataState::Ready
        } else if self.onionoo_batch_running {
            OnionooDataState::Downloading
        } else if (self.onionoo_wanted || self.onionoo_features_in_use()) && self.onionoo_last_error.is_none() {
            // Allowed but not started yet (Tor not connected): it starts by itself.
            OnionooDataState::Downloading
        } else {
            OnionooDataState::Missing
        }
    }

    /// The complete list is downloaded again only this often (or when there is none):
    /// AS, flags and bandwidth of known relays change slowly.
    fn onionoo_full_due(&self) -> bool {
        let now = tcp_core::clock::unix_now_u64();
        self.onionoo_full_unix == 0
            || now.saturating_sub(self.onionoo_full_unix) >= u64::from(self.cfg.general.onionoo_full_days) * 86_400
    }

    /// The uptime starting data is due again: never downloaded, or (with its automatic
    /// update on) a month old while fewer than UPTIME_MIN_OBSERVED_HOURS were observed.
    /// Downloaded on its own, apart from the relay data.
    fn onionoo_uptime_refresh_due(&self) -> bool {
        let now = tcp_core::clock::unix_now_u64();
        if self.onionoo_uptime_unix == 0 {
            // Never downloaded: only when a feature needs it (picks, advanced features).
            return self.onionoo_features_in_use() || self.onionoo_wanted;
        }
        self.cfg.general.onionoo_uptime_auto
            && self.uptime_observed_hours() < UPTIME_MIN_OBSERVED_HOURS
            && now.saturating_sub(self.onionoo_uptime_unix) >= 30 * 86_400
    }

    /// An automatic update is due: the complete list (see [`Self::onionoo_full_due`]) or,
    /// in between, an incremental one (relays first seen since the last update) every
    /// interval. Failed attempts wait 10 minutes before the next try.
    fn onionoo_update_due(&self) -> bool {
        let now = tcp_core::clock::unix_now_u64();
        let last_any = self.onionoo_full_unix.max(self.onionoo_new_unix);
        // Only after a complete list exists (downloaded by hand, or because the picks or an
        // advanced feature needed it) and with the automatic update switched on.
        self.onionoo_full_unix > 0
            && self.cfg.general.enable_onionoo_api
            && self.cfg.general.onionoo_auto_update
            && (self.onionoo_full_due() || now.saturating_sub(last_any) >= self.onionoo_interval_secs())
            && self.last_onionoo_batch_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(600))
    }

    /// An automatic uptime download is due: after a complete list exists, when the
    /// Onionoo data is in use, at most every 10 minutes after a failed try.
    fn onionoo_uptime_update_due(&self) -> bool {
        self.cfg.general.enable_onionoo_api
            && self.onionoo_full_unix > 0
            && self.onionoo_uptime_refresh_due()
            && self.last_onionoo_uptime_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(600))
    }

    /// Downloads the uptime starting data alone (no relay details).
    fn spawn_onionoo_uptime(&mut self, ctx: &egui::Context, manual: bool) {
        if self.onionoo_full_unix == 0 {
            return;
        }
        self.spawn_onionoo_download(ctx, manual, tcp_core::metrics::OnionooScope::Uptime);
    }

    /// Background Onionoo batch lookup for the recommended relays.
    ///
    /// * Goes through Tor unless the user chose the direct route; skipped while Tor is
    ///   not connected.
    /// * Automatic runs happen at most once per hour (`manual` lowers this to 10 min).
    /// * Half of each batch are random high-bandwidth decoy relays.
    fn spawn_onionoo_batch_enrich(&mut self, ctx: &egui::Context, manual: bool) {
        self.spawn_onionoo_download(ctx, manual, tcp_core::metrics::OnionooScope::All);
    }

    /// Downloads the relays first seen recently (relays missing from the last complete
    /// list). The day range is random and wider than needed, so the request does not
    /// tell when the last complete list was fetched. Far behind: a complete list.
    fn spawn_onionoo_new_relays(&mut self, ctx: &egui::Context) {
        let now = tcp_core::clock::unix_now_u64();
        // Relays first seen since the last update of either kind.
        let since = self.onionoo_full_unix.max(self.onionoo_new_unix);
        let behind_days = (now.saturating_sub(since) / 86_400) as u32 + 1;
        if self.onionoo_full_unix == 0 || behind_days > 14 {
            self.spawn_onionoo_download(ctx, true, tcp_core::metrics::OnionooScope::All);
            return;
        }
        let days = tcp_core::metrics::random_new_relay_days(behind_days);
        self.spawn_onionoo_download(ctx, true, tcp_core::metrics::OnionooScope::FirstSeenDays(days));
    }

    fn spawn_onionoo_download(&mut self, ctx: &egui::Context, manual: bool, scope: tcp_core::metrics::OnionooScope) {
        if !self.cfg.general.enable_onionoo_api || self.onionoo_batch_running || self.routers.is_empty() {
            return;
        }
        let proxy = match self.onionoo_proxy() {
            Ok(p) => p,
            Err(msg) => {
                if manual {
                    self.save_banner = msg.to_string();
                }
                return;
            }
        };
        // The whole relay list in one download: every recommended relay gets AS /
        // family data, and the request says nothing about which relays are used. The
        // uptime starting data is a download of its own.
        use tcp_core::metrics::OnionooScope;
        let uptime_only = scope == OnionooScope::Uptime;
        if uptime_only {
            self.last_onionoo_uptime_at = Some(Instant::now());
            self.onionoo_uptime_error = None;
        } else {
            self.last_onionoo_batch_at = Some(Instant::now());
            self.onionoo_last_batch_unix = tcp_core::clock::unix_now_u64();
            self.onionoo_last_error = None;
        }
        self.onionoo_batch_running = true;
        self.onionoo_running_uptime = uptime_only;
        let route = if proxy.is_some() { crate::i18n::tr("app.onionoo_batch_enrich.via_tor") } else { crate::i18n::tr("app.onionoo_batch_enrich.direct") };
        let target = match scope {
            tcp_core::metrics::OnionooScope::All => crate::i18n::tr("app.onionoo_batch_enrich.full_list").to_string(),
            tcp_core::metrics::OnionooScope::FirstSeenDays(d) => crate::trf!("app.onionoo_batch_enrich.new_relays", d = d),
            tcp_core::metrics::OnionooScope::Uptime => crate::i18n::tr("app.onionoo_batch_enrich.uptime_data").to_string(),
        };
        self.log_query(crate::i18n::tr("app.onionoo_batch_enrich.onionoo_relay_data"), &target, route);
        // Uptime comes from the local record of Tor's consensuses. The large Onionoo
        // uptime document (the starting data) is only part of an uptime download.
        let opts = tcp_core::metrics::OnionooFetchOpts {
            with_uptime: uptime_only,
            with_family: !uptime_only && !self.tor_families.as_ref().is_some_and(|f| f.usable()),
            expected_relays: self.routers.len(),
        };
        let parts = if uptime_only {
            crate::i18n::tr("app.onionoo.parts_uptime")
        } else if opts.with_family {
            crate::i18n::tr("app.onionoo.parts_family")
        } else {
            crate::i18n::tr("app.onionoo.parts_details")
        };
        self.push_log(crate::trf!("app.onionoo.log_start", route = route, target = target, parts = parts));
        let tx = self.onionoo_batch_tx.clone();
        let rctx = ctx.clone();
        // A conditional request only when nothing but the details is wanted: a 304
        // answer skips the whole download, uptime included.
        // Entries from before the probability fields were requested: fetch again.
        let has_probs = self.onionoo_cache.values().any(|st| {
            matches!(st, OnionooFetchState::Loaded(i) if i.middle_probability.is_some())
        });
        let ims = (scope == tcp_core::metrics::OnionooScope::All
            && has_probs
            && self.onionoo_full_unix > 0
            && !self.onionoo_last_modified.is_empty())
        .then(|| self.onionoo_last_modified.clone());
        let progress = std::sync::Arc::new(tcp_core::metrics::OnionooProgress::default());
        self.onionoo_progress = Some((progress.clone(), Instant::now()));
        std::thread::spawn(move || {
            let res = tcp_core::metrics::fetch_onionoo_full_intel(proxy.as_deref(), scope, ims.as_deref(), opts, Some(&progress));
            let _ = tx.send(res);
            rctx.request_repaint();
        });
    }

    /// Starts an online Tor release check.
    ///
    /// `via_tor = true` routes the HTTPS requests (and their DNS lookups) through the
    /// running tor's SocksPort, so network observers cannot see a direct connection to
    /// torproject.org. `false` connects directly and is only used for the opt-in
    /// "check on startup" setting or an explicit manual check while Tor is stopped.
    fn trigger_online_version_check(&mut self, ctx: &egui::Context, via_tor: bool) {
        if self.version_check.current_version.is_none() {
            let tor_exe = self.tor_dir.join(crate::platform::TOR_EXE_NAME);
            if tor_exe.exists() {
                self.version_check.current_version = detect_tor_version(&tor_exe);
            }
        }
        let cur = self.version_check.current_version;
        let channel = self.cfg.general.tor_release_channel;
        self.last_checked_channel = channel;
        self.version_check.channel = channel;
        self.version_check.status_message = if via_tor {
            crate::i18n::tr("app.trigger_online_version_check.checking_latest_tor_release_via_tor").to_string()
        } else {
            crate::i18n::tr("app.trigger_online_version_check.checking_latest_tor_release_over_direct").to_string()
        };
        let proxy = via_tor.then(|| format!("socks5://127.0.0.1:{}", self.cfg.network.socks_port));
        self.log_query(
            crate::i18n::tr("app.trigger_online_version_check.check_tor_updates"),
            if via_tor { crate::i18n::tr("app.trigger_online_version_check.dist_www_torproject_org_onion_first") } else { crate::i18n::tr("app.trigger_online_version_check.dist_torproject_org_www_torproject_org") },
            if via_tor { crate::i18n::tr("app.onionoo_batch_enrich.via_tor") } else { crate::i18n::tr("app.onionoo_batch_enrich.direct") },
        );
        let (tx, rx): (Sender<VersionCheckResult>, Receiver<VersionCheckResult>) = std_mpsc::channel();
        self.version_rx = Some(rx);
        let rctx = ctx.clone();
        std::thread::spawn(move || {
            let res = check_online_tor_release(cur, channel, proxy.as_deref());
            let _ = tx.send(res);
            rctx.request_repaint();
        });
    }

    /// Starts a program update check (`install`: download and swap in the new program).
    /// Only through Tor; with Tor not running the state says so.
    fn start_app_update(&mut self, ctx: &egui::Context, install: bool, auto: bool) {
        use crate::self_update::{self as su, UpdateState};
        if self.app_update_rx.is_some() {
            return;
        }
        if !tcp_core::update::signing_configured() {
            self.app_update = UpdateState::NoKey;
            return;
        }
        if !matches!(self.tor_state, TorProcessState::Running) {
            self.app_update = UpdateState::NeedTor;
            return;
        }
        let port = self.cfg.network.socks_port;
        self.app_update_auto = auto;
        self.app_update = if install {
            match &self.app_update {
                UpdateState::Available(i) => UpdateState::Downloading(i.latest.clone()),
                _ => UpdateState::Downloading(String::new()),
            }
        } else {
            UpdateState::Checking
        };
        self.log_query(
            crate::i18n::tr("update.query_what"),
            "github.com/ppundsh/tor-control-panel-rs",
            crate::i18n::tr("app.onionoo_batch_enrich.via_tor"),
        );
        let (tx, rx) = std_mpsc::channel();
        self.app_update_rx = Some(rx);
        let rctx = ctx.clone();
        std::thread::spawn(move || {
            let st = if install { su::download_and_install(port) } else { su::check(port) };
            let _ = tx.send(st);
            rctx.request_repaint();
        });
    }

    /// Collects a finished check / download, and runs the daily check when it is on.
    fn poll_app_update(&mut self, ctx: &egui::Context) {
        use crate::self_update::UpdateState;
        if let Some(rx) = &self.app_update_rx {
            if let Ok(st) = rx.try_recv() {
                self.app_update_rx = None;
                match &st {
                    UpdateState::Available(i) => {
                        self.push_log(crate::trf!("update.log_available", v = i.latest.clone()));
                        if self.app_update_auto && self.cfg.general.notifications.notify_on_update {
                            show_notification(
                                crate::i18n::tr("update.notify_title"),
                                &crate::trf!("update.notify_body", v = i.latest.clone(), cur = env!("CARGO_PKG_VERSION")),
                            );
                        }
                    }
                    UpdateState::Ready(v) => self.push_log(crate::trf!("update.log_installed", v = v.clone())),
                    UpdateState::Failed(e) => self.push_log(crate::trf!("update.log_failed", e = e.clone())),
                    _ => {}
                }
                // A failed automatic check stays quiet on the page.
                if !(self.app_update_auto && matches!(st, UpdateState::Failed(_))) {
                    self.app_update = st;
                }
            }
        }
        let u = &self.cfg.general.app_update;
        let due = u.daily
            && self.app_update_rx.is_none()
            && !matches!(self.app_update, UpdateState::Ready(_) | UpdateState::Downloading(_))
            && matches!(self.tor_state, TorProcessState::Running)
            && tcp_core::update::signing_configured()
            && tcp_core::clock::unix_now_u64().saturating_sub(u.last_check_unix) >= 86_400;
        if due {
            self.cfg.general.app_update.last_check_unix = tcp_core::clock::unix_now_u64();
            self.save_settings();
            self.start_app_update(ctx, false, true);
        }
    }

    /// Restarts into the updated program.
    fn restart_for_update(&mut self, ctx: &egui::Context) {
        match crate::self_update::relaunch() {
            Ok(()) => {
                self.allow_exit = true;
                self.stop_tor();
                self.tray_icon = None;
                self._lock = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                std::process::exit(0);
            }
            Err(e) => self.app_update = crate::self_update::UpdateState::Failed(e),
        }
    }

    fn configured_scan_mode(&self) -> ScanMode {
        match self.cfg.scanner.scan_target_mode.as_str() {
            "inuse" | "top200" => ScanMode::InUse,
            // "auto" / "guards" (and the former "all" / "exits"): every guard.
            _ => ScanMode::Guards,
        }
    }

    /// Fingerprints (upper-case hex, no `$`) of the entries in use: the entry list
    /// (fingerprints, `{cc}` countries and nicknames), the recommended guards and the
    /// first hop of the current circuits.
    fn in_use_entry_fps(&self) -> std::collections::HashSet<String> {
        use tcp_core::metrics::fingerprint_to_hex40;
        let mut fps = std::collections::HashSet::new();
        let l = &self.cfg.lists;
        let mut countries = std::collections::HashSet::new();
        let mut nicknames = std::collections::HashSet::new();
        if l.use_entry_nodes {
            for raw in &l.entry_nodes {
                let e = raw.trim();
                if let Some(cc) = e.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
                    countries.insert(cc.trim().to_ascii_lowercase());
                } else if let Some(hex) = fingerprint_to_hex40(e) {
                    fps.insert(hex);
                } else if !e.is_empty() && !e.contains(['/', '.', ':']) {
                    nicknames.insert(e.to_ascii_lowercase());
                }
            }
        }
        for fp in &self.safe_relay_groups.guard_fps {
            if let Some(hex) = fingerprint_to_hex40(fp) {
                fps.insert(hex);
            }
        }
        for c in self.circuits.values() {
            if let Some(hex) = c.hops.first().and_then(|h| fingerprint_to_hex40(&h.fingerprint)) {
                fps.insert(hex);
            }
        }
        if !countries.is_empty() || !nicknames.is_empty() {
            for r in &self.routers {
                if countries.contains(&r.country_code.to_ascii_lowercase())
                    || nicknames.contains(&r.nickname.to_ascii_lowercase())
                {
                    if let Some(hex) = fingerprint_to_hex40(&r.fingerprint) {
                        fps.insert(hex);
                    }
                }
            }
        }
        fps
    }

    fn spawn_scan(&mut self, mode: ScanMode, do_alive: bool, do_ping: bool) {
        if !self.relay_scan_allowed() {
            let msg = crate::i18n::tr("app.scan.bridges_enabled_scanning_public_relays_directly");
            self.push_log(format!("[TCP] {msg}"));
            self.save_banner = msg.to_string();
            return;
        }
        if !do_alive && !do_ping {
            let msg = crate::i18n::tr("app.scan.enable_live_relay_detection_ping_measurement");
            self.push_log(format!("[TCP] {msg}"));
            self.save_banner = msg.to_string();
            return;
        }
        let in_use = matches!(mode, ScanMode::InUse).then(|| self.in_use_entry_fps());
        let mut picked: Vec<&RouterInfo> = self
            .routers
            .iter()
            // Only entry relays are scanned (the only ones this computer connects to).
            .filter(|r| r.flags.contains(RouterFlags::GUARD))
            .filter(|r| match mode {
                ScanMode::Guards => true,
                ScanMode::InUse => in_use.as_ref().is_some_and(|set| {
                    tcp_core::metrics::fingerprint_to_hex40(&r.fingerprint).is_some_and(|h| set.contains(&h))
                }),
            })
            .filter(|r| r.ipv4.is_some())
            .collect();
        if picked.is_empty() {
            let msg = crate::i18n::tr(if matches!(mode, ScanMode::InUse) {
                "app.scan.no_relays_in_use"
            } else {
                "app.scan.no_relays"
            });
            self.push_log(format!("[TCP] {msg}"));
            self.save_banner = msg.to_string();
            return;
        }
        // Highest bandwidth first: the fast relays are measured early, and a stopped
        // full check has already covered the most useful part of the list.
        picked.sort_by_key(|r| std::cmp::Reverse(r.bandwidth_kb));
        let targets: Vec<ScanTarget> = picked
            .into_iter()
            .filter_map(|r| {
                r.ipv4.map(|ip| ScanTarget {
                    fingerprint: r.fingerprint.clone(),
                    addr: SocketAddr::new(ip, r.or_port_v4),
                })
            })
            .collect();
        let (tx, rx) = tokio_mpsc::channel(256);
        self.scan_rx = Some(rx);
        self.scan_total = targets.len();
        self.scan_done = 0;
        self.scan_label = if do_ping && !do_alive {
            crate::i18n::tr("app.scan.measuring_ping").to_string()
        } else if do_alive && !do_ping {
            crate::i18n::tr("app.scan.checking_relays").to_string()
        } else {
            crate::i18n::tr("app.scan.scanning_relays").to_string()
        };
        let opts = ScanOptions {
            do_alive,
            do_ping,
            concurrency: self.cfg.scanner.max_threads,
            port_timeout_ms: self.cfg.scanner.port_timeout_ms,
            port_attempts: self.cfg.scanner.port_attempts,
            ping_timeout_ms: self.cfg.scanner.ping_timeout_ms,
            ping_attempts: self.cfg.scanner.ping_attempts,
            attempt_delay_ms: self.cfg.scanner.attempt_delay_ms,
            portion_size: self.cfg.scanner.portion_size,
            portion_delay_ms: self.cfg.scanner.portion_delay_ms,
        };
        let count = targets.len();
        let mode_label = match mode {
            ScanMode::InUse => crate::i18n::tr("app.scan.in_use_relays"),
            ScanMode::Guards => crate::i18n::tr("app.scan.guard_relays"),
        };
        self.push_log(crate::trf!("app.scan.tcp_targets_concurrency_alive_ping", a0 = self.scan_label, mode_label = mode_label, count = count, a1 = opts.concurrency, a2 = do_alive, a3 = do_ping));
        self.rt.spawn(async move {
            scan_relays_tcp(targets, opts, tx).await;
        });
    }

    fn spawn_scan_fps(&mut self, fps: Vec<String>, do_alive: bool, do_ping: bool) {
        if !self.relay_scan_allowed() {
            let msg = crate::i18n::tr("app.scan_fps.bridges_enabled_scanning_public_relays_directly");
            self.push_log(format!("[TCP] {msg}"));
            self.save_banner = msg.to_string();
            return;
        }
        let targets: Vec<ScanTarget> = self
            .routers
            .iter()
            // Only entry relays are scanned (the only ones this computer connects to).
            .filter(|r| r.flags.contains(RouterFlags::GUARD))
            .filter(|r| {
                fps.iter()
                    .any(|f| f.trim_start_matches('$').eq_ignore_ascii_case(r.fingerprint.trim_start_matches('$')))
            })
            .filter_map(|r| {
                r.ipv4.map(|ip| ScanTarget {
                    fingerprint: r.fingerprint.clone(),
                    addr: SocketAddr::new(ip, r.or_port_v4),
                })
            })
            .collect();
        if targets.is_empty() {
            return;
        }
        let (tx, rx) = tokio_mpsc::channel(256);
        self.scan_rx = Some(rx);
        self.scan_total = targets.len();
        self.scan_done = 0;
        self.scan_label = if do_ping && !do_alive {
            crate::i18n::tr("app.scan.measuring_ping").to_string()
        } else if do_alive && !do_ping {
            crate::i18n::tr("app.scan.checking_relays").to_string()
        } else {
            crate::i18n::tr("app.scan.scanning_relays").to_string()
        };
        let opts = ScanOptions {
            do_alive,
            do_ping,
            concurrency: self.cfg.scanner.max_threads,
            port_timeout_ms: self.cfg.scanner.port_timeout_ms,
            port_attempts: self.cfg.scanner.port_attempts,
            ping_timeout_ms: self.cfg.scanner.ping_timeout_ms,
            ping_attempts: self.cfg.scanner.ping_attempts,
            attempt_delay_ms: self.cfg.scanner.attempt_delay_ms,
            portion_size: self.cfg.scanner.portion_size,
            portion_delay_ms: self.cfg.scanner.portion_delay_ms,
        };
        let count = targets.len();
        self.push_log(crate::trf!("app.scan_fps.tcp_selected_relays_alive_ping", a0 = self.scan_label, count = count, do_alive = do_alive, do_ping = do_ping));
        self.rt.spawn(async move {
            scan_relays_tcp(targets, opts, tx).await;
        });
    }

    fn push_log_to(
        logs: &mut Vec<String>,
        profile_dir: &Path,
        max_lines: usize,
        limit_lines: bool,
        write_file: Option<tcp_core::config::LogSplitMode>,
        msg: impl Into<String>,
    ) {
        let s = msg.into();
        let trimmed = s.trim_start();
        let has_ts = trimmed
            .find('[')
            .is_some_and(|lb| trimmed[..lb].split_whitespace().count() >= 3);
        let formatted = if has_ts {
            s
        } else {
            let ts = tcp_core::clock::format(tcp_core::clock::now_local(), "%b %d %H:%M:%S%.3f");
            format!("{ts} {trimmed}")
        };
        // Even with the limit switched off, memory stays bounded for a program that
        // runs for weeks.
        let cap = if limit_lines { max_lines.max(50) } else { LOG_HARD_CAP };
        if logs.len() >= cap {
            // Drop a block at once (not one line per push) to avoid shifting the
            // whole buffer on every new line.
            let drop_n = (logs.len() + 1 - cap).max(cap / 10);
            logs.drain(0..drop_n.min(logs.len()));
        }
        if let Some(mode) = write_file {
            let _ = append_log_line(profile_dir, mode, &formatted);
        }
        logs.push(formatted);
    }

    /// System notification, at most once per repeat interval for the same `key`.
    fn notify_limited(&mut self, key: String, title: &str, body: &str) {
        let minutes = self.cfg.general.notifications.security_warning_repeat_minutes.max(1);
        let every = Duration::from_secs(u64::from(minutes) * 60);
        let now = Instant::now();
        self.security_notified.retain(|_, t| now.duration_since(*t) < every);
        if self.security_notified.contains_key(&key) {
            return;
        }
        self.security_notified.insert(key, now);
        show_notification(title, body);
    }

    /// System notification for a warning in Tor's log (Tor itself warns on every connection).
    fn maybe_notify_tor_warning(&mut self, line: &str) {
        let n = &self.cfg.general.notifications;
        if let Some((key, title, body)) = security_warning_of(line) {
            if n.notify_on_security_warning {
                self.notify_limited(key, &title, &body);
            }
        } else if n.notify_on_tor_warning && self.tor_proc.is_some() {
            // Without a process this is why Tor did not start, which is notified by itself.
            if let Some((key, body)) = tor_warning_of(line, self.cfg.general.safe_logging) {
                self.notify_limited(key, crate::i18n::tr("app.tor_warning.title"), &body);
            }
        }
    }

    /// System notification for Tor traffic sent through Tor. `program`: empty when unknown.
    fn notify_tor_over_tor(&mut self, program: &str) {
        if !self.cfg.general.notifications.notify_on_tor_warning {
            return;
        }
        let body = if program.is_empty() {
            crate::i18n::tr("app.tor_warning.over_tor_unknown_body").to_string()
        } else {
            crate::trf!("app.tor_warning.over_tor_body", app = program)
        };
        self.notify_limited(format!("tor_over_tor:{program}"), crate::i18n::tr("app.tor_warning.title"), &body);
    }

    /// Records an alert from tor and, when it is new or its repeat interval has passed,
    /// shows a system notification (security warnings and errors only, per settings).
    fn raise_alert(&mut self, al: crate::live_status::NewAlert) {
        use crate::live_status::{AlertGroup, AlertLevel};
        let key = al.key.clone();
        let (title, body, level, group) = (al.title.clone(), al.notification_body().to_string(), al.level, al.group);
        self.live.push(al);
        let n = &self.cfg.general.notifications;
        let wanted = match group {
            AlertGroup::Security => n.notify_on_security_warning,
            AlertGroup::Tor | AlertGroup::Server => n.notify_on_error && level != AlertLevel::Info,
        };
        if !wanted {
            return;
        }
        self.notify_limited(key, &title, &body);
    }

    /// Publishes a temporary onion service on this control connection.
    ///
    /// This is the entry point for every temporary publication: the Hidden Services
    /// page uses it with [`tcp_core::ephemeral::EphemeralOwner::User`]; temporary file
    /// sharing will call it with `EphemeralOwner::FileShare` for its local web server.
    /// The result arrives in `poll_ephemeral` and the service is listed in
    /// `self.ephemeral` until it is stopped or the control connection closes.
    pub(crate) fn start_ephemeral(&mut self, spec: tcp_core::ephemeral::EphemeralSpec) -> Result<(), String> {
        if self.ephemeral_rx.is_some() {
            return Err(crate::i18n::tr("eph.busy").to_string());
        }
        let Some(tx) = self.ctrl_cmd_tx.clone() else {
            return Err(crate::i18n::tr("eph.need_tor").to_string());
        };
        let (rtx, rrx) = tokio_mpsc::channel(1);
        tx.try_send(ControlCommand::AddOnion(spec, rtx)).map_err(|_| crate::i18n::tr("eph.need_tor").to_string())?;
        self.ephemeral_rx = Some(rrx);
        Ok(())
    }

    /// Stops a temporary onion service (`DEL_ONION`).
    pub(crate) fn stop_ephemeral(&mut self, service_id: &str) {
        if let Some(tx) = &self.ctrl_cmd_tx {
            let _ = tx.try_send(ControlCommand::DelOnion(service_id.to_string()));
        }
        self.ephemeral.retain(|e| e.service_id != service_id);
        self.push_log(crate::trf!("eph.stopped_log", id = service_id));
    }

    fn poll_ephemeral(&mut self) {
        let Some(rx) = self.ephemeral_rx.as_mut() else {
            return;
        };
        let res = match rx.try_recv() {
            Ok(r) => r,
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => return,
            Err(_) => Err(crate::i18n::tr("eph.need_tor").to_string()),
        };
        self.ephemeral_rx = None;
        match res {
            Ok(svc) => {
                if let Some(k) = self.ephemeral_pending_key.take() {
                    self.ephemeral_new_client_key = Some((svc.service_id.clone(), k));
                }
                self.push_log(crate::trf!("eph.started_log", addr = svc.onion_address()));
                self.ephemeral.push(svc);
            }
            Err(e) => {
                self.ephemeral_pending_key = None;
                self.save_banner = crate::trf!("eph.failed", e = e);
                self.push_log(crate::trf!("eph.failed", e = e));
            }
        }
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        Self::push_log_to(
            &mut self.logs,
            &self.profile.profile_dir,
            self.cfg.general.max_log_lines,
            self.cfg.general.log_limit_lines,
            self.cfg.general.log_write_file.then_some(self.cfg.general.log_split_mode),
            msg,
        );
    }

    /// Limits the profile folder (settings, secrets, Tor keys) to the current Windows
    /// account, SYSTEM and Administrators. Runs on every start (in the background) rather
    /// than once behind a marker file, which another account could plant beforehand.
    fn restrict_profile_acl(&mut self) {
        let _ = std::fs::remove_file(self.profile.profile_dir.join(".acl_v1"));
        let dir = self.profile.profile_dir.clone();
        let (tx, rx) = std_mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::platform::fs_security::restrict_to_current_user(&dir));
        });
        self.acl_rx = Some(rx);
    }

    /// Notices every change of the shown page (whoever made it).
    fn track_navigation(&mut self) {
        if self.settings_sub.is_some_and(|s| s.page() != self.active_page) {
            self.settings_sub = None;
        }
        let cur = (self.active_page, self.settings_sub);
        if cur != self.nav_last {
            // Leaving the strategy page without applying: show the choices in effect
            // again next time (the edits were never applied).
            if self.nav_last.0 == NavPage::NodeSelection && self.active_page != NavPage::NodeSelection && self.cfg.strategy.revert_unapplied() {
                self.strategy_confirm = None;
                self.save_settings();
            }
            self.nav_last = cur;
        }
    }

    fn poll_profile_acl(&mut self) {
        let Some(rx) = &self.acl_rx else { return };
        let Ok(res) = rx.try_recv() else { return };
        self.acl_rx = None;
        match res {
            Ok(()) => self.push_log(crate::i18n::tr("app.secrets.acl_done").to_string()),
            Err(e) => self.push_log(crate::trf!("app.secrets.acl_failed", e = e)),
        }
    }

    /// Tor Browser's firefox.exe: the configured path or a usual install location.
    fn find_tor_browser(&self) -> Option<PathBuf> {
        let set = self.cfg.tor_browser_path.trim();
        if !set.is_empty() {
            // Only a local firefox.exe (no network share, stream or `..` path).
            let p = tcp_core::sanitize::validate_safe_local_path(Path::new(set), false).ok()?;
            let is_firefox = p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("firefox.exe"));
            return (is_firefox && p.is_file()).then_some(p);
        }
        tor_browser_candidates(&|v| std::env::var(v).ok(), &self.exe_dir).into_iter().find(|p| p.is_file())
    }

    /// Opens the entry at `idx`: its .onion address when it has one (unless opened outside
    /// Tor), after switching to its preferred exit country when that applies.
    fn open_bookmark_entry(&mut self, ctx: &egui::Context, idx: usize) {
        use tcp_core::config::BookmarkOpen;
        let Some(b) = self.cfg.bookmarks.get(idx).cloned() else { return };
        let use_onion = !b.onion.is_empty() && (self.cfg.bookmark_open != BookmarkOpen::DefaultBrowser || b.address.is_empty());
        let Some(url) = tcp_core::favicon::open_url(if use_onion { &b.onion } else { &b.address }) else {
            self.save_banner = crate::i18n::tr("app.bookmarks.bad_url").to_string();
            return;
        };
        let onion_target = tcp_core::favicon::host_of(&url).is_some_and(|h| tcp_core::favicon::is_onion(&h));
        let via_panel_tor = self.cfg.bookmark_open == BookmarkOpen::TorBrowser && self.cfg.tor_browser_use_panel_tor;
        if !b.exit_country.is_empty() && !onion_target && via_panel_tor && matches!(self.tor_state, TorProcessState::Running) {
            self.apply_quick_exit_action(QuickExitAction::SelectCountry(b.exit_country.clone()));
        }
        self.open_bookmark(ctx, url);
    }

    /// Opens an address in Tor Browser. Returns whether it was started; otherwise the
    /// address is copied and the reason shown.
    fn open_in_tor_browser(&mut self, ctx: &egui::Context, url: String) -> bool {
        let Some(exe) = self.find_tor_browser() else {
            self.copy_private(ctx, url);
            self.save_banner = crate::i18n::tr("app.bookmarks.tb_missing").to_string();
            return false;
        };
        // Tor Browser disables remoting, so a second firefox.exe call cannot
        // hand a URL to the running window and shows "already running, close
        // it". Instances started here get `--allow-remote` (also on every later
        // call); one started some other way cannot take the address.
        let running = tor_browser_running(&exe);
        if !running {
            self.tb_started_here = false;
        } else if !self.tb_started_here {
            self.copy_private(ctx, url);
            self.save_banner = crate::i18n::tr("app.bookmarks.tb_running_elsewhere").to_string();
            return false;
        }
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--allow-remote");
        if running {
            cmd.arg("--new-tab");
        }
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        if self.cfg.tor_browser_use_panel_tor {
            if !matches!(self.tor_state, TorProcessState::Running) {
                self.copy_private(ctx, url);
                self.save_banner = crate::i18n::tr("app.bookmarks.tor_not_running").to_string();
                return false;
            }
            // Tor Browser skips its own tor and uses this panel's SocksPort;
            // no control port access is given to it. Since Tor Browser 13,
            // TOR_SOCKS_* are ignored without a control port unless
            // TOR_PROVIDER=none is set (tor-browser#42160): it would fall back to
            // its own 127.0.0.1:9150 and show "proxy server is refusing
            // connections".
            cmd.env("TOR_PROVIDER", "none")
                .env("TOR_SKIP_LAUNCH", "1")
                .env("TOR_SOCKS_HOST", "127.0.0.1")
                .env("TOR_SOCKS_PORT", self.cfg.network.socks_port.to_string());
        }
        match cmd.arg(&url).spawn() {
            Ok(child) => {
                if !running {
                    self.tb_child = Some(child);
                }
                self.tb_started_here = true;
                true
            }
            Err(e) => {
                self.copy_private(ctx, url);
                self.save_banner = crate::trf!("app.bookmarks.tb_failed", e = e);
                false
            }
        }
    }

    fn is_browser_socks_user(u: &str) -> bool {
        let is_bm_token = u.len() == 18 && u.starts_with("bm") && u[2..].chars().all(|c| c.is_ascii_hexdigit());
        !u.is_empty() && !is_bm_token
    }

    fn reap_tb_child(&mut self) {
        if let Some(ref mut child) = self.tb_child {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => self.tb_child = None,
                Ok(None) => {}
            }
        }
    }

    fn maybe_activate_tb_monitor(&mut self) {
        if !self.cfg.tor_browser_use_panel_tor || self.tb_monitoring {
            return;
        }
        if self
            .tb_probe_cooldown
            .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
        {
            return;
        }
        self.tb_probe_cooldown = Some(Instant::now());
        self.reap_tb_child();
        let running = self.tb_child.is_some()
            || self
                .find_tor_browser()
                .is_some_and(|exe| tor_browser_running(&exe));
        if running {
            self.tb_monitoring = true;
            self.tb_last_poll = Some(Instant::now());
            self.push_log(crate::i18n::tr("app.tb_watch_started").to_string());
        }
    }

    fn poll_tor_browser_exit(&mut self) {
        if !self.tb_monitoring {
            return;
        }
        if !self.cfg.tor_browser_use_panel_tor {
            self.tb_monitoring = false;
            self.reap_tb_child();
            return;
        }
        if self.tb_last_poll.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        self.tb_last_poll = Some(Instant::now());
        self.reap_tb_child();
        let lock_running = self
            .find_tor_browser()
            .is_some_and(|exe| tor_browser_running(&exe));
        let running_now = self.tb_child.is_some() || lock_running;
        if !running_now {
            self.tb_monitoring = false;
            self.tb_started_here = false;
            self.cleanup_on_tor_browser_closed();
        }
    }

    fn cleanup_on_tor_browser_closed(&mut self) {
        let closed_ids: Vec<String> = self.stream_closed_at.drain().map(|(id, _)| id).collect();
        self.stream_closed_at.shrink_to_fit();
        for id in closed_ids {
            if let Some(s) = self.streams.remove(&id) {
                Self::wipe_stream(s);
            }
        }
        let stale_ids: Vec<String> = self
            .streams
            .iter()
            .filter(|(_, s)| s.status == "CLOSED" || s.status == "FAILED")
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale_ids {
            if let Some(s) = self.streams.remove(&id) {
                Self::wipe_stream(s);
            }
        }
        if self.streams.is_empty() && self.streams.capacity() > 0 {
            self.streams.shrink_to_fit();
        }
        self.traffic.clear_browsing_events();

        if let Some(tx) = self.ctrl_cmd_tx.clone() {
            let close_ids: Vec<String> = self
                .circuits
                .values()
                .filter(|c| {
                    !matches!(
                        c.status,
                        tcp_core::models::CircuitStatus::Closed
                            | tcp_core::models::CircuitStatus::Failed
                    ) && Self::is_browser_socks_user(&c.socks_username)
                        && (c.purpose.eq_ignore_ascii_case("GENERAL")
                            || c.purpose.to_ascii_uppercase().starts_with("CONFLUX")
                            || c.purpose.to_ascii_uppercase().starts_with("HS_CLIENT"))
                })
                .map(|c| c.id.clone())
                .collect();
            for id in close_ids {
                let _ = tx.try_send(ControlCommand::CloseCircuit(id));
            }
            let _ = tx.try_send(ControlCommand::NewNym);
            let _ = tx.try_send(ControlCommand::ClearDnsCache);
            let _ = tx.try_send(ControlCommand::RefreshStatus);
            self.traffic.push_event(
                ChartEventKind::NewNym,
                crate::i18n::tr("chart.ev.tb_closed_cleanup"),
            );
            self.push_log(crate::i18n::tr("app.tb_closed_cleanup").to_string());
        }
    }

    /// Opens an address book entry the configured way. Opening is not logged at all;
    /// only the start of watching Tor Browser is.
    fn open_bookmark(&mut self, ctx: &egui::Context, url: String) {
        use tcp_core::config::BookmarkOpen;
        let onion = tcp_core::favicon::host_of(&url).is_some_and(|h| tcp_core::favicon::is_onion(&h));
        match self.cfg.bookmark_open {
            BookmarkOpen::TorBrowser => {
                self.open_in_tor_browser(ctx, url);
            }
            BookmarkOpen::DefaultBrowser => {
                if onion {
                    self.copy_private(ctx, url);
                    self.save_banner = crate::i18n::tr("app.bookmarks.onion_copied").to_string();
                } else if !self.cfg.bookmark_direct_warned {
                    self.bm_direct_pending = Some(url);
                } else {
                    ctx.open_url(egui::OpenUrl::new_tab(url));
                }
            }
            BookmarkOpen::CopyOnly => {
                self.copy_private(ctx, url);
            }
        }
    }

    /// One-time warning before a site opens outside Tor; also shows the secrets notice.
    fn show_bookmark_and_secret_dialogs(&mut self, ctx: &egui::Context) {
        let palette = self.palette;
        if let Some(url) = self.bm_direct_pending.clone() {
            if let Some(ok) = crate::widgets::fluent_confirm_dialog(
                ctx,
                &palette,
                egui::Id::new("bm_direct_warn"),
                crate::i18n::tr("app.bookmarks.direct_title"),
                crate::i18n::tr("app.bookmarks.direct_body"),
                crate::i18n::tr("app.bookmarks.direct_ok"),
                crate::i18n::tr("app.recommend_cc_prompt.cancel"),
            ) {
                self.bm_direct_pending = None;
                if ok {
                    self.cfg.bookmark_direct_warned = true;
                    self.save_settings();
                    ctx.open_url(egui::OpenUrl::new_tab(url));
                }
            }
        }
        if let Some(text) = self.secrets_notice.clone() {
            let mut close = false;
            crate::widgets::fluent_content_dialog(
                ctx,
                &palette,
                egui::Id::new("secrets_notice"),
                crate::i18n::tr("app.secrets.title"),
                520.0,
                |ui| {
                    ui.add(egui::Label::new(egui::RichText::new(&text).size(13.0)).wrap());
                },
                |ui| {
                    ui.vertical_centered(|ui| {
                        if crate::widgets::fluent_primary_button(ui, &palette, egui::Id::new("secrets_notice_ok"), crate::i18n::tr("app.secrets.ok"), 140.0).clicked() {
                            close = true;
                        }
                    });
                },
            );
            if close {
                self.secrets_notice = None;
            }
        }
    }

    /// Fills the address book of a new installation with the built-in entries.
    fn seed_official_bookmarks(&mut self) {
        use tcp_core::secrets::SecretsStatus;
        if matches!(self.cfg.secrets_status, SecretsStatus::Unreadable { .. } | SecretsStatus::ReadFailed { .. })
            || matches!(self.cfg.book_lock, tcp_core::vault::BookLock::Locked)
        {
            return;
        }
        if !self.cfg.bookmarks_seeded {
            for (name, web, onion, desc) in tcp_core::favicon::OFFICIAL_ONIONS {
                self.push_seed_bookmark(name, web, onion, crate::i18n::tr("bookmarks.official_group"), crate::i18n::tr(desc));
            }
            for (group, name, web, onion, desc) in tcp_core::favicon::RECOMMENDED_ONIONS {
                self.push_seed_bookmark(name, web, onion, crate::i18n::tr(group), crate::i18n::tr(desc));
            }
            self.cfg.bookmarks_seeded = true;
            self.save_settings();
        }
    }

    /// Adds one built-in bookmark unless the address book already holds that site.
    fn push_seed_bookmark(&mut self, name: &str, web: &str, onion: &str, group: &str, note: &str) {
        if self.cfg.bookmarks.iter().any(|b| b.address.eq_ignore_ascii_case(web) || b.onion.eq_ignore_ascii_case(onion)) {
            return;
        }
        self.cfg.bookmarks.push(tcp_core::config::Bookmark {
            name: name.to_string(),
            address: web.to_string(),
            onion: onion.to_string(),
            group: group.to_string(),
            note: note.to_string(),
            ..Default::default()
        });
    }

    /// Brings tor's in-memory client authorization keys in line with the settings.
    fn sync_onion_auth(&mut self) {
        let Some(tx) = self.ctrl_cmd_tx.clone() else { return };
        let now: HashSet<String> = self.cfg.onion_auth_keys.iter().map(|k| k.onion_id.clone()).collect();
        let mut cmds: Vec<ControlCommand> =
            self.pushed_auth_ids.difference(&now).map(|gone| ControlCommand::OnionClientAuthRemove(gone.clone())).collect();
        for k in &self.cfg.onion_auth_keys {
            if let Some(b64) = tcp_core::onion_auth::key_base64(&k.key) {
                cmds.push(ControlCommand::OnionClientAuthAdd { onion_id: k.onion_id.clone(), key_base64: b64 });
            }
        }
        // There may be more than the channel has room for.
        self.rt.spawn(async move {
            for c in cmds {
                if tx.send(c).await.is_err() {
                    break;
                }
            }
        });
        self.pushed_auth_ids = now;
    }

    // ---- Connection assist ----------------------------------------------------------

    /// Tor has not connected within the time limit: ask Moat (through the meek tunnel)
    /// which bridges to try, then try them one after another.
    fn poll_connect_assist(&mut self, ctx: &egui::Context) {
        if !self.cfg.network.connect_assist || self.cfg.server.mode != ServerMode::None {
            return;
        }
        let connected = matches!(self.tor_state, TorProcessState::Running);
        let waiting = matches!(self.tor_state, TorProcessState::Starting | TorProcessState::Bootstrapping { .. });
        let limit = Duration::from_secs(u64::from(self.cfg.network.connect_assist_timeout_secs));
        let stuck = waiting && self.boot_watch.needs_assist(limit, Instant::now());
        match self.assist {
            AssistState::Idle => {
                if stuck {
                    self.assist = AssistState::Querying;
                    self.assist_waiting_moat = true;
                    self.push_log(crate::i18n::tr("app.assist.start").to_string());
                    self.save_banner = crate::i18n::tr("app.assist.start").to_string();
                    let saved = self.cfg.network.moat_route;
                    self.cfg.network.moat_route = tcp_core::config::MoatRouteMode::Meek;
                    self.moat_rx = None;
                    self.start_moat_job(ctx, crate::views::settings::MoatJobKind::Settings, true);
                    self.cfg.network.moat_route = saved;
                    if self.moat_rx.is_none() {
                        self.assist_waiting_moat = false;
                        self.assist = AssistState::Finished;
                        self.push_log(crate::i18n::tr("app.assist.moat_unavailable").to_string());
                    }
                }
            }
            AssistState::Trying { idx } => {
                if connected {
                    self.assist = AssistState::Finished;
                    let lines = self.assist_override.clone().unwrap_or_default();
                    let kind = self.assist_candidates.get(idx).and_then(|c| {
                        (c.bridges.is_empty()).then(|| tcp_core::moat::normalize_kind(&c.transport).map(str::to_string)).flatten()
                    });
                    self.push_log(crate::trf!("app.assist.success", what = self.assist_label));
                    self.assist_success_prompt = Some((self.assist_label.clone(), lines, kind));
                } else if stuck {
                    self.try_assist_candidate(idx + 1);
                }
            }
            AssistState::Querying | AssistState::Finished => {}
        }
    }

    /// Moat answered for the connection assist.
    fn assist_got_settings(&mut self, res: Result<Vec<tcp_core::moat::MoatSetting>, String>) {
        self.assist_waiting_moat = false;
        match res {
            Ok(list) => {
                self.assist_candidates = list
                    .into_iter()
                    .filter(|s| !s.bridges.is_empty() || tcp_core::moat::normalize_kind(&s.transport).is_some())
                    .collect();
                if self.assist_candidates.is_empty() {
                    self.assist = AssistState::Finished;
                    self.push_log(crate::i18n::tr("app.assist.no_settings").to_string());
                    self.save_banner = crate::i18n::tr("app.assist.no_settings").to_string();
                } else {
                    self.try_assist_candidate(0);
                }
            }
            Err(e) => {
                self.assist = AssistState::Finished;
                self.push_log(crate::trf!("app.assist.failed", e = e));
                self.save_banner = crate::trf!("app.assist.failed", e = e);
            }
        }
    }

    fn try_assist_candidate(&mut self, idx: usize) {
        let Some(c) = self.assist_candidates.get(idx).cloned() else {
            self.assist = AssistState::Finished;
            self.assist_override = None;
            self.assist_kind = None;
            self.push_log(crate::i18n::tr("app.assist.exhausted").to_string());
            self.save_banner = crate::i18n::tr("app.assist.exhausted").to_string();
            self.stop_tor();
            self.start_tor();
            return;
        };
        let lines: Vec<String> = if c.bridges.is_empty() {
            tcp_core::moat::normalize_kind(&c.transport)
                .map(|k| self.builtin_bridge_lines(k))
                .unwrap_or_default()
        } else {
            c.bridges.clone()
        };
        self.assist_label = if c.bridges.is_empty() {
            crate::trf!("app.assist.label_builtin", kind = c.transport)
        } else {
            crate::trf!("app.assist.label_bridges", kind = c.transport, n = c.bridges.len())
        };
        self.push_log(crate::trf!("app.assist.trying", n = idx + 1, total = self.assist_candidates.len(), what = self.assist_label));
        self.save_banner = crate::trf!("app.assist.trying", n = idx + 1, total = self.assist_candidates.len(), what = self.assist_label);
        self.assist_override = Some(lines);
        self.assist_kind = if c.bridges.is_empty() {
            tcp_core::moat::normalize_kind(&c.transport).map(str::to_string)
        } else {
            None
        };
        self.assist = AssistState::Trying { idx };
        self.stop_tor();
        self.start_tor();
    }

    /// Bridges are in use for this run: set in the settings, or tried by the
    /// connection assist for this session only.
    fn bridges_in_use(&self) -> bool {
        self.cfg.network.use_bridges || self.assist_override.is_some()
    }

    /// What the connection assist uses this session (None when it uses nothing).
    fn assist_bridges_label(&self) -> Option<String> {
        self.assist_override.as_ref().map(|_| self.assist_label.clone())
    }

    /// The assist's bridges and their built-in kind (None: bridges given by Moat).
    fn assist_keep_choice(&self) -> Option<(Vec<String>, Option<String>)> {
        Some((self.assist_override.clone()?, self.assist_kind.clone()))
    }

    /// Stops using the assist's bridges and restarts Tor with the settings.
    fn drop_assist_bridges(&mut self) {
        self.assist_override = None;
        self.assist_kind = None;
        self.assist_success_prompt = None;
        self.assist = AssistState::Finished;
        self.push_log(crate::i18n::tr("app.assist.dropped").to_string());
        if !matches!(self.tor_state, TorProcessState::Stopped) {
            self.stop_tor();
            self.start_tor();
        }
    }

    fn show_assist_prompt(&mut self, ctx: &egui::Context) {
        let Some((label, lines, kind)) = self.assist_success_prompt.clone() else { return };
        let palette = self.palette;
        if let Some(keep) = crate::widgets::fluent_confirm_dialog(
            ctx,
            &palette,
            egui::Id::new("assist_success"),
            crate::i18n::tr("app.assist.title"),
            &crate::trf!("app.assist.keep_body", what = label),
            crate::i18n::tr("app.assist.keep"),
            crate::i18n::tr("app.assist.session_only"),
        ) {
            self.assist_success_prompt = None;
            if keep {
                self.keep_assist_bridges(lines, kind);
            }
        }
    }

    /// Saves the bridges the connection assist connected with as the settings.
    fn keep_assist_bridges(&mut self, lines: Vec<String>, kind: Option<String>) {
        self.cfg.network.use_bridges = true;
        match kind {
            Some(k) => {
                self.cfg.network.bridge_mode = tcp_core::config::BridgeMode::BuiltIn;
                self.cfg.network.builtin_bridge_kind = k;
            }
            None => {
                self.cfg.network.bridge_mode = tcp_core::config::BridgeMode::Custom;
                for l in lines {
                    if !self.cfg.network.bridges.contains(&l) {
                        self.cfg.network.bridges.push(l);
                    }
                }
                self.bridges_text = self.cfg.network.bridges.join("\n");
            }
        }
        self.assist_override = None;
        self.assist_kind = None;
        self.assist_success_prompt = None;
        self.save_settings();
    }

    fn favicon_dir(&self) -> PathBuf {
        self.profile.profile_dir.join(tcp_core::profile::FAVICON_DIR)
    }

    /// Checks entries: .onion through a descriptor fetch (HSFETCH, no connection to the
    /// service), other sites through one request over Tor on a per-site circuit.
    fn check_bookmarks(&mut self, ctx: &egui::Context, list: &[usize]) {
        use crate::views::bookmarks::BmStatus;
        if !matches!(self.tor_state, TorProcessState::Running) {
            return;
        }
        let mut hosts: Vec<String> = Vec::new();
        for &i in list {
            if let Some(b) = self.cfg.bookmarks.get(i) {
                for h in [tcp_core::favicon::host_of(&b.address), tcp_core::favicon::host_of(&b.onion)].into_iter().flatten() {
                    if !hosts.contains(&h) {
                        hosts.push(h);
                    }
                }
            }
        }
        for host in hosts {
            if tcp_core::favicon::onion_id(&host).is_some() {
                if tcp_core::favicon::check_onion(&host) != tcp_core::favicon::OnionCheck::Valid {
                    continue;
                }
                // A SOCKS connection without data: Tor's ExtendedErrors reply tells
                // online, offline or "client authorization needed".
                self.bm_status.insert(host.clone(), BmStatus::Checking);
                let port = self.cfg.network.socks_port;
                let user = tcp_core::favicon::isolation_user(&host);
                let tx = self.bm_onion_tx.clone();
                let rctx = ctx.clone();
                std::thread::spawn(move || {
                    let r = tcp_core::favicon::probe_onion_socks(&host, port, &user);
                    let _ = tx.send((host, r));
                    rctx.request_repaint();
                });
                continue;
            }
            if tcp_core::favicon::is_onion(&host) {
                continue;
            }
            self.bm_status.insert(host.clone(), BmStatus::Checking);
            let proxy = format!(
                "socks5://{}:x@127.0.0.1:{}",
                tcp_core::favicon::isolation_user(&host),
                self.cfg.network.socks_port
            );
            let tx = self.bm_probe_tx.clone();
            let rctx = ctx.clone();
            std::thread::spawn(move || {
                let probe = tcp_core::favicon::probe_site(&host, Some(&proxy));
                let _ = tx.send((host, probe));
                rctx.request_repaint();
            });
        }
        self.log_query(
            crate::i18n::tr("app.bookmarks.q_check"),
            crate::i18n::tr("app.bookmarks.q_target"),
            crate::i18n::tr("app.onionoo_batch_enrich.via_tor"),
        );
    }

    /// Applies site probe results and expires descriptor fetches without an answer.
    fn poll_bookmark_checks(&mut self) {
        use crate::views::bookmarks::BmStatus;
        while let Ok((host, r)) = self.bm_onion_rx.try_recv() {
            use tcp_core::favicon::OnionReach;
            let st = match r {
                OnionReach::Online => BmStatus::OnionOnline,
                OnionReach::AuthMissing => BmStatus::AuthMissing,
                OnionReach::AuthWrong => BmStatus::AuthWrong,
                OnionReach::Failed(code) => BmStatus::OnionOffline(onion_error_text(code)),
                OnionReach::Error(e) => BmStatus::Failed(e),
            };
            self.bm_status.insert(host, st);
        }
        while let Ok((host, probe)) = self.bm_probe_rx.try_recv() {
            if let Some(o) = probe.onion_location.clone() {
                self.bm_onion_hints.insert(host.clone(), o);
            }
            let st = if let Some(e) = probe.error {
                BmStatus::Failed(e)
            } else if probe.blocks_tor {
                BmStatus::BlocksTor(probe.status)
            } else {
                BmStatus::Reachable(probe.status)
            };
            // An icon download refreshes hints only; show status when a check asked for it.
            if self.bm_status.get(&host) == Some(&BmStatus::Checking) {
                self.bm_status.insert(host, st);
            }
        }
        let expired: Vec<String> = self
            .bm_hs_pending
            .iter()
            .filter(|(_, (_, t))| t.elapsed() > Duration::from_secs(90))
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some((host, _)) = self.bm_hs_pending.remove(&id) {
                if self.bm_status.get(&host) == Some(&BmStatus::Checking) {
                    self.bm_status.insert(host, BmStatus::Failed(crate::i18n::tr("bookmarks.st_timeout").to_string()));
                }
            }
        }
    }

    /// Loads cached address book icons and downloads missing ones through Tor.
    fn ensure_bookmark_icons(&mut self, ctx: &egui::Context) {
        self.poll_bookmark_checks();
        while let Ok((host, res)) = self.bm_icon_rx.try_recv() {
            self.bm_icon_force.remove(&host);
            match res {
                Ok(()) => {
                    self.bm_icon_state.remove(&host);
                    // Shown at once (also for an entry still being added).
                    self.bm_icons.remove(&host);
                    if let Some(img) = self.icon_store().and_then(|s| s.load(&host)).and_then(|b| decode_icon(&b).ok()) {
                        let rgba = img.to_rgba8();
                        let size = [rgba.width() as usize, rgba.height() as usize];
                        let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                        let tex = ctx.load_texture(format!("favicon:{host}"), color, egui::TextureOptions::LINEAR);
                        self.bm_icons.insert(host, tex);
                    }
                }
                Err(_) => {
                    self.bm_icon_state.insert(host, BmIconState::Failed(Instant::now()));
                }
            }
        }
        self.poll_onion_detect(ctx);
        let Some(store) = self.icon_store() else { return };
        let tor_up = matches!(self.tor_state, TorProcessState::Running);
        let mut hosts: Vec<(String, String, bool)> = Vec::new();
        for b in &self.cfg.bookmarks {
            let Some(host) = tcp_core::favicon::host_of(b.primary()) else {
                continue;
            };
            if hosts.iter().any(|(h, _, _)| *h == host) {
                continue;
            }
            let valid_onion = tcp_core::favicon::host_of(&b.onion)
                .filter(|h| tcp_core::favicon::check_onion(h) == tcp_core::favicon::OnionCheck::Valid);
            let via_registry =
                tcp_core::metrics::tor_project_onion_url(&format!("https://{host}")).is_some();
            let fetch_host = valid_onion.clone().unwrap_or_else(|| host.clone());
            let skip_clearnet_probe =
                tcp_core::favicon::is_onion(&host) || valid_onion.is_some() || via_registry;
            hosts.push((host, fetch_host, skip_clearnet_probe));
        }
        for (host, fetch_host, skip_clearnet_probe) in hosts {
            if self.bm_icons.contains_key(&host) {
                continue;
            }
            if !self.bm_icon_force.contains(&host) {
                if let Some(img) = store.load(&host).and_then(|b| decode_icon(&b).ok()) {
                    let rgba = img.to_rgba8();
                    let size = [rgba.width() as usize, rgba.height() as usize];
                    let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                    let tex = ctx.load_texture(format!("favicon:{host}"), color, egui::TextureOptions::LINEAR);
                    self.bm_icons.insert(host, tex);
                    continue;
                }
            }
            // Icons of the built-in entries ship with the program, so a new installation needs no download.
            // (Not when the user asked to download it again.)
            if let Some(bytes) = bundled_bookmark_icon(&host).filter(|_| !self.bm_icon_force.contains(&host)) {
                if let Ok(img) = decode_icon(bytes) {
                    let rgba = img.to_rgba8();
                    let size = [rgba.width() as usize, rgba.height() as usize];
                    let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                    let tex = ctx.load_texture(format!("favicon:{host}"), color, egui::TextureOptions::LINEAR);
                    self.bm_icons.insert(host, tex);
                    continue;
                }
            }
            match self.bm_icon_state.get(&host) {
                Some(BmIconState::Pending) => continue,
                Some(BmIconState::Failed(t)) if t.elapsed() < Duration::from_secs(1800) => continue,
                _ => {}
            }
            // Icons are only fetched through Tor, so the sites never see the real IP.
            if !tor_up || !(self.cfg.bookmark_icons_auto || self.bm_icon_force.contains(&host)) {
                continue;
            }
            self.spawn_icon_fetch(ctx, &store, host, fetch_host, skip_clearnet_probe);
        }
    }

    /// Downloads one site icon through Tor (a circuit of its own) into the encrypted cache.
    fn spawn_icon_fetch(&mut self, ctx: &egui::Context, store: &tcp_core::icon_store::IconStore, host: String, fetch_host: String, skip_clearnet_probe: bool) {
        self.bm_icon_state.insert(host.clone(), BmIconState::Pending);
        // A SOCKS user name per site puts each one on its own circuit.
        let proxy = format!(
            "socks5://{}:x@127.0.0.1:{}",
            tcp_core::favicon::isolation_user(&fetch_host),
            self.cfg.network.socks_port
        );
        let tx = self.bm_icon_tx.clone();
        let ptx = self.bm_probe_tx.clone();
        let rctx = ctx.clone();
        let store = store.clone();
        std::thread::spawn(move || {
            // The front page request also tells whether the site has an .onion address.
            if !skip_clearnet_probe {
                let probe = tcp_core::favicon::probe_site(&fetch_host, Some(&proxy));
                let _ = ptx.send((host.clone(), probe));
            }
            let res = tcp_core::favicon::fetch_favicon(&fetch_host, Some(&proxy)).and_then(|bytes| {
                let thumb = decode_icon(&bytes)?.thumbnail(64, 64);
                let mut png = std::io::Cursor::new(Vec::new());
                thumb.write_to(&mut png, image::ImageFormat::Png).map_err(|e| e.to_string())?;
                store.save(&host, png.get_ref())
            });
            let _ = tx.send((host, res));
            rctx.request_repaint();
        });
    }

    /// The "Download icon" button of the add / edit dialog (also for an entry not saved yet).
    fn download_icon_now(&mut self, ctx: &egui::Context, host: String, fetch_host: String) {
        let Some(store) = self.icon_store() else { return };
        if !matches!(self.tor_state, TorProcessState::Running) {
            self.save_banner = crate::i18n::tr("bookmarks.icons_waiting").to_string();
            return;
        }
        self.bm_icon_force.insert(host.clone());
        self.bm_icon_state.remove(&host);
        let skip = tcp_core::favicon::is_onion(&fetch_host);
        self.spawn_icon_fetch(ctx, &store, host, fetch_host, skip);
    }

    /// "Find the official .onion": asks the site (through Tor) for its Onion-Location.
    fn poll_onion_detect(&mut self, ctx: &egui::Context) {
        let req: Option<String> = ctx.data_mut(|d| d.remove_temp(egui::Id::new(crate::views::bookmarks::DETECT_REQ)));
        if let Some(address) = req {
            match tcp_core::favicon::host_of(&address).filter(|_| matches!(self.tor_state, TorProcessState::Running)) {
                Some(host) => {
                    let proxy = format!(
                        "socks5://{}:x@127.0.0.1:{}",
                        tcp_core::favicon::isolation_user(&host),
                        self.cfg.network.socks_port
                    );
                    let tx = self.bm_detect_tx.clone();
                    let rctx = ctx.clone();
                    std::thread::spawn(move || {
                        let p = tcp_core::favicon::probe_site(&host, Some(&proxy));
                        let res = match p.error {
                            Some(e) if p.onion_location.is_none() => Err(e),
                            _ => Ok(p.onion_location),
                        };
                        let _ = tx.send((address, res));
                        rctx.request_repaint();
                    });
                    self.log_query(
                        crate::i18n::tr("app.bookmarks.q_check"),
                        crate::i18n::tr("app.bookmarks.q_target"),
                        crate::i18n::tr("app.onionoo_batch_enrich.via_tor"),
                    );
                }
                None => {
                    let r: Result<Option<String>, String> = Err(crate::i18n::tr("bookmarks.detect_need_tor").to_string());
                    ctx.data_mut(|d| d.insert_temp(egui::Id::new(crate::views::bookmarks::DETECT_RESULT), (address, r)));
                }
            }
        }
        while let Ok(r) = self.bm_detect_rx.try_recv() {
            ctx.data_mut(|d| d.insert_temp(egui::Id::new(crate::views::bookmarks::DETECT_RESULT), r));
        }
    }

    /// Copies text kept out of clipboard history and the cloud clipboard when the system
    /// allows it, else with the ordinary clipboard.
    fn copy_private(&self, ctx: &egui::Context, text: String) {
        let hwnd = resolve_tray_hwnd(&self.shared_hwnd);
        if crate::platform::clipboard::copy_private(hwnd, &text).is_err() {
            ctx.copy_text(text);
        }
    }

    fn builtin_cache_path(&self) -> PathBuf {
        self.profile.profile_dir.join(tcp_core::profile::BUILTIN_BRIDGES_FILE)
    }

    /// Built-in bridges of a kind: the Moat update when cached, else the snapshot.
    fn builtin_bridge_lines(&self, kind: &str) -> Vec<String> {
        let cached = self.builtin_cache.get(kind);
        if cached.is_empty() {
            tcp_core::moat::snapshot(kind).iter().map(|s| s.to_string()).collect()
        } else {
            cached.to_vec()
        }
    }

    /// The bridge lines currently configured (built-in set or the custom list).
    fn configured_bridge_lines(&self) -> Vec<String> {
        match self.cfg.network.bridge_mode {
            tcp_core::config::BridgeMode::BuiltIn => self.builtin_bridge_lines(&self.cfg.network.builtin_bridge_kind),
            tcp_core::config::BridgeMode::Custom => self.cfg.network.bridges.clone(),
        }
    }

    /// Route for a Moat request; `Err` explains why it cannot be sent now.
    fn moat_route(&self) -> Result<(tcp_core::moat::MoatRoute, &'static str), String> {
        use tcp_core::config::MoatRouteMode;
        let tor_up = matches!(self.tor_state, TorProcessState::Running);
        let mode = match self.cfg.network.moat_route {
            MoatRouteMode::Auto => {
                if tor_up {
                    MoatRouteMode::ViaTor
                } else {
                    MoatRouteMode::Meek
                }
            }
            m => m,
        };
        match mode {
            MoatRouteMode::ViaTor => {
                if !tor_up {
                    return Err(crate::i18n::tr("app.moat.tor_not_running").to_string());
                }
                Ok((
                    tcp_core::moat::MoatRoute::Socks(format!("socks5://127.0.0.1:{}", self.cfg.network.socks_port)),
                    "tor",
                ))
            }
            MoatRouteMode::Direct => Ok((tcp_core::moat::MoatRoute::Direct, "direct")),
            _ => {
                let exe = self
                    .cfg
                    .transports
                    .entries
                    .iter()
                    .find(|e| {
                        !e.role.eq_ignore_ascii_case("server")
                            && e.protocols.split(',').any(|p| p.trim().eq_ignore_ascii_case("meek_lite"))
                    })
                    .map(|e| self.pt_dir.join(&e.executable))
                    .unwrap_or_else(|| self.pt_dir.join("lyrebird.exe"));
                Ok((
                    tcp_core::moat::MoatRoute::Meek {
                        lyrebird: exe,
                        state_dir: self.profile.profile_dir.join("moat_pt_state"),
                        reflector: self.cfg.network.moat_meek_reflector.clone(),
                        front: self.cfg.network.moat_meek_front.clone(),
                    },
                    "meek",
                ))
            }
        }
    }

    /// Starts a Moat request in the background (one at a time).
    fn start_moat_job(&mut self, ctx: &egui::Context, kind: crate::views::settings::MoatJobKind, quiet: bool) {
        use crate::views::settings::MoatJobKind;
        if self.moat_rx.is_some() {
            return;
        }
        let (route, route_id) = match self.moat_route() {
            Ok(r) => r,
            Err(e) => {
                if !quiet {
                    self.moat_view.status = e;
                    self.moat_view.status_ok = false;
                }
                return;
            }
        };
        let (what, label) = match kind {
            MoatJobKind::Builtin => ("circumvention/builtin", crate::i18n::tr("app.moat.q_builtin")),
            MoatJobKind::Settings => ("circumvention/settings", crate::i18n::tr("app.moat.q_settings")),
            MoatJobKind::Map => ("circumvention/map", crate::i18n::tr("app.moat.q_map")),
        };
        let target = if route_id == "tor" {
            crate::trf!("app.moat.q_target_onion", what = what)
        } else {
            format!("bridges.torproject.org/moat/{what}")
        };
        self.log_query(
            label,
            &target,
            match route_id {
                "tor" => crate::i18n::tr("app.onionoo_batch_enrich.via_tor"),
                "meek" => crate::i18n::tr("settings.moat.route_meek"),
                _ => crate::i18n::tr("app.onionoo_batch_enrich.direct"),
            },
        );
        if !quiet {
            self.moat_view.busy = Some(kind);
            self.moat_view.status.clear();
        }
        if kind == MoatJobKind::Settings {
            self.moat_view.settings_for = Some(self.cfg.network.moat_country.clone());
            self.moat_view.settings.clear();
        } else if !quiet {
            // Status shown on the built-in card, not the recommendation card.
            if kind == MoatJobKind::Builtin {
                self.moat_view.settings_for = None;
            }
        }
        let country = self.cfg.network.moat_country.clone();
        let (tx, rx) = std_mpsc::channel();
        self.moat_rx = Some(rx);
        let rctx = ctx.clone();
        std::thread::spawn(move || {
            let res = match tcp_core::moat::MoatSession::open(&route) {
                Err(e) => match kind {
                    MoatJobKind::Builtin => MoatJobResult::Builtin(Err(e), route_id),
                    MoatJobKind::Settings => MoatJobResult::Settings(Err(e), country),
                    MoatJobKind::Map => MoatJobResult::Map(Err(e)),
                },
                Ok(sess) => match kind {
                    MoatJobKind::Builtin => MoatJobResult::Builtin(sess.builtin(), route_id),
                    MoatJobKind::Settings => {
                        let r = sess.settings(&country, &[]).and_then(|v| {
                            if v.is_empty() && country.is_empty() {
                                sess.defaults()
                            } else {
                                Ok(v)
                            }
                        });
                        MoatJobResult::Settings(r, country)
                    }
                    MoatJobKind::Map => MoatJobResult::Map(sess.map()),
                },
            };
            let _ = tx.send(res);
            rctx.request_repaint();
        });
    }

    fn poll_moat(&mut self) {
        let Some(rx) = &self.moat_rx else { return };
        let Ok(res) = rx.try_recv() else { return };
        self.moat_rx = None;
        let quiet = self.moat_view.busy.is_none();
        self.moat_view.busy = None;
        match res {
            MoatJobResult::Builtin(Ok(map), route) => {
                let kinds = map.len();
                let all_lines: Vec<String> = map.values().flatten().cloned().collect();
                if self.bridge_cache.reset_fail_streaks(&all_lines) {
                    self.save_bridge_cache();
                }
                self.builtin_cache = tcp_core::moat::BuiltinBridgesCache {
                    fetched_unix: tcp_core::clock::unix_now_u64(),
                    route: route.to_string(),
                    bridges: map,
                };
                if let Err(e) = self.builtin_cache.save_atomic(&self.builtin_cache_path()) {
                    self.push_log(crate::trf!("app.moat.cache_save_failed", e = e));
                }
                self.push_log(crate::trf!("app.moat.builtin_updated", n = kinds));
                self.moat_view.status = crate::trf!("settings.moat.updated", n = kinds);
                self.moat_view.status_ok = true;
            }
            MoatJobResult::Builtin(Err(e), _) => {
                self.push_log(crate::trf!("app.moat.builtin_failed", e = e));
                if !quiet {
                    self.moat_view.status = crate::trf!("settings.moat.failed", e = e);
                    self.moat_view.status_ok = false;
                }
            }
            MoatJobResult::Settings(res, _) if self.assist_waiting_moat => {
                self.assist_got_settings(res);
            }
            MoatJobResult::Settings(Ok(list), cc) => {
                self.moat_view.status = crate::trf!("settings.moat.reco_done", n = list.len());
                self.moat_view.status_ok = true;
                self.moat_view.settings = list;
                self.moat_view.settings_for = Some(cc);
            }
            MoatJobResult::Settings(Err(e), _cc) => {
                self.moat_view.status = crate::trf!("settings.moat.failed", e = e);
                self.moat_view.status_ok = false;
                self.moat_view.settings_for = None;
            }
            MoatJobResult::Map(Ok(m)) => {
                self.moat_view.status = crate::trf!("settings.moat.map_done", n = m.len());
                self.moat_view.status_ok = true;
                self.moat_view.map = m;
            }
            MoatJobResult::Map(Err(e)) => {
                self.moat_view.status = crate::trf!("settings.moat.failed", e = e);
                self.moat_view.status_ok = false;
            }
        }
    }

    /// After Tor connects: refresh the built-in bridges through Tor when the cache is old.
    fn maybe_auto_update_builtin(&mut self, ctx: &egui::Context) {
        if self.moat_auto_checked || !self.cfg.network.moat_auto_update {
            return;
        }
        self.moat_auto_checked = true;
        let now = tcp_core::clock::unix_now_u64();
        let max_age = self.cfg.network.moat_update_days.max(1) as u64 * 86_400;
        if now.saturating_sub(self.builtin_cache.fetched_unix) < max_age {
            return;
        }
        // Automatic updates only go through Tor: no direct or meek traffic unasked.
        let saved = self.cfg.network.moat_route;
        self.cfg.network.moat_route = tcp_core::config::MoatRouteMode::ViaTor;
        self.start_moat_job(ctx, crate::views::settings::MoatJobKind::Builtin, true);
        self.cfg.network.moat_route = saved;
    }

    fn fallback_cache_path(&self) -> PathBuf {
        self.profile.profile_dir.join(tcp_core::profile::FALLBACK_DIRS_FILE)
    }

    /// Fetches the official list of fallback directories, through Tor only.
    fn start_fallback_update(&mut self, ctx: &egui::Context) {
        if self.fallback_rx.is_some() || !matches!(self.tor_state, TorProcessState::Running) {
            return;
        }
        self.fallback_view.busy = true;
        self.fallback_view.status.clear();
        let proxy = format!("socks5://127.0.0.1:{}", self.cfg.network.socks_port);
        let (tx, rx) = std_mpsc::channel();
        self.fallback_rx = Some(rx);
        let rctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(tcp_core::fallback_dirs::fetch(&proxy));
            rctx.request_repaint();
        });
    }

    fn poll_fallback_update(&mut self) {
        let Some(rx) = &self.fallback_rx else { return };
        let res = match rx.try_recv() {
            Ok(res) => res,
            Err(std_mpsc::TryRecvError::Empty) => return,
            Err(std_mpsc::TryRecvError::Disconnected) => Err("—".to_string()),
        };
        self.fallback_rx = None;
        self.fallback_view.busy = false;
        self.fallback_view.status_ok = res.is_ok();
        match res {
            Ok(list) => {
                let n = list.lines.len();
                let changed = self.fallback_view.cache.update(list, tcp_core::clock::unix_now_u64());
                if let Err(e) = self.fallback_view.cache.save_atomic(&self.fallback_cache_path()) {
                    self.push_log(crate::trf!("app.fallback.save_failed", e = e));
                }
                self.fallback_view.status = if changed {
                    self.push_log(crate::trf!("app.fallback.updated", n = n));
                    crate::trf!("settings.lists.fb_updated", n = n)
                } else {
                    crate::i18n::tr("settings.lists.fb_up_to_date").to_string()
                };
            }
            Err(e) => {
                self.push_log(crate::trf!("app.fallback.failed", e = e));
                self.fallback_view.status = crate::trf!("settings.moat.failed", e = e);
            }
        }
    }

    /// After Tor connects: refresh the built-in fallback directories when they are in
    /// use and were last fetched a while ago.
    fn maybe_auto_update_fallback(&mut self, ctx: &egui::Context) {
        if self.fallback_auto_checked || !tcp_core::outbound::fallback_update_on(&self.cfg) {
            return;
        }
        self.fallback_auto_checked = true;
        if self.fallback_view.cache.is_old(tcp_core::clock::unix_now_u64()) {
            self.start_fallback_update(ctx);
        }
    }

    fn bridge_cache_path(&self) -> PathBuf {
        self.profile.profile_dir.join(tcp_core::profile::BRIDGE_CACHE_FILE)
    }

    /// Loads the bridge list from the configured source (settings or external file).
    fn load_bridge_source(&mut self) -> Vec<String> {
        match self.cfg.network.bridges_source {
            tcp_core::config::BridgeSource::Inline => {
                tcp_core::bridges::dedupe_bridges(self.cfg.network.bridges.clone())
            }
            tcp_core::config::BridgeSource::File => {
                let path = PathBuf::from(self.cfg.network.bridges_file_path.trim());
                match tcp_core::bridges::read_bridges_file(&path) {
                    Ok(list) => {
                        self.bridge_file_status = crate::trf!("app.load_bridge_source.read_bridges_skipped_invalid_duplicate", a0 = list.bridges.len(), a1 = list.rejected, a2 = list.duplicates);
                        list.bridges
                    }
                    Err(e) => {
                        self.bridge_file_status = crate::trf!("app.load_bridge_source.failed_read_bridges_file", e = e);
                        self.push_log(crate::trf!("app.load_bridge_source.tcp_failed_read_external_bridges_file", e = e));
                        Vec::new()
                    }
                }
            }
        }
    }

    fn sort_bridges_by_priority(&self, items: &mut [String]) {
        match self.cfg.network.bridges_priority {
            // "By connection record": what Tor reported — working recently first, never
            // working (or not tried yet) after, failing in a row last.
            tcp_core::config::BridgePriorityMode::Ping => {
                items.sort_by_key(|l| {
                    let h = self.bridge_cache.health_of(l);
                    (h.fail_streak, std::cmp::Reverse(h.last_ok_unix))
                });
            }
            tcp_core::config::BridgePriorityMode::Random => {
                let mut seed = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0x9E37_79B9_7F4A_7C15);
                for i in (1..items.len()).rev() {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    let j = (seed as usize) % (i + 1);
                    items.swap(i, j);
                }
            }
            tcp_core::config::BridgePriorityMode::Order
            | tcp_core::config::BridgePriorityMode::Bandwidth => {}
        }
    }

    /// Builds the bridge set for this Tor start.
    ///
    /// 1. load bridges from settings or the external file, de-duplicated;
    /// 2. with "replace failing bridges" on, leave out (and, with caching on, queue for
    ///    a later try) the bridges Tor reported failing `bridge_max_dir_errors` times in
    ///    a row, and order by the configured priority (nothing is probed);
    /// 3. with a bridge limit, keep the first N active and move the overflow into the
    ///    cache queue (when "cache new bridges" is on);
    /// 4. refill a short active set from the cache queue (skipping bridges reported
    ///    failing; those are discarded after `bridge_max_dir_errors` turns);
    /// 5. write the result back to settings / the external file (never in read-only mode).
    ///
    /// Returns the bridges to put in torrc, or `None` when bridges are not used.
    fn prepare_bridges_for_torrc(&mut self) -> Option<Vec<String>> {
        if self.cfg.server.mode != tcp_core::config::ServerMode::None {
            return None;
        }
        // Connection assist: the bridges being tried this session.
        if let Some(lines) = &self.assist_override {
            return Some(lines.clone());
        }
        if !self.cfg.network.use_bridges {
            return None;
        }
        if self.cfg.network.bridge_mode == tcp_core::config::BridgeMode::BuiltIn {
            // Built-in bridges are read-only: no probing queue and no write-back,
            // though repeatedly failing entries can be temporarily skipped.
            let all = self.builtin_bridge_lines(&self.cfg.network.builtin_bridge_kind);
            let max_errors = self.cfg.network.bridge_max_dir_errors;
            if self.cfg.network.exclude_unsuitable_bridges && max_errors > 0 && !all.is_empty() {
                let (healthy, skipped) = self.bridge_cache.filter_healthy_builtin(&all, max_errors);
                if skipped > 0 {
                    self.push_log(crate::trf!(
                        "app.bridges.builtin_skipped_failing",
                        skipped = skipped,
                        kept = healthy.len()
                    ));
                } else if all
                    .iter()
                    .all(|l| self.bridge_cache.health_of(l).fail_streak >= max_errors)
                {
                    self.push_log(crate::trf!(
                        "app.bridges.builtin_all_failing_fallback",
                        n = all.len()
                    ));
                }
                return Some(healthy);
            }
            return Some(all);
        }
        let source = self.load_bridge_source();
        let caching = self.cfg.network.cache_new_bridges;
        let capacity = self.cfg.network.bridge_queue_size as usize;
        let max_errors = self.cfg.network.bridge_max_dir_errors;
        let limit = (self.cfg.network.use_bridges_limit && self.cfg.network.bridges_limit_max > 0)
            .then_some(self.cfg.network.bridges_limit_max as usize);
        // No probing: the panel never connects to bridges itself (that would show the
        // network a Tor user). Bridges are judged by what Tor reported about them
        // (GUARD events): one failing `max_errors` times in a row is not used.
        let failing = |cache: &tcp_core::bridges::BridgeCache, line: &str| {
            max_errors > 0 && cache.health_of(line).fail_streak >= max_errors
        };
        // Starred bridges are always used, first, in their own order: never left out,
        // queued or reordered; they still count towards the limit when it allows them.
        let pins = self.cfg.network.pinned_bridges.clone();
        let (pinned, mut items): (Vec<String>, Vec<String>) =
            source.into_iter().partition(|l| tcp_core::bridges::is_pinned(l, &pins));
        let limit = limit.map(|n| n.saturating_sub(pinned.len()));
        if self.cfg.network.exclude_unsuitable_bridges {
            let (good, bad): (Vec<String>, Vec<String>) =
                items.into_iter().partition(|l| !failing(&self.bridge_cache, l));
            if caching && !bad.is_empty() {
                let active_keys = tcp_core::bridges::key_set(&good);
                let queued = self.bridge_cache.enqueue(bad, 1, capacity, &active_keys);
                if queued > 0 {
                    self.push_log(crate::trf!("app.prepare_bridges_for_torrc.tcp_moved_unreachable_bridges_spare_queue", queued = queued));
                }
            }
            items = good;
        }
        self.sort_bridges_by_priority(&mut items);

        let ordered: Vec<String> = items;
        let (mut active, overflow) = if caching && limit == Some(0) {
            // The starred bridges fill the limit: the others wait in the queue.
            (Vec::new(), ordered)
        } else if caching {
            tcp_core::bridges::split_active(ordered, limit)
        } else {
            (ordered, Vec::new())
        };
        if !overflow.is_empty() {
            let keys = tcp_core::bridges::key_set(&active);
            let queued = self.bridge_cache.enqueue(overflow, 0, capacity, &keys);
            self.push_log(crate::trf!("app.prepare_bridges_for_torrc.tcp_bridge_limit_reached_extra_bridges", queued = queued, a0 = self.bridge_cache.len()));
        }

        // Refill from the cache queue when the active set is short.
        if caching && !self.bridge_cache.is_empty() {
            let want = match limit {
                Some(n) => n,
                None if pinned.is_empty() => 1,
                None => 0,
            };
            let mut rounds = 0;
            while active.len() < want && !self.bridge_cache.is_empty() && rounds < 4 {
                rounds += 1;
                let batch = self.bridge_cache.take_front((want - active.len()) * 2);
                let active_keys = tcp_core::bridges::key_set(&active);
                for entry in batch {
                    let dup = tcp_core::bridges::bridge_key(&entry.line)
                        .is_some_and(|k| active_keys.contains(&k));
                    if dup {
                        continue;
                    }
                    let usable = !failing(&self.bridge_cache, &entry.line);
                    if usable && active.len() < want {
                        active.push(entry.line);
                    } else if usable {
                        let _ = self.bridge_cache.enqueue([entry.line], entry.failures, capacity, &active_keys);
                    } else {
                        let _ = self.bridge_cache.requeue_failed(entry, max_errors, capacity);
                    }
                }
            }
            if !active.is_empty() {
                self.push_log(crate::trf!("app.prepare_bridges_for_torrc.tcp_using_bridges_left_spare_queue", a0 = active.len(), a1 = self.bridge_cache.len()));
            }
        }
        if let Err(e) = self.bridge_cache.save_atomic(&self.bridge_cache_path()) {
            self.push_log(crate::trf!("app.prepare_bridges_for_torrc.tcp_could_not_save_bridge_queue", e = e));
        }
        let mut active = {
            let mut all = pinned;
            all.extend(active);
            all
        };
        active.dedup();

        // Persist the processed list to its source.
        match self.cfg.network.bridges_source {
            tcp_core::config::BridgeSource::Inline => {
                self.cfg.network.bridges = active.clone();
                self.bridges_text = self.cfg.network.bridges.join("\n");
            }
            tcp_core::config::BridgeSource::File => {
                if self.cfg.network.bridges_file_read_only {
                    self.bridge_file_status.push_str(crate::i18n::tr("app.prepare_bridges_for_torrc.read_only_file_not_rewritten"));
                } else if !active.is_empty() {
                    let path = PathBuf::from(self.cfg.network.bridges_file_path.trim());
                    if let Err(e) = tcp_core::bridges::write_bridges_file(
                        &path,
                        &active,
                        self.cfg.network.bridges_file_format,
                        self.cfg.network.bridges_file_line_ending,
                    ) {
                        self.push_log(crate::trf!("app.prepare_bridges_for_torrc.tcp_failed_write_back_external_bridges", e = e));
                    }
                }
            }
        }
        Some(active)
    }

    /// Tor reported on an entry: when it is one of the bridges in use, remember the
    /// result (the only source of bridge health: the panel never probes bridges).
    fn note_bridge_health(&mut self, relay: &str, status: &str) {
        if self.active_bridges.is_empty() {
            return;
        }
        let ok = match status.to_ascii_uppercase().as_str() {
            "UP" | "GOOD" => true,
            "DOWN" | "BAD" => false,
            _ => return,
        };
        // "$FINGERPRINT~nickname" (or "=nickname").
        let fp = relay.trim_start_matches('$').split(['~', '=']).next().unwrap_or("");
        if fp.is_empty() {
            return;
        }
        let Some(line) = self.active_bridges.iter().find(|l| {
            tcp_core::parsers::parse_bridge_line(l)
                .and_then(|p| p.fingerprint)
                .is_some_and(|f| f.trim_start_matches('$').eq_ignore_ascii_case(fp))
        }) else {
            return;
        };
        let Some(key) = tcp_core::bridges::bridge_key(line) else {
            return;
        };
        let streak = self.bridge_cache.record_health(&key, ok);
        self.save_bridge_cache();
        let max = self.cfg.network.bridge_max_dir_errors;
        if !ok && max > 0 && streak == max && self.cfg.network.exclude_unsuitable_bridges {
            if self.cfg.network.bridge_mode == tcp_core::config::BridgeMode::BuiltIn {
                self.push_log(crate::trf!("app.bridges.builtin_failing_will_skip", n = streak));
            } else {
                self.push_log(crate::trf!("app.bridges.failing_will_replace", n = streak));
            }
            self.bridge_rotate_due = true;
        }
    }

    /// Replaces the failing bridges of the running Tor (from the list and the spare
    /// queue), at most once per "check delay".
    fn rotate_failing_bridges(&mut self) {
        if !self.bridge_rotate_due || self.ctrl_cmd_tx.is_none() {
            return;
        }
        let delay = Duration::from_secs(u64::from(self.cfg.network.bridge_check_delay_secs.max(1)));
        if self.last_bridge_rotation.is_some_and(|t| t.elapsed() < delay) {
            return;
        }
        self.bridge_rotate_due = false;
        self.last_bridge_rotation = Some(Instant::now());
        let Some(active) = self.prepare_bridges_for_torrc() else {
            return;
        };
        let is_builtin = self.cfg.network.bridge_mode == tcp_core::config::BridgeMode::BuiltIn;
        let old = tcp_core::bridges::key_set(&self.active_bridges);
        let new = tcp_core::bridges::key_set(&active);
        if active.is_empty() || old == new {
            let msg = if is_builtin {
                crate::i18n::tr("app.bridges.builtin_no_healthy_remaining")
            } else {
                crate::i18n::tr("app.bridges.no_replacement")
            };
            self.push_log(msg.to_string());
            return;
        }
        if let Some(tx) = &self.ctrl_cmd_tx {
            let pairs: Vec<(String, String)> = active.iter().map(|l| ("Bridge".to_string(), l.clone())).collect();
            let _ = tx.try_send(ControlCommand::SetConf(pairs));
        }
        if is_builtin {
            self.push_log(crate::trf!("app.bridges.builtin_rotated", n = active.len()));
        } else {
            self.push_log(crate::trf!("app.bridges.replaced", n = active.len()));
        }
        self.active_bridges = active;
    }

    fn sync_bridge_added_timestamps(&mut self) {
        let lines = self.configured_bridge_lines();
        if self.bridge_cache.ensure_added_timestamps(&lines) {
            self.save_bridge_cache();
        }
    }

    /// Notes when each custom fallback directory was added, for the page that lists them.
    fn sync_fallback_dates(&mut self) {
        if self.bridge_cache.sync_fallback_dirs(self.cfg.network.fallback_dirs.iter().map(String::as_str)) {
            self.save_bridge_cache();
        }
    }

    fn reload_bridges_file_now(&mut self) {
        if self.cfg.network.bridges_source == tcp_core::config::BridgeSource::File {
            let _ = self.load_bridge_source();
            self.sync_bridge_added_timestamps();
            self.push_log(format!("[TCP] {}", self.bridge_file_status));
        }
    }

    /// Saves the settings; a failure is shown and logged.
    fn save_settings(&mut self) {
        if let Err(e) = self.cfg.save_atomic(&self.profile.settings_file) {
            self.report_save_error(&e.to_string());
        }
    }

    /// Saves the spare bridges and what is known about the bridges.
    fn save_bridge_cache(&mut self) {
        let path = self.bridge_cache_path();
        if let Err(e) = self.bridge_cache.save_atomic(&path) {
            self.report_save_error(&e.to_string());
        }
    }

    fn report_save_error(&mut self, e: &str) {
        let msg = crate::trf!("app.save_and_apply_config.save_failed", e = e);
        // While the message is on screen the same failure is not logged again.
        if self.save_banner != msg {
            self.push_log(format!("[TCP] {msg}"));
        }
        self.save_banner = msg;
    }

    /// Copies of `secrets.dat` that still hold the address book after it was encrypted.
    fn book_copies_note(&mut self) -> Option<String> {
        let left = std::mem::take(&mut self.cfg.book_copies_left);
        (!left.is_empty()).then(|| crate::trf!("lock.copies_left", files = left.join(", ")))
    }

    fn save_and_apply_config(&mut self) {
        self.sync_bridge_added_timestamps();
        match self.cfg.save_atomic(&self.profile.settings_file) {
            Ok(_) => {
                let is_running = !matches!(
                    self.tor_state,
                    TorProcessState::Stopped | TorProcessState::Error(_)
                );
                if is_running {
                    self.push_log(crate::i18n::tr("app.save_and_apply_config.tcp_bridge_network_settings_saved_restarting").to_string());
                    self.stop_tor();
                    self.start_tor();
                } else {
                    self.push_log(crate::i18n::tr("app.save_and_apply_config.tcp_settings_saved_applied_next_time").to_string());
                }
            }
            Err(e) => self.save_banner = crate::trf!("app.save_and_apply_config.save_failed", e = e),
        }
    }

    fn check_configured_ports(&self) -> Vec<(String, u16, String)> {
        let mut enabled: Vec<(&'static str, u16)> = vec![
            ("SOCKS5 Port", self.cfg.network.socks_port),
            ("HTTP Tunnel Port", self.cfg.network.http_tunnel_port),
            ("ControlPort", self.cfg.network.control_port),
        ];
        if self.cfg.network.dns_port > 0 {
            enabled.push(("DNS Port", self.cfg.network.dns_port));
        }
        if self.cfg.network.trans_port > 0 {
            enabled.push(("TransPort", self.cfg.network.trans_port));
        }
        if let Some(p) = self.cfg.network.metrics_port.filter(|&p| p > 0) {
            enabled.push(("MetricsPort", p));
        }

        let mut conflicts = Vec::new();
        let mut seen: HashMap<u16, &'static str> = HashMap::new();
        for &(label, port) in &enabled {
            if port == 0 {
                continue;
            }
            if let Some(prev_label) = seen.get(&port) {
                conflicts.push((
                    label.to_string(),
                    port,
                    crate::trf!("app.check_configured_ports.same_as", prev_label = prev_label),
                ));
                continue;
            }
            seen.insert(port, label);
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_err() {
                conflicts.push((label.to_string(), port, crate::i18n::tr("app.check_configured_ports.used_by_another_program").to_string()));
            }
        }
        conflicts
    }

    /// The exits carrying connections now, most connections first: the last hop of
    /// every general / Conflux circuit with attached streams (onion-service circuits
    /// end at a rendezvous point, not an exit). The IP is the relay's address in the
    /// consensus; the address it actually connects out from can differ ("Look up").
    fn active_exits(&self) -> Vec<crate::views::monitor::ActiveExit> {
        let mut by_circ: HashMap<&str, usize> = HashMap::new();
        for st in self.streams.values() {
            if !st.circuit_id.is_empty() && st.circuit_id != "0" {
                *by_circ.entry(st.circuit_id.as_str()).or_default() += 1;
            }
        }
        let mut out: Vec<crate::views::monitor::ActiveExit> = Vec::new();
        for (cid, n) in by_circ {
            let Some(c) = self.circuits.get(cid) else {
                continue;
            };
            let purpose = c.purpose.to_ascii_uppercase();
            if !(purpose == "GENERAL" || purpose.starts_with("CONFLUX")) {
                continue;
            }
            let Some(last) = c.hops.last() else {
                continue;
            };
            let fp = last.fingerprint.trim_start_matches('$');
            let r = self.routers.iter().find(|r| {
                (!fp.is_empty() && r.fingerprint.trim_start_matches('$').eq_ignore_ascii_case(fp))
                    || (fp.is_empty() && !last.nickname.is_empty() && r.nickname.eq_ignore_ascii_case(&last.nickname))
            });
            let (cc, ip, nickname) = match r {
                Some(r) => (r.country_code.clone(), r.ipv4.map(|ip| ip.to_string()).unwrap_or_default(), r.nickname.clone()),
                None => (String::new(), String::new(), last.nickname.clone()),
            };
            if let Some(e) = out.iter_mut().find(|e| e.ip == ip && e.nickname == nickname) {
                e.streams += n;
            } else {
                out.push(crate::views::monitor::ActiveExit { cc, ip, nickname, streams: n });
            }
        }
        out.sort_by(|a, b| b.streams.cmp(&a.streams).then_with(|| a.ip.cmp(&b.ip)));
        out
    }

    /// The exit shown as "the" exit: the one carrying the most connections (none while
    /// nothing is connected).
    fn refresh_active_exits(&mut self) {
        // After a pause (window hidden, nothing processed) the changes since then have no
        // known time: take the new state without marking events on the chart.
        let resumed = self.last_exit_refresh.is_some_and(|t| t.elapsed() > Duration::from_secs(3));
        self.last_exit_refresh = Some(Instant::now());
        let prev = (self.exit_ip.clone(), self.exit_country.clone());
        self.active_exits = self.active_exits();
        match self.active_exits.first() {
            Some(e) => {
                self.exit_ip = e.ip.clone();
                self.exit_country = e.cc.clone();
            }
            None => {
                self.exit_ip.clear();
                self.exit_country.clear();
            }
        }
        let label = |cc: &str, ip: &str| {
            if cc.is_empty() { ip.to_string() } else { format!("{} · {ip}", country_name(cc)) }
        };
        if !resumed && !prev.0.is_empty() && !self.exit_ip.is_empty() && prev.0 != self.exit_ip {
            let detail = format!("{} → {}", label(&prev.1, &prev.0), label(&self.exit_country, &self.exit_ip));
            self.traffic.push_event(ChartEventKind::ExitChanged, detail);
        }
        // General and Conflux circuits that started carrying connections.
        let carrying: HashSet<String> = self
            .streams
            .values()
            .map(|st| st.circuit_id.as_str())
            .filter(|cid| !cid.is_empty() && *cid != "0")
            .filter(|cid| {
                self.circuits.get(*cid).is_some_and(|c| {
                    let p = c.purpose.to_ascii_uppercase();
                    p == "GENERAL" || p.starts_with("CONFLUX")
                })
            })
            .map(str::to_string)
            .collect();
        let new_ids: Vec<String> = if resumed {
            Vec::new()
        } else {
            carrying.difference(&self.circs_with_streams).cloned().collect()
        };
        for cid in new_ids {
            let Some(c) = self.circuits.get(&cid) else { continue };
            let exit = c.hops.last().and_then(|h| {
                let fp = h.fingerprint.trim_start_matches('$');
                self.routers.iter().find(|r| r.fingerprint.trim_start_matches('$').eq_ignore_ascii_case(fp))
            });
            let mut detail = match exit {
                Some(r) => label(&r.country_code, &r.ipv4.map(|ip| ip.to_string()).unwrap_or_default()),
                None => c.hops.last().map(|h| h.nickname.clone()).unwrap_or_default(),
            };
            detail = format!("#{cid} · {detail}");
            // The destination is browsing history: only when asked for.
            if self.cfg.general.chart_event_targets {
                if let Some(st) = self.streams.values().find(|st| st.circuit_id == cid) {
                    detail.push_str(&format!(" · {}", st.target));
                }
            }
            self.traffic.push_event(ChartEventKind::NewCircuit, detail);
        }
        self.circs_with_streams = carrying;
    }

    /// Seconds until "New circuit" can be used again (0: ready).
    fn newnym_wait_secs(&self) -> u64 {
        self.newnym_ready_at
            .and_then(|t| t.checked_duration_since(Instant::now()))
            .map_or(0, |d| d.as_secs() + 1)
    }

    /// Asks Tor for new circuits (`NEWNYM`: connections made from now on use new
    /// circuits). With `close_existing`, the general and Conflux circuits in use are
    /// closed as well, which ends the connections on them at once; without it they
    /// keep their circuit until they finish.
    fn trigger_new_circuit(&mut self, log_msg: &str, notify_title: &str, notify_body: &str, close_existing: bool) {
        if let Some(tx) = &self.ctrl_cmd_tx {
            let _ = tx.try_send(ControlCommand::NewNym);
            self.traffic.push_event(
                ChartEventKind::NewNym,
                crate::i18n::tr(if close_existing { "chart.ev.newnym_close" } else { "chart.ev.newnym_new_only" }),
            );
            if close_existing {
                let close_ids: Vec<String> = self
                    .circuits
                    .values()
                    .filter(|c| {
                        !matches!(
                            c.status,
                            tcp_core::models::CircuitStatus::Closed
                                | tcp_core::models::CircuitStatus::Failed
                        ) && (c.purpose.eq_ignore_ascii_case("GENERAL")
                            || c.purpose.to_ascii_uppercase().starts_with("CONFLUX"))
                    })
                    .take(16)
                    .map(|c| c.id.clone())
                    .collect();
                for id in close_ids {
                    let _ = tx.try_send(ControlCommand::CloseCircuit(id));
                }
                let _ = tx.try_send(ControlCommand::ExtendCircuit);
                self.exit_ip.clear();
                self.exit_country.clear();
            }
            let _ = tx.try_send(ControlCommand::RefreshStatus);
            self.push_log(log_msg.to_string());
            if self.cfg.general.notifications.notify_on_new_ip {
                show_notification(notify_title, notify_body);
            }
        }
    }

    fn start_tor(&mut self) {
        let conflicts = self.check_configured_ports();
        if !conflicts.is_empty() {
            let detail: String = conflicts
                .iter()
                .map(|(k, p, r)| format!("{k} ({p}: {r})"))
                .collect::<Vec<_>>()
                .join(crate::i18n::tr("app.start_tor.text"));
            self.tor_state = TorProcessState::Stopped;
            self.open_ports_dialog_on_conflict = conflicts
                .iter()
                .any(|(k, _, _)| k != "MetricsPort");
            self.port_conflicts = conflicts;
            self.active_page = NavPage::Network;
            self.settings_sub = Some(crate::views::SettingsSub::LocalPorts);
            self.save_banner = crate::trf!("app.start_tor.cannot_start_tor_port_conflict_change", detail = detail);
            self.push_log(crate::trf!("app.start_tor.tcp_cannot_start_tor_port_use", detail = detail));
            return;
        }
        self.port_conflicts.clear();
        self.open_ports_dialog_on_conflict = false;

        let effective_bridges = self.prepare_bridges_for_torrc();
        self.active_bridges = effective_bridges.clone().unwrap_or_default();
        self.bridge_rotate_due = false;
        let tor_exe = self.tor_dir.join(crate::platform::TOR_EXE_NAME);
        if !tor_exe.exists() {
            self.tor_state = TorProcessState::Error(crate::trf!("app.start_tor.not_found", a0 = tor_exe.display()));
            return;
        }
        let _ = std::fs::create_dir_all(&self.profile.tor_data_dir);
        let _ = std::fs::create_dir_all(self.profile.tor_data_dir.join("onion-auth"));
        for hs in &self.cfg.hidden_services.services {
            if !hs.enabled {
                continue;
            }
            let hs_dir = if hs.dir.trim().is_empty() {
                self.profile.tor_data_dir.join("hidden_services").join(&hs.name)
            } else {
                PathBuf::from(hs.dir.trim())
            };
            if let Some(parent) = hs_dir.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let _ = std::fs::remove_file(self.profile.tor_data_dir.join("control_auth_cookie"));
        self.exit_ip.clear();
        self.exit_country.clear();
        self.notified_connected = false;
        self.retried_version_check_after_boot = false;
        self.pending_quick_exit_apply = self.quick_exit_country.is_some();
        self.server_reachability = None;
        if !self.cfg.general.log_write_file || self.cfg.general.log_auto_clear_on_start {
            self.logs.clear();
            if self.cfg.general.log_write_file {
                let _ = std::fs::remove_file(log_file_path_for_mode(&self.profile.profile_dir, self.cfg.general.log_split_mode));
            }
        }

        let ver = self
            .version_check
            .current_version
            .unwrap_or(TorVersion::MIN_SUPPORTED);
        let geoip = self.find_geoip_file("geoip");
        let geoip6 = self.find_geoip_file("geoip6");

        if self.cfg.server.mode != tcp_core::config::ServerMode::None
            && (self.cfg.network.use_bridges
                || !self.cfg.network.reachable_addresses.trim().is_empty()
                || !self.cfg.network.client_use_ipv4)
        {
            self.push_log(
                crate::i18n::tr("app.start_tor.tcp_server_mode_client_settings_conflict")
                    .to_string(),
            );
        }

        // External-file / cache processing may produce a bridge set that differs from
        // settings.toml (e.g. read-only file mode), so torrc uses a working copy.
        let mut torrc_cfg = self.cfg.clone();
        if let Some(b) = effective_bridges {
            torrc_cfg.network.bridges = b;
        }
        if self.assist_override.is_some() {
            torrc_cfg.network.use_bridges = true;
        }
        if torrc_cfg.network.fallback_dirs_source == tcp_core::config::FallbackDirSource::BuiltIn {
            torrc_cfg.network.fallback_dirs = self.fallback_view.cache.active().lines.clone();
            torrc_cfg.network.fallback_dirs_source = tcp_core::config::FallbackDirSource::Custom;
        }
        // Control port password: a fresh random one per run unless a fixed one is kept.
        if self.cfg.network.control_auth_mode == ControlAuthMode::HashedPassword {
            if self.cfg.network.control_password_fixed && !self.cfg.network.control_password.trim().is_empty() {
                self.session_ctrl_password = self.cfg.network.control_password.clone();
            } else {
                self.session_ctrl_password = zeroize::Zeroizing::new(tcp_core::tools::generate_random_password(32));
            }
            torrc_cfg.network.control_password = self.session_ctrl_password.clone();
        }
        // Upstream proxy credentials and bridge lines never go into the torrc file: Tor
        // starts with the network disabled and receives them over the control port.
        self.session_proxy_conf = None;
        let mut secret_pairs: Vec<(String, String)> = Vec::new();
        let orig_disable_network = torrc_cfg.network.disable_network;
        let move_bridges = torrc_cfg.network.use_bridges && torrc_cfg.server.mode == ServerMode::None;
        {
            let n = &mut torrc_cfg.network;
            let has_creds = !n.proxy_username.trim().is_empty() || !n.proxy_password.is_empty();
            match n.proxy_type.as_str() {
                "SOCKS5" if has_creds => {
                    secret_pairs.push(("Socks5ProxyUsername".to_string(), n.proxy_username.trim().to_string()));
                    secret_pairs.push(("Socks5ProxyPassword".to_string(), n.proxy_password.to_string()));
                }
                "HTTPS" if has_creds => secret_pairs.push((
                    "HTTPSProxyAuthenticator".to_string(),
                    format!("{}:{}", n.proxy_username.trim(), n.proxy_password.as_str()),
                )),
                _ => {}
            }
            if !secret_pairs.is_empty() {
                n.proxy_username.clear();
                n.proxy_password = zeroize::Zeroizing::new(String::new());
            }
            if !secret_pairs.is_empty() || move_bridges {
                n.disable_network = true;
            }
        }
        let generated = generate_torrc(
            &torrc_cfg,
            ver,
            &self.profile.tor_data_dir,
            geoip.as_deref(),
            geoip6.as_deref(),
            &torrc_pt_dir(&self.tor_dir, &self.pt_dir),
        )
        .map(|text| {
            if !move_bridges {
                return text;
            }
            let (kept, moved) = split_bridge_lines(&text);
            secret_pairs.extend(moved);
            kept
        });
        if !secret_pairs.is_empty() || move_bridges {
            if !orig_disable_network {
                secret_pairs.push(("DisableNetwork".to_string(), "0".to_string()));
            }
            self.session_proxy_conf = Some(std::mem::take(&mut secret_pairs));
        }
        match generated {
            Ok(torrc_content) => {
                if let Err(e) = std::fs::write(&self.profile.torrc_file, torrc_content) {
                    self.tor_state = TorProcessState::Error(crate::trf!("app.start_tor.failed_write_torrc", e = e));
                    return;
                }
                // Client authorization files of the onion services (read by tor at start).
                let mut auth_errors = Vec::new();
                for hs in self.cfg.hidden_services.services.iter().filter(|h| h.enabled) {
                    let clients: Vec<(String, String)> =
                        hs.authorized_clients.iter().map(|c| (c.name.clone(), c.public_key.clone())).collect();
                    if let Err(e) = tcp_core::hs_auth::sync_authorized_clients(&hs.resolved_dir(&self.profile.tor_data_dir), &clients) {
                        auth_errors.push(crate::trf!("hs.auth.sync_failed", name = hs.name, e = e));
                    }
                }
                for msg in auth_errors {
                    self.push_log(msg);
                }
            }
            Err(e) => {
                self.tor_state = TorProcessState::Error(crate::trf!("app.start_tor.torrc_failed_validation", e = e));
                return;
            }
        }

        let (log_tx, log_rx) = std_mpsc::channel();
        match TorProcessHandle::spawn(&tor_exe, &self.profile.torrc_file, log_tx) {
            Ok(handle) => {
                self.tor_proc = Some(handle);
                self.tor_log_rx = Some(log_rx);
                self.tor_state = TorProcessState::Starting;
                self.tor_started_at = Some(Instant::now());
                self.boot_watch = BootstrapWatch::new(Instant::now());
                self.push_log(crate::i18n::tr("app.start_tor.tcp_rs_tor_started_lifetime_managed").to_string());
            }
            Err(e) => {
                self.tor_state = TorProcessState::Error(e.to_string());
            }
        }
    }

    fn stop_tor(&mut self) {
        let asked = self.ctrl_cmd_tx.take().is_some_and(|tx| tx.try_send(ControlCommand::Shutdown).is_ok());
        self.session_proxy_conf = None;
        self.session_ctrl_password = zeroize::Zeroizing::new(String::new());
        self.ctrl_event_rx = None;
        if let Some(mut proc) = self.tor_proc.take() {
            // Tor writes its state (guards, circuit build times) while it exits; it is
            // ended by force only when it does not do so in time.
            if !(asked && proc.wait_exit(Duration::from_secs(2))) {
                proc.kill();
            }
        }
        self.tor_log_rx = None;
        self.tor_state = TorProcessState::Stopped;
        self.tor_started_at = None;
        self.live.reset_connection();
        self.diagnostics.reset_on_tor_stop();
        // Temporary services end with the control connection.
        self.ephemeral.clear();
        self.ephemeral_rx = None;
        self.server_reachability = None;
        if !self.cfg.general.enable_traffic_counter {
            // The all-time total is switched off: this session is not added to it.
            self.traffic.session_rx = 0;
            self.traffic.session_tx = 0;
        }
        if self.traffic.session_rx > 0 || self.traffic.session_tx > 0 {
            self.cfg.general.all_time_rx = self
                .cfg
                .general
                .all_time_rx
                .saturating_add(self.traffic.session_rx);
            self.cfg.general.all_time_tx = self
                .cfg
                .general
                .all_time_tx
                .saturating_add(self.traffic.session_tx);
            self.traffic.session_rx = 0;
            self.traffic.session_tx = 0;
            self.save_settings();
        }
        self.traffic.circ_cell_read = 0;
        self.traffic.circ_cell_written = 0;
        self.traffic.circ_delivered_read = 0;
        self.traffic.circ_delivered_written = 0;
        self.clear_runtime_tracking_memory();
        self.push_log(crate::i18n::tr("app.stop_tor.tcp_rs_tor_stopped").to_string());
    }

    fn redact_in_place(slot: &mut String, masked: String) {
        use zeroize::Zeroize;
        slot.zeroize();
        *slot = masked;
    }

    fn wipe_stream(mut s: StreamInfo) {
        use zeroize::Zeroize;
        s.target.zeroize();
        s.socks_username.zeroize();
        s.source_addr.zeroize();
        s.source_app.zeroize();
        s.id.zeroize();
        s.circuit_id.zeroize();
        s.reason.zeroize();
    }

    fn wipe_circuit(mut c: CircuitInfo) {
        use zeroize::Zeroize;
        c.socks_username.zeroize();
        c.id.zeroize();
        c.reason.zeroize();
    }

    fn clear_runtime_tracking_memory(&mut self) {
        self.tb_monitoring = false;
        self.reap_tb_child();
        for (_, c) in self.circuits.drain() {
            Self::wipe_circuit(c);
        }
        self.circuits.shrink_to_fit();
        for (_, s) in self.streams.drain() {
            Self::wipe_stream(s);
        }
        self.streams.shrink_to_fit();
        self.stream_closed_at.clear();
        self.refused_sources = Default::default();
        self.stream_closed_at.shrink_to_fit();
        self.circs_with_streams.clear();
        self.circs_with_streams.shrink_to_fit();
    }

    fn is_own_hidden_service_id(&self, address: &str) -> bool {
        let needle = address.trim().trim_end_matches(".onion").to_ascii_lowercase();
        if needle.is_empty() {
            return false;
        }
        if self.ephemeral.iter().any(|e| {
            e.service_id
                .trim()
                .trim_end_matches(".onion")
                .eq_ignore_ascii_case(&needle)
        }) {
            return true;
        }
        self.cfg.hidden_services.services.iter().any(|hs| {
            let p = hs.resolved_dir(&self.profile.tor_data_dir).join("hostname");
            std::fs::read_to_string(&p).ok().is_some_and(|raw| {
                raw.trim()
                    .trim_end_matches(".onion")
                    .eq_ignore_ascii_case(&needle)
            })
        })
    }

    fn connect_control_port_if_ready(&mut self) {
        if self.ctrl_cmd_tx.is_some() {
            return;
        }
        if let Some(last) = self.last_ctrl_connect_attempt {
            if last.elapsed().as_millis() < 400 {
                return;
            }
        }
        let cookie_path = if self.cfg.network.control_auth_mode == ControlAuthMode::Cookie {
            let p = self.profile.tor_data_dir.join("control_auth_cookie");
            if !p.exists() {
                return;
            }
            Some(p)
        } else {
            None
        };
        let password = if self.cfg.network.control_auth_mode == ControlAuthMode::HashedPassword {
            Some(self.session_ctrl_password.clone())
        } else {
            None
        };

        // Only talk to a ControlPort that belongs to the tor.exe we launched.
        let Some(tor_pid) = self.tor_proc.as_ref().map(|p| p.pid()) else {
            return;
        };

        self.last_ctrl_connect_attempt = Some(Instant::now());
        let port = self.cfg.network.control_port;
        // Room for a few minutes of events while the window is hidden and not drained,
        // so reading from Tor does not stall.
        let (ev_tx, ev_rx) = tokio_mpsc::channel(16384);
        self.ctrl_event_rx = Some(ev_rx);
        // Queued before authentication; sent once the control connection is up.
        let mut first = Vec::new();
        if let Some(pairs) = &self.session_proxy_conf {
            first.push(ControlCommand::SetConf(pairs.clone()));
        }
        // Client authorization keys live in tor's memory only (never in a plain file).
        for k in &self.cfg.onion_auth_keys {
            if let Some(b64) = tcp_core::onion_auth::key_base64(&k.key) {
                first.push(ControlCommand::OnionClientAuthAdd { onion_id: k.onion_id.clone(), key_base64: b64 });
            }
        }
        self.pushed_auth_ids = self.cfg.onion_auth_keys.iter().map(|k| k.onion_id.clone()).collect();
        first.push(ControlCommand::SetSourceLookup(std::sync::Arc::new(crate::platform::net::source_program)));
        let iso = self.app_iso_wanted();
        first.push(ControlCommand::SetAppIsolation(iso.0, iso.1));
        let (cmd_tx, cmd_rx) = tcp_core::control::command_channel(first, 64);
        self.app_iso_sent = Some(iso);
        self.ctrl_cmd_tx = Some(cmd_tx);

        self.rt.spawn(async move {
            // Wait briefly for Tor's control listener to accept TCP before authenticating.
            for _ in 0..10 {
                if tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            // Credentials are only sent after the kernel TCP table confirms that every
            // listener on the port is our tor.exe (defends against port squatting;
            // SAFECOOKIE additionally makes tor prove it knows the cookie).
            if let Err(why) = crate::platform::net::verify_listener_owner(port, tor_pid) {
                let _ = ev_tx
                    .send(ControlEvent::Notice(crate::trf!("app.connect_control_port_if_ready.security_refused_connect_controlport_no_credentials", port = port, why = why)))
                    .await;
                return;
            }
            let notice_tx = ev_tx.clone();
            if let Err(e) =
                run_control_client(port, cookie_path.as_deref(), password, ev_tx, cmd_rx).await
            {
                let prefix = if matches!(e, tcp_core::control::ControlError::PeerNotTrusted(_)) {
                    crate::i18n::tr("app.connect_control_port_if_ready.security_controlport_authentication_failed")
                } else {
                    crate::i18n::tr("app.connect_control_port_if_ready.controlport_connection_closed")
                };
                let _ = notice_tx.send(ControlEvent::Notice(crate::trf!("app.connect_control_port_if_ready.text", prefix = prefix, e = e))).await;
            }
        });
    }

    /// Per-program isolation as the settings want it.
    fn app_iso_wanted(&self) -> (bool, tcp_core::app_isolation::IsoOptions) {
        let n = &self.cfg.network;
        (
            n.isolate_by_app,
            tcp_core::app_isolation::IsoOptions {
                dest_addr: n.socks_isolate_dest_addr,
                dest_port: n.socks_isolate_dest_port,
                max_dirtiness: Duration::from_secs(u64::from(n.max_circuit_dirtiness)),
            },
        )
    }

    /// Sends a changed per-program isolation setting on the open control connection.
    fn sync_app_isolation(&mut self) {
        let want = self.app_iso_wanted();
        if self.app_iso_sent == Some(want) {
            return;
        }
        if let Some(tx) = &self.ctrl_cmd_tx {
            if tx.try_send(ControlCommand::SetAppIsolation(want.0, want.1)).is_ok() {
                self.app_iso_sent = Some(want);
            }
        }
    }

    /// Finds a GeoIP file in the usual layouts (see `geoip_candidates`).
    fn find_geoip_file(&self, name: &str) -> Option<PathBuf> {
        geoip_candidates(&self.exe_dir, &self.tor_dir, name).into_iter().find(|p| p.is_file())
    }

    /// A lookup or link the panel itself makes: a log line of its own category
    /// ("Outbound lookups" in the log).
    fn log_query(&mut self, what: &str, target: &str, route: &str) {
        self.push_log(format!("[{}] {what} · {route} · {target}", crate::views::monitor::QUERY_LOG_TAG));
    }

    /// Polls tor's own status every 10 s.
    fn poll_tor_info(&mut self) {
        let running = matches!(self.tor_state, TorProcessState::Running);
        if !running {
            if self.health.updated_at.is_some() {
                self.health = TorHealth::default();
            }
            self.health_rx = None;
            return;
        }
        let Some(tx) = self.ctrl_cmd_tx.clone() else {
            return;
        };
        // Status
        if let Some((rx, started)) = self.health_rx.as_mut() {
            match rx.try_recv() {
                Ok(pairs) => {
                    self.health.apply(&pairs);
                    self.health_rx = None;
                }
                Err(tokio_mpsc::error::TryRecvError::Empty) if started.elapsed() < Duration::from_secs(5) => {}
                Err(_) => self.health_rx = None,
            }
        } else if self.self_check_addr_rx.is_none()
            && self.last_health_poll.is_none_or(|t| t.elapsed() >= Duration::from_secs(10))
        {
            let mut keys: Vec<String> = [
                "network-liveness",
                "dormant",
                "status/circuit-established",
                "status/enough-dir-info",
                "status/version/current",
                "accounting/enabled",
            ]
            .iter()
            .map(|k| k.to_string())
            .collect();
            if self.health.accounting_enabled {
                for k in ["accounting/bytes", "accounting/bytes-left", "accounting/interval-end", "accounting/hibernating"] {
                    keys.push(k.to_string());
                }
            }
            let (rtx, rrx) = tokio_mpsc::channel(1);
            if tx.try_send(ControlCommand::GetInfo(keys, rtx)).is_ok() {
                self.health_rx = Some((rrx, Instant::now()));
            }
            self.last_health_poll = Some(Instant::now());
        }
    }

    /// Server self-check. The public IPv4 comes from the running tor (`GETINFO address`);
    /// only when tor cannot tell, and the user agreed, are third-party services asked
    /// directly.
    fn spawn_server_self_check(&mut self, ctx: &egui::Context) {
        if self.server_check_running || self.self_check_addr_rx.is_some() {
            return;
        }
        let tor_ready = matches!(self.tor_state, TorProcessState::Running);
        let tor_starting = matches!(
            self.tor_state,
            TorProcessState::Starting | TorProcessState::Bootstrapping { .. }
        );
        if tor_starting && self.cfg.general.route_queries_via_tor {
            // Tor is (re)starting, e.g. right after turning server mode on: check again
            // once it runs instead of offering third-party lookups now.
            self.self_check_retry_at = Some(Instant::now() + Duration::from_secs(5));
            let source = match self.fresh_cached_public_ip() {
                Some((ip, age_secs)) => tcp_core::tools::PublicIpSource::Cached { ip, age_secs },
                None => tcp_core::tools::PublicIpSource::TorUnknown,
            };
            self.run_self_check_source(ctx, source);
            return;
        }
        if tor_ready && self.cfg.general.route_queries_via_tor {
            if let Some(tx) = self.ctrl_cmd_tx.clone() {
                let (rtx, rrx) = tokio_mpsc::channel(1);
                if tx.try_send(ControlCommand::GetInfo(vec!["address".to_string()], rtx)).is_ok() {
                    self.log_query(crate::i18n::tr("app.server_self_check.self_check_public_ip"), "GETINFO address", crate::i18n::tr("app.server_self_check.local_tor"));
                    self.self_check_addr_rx = Some((rrx, Instant::now()));
                    self.server_check_running = true;
                    return;
                }
            }
        }
        self.run_self_check_with(ctx, None);
    }

    fn poll_self_check_address(&mut self, ctx: &egui::Context) {
        let Some((rx, started)) = self.self_check_addr_rx.as_mut() else {
            return;
        };
        let addr = match rx.try_recv() {
            Ok(pairs) => Some(
                pairs
                    .into_iter()
                    .find(|(k, _)| k == "address")
                    .and_then(|(_, v)| v.trim().parse::<std::net::Ipv4Addr>().ok()),
            ),
            Err(tokio_mpsc::error::TryRecvError::Empty) if started.elapsed() < Duration::from_secs(4) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(_) => Some(None),
        };
        self.self_check_addr_rx = None;
        self.server_check_running = false;
        let addr = addr.flatten();
        if addr.is_none() {
            // Tor answers but has not learned its address yet: retry instead of asking
            // to use third-party services.
            if self.self_check_retries < 10 {
                self.self_check_retries += 1;
                self.self_check_retry_at = Some(Instant::now() + Duration::from_secs(120));
            }
            let source = match self.fresh_cached_public_ip() {
                Some((ip, age_secs)) => tcp_core::tools::PublicIpSource::Cached { ip, age_secs },
                None => tcp_core::tools::PublicIpSource::TorUnknown,
            };
            self.run_self_check_source(ctx, source);
            return;
        }
        if let Some(ip) = addr {
            self.remember_public_ip(ip);
        }
        self.self_check_retries = 0;
        self.self_check_retry_at = None;
        self.run_self_check_with(ctx, addr);
    }

    /// Re-runs the self-check once tor may have learned its public address, and
    /// whenever tor reports a new ORPort reachability result.
    fn poll_self_check_retry(&mut self, ctx: &egui::Context) {
        let reach_sig = match &self.server_reachability {
            None => 0u8,
            Some(Ok(_)) => 1,
            Some(Err(_)) => 2,
        };
        if reach_sig != self.last_reach_sig {
            self.last_reach_sig = reach_sig;
            if reach_sig != 0
                && self.cfg.server.mode != tcp_core::config::ServerMode::None
                && self.server_check_report.is_some()
            {
                self.self_check_retry_at = Some(Instant::now());
            }
        }
        let Some(at) = self.self_check_retry_at else {
            return;
        };
        if self.cfg.server.mode == tcp_core::config::ServerMode::None
            || matches!(self.tor_state, TorProcessState::Stopped | TorProcessState::Error(_))
        {
            self.self_check_retry_at = None;
            return;
        }
        if !matches!(self.tor_state, TorProcessState::Running) {
            // Still starting: keep the pending re-check.
            return;
        }
        if Instant::now() >= at && !self.server_check_running {
            self.self_check_retry_at = None;
            self.spawn_server_self_check(ctx);
        }
    }

    fn run_self_check_with(&mut self, ctx: &egui::Context, tor_addr: Option<std::net::Ipv4Addr>) {
        use tcp_core::tools::PublicIpSource;
        if tor_addr.is_none()
            && matches!(self.tor_state, TorProcessState::Running)
            && self.cfg.general.route_queries_via_tor
            && self.ctrl_cmd_tx.is_some()
        {
            // Connected: never fall back to third parties; tor will learn the address.
            let source = match self.fresh_cached_public_ip() {
                Some((ip, age_secs)) => PublicIpSource::Cached { ip, age_secs },
                None => PublicIpSource::TorUnknown,
            };
            self.run_self_check_source(ctx, source);
            return;
        }
        // A recently learned address avoids asking third parties (e.g. while tor is
        // restarting into server mode).
        if tor_addr.is_none() {
            if let Some((ip, age_secs)) = self.fresh_cached_public_ip() {
                self.run_self_check_source(ctx, PublicIpSource::Cached { ip, age_secs });
                return;
            }
        }
        let source = match (tor_addr, self.direct_ip_lookup_ok) {
            (Some(ip), _) => PublicIpSource::Tor(ip),
            (None, Some(true)) => {
                self.log_query(crate::i18n::tr("app.server_self_check.self_check_public_ip"), crate::i18n::tr("app.run_self_check_with.api_ipify_org_checkip_amazonaws_com"), crate::i18n::tr("app.run_self_check_with.direct_allowed"));
                PublicIpSource::ThirdPartyDirect
            }
            (None, Some(false)) => PublicIpSource::Skip,
            (None, None) => {
                // Ask first; the dialog re-runs the check with the answer.
                self.direct_ip_dialog_open = true;
                return;
            }
        };
        self.run_self_check_source(ctx, source);
    }

    fn run_self_check_source(&mut self, ctx: &egui::Context, source: tcp_core::tools::PublicIpSource) {
        self.self_check_third_party = source == tcp_core::tools::PublicIpSource::ThirdPartyDirect;
        let cfg = self.cfg.clone();
        let pt_dir = self.pt_dir.clone();
        let tor_running = !matches!(
            self.tor_state,
            TorProcessState::Stopped | TorProcessState::Error(_)
        );
        let reach = self.server_reachability.clone();
        let (tx, rx) = std_mpsc::channel();
        self.server_check_rx = Some(rx);
        self.server_check_running = true;
        let repaint_ctx = ctx.clone();
        std::thread::spawn(move || {
            let report = tcp_core::tools::run_server_self_check(
                &cfg,
                &pt_dir,
                tor_running,
                reach.as_ref(),
                source,
            );
            let _ = tx.send(report);
            repaint_ctx.request_repaint();
        });
    }

    fn show_direct_ip_dialog(&mut self, ctx: &egui::Context) {
        if !self.direct_ip_dialog_open {
            return;
        }
        let palette = self.palette;
        if let Some(ok) = crate::widgets::fluent_confirm_dialog(
            ctx,
            &palette,
            egui::Id::new("direct_ip_lookup_dialog"),
            crate::i18n::tr("app.direct_ip_dialog.look_up_public_ip_third_party"),
            crate::i18n::tr("app.direct_ip_dialog.server_self_check_needs_your_public"),
            crate::i18n::tr("app.direct_ip_dialog.look_up_directly"),
            crate::i18n::tr("app.direct_ip_dialog.don_t_look_up"),
        ) {
            self.direct_ip_lookup_ok = Some(ok);
            self.direct_ip_dialog_open = false;
            self.run_self_check_with(ctx, None);
        }
    }

    fn ensure_onionoo_loaded(&mut self, fp: &str, force_retry: bool, ctx: &egui::Context) {
        let Some(hex40) = tcp_core::metrics::fingerprint_to_hex40(fp) else {
            return;
        };
        let now = tcp_core::clock::unix_now_u64();
        // With the complete list in use, entries live until its weekly refresh; single
        // lookups are repeated sooner.
        let max_age = if self.onionoo_ready() {
            tcp_core::metrics::OnionooDiskCache::MAX_AGE_SECS
        } else {
            tcp_core::metrics::OnionooDiskCache::LOOKUP_MAX_AGE_SECS
        };
        let expired = matches!(self.onionoo_cache.get(&hex40), Some(OnionooFetchState::Loaded(_)))
            && self.onionoo_cache_time.get(&hex40).is_some_and(|t| now.saturating_sub(*t) >= max_age);
        if !force_retry && !expired && self.onionoo_cache.contains_key(&hex40) {
            return;
        }
        // Bridges are not in the public relay directory: Onionoo has nothing to return
        // for their real fingerprint, so do not send it anywhere.
        let is_bridge = self.configured_bridge_lines().iter().any(|l| {
            tcp_core::parsers::parse_bridge_line(l)
                .and_then(|b| b.fingerprint)
                .is_some_and(|f| f.trim_start_matches('$').eq_ignore_ascii_case(&hex40))
        }) || ((self.cfg.network.use_bridges || self.assist_override.is_some()) && !self.routers.iter().any(|r| r.fingerprint.trim_start_matches('$').eq_ignore_ascii_case(&hex40)));
        if is_bridge {
            self.onionoo_cache.insert(
                hex40,
                OnionooFetchState::Error(crate::i18n::tr("app.onionoo.bridge_not_listed").to_string()),
            );
            return;
        }
        // Picks and advanced pages not in use: no complete list is downloaded. The relay
        // is looked up together with random decoys, and the answer is cached (expires
        // like every entry).
        if !self.onionoo_features_in_use() && self.onionoo_full_unix == 0 {
            self.spawn_onionoo_decoy_lookup(ctx, vec![hex40]);
            return;
        }
        // Otherwise no per-relay queries: details come from the full relay list. A relay
        // missing from it is fetched with the newly listed relays (a time-filtered
        // request that does not name the relay); without a complete list, the list is
        // fetched.
        self.onionoo_cache.remove(&hex40);
        self.onionoo_pending.insert(hex40.clone());
        if self.onionoo_batch_running {
            return;
        }
        if self.onionoo_full_unix > 0 {
            if let Err(msg) = self.onionoo_proxy() {
                self.onionoo_pending.remove(&hex40);
                self.onionoo_cache.insert(hex40, OnionooFetchState::Error(msg.to_string()));
                return;
            }
            self.spawn_onionoo_new_relays(ctx);
            return;
        }
        // No complete list yet: automatic attempts wait 10 minutes after a failure.
        if !force_retry && self.last_onionoo_batch_at.is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
            self.onionoo_pending.remove(&hex40);
            if let Some(err) = self.onionoo_last_error.clone() {
                self.onionoo_cache.insert(hex40, OnionooFetchState::Error(err));
            }
            return;
        }
        if let Err(msg) = self.onionoo_proxy() {
            self.onionoo_pending.remove(&hex40);
            self.onionoo_cache.insert(hex40, OnionooFetchState::Error(msg.to_string()));
            return;
        }
        self.spawn_onionoo_batch_enrich(ctx, force_retry);
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        self.refresh_active_exits();
        self.poll_moat();
        self.poll_fallback_update();
        self.poll_ephemeral();
        self.poll_tor_browser_exit();
        self.rotate_failing_bridges();
        // Refresh Windows 11 system theme & accent color periodically
        if self.last_theme_poll.elapsed().as_secs_f32() >= 1.5 {
            self.last_theme_poll = Instant::now();
            let now_theme = query_system_theme();
            if now_theme != self.sys_theme {
                self.sys_theme = now_theme;
                self.palette = FluentPalette::from_system(now_theme);
                self.palette.apply_to_ctx(ctx);
                if let Some(h) = self.hwnd_raw {
                    crate::platform::window::apply_backdrop(h, now_theme.dark_mode);
                }
                set_native_menu_theme(now_theme.dark_mode);
                self.rebuild_tray_menu_if_needed();
            }
        }

        // Auto-rotate timer: NEWNYM every max_circuit_dirtiness seconds (new connections only)
        if matches!(self.tor_state, TorProcessState::Running) && self.cfg.network.auto_rotate_circuits {
            let rotate_secs = self.cfg.network.max_circuit_dirtiness.max(10);
            let interval = std::time::Duration::from_secs(rotate_secs as u64);
            let now = Instant::now();
            match self.last_auto_rotate {
                None => self.last_auto_rotate = Some(now),
                Some(last) if now.duration_since(last) >= interval => {
                    self.trigger_new_circuit(
                        &crate::trf!("app.poll_background.tcp_automatic_circuit_rotation_newnym_closecircuit", rotate_secs = rotate_secs),
                        crate::i18n::tr("app.poll_background.tor_rotated_circuits_automatically"),
                        crate::i18n::tr("app.poll_background.exit_circuits_rebuilt_schedule"),
                        // On a schedule: new connections only, nothing is cut off.
                        false,
                    );
                    self.last_auto_rotate = Some(now);
                }
                _ => {}
            }
        } else {
            self.last_auto_rotate = None;
        }

        // Scheduled Relay Scanner (Ping / Alive)
        if !self.routers.is_empty()
            && self.cfg.scanner.auto_scan_new_nodes
            && self.relay_scan_allowed()
            && (self.cfg.scanner.enable_detect_alive || self.cfg.scanner.enable_ping_measure)
        {
            if self.scan_rx.is_none() {
                let now = Instant::now();
                let full_interval = std::time::Duration::from_secs(
                    self.cfg.scanner.full_scan_interval_hours.max(1) as u64 * 3600,
                );
                let partial_interval = std::time::Duration::from_secs(
                    self.cfg.scanner.partial_scan_interval_hours.max(1) as u64 * 3600,
                );
                let do_alive = self.cfg.scanner.enable_detect_alive;
                let do_ping = self.cfg.scanner.enable_ping_measure;

                let mut active_missing_fps: Vec<String> = Vec::new();
                for c in self.circuits.values() {
                    // The entry only: the first hop is the relay this computer connects to.
                    for hop in c.hops.iter().take(1) {
                        let fp_clean = hop.fingerprint.trim_start_matches('$');
                        if let Some(r) = self.routers.iter().find(|r| {
                            (!fp_clean.is_empty() && r.fingerprint.eq_ignore_ascii_case(fp_clean))
                                || (!hop.nickname.is_empty()
                                    && r.nickname.eq_ignore_ascii_case(&hop.nickname))
                        }) {
                            if r.ping_ms.is_none()
                                && !self.attempted_circuit_scan_fps.contains(&r.fingerprint)
                                && !active_missing_fps.contains(&r.fingerprint)
                            {
                                active_missing_fps.push(r.fingerprint.clone());
                                if active_missing_fps.len() >= 64 {
                                    break;
                                }
                            }
                        }
                    }
                    if active_missing_fps.len() >= 64 {
                        break;
                    }
                }

                let need_full = match self.last_full_scan {
                    None => true,
                    Some(last) => now.duration_since(last) >= full_interval,
                };
                if need_full {
                    let mode = self.configured_scan_mode();
                    self.spawn_scan(mode, do_alive, do_ping);
                    self.last_full_scan = Some(now);
                    self.scan_cache.last_full_scan_unix = tcp_core::clock::unix_now_u64();
                    self.last_partial_scan = Some(now);
                } else if !active_missing_fps.is_empty() {
                    for fp in &active_missing_fps {
                        self.attempted_circuit_scan_fps.insert(fp.clone());
                    }
                    self.spawn_scan_fps(active_missing_fps, do_alive, do_ping);
                } else if self
                    .last_partial_scan
                    .is_some_and(|last| now.duration_since(last) >= partial_interval)
                {
                    // One part of the guards per round.
                    let guards: Vec<&RouterInfo> =
                        self.routers.iter().filter(|r| r.flags.contains(RouterFlags::GUARD)).collect();
                    let total = guards.len();
                    let parts = (self.cfg.scanner.partial_scan_count as usize).max(1);
                    let chunk = (total / parts).max(1);
                    let start = ((self.partial_scan_cursor % parts) * chunk).min(total);
                    let end = (start + chunk).min(total);
                    let fps: Vec<String> = guards[start..end]
                        .iter()
                        .map(|r| r.fingerprint.clone())
                        .collect();
                    self.partial_scan_cursor = (self.partial_scan_cursor + 1) % parts;
                    if !fps.is_empty() {
                        self.spawn_scan_fps(fps, do_alive, do_ping);
                    }
                    self.last_partial_scan = Some(now);
                }
            }
        } else {
            self.last_full_scan = None;
            self.last_partial_scan = None;
        }

        // Poll Tor child process early exit
        if let Some(proc) = &mut self.tor_proc {
            if let Ok(Some(status)) = proc.try_wait() {
                let last_err = self
                    .logs
                    .iter()
                    .rev()
                    .find(|l| l.contains("[err]") || l.contains("[warn]"))
                    .cloned()
                    .unwrap_or_else(|| crate::trf!("app.poll_background.tor_exe_exited_unexpectedly", status = status));
                self.tor_proc = None;
                self.ctrl_cmd_tx = None;
                self.ctrl_event_rx = None;
                self.tor_state = TorProcessState::Error(last_err.clone());
                if self.cfg.general.notifications.notify_on_error {
                    show_notification(crate::i18n::tr("app.poll_background.tor_failed_start"), &last_err);
                }
            }
        }

        // Poll Tor stdout logs
        let mut new_lines = Vec::new();
        if let Some(rx) = &self.tor_log_rx {
            while let Ok(line) = rx.try_recv() {
                new_lines.push(line);
            }
        }
        for line in new_lines {
            if line.contains("Opened Control listener") || line.contains("Bootstrapped ") {
                self.connect_control_port_if_ready();
            }
            if line.contains("Self-testing indicates your ORPort")
                && line.contains("is reachable from the outside")
            {
                self.server_reachability = Some(Ok(line.clone()));
            } else if line.contains("not managed to confirm reachability for its ORPort")
                || (line.contains("ORPort") && line.contains("is not reachable"))
            {
                self.server_reachability = Some(Err(line.clone()));
            }
            self.maybe_notify_tor_warning(&line);
            if let Some(port) = tor_over_tor_port(&line) {
                self.refused_sources.on_warning(port, Instant::now());
            }
            if line.contains("Bootstrapped 100%") {
                self.tor_state = TorProcessState::Running;
                self.probe_public_ip_from_tor();
                self.try_load_consensus();
                if let Some(tx) = &self.ctrl_cmd_tx {
                    let _ = tx.try_send(ControlCommand::RefreshStatus);
                }
                if !self.notified_connected {
                    self.notified_connected = true;
                    if self.cfg.general.notifications.notify_on_connected {
                        show_notification(
                            crate::i18n::tr("app.poll_background.tor_connected"),
                            &crate::trf!("app.poll_background.socks5_127_0_0_1_ready", a0 = self.cfg.network.socks_port),
                        );
                    }
                }
            }
            if self.cfg.general.log_limit_lines
                && self.logs.len() >= self.cfg.general.max_log_lines
            {
                self.logs.remove(0);
            }
            self.push_log(line);
        }

        if matches!(
            self.tor_state,
            TorProcessState::Starting
                | TorProcessState::Bootstrapping { .. }
                | TorProcessState::Running
        ) && self.ctrl_cmd_tx.is_none()
        {
            self.connect_control_port_if_ready();
        }

        // Poll ControlPort events
        let mut ctrl_disconnected = false;
        let mut refresh_on_bootstrap = false;
        let mut live_logs: Vec<String> = Vec::new();
        let mut over_tor: Vec<String> = Vec::new();
        let mut live_alerts: Vec<crate::live_status::NewAlert> = Vec::new();
        let mut ctrl_events = Vec::new();
        if let Some(rx) = &mut self.ctrl_event_rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => ctrl_events.push(ev),
                    Err(tokio_mpsc::error::TryRecvError::Empty) => break,
                    Err(tokio_mpsc::error::TryRecvError::Disconnected) => {
                        ctrl_disconnected = true;
                        break;
                    }
                }
            }
        }
        self.last_ctrl_events = ctrl_events.len();
        for ev in ctrl_events {
            match ev {
                    ControlEvent::Bandwidth { rx, tx, at } => {
                        // The time it arrived, not now: events queued while the window
                        // was hidden keep their own seconds.
                        self.traffic.streams_now = self.streams.len() as u32;
                        self.traffic.push_bw(at, rx, tx);
                    }
                    ControlEvent::CircBw {
                        id,
                        read,
                        written,
                        delivered_read,
                        delivered_written,
                    } => {
                        self.traffic
                            .push_circ_bw(read, written, delivered_read, delivered_written);
                        if let Some(circ) = self.circuits.get_mut(&id) {
                            circ.circ_bw_read = circ.circ_bw_read.saturating_add(read);
                            circ.circ_bw_written = circ.circ_bw_written.saturating_add(written);
                            circ.delivered_read = circ.delivered_read.saturating_add(delivered_read);
                            circ.delivered_written =
                                circ.delivered_written.saturating_add(delivered_written);
                        }
                    }
                    ControlEvent::StreamBw { id, rx, tx } => {
                        if let Some(st) = self.streams.get_mut(&id) {
                            st.bytes_read = st.bytes_read.saturating_add(rx);
                            st.bytes_written = st.bytes_written.saturating_add(tx);
                            if let Some(circ) = self.circuits.get_mut(&st.circuit_id) {
                                circ.bytes_read = circ.bytes_read.saturating_add(rx);
                                circ.bytes_written = circ.bytes_written.saturating_add(tx);
                            }
                        }
                    }
                    ControlEvent::Bootstrap { percent, summary } => {
                        self.boot_watch.update(percent, Instant::now());
                        if percent >= 100 {
                            self.tor_state = TorProcessState::Running;
                            refresh_on_bootstrap = true;
                        } else {
                            self.tor_state = TorProcessState::Bootstrapping { percent, summary };
                        }
                    }
                    ControlEvent::Circuit(mut c) => {
                        let masked_user = tcp_core::sanitize::mask_socks_username(&c.socks_username);
                        Self::redact_in_place(&mut c.socks_username, masked_user);
                        if let Some(close_probe_id) = self.diagnostics.on_circuit(&c) {
                            if let Some(tx) = &self.ctrl_cmd_tx {
                                let _ = tx.try_send(ControlCommand::CloseCircuit(close_probe_id));
                            }
                        }
                        if matches!(
                            c.status,
                            tcp_core::models::CircuitStatus::Closed
                                | tcp_core::models::CircuitStatus::Failed
                        ) {
                            if let Some(old) = self.circuits.remove(&c.id) {
                                Self::wipe_circuit(old);
                            }
                            Self::wipe_circuit(c);
                            if self.circuits.is_empty() && self.circuits.capacity() > 0 {
                                self.circuits.shrink_to_fit();
                            }
                        } else {
                            if let Some(prev) = self.circuits.get(&c.id) {
                                c.bytes_read = prev.bytes_read;
                                c.bytes_written = prev.bytes_written;
                                c.circ_bw_read = prev.circ_bw_read;
                                c.circ_bw_written = prev.circ_bw_written;
                                c.delivered_read = prev.delivered_read;
                                c.delivered_written = prev.delivered_written;
                                if c.created_at.is_empty() {
                                    c.created_at = prev.created_at.clone();
                                }
                            }
                            if c.created_at.is_empty() {
                                c.created_at = tcp_core::clock::format(tcp_core::clock::now_local(), "%Y/%m/%d %H:%M:%S");
                            }
                            if Self::is_browser_socks_user(&c.socks_username) {
                                self.maybe_activate_tb_monitor();
                            }
                            self.circuits.insert(c.id.clone(), c);
                        }
                    }
                    ControlEvent::Stream(mut s) => {
                        let refused = tcp_core::control::is_tor_over_tor_refusal(&s);
                        let refused_port = s.target.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
                        let masked_target = tcp_core::sanitize::mask_target(&s.target);
                        Self::redact_in_place(&mut s.target, masked_target);
                        let masked_user = tcp_core::sanitize::mask_socks_username(&s.socks_username);
                        Self::redact_in_place(&mut s.socks_username, masked_user);
                        self.diagnostics.on_stream(&s);
                        if let Some(prev) = self.streams.get(&s.id) {
                            s.bytes_read = prev.bytes_read;
                            s.bytes_written = prev.bytes_written;
                            if s.source_addr.is_empty() {
                                s.source_addr = prev.source_addr.clone();
                            }
                            if s.source_app.is_empty() {
                                s.source_app = prev.source_app.clone();
                            }
                            if s.purpose.is_empty() {
                                s.purpose = prev.purpose.clone();
                            }
                        }
                        if refused {
                            let program = crate::views::monitor::program_label(&s.source_app);
                            let port = refused_port.unwrap_or(0);
                            live_logs.push(self.refused_sources.on_refused(port, &program, &s.source_addr, Instant::now()));
                            over_tor.push(program);
                        }
                        if s.status == "CLOSED" || s.status == "FAILED" {
                            self.stream_closed_at
                                .entry(s.id.clone())
                                .or_insert_with(Instant::now);
                        } else {
                            self.stream_closed_at.remove(&s.id);
                            if !s.purpose.eq_ignore_ascii_case("DIR_FETCH")
                                && (s.socks_username.is_empty() || Self::is_browser_socks_user(&s.socks_username))
                            {
                                self.maybe_activate_tb_monitor();
                            }
                        }
                        self.streams.insert(s.id.clone(), s);
                    }
                    ControlEvent::HsDesc {
                        action,
                        mut address,
                        auth_type,
                        hs_dir,
                        reason,
                    } => {
                        if let Some((host, _)) = self.bm_hs_pending.get(&address).cloned() {
                            use crate::views::bookmarks::BmStatus;
                            match action.as_str() {
                                "RECEIVED" => {
                                    self.bm_status.insert(host, BmStatus::OnionOnline);
                                    self.bm_hs_pending.remove(&address);
                                }
                                "FAILED" if self.bm_status.get(&host) != Some(&BmStatus::OnionOnline) => {
                                    self.bm_status.insert(host, BmStatus::OnionOffline(reason.clone().unwrap_or_default()));
                                }
                                _ => {}
                            }
                            // Address book checks are not written to the log.
                            zeroize::Zeroize::zeroize(&mut address);
                            continue;
                        }
                        if !self.is_own_hidden_service_id(&address) {
                            zeroize::Zeroize::zeroize(&mut address);
                            continue;
                        }
                        let now_str = tcp_core::clock::format(tcp_core::clock::now_local(), "%H:%M:%S");
                        let reason_part = reason
                            .as_deref()
                            .map(|r| format!(" REASON={r}"))
                            .unwrap_or_default();
                        let masked_addr = tcp_core::sanitize::mask_target(&format!("{address}.onion"));
                        let log_line = format!(
                            "[HS_DESC] {action} {masked_addr} {auth_type} ({hs_dir}){reason_part}"
                        );
                        self.hs_desc_logs.push(HsDescLogEntry {
                            time: now_str,
                            action,
                            address,
                            reason,
                        });
                        if self.hs_desc_logs.len() > 200 {
                            let drop_n = self.hs_desc_logs.len() - 200;
                            self.hs_desc_logs.drain(0..drop_n);
                        }
                        Self::push_log_to(
                            &mut self.logs,
                            &self.profile.profile_dir,
                            self.cfg.general.max_log_lines,
                            self.cfg.general.log_limit_lines,
                            self.cfg.general.log_write_file.then_some(self.cfg.general.log_split_mode),
                            log_line,
                        );
                    }
                    ControlEvent::Status { kind, severity, action, args } => {
                        if severity != "NOTICE" || kind == "SERVER" {
                            let detail: Vec<String> = args.iter().map(|(k, v)| format!("{k}={v}")).collect();
                            live_logs.push(format!("[STATUS_{kind}] {severity} {action} {}", detail.join(" ")));
                        }
                        if let Some(al) = self.live.on_status(&kind, &severity, &action, &args) {
                            live_alerts.push(al);
                        }
                    }
                    ControlEvent::NetworkLiveness(up) => {
                        self.diagnostics.on_liveness(up);
                        live_logs.push(format!("[NETWORK_LIVENESS] {}", if up { "UP" } else { "DOWN" }));
                        self.traffic.push_event(if up { ChartEventKind::NetworkUp } else { ChartEventKind::NetworkDown }, "");
                        if let Some(al) = self.live.on_liveness(up) {
                            live_alerts.push(al);
                        }
                    }
                    ControlEvent::Guard { relay, status } => {
                        self.diagnostics.on_guard(&relay, &status);
                        let line = crate::live_status::TorLiveStatus::guard_log_line(&relay, &status);
                        self.traffic.push_event(
                            ChartEventKind::Guard,
                            line.trim_start_matches("[GUARD]").trim().to_string(),
                        );
                        live_logs.push(line);
                        self.note_bridge_health(&relay, &status);
                    }
                    ControlEvent::BuildTimeoutSet {
                        kind,
                        timeout_ms,
                        close_ms,
                        timeout_rate,
                    } => {
                        self.diagnostics
                            .on_build_timeout(&kind, timeout_ms, close_ms, timeout_rate);
                    }
                    ControlEvent::Notice(n) => Self::push_log_to(
                        &mut self.logs,
                        &self.profile.profile_dir,
                        self.cfg.general.max_log_lines,
                        self.cfg.general.log_limit_lines,
                        self.cfg.general.log_write_file.then_some(self.cfg.general.log_split_mode),
                        n,
                    ),
            }
        }
        self.stream_closed_at.retain(|id, closed_at| {
            if closed_at.elapsed().as_secs() >= 15 {
                if let Some(s) = self.streams.remove(id) {
                    Self::wipe_stream(s);
                }
                false
            } else {
                true
            }
        });
        if self.streams.is_empty() && self.streams.capacity() > 0 {
            self.streams.shrink_to_fit();
        }
        if self.stream_closed_at.is_empty() && self.stream_closed_at.capacity() > 0 {
            self.stream_closed_at.shrink_to_fit();
        }
        let overdue = self.refused_sources.overdue(Instant::now());
        if !overdue.is_empty() {
            live_logs.extend(overdue);
            over_tor.push(String::new());
        }
        for line in live_logs {
            self.push_log(line);
        }
        for program in over_tor {
            self.notify_tor_over_tor(&program);
        }
        for al in live_alerts {
            self.raise_alert(al);
        }
        if ctrl_disconnected {
            self.ctrl_cmd_tx = None;
            self.ctrl_event_rx = None;
            self.ephemeral.clear();
            self.ephemeral_rx = None;
            self.clear_runtime_tracking_memory();
            self.diagnostics.reset_on_tor_stop();
        }
        {
            let tor_running_now = matches!(self.tor_state, TorProcessState::Running);
            self.diagnostics
                .set_thresholds(self.cfg.general.diag_thresholds.clone());
            let probe_cmd = self.diagnostics.poll_wizard_probes(tor_running_now);
            self.dispatch_wizard_poll_cmd(ctx, probe_cmd);
            if self.diagnostics.wizard.phase == crate::diagnostics::WizardPhase::Probing {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
            let failing = self.diagnostics.poll_auto_heal(
                self.cfg.general.auto_heal_low_risk,
                tor_running_now,
                self.live.network_up,
                &self.circuits,
                &self.streams,
            );
            if let Some(tx) = self.ctrl_cmd_tx.as_ref().filter(|_| !failing.is_empty()) {
                let count = failing.len();
                for id in failing {
                    let _ = tx.try_send(ControlCommand::CloseCircuit(id));
                }
                self.push_log(crate::trf!("diag.auto_log.close_stalled", count = count));
            }
        }
        if refresh_on_bootstrap {
            if let Some(tx) = &self.ctrl_cmd_tx {
                let _ = tx.try_send(ControlCommand::RefreshStatus);
            }
            self.maybe_auto_update_builtin(ctx);
            self.maybe_auto_update_fallback(ctx);
            if self.pending_quick_exit_apply {
                if let Some(cc) = self.quick_exit_country.clone() {
                    self.apply_quick_exit_action(QuickExitAction::SelectCountry(cc));
                } else {
                    self.pending_quick_exit_apply = false;
                }
            }
        }

        // Poll Server Mode Self-Check
        if let Some(rx) = &self.server_check_rx {
            if let Ok(rep) = rx.try_recv() {
                if self.self_check_third_party {
                    if let Some(ip) = rep.public_ip.as_deref().and_then(|v| v.parse().ok()) {
                        self.remember_public_ip(ip);
                    }
                }
                self.server_check_report = Some(rep);
                self.server_check_running = false;
                self.server_check_rx = None;
            }
        }

        // Poll Hidden Services MetricsPort Prometheus updates
        while let Ok(res) = self.hs_prom_rx.try_recv() {
            match res {
                Ok(m) => {
                    self.hs_prom_metrics = Some(m);
                    self.hs_prom_error = None;
                }
                Err(e) => {
                    self.hs_prom_metrics = None;
                    self.hs_prom_error = Some(e);
                }
            }
        }

        // Poll Online Version Check
        if self.cfg.general.tor_release_channel != self.last_checked_channel {
            self.last_checked_channel = self.cfg.general.tor_release_channel;
            let tor_up = self.tor_state == TorProcessState::Running;
            if tor_up
                && (self.cfg.general.check_tor_updates_on_connect
                    || self.cfg.general.route_queries_via_tor)
            {
                self.trigger_online_version_check(ctx, true);
            } else if self.cfg.general.check_tor_updates_on_start {
                self.trigger_online_version_check(ctx, false);
            }
        }
        // "Check for updates when connected": once per Tor session, through Tor.
        if self.tor_state == TorProcessState::Running
            && self.cfg.general.check_tor_updates_on_connect
            && !self.retried_version_check_after_boot
            && self.version_rx.is_none()
        {
            self.retried_version_check_after_boot = true;
            self.trigger_online_version_check(ctx, true);
        }
        self.poll_app_update(ctx);
        if let Some(rx) = &self.version_rx {
            if let Ok(res) = rx.try_recv() {
                let consensus_ok = self.version_check.consensus_recommended;
                let consensus_latest = self.version_check.latest_consensus_version;
                let update_avail = res.update_available;
                let msg = res.status_message.clone();
                self.version_check = res;
                if self.version_check.current_version.is_some() {
                    self.version_check.consensus_recommended = consensus_ok;
                    self.version_check.latest_consensus_version = consensus_latest;
                } else {
                    self.version_check.consensus_recommended = None;
                    self.version_check.latest_consensus_version = None;
                }
                self.version_rx = None;
                if update_avail && self.cfg.general.notifications.notify_on_update {
                    show_notification(crate::i18n::tr("app.poll_background.new_tor_version_available"), &msg);
                }
            }
        }

        // Poll TCP Relay Scanner
        let mut scan_finished = false;
        if let Some(rx) = &mut self.scan_rx {
            loop {
                match rx.try_recv() {
                    Ok(res) => {
                        self.scan_done = (self.scan_done + 1).min(self.scan_total);
                        if let Some(r) = self.routers.iter_mut().find(|x| x.fingerprint == res.fingerprint) {
                            if let Some(alive) = res.alive {
                                r.port_alive = Some(alive);
                            }
                            if let Some(ms) = res.tcp_latency_ms {
                                r.ping_ms = Some(ms);
                            }
                        }
                        if res.alive.is_some() || res.tcp_latency_ms.is_some() {
                            let e = self
                                .scan_cache
                                .entries
                                .entry(tcp_core::scanner::ScanDiskCache::key(&res.fingerprint))
                                .or_default();
                            e.at = tcp_core::clock::unix_now_u64();
                            if res.alive.is_some() {
                                e.alive = res.alive;
                            }
                            if res.tcp_latency_ms.is_some() {
                                e.ping_ms = res.tcp_latency_ms;
                            }
                            self.scan_cache_dirty = true;
                        }
                    }
                    Err(tokio_mpsc::error::TryRecvError::Empty) => break,
                    Err(tokio_mpsc::error::TryRecvError::Disconnected) => {
                        scan_finished = true;
                        break;
                    }
                }
            }
        }
        if scan_finished {
            self.scan_rx = None;
            self.push_log(crate::trf!("app.poll_background.tcp_done", a0 = self.scan_label, a1 = self.scan_done, a2 = self.scan_total));
            self.save_scan_cache();
            self.recompute_safe_relay_groups(true);
        }

        // Background Onionoo batch enrichment for the recommendations (hourly at most;
        // waits for Tor when routed via Tor).
        if self.cfg.general.enable_onionoo_api
            && !self.onionoo_batch_running
            && !self.routers.is_empty()
            && self.onionoo_update_due()
            && self.onionoo_proxy().is_ok()
        {
            if self.onionoo_full_due() {
                self.spawn_onionoo_batch_enrich(ctx, false);
            } else {
                self.spawn_onionoo_new_relays(ctx);
            }
        } else if self.cfg.general.enable_onionoo_api
            && !self.onionoo_batch_running
            && !self.routers.is_empty()
            && self.onionoo_uptime_update_due()
            && self.onionoo_proxy().is_ok()
        {
            self.spawn_onionoo_uptime(ctx, false);
        }

        self.poll_tor_families();
        self.poll_onionoo_decoy_lookup();
        if self.onionoo_lookup_rx.is_none() && !self.onionoo_lookup_queue.is_empty() {
            let next = std::mem::take(&mut self.onionoo_lookup_queue);
            self.spawn_onionoo_decoy_lookup(ctx, next);
        }
        self.log_onionoo_progress_notes();
        if let Ok(batch_res) = self.onionoo_batch_rx.try_recv() {
            self.onionoo_batch_running = false;
            let was_uptime = std::mem::take(&mut self.onionoo_running_uptime);
            self.log_onionoo_progress_notes();
            let elapsed = self.onionoo_progress.take().map_or(0, |(_, t)| t.elapsed().as_secs());
            match batch_res {
                Ok(full) if full.scope == tcp_core::metrics::OnionooScope::Uptime => {
                    // The uptime starting data alone: merged into the relays already known.
                    let now = tcp_core::clock::unix_now_u64();
                    let mut merged = 0usize;
                    for (hex, intel) in full.relays.unwrap_or_default() {
                        if let Some(OnionooFetchState::Loaded(e)) = self.onionoo_cache.get_mut(&hex) {
                            e.uptime_onionoo = intel.uptime_onionoo;
                            merged += 1;
                        }
                    }
                    match &full.uptime_error {
                        None => {
                            // The first download switches the automatic update on.
                            if !self.cfg.general.onionoo_uptime_auto_defaulted {
                                self.cfg.general.onionoo_uptime_auto_defaulted = true;
                                self.cfg.general.onionoo_uptime_auto = true;
                                self.save_settings();
                            }
                            self.onionoo_uptime_unix = now;
                            self.onionoo_uptime_wire_bytes = full.wire_bytes;
                            self.onionoo_uptime_bytes = full.bytes;
                            self.push_log(crate::trf!("app.onionoo.log_uptime_done", count = merged));
                        }
                        Some(e) => self.push_log(crate::trf!("strategy.data.uptime_failed", e = e)),
                    }
                    self.push_log(crate::trf!(
                        "app.onionoo.log_done",
                        wire = crate::views::monitor::format_bytes(full.wire_bytes),
                        secs = elapsed
                    ));
                    if full.bytes > 8 * 1024 * 1024 && full.wire_bytes * 10 > full.bytes * 9 {
                        self.push_log(crate::i18n::tr("app.onionoo.log_uncompressed").to_string());
                    }
                    self.onionoo_uptime_error = full.uptime_error;
                    self.apply_local_uptime();
                    self.save_onionoo_disk_cache();
                    self.recompute_safe_relay_groups(true);
                    let ready = self.onionoo_ready();
                    self.finish_onionoo_gate(ready);
                }
                Ok(full) => {
                    let now = tcp_core::clock::unix_now_u64();
                    let route = match self.cfg.general.onionoo_route {
                        OnionooRoute::ViaTor => crate::i18n::tr("app.onionoo_batch_enrich.via_tor"),
                        OnionooRoute::Direct => crate::i18n::tr("app.onionoo_batch_enrich.direct"),
                    };
                    self.onionoo_last_error = None;
                    match (full.scope, full.relays) {
                        (tcp_core::metrics::OnionooScope::All, None) => {
                            // 304: nothing changed since the last complete list.
                            self.onionoo_full_unix = now;
                            self.push_log(crate::i18n::tr("app.poll_background.onionoo_not_modified").to_string());
                        }
                        (tcp_core::metrics::OnionooScope::All, Some(relays)) => {
                            let count = relays.len();
                            // The first complete list switches the automatic update on.
                            if !self.cfg.general.onionoo_auto_defaulted {
                                self.cfg.general.onionoo_auto_defaulted = true;
                                self.cfg.general.onionoo_auto_update = true;
                                self.save_settings();
                            }
                            self.onionoo_full_unix = now;
                            self.onionoo_full_bytes = full.details_bytes;
                            self.onionoo_full_wire_bytes = full.details_wire_bytes;
                            self.onionoo_last_modified = full.last_modified.unwrap_or_default();
                            // A complete list: every earlier entry (and "not found") is
                            // replaced, keeping the uptime (and families) the new download
                            // did not include.
                            let mut old = std::mem::take(&mut self.onionoo_cache);
                            for (hex, mut intel) in relays {
                                if let Some(OnionooFetchState::Loaded(prev)) = old.remove(&hex) {
                                    if intel.uptime_onionoo.is_empty() {
                                        intel.uptime_onionoo = prev.uptime_onionoo;
                                    }
                                    if !full.family_fetched {
                                        intel.family_effective = prev.family_effective;
                                        intel.family_alleged = prev.family_alleged;
                                        intel.family_key = prev.family_key.clone();
                                    }
                                }
                                self.onionoo_cache_time.insert(hex.clone(), now);
                                self.onionoo_cache.insert(hex, OnionooFetchState::Loaded(Box::new(intel)));
                            }
                            self.onionoo_cache_time.retain(|k, _| self.onionoo_cache.contains_key(k));
                            self.apply_tor_families();
                            self.apply_local_uptime();
                            self.apply_onionoo_countries();
                            self.push_log(crate::trf!("app.poll_background.onionoo_looked_up_as_family_uptime", route = route, count = count));
                            self.push_log(crate::trf!(
                                "app.onionoo.log_done",
                                wire = crate::views::monitor::format_bytes(full.wire_bytes),
                                secs = elapsed
                            ));
                            // Onionoo should gzip large answers; received ≈ unpacked size
                            // means it did not, which is worth knowing when it is large.
                            if full.bytes > 8 * 1024 * 1024 && full.wire_bytes * 10 > full.bytes * 9 {
                                self.push_log(crate::i18n::tr("app.onionoo.log_uncompressed").to_string());
                            }
                        }
                        (tcp_core::metrics::OnionooScope::Uptime, _) => {}
                        (tcp_core::metrics::OnionooScope::FirstSeenDays(_), relays) => {
                            let mut added = 0usize;
                            for (hex, intel) in relays.unwrap_or_default() {
                                let known = matches!(self.onionoo_cache.get(&hex), Some(OnionooFetchState::Loaded(_)));
                                if !known {
                                    added += 1;
                                }
                                self.onionoo_cache_time.insert(hex.clone(), now);
                                self.onionoo_cache.insert(hex, OnionooFetchState::Loaded(Box::new(intel)));
                            }
                            self.onionoo_new_unix = now;
                            self.onionoo_new_count = added;
                            self.onionoo_new_wire_bytes = full.wire_bytes;
                            self.onionoo_new_bytes = full.bytes;
                            self.apply_tor_families();
                            self.apply_local_uptime();
                            self.apply_onionoo_countries();
                            self.push_log(crate::trf!("app.poll_background.onionoo_new_relays", route = route, count = added));
                        }
                    }
                    // Relays still missing after this download: one lookup with decoys.
                    let missing: Vec<String> = std::mem::take(&mut self.onionoo_pending)
                        .into_iter()
                        .filter(|hex| !matches!(self.onionoo_cache.get(hex), Some(OnionooFetchState::Loaded(_))))
                        .collect();
                    self.spawn_onionoo_decoy_lookup(ctx, missing);
                    self.save_onionoo_disk_cache();
                    self.recompute_safe_relay_groups(true);
                    if self.onionoo_ready() {
                        self.finish_onionoo_gate(true);
                    } else if self.onionoo_gate_pending.is_some() {
                        // The feature also needs the uptime starting data: fetch it next.
                        self.spawn_onionoo_uptime(ctx, true);
                        if !self.onionoo_batch_running {
                            self.finish_onionoo_gate(false);
                        }
                    }
                }
                Err(err) if was_uptime => {
                    self.finish_onionoo_gate(false);
                    self.push_log(crate::trf!("strategy.data.uptime_failed", e = err));
                    self.onionoo_uptime_error = Some(err);
                }
                Err(err) => {
                    self.finish_onionoo_gate(false);
                    self.push_log(crate::trf!("app.poll_background.onionoo_batch_lookup_failed", err = err));
                    for hex in std::mem::take(&mut self.onionoo_pending) {
                        self.onionoo_cache.insert(hex, OnionooFetchState::Error(err.clone()));
                    }
                    self.onionoo_last_error = Some(err);
                }
            }
            ctx.request_repaint();
        }

        // Dormant / awake changes, marked on the traffic chart.
        if matches!(self.tor_state, TorProcessState::Running) {
            let now = self.health.dormant;
            if let (Some(prev), Some(cur)) = (self.last_dormant, now) {
                if prev != cur {
                    self.traffic.push_event(if cur { ChartEventKind::Dormant } else { ChartEventKind::Wake }, "");
                }
            }
            if now.is_some() {
                self.last_dormant = now;
            }
        } else {
            self.last_dormant = None;
        }

        self.sync_status_icons();

        // Poll Tray Left-Click & Menu Events
        let mut restored_by_click = false;
        while self.tray_click_rx.try_recv().is_ok() {
            restored_by_click = true;
        }
        if restored_by_click {
            self.restore_from_tray(ctx);
        }

        let mut tray_menu_events = Vec::new();
        while let Ok(event) = self.tray_rx.try_recv() {
            tray_menu_events.push(event);
        }
        for event in tray_menu_events {
            let id_str = event.id.as_ref();
            if id_str == TRAY_ID_SHOW || id_str.starts_with(TRAY_ID_INFO) {
                self.restore_from_tray(ctx);
            } else if id_str == TRAY_ID_TOGGLE_TOR {
                if matches!(self.tor_state, TorProcessState::Stopped | TorProcessState::Error(_)) {
                    self.start_tor();
                } else {
                    self.stop_tor();
                }
            } else if id_str == TRAY_ID_NEWNYM && self.newnym_wait_secs() > 0 {
                // Still within the 15 s after the last request.
            } else if id_str == TRAY_ID_NEWNYM {
                self.newnym_ready_at = Some(Instant::now() + Duration::from_secs(15));
                self.trigger_new_circuit(
                    crate::i18n::tr("app.poll_background.tcp_new_circuit_requested_from_tray"),
                    crate::i18n::tr("app.poll_background.tor_switched_circuits"),
                    crate::i18n::tr("app.poll_background.circuits_rebuilt_exit_ip_updated"),
                    true,
                );
            } else if id_str == TRAY_ID_PAGE_STATUS {
                self.active_page = NavPage::Status;
                self.restore_from_tray(ctx);
            } else if id_str == TRAY_ID_PAGE_CIRCUITS {
                self.active_page = NavPage::Circuits;
                self.restore_from_tray(ctx);
            } else if id_str == TRAY_ID_PAGE_RELAYS {
                self.active_page = NavPage::Relays;
                self.restore_from_tray(ctx);
            } else if id_str == TRAY_ID_PAGE_LOG {
                self.active_page = NavPage::Log;
                self.restore_from_tray(ctx);
            } else if id_str == TRAY_ID_PAGE_SETTINGS {
                self.active_page = NavPage::General;
                self.restore_from_tray(ctx);
            } else if id_str == TRAY_ID_BOOKMARKS_UNLOCK {
                self.active_page = NavPage::Bookmarks;
                self.restore_from_tray(ctx);
                if matches!(self.cfg.book_lock, tcp_core::vault::BookLock::Locked) {
                    // A master password is typed on the page; with security keys only,
                    // the key is asked for at once.
                    let st = crate::app::book_lock::ui_state(ctx);
                    if st.has_password {
                        crate::views::bookmarks::focus_unlock(ctx);
                    } else if !st.busy && !st.keys.is_empty() && st.keys_supported {
                        crate::app::book_lock::request(ctx, crate::app::book_lock::LockRequest::UnlockKey);
                    }
                }
            } else if let Some(idx) = id_str.strip_prefix(TRAY_ID_BOOKMARK_PREFIX).and_then(|i| i.parse::<usize>().ok()) {
                if !matches!(self.cfg.book_lock, tcp_core::vault::BookLock::Locked) {
                    self.open_bookmark_entry(ctx, idx);
                }
            } else if id_str == TRAY_ID_EXIT_AUTO {
                self.apply_quick_exit_action(QuickExitAction::SetAuto);
            } else if let Some(cc) = id_str.strip_prefix(TRAY_ID_EXIT_CC_PREFIX) {
                self.apply_quick_exit_action(QuickExitAction::SelectCountry(cc.to_string()));
            } else if id_str == TRAY_ID_EXIT {
                self.allow_exit = true;
                self.stop_tor();
                self.tray_icon = None;
                self._lock = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                std::process::exit(0);
            }
        }

        // Keep exit-country quality ranking & tray menu synced when consensus, pings, excludes, or favorites change.
        let ping_cnt = self.routers.iter().filter(|r| r.ping_ms.is_some()).count();
        let cur_q_sig = (
            self.routers.len(),
            ping_cnt,
            self.cfg.lists.exclude_nodes.len(),
            self.cfg.lists.use_exclude_nodes,
        );
        if cur_q_sig != self.last_exit_quality_sig {
            self.refresh_exit_country_qualities();
        }
        self.rebuild_tray_menu_if_needed();
    }


    fn effective_quick_exit_country(&self) -> Option<&str> {
        if let Some(cc) = self.quick_exit_country.as_deref() {
            return Some(cc);
        }
        None
    }

    fn refresh_exit_country_qualities(&mut self) {
        let mut excluded_fps = HashSet::new();
        if self.cfg.lists.use_exclude_nodes {
            for raw in &self.cfg.lists.exclude_nodes {
                let fp = raw.trim().trim_start_matches('$').to_ascii_uppercase();
                if !fp.is_empty() {
                    excluded_fps.insert(fp);
                }
            }
        }
        self.exit_country_qualities = evaluate_exit_countries(&self.routers, &excluded_fps);
        let ping_cnt = self.routers.iter().filter(|r| r.ping_ms.is_some()).count();
        self.last_exit_quality_sig = (
            self.routers.len(),
            ping_cnt,
            self.cfg.lists.exclude_nodes.len(),
            self.cfg.lists.use_exclude_nodes,
        );
    }

    fn build_tray_menu_signature(&self) -> String {
        let mut favs: Vec<String> = self
            .cfg
            .filter
            .favorite_countries
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();
        favs.sort();
        favs.dedup();
        let active = self.effective_quick_exit_country().unwrap_or("");
        let mut q_sig = String::new();
        for q in &self.exit_country_qualities {
            q_sig.push_str(&format!("{}:{}:{};", q.country_code, q.exit_count, q.signal_bars));
        }
        let info = self.tray_exit_info();
        let bm_sig = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            self.tray_bookmarks().hash(&mut h);
            h.finish()
        };
        format!(
            "srv={}|act={active}|favs={}|q={q_sig}|dark={}|on={}|ex={}|up={}|lang={}|bm={bm_sig}",
            self.cfg.server.mode != ServerMode::None,
            favs.join(","),
            self.sys_theme.dark_mode,
            info.connected,
            info.exits
                .iter()
                .map(|g| {
                    let (lead, rest) = g.summary();
                    format!("{}:{lead}{rest}", g.cc)
                })
                .collect::<Vec<_>>()
                .join(","),
            info.uptime_min,
            self.cfg.general.language,
        )
    }

    /// The bookmarks for the tray menu; `None` while they are locked.
    fn tray_bookmarks(&self) -> Option<TrayBookmarks> {
        (!matches!(self.cfg.book_lock, tcp_core::vault::BookLock::Locked))
            .then(|| crate::views::bookmarks::tray_menu_tree(&self.cfg.bookmarks))
    }

    fn tray_exit_info(&self) -> TrayExitInfo {
        let connected = matches!(self.tor_state, TorProcessState::Running);
        TrayExitInfo {
            connected,
            exits: if connected { crate::views::monitor::group_exits_by_country(&self.active_exits) } else { Vec::new() },
            uptime_min: self.tor_started_at.map(|t| t.elapsed().as_secs() / 60).unwrap_or(0),
        }
    }

    fn rebuild_tray_menu_if_needed(&mut self) {
        // Replacing the menu destroys the one on screen; done once it is closed.
        if crate::platform::theme::popup_menu_open() {
            return;
        }
        let sig = self.build_tray_menu_signature();
        if sig == self.last_tray_menu_sig {
            return;
        }
        self.last_tray_menu_sig = sig;
        if self.tray_icon.is_some() {
            let active = self.effective_quick_exit_country().map(ToString::to_string);
            let menu = build_tray_menu(
                &self.tray_exit_info(),
                self.tray_bookmarks().as_ref(),
                &self.exit_country_qualities,
                &self.cfg.filter.favorite_countries,
                active.as_deref(),
                self.cfg.server.mode == ServerMode::None,
                self.sys_theme.dark_mode,
            );
            if let Some(tray) = &mut self.tray_icon {
                tray.set_menu(Some(Box::new(menu)));
            }
        }
    }

    fn configured_exit_nodes_value(&self) -> Option<String> {
        if !self.cfg.lists.use_exit_nodes {
            return None;
        }
        let s = self
            .cfg
            .lists
            .exit_nodes
            .iter()
            .map(|x| tcp_core::parsers::normalize_tor_node_entry(x))
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    fn apply_quick_exit_action(&mut self, action: QuickExitAction) {
        if self.cfg.server.mode != ServerMode::None {
            let msg = crate::i18n::tr("app.apply_quick_exit_action.server_mode_quick_exit_country_switch").to_string();
            self.push_log(format!("[TCP] {msg}"));
            self.save_banner = msg;
            return;
        }

        match action {
            QuickExitAction::SelectCountry(raw_cc) => {
                let cc = raw_cc.trim().to_ascii_lowercase();
                if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
                    return;
                }
                let q_opt = self
                    .exit_country_qualities
                    .iter()
                    .find(|q| q.country_code.eq_ignore_ascii_case(&cc))
                    .cloned();
                if q_opt.as_ref().is_none_or(|q| q.exit_count == 0) {
                    let msg = crate::trf!("app.apply_quick_exit_action.has_no_usable_exit_relays_right", a0 = country_name(&cc), a1 = cc.to_ascii_uppercase());
                    self.push_log(format!("[TCP] {msg}"));
                    self.save_banner = msg;
                    return;
                }

                // Temporary override only: the exit list itself is never changed here.
                self.quick_exit_country = Some(cc.clone());

                let cname = country_name(&cc);
                let cc_up = cc.to_ascii_uppercase();
                if let Some(tx) = self.ctrl_cmd_tx.clone() {
                    let _ = tx.try_send(ControlCommand::SetConf(vec![
                        ("ExitNodes".to_string(), format!("{{{cc}}}")),
                        ("StrictNodes".to_string(), "1".to_string()),
                    ]));

                    // Close existing general/conflux circuits whose current exit relay is outside target country.
                    let close_ids: Vec<String> = self
                        .circuits
                        .values()
                        .filter(|c| {
                            !matches!(
                                c.status,
                                tcp_core::models::CircuitStatus::Closed
                                    | tcp_core::models::CircuitStatus::Failed
                            ) && (c.purpose.eq_ignore_ascii_case("GENERAL")
                                || c.purpose.to_ascii_uppercase().starts_with("CONFLUX"))
                                && !c.hops.last().is_some_and(|last_hop| {
                                    let fp_clean = last_hop.fingerprint.trim_start_matches('$');
                                    self.routers.iter().any(|r| {
                                        r.country_code.eq_ignore_ascii_case(&cc)
                                            && ((!fp_clean.is_empty()
                                                && r.fingerprint.eq_ignore_ascii_case(fp_clean))
                                                || (!last_hop.nickname.is_empty()
                                                    && r.nickname
                                                        .eq_ignore_ascii_case(&last_hop.nickname)))
                                    })
                                })
                        })
                        .take(24)
                        .map(|c| c.id.clone())
                        .collect();
                    for id in close_ids {
                        let _ = tx.try_send(ControlCommand::CloseCircuit(id));
                    }
                    let _ = tx.try_send(ControlCommand::NewNym);
                    self.diagnostics.note_strategy_changed(&self.circuits);

                    // No hand-built circuit: Tor picks the exit in that country (and the
                    // guard and middle) by its own weighting, like for everyone else.
                    let _ = tx.try_send(ControlCommand::ExtendCircuit);
                    let _ = tx.try_send(ControlCommand::RefreshStatus);
                    self.exit_ip.clear();
                    self.exit_country.clear();
                    self.pending_quick_exit_apply = false;

                    let msg = crate::trf!("app.apply_quick_exit_action.exit_country_switched", cname = cname, cc_up = cc_up);
                    self.push_log(format!("[TCP] {msg}"));
                    if self.cfg.general.notifications.notify_on_new_ip {
                        show_notification(crate::i18n::tr("app.apply_quick_exit_action.tor_exit_country_switched"), &msg);
                    }
                } else {
                    self.pending_quick_exit_apply = self.quick_exit_country.is_some();
                    let msg = crate::trf!("app.apply_quick_exit_action.exit_country_selected_will_applied_once", cname = cname, cc_up = cc_up);
                    self.push_log(format!("[TCP] {msg}"));
                }
            }
            QuickExitAction::SetAuto => {
                self.quick_exit_country = None;
                self.pending_quick_exit_apply = false;
                if let Some(tx) = self.ctrl_cmd_tx.clone() {
                    let strict_val = if self.cfg.network.strict_nodes {
                        "1".to_string()
                    } else {
                        "0".to_string()
                    };
                    if let Some(exit_val) = self.configured_exit_nodes_value() {
                        let _ = tx.try_send(ControlCommand::SetConf(vec![
                            ("ExitNodes".to_string(), exit_val),
                            ("StrictNodes".to_string(), strict_val),
                        ]));
                    } else {
                        let _ = tx.try_send(ControlCommand::ResetConf(vec!["ExitNodes".to_string()]));
                        let _ = tx.try_send(ControlCommand::SetConf(vec![(
                            "StrictNodes".to_string(),
                            strict_val,
                        )]));
                    }
                    self.trigger_new_circuit(
                        crate::i18n::tr("app.apply_quick_exit_action.tcp_back_automatic_exit_country_lists"),
                        crate::i18n::tr("app.apply_quick_exit_action.tor_back_automatic_exit_country"),
                        crate::i18n::tr("app.apply_quick_exit_action.original_node_lists_restored_circuits_rebuilt"),
                        true,
                    );
                } else {
                    self.push_log(crate::i18n::tr("app.apply_quick_exit_action.tcp_back_automatic_exit_country_per").to_string());
                }
            }
        }
        self.rebuild_tray_menu_if_needed();
    }

    /// Shows the state in the tray and on the taskbar; the icons change with the state and
    /// with the scale of the screen.
    fn sync_status_icons(&mut self) {
        if self.shown_icons.retry_at.is_some_and(|t| Instant::now() < t) {
            return;
        }
        self.shown_icons.retry_at = None;
        let status = TrayStatusKind::from_state(&self.tor_state, self.health.dormant == Some(true));
        let mut failed = false;
        if let Some(tray) = &self.tray_icon {
            let want = (status, crate::platform::window::tray_icon_size(), status.tooltip());
            if self.shown_icons.tray != Some(want) {
                // Unknown until all of it is set: one part may succeed without the other.
                self.shown_icons.tray = None;
                let set = tray_status_icon(status, want.1).is_some_and(|icon| tray.set_icon(Some(icon)).is_ok())
                    && tray.set_tooltip(Some(want.2)).is_ok();
                if set {
                    self.shown_icons.tray = Some(want);
                }
                failed |= !set;
            }
        }
        // The window exists before its first frame, so it opens with the right icon.
        let hwnd = resolve_tray_hwnd(&self.shared_hwnd);
        if hwnd != 0 {
            let want = (status, crate::platform::window::window_icon_sizes(hwnd));
            if self.shown_icons.window != Some(want) {
                self.shown_icons.window = None;
                let (small, big) = want.1;
                let set = status_icon(status, small)
                    .zip(status_icon(status, big))
                    .is_some_and(|(small, big)| crate::platform::window::set_window_icons(hwnd, small, big));
                if set {
                    self.shown_icons.window = Some(want);
                }
                failed |= !set;
            }
        }
        if !failed {
            self.shown_icons.failing = None;
            return;
        }
        let now = Instant::now();
        self.shown_icons.retry_at = Some(now + Duration::from_secs(1));
        let (since, noted) = self.shown_icons.failing.unwrap_or((now, false));
        let note = !noted && now.duration_since(since) >= ICONS_FAILING_NOTE;
        self.shown_icons.failing = Some((since, noted || note));
        if note {
            self.push_log(crate::i18n::tr("app.status_icons.not_updated").to_string());
        }
    }

    /// Called every frame while the window is hidden or minimized.
    fn enter_background(&mut self, ctx: &egui::Context) {
        self.window_hidden.store(true, Ordering::Release);
        let since = match self.background_since {
            Some(t) => t,
            None => {
                // Just went to the background: efficiency mode, drop what only the
                // window needs (decoded images are loaded again when shown).
                crate::platform::power::set_efficiency_mode(true);
                ctx.forget_all_images();
                self.logs.shrink_to_fit();
                self.hs_desc_logs.shrink_to_fit();
                self.background_trims = 0;
                let now = Instant::now();
                self.background_since = Some(now);
                now
            }
        };
        // Hand unused memory back to Windows a few seconds after hiding (once the
        // last frame's buffers are freed), and once more after a minute.
        let due = match self.background_trims {
            0 => since.elapsed() >= Duration::from_secs(3),
            1 => since.elapsed() >= Duration::from_secs(60),
            _ => false,
        };
        if due {
            crate::platform::power::trim_working_set();
            self.background_trims += 1;
        }
    }

    /// Called every frame while the window is on screen.
    fn leave_background(&mut self) {
        self.window_hidden.store(false, Ordering::Release);
        if self.background_since.take().is_some() {
            crate::platform::power::set_efficiency_mode(false);
        }
    }

    /// Keeps the Relays page grouping (grouping, collapsed, groups opened or closed) in
    /// the settings, so it is the same after a restart.
    fn sync_relay_list_ui(&mut self, ctx: &egui::Context) {
        use crate::views::monitor::{relay_list_ui_state, set_relay_list_ui_state, RelayListUiState};
        let Some(saved) = &self.relay_list_ui_saved else {
            let st = RelayListUiState {
                group_by: self.cfg.scanner.relay_list_group_by.clone(),
                collapsed: self.cfg.scanner.relay_list_groups_collapsed,
                toggled: self.cfg.scanner.relay_list_group_toggled.clone(),
            };
            set_relay_list_ui_state(ctx, &st);
            self.relay_list_ui_saved = Some(st);
            return;
        };
        let cur = relay_list_ui_state(ctx);
        if &cur == saved {
            return;
        }
        self.cfg.scanner.relay_list_group_by = cur.group_by.clone();
        self.cfg.scanner.relay_list_groups_collapsed = cur.collapsed;
        self.cfg.scanner.relay_list_group_toggled = cur.toggled.clone();
        self.save_settings();
        self.relay_list_ui_saved = Some(cur);
    }

    /// The navigation pane: menu button with version and status, then the pages.
    /// `collapsed` draws icons only.
    fn nav_pane_contents(&mut self, ui: &mut egui::Ui, palette: &FluentPalette, t: &crate::i18n::Texts, collapsed: bool) {
        let palette = *palette;
        // Hamburger collapse toggle + version & status indicator row (CBX Shell style)
        let (dot_col, st_txt) = match self.tor_state {
            TorProcessState::Stopped => (palette.text_secondary, crate::i18n::tr("app.update.ready")),
            TorProcessState::Starting | TorProcessState::Bootstrapping { .. } => {
                (palette.status_warn, crate::i18n::tr("app.update.connecting"))
            }
            // Connected and downloading the relay data: say so (accent colour).
            TorProcessState::Running if self.onionoo_batch_running => {
                (palette.accent, crate::i18n::tr("app.update.syncing"))
            }
            TorProcessState::Running if self.health.dormant == Some(true) => {
                (crate::theme_win11::dormant_color(palette.dark), crate::i18n::tr("app.update.dormant"))
            }
            TorProcessState::Running => (palette.status_ok, crate::i18n::tr("app.update.connected")),
            TorProcessState::Error(_) => (palette.status_err, crate::i18n::tr("app.update.error")),
        };
        let ver_txt = self
            .version_check
            .current_version
            .map(|v| format!("{v}"))
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        ui.horizontal(|ui| {
            if collapsed {
                // Center the button over the centered rail icons below.
                ui.add_space(((ui.available_width() - 34.0) * 0.5).max(0.0));
            }
            if hamburger_button(ui, &palette, collapsed) {
                if self.nav_mode == crate::shell_layout::NavMode::Expanded {
                    self.sidebar_collapsed = !self.sidebar_collapsed;
                } else {
                    self.nav_pane_open = !self.nav_pane_open;
                }
                ui.ctx().request_repaint();
            }

            if !collapsed {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(format!("{ver_txt} •"))
                        .size(12.0)
                        .color(palette.text_secondary),
                );
                // Fixed rail width: a longer status must never widen the rail,
                // so the text is cut to the space left (full text on hover).
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!("● {st_txt}")).size(12.0).color(dot_col),
                    )
                    .truncate(),
                );
            }
        });
        if collapsed {
            // Collapsed rail: status dot centered under the button, details on hover.
            let (dot_rect, dot_resp) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 14.0), egui::Sense::hover());
            ui.painter().circle_filled(dot_rect.center(), 4.0, dot_col);
            dot_resp.on_hover_text(format!("{ver_txt} · {st_txt}"));
        }
        ui.add_space(6.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            let mut active_rect: Option<egui::Rect> = None;
            let mut rail = |ui: &mut egui::Ui, page: NavPage, icon: &str, label: &str| {
                let is_sel = self.active_page == page;
                let resp = nav_rail_item(ui, &palette, is_sel, icon, label, collapsed);
                if resp.clicked() {
                    self.active_page = page;
                    self.nav_pane_open = false;
                    // The side menu opens a section at its first level.
                    self.settings_sub = None;
                    active_rect = Some(resp.rect);
                } else if is_sel && active_rect.is_none() {
                    active_rect = Some(resp.rect);
                }
            };

            if !collapsed {
                ui.label(egui::RichText::new(t.nav_monitor).size(11.5).color(palette.text_secondary));
                ui.add_space(3.0);
            }
            rail(ui, NavPage::Status, "📊", t.status);
            rail(ui, NavPage::Log, "📜", t.log);
            rail(ui, NavPage::Circuits, crate::widgets::NAV_ICON_CIRCUITS, t.circuits);
            rail(ui, NavPage::HiddenServices, "🧅", t.hidden_services);
            rail(ui, NavPage::Bookmarks, "🔖", crate::i18n::tr("bookmarks.nav"));

            ui.add_space(8.0);
            if !collapsed {
                ui.label(egui::RichText::new(t.nav_settings).size(11.5).color(palette.text_secondary));
                ui.add_space(3.0);
            }
            rail(ui, NavPage::General, "⚙", t.general);
            rail(ui, NavPage::Network, "🛡", t.network);
            rail(ui, NavPage::Bridges, "🌉", crate::i18n::tr("app.update.bridges"));
            rail(ui, NavPage::NodeSelection, "🧭", crate::i18n::tr("strategy.nav"));
            if self.cfg.strategy.advanced_mode {
                rail(ui, NavPage::Relays, "🌐", t.relays);
            }
            rail(ui, NavPage::Lists, "🔑", t.lists);

            ui.add_space(8.0);
            if !collapsed {
                ui.label(egui::RichText::new(t.nav_info).size(11.5).color(palette.text_secondary));
                ui.add_space(3.0);
            }
            rail(ui, NavPage::AboutSbom, "📦", t.about_sbom);

            if let Some(rect) = active_rect {
                crate::widgets::draw_nav_rail_pill(
                    ui,
                    &palette,
                    egui::Id::new(("nav_page", self.active_page as usize)),
                    rect,
                );
            }
        });
    }

    /// The full pane over the content (narrow windows). Picking a page, a click outside,
    /// or Esc closes it. `open_t` runs from 0 (closed) to 1.
    fn nav_pane_overlay(&mut self, ctx: &egui::Context, palette: &FluentPalette, t: &crate::i18n::Texts, open_t: f32) {
        use crate::shell_layout::{NavMode, PANE_W, RAIL_W};
        let screen = ctx.screen_rect();
        let minimal = self.nav_mode == NavMode::Minimal;
        // Icons stay where they are: over the column the pane starts below the title bar;
        // without one it covers the title bar too, its menu button over the bar's own.
        let (top, from_w, pad_top) = if minimal { (screen.top(), 0.0, 7.0) } else { (screen.top() + 44.0, RAIL_W, 6.0) };
        let w = egui::lerp(from_w..=PANE_W, open_t);
        let pane = egui::Rect::from_min_max(egui::pos2(screen.left(), top), egui::pos2(screen.left() + w, screen.bottom()));
        // A click on the content only closes the pane. The title bar keeps working.
        let below_bar = egui::Rect::from_min_max(egui::pos2(screen.left(), screen.top() + 44.0), screen.max);
        crate::widgets::mark_popup_backdrop_active(ctx);
        egui::Area::new(egui::Id::new("nav_pane_backdrop"))
            .order(egui::Order::Foreground)
            .constrain(false)
            .fixed_pos(below_bar.min)
            .show(ctx, |ui| ui.allocate_exact_size(below_bar.size(), egui::Sense::click_and_drag()));
        let layer = egui::Area::new(egui::Id::new("nav_pane_overlay"))
            .order(egui::Order::Foreground)
            .constrain(false)
            .fixed_pos(pane.min)
            .show(ctx, |ui| {
                ui.allocate_exact_size(pane.size(), egui::Sense::click_and_drag());
                let (fill, edge) = if palette.dark {
                    (egui::Color32::from_rgb(32, 32, 32), crate::theme_win11::rgba(255, 255, 255, 18))
                } else {
                    (egui::Color32::from_rgb(243, 243, 243), crate::theme_win11::rgba(0, 0, 0, 24))
                };
                let cr = egui::CornerRadius { nw: 0, ne: 8, sw: 0, se: 8 };
                let shadow = egui::Shadow {
                    offset: [2, 0],
                    blur: 16,
                    spread: 0,
                    color: egui::Color32::from_black_alpha(if palette.dark { 110 } else { 50 }),
                };
                ui.painter().add(shadow.as_shape(pane, cr));
                ui.painter().rect(pane, cr, fill, egui::Stroke::new(1.0_f32, edge), egui::StrokeKind::Inside);
                // Laid out at its full width from the start and uncovered, so nothing wraps.
                let left = if minimal { pane.right() - PANE_W } else { pane.left() };
                let inner = egui::Rect::from_min_max(
                    egui::pos2(left + 12.0, pane.top() + pad_top),
                    egui::pos2(left + PANE_W - 12.0, pane.bottom() - 6.0),
                );
                let mut child = ui.new_child(egui::UiBuilder::new().id_salt("nav_pane").max_rect(inner));
                child.set_clip_rect(pane.intersect(ui.clip_rect()));
                self.nav_pane_contents(&mut child, palette, t, false);
            })
            .response
            .layer_id;
        ctx.move_to_top(layer);
        if self.nav_pane_open {
            let outside = ctx.input(|i| i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| !pane.contains(p)));
            // While it opens the menu button's own press must not close it again.
            let esc = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
            if esc || (outside && open_t >= 1.0) {
                self.nav_pane_open = false;
            }
        }
    }

    /// Whether the current page's title bar search is empty.
    fn title_search_is_empty(&self, ctx: &egui::Context) -> bool {
        match self.active_page {
            NavPage::Log => self.log_filter.is_empty(),
            NavPage::Circuits => self.circuit_search.is_empty(),
            NavPage::Relays => self.relay_search.is_empty(),
            NavPage::NodeSelection => self.filter_search.is_empty(),
            NavPage::Bookmarks => {
                ctx.data(|d| d.get_temp::<String>(egui::Id::new("bookmark_search"))).is_none_or(|s| s.is_empty())
            }
            _ => self.settings_query.is_empty(),
        }
    }

    /// The title bar's search field for the current page: the log filter, the address
    /// book, circuit, relay or country search, or "find a setting". Esc clears it.
    fn title_search_field(&mut self, ui: &mut egui::Ui, palette: &FluentPalette, hint: &str, width: f32) -> egui::Response {
        let bm_id = egui::Id::new("bookmark_search");
        let mut bm = String::new();
        let text: &mut String = match self.active_page {
            NavPage::Log => &mut self.log_filter,
            NavPage::Circuits => &mut self.circuit_search,
            NavPage::Relays => &mut self.relay_search,
            NavPage::NodeSelection => &mut self.filter_search,
            NavPage::Bookmarks => {
                bm = ui.ctx().data(|d| d.get_temp::<String>(bm_id)).unwrap_or_default();
                &mut bm
            }
            _ => &mut self.settings_query,
        };
        let resp = crate::widgets::fluent_search_edit(ui, palette, text, hint, width, 26.0);
        if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            text.clear();
        }
        if self.active_page == NavPage::Bookmarks {
            ui.ctx().data_mut(|d| d.insert_temp(bm_id, bm));
        }
        if self.settings_query.trim().is_empty() {
            // The next search builds the index again (settings may have changed).
            self.settings_index_built = false;
        }
        resp
    }

    /// "Find a setting" results under the title bar field; choosing one opens its page
    /// and highlights it.
    fn settings_search_results(&mut self, ctx: &egui::Context, palette: &FluentPalette, field: egui::Rect, field_focused: bool) {
        let q = self.settings_query.trim().to_lowercase();
        let search_anim_id = egui::Id::new("settings_search_slide_anim");
        if q.is_empty() {
            let _ = ctx.animate_bool_with_time(search_anim_id, false, 0.0);
            return;
        }
        let raw_t = ctx.animate_bool_with_time(search_anim_id, true, 0.16);
        let ease = crate::motion::ease_in_out(raw_t);
        let texts = self.i18n.get(&self.cfg.general.language).clone();
        let t = &texts;
        let page_title = |p: NavPage| match p {
            NavPage::General => t.title_general,
            NavPage::Network => t.title_network,
            _ => crate::i18n::tr("settings.bridges_card.bridges"),
        };
        let index = crate::widgets::search_index(ctx);
        let mut hits: Vec<&crate::widgets::SettingsSearchEntry> =
            index.iter().filter(|e| e.label.to_lowercase().contains(&q)).collect();
        // Labels starting with the query first, then shorter ones.
        hits.sort_by_key(|e| (!e.label.to_lowercase().starts_with(&q), e.label.chars().count()));
        hits.truncate(14);
        let mut chosen: Option<crate::widgets::SettingsSearchEntry> = None;
        // Keyboard: Up / Down move the selection, Enter opens it.
        let sel_id = egui::Id::new("settings_search_sel");
        let mut sel: usize = ctx.data(|d| d.get_temp(sel_id)).unwrap_or(0);
        if field_focused && !hits.is_empty() {
            let (up, down, enter) = ctx.input(|i| {
                (i.key_pressed(egui::Key::ArrowUp), i.key_pressed(egui::Key::ArrowDown), i.key_pressed(egui::Key::Enter))
            });
            if down {
                sel = (sel + 1) % hits.len();
            }
            if up {
                sel = (sel + hits.len() - 1) % hits.len();
            }
            if enter {
                chosen = hits.get(sel).map(|e| (*e).clone());
            }
        }
        sel = sel.min(hits.len().saturating_sub(1));
        // Windows 11 search flyout: an acrylic-like panel (egui cannot blur what is behind
        // it, so a translucent tint with a soft shadow stands in) joined to the field.
        let (tint, edge) = if palette.dark {
            (crate::theme_win11::rgba(44, 40, 40, 236), crate::theme_win11::rgba(255, 255, 255, 22))
        } else {
            (crate::theme_win11::rgba(249, 249, 249, 238), crate::theme_win11::rgba(0, 0, 0, 26))
        };
        let outer_w = field.width().max(214.0);
        let inner_w = (outer_w - 12.0).max(200.0);
        let full_h = if hits.is_empty() {
            42.0_f32
        } else {
            (hits.len() as f32) * 42.0 + 14.0
        };
        let settled = ease >= 0.995;
        let vis_h = if settled { full_h } else { (full_h * ease).max(4.0) };
        let shift_y = if settled {
            0.0
        } else {
            -(1.0 - ease) * (full_h * 0.2).min(20.0)
        };
        let panel_origin = field.left_bottom() + egui::vec2(0.0, 2.0);
        let panel_rect = egui::Rect::from_min_size(panel_origin, egui::vec2(outer_w, vis_h));
        let cr = egui::CornerRadius { nw: 0, ne: 0, sw: 8, se: 8 };
        let shadow = egui::Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: egui::Color32::from_black_alpha(if palette.dark { 110 } else { 50 }),
        };
        egui::Area::new(egui::Id::new("settings_search_results"))
            .order(egui::Order::Foreground)
            .constrain(false)
            .default_width(outer_w)
            .fixed_pos(panel_origin)
            .show(ctx, |ui| {
                let _ = ui.allocate_rect(panel_rect, egui::Sense::hover());
                let shadow_slot = ui.painter().add(egui::Shape::Noop);
                let bg_slot = ui.painter().add(egui::Shape::Noop);
                let child_rect = egui::Rect::from_min_size(
                    panel_origin + egui::vec2(0.0, shift_y),
                    egui::vec2(outer_w, full_h.max(200.0)),
                );
                let mut child_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(child_rect)
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );
                child_ui.set_clip_rect(panel_rect.shrink(1.0));
                egui::Frame::NONE
                    .inner_margin(egui::Margin::same(6))
                    .show(&mut child_ui, |ui| {
                        ui.set_width(inner_w);
                        if hits.is_empty() {
                            ui.add_space(4.0);
                            ui.label(egui::RichText::new(crate::i18n::tr("titlebar.search_settings_none")).size(13.0).color(palette.text_secondary));
                            ui.add_space(4.0);
                        }
                        for (i, e) in hits.iter().enumerate() {
                            let path = match e.sub {
                                Some(s) => match s.parent() {
                                    Some(m) => format!("{} › {} › {}", page_title(e.page), m.title(t), s.title(t)),
                                    None => format!("{} › {}", page_title(e.page), s.title(t)),
                                },
                                None => page_title(e.page).to_string(),
                            };
                            let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 42.0), egui::Sense::click());
                            if resp.hovered() {
                                sel = i;
                            }
                            if i == sel {
                                ui.painter().rect_filled(r, egui::CornerRadius::same(4), palette.bg_control_hover);
                                // Selection mark on the left, as in Windows 11.
                                let bar = egui::Rect::from_center_size(egui::pos2(r.left() + 2.0, r.center().y), egui::vec2(3.0, 16.0));
                                ui.painter().rect_filled(bar, egui::CornerRadius::same(2), palette.accent);
                            }
                            // One line each; what does not fit ends in "…".
                            let line = |ui: &egui::Ui, text: &str, size: f32, col: egui::Color32| {
                                egui::WidgetText::from(egui::RichText::new(text).size(size).color(col)).into_galley(
                                    ui,
                                    Some(egui::TextWrapMode::Truncate),
                                    r.width() - 20.0,
                                    egui::TextStyle::Body,
                                )
                            };
                            let label = line(ui, &e.label, 13.5, palette.text_primary);
                            ui.painter().galley(r.left_top() + egui::vec2(12.0, 5.0), label, palette.text_primary);
                            let path = line(ui, &path, 11.5, palette.text_secondary);
                            let path_pos = r.left_bottom() + egui::vec2(12.0, -5.0 - path.size().y);
                            ui.painter().galley(path_pos, path, palette.text_secondary);
                            if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                chosen = Some((*e).clone());
                            }
                        }
                    });
                ui.painter().set(shadow_slot, shadow.as_shape(panel_rect, cr));
                ui.painter().set(bg_slot, egui::Shape::rect_filled(panel_rect, cr, tint));
                ui.painter().rect_stroke(panel_rect, cr, egui::Stroke::new(1.0_f32, edge), egui::StrokeKind::Inside);
                if !settled {
                    ctx.request_repaint();
                }
            });
        ctx.data_mut(|d| d.insert_temp(sel_id, sel));
        if let Some(e) = chosen {
            self.active_page = e.page;
            self.settings_sub = e.sub;
            self.settings_query.clear();
            self.settings_index_built = false;
            crate::widgets::set_search_jump(ctx, &e.label);
        }
    }

    /// Keeps the opened / closed state of folding cards and rows in the settings.
    fn sync_ui_folds(&mut self, ctx: &egui::Context) {
        if !self.ui_folds_loaded {
            self.ui_folds_loaded = true;
            crate::widgets::set_ui_folds(ctx, self.cfg.general.ui_folds.clone());
            return;
        }
        let cur = crate::widgets::ui_folds(ctx);
        if cur != self.cfg.general.ui_folds {
            self.cfg.general.ui_folds = cur;
            self.save_settings();
        }
    }

    /// Name of the program's Run value: one per profile.
    fn autostart_name(&self) -> String {
        if self.profile.profile_name == "User" {
            crate::APP_NAME.to_string()
        } else {
            format!("{} ({})", crate::APP_NAME, self.profile.profile_name)
        }
    }

    /// Writes or removes the Run value when "Start with Windows" changed (and once at
    /// start, so a moved program updates its path). Only this program's value is touched.
    fn sync_autostart(&mut self) {
        let want = self.cfg.general.start_with_windows;
        if self.autostart_applied == Some(want) {
            return;
        }
        self.autostart_applied = Some(want);
        let name = self.autostart_name();
        let existing = crate::platform::autostart::current(&name);
        let res = if want {
            std::env::current_exe().map_err(|e| e.to_string()).and_then(|exe| {
                let extra: Vec<String> = if self.profile.profile_name == "User" {
                    Vec::new()
                } else {
                    vec![format!("-profile={}", self.profile.profile_name)]
                };
                let cmd = crate::platform::autostart::command_line(&exe, &extra);
                if existing.as_deref() == Some(cmd.as_str()) {
                    return Ok(false);
                }
                crate::platform::autostart::set(&name, Some(&cmd)).map(|()| true)
            })
        } else if existing.is_some() {
            crate::platform::autostart::set(&name, None).map(|()| true)
        } else {
            Ok(false)
        };
        match res {
            Ok(true) => self.push_log(if want {
                crate::i18n::tr("settings.general.autostart_on_log").to_string()
            } else {
                crate::i18n::tr("settings.general.autostart_off_log").to_string()
            }),
            Ok(false) => {}
            Err(e) => {
                self.save_banner = crate::trf!("settings.general.autostart_failed", e = e);
                self.push_log(self.save_banner.clone());
            }
        }
        self.autostart_blocked = want && crate::platform::autostart::disabled_by_user(&name);
    }

    fn hidden_to_tray(&self) -> bool {
        self.in_tray
    }

    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        self.in_tray = true;
        self.window_hidden.store(true, Ordering::Release);
        let mut hwnd = self.hwnd_raw.unwrap_or(0);
        if hwnd == 0 {
            hwnd = resolve_tray_hwnd(&self.shared_hwnd);
            if hwnd != 0 {
                self.hwnd_raw = Some(hwnd);
                self.shared_hwnd.store(hwnd, Ordering::Release);
            }
        }
        if hwnd != 0 {
            crate::platform::window::hide_window_to_tray(hwnd);
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
    }

    fn restore_from_tray(&mut self, ctx: &egui::Context) {
        self.in_tray = false;
        self.window_hidden.store(false, Ordering::Release);
        self.last_tray_restore = Some(Instant::now());
        let mut hwnd = self.hwnd_raw.unwrap_or(0);
        if hwnd == 0 {
            hwnd = resolve_tray_hwnd(&self.shared_hwnd);
            if hwnd != 0 {
                self.hwnd_raw = Some(hwnd);
                self.shared_hwnd.store(hwnd, Ordering::Release);
            }
        }
        if hwnd != 0 {
            crate::platform::window::restore_window_from_tray(hwnd);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }
}

impl eframe::App for TcpApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        crate::i18n::set_current(self.i18n.get(&self.cfg.general.language).adv);
        crate::widgets::set_onion_links(ctx, self.cfg.general.links_use_onion());
        // A press stays a press for as long as the button is held (egui's default turns
        // it into a "long press" after 0.8 s: the pressed look went away while still
        // holding, and releasing no longer clicked).
        ctx.options_mut(|o| o.input_options.max_click_duration = f64::INFINITY);
        crate::widgets::set_detected_tor_version(ctx, self.version_check.current_version);
        crate::widgets::set_node_advanced(ctx, self.cfg.strategy.advanced_mode);
        self.sync_autostart();
        self.track_window_geometry(ctx);
        self.sync_relay_list_ui(ctx);
        self.sync_ui_folds(ctx);
        ctx.data_mut(|d| d.insert_temp(egui::Id::new(crate::views::settings::AUTOSTART_BLOCKED_ID), self.autostart_blocked));
        if self.autostart_hide_pending && ctx.cumulative_pass_nr() > 2 {
            self.autostart_hide_pending = false;
            if self.tray_icon.is_some() && (self.cfg.general.minimize_to_tray || self.cfg.general.close_to_tray) {
                self.hide_to_tray(ctx);
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
        }
        // The Country Filter and Relays pages exist only in advanced selection mode.
        if !self.cfg.strategy.advanced_mode && self.active_page == NavPage::Relays {
            self.active_page = NavPage::NodeSelection;
        }
        self.track_navigation();
        self.poll_background(ctx);
        self.book_lock_frame(ctx);
        self.poll_profile_acl();
        self.poll_self_check_address(ctx);
        self.poll_public_ip_probe();
        self.poll_tor_info();
        self.sync_app_isolation();
        self.onion_seen |= !self.ephemeral.is_empty() || self.cfg.hidden_services.services.iter().any(|h| h.enabled);
        self.poll_self_check_retry(ctx);
        // Links clicked in the interface: Tor Browser or the default browser, as set.
        for url in crate::widgets::take_opened_links(ctx) {
            // The official .onion address, straight from the setting.
            // Noted in the log when the site has a .onion address that the setting
            // (off) left unused.
            let use_onion = self.cfg.general.links_use_onion();
            let onion_unused = !use_onion && tcp_core::metrics::tor_project_onion_url(&url).is_some();
            let url = crate::widgets::resolve_link(&url, use_onion);
            let logged = if onion_unused { format!("{url} {}", crate::i18n::tr("app.update.onion_setting_off")) } else { url.clone() };
            if self.cfg.general.open_links_in_tor_browser {
                if self.open_in_tor_browser(ctx, url.clone()) {
                    self.log_query(crate::i18n::tr("app.update.open_link"), &logged, "Tor Browser");
                }
            } else {
                ctx.open_url(egui::OpenUrl::new_tab(url.clone()));
                self.log_query(crate::i18n::tr("app.update.open_link"), &logged, crate::i18n::tr("app.update.browser"));
            }
        }
        // Hidden to the tray or minimized: keep Tor, the tray icon and the background
        // work running, but draw nothing and wake up less often.
        if !crate::platform::power::window_shown(self.hwnd_raw.unwrap_or(0)) {
            self.enter_background(ctx);
            self.poll_connect_assist(ctx);
            let busy = self.last_ctrl_events > 64
                || self.scan_rx.is_some()
                || self.onionoo_batch_running
                || self.onionoo_lookup_rx.is_some();
            ctx.request_repaint_after(Duration::from_millis(if busy { 200 } else { 1000 }));
            return;
        }
        self.leave_background();
        self.show_direct_ip_dialog(ctx);
        self.show_recommend_country_prompt(ctx);
        {
            let st = self.onionoo_data_state();
            ctx.data_mut(|d| {
                d.insert_temp(egui::Id::new(crate::self_update::UPDATE_STATE_ID), self.app_update.clone());
            });
            let req = ctx.data_mut(|d| {
                d.insert_temp(egui::Id::new(crate::views::monitor::ONIONOO_STATE_ID), st);
                d.remove_temp::<Option<crate::views::strategy::OnionooGate>>(egui::Id::new(
                    crate::views::monitor::ONIONOO_GATE_REQ_ID,
                ))
            });
            if let Some(Some(g)) = req {
                self.onionoo_gate_prompt = Some(g);
            }
        }
        self.show_onionoo_gate_prompt(ctx);
        ctx.data_mut(|d| {
            d.insert_temp(egui::Id::new(crate::views::monitor::RANKING_DATA_ID), self.relay_ranking.clone())
        });
        self.show_strategy_confirm(ctx);
        self.show_bookmark_and_secret_dialogs(ctx);
        self.poll_connect_assist(ctx);
        self.show_assist_prompt(ctx);

        if ctx.input(|i| i.viewport().close_requested())
            && self.cfg.general.close_to_tray
            && !self.allow_exit
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_to_tray(ctx);
        }
        let recently_restored = self
            .last_tray_restore
            .is_some_and(|t| t.elapsed() < Duration::from_millis(500));
        if ctx.input(|i| i.viewport().minimized) == Some(true)
            && self.cfg.general.minimize_to_tray
            && !recently_restored
        {
            self.hide_to_tray(ctx);
        }

        if self.cfg.general.always_on_top != self.last_always_on_top {
            self.last_always_on_top = self.cfg.general.always_on_top;
            ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                if self.last_always_on_top {
                    egui::WindowLevel::AlwaysOnTop
                } else {
                    egui::WindowLevel::Normal
                },
            ));
        }

        if self.hwnd_raw.is_none() {
            let hwnd = crate::platform::window::find_main_window();
            if hwnd != 0 {
                self.hwnd_raw = Some(hwnd);
                self.shared_hwnd.store(hwnd, Ordering::Release);
                crate::platform::window::apply_backdrop(hwnd, self.palette.dark);
            }
        }
        if let Some(hwnd) = self.hwnd_raw {
            crate::platform::window::ensure_borderless_window_style(hwnd);
            crate::platform::window::keep_maximized_in_work_area(hwnd);
        }
        // On screen but not focused: the data still refreshes, just less often.
        let focused = ctx.input(|i| i.focused);
        ctx.request_repaint_after(std::time::Duration::from_millis(if focused { 250 } else { 1000 }));

        let t = self.i18n.get(&self.cfg.general.language).clone();
        let palette = self.palette;

        // Borderless Win11 window edge resizing when not maximized
        let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        if !is_maximized {
            let screen = ctx.screen_rect();
            if let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) {
                let (left, right, top, bottom) = shell_layout::resize_edges(screen, pos);
                let dir_opt = match (left, right, top, bottom) {
                    (true, _, true, _) => Some((egui::ResizeDirection::NorthWest, egui::CursorIcon::ResizeNwSe)),
                    (_, true, true, _) => Some((egui::ResizeDirection::NorthEast, egui::CursorIcon::ResizeNeSw)),
                    (true, _, _, true) => Some((egui::ResizeDirection::SouthWest, egui::CursorIcon::ResizeNeSw)),
                    (_, true, _, true) => Some((egui::ResizeDirection::SouthEast, egui::CursorIcon::ResizeNwSe)),
                    (true, _, _, _) => Some((egui::ResizeDirection::West, egui::CursorIcon::ResizeHorizontal)),
                    (_, true, _, _) => Some((egui::ResizeDirection::East, egui::CursorIcon::ResizeHorizontal)),
                    (_, _, true, _) => Some((egui::ResizeDirection::North, egui::CursorIcon::ResizeVertical)),
                    (_, _, _, true) => Some((egui::ResizeDirection::South, egui::CursorIcon::ResizeVertical)),
                    _ => None,
                };
                if let Some((dir, cursor)) = dir_opt {
                    ctx.set_cursor_icon(cursor);
                    if ctx.input(|i| i.pointer.button_pressed(egui::PointerButton::Primary)) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
                    }
                }
            }
        }

        // Unified Top Header Band (borderless Win11 titlebar + slightly lower big title + native caption buttons)
        let sidebar_tint = if palette.dark {
            crate::theme_win11::rgba(24, 24, 24, 72)
        } else {
            crate::theme_win11::rgba(245, 245, 245, 96)
        };
        use crate::shell_layout::{self, NavMode};
        let nav_mode = shell_layout::nav_mode(ctx.screen_rect().width());
        let nav_mode_changed = nav_mode != self.nav_mode;
        if nav_mode_changed {
            self.nav_mode = nav_mode;
            self.nav_pane_open = false;
        }
        let minimal = nav_mode == NavMode::Minimal;
        egui::TopBottomPanel::top("app_top_header")
            .exact_height(shell_layout::TITLE_H)
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(sidebar_tint)
                    .inner_margin(egui::Margin {
                        left: if minimal { 12 } else { 16 },
                        right: 0,
                        top: 0,
                        bottom: 0,
                    }),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.set_height(44.0);
                    let drag = |ui: &mut egui::Ui, w: f32| {
                        let (_r, drag_resp) =
                            ui.allocate_exact_size(egui::vec2(w.max(0.0), 44.0), egui::Sense::click_and_drag());
                        if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }
                        if drag_resp.double_clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                        }
                    };
                    // Pages with a search field in the title bar (centred in the window, like
                    // Task Manager): the log, the address book, circuits, relays, the
                    // countries of the relay selection strategy and "find a setting".
                    let search_hint = match self.active_page {
                        NavPage::Log => Some(crate::i18n::tr("titlebar.search_log")),
                        NavPage::Bookmarks => Some(crate::i18n::tr("titlebar.search_bookmarks")),
                        NavPage::Circuits => Some(crate::i18n::tr("titlebar.search_circuits")),
                        NavPage::Relays => Some(crate::i18n::tr("titlebar.search_relays")),
                        NavPage::NodeSelection => Some(crate::i18n::tr("titlebar.search_countries")),
                        NavPage::General | NavPage::Network | NavPage::Bridges => {
                            Some(crate::i18n::tr("titlebar.search_settings"))
                        }
                        _ => None,
                    };
                    // Without a navigation column its menu button is here (see nav_pane_overlay).
                    if minimal && hamburger_button(ui, &palette, true) {
                        self.nav_pane_open = !self.nav_pane_open;
                    }
                    // Window buttons, and the gap before them.
                    let buttons_w = 138.0 + ui.spacing().item_spacing.x;
                    let name_w = if minimal { 190.0 } else { 220.0 };
                    let free = ui.available_width() - buttons_w - name_w - ui.spacing().item_spacing.x;
                    let fitting_w = shell_layout::search_field_width(free);
                    let mut field_w = search_hint.and(fitting_w);
                    // No room: the icon in place of the app's name (on every page, so that it
                    // does not change with the page) and the search as a button, which
                    // unfolds the field over the icon.
                    let narrow = fitting_w.is_none();
                    let folded = search_hint.is_some() && narrow;
                    let mut take_focus = false;
                    if !folded {
                        self.title_search_open = false;
                    } else if !self.title_search_is_empty(ctx) {
                        self.title_search_open = true;
                    }
                    let unfolded = folded && self.title_search_open;
                    let unfold_t = crate::motion::animate_bool_ease_in_out_time(
                        ctx,
                        egui::Id::new("title_search_unfold"),
                        unfolded,
                        if unfolded { 0.16 } else { 0.0 },
                    );
                    if unfolded {
                        let full = (ui.available_width() - buttons_w).clamp(100.0, 440.0);
                        field_w = Some(egui::lerp(100.0..=full, unfold_t));
                    } else {
                        // The name moves the window too: on a narrow one little else is free.
                        // The icon's slot is as wide as the buttons beside it.
                        let slot_w = if narrow { 34.0 } else { name_w };
                        let (name_rect, grip) =
                            ui.allocate_exact_size(egui::vec2(slot_w, 44.0), egui::Sense::click_and_drag());
                        if narrow {
                            let status = TrayStatusKind::from_state(&self.tor_state, self.health.dormant == Some(true));
                            paint_app_icon(ui, name_rect.center(), 20.0, status);
                        } else {
                            // Its letters are centred on the line the buttons and the search
                            // field are centred on.
                            let y = name_rect.center().y;
                            let ink_off = crate::widgets::ink_center_y(ui, crate::APP_NAME, 19.0, y) - y;
                            ui.painter().text(
                                egui::pos2(name_rect.left(), y - ink_off),
                                egui::Align2::LEFT_CENTER,
                                crate::APP_NAME,
                                egui::FontId::proportional(19.0),
                                palette.text_primary,
                            );
                        }
                        if grip.drag_started_by(egui::PointerButton::Primary) {
                            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }
                        if narrow {
                            // The icon is a button: to the overview, and from there to the bookmarks.
                            let (to, name) = if self.active_page == NavPage::Status {
                                (NavPage::Bookmarks, crate::i18n::tr("bookmarks.nav"))
                            } else {
                                (NavPage::Status, t.status)
                            };
                            if grip.clicked() {
                                self.active_page = to;
                                ctx.request_repaint();
                            }
                            grip.on_hover_text(name);
                        } else if grip.double_clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                        }
                    }
                    if folded && !unfolded && title_search_button(ui, &palette) {
                        self.title_search_open = true;
                        ctx.data_mut(|d| d.insert_temp(egui::Id::new("title_search_focus"), true));
                        ctx.request_repaint();
                    }
                    if unfolded {
                        take_focus = ctx.data_mut(|d| d.remove_temp::<bool>(egui::Id::new("title_search_focus"))).is_some();
                    }
                    let total_w = (ui.available_width() - buttons_w).max(0.0);
                    match search_hint.zip(field_w) {
                        Some((hint, sw)) => {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            let left = if unfolded {
                                0.0
                            } else {
                                (ctx.screen_rect().center().x - sw * 0.5 - ui.cursor().left()).min(total_w - sw).max(0.0)
                            };
                            drag(ui, left);
                            let slot = ui.allocate_ui_with_layout(
                                egui::vec2(sw, 44.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| self.title_search_field(ui, &palette, hint, sw),
                            );
                            drag(ui, total_w - left - sw);
                            if take_focus {
                                slot.inner.request_focus();
                            } else if unfolded && !slot.inner.has_focus() && self.title_search_is_empty(ctx) {
                                self.title_search_open = false;
                            }
                            if matches!(self.active_page, NavPage::General | NavPage::Network | NavPage::Bridges) {
                                // The results are exactly as wide as the field and start below
                                // its box (5 px under the text area).
                                let field = egui::Rect::from_x_y_ranges(
                                    slot.response.rect.x_range(),
                                    slot.inner.rect.top()..=slot.inner.rect.bottom() + 5.0,
                                );
                                let has_focus = slot.inner.has_focus();
                                self.settings_search_results(ctx, &palette, field, has_focus);
                            }
                        }
                        None => drag(ui, total_w),
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        // Close button
                        let (cl_rect, cl_resp) =
                            ui.allocate_exact_size(egui::vec2(46.0, 34.0), egui::Sense::click());
                        let cl_hov = crate::motion::animate_bool_ease_in_out(ctx, cl_resp.id.with("h"), cl_resp.hovered());
                        if cl_hov > 0.01 {
                            let bg = crate::theme_win11::rgba(196, 43, 28, (255.0 * cl_hov) as u8);
                            ui.painter().rect_filled(cl_rect, egui::CornerRadius::ZERO, bg);
                        }
                        let cl_col = if cl_hov > 0.5 {
                            egui::Color32::WHITE
                        } else {
                            palette.text_primary
                        };
                        let c = cl_rect.center();
                        let s = 4.5_f32;
                        let st = egui::Stroke::new(1.3_f32, cl_col);
                        ui.painter().line_segment([egui::pos2(c.x - s, c.y - s), egui::pos2(c.x + s, c.y + s)], st);
                        ui.painter().line_segment([egui::pos2(c.x + s, c.y - s), egui::pos2(c.x - s, c.y + s)], st);
                        if cl_resp.clicked() {
                            if self.cfg.general.close_to_tray && !self.allow_exit {
                                self.hide_to_tray(ctx);
                            } else {
                                self.allow_exit = true;
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }

                        // Maximize / Restore button
                        let (mx_rect, mx_resp) =
                            ui.allocate_exact_size(egui::vec2(46.0, 34.0), egui::Sense::click());
                        let mx_hov = crate::motion::animate_bool_ease_in_out(ctx, mx_resp.id.with("h"), mx_resp.hovered());
                        if mx_hov > 0.01 {
                            let bg = crate::theme_win11::rgba(255, 255, 255, (18.0 * mx_hov) as u8);
                            ui.painter().rect_filled(mx_rect, egui::CornerRadius::ZERO, bg);
                        }
                        let mc = mx_rect.center();
                        let mst = egui::Stroke::new(1.2_f32, palette.text_primary);
                        if is_maximized {
                            let front = egui::Rect::from_center_size(egui::pos2(mc.x - 1.0, mc.y + 1.0), egui::vec2(8.0, 8.0));
                            ui.painter().rect_stroke(front, egui::CornerRadius::ZERO, mst, egui::StrokeKind::Middle);
                            ui.painter().line_segment([egui::pos2(mc.x - 3.0, mc.y - 5.0), egui::pos2(mc.x + 5.0, mc.y - 5.0)], mst);
                            ui.painter().line_segment([egui::pos2(mc.x + 5.0, mc.y - 5.0), egui::pos2(mc.x + 5.0, mc.y + 3.0)], mst);
                        } else {
                            let sq = egui::Rect::from_center_size(mc, egui::vec2(9.0, 9.0));
                            ui.painter().rect_stroke(sq, egui::CornerRadius::ZERO, mst, egui::StrokeKind::Middle);
                        }
                        if mx_resp.clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                        }

                        // Minimize button
                        let (mn_rect, mn_resp) =
                            ui.allocate_exact_size(egui::vec2(46.0, 34.0), egui::Sense::click());
                        let mn_hov = crate::motion::animate_bool_ease_in_out(ctx, mn_resp.id.with("h"), mn_resp.hovered());
                        if mn_hov > 0.01 {
                            let bg = crate::theme_win11::rgba(255, 255, 255, (18.0 * mn_hov) as u8);
                            ui.painter().rect_filled(mn_rect, egui::CornerRadius::ZERO, bg);
                        }
                        let nc = mn_rect.center();
                        ui.painter().line_segment(
                            [egui::pos2(nc.x - 5.0, nc.y), egui::pos2(nc.x + 5.0, nc.y)],
                            egui::Stroke::new(1.2_f32, palette.text_primary),
                        );
                        if mn_resp.clicked() {
                            if self.cfg.general.minimize_to_tray {
                                self.hide_to_tray(ctx);
                            } else {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                            }
                        }
                    });
                });
            });

        // Navigation pane, after Windows 11: its own column on a wide window (220, or 60
        // when collapsed), icons only on a narrower one, and no column on a narrow one. On
        // the last two the menu button opens the full pane over the content, uncovered by an
        // animation. The column's own width is switched in a single step.
        let pane_t = crate::motion::animate_bool_ease_in_out_time(
            ctx,
            egui::Id::new("nav_pane_open_t"),
            self.nav_pane_open,
            if nav_mode_changed { 0.0 } else { 0.16 },
        );
        let collapsed = nav_mode == NavMode::Compact || self.sidebar_collapsed;
        let rail_w = if minimal {
            0.0
        } else if collapsed {
            shell_layout::RAIL_W
        } else {
            shell_layout::PANE_W
        };
        if !minimal {
            egui::SidePanel::left("win11_nav_rail")
                .resizable(false)
                .exact_width(rail_w)
                .show_separator_line(false)
                .frame(
                    egui::Frame::NONE
                        .fill(sidebar_tint)
                        .inner_margin(egui::Margin::symmetric(if collapsed { 6 } else { 12 }, 6)),
                )
                .show(ctx, |ui| {
                    // The open pane covers the icons.
                    if pane_t <= 0.0 {
                        self.nav_pane_contents(ui, &palette, &t, collapsed);
                    }
                });
        }
        if pane_t > 0.0 {
            self.nav_pane_overlay(ctx, &palette, &t, pane_t);
        }

        // Main Content Area with Win11 rounded top-left transition arc & deeper non-card background
        let content_bg = if palette.dark {
            egui::Color32::from_rgb(24, 24, 24)
        } else {
            egui::Color32::from_rgb(238, 238, 238)
        };
        let now = ctx.input(|i| i.time);
        let cur_level = (self.active_page, self.settings_sub);
        self.outbound_return = crate::views::outbound::keep_return(self.outbound_return, cur_level);
        let level_spring_id = egui::Id::new("settings_level_slide");
        let mut reset_scroll = false;
        if self.anim_page != self.active_page {
            // Another page from the sidebar: only the new page is drawn (fading in and
            // rising a little), so a switch costs one page, not two.
            self.anim_page = self.active_page;
            self.page_anim_start = now;
            self.anim_level = cur_level;
            self.level_prev = None;
            crate::motion::spring_reset(ctx, level_spring_id, 1.0);
            reset_scroll = true;
        } else if self.anim_level != cur_level {
            // Windows 11 Settings: into a sub-page the old content slides out to the left
            // while the new one slides in from the right; back to a parent (one level or
            // more) the other way round. Driven by spring(380, 26).
            let depth = |l: &(NavPage, Option<crate::views::SettingsSub>)| l.1.map_or(0, |s| s.depth());
            let back = std::mem::take(&mut self.level_back);
            self.level_dir = if back || depth(&cur_level) < depth(&self.anim_level) { -1.0 } else { 1.0 };
            self.level_prev = Some(self.anim_level);
            self.anim_level = cur_level;
            crate::motion::spring_reset(ctx, level_spring_id, 0.0);
            reset_scroll = true;
        }
        let page_dur = 0.22_f64;
        let page_raw_t = ((now - self.page_anim_start) / page_dur).clamp(0.0, 1.0) as f32;
        let page_ease = crate::motion::ease_in_out(page_raw_t);
        let level_t = if self.level_prev.is_some() {
            let (t, vel) = crate::motion::spring_crit_value_with_velocity(
                ctx,
                level_spring_id,
                1.0,
            );
            if (t - 1.0).abs() < 0.001 && vel.abs() < 0.015 {
                self.level_prev = None;
            }
            t
        } else {
            1.0
        };
        if page_raw_t < 1.0 || self.level_prev.is_some() {
            ctx.request_repaint();
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(egui::Color32::TRANSPARENT))
            .show(ctx, |ui| {
                // On the light theme the content and the sidebar are close in brightness:
                // a hairline edge keeps the rounded corner visible (as in Windows 11 Settings).
                let content_edge = if palette.dark {
                    egui::Stroke::NONE
                } else {
                    egui::Stroke::new(1.0_f32, crate::theme_win11::rgba(0, 0, 0, 24))
                };
                egui::Frame::NONE
                    .fill(content_bg)
                    .stroke(content_edge)
                    .corner_radius(egui::CornerRadius {
                        nw: 10,
                        ne: 0,
                        sw: 0,
                        se: 0,
                    })
                    // The scroll bar is in the right-hand margin, so the cards have the
                    // same room on both sides.
                    .inner_margin(egui::Margin {
                        right: shell_layout::SCROLL_EDGE as i8,
                        ..egui::Margin::same(shell_layout::CONTENT_PAD as i8)
                    })
                    .show(ui, |ui| {
                        let avail_w = ui.available_width();
                        let page_w = shell_layout::page_width(
                            avail_w + shell_layout::CONTENT_PAD + shell_layout::SCROLL_EDGE,
                        );
                        crate::widgets::set_page_content_width(ctx, page_w);
                        ui.set_min_size(ui.available_size());
                        // Pinned above the scroll area: the settings breadcrumb, and the way
                        // back on a page opened from the outbound center.
                        let settings = matches!(self.active_page, NavPage::General | NavPage::Network);
                        let offer_back = self.outbound_return.is_some();
                        let mut go_back = false;
                        if settings || offer_back {
                            ui.allocate_ui_with_layout(
                                egui::vec2(page_w, 0.0),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.horizontal(|ui| {
                                        if settings {
                                            crate::views::settings::render_settings_header(
                                                ui,
                                                &palette,
                                                &t,
                                                self.active_page,
                                                &mut self.settings_sub,
                                            );
                                        }
                                        if offer_back {
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                go_back = crate::views::outbound::back_button(ui, &palette);
                                            });
                                        }
                                    });
                                    ui.add_space(if settings { 10.0 } else { 6.0 });
                                },
                            );
                        }
                        if go_back {
                            self.active_page = NavPage::General;
                            self.settings_sub = Some(crate::views::SettingsSub::Outbound);
                            self.outbound_return = None;
                            self.level_back = true;
                        }
                        let mut draw = |ui: &mut egui::Ui| {
                            let mut base_rect = ui.available_rect_before_wrap();
                            base_rect.set_width(page_w);
                            // Slide distance: the whole content width (out of the card).
                            let slide_w = page_w + 40.0;
                            let (old_dx, new_dx) = crate::motion::crit_spring_slide_dx(
                                level_t,
                                slide_w,
                                self.level_dir,
                            );
                            if let Some(old) = self.level_prev {
                                // The level sliding out (its sub-page put back for this draw).
                                let mut old_ui = ui.new_child(
                                    egui::UiBuilder::new()
                                        .id_salt(("prev_level_slot", old.0 as usize, old.1.map(|s| s as usize)))
                                        .max_rect(base_rect.translate(egui::vec2(old_dx, 0.0)))
                                        .layout(*ui.layout()),
                                );
                                old_ui.set_width(page_w);
                                old_ui.set_max_width(page_w);
                                let keep = self.settings_sub;
                                self.settings_sub = old.1;
                                self.render_page_contents(&mut old_ui, old.0, &t, palette);
                                self.settings_sub = keep;
                            }
                            let (dx, dy) = if self.level_prev.is_some() {
                                (new_dx, 0.0)
                            } else if page_raw_t < 1.0 {
                                (0.0, (1.0 - page_ease) * 20.0)
                            } else {
                                (0.0, 0.0)
                            };
                            ui.scope_builder(
                                egui::UiBuilder::new()
                                    .id_salt(("active_page_slot", self.active_page as usize))
                                    .max_rect(base_rect.translate(egui::vec2(dx, dy))),
                                |ui| {
                                    ui.set_width(page_w);
                                    ui.set_max_width(page_w);
                                    if page_raw_t < 1.0 && self.level_prev.is_none() {
                                        ui.multiply_opacity(page_ease.clamp(0.0, 1.0));
                                    }
                                    self.render_page_contents(ui, self.active_page, &t, palette);
                                },
                            );
                        };
                        let mut area = egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .max_width(avail_w);
                        if reset_scroll {
                            // A new page or level starts at the top.
                            area = area.vertical_scroll_offset(0.0);
                        }
                        area.show(ui, |ui| {
                            crate::widgets::set_page_scroll_origin(ctx, ui.cursor().top(), ui.clip_rect());
                            draw(ui)
                        });
                    });
            });
        self.show_status_toast(ctx, &palette, rail_w);
        if self.diagnostics.wizard_open {
            let anoms = self.diagnostics.evaluate_anomalies(
                matches!(self.tor_state, TorProcessState::Running),
                self.live.network_up,
                self.cfg.network.use_bridges || self.assist_override.is_some(),
                &self.circuits,
                &self.streams,
            );
            let wizard_act = crate::diagnostics::render_diagnostic_wizard(
                ctx,
                &palette,
                &t,
                &mut self.diagnostics,
                matches!(self.tor_state, TorProcessState::Running),
                self.live.network_up,
                self.cfg.network.use_bridges || self.assist_override.is_some(),
                &self.circuits,
                &anoms,
            );
            self.handle_diag_action(ctx, wizard_act);
        }
        crate::widgets::paint_press_feedback(ctx, palette.dark);
        crate::widgets::paint_acrylic_grain(ctx);
        crate::display_reset::note(crate::display_reset::Running {
            since: self.opened_at,
            tor: self.tor_proc.is_some(),
            hidden: self.hidden_to_tray() || ctx.input(|i| i.viewport().minimized == Some(true)),
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.wake_shutdown.store(true, Ordering::Release);
        if let Some(g) = self.window_geom {
            g.save(&self.profile.profile_dir);
        }
        self.stop_tor();
        self.tray_icon = None;
        self._lock = None;
    }
}

/// The main window's last normal (not minimized) size and place, kept in the profile
/// folder as `window.txt` ("x y width height maximized").
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowGeometry {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub maximized: bool,
}

impl WindowGeometry {
    const FILE: &'static str = "window.txt";

    fn sane(&self) -> bool {
        (crate::shell_layout::MIN_WINDOW[0]..=16_000.0).contains(&self.w)
            && (crate::shell_layout::MIN_WINDOW[1]..=16_000.0).contains(&self.h)
            && (-16_000.0..=16_000.0).contains(&self.x)
            && (-16_000.0..=16_000.0).contains(&self.y)
    }

    pub fn load(profile_dir: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(profile_dir.join(Self::FILE)).ok()?;
        let v: Vec<&str> = text.split_whitespace().collect();
        let f = |i: usize| v.get(i).and_then(|s| s.parse::<f32>().ok()).filter(|x| x.is_finite());
        let g = Self { x: f(0)?, y: f(1)?, w: f(2)?, h: f(3)?, maximized: v.get(4) == Some(&"1") };
        g.sane().then_some(g)
    }

    fn save(&self, profile_dir: &Path) {
        if self.sane() {
            let _ = std::fs::write(
                profile_dir.join(Self::FILE),
                format!("{} {} {} {} {}\n", self.x.round(), self.y.round(), self.w.round(), self.h.round(), u8::from(self.maximized)),
            );
        }
    }
}

impl TcpApp {
    /// Keeps the window's size and place for the next start: only while it is shown and
    /// not minimized (the size of a minimized or hidden window is not its real size).
    fn track_window_geometry(&mut self, ctx: &egui::Context) {
        let (outer, inner, minimized, maximized, focused) = ctx.input(|i| {
            let v = i.viewport();
            (v.outer_rect, v.inner_rect, v.minimized.unwrap_or(false), v.maximized.unwrap_or(false), i.focused)
        });
        if minimized || self.hidden_to_tray() {
            return;
        }
        let mut g = self.window_geom.unwrap_or(WindowGeometry { x: 0.0, y: 0.0, w: 1120.0, h: 740.0, maximized: false });
        g.maximized = maximized;
        if !maximized {
            if let (Some(o), Some(i)) = (outer, inner) {
                g.x = o.min.x;
                g.y = o.min.y;
                g.w = i.width();
                g.h = i.height();
            }
        }
        if !g.sane() || Some(g) == self.window_geom {
            return;
        }
        self.window_geom = Some(g);
        // Written at most every two seconds while it changes (and at exit).
        if focused && self.window_geom_saved_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
            g.save(&self.profile.profile_dir);
            self.window_geom_saved_at = Some(Instant::now());
        }
    }

    /// Shows `save_banner` as a toast at the top of the content area for a few seconds,
    /// then clears it.
    fn show_status_toast(&mut self, ctx: &egui::Context, palette: &FluentPalette, rail_w: f32) {
        if let Some(e) = ctx.data_mut(|d| d.remove_temp::<String>(crate::views::settings::save_error_id())) {
            self.report_save_error(&e);
        }
        const SHOW_SECS: f64 = 4.0;
        const FADE_SECS: f64 = 0.35;
        let now = ctx.input(|i| i.time);
        if self.save_banner != self.toast_text {
            self.toast_text = self.save_banner.clone();
            self.toast_since = now;
        }
        if self.toast_text.is_empty() {
            return;
        }
        let age = now - self.toast_since;
        if age >= SHOW_SECS {
            self.save_banner.clear();
            self.toast_text.clear();
            return;
        }
        let alpha = if age < FADE_SECS {
            age / FADE_SECS
        } else if age > SHOW_SECS - FADE_SECS {
            (SHOW_SECS - age) / FADE_SECS
        } else {
            1.0
        }
        .clamp(0.0, 1.0) as f32;
        let is_problem = [crate::i18n::tr("app.status_toast.failed"), crate::i18n::tr("app.update.error"), crate::i18n::tr("app.status_toast.cannot"), crate::i18n::tr("app.status_toast.skipped"), "⚠", "failed", "error"]
            .iter()
            .any(|k| self.toast_text.contains(k));
        let accent = if is_problem { palette.status_warn } else { palette.status_ok };
        let screen = ctx.screen_rect();
        let content = egui::Rect::from_min_max(egui::pos2(screen.left() + rail_w, screen.top()), screen.max);
        let text = self.toast_text.clone();
        egui::Area::new(egui::Id::new("status_toast"))
            .order(egui::Order::Foreground)
            .interactable(false)
            .fixed_pos(egui::pos2(content.center().x, content.top() + 10.0))
            .pivot(egui::Align2::CENTER_TOP)
            .show(ctx, |ui| {
                ui.multiply_opacity(alpha);
                egui::Frame::NONE
                    .fill(palette.bg_card)
                    .stroke(egui::Stroke::new(1.0_f32, accent))
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(14, 8))
                    .shadow(egui::Shadow {
                        offset: [0, 4],
                        blur: 16,
                        spread: 0,
                        color: egui::Color32::from_black_alpha(60),
                    })
                    .show(ui, |ui| {
                        ui.set_max_width((content.width() - 80.0).clamp(240.0, 720.0));
                        ui.horizontal(|ui| {
                            ui.colored_label(accent, egui::RichText::new(if is_problem { "⚠" } else { "✔" }).size(13.0));
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(text).size(13.0).color(palette.text_primary),
                                )
                                .wrap(),
                            );
                        });
                    });
            });
        ctx.request_repaint_after(std::time::Duration::from_millis(50));
    }

    #[inline(never)]
    fn render_page_contents(
        &mut self,
        ui: &mut egui::Ui,
        page: NavPage,
        t: &crate::i18n::Texts,
        palette: FluentPalette,
    ) {
                    match page {
                        NavPage::Status => {
                            let mut on_start = false;
                            let mut on_stop = false;
                            let mut on_newnym = false;
                            let mut on_reset_totals = false;
                            let mut on_check_update = false;
                            let mut on_toggle_bridges = false;
                            let mut on_dormant: Option<bool> = None;
                            let newnym_wait_secs = self.newnym_wait_secs();
                            let mut on_quick_exit: Option<QuickExitAction> = None;
                            let active_quick_exit = self
                                .effective_quick_exit_country()
                                .map(ToString::to_string);
                            let mut tile_bridges_on = self.bridges_in_use();
                            let assist_bridges = self.assist_bridges_label();
                            let bridge_type_label = if let Some(what) = &assist_bridges {
                                crate::trf!("app.assist.in_use", what = what)
                            } else {
                                let mut kinds: Vec<String> = Vec::new();
                                let mut count = 0usize;
                                for line in &self.configured_bridge_lines() {
                                    let trimmed = line.trim();
                                    if trimmed.is_empty() || trimmed.starts_with('#') {
                                        continue;
                                    }
                                    count += 1;
                                    let tp = tcp_core::parsers::parse_bridge_line(trimmed)
                                        .map(|p| p.transport)
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "vanilla".to_string());
                                    if !kinds.contains(&tp) {
                                        kinds.push(tp);
                                    }
                                }
                                if count == 0 {
                                    crate::i18n::tr("app.page_contents.not_set").to_string()
                                } else {
                                    crate::trf!("app.page_contents.bridge_kinds_count", kinds = kinds.join(", "), n = count)
                                }
                            };
                            let bridge_tile_text = if assist_bridges.is_some() {
                                crate::i18n::tr("app.assist.tile").to_string()
                            } else if self.cfg.network.bridge_mode == tcp_core::config::BridgeMode::Custom {
                                let connected_tp = if self.cfg.network.use_bridges
                                    && matches!(self.tor_state, TorProcessState::Running)
                                {
                                    let hop_tp = self
                                        .circuits
                                        .values()
                                        .filter(|c| c.status == tcp_core::models::CircuitStatus::Built)
                                        .find_map(|c| {
                                            let first = c.hops.first()?;
                                            let fp = first.fingerprint.trim_start_matches('$');
                                            if fp.is_empty() {
                                                return None;
                                            }
                                            self.active_bridges.iter().find_map(|line| {
                                                let parsed = tcp_core::parsers::parse_bridge_line(line)?;
                                                let p_fp = parsed.fingerprint?.trim_start_matches('$').to_string();
                                                if p_fp.eq_ignore_ascii_case(fp) {
                                                    Some(if parsed.transport.is_empty() {
                                                        "vanilla".to_string()
                                                    } else {
                                                        parsed.transport
                                                    })
                                                } else {
                                                    None
                                                }
                                            })
                                        });
                                    hop_tp.or_else(|| {
                                        let mut kinds: Vec<String> = self
                                            .active_bridges
                                            .iter()
                                            .filter_map(|line| tcp_core::parsers::parse_bridge_line(line))
                                            .map(|p| {
                                                if p.transport.is_empty() {
                                                    "vanilla".to_string()
                                                } else {
                                                    p.transport
                                                }
                                            })
                                            .collect();
                                        kinds.sort();
                                        kinds.dedup();
                                        (kinds.len() == 1).then(|| kinds.remove(0))
                                    })
                                } else {
                                    None
                                };
                                match connected_tp {
                                    Some(tp) if t.is_en => format!("{}: {tp}", t.opt_custom_bridges),
                                    Some(tp) => format!("{}：{tp}", t.opt_custom_bridges),
                                    None => t.opt_custom_bridges.to_string(),
                                }
                            } else {
                                bridge_type_label
                                    .split(" · ")
                                    .next()
                                    .unwrap_or("")
                                    .trim()
                                    .to_string()
                            };
                            let hs_enabled = self.cfg.hidden_services.services.iter().filter(|h| h.enabled).count();
                            let hs_totals = (hs_enabled > 0).then(|| {
                                let (i, r) = self
                                    .hs_prom_metrics
                                    .as_ref()
                                    .map(|m| (m.total.intro_requests, m.total.rdv_requests))
                                    .unwrap_or((0, 0));
                                (hs_enabled as u64, i, r)
                            });
                            let mut enabled_hidden_services: Vec<(String, Option<String>, Vec<String>)> =
                                self.cfg
                                    .hidden_services
                                    .services
                                    .iter()
                                    .filter(|h| h.enabled)
                                    .map(|h| {
                                        let hs_dir = if !h.dir.trim().is_empty() {
                                            PathBuf::from(&h.dir)
                                        } else {
                                            let primary =
                                                self.profile.tor_data_dir.join("hidden_services").join(&h.name);
                                            if primary.exists() {
                                                primary
                                            } else {
                                                self.profile.tor_data_dir.join(format!("hs_{}", h.name))
                                            }
                                        };
                                        let onion = std::fs::read_to_string(hs_dir.join("hostname"))
                                            .ok()
                                            .map(|s| s.trim().to_string())
                                            .filter(|s| !s.is_empty());
                                        (h.name.clone(), onion, h.ports.clone())
                                    })
                                    .collect();
                            // Temporary onion services of this session as well.
                            enabled_hidden_services.extend(self.ephemeral.iter().map(|e| {
                                (
                                    format!("{} · {}", e.label, crate::i18n::tr("eph.status_tag")),
                                    Some(e.onion_address()),
                                    e.ports.iter().map(|p| format!("{} → 127.0.0.1:{}", p.virt, p.target)).collect(),
                                )
                            }));
                            let mut on_clear_alerts = false;
                            render_status(
                                ui,
                                &palette,
                                StatusViewParams {
                                    t,
                                    onionoo_cache: &self.onionoo_cache,
                                    state: &self.tor_state,
                                    traffic: &self.traffic,
                                    version_check: &self.version_check,
                                    release_channel: self.cfg.general.tor_release_channel,
                                    socks_port: self.cfg.network.socks_port,
                                    http_port: self.cfg.network.http_tunnel_port,
                                    control_port: self.cfg.network.control_port,
                                    dns_port: self.cfg.network.dns_port,
                                    relay_count: self.routers.len(),
                                    circuits: &self.circuits,
                                    streams: &self.streams,
                                    routers: &self.routers,
                                    uptime_secs: self.tor_started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
                                    all_time_rx: self.cfg.general.all_time_rx,
                                    all_time_tx: self.cfg.general.all_time_tx,
                                    exit_ip: &self.exit_ip,
                                    exit_country: &self.exit_country,
                                    active_exits: &self.active_exits,
                                    server_mode: self.cfg.server.mode,
                                    server_nickname: &self.cfg.server.nickname,
                                    server_address: &self.cfg.server.address,
                                    enabled_hidden_services: &enabled_hidden_services,
                                    circuit_padding_enabled: self.cfg.network.circuit_padding,
                                    enable_traffic_counter: &mut self.cfg.general.enable_traffic_counter,
                                    traffic_counter_start: &self.cfg.general.traffic_counter_start,
                                    traffic_period_secs: &mut self.traffic_period_secs,
                                    show_dl_curve: &mut self.show_dl_curve,
                                    show_ul_curve: &mut self.show_ul_curve,
                                    chart_event_mask: &mut self.cfg.general.chart_event_mask,
                                    chart_event_targets: &mut self.cfg.general.chart_event_targets,
                                    on_start: &mut on_start,
                                    on_stop: &mut on_stop,
                                    on_newnym: &mut on_newnym,
                                    on_reset_totals: &mut on_reset_totals,
                                    on_check_update: &mut on_check_update,
                                    use_bridges: &mut tile_bridges_on,
                                    bridge_type_label: &bridge_type_label,
                                    bridge_tile_text: &bridge_tile_text,
                                    on_toggle_bridges: &mut on_toggle_bridges,
                                    on_dormant: &mut on_dormant,
                                    newnym_wait_secs,
                                    exit_country_qualities: &self.exit_country_qualities,
                                    favorite_countries: &self.cfg.filter.favorite_countries,
                                    active_quick_exit_country: active_quick_exit.as_deref(),
                                    on_quick_exit: &mut on_quick_exit,
                                    health: &self.health,
                                    geoip_missing: self.geoip_missing
                                        && self.routers.iter().all(|r| r.country_code.is_empty()),
                                    hs_totals,
                                    live: &self.live,
                                    on_clear_alerts: &mut on_clear_alerts,
                                },
                            );
                            if on_clear_alerts {
                                self.live.alerts.clear();
                            }
                            if let Some(act) = on_quick_exit {
                                self.apply_quick_exit_action(act);
                            }
                            if on_toggle_bridges {
                                if assist_bridges.is_some() {
                                    // Turning them off ends the assist's bridges for this run.
                                    self.drop_assist_bridges();
                                } else {
                                    self.cfg.network.use_bridges = tile_bridges_on;
                                    self.save_and_apply_config();
                                }
                            }
                            if let Some(on) = on_dormant {
                                if let Some(tx) = &self.ctrl_cmd_tx {
                                    let _ = tx.try_send(ControlCommand::Dormant(on));
                                    self.push_log(crate::i18n::tr(if on { "maint.dormant_log" } else { "maint.active_log" }).to_string());
                                    // Shown at once; the next status poll confirms it.
                                    self.health.dormant = Some(on);
                                }
                            }
                            if on_start {
                                self.start_tor();
                            }
                            if on_stop {
                                self.stop_tor();
                            }
                            if on_newnym && self.newnym_wait_secs() == 0 {
                                self.newnym_ready_at = Some(Instant::now() + Duration::from_secs(15));
                                self.trigger_new_circuit(
                                    crate::i18n::tr("app.page_contents.tcp_new_circuit_requested_newnym_closecircuit"),
                                    crate::i18n::tr("app.poll_background.tor_switched_circuits"),
                                    crate::i18n::tr("app.poll_background.circuits_rebuilt_exit_ip_updated"),
                                    true,
                                );
                            }
                            if on_reset_totals {
                                self.cfg.general.all_time_rx = 0;
                                self.cfg.general.all_time_tx = 0;
                                self.traffic.session_rx = 0;
                                self.traffic.session_tx = 0;
                                self.traffic.max_rx_speed = 0;
                                self.traffic.max_tx_speed = 0;
                                self.traffic.circ_cell_read = 0;
                                self.traffic.circ_cell_written = 0;
                                self.traffic.circ_delivered_read = 0;
                                self.traffic.circ_delivered_written = 0;
                                self.save_settings();
                            }
                            if on_check_update {
                                let via_tor = self.tor_state == TorProcessState::Running
                                    && self.cfg.general.route_queries_via_tor;
                                self.trigger_online_version_check(ui.ctx(), via_tor);
                            }
                        }
                        NavPage::Log => {
                            let mut on_clear = false;
                            if !self.cfg.general.log_write_file {
                                self.cfg.general.log_auto_clear_on_start = true;
                            }
                            let prev_auto_clear = self.cfg.general.log_auto_clear_on_start;
                            render_log(
                                ui,
                                &palette,
                                LogViewParams {
                                    t,
                                    logs: &self.logs,
                                    auto_scroll: &mut self.log_auto_scroll,
                                    word_wrap: &mut self.cfg.general.log_word_wrap,
                                    limit_lines: &mut self.cfg.general.log_limit_lines,
                                    auto_clear_on_start: &mut self.cfg.general.log_auto_clear_on_start,
                                    write_file: self.cfg.general.log_write_file,
                                    level_filter: &mut self.log_level_filter,
                                    tor_log_level: &self.cfg.general.log_level,
                                    filter_text: &mut self.log_filter,
                                    on_clear: &mut on_clear,
                                    source: &mut self.log_source,
                                    server_mode: self.cfg.server.mode != tcp_core::config::ServerMode::None,
                                    onion_services: self.onion_seen,
                                },
                            );
                            if self.cfg.general.log_auto_clear_on_start != prev_auto_clear {
                                self.save_settings();
                            }
                            if on_clear {
                                self.logs.clear();
                                let _ = std::fs::remove_file(log_file_path_for_mode(&self.profile.profile_dir, self.cfg.general.log_split_mode));
                            }
                        }
                        NavPage::Circuits => {
                            let circs: Vec<CircuitInfo> = self.circuits.values().cloned().collect();
                            let mut strms: Vec<StreamInfo> = self.streams.values().cloned().collect();
                            strms.sort_by(|a, b| a.id.cmp(&b.id));
                            let mut close_id = None;
                            let mut close_stream_id = None;
                            let mut on_scan_fps: Option<(Vec<String>, bool, bool)> = None;
                            let mut on_lists_changed = false;
                            let mut on_jump_to_relay: Option<String> = None;
                            let mut on_jump_to_country: Option<String> = None;
                            let mut on_retry_onionoo = false;
                            let onionoo_enabled = self.cfg.general.enable_onionoo_api;
                            if onionoo_enabled {
                                if let Some(fp) = self.circuit_inspected_relay.clone() {
                                    self.ensure_onionoo_loaded(&fp, false, ui.ctx());
                                }
                            }
                            let onionoo_state = if onionoo_enabled {
                                self.circuit_inspected_relay
                                    .as_deref()
                                    .and_then(tcp_core::metrics::fingerprint_to_hex40)
                                    .and_then(|hex| self.onionoo_cache.get(&hex))
                            } else {
                                None
                            };
                            let configured_bridges = self.configured_bridge_lines();
                            let diag_anomalies = self.diagnostics.evaluate_anomalies(
                                matches!(self.tor_state, TorProcessState::Running),
                                self.live.network_up,
                                self.cfg.network.use_bridges || self.assist_override.is_some(),
                                &self.circuits,
                                &self.streams,
                            );
                            let mut diag_action = crate::diagnostics::DiagAction::None;
                            let mut renew_site_circuits: Option<Vec<String>> = None;
                            render_circuits(
                                ui,
                                &palette,
                                CircuitsViewParams {
                                    t,
                                    circuits: &circs,
                                    streams: &strms,
                                    routers: &self.routers,
                                    configured_bridges: &configured_bridges,
                                    lists: &mut self.cfg.lists,
                                    lists_mode_active: true,
                                    guard_assign_allowed: !(self.cfg.network.use_bridges || self.assist_override.is_some()),
                                    selected_circuit_id: &mut self.selected_circuit_id,
                                    manual_selection: &mut self.circuit_manual_selection,
                                    view: &mut self.circuit_view,
                                    filter_text: &self.circuit_search,
                                    sort_by: &mut self.circuit_sort,
                                    show_port_with_ip: &mut self.circuits_show_port_with_ip,
                                    inspected_relay: &mut self.circuit_inspected_relay,
                                    onionoo_state,
                                    on_retry_onionoo: &mut on_retry_onionoo,
                                    enable_onionoo_api: onionoo_enabled,
                                    close_circuit_id: &mut close_id,
                                    close_stream_id: &mut close_stream_id,
                                    on_scan_fps: &mut on_scan_fps,
                                    on_lists_changed: &mut on_lists_changed,
                                    on_jump_to_relay: &mut on_jump_to_relay,
                                    on_jump_to_country: &mut on_jump_to_country,
                                    diag_anomalies: &diag_anomalies,
                                    diag_action: &mut diag_action,
                                    renew_site_circuits: &mut renew_site_circuits,
                                },
                            );
                            self.handle_diag_action(ui.ctx(), diag_action);
                            if let Some(ids) = renew_site_circuits {
                                if let Some(tx) = &self.ctrl_cmd_tx {
                                    for id in ids {
                                        let _ = tx.try_send(ControlCommand::CloseCircuit(id));
                                    }
                                }
                            }
                            if on_retry_onionoo && onionoo_enabled {
                                if let Some(fp) = self.circuit_inspected_relay.clone() {
                                    self.ensure_onionoo_loaded(&fp, true, ui.ctx());
                                }
                            }
                            if let Some(cc) = on_jump_to_country {
                                self.active_page = NavPage::NodeSelection;
                                self.pending_jump_country = Some(cc);
                            }
                            // The Relays page exists only in advanced mode.
                            if let Some(fp) = on_jump_to_relay.filter(|_| self.cfg.strategy.advanced_mode) {
                                self.relay_search.clear();
                                self.relay_role = crate::views::monitor::RelayRoleFilter::All;
                                self.relay_country_filter = "ALL".to_string();
                                self.relay_min_bw_mb = 0;
                                self.relay_flag_fast = false;
                                self.relay_flag_stable = false;
                                self.relay_flag_conflux = false;
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(
                                        egui::Id::new("relay_extra_flags_filter"),
                                        [false; 4],
                                    );
                                });
                                self.relay_jump_target_fp = Some(fp);
                                self.active_page = NavPage::Relays;
                            }
                            if let Some((fps, do_alive, do_ping)) = on_scan_fps {
                                self.spawn_scan_fps(fps, do_alive, do_ping);
                            }
                            if on_lists_changed {
                                self.save_settings();
                            }
                            if let Some(cid) = close_id {
                                if let Some(tx) = &self.ctrl_cmd_tx {
                                    let _ = tx.try_send(ControlCommand::CloseCircuit(cid));
                                }
                            }
                            if let Some(sid) = close_stream_id {
                                if let Some(tx) = &self.ctrl_cmd_tx {
                                    let _ = tx.try_send(ControlCommand::CloseStream(sid));
                                }
                            }
                        }
                        NavPage::Relays => {
                            let mut on_scan_fps: Option<(Vec<String>, bool, bool)> = None;
                            let mut on_lists_changed = false;
                            let mut jump_to_country: Option<String> = None;
                            let mut on_retry_onionoo = false;
                            let mut on_recompute_safe_groups = false;
                            let mut on_update_recommendations = false;
                            let mut on_recomputed_banner = false;
                            let mut on_save_settings = false;
                            let onionoo_enabled = self.cfg.general.enable_onionoo_api;
                            if onionoo_enabled {
                                if let Some(fp) = self.inspected_relay.clone() {
                                    self.ensure_onionoo_loaded(&fp, false, ui.ctx());
                                }
                            }
                            let onionoo_state = if onionoo_enabled {
                                self.inspected_relay
                                    .as_deref()
                                    .and_then(tcp_core::metrics::fingerprint_to_hex40)
                                    .and_then(|hex| self.onionoo_cache.get(&hex))
                            } else {
                                None
                            };
                            let scan_allowed_snap = self.relay_scan_allowed();
                            let mut measure_actions = crate::views::monitor::NodeMeasureActions::default();
                            let scan_label = self.scan_label.clone();
                            render_relays(
                                ui,
                                &palette,
                                RelaysViewParams {
                                    t,
                                    measure: crate::views::monitor::NodeMeasureParams {
                                        t,
                                        scan_in_progress: self.scan_rx.is_some(),
                                        scan_done: self.scan_done,
                                        scan_total: self.scan_total,
                                        scan_label: &scan_label,
                                        scan_allowed: scan_allowed_snap,
                                        actions: &mut measure_actions,
                                    },
                                    routers: &self.routers,
                                    lists: &mut self.cfg.lists,
                                    scanner: &mut self.cfg.scanner,
                                    use_bridges: self.cfg.network.use_bridges || self.assist_override.is_some(),
                                    safe_groups: &self.safe_relay_groups,
                                    onionoo_cache: &self.onionoo_cache,
                                    on_recompute_safe_groups: &mut on_recompute_safe_groups,
                                    on_update_recommendations: &mut on_update_recommendations,
                                    on_recomputed_banner: &mut on_recomputed_banner,
                                    on_save_settings: &mut on_save_settings,
                                    scan_allowed: scan_allowed_snap,
                                    search_query: &mut self.relay_search,
                                    role: &mut self.relay_role,
                                    country_filter: &mut self.relay_country_filter,
                                    min_bw_mb: &mut self.relay_min_bw_mb,
                                    flag_fast: &mut self.relay_flag_fast,
                                    flag_stable: &mut self.relay_flag_stable,
                                    flag_conflux: &mut self.relay_flag_conflux,
                                    inspected_relay: &mut self.inspected_relay,
                                    onionoo_state,
                                    on_retry_onionoo: &mut on_retry_onionoo,
                                    enable_onionoo_api: onionoo_enabled,
                                    jump_target_fp: &mut self.relay_jump_target_fp,
                                    jump_to_country: &mut jump_to_country,
                                    on_scan_fps: &mut on_scan_fps,
                                    on_lists_changed: &mut on_lists_changed,
                                },
                            );
                            self.handle_node_measure(measure_actions, ui.ctx());
                            if let Some(cc) = jump_to_country {
                                self.active_page = NavPage::NodeSelection;
                                self.pending_jump_country = Some(cc);
                            }
                            if on_retry_onionoo && onionoo_enabled {
                                if let Some(fp) = self.inspected_relay.clone() {
                                    self.ensure_onionoo_loaded(&fp, true, ui.ctx());
                                }
                            }
                            if let Some((fps, do_alive, do_ping)) = on_scan_fps {
                                self.spawn_scan_fps(fps, do_alive, do_ping);
                            }
                            if on_lists_changed {
                                self.save_settings();
                            }
                            if on_recompute_safe_groups {
                                self.recompute_safe_relay_groups(false);
                            }
                            if on_save_settings {
                                self.save_settings();
                            }
                            if on_recomputed_banner {
                                self.announce_recomputed();
                            }
                            if on_update_recommendations {
                                self.request_manual_recommendation_update();
                            }
                        }
                        NavPage::General
                        | NavPage::Network
                        | NavPage::HiddenServices
                        | NavPage::Lists
                        | NavPage::Bridges => {
                            if self.active_page == NavPage::Lists {
                                self.sync_fallback_dates();
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(
                                        egui::Id::new(crate::views::settings::FALLBACK_ADDED_ID),
                                        self.bridge_cache.fallback_added.clone(),
                                    )
                                });
                            }
                            if self.active_page == NavPage::Bridges {
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(
                                        egui::Id::new(crate::views::settings::BRIDGE_HEALTH_ID),
                                        self.bridge_cache.health.clone(),
                                    )
                                });
                            }
                            if self.open_ports_dialog_on_conflict {
                                self.open_ports_dialog_on_conflict = false;
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(egui::Id::new("net_ports_edit_open"), true);
                                    d.insert_temp(
                                        egui::Id::new("net_ports_edit_draft"),
                                        [
                                            self.cfg.network.socks_port.to_string(),
                                            self.cfg.network.http_tunnel_port.to_string(),
                                            self.cfg.network.control_port.to_string(),
                                            self.cfg.network.dns_port.to_string(),
                                            self.cfg.network.trans_port.to_string(),
                                        ],
                                    );
                                });
                            }
                            let languages = self.i18n.languages();
                            let translations_dir = self.i18n.dir.display().to_string();
                            if self.settings_sub == Some(crate::views::SettingsSub::Server)
                                && self.cfg.server.mode != tcp_core::config::ServerMode::None
                                && self.server_check_report.is_none()
                                && !self.server_check_running
                            {
                                self.spawn_server_self_check(ui.ctx());
                            }
                            if self.active_page == NavPage::HiddenServices
                                && matches!(self.tor_state, TorProcessState::Running)
                            {
                                if let Some(mport) = self.cfg.network.metrics_port.filter(|&p| p > 0) {
                                    let due = self
                                        .hs_prom_last_fetch
                                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                                    if due {
                                        self.hs_prom_last_fetch = Some(Instant::now());
                                        let tx = self.hs_prom_tx.clone();
                                        let rctx = ui.ctx().clone();
                                        self.rt.spawn(async move {
                                            let res = fetch_metrics_port(mport).await;
                                            let _ = tx.send(res);
                                            rctx.request_repaint();
                                        });
                                    }
                                }
                            }
                            let onionoo_view = self.onionoo_view();
                            let tor_browser = (self.active_page == NavPage::General)
                                .then(|| self.find_tor_browser().map(|p| p.to_string_lossy().to_string()))
                                .flatten();
                            let bridge_queue_lines: Vec<String> = self.bridge_cache.entries.iter().map(|e| e.line.clone()).collect();
                            // The settings page's parameters (also used to build the search index).
                            macro_rules! settings_params {
                                ($sub:expr, $tb:expr, $onionoo:expr) => {
                                    SettingsViewParams {
                                    t,
                                    sub: $sub,
                                    tor_browser: $tb,
                                    cfg: &mut self.cfg,
                                    tor_data_dir: &self.profile.tor_data_dir,
                                    routers: &self.routers,
                                    circuits: &self.circuits,
                                    hs_desc_logs: &self.hs_desc_logs,
                                    hs_prom_metrics: self.hs_prom_metrics.as_ref(),
                                    hs_prom_error: self.hs_prom_error.as_deref(),
                                    bridges_text: &mut self.bridges_text,
                                    moat: &mut self.moat_view,
                                    fallback: &self.fallback_view,
                                    builtin_cache: &self.builtin_cache,
                                    onion_draft: &mut self.onion_draft,
                                    upnp_status: &mut self.upnp_status,
                                    server_live: &self.live.server,
                                    ephemeral: &self.ephemeral,
                                    ephemeral_busy: self.ephemeral_rx.is_some(),
                                    ephemeral_new_key: self
                                        .ephemeral_new_client_key
                                        .as_ref()
                                        .map(|(id, k)| (id.as_str(), k.as_str())),
                                    tor_running: matches!(self.tor_state, TorProcessState::Running),
                                    onionoo: $onionoo,
                                    port_conflicts: &mut self.port_conflicts,
                                    server_check_running: self.server_check_running,
                                    server_check_report: self.server_check_report.as_ref(),
                                    bridge_cache_len: self.bridge_cache.len(),
                                    bridge_queue: &bridge_queue_lines,
                                    bridge_file_status: &self.bridge_file_status,
                                    languages: &languages,
                                    translations_dir: &translations_dir,
                                    geoip_missing: self.geoip_missing,
                                    assist_bridges: self.assist_override.as_ref().map(|_| self.assist_label.clone()),
                                    translations_report: &self.i18n.report,
                                }
                                };
                            }
                            // "Find a setting": the first search renders every settings page
                            // out of sight once and records the labels drawn in each.
                            if matches!(self.active_page, NavPage::General | NavPage::Network | NavPage::Bridges)
                                && !self.settings_query.trim().is_empty()
                                && !self.settings_index_built
                            {
                                self.settings_index_built = true;
                                let ctx = ui.ctx().clone();
                                crate::widgets::clear_search_index(&ctx);
                                let width = ui.available_width();
                                for page in [NavPage::General, NavPage::Network, NavPage::Bridges] {
                                    let subs = std::iter::once(None).chain(
                                        crate::views::SettingsSub::of(page)
                                            .iter()
                                            .flat_map(|s| std::iter::once(*s).chain(s.children().iter().copied()))
                                            .map(Some),
                                    );
                                    for sub in subs.collect::<Vec<_>>() {
                                        crate::widgets::search_scope(&ctx, Some((page, sub)));
                                        let mut tmp_sub = sub;
                                        let ov = self.onionoo_view();
                                        let mut hidden = egui::Ui::new(
                                            ctx.clone(),
                                            egui::Id::new(("settings_search_index", page as u8, sub.map(|s| s as u8))),
                                            egui::UiBuilder::new()
                                                .max_rect(egui::Rect::from_min_size(egui::pos2(-20_000.0, 0.0), egui::vec2(width, 100_000.0)))
                                                .invisible(),
                                        );
                                        let _ = render_settings_page(
                                            &mut hidden,
                                            &palette,
                                            page,
                                            settings_params!(&mut tmp_sub, None, ov),
                                        );
                                    }
                                }
                                crate::widgets::search_scope(&ctx, None);
                            }
                            let settings_action = render_settings_page(
                                ui,
                                &palette,
                                self.active_page,
                                settings_params!(&mut self.settings_sub, tor_browser, onionoo_view),
                            );
                            if let Some(action) = settings_action {
                                match action {
                                    SettingsAction::SaveConfig => {
                                        self.sync_bridge_added_timestamps();
                                        match self.cfg.save_atomic(&self.profile.settings_file) {
                                            Ok(_) => {
                                                self.push_log(crate::i18n::tr("app.page_contents.tcp_settings_saved").to_string());
                                            }
                                            Err(e) => self.save_banner = crate::trf!("app.save_and_apply_config.save_failed", e = e),
                                        }
                                    }
                                    SettingsAction::SaveAndApplyConfig => {
                                        self.save_and_apply_config();
                                    }
                                    SettingsAction::RunServerSelfCheck => {
                                        self.spawn_server_self_check(ui.ctx());
                                    }
                                    SettingsAction::EphemeralStart(spec, priv_key) => {
                                        self.ephemeral_pending_key = priv_key;
                                        if let Err(e) = self.start_ephemeral(spec) {
                                            self.ephemeral_pending_key = None;
                                            self.save_banner = e;
                                        }
                                    }
                                    SettingsAction::EphemeralStop(id) => self.stop_ephemeral(&id),
                                    SettingsAction::EphemeralKeyShown => self.ephemeral_new_client_key = None,
                                    SettingsAction::OnionooSync => self.spawn_onionoo_batch_enrich(ui.ctx(), true),
                                    SettingsAction::OnionooSyncUptime => self.spawn_onionoo_uptime(ui.ctx(), true),
                                    SettingsAction::OnionooSyncIncr => {
                                        if self.onionoo_full_unix > 0 {
                                            self.spawn_onionoo_new_relays(ui.ctx());
                                        }
                                    }
                                    SettingsAction::OnionooFullDays(d) => {
                                        self.cfg.general.onionoo_full_days = d;
                                        self.save_settings();
                                    }
                                    SettingsAction::OnionooUptimeAuto(on) => {
                                        self.cfg.general.onionoo_uptime_auto = on;
                                        self.save_settings();
                                    }
                                    SettingsAction::AppUpdateCheck => self.start_app_update(ui.ctx(), false, false),
                                    SettingsAction::AppUpdateInstall => self.start_app_update(ui.ctx(), true, false),
                                    SettingsAction::AppUpdateRestart => self.restart_for_update(ui.ctx()),
                                    SettingsAction::OnionooAuto(auto, hours) => {
                                        self.cfg.general.onionoo_auto_update = auto;
                                        self.cfg.general.onionoo_update_hours = hours;
                                        self.save_settings();
                                    }
                                    SettingsAction::GenerateFamilyKey => {
                                        self.generate_family_key();
                                    }
                                    SettingsAction::RecomputeRecommendations => {
                                        self.recompute_safe_relay_groups(false);
                                        self.announce_recomputed();
                                    }
                                    SettingsAction::UpdateRecommendations => {
                                        self.request_manual_recommendation_update();
                                    }
                                    SettingsAction::ResetDismissedRecommendations => {
                                        self.cfg.lists.reset_dismissed_recommendations();
                                        self.save_settings();
                                    }
                                    SettingsAction::ReloadBridgesFile => {
                                        self.save_settings();
                                        self.reload_bridges_file_now();
                                    }
                                    SettingsAction::ApplyBackup(backup, items, mode) => {
                                        use tcp_core::backup::Item;
                                        let report = tcp_core::backup::apply(&backup, &items, mode, &mut self.cfg, &self.profile.profile_dir);
                                        let failed: Vec<String> = report
                                            .iter()
                                            .filter_map(|(i, r)| r.as_ref().err().map(|e| format!("{}: {e}", crate::views::settings::backup_item_label(i))))
                                            .collect();
                                        self.bridges_text = self.cfg.network.bridges.join("\n");
                                        if items.contains(&Item::ClientAuth) {
                                            self.sync_onion_auth();
                                        }
                                        self.save_and_apply_config();
                                        self.reload_restored(ui.ctx(), &items);
                                        let (mut msg, mut ok) = if failed.is_empty() {
                                            (crate::i18n::tr("backup.restored").to_string(), true)
                                        } else {
                                            (crate::trf!("backup.restore_failed", e = failed.join("; ")), false)
                                        };
                                        if let Some(note) = self.book_copies_note() {
                                            msg = format!("{msg} {note}");
                                            ok = false;
                                        }
                                        self.push_log(msg.clone());
                                        crate::views::settings::set_backup_status(ui.ctx(), msg, ok);
                                    }
                                    SettingsAction::OnionAuthChanged => {
                                        self.save_settings();
                                        self.sync_onion_auth();
                                    }
                                    SettingsAction::MoatUpdateBuiltin => {
                                        self.save_settings();
                                        self.start_moat_job(ui.ctx(), crate::views::settings::MoatJobKind::Builtin, false);
                                    }
                                    SettingsAction::FallbackUpdate => {
                                        self.save_settings();
                                        self.start_fallback_update(ui.ctx());
                                    }
                                    SettingsAction::MoatRequestSettings => {
                                        self.save_settings();
                                        self.start_moat_job(ui.ctx(), crate::views::settings::MoatJobKind::Settings, false);
                                    }
                                    SettingsAction::MoatFetchMap => {
                                        self.start_moat_job(ui.ctx(), crate::views::settings::MoatJobKind::Map, false);
                                    }
                                    SettingsAction::ClearBridgeCache => {
                                        self.bridge_cache.clear();
                                        self.save_bridge_cache();
                                        self.push_log(crate::i18n::tr("app.page_contents.tcp_bridge_spare_queue_cleared").to_string());
                                    }
                                    SettingsAction::SaveBridgeQueue(lines) => {
                                        self.bridge_cache.replace_queue(
                                            lines,
                                            self.cfg.network.bridge_queue_size.max(1) as usize,
                                        );
                                        self.save_bridge_cache();
                                        let summary = crate::trf!(
                                            "settings.bridges_card.queue_summary",
                                            count = self.bridge_cache.len(),
                                            max = self.cfg.network.bridge_queue_size.max(1)
                                        );
                                        self.push_log(format!("[TCP] {summary}"));
                                    }
                                    SettingsAction::ApplyNetworkPreset(is_max_sec) => {
                                        self.save_and_apply_config();
                                        self.save_banner = crate::i18n::tr(if is_max_sec {
                                            "settings.network.preset_applied_max_security"
                                        } else {
                                            "settings.network.preset_applied_default"
                                        })
                                        .to_string();
                                    }
                                    SettingsAction::JumpTo { page, sub, label } => {
                                        // Only the outbound center jumps; its page offers the way back.
                                        self.active_page = page;
                                        self.settings_sub = sub;
                                        self.outbound_return = Some((page, sub));
                                        if !label.is_empty() {
                                            crate::widgets::set_search_jump(ui.ctx(), &label);
                                        }
                                    }
                                    SettingsAction::KeepAssistBridges => {
                                        if let Some((lines, kind)) = self.assist_keep_choice() {
                                            self.keep_assist_bridges(lines, kind);
                                        }
                                    }
                                    SettingsAction::OpenDiagnosticsWizard => {
                                        self.diagnostics.wizard_open = true;
                                    }
                                    SettingsAction::ExportTranslationTemplate => {
                                        match self.i18n.export_template(&self.cfg.general.language) {
                                            Ok(p) => {
                                                self.save_banner = crate::trf!("app.page_contents.translation_template_exported", a0 = p.display());
                                                self.push_log(crate::trf!("app.page_contents.tcp_translation_template_exported", a0 = p.display()));
                                            }
                                            Err(e) => self.save_banner = crate::trf!("app.page_contents.failed_export_translation_template", e = e),
                                        }
                                    }
                                    SettingsAction::ReloadTranslations => {
                                        self.i18n = TranslationRegistry::load(&self.exe_dir.join("Data").join("Translations"));
                                    }
                                    SettingsAction::ListsChanged => {
                                        self.recompute_safe_relay_groups(false);
                                        self.diagnostics.note_strategy_changed(&self.circuits);
                                        self.save_settings();
                                    }
                                }
                            }
                            if self.cfg.server.mode != self.last_server_mode_seen {
                                self.last_server_mode_seen = self.cfg.server.mode;
                                if self.cfg.server.mode != tcp_core::config::ServerMode::None {
                                    self.spawn_server_self_check(ui.ctx());
                                } else {
                                    self.server_check_report = None;
                                }
                            }
                        }
                        NavPage::NodeSelection => {
                            let routers = std::mem::take(&mut self.routers);
                            let templates_path = self.profile.profile_dir.join(tcp_core::profile::FILTER_TEMPLATES_FILE);
                            let onionoo_ready = self.onionoo_data_state() != crate::views::monitor::OnionooDataState::Missing;
                            let act = crate::views::strategy::render(
                                ui,
                                &palette,
                                crate::views::strategy::StrategyViewParams {
                                    t,
                                    cfg: &mut self.cfg,
                                    routers: &routers,
                                    filter_search: &mut self.filter_search,
                                    only_selected: &mut self.filter_only_selected,
                                    jump_country: &mut self.pending_jump_country,
                                    template_store: &mut self.template_store,
                                    template_name_draft: &mut self.template_name_draft,
                                    selected_template_idx: &mut self.selected_template_idx,
                                    templates_path: &templates_path,
                                    onionoo_ready,
                                },
                            );
                            self.routers = routers;
                            match act {
                                Some(crate::views::strategy::StrategyAction::Save) => {
                                    self.save_settings();
                                }
                                Some(crate::views::strategy::StrategyAction::Apply) => {
                                    self.request_strategy_apply(ui.ctx());
                                }
                                Some(crate::views::strategy::StrategyAction::NeedOnionoo(g)) => {
                                    self.onionoo_gate_prompt = Some(g);
                                }
                                None => {}
                            }
                        }
                        NavPage::Bookmarks if matches!(self.cfg.book_lock, tcp_core::vault::BookLock::Locked) => {
                            crate::views::bookmarks::render_locked(ui, &palette);
                        }
                        NavPage::Bookmarks => {
                            self.note_book_use(ui.ctx());
                            self.ensure_bookmark_icons(ui.ctx());
                            let icons_waiting = !matches!(self.tor_state, TorProcessState::Running)
                                && self.cfg.bookmarks.iter().any(|b| {
                                    tcp_core::favicon::host_of(b.primary()).is_some_and(|h| !self.bm_icons.contains_key(&h))
                                });
                            let auth_ids: HashSet<String> =
                                self.cfg.onion_auth_keys.iter().map(|k| k.onion_id.clone()).collect();
                            let act = crate::views::bookmarks::render(
                                ui,
                                &palette,
                                crate::views::bookmarks::BookmarksViewParams {
                                    cfg: &mut self.cfg,
                                    icons: &self.bm_icons,
                                    icons_waiting,
                                    status: &self.bm_status,
                                    onion_hints: &self.bm_onion_hints,
                                    auth_ids: &auth_ids,
                                    tor_running: matches!(self.tor_state, TorProcessState::Running),
                                },
                            );
                            match act {
                                Some(crate::views::bookmarks::BookmarkAction::Save) => {
                                    if let Err(e) = self.cfg.save_atomic(&self.profile.settings_file) {
                                        self.save_banner = crate::trf!("app.save_and_apply_config.save_failed", e = e);
                                    }
                                    // Icons of deleted entries are removed with them.
                                    self.tidy_icon_cache();
                                }
                                Some(crate::views::bookmarks::BookmarkAction::Copy(text)) => {
                                    self.copy_private(ui.ctx(), text);
                                }
                                Some(crate::views::bookmarks::BookmarkAction::DownloadIcon { host, fetch }) => {
                                    self.download_icon_now(ui.ctx(), host, fetch);
                                }
                                Some(crate::views::bookmarks::BookmarkAction::Open(idx)) => {
                                    self.open_bookmark_entry(ui.ctx(), idx);
                                }
                                Some(crate::views::bookmarks::BookmarkAction::CheckStatus(list)) => {
                                    self.check_bookmarks(ui.ctx(), &list);
                                }
                                Some(crate::views::bookmarks::BookmarkAction::GoOnionAuth) => {
                                    self.active_page = NavPage::Lists;
                                }
                                None => {}
                            }
                        }
                        NavPage::AboutSbom => {
                            let act = render_about_sbom(
                                ui,
                                &palette,
                                &self.sbom_crates,
                                &self.sbom_externals,
                                &mut self.sbom_search,
                                &mut self.sbom_export_status,
                                &mut self.cfg,
                            );
                            match act {
                                Some(SettingsAction::AppUpdateCheck) => self.start_app_update(ui.ctx(), false, false),
                                Some(SettingsAction::AppUpdateInstall) => self.start_app_update(ui.ctx(), true, false),
                                Some(SettingsAction::AppUpdateRestart) => self.restart_for_update(ui.ctx()),
                                Some(SettingsAction::SaveConfig) => {
                                    self.save_settings();
                                }
                                _ => {}
                            }
                        }
                    }
    }
    fn dispatch_wizard_poll_cmd(
        &mut self,
        ctx: &egui::Context,
        cmd: crate::diagnostics::WizardPollCmd,
    ) {
        if let Some(tx) = &self.ctrl_cmd_tx {
            if let Some(id_tx) = cmd.spawn_probe_tx {
                let _ = tx.try_send(ControlCommand::ExtendCircuitTracked(id_tx));
            }
            for cid in cmd.close_circuits {
                let _ = tx.try_send(ControlCommand::CloseCircuit(cid));
            }
        }
        if let Some((iso_user, res_tx, cancel)) = cmd.spawn_web_probe {
            // The same site through an exit relay, for comparison with the .onion.
            let socks_port = self.cfg.network.socks_port;
            if socks_port == 0 {
                let _ = res_tx.send(Err(crate::i18n::tr("diag.wizard.onion_no_socks").to_string()));
            } else {
                self.log_query(
                    crate::i18n::tr("diag.wizard.log_purpose"),
                    &crate::trf!("diag.wizard.log_target_web", host = tcp_core::metrics::WEB_PROBE_HOST),
                    crate::i18n::tr("app.onionoo_batch_enrich.via_tor"),
                );
                let rctx = ctx.clone();
                std::thread::spawn(move || {
                    let res = tcp_core::metrics::measure_web_ttfb(
                        tcp_core::metrics::WEB_PROBE_HOST,
                        socks_port,
                        &iso_user,
                        Duration::from_secs(25),
                        &cancel,
                    );
                    let _ = res_tx.send(res);
                    rctx.request_repaint();
                });
            }
        }
        if let Some((iso_user, res_tx, cancel)) = cmd.spawn_onion_probe {
            let socks_port = self.cfg.network.socks_port;
            if socks_port == 0 {
                let _ = res_tx.send(Err(crate::i18n::tr("diag.wizard.onion_no_socks").to_string()));
                ctx.request_repaint();
                return;
            }
            self.log_query(
                crate::i18n::tr("diag.wizard.log_purpose"),
                &crate::trf!("diag.wizard.log_target", onion = tcp_core::metrics::OFFICIAL_ONION_PROBE_HOST),
                crate::i18n::tr("app.onionoo_batch_enrich.via_tor"),
            );
            let rctx = ctx.clone();
            std::thread::spawn(move || {
                let res = tcp_core::metrics::measure_onion_ttfb(
                    tcp_core::metrics::OFFICIAL_ONION_PROBE_HOST,
                    socks_port,
                    &iso_user,
                    Duration::from_secs(25),
                    &cancel,
                );
                let _ = res_tx.send(res);
                rctx.request_repaint();
            });
        }
    }
    fn handle_diag_action(&mut self, ctx: &egui::Context, action: crate::diagnostics::DiagAction) {
        use crate::diagnostics::DiagAction;
        match action {
            DiagAction::None => {}
            DiagAction::OpenWizard => {
                self.diagnostics.wizard_open = true;
            }
            DiagAction::Dismiss(kind) => {
                self.diagnostics.dismiss(kind);
            }
            DiagAction::StartProbe => {
                self.diagnostics.start_wizard_probe(self.cfg.general.diag_web_compare);
                let tor_running_now = matches!(self.tor_state, TorProcessState::Running);
                let cmd = self.diagnostics.poll_wizard_probes(tor_running_now);
                self.dispatch_wizard_poll_cmd(ctx, cmd);
            }
            DiagAction::CancelProbe => {
                let ids = self.diagnostics.cancel_wizard_probe();
                if let Some(tx) = &self.ctrl_cmd_tx {
                    for id in ids {
                        let _ = tx.try_send(ControlCommand::CloseCircuit(id));
                    }
                }
            }
            DiagAction::DropTimeouts => {
                self.diagnostics.clear_after_action(&DiagAction::DropTimeouts);
                let m = crate::views::monitor::NodeMeasureActions {
                    drop_timeouts: true,
                    ..Default::default()
                };
                self.handle_node_measure(m, ctx);
                self.save_banner = crate::i18n::tr("maint.drop_timeouts_log").to_string();
            }
            DiagAction::ClearDnsCache => {
                self.diagnostics.clear_after_action(&DiagAction::ClearDnsCache);
                let m = crate::views::monitor::NodeMeasureActions {
                    clear_dns: true,
                    ..Default::default()
                };
                self.handle_node_measure(m, ctx);
                self.save_banner =
                    crate::i18n::tr("app.page_contents.tcp_dns_cache_clear_requested_cleardnscache")
                        .to_string();
            }
            DiagAction::CloseCircuits(ids) => {
                self.diagnostics
                    .clear_after_action(&DiagAction::CloseCircuits(ids.clone()));
                if let Some(tx) = &self.ctrl_cmd_tx {
                    let count = ids.len();
                    for id in ids {
                        let _ = tx.try_send(ControlCommand::CloseCircuit(id));
                    }
                    let msg = crate::trf!("diag.toast.closed_stalled", count = count);
                    self.push_log(format!("[TCP] {msg}"));
                    self.save_banner = msg;
                }
            }
            DiagAction::NewNym => {
                self.diagnostics.clear_after_action(&DiagAction::NewNym);
                self.trigger_new_circuit(
                    "[TCP] 連線診斷精靈：更換迴路 (SIGNAL NEWNYM)",
                    crate::i18n::tr("diag.act.newnym"),
                    "",
                    false,
                );
            }
            DiagAction::DropGuards => {
                self.diagnostics.clear_after_action(&DiagAction::DropGuards);
                let m = crate::views::monitor::NodeMeasureActions {
                    drop_guards: true,
                    ..Default::default()
                };
                self.handle_node_measure(m, ctx);
                self.save_banner =
                    crate::i18n::tr("app.page_contents.tcp_guard_reset_requested_dropguards")
                        .to_string();
            }
            DiagAction::OpenBridgesPage => {
                self.diagnostics.wizard_open = false;
                self.active_page = NavPage::Bridges;
                self.settings_sub = None;
            }
            DiagAction::ManualMaint(m) => {
                self.diagnostics
                    .clear_after_action(&DiagAction::ManualMaint(m.clone()));
                self.handle_node_measure(m, ctx);
            }
        }
    }
}

/// Receiver for a `ControlCommand::GetInfo` reply.
type GetInfoReplyRx = tokio_mpsc::Receiver<Vec<(String, String)>>;

fn resolve_tor_dir(exe_dir: &Path) -> PathBuf {
    let sub = exe_dir.join("Tor");
    if sub.join(crate::platform::TOR_EXE_NAME).exists() {
        return sub;
    }
    exe_dir.to_path_buf()
}

/// Usual places of Tor Browser's firefox.exe, in the order they are tried. `env` reads
/// an environment variable; `exe_dir` is this program's folder.
fn tor_browser_candidates(env: &dyn Fn(&str) -> Option<String>, exe_dir: &Path) -> Vec<PathBuf> {
    // Only local, absolute folders (no network share from a variable).
    let base = |v: &str| {
        let p = PathBuf::from(env(v)?.trim());
        (p.is_absolute() && tcp_core::sanitize::validate_safe_local_path(&p, false).is_ok()).then_some(p)
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    for var in ["USERPROFILE", "OneDrive"] {
        if let Some(b) = base(var) {
            dirs.push(b.join("Desktop").join("Tor Browser"));
            dirs.push(b.join("OneDrive").join("Desktop").join("Tor Browser"));
            dirs.push(b.join("Downloads").join("Tor Browser"));
        }
    }
    for var in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(b) = base(var) {
            dirs.push(b.join("Tor Browser"));
        }
    }
    if let Some(parent) = exe_dir.parent() {
        dirs.push(parent.join("Tor Browser"));
    }
    // Chocolatey's `tor-browser` package: in its own folder, in the default one, and in
    // the one UniGetUI keeps for the user.
    let mut choco: Vec<PathBuf> = Vec::new();
    choco.extend(base("ChocolateyInstall"));
    choco.extend(base("ProgramData").map(|b| b.join("chocolatey")));
    choco.extend(base("LOCALAPPDATA").map(|b| b.join("UniGetUI").join("Chocolatey")));
    for root in choco {
        let d = root.join("lib").join("tor-browser").join("tools").join("tor-browser");
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    dirs.into_iter().map(|d| d.join("Browser").join("firefox.exe")).collect()
}

#[cfg(test)]
mod tor_browser_path_tests {
    use super::tor_browser_candidates;
    use std::path::{Path, PathBuf};

    fn env(v: &str) -> Option<String> {
        match v {
            "USERPROFILE" => Some(r"C:\Users\u".into()),
            "LOCALAPPDATA" => Some(r"C:\Users\u\AppData\Local".into()),
            "ProgramFiles" => Some(r"C:\Program Files".into()),
            "ProgramData" => Some(r"C:\ProgramData".into()),
            "ChocolateyInstall" => Some(r"D:\choco".into()),
            _ => None,
        }
    }

    #[test]
    fn usual_installs_and_chocolatey_are_tried() {
        let c = tor_browser_candidates(&env, Path::new(r"D:\Apps\Panel"));
        let has = |p: &str| c.contains(&PathBuf::from(p));
        assert!(has(r"C:\Users\u\Desktop\Tor Browser\Browser\firefox.exe"));
        assert!(has(r"C:\Users\u\Downloads\Tor Browser\Browser\firefox.exe"));
        assert!(has(r"C:\Users\u\AppData\Local\Tor Browser\Browser\firefox.exe"));
        assert!(has(r"C:\Program Files\Tor Browser\Browser\firefox.exe"));
        assert!(has(r"D:\Apps\Tor Browser\Browser\firefox.exe"));
        // Chocolatey: its own folder (ChocolateyInstall), the default one, and the one
        // UniGetUI installs for the user.
        assert!(has(r"D:\choco\lib\tor-browser\tools\tor-browser\Browser\firefox.exe"));
        assert!(has(r"C:\ProgramData\chocolatey\lib\tor-browser\tools\tor-browser\Browser\firefox.exe"));
        assert!(has(r"C:\Users\u\AppData\Local\UniGetUI\Chocolatey\lib\tor-browser\tools\tor-browser\Browser\firefox.exe"));
        assert!(c.iter().all(|p| p.ends_with(r"Browser\firefox.exe")));
    }

    #[test]
    fn unsafe_or_missing_variables_add_nothing() {
        let bad = |v: &str| match v {
            "ChocolateyInstall" => Some(r"\\server\share".into()),
            "LOCALAPPDATA" => Some("".into()),
            _ => None,
        };
        let c = tor_browser_candidates(&bad, Path::new(r"D:\Apps\Panel"));
        assert!(c.iter().all(|p| !p.to_string_lossy().starts_with(r"\\")), "{c:?}");
        assert!(c.iter().all(|p| p.is_absolute()), "{c:?}");
    }
}

/// Whether the Tor Browser of `firefox_exe` is running: its profile keeps `parent.lock`
/// open without sharing while it runs.
fn tor_browser_running(firefox_exe: &Path) -> bool {
    let Some(dir) = firefox_exe.parent() else { return false };
    let lock = dir.join("TorBrowser").join("Data").join("Browser").join("profile.default").join("parent.lock");
    if !lock.exists() {
        return false;
    }
    match std::fs::OpenOptions::new().read(true).open(&lock) {
        Ok(_) => false,
        // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION: held by the running browser.
        Err(e) => matches!(e.raw_os_error(), Some(32) | Some(33)),
    }
}

/// Takes the `UseBridges` / `Bridge` lines out of a generated torrc and returns them as
/// SETCONF pairs (bridge addresses are secret; the torrc file is plain text).
fn split_bridge_lines(torrc: &str) -> (String, Vec<(String, String)>) {
    let mut kept = String::with_capacity(torrc.len());
    let mut moved = Vec::new();
    for line in torrc.lines() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        if key == "Bridge" || key == "UseBridges" {
            moved.push((key.to_string(), unquote_torrc_value(value)));
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    (kept, moved)
}

/// Reverses `encode_torrc_value`: a C-quoted value loses its quotes and escapes.
fn unquote_torrc_value(v: &str) -> String {
    let Some(inner) = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')) else {
        return v.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

const BM_ICON_AHMIA_FI: &[u8] = include_bytes!("../assets/bookmark-icons/ahmia.fi.png");
const BM_ICON_ARCHIVE_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/archive.org.png");
const BM_ICON_BRIDGES_TORPROJECT_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/bridges.torproject.org.png");
const BM_ICON_DUCKDUCKGO_COM: &[u8] = include_bytes!("../assets/bookmark-icons/duckduckgo.com.png");
const BM_ICON_FORUM_TORPROJECT_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/forum.torproject.org.png");
const BM_ICON_METRICS_TORPROJECT_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/metrics.torproject.org.png");
const BM_ICON_MULLVAD_NET: &[u8] = include_bytes!("../assets/bookmark-icons/mullvad.net.png");
const BM_ICON_PROTON_ME: &[u8] = include_bytes!("../assets/bookmark-icons/proton.me.png");
const BM_ICON_SEARCH_BRAVE_COM: &[u8] = include_bytes!("../assets/bookmark-icons/search.brave.com.png");
const BM_ICON_SPEC_TORPROJECT_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/spec.torproject.org.png");
const BM_ICON_TAILS_NET: &[u8] = include_bytes!("../assets/bookmark-icons/tails.net.png");
const BM_ICON_THEINTERCEPT_COM: &[u8] = include_bytes!("../assets/bookmark-icons/theintercept.com.png");
const BM_ICON_WWW_BBC_COM: &[u8] = include_bytes!("../assets/bookmark-icons/www.bbc.com.png");
const BM_ICON_WWW_BELLINGCAT_COM: &[u8] = include_bytes!("../assets/bookmark-icons/www.bellingcat.com.png");
const BM_ICON_WWW_DEBIAN_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/www.debian.org.png");
const BM_ICON_WWW_DW_COM: &[u8] = include_bytes!("../assets/bookmark-icons/www.dw.com.png");
const BM_ICON_WWW_NYTIMES_COM: &[u8] = include_bytes!("../assets/bookmark-icons/www.nytimes.com.png");
const BM_ICON_WWW_PRIVACYGUIDES_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/www.privacyguides.org.png");
const BM_ICON_WWW_PROPUBLICA_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/www.propublica.org.png");
const BM_ICON_WWW_QUBES_OS_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/www.qubes-os.org.png");
const BM_ICON_WWW_REDDIT_COM: &[u8] = include_bytes!("../assets/bookmark-icons/www.reddit.com.png");
const BM_ICON_WWW_RFERL_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/www.rferl.org.png");
const BM_ICON_WWW_THEGUARDIAN_COM: &[u8] = include_bytes!("../assets/bookmark-icons/www.theguardian.com.png");
const BM_ICON_WWW_TORPROJECT_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/www.torproject.org.png");
const BM_ICON_WWW_VOANEWS_COM: &[u8] = include_bytes!("../assets/bookmark-icons/www.voanews.com.png");
const BM_ICON_WWW_WHONIX_ORG: &[u8] = include_bytes!("../assets/bookmark-icons/www.whonix.org.png");

/// Icon shipped with the program for a host of the built-in address book entries.
fn bundled_bookmark_icon(host: &str) -> Option<&'static [u8]> {
    Some(match host {
        "www.torproject.org" => BM_ICON_WWW_TORPROJECT_ORG,
        "blog.torproject.org" => BM_ICON_WWW_TORPROJECT_ORG,
        "forum.torproject.org" => BM_ICON_FORUM_TORPROJECT_ORG,
        "support.torproject.org" => BM_ICON_WWW_TORPROJECT_ORG,
        "tb-manual.torproject.org" => BM_ICON_WWW_TORPROJECT_ORG,
        "community.torproject.org" => BM_ICON_WWW_TORPROJECT_ORG,
        "bridges.torproject.org" => BM_ICON_BRIDGES_TORPROJECT_ORG,
        "metrics.torproject.org" => BM_ICON_METRICS_TORPROJECT_ORG,
        "download.torproject.org" => BM_ICON_WWW_TORPROJECT_ORG,
        "spec.torproject.org" => BM_ICON_SPEC_TORPROJECT_ORG,
        "onion.torproject.org" => BM_ICON_WWW_TORPROJECT_ORG,
        "snowflake.torproject.org" => BM_ICON_BRIDGES_TORPROJECT_ORG,
        "tails.net" => BM_ICON_TAILS_NET,
        "duckduckgo.com" => BM_ICON_DUCKDUCKGO_COM,
        "search.brave.com" => BM_ICON_SEARCH_BRAVE_COM,
        "ahmia.fi" => BM_ICON_AHMIA_FI,
        "www.bbc.com" => BM_ICON_WWW_BBC_COM,
        "www.dw.com" => BM_ICON_WWW_DW_COM,
        "www.nytimes.com" => BM_ICON_WWW_NYTIMES_COM,
        "www.theguardian.com" => BM_ICON_WWW_THEGUARDIAN_COM,
        "www.propublica.org" => BM_ICON_WWW_PROPUBLICA_ORG,
        "theintercept.com" => BM_ICON_THEINTERCEPT_COM,
        "www.bellingcat.com" => BM_ICON_WWW_BELLINGCAT_COM,
        "www.rferl.org" => BM_ICON_WWW_RFERL_ORG,
        "www.voanews.com" => BM_ICON_WWW_VOANEWS_COM,
        "proton.me" => BM_ICON_PROTON_ME,
        "www.privacyguides.org" => BM_ICON_WWW_PRIVACYGUIDES_ORG,
        "mullvad.net" => BM_ICON_MULLVAD_NET,
        "archive.org" => BM_ICON_ARCHIVE_ORG,
        "www.debian.org" => BM_ICON_WWW_DEBIAN_ORG,
        "www.qubes-os.org" => BM_ICON_WWW_QUBES_OS_ORG,
        "www.whonix.org" => BM_ICON_WWW_WHONIX_ORG,
        "www.reddit.com" => BM_ICON_WWW_REDDIT_COM,
        _ => return None,
    })
}


/// Decodes a site icon with tight limits: a hostile site can declare huge dimensions in
/// a tiny file (decompression bomb), so size and memory are capped.
fn decode_icon(bytes: &[u8]) -> Result<image::DynamicImage, String> {
    if bytes.len() > 512 * 1024 {
        return Err("icon too large".to_string());
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| e.to_string())?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(1024);
    limits.max_image_height = Some(1024);
    limits.max_alloc = Some(16 * 1024 * 1024);
    reader.limits(limits);
    reader.decode().map_err(|e| e.to_string())
}

/// Transport folder as written into the torrc: relative to tor's working directory (the
/// folder of tor.exe) when possible, so the `exec` path has no spaces even if the panel
/// sits under a folder such as `D:\My Tools` (tor splits that line on whitespace).
fn torrc_pt_dir(tor_dir: &Path, pt_dir: &Path) -> PathBuf {
    match pt_dir.strip_prefix(tor_dir) {
        Ok(rel) => rel.to_path_buf(),
        Err(_) => pt_dir.to_path_buf(),
    }
}

fn resolve_pt_dir(tor_dir: &Path) -> PathBuf {
    for candidate in [
        tor_dir.join("Pluggable_Transports"),
        tor_dir.join("PluggableTransports"),
    ] {
        if candidate.exists() {
            return candidate;
        }
    }
    tor_dir.to_path_buf()
}

fn extract_hwnd(_cc: &eframe::CreationContext<'_>) -> Option<isize> {
    None
}

fn resolve_tray_hwnd(shared: &AtomicIsize) -> isize {
    let cached = shared.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    let found = crate::platform::window::find_window_by_title(crate::APP_NAME);
    if found != 0 {
        shared.store(found, Ordering::Release);
    }
    found
}

/// Tray menu entry for one exit country: the same Wi-Fi style signal icon as the main
/// window (colour = rating of the country's exits), the active country marked with "✓".
fn tray_country_item(q: &ExitCountryQuality, active: bool, enabled: bool, dark: bool) -> IconMenuItem {
    let cc = q.country_code.to_ascii_lowercase();
    let label = crate::trf!("app.tray_menu.country_item", a0 = country_name(&cc), a1 = cc.to_ascii_uppercase(), a2 = q.exit_count);
    let label = if active { format!("✓ {label}") } else { label };
    const SZ: u32 = 32;
    // The bars rate the country's exits from consensus data (no measurement needed).
    let icon = tray_icon::menu::Icon::from_rgba(wifi_signal_icon_rgba(q.signal_bars, dark, SZ), SZ, SZ).ok();
    IconMenuItem::with_id(format!("{TRAY_ID_EXIT_CC_PREFIX}{cc}"), label, enabled, icon, None)
}

/// Software-rasterised version of `views::icons::paint_wifi_signal` (dot + three arcs,
/// lit arcs in the quality colour) for native menu icons.
fn wifi_signal_icon_rgba(bars: u8, dark: bool, size: u32) -> Vec<u8> {
    let c = crate::views::icons::signal_bars_color(bars);
    let active = [c.r(), c.g(), c.b(), 255u8];
    let inactive = if dark { [255u8, 255, 255, 60] } else { [0u8, 0, 0, 60] };
    let s = size as f32;
    let (ox, oy) = (s * 0.5, s * 0.84);
    let half_w = s * 0.055;
    let arcs = [(2u8, s * 0.27), (3u8, s * 0.48), (4u8, s * 0.69)];
    let (a0, a1) = (-std::f32::consts::FRAC_PI_4 * 3.0, -std::f32::consts::FRAC_PI_4);
    let mut out = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5 - ox, y as f32 + 0.5 - oy);
            let dist = (px * px + py * py).sqrt();
            let ang = py.atan2(px);
            let mut best: Option<(f32, [u8; 4])> = None;
            // Dot.
            let cov = (s * 0.075 + 0.5 - dist).clamp(0.0, 1.0);
            if cov > 0.0 {
                best = Some((cov, if bars >= 1 { active } else { inactive }));
            }
            for (idx, r) in arcs {
                let d = if (a0..=a1).contains(&ang) {
                    (dist - r).abs()
                } else {
                    // Round caps at both ends.
                    let e0 = (px - r * a0.cos()).hypot(py - r * a0.sin());
                    let e1 = (px - r * a1.cos()).hypot(py - r * a1.sin());
                    e0.min(e1)
                };
                let cov = (half_w + 0.5 - d).clamp(0.0, 1.0);
                if cov > best.map_or(0.0, |b| b.0) {
                    best = Some((cov, if bars >= idx { active } else { inactive }));
                }
            }
            if let Some((cov, col)) = best {
                let i = ((y * size + x) * 4) as usize;
                out[i..i + 3].copy_from_slice(&col[..3]);
                out[i + 3] = (col[3] as f32 * cov).round() as u8;
            }
        }
    }
    out
}

/// Connection details shown at the top of the tray menu.
#[derive(Default)]
struct TrayExitInfo {
    connected: bool,
    /// The exits in use, by country (empty: no connections right now).
    exits: Vec<crate::views::monitor::ExitCountryGroup>,
    /// Minutes since Tor was started.
    uptime_min: u64,
}

fn tray_uptime_text(min: u64) -> String {
    let (h, m) = (min / 60, min % 60);
    if h >= 24 {
        crate::trf!("app.tray_menu.uptime_dhm", d = h / 24, h = h % 24, m = m)
    } else if h > 0 {
        crate::trf!("app.tray_menu.uptime_hm", h = h, m = m)
    } else {
        crate::trf!("app.tray_menu.uptime_m", m = m)
    }
}

/// The tray menu's bookmarks: groups with their entries, then the ungrouped entries.
type TrayBookmarks = (
    Vec<(String, Vec<crate::views::bookmarks::TrayBookmark>)>,
    Vec<crate::views::bookmarks::TrayBookmark>,
);

fn build_tray_menu(
    info: &TrayExitInfo,
    bookmarks: Option<&TrayBookmarks>,
    qualities: &[ExitCountryQuality],
    favorites: &[String],
    active_cc: Option<&str>,
    allow_exit_switch: bool,
    dark: bool,
) -> Menu {
    let menu = Menu::new();
    let show_item = MenuItem::with_id(TRAY_ID_SHOW, crate::i18n::tr("app.tray_menu.show_main_window"), true, None);
    let toggle_tor = MenuItem::with_id(TRAY_ID_TOGGLE_TOR, crate::i18n::tr("app.tray_menu.start_stop_tor"), true, None);
    let newnym_item = MenuItem::with_id(TRAY_ID_NEWNYM, crate::i18n::tr("app.tray_menu.new_circuit"), true, None);
    let exit_item = MenuItem::with_id(TRAY_ID_EXIT, crate::i18n::tr("app.tray_menu.exit"), true, None);

    let _ = menu.append(&show_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&toggle_tor);
    let _ = menu.append(&newnym_item);
    // Bookmarks: a submenu per group while they are open; one item that starts
    // unlocking while they are locked.
    match bookmarks {
        None => {
            let _ = menu.append(&MenuItem::with_id(
                TRAY_ID_BOOKMARKS_UNLOCK,
                crate::i18n::tr("app.tray_menu.bookmarks_locked"),
                true,
                None,
            ));
        }
        Some((groups, loose)) => {
            let item = |b: &crate::views::bookmarks::TrayBookmark| {
                MenuItem::with_id(format!("{TRAY_ID_BOOKMARK_PREFIX}{}", b.index), &b.label, true, None)
            };
            let sub = Submenu::new(crate::i18n::tr("app.tray_menu.bookmarks"), true);
            for (group, entries) in groups {
                let g = Submenu::new(crate::views::bookmarks::tray_menu_text(group), true);
                for b in entries {
                    let _ = g.append(&item(b));
                }
                let _ = sub.append(&g);
            }
            if !groups.is_empty() && !loose.is_empty() {
                let _ = sub.append(&PredefinedMenuItem::separator());
            }
            for b in loose {
                let _ = sub.append(&item(b));
            }
            if groups.is_empty() && loose.is_empty() {
                let _ = sub.append(&MenuItem::new(crate::i18n::tr("app.tray_menu.bookmarks_empty"), false, None));
            }
            let _ = menu.append(&sub);
        }
    }
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Connection details (read-only lines).
    if info.connected {
        // The exits, one line per country as on the Status page, all of them listed.
        // The flag sits in the menu's icon column, right before the text, so every
        // line starts at the same place. Clicking a line opens the main window.
        if info.exits.is_empty() {
            let _ = menu.append(&MenuItem::with_id(
                format!("{TRAY_ID_INFO}:ip"),
                crate::i18n::tr("app.tray_menu.info_exit_none"),
                true,
                None,
            ));
        } else {
            let _ = menu.append(&MenuItem::with_id(
                format!("{TRAY_ID_INFO}:ip"),
                crate::i18n::tr("app.tray_menu.info_exits"),
                true,
                None,
            ));
            for (i, g) in info.exits.iter().enumerate() {
                let (lead, rest) = g.summary();
                let flag = if g.cc.is_empty() {
                    None
                } else {
                    crate::views::icons::flag_icon_rgba(&g.cc, 32)
                        .and_then(|rgba| tray_icon::menu::Icon::from_rgba(rgba, 32, 32).ok())
                };
                let _ = menu.append(&IconMenuItem::with_id(
                    format!("{TRAY_ID_INFO}:ex{i}"),
                    format!("{lead} {rest}"),
                    true,
                    flag,
                    None,
                ));
            }
        }
        let _ = menu.append(&MenuItem::with_id(
            format!("{TRAY_ID_INFO}:up"),
            crate::trf!("app.tray_menu.info_uptime", v = tray_uptime_text(info.uptime_min)),
            true,
            None,
        ));
    } else {
        let _ = menu.append(&MenuItem::with_id(format!("{TRAY_ID_INFO}:none"), crate::i18n::tr("app.tray_menu.not_connected"), true, None));
    }
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Exit country switcher, in its own submenu.
    let active_name = active_cc
        .map(|cc| format!("{} ({})", country_name(cc), cc.to_ascii_uppercase()))
        .unwrap_or_else(|| crate::i18n::tr("app.tray_menu.auto_short").to_string());
    let switch_sub = Submenu::new(crate::trf!("app.tray_menu.exit_country_sub", v = active_name), true);
    // First-level Quick Exit Country Switcher (Favorites or top countries + More submenu)
    let auto_item = CheckMenuItem::with_id(
        TRAY_ID_EXIT_AUTO,
        crate::i18n::tr("app.tray_menu.exit_country_automatic_per_node_lists"),
        allow_exit_switch,
        active_cc.is_none(),
        None,
    );
    let _ = switch_sub.append(&auto_item);
    let _ = switch_sub.append(&PredefinedMenuItem::separator());

    let q_map: HashMap<String, &ExitCountryQuality> = qualities
        .iter()
        .map(|q| (q.country_code.to_ascii_lowercase(), q))
        .collect();
    let mut first_level_ccs: HashSet<String> = HashSet::new();

    if !favorites.is_empty() {
        let mut fav_sorted: Vec<String> = favorites
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .filter(|c| q_map.contains_key(c))
            .collect();
        fav_sorted.sort();
        fav_sorted.dedup();
        fav_sorted.sort_by(|a, b| {
            let sa = q_map.get(a).map(|q| q.score).unwrap_or(0.0);
            let sb = q_map.get(b).map(|q| q.score).unwrap_or(0.0);
            sb.partial_cmp(&sa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(b))
        });
        for cc in fav_sorted {
            if let Some(q) = q_map.get(&cc) {
                first_level_ccs.insert(cc.clone());
                let is_active = active_cc.is_some_and(|a| a.eq_ignore_ascii_case(&cc));
                let _ = switch_sub.append(&tray_country_item(q, is_active, allow_exit_switch, dark));
            }
        }
    } else {
        for q in qualities.iter().take(5) {
            let cc = q.country_code.to_ascii_lowercase();
            first_level_ccs.insert(cc.clone());
            let is_active = active_cc.is_some_and(|a| a.eq_ignore_ascii_case(&cc));
            let _ = switch_sub.append(&tray_country_item(q, is_active, allow_exit_switch, dark));
        }
    }

    let more_sub = Submenu::new(crate::i18n::tr("app.tray_menu.more_exit_countries"), allow_exit_switch && !qualities.is_empty());
    let mut has_more = false;
    for q in qualities {
        let cc = q.country_code.to_ascii_lowercase();
        if first_level_ccs.contains(&cc) {
            continue;
        }
        has_more = true;
        let is_active = active_cc.is_some_and(|a| a.eq_ignore_ascii_case(&cc));
        let _ = more_sub.append(&tray_country_item(q, is_active, allow_exit_switch, dark));
    }
    if has_more {
        let _ = switch_sub.append(&PredefinedMenuItem::separator());
        let _ = switch_sub.append(&more_sub);
    }
    let _ = menu.append(&switch_sub);

    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&exit_item);
    menu
}

fn build_tray(
    qualities: &[ExitCountryQuality],
    favorites: &[String],
    active_cc: Option<&str>,
) -> Option<TrayIcon> {
    let menu = build_tray_menu(&TrayExitInfo::default(), None, qualities, favorites, active_cc, true, query_system_theme().dark_mode);
    let icon = tray_status_icon(TrayStatusKind::Disconnected, crate::platform::window::tray_icon_size());

    icon.and_then(|ic| {
        TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(TrayStatusKind::Disconnected.tooltip())
            .with_icon(ic)
            .build()
            .ok()
    })
}

/// Port number following `marker` in a Tor log line.
fn port_after(line: &str, marker: &str) -> Option<u16> {
    let rest = &line[line.find(marker)? + marker.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// Recognises Tor security warnings worth a system notification:
/// `(dedup key, title, body)`.
fn security_warning_of(line: &str) -> Option<(String, String, String)> {
    if line.contains("this port is commonly used for unencrypted protocols") {
        let port = port_after(line, "Application request to port ")?;
        let rejected = line.contains("Closing") || line.contains("Rejecting");
        let body = if rejected {
            crate::trf!("app.security_warning.plaintext_rejected_body", port = port)
        } else {
            crate::trf!("app.security_warning.plaintext_body", port = port)
        };
        return Some((
            format!("plaintext:{port}"),
            crate::i18n::tr("app.security_warning.plaintext_title").to_string(),
            body,
        ));
    }
    if line.contains("is giving Tor only an IP address") {
        let port = port_after(line, " to port ").unwrap_or(0);
        return Some((
            format!("dns_leak:{port}"),
            crate::i18n::tr("app.security_warning.dns_leak_title").to_string(),
            crate::trf!("app.security_warning.dns_leak_body", port = port),
        ));
    }
    None
}

/// The destination port of Tor's warning about Tor traffic sent through Tor.
fn tor_over_tor_port(line: &str) -> Option<u16> {
    let rest = line.split_once("Not attempting connection to ")?.1;
    let (target, _) = rest.split_once(" because the network would reject it")?;
    target.rsplit_once(':')?.1.parse().ok()
}

/// Warnings that have a notification of their own (status events, Tor over Tor).
const NOTIFIED_OTHERWISE: &[&str] = &[
    "because the network would reject it",
    "with skewed time (",
    "Our clock is ",
    "Failing because we have ",
    "Please upgrade! This version of Tor",
    "malformed hostname",
    "invalid hostname",
    "\".exit\" notation is disabled",
    ".exit'. Refusing.",
    "Socks version ",
    "confirm reachability for its ORPort",
    "http status 400 (",
    "hijacking DNS failures",
    "nameservers have failed",
];

/// Whether a word of a Tor message may be an address other than this computer's.
fn may_be_address(word: &str) -> bool {
    let w = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let local = w.starts_with("127.0.0.1") || w.starts_with("localhost");
    !local && (w.contains('.') || w.matches(':').count() > 1)
}

/// Any other warning of Tor worth a system notification: `(dedup key, body)`. Windows
/// keeps notifications, so one that may name a destination only refers to the log.
fn tor_warning_of(line: &str, safe_logging: bool) -> Option<(String, String)> {
    let row = crate::views::monitor::parse_log_line(line);
    if row.level != "warn" || row.kind.is_some() || NOTIFIED_OTHERWISE.iter().any(|t| row.message.contains(t)) {
        return None;
    }
    let text = crate::log_i18n::split_repeats(row.message).map_or(row.message, |(text, _)| text);
    // The same warning about another port, address or relay is the same warning.
    let key: Vec<&str> = text
        .split_whitespace()
        .filter(|w| !may_be_address(w) && !w.contains('$') && !w.bytes().any(|b| b.is_ascii_digit()))
        .collect();
    let body = if safe_logging && !text.split_whitespace().any(may_be_address) {
        crate::log_i18n::translate(text).chars().take(200).collect()
    } else {
        crate::i18n::tr("app.tor_warning.see_log").to_string()
    };
    Some((format!("tor:{}", key.join(" ")), body))
}

#[cfg(test)]
mod tor_warning_tests {
    use super::*;

    #[test]
    fn a_warning_notifies_once_per_kind_and_never_names_a_destination() {
        let warn = |text: &str| format!("Dec 28 04:07:39.000 [warn] {text}");
        let (a, body) = tor_warning_of(&warn("Rejecting request for port 25 [scrubbed]."), true).unwrap();
        assert!(body.contains("25"), "{body}");
        let again = "Rejecting request for port 9001 [scrubbed]. [3 similar message(s) suppressed in last 300 seconds]";
        assert_eq!(tor_warning_of(&warn(again), true).unwrap().0, a);
        for (text, safe) in [
            ("Cannot reach example.com:443.", true),
            ("Cannot reach '[2001:db8::1]:443'.", true),
            ("Cannot reach secret", false),
        ] {
            let (_, body) = tor_warning_of(&warn(text), safe).unwrap();
            assert_eq!(body, crate::i18n::tr("app.tor_warning.see_log"), "{text}");
        }
        // These have their own notification, or are no warning.
        let over_tor = warn("Not attempting connection to [scrubbed]:9001 because the network would reject it. Are you");
        assert_eq!(tor_warning_of(&over_tor, true), None);
        assert_eq!(tor_over_tor_port(&over_tor), Some(9001));
        assert_eq!(tor_warning_of("Dec 28 04:07:39.000 [notice] Bootstrapped 5%", true), None);
        for odd in ["", "[warn]", "[warn] :", "Not attempting connection to  because the network would reject it"] {
            let _ = (tor_warning_of(odd, true), tor_over_tor_port(odd));
        }
    }
}

/// Reads `public_ip_cache.json`: `{"ip": "1.2.3.4", "at": unix}`.
fn load_public_ip_cache(path: &Path) -> Option<(std::net::Ipv4Addr, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > 4096 {
        return None;
    }
    let raw = tcp_core::secrets::unprotect_blob(&std::fs::read(path).ok()?).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let ip = v.get("ip")?.as_str()?.parse().ok()?;
    let at = v.get("at")?.as_u64()?;
    Some((ip, at))
}

fn save_public_ip_cache(path: &Path, ip: std::net::Ipv4Addr, at: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    // Your real address: stored protected like secrets.dat.
    let json = serde_json::json!({ "ip": ip.to_string(), "at": at }).to_string();
    std::fs::write(&tmp, tcp_core::secrets::protect_blob(json.as_bytes()).map_err(std::io::Error::other)?)?;
    std::fs::rename(&tmp, path)
}

/// Reads tor's MetricsPort (`GET /metrics`) and parses the onion-service counters.
/// Stops at the end of the body (Content-Length) instead of waiting for tor to close
/// the connection, and explains failures.
async fn fetch_metrics_port(port: u16) -> Result<tcp_core::metrics::HsPrometheusMetrics, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let connect = tokio::time::timeout(
        Duration::from_millis(1500),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await;
    let mut stream = match connect {
        Ok(Ok(s)) => s,
        _ => return Err(crate::trf!("app.metrics_port.not_listening", port = port)),
    };
    stream
        .write_all(b"GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 8 * 1024 * 1024 {
                    break;
                }
                // Done once the whole Content-Length body is here.
                let text = String::from_utf8_lossy(&buf);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    });
                    if len.is_some_and(|n| body.len() >= n) {
                        break;
                    }
                }
            }
        }
    }
    if buf.is_empty() {
        return Err(crate::trf!("app.metrics_port.no_answer", port = port));
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or(("", &text));
    let status_ok = head.lines().next().is_some_and(|l| l.contains(" 200"));
    if !status_ok {
        return Err(crate::trf!("app.metrics_port.http_error", status = head.lines().next().unwrap_or("?").trim()));
    }
    Ok(tcp_core::metrics::parse_hs_prometheus_metrics(body))
}

/// Meaning of a Tor SOCKS5 ExtendedErrors reply for an onion service.
fn onion_error_text(code: u8) -> String {
    let key = match code {
        0xF0 => "bookmarks.err_f0",
        0xF1 => "bookmarks.err_f1",
        0xF2 => "bookmarks.err_f2",
        0xF3 => "bookmarks.err_f3",
        0xF6 => "bookmarks.err_f6",
        0xF7 => "bookmarks.err_f7",
        _ => "bookmarks.err_other",
    };
    crate::trf!("bookmarks.err_code", text = crate::i18n::tr(key), code = format!("0x{code:02X}"))
}

/// Where a GeoIP file is looked for: the panel's `Data\`, the Tor folder, and the
/// Tor Expert Bundle layout (`data\` beside `tor\`). Nothing outside these folders.
fn geoip_candidates(exe_dir: &Path, tor_dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut c = vec![
        exe_dir.join("Data").join(name),
        exe_dir.join("Data").join("Tor").join(name),
        exe_dir.join(name),
        tor_dir.join(name),
        tor_dir.join("Data").join(name),
        tor_dir.join("Data").join("Tor").join(name),
    ];
    if let Some(parent) = tor_dir.parent() {
        c.push(parent.join("Data").join(name));
        c.push(parent.join("Data").join("Tor").join(name));
    }
    c
}

#[cfg(all(test, windows))]
mod tray_menu_resource_tests {
    use super::*;

    #[link(name = "user32")]
    extern "system" {
        fn GetGuiResources(process: isize, flags: u32) -> u32;
    }

    /// GDI objects (bitmaps, fonts, brushes) held by this process.
    fn gdi_objects() -> u32 {
        // SAFETY: only reads a counter; -1 is the current process, 0 = GDI objects.
        unsafe { GetGuiResources(-1, 0) }
    }

    /// The menu is rebuilt at least once a minute while connected, and a process may
    /// hold 10,000 GDI objects; past that the menu is an empty white box.
    #[test]
    fn rebuilding_the_menu_does_not_pile_up_gdi_objects() {
        let qualities: Vec<ExitCountryQuality> = ["de", "nl", "fr", "ch", "se", "us", "gb", "fi", "no", "at"]
            .iter()
            .map(|cc| ExitCountryQuality {
                country_code: cc.to_string(),
                exit_count: 20,
                fast_stable_count: 10,
                conflux_count: 5,
                total_bw_kb: 1000,
                avg_bw_kb: 50,
                score: 1.0,
                signal_bars: 3,
            })
            .collect();
        let build = || drop(build_tray_menu(&TrayExitInfo::default(), None, &qualities, &[], None, true, true));
        build();
        let before = gdi_objects();
        for _ in 0..100 {
            build();
        }
        let after = gdi_objects();
        assert!(after < before + 200, "{before} -> {after}");
    }
}

#[cfg(test)]
mod geoip_path_tests {
    use super::geoip_candidates;
    use std::path::Path;

    #[test]
    fn geoip_files_are_looked_up_only_beside_the_panel_and_tor() {
        let exe = Path::new(r"D:\Portable\Panel");
        let tor = Path::new(r"E:\Bundle\tor");
        let c = geoip_candidates(exe, tor, "geoip");
        assert!(!c.is_empty());
        for p in &c {
            assert!(p.starts_with(exe) || p.starts_with(r"E:\Bundle"), "{}", p.display());
            assert_eq!(p.file_name().unwrap(), "geoip");
        }
        // The Tor Expert Bundle keeps them in data\ beside tor\.
        assert!(c.contains(&Path::new(r"E:\Bundle\Data\geoip").to_path_buf()));
    }
}

#[cfg(test)]
mod assist_trigger_tests {
    use super::BootstrapWatch;
    use std::time::{Duration, Instant};

    const LIMIT: Duration = Duration::from_secs(90);

    #[test]
    fn steps_in_when_tor_reaches_no_relay_within_the_limit() {
        let t0 = Instant::now();
        let mut w = BootstrapWatch::new(t0);
        assert!(!w.needs_assist(LIMIT, t0 + Duration::from_secs(89)));
        w.update(5, t0 + Duration::from_secs(1));
        w.update(10, t0 + Duration::from_secs(2));
        assert!(!w.needs_assist(LIMIT, t0 + Duration::from_secs(91)));
        assert!(w.needs_assist(LIMIT, t0 + Duration::from_secs(93)));
    }

    #[test]
    fn rising_progress_restarts_the_wait() {
        let t0 = Instant::now();
        let mut w = BootstrapWatch::new(t0);
        w.update(5, t0 + Duration::from_secs(80));
        assert!(!w.needs_assist(LIMIT, t0 + Duration::from_secs(150)));
        // Repeated or lower reports are not progress.
        w.update(5, t0 + Duration::from_secs(150));
        w.update(2, t0 + Duration::from_secs(160));
        assert!(w.needs_assist(LIMIT, t0 + Duration::from_secs(171)));
    }

    #[test]
    fn never_steps_in_after_a_handshake_with_a_relay() {
        // The case in the log: handshake done, then a slow consensus download.
        let t0 = Instant::now();
        let mut w = BootstrapWatch::new(t0);
        w.update(15, t0 + Duration::from_secs(23));
        w.update(30, t0 + Duration::from_secs(26));
        assert!(!w.needs_assist(LIMIT, t0 + Duration::from_secs(600)));
    }
}

#[cfg(test)]
mod status_icon_tests {
    use super::{ico_rgba, status_icon, TrayStatusKind};

    #[test]
    fn every_state_has_its_own_readable_icon_for_every_scale() {
        use TrayStatusKind::*;
        // Wanted and used size: small, big and title bar icon at 100, 125, 150, 175 and 200%.
        let sizes = [
            (16, 16), (20, 20), (24, 24), (28, 24), (32, 32), // SM_CXSMICON
            (40, 32), (48, 48), (56, 48), (64, 48), // SM_CXICON
            (25, 24), (30, 32), (35, 32), // 20 points in the title bar
        ];
        for (want, used) in sizes {
            let mut seen: Vec<Vec<u8>> = Vec::new();
            for status in [Disconnected, Connecting, Connected, Dormant, Error] {
                let image = status_icon(status, want).expect("an image");
                assert_eq!(image.0, used, "{status:?} for {want} px");
                let rgba = ico_rgba(image).expect("readable");
                assert_eq!(rgba.len(), (used * used * 4) as usize);
                assert!(!seen.contains(&rgba), "{status:?} looks like another state");
                seen.push(rgba);
            }
        }
    }
}
