use crate::sanitize::{strip_dangerous_chars, validate_torrc_value};
use serde::{Deserialize, Deserializer, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

pub const CONFIG_VERSION: u32 = 21;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read configuration: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse TOML configuration: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("Failed to serialize TOML configuration: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("Failed to save secret settings: {0}")]
    Secrets(String),
}

fn de_zeroizing<'de, D>(d: D) -> Result<Zeroizing<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(d)?;
    Ok(Zeroizing::new(s))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TorReleaseChannel {
    #[default]
    Stable,
    Alpha,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlAuthMode {
    Cookie,
    HashedPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfluxUx {
    Throughput,
    Latency,
    ThroughputLowMem,
    LatencyLowMem,
}

impl ConfluxUx {
    pub fn as_torrc_str(self) -> &'static str {
        match self {
            Self::Throughput => "throughput",
            Self::Latency => "latency",
            Self::ThroughputLowMem => "throughput_lowmem",
            Self::LatencyLowMem => "latency_lowmem",
        }
    }
}

/// How the relay recommender keeps its picks in the node lists up to date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendUpdateMode {
    /// Never touch the lists.
    Off,
    /// Only when the user presses "update recommendations now".
    #[default]
    Manual,
    /// After a new consensus, at most every `recommend_update_interval_hours`.
    Auto,
}

/// Network path used for Onionoo (relay AS / Family / uptime) lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnionooRoute {
    /// Through the running tor's SocksPort only; skipped while Tor is not connected.
    #[default]
    ViaTor,
    /// Direct HTTPS. Reveals the real IP and the queried relays to the Onionoo server.
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerMode {
    None,
    Relay,
    Exit,
    Bridge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitPolicyMode {
    #[default]
    Default,
    Reduced,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackDirSource {
    #[default]
    BuiltIn,
    Custom,
}

pub const BUILTIN_FALLBACK_DIRS: &[&str] = &[
    "5.42.82.205 orport=4242 id=31EC3B9A38E197863647E7DBDE90771887C3E259 ipv6=[2a12:5940:b69d::3:3]:4242",
    "5.182.86.212 orport=443 id=8B31226353E33A49D43A0140F05AA056337E8578 ipv6=[2a12:5940:144f::2]:443",
    "42.98.37.4 orport=9001 id=51F3211DFBCB2634C716507CAA9840E1BE4F6A52 ipv6=[2404:c800:9136:8325:583f:ecf0:4929:1d0d]:9001",
    "45.135.132.20 orport=9100 id=4BE157590C498B8F9C83D9C3E18D2C439E7B8051",
    "51.77.85.49 orport=9001 id=9C1AFB8EEB161ABA1F59808BDC47DD29449B35B5",
    "77.83.247.99 orport=9001 id=FBED68C44F1FC4C76CCCEC56FF50487438DA786F",
    "79.26.168.42 orport=9001 id=24E97EC8EF0C790E44638D2A9274C2E0482FA299",
    "79.113.195.202 orport=1337 id=EDCB7C24A74A6D95EECD00EADD596572B48D49CF",
    "84.1.49.176 orport=9001 id=B607C12B7B90583BA13DCCC704EBDD6FDF1D5ECF",
    "84.166.218.113 orport=9001 id=8490335C4E56DEE0F18C99329827DDB0EBE194F3",
    "85.238.80.120 orport=443 id=3E39D786D4D01BE70430C1C0EEBD3F401556A5B5",
    "85.239.34.173 orport=9001 id=82FC9061D5F3AC5035B8E6D86971CC8FB8B9ABD3",
    "92.205.163.226 orport=23 id=BD0B45A05A1951571863F28007550A2ABEBB31DE ipv6=[2a00:1169:110:2990::]:23",
    "92.205.163.226 orport=70 id=E154CBCAB356F8E6913CB8809EC285819CE7FD0A ipv6=[2a00:1169:110:2990::]:70",
    "92.205.163.226 orport=110 id=1617CF703AFBE6D61FE8468A39C65C08B13A3F0E ipv6=[2a00:1169:110:2990::]:110",
    "92.205.163.226 orport=143 id=6B32110B682DC79F3B30437781D9361204CE0A70 ipv6=[2a00:1169:110:2990::]:143",
    "92.205.185.52 orport=23 id=DBD404F36936B07A4940F73A5B113BA923B6463C ipv6=[2a00:1169:112:de0::]:23",
    "92.205.185.52 orport=70 id=4A62031E5509080ED300ACEB372073B3D2D595E8 ipv6=[2a00:1169:112:de0::]:70",
    "92.205.185.52 orport=110 id=4D9ED533972D42CC8D8C61B835F68C3942E1E8B8 ipv6=[2a00:1169:112:de0::]:110",
    "92.205.185.52 orport=143 id=1D619E70D9529A6F4AF76D59BF3DDDC0E0B0D767 ipv6=[2a00:1169:112:de0::]:143",
    "109.107.181.132 orport=47716 id=E59D1EA275843A08DFF5D8E22F8D7E0CDD538058 ipv6=[2a12:5940:96d9::2]:47716",
    "109.107.190.171 orport=443 id=B7B2E9E3CC692864F56CB3D577EE0D5349A533EF ipv6=[2a12:5940:7515::2]:443",
    "111.254.215.252 orport=9001 id=B319D987C712803523C87EFE402EFDB7A932103C ipv6=[2001:b011:c009:ad:6123:8906:fd4e:5e55]:9001",
    "146.185.253.53 orport=9001 id=B9C7E9F8597F37AF448584D235A195F63B93A781",
    "185.22.154.41 orport=8081 id=E9393582F5DFABEC8253194817486534E1EFA4FD ipv6=[2a00:b700::f9]:8081",
    "185.22.155.168 orport=8081 id=D9997BF64103892CDB7ED08CA48E93B69393DFD4 ipv6=[2a00:b700::2ab]:8081",
    "185.237.100.26 orport=9001 id=71986901178D81CBFD56484308B301D873E0760C",
    "185.247.184.105 orport=9001 id=B9B267EF3716498DACF5D79CEDD7D025876398A1 ipv6=[2a05:541:110:3e::1]:9001",
    "193.233.233.124 orport=443 id=6E72BCD5FB46EB6BEC9543EEC3F70140D5F8EB8A ipv6=[2a12:5940:53f7::2]:443",
    "194.26.229.197 orport=65533 id=81620DD39679934CC22E7D635CBCA8B7D5502564",
];

/// Extracts the relay hex fingerprint from a `FallbackDir` line (`id=<HEX>`).
pub fn fallback_dir_fingerprint(line: &str) -> Option<&str> {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix("id=").or_else(|| tok.strip_prefix("ID=")))
        .map(|s| s.trim_start_matches('$'))
        .filter(|s| !s.is_empty())
}

/// Returns true if a `FallbackDir` entry is excluded by the active `ExcludeNodes` list.
pub fn is_fallback_dir_excluded(line: &str, cfg: &AppConfig) -> bool {
    cfg.network.exclude_unsuitable_fallback_dirs
        && cfg.lists.use_exclude_nodes
        && !cfg.lists.exclude_nodes.is_empty()
        && fallback_dir_fingerprint(line).is_some_and(|fp| {
            cfg.lists
                .exclude_nodes
                .iter()
                .any(|ex| ex.trim().trim_start_matches('$').eq_ignore_ascii_case(fp))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoBool {
    Auto,
    Disabled,
    Enabled,
}

impl AutoBool {
    pub fn as_torrc_val(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Disabled => "0",
            Self::Enabled => "1",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AccountingRule {
    #[default]
    Sum,
    Max,
    In,
    Out,
}

impl AccountingRule {
    pub fn as_torrc_str(self) -> &'static str {
        match self {
            Self::Sum => "sum",
            Self::Max => "max",
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

/// `.onion` handling on the SocksPort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SocksOnionMode {
    /// Tor default: .onion and regular destinations.
    #[default]
    Allow,
    /// `NoOnionTraffic`: refuse .onion destinations.
    Block,
    /// `OnionTrafficOnly`: only .onion (implies no DNS, no IPv4/IPv6 destinations).
    Only,
}

/// Where the client bridge list comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BridgeSource {
    /// Bridges stored in settings.toml (`network.bridges`).
    #[default]
    Inline,
    /// Bridges read from an external text file (`network.bridges_file_path`).
    File,
}

/// Whether the bridges are Tor Project's built-in ones or the user's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BridgeMode {
    /// Built-in bridges of `builtin_bridge_kind` (read-only; updated from Moat).
    #[default]
    BuiltIn,
    /// The user's bridge list (`bridges` or the external file).
    Custom,
}

/// How Moat (Tor Project's circumvention settings API) is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MoatRouteMode {
    /// Through Tor while it is connected, otherwise through the meek tunnel.
    #[default]
    Auto,
    ViaTor,
    /// Domain-fronted meek tunnel (works where Tor is blocked).
    Meek,
    /// Direct HTTPS (reveals the real IP to the Tor Project server).
    Direct,
}

/// Line format used when the panel writes an external bridges file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BridgeFileFormat {
    /// One bridge line per line (`obfs4 1.2.3.4:443 FP cert=...`).
    #[default]
    Plain,
    /// torrc style (`Bridge obfs4 1.2.3.4:443 FP cert=...`).
    TorrcPrefixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LineEnding {
    #[default]
    CrLf,
    Lf,
}

impl LineEnding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CrLf => "\r\n",
            Self::Lf => "\n",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DosDefenseType {
    LogOnly = 1,
    RefuseStream = 2,
    CloseCircuit = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LogSplitMode {
    #[default]
    None,
    Monthly,
    Weekly,
    Daily,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BridgePriorityMode {
    #[default]
    Order,
    Bandwidth,
    Ping,
    Random,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AutoSelectPriority {
    #[default]
    Balanced,
    Weight,
    Ping,
    Random,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub config_version: u32,
    pub general: GeneralConfig,
    pub network: NetworkConfig,
    pub filter: FilterConfig,
    pub server: ServerConfig,
    pub hidden_services: HiddenServicesConfig,
    pub lists: ListsConfig,
    pub transports: TransportsConfig,
    pub scanner: ScannerConfig,
    pub strategy: NodeStrategyConfig,
    /// Address book (in display order); stored in `secrets.dat`, or in
    /// `addressbook.dat` when it has a master password (empty while locked).
    #[serde(skip_serializing)]
    pub bookmarks: Vec<Bookmark>,
    /// Master password of the address book: off, locked or opened.
    #[serde(skip)]
    pub book_lock: crate::vault::BookLock,
    /// The address book has a master password (`addressbook.dat`).
    pub address_book_locked: bool,
    /// Key of the site icon cache (hex); kept with the address book.
    #[serde(skip)]
    pub icon_key: Zeroizing<String>,
    /// Onion service client authorization keys; stored in `secrets.dat` and handed to
    /// tor over the control port (kept in tor's memory only).
    #[serde(skip_serializing)]
    pub onion_auth_keys: Vec<crate::onion_auth::OnionAuthKey>,
    /// The built-in address book entries were added (new installations).
    pub bookmarks_seeded: bool,
    /// `secrets.dat` was written with this configuration.
    pub secrets_in_file: bool,
    /// Outcome of reading `secrets.dat` at load time.
    #[serde(skip)]
    pub secrets_status: crate::secrets::SecretsStatus,
    /// `secrets.dat` has been read (or found absent) for this configuration. A
    /// configuration that never read it must not overwrite or delete it on save.
    #[serde(skip)]
    pub secrets_checked: bool,
    /// `settings.toml` could not be read and has no copy yet: the next save makes one
    /// before replacing it.
    #[serde(skip)]
    pub settings_unsaved_copy: bool,
    /// Open address book entries with Tor Browser, the default browser or copy only.
    pub bookmark_open: BookmarkOpen,
    /// Path of Tor Browser's `firefox.exe` (empty: detect).
    pub tor_browser_path: String,
    /// Download site icons (through Tor) automatically.
    pub bookmark_icons_auto: bool,
    /// Minutes without use after which the address book locks itself (one of
    /// [`BOOK_LOCK_MINUTES`]).
    pub book_lock_minutes: u32,
    /// The warning about opening sites outside Tor was acknowledged.
    pub bookmark_direct_warned: bool,
    /// Start Tor Browser on this panel's Tor (SOCKS) instead of its own tor.
    pub tor_browser_use_panel_tor: bool,
}

/// How an address book entry is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BookmarkOpen {
    /// Tor Browser (falls back to copying when it is not found).
    #[default]
    TorBrowser,
    /// The system default browser: does not go through Tor (.onion is copied instead).
    DefaultBrowser,
    /// Copy the address only.
    CopyOnly,
}

/// One address book entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Bookmark {
    pub name: String,
    /// Domain or URL (`example.org`, `https://example.org/path`, `xyz.onion`).
    pub address: String,
    pub note: String,
    /// The site's .onion address (from Onion-Location or entered); opened in preference.
    pub onion: String,
    /// Group name (empty: ungrouped).
    pub group: String,
    /// Preferred exit country for this site (lower-case code; empty: any).
    pub exit_country: String,
}

impl Bookmark {
    /// The address that identifies the entry: the web address, or the .onion address
    /// for an entry that has only that.
    pub fn primary(&self) -> &str {
        if self.address.trim().is_empty() {
            &self.onion
        } else {
            &self.address
        }
    }
}

/// The idle times (minutes) the address book can lock itself after.
pub const BOOK_LOCK_MINUTES: &[u32] = &[1, 5, 10, 15, 30, 60];

/// `TransPort` needs the operating system's transparent proxy support (pf on BSD,
/// netfilter on Linux); tor for Windows has none, and the option is not offered there.
pub const TRANS_PORT_SUPPORTED: bool = !cfg!(windows);

/// Which countries a node-selection strategy allows (step 1 of the strategy page).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyScope {
    /// No country restriction (Tor default).
    #[default]
    Any,
    /// Entry and exit outside the Fourteen Eyes.
    AvoidFourteenEyes,
    /// Entry outside the Fourteen Eyes, exit in the Fourteen Eyes minus the Five Eyes.
    SplitJurisdictions,
    /// Countries with the most bandwidth, Five Eyes excluded.
    PerformanceNoFiveEyes,
    /// Countries picked by hand (`custom_entry` / `custom_exit`).
    Custom,
}

/// How relays are narrowed inside the scope (step 2 of the strategy page).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyRefine {
    /// Every relay in the scope may be used.
    #[default]
    None,
    /// Only the recommended relays picked inside the scope.
    WithinScope,
    /// Recommended relays from anywhere, plus every relay in the scope countries.
    GlobalPlusScope,
}

/// Node-selection strategy: one place that writes the entry / middle / exit lists.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NodeStrategyConfig {
    pub scope: StrategyScope,
    pub custom_entry: Vec<String>,
    pub custom_exit: Vec<String>,
    /// Middle countries of the custom scope (restricting middles lowers anonymity).
    pub custom_middle: Vec<String>,
    /// Countries never used, whatever the scope (written as `{cc}` into ExcludeNodes).
    pub exclude_countries: Vec<String>,
    pub refine: StrategyRefine,
    /// Show the Relays page, the recommendation card and list editing.
    pub advanced_mode: bool,
    /// The strategy has been applied at least once.
    pub applied: bool,
    /// Signature of the lists right after the last apply (detects manual edits).
    pub applied_sig: String,
    /// The choices in effect since the last apply: unapplied edits on the strategy page
    /// are put back to these when the page is left.
    pub applied_choice: Option<StrategyChoice>,
    /// Relay counts of the last applied strategy (decides whether applying lowers them).
    pub applied_counts: Option<StrategyCounts>,
}

/// The user's choices on the strategy page (step 1, the country table, step 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StrategyChoice {
    pub scope: StrategyScope,
    pub custom_entry: Vec<String>,
    pub custom_exit: Vec<String>,
    pub custom_middle: Vec<String>,
    pub exclude_countries: Vec<String>,
    pub refine: StrategyRefine,
}

/// Usable relays and anonymity level of a strategy, as previewed when applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct StrategyCounts {
    pub entry: usize,
    pub middle: usize,
    pub exit: usize,
    /// 0 = highest anonymity … 3 = low.
    pub level: u8,
}

impl NodeStrategyConfig {
    pub fn choice(&self) -> StrategyChoice {
        StrategyChoice {
            scope: self.scope,
            custom_entry: self.custom_entry.clone(),
            custom_exit: self.custom_exit.clone(),
            custom_middle: self.custom_middle.clone(),
            exclude_countries: self.exclude_countries.clone(),
            refine: self.refine,
        }
    }

    pub fn set_choice(&mut self, c: StrategyChoice) {
        self.scope = c.scope;
        self.custom_entry = c.custom_entry;
        self.custom_exit = c.custom_exit;
        self.custom_middle = c.custom_middle;
        self.exclude_countries = c.exclude_countries;
        self.refine = c.refine;
    }

    /// Puts unapplied edits back to the applied choices. Returns true when something
    /// changed.
    pub fn revert_unapplied(&mut self) -> bool {
        match self.applied_choice.clone() {
            Some(c) if c != self.choice() => {
                self.set_choice(c);
                true
            }
            _ => false,
        }
    }
}

impl ServerConfig {
    /// Older settings saved Tor's full default exit policy without the user choosing
    /// it. The first time the server page is shown with no server running, the
    /// recommended reduced policy is preset once; a later choice is kept.
    pub fn preset_exit_policy(&mut self) -> bool {
        if self.exit_policy_preset || self.mode != ServerMode::None {
            return false;
        }
        self.exit_policy_preset = true;
        if self.exit_policy_mode == ExitPolicyMode::Default {
            self.exit_policy_mode = ExitPolicyMode::Reduced;
            self.reduced_exit_policy = true;
        }
        true
    }
}

impl ListsConfig {
    /// Signature of the entry / middle / exit lists, to notice manual edits.
    pub fn selection_signature(&self) -> String {
        let norm = |l: &[String], on: bool| -> String {
            if !on {
                return String::new();
            }
            let mut v: Vec<String> = l.iter().map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).collect();
            v.sort();
            v.join(",")
        };
        format!(
            "e={}|m={}|x={}",
            norm(&self.entry_nodes, self.use_entry_nodes),
            norm(&self.middle_nodes, self.use_middle_nodes),
            norm(&self.exit_nodes, self.use_exit_nodes)
        )
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            general: GeneralConfig::default(),
            network: NetworkConfig::default(),
            filter: FilterConfig::default(),
            server: ServerConfig::default(),
            hidden_services: HiddenServicesConfig::default(),
            lists: ListsConfig::default(),
            strategy: NodeStrategyConfig::default(),
            transports: TransportsConfig::default(),
            scanner: ScannerConfig::default(),
            bookmarks: Vec::new(),
            book_lock: crate::vault::BookLock::Off,
            address_book_locked: false,
            icon_key: Zeroizing::new(String::new()),
            onion_auth_keys: Vec::new(),
            bookmarks_seeded: false,
            secrets_in_file: false,
            secrets_status: crate::secrets::SecretsStatus::Ok,
            secrets_checked: false,
            settings_unsaved_copy: false,
            bookmark_open: BookmarkOpen::TorBrowser,
            tor_browser_path: String::new(),
            bookmark_icons_auto: false,
            book_lock_minutes: 10,
            bookmark_direct_warned: false,
            tor_browser_use_panel_tor: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationsConfig {
    pub notify_on_connected: bool,
    pub notify_on_new_ip: bool,
    pub notify_on_error: bool,
    pub notify_on_update: bool,
    /// System notification for Tor security warnings (plaintext ports, DNS leaks).
    pub notify_on_security_warning: bool,
    /// Minutes before the same warning (same kind and port) may notify again.
    pub security_warning_repeat_minutes: u32,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            notify_on_connected: false,
            notify_on_new_ip: true,
            notify_on_error: true,
            notify_on_update: true,
            notify_on_security_warning: true,
            security_warning_repeat_minutes: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub language: String,
    pub start_with_windows: bool,
    /// Opened / closed state of folding cards and rows, kept between runs.
    pub ui_folds: std::collections::BTreeMap<String, bool>,
    pub auto_connect_on_start: bool,
    pub minimize_to_tray: bool,
    pub close_to_tray: bool,
    pub always_on_top: bool,
    pub avoid_disk_writes: bool,
    pub log_level: String,
    pub safe_logging: bool,
    /// Program update checks (off by default).
    pub app_update: crate::update::UpdateConfig,
    pub max_log_lines: usize,
    /// Direct (non-Tor) HTTPS request to torproject.org at app start. Off by default:
    /// the TLS SNI reveals Tor usage to network observers (see `check_tor_updates_on_connect`).
    pub check_tor_updates_on_start: bool,
    /// Check for updates once Tor has bootstrapped, routed through Tor's own SocksPort.
    /// Forced on whenever `check_tor_updates_on_start` is enabled.
    pub check_tor_updates_on_connect: bool,
    pub tor_release_channel: TorReleaseChannel,
    pub scanner_concurrency: usize,
    pub scanner_timeout_ms: u64,
    pub all_time_rx: u64,
    pub all_time_tx: u64,
    pub notifications: NotificationsConfig,
    pub hide_ipv6_in_lists: bool,
    pub clear_previous_search_query: bool,
    pub enable_traffic_counter: bool,
    pub traffic_counter_start: String,
    pub log_write_file: bool,
    pub log_split_mode: LogSplitMode,
    pub log_auto_clear_on_start: bool,
    pub log_auto_delete_hours: i64,
    pub log_auto_scroll: bool,
    pub log_word_wrap: bool,
    pub log_limit_lines: bool,
    #[serde(default = "default_true")]
    pub enable_onionoo_api: bool,
    /// Update the Onionoo relay data automatically (incremental + complete list).
    pub onionoo_auto_update: bool,
    /// Hours between incremental updates (6, 12 or 24).
    pub onionoo_update_hours: u32,
    /// Days between complete relay list downloads (3, 7, 14 or 30).
    pub onionoo_full_days: u32,
    /// Download the uptime starting data again (monthly, only while too few days have
    /// been observed locally).
    pub onionoo_uptime_auto: bool,
    /// The first complete relay list / uptime download has switched its automatic
    /// update on (once; the user may switch it off afterwards).
    pub onionoo_auto_defaulted: bool,
    pub onionoo_uptime_auto_defaulted: bool,
    pub onionoo_route: OnionooRoute,
    /// Once Tor is connected, the panel's own lookups (update check, self-check) go
    /// through Tor, using official onion services where they exist.
    pub route_queries_via_tor: bool,
    /// Open Tor Project links (metrics, bridges, download…) as their .onion addresses.
    pub use_onion_links: bool,
    /// Open the panel's own links in Tor Browser (off: the default browser).
    pub open_links_in_tor_browser: bool,
    /// Events marked on the traffic chart (bits of `ChartEventKind::filter_bit`).
    pub chart_event_mask: u8,
    /// Show the destination of the first connection with "new circuit" events.
    pub chart_event_targets: bool,
    /// Automatically run low-risk cleanup (DROPTIMEOUTS, CLEARDNSCACHE, closing idle
    /// failing circuits) without interrupting active sessions or touching guards. Off by default.
    pub auto_heal_low_risk: bool,
    /// The diagnostics speed test also reaches www.torproject.org through an exit
    /// relay, for comparison with its official .onion. Off by default.
    pub diag_web_compare: bool,
    /// User-configurable anomaly and speed-diagnostics thresholds.
    pub diag_thresholds: DiagnosticsThresholds,
}

/// Thresholds of the connection diagnostics: alerts, closing failing circuits
/// automatically, and the wizard's indicators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnosticsThresholds {
    /// Learned CircuitBuildTimeout (ms) considered elevated when paired with recent timeouts.
    pub cbt_warn_ms: u64,
    /// Learned CBT (ms) considered elevated within 90 s after the network returns.
    pub cbt_recovery_warn_ms: u64,
    /// Build timeouts (Tor's TIMEOUT, 2 min) required alongside elevated CBT.
    pub build_timeout_fails_with_cbt: usize,
    /// Build timeouts (2 min) that raise an alert on their own, when they are also at
    /// least half of the finished builds.
    pub build_timeout_fails_burst: usize,
    /// Recent 2-min DNS resolve failure count triggering alert.
    pub dns_fail_count: usize,
    /// Connections on one circuit detached or failed by Tor's own TIMEOUT (2 min); also
    /// the trigger for closing failing circuits automatically.
    pub stalled_stream_fails: usize,
    /// Guards reported down (5 min) or failures before the first hop (2 min), each
    /// compared on its own.
    pub guard_issue_count: usize,
    /// Wizard circuit build probe average (ms) considered slow.
    pub probe_slow_ms: u64,
    /// Wizard official .onion TTFB (ms) considered slow.
    pub onion_ttfb_slow_ms: u64,
}

impl Default for DiagnosticsThresholds {
    fn default() -> Self {
        Self {
            cbt_warn_ms: 10_000,
            cbt_recovery_warn_ms: 8_000,
            build_timeout_fails_with_cbt: 2,
            build_timeout_fails_burst: 4,
            dns_fail_count: 3,
            stalled_stream_fails: 2,
            guard_issue_count: 3,
            probe_slow_ms: 5_000,
            onion_ttfb_slow_ms: 8_000,
        }
    }
}

impl DiagnosticsThresholds {
    /// Clamps every threshold to a safe operational range.
    pub fn sanitized(&self) -> Self {
        Self {
            cbt_warn_ms: self.cbt_warn_ms.clamp(2_000, 60_000),
            cbt_recovery_warn_ms: self.cbt_recovery_warn_ms.clamp(2_000, 60_000),
            build_timeout_fails_with_cbt: self.build_timeout_fails_with_cbt.clamp(1, 20),
            build_timeout_fails_burst: self.build_timeout_fails_burst.clamp(1, 30),
            dns_fail_count: self.dns_fail_count.clamp(1, 30),
            stalled_stream_fails: self.stalled_stream_fails.clamp(1, 20),
            guard_issue_count: self.guard_issue_count.clamp(1, 20),
            probe_slow_ms: self.probe_slow_ms.clamp(1_000, 30_000),
            onion_ttfb_slow_ms: self.onion_ttfb_slow_ms.clamp(1_000, 60_000),
        }
    }
}

impl GeneralConfig {
    /// Whether the panel's links open as official .onion addresses: always in Tor
    /// Browser (the reason to open them there), else as set for the default browser.
    pub fn links_use_onion(&self) -> bool {
        self.open_links_in_tor_browser || self.use_onion_links
    }
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            language: "zh-TW".to_string(),
            start_with_windows: false,
            ui_folds: std::collections::BTreeMap::new(),
            auto_connect_on_start: false,
            minimize_to_tray: false,
            close_to_tray: true,
            always_on_top: false,
            avoid_disk_writes: false,
            log_level: "notice".to_string(),
            safe_logging: true,
            app_update: crate::update::UpdateConfig::default(),
            max_log_lines: 2000,
            check_tor_updates_on_start: false,
            check_tor_updates_on_connect: true,
            tor_release_channel: TorReleaseChannel::Stable,
            scanner_concurrency: 32,
            scanner_timeout_ms: 2500,
            all_time_rx: 0,
            all_time_tx: 0,
            notifications: NotificationsConfig::default(),
            hide_ipv6_in_lists: false,
            clear_previous_search_query: false,
            enable_traffic_counter: true,
            traffic_counter_start: String::new(),
            log_write_file: false,
            log_split_mode: LogSplitMode::None,
            log_auto_clear_on_start: false,
            log_auto_delete_hours: -1,
            log_auto_scroll: true,
            log_word_wrap: true,
            log_limit_lines: true,
            enable_onionoo_api: true,
            onionoo_auto_update: false,
            onionoo_update_hours: 12,
            onionoo_full_days: 7,
            onionoo_uptime_auto: false,
            onionoo_auto_defaulted: false,
            onionoo_uptime_auto_defaulted: false,
            onionoo_route: OnionooRoute::ViaTor,
            route_queries_via_tor: true,
            use_onion_links: false,
            open_links_in_tor_browser: false,
            chart_event_mask: 0x3F,
            chart_event_targets: false,
            auto_heal_low_risk: false,
            diag_web_compare: false,
            diag_thresholds: DiagnosticsThresholds::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub socks_port: u16,
    pub http_tunnel_port: u16,
    pub control_port: u16,
    pub control_bind_loopback_only: bool,
    pub control_auth_mode: ControlAuthMode,
    /// Stored in `secrets.dat` (only when `control_password_fixed`); read from older
    /// settings files.
    #[serde(skip_serializing, deserialize_with = "de_zeroizing")]
    pub control_password: Zeroizing<String>,
    /// Keep one control port password (for external tools). Off: a new random password
    /// is made for every Tor start and never stored.
    pub control_password_fixed: bool,
    pub use_bridges: bool,
    /// Custom bridge lines; stored in `secrets.dat`.
    #[serde(skip_serializing)]
    pub bridges: Vec<String>,
    pub use_fallback_dirs: bool,
    pub fallback_dirs_source: FallbackDirSource,
    #[serde(default = "default_true")]
    pub exclude_unsuitable_fallback_dirs: bool,
    pub fallback_dirs: Vec<String>,
    pub reachable_addresses: String,
    pub proxy_type: String,
    pub proxy_address: String,
    /// Stored in `secrets.dat`.
    #[serde(skip_serializing)]
    pub proxy_username: String,
    #[serde(skip_serializing, deserialize_with = "de_zeroizing")]
    pub proxy_password: Zeroizing<String>,
    pub enforce_distinct_subnets: bool,
    pub strict_nodes: bool,
    pub max_circuit_dirtiness: u32,
    pub new_circuit_period: u32,
    #[serde(default)]
    pub auto_rotate_circuits: bool,
    #[serde(default = "default_auto_rotate_interval_secs")]
    pub auto_rotate_interval_secs: u32,
    pub socks_timeout: u32,
    pub circuit_build_timeout: u32,
    pub learn_circuit_build_timeout: bool,
    pub conflux_enabled: AutoBool,
    pub conflux_client_ux: ConfluxUx,
    pub connection_padding: AutoBool,
    pub reduced_connection_padding: bool,
    pub circuit_padding: bool,
    pub reduced_circuit_padding: bool,
    // Tor 0.4.5+ / 0.4.8+ / 0.4.9+ additions:
    pub client_use_ipv4: bool,
    pub client_use_ipv6: bool,
    pub client_prefer_ipv6_orport: AutoBool,
    pub dormant_client_timeout: Option<u32>,
    pub dormant_canceled_by_startup: bool,
    pub keepalive_period: Option<u32>,
    pub metrics_port: Option<u16>,
    pub metrics_port_policy: String,
    /// Starred custom bridges (`bridges::bridge_key`): always used, kept first in the
    /// list, never replaced automatically. Stored in `secrets.dat`.
    #[serde(skip_serializing)]
    pub pinned_bridges: Vec<String>,
    pub use_bridges_limit: bool,
    pub bridges_limit_max: u16,
    pub bridges_priority: BridgePriorityMode,
    pub exclude_unsuitable_bridges: bool,
    pub cache_new_bridges: bool,
    pub bridge_check_delay_secs: u16,
    pub bridge_max_dir_errors: u16,
    pub bridge_queue_size: u16,
    pub request_bridge_type: String,
    pub request_ipv6_bridges: bool,
    pub bridge_mode: BridgeMode,
    /// Built-in kind: obfs4, snowflake, meek, webtunnel or conjure.
    pub builtin_bridge_kind: String,
    pub moat_route: MoatRouteMode,
    /// Refresh the built-in bridges from Moat after Tor connects.
    pub moat_auto_update: bool,
    pub moat_update_days: u16,
    pub moat_meek_reflector: String,
    pub moat_meek_front: String,
    /// Country for recommended bridges (empty: decided by the server).
    pub moat_country: String,
    /// Connection assist: when Tor cannot connect, try the bridges Moat recommends.
    pub connect_assist: bool,
    pub connect_assist_timeout_secs: u16,
    // Tor 0.4.9+ advanced proxy, DNS, bandwidth, firewall & guard tuning:
    pub dns_port: u16,
    pub trans_port: u16,
    pub automap_hosts_on_resolve: bool,
    pub hardware_accel: bool,
    pub bandwidth_rate_kb: u32,
    pub bandwidth_burst_kb: u32,
    pub use_entry_guards: bool,
    pub num_primary_guards: u8,
    pub paths_needed_to_build_circuits: f32,
    // ---- SocksPort stream isolation & client privacy
    /// Separate circuits per local program (`app_isolation`): set at run time over
    /// the control port, never written to torrc.
    pub isolate_by_app: bool,
    pub socks_isolate_dest_addr: bool,
    pub socks_isolate_dest_port: bool,
    /// Tor default is on; when false `NoIsolateSOCKSAuth` is emitted.
    pub socks_isolate_socks_auth: bool,
    pub socks_keepalive_isolate_socks_auth: bool,
    pub safe_socks: bool,
    pub test_socks: bool,
    /// Comma separated ports/ranges; empty = tor default.
    pub warn_plaintext_ports: String,
    pub reject_plaintext_ports: String,
    /// Comma separated `accept|reject addr[/mask]` entries; empty = tor default.
    pub socks_policy: String,
    /// Emit `ClientOnly 1` in client mode (never act as a relay by accident).
    pub client_only: bool,
    /// 0 = tor default (32).
    pub max_client_circuits_pending: u16,
    /// 0 = tor default.
    pub num_entry_guards: u8,
    /// Days; 0 = tor default. Tor accepts 30..=1800.
    pub guard_lifetime_days: u16,
    pub dormant_on_first_startup: bool,
    pub dormant_timeout_enabled: bool,
    pub dormant_timeout_disabled_by_idle_streams: bool,
    /// `DisableNetwork 1`: start tor without making any network connections.
    pub disable_network: bool,
    // ---- more SocksPort flags
    /// Tor default on; false writes `NoIsolateClientAddr`.
    pub socks_isolate_client_addr: bool,
    pub socks_isolate_client_protocol: bool,
    pub socks_onion_mode: SocksOnionMode,
    pub socks_no_dns_request: bool,
    /// Tor default on; false writes `NoIPv4Traffic`.
    pub socks_ipv4_traffic: bool,
    pub socks_ipv6_traffic: bool,
    pub socks_prefer_ipv6: bool,
    pub socks_no_prefer_ipv6_automap: bool,
    pub socks_prefer_socks_no_auth: bool,
    pub socks_extended_errors: bool,
    // ---- Bridge cache queue & external bridges file
    pub bridges_source: BridgeSource,
    pub bridges_file_path: String,
    /// Never modify the external file (dedupe/exclusion only applied in memory).
    pub bridges_file_read_only: bool,
    pub bridges_file_format: BridgeFileFormat,
    pub bridges_file_line_ending: LineEnding,
}

fn default_auto_rotate_interval_secs() -> u32 {
    600
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            socks_port: 9050,
            http_tunnel_port: 9080,
            control_port: 9051,
            control_bind_loopback_only: true,
            control_auth_mode: ControlAuthMode::Cookie,
            control_password: Zeroizing::new(String::new()),
            control_password_fixed: false,
            use_bridges: false,
            bridges: Vec::new(),
            use_fallback_dirs: true,
            fallback_dirs_source: FallbackDirSource::BuiltIn,
            exclude_unsuitable_fallback_dirs: true,
            fallback_dirs: Vec::new(),
            reachable_addresses: String::new(),
            proxy_type: "None".to_string(),
            proxy_address: String::new(),
            proxy_username: String::new(),
            proxy_password: Zeroizing::new(String::new()),
            enforce_distinct_subnets: true,
            strict_nodes: false,
            max_circuit_dirtiness: 600,
            new_circuit_period: 30,
            auto_rotate_circuits: false,
            auto_rotate_interval_secs: 600,
            socks_timeout: 120,
            circuit_build_timeout: 60,
            learn_circuit_build_timeout: true,
            conflux_enabled: AutoBool::Auto,
            conflux_client_ux: ConfluxUx::Throughput,
            connection_padding: AutoBool::Auto,
            reduced_connection_padding: false,
            circuit_padding: true,
            reduced_circuit_padding: false,
            client_use_ipv4: true,
            client_use_ipv6: true,
            client_prefer_ipv6_orport: AutoBool::Auto,
            dormant_client_timeout: None,
            dormant_canceled_by_startup: false,
            keepalive_period: None,
            metrics_port: None,
            metrics_port_policy: "accept 127.0.0.1".to_string(),
            pinned_bridges: Vec::new(),
            use_bridges_limit: true,
            bridges_limit_max: 8,
            bridges_priority: BridgePriorityMode::Order,
            exclude_unsuitable_bridges: true,
            cache_new_bridges: true,
            bridge_check_delay_secs: 15,
            bridge_max_dir_errors: 3,
            bridge_queue_size: 128,
            isolate_by_app: false,
            socks_isolate_dest_addr: false,
            socks_isolate_dest_port: false,
            socks_isolate_socks_auth: true,
            socks_keepalive_isolate_socks_auth: false,
            safe_socks: false,
            test_socks: false,
            warn_plaintext_ports: String::new(),
            reject_plaintext_ports: String::new(),
            socks_policy: String::new(),
            client_only: true,
            max_client_circuits_pending: 0,
            num_entry_guards: 0,
            guard_lifetime_days: 0,
            dormant_on_first_startup: false,
            dormant_timeout_enabled: true,
            dormant_timeout_disabled_by_idle_streams: true,
            disable_network: false,
            socks_isolate_client_addr: true,
            socks_isolate_client_protocol: false,
            socks_onion_mode: SocksOnionMode::Allow,
            socks_no_dns_request: false,
            socks_ipv4_traffic: true,
            socks_ipv6_traffic: false,
            socks_prefer_ipv6: false,
            socks_no_prefer_ipv6_automap: false,
            socks_prefer_socks_no_auth: false,
            socks_extended_errors: true,
            bridges_source: BridgeSource::Inline,
            bridges_file_path: String::new(),
            bridges_file_read_only: false,
            bridges_file_format: BridgeFileFormat::Plain,
            bridges_file_line_ending: LineEnding::CrLf,
            request_bridge_type: "obfs4".to_string(),
            request_ipv6_bridges: false,
            bridge_mode: BridgeMode::BuiltIn,
            builtin_bridge_kind: "obfs4".to_string(),
            moat_route: MoatRouteMode::Auto,
            moat_auto_update: true,
            moat_update_days: 7,
            moat_meek_reflector: crate::moat::DEFAULT_MEEK_REFLECTOR.to_string(),
            moat_meek_front: crate::moat::DEFAULT_MEEK_FRONT.to_string(),
            moat_country: String::new(),
            connect_assist: true,
            connect_assist_timeout_secs: 90,
            dns_port: 0,
            trans_port: 0,
            automap_hosts_on_resolve: false,
            hardware_accel: true,
            bandwidth_rate_kb: 0,
            bandwidth_burst_kb: 0,
            use_entry_guards: true,
            num_primary_guards: 0,
            paths_needed_to_build_circuits: 0.0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterConfig {
    /// Countries pinned to the tray / dashboard quick exit switcher.
    pub favorite_countries: Vec<String>,
    pub hide_unused_countries: bool,
    pub exclude_bridges_when_counting: bool,
    /// The country table shows each country's weight and guard / middle / exit
    /// probabilities (needs the Onionoo relay data).
    pub show_country_weights: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Effective mode written to torrc (`None` while the server switch is off).
    pub mode: ServerMode,
    /// Server type picked in the UI; becomes `mode` when the server switch is on.
    pub preferred_mode: ServerMode,
    pub nickname: String,
    pub contact_info: String,
    pub address: String,
    pub or_port: u16,
    pub transport_port: u16,
    pub bridge_transport: String,
    pub bridge_distribution: String,
    pub relay_bandwidth_rate_kb: u32,
    pub relay_bandwidth_burst_kb: u32,
    pub max_advertised_bandwidth_kb: u32,
    pub my_family: String,
    pub ipv6_exit: bool,
    pub reduced_exit_policy: bool,
    pub exit_policy_mode: ExitPolicyMode,
    /// The recommended exit policy has been preset once (see `preset_exit_policy`).
    /// Missing in older settings, so it reads as false there (new installs: true).
    #[serde(default)]
    pub exit_policy_preset: bool,
    pub custom_exit_policy: String,
    pub publish_server_descriptor: bool,
    pub assume_reachable: bool,
    pub enable_upnp: bool,
    pub num_cpus: u8,
    // Tor 0.4.9+ DoS Defenses:
    pub dos_circuit_creation_enabled: AutoBool,
    pub dos_connection_enabled: AutoBool,
    pub dos_stream_creation_enabled: AutoBool,
    pub dos_begin_dir_rate_enabled: bool,
    pub dos_begin_dir_rate: u32,
    pub dos_begin_dir_burst: u32,
    pub dos_begin_dir_defense_type: DosDefenseType,
    pub dir_cache: bool,
    pub hs_dir_stats: bool,
    pub dir_req_stats: bool,
    pub listen_ipv6: bool,
    pub server_transport_options: String,
    pub max_mem_in_queues_mb: u32,
    // ---- Accounting / identity / policy
    /// GBytes per accounting period; 0 = accounting disabled.
    pub accounting_max_gb: u32,
    pub accounting_rule: AccountingRule,
    /// e.g. `month 1 00:00`, `week 1 00:00`, `day 00:00`; empty = tor default.
    pub accounting_start: String,
    /// Happy Families (Tor 0.4.9+): family key id, or `*` to use every key in KeyDirectory.
    pub family_id: String,
    pub exit_policy_reject_private: bool,
    pub exit_policy_reject_local_interfaces: bool,
    pub reevaluate_exit_policy: bool,
    pub address_disable_ipv6: bool,
    pub assume_reachable_ipv6: AutoBool,
    pub outbound_bind_address: String,
    pub outbound_bind_address_or: String,
    pub outbound_bind_address_exit: String,
    pub outbound_bind_address_pt: String,
    /// Minutes; None = tor default (6 h), Some(0) = disabled, otherwise >= 30.
    pub heartbeat_period_min: Option<u32>,
    pub offline_master_key: bool,
    /// Days; 0 = tor default.
    pub signing_key_lifetime_days: u16,
    pub overload_statistics: bool,
    pub extra_info_statistics: bool,
    // ---- DoS fine tuning (None = consensus / tor default)
    pub dos_circuit_creation_rate: Option<u32>,
    pub dos_circuit_creation_burst: Option<u32>,
    pub dos_circuit_creation_min_connections: Option<u32>,
    pub dos_circuit_creation_defense_type: Option<u8>,
    pub dos_circuit_creation_defense_time_period_secs: Option<u32>,
    pub dos_connection_max_concurrent_count: Option<u32>,
    pub dos_connection_defense_type: Option<u8>,
    pub dos_connection_connect_rate: Option<u32>,
    pub dos_connection_connect_burst: Option<u32>,
    pub dos_connection_connect_defense_time_period_secs: Option<u32>,
    pub dos_stream_creation_rate: Option<u32>,
    pub dos_stream_creation_burst: Option<u32>,
    pub dos_stream_creation_defense_type: Option<u8>,
    pub dos_refuse_single_hop_client_rendezvous: AutoBool,
    // ---- exit DNS resolver
    /// resolv.conf-format file; empty = system resolver.
    pub server_dns_resolv_conf_file: String,
    pub server_dns_search_domains: bool,
    pub server_dns_detect_hijacking: bool,
    /// Comma separated hostnames; empty = tor default.
    pub server_dns_test_addresses: String,
    pub server_dns_allow_non_rfc953_hostnames: bool,
    pub server_dns_allow_broken_config: bool,
    pub server_dns_randomize_case: bool,
    // ---- shutdown / queueing
    /// Seconds; None = tor default (30).
    pub shutdown_wait_length_secs: Option<u32>,
    /// Milliseconds; None = tor default (1750).
    pub max_onion_queue_delay_ms: Option<u32>,
    // ---- extra statistics (tor defaults in comments)
    pub cell_statistics: bool,               // 0
    pub conn_direction_statistics: bool,     // 0
    pub entry_statistics: bool,              // 0
    pub exit_port_statistics: bool,          // 0
    pub padding_statistics: bool,            // 1
    pub bridge_record_usage_by_country: bool, // 1
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            mode: ServerMode::None,
            preferred_mode: ServerMode::Relay,
            nickname: "TorControlPanelRs".to_string(),
            contact_info: String::new(),
            address: String::new(),
            or_port: 9001,
            transport_port: 9002,
            bridge_transport: "none".to_string(),
            bridge_distribution: "settings".to_string(),
            relay_bandwidth_rate_kb: 0,
            relay_bandwidth_burst_kb: 0,
            max_advertised_bandwidth_kb: 0,
            my_family: String::new(),
            ipv6_exit: false,
            reduced_exit_policy: true,
            exit_policy_mode: ExitPolicyMode::Reduced,
            exit_policy_preset: true,
            custom_exit_policy: "accept *:80,accept *:443,reject *:*".to_string(),
            publish_server_descriptor: true,
            assume_reachable: false,
            enable_upnp: false,
            num_cpus: 0,
            dos_circuit_creation_enabled: AutoBool::Auto,
            dos_connection_enabled: AutoBool::Auto,
            dos_stream_creation_enabled: AutoBool::Auto,
            dos_begin_dir_rate_enabled: true,
            dos_begin_dir_rate: 10,
            dos_begin_dir_burst: 60,
            dos_begin_dir_defense_type: DosDefenseType::CloseCircuit,
            dir_cache: true,
            hs_dir_stats: true,
            dir_req_stats: true,
            listen_ipv6: false,
            server_transport_options: String::new(),
            max_mem_in_queues_mb: 0,
            accounting_max_gb: 0,
            accounting_rule: AccountingRule::Sum,
            accounting_start: String::new(),
            family_id: String::new(),
            exit_policy_reject_private: true,
            exit_policy_reject_local_interfaces: false,
            reevaluate_exit_policy: false,
            address_disable_ipv6: false,
            assume_reachable_ipv6: AutoBool::Auto,
            outbound_bind_address: String::new(),
            outbound_bind_address_or: String::new(),
            outbound_bind_address_exit: String::new(),
            outbound_bind_address_pt: String::new(),
            heartbeat_period_min: None,
            offline_master_key: false,
            signing_key_lifetime_days: 0,
            overload_statistics: true,
            extra_info_statistics: true,
            dos_circuit_creation_rate: None,
            dos_circuit_creation_burst: None,
            dos_circuit_creation_min_connections: None,
            dos_circuit_creation_defense_type: None,
            dos_circuit_creation_defense_time_period_secs: None,
            dos_connection_max_concurrent_count: None,
            dos_connection_defense_type: None,
            dos_connection_connect_rate: None,
            dos_connection_connect_burst: None,
            dos_connection_connect_defense_time_period_secs: None,
            dos_stream_creation_rate: None,
            dos_stream_creation_burst: None,
            dos_stream_creation_defense_type: None,
            dos_refuse_single_hop_client_rendezvous: AutoBool::Auto,
            server_dns_resolv_conf_file: String::new(),
            server_dns_search_domains: false,
            server_dns_detect_hijacking: true,
            server_dns_test_addresses: String::new(),
            server_dns_allow_non_rfc953_hostnames: false,
            server_dns_allow_broken_config: true,
            server_dns_randomize_case: true,
            shutdown_wait_length_secs: None,
            max_onion_queue_delay_ms: None,
            cell_statistics: false,
            conn_direction_statistics: false,
            entry_statistics: false,
            exit_port_statistics: false,
            padding_statistics: true,
            bridge_record_usage_by_country: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HiddenServiceEntry {
    pub enabled: bool,
    pub name: String,
    pub dir: String,
    pub ports: Vec<String>,
    pub num_intro_points: u8,
    pub max_streams: u32,
    // Tor 0.4.8+ Onion Service PoW Defenses:
    pub pow_defenses_enabled: bool,
    pub pow_queue_rate: Option<u32>,
    pub pow_queue_burst: Option<u32>,
    // Tor 0.4.9+ Intro DoS & advanced v3 options:
    pub enable_intro_dos_defense: bool,
    pub intro_dos_rate_per_sec: Option<u32>,
    pub intro_dos_burst_per_sec: Option<u32>,
    pub allow_unknown_ports: bool,
    pub max_streams_close_circuit: bool,
    pub export_circuit_id: String,
    /// `HiddenServiceOnionBalanceInstance 1` (backend instance behind OnionBalance).
    pub onion_balance_instance: bool,
    /// Clients allowed to reach the service (empty: anyone with the address).
    /// Public keys only; the clients keep their private keys.
    #[serde(default)]
    pub authorized_clients: Vec<HsAuthorizedClient>,
}

/// One client of an onion service with client authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct HsAuthorizedClient {
    pub name: String,
    /// x25519 public key, base32 (52 characters).
    pub public_key: String,
}

impl HiddenServiceEntry {
    /// The service's `HiddenServiceDir`.
    pub fn resolved_dir(&self, data_dir: &std::path::Path) -> std::path::PathBuf {
        if self.dir.trim().is_empty() {
            data_dir.join("hidden_services").join(&self.name)
        } else {
            std::path::PathBuf::from(&self.dir)
        }
    }
}

impl Default for HiddenServiceEntry {
    fn default() -> Self {
        Self {
            enabled: true,
            name: "service1".to_string(),
            dir: String::new(),
            ports: vec!["80 127.0.0.1:8080".to_string()],
            num_intro_points: 3,
            max_streams: 0,
            pow_defenses_enabled: true,
            pow_queue_rate: Some(25),
            pow_queue_burst: Some(250),
            enable_intro_dos_defense: true,
            intro_dos_rate_per_sec: Some(25),
            intro_dos_burst_per_sec: Some(200),
            allow_unknown_ports: false,
            max_streams_close_circuit: false,
            export_circuit_id: String::new(),
            onion_balance_instance: false,
            authorized_clients: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HiddenServicesConfig {
    pub services: Vec<HiddenServiceEntry>,
    /// `PublishHidServDescriptors` (0 = run services without publishing descriptors).
    pub publish_descriptors: bool,
}

impl Default for HiddenServicesConfig {
    fn default() -> Self {
        Self {
            services: Vec::new(),
            publish_descriptors: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ListsConfig {
    #[serde(default = "default_true")]
    pub use_entry_nodes: bool,
    pub entry_nodes: Vec<String>,
    #[serde(default = "default_true")]
    pub use_middle_nodes: bool,
    pub middle_nodes: Vec<String>,
    #[serde(default = "default_true")]
    pub use_exit_nodes: bool,
    pub exit_nodes: Vec<String>,
    #[serde(default = "default_true")]
    pub use_exclude_nodes: bool,
    pub exclude_nodes: Vec<String>,
    pub vanguards_lite_enabled: bool,
    pub hs_layer2_nodes: Vec<String>,
    pub hs_layer3_nodes: Vec<String>,
    #[serde(default = "default_true")]
    pub use_track_host_exits: bool,
    pub track_host_exits: Vec<String>,
    pub track_host_exits_expire: u32,
    #[serde(default = "default_true")]
    pub use_exclude_exit_nodes: bool,
    /// `ExcludeExitNodes` entries ({cc}, $fingerprint, IP/CIDR, nickname).
    pub exclude_exit_nodes: Vec<String>,
    pub geoip_exclude_unknown: AutoBool,
    #[serde(default = "default_true")]
    pub use_map_address: bool,
    /// `MapAddress` entries, each `old-address new-address`.
    pub map_address: Vec<String>,
    /// Comma separated ports; empty = tor default.
    pub long_lived_ports: String,
    /// Which list entries were put there by the recommender (see [`RecommendState`]).
    pub recommend: RecommendState,
}

/// Bookkeeping that lets recommendation updates replace only their own entries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RecommendState {
    /// Entries in `entry_nodes` that the recommender added.
    pub entry: Vec<String>,
    /// Entries in `middle_nodes` that the recommender added.
    pub middle: Vec<String>,
    /// Entries in `exit_nodes` that the recommender added.
    pub exit: Vec<String>,
    /// Recommended relays the user removed by hand; never added back automatically.
    pub dismissed: Vec<String>,
    /// Unix time of the last recommendation update (0 = never).
    pub last_update_unix: u64,
}

/// One of the three role lists the recommender can fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    Entry,
    Middle,
    Exit,
}

/// Result of [`ListsConfig::apply_recommendation`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecommendApplyStats {
    pub added: usize,
    pub removed: usize,
    pub newly_dismissed: usize,
}

fn node_key(entry: &str) -> String {
    entry.trim().trim_start_matches('$').to_ascii_uppercase()
}

impl ListsConfig {
    fn role_lists(&mut self, role: NodeRole) -> (&mut Vec<String>, &mut Vec<String>) {
        match role {
            NodeRole::Entry => (&mut self.entry_nodes, &mut self.recommend.entry),
            NodeRole::Middle => (&mut self.middle_nodes, &mut self.recommend.middle),
            NodeRole::Exit => (&mut self.exit_nodes, &mut self.recommend.exit),
        }
    }

    /// The `{cc}` country codes (lower case) in a role list.
    pub fn countries_in(list: &[String]) -> Vec<String> {
        list.iter()
            .filter_map(|e| {
                let t = e.trim();
                t.strip_prefix('{')
                    .and_then(|x| x.strip_suffix('}'))
                    .map(|cc| cc.trim().to_ascii_lowercase())
            })
            .filter(|cc| cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()))
            .collect()
    }

    /// Records recommended entries the user removed by hand since the last update as
    /// dismissed, and forgets ownership of entries that are gone. Returns the number of
    /// newly dismissed entries.
    pub fn sync_recommend_ownership(&mut self) -> usize {
        let mut newly = Vec::new();
        for role in [NodeRole::Entry, NodeRole::Middle, NodeRole::Exit] {
            let (list, owned) = self.role_lists(role);
            let present: std::collections::HashSet<String> = list.iter().map(|e| node_key(e)).collect();
            owned.retain(|o| {
                if present.contains(&node_key(o)) {
                    true
                } else {
                    newly.push(node_key(o));
                    false
                }
            });
        }
        let mut n = 0;
        for k in newly {
            if !self.recommend.dismissed.iter().any(|d| node_key(d) == k) {
                self.recommend.dismissed.push(k);
                n += 1;
            }
        }
        n
    }

    /// Replaces the recommender's own entries in a role list with `picks`.
    ///
    /// Entries the user added by hand are never touched, entries the user removed by
    /// hand (dismissed) are never re-added, and a pick that already exists as a manual
    /// entry stays manual.
    pub fn apply_recommendation(&mut self, role: NodeRole, picks: &[String]) -> RecommendApplyStats {
        let mut stats = RecommendApplyStats {
            newly_dismissed: self.sync_recommend_ownership(),
            ..Default::default()
        };
        let dismissed: std::collections::HashSet<String> =
            self.recommend.dismissed.iter().map(|d| node_key(d)).collect();
        let (list, owned) = self.role_lists(role);
        let owned_keys: std::collections::HashSet<String> = owned.iter().map(|o| node_key(o)).collect();
        let before = list.len();
        list.retain(|e| !owned_keys.contains(&node_key(e)));
        stats.removed = before - list.len();
        owned.clear();
        for p in picks {
            let k = node_key(p);
            if k.is_empty() || dismissed.contains(&k) || list.iter().any(|e| node_key(e) == k) {
                continue;
            }
            list.push(p.trim().to_string());
            owned.push(p.trim().to_string());
            stats.added += 1;
        }
        // Report net change against the previous recommender entries.
        let still = owned.iter().filter(|o| owned_keys.contains(&node_key(o))).count();
        stats.removed -= still;
        stats.added -= still;
        stats
    }

    /// Empties a role list (including its recommender bookkeeping, without dismissing).
    pub fn clear_role(&mut self, role: NodeRole) {
        let (list, owned) = self.role_lists(role);
        list.clear();
        owned.clear();
    }

    /// Forgets every dismissed recommendation so updates may add them again.
    pub fn reset_dismissed_recommendations(&mut self) {
        self.recommend.dismissed.clear();
    }
}

impl Default for ListsConfig {
    fn default() -> Self {
        Self {
            use_entry_nodes: true,
            entry_nodes: Vec::new(),
            use_middle_nodes: true,
            middle_nodes: Vec::new(),
            use_exit_nodes: true,
            exit_nodes: Vec::new(),
            use_exclude_nodes: true,
            exclude_nodes: Vec::new(),
            vanguards_lite_enabled: true,
            hs_layer2_nodes: Vec::new(),
            hs_layer3_nodes: Vec::new(),
            use_track_host_exits: true,
            track_host_exits: Vec::new(),
            track_host_exits_expire: 0,
            use_exclude_exit_nodes: true,
            exclude_exit_nodes: Vec::new(),
            geoip_exclude_unknown: AutoBool::Auto,
            use_map_address: true,
            map_address: Vec::new(),
            long_lived_ports: String::new(),
            recommend: RecommendState::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    pub enable_detect_alive: bool,
    pub enable_ping_measure: bool,
    pub port_timeout_ms: u64,
    pub port_attempts: u8,
    pub ping_timeout_ms: u64,
    pub ping_attempts: u8,
    pub attempt_delay_ms: u64,
    pub max_threads: usize,
    pub portion_delay_ms: u64,
    pub portion_size: usize,
    pub auto_scan_new_nodes: bool,
    pub auto_select_after_scan: String,
    pub scan_target_mode: String,
    pub full_scan_interval_hours: u16,
    pub partial_scan_interval_hours: u16,
    pub partial_scan_count: u16,
    pub auto_select_min_weight_kb: u32,
    pub auto_select_max_ping_ms: u32,
    pub auto_select_count: usize,
    /// Pick this share (%) of the qualifying relays per role, at least
    /// `auto_select_count`; 0 = always exactly `auto_select_count`.
    pub auto_select_percent: u8,
    pub auto_select_priority: AutoSelectPriority,
    pub auto_select_stable_only: bool,
    pub auto_select_filter_countries_only: bool,
    pub auto_select_unique_only: bool,
    pub auto_select_with_ping_only: bool,
    pub auto_select_middle_without_dir: bool,
    pub auto_select_conflux_only: bool,
    pub safe_group_min_version: String,
    pub safe_group_min_uptime_pct: u8,
    /// Picks skip relays whose AS holds at least this share (%) of the network's
    /// consensus weight; 0 = off.
    pub safe_group_max_as_weight_pct: f32,
    /// Relays page shows only recommended relays (true) or the full consensus (false).
    pub relay_list_group_mode: bool,
    /// Relays page grouping: "none", "country", "subnet", "role" or "as".
    pub relay_list_group_by: String,
    /// Groups start collapsed; `relay_list_group_toggled` lists the groups opened (or,
    /// when not collapsed, closed) by hand.
    pub relay_list_groups_collapsed: bool,
    pub relay_list_group_toggled: Vec<String>,
    pub recommend_update: RecommendUpdateMode,
    /// Minimum hours between automatic recommendation updates.
    pub recommend_update_interval_hours: u16,
    /// Allow direct TCP scans of relays while bridges are in use (reveals Tor use).
    pub allow_scan_with_bridges: bool,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            enable_detect_alive: true,
            enable_ping_measure: true,
            port_timeout_ms: 2500,
            port_attempts: 1,
            ping_timeout_ms: 2000,
            ping_attempts: 2,
            attempt_delay_ms: 100,
            max_threads: 32,
            portion_delay_ms: 200,
            portion_size: 128,
            auto_scan_new_nodes: false,
            auto_select_after_scan: "disabled".to_string(),
            scan_target_mode: "auto".to_string(),
            full_scan_interval_hours: 72,
            partial_scan_interval_hours: 12,
            partial_scan_count: 6,
            auto_select_min_weight_kb: 1000,
            auto_select_max_ping_ms: 800,
            auto_select_count: 10,
            auto_select_percent: 20,
            auto_select_priority: AutoSelectPriority::Balanced,
            auto_select_stable_only: true,
            auto_select_filter_countries_only: false,
            auto_select_unique_only: true,
            auto_select_with_ping_only: false,
            auto_select_middle_without_dir: false,
            auto_select_conflux_only: false,
            safe_group_min_version: "0.4.8.0".to_string(),
            safe_group_min_uptime_pct: 85,
            safe_group_max_as_weight_pct: 0.0,
            relay_list_group_mode: true,
            relay_list_group_by: "none".to_string(),
            relay_list_groups_collapsed: false,
            relay_list_group_toggled: Vec::new(),
            recommend_update: RecommendUpdateMode::Manual,
            recommend_update_interval_hours: 6,
            allow_scan_with_bridges: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterTemplate {
    pub name: String,
    pub entry_nodes: Vec<String>,
    pub middle_nodes: Vec<String>,
    pub exit_nodes: Vec<String>,
    pub exclude_nodes: Vec<String>,
}

impl FilterTemplate {
    /// Snapshot of the current node lists.
    pub fn from_lists(name: &str, lists: &ListsConfig) -> Self {
        Self {
            name: name.to_string(),
            entry_nodes: lists.entry_nodes.clone(),
            middle_nodes: lists.middle_nodes.clone(),
            exit_nodes: lists.exit_nodes.clone(),
            exclude_nodes: lists.exclude_nodes.clone(),
        }
    }

    /// Replaces the node lists with this template.
    pub fn apply_to(&self, lists: &mut ListsConfig) {
        lists.entry_nodes = self.entry_nodes.clone();
        lists.middle_nodes = self.middle_nodes.clone();
        lists.exit_nodes = self.exit_nodes.clone();
        lists.exclude_nodes = self.exclude_nodes.clone();
        lists.recommend.entry.clear();
        lists.recommend.middle.clear();
        lists.recommend.exit.clear();
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterTemplateStore {
    pub templates: Vec<FilterTemplate>,
}

impl FilterTemplateStore {
    pub fn load_or_default(path: &Path) -> Self {
        if !path.exists() {
            return Self::default();
        }
        fs::read_to_string(path)
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let serialized = toml::to_string_pretty(self)?;
        let tmp_path = path.with_extension("toml.tmp");
        fs::write(&tmp_path, serialized)?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportEntry {
    pub enabled: bool,
    pub protocols: String,
    pub executable: String,
    pub role: String,
    pub state_mode: String,
    pub use_args: bool,
    pub args: String,
    pub server_options: String,
}

impl Default for TransportEntry {
    fn default() -> Self {
        Self {
            enabled: true,
            protocols: "obfs4".to_string(),
            executable: "lyrebird.exe".to_string(),
            role: "both".to_string(),
            state_mode: "auto".to_string(),
            use_args: false,
            args: String::new(),
            server_options: "iat-mode=0".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportsConfig {
    pub entries: Vec<TransportEntry>,
}

impl Default for TransportsConfig {
    fn default() -> Self {
        Self {
            entries: vec![
                TransportEntry {
                    enabled: true,
                    protocols: "snowflake".to_string(),
                    executable: "snowflake-client.exe".to_string(),
                    role: "client".to_string(),
                    state_mode: "auto".to_string(),
                    use_args: false,
                    args: "-log snowflake.log -log-to-state-dir -unsafe-logging".to_string(),
                    server_options: String::new(),
                },
                TransportEntry {
                    enabled: true,
                    protocols: "meek_lite".to_string(),
                    executable: "lyrebird.exe".to_string(),
                    role: "client".to_string(),
                    state_mode: "auto".to_string(),
                    use_args: false,
                    args: "-enableLogging -logLevel DEBUG -unsafeLogging".to_string(),
                    server_options: String::new(),
                },
                TransportEntry {
                    enabled: true,
                    protocols: "obfs4".to_string(),
                    executable: "lyrebird.exe".to_string(),
                    role: "both".to_string(),
                    state_mode: "auto".to_string(),
                    use_args: false,
                    args: String::new(),
                    server_options: "iat-mode=0".to_string(),
                },
                TransportEntry {
                    enabled: true,
                    protocols: "webtunnel".to_string(),
                    executable: "webtunnel-client.exe".to_string(),
                    role: "client".to_string(),
                    state_mode: "auto".to_string(),
                    use_args: false,
                    args: String::new(),
                    server_options: String::new(),
                },
                TransportEntry {
                    enabled: true,
                    protocols: "conjure".to_string(),
                    executable: "conjure-client.exe".to_string(),
                    role: "client".to_string(),
                    state_mode: "auto".to_string(),
                    use_args: false,
                    args: String::new(),
                    server_options: String::new(),
                },
            ],
        }
    }
}

impl AppConfig {
    /// Zero-trust sanitization: strips control/newline injection chars and clamps numeric bounds.
    pub fn sanitize(&mut self) {
        if !TRANS_PORT_SUPPORTED {
            // Windows builds of tor have no transparent proxy support.
            self.network.trans_port = 0;
        }
        if !BOOK_LOCK_MINUTES.contains(&self.book_lock_minutes) {
            self.book_lock_minutes = 10;
        }
        if ![6, 12, 24].contains(&self.general.onionoo_update_hours) {
            self.general.onionoo_update_hours = 12;
        }
        if ![3, 7, 14, 30].contains(&self.general.onionoo_full_days) {
            self.general.onionoo_full_days = 7;
        }
        // Node lists are in use exactly while they have entries (the switches in the
        // UI only show this state).
        let l = &mut self.lists;
        l.use_entry_nodes = !l.entry_nodes.is_empty();
        l.use_middle_nodes = !l.middle_nodes.is_empty();
        l.use_exit_nodes = !l.exit_nodes.is_empty();
        l.use_exclude_nodes = !l.exclude_nodes.is_empty();
        l.use_exclude_exit_nodes = !l.exclude_exit_nodes.is_empty();
        for b in &mut self.bookmarks {
            for (f, max) in [
                (&mut b.name, 120usize),
                (&mut b.address, 2048),
                (&mut b.note, 1000),
                (&mut b.onion, 2048),
                (&mut b.group, 60),
            ] {
                f.retain(|c| !c.is_control() || c == '\n');
                *f = f.trim().chars().take(max).collect();
            }
            b.address.retain(|c| !c.is_whitespace());
            b.onion.retain(|c| !c.is_whitespace());
            // Only web addresses are kept: other schemes would reach Windows protocol
            // handlers (file:, smb:, ms-msdt: …) when the entry is opened.
            if crate::favicon::open_url(&b.address).is_none() {
                b.address.clear();
            }
            if !b.onion.is_empty()
                && !crate::favicon::open_url(&b.onion)
                    .and_then(|u| crate::favicon::host_of(&u))
                    .is_some_and(|h| crate::favicon::is_onion(&h))
            {
                b.onion.clear();
            }
            b.exit_country = b.exit_country.trim().to_ascii_lowercase();
            if !(b.exit_country.len() == 2 && b.exit_country.chars().all(|c| c.is_ascii_lowercase())) {
                b.exit_country.clear();
            }
        }
        self.bookmarks.retain(|b| !b.address.is_empty() || !b.onion.is_empty());
        {
            let n = &mut self.network;
            if !crate::moat::BUILTIN_KINDS.contains(&n.builtin_bridge_kind.as_str()) {
                n.builtin_bridge_kind = "obfs4".to_string();
            }
            n.moat_update_days = n.moat_update_days.clamp(1, 90);
            n.connect_assist_timeout_secs = n.connect_assist_timeout_secs.clamp(30, 600);
            if n.moat_meek_reflector.trim().is_empty() {
                n.moat_meek_reflector = crate::moat::DEFAULT_MEEK_REFLECTOR.to_string();
            }
            if n.moat_meek_front.trim().is_empty() {
                n.moat_meek_front = crate::moat::DEFAULT_MEEK_FRONT.to_string();
            }
            n.moat_country = n.moat_country.trim().to_ascii_lowercase();
            if !(n.moat_country.is_empty() || (n.moat_country.len() == 2 && n.moat_country.chars().all(|c| c.is_ascii_lowercase()))) {
                n.moat_country.clear();
            }
        }
        self.config_version = CONFIG_VERSION;
        let cc_ok = |c: &String| c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic());
        for v in [
            &mut self.strategy.custom_entry,
            &mut self.strategy.custom_exit,
            &mut self.strategy.custom_middle,
            &mut self.strategy.exclude_countries,
        ] {
            v.retain(cc_ok);
            for c in v.iter_mut() {
                c.make_ascii_lowercase();
            }
            v.sort();
            v.dedup();
        }
        if self.server.mode != ServerMode::None {
            self.server.preferred_mode = self.server.mode;
        } else if self.server.preferred_mode == ServerMode::None {
            self.server.preferred_mode = ServerMode::Relay;
        }
        if self.general.check_tor_updates_on_start {
            self.general.check_tor_updates_on_connect = true;
        }
        self.general.language = strip_dangerous_chars(&self.general.language);
        self.general.log_level = match self.general.log_level.as_str() {
            "err" | "warn" | "notice" | "info" | "debug" => self.general.log_level.clone(),
            _ => "notice".to_string(),
        };
        self.general.max_log_lines = self.general.max_log_lines.clamp(100, 50_000);
        self.general.scanner_concurrency = self.general.scanner_concurrency.clamp(1, 256);
        self.general.scanner_timeout_ms = self.general.scanner_timeout_ms.clamp(200, 30_000);

        if self.network.socks_port == 0 {
            self.network.socks_port = 9050;
        }
        if self.network.control_port == 0 {
            self.network.control_port = 9051;
        }
        self.network.max_circuit_dirtiness = self.network.max_circuit_dirtiness.clamp(10, 86_400);
        self.network.new_circuit_period = self.network.new_circuit_period.clamp(10, 86_400);
        self.network.auto_rotate_interval_secs = self.network.auto_rotate_interval_secs.clamp(10, 86_400);
        self.network.socks_timeout = self.network.socks_timeout.clamp(5, 3600);
        self.network.circuit_build_timeout = self.network.circuit_build_timeout.clamp(5, 3600);
        self.network.bridges.retain_mut(|b| {
            if let Ok(clean) = validate_torrc_value(b) {
                *b = clean;
                !b.is_empty()
            } else {
                false
            }
        });
        self.network.fallback_dirs.retain_mut(|f| {
            if let Ok(clean) = validate_torrc_value(f) {
                *f = clean;
                !f.is_empty()
            } else {
                false
            }
        });
        self.network.metrics_port_policy =
            strip_dangerous_chars(&self.network.metrics_port_policy);

        self.server.nickname = strip_dangerous_chars(&self.server.nickname)
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(19)
            .collect();
        self.server.dos_begin_dir_rate = self.server.dos_begin_dir_rate.clamp(1, 10_000);
        self.server.dos_begin_dir_burst = self.server.dos_begin_dir_burst.clamp(1, 50_000);

        // ---- advanced client / relay options
        let clean = |v: &mut String| *v = strip_dangerous_chars(v).trim().to_string();
        clean(&mut self.network.warn_plaintext_ports);
        self.general.notifications.security_warning_repeat_minutes =
            self.general.notifications.security_warning_repeat_minutes.clamp(1, 1440);
        clean(&mut self.network.reject_plaintext_ports);
        clean(&mut self.network.socks_policy);
        clean(&mut self.network.bridges_file_path);
        clean(&mut self.lists.long_lived_ports);
        clean(&mut self.server.accounting_start);
        clean(&mut self.server.family_id);
        clean(&mut self.server.outbound_bind_address);
        clean(&mut self.server.outbound_bind_address_or);
        clean(&mut self.server.outbound_bind_address_exit);
        clean(&mut self.server.outbound_bind_address_pt);
        clean(&mut self.server.server_dns_resolv_conf_file);
        clean(&mut self.server.server_dns_test_addresses);
        if let Some(v) = self.server.max_onion_queue_delay_ms.as_mut() {
            *v = (*v).clamp(1, 60_000);
        }
        if let Some(v) = self.server.shutdown_wait_length_secs.as_mut() {
            *v = (*v).min(3600);
        }
        self.network.max_client_circuits_pending = self.network.max_client_circuits_pending.min(1024);
        self.network.num_entry_guards = self.network.num_entry_guards.min(16);
        if self.network.guard_lifetime_days != 0 {
            self.network.guard_lifetime_days = self.network.guard_lifetime_days.clamp(30, 1800);
        }
        self.network.bridge_queue_size = self.network.bridge_queue_size.clamp(1, 4096);
        self.scanner.recommend_update_interval_hours =
            self.scanner.recommend_update_interval_hours.clamp(1, 168);
        self.lists.recommend.dismissed.truncate(4096);
        for list in [&mut self.lists.exclude_exit_nodes, &mut self.lists.map_address] {
            list.retain_mut(|x| match validate_torrc_value(x) {
                Ok(c) => {
                    *x = c;
                    !x.is_empty()
                }
                Err(_) => false,
            });
        }
        for dt in [
            &mut self.server.dos_circuit_creation_defense_type,
            &mut self.server.dos_connection_defense_type,
        ] {
            if !matches!(*dt, None | Some(1) | Some(2)) {
                *dt = None;
            }
        }
        // Stream mitigation additionally supports 3 = close the circuit.
        if !matches!(self.server.dos_stream_creation_defense_type, None | Some(1..=3)) {
            self.server.dos_stream_creation_defense_type = None;
        }
        // HeartbeatPeriod: 0 disables, otherwise tor requires at least 30 minutes.
        if let Some(m) = self.server.heartbeat_period_min.as_mut() {
            if *m != 0 {
                *m = (*m).clamp(30, 7 * 24 * 60);
            }
        }

        for hs in &mut self.hidden_services.services {
            hs.name = strip_dangerous_chars(&hs.name);
            hs.dir = strip_dangerous_chars(&hs.dir);
            hs.num_intro_points = hs.num_intro_points.clamp(3, 20);
            hs.ports.retain_mut(|p| {
                if let Ok(clean) = validate_torrc_value(p) {
                    *p = clean;
                    !p.is_empty()
                } else {
                    false
                }
            });
        }
    }

    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            let mut cfg = Self::default();
            cfg.secrets_status = crate::secrets::load_into(&mut cfg, path);
            cfg.sanitize();
            return Ok(cfg);
        }
        let content = String::from_utf8(crate::secrets::read_patiently(path)?)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut cfg: Self = toml::from_str(&content)?;
        cfg.secrets_status = crate::secrets::load_into(&mut cfg, path);
        cfg.sanitize();
        Ok(cfg)
    }

    /// Loads the settings; a file that cannot be read (damaged, or written by a newer
    /// version) is kept as `settings.toml.broken` and the defaults are used, while
    /// `secrets.dat` is still read so the address book, bridges and keys survive.
    /// Returns the reason when the file was set aside.
    pub fn load_resilient(path: &Path) -> (Self, Option<String>) {
        match Self::load_or_default(path) {
            Ok(cfg) => (cfg, None),
            Err(e) => {
                let kept = path.with_extension("toml.broken");
                let copied = fs::copy(path, &kept).is_ok();
                let mut cfg = Self { settings_unsaved_copy: !copied, ..Self::default() };
                cfg.secrets_status = crate::secrets::load_into(&mut cfg, path);
                cfg.sanitize();
                (cfg, Some(e.to_string()))
            }
        }
    }

    /// Opens the address book with what [`crate::vault`] read from `addressbook.dat`.
    pub fn unlock_book(&mut self, vault: crate::vault::OpenVault, contents: crate::vault::Contents) {
        self.book_lock = crate::vault::BookLock::Open(Box::new(vault));
        self.bookmarks = contents.bookmarks;
        self.icon_key = Zeroizing::new(contents.icon_key);
        self.sanitize();
    }

    /// Closes an opened address book (save first: changes not saved are dropped).
    pub fn lock_book(&mut self) {
        if matches!(self.book_lock, crate::vault::BookLock::Open(_)) {
            self.book_lock = crate::vault::BookLock::Locked;
            self.bookmarks.clear();
            self.icon_key = Zeroizing::new(String::new());
        }
    }

    /// Atomic write (temp file + rename) to prevent corruption on unexpected power loss.
    pub fn save_atomic(&mut self, path: &Path) -> Result<(), ConfigError> {
        self.sanitize();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::secrets::save_from(self, path).map_err(ConfigError::Secrets)?;
        let serialized = toml::to_string_pretty(self)?;
        if self.settings_unsaved_copy && path.exists() {
            fs::copy(path, path.with_extension("toml.broken"))?;
            self.settings_unsaved_copy = false;
        }
        crate::secrets::write_atomic(path, serialized.as_bytes())?;
        Ok(())
    }
}
