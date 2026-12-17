# Tor Control Panel RS — `tor-control-panel-rs`

Language: [繁體中文](README.md) · **English**

A modern, zero-trust, Windows 11 native GUI client for the **Tor Expert Bundle**, rewritten in Rust from the original Delphi VCL project (`tor-control-panel-main`), with full support for **Tor 0.4.8 / 0.4.9+** features.

## Screenshots

The interface is shown in Traditional Chinese; English is available in the settings.

| Status overview | Circuits and streams |
|---|---|
| ![Status overview: exit relays, live traffic, circuit map](docs/images/status.jpg) | ![Circuits and streams: streams by source program, circuits by site, active circuit list](docs/images/circuits.jpg) |
| **Relay selection strategy** | **Network and transport** |
| ![Relay selection strategy: limit relays by country scope and picks](docs/images/strategy.jpg) | ![Network and transport settings and connection diagnostics](docs/images/settings.jpg) |

## Key Features

- **Modern Windows 11 Fluent UI (`egui` / `eframe`)**:
  - Automatically follows Windows 11 system Light/Dark mode (`AppsUseLightTheme`), Windows Accent Color (`AccentColor`), and DWM Mica / immersive dark titlebar.
  - Unified **Left Navigation Rail** across all monitoring views, settings categories, and the **About** page.
  - Smooth micro-interaction animations for toggles, checkboxes, dropdowns, and navigation indicators.
  - System tray support with **Minimize to Taskbar**, **Minimize to Tray**, **Close to Tray**, and **Windows System Notifications** (connected, new IP/circuit, error, Tor update).
- **Zero-Trust & Vulnerability Defense**:
  - Core engine (`tcp-core`) compiled with `#![forbid(unsafe_code)]`.
  - Strict `torrc` and path sanitization blocking newline injection, path traversal (`..`), UNC/SMB NTLM leaks (`\\`), NTFS ADS, and untrusted `Temp`/`Downloads` executables. Values that tor would otherwise misread (trailing `\` line continuation, `#` comments, leading `"`) are written as C-escaped quoted strings.
  - ControlPort authentication uses **SAFECOOKIE** (tor must prove it knows the cookie before the panel answers; plain `COOKIE` is refused). Before any credentials are sent, the kernel TCP table is checked to confirm the port is owned by the `tor.exe` the panel launched. A hashed-password ControlPort without a password is never generated.
  - `tor.exe` is created suspended, assigned to a **Win32 Job Object** and only then resumed, so it and the Pluggable Transports it launches are always terminated with the panel (`KILL_ON_JOB_CLOSE`, UI restrictions, `env_clear()`, fixed working directory against DLL planting). This is lifetime control, **not** a privilege sandbox: tor runs with the panel's own token and integrity level.
  - The control port password, upstream proxy credentials, custom bridges and bookmarks are kept in `secrets.dat`, encrypted with **Windows DPAPI** (only the same Windows account on the same computer can decrypt it). Onion service client authorization keys are stored the same way and handed to tor over the control port (they live only in tor's memory). In memory, passwords and keys are held in `zeroize::Zeroizing<String>`. Backups (settings and node list templates; bridges, proxy credentials, control port password and client authorization keys; onion service, server identity and Happy Families keys; bookmarks with their icons, still sealed when they have a master password; spare bridges, built-in bridges, Onionoo relay details and a consensus under 24 hours old, each chosen separately) are compressed and always encrypted with a password of your choice (Argon2id + AES-256-GCM); a restore lets you choose the items again and whether bookmarks and client keys are merged or replaced.
  - Update checks are privacy-first: **"Check once connected"** queries torproject.org through Tor's own SocksPort (DNS included). The direct **"Check on startup"** option is off by default and requires accepting a risk notice, because its TLS SNI reveals Tor usage to network observers.
- **Latest Tor (0.4.8 / 0.4.9+) Support**:
  - **Onion Service Proof-of-Work (PoW)** (`HiddenServicePoWDefensesEnabled`, `QueueRate`, `QueueBurst`).
  - **Tor 0.4.9+ DoS Defenses** (`DoSBeginDirRateEnabled`, `DoSBeginDirRate`, `DoSBeginDirBurst`, `DoSBeginDirDefenseType`, Tor 0.4.9.15+; `DoSBeginDirLimitEnabled` is a consensus parameter only).
  - **Prometheus Metrics** (`MetricsPort`, `MetricsPortPolicy`).
  - **Conflux** (`ConfluxEnabled`, `ConfluxClientUX`).
  - **v3 Client Onion Auth** (`ClientOnionAuthDir` `.auth_private` key manager).
  - **Unified `lyrebird.exe` Pluggable Transports** (`obfs4`, `meek_lite`, `webtunnel`, `snowflake`, `conjure`) in `Tor\Pluggable_Transports\`.
  - **IPv6 & Dormant Client Tuning** (`ClientUseIPv4`, `ClientUseIPv6`, `ClientPreferIPv6ORPort`, `DormantClientTimeout`, `KeepalivePeriod`).
- **Advanced Tor Options** (each on the matching settings page, validated before torrc is written, version-gated):
  - Client: SocksPort stream isolation (`IsolateDestAddr`, `IsolateDestPort`, `NoIsolateSOCKSAuth`, `KeepAliveIsolateSOCKSAuth`), separate circuits per program, `SafeSocks`, `TestSocks`, `WarnPlaintextPorts`, `RejectPlaintextPorts`, `SocksPolicy`, `ClientOnly`, `MaxClientCircuitsPending`, `DisableNetwork`, `NumEntryGuards`, `GuardLifetime`, dormant mode (`DormantOnFirstStartup`, `DormantTimeoutEnabled`, `DormantTimeoutDisabledByIdleStreams`).
  - Nodes: `ExcludeExitNodes`, `GeoIPExcludeUnknown`, `MapAddress`, `LongLivedPorts`.
  - Relays: `AccountingMax` / `AccountingRule` / `AccountingStart`, `FamilyId` (Happy Families), `ExitPolicyRejectPrivate`, `ExitPolicyRejectLocalInterfaces`, `ReevaluateExitPolicy`, `AddressDisableIPv6`, `AssumeReachableIPv6`, `OutboundBindAddress*`, `HeartbeatPeriod`, `OfflineMasterKey`, `SigningKeyLifetime`, `ExtraInfoStatistics`, `OverloadStatistics`, full DoS fine tuning, `ORPort … IPv4Only` and `ExtORPort auto` for PT bridges.
  - SocksPort destination flags (`OnionTrafficOnly`, `NoOnionTraffic`, `NoDNSRequest`, `NoIPv4Traffic`, `IPv6Traffic`, `PreferIPv6`, `NoIsolateClientAddr`, `IsolateClientProtocol`, `PreferSOCKSNoAuth`, `ExtendedErrors`), exit DNS (`ServerDNS*`), `ShutdownWaitLength`, `MaxOnionQueueDelay` and relay statistics (`CellStatistics`, `ConnDirectionStatistics`, `EntryStatistics`, `ExitPortStatistics`, `PaddingStatistics`, `BridgeRecordUsageByCountry`). DNS-cache SocksPort flags are intentionally not offered (they allow linking activity across circuits).
  - Onion services: `PublishHidServDescriptors`, `HiddenServiceOnionBalanceInstance`.
  - Deprecated items are never written: firewall port limits use `ReachableAddresses` (not `FirewallPorts`/`FascistFirewall`); the retired transports obfs2, obfs3 and ScrambleSuit are not offered.
- **Node selection strategy**: a country table sets the entry, middle, exit and excluded countries and can show each country's weight in the consensus; the result is written to the entry / middle / exit / exclude lists (fingerprints, `{cc}`, IP/CIDR can be mixed). With "advanced selection" on, the lists can be edited relay by relay on the Relays page.
- **Picked relays**: chosen by bandwidth, latency, version, uptime and an AS weight cap, spread across /16 subnets, AS and Family; the pick criteria can be set on the strategy page and on the Relays page. The Relays page can group relays by AS and shows each AS's share of the network weight.
- **Onionoo and scanner privacy**:
  - Features that need Onionoo data (picked relays, country weights, AS groups) first explain the download size and update schedule; the starting data is **downloaded once** after you agree. Uptime is then recorded locally from the consensus, and the data is refreshed monthly only while fewer than 7 days have been observed.
  - Only new relays missing from the local data are looked up, each lookup mixed with the same number of random relays as cover; lookups go through Tor by default.
  - The cache is encrypted with Windows DPAPI and expires automatically; family data comes from tor's local microdescriptors.
  - Direct relay scans are off while bridges are in use: bridges keep your network provider from seeing that you use Tor, and contacting public relays directly would defeat them.
- **Onion services**: local onion services are created in a dialog (a client authorization key can be generated on the spot); **temporary onion services** can be published over the control port (`ADD_ONION`) without editing torrc or restarting tor, and disappear when stopped.
- **Bookmarks**: built-in official .onion addresses of the Tor Project and well-known sites (news, search, privacy tools, social sites); site status checks, .onion addresses picked up from Onion-Location, opening in Tor Browser (opening a site is not logged); bookmarks move with the encrypted backup.
- **Outbound connections**: one page (General → Outbound connections) lists every connection the program makes itself — the automatic ones that are switched on and those made only on request — with the destination, whether it goes through Tor or directly, and a link to the setting that switches it off.
- **Bridge Management**: bridges from settings or an **external bridges file** (read-only mode, plain or `Bridge`-prefixed format, CRLF/LF), de-duplication by fingerprint, and a persistent **bridge cache queue** that holds bridges beyond the limit or temporarily unreachable ones and refills the active set automatically.
- **Custom Translations**: drop `*.toml` files into `Data\Translations\` to add languages or override built-in strings; a template can be exported from the General page.
- **Tor Version Detection & SBOM**:
  - Compares running `tor.exe` version against consensus `client-versions` and official `dist.torproject.org` C Tor releases.
  - Built-in **About** page displaying external binary SHA-256 hashes, the Rust crates compiled into the program with their Cargo.lock SHA-256, and **CycloneDX 1.5 JSON** export (with purls and hashes, ready for scanners such as OSV-Scanner).
- **Program updates**: check and update under About › Program updates (the daily check is **off by default**). Only through Tor to GitHub; the downloaded program replaces the running one only after the minisign signature (key compiled in) and the maintainer's YubiKey approval are verified. See [docs/updates.zh-TW.md](docs/updates.zh-TW.md).
- **Supply-chain checks**: `Cargo.lock` is committed and every build step uses `--locked` (a download that does not match its recorded SHA-256 stops the build). Before building, [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) checks the RustSec database (malicious, vulnerable or yanked versions) and allows crates from crates.io only (see `deny.toml`).

## Directory Layout

Place the Tor Expert Bundle next to `TorControlPanel-RS.exe`:

```text
Tor-control-panel-rs/
├── TorControlPanel-RS.exe
├── Tor/
│   ├── tor.exe
│   └── Pluggable_Transports/
│       ├── lyrebird.exe
│       └── conjure-client.exe
└── Data/
    ├── geoip
    ├── geoip6
    └── User/                  # Auto-created profile directory (settings.toml, torrc, tor_data/, window.ron)
```

Everything the program keeps stays in its own `Data\` folder: it writes nothing to `%APPDATA%`, the temp folder or the registry, except the "Start with Windows" entry when you turn that on. Put the program in a folder you can write to (not Program Files).

## Uninstall

Quit the program completely from the tray menu, then run `uninstall.cmd` in the program folder (or `powershell -ExecutionPolicy Bypass -File uninstall.ps1`). The script lists what it will remove and asks you to type `YES`:

- the "Start with Windows" registry value (`HKCU\...\CurrentVersion\Run`) and its Task Manager record
- every profile: `Data\<profile>\`, with its settings, Tor data, logs and window state (Tor files such as geoip in `Data\` are kept)
- data left by earlier versions in `%APPDATA%\TcpRs\` and `%APPDATA%\Tor Control Panel RS\` (if any; the program does not move it)
- Windows Firewall rules created when you allowed Tor through the firewall, for programs in the program folder (tor.exe, pluggable transports; needs administrator rights, the script asks for them)
- `.old` / `.new` files left by a program update

The program and Tor itself are not deleted. Onion service private keys in the profiles cannot be recovered once deleted: add `-BackupTo <folder>` to keep a copy, or `-WhatIf` to only list what would be removed.

## Build from Source

Requires Rust (MSVC toolchain `x86_64-pc-windows-msvc`), the Windows SDK (`rc.exe` for embedding the icon and manifest), and cargo-deny (install once):

```powershell
cargo install --locked cargo-deny
```

`scripts\build.bat` (or `scripts\build.ps1`) runs the supply-chain check, Clippy, the tests and the release build in turn; the full output of each step goes to `target\build-*.log`. By hand:

```powershell
cargo deny --locked check advisories bans sources
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release
```

The compiled executable will be at `target\release\TorControlPanel-RS.exe`.

## License

GNU General Public License, version 3 or (at your option) any later version (GPL-3.0-or-later). See [LICENSE](LICENSE).
