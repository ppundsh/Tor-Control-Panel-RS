# Tor Control Panel RS — `tor-control-panel-rs`

Language: [繁體中文](README.md) · **English**

A controller for the Tor Expert Bundle on Windows: starts and manages Tor, shows the connection, circuits and streams, and sets up bridges, relay selection and onion services. A Rust rewrite of the Delphi Tor Control Panel.

## Screenshots

The interface is shown in Traditional Chinese; English is available in the settings.

| Status overview | Circuits and streams |
|---|---|
| ![Status overview: exit relays, live traffic, circuit map](docs/images/status.jpg) | ![Circuits and streams: streams by source program, circuits by site, active circuit list](docs/images/circuits.jpg) |
| **Relay selection strategy** | **Network and transport** |
| ![Relay selection strategy: limit relays by country scope and picks](docs/images/strategy.jpg) | ![Network and transport settings and connection diagnostics](docs/images/settings.jpg) |

## Features

- **Connection status**: bootstrap progress, exit relays and their countries, live traffic, a circuit map; change circuits, stop Tor or let it sleep.
- **Circuits and streams**: the relays, purpose and traffic of each circuit, and the destination and source program of each connection; close single circuits or streams.
- **Separate circuits per program**: when turned on, connections from different programs use different circuits (off by default).
- **Relay selection strategy**: limit entry and exit relays by country, or use only relays picked by bandwidth, uptime and similar criteria, and see how the settings affect anonymity.
- **Bridges**: built-in bridges (updatable from the Tor Project) or your own; bridges that cannot be reached are skipped, and the program can help switch to bridges when Tor cannot connect.
- **Onion services**: create and manage onion services and client authorization; temporary onion services stop working as soon as they are closed.
- **Bookmarks**: open frequently used .onion sites in Tor Browser; bookmarks can be encrypted with a master password or a security key.
- **Connection diagnostics**: checks circuit building, DNS and entry relays, with manual maintenance tools.
- **Outbound connections**: lists every network connection the program itself makes, with links to the settings that turn off the automatic ones.
- **Data protection**: passwords, bridges and keys are stored encrypted for your Windows account; backups are always encrypted with a password you choose.
- **Updates**: checks for new versions of Tor and of this program; program updates are not checked automatically by default, are downloaded only through Tor, and are installed only after their signatures are verified (see [docs/updates.zh-TW.md](docs/updates.zh-TW.md), in Chinese).
- **Languages**: Traditional Chinese and English; other languages can be added in `Data\Translations\`.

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

Requires Rust (MSVC toolchain) and the Windows SDK:

```powershell
cargo build --locked --release
```

The program is written to `target\release\TorControlPanel-RS.exe`. `scripts\build.bat` runs the full checks, tests included; it needs cargo-deny (`cargo install --locked cargo-deny`).

## License

GNU General Public License, version 3 or (at your option) any later version (GPL-3.0-or-later). See [LICENSE](LICENSE).
