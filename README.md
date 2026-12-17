# Tor Control Panel RS — `tor-control-panel-rs`

語言：**繁體中文** · [English](README.en.md)

以 Rust 重新打造、專為 **Windows 11** 設計的現代化 **Tor Expert Bundle** 圖形介面控制工具，延續並全面升級自原 Delphi VCL 專案（`tor-control-panel-main`），導入零信任安全架構並完整支援最新 **Tor 0.4.8 / 0.4.9+** 功能選項。

## 畫面

| 狀態總覽 | 迴路與串流 |
|---|---|
| ![狀態總覽：出口節點、即時流量、迴路地圖](docs/images/status.jpg) | ![迴路與串流：依來源程式顯示串流、依網站的迴路、活躍迴路清單](docs/images/circuits.jpg) |
| **節點選擇策略** | **網路與傳輸** |
| ![節點選擇策略：依國家範圍與精選條件限制節點](docs/images/strategy.jpg) | ![網路與傳輸設定與連線診斷](docs/images/settings.jpg) |

## 主要特色

- **現代化 Windows 11 Fluent 介面（`egui` / `eframe`）**：
  - 自動跟隨 Windows 11 系統深色／淺色模式（`AppsUseLightTheme`）、系統強調色（`AccentColor`）與 DWM Mica／沉浸式深色標題列，無須手動切換皮膚。
  - **統一左側邊欄（Navigation Rail）**：所有監控頁面、設定分類與「關於」頁皆於左側邊欄直覺切換。
  - **流暢微互動動畫**：開關（Toggle）、核取方塊（Checkbox）、下拉選單（Dropdown）與導覽指示條皆具平滑過渡動畫。
  - **工作列與系統匣整合**：支援一鍵「縮至工作列」、「縮至系統匣」、關閉視窗縮至系統匣，以及 **Windows 系統通知**（連線成功、更換 IP／新迴路、錯誤警告、Tor 新版本提醒）。
- **零信任安全與漏洞防禦**：
  - 核心引擎（`tcp-core`）全面啟用 `#![forbid(unsafe_code)]`，消除記憶體安全漏洞。
  - 嚴格淨化 `torrc` 指令與本地路徑，阻擋換行注入、目錄穿越（`..`）、UNC/SMB 憑證外洩（`\\`）、NTFS 替代資料流與暫存／下載目錄可執行檔。會被 Tor 誤讀的值（行尾 `\` 接續行、`#` 註解、開頭 `"`）一律以 C-escape 雙引號字串寫入。
  - ControlPort 驗證採用 **SAFECOOKIE**：Tor 必須先證明自己持有 cookie，面板才回應；拒絕明文 `COOKIE`。送出任何驗證資料前，會先查核心 TCP 表，確認該連接埠由面板自己啟動的 `tor.exe` 持有。雜湊密碼模式不會產生空密碼（無驗證）的 ControlPort。
  - `tor.exe` 以暫停狀態建立，先加入 **Win32 Job Object** 再恢復執行，確保它與它啟動的可插拔傳輸一定隨面板結束（`KILL_ON_JOB_CLOSE`、UI 限制、清除繼承環境變數、固定工作目錄防止 DLL Planting）。這是**生命週期管控，並非權限沙盒**：tor 以與面板相同的權杖與完整性等級執行。
  - 控制埠密碼、上游代理帳密、自訂網橋與書籤另存於 `secrets.dat`，以 **Windows DPAPI** 加密（只有同一台電腦的同一個 Windows 帳號能解開）；洋蔥服務用戶端授權金鑰同樣加密保存，並透過控制埠交給 Tor（只存在 Tor 的記憶體中）。記憶體中的密碼與私鑰以 `zeroize::Zeroizing<String>` 保存。備份（一般設定與節點清單範本；網橋、上游代理帳密、控制埠固定密碼與用戶端授權金鑰；洋蔥服務、伺服器身分與 Happy Families 金鑰；書籤與網站圖示，設有主密碼時維持加密；網橋備用佇列、內建網橋更新、Onionoo 節點資料與 24 小時內的共識，可逐項選擇）經壓縮後一律以使用者自訂密碼（Argon2id + AES-256-GCM）加密；還原時同樣逐項選擇，書籤與用戶端授權金鑰可選擇合併或取代。
  - 更新檢查以隱私優先：**「連線成功時檢查」**經由 Tor 自己的 SocksPort 查詢 torproject.org（含 DNS）。直接連線的**「啟動時檢查」**預設關閉，開啟前需確認風險說明，因為它的 TLS SNI 會讓網路監控者看出您在使用 Tor。
- **支援最新版 Tor（0.4.8 / 0.4.9+）功能**：
  - **洋蔥服務 PoW 防禦**（`HiddenServicePoWDefensesEnabled`、`QueueRate`、`QueueBurst`）。
  - **Tor 0.4.9+ DoS 洪水攻擊防禦**（`DoSBeginDirRateEnabled`、`DoSBeginDirRate`、`DoSBeginDirBurst`、`DoSBeginDirDefenseType`，Tor 0.4.9.15+；`DoSBeginDirLimitEnabled` 僅為共識參數）。
  - **Prometheus 監控指標**（`MetricsPort`、`MetricsPortPolicy`）。
  - **Conflux 多路徑流量分割**（`ConfluxEnabled`、`ConfluxClientUX`）。
  - **v3 洋蔥服務用戶端授權管理**（`ClientOnionAuthDir` `.auth_private` 金鑰管理介面）。
  - **統一 `lyrebird.exe` 可插拔傳輸**（支援 `Tor\Pluggable_Transports\` 下的 `obfs4`、`meek_lite`、`webtunnel`、`snowflake` 與 `conjure`）。
  - **IPv6 與休眠參數微調**（`ClientUseIPv4`、`ClientUseIPv6`、`ClientPreferIPv6ORPort`、`DormantClientTimeout`、`KeepalivePeriod`）。
- **進階 Tor 選項**（分別位於對應的設定頁，寫入 torrc 前會驗證，並依 Tor 版本閘控）：
  - 用戶端：SocksPort 串流隔離（`IsolateDestAddr`、`IsolateDestPort`、`NoIsolateSOCKSAuth`、`KeepAliveIsolateSOCKSAuth`）、依來源程式分離迴路、`SafeSocks`、`TestSocks`、`WarnPlaintextPorts`、`RejectPlaintextPorts`、`SocksPolicy`、`ClientOnly`、`MaxClientCircuitsPending`、`DisableNetwork`、`NumEntryGuards`、`GuardLifetime`、休眠模式（`DormantOnFirstStartup`、`DormantTimeoutEnabled`、`DormantTimeoutDisabledByIdleStreams`）。
  - 節點：`ExcludeExitNodes`、`GeoIPExcludeUnknown`、`MapAddress`、`LongLivedPorts`。
  - 中繼：`AccountingMax`／`AccountingRule`／`AccountingStart`、`FamilyId`（Happy Families）、`ExitPolicyRejectPrivate`、`ExitPolicyRejectLocalInterfaces`、`ReevaluateExitPolicy`、`AddressDisableIPv6`、`AssumeReachableIPv6`、`OutboundBindAddress*`、`HeartbeatPeriod`、`OfflineMasterKey`、`SigningKeyLifetime`、`ExtraInfoStatistics`、`OverloadStatistics`、完整 DoS 細部調整，以及 `ORPort … IPv4Only` 與網橋 PT 的 `ExtORPort auto`。
  - SocksPort 目的地旗標（`OnionTrafficOnly`、`NoOnionTraffic`、`NoDNSRequest`、`NoIPv4Traffic`、`IPv6Traffic`、`PreferIPv6`、`NoIsolateClientAddr`、`IsolateClientProtocol`、`PreferSOCKSNoAuth`、`ExtendedErrors`）、出口 DNS（`ServerDNS*`）、`ShutdownWaitLength`、`MaxOnionQueueDelay` 與中繼統計（`CellStatistics`、`ConnDirectionStatistics`、`EntryStatistics`、`ExitPortStatistics`、`PaddingStatistics`、`BridgeRecordUsageByCountry`）。刻意不提供 DNS 快取類旗標（會讓不同迴路的活動可被關聯）。
  - 洋蔥服務：`PublishHidServDescriptors`、`HiddenServiceOnionBalanceInstance`。
  - 不寫入已棄用項目：防火牆連接埠限制以 `ReachableAddresses` 表達（不使用 `FirewallPorts`／`FascistFirewall`）；不提供已退役的 obfs2、obfs3、ScrambleSuit 傳輸。
- **節點選擇策略**：以國家表格分別設定入口、中繼、出口與排除國家，並可顯示各國在共識中的權重；最後寫入入口／中繼／出口／排除四份清單（指紋、`{國碼}`、IP/CIDR 可混用）。開啟「進階選擇模式」後，可在「中繼節點」頁逐一編輯清單。
- **精選節點**：依頻寬、延遲、版本、可用率與 AS 權重上限挑選，並分散 /16 子網、AS 與 Family；精選條件可在「節點選擇策略」與「中繼節點」頁調整。中繼節點頁可依 AS 分組，顯示各 AS 佔全網權重的比例。
- **Onionoo 與節點掃描的隱私**：
  - 需要 Onionoo 資料的功能（精選節點、國家權重、AS 分組）使用前會先說明下載量與更新方式，取得同意後才**下載一次**起始資料；之後的可用率由本機依共識自行記錄，觀察天數不足 7 天時才每月更新一次。
  - 新上線、資料庫中沒有的節點才個別查詢，每次查詢混入同數量的隨機節點作為掩護；查詢預設只經由 Tor。
  - 快取以 Windows DPAPI 加密保存並自動過期；家族資料直接取自 Tor 本機的 microdescriptor。
  - 啟用網橋時預設停用公開節點的直連掃描：網橋是為了讓網路業者看不出您在使用 Tor，直接連線公開節點會讓網橋失去作用。
- **洋蔥服務**：以設定視窗建立本地洋蔥服務（可直接產生用戶端授權金鑰）；也可經由控制埠（`ADD_ONION`）發布**臨時洋蔥服務**，不必修改 torrc 或重新啟動 Tor，關閉後網址即消失。
- **書籤**：內建 Tor Project 與知名網站（新聞媒體、搜尋引擎、隱私工具、社群網站）的官方 .onion 位址；可檢查網站狀態、從 Onion-Location 自動取得 .onion 位址、以 Tor Browser 開啟（開啟網站不寫入紀錄）；書籤可隨加密備份搬移。
- **外聯管理中心**：一般設定 →「外聯管理中心」列出程式自行發出的所有連線，包括已開啟的自動連線與僅在您操作時的連線，標示目的地、經由 Tor 或直連，並可直接前往對應設定關閉。
- **網橋管理**：網橋可來自設定或**外部網橋檔案**（唯讀模式、每行一筆或 `Bridge` 開頭格式、CRLF／LF），依指紋去重；持久化的**網橋快取佇列**會保存超過數量上限或暫時無法連線的網橋，並在現用網橋不足時自動補上。
- **自訂翻譯**：將 `*.toml` 放入 `Data\Translations\` 即可新增語言或覆寫內建文字；可在「一般」頁匯出範本。
- **Tor 新版本檢測與元件 SBOM 頁面**：
  - 直接比對目前 `tor.exe` 版本（如 `0.4.9.16`）與共識推薦清單及 `dist.torproject.org` 官方 C Tor 最新版本（非僅比對 Expert Bundle 打包號）。
  - 內建「關於」頁面，顯示 `tor.exe` / `lyrebird.exe` / `geoip` 的版本與 SHA-256 雜湊值、編譯進程式的 Rust 套件及其 Cargo.lock SHA-256，並支援匯出 **CycloneDX 1.5 JSON**（含 purl 與雜湊值，可交給 OSV-Scanner 等工具掃描）。
- **程式更新**：可在「關於 › 程式更新」檢查並更新（每天自動檢查**預設關閉**）。只經由 Tor 連到 GitHub；下載的程式檔必須通過內建公鑰的 minisign 簽章與維護者 YubiKey 核准才會替換，詳見 [docs/updates.zh-TW.md](docs/updates.zh-TW.md)。
- **供應鏈防護**：`Cargo.lock` 納入版本控制，所有建置步驟都使用 `--locked`（下載內容與記錄的 SHA-256 不符即停止）；建置前以 [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) 比對 RustSec 資料庫（惡意、有漏洞或已撤回的版本），並限制套件只能來自 crates.io（設定見 `deny.toml`）。

## 目錄配置建議

將 Tor Expert Bundle 放置於 `TorControlPanel-RS.exe` 同層目錄：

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
    └── User/                  # 程式自動建立之設定檔目錄（settings.toml, torrc, tor_data/, window.ron）
```

程式的所有資料都只存放在自己的 `Data\` 資料夾中，不會寫入 `%APPDATA%`、暫存資料夾或登錄檔；唯一的例外是您開啟「開機時自動啟動」時寫入的啟動項目。請將程式放在目前使用者可寫入的資料夾（不要放在 Program Files）。

## 移除

先從系統匣選單完全結束程式，再執行程式資料夾中的 `uninstall.cmd`（或 `powershell -ExecutionPolicy Bypass -File uninstall.ps1`）。腳本會先列出要移除的項目，輸入 `YES` 後才執行：

- 「開機時自動啟動」的登錄值（`HKCU\...\CurrentVersion\Run`）與工作管理員的對應記錄
- 所有設定檔：`Data\<設定檔>\`，含設定、Tor 資料、記錄檔與視窗狀態（`Data\` 中的 geoip 等 Tor 檔案不會刪除）
- 舊版本留在 `%APPDATA%\TcpRs\`、`%APPDATA%\Tor Control Panel RS\` 的資料（若存在；程式不會自動搬移）
- 允許 Tor 通過防火牆時，Windows 為程式資料夾內的程式（tor.exe、可插拔傳輸等）建立的防火牆規則（需要系統管理員權限，腳本會要求提升權限）
- 程式更新殘留的 `.old`／`.new` 檔

程式本身與 Tor 程式不會刪除。設定檔中的洋蔥服務私鑰刪除後無法復原，需要保留時請加上 `-BackupTo <資料夾>`；只想查看會移除哪些項目，可加上 `-WhatIf`。

## 從原始碼建置

需安裝 Rust（MSVC 工具鏈 `x86_64-pc-windows-msvc`）與 Windows SDK，並安裝一次 cargo-deny：

```powershell
cargo install --locked cargo-deny
```

執行 `scripts\build.bat`（或 `scripts\build.ps1`）會依序進行供應鏈檢查、Clippy、測試與 Release 建置，各步驟的完整輸出寫入 `target\build-*.log`。也可以手動執行：

```powershell
cargo deny --locked check advisories bans sources
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release
```

編譯完成之執行檔位於 `target\release\TorControlPanel-RS.exe`。

## 授權條款

依 GNU 通用公共授權條款第 3 版或後續版本（GPL-3.0-or-later）發布，全文見 [LICENSE](LICENSE)。
