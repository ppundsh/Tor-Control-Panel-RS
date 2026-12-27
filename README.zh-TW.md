# Tor Control Panel RS — `tor-control-panel-rs`

語言：[English](README.md) · **繁體中文**

Windows 版的 Tor Expert Bundle 控制程式：啟動與管理 Tor，檢視連線狀態、迴路與串流，並設定網橋、節點選擇與洋蔥服務。以 Rust 改寫自 Delphi 版 Tor Control Panel。

## 畫面

![動畫：啟動 Tor、連線後的即時流量、迴路清單與節點選擇策略](docs/images/overview.zh-TW.gif)

啟動 Tor、即時流量、迴路與節點選擇。等待時間已縮短。

| 狀態總覽 | 迴路與串流 |
|---|---|
| ![狀態總覽：出口節點、即時流量、迴路地圖](docs/images/status.zh-TW.jpg) | ![迴路與串流：依來源程式顯示串流、依網站的迴路、活躍迴路清單](docs/images/circuits.zh-TW.jpg) |
| **節點選擇策略** | **網路與傳輸** |
| ![節點選擇策略：依國家範圍與精選條件限制節點](docs/images/strategy.zh-TW.jpg) | ![網路與傳輸設定與連線診斷](docs/images/settings.zh-TW.jpg) |

## 功能

- **連線狀態**：連線進度、出口節點與所在國家、即時流量、迴路地圖；可更換迴路、停止或休眠 Tor。
- **迴路與串流**：列出各迴路的節點、用途與流量，以及每個連線的目的地與來源程式；可關閉個別迴路或串流。
- **依來源程式分離迴路**：開啟後，不同程式的連線使用不同迴路（預設關閉）。
- **節點選擇策略**：依國家範圍限制入口與出口節點，或只使用依頻寬、可用率等條件挑選的精選節點，並顯示設定對匿名性的影響。
- **網橋**：內建網橋（可從 Tor Project 更新）或自訂網橋；自動略過無法連線的網橋，並在連不上 Tor 網路時協助改用網橋。
- **洋蔥服務**：建立與管理洋蔥服務與用戶端授權；也可建立臨時洋蔥服務，關閉後網址即失效。
- **書籤**：以 Tor Browser 開啟常用的 .onion 網站；書籤可用主密碼或安全金鑰加密。
- **連線診斷**：檢查建立迴路、DNS 與入口節點的狀況，並提供手動維護工具。
- **外聯管理中心**：列出本程式自行發出的所有網路連線，並可前往對應設定關閉自動連線。
- **資料保護**：密碼、網橋與金鑰以 Windows 帳號加密保存；備份一律以您設定的密碼加密。
- **更新**：檢查 Tor 與本程式的新版本；程式更新預設不自動檢查，只經由 Tor 下載，並須通過簽章驗證才會安裝（見 [docs/updates.zh-TW.md](docs/updates.zh-TW.md)）。
- **介面語言**：繁體中文與英文，首次執行時依 Windows 顯示語言決定，可在設定中變更；可在 `Data\Translations\` 加入其他語言。

## 安裝

1. 從 [Releases](https://github.com/ppundsh/Tor-Control-Panel-RS/releases) 下載 `tor-control-panel-rs-<版本>-windows-x64-portable.zip`（程式、說明與移除腳本），解壓縮到目前使用者可寫入的資料夾（不要放在 Program Files）。
2. 從 Tor Project 的 [Tor 下載頁](https://www.torproject.org/download/tor/) 下載 Windows（x86_64）版的 **Tor Expert Bundle**（`.tar.gz`）。
3. 解壓縮（Windows 11 可直接在檔案總管中解壓縮，或執行 `tar -xzf <檔名>.tar.gz`），然後：
   - 壓縮檔中 `tor\` 資料夾的所有內容（`tor.exe` 與 `pluggable_transports\`）放到程式旁的 `Tor\` 資料夾；
   - 壓縮檔中 `data\` 資料夾的 `geoip` 與 `geoip6` 放到程式旁的 `Data\` 資料夾。
4. 執行 `TorControlPanel-RS.exe`。第一次執行時會在 `Data\User\` 建立設定檔。

完成後的資料夾：

```text
Tor-control-panel-rs/
├── TorControlPanel-RS.exe
├── Tor/
│   ├── tor.exe
│   └── pluggable_transports/   # lyrebird.exe、conjure-client.exe 等
└── Data/
    ├── geoip
    ├── geoip6
    └── User/                   # 第一次執行時建立
```

沒有 `geoip`／`geoip6` 時 Tor 仍可連線，但無法依國家選擇或排除節點。

程式的所有資料都只存放在自己的 `Data\` 資料夾中，不會寫入 `%APPDATA%`、暫存資料夾或登錄檔；唯一的例外是您開啟「開機時自動啟動」時寫入的啟動項目。

## 移除

先從系統匣選單完全結束程式，再執行程式資料夾中的 `uninstall.cmd`（或 `powershell -ExecutionPolicy Bypass -File uninstall.ps1`）。腳本會先列出要移除的項目，輸入 `YES` 後才執行：

- 「開機時自動啟動」的登錄值（`HKCU\...\CurrentVersion\Run`）與工作管理員的對應記錄
- 所有設定檔：`Data\<設定檔>\`，含設定、Tor 資料、記錄檔與視窗狀態（`Data\` 中的 geoip 等 Tor 檔案不會刪除）
- 舊版本留在 `%APPDATA%\TcpRs\`、`%APPDATA%\Tor Control Panel RS\` 的資料（若存在；程式不會自動搬移）
- 允許 Tor 通過防火牆時，Windows 為程式資料夾內的程式（tor.exe、可插拔傳輸等）建立的防火牆規則（需要系統管理員權限，腳本會要求提升權限）
- 程式更新殘留的 `.old`／`.new` 檔

程式本身與 Tor 程式不會刪除。設定檔中的洋蔥服務私鑰刪除後無法復原，需要保留時請加上 `-BackupTo <資料夾>`；只想查看會移除哪些項目，可加上 `-WhatIf`。

## 從原始碼建置

需要 Rust（MSVC 工具鏈）與 Windows SDK：

```powershell
cargo build --locked --release
```

執行檔位於 `target\release\TorControlPanel-RS.exe`。完整檢查（含測試）可執行 `scripts\build.bat`，需先安裝 cargo-deny（`cargo install --locked cargo-deny`）。

## 授權條款

依 GNU 通用公共授權條款第 3 版或後續版本（GPL-3.0-or-later）發布，全文見 [LICENSE](LICENSE)。
