# 程式更新與發行簽章

做法與 CBXShell-RS、NasLanManager 相同：**部署時簽章、更新時檢查**。本程式是免安裝版，
更新的內容就是新的 `TorControlPanel-RS.exe` 本身。

## 使用者端：檢查什麼

「關於 › 程式更新」的「立即檢查」，或開啟「每天自動檢查新版本」（**預設關閉**）時：

1. **只經由 Tor**（本機的 SocksPort，DNS 也走 Tor）下載
   `https://github.com/ppundsh/tor-control-panel-rs/releases/latest/download/latest.json`
   （≤ 64 KiB，JSON 深度 ≤ 16）。Tor 未連線時不檢查，也沒有直接連線的備援。
   草稿 Release 不會出現在 `latest`，所以未核准的版本使用者收不到。
2. 程式網址必須以 `https://github.com/ppundsh/tor-control-panel-rs/releases/download/` 開頭
   （不得含 `..`、`?`、`#`、`@`、`\`、空白）；儲存庫是編譯時固定的（`tcp_core::update::REPO`），設定檔改不了。
3. 版本必須比目前新（不降版）。
4. 每天自動檢查只會通知，不會自己下載。使用者按「下載並更新」後才下載程式檔（≤ 64 MiB），
   且必須是 Windows 執行檔（`MZ`）。
5. 以內建的公鑰 `assets/updater.pub` 驗證 minisign（Ed25519）簽章。
6. `assets/release-approvers.pub` 列有金鑰時，還要驗證 `latest.json` 的 `approval`：
   維護者用 YubiKey（GnuPG OpenPGP 或 FIDO2 `sk-ssh-ed25519`）對下列文字的簽章：

   ```
   tor-control-panel-rs-release
   version=<版本>
   sha256=<程式檔 SHA-256>
   ```
7. 全部通過才寫成 `<程式>.exe.new`，把執行中的程式改名為 `.old`，再把新檔改成正式檔名
   （任何一步失敗都會還原）。按「重新啟動以完成更新」後，新程式啟動時刪除 `.old`。

`assets/updater.pub` 沒有金鑰時，自動更新整個停用（設定頁會顯示，請改到 Releases 頁手動下載）。
因此即使 GitHub 帳號、CI 或 minisign 私鑰外洩，沒有維護者的 YubiKey 也推不出更新。

## 第一次設定（一次就好）

1. 產生更新簽章金鑰（與 CBXShell、NasLanManager 分開的一組）：

   ```powershell
   npx --yes @tauri-apps/cli@2 signer generate -w "$HOME\.tauri\tor-control-panel-rs.key"
   ```

   把產生的 `.pub` 內容貼到 `assets\updater.pub`（註解行下方），提交。
2. GitHub 儲存庫 Settings → Environments → New environment，名稱 `release`：
   - 勾選 **Required reviewers**，加入自己（每次發行都要您按 Approve）。
   - **Deployment branches and tags** 選 Selected，加入規則 `v*`（類型 Tag）。
   - **Environment secrets** 加入：
     - `TCP_UPDATER_KEY`：私鑰檔 `tor-control-panel-rs.key` 的完整內容
     - `TCP_UPDATER_KEY_PASSWORD`：私鑰密碼（沒有就留空字串）
3. `assets\release-approvers.pub` 已列入與 CBXShell、NasLanManager 相同的 YubiKey OpenPGP 公鑰。
   要換金鑰或在新電腦上設定：`scripts\setup-gpg-signing.ps1`。
4. CI 會從 `https://github.com/ppundsh.gpg` 取得公鑰來驗證標籤簽章，
   所以這把 GPG 公鑰要加到 GitHub 帳號（Settings → SSH and GPG keys）。

## 每次發行

1. 先提交所有修改（工作目錄要乾淨），然後一個指令完成升版、簽章與推送：

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Push            # 0.1.0 → 0.1.1
   powershell -ExecutionPolicy Bypass -File scripts\bump-version.ps1 minor -Push      # 0.1.1 → 0.2.0
   powershell -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -NoBump -Push    # 發行 Cargo.toml 現在的版本
   ```

   腳本改 `Cargo.toml` 的 `[workspace.package] version` 與 `Cargo.lock`，以 YubiKey 簽一個
   `chore(release): vX.Y.Z` commit 與 `vX.Y.Z` 標籤（需要 PIN／觸碰），推送分支與標籤。
2. 推送標籤即觸發 GitHub Actions；到 GitHub 的 Actions 頁按 **Approve**（Environment `release`）。
3. GitHub Actions（`.github/workflows/release.yml`）會：
   確認標籤由核准者簽署 → 版本一致 → cargo-deny 供應鏈檢查 → 測試 → `scripts\build-release.ps1` →
   `scripts\release-manifest.ps1`（簽章、產生 `latest.json`）→ 建立**草稿** Release。
4. 在本機核准並發布：

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\approve-release.ps1 -Tag v0.2.0
   ```

   腳本會下載草稿、核對版本與網址、顯示 SHA-256，確認後以 YubiKey 簽核准、上傳 `latest.json`、發布。

本機手動發行（不經 CI）也可以：先 `scripts\build-release.ps1`，設定 `TAURI_SIGNING_PRIVATE_KEY`
與 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` 後執行 `scripts\release-manifest.ps1 -Tag v0.2.0`，
把 `dist\` 裡的程式檔、`.sig`、`.sha256`、`.zip`、`latest.json` 上傳成草稿，再執行 `approve-release.ps1`。

`release.config.psd1` 放專案特有的值（儲存庫、程式檔名稱、核准命名空間、版本位置），
必須與程式內的 `tcp_core::update::REPO` 與 `APPROVAL_NAMESPACE` 一致。
