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

指令 `ds` 來自共用的發行標準（dev-standards），需要本人在終端機操作。

1. 更新簽章金鑰：私鑰放在 `%USERPROFILE%\.tauri\tor-control-panel-rs.key`，公鑰為 `assets\updater.pub`，
   只能有 minisign 公鑰檔的兩行（註解與金鑰），不能加上其他文字。
2. `ds github init`：設定 GitHub 儲存庫，包含 `main` 與 `v*` 標籤的規則、需要核准的 Environment `release`，
   以及它的 secrets `MINISIGN_KEY`、`MINISIGN_KEY_PASSWORD`。執行前會列出全部變更；`ds github verify` 只比對，不變更。
3. `assets\release-approvers.pub` 列出核准者的 YubiKey OpenPGP 公鑰。
   要換金鑰或在新電腦上設定：`scripts\setup-gpg-signing.ps1`。
4. CI 會從 `https://github.com/ppundsh.gpg` 取得公鑰來驗證標籤簽章，
   所以這把 GPG 公鑰要加到 GitHub 帳號（Settings → SSH and GPG keys）。

## 每次發行

1. 提交所有修改，執行 `ds check -Scope full` 與 `ds audit`；再以 `scripts\live-tor-test.ps1 -TorDir <Tor 資料夾>`
   對真實的 Tor 測試（約 1 分鐘，需要網路與未使用的埠 19050、19051；顯示 `NOT RUN` 時表示沒有結果，不是通過）。
2. `ds release minor`（或 `patch`、`major`）：更新 `Cargo.toml` 與 `Cargo.lock` 的版本、開啟發行說明供修改、
   建立以 YubiKey 簽章的公開 commit 與標籤，輸入 `yes` 後推送。
3. 推送標籤後，GitHub Actions（`.github/workflows/release.yml`）依序執行：
   - build：確認標籤由核准者簽署、版本一致 → 測試 → `scripts\build-release.ps1`（含 cargo-deny 檢查）→
     `scripts\release-manifest.ps1` 產生資產、`SHA256SUMS.txt` 與 `latest.json`
   - sign：以更新簽章金鑰簽署程式檔（需要核准 Environment `release`）
   - attest：產生建置來源證明
   - publish：由程式以內建的公鑰驗證簽章，再建立**草稿** Release
4. `ds approve vX.Y.Z`：核准部署、下載並驗證草稿、以 YubiKey 簽核准，輸入 `yes` 後公開發布。
5. `ds verify-release vX.Y.Z`：檢查已發布的內容。

## 發行檔案

| 檔案 | 用途 |
|---|---|
| `tor-control-panel-rs-<版本>-windows-x64-portable.zip` | 供使用者下載：程式、說明、授權與移除腳本 |
| `tor-control-panel-rs-<版本>-windows-x64-setup.exe` | 供程式更新使用，內容是程式本身，不是安裝程式；檔名依共用的命名規則 |
| `tor-control-panel-rs-<版本>-sbom.cdx.json` | 套件清單（CycloneDX） |
| `tor-control-panel-rs-<版本>-source.zip` | 原始碼 |
| `SHA256SUMS.txt`、`.asc`、`.sig`、`latest.json` | 雜湊、簽章與更新資訊 |

程式有兩個只供發行流程使用的參數，執行後立即結束，不開啟視窗，也不建立 `Data\`：

- `--write-sbom <檔案>`：寫出內建的套件清單。
- `--verify-update <latest.json>`：以內建的公鑰驗證同一資料夾中的程式檔；此時還沒有維護者核准，因此不檢查核准。

`release.config.psd1` 的 `Repo` 與 `ApprovalNamespace` 必須與程式內的 `tcp_core::update::REPO`、`APPROVAL_NAMESPACE` 一致。
