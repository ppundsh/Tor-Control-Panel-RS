#Requires -Version 5.1
<#
.SYNOPSIS
    簽署程式檔並產生自動更新用的 latest.json（Sign the program and write latest.json）。

.DESCRIPTION
    1. 以 Tauri signer（minisign / Ed25519）簽署 dist\TorControlPanel-RS-<版本>-x64.exe，產生 .sig
    2. 產生 dist\latest.json（與 Tauri 更新器相同格式），供程式的「檢查更新」讀取

    私鑰來源（與 WinNUT-Client-RS 相同）：
      TAURI_SIGNING_PRIVATE_KEY           私鑰內容，或私鑰檔案路徑
      TAURI_SIGNING_PRIVATE_KEY_PASSWORD  私鑰密碼（沒有密碼時設為空字串）
    對應的公鑰須放在 assets\updater.pub 並隨版本一起建置，詳見 docs\updates.zh-TW.md。

.PARAMETER Setup
    要簽署的程式檔，預設 dist\TorControlPanel-RS-<版本>-x64.exe（release.config.psd1 的 Asset）。

.PARAMETER Tag
    發行標籤（例如 v2.0.2），預設取 GITHUB_REF_NAME，否則為 v<Cargo.toml 版本>。

.PARAMETER Notes
    寫入 latest.json 的版本說明。

.EXAMPLE
    $env:TAURI_SIGNING_PRIVATE_KEY = "$HOME\.tauri\tor-control-panel-rs.key"
    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = ''
    powershell -ExecutionPolicy Bypass -File scripts\release-manifest.ps1
#>
param(
    [string]$Setup = '',
    [string]$Tag = $env:GITHUB_REF_NAME,
    [string]$Notes = '',
    [string]$Repo = 'ppundsh/tor-control-panel-rs'
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location -LiteralPath $Root

# Project-specific values (shared release standard): release.config.psd1 at the repo root.
$versionFile = 'Cargo.toml'
$versionRegex = '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"'
if (Test-Path -LiteralPath 'release.config.psd1') {
    $cfg = Import-PowerShellDataFile -LiteralPath 'release.config.psd1'
    if ($cfg.Repo -and -not $PSBoundParameters.ContainsKey('Repo')) { $Repo = $cfg.Repo }
    if ($cfg.Asset) { $assetTemplate = $cfg.Asset }
    if ($cfg.VersionFile) { $versionFile = $cfg.VersionFile }
    if ($cfg.VersionRegex) { $versionRegex = $cfg.VersionRegex }
}

$versionText = Get-Content -LiteralPath $versionFile -Raw
if ($versionText -notmatch $versionRegex) {
    throw "無法從 $versionFile 讀取版本"
}
$version = $Matches[1]
if (-not $Tag) { $Tag = "v$version" }
if ($Tag.TrimStart('v') -ne $version) { throw "標籤 $Tag 與 Cargo.toml 版本 $version 不一致" }
if (-not $Setup) {
    if (-not $assetTemplate) { $assetTemplate = 'TorControlPanel-RS-{version}-x64.exe' }
    $Setup = Join-Path 'dist' ($assetTemplate.Replace('{version}', $version))
}
if (-not (Test-Path -LiteralPath $Setup)) { throw "找不到 $Setup，請先執行 scripts\build-release.ps1" }

$key = $env:TAURI_SIGNING_PRIVATE_KEY
if (-not $key) { throw '缺少 TAURI_SIGNING_PRIVATE_KEY（私鑰內容或私鑰檔案路徑）' }
if ($null -eq $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) { $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = '' }

$sig = "$Setup.sig"
Remove-Item -LiteralPath $sig -ErrorAction SilentlyContinue

# Normalise the key to what the Tauri CLI expects: base64 of the minisign secret-key file
# (`untrusted comment: …` + key line). Accepted inputs: a path to the key file, that base64
# text (what `tauri signer generate` writes), the raw minisign text, or base64 applied twice.
# Only the detected form is printed, never the key.
function Get-Utf8FromBase64([string]$s) {
    try { return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) } catch { return $null }
}
$isFile = $false
try { $isFile = Test-Path -LiteralPath $key -PathType Leaf -ErrorAction SilentlyContinue } catch { }
if ($isFile) {
    $key = Get-Content -LiteralPath $key -Raw
    $form = 'key file path'
} else {
    $form = 'inline secret'
}
# Pasting / piping can add invisible characters: Windows PowerShell 5.1 re-encodes text piped to
# a native program (e.g. `$k | gh secret set …`) and prepends a UTF-8 BOM; copy-paste may add
# zero-width spaces or surrounding quotes. Strip them; base64 never contains them.
function Remove-Invisible([string]$s) {
    if ($null -eq $s) { return $s }
    $s = $s -replace "[\uFEFF\u200B\u200C\u200D\u2060\u00A0]", ''
    $s = $s.Trim()
    while ($s.Length -ge 2 -and (($s[0] -eq '"' -and $s[-1] -eq '"') -or ($s[0] -eq "'" -and $s[-1] -eq "'"))) {
        $s = $s.Substring(1, $s.Length - 2).Trim()
    }
    return $s
}
$rawLength = $key.Length
$key = Remove-Invisible $key
if ($key.Length -ne $rawLength) {
    Write-Host "    signing key: removed $($rawLength - $key.Length) invisible / quote / whitespace character(s)"
}
if ($env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) {
    # Only invisible characters and line breaks: a password may legitimately contain spaces or quotes.
    $pw = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD -replace "[\uFEFF\u200B\u200C\u200D\u2060]", ''
    $pw = $pw.TrimEnd("`r", "`n")
    if ($pw -ne $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) {
        Write-Host '    signing key password: removed invisible characters / trailing line break'
        $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $pw
    }
}
$compact = ($key -replace '\s', '')
$once = Get-Utf8FromBase64 $compact
if ($key.StartsWith('untrusted comment:')) {
    $key = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($key -replace "`r", '') + "`n"))
    $form += ', raw minisign text → base64'
} elseif ($once -and $once.TrimStart().StartsWith('untrusted comment:')) {
    $key = $compact
    $form += ', base64 minisign key'
} elseif ($once -and (Get-Utf8FromBase64 (($once.Trim()) -replace '\s', '')) -and
          (Get-Utf8FromBase64 (($once.Trim()) -replace '\s', '')).TrimStart().StartsWith('untrusted comment:')) {
    $key = ($once.Trim()) -replace '\s', ''
    $form += ', base64 encoded twice → decoded once'
} else {
    $hint = if ($once -and $once.Contains('public key')) { ' It looks like a PUBLIC key (.pub); the secret must be the private key file.' } else { '' }
    throw ("TAURI_SIGNING_PRIVATE_KEY is not a Tauri/minisign secret key ($form, length $($key.Length), raw length $rawLength)." + $hint +
        " Paste the whole content of the private key file (e.g. %USERPROFILE%\.tauri\tor-control-panel-rs.key) whose .pub matches assets/updater.pub.")
}
if ($once -and $once.Contains('public key') -and -not $once.Contains('secret key')) {
    throw 'TAURI_SIGNING_PRIVATE_KEY holds a PUBLIC key; use the private key file instead.'
}
Write-Host "    signing key: $form; password: $(if ($env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) { 'set' } else { 'empty' })"

# The signer is one fixed version, checked against the integrity recorded here, and is
# installed before the signing key is put in the environment (no install scripts run).
# To update: change $TauriCliVersion and copy the two values of
#   npm view @tauri-apps/cli@<version> dist.integrity
#   npm view @tauri-apps/cli-win32-x64-msvc@<version> dist.integrity
$TauriCliVersion = '2.13.1'
$TauriCliIntegrity = [ordered]@{
    '@tauri-apps/cli'                = 'sha512-vWZwWKQonYVj82KWxLXXfY4v6wao53t+yFaDvwe+widsox7UJ2yJlzM/RKPFRyjNABkg9RTG6m7QprmZuyHk7g=='
    '@tauri-apps/cli-win32-x64-msvc' = 'sha512-FR5e6ti5NKQxoq8fZ3CIYHg+vXIToeLqoZrWmxFvL4RexfKSzdXvm/1ZBtjSYL6EEZoXqYGn/iLzxUT6CrHJFQ=='
}
$toolDir = Join-Path $Root "target\tauri-cli-$TauriCliVersion"
New-Item -ItemType Directory -Force -Path $toolDir | Out-Null
& npm install --prefix $toolDir --no-audit --no-fund --ignore-scripts --package-lock=true "@tauri-apps/cli@$TauriCliVersion" | Out-Host
if ($LASTEXITCODE -ne 0) { throw "npm install @tauri-apps/cli@$TauriCliVersion failed (exit $LASTEXITCODE)" }
$lock = Get-Content -Raw -LiteralPath (Join-Path $toolDir 'package-lock.json') | ConvertFrom-Json -AsHashtable
foreach ($name in $TauriCliIntegrity.Keys) {
    $entry = $lock['packages']["node_modules/$name"]
    if (-not $entry -or $entry['version'] -ne $TauriCliVersion -or $entry['integrity'] -ne $TauriCliIntegrity[$name]) {
        throw "$name is not version $TauriCliVersion with the recorded integrity"
    }
}
$tauri = Join-Path $toolDir 'node_modules\.bin\tauri.cmd'
if (-not (Test-Path -LiteralPath $tauri)) { throw "tauri CLI not found in $toolDir" }

# The CLI reads the key / password from the environment, so neither appears on a command line.
$savedKey = $env:TAURI_SIGNING_PRIVATE_KEY
try {
    $env:TAURI_SIGNING_PRIVATE_KEY = $key
    Remove-Item Env:\TAURI_SIGNING_PRIVATE_KEY_PATH -ErrorAction SilentlyContinue
    & $tauri signer sign $Setup
    if ($LASTEXITCODE -ne 0) {
        throw "tauri signer sign failed (exit $LASTEXITCODE): check that TCP_UPDATER_KEY / TCP_UPDATER_KEY_PASSWORD match the key in assets/updater.pub"
    }
} finally {
    $env:TAURI_SIGNING_PRIVATE_KEY = $savedKey
    Remove-Item Env:\TAURI_SIGNING_PRIVATE_KEY_PATH -ErrorAction SilentlyContinue
}
if (-not (Test-Path -LiteralPath $sig)) { throw "沒有產生 $sig" }

$signature = (Get-Content -LiteralPath $sig -Raw).Trim()
$asset = Split-Path -Leaf $Setup
$manifest = [ordered]@{
    version   = $version
    notes     = $Notes
    pub_date  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    platforms = [ordered]@{
        'windows-x86_64' = [ordered]@{
            signature = $signature
            url       = "https://github.com/$Repo/releases/download/$Tag/$asset"
        }
    }
}
$out = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $Setup).Path) 'latest.json'
[IO.File]::WriteAllText($out, ($manifest | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "已產生 $out 與 $sig" -ForegroundColor Green
