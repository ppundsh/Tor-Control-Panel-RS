<#
.SYNOPSIS
  Removes the automatic start, all profiles and the data Tor Control Panel RS keeps on
  this computer.

.DESCRIPTION
  Messages are shown in Chinese when the Windows display language is Chinese, and in
  English otherwise. A Chinese version of this help follows it.

  What is removed (only this program's own data):
    1. Automatic start: the values in HKCU\Software\Microsoft\Windows\CurrentVersion\Run
       named "Tor Control Panel RS" or "Tor Control Panel RS (profile name)" whose command
       contains --autostart, and their Task Manager records (StartupApproved\Run).
    2. Profiles: Data\<profile>\ in the program folder (only subfolders that really are
       profiles of this program; settings.toml, torrc, tor_data, caches, logs and the
       window state window.ron).
    3. Data left by earlier versions, if any: %APPDATA%\TcpRs and
       %APPDATA%\Tor Control Panel RS.
    4. Files left by a program update: TorControlPanel-RS.exe.old / .new.
    5. Windows Firewall rules created when Tor was allowed through the firewall: rules for
       any program in the program folder (tor.exe, pluggable transports, etc.) or for the
       custom Tor path of a profile. This needs administrator rights; the script asks for
       them (UAC) when needed.

  Not removed: the program itself (TorControlPanel-RS.exe), a Tor program you chose
  yourself, and the settings of other programs. Port forwardings created on the router
  through UPnP (server mode) cannot be removed by this script; check the router's
  administration page.

  Note: tor_data holds the private keys of onion services and the client authorization
  keys. They cannot be recovered once deleted; use -BackupTo to back them up first.

.PARAMETER ExeDir
  The program folder (used to find Data\ and files left by an update). When omitted, the
  folder of this script and ..\target\release are tried in turn.

.PARAMETER BackupTo
  Copies all profile folders to this folder before deleting them (in a subfolder named
  with the date and time).

.PARAMETER Force
  Runs without asking for confirmation.

.PARAMETER FirewallRuleIds
  Internal: the firewall rules to delete (Base64) when run again as administrator.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -BackupTo D:\Backup -WhatIf
#>

<#
用途
  移除 Tor Control Panel RS 在本機留下的自動啟動設定與所有設定檔、資料。

說明
  會清除的項目（只限本程式自己的資料）：
    1. 開機自動啟動：HKCU\Software\Microsoft\Windows\CurrentVersion\Run 中，名稱為
       「Tor Control Panel RS」或「Tor Control Panel RS (設定檔名稱)」且指令含 --autostart 的值，
       以及工作管理員「啟動應用程式」對應的停用記錄（StartupApproved\Run）。
    2. 設定檔：程式所在資料夾下的 Data\<設定檔>\（僅限其中確實是本程式設定檔的子資料夾；
       含 settings.toml、torrc、tor_data、快取、記錄檔與視窗狀態 window.ron）。
    3. 舊版本留下的資料（若存在）：%APPDATA%\TcpRs 與 %APPDATA%\Tor Control Panel RS。
    4. 程式更新殘留：TorControlPanel-RS.exe.old / .new。
    5. Windows 防火牆規則：允許 Tor 通過防火牆時建立的規則，即程式指向程式資料夾內任何
       程式（tor.exe、可插拔傳輸等），或設定檔中自訂 Tor 路徑的規則。刪除防火牆規則需要
       系統管理員權限，腳本會在需要時要求提升權限（UAC）。

  不會刪除：程式本身（TorControlPanel-RS.exe）、您自行指定的 Tor 程式、其他程式的設定。
  路由器上由 UPnP 建立的連接埠轉發（伺服器模式）無法由本腳本移除，請在路由器管理頁面確認。

  注意：tor_data 內含洋蔥服務的私鑰與用戶端授權金鑰，刪除後無法復原；
  如需保留，請使用 -BackupTo 先備份。

參數 -ExeDir
  程式所在資料夾（用來找可攜模式的 Data\ 與更新殘留檔）。省略時，依序嘗試本腳本所在資料夾
  與 ..\target\release。

參數 -BackupTo
  刪除前先把所有設定檔資料夾複製到此資料夾（會建立含日期時間的子資料夾）。

參數 -Force
  不詢問確認，直接執行。

參數 -FirewallRuleIds
  內部使用：以系統管理員身分重新執行時，要刪除的防火牆規則（Base64）。
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string]$ExeDir,
    [string]$BackupTo,
    [switch]$Force,
    [string]$FirewallRuleIds
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$AppName = 'Tor Control Panel RS'
$ExeName = 'TorControlPanel-RS.exe'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$ApprovedKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$NamePattern = '^' + [regex]::Escape($AppName) + '( \(.+\))?$'

# Messages follow the Windows display language: Chinese, or English for any other.
$Chinese = [Globalization.CultureInfo]::CurrentUICulture.Name -like 'zh*'
function L([string]$En, [string]$Zh) { if ($Chinese) { $Zh } else { $En } }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# --- Elevated step: only delete the firewall rules the first run listed -------------
if ($FirewallRuleIds) {
    $ids = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($FirewallRuleIds)) -split "`n" | Where-Object { $_ }
    $bad = 0
    foreach ($id in $ids) {
        try { Remove-NetFirewallRule -Name $id -ErrorAction Stop; Write-Host (L "Deleted firewall rule $id" "已刪除防火牆規則 $id") }
        catch { Write-Warning (L "Could not delete firewall rule ${id}: $_" "無法刪除防火牆規則 ${id}：$_"); $bad++ }
    }
    if ($bad -gt 0) { Start-Sleep -Seconds 5; exit 2 }
    Start-Sleep -Seconds 2
    exit 0
}

function Test-ProfileDir([string]$Dir) {
    # A folder made by this program: it holds settings.toml, torrc, tor_data or lock.tcp.
    foreach ($n in 'settings.toml', 'torrc', 'tor_data', 'lock.tcp') {
        if (Test-Path -LiteralPath (Join-Path $Dir $n)) { return $true }
    }
    return $false
}

# --- The program must not be running -----------------------------------------------
$running = @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($ExeName)) -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    Write-Host (L "Tor Control Panel RS is running ($($running.Count)). Quit it completely from the tray menu, then run this script again." `
        "Tor Control Panel RS 正在執行中（$($running.Count) 個）。請先從系統匣選單完全結束程式，再執行本腳本。") -ForegroundColor Yellow
    exit 1
}

# --- Program folder ----------------------------------------------------------------
if (-not $ExeDir) {
    foreach ($c in @($PSScriptRoot, (Join-Path $PSScriptRoot '..\target\release'))) {
        if ($c -and (Test-Path -LiteralPath (Join-Path $c $ExeName))) { $ExeDir = (Resolve-Path -LiteralPath $c).Path; break }
    }
}
if ($ExeDir -and -not (Test-Path -LiteralPath $ExeDir)) { throw (L "Program folder not found: $ExeDir" "找不到指定的程式資料夾：$ExeDir") }

# --- Collect what to remove --------------------------------------------------------
$runValues = @()
if (Test-Path -LiteralPath $RunKey) {
    $props = Get-ItemProperty -LiteralPath $RunKey
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -match $NamePattern -and "$($p.Value)" -match '--autostart') {
            $runValues += [pscustomobject]@{ Name = $p.Name; Value = "$($p.Value)" }
        }
    }
}
$approvedValues = @()
if (Test-Path -LiteralPath $ApprovedKey) {
    $props = Get-ItemProperty -LiteralPath $ApprovedKey
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -match $NamePattern) { $approvedValues += $p.Name }
    }
}

$dirs = @()
$profileDirs = @()   # for the backup
$appDataRoot = Join-Path $env:APPDATA 'TcpRs'
if (Test-Path -LiteralPath $appDataRoot) {
    $dirs += $appDataRoot
    $profileDirs += @(Get-ChildItem -LiteralPath $appDataRoot -Directory | ForEach-Object { $_.FullName })
}
$eframeDir = Join-Path $env:APPDATA $AppName
if (Test-Path -LiteralPath $eframeDir) { $dirs += $eframeDir }

$files = @()
if ($ExeDir) {
    $portable = Join-Path $ExeDir 'Data'
    if (Test-Path -LiteralPath $portable) {
        foreach ($d in Get-ChildItem -LiteralPath $portable -Directory) {
            if (Test-ProfileDir $d.FullName) { $dirs += $d.FullName; $profileDirs += $d.FullName }
        }
    }
    foreach ($suffix in '.old', '.new') {
        $f = Join-Path $ExeDir ($ExeName + $suffix)
        if (Test-Path -LiteralPath $f) { $files += $f }
    }
}

# --- Firewall rules for programs in the program folder (or the custom Tor) ---------
$fwPrefixes = @()
$fwExact = @()
if ($ExeDir) { $fwPrefixes += ((Resolve-Path -LiteralPath $ExeDir).Path.TrimEnd('\') + '\') }
foreach ($d in $profileDirs) {
    $st = Join-Path $d 'settings.toml'
    if (Test-Path -LiteralPath $st) {
        # TOML basic string ("C:\\x") or literal string ('C:\x').
        $m = Select-String -LiteralPath $st -Pattern ('^\s*custom_tor_path\s*=\s*(?:"(.+)"|' + "'(.+)')\s*$") | Select-Object -First 1
        if ($m) {
            $g = $m.Matches[0].Groups
            $tp = if ($g[1].Success) { $g[1].Value -replace '\\\\', '\' } else { $g[2].Value }
            if ($tp -match '\.exe$') { $fwExact += $tp }
            elseif ($tp) { $fwPrefixes += ($tp.TrimEnd('\') + '\') }
        }
    }
}
$fwRules = @()
if ($fwPrefixes.Count -gt 0 -or $fwExact.Count -gt 0) {
    $filters = @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)
    foreach ($f in $filters) {
        $prog = [Environment]::ExpandEnvironmentVariables("$($f.Program)")
        if (-not $prog -or $prog -eq 'Any' -or $prog -eq 'System') { continue }
        $hit = ($fwExact | Where-Object { $prog -ieq $_ }) -or ($fwPrefixes | Where-Object { $prog.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) })
        if ($hit) {
            foreach ($r in @($f | Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
                $fwRules += [pscustomobject]@{ Name = $r.Name; DisplayName = $r.DisplayName; Direction = "$($r.Direction)"; Program = $prog }
            }
        }
    }
    $fwRules = @($fwRules | Sort-Object Name -Unique)
}

# --- Tor processes still using a profile folder ------------------------------------
$torProcs = @()
if ($profileDirs.Count -gt 0) {
    $torProcs = @(Get-CimInstance Win32_Process -Filter "Name = 'tor.exe'" -ErrorAction SilentlyContinue | Where-Object {
        $cl = "$($_.CommandLine)"
        $profileDirs | Where-Object { $cl.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
    })
}

# --- Show the plan -----------------------------------------------------------------
Write-Host ''
Write-Host (L 'The following will be removed:' '將移除下列項目：') -ForegroundColor Cyan
if ($runValues.Count -eq 0 -and $approvedValues.Count -eq 0 -and $dirs.Count -eq 0 -and $files.Count -eq 0 -and $fwRules.Count -eq 0) {
    Write-Host (L '  (No settings or data of this program were found)' '  （沒有找到任何本程式的設定或資料）')
    exit 0
}
foreach ($v in $runValues) { Write-Host "  $(L '[Automatic start]' '[開機自動啟動]') $($v.Name) = $($v.Value)" }
foreach ($v in $approvedValues) { Write-Host "  $(L '[Startup apps record]' '[啟動應用程式記錄]') $v" }
foreach ($d in $dirs) { Write-Host "  $(L '[Folder]' '[資料夾]') $d" }
foreach ($f in $files) { Write-Host "  $(L '[File]' '[檔案]') $f" }
foreach ($r in $fwRules) { Write-Host "  $(L '[Firewall rule]' '[防火牆規則]') $($r.DisplayName) ($($r.Direction)) -> $($r.Program)" }
foreach ($t in $torProcs) { Write-Host "  $(L '[Stop Tor process]' '[結束 Tor 程序]') PID $($t.ProcessId)" }
if (-not $ExeDir) {
    Write-Host (L '  (No program folder: Data\ and firewall rules are not covered; set it with -ExeDir)' `
        '  （未指定程式資料夾：Data\ 與防火牆規則不在清理範圍內，可用 -ExeDir 指定）') -ForegroundColor DarkGray
}
Write-Host ''
Write-Host (L 'Note: the onion service private keys and authorization keys in the profiles cannot be recovered once deleted.' `
    '注意：設定檔中的洋蔥服務私鑰與授權金鑰刪除後無法復原。') -ForegroundColor Yellow
if ($BackupTo) { Write-Host (L "A backup is made first in: $BackupTo" "刪除前會先備份到：$BackupTo") -ForegroundColor Yellow }

if (-not $Force -and -not $WhatIfPreference) {
    $answer = Read-Host (L 'Remove all of these? Type YES to continue' '確定要全部移除嗎？請輸入 YES 繼續')
    if ($answer -cne 'YES') { Write-Host (L 'Cancelled; nothing was changed.' '已取消，未做任何變更。'); exit 0 }
}

# --- Backup ------------------------------------------------------------------------
if ($BackupTo -and $profileDirs.Count -gt 0) {
    $dest = Join-Path $BackupTo ('TorControlPanelRS-backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    if ($PSCmdlet.ShouldProcess($dest, (L 'Back up profiles' '備份設定檔'))) {
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        foreach ($d in $profileDirs) {
            $name = (Split-Path -Leaf (Split-Path -Parent $d)) + '_' + (Split-Path -Leaf $d)
            Copy-Item -LiteralPath $d -Destination (Join-Path $dest $name) -Recurse -Force
        }
        Write-Host (L "Backed up to $dest" "已備份到 $dest") -ForegroundColor Green
    }
}

# --- Remove ------------------------------------------------------------------------
$failed = 0
foreach ($t in $torProcs) {
    if ($PSCmdlet.ShouldProcess("tor.exe PID $($t.ProcessId)", (L 'Stop process' '結束程序'))) {
        try { Stop-Process -Id $t.ProcessId -Force; Start-Sleep -Milliseconds 500 } catch { Write-Warning $_; $failed++ }
    }
}
foreach ($v in $runValues) {
    if ($PSCmdlet.ShouldProcess("$RunKey\$($v.Name)", (L 'Delete registry value' '刪除登錄值'))) {
        try { Remove-ItemProperty -LiteralPath $RunKey -Name $v.Name } catch { Write-Warning $_; $failed++ }
    }
}
foreach ($v in $approvedValues) {
    if ($PSCmdlet.ShouldProcess("$ApprovedKey\$v", (L 'Delete registry value' '刪除登錄值'))) {
        try { Remove-ItemProperty -LiteralPath $ApprovedKey -Name $v } catch { Write-Warning $_; $failed++ }
    }
}
foreach ($f in $files) {
    if ($PSCmdlet.ShouldProcess($f, (L 'Delete file' '刪除檔案'))) {
        try { Remove-Item -LiteralPath $f -Force } catch { Write-Warning $_; $failed++ }
    }
}
foreach ($d in $dirs) {
    if ($PSCmdlet.ShouldProcess($d, (L 'Delete folder' '刪除資料夾'))) {
        try { Remove-Item -LiteralPath $d -Recurse -Force } catch { Write-Warning $_; $failed++ }
    }
}
if ($fwRules.Count -gt 0) {
    $names = ($fwRules | ForEach-Object { $_.Name }) -join "`n"
    if ($PSCmdlet.ShouldProcess((L "$($fwRules.Count) firewall rule(s)" "$($fwRules.Count) 條防火牆規則"), (L 'Delete' '刪除'))) {
        if (Test-Admin) {
            foreach ($r in $fwRules) {
                try { Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop } catch { Write-Warning $_; $failed++ }
            }
        } else {
            # Removing firewall rules needs administrator rights: run only that step elevated.
            Write-Host (L 'Deleting firewall rules needs administrator rights; Windows will ask for them (UAC)...' `
                '刪除防火牆規則需要系統管理員權限，將要求提升權限（UAC）…') -ForegroundColor Yellow
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($names))
            try {
                $proc = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @(
                    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-FirewallRuleIds', $b64)
                if ($proc.ExitCode -ne 0) { $failed++ }
            } catch {
                Write-Warning (L "Administrator rights were not granted; the firewall rules were not deleted: $_" "未取得系統管理員權限，防火牆規則未刪除：$_")
                $failed++
            }
        }
    }
}
if ($ExeDir) {
    # An empty Data\ left behind by the portable mode.
    $portable = Join-Path $ExeDir 'Data'
    if ((Test-Path -LiteralPath $portable) -and -not (Get-ChildItem -LiteralPath $portable -Force | Select-Object -First 1)) {
        if ($PSCmdlet.ShouldProcess($portable, (L 'Delete empty folder' '刪除空資料夾'))) { Remove-Item -LiteralPath $portable -Force }
    }
}

Write-Host ''
if ($WhatIfPreference) {
    Write-Host (L '(-WhatIf: listed only, nothing was changed)' '（-WhatIf：僅列出，未做任何變更）')
} elseif ($failed -eq 0) {
    Write-Host (L 'Done. The program itself (TorControlPanel-RS.exe) was not deleted; delete the file if you no longer need it.' `
        '清理完成。程式本身（TorControlPanel-RS.exe）未刪除，如不再使用可直接刪除該檔案。') -ForegroundColor Green
} else {
    Write-Host (L "Done, but $failed item(s) could not be removed; see the warnings above." `
        "清理完成，但有 $failed 個項目無法移除，請查看上方警告。") -ForegroundColor Yellow
    exit 2
}
