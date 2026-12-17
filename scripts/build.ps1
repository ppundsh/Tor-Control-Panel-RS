# Build, lint and test tor-control-panel-rs with live output.
#
# Each cargo step runs as its own process. Its stdout/stderr go to per-run temp files
# that this script tails while the step runs, so the console shows progress live and
# the full text also ends up in target\build-<step>.log.
#
# The output is not piped because some cargo builds leave a background process (build
# GC) holding the output handle; a pipe would then never close and the step would
# look stuck. With files, the script only waits for cargo itself to exit.
#
#   target\build-summary.txt   step results and times
#   target\build-deny.log / build-clippy.log / build-test.log / build-release.log
#
# Supply chain: the "deny" step runs cargo-deny (deny.toml) against the RustSec
# advisory database (known malicious, vulnerable or yanked crate versions) and allows
# crates only from crates.io. Every cargo step uses --locked, so the exact versions
# and SHA-256 checksums recorded in Cargo.lock are used; a changed download or a
# Cargo.lock that would need updating stops the build.

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$utf8 = New-Object System.Text.UTF8Encoding($false)

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$target = Join-Path $root 'target'
$tmpDir = Join-Path $target 'build-tmp'
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
# Old temp files may still be held by a finished build's background process; ignore.
Get-ChildItem $tmpDir -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddMinutes(-10) } |
    Remove-Item -ErrorAction SilentlyContinue

$summary = Join-Path $target 'build-summary.txt'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$lines = @("=== tor-control-panel-rs build $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ===")
foreach ($tool in 'cargo', 'rustc') {
    try { $lines += (& $tool --version 2>$null) } catch { $lines += "${tool}: not found" }
}
[System.IO.File]::WriteAllLines($summary, $lines, $utf8)
$lines | ForEach-Object { Write-Host $_ -ForegroundColor DarkGray }

function Write-ColoredLine([string]$line) {
    $color = $null
    if ($line -match '^\s*error(\[|:)|^error:|FAILED|panicked') { $color = 'Red' }
    elseif ($line -match '^\s*warning(\[|:)') { $color = 'Yellow' }
    elseif ($line -match 'test result: ok|^\s*Finished ') { $color = 'Green' }
    elseif ($line -match '^\s*(Compiling|Checking|Running|Doc-tests)\b') { $color = 'Cyan' }
    if ($color) { Write-Host $line -ForegroundColor $color } else { Write-Host $line }
}

# Tails a file that another process is still writing (opened with shared access).
class Tail {
    [string]$Path
    [long]$Pos = 0
    [System.Text.Decoder]$Dec = [System.Text.Encoding]::UTF8.GetDecoder()
    [System.Text.StringBuilder]$Pending = [System.Text.StringBuilder]::new()
    Tail([string]$p) { $this.Path = $p }

    # Returns the complete lines written since the last call (all text when $flush).
    [string[]] Read([bool]$flush) {
        if (Test-Path $this.Path) {
            $fs = [System.IO.File]::Open($this.Path, 'Open', 'Read', 'ReadWrite, Delete')
            try {
                if ($fs.Length -gt $this.Pos) {
                    $fs.Seek($this.Pos, 'Begin') | Out-Null
                    $buf = [byte[]]::new([int]($fs.Length - $this.Pos))
                    $n = $fs.Read($buf, 0, $buf.Length)
                    $this.Pos += $n
                    $chars = [char[]]::new($this.Dec.GetCharCount($buf, 0, $n))
                    $this.Dec.GetChars($buf, 0, $n, $chars, 0) | Out-Null
                    $this.Pending.Append($chars) | Out-Null
                }
            } finally { $fs.Dispose() }
        }
        $text = $this.Pending.ToString()
        $cut = $text.LastIndexOf("`n")
        if ($flush) { $cut = $text.Length - 1 }
        if ($cut -lt 0) { return @() }
        $done = $text.Substring(0, $cut + 1)
        $this.Pending.Clear().Append($text.Substring($cut + 1)) | Out-Null
        return $done.TrimEnd("`r", "`n") -split "`r?`n"
    }
}

function Invoke-Step([string]$name, [string]$cargoArgs) {
    Write-Host ""
    Write-Host "[step] cargo $cargoArgs" -ForegroundColor White
    $out = Join-Path $tmpDir "$name-$stamp.out"
    $err = Join-Path $tmpDir "$name-$stamp.err"
    $log = Join-Path $target "build-$name.log"
    $writer = New-Object System.IO.StreamWriter($log, $false, $utf8)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = Start-Process -FilePath 'cargo' -ArgumentList $cargoArgs -NoNewWindow -PassThru `
        -RedirectStandardOutput $out -RedirectStandardError $err
    $null = $proc.Handle  # keeps ExitCode available after the process ends (PS 5.1)
    $tails = @([Tail]::new($err), [Tail]::new($out))
    try {
        while (-not $proc.HasExited) {
            foreach ($t in $tails) {
                foreach ($l in $t.Read($false)) { Write-ColoredLine $l; $writer.WriteLine($l) }
            }
            Start-Sleep -Milliseconds 200
        }
        $proc.WaitForExit()
        foreach ($t in $tails) {
            foreach ($l in $t.Read($true)) { if ($l -ne '') { Write-ColoredLine $l; $writer.WriteLine($l) } }
        }
    } finally { $writer.Dispose() }
    $sw.Stop()
    $code = $proc.ExitCode
    $secs = [math]::Round($sw.Elapsed.TotalSeconds)
    $res = if ($code -eq 0) { 'OK' } else { "FAILED ($code)" }
    Write-Host "[step] $name $res, ${secs}s" -ForegroundColor ($(if ($code -eq 0) { 'Green' } else { 'Red' }))
    [System.IO.File]::AppendAllText($summary, "$name=$code (${secs}s)`r`n", $utf8)
    return $code
}

$results = [ordered]@{}
# cargo-deny is a separate tool; a missing one is a failed step (not skipped silently).
$hasDeny = $false
try { & cargo deny --version *> $null; $hasDeny = ($LASTEXITCODE -eq 0) } catch { $hasDeny = $false }
if ($hasDeny) {
    $results.deny = Invoke-Step 'deny' 'deny --locked check advisories bans sources'
} else {
    Write-Host ""
    Write-Host "[step] deny: cargo-deny is not installed. Install it once with:" -ForegroundColor Red
    Write-Host "         cargo install --locked cargo-deny --version 0.22.3" -ForegroundColor Red
    [System.IO.File]::AppendAllText($summary, "deny=missing (cargo install --locked cargo-deny --version 0.22.3)`r`n", $utf8)
    $results.deny = 127
}
$results.clippy = Invoke-Step 'clippy' 'clippy --locked --workspace --all-targets -- -D warnings'
$results.test = Invoke-Step 'test' 'test --locked --workspace'
$results.release = Invoke-Step 'release' 'build --locked --release'
[System.IO.File]::AppendAllText($summary, "done`r`n", $utf8)

Write-Host ""
Write-Host "=== Results ===" -ForegroundColor White
foreach ($k in $results.Keys) {
    $ok = $results[$k] -eq 0
    Write-Host ("  {0,-8} {1}" -f $k, $(if ($ok) { 'OK' } else { "FAILED ($($results[$k]))" })) `
        -ForegroundColor ($(if ($ok) { 'Green' } else { 'Red' }))
}
$exe = Join-Path $target 'release\TorControlPanel-RS.exe'
if ($results.release -eq 0 -and (Test-Path $exe)) { Write-Host "  exe: $exe" -ForegroundColor DarkGray }
Write-Host "  logs: target\build-*.log, target\build-summary.txt" -ForegroundColor DarkGray
$failed = @($results.Values | Where-Object { $_ -ne 0 }).Count
exit $failed
