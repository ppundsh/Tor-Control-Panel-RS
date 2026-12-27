# Tests the control client against a real Tor (crates/tcp-win32/tests/live_tor.rs). Run it
# before a release; it needs the network and is not part of `ds check`.
#   -TorDir  folder that holds tor.exe (Tor Expert Bundle)
# Tor runs with a data folder of its own under target\ and the ports 19050 and 19051.
# Exit code: 0 passed, 1 failed, 2 not run (no result, for example without a network).
param([Parameter(Mandatory)][string]$TorDir)
$ErrorActionPreference = 'Continue'
if (-not (Test-Path -LiteralPath (Join-Path $TorDir 'tor.exe') -PathType Leaf)) {
    Write-Host "NOT RUN: no tor.exe in $TorDir" -ForegroundColor Yellow
    exit 2
}
$env:TCP_LIVE_TOR = Convert-Path -LiteralPath $TorDir
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
cargo test --locked -p tcp-win32 --test live_tor -- --ignored --nocapture 2>&1 |
    ForEach-Object { "$_" } | Tee-Object -Variable lines | Write-Host
$code = $LASTEXITCODE
if ($lines -match 'NOT RUN: ') { Write-Host 'Live Tor test: NOT RUN' -ForegroundColor Yellow; exit 2 }
if ($code -ne 0) { Write-Host 'Live Tor test: FAILED' -ForegroundColor Red; exit 1 }
Write-Host 'Live Tor test: passed' -ForegroundColor Green
exit 0
