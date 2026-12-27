# Builds the release program and puts the files of a GitHub release into dist\, under the
# fixed names that release-manifest.ps1 (dev-standards) renames:
#   setup.exe       the program itself, which the updater downloads (there is no installer)
#   portable.zip    the program, README, LICENSE and the clean-up script
#   sbom.cdx.json   what the program contains (CycloneDX)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

$meta = cargo metadata --format-version 1 --no-deps --locked | ConvertFrom-Json
$targetDir = [IO.Path]::GetFullPath($meta.target_directory)
$version = ($meta.packages | Where-Object { $_.name -eq 'tcp-gui' }).version

# Supply chain gate (deny.toml): known vulnerabilities, banned or duplicate crates and
# crates from unexpected sources stop the release. A missing cargo-deny, or another
# version than the one releases are checked with, stops it too.
$DenyVersion = '0.22.3'
Write-Host "==> cargo deny check advisories bans sources"
$denyFound = ''
try { $denyFound = (& cargo deny --version 2>$null | Out-String).Trim() } catch { $denyFound = '' }
if ($denyFound -ne "cargo-deny $DenyVersion") {
    Write-Host "cargo-deny $DenyVersion is required (found: '$denyFound'). Install it with: cargo install --locked cargo-deny --version $DenyVersion" -ForegroundColor Red
    exit 1
}
cargo deny --locked check advisories bans sources
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host "==> cargo build --locked --release (v$version)"
cargo build --locked --release -p tcp-gui
if ($LASTEXITCODE -ne 0) { exit 1 }

$exe = Join-Path $targetDir 'release\TorControlPanel-RS.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "missing $exe" }
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$out = Join-Path $dist 'setup.exe'
Copy-Item -LiteralPath $exe -Destination $out -Force

# The package list built into the program. It is a windowed program: wait for its end.
$sbom = Join-Path $dist 'sbom.cdx.json'
$p = Start-Process -FilePath $out -ArgumentList '--write-sbom', "`"$sbom`"" -Wait -PassThru
if ($p.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $sbom)) { throw "writing $sbom failed (exit $($p.ExitCode))" }

# Portable package: the program under its normal name, plus README, LICENSE and the
# clean-up script (uninstall.cmd / uninstall.ps1).
$stage = Join-Path $targetDir "portable-$version-$PID"
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item -LiteralPath $exe -Destination (Join-Path $stage 'TorControlPanel-RS.exe')
foreach ($f in 'README.md', 'README.zh-TW.md', 'LICENSE') { Copy-Item -LiteralPath $f -Destination $stage }
foreach ($f in 'scripts\uninstall.ps1', 'scripts\uninstall.cmd') { Copy-Item -LiteralPath $f -Destination $stage }
$zip = Join-Path $dist 'portable.zip'
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force

$mb = [math]::Round((Get-Item $out).Length / 1MB, 1)
Write-Host "==> $out ($mb MB)" -ForegroundColor Green
Write-Host "==> $zip" -ForegroundColor Green
Write-Host "==> $sbom" -ForegroundColor Green
