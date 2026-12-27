# The checks of `ds check` (.dev-standards.json). Output goes to checks.log (gitignored).
# Exit code 0 only when every step passes; the dev-standards gates rely on that.
#   docs   whitespace of the changes, syntax of the PowerShell scripts
#   core   docs, clippy, and the tests except those of tcp-win32 (they open windows)
#   full   docs, clippy and all tests (`ds check` itself adds gitleaks and cargo deny)
# There is no `cargo fmt --check`: the code does not follow rustfmt (CLAUDE.md, section 8).
param([ValidateSet('docs', 'core', 'full')][string]$Scope = 'full')
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$log = Join-Path $root 'checks.log'
'' | Out-File -FilePath $log -Encoding utf8
# cmd would run a cargo.cmd in the project before the one in PATH.
$env:NoDefaultCurrentDirectoryInExePath = '1'
$failed = @()

function Write-Result([string]$name, [bool]$ok) {
    if ($ok) { Write-Host '    ok' -ForegroundColor Green }
    else { $script:failed += $name; Write-Host '    FAILED' -ForegroundColor Red }
}

Write-Host '==> PowerShell syntax'
$bad = 0
foreach ($f in Get-ChildItem -LiteralPath $PSScriptRoot -Filter *.ps1 -File) {
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errors)
    foreach ($e in $errors) { $bad++; "$($f.Name):$($e.Extent.StartLineNumber): $($e.Message)" | Tee-Object -FilePath $log -Append | Write-Host }
}
Write-Result 'PowerShell syntax' ($bad -eq 0)

$steps = @(@{ Name = 'whitespace'; Cmd = 'git -c core.whitespace=cr-at-eol diff --check main...HEAD' })
if ($Scope -ne 'docs') {
    $steps += @{ Name = 'cargo clippy'; Cmd = 'cargo clippy --workspace --all-targets --locked -- -D warnings' }
    $tests = 'cargo test --workspace --locked'
    if ($Scope -eq 'core') { $tests += ' --exclude tcp-win32' }
    $steps += @{ Name = 'cargo test'; Cmd = $tests }
}
foreach ($s in $steps) {
    Write-Host "==> $($s.Name)"
    "==> $($s.Name)" | Out-File -FilePath $log -Append -Encoding utf8
    $output = cmd /c "$($s.Cmd) 2>&1"
    $code = $LASTEXITCODE
    $output | Out-File -FilePath $log -Append -Encoding utf8
    if ($code -ne 0) { $output | Select-Object -Last 20 | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow } }
    Write-Result $s.Name ($code -eq 0)
}
if ($failed.Count -gt 0) { Write-Host "Failed: $($failed -join ', ') (see checks.log)" -ForegroundColor Red; exit 1 }
Write-Host "All checks passed ($Scope)." -ForegroundColor Green
exit 0
