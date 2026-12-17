# release.config.psd1 — the only project-specific values of the shared release standard
# (same as CBXShell-RS and NasLanManager). Scripts that read it:
#   scripts\release-manifest.ps1, scripts\approve-release.ps1
@{
    # GitHub owner/repo that hosts the releases (must match tcp_core::update::REPO)
    Repo              = 'ppundsh/tor-control-panel-rs'
    # Program file built into dist\ and attached to every release; {version} is replaced
    Asset             = 'TorControlPanel-RS-{version}-x64.exe'
    # First line of the approval statement; must equal tcp_core::update_core::APPROVAL_NAMESPACE
    ApprovalNamespace = 'tor-control-panel-rs-release'
    # Where the version lives, and a regex whose first group captures it
    VersionFile       = 'Cargo.toml'
    VersionRegex      = '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"'
}
