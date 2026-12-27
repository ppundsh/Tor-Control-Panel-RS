# Project settings of the shared release standard (dev-standards docs/release-standard.md §5.1).
# Read by ds release, ds approve, ds github and scripts\release-manifest.ps1.
@{
    # GitHub owner/repo that hosts the releases (must match tcp_core::update::REPO)
    Repo              = 'ppundsh/tor-control-panel-rs'
    AppName           = 'Tor Control Panel RS'
    Description       = 'A Windows desktop app for running and managing Tor: connection status, circuits, bridges, onion services, country selection for relays, and a bookmark list of .onion sites.'
    Topics            = @('anonymity', 'desktop-app', 'egui', 'onion-service', 'privacy', 'rust', 'tor', 'tor-bridges', 'tor-gui', 'tor-network', 'windows', 'windows-11')
    Type              = 'A'
    # Start of every asset name. The updater downloads <AssetBase>-<version>-windows-x64-setup.exe,
    # which is the program itself: there is no installer.
    AssetBase         = 'tor-control-panel-rs'
    # First line of the approval statement; must equal tcp_core::update_core::APPROVAL_NAMESPACE
    ApprovalNamespace = 'tor-control-panel-rs-release'
    VersionFiles      = @(
        @{ Path = 'Cargo.toml'; Regex = '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"' }
    )
}
