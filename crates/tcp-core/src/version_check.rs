use crate::config::TorReleaseChannel;
use crate::models::TorVersion;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionCheckResult {
    pub current_version: Option<TorVersion>,
    pub consensus_recommended: Option<bool>,
    pub latest_consensus_version: Option<TorVersion>,
    pub latest_tor_version: Option<TorVersion>,
    pub latest_tor_tag: Option<String>,
    pub latest_is_prerelease: bool,
    pub channel: TorReleaseChannel,
    pub latest_expert_bundle: Option<String>,
    pub latest_expert_bundle_tor: Option<TorVersion>,
    pub download_url: String,
    pub status_message: String,
    pub update_available: bool,
}

impl Default for VersionCheckResult {
    fn default() -> Self {
        Self {
            current_version: None,
            consensus_recommended: None,
            latest_consensus_version: None,
            latest_tor_version: None,
            latest_tor_tag: None,
            latest_is_prerelease: false,
            channel: TorReleaseChannel::Stable,
            latest_expert_bundle: None,
            latest_expert_bundle_tor: None,
            download_url: "https://www.torproject.org/download/tor/".to_string(),
            status_message: crate::i18n::tr("core.version_check.not_checked_yet").to_string(),
            update_available: false,
        }
    }
}

/// Evaluates the running Tor version against consensus `client-versions`.
pub fn evaluate_against_consensus(
    current: TorVersion,
    recommended_list: &[TorVersion],
) -> (Option<bool>, Option<TorVersion>) {
    let latest = recommended_list.iter().copied().max();
    if recommended_list.is_empty() {
        return (None, None);
    }
    let is_ok = recommended_list.contains(&current) || latest.is_some_and(|m| current >= m);
    (Some(is_ok), latest)
}

/// Checks Tor Project's official distribution server for the latest C Tor release (`0.4.x.y`)
/// over HTTPS (rustls TLS). Never downloads or executes binaries automatically.
pub fn check_online_tor_release(
    current: Option<TorVersion>,
    channel: TorReleaseChannel,
    socks_proxy: Option<&str>,
) -> VersionCheckResult {
    let mut res = VersionCheckResult {
        current_version: current,
        channel,
        ..Default::default()
    };
    let include_alpha = channel == TorReleaseChannel::Alpha;

    let mut builder = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(if socks_proxy.is_some() { 45 } else { 10 }))
        .user_agent(concat!("tor-control-panel-rs/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = socks_proxy {
        // Hostnames are passed to the SOCKS5 proxy unresolved, so DNS also goes via Tor.
        match ureq::Proxy::new(p) {
            Ok(proxy) => builder = builder.proxy(proxy),
            // Never fall back to a direct connection when a proxy was requested.
            Err(_) => return res,
        }
    }
    let agent = builder.build();

    // Through Tor (`socks_proxy.is_some()`), strictly use official onion services
    // with no clearnet exit fallback.
    let via_tor = socks_proxy.is_some();
    let fetch = |url: &str| -> Option<String> {
        let target = crate::metrics::resolve_tor_url(url, via_tor);
        agent.get(&target).call().ok()?.into_string().ok()
    };

    if let Some(body) = fetch("https://dist.torproject.org/") {
        if let Some((ver, tag, is_pre)) = extract_latest_tor_source_info(&body, include_alpha) {
            res.latest_tor_version = Some(ver);
            res.latest_tor_tag = Some(tag);
            res.latest_is_prerelease = is_pre;
        }
    }

    if let Some(body) = fetch("https://www.torproject.org/download/tor/") {
        if let Some((bundle_ver, bundle_tor)) = extract_expert_bundle_info(&body, include_alpha) {
            res.latest_expert_bundle = Some(bundle_ver);
            res.latest_expert_bundle_tor = bundle_tor;
        }
    }

    // Primary comparison for Windows is Tor Expert Bundle's bundled Tor version,
    // falling back to the C Tor source tarball version if the download page is unavailable.
    let primary_target = res.latest_expert_bundle_tor.or(res.latest_tor_version);
    let target_desc = match (&res.latest_expert_bundle, res.latest_expert_bundle_tor, res.latest_tor_version) {
        (Some(eb), Some(tv), _) => Some(format!("Expert Bundle {eb} / tor {tv}")),
        (Some(eb), None, _) => Some(format!("Expert Bundle {eb}")),
        (None, _, Some(tv)) => Some(format!("tor {tv}")),
        _ => None,
    };

    match (current, primary_target, target_desc) {
        (Some(cur), Some(latest), Some(desc)) => {
            if latest > cur {
                res.update_available = true;
                res.status_message =
                    crate::trf!("core.version_check.new_tor_version_available_current", desc = desc, cur = cur);
            } else {
                res.update_available = false;
                res.status_message =
                    crate::trf!("core.version_check.tor_up_date_latest", cur = cur, desc = desc);
            }
        }
        (None, _, Some(desc)) => {
            res.status_message = crate::trf!("core.version_check.latest", desc = desc);
        }
        _ => {
            res.status_message = crate::i18n::tr("core.version_check.could_not_get_latest_official_version").to_string();
        }
    }

    res
}

/// Extracts `(TorVersion, raw_tag, is_prerelease)` from `tor-0.4.x.y.tar.gz` links.
/// When `include_alpha` is `false`, all `-alpha`/`-rc`/`-beta`/`-dev` tarballs are excluded.
pub fn extract_latest_tor_source_info(
    html: &str,
    include_alpha: bool,
) -> Option<(TorVersion, String, bool)> {
    let mut best: Option<(TorVersion, String, bool)> = None;
    let mut search_from = 0;
    while let Some(pos) = html[search_from..].find("tor-0.") {
        let start = search_from + pos + "tor-".len();
        let rest = &html[start..];
        if let Some(end) = rest.find(".tar.gz") {
            let candidate = &rest[..end];
            if candidate.len() <= 32 {
                let is_stable = !candidate.contains('-')
                    && candidate.chars().all(|c| c.is_ascii_digit() || c == '.');
                let is_prerelease = include_alpha
                    && (candidate.ends_with("-alpha")
                        || candidate.ends_with("-rc")
                        || candidate.ends_with("-beta"))
                    && candidate
                        .split('-')
                        .next()
                        .is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.'));
                if is_stable || is_prerelease {
                    if let Some(v) = TorVersion::parse(candidate) {
                        let candidate_key = (v, is_stable);
                        let replace = match &best {
                            Some((bv, _, b_prerelease)) => candidate_key > (*bv, !*b_prerelease),
                            None => true,
                        };
                        if replace {
                            best = Some((v, candidate.to_string(), !is_stable));
                        }
                    }
                }
            }
        }
        search_from = start;
    }
    best
}

pub fn extract_expert_bundle_info(
    html: &str,
    include_alpha: bool,
) -> Option<(String, Option<TorVersion>)> {
    let mut best_bundle: Option<(TorVersion, bool, String)> = None;
    let mut search_from = 0;
    while let Some(pos) = html[search_from..].find("(tor 0.") {
        let marker_idx = search_from + pos;
        let tor_start = marker_idx + "(tor ".len();
        if let Some(close_rel) = html[tor_start..].find(')') {
            let tor_str = html[tor_start..tor_start + close_rel].trim();
            if let Some(tor_ver) = TorVersion::parse(tor_str) {
                // Strip any inline HTML tags (e.g. `16.0.1</span> (tor 0.4.9.16)`) before extracting token.
                let raw_prefix = &html[marker_idx.saturating_sub(120)..marker_idx];
                let mut clean = String::with_capacity(raw_prefix.len());
                let mut in_tag = false;
                for ch in raw_prefix.chars() {
                    match ch {
                        '<' => {
                            in_tag = true;
                            clean.push(' ');
                        }
                        '>' => {
                            in_tag = false;
                            clean.push(' ');
                        }
                        _ if !in_tag => clean.push(ch),
                        _ => {}
                    }
                }
                let bundle_token = clean
                    .split_whitespace()
                    .last()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
                if !bundle_token.is_empty()
                    && bundle_token.len() <= 24
                    && bundle_token.chars().any(|c| c.is_ascii_digit())
                    && bundle_token
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    let lower = bundle_token.to_ascii_lowercase();
                    let is_alpha = lower.contains('a')
                        || lower.contains("alpha")
                        || lower.contains("beta")
                        || lower.contains("rc");
                    if include_alpha || !is_alpha {
                        let key = (tor_ver, !is_alpha);
                        let replace = match &best_bundle {
                            Some((bv, b_stable, _)) => key > (*bv, *b_stable),
                            None => true,
                        };
                        if replace {
                            best_bundle = Some((tor_ver, !is_alpha, bundle_token.to_string()));
                        }
                    }
                }
            }
        }
        search_from = tor_start;
    }
    if let Some((tor_ver, _, bundle_str)) = best_bundle {
        return Some((bundle_str, Some(tor_ver)));
    }
    extract_latest_expert_bundle_version(html).map(|b| (b, None))
}

fn extract_latest_expert_bundle_version(html: &str) -> Option<String> {
    if let Some(idx) = html.find("tor-expert-bundle-windows-x86_64-") {
        let rest = &html[idx + "tor-expert-bundle-windows-x86_64-".len()..];
        if let Some(end) = rest.find(".tar.gz") {
            let candidate = &rest[..end];
            if candidate.len() <= 24
                && candidate.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
            {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_latest_c_tor_version_ignoring_alpha() {
        let sample = r#"
            <a href="tor-0.4.8.12.tar.gz">tor-0.4.8.12</a>
            <a href="tor-0.4.9.16.tar.gz">tor-0.4.9.16</a>
            <a href="tor-0.4.9.17-alpha.tar.gz">tor-0.4.9.17-alpha</a>
        "#;
        assert_eq!(
            extract_latest_tor_source_info(sample, false),
            Some((TorVersion::new(0, 4, 9, 16), "0.4.9.16".to_string(), false))
        );
        assert_eq!(
            extract_latest_tor_source_info(sample, true),
            Some((TorVersion::new(0, 4, 9, 17), "0.4.9.17-alpha".to_string(), true))
        );
        let sample_both = r#"
            <a href="tor-0.4.9.17-alpha.tar.gz">a</a>
            <a href="tor-0.4.9.17.tar.gz">s</a>
        "#;
        assert_eq!(
            extract_latest_tor_source_info(sample_both, true),
            Some((TorVersion::new(0, 4, 9, 17), "0.4.9.17".to_string(), false))
        );
    }

    #[test]
    fn extracts_expert_bundle_version_safely() {
        let sample = r#"<a href="/dist/torbrowser/14.5.2/tor-expert-bundle-windows-x86_64-14.5.2.tar.gz">Download</a>"#;
        assert_eq!(
            extract_latest_expert_bundle_version(sample).as_deref(),
            Some("14.5.2")
        );

        let page_sample = r#"
            <td>16.0.1 (tor 0.4.9.16) Stable</td>
            <td>16.0a14 (tor 0.4.9.14) Alpha</td>
        "#;
        assert_eq!(
            extract_expert_bundle_info(page_sample, false),
            Some(("16.0.1".to_string(), Some(TorVersion::new(0, 4, 9, 16))))
        );
        assert_eq!(
            extract_expert_bundle_info(page_sample, true),
            Some(("16.0.1".to_string(), Some(TorVersion::new(0, 4, 9, 16))))
        );

        let alpha_newer = r#"
            <td>16.0.1 (tor 0.4.9.16) Stable</td>
            <td>16.1a1 (tor 0.4.9.18) Alpha</td>
        "#;
        assert_eq!(
            extract_expert_bundle_info(alpha_newer, false),
            Some(("16.0.1".to_string(), Some(TorVersion::new(0, 4, 9, 16))))
        );
        assert_eq!(
            extract_expert_bundle_info(alpha_newer, true),
            Some(("16.1a1".to_string(), Some(TorVersion::new(0, 4, 9, 18))))
        );

        let dagger_marker = r#"<th scope="col">16.0.1† (tor 0.4.9.16)</th>"#;
        assert_eq!(
            extract_expert_bundle_info(dagger_marker, false),
            Some(("16.0.1".to_string(), Some(TorVersion::new(0, 4, 9, 16))))
        );
    }

    #[test]
    fn consensus_evaluation_detects_outdated() {
        let list = vec![TorVersion::new(0, 4, 8, 12), TorVersion::new(0, 4, 9, 17)];
        let (ok_old, latest) = evaluate_against_consensus(TorVersion::new(0, 4, 7, 10), &list);
        assert_eq!(ok_old, Some(false));
        assert_eq!(latest, Some(TorVersion::new(0, 4, 9, 17)));

        let (ok_new, _) = evaluate_against_consensus(TorVersion::new(0, 4, 9, 17), &list);
        assert_eq!(ok_new, Some(true));

        let (ok_empty, latest_empty) = evaluate_against_consensus(TorVersion::new(0, 4, 9, 17), &[]);
        assert_eq!(ok_empty, None);
        assert_eq!(latest_empty, None);
    }
}
