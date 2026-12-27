//! Translatable texts produced by tcp-core (status/check messages shown in the GUI).
//!
//! The core only knows its built-in `(key, 繁體中文, English)` catalog; a front-end can
//! install its own resolver with [`set_resolver`] so custom translations apply here too.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

/// Built-in core catalog: `(key, 繁體中文, English)`.
pub const CORE_TEXTS: &[(&str, &str, &str)] = &[
    ("core.tools.cached_public_ip_note", "（使用 {hours} 小時 {mins} 分前記錄的公開 IP；Tor 重新啟動後暫時還不知道自己的位址）", " (using the public IP recorded {hours} h {mins} min ago; Tor does not know its address yet after the restart)"),
    ("core.metrics.could_not_get_valid_40_character", "無法取得有效 40 碼 HEX 指紋", "Could not get a valid 40-character hex fingerprint"),
    ("core.fallback_dirs.not_a_list", "取得的內容不是完整的備用目錄清單", "The answer is not a complete list of fallback directories"),
    ("core.metrics.failed_connect_onionoo", "連線 Onionoo 失敗: {e}", "Failed to connect to Onionoo: {e}"),
    ("core.metrics.failed_parse_onionoo_json", "Onionoo JSON 解析失敗: {e}", "Failed to parse Onionoo JSON: {e}"),
    ("core.metrics.failed_read_onionoo_batch_response", "讀取 Onionoo 批次回應失敗: {e}", "Failed to read the Onionoo batch response: {e}"),
    ("core.metrics.failed_read_onionoo_response", "讀取 Onionoo 回應失敗: {e}", "Failed to read the Onionoo response: {e}"),
    ("core.moat.lyrebird_missing", "找不到 lyrebird：{path}", "lyrebird not found: {path}"),
    ("core.app_iso.stream_closed", "依來源程式分離迴路：串流 {id} 找不到可用的迴路，已關閉", "Separate circuits per program: no usable circuit for stream {id}; closed"),
    ("core.moat.pt_args_too_long", "meek 參數過長（反射站網址與前置網域合計超過 SOCKS 欄位上限）", "meek arguments are too long (the reflector URL and front exceed the SOCKS field limit)"),
    ("core.moat.lyrebird_timeout", "lyrebird 未在時限內啟動 meek 用戶端", "lyrebird did not start the meek client in time"),
    ("core.metrics.invalid_onionoo_proxy_setting", "Onionoo 代理設定無效: {e}", "Invalid Onionoo proxy setting: {e}"),
    ("core.metrics.onionoo_batch_request_failed", "連線 Onionoo 批次查詢失敗: {e}", "Onionoo batch request failed: {e}"),
    ("core.metrics.onionoo_has_no_record_relay_not", "Onionoo 查無此節點紀錄（可能尚未收錄或為私有網橋）", "Onionoo has no record of this relay (not listed yet, or a private bridge)"),
    ("core.metrics.onionoo_response_too_large", "Onionoo 回應過大，已停止讀取", "The Onionoo response is too large; reading stopped"),
    ("core.metrics.onionoo_response_has_no_relays_array", "Onionoo 回應缺少 relays 陣列", "Onionoo response has no relays array"),
    ("core.tools.1_configuration_conflicts_compatibility_torrc", "1. 設定衝突與相容性 (torrc)", "1. Configuration conflicts and compatibility (torrc)"),
    ("core.tools.2_local_ports_pluggable_transports_orport", "2. 本機連接埠與傳輸外掛 (ORPort / TransportPort)", "2. Local ports and pluggable transports (ORPort / TransportPort)"),
    ("core.tools.3_direct_connection_tor_directory_relays", "3. 直連 Tor 目錄節點測試（無網橋／無代理）", "3. Direct connection to Tor directory relays (no bridges / no proxy)"),
    ("core.tools.4_public_ip_nat_cgnat", "4. 公網 IP 與 NAT / CGNAT 檢測", "4. Public IP and NAT / CGNAT"),
    ("core.tools.5_relay_identity_policy", "5. 中繼身分與政策合規", "5. Relay identity and policy"),
    ("core.tools.6_tor_s_external_orport_reachability", "6. Tor 官方外部 ORPort 可達性驗證", "6. Tor's external ORPort reachability test"),
    ("core.tools.about_1_20_minutes_after_starting", "Tor 啟動後約需 1~20 分鐘自動向外部驗證 ORPort 是否可連入，目前等待結果中；有結果時本檢查會自動更新。", "About 1–20 minutes after starting, Tor tests from outside whether the ORPort is reachable. Waiting for the result; this check updates automatically when it arrives."),
    ("core.tools.add_contact_e_mail_pgp_key", "建議填寫聯絡信箱／PGP 資訊，避免 Tor 目錄權威因缺少聯絡方式拒絕收錄中繼節點。", "Add a contact e-mail / PGP key so the directory authorities do not reject the relay for missing contact information."),
    ("core.tools.all_guard_relays", "所有守衛節點", "All guard relays"),
    ("core.tools.behind_router_nat_lan_public", "處於路由器 NAT 後方（內網 {loc} → 公網 {pub_ip}）。", "Behind a router NAT (LAN {loc} → public {pub_ip})."),
    ("core.tools.bridge_relays", "網橋節點", "Bridge relays"),
    ("core.tools.bridges_also_need_transport_port_forwarded", " 網橋另需轉發傳輸埠 TCP {a0} → {a1}:{a2}。", " Bridges also need the transport port forwarded: TCP {a0} → {a1}:{a2}."),
    ("core.tools.bridges_enabled_usebridges", "已啟用網橋 (UseBridges)", "Bridges enabled (UseBridges)"),
    ("core.tools.change_bridge_transport_port_so_does", "請修改網橋傳輸連接埠，避免與 {owner} 衝突。", "Change the bridge transport port so it does not conflict with {owner}."),
    ("core.tools.change_orport_unused_port_9001_recommended", "請將 ORPort 改為其他未佔用連接埠（預設建議 9001），避免與 {owner} 衝突。", "Change ORPort to an unused port (9001 is recommended) so it does not conflict with {owner}."),
    ("core.tools.check_network_adapter_internet_connection", "請檢查網路卡與網際網路連線是否正常。", "Check the network adapter and the internet connection."),
    ("core.tools.check_network_connection_forward_orport_tcp", "請確認網路連線正常，並於路由器轉發 ORPort TCP 連接埠至本機內網 IP。", "Check the network connection, and forward the ORPort TCP port on the router to this PC's LAN IP."),
    ("core.tools.check_order_1_router_port_forwarding", "請依序檢查：1) 路由器 Port Forwarding TCP {a0} → 內網 IP；2) Windows 防火牆放行 tor.exe 連入；3) ISP 非 CGNAT；4) 雲端安全群組/防火牆已放行該 TCP 埠。", "Check in order: 1) router port forwarding TCP {a0} → LAN IP; 2) Windows Firewall allows incoming connections for tor.exe; 3) the ISP does not use CGNAT; 4) any cloud security group / firewall allows that TCP port."),
    ("core.tools.clear_manual_public_address_so_tor", "請清空「手動指定公網 IP」讓 Tor 自動偵測，或更正為真實公網 IP。", "Clear \"Manual public address\" so Tor detects it, or correct it to the real public IP."),
    ("core.tools.close_program_using_tcp_change_bridge", "請關閉佔用 TCP {a0} 的程式，或更換網橋傳輸連接埠。", "Close the program using TCP {a0}, or change the bridge transport port."),
    ("core.tools.close_program_using_tcp_change_orport", "請關閉佔用 TCP {a0} 的程式，或在下方將 ORPort 改為其他連接埠。", "Close the program using TCP {a0}, or change ORPort below to another port."),
    ("core.tools.conflicting_settings_found", "偵測到互斥項目：{a0}", "Conflicting settings found: {a0}"),
    ("core.tools.contactinfo_empty", "ContactInfo 未填寫", "ContactInfo is empty"),
    ("core.tools.could_not_create_udp_socket", "無法建立 UDP Socket: {e}", "Could not create a UDP socket: {e}"),
    ("core.tools.could_not_detect_outgoing_interface_public", "無法偵測本機對外介面與公網 IP。", "Could not detect the outgoing interface or the public IP."),
    ("core.tools.could_not_reach_any_reference_tor", "無法直接連線任何參考 Tor 目錄節點 (0/3)。", "Could not reach any reference Tor directory relay directly (0/3)."),
    ("core.tools.default_entry_relays", "預設的入口節點", "Default entry relays"),
    ("core.tools.direct_public_ip", "已取得直接公網 IP：{pub_ip}。", "Direct public IP: {pub_ip}."),
    ("core.tools.exit_policy_default", "出口策略目前為「預設策略」(Default)", "The exit policy is \"Default\""),
    ("core.tools.failed_send_ssdp_discovery_packet", "發送 SSDP 探索封包失敗: {e}", "Failed to send the SSDP discovery packet: {e}"),
    ("core.tools.failed_set_timeout", "設定逾時失敗: {e}", "Failed to set the timeout: {e}"),
    ("core.tools.fix_red_items_above_then_start", "修正以上紅色錯誤項目後，點選左側「狀態總覽 → 啟動 Tor」，Tor 將自動進行外部自測。", "Fix the red items above, then start Tor from the Status page; Tor will run the external self-test automatically."),
    ("core.tools.found_gateway_supports_port_forwarding", "偵測到支援通訊埠轉發的閘道器 ({addr}) — {server_line}", "Found a gateway that supports port forwarding ({addr}) — {server_line}"),
    ("core.tools.home_ordinary_servers_we_strongly_recommend", "居家／一般伺服器強烈建議將出口策略改為「精簡策略（建議）」(Reduced)以降低濫用與投訴風險。", "For home or ordinary servers we strongly recommend the \"Reduced (recommended)\" exit policy to lower abuse and complaint risk."),
    ("core.tools.if_your_network_censored_you_must", "若您所在網路被封鎖而「必須」靠網橋才能連上 Tor，請將伺服器模式切回「停用 (僅作一般用戶端)」。", "If your network is censored and you must use bridges to reach Tor, switch the server mode back to \"Disabled (client only)\"."),
    ("core.tools.ipv4_disabled_clientuseipv4_0", "已停用 IPv4 (ClientUseIPv4 0)", "IPv4 disabled (ClientUseIPv4 0)"),
    ("core.tools.isp_level_cgnat_nobody_can_connect", "ISP 級 CGNAT 無法從外部連入您的 ORPort；請向電信商申請真實公網 IPv4（如固定 IP / 關閉 CGNAT），或改用支援 IPv6 的環境並開啟「同時監聽 IPv6」。", "With ISP-level CGNAT nobody can connect to your ORPort from outside. Ask your ISP for a real public IPv4 (static IP / CGNAT off), or use an IPv6 network and enable \"Also listen on IPv6\"."),
    ("core.tools.local_bridge_transport_port_already_used", "本機網橋傳輸連接埠 {a0} 已被其他程式佔用。", "Local bridge transport port {a0} is already used by another program."),
    ("core.tools.local_ip_but_public_ip_could", "本機 IP 為 {loc}，但無法查詢公網 IP（可能離線或 DNS/HTTPS 受限）。", "Local IP is {loc}, but the public IP could not be looked up (offline, or DNS/HTTPS blocked)."),
    ("core.tools.local_ip_tor_did_not_report", "本機 IP 為 {loc}；Tor 未回報公網位址，且未允許向第三方服務直連查詢。", "Local IP is {loc}; Tor did not report a public address, and looking it up with third-party services was not allowed."),
    ("core.tools.local_ip_tor_does_not_know", "本機 IP 為 {loc}；Tor 尚未得知公網位址（中繼剛啟動時常見，通常幾分鐘內會確認），稍後會自動重新檢查。", "Local IP is {loc}; Tor does not know its public address yet (normal right after a relay starts, usually confirmed within minutes). The check will run again automatically."),
    ("core.tools.local_tcp_port_already_used_by", "本機 TCP 連接埠 {a0} 已被其他程式佔用。", "Local TCP port {a0} is already used by another program."),
    ("core.tools.make_sure_pluggable_transport_executable_exists", "請確認 {a0} 目錄下存在對應的 Pluggable Transport 執行檔，或於「網路與傳輸」檢查傳輸設定。", "Make sure the pluggable transport executable exists in {a0}, or check the transport settings under \"Network\"."),
    ("core.tools.make_sure_windows_firewall_allows_incoming", "請確認 Windows 防火牆已允許外部連入您的 ORPort TCP 連接埠。", "Make sure Windows Firewall allows incoming connections to your ORPort TCP port."),
    ("core.tools.make_sure_windows_firewall_any_cloud", "請確認 Windows 防火牆與雲端安全群組已允許外部連入您的 ORPort TCP 埠。", "Make sure Windows Firewall and any cloud security group allow incoming connections to your ORPort TCP port."),
    ("core.tools.manual_address_differs_from_detected_public", "手動位址 ({m}) 與偵測到的公網 IP ({pub_ip}) 不符。", "The manual address ({m}) differs from the detected public IP ({pub_ip})."),
    ("core.tools.nickname_contact_exit_settings_follow_recommendations", "暱稱「{nick}」與聯絡/出口設定符合建議規範。", "Nickname \"{nick}\" and contact / exit settings follow the recommendations."),
    ("core.tools.nickname_must_1_19_letters_digits", "暱稱需為 1~19 字元英數", "Nickname must be 1–19 letters or digits"),
    ("core.tools.no_conflicting_client_settings_tor_can", "無互斥用戶端設定，可依規定直連 Tor 網路。", "No conflicting client settings; Tor can connect to the network directly as required."),
    ("core.tools.no_device_supporting_port_forwarding_upnp", "找不到支援通訊埠轉發 (UPnP IGD) 的裝置", "No device supporting port forwarding (UPnP IGD) was found"),
    ("core.tools.note_manual_address_differs_from_detected", " 注意：手動指定位址「{manual}」與偵測到的公網 IP「{pub_ip}」不一致。", " Note: the manual address \"{manual}\" differs from the detected public IP \"{pub_ip}\"."),
    ("core.tools.orport_can_bound_no_local_port", "ORPort {a0} 可正常綁定，本機連接埠無衝突。", "ORPort {a0} can be bound; no local port conflicts."),
    ("core.tools.orport_must_not_0", "ORPort 不可為 0。", "ORPort must not be 0."),
    ("core.tools.orport_not_reachable_from_outside", "外部無法連入 ORPort：{msg}", "ORPort is not reachable from outside: {msg}"),
    ("core.tools.orport_same_as", "ORPort {a0} 與 {owner} 重複。", "ORPort {a0} is the same as {owner}."),
    ("core.tools.outgoing_address_restriction_reachableaddresses", "限制連出位址 (ReachableAddresses)", "Outgoing address restriction (ReachableAddresses)"),
    ("core.tools.outgoing_interface_has_cgnat_address_range", "本機對外介面對應 CGNAT 位址 ({loc}，100.64.0.0/10 區段)。", "The outgoing interface has a CGNAT address ({loc}, range 100.64.0.0/10)."),
    ("core.tools.passed_external_reachability_self_test", "已通過外部可達性自測：{msg}", "Passed the external reachability self-test: {msg}"),
    ("core.tools.public_ip", "已取得公網 IP：{pub_ip}。", "Public IP: {pub_ip}."),
    ("core.tools.reached_3_reference_tor_directory_relays", "可直連 {ok_count}/3 個參考 Tor 目錄節點（最低延遲 {best_ms} ms）。", "Reached {ok_count}/3 reference Tor directory relays directly (best latency {best_ms} ms)."),
    ("core.tools.reached_only_1_3_reference_tor", "僅可直連 1/3 個參考 Tor 目錄節點（{best_ms} ms），連線可能不穩定。", "Reached only 1/3 reference Tor directory relays ({best_ms} ms); the connection may be unstable."),
    ("core.tools.selected_entry_relays", "已選的入口節點", "Selected entry relays"),
    ("core.tools.server_transport_executable_was_not_found", "找不到「{target_pt}」伺服器傳輸外掛執行檔。", "The \"{target_pt}\" server transport executable was not found."),
    ("core.tools.set_bridge_transport_port_port_different", "請將網橋傳輸連接埠改為與 ORPort 不同的連接埠（例如 9443）。", "Set the bridge transport port to a port different from ORPort (for example 9443)."),
    ("core.tools.set_nickname_1_19_plain_letters", "請將 Nickname 設為 1~19 碼純英文字母或數字（不含空白或符號）。", "Set Nickname to 1–19 plain letters or digits (no spaces or symbols)."),
    ("core.tools.set_orport_below_valid_tcp_port", "請在下方將 ORPort 設為 9001 或 443 等有效 TCP 連接埠。", "Set ORPort below to a valid TCP port such as 9001 or 443."),
    ("core.tools.some_ports_may_limited_by_firewall", "部分連線埠可能受防火牆或 ISP 限制，請確認本機與路由器允許對外 TCP 443 與 9001/9101 連線。", "Some ports may be limited by a firewall or the ISP. Make sure this PC and the router allow outgoing TCP 443 and 9001/9101."),
    ("core.tools.text", "、", ", "),
    ("core.tools.text_2", "；", "; "),
    ("core.tools.tor_not_running_so_external_orport", "Tor 尚未啟動，無法進行外部 ORPort 自測。", "Tor is not running, so the external ORPort self-test cannot run."),
    ("core.tools.tor_running_no_port_conflicts_orport", "Tor 運行中，無連接埠設定衝突（ORPort: {a0}）。", "Tor is running; no port conflicts (ORPort: {a0})."),
    ("core.tools.transport_port_same_as", "傳輸連接埠 {a0} 與 {owner} 重複。", "Transport port {a0} is the same as {owner}."),
    ("core.tools.transport_port_same_as_orport", "傳輸連接埠 {a0} 與 ORPort 相同。", "Transport port {a0} is the same as ORPort."),
    ("core.tools.upstream_proxy_configured_proxy", "已設定上層代理伺服器 (Proxy)", "Upstream proxy configured (Proxy)"),
    ("core.tools.upstream_proxy_configured_public_relay_bridge", "偵測到上層代理設定：公網中繼／網橋伺服器需能直接對外建連，請於「網路與傳輸」清空上層代理（除非您的環境僅作本地用戶端）。", "An upstream proxy is configured: a public relay or bridge must open outgoing connections directly. Clear the upstream proxy under \"Network\" (unless this machine is only a local client)."),
    ("core.tools.watch_log_page_self_testing_indicates", "可留意「執行日誌」中的 `Self-testing indicates your ORPort ... is reachable` 訊息。", "Watch the Log page for the `Self-testing indicates your ORPort ... is reachable` message."),
    ("core.tools.when_tor_starts_automatically_ignores_usebridges", "Tor 啟動時會自動略過網橋、對外位址限制、停用 IPv4 與「僅作為用戶端」這些用戶端設定，不需手動關閉。", "When Tor starts, the client settings for bridges, outgoing address restriction, disabled IPv4 and \"client only\" are skipped automatically; there is no need to turn them off."),
    ("core.tools.client_only_enabled", "已開啟「僅作為用戶端」", "\"Client only\" is on"),
    ("core.tools.you_behind_router_nat_set_up", "偵測到您位於路由器 NAT 後方，請在路由器設定 Port Forwarding：TCP {a0} → {a1}:{a2}（也可開啟本頁下方 UPnP），並於 Windows 防火牆放行 tor.exe 的連入 TCP 連線。", "You are behind a router NAT. Set up port forwarding on the router: TCP {a0} → {a1}:{a2} (or enable UPnP below), and allow incoming TCP connections for tor.exe in Windows Firewall."),
    ("core.tools.your_network_isp_may_block_direct", "您的網路／ISP 可能封鎖直連 Tor 或防火牆阻擋對外連線；伺服器模式禁止使用網橋，請檢查防火牆/VPN，或改回用戶端模式並開啟網橋。", "Your network / ISP may block direct Tor connections, or a firewall blocks outgoing connections. Server mode cannot use bridges: check the firewall / VPN, or switch back to client mode and enable bridges."),
    ("core.version_check.could_not_get_latest_official_version", "無法取得官方最新版本資訊", "Could not get the latest official version"),
    ("core.version_check.latest", "官方最新：{desc}", "Latest: {desc}"),
    ("core.version_check.new_tor_version_available_current", "發現 Tor 新版本：{desc}，目前：{cur}", "New Tor version available: {desc} (current: {cur})"),
    ("core.version_check.not_checked_yet", "尚未檢查", "Not checked yet"),
    ("core.version_check.tor_up_date_latest", "已是最新 Tor 版本：{cur}，官方最新：{desc}", "Tor is up to date: {cur} (latest: {desc})"),
];

static LANG_EN: AtomicBool = AtomicBool::new(false);
type Resolver = fn(&'static str) -> &'static str;
static RESOLVER: RwLock<Option<Resolver>> = RwLock::new(None);

/// Installs a lookup used instead of the built-in catalog (e.g. the GUI's merged,
/// user-overridable table).
pub fn set_resolver(f: Resolver) {
    if let Ok(mut r) = RESOLVER.write() {
        *r = Some(f);
    }
}

/// Built-in text for `key` (falls back to the key itself).
pub fn builtin(key: &'static str, en: bool) -> &'static str {
    CORE_TEXTS
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|&(_, zh, e)| if en { e } else { zh })
        .unwrap_or(key)
}

/// Translated text for `key`.
pub fn tr(key: &'static str) -> &'static str {
    if let Some(f) = RESOLVER.read().ok().and_then(|r| *r) {
        return f(key);
    }
    builtin(key, LANG_EN.load(Ordering::Relaxed))
}

/// Fills `{name}` placeholders in `template`; `{{` / `}}` become literal braces.
pub fn format_template(template: &str, args: &[(&str, &dyn std::fmt::Display)]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if let Some(r) = tail.strip_prefix("{{") {
            out.push('{');
            rest = r;
        } else if let Some(r) = tail.strip_prefix("}}") {
            out.push('}');
            rest = r;
        } else if tail.starts_with('{') {
            match tail.find('}') {
                Some(end) => {
                    let name = &tail[1..end];
                    match args.iter().find(|(n, _)| *n == name) {
                        Some((_, v)) => {
                            use std::fmt::Write;
                            let _ = write!(out, "{v}");
                        }
                        None => out.push_str(&tail[..=end]),
                    }
                    rest = &tail[end + 1..];
                }
                None => {
                    out.push_str(tail);
                    rest = "";
                }
            }
        } else {
            out.push('}');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

/// `trf!("key", name = value, ...)`: translated text with `{name}` placeholders filled.
#[macro_export]
macro_rules! trf {
    ($key:literal $(, $name:ident = $val:expr)* $(,)?) => {{
        // Bound in a `let` so the `&dyn Display` temporaries end here (keeps async
        // callers `Send`).
        let text: ::std::string::String = $crate::i18n::format_template(
            $crate::i18n::tr($key),
            &[$((stringify!($name), &$val as &dyn ::std::fmt::Display)),*],
        );
        text
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_fills_and_unescapes() {
        let n = 3;
        assert_eq!(
            format_template("{a} of {{b}} {n}", &[("a", &"x"), ("n", &n)]),
            "x of {b} 3"
        );
        assert_eq!(format_template("{missing}", &[]), "{missing}");
    }

    #[test]
    fn catalog_keys_unique() {
        let mut seen = std::collections::HashSet::new();
        for (k, _, _) in CORE_TEXTS {
            assert!(seen.insert(*k), "duplicate key {k}");
        }
    }
}
