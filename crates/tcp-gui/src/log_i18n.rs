//! Display-time translation of log lines and outbound-lookup entries.
//!
//! * Tor's own (English) messages are translated with the active language's log
//!   patterns: the built-in `TOR_LOG_ZH` table for 繁體中文, plus any `[log]` entries of
//!   a custom translation file. Lines without a matching pattern stay as Tor wrote them.
//! * Messages written by the panel itself are stored as already-rendered text, so a
//!   line logged before a language switch is re-rendered by matching it against the
//!   other built-in language's catalog template.
//!
//! Patterns use `{name}` placeholders, e.g. `"Bootstrapped {pct}% ({tag}): {summary}"`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Mutex;

/// Built-in Chinese patterns for common Tor log messages: `(English pattern, 繁體中文)`.
pub const TOR_LOG_ZH: &[(&str, &str)] = &[
    ("Bootstrapped {pct}% ({tag}): {summary}", "啟動進度 {pct}%（{tag}）：{summary}"),
    ("Problem bootstrapping. Stuck at {pct}% ({tag}): {summary}. ({reason}; {rest})", "啟動遇到問題，卡在 {pct}%（{tag}）：{summary}。（{reason}；{rest}）"),
    ("Tor {ver} running on {os} with {rest}", "Tor {ver} 執行於 {os}，元件：{rest}"),
    ("Read configuration file \"{path}\".", "已讀取設定檔「{path}」。"),
    ("Opening {kind} listener on {addr}", "正在開啟 {kind} 監聽：{addr}"),
    ("Opened {kind} listener connection (ready) on {addr}", "{kind} 監聽已就緒：{addr}"),
    ("Closing no-longer-configured {kind} listener on {addr}", "關閉已不在設定中的 {kind} 監聽：{addr}"),
    ("Closing partially-constructed {kind} listener connection (ready) on {addr}", "關閉建立到一半的 {kind} 監聽：{addr}"),
    ("New control connection opened from {addr}.", "來自 {addr} 的新控制連線。"),
    ("New control connection opened.", "新的控制連線已開啟。"),
    ("Parsing GEOIP IPv4 file {path}.", "正在解析 GEOIP IPv4 檔案 {path}。"),
    ("Parsing GEOIP IPv6 file {path}.", "正在解析 GEOIP IPv6 檔案 {path}。"),
    ("Starting with guard context \"{ctx}\"", "以入口守衛情境「{ctx}」啟動"),
    ("We now have enough directory information to build circuits.", "已取得足夠的目錄資訊，可以建立迴路。"),
    ("Tor has successfully opened a circuit. Looks like client functionality is working.", "Tor 已成功建立迴路，用戶端功能運作正常。"),
    ("Delaying directory fetches: {reason}", "延後目錄下載：{reason}"),
    ("Ignoring directory request, since no bridge nodes are available yet.", "目前還沒有可用的網橋，忽略目錄請求。"),
    ("new bridge descriptor '{nick}' (fresh): {rest}", "取得新的網橋描述「{nick}」（最新）：{rest}"),
    ("new bridge descriptor '{nick}' (cached): {rest}", "取得網橋描述「{nick}」（快取）：{rest}"),
    ("Received reload signal (hup). Reloading config and resetting internal state.", "收到重新載入訊號（HUP），重新載入設定並重設內部狀態。"),
    ("Interrupt: exiting cleanly.", "收到中斷，正常結束。"),
    ("Catching signal TERM, exiting cleanly.", "收到 TERM 訊號，正常結束。"),
    ("Delaying shutdown: {rest}", "延後關閉：{rest}"),
    ("Your system clock just jumped {n} seconds forward; assuming established circuits no longer work.", "系統時鐘剛向前跳了 {n} 秒，視為現有迴路已失效。"),
    ("Tor has not observed any network activity for the past {n} seconds. Disabling circuit build timeout recording.", "過去 {n} 秒沒有任何網路活動，暫停記錄迴路建立逾時。"),
    ("Tor now sees network activity. Restoring circuit build timeout recording. Network was down for {n} seconds during {m} circuit attempts.", "Tor 重新偵測到網路活動，恢復記錄迴路建立逾時。網路中斷了 {n} 秒，期間嘗試了 {m} 次迴路。"),
    ("Your network connection speed appears to have changed. Resetting timeout to {n}ms after {m} timeouts and {k} buildtimes.", "網路速度似乎改變了：在 {m} 次逾時、{k} 筆建立時間後，將逾時重設為 {n} 毫秒。"),
    ("Tor has been idle for {n} seconds; going dormant.", "Tor 已閒置 {n} 秒，進入休眠。"),
    // Every sentence is spelled out: the amounts contain "." themselves.
    ("Heartbeat: Tor's uptime is {d} days {h}:{m} hours, with {c} circuits open. I've sent {s} and received {r}. I've received {i4} connections on IPv4 and {i6} on IPv6. I've made {o4} connections with IPv4 and {o6} with IPv6.{rest}", "心跳：Tor 已執行 {d} 天 {h} 小時 {m} 分，目前 {c} 條迴路；已傳送 {s}、接收 {r}。收到的連線：IPv4 {i4} 條、IPv6 {i6} 條；建立的連線：IPv4 {o4} 條、IPv6 {o6} 條。{rest}"),
    ("Heartbeat: Tor's uptime is {d} day {h}:{m} hours, with {c} circuits open. I've sent {s} and received {r}. I've received {i4} connections on IPv4 and {i6} on IPv6. I've made {o4} connections with IPv4 and {o6} with IPv6.{rest}", "心跳：Tor 已執行 {d} 天 {h} 小時 {m} 分，目前 {c} 條迴路；已傳送 {s}、接收 {r}。收到的連線：IPv4 {i4} 條、IPv6 {i6} 條；建立的連線：IPv4 {o4} 條、IPv6 {o6} 條。{rest}"),
    ("Heartbeat: Tor's uptime is {h}:{m} hours, with {c} circuits open. I've sent {s} and received {r}. I've received {i4} connections on IPv4 and {i6} on IPv6. I've made {o4} connections with IPv4 and {o6} with IPv6.{rest}", "心跳：Tor 已執行 {h} 小時 {m} 分，目前 {c} 條迴路；已傳送 {s}、接收 {r}。收到的連線：IPv4 {i4} 條、IPv6 {i6} 條；建立的連線：IPv4 {o4} 條、IPv6 {o6} 條。{rest}"),
    ("Average packaged cell fullness: {a}%. TLS write overhead: {b}%", "資料單元平均填充率：{a}%；TLS 傳送額外負擔：{b}%"),
    ("Have tried resolving or connecting to address '{addr}' at {n} different places. Giving up.", "已在 {n} 個不同位置嘗試解析或連線到「{addr}」，放棄。"),
    ("Not attempting connection to {addr} because the network would reject it. Are you trying to send Tor traffic over Tor? This traffic can be harmful to the Tor network. If you really need it, try using a bridge as a workaround.", "未嘗試連線到 {addr}，因為 Tor 網路會拒絕此連線。是否有程式正透過 Tor 傳送 Tor 流量？此類流量可能對 Tor 網路造成危害；如確有需要，可嘗試改用網橋。"),
    ("Tried for {n} seconds to get a connection to {target}. Giving up.{rest}", "嘗試了 {n} 秒仍無法連到 {target}，放棄。{rest}"),
    ("We'd like to launch a circuit to handle a connection, but we already have {n} general-purpose client circuits pending. Waiting until some finish.{rest}", "需要新迴路處理連線，但已有 {n} 條一般用途迴路在建立中，等待其中一些完成。{rest}"),
    ("Application request to port {port}: this port is commonly used for unencrypted protocols. Please make sure you don't send anything you would mind the rest of the Internet reading!{rest}", "應用程式要求連到連接埠 {port}：此連接埠常用於未加密的協定，請勿傳送不宜被網路上他人看見的內容。{rest}"),
    ("Your application (using socks{ver} to port {port}) is giving Tor only an IP address. Applications that do DNS resolves themselves may leak information. Consider using Socks4A (e.g. via privoxy or socat) instead. For more information, please see {url}.{rest}", "應用程式（透過 SOCKS{ver} 連到連接埠 {port}）只給 Tor IP 位址；自行查詢 DNS 的程式可能洩漏資訊，建議改用遠端解析（Socks4A / socks5h）。說明：{url}。{rest}"),
    ("Your ContactInfo config option is not set. Please strongly consider setting it, so we can contact you if your relay is misconfigured, end-of-life, or something else goes wrong. It is also possible that your relay might get rejected from the network due to a missing valid contact address.", "尚未設定 ContactInfo（聯絡資訊）。強烈建議填寫，讓 Tor 專案在您的節點設定錯誤、版本過舊或發生其他問題時能聯絡您；缺少有效聯絡方式的節點也可能被網路拒絕。"),
    ("Tor is currently configured as a relay and a hidden service. That's not very secure: you should probably run your hidden service in a separate Tor process, at least -- see {url}.", "Tor 目前同時作為中繼節點與洋蔥服務，安全性較低：建議將洋蔥服務改由另一個 Tor 程序執行（說明：{url}）。"),
    ("Unable to find IPv4 address for ORPort {port}. You might want to specify IPv6Only to it or set an explicit address or set Address.", "找不到 ORPort {port} 的 IPv4 位址。可以為它指定 IPv6Only，或明確設定位址（Address，即「手動外部位址」）。"),
    ("Unable to find IPv6 address for ORPort {port}. You might want to specify IPv4Only to it or set an explicit address or set Address.", "找不到 ORPort {port} 的 IPv6 位址。可以為它指定 IPv4Only，或明確設定位址（Address）。"),
    ("Your server has not managed to confirm reachability for its ORPort(s) at {addr}. Relays do not publish descriptors until their ORPort and DirPort are reachable. Please check your firewalls, ports, address, /etc/hosts file, etc.", "伺服器還無法確認 ORPort（{addr}）可從外部連線。ORPort 能被連到之前，節點不會發布描述。請檢查防火牆、連接埠轉發與位址設定。"),
    ("Your server has not managed to confirm that its ORPort is reachable. Relays do not publish descriptors until their ORPort and DirPort are reachable. Please check your firewalls, ports, address, /etc/hosts file, etc.", "伺服器還無法確認 ORPort 可從外部連線。ORPort 能被連到之前，節點不會發布描述。請檢查防火牆、連接埠轉發與位址設定。"),
    ("Now checking whether IPv4 ORPort {addr} is reachable... (this may take up to 20 minutes -- look for log messages indicating success)", "正在檢查 IPv4 ORPort {addr} 能否從外部連線…（最多約 20 分鐘，請留意成功訊息）"),
    ("Self-testing indicates your ORPort {addr} is reachable from the outside. Excellent. Publishing server descriptor.", "自我測試顯示 ORPort {addr} 可從外部連線，很好。正在發布伺服器描述。"),
    ("Not advertising Directory Service support (Reason: {reason})", "不提供目錄服務（原因：{reason}）"),
    ("Your Tor server's identity key ed25519 fingerprint is '{fp}'", "您的 Tor 伺服器 ed25519 身分金鑰指紋：{fp}"),
    ("You are running a new relay. Thanks for helping the Tor network! If you wish to know what will happen in the upcoming weeks regarding its usage, have a look at {url}", "您正在執行新的中繼節點，感謝您協助 Tor 網路。如需了解接下來幾週的使用量變化，請參考 {url}"),
    ("It looks like I need to generate and sign a new medium-term signing key, because I don't have one. To do that, I need to load (or create) the permanent master identity key. If the master identity key was not moved or encrypted with a passphrase, this will be done automatically and no further action is required. Otherwise, provide the necessary data using 'tor --keygen' to do it manually.", "需要產生並簽署新的中期簽章金鑰，因此要載入（或建立）永久主身分金鑰；若主金鑰未被移走或加密，會自動完成，不需要其他動作。"),
    ("Your Tor server's identity key fingerprint is '{fp}'", "您的 Tor 伺服器身分金鑰指紋：{fp}"),
    ("Bandwidth soft limit reached; commencing hibernation. No new connections will be accepted", "已達流量軟性上限，開始休眠，不再接受新連線"),
    ("Hibernation period ended. Resuming normal activity.", "休眠期結束，恢復正常運作。"),
    ("Guessed our IP address as {ip} (source: {src}).", "推測本機 IP 為 {ip}（來源：{src}）。"),
    ("Your Tor bridge's hashed identity key fingerprint is '{fp}'", "您的 Tor 網橋雜湊身分金鑰指紋：{fp}"),
    ("Now checking whether IPv6 ORPort {addr} is reachable... (this may take up to 20 minutes -- look for log messages indicating success)", "正在檢查 IPv6 ORPort {addr} 能否從外部連線…（最多約 20 分鐘，請留意成功訊息）"),
    ("Self-testing indicates your ORPort {addr} is reachable from the outside. Excellent.{rest}", "自我測試顯示 ORPort {addr} 可從外部連線，很好。{rest}"),
    ("Performing bandwidth self-test...done.", "頻寬自我測試…完成。"),
    ("Configured to measure statistics. Look for the *-stats files that will first be written to the data directory in 24 hours from now.", "已設定收集統計資料，24 小時後會在資料資料夾寫入第一批 *-stats 檔案。"),
    ("DisableNetwork is set. Tor will not make or accept non-control network connections. Shutting down all existing connections.", "已設定 DisableNetwork：Tor 不會建立或接受非控制用的網路連線，正在關閉所有現有連線。"),
    ("Managed proxy \"{path}\" has spawned with PID {pid}.", "傳輸外掛「{path}」已啟動（PID {pid}）。"),
    ("Pluggable transport proxy ({name} {path}) exited with status code {code}.", "傳輸外掛（{name} {path}）已結束，狀態碼 {code}。"),
    ("Registered server transport '{name}' at '{addr}'", "已註冊伺服器傳輸「{name}」於 {addr}"),
    ("Uploaded rendezvous descriptor ({rest})", "已上傳洋蔥服務描述（{rest}）"),
    ("Signaled readiness to systemd", "已通知 systemd 準備就緒"),
];

/// Fixed Tor phrases (bootstrap summaries etc.), also used to translate the values
/// captured by other patterns.
pub const TOR_PHRASES_ZH: &[(&str, &str)] = &[
    ("We are currently hibernating.", "目前因流量上限而休止。"),
    // What was downloaded, in the summary of the heartbeat.
    ("server descriptor fetch", "節點描述"),
    ("extra-info fetch", "節點額外資訊"),
    ("consensus network-status fetch", "網路共識"),
    ("authority cert fetch", "目錄權威憑證"),
    ("status vote fetch", "共識投票"),
    ("consensus signature fetch", "共識簽章"),
    ("hidden-service descriptor fetch", "洋蔥服務描述"),
    ("microdescriptor fetch", "微描述"),
    ("Starting", "開始"),
    ("Done", "完成"),
    ("Connecting to pluggable transport", "正在連線到傳輸外掛"),
    ("Connected to pluggable transport", "已連線到傳輸外掛"),
    ("Connecting to proxy", "正在連線到代理伺服器"),
    ("Connected to proxy", "已連線到代理伺服器"),
    ("Connecting to a relay", "正在連線到節點"),
    ("Connected to a relay", "已連線到節點"),
    ("Handshaking with a relay", "正在與節點交握"),
    ("Handshake with a relay done", "與節點交握完成"),
    ("Establishing an encrypted directory connection", "正在建立加密的目錄連線"),
    ("Asking for networkstatus consensus", "正在請求網路共識"),
    ("Loading networkstatus consensus", "正在載入網路共識"),
    ("Loading authority key certs", "正在載入目錄權威金鑰憑證"),
    ("Asking for relay descriptors", "正在請求節點描述"),
    ("Loading relay descriptors", "正在載入節點描述"),
    ("Loaded enough directory info to build circuits", "已載入足夠的目錄資訊，可以建立迴路"),
    ("Connecting to pluggable transport to build circuits", "正在連線到傳輸外掛以建立迴路"),
    ("Connected to pluggable transport to build circuits", "已連線到傳輸外掛以建立迴路"),
    ("Connecting to proxy to build circuits", "正在連線到代理伺服器以建立迴路"),
    ("Connected to proxy to build circuits", "已連線到代理伺服器以建立迴路"),
    ("Connecting to a relay to build circuits", "正在連線到節點以建立迴路"),
    ("Connected to a relay to build circuits", "已連線到節點以建立迴路"),
    ("Finishing handshake with a relay to build circuits", "正在完成與節點的交握以建立迴路"),
    ("Handshake finished with a relay to build circuits", "已完成與節點的交握，可建立迴路"),
    ("Establishing a Tor circuit", "正在建立 Tor 迴路"),
    ("(UNKNOWN)", "（未知）"),
    ("Tor can't help you if you use it wrong! Learn how to be safe at {url}", "使用方式不當時，Tor 無法保障您的安全。安全使用說明：{url}"),
    ("Set list of supported TLS groups to: {list}", "已設定支援的 TLS 群組：{list}"),
];

/// HS_DESC event words (`action`, `auth type`) shown in the onion-service log lines.
const HS_DESC_ACTIONS_ZH: &[(&str, &str)] = &[
    ("REQUESTED", "請求描述"),
    ("RECEIVED", "已收到描述"),
    ("UPLOADED", "已上傳描述"),
    ("UPLOAD", "上傳描述"),
    ("CREATED", "已建立描述"),
    ("FAILED", "描述失敗"),
    ("IGNORE", "忽略描述"),
];
const HS_DESC_AUTH_ZH: &[(&str, &str)] = &[
    ("NO_AUTH", "無驗證"),
    ("BASIC_AUTH", "基本驗證"),
    ("STEALTH_AUTH", "隱匿驗證"),
    ("UNKNOWN", "驗證未知"),
];

/// Every built-in Chinese Tor log pattern (messages, phrases and HS_DESC lines).
pub fn builtin_zh_patterns() -> &'static [(&'static str, &'static str)] {
    static ALL: std::sync::OnceLock<Vec<(&'static str, &'static str)>> = std::sync::OnceLock::new();
    ALL.get_or_init(|| {
        let mut v: Vec<(&'static str, &'static str)> = TOR_LOG_ZH.to_vec();
        v.extend_from_slice(crate::log_tor_zh::TOR_NOTICES_ZH);
        v.extend_from_slice(crate::log_tor_zh::TOR_WARNINGS_ZH);
        v.extend_from_slice(TOR_PHRASES_ZH);
        for (a, az) in HS_DESC_ACTIONS_ZH {
            for (u, uz) in HS_DESC_AUTH_ZH {
                let src: &'static str = Box::leak(format!("{a} {{addr}} {u}{{rest}}").into_boxed_str());
                let dst: &'static str = Box::leak(format!("{az} {{addr}} {uz}{{rest}}").into_boxed_str());
                v.push((src, dst));
            }
        }
        v
    })
}

/// One `{name}` pattern split into its literal pieces.
struct Pattern {
    /// `pieces[0] {p0} pieces[1] {p1} ... pieces[n]`
    pieces: Vec<String>,
    names: Vec<String>,
    target: String,
}

fn split_pattern(p: &str) -> (Vec<String>, Vec<String>) {
    let mut pieces = vec![String::new()];
    let mut names = Vec::new();
    let mut rest = p;
    while let Some(i) = rest.find(['{', '}']) {
        if let Some(last) = pieces.last_mut() {
            last.push_str(&rest[..i]);
        }
        let tail = &rest[i..];
        if let Some(r) = tail.strip_prefix("{{") {
            if let Some(last) = pieces.last_mut() {
                last.push('{');
            }
            rest = r;
        } else if let Some(r) = tail.strip_prefix("}}") {
            if let Some(last) = pieces.last_mut() {
                last.push('}');
            }
            rest = r;
        } else if let (true, Some(end)) = (tail.starts_with('{'), tail.find('}')) {
            let name = &tail[1..end];
            if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                names.push(name.to_string());
                pieces.push(String::new());
            } else if let Some(last) = pieces.last_mut() {
                last.push_str(&tail[..=end]);
            }
            rest = &tail[end + 1..];
        } else {
            if let Some(last) = pieces.last_mut() {
                last.push_str(&tail[..1]);
            }
            rest = &tail[1..];
        }
    }
    if let Some(last) = pieces.last_mut() {
        last.push_str(rest);
    }
    (pieces, names)
}

impl Pattern {
    fn new(source: &str, target: &str) -> Self {
        let (pieces, names) = split_pattern(source);
        Self { pieces, names, target: target.to_string() }
    }

    fn literal_len(&self) -> usize {
        self.pieces.iter().map(|p| p.chars().count()).sum()
    }

    /// Full-string match; returns the placeholder values.
    fn captures<'a>(&self, s: &'a str) -> Option<Vec<&'a str>> {
        let first = &self.pieces[0];
        let mut rest = s.strip_prefix(first.as_str())?;
        let n = self.names.len();
        let mut caps = Vec::with_capacity(n);
        for i in 0..n {
            let next = &self.pieces[i + 1];
            if i + 1 == n {
                let v = rest.strip_suffix(next.as_str())?;
                caps.push(v);
                rest = "";
            } else if next.is_empty() {
                return None;
            } else {
                let at = rest.find(next.as_str())?;
                caps.push(&rest[..at]);
                rest = &rest[at + next.len()..];
            }
        }
        (n > 0 || rest.is_empty()).then_some(caps)
    }

    fn render(&self, caps: &[&str]) -> String {
        let args: Vec<(&str, &dyn std::fmt::Display)> =
            self.names.iter().zip(caps.iter()).map(|(n, v)| (n.as_str(), v as &dyn std::fmt::Display)).collect();
        tcp_core::i18n::format_template(&self.target, &args)
    }
}

/// Removes a leading `[TAG] ` (e.g. `[TCP] `) that panel templates carry but the
/// displayed message column does not.
fn strip_tag(s: &str) -> &str {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            if end <= 12 && !rest[..end].contains(' ') {
                return rest[end + 1..].trim_start();
            }
        }
    }
    t
}

/// Splits off the count Tor adds to a message whose repeats it held back:
/// `… [3 similar message(s) suppressed in last 300 seconds]`.
pub(crate) fn split_repeats(msg: &str) -> Option<(&str, &str)> {
    let at = msg.rfind(" [")?;
    let tail = &msg[at + 1..];
    (tail.contains(" similar message(s) suppressed in last ") && tail.ends_with(" seconds]")).then(|| (&msg[..at], tail))
}

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| ('\u{3400}'..='\u{9fff}').contains(&c) || ('\u{3000}'..='\u{303f}').contains(&c) || ('\u{ff00}'..='\u{ffef}').contains(&c))
}

struct Translator {
    table: usize,
    /// Placeholder-free Tor phrases, for translating captured values.
    phrases: HashMap<String, String>,
    /// Tor patterns of the active language (English source).
    tor: Vec<Pattern>,
    /// Panel catalog templates in the other built-in language → active language.
    panel: Vec<Pattern>,
    /// Placeholder-free Chinese catalog strings → active text (for composite lines).
    zh_fragments: Vec<(String, String)>,
    cache: HashMap<String, String>,
}

static TRANSLATOR: Mutex<Option<Translator>> = Mutex::new(None);

fn build(table: &'static crate::i18n::AdvTable) -> Translator {
    let tor: Vec<Pattern> = table.log.iter().map(|(s, t)| Pattern::new(s, t)).collect();
    let phrases: HashMap<String, String> = tor
        .iter()
        .filter(|p| p.names.is_empty())
        .map(|p| (p.pieces[0].clone(), p.target.clone()))
        .collect();
    let mut panel = Vec::new();
    let mut zh_fragments = Vec::new();
    let active_is_zh = table.labels.get("monitor.log.all") == crate::i18n::builtin_adv(false).labels.get("monitor.log.all");
    let all = crate::i18n_ui::UI_TEXTS.iter().chain(tcp_core::i18n::CORE_TEXTS);
    for &(key, zh, en) in all {
        let target = table.labels.get(key).copied().unwrap_or(zh);
        let target = strip_tag(target);
        for src in [zh, en] {
            let src = strip_tag(src);
            if src == target {
                continue;
            }
            let p = Pattern::new(src, target);
            if p.literal_len() >= 4 {
                panel.push(p);
            }
        }
        if !active_is_zh && !zh.contains('{') && zh.chars().count() >= 2 && has_cjk(zh) {
            let zh = strip_tag(zh);
            if zh != target {
                zh_fragments.push((zh.to_string(), target.to_string()));
            }
        }
    }
    // Most specific first.
    panel.sort_by_key(|p| std::cmp::Reverse(p.literal_len()));
    zh_fragments.sort_by_key(|(z, _)| std::cmp::Reverse(z.chars().count()));
    Translator { table: table as *const _ as usize, phrases, tor, panel, zh_fragments, cache: HashMap::new() }
}

impl Translator {
    /// A list of amounts, `51488 (microdescriptor fetch); 7000 (…)`, with the names that
    /// are known translated. `None` when `v` is not such a list or no name is known.
    fn amounts(&self, v: &str) -> Option<String> {
        let mut known = false;
        let mut items = Vec::new();
        for item in v.split("; ") {
            let (n, name) = item.strip_suffix(')')?.split_once(" (")?;
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let shown = self.phrases.get(name);
            known |= shown.is_some();
            items.push(format!("{n}（{}）", shown.map_or(name, String::as_str)));
        }
        known.then(|| items.join("；"))
    }

    fn translate(&mut self, msg: &str) -> String {
        if let Some(hit) = self.cache.get(msg) {
            return hit.clone();
        }
        if let Some((text, count)) = split_repeats(msg) {
            let (text, count) = (self.translate(text), self.translate(count));
            // A Chinese count has its own brackets and needs no space before it.
            let space = if count.starts_with('〔') { "" } else { " " };
            return format!("{text}{space}{count}");
        }
        let mut out: Option<String> = None;
        for p in &self.tor {
            if let Some(c) = p.captures(msg) {
                // Captured values that are themselves known phrases ("Connecting to a
                // relay") are translated too, keeping surrounding spaces.
                let translated: Vec<String> = c
                    .iter()
                    .map(|v| {
                        let t = v.trim();
                        match self.phrases.get(t) {
                            Some(tr) if !t.is_empty() => v.replacen(t, tr, 1),
                            _ => self.amounts(v).unwrap_or_else(|| (*v).to_string()),
                        }
                    })
                    .collect();
                let refs: Vec<&str> = translated.iter().map(String::as_str).collect();
                out = Some(p.render(&refs));
                break;
            }
        }
        if out.is_none() {
            for p in &self.panel {
                if let Some(c) = p.captures(msg) {
                    out = Some(p.render(&c));
                    break;
                }
            }
        }
        let mut text = out.unwrap_or_else(|| msg.to_string());
        // Leftover Chinese fragments (composite lines, captured arguments).
        if !self.zh_fragments.is_empty() && has_cjk(&text) {
            for (zh, t) in &self.zh_fragments {
                if text.contains(zh.as_str()) {
                    text = text.replace(zh.as_str(), t);
                }
            }
        }
        if self.cache.len() > 20_000 {
            self.cache.clear();
        }
        self.cache.insert(msg.to_string(), text.clone());
        text
    }
}

/// Text of a log message / lookup entry in the active language (unchanged when no
/// pattern or catalog template matches).
pub fn translate(msg: &str) -> Cow<'_, str> {
    if msg.trim().is_empty() {
        return Cow::Borrowed(msg);
    }
    let table = crate::i18n::current_table();
    let Ok(mut guard) = TRANSLATOR.lock() else {
        return Cow::Borrowed(msg);
    };
    if guard.as_ref().is_none_or(|t| t.table != table as *const _ as usize) {
        *guard = Some(build(table));
    }
    match guard.as_mut() {
        Some(t) => {
            let s = t.translate(msg);
            if s == msg {
                Cow::Borrowed(msg)
            } else {
                Cow::Owned(s)
            }
        }
        None => Cow::Borrowed(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hs_desc_and_bootstrap_lines() {
        let tor: Vec<Pattern> = builtin_zh_patterns().iter().map(|(s, t)| Pattern::new(s, t)).collect();
        let mut tr = Translator {
            table: 0,
            phrases: tor.iter().filter(|p| p.names.is_empty()).map(|p| (p.pieces[0].clone(), p.target.clone())).collect(),
            tor,
            panel: Vec::new(),
            zh_fragments: Vec::new(),
            cache: HashMap::new(),
        };
        assert_eq!(tr.translate("Bootstrapped 5% (conn): Connecting to a relay"), "啟動進度 5%（conn）：正在連線到節點");
        assert_eq!(
            tr.translate("CREATED abc UNKNOWN (UNKNOWN)"),
            "已建立描述 abc 驗證未知 （未知）"
        );
        assert_eq!(tr.translate("UPLOAD abc UNKNOWN ($AA~x)"), "上傳描述 abc 驗證未知 ($AA~x)");
        assert_eq!(tr.translate("REQUESTED abc NO_AUTH ($AA~x)"), "請求描述 abc 無驗證 ($AA~x)");
    }

    #[test]
    fn the_tor_over_tor_warning_is_translated() {
        let line = "Not attempting connection to [scrubbed]:443 because the network would reject it. Are you trying to send Tor traffic over Tor? This traffic can be harmful to the Tor network. If you really need it, try using a bridge as a workaround.";
        let shown = builtin_zh_patterns().iter().find_map(|(s, t)| {
            let p = Pattern::new(s, t);
            p.captures(line).map(|c| p.render(&c))
        });
        assert!(shown.is_some_and(|t| t.contains("[scrubbed]:443") && t.contains("網橋")));
    }

    /// What the built-in patterns make of a Tor message.
    fn shown(line: &str) -> Option<String> {
        static ALL: std::sync::OnceLock<Vec<Pattern>> = std::sync::OnceLock::new();
        ALL.get_or_init(|| builtin_zh_patterns().iter().map(|(s, t)| Pattern::new(s, t)).collect())
            .iter()
            .find_map(|p| p.captures(line).map(|c| p.render(&c)))
    }

    #[test]
    fn the_circuit_expiry_summary_is_translated_in_full() {
        let t = shown("Circuit build expiry summary: prefix_hops_0=0 prefix_hops_1=1 prefix_hops_2=0 post_prefix=0 open_channel=1 other_channel=0 late_firsthop=0 completed=18 abandoned=1 excluded=0 adaptive=1 connection_failed=0 channels_retired=0 firsthop_preserved=0 (build stages are at measurement or circuit expiry; recovery probes may finish later)").unwrap();
        assert!(t.contains("完成 18 條") && !t.contains(|c: char| c.is_ascii_alphabetic()), "{t}");
    }

    #[test]
    fn warnings_and_their_variants_are_translated() {
        let mut t = build(crate::i18n::builtin_adv(false));
        for (msg, zh) in [
            ("Could not bind to 127.0.0.1:9050: Address already in use [WSAEADDRINUSE ]. Is Tor already running?",
             "無法使用 127.0.0.1:9050：Address already in use [WSAEADDRINUSE ]。Tor 是否已在執行？"),
            ("Rejecting SOCKS request for anonymous connection to private address 10.0.0.1.",
             "拒絕 SOCKS 匿名連到私人位址 10.0.0.1。"),
            ("Your log may contain sensitive information - you disabled SafeLogging. Don't log unless it serves an important reason. Overwrite the log afterwards.",
             "日誌可能包含敏感資訊：已停用 SafeLogging。除非有必要，請勿記錄，並在使用後清除日誌內容。"),
            ("We tried for 15 seconds to connect to '[scrubbed]' using exit $0123ABCD~name [abc+/] at 192.0.2.1. Retrying on a new circuit. [2 similar message(s) suppressed in last 60 seconds]",
             "經由出口節點 $0123ABCD~name [abc+/] at 192.0.2.1 連線到「[scrubbed]」，15 秒內沒有回應，改用新的迴路重試。〔60 秒內另有 2 則相同訊息〕"),
            ("Hidden service (C:/x) with no ports configured.", "洋蔥服務（C:/x）未設定連接埠。"),
        ] {
            assert_eq!(t.translate(msg), zh);
        }
    }

    #[test]
    fn the_heartbeat_messages_are_translated_in_full() {
        let mut t = build(crate::i18n::builtin_adv(false));
        let conns = "I've received 67 connections on IPv4 and 0 on IPv6. I've made 7 connections with IPv4 and 0 with IPv6.";
        let conns_zh = "收到的連線：IPv4 67 條、IPv6 0 條；建立的連線：IPv4 7 條、IPv6 0 條。";
        for (up, up_zh) in [("6:00 hours", "6 小時 00 分"), ("1 day 2:03 hours", "1 天 2 小時 03 分"), ("12 days 0:59 hours", "12 天 0 小時 59 分")] {
            for (end, end_zh) in [("", ""), (" We are currently hibernating.", " 目前因流量上限而休止。")] {
                assert_eq!(
                    t.translate(&format!("Heartbeat: Tor's uptime is {up}, with 0 circuits open. I've sent 2.31 MB and received 18.93 MB. {conns}{end}")),
                    format!("心跳：Tor 已執行 {up_zh}，目前 0 條迴路；已傳送 2.31 MB、接收 18.93 MB。{conns_zh}{end_zh}")
                );
            }
        }
        for (msg, zh) in [
            ("While not bootstrapping, fetched this many bytes: 51488 (consensus network-status fetch); 7000 (microdescriptor fetch)",
             "非啟動期間下載的資料量（位元組）：51488（網路共識）；7000（微描述）"),
            ("While bootstrapping, fetched this many bytes: 9 (authority cert fetch)", "啟動期間下載的資料量（位元組）：9（目錄權威憑證）"),
            // A name that is not known stays as it is.
            ("While bootstrapping, fetched this many bytes: 9 (new thing); 8 (microdescriptor fetch)", "啟動期間下載的資料量（位元組）：9（new thing）；8（微描述）"),
            ("While bootstrapping, fetched this many bytes: 9 (; x", "啟動期間下載的資料量（位元組）：9 (; x"),
            ("Average packaged cell fullness: 70.938%. TLS write overhead: 4%", "資料單元平均填充率：70.938%；TLS 傳送額外負擔：4%"),
        ] {
            assert_eq!(t.translate(msg), zh);
        }
    }

    /// Tor adds a count to a message it held back repeats of.
    #[test]
    fn a_count_of_held_back_repeats_does_not_stop_the_translation() {
        let mut t = build(crate::i18n::builtin_adv(false));
        assert_eq!(
            t.translate("Rejecting SOCKS request for anonymous connection to private address 10.0.0.1. [3 similar message(s) suppressed in last 300 seconds]"),
            "拒絕 SOCKS 匿名連到私人位址 10.0.0.1。〔300 秒內另有 3 則相同訊息〕"
        );
        // Not a count: left alone, whatever the text looks like.
        for odd in [" [", " [ similar message(s) suppressed in last ", "x [y]", " [網 similar message(s) suppressed in last 網 seconds]"] {
            let _ = t.translate(odd);
        }
        assert_eq!(t.translate("zzz [y]"), "zzz [y]");
    }

    #[test]
    fn no_pattern_hides_a_later_one() {
        for (src, dst) in crate::log_tor_zh::TOR_NOTICES_ZH.iter().chain(crate::log_tor_zh::TOR_WARNINGS_ZH) {
            let p = Pattern::new(src, dst);
            let values: Vec<String> = (1..=p.names.len()).map(|n| n.to_string()).collect();
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            let line = Pattern::new(src, src).render(&values);
            assert_eq!(shown(&line).as_deref(), Some(p.render(&values).as_str()), "{src}");
        }
    }

    #[test]
    fn pattern_matches_and_renders() {
        let p = Pattern::new("Bootstrapped {pct}% ({tag}): {summary}", "啟動進度 {pct}%（{tag}）：{summary}");
        let c = p.captures("Bootstrapped 100% (done): Done").expect("match");
        assert_eq!(p.render(&c), "啟動進度 100%（done）：Done");
        assert!(p.captures("Something else").is_none());
        let fixed = Pattern::new("Interrupt: exiting cleanly.", "x");
        assert!(fixed.captures("Interrupt: exiting cleanly.").is_some());
        assert!(fixed.captures("Interrupt: exiting cleanly. more").is_none());
    }

    #[test]
    fn tor_patterns_parse() {
        for (src, dst) in builtin_zh_patterns() {
            let (_, a) = split_pattern(src);
            let (_, b) = split_pattern(dst);
            let mut a2 = a.clone();
            a2.sort();
            let mut b2 = b.clone();
            b2.sort();
            assert_eq!(a2, b2, "placeholders differ in {src}");
        }
    }
}
