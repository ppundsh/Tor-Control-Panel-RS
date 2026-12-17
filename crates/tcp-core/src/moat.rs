//! Tor Project circumvention settings API ("Moat", served by rdsys at
//! `https://bridges.torproject.org/moat`).
//!
//! * `circumvention/builtin`   – the current built-in bridges, grouped by transport.
//! * `circumvention/settings`  – recommended bridges for a country (or the caller's IP).
//! * `circumvention/map`       – recommended settings for every country.
//! * `circumvention/countries` – countries that have recommendations.
//!
//! Requests can go through the running tor (SOCKS), directly over HTTPS, or through a
//! domain-fronted meek tunnel started with lyrebird (the way Tor Browser reaches Moat when
//! the Tor network is blocked).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub const MOAT_SERVICE: &str = "https://bridges.torproject.org/moat";
/// Tor Browser's Moat reflector and front (`extensions.torlauncher.bridgedb_*`).
pub const DEFAULT_MEEK_REFLECTOR: &str = "https://1723079976.rsc.cdn77.org";
pub const DEFAULT_MEEK_FRONT: &str = "www.phpmyadmin.net";

/// Built-in bridge kinds, in display order.
pub const BUILTIN_KINDS: [&str; 5] = ["obfs4", "snowflake", "meek", "webtunnel", "conjure"];

/// How a Moat request reaches bridges.torproject.org.
#[derive(Debug, Clone)]
pub enum MoatRoute {
    /// A SOCKS5 proxy URL (the running tor's SocksPort).
    Socks(String),
    /// Direct HTTPS (reveals the real IP to the Tor Project server).
    Direct,
    /// Domain-fronted meek tunnel through lyrebird's `meek_lite` client.
    Meek {
        lyrebird: PathBuf,
        state_dir: PathBuf,
        reflector: String,
        front: String,
    },
}

/// One recommended setting returned by `circumvention/settings` or `/map`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoatSetting {
    /// Transport type (`obfs4`, `snowflake`, `webtunnel`, `meek`, …).
    pub transport: String,
    /// `builtin` (use the built-in bridges of that type) or `bridgedb` (bridges given here).
    pub source: String,
    pub bridges: Vec<String>,
}

/// Built-in bridges fetched from Moat, cached on disk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BuiltinBridgesCache {
    pub fetched_unix: u64,
    /// How they were fetched (`tor`, `direct`, `meek`).
    pub route: String,
    /// Kind (see [`BUILTIN_KINDS`]) → bridge lines.
    pub bridges: BTreeMap<String, Vec<String>>,
}

impl BuiltinBridgesCache {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    /// Cached lines of a kind (empty when not cached).
    pub fn get(&self, kind: &str) -> &[String] {
        self.bridges.get(kind).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// Maps a Moat transport key to a built-in kind.
pub fn normalize_kind(key: &str) -> Option<&'static str> {
    match key.trim().to_ascii_lowercase().as_str() {
        "obfs4" => Some("obfs4"),
        "snowflake" => Some("snowflake"),
        "meek" | "meek-azure" | "meek_lite" | "meek-cdn77" => Some("meek"),
        "webtunnel" => Some("webtunnel"),
        "conjure" => Some("conjure"),
        _ => None,
    }
}

/// Transport keyword a bridge line of a kind starts with.
pub fn kind_transport(kind: &str) -> &'static str {
    match kind {
        "snowflake" => "snowflake",
        "meek" => "meek_lite",
        "webtunnel" => "webtunnel",
        "conjure" => "conjure",
        _ => "obfs4",
    }
}

/// A bridge line that parses and uses the transport of `kind` (or any known transport
/// when `kind` is `None`).
pub fn valid_bridge_line(kind: Option<&str>, line: &str) -> bool {
    let l = line.trim().trim_start_matches("Bridge ").trim();
    if l.is_empty() || l.len() > 2048 || l.chars().any(|c| c.is_control()) {
        return false;
    }
    let first = l.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    let ok_transport = match kind {
        Some(k) => first == kind_transport(k),
        None => normalize_kind(&first).is_some() || first.contains(':'),
    };
    ok_transport && crate::parsers::parse_bridge_line(l).is_some()
}

/// Parses a `circumvention/builtin` response. Unknown transports and invalid lines are
/// dropped; an empty result is an error (the endpoint has returned `{}` before), so a
/// caller never replaces a good cache with nothing.
pub fn parse_builtin(v: &serde_json::Value) -> Result<BTreeMap<String, Vec<String>>, String> {
    if let Some(err) = moat_error(v) {
        return Err(err);
    }
    let obj = v.as_object().ok_or_else(|| "unexpected response".to_string())?;
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, lines) in obj {
        let Some(kind) = normalize_kind(key) else { continue };
        let Some(arr) = lines.as_array() else { continue };
        let entry = out.entry(kind.to_string()).or_default();
        for l in arr.iter().filter_map(|x| x.as_str()) {
            let l = l.trim().to_string();
            if valid_bridge_line(Some(kind), &l) && !entry.contains(&l) {
                entry.push(l);
            }
        }
    }
    out.retain(|_, v| !v.is_empty());
    if out.is_empty() {
        return Err("empty response".to_string());
    }
    Ok(out)
}

fn moat_error(v: &serde_json::Value) -> Option<String> {
    let errs = v.get("errors")?.as_array()?;
    let first = errs.first()?;
    let code = first.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    let detail = first
        .get("detail")
        .and_then(|d| d.as_str())
        .unwrap_or("error")
        .to_string();
    Some(if code != 0 { format!("{code}: {detail}") } else { detail })
}

fn parse_setting_list(arr: &[serde_json::Value]) -> Vec<MoatSetting> {
    let mut out = Vec::new();
    for s in arr {
        let Some(b) = s.get("bridges") else { continue };
        let transport = b.get("type").and_then(|t| t.as_str()).unwrap_or("").trim().to_string();
        if transport.is_empty() {
            continue;
        }
        let source = b.get("source").and_then(|t| t.as_str()).unwrap_or("").trim().to_string();
        let bridges = b
            .get("bridge_strings")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .map(|x| x.trim().to_string())
                    .filter(|x| valid_bridge_line(None, x))
                    .collect()
            })
            .unwrap_or_default();
        out.push(MoatSetting { transport, source, bridges });
    }
    out
}

/// Parses a `circumvention/settings` (or `/defaults`) response. No settings is a valid
/// answer: the country needs no circumvention.
pub fn parse_settings(v: &serde_json::Value) -> Result<Vec<MoatSetting>, String> {
    if let Some(err) = moat_error(v) {
        return Err(err);
    }
    Ok(v.get("settings")
        .and_then(|s| s.as_array())
        .map(|a| parse_setting_list(a))
        .unwrap_or_default())
}

/// Parses a `circumvention/map` response: country code → recommended transports.
pub fn parse_map(v: &serde_json::Value) -> Result<BTreeMap<String, Vec<String>>, String> {
    if let Some(err) = moat_error(v) {
        return Err(err);
    }
    let obj = v.as_object().ok_or_else(|| "unexpected response".to_string())?;
    let mut out = BTreeMap::new();
    for (cc, entry) in obj {
        if cc.len() != 2 {
            continue;
        }
        let list = entry
            .get("settings")
            .and_then(|s| s.as_array())
            .map(|a| parse_setting_list(a))
            .unwrap_or_default();
        let mut types: Vec<String> = Vec::new();
        for s in list {
            if !types.contains(&s.transport) {
                types.push(s.transport);
            }
        }
        out.insert(cc.to_ascii_lowercase(), types);
    }
    Ok(out)
}

/// A lyrebird `meek_lite` client kept alive for the requests of one job.
struct MeekClient {
    child: Child,
    port: u16,
}

impl Drop for MeekClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Splits pluggable-transport arguments over the SOCKS5 user name and password, as the
/// PT spec does; lyrebird joins the two fields again as they are (a lone NUL password
/// is ignored). The proxy URL parser splits `user:pass` at the first ':' and drops that
/// ':', so the user name ends before the first ':' of the arguments and the password
/// starts with it: `url=https` + `://reflector;front=…`. Each field holds 255 bytes.
fn pt_socks_credentials(args: &str) -> Result<(String, String), String> {
    let (u, p) = match args.find(':') {
        Some(i) => (&args[..i], &args[i..]),
        None => (args, "\0"),
    };
    if u.len() > 255 || p.len() > 255 {
        return Err(crate::i18n::tr("core.moat.pt_args_too_long").to_string());
    }
    Ok((u.to_string(), p.to_string()))
}

fn start_meek(lyrebird: &Path, state_dir: &Path) -> Result<MeekClient, String> {
    if !lyrebird.exists() {
        return Err(crate::trf!("core.moat.lyrebird_missing", path = lyrebird.display()));
    }
    let _ = std::fs::create_dir_all(state_dir);
    let mut cmd = Command::new(lyrebird);
    cmd.env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_STATE_LOCATION", state_dir)
        .env("TOR_PT_CLIENT_TRANSPORTS", "meek_lite")
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let stdout = child.stdout.take().ok_or_else(|| "no stdout".to_string())?;
    let (tx, rx) = std::sync::mpsc::channel::<Result<u16, String>>();
    std::thread::spawn(move || {
        let mut port = None;
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let line = line.trim().to_string();
            if let Some(rest) = line.strip_prefix("CMETHOD ") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 3 && parts[0] == "meek_lite" {
                    port = parts[2].rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
                }
            } else if line.starts_with("CMETHOD-ERROR") || line.starts_with("ENV-ERROR") || line.starts_with("VERSION-ERROR") {
                let _ = tx.send(Err(line));
                return;
            } else if line == "CMETHODS DONE" {
                let _ = tx.send(port.ok_or_else(|| "meek_lite not offered".to_string()));
                // Keep draining stdout so lyrebird never blocks on a full pipe.
                continue;
            }
        }
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(Ok(port)) => Ok(MeekClient { child, port }),
        Ok(Err(e)) => {
            let _ = child.kill();
            Err(e)
        }
        Err(_) => {
            let _ = child.kill();
            Err(crate::i18n::tr("core.moat.lyrebird_timeout").to_string())
        }
    }
}

fn agent(proxy: Option<&str>) -> Result<ureq::Agent, String> {
    let mut b = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(45))
        .timeout(Duration::from_secs(90))
        .user_agent("");
    if let Some(p) = proxy {
        b = b.proxy(ureq::Proxy::new(p).map_err(|e| e.to_string())?);
    }
    Ok(b.build())
}

/// Service base URL for a Moat route. When traversing Tor (`MoatRoute::Socks`),
/// strictly routes to the official `bridges.torproject.org` v3 `.onion` service;
/// `Direct` and domain-fronted `Meek` keep HTTPS to `MOAT_SERVICE`.
pub fn moat_base_url(route: &MoatRoute) -> String {
    crate::metrics::resolve_tor_url(MOAT_SERVICE, matches!(route, MoatRoute::Socks(_)))
}

/// A Moat session: holds the meek client (if any) for several requests.
pub struct MoatSession {
    agent: ureq::Agent,
    base_url: String,
    _meek: Option<MeekClient>,
}

impl MoatSession {
    pub fn open(route: &MoatRoute) -> Result<Self, String> {
        let base_url = moat_base_url(route);
        match route {
            MoatRoute::Direct => Ok(Self { agent: agent(None)?, base_url, _meek: None }),
            MoatRoute::Socks(p) => Ok(Self { agent: agent(Some(p))?, base_url, _meek: None }),
            MoatRoute::Meek { lyrebird, state_dir, reflector, front } => {
                let meek = start_meek(lyrebird, state_dir)?;
                let args = format!("url={};front={}", reflector.trim(), front.trim());
                let (u, p) = pt_socks_credentials(&args)?;
                let proxy = format!("socks5://{u}:{p}@127.0.0.1:{}", meek.port);
                Ok(Self { agent: agent(Some(&proxy))?, base_url, _meek: Some(meek) })
            }
        }
    }

    fn read_json(resp: ureq::Response) -> Result<serde_json::Value, String> {
        let mut body = String::new();
        resp.into_reader()
            .take(4 * 1024 * 1024)
            .read_to_string(&mut body)
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&body).map_err(|e| e.to_string())
    }

    fn post(&self, method: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
        let url = format!("{}/{method}", self.base_url);
        let resp = self
            .agent
            .post(&url)
            .set("Content-Type", "application/vnd.api+json")
            .send_string(&body.to_string());
        match resp {
            Ok(r) => Self::read_json(r),
            // Moat reports its own errors as JSON with an HTTP error status.
            Err(ureq::Error::Status(code, r)) => match Self::read_json(r) {
                Ok(v) if moat_error(&v).is_some() => Ok(v),
                _ => Err(format!("HTTP {code}")),
            },
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn builtin(&self) -> Result<BTreeMap<String, Vec<String>>, String> {
        match self.post("circumvention/builtin", serde_json::json!({})).and_then(|v| parse_builtin(&v)) {
            Ok(m) => Ok(m),
            Err(post_err) => {
                let url = format!("{}/circumvention/builtin", self.base_url);
                match self.agent.get(&url).call() {
                    Ok(r) => Self::read_json(r).and_then(|v| parse_builtin(&v)),
                    Err(_) => Err(post_err),
                }
            }
        }
    }

    /// Recommended settings; `country` empty lets the server decide from the request's
    /// origin (through Tor that is the exit relay's country).
    pub fn settings(&self, country: &str, transports: &[&str]) -> Result<Vec<MoatSetting>, String> {
        let mut body = serde_json::Map::new();
        let cc = country.trim().to_ascii_lowercase();
        if !cc.is_empty() {
            body.insert("country".into(), serde_json::Value::String(cc));
        }
        if !transports.is_empty() {
            body.insert(
                "transports".into(),
                serde_json::Value::Array(transports.iter().map(|t| serde_json::Value::String(t.to_string())).collect()),
            );
        }
        let v = self.post("circumvention/settings", serde_json::Value::Object(body))?;
        parse_settings(&v)
    }

    pub fn defaults(&self) -> Result<Vec<MoatSetting>, String> {
        let v = self.post("circumvention/defaults", serde_json::json!({}))?;
        parse_settings(&v)
    }

    pub fn map(&self) -> Result<BTreeMap<String, Vec<String>>, String> {
        let v = self.post("circumvention/map", serde_json::json!({}))?;
        parse_map(&v)
    }
}

/// Built-in bridges shipped with the program (Tor Browser's `pt_config.json` at release
/// time); used until a Moat update is cached.
pub fn snapshot(kind: &str) -> &'static [&'static str] {
    match kind {
        "obfs4" => &[
            "obfs4 5.45.103.192:2828 EE6B1DE5DEEAD9CFFE970360C3306C81BC6E8030 cert=RqUOIGSlNamAECvzfHSXfaPQxlwuEudnd5Tk64/uU8JHPgxMNrzhp1qpELivbS8vBvOEMw iat-mode=0",
            "obfs4 46.38.240.142:62831 85DDB88F43F5F233BEA75246A2D693388BC2608B cert=Gz6dmuUPb1eqduXeC/fzXEDZfioPqT4nzyUrDTpofOHYz6EVTBqy+E5Ts0x1RBZZZCthOw iat-mode=0",
            "obfs4 65.108.147.195:8089 DFF8DBF20F8980C4B74EDBAA9695104D613978CE cert=ICnTRGYXX2V63J9ev8XkvXsRJ+Y68XnZGOWW2LCdPIK/sOW8zcunp2gB4qSfelcUVxZDSA iat-mode=0",
            "obfs4 89.58.43.119:443 7B1DB5A6A64FBDECC4BF493B4F36B8F7CD0B3B52 cert=MewwLhFxjjgUjkBNg+8hK0DNmKP9US1XZWMBemrCfzF0ZT1LC2S5uQxQhB0aoUKP9VWPFg iat-mode=0",
            "obfs4 89.160.53.229:44121 317099261CC9891CB227B58F0EAD425A2A3EC293 cert=WGZfQnz8DTJGBSz1QGR6gdh+bXTi3WoUNVLYeWBpUOT3CpRi8SEXWJJ4MEDzQuraCacuVg iat-mode=0",
            "obfs4 95.217.133.142:1082 8E9A39B77D43E0D32EAAB5BFEAC22BB74BC3CE22 cert=y3oESenn+w91XlVfmQ97u98+DUuwCSFBhgCNWrY0cQKJaHuImkADqehFZucTOo4tjQUiGA iat-mode=0",
            "obfs4 146.59.95.211:80 3711C43C36C941AFB4A6BDD91EA4274E64A90E8B cert=dl8pH9ni6W6tuPv3RmgcBYlQDAbK8HBGXbMfZHslUq+sHfajLZmPc9tSjxO6qsjk+KEmDA iat-mode=0",
            "obfs4 162.19.137.197:51880 23D3FEE4C00C3A0DB47D77C65E4EA301484B5FA3 cert=F8k5FiRrRxzzKqQAURgxWtpDxQZyDOpukXgBnU0OTU7npdraamDLpCKgXGCkm29L2D/5Kw iat-mode=0",
            "obfs4 167.71.76.157:7962 193684772E7C7D35D0EAAD4B25BB06E72E708BC0 cert=1/awezUsTbi3BUkYm95ye/tx+yNiqNhHs9nUZYc/97/krESVR64NwxTW9MYcBmdX/4zzMw iat-mode=0",
            "obfs4 185.177.207.153:8443 6574D4D903FDE714F2759A3B3C31C0363A92DCDC cert=VAZd6bOJ6BKUZLLOYhMuaSPxjf+ZGAspvdQkf8C3naGk8r2b77WXWj9JF8+jLYb8l2fnUw iat-mode=0",
            "obfs4 185.177.207.249:11249 A00067FA2828A3084291A3C9ACBF55056D6E76C8 cert=pNHH2w8m+3f9+2TsjuLWopHD1WBRoSw41kVSf/ELNwW6j0s192fNLG0bSDrBhML/S8UJTA iat-mode=0",
            "obfs4 209.250.251.53:33497 F7C5065D8018E0D59E600DF70680385E6B58FBD4 cert=wvXlAILkkCByYxMq5kSfSe25NiZjNExjHOp2yJurULVCi3gjFKH7pcpwT2PSPlq+ZeKhZg iat-mode=0",
        ],
        "snowflake" => &[
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
            "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
        ],
        "meek" => &["meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net utls=HelloRandomizedALPN"],
        "webtunnel" => &["webtunnel 192.0.2.5:443 url=https://n97jlbvjwy3iotetc0axrtu3mm7gq1gajqv7-80-78-24-44.sslip.io/939e42a2-8f3f-4645-9d7b-8b9be28b157e"],
        "conjure" => &["conjure 143.110.214.222:80 url=https://registration.refraction.network.global.prod.fastly.net/api front=foursquare.com"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_response_parsing() {
        let v: serde_json::Value = serde_json::json!({
            "meek-azure": ["meek_lite 192.0.2.18:80 BE776A53492E1E044A26F17306E1BC46A55A1625 url=https://meek.azureedge.net/ front=ajax.aspnetcdn.com"],
            "obfs4": [snapshot("obfs4")[0], "garbage line", "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72"],
            "unknown": ["x 1.2.3.4:5"]
        });
        let m = parse_builtin(&v).unwrap();
        assert_eq!(m.get("obfs4").unwrap().len(), 1);
        assert_eq!(m.get("meek").unwrap().len(), 1);
        assert!(!m.contains_key("unknown"));
        assert!(parse_builtin(&serde_json::json!({})).is_err());
        assert!(parse_builtin(&serde_json::json!({"errors":[{"code":404,"detail":"x"}]})).is_err());
    }

    #[test]
    fn settings_and_map_parsing() {
        let v = serde_json::json!({"settings":[
            {"bridges":{"type":"snowflake","source":"builtin"}},
            {"bridges":{"type":"obfs4","source":"bridgedb","bridge_strings":[snapshot("obfs4")[1]]}}
        ],"country":"cn"});
        let s = parse_settings(&v).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].source, "builtin");
        assert_eq!(s[1].bridges.len(), 1);
        let m = parse_map(&serde_json::json!({"cn":{"settings":[{"bridges":{"type":"snowflake","source":"builtin"}}]}})).unwrap();
        assert_eq!(m.get("cn").unwrap(), &vec!["snowflake".to_string()]);
    }

    /// What lyrebird receives: ureq splits `user:pass` at the first ':' and sends the
    /// two fields; the PT side joins them as they are (a lone NUL password is ignored).
    fn as_lyrebird_reads(u: &str, p: &str) -> String {
        let creds = format!("{u}:{p}");
        let (user, pass) = creds.split_once(':').unwrap();
        if pass == "\0" {
            user.to_string()
        } else {
            format!("{user}{pass}")
        }
    }

    #[test]
    fn pt_args_reach_lyrebird_whole() {
        for args in [
            "url=https://1723079976.rsc.cdn77.org;front=www.phpmyadmin.net",
            "url=https://a.example:8443/x;front=b.example",
            "front=b.example",
        ] {
            let (u, p) = pt_socks_credentials(args).unwrap();
            assert!(!u.contains(':'), "{args}");
            assert!(u.len() <= 255 && p.len() <= 255, "{args}");
            assert_eq!(as_lyrebird_reads(&u, &p), args);
        }
    }

    /// The proxy URL built for the meek client, read by ureq and sent to a SOCKS5
    /// server: the user name and password must join back into the PT arguments.
    #[test]
    fn meek_proxy_url_carries_the_pt_arguments_through_ureq() {
        use std::io::{Read, Write};
        let args = "url=https://1723079976.rsc.cdn77.org;front=www.phpmyadmin.net";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut head = [0u8; 2];
            c.read_exact(&mut head).unwrap();
            let mut methods = vec![0u8; head[1] as usize];
            c.read_exact(&mut methods).unwrap();
            assert!(methods.contains(&2), "user/password auth offered");
            c.write_all(&[5, 2]).unwrap();
            let mut ver_ulen = [0u8; 2];
            c.read_exact(&mut ver_ulen).unwrap();
            let mut user = vec![0u8; ver_ulen[1] as usize];
            c.read_exact(&mut user).unwrap();
            let mut plen = [0u8; 1];
            c.read_exact(&mut plen).unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            c.read_exact(&mut pass).unwrap();
            // Refuse the connection: only the credentials matter here.
            let _ = c.write_all(&[1, 1]);
            (String::from_utf8(user).unwrap(), String::from_utf8(pass).unwrap())
        });
        let (u, p) = pt_socks_credentials(args).unwrap();
        let proxy = format!("socks5://{u}:{p}@127.0.0.1:{port}");
        let _ = agent(Some(&proxy)).unwrap().get("http://example.invalid/").call();
        let (user, pass) = server.join().unwrap();
        let joined = if pass == "\0" { user } else { format!("{user}{pass}") };
        assert_eq!(joined, args);
    }

    #[test]
    fn pt_args_too_long_for_socks_are_refused() {
        let long = format!("url=https://{};front=b.example", "a".repeat(600));
        assert!(pt_socks_credentials(&long).is_err());
        let no_colon = "x".repeat(300);
        assert!(pt_socks_credentials(&no_colon).is_err());
    }

    #[test]
    fn moat_route_uses_onion_strictly_over_tor() {
        let via_tor = moat_base_url(&MoatRoute::Socks("socks5://127.0.0.1:9050".into()));
        assert_eq!(
            via_tor,
            "http://yq5jjvr7drkjrelzhut7kgclfuro65jjlivyzfmxiq2kyv5lickrl4qd.onion/moat"
        );
        assert_eq!(moat_base_url(&MoatRoute::Direct), MOAT_SERVICE);
        let meek = MoatRoute::Meek {
            lyrebird: PathBuf::from("lyrebird.exe"),
            state_dir: PathBuf::from("state"),
            reflector: DEFAULT_MEEK_REFLECTOR.into(),
            front: DEFAULT_MEEK_FRONT.into(),
        };
        assert_eq!(moat_base_url(&meek), MOAT_SERVICE);
    }
}
