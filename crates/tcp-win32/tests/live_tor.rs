//! The control client and the source lookup against a real Tor: timing that a fake Tor
//! does not show. Needs the network, so it is ignored by default; run it before a
//! release with `scripts/live-tor-test.ps1 -TorDir <folder of tor.exe>`.
//!
//! When Tor cannot be used, the test ends with "NOT RUN: <reason>": that is no result.
#![cfg(windows)]
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tcp_core::app_isolation::IsoOptions;
use tcp_core::control::{run_control_client, ControlCommand, ControlEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const SOCKS: u16 = 19050;
const CONTROL: u16 = 19051;
const HOST: &str = "www.torproject.org";
/// Below Tor's SocksTimeout (120 s): a stream without an answer by then is stuck.
const STUCK: Duration = Duration::from_secs(45);

/// The Tor started here; it is stopped and its data removed at the end.
struct Tor {
    child: Child,
    data: PathBuf,
}

impl Drop for Tor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

fn start_tor() -> Result<Tor, String> {
    let dir = std::env::var_os("TCP_LIVE_TOR").ok_or("TCP_LIVE_TOR is not set")?;
    for port in [SOCKS, CONTROL] {
        std::net::TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("port {port}: {e}"))?;
    }
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("live-tor-{}", std::process::id()));
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let log = std::fs::File::create(data.join("tor.log")).map_err(|e| e.to_string())?;
    // An empty torrc of our own: never the one of an installed Tor.
    let torrc = data.join("torrc");
    std::fs::write(&torrc, "").map_err(|e| e.to_string())?;
    let child = Command::new(PathBuf::from(dir).join("tor.exe"))
        .arg("-f")
        .arg(&torrc)
        .arg("--defaults-torrc")
        .arg(&torrc)
        .arg("--DataDirectory")
        .arg(data.join("data"))
        .args(["--SocksPort", &format!("127.0.0.1:{SOCKS}")])
        .args(["--ControlPort", &format!("127.0.0.1:{CONTROL}")])
        .args(["--CookieAuthentication", "1", "--ClientOnly", "1"])
        .args(["--__OwningControllerProcess", &std::process::id().to_string()])
        .stdout(Stdio::from(log))
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("tor.exe: {e}"))?;
    let mut tor = Tor { child, data };
    let start = Instant::now();
    loop {
        let log = std::fs::read_to_string(tor.data.join("tor.log")).unwrap_or_default();
        if log.contains("Bootstrapped 100%") {
            return Ok(tor);
        }
        let ended = tor.child.try_wait().ok().flatten().is_some();
        if ended || start.elapsed() > Duration::from_secs(180) {
            let last = log.lines().last().unwrap_or("no output");
            return Err(format!("Tor did not connect: {last}"));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

type Seen = Arc<Mutex<Vec<tcp_core::models::StreamInfo>>>;

struct Panel {
    task: tokio::task::JoinHandle<()>,
    cmd: mpsc::Sender<ControlCommand>,
    seen: Seen,
}

impl Panel {
    /// Connects like the program does (`connect_control_port_if_ready`).
    async fn connect(tor: &Tor, isolate: bool) -> Self {
        let cookie = tor.data.join("data").join("control_auth_cookie");
        let (event_tx, mut event_rx) = mpsc::channel(4096);
        let (cmd, cmd_rx) = mpsc::channel(64);
        let lookup = |src: &str| tcp_win32::conn_owner::source_program(src).map(|p| p.display().to_string());
        cmd.send(ControlCommand::SetSourceLookup(Arc::new(lookup))).await.unwrap();
        cmd.send(ControlCommand::SetAppIsolation(isolate, IsoOptions::default())).await.unwrap();
        let task = tokio::spawn(async move {
            let _ = run_control_client(CONTROL, Some(&cookie), None, event_tx, cmd_rx).await;
        });
        let seen = Seen::default();
        let list = seen.clone();
        tokio::spawn(async move {
            while let Some(ev) = event_rx.recv().await {
                if let ControlEvent::Stream(s) = ev {
                    list.lock().unwrap().push(s);
                }
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!task.is_finished(), "the control connection ended");
        Self { task, cmd, seen }
    }

    async fn disconnect(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Opens a connection through Tor and closes it at once after the answer. Returns Tor's
/// SOCKS reply code, or `None` when there was none in time.
async fn open(host: &str, port: u16) -> Option<u8> {
    let run = async {
        let mut s = TcpStream::connect(("127.0.0.1", SOCKS)).await.ok()?;
        s.write_all(&[5, 1, 0]).await.ok()?;
        let mut hello = [0u8; 2];
        s.read_exact(&mut hello).await.ok()?;
        let mut req = vec![5, 1, 0];
        match host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => {
                req.push(1);
                req.extend(ip.octets());
            }
            Err(_) => {
                req.extend([3, host.len() as u8]);
                req.extend(host.as_bytes());
            }
        }
        req.extend(port.to_be_bytes());
        s.write_all(&req).await.ok()?;
        let mut head = [0u8; 2];
        s.read_exact(&mut head).await.ok()?;
        Some(head[1])
    };
    tokio::time::timeout(STUCK, run).await.ok().flatten()
}

/// Address and port of a relay in the consensus Tor uses now.
fn a_relay(tor: &Tor) -> Option<(String, u16)> {
    let text = std::fs::read(tor.data.join("data").join("cached-microdesc-consensus")).ok()?;
    String::from_utf8_lossy(&text).lines().filter(|l| l.starts_with("r ")).find_map(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        let port = f.get(6)?.parse().ok()?;
        f[5].parse::<std::net::Ipv4Addr>().ok()?;
        Some((f[5].to_string(), port))
    })
}

/// Connections that Tor refuses and that close at once name their program, from the
/// second one on.
async fn refused_connections_name_their_program(tor: &Tor, (ip, port): &(String, u16)) {
    let panel = Panel::connect(tor, false).await;
    assert_eq!(open(ip, *port).await, Some(1), "Tor refuses a connection to a relay");
    tokio::time::sleep(Duration::from_millis(500)).await;
    panel.seen.lock().unwrap().clear();
    for _ in 0..10 {
        assert_eq!(open(ip, *port).await, Some(1));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let own = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_lowercase();
    let apps: Vec<String> =
        panel.seen.lock().unwrap().iter().filter(|s| s.status == "NEW").map(|s| s.source_app.to_lowercase()).collect();
    let named = apps.iter().filter(|a| a.ends_with(&own)).count();
    assert_eq!((named, apps.len()), (10, 10), "programs found: {apps:?}");
    panel.disconnect().await;
}

/// A connection opened while the control connection is down goes on after the next one.
async fn streams_survive_a_lost_control_connection(tor: &Tor, (ip, port): &(String, u16)) {
    for isolate in [false, true] {
        let panel = Panel::connect(tor, isolate).await;
        // Without isolation, a refusal makes Tor wait for the control client.
        assert_eq!(open(ip, *port).await, Some(1));
        tokio::time::sleep(Duration::from_millis(500)).await;
        panel.disconnect().await;
        let waiting = tokio::spawn(open(HOST, 443));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!waiting.is_finished(), "Tor did not wait: the case was not reached");
        let panel = Panel::connect(tor, isolate).await;
        assert!(waiting.await.unwrap().is_some(), "stuck after a new control connection (isolation {isolate})");
        panel.disconnect().await;
    }
}

/// Connections opened while `isolate_by_app` is switched on and off all get an answer.
async fn switching_isolation_leaves_no_stream_behind(tor: &Tor) {
    let panel = Panel::connect(tor, false).await;
    let mut open_streams = Vec::new();
    for i in 0..12 {
        for _ in 0..3 {
            open_streams.push(tokio::spawn(open(HOST, 443)));
        }
        panel.cmd.send(ControlCommand::SetAppIsolation(i % 2 == 0, IsoOptions::default())).await.unwrap();
        open_streams.push(tokio::spawn(open(HOST, 443)));
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let total = open_streams.len();
    let mut answered = 0;
    for s in open_streams {
        answered += usize::from(s.await.unwrap().is_some());
    }
    assert_eq!(answered, total, "connections without an answer");
    panel.disconnect().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Tor folder and the network: scripts/live-tor-test.ps1"]
async fn live_tor() {
    let tor = match start_tor() {
        Ok(t) => t,
        Err(e) => panic!("NOT RUN: {e}"),
    };
    let Some(relay) = a_relay(&tor) else { panic!("NOT RUN: no relay in the consensus") };
    if open(HOST, 443).await != Some(0) {
        panic!("NOT RUN: no connection through Tor");
    }
    refused_connections_name_their_program(&tor, &relay).await;
    println!("ok: refused connections name their program");
    streams_survive_a_lost_control_connection(&tor, &relay).await;
    println!("ok: streams survive a lost control connection");
    switching_isolation_leaves_no_stream_behind(&tor).await;
    println!("ok: switching isolation leaves no stream behind");
}
