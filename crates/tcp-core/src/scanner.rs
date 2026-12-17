use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};

#[derive(Debug, Clone)]
pub struct ScanTarget {
    pub fingerprint: String,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    pub do_alive: bool,
    pub do_ping: bool,
    pub concurrency: usize,
    pub port_timeout_ms: u64,
    pub port_attempts: u8,
    pub ping_timeout_ms: u64,
    pub ping_attempts: u8,
    pub attempt_delay_ms: u64,
    pub portion_size: usize,
    pub portion_delay_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub fingerprint: String,
    pub alive: Option<bool>,
    pub tcp_latency_ms: Option<u32>,
}

async fn probe_tcp_once(addr: SocketAddr, timeout: Duration) -> Option<u32> {
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as u32),
        _ => None,
    }
}

/// Scans relay ORPort/Bridge endpoints concurrently with bounded semaphore concurrency,
/// honoring alive detection, ping measurement, retries, and portion batching.
pub async fn scan_relays_tcp(
    targets: Vec<ScanTarget>,
    opts: ScanOptions,
    progress_tx: mpsc::Sender<ScanResult>,
) {
    if !opts.do_alive && !opts.do_ping {
        return;
    }
    let sem = Arc::new(Semaphore::new(opts.concurrency.clamp(1, 256)));
    let port_timeout = Duration::from_millis(opts.port_timeout_ms.clamp(200, 30_000));
    let ping_timeout = Duration::from_millis(opts.ping_timeout_ms.clamp(200, 30_000));
    let delay = Duration::from_millis(opts.attempt_delay_ms.min(5_000));
    let portion_size = opts.portion_size.clamp(16, 1024);
    let portion_delay = Duration::from_millis(opts.portion_delay_ms.min(5_000));

    for (chunk_idx, chunk) in targets.chunks(portion_size).enumerate() {
        if chunk_idx > 0 && !portion_delay.is_zero() {
            tokio::time::sleep(portion_delay).await;
        }
        let mut handles = Vec::with_capacity(chunk.len());
        for t in chunk.iter().cloned() {
            let sem_c = Arc::clone(&sem);
            let tx_c = progress_tx.clone();
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = sem_c.acquire().await else {
                    return;
                };
                let mut alive_res: Option<bool> = None;
                let mut ping_res: Option<u32> = None;

                if opts.do_alive {
                    let mut ok = false;
                    for attempt in 0..opts.port_attempts.max(1) {
                        if attempt > 0 && !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        if let Some(ms) = probe_tcp_once(t.addr, port_timeout).await {
                            ok = true;
                            if opts.do_ping {
                                ping_res = Some(ms);
                            }
                            break;
                        }
                    }
                    alive_res = Some(ok);
                }

                if opts.do_ping && ping_res.is_none() && alive_res != Some(false) {
                    let mut best: Option<u32> = None;
                    for attempt in 0..opts.ping_attempts.max(1) {
                        if attempt > 0 && !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        if let Some(ms) = probe_tcp_once(t.addr, ping_timeout).await {
                            best = Some(best.map_or(ms, |b| b.min(ms)));
                        }
                    }
                    ping_res = best;
                }

                let _ = tx_c
                    .send(ScanResult {
                        fingerprint: t.fingerprint,
                        alive: alive_res,
                        tcp_latency_ms: ping_res,
                    })
                    .await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }
}

/// One relay's last scan result in [`ScanDiskCache`].
#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CachedScan {
    /// Unix time of the measurement.
    pub at: u64,
    pub alive: Option<bool>,
    pub ping_ms: Option<u32>,
}

/// Scan results kept across restarts so relays are not re-scanned on every launch.
/// Entries older than the caller's maximum age are dropped on load.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ScanDiskCache {
    /// Fingerprint (upper-case hex, no `$`) → last result.
    pub entries: std::collections::HashMap<String, CachedScan>,
    /// Unix time of the last full scan (0 = never).
    pub last_full_scan_unix: u64,
}

impl ScanDiskCache {
    const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

    pub fn key(fingerprint: &str) -> String {
        fingerprint.trim_start_matches('$').to_ascii_uppercase()
    }

    pub fn load(path: &std::path::Path, now_unix: u64, max_age_secs: u64) -> Self {
        let Ok(meta) = std::fs::metadata(path) else {
            return Self::default();
        };
        if meta.len() > Self::MAX_FILE_BYTES {
            return Self::default();
        }
        let mut c: Self = std::fs::read(path)
            .ok()
            .and_then(|b| crate::secrets::unprotect_blob(&b).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        c.entries.retain(|k, v| {
            k.len() <= 64
                && k.chars().all(|ch| ch.is_ascii_alphanumeric())
                && v.at <= now_unix
                && now_unix - v.at < max_age_secs
        });
        if c.last_full_scan_unix > now_unix {
            c.last_full_scan_unix = 0;
        }
        c
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let data = crate::secrets::protect_blob(&serde_json::to_vec(self).unwrap_or_default())
            .map_err(std::io::Error::other)?;
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, path)
    }
}

#[cfg(test)]
mod scan_cache_tests {
    use super::*;

    #[test]
    fn scan_cache_roundtrip_and_expiry() {
        let dir = std::env::temp_dir().join(format!("tcp_scan_cache_{}", std::process::id()));
        let path = dir.join("scan_cache.json");
        let mut c = ScanDiskCache::default();
        c.entries.insert("AAAA".into(), CachedScan { at: 1000, alive: Some(true), ping_ms: Some(42) });
        c.entries.insert("BBBB".into(), CachedScan { at: 10, alive: Some(false), ping_ms: None });
        c.last_full_scan_unix = 1000;
        c.save(&path).expect("save");
        let back = ScanDiskCache::load(&path, 1100, 500);
        assert_eq!(back.entries.len(), 1);
        assert_eq!(back.entries["AAAA"].ping_ms, Some(42));
        assert_eq!(back.last_full_scan_unix, 1000);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
