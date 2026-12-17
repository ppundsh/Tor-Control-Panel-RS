//! ControlPort listener ownership verification.
//!
//! A password cannot prove the identity of the process listening on the ControlPort,
//! so before sending credentials the panel checks — via the kernel's TCP table — that
//! every IPv4 listener on the port belongs to the tor.exe it spawned.
use std::net::Ipv4Addr;
use windows::Win32::Foundation::BOOL;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};

const AF_INET: u32 = 2;
const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Returns `(local_address, owning_pid)` for every IPv4 TCP listener on `port`.
pub fn tcp_listeners_on_port(port: u16) -> Result<Vec<(Ipv4Addr, u32)>, String> {
    let mut size: u32 = 0;
    let mut buf: Vec<u64> = Vec::new(); // u64 for 8-byte alignment of the table
    for _ in 0..4 {
        let ptr = if buf.is_empty() {
            None
        } else {
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void)
        };
        let rc = unsafe {
            GetExtendedTcpTable(
                ptr,
                &mut size,
                BOOL::from(false),
                AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match rc {
            NO_ERROR if !buf.is_empty() => break,
            NO_ERROR | ERROR_INSUFFICIENT_BUFFER => {
                buf = vec![0u64; (size as usize).div_ceil(8) + 64];
                size = (buf.len() * 8) as u32;
            }
            other => return Err(format!("GetExtendedTcpTable failed ({other})")),
        }
    }
    if buf.is_empty() {
        return Err("GetExtendedTcpTable returned no data".into());
    }
    let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    let mut out = Vec::new();
    unsafe {
        let n = (*table).dwNumEntries as usize;
        let max_rows =
            (buf.len() * 8).saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let rows = std::ptr::addr_of!((*table).table) as *const MIB_TCPROW_OWNER_PID;
        for i in 0..n.min(max_rows) {
            let row = *rows.add(i);
            let row_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if row_port == port {
                out.push((
                    Ipv4Addr::from(u32::from_be(row.dwLocalAddr)),
                    row.dwOwningPid,
                ));
            }
        }
    }
    Ok(out)
}

/// Succeeds only if at least one IPv4 listener exists on `port` and **all** of them
/// are owned by `expected_pid`.
pub fn verify_listener_owner(port: u16, expected_pid: u32) -> Result<(), String> {
    let listeners = tcp_listeners_on_port(port)?;
    if listeners.is_empty() {
        return Err(format!("no listener on 127.0.0.1:{port}"));
    }
    if let Some((addr, pid)) = listeners.iter().find(|(_, pid)| *pid != expected_pid) {
        return Err(format!(
            "port {port} is also held by PID {pid} ({addr}); expected tor.exe PID {expected_pid}"
        ));
    }
    Ok(())
}
