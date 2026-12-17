//! Which local program owns a TCP connection to Tor's client ports: Tor reports the
//! application's end (`SOURCE_ADDR`) of every new stream, and the kernel's TCP table
//! maps that address to the owning process.
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, BOOL};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Parses Tor's `SOURCE_ADDR` (`127.0.0.1:52344`, `[::1]:52344`). Anything else,
/// such as `(Tor_internal):0`, is not a local TCP client.
pub fn parse_source_addr(s: &str) -> Option<SocketAddr> {
    let a: SocketAddr = s.parse().ok()?;
    (a.port() != 0).then_some(a)
}

/// The owning process of the row whose local end is `src`.
pub fn owner_of(rows: &[(SocketAddr, u32)], src: SocketAddr) -> Option<u32> {
    rows.iter().find(|(local, _)| *local == src).map(|(_, pid)| *pid)
}

/// Full path of the program that owns the TCP connection whose local end is `src`
/// (Tor's `SOURCE_ADDR`). None when the connection is gone or the process cannot be
/// queried.
pub fn source_program(src: &str) -> Option<PathBuf> {
    let src = parse_source_addr(src)?;
    let rows = connection_rows(if src.is_ipv4() { AF_INET } else { AF_INET6 })?;
    let pid = owner_of(&rows, src)?;
    process_path(pid)
}

/// `(local end, owning pid)` of every TCP connection of one address family.
fn connection_rows(af: u32) -> Option<Vec<(SocketAddr, u32)>> {
    let mut size: u32 = 0;
    let mut buf: Vec<u64> = Vec::new(); // u64 for 8-byte alignment of the table
    for _ in 0..4 {
        let ptr = (!buf.is_empty()).then_some(buf.as_mut_ptr() as *mut core::ffi::c_void);
        let rc = unsafe {
            GetExtendedTcpTable(ptr, &mut size, BOOL::from(false), af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        };
        match rc {
            NO_ERROR if !buf.is_empty() => break,
            NO_ERROR | ERROR_INSUFFICIENT_BUFFER => {
                buf = vec![0u64; (size as usize).div_ceil(8) + 64];
                size = (buf.len() * 8) as u32;
            }
            _ => return None,
        }
    }
    if buf.is_empty() {
        return None;
    }
    let bytes = buf.len() * 8;
    let mut out = Vec::new();
    // SAFETY: the buffer holds the table the call just wrote; the row count is capped
    // by what fits in the buffer.
    unsafe {
        if af == AF_INET {
            let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let n = (*table).dwNumEntries as usize;
            let max = bytes.saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let rows = std::ptr::addr_of!((*table).table) as *const MIB_TCPROW_OWNER_PID;
            for i in 0..n.min(max) {
                let r = *rows.add(i);
                let ip = Ipv4Addr::from(u32::from_be(r.dwLocalAddr));
                let port = u16::from_be((r.dwLocalPort & 0xFFFF) as u16);
                out.push((SocketAddr::from((ip, port)), r.dwOwningPid));
            }
        } else {
            let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let n = (*table).dwNumEntries as usize;
            let max = bytes.saturating_sub(8) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
            let rows = std::ptr::addr_of!((*table).table) as *const MIB_TCP6ROW_OWNER_PID;
            for i in 0..n.min(max) {
                let r = *rows.add(i);
                let ip = Ipv6Addr::from(r.ucLocalAddr);
                let port = u16::from_be((r.dwLocalPort & 0xFFFF) as u16);
                out.push((SocketAddr::from((ip, port)), r.dwOwningPid));
            }
        }
    }
    Some(out)
}

fn process_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }
    // SAFETY: the handle is closed below; the buffer length is passed in `len`.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
        let _ = CloseHandle(h);
        r.ok()?;
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_addresses_tor_reports_are_parsed() {
        assert_eq!(parse_source_addr("127.0.0.1:52344"), Some("127.0.0.1:52344".parse().unwrap()));
        assert_eq!(parse_source_addr("[::1]:4820"), Some("[::1]:4820".parse().unwrap()));
        for bad in ["", "(Tor_internal):0", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:99999", "::1:80", "x:1", "127.0.0.1:80 "] {
            assert_eq!(parse_source_addr(bad), None, "{bad:?}");
        }
        // Arbitrary input never panics.
        let mut seed = 7u32;
        for _ in 0..2000 {
            let s: String = (0..(seed % 24))
                .map(|_| {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    char::from(b"0123456789.:[]af(x) "[(seed >> 16) as usize % 20])
                })
                .collect();
            let _ = parse_source_addr(&s);
        }
    }

    #[test]
    fn the_row_whose_local_end_is_the_source_names_the_owner() {
        let app: SocketAddr = "127.0.0.1:52344".parse().unwrap();
        let tor: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        // Tor's end of the same connection has the source as its remote end only.
        let rows = vec![(tor, 100), (app, 200)];
        assert_eq!(owner_of(&rows, app), Some(200));
        assert_eq!(owner_of(&rows, "127.0.0.1:52345".parse().unwrap()), None);
        assert_eq!(owner_of(&[], app), None);
    }

    #[test]
    fn a_live_connection_is_traced_to_this_program() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        let src = client.local_addr().unwrap().to_string();
        let me = std::env::current_exe().unwrap();
        let found = source_program(&src).expect("owner found");
        assert_eq!(
            found.to_string_lossy().to_lowercase(),
            me.to_string_lossy().to_lowercase()
        );
        drop(client);
    }
}

/// The program's own icon as RGBA pixels (`width`, `height`, pixels), read from the
/// executable; None when it has none.
pub fn program_icon(path: &std::path::Path) -> Option<(u32, u32, Vec<u8>)> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ExtractIconExW;
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, HICON};

    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide.contains(&0) || !path.is_file() {
        return None;
    }
    let wide: Vec<u16> = wide.into_iter().chain(std::iter::once(0)).collect();
    let mut large = HICON::default();
    // SAFETY: `wide` is NUL-terminated and outlives the call; one icon handle is
    // written to `large`, destroyed below.
    let n = unsafe { ExtractIconExW(PCWSTR(wide.as_ptr()), 0, Some(&mut large), None, 1) };
    if n == 0 || large.is_invalid() {
        return None;
    }
    let out = icon_pixels(large);
    // SAFETY: the handle came from ExtractIconExW above and is not used again.
    unsafe {
        let _ = DestroyIcon(large);
    }
    out
}

/// RGBA pixels of an icon handle.
fn icon_pixels(icon: windows::Win32::UI::WindowsAndMessaging::HICON) -> Option<(u32, u32, Vec<u8>)> {
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HGDIOBJ,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetIconInfo, ICONINFO};

    let mut info = ICONINFO::default();
    // SAFETY: `icon` is a valid icon handle; the bitmaps it returns are deleted below.
    unsafe { GetIconInfo(icon, &mut info) }.ok()?;
    let read = |bmp: HBITMAP| -> Option<(u32, u32, Vec<u8>)> {
        if bmp.is_invalid() {
            return None;
        }
        let mut bm = BITMAP::default();
        // SAFETY: `bm` is a BITMAP-sized buffer for this bitmap's header.
        let got = unsafe {
            GetObjectW(HGDIOBJ(bmp.0), std::mem::size_of::<BITMAP>() as i32, Some(&mut bm as *mut _ as *mut _))
        };
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        if got == 0 || !(1..=256).contains(&w) || !(1..=512).contains(&h) {
            return None;
        }
        let mut bi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut buf = vec![0u8; (w * h * 4) as usize];
        // SAFETY: the DC is ours and deleted below; `buf` holds w*h 32-bit pixels,
        // as `bi` requests.
        let lines = unsafe {
            let dc = CreateCompatibleDC(None);
            let n = GetDIBits(dc, bmp, 0, h as u32, Some(buf.as_mut_ptr().cast()), &mut bi, DIB_RGB_COLORS);
            let _ = DeleteDC(dc);
            n
        };
        (lines == h).then_some((w as u32, h as u32, buf))
    };
    let color = read(info.hbmColor);
    let mask = read(info.hbmMask);
    // SAFETY: GetIconInfo created these bitmaps for us.
    unsafe {
        if !info.hbmColor.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(info.hbmColor.0));
        }
        if !info.hbmMask.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(info.hbmMask.0));
        }
    }
    let (w, h, mut px) = color?;
    let has_alpha = px.chunks(4).any(|p| p[3] != 0);
    for (i, p) in px.chunks_mut(4).enumerate() {
        p.swap(0, 2); // BGRA -> RGBA
        if !has_alpha {
            // Old icons: opaque where the AND mask is black.
            let opaque = mask.as_ref().is_none_or(|(mw, mh, m)| *mw != w || *mh < h || m[i * 4] == 0);
            p[3] = if opaque { 255 } else { 0 };
        }
    }
    Some((w, h, px))
}

#[cfg(test)]
mod icon_tests {
    use super::program_icon;

    #[test]
    fn a_program_with_an_icon_gives_its_pixels() {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let (w, h, px) = program_icon(&std::path::Path::new(&windir).join("explorer.exe")).expect("icon");
        assert!(w >= 16 && h >= 16 && w <= 256 && h <= 256);
        assert_eq!(px.len(), (w * h * 4) as usize);
        assert!(px.chunks(4).any(|p| p[3] > 0), "not fully transparent");
        assert!(px.chunks(4).any(|p| p[3] == 0), "transparent corners");
    }

    #[test]
    fn missing_or_odd_paths_give_nothing() {
        assert!(program_icon(std::path::Path::new(r"C:\no\such\program.exe")).is_none());
        assert!(program_icon(std::path::Path::new("")).is_none());
        assert!(program_icon(std::path::Path::new("bad\0path")).is_none());
    }
}
