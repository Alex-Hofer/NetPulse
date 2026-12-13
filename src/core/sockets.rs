//! TCP/UDP endpoint enumeration via the IP Helper API.
//!
//! `GetExtendedTcpTable` / `GetExtendedUdpTable` return every endpoint of the
//! machine together with its owning PID. No elevation is required.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::model::{Protocol, SocketEntry, SocketState};

/// Converts the network-byte-order port stored in the low 16 bits of a `DWORD`.
pub fn port_from_dw(dw: u32) -> u16 {
    u16::from_be(dw as u16)
}

/// Converts a network-byte-order IPv4 address stored in a `DWORD`.
pub fn ipv4_from_dw(dw: u32) -> Ipv4Addr {
    Ipv4Addr::from(dw.to_ne_bytes())
}

fn remote_or_none(ip: IpAddr, port: u16, state: SocketState) -> Option<SocketAddr> {
    if state == SocketState::Listen || (ip.is_unspecified() && port == 0) {
        None
    } else {
        Some(SocketAddr::new(ip, port))
    }
}

/// Failure while reading an IP Helper table.
#[derive(Debug, Error)]
pub enum SocketError {
    #[error("{table} table query failed (code {code})")]
    Query { table: &'static str, code: u32 },
    #[error("socket table kept growing")]
    TableKeptGrowing,
}

/// Which tables to query.
#[derive(Debug, Clone, Copy)]
enum Table {
    Tcp,
    Udp,
}

impl Table {
    fn name(self, family: u32) -> &'static str {
        match (self, family == AF_INET6.0 as u32) {
            (Table::Tcp, false) => "tcp4",
            (Table::Tcp, true) => "tcp6",
            (Table::Udp, false) => "udp4",
            (Table::Udp, true) => "udp6",
        }
    }
}

/// Calls the size-negotiating IP Helper function until the buffer is big enough.
/// Returns an 8-byte aligned buffer holding the `*_TABLE_OWNER_PID` struct.
fn fetch_table(table: Table, family: u32) -> Result<Vec<u64>, SocketError> {
    let mut size: u32 = 0;
    let mut buf: Vec<u64> = Vec::new();
    // The table can grow between the size query and the real call; retry a few times.
    for _ in 0..8 {
        let ptr = if buf.is_empty() {
            None
        } else {
            Some(buf.as_mut_ptr().cast::<core::ffi::c_void>())
        };
        // SAFETY: `ptr` is either null (size query) or points to a writable buffer of at
        // least `size` bytes (`buf.len() * 8 >= size`); `size` is a valid out-pointer.
        let rc = unsafe {
            match table {
                Table::Tcp => {
                    GetExtendedTcpTable(ptr, &mut size, false, family, TCP_TABLE_OWNER_PID_ALL, 0)
                }
                Table::Udp => {
                    GetExtendedUdpTable(ptr, &mut size, false, family, UDP_TABLE_OWNER_PID, 0)
                }
            }
        };
        if rc == NO_ERROR.0 && !buf.is_empty() {
            return Ok(buf);
        }
        if rc == ERROR_INSUFFICIENT_BUFFER.0 || (rc == NO_ERROR.0 && buf.is_empty()) {
            // Add headroom for sockets created between the two calls.
            let words = (size as usize).div_ceil(8) + 64;
            buf = vec![0u64; words];
            size = (words * 8) as u32;
            continue;
        }
        return Err(SocketError::Query {
            table: table.name(family),
            code: rc,
        });
    }
    Err(SocketError::TableKeptGrowing)
}

/// Interprets `buf` as `{ dwNumEntries: u32, table: [R; dwNumEntries] }`.
///
/// # Safety
/// `buf` must hold a table of `R` rows produced by the matching IP Helper call.
unsafe fn rows<R>(buf: &[u64]) -> &[R] {
    let base = buf.as_ptr().cast::<u8>();
    // SAFETY: the buffer starts with the `dwNumEntries` count (caller contract).
    let count = unsafe { *base.cast::<u32>() } as usize;
    // Rows start after the count, padded to the row alignment.
    let offset = std::mem::align_of::<R>().max(4);
    let available = (buf.len() * 8).saturating_sub(offset) / std::mem::size_of::<R>();
    let count = count.min(available);
    // SAFETY: bounds are clamped to the buffer; `Vec<u64>` alignment (8) satisfies `R`.
    unsafe { std::slice::from_raw_parts(base.add(offset).cast::<R>(), count) }
}

/// Raw IPv4 TCP rows (needed by the firewall to reset connections with `SetTcpEntry`).
pub fn tcp4_rows() -> Result<Vec<MIB_TCPROW_OWNER_PID>, SocketError> {
    let buf = fetch_table(Table::Tcp, AF_INET.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedTcpTable(AF_INET, OWNER_PID_ALL).
    Ok(unsafe { rows::<MIB_TCPROW_OWNER_PID>(&buf) }.to_vec())
}

/// Enumerates all TCP and UDP endpoints (IPv4 and IPv6).
pub fn enumerate() -> Result<Vec<SocketEntry>, SocketError> {
    let mut out = Vec::with_capacity(512);

    let tcp4 = fetch_table(Table::Tcp, AF_INET.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedTcpTable(AF_INET, OWNER_PID_ALL).
    for r in unsafe { rows::<MIB_TCPROW_OWNER_PID>(&tcp4) } {
        let state = SocketState::from_mib(r.dwState);
        out.push(SocketEntry {
            protocol: Protocol::Tcp,
            local: SocketAddr::new(
                ipv4_from_dw(r.dwLocalAddr).into(),
                port_from_dw(r.dwLocalPort),
            ),
            remote: remote_or_none(
                ipv4_from_dw(r.dwRemoteAddr).into(),
                port_from_dw(r.dwRemotePort),
                state,
            ),
            state,
            pid: r.dwOwningPid,
        });
    }

    let tcp6 = fetch_table(Table::Tcp, AF_INET6.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedTcpTable(AF_INET6, OWNER_PID_ALL).
    for r in unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&tcp6) } {
        let state = SocketState::from_mib(r.dwState);
        out.push(SocketEntry {
            protocol: Protocol::Tcp,
            local: SocketAddr::new(
                Ipv6Addr::from(r.ucLocalAddr).into(),
                port_from_dw(r.dwLocalPort),
            ),
            remote: remote_or_none(
                Ipv6Addr::from(r.ucRemoteAddr).into(),
                port_from_dw(r.dwRemotePort),
                state,
            ),
            state,
            pid: r.dwOwningPid,
        });
    }

    let udp4 = fetch_table(Table::Udp, AF_INET.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedUdpTable(AF_INET, OWNER_PID).
    for r in unsafe { rows::<MIB_UDPROW_OWNER_PID>(&udp4) } {
        out.push(SocketEntry {
            protocol: Protocol::Udp,
            local: SocketAddr::new(
                ipv4_from_dw(r.dwLocalAddr).into(),
                port_from_dw(r.dwLocalPort),
            ),
            remote: None,
            state: SocketState::Stateless,
            pid: r.dwOwningPid,
        });
    }

    let udp6 = fetch_table(Table::Udp, AF_INET6.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedUdpTable(AF_INET6, OWNER_PID).
    for r in unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&udp6) } {
        out.push(SocketEntry {
            protocol: Protocol::Udp,
            local: SocketAddr::new(
                Ipv6Addr::from(r.ucLocalAddr).into(),
                port_from_dw(r.dwLocalPort),
            ),
            remote: None,
            state: SocketState::Stateless,
            pid: r.dwOwningPid,
        });
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_is_network_order_low_word() {
        // Port 443 = 0x01BB, stored big-endian in the low 16 bits → 0xBB01 on LE.
        assert_eq!(port_from_dw(0xBB01), 443);
        assert_eq!(port_from_dw(0x5000), 80);
        // High word is garbage per the docs and must be ignored.
        assert_eq!(port_from_dw(0xDEAD_5000), 80);
    }

    #[test]
    fn ipv4_uses_memory_byte_order() {
        let dw = u32::from_ne_bytes([192, 168, 1, 20]);
        assert_eq!(ipv4_from_dw(dw), Ipv4Addr::new(192, 168, 1, 20));
    }

    #[test]
    fn listen_sockets_have_no_remote() {
        let ip: IpAddr = Ipv4Addr::UNSPECIFIED.into();
        assert_eq!(remote_or_none(ip, 0, SocketState::Listen), None);
        assert_eq!(remote_or_none(ip, 0, SocketState::Established), None);
        let peer: IpAddr = Ipv4Addr::new(8, 8, 8, 8).into();
        assert!(remote_or_none(peer, 53, SocketState::Established).is_some());
    }

    #[test]
    fn rows_respects_count_and_bounds() {
        // count = 2, followed by two UDP rows (3 × u32 each).
        let mut buf = vec![0u64; 4];
        let words: &mut [u32] =
            // SAFETY: reinterpreting a u64 buffer as twice as many u32 is always valid.
            unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast(), 8) };
        words[0] = 2;
        words[1] = u32::from_ne_bytes([127, 0, 0, 1]);
        words[2] = 0x3500; // port 53
        words[3] = 99;
        words[4] = u32::from_ne_bytes([10, 0, 0, 1]);
        words[5] = 0x5000; // port 80
        words[6] = 100;
        // SAFETY: the buffer was laid out as a MIB_UDPTABLE_OWNER_PID above.
        let r = unsafe { rows::<MIB_UDPROW_OWNER_PID>(&buf) };
        assert_eq!(r.len(), 2);
        assert_eq!(port_from_dw(r[0].dwLocalPort), 53);
        assert_eq!(r[1].dwOwningPid, 100);

        // An absurd count must be clamped to what fits in the buffer.
        words[0] = 1_000_000;
        // SAFETY: as above.
        let r = unsafe { rows::<MIB_UDPROW_OWNER_PID>(&buf) };
        assert!(r.len() <= 2);
    }

    #[test]
    fn socket_error_display() {
        let q = SocketError::Query {
            table: "tcp4",
            code: 87,
        };
        assert_eq!(q.to_string(), "tcp4 table query failed (code 87)");
        assert_eq!(
            SocketError::TableKeptGrowing.to_string(),
            "socket table kept growing"
        );
    }

    #[test]
    fn table_names_cover_families() {
        assert_eq!(Table::Tcp.name(AF_INET.0 as u32), "tcp4");
        assert_eq!(Table::Udp.name(AF_INET6.0 as u32), "udp6");
    }

    #[test]
    fn live_enumeration_works() {
        let entries = enumerate().expect("enumerate sockets");
        // Every Windows machine has at least a few listening sockets (RPC 135, etc.).
        assert!(!entries.is_empty());
        assert!(entries.iter().any(|e| e.protocol == Protocol::Tcp));
    }
}
