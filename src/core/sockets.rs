//! TCP/UDP endpoint enumeration via the IP Helper API.
//!
//! `sys::iphlp` returns the raw Win32 rows; this module converts them into
//! [`SocketEntry`] values. No elevation is required.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::model::{Protocol, SocketEntry, SocketState};
use crate::sys::iphlp;

pub use crate::sys::iphlp::SocketError;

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

/// Enumerates all TCP and UDP endpoints (IPv4 and IPv6).
pub fn enumerate() -> Result<Vec<SocketEntry>, SocketError> {
    let mut out = Vec::with_capacity(512);

    for r in iphlp::tcp4_rows()? {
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

    for r in iphlp::tcp6_rows()? {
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

    for r in iphlp::udp4_rows()? {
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

    for r in iphlp::udp6_rows()? {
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
    fn live_enumeration_works() {
        let entries = enumerate().expect("enumerate sockets");
        // Every Windows machine has at least a few listening sockets (RPC 135, etc.).
        assert!(!entries.is_empty());
        assert!(entries.iter().any(|e| e.protocol == Protocol::Tcp));
    }
}
