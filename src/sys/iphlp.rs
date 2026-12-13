//! IP Helper: raw TCP/UDP endpoint tables and `SetTcpEntry`.
//!
//! The tables are returned as the Win32 row structs; converting them into
//! [`crate::model::SocketEntry`] is the job of `core::sockets`.

use thiserror::Error;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_DELETE_TCB, MIB_TCP6ROW_OWNER_PID,
    MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, SetTcpEntry, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub type Tcp4Row = MIB_TCPROW_OWNER_PID;
pub type Tcp6Row = MIB_TCP6ROW_OWNER_PID;
pub type Udp4Row = MIB_UDPROW_OWNER_PID;
pub type Udp6Row = MIB_UDP6ROW_OWNER_PID;

/// Failure while reading an IP Helper table.
#[derive(Debug, Error)]
pub enum SocketError {
    #[error("{table} table query failed (code {code})")]
    Query { table: &'static str, code: u32 },
    #[error("socket table kept growing")]
    TableKeptGrowing,
}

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

pub fn tcp4_rows() -> Result<Vec<Tcp4Row>, SocketError> {
    let buf = fetch_table(Table::Tcp, AF_INET.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedTcpTable(AF_INET, OWNER_PID_ALL).
    Ok(unsafe { rows::<Tcp4Row>(&buf) }.to_vec())
}

pub fn tcp6_rows() -> Result<Vec<Tcp6Row>, SocketError> {
    let buf = fetch_table(Table::Tcp, AF_INET6.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedTcpTable(AF_INET6, OWNER_PID_ALL).
    Ok(unsafe { rows::<Tcp6Row>(&buf) }.to_vec())
}

pub fn udp4_rows() -> Result<Vec<Udp4Row>, SocketError> {
    let buf = fetch_table(Table::Udp, AF_INET.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedUdpTable(AF_INET, OWNER_PID).
    Ok(unsafe { rows::<Udp4Row>(&buf) }.to_vec())
}

pub fn udp6_rows() -> Result<Vec<Udp6Row>, SocketError> {
    let buf = fetch_table(Table::Udp, AF_INET6.0 as u32)?;
    // SAFETY: buffer was filled by GetExtendedUdpTable(AF_INET6, OWNER_PID).
    Ok(unsafe { rows::<Udp6Row>(&buf) }.to_vec())
}

/// Resets one IPv4 TCP connection (`SetTcpEntry` with `DELETE_TCB`; admin only).
/// Returns `true` if the stack accepted the request.
pub fn delete_tcb(row: &Tcp4Row) -> bool {
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            State: MIB_TCP_STATE_DELETE_TCB,
        },
        dwLocalAddr: row.dwLocalAddr,
        dwLocalPort: row.dwLocalPort,
        dwRemoteAddr: row.dwRemoteAddr,
        dwRemotePort: row.dwRemotePort,
    };
    // SAFETY: `row` is a fully initialised MIB_TCPROW_LH that lives across the call.
    unsafe { SetTcpEntry(&row) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let r = unsafe { rows::<Udp4Row>(&buf) };
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].dwLocalPort, 0x3500);
        assert_eq!(r[1].dwOwningPid, 100);

        // An absurd count must be clamped to what fits in the buffer.
        words[0] = 1_000_000;
        // SAFETY: as above.
        let r = unsafe { rows::<Udp4Row>(&buf) };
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
}
