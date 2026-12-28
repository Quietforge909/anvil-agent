use crate::process_identity::{ProcessGuard, ProcessIdentityError, read_bounded_proc_file};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const NETWORK_NAMESPACE_RECEIPT_VERSION: u32 = 1;
const SOCKET_TABLES: [&str; 7] = ["tcp", "tcp6", "udp", "udp6", "raw", "raw6", "packet"];

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NetworkNamespaceReceipt {
    pub version: u32,
    pub process_id: u32,
    pub process_start_time_ticks: u64,
    pub observed_unix_milliseconds: u64,
    pub network_namespace_device_id: u64,
    pub network_namespace_inode: u64,
    pub interfaces: Vec<String>,
    pub ipv4_route_entries: u32,
    pub ipv6_non_loopback_route_entries: u32,
    pub internet_socket_entries: BTreeMap<String, u32>,
    pub proc_table_sha256: BTreeMap<String, String>,
}

/// Verify that a live process has only a loopback interface, no IPv4 routes,
/// no non-loopback IPv6 routes, and no Internet or packet sockets.
///
/// # Errors
///
/// Returns [`NetworkNamespaceError`] if the process exits or changes lifetime,
/// changes network namespace during inspection, exposes another interface or
/// route, owns an Internet/packet socket, or any proc table is absent,
/// oversized, malformed, or ambiguous.
pub fn verify_network_namespace(
    process_id: u32,
    expected_start_time_ticks: u64,
) -> Result<NetworkNamespaceReceipt, NetworkNamespaceError> {
    let guard = ProcessGuard::open(process_id)?;
    if guard.start_time_ticks() != expected_start_time_ticks {
        return Err(NetworkNamespaceError::ProcessLifetimeMismatch);
    }
    let namespace_path = PathBuf::from(format!("/proc/{process_id}/ns/net"));
    let namespace_before = fs::metadata(&namespace_path).map_err(NetworkNamespaceError::Inspect)?;
    let net_root = PathBuf::from(format!("/proc/{process_id}/net"));
    let mut digests = BTreeMap::new();

    let dev = read_table(&net_root, "dev", &mut digests)?;
    let interfaces = parse_interfaces(&dev)?;
    if interfaces != ["lo"] {
        return Err(NetworkNamespaceError::UnexpectedInterface { actual: interfaces });
    }
    let ipv4 = read_table(&net_root, "route", &mut digests)?;
    let ipv4_route_entries = parse_ipv4_routes(&ipv4)?;
    if ipv4_route_entries != 0 {
        return Err(NetworkNamespaceError::UnexpectedIpv4Route);
    }
    let ipv6 = read_table(&net_root, "ipv6_route", &mut digests)?;
    let ipv6_non_loopback_route_entries = parse_ipv6_routes(&ipv6)?;
    if ipv6_non_loopback_route_entries != 0 {
        return Err(NetworkNamespaceError::UnexpectedIpv6Route);
    }

    let mut internet_socket_entries = BTreeMap::new();
    for table in SOCKET_TABLES {
        let bytes = read_table(&net_root, table, &mut digests)?;
        let entries = parse_socket_table(&bytes)?;
        if entries != 0 {
            return Err(NetworkNamespaceError::UnexpectedSocket {
                table: table.to_owned(),
                entries,
            });
        }
        internet_socket_entries.insert(table.to_owned(), entries);
    }

    let namespace_after = fs::metadata(&namespace_path).map_err(NetworkNamespaceError::Inspect)?;
    if namespace_before.dev() != namespace_after.dev()
        || namespace_before.ino() != namespace_after.ino()
    {
        return Err(NetworkNamespaceError::NetworkNamespaceChanged);
    }
    guard.checkpoint()?;
    Ok(NetworkNamespaceReceipt {
        version: NETWORK_NAMESPACE_RECEIPT_VERSION,
        process_id,
        process_start_time_ticks: guard.start_time_ticks(),
        observed_unix_milliseconds: current_unix_milliseconds()?,
        network_namespace_device_id: namespace_before.dev(),
        network_namespace_inode: namespace_before.ino(),
        interfaces: vec!["lo".to_owned()],
        ipv4_route_entries,
        ipv6_non_loopback_route_entries,
        internet_socket_entries,
        proc_table_sha256: digests,
    })
}

fn read_table(
    root: &Path,
    name: &'static str,
    digests: &mut BTreeMap<String, String>,
) -> Result<Vec<u8>, NetworkNamespaceError> {
    let bytes = read_bounded_proc_file(&root.join(name), "process network table")?;
    digests.insert(name.to_owned(), lower_hex(&Sha256::digest(&bytes)));
    Ok(bytes)
}

fn parse_interfaces(bytes: &[u8]) -> Result<Vec<String>, NetworkNamespaceError> {
    let text = table_text(bytes)?;
    let mut lines = text.lines();
    if !lines.next().is_some_and(|line| line.contains("Inter-|"))
        || !lines
            .next()
            .is_some_and(|line| line.contains("face |bytes"))
    {
        return Err(NetworkNamespaceError::InvalidTable);
    }
    let mut interfaces = Vec::new();
    for line in lines {
        let (name, counters) = line
            .split_once(':')
            .ok_or(NetworkNamespaceError::InvalidTable)?;
        let name = name.trim();
        if name.is_empty()
            || name.len() > 15
            || name
                .bytes()
                .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')))
            || counters.split_ascii_whitespace().count() != 16
            || interfaces.iter().any(|existing| existing == name)
        {
            return Err(NetworkNamespaceError::InvalidTable);
        }
        interfaces.push(name.to_owned());
    }
    if interfaces.is_empty() {
        return Err(NetworkNamespaceError::InvalidTable);
    }
    Ok(interfaces)
}

fn parse_ipv4_routes(bytes: &[u8]) -> Result<u32, NetworkNamespaceError> {
    let text = table_text(bytes)?;
    let mut count = 0_u32;
    for line in text.lines() {
        if line.starts_with("Iface") {
            continue;
        }
        if line.split_ascii_whitespace().count() < 8 {
            return Err(NetworkNamespaceError::InvalidTable);
        }
        count = count
            .checked_add(1)
            .ok_or(NetworkNamespaceError::InvalidTable)?;
    }
    Ok(count)
}

fn parse_ipv6_routes(bytes: &[u8]) -> Result<u32, NetworkNamespaceError> {
    let text = table_text(bytes)?;
    let mut non_loopback = 0_u32;
    for line in text.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() != 10
            || fields[..9].iter().any(|field| {
                field.is_empty() || field.bytes().any(|byte| !byte.is_ascii_hexdigit())
            })
            || fields[9].is_empty()
        {
            return Err(NetworkNamespaceError::InvalidTable);
        }
        if fields[9] != "lo" {
            non_loopback = non_loopback
                .checked_add(1)
                .ok_or(NetworkNamespaceError::InvalidTable)?;
        }
    }
    Ok(non_loopback)
}

fn parse_socket_table(bytes: &[u8]) -> Result<u32, NetworkNamespaceError> {
    let text = table_text(bytes)?;
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Ok(0);
    };
    if !header.contains("local_address") && !header.contains("Type") && !header.contains("sk") {
        return Err(NetworkNamespaceError::InvalidTable);
    }
    u32::try_from(lines.count()).map_err(|_| NetworkNamespaceError::InvalidTable)
}

fn table_text(bytes: &[u8]) -> Result<&str, NetworkNamespaceError> {
    std::str::from_utf8(bytes).map_err(|_| NetworkNamespaceError::InvalidTable)
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn current_unix_milliseconds() -> Result<u64, NetworkNamespaceError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NetworkNamespaceError::InvalidSystemClock)?
        .as_millis()
        .try_into()
        .map_err(|_| NetworkNamespaceError::InvalidSystemClock)
}

#[derive(Debug, Error)]
pub enum NetworkNamespaceError {
    #[error(transparent)]
    ProcessIdentity(#[from] ProcessIdentityError),
    #[error("network receipt process lifetime does not match the namespace receipt")]
    ProcessLifetimeMismatch,
    #[error("cannot inspect the process network namespace: {0}")]
    Inspect(#[source] std::io::Error),
    #[error("a process network table is malformed or ambiguous")]
    InvalidTable,
    #[error("network namespace contains interfaces other than exact loopback: {actual:?}")]
    UnexpectedInterface { actual: Vec<String> },
    #[error("network namespace contains an IPv4 route")]
    UnexpectedIpv4Route,
    #[error("network namespace contains a non-loopback IPv6 route")]
    UnexpectedIpv6Route,
    #[error("network namespace contains {entries} entries in {table}")]
    UnexpectedSocket { table: String, entries: u32 },
    #[error("process changed network namespace during network inspection")]
    NetworkNamespaceChanged,
    #[error("system clock cannot be represented in the network receipt")]
    InvalidSystemClock,
}

#[cfg(test)]
mod tests {
    use super::{parse_interfaces, parse_ipv4_routes, parse_ipv6_routes, parse_socket_table};

    #[test]
    fn strict_network_table_parsers_accept_empty_loopback_fixture() {
        let dev = b"Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        assert_eq!(parse_interfaces(dev).expect("loopback table"), ["lo"]);
        assert_eq!(parse_ipv4_routes(b"").expect("empty IPv4 routes"), 0);
        let ipv6 = b"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert_eq!(parse_ipv6_routes(ipv6).expect("loopback IPv6 route"), 0);
        assert_eq!(
            parse_socket_table(b"sl local_address rem_address st\n").expect("empty sockets"),
            0
        );
    }
}
