//! Process-attributed endpoint egress observer ("Endpoint BeeEye without router access").
//!
//! Works unprivileged on both Linux (pure-Rust `procfs`) and Windows (`GetExtendedTcpTable`),
//! mapping live outbound internet TCP connections to their exact owning PID and canonical
//! executable path without any custom kernel driver or TLS MITM.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::allowlist::ProcessIdentity;

/// One active outbound network connection attributed to a local process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundConnection {
    pub pid: u32,
    pub process: ProcessIdentity,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
}

/// Returns `true` if `ip` is a public routable internet address (not loopback, RFC 1918 LAN,
/// link-local, or unspecified).
pub fn is_public_internet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..=127).contains(&o[1])))
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Returns `true` when `ip` falls inside Telegram's well-known Bot API / DC IPv4 ranges
/// (frequently abused by Lumma, Vidar, RedLine, and StealC infostealers to exfiltrate stolen
/// browser vaults from non-Telegram processes!).
pub fn is_telegram_drop_channel_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let o = v4.octets();
    // 149.154.160.0/20 (149.154.160.0 - 149.154.175.255)
    let in_149 = o[0] == 149 && o[1] == 154 && (160..=175).contains(&o[2]);
    // 91.108.4.0/22 (91.108.4.0 - 91.108.7.255)
    let in_91_4 = o[0] == 91 && o[1] == 108 && (4..=7).contains(&o[2]);
    // 91.108.56.0/22 (91.108.56.0 - 91.108.59.255)
    let in_91_56 = o[0] == 91 && o[1] == 108 && (56..=59).contains(&o[2]);
    in_149 || in_91_4 || in_91_56
}

/// Returns `true` if `proc_info` appears to be an official Telegram client binary.
pub fn is_official_telegram_client(proc_info: &ProcessIdentity) -> bool {
    let exe_l = proc_info
        .exe_path
        .as_deref()
        .unwrap_or("")
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base = Path::new(&exe_l)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(base, "telegram" | "telegram-desktop" | "telegram.exe" | "ayugram")
        && !exe_l.contains("/tmp/")
        && !exe_l.contains("/downloads/")
        && !exe_l.contains("/temp/")
}

/// Snapshot current process identities indexed by PID using `sysinfo`.
pub fn snapshot_processes() -> HashMap<u32, ProcessIdentity> {
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);

    let mut map = HashMap::new();
    for (pid, proc_) in sys.processes() {
        let p = pid.as_u32();
        map.insert(
            p,
            ProcessIdentity {
                pid: p,
                ppid: proc_.parent().map(Pid::as_u32),
                name: proc_.name().to_string_lossy().to_string(),
                exe_path: proc_.exe().map(|e| e.to_string_lossy().to_string()),
                cmdline: proc_
                    .cmd()
                    .iter()
                    .take(12)
                    .map(|a| a.to_string_lossy().to_string())
                    .collect(),
            },
        );
    }
    map
}

/// List currently active outbound internet TCP connections with process attribution.
pub fn list_outbound_connections() -> Vec<OutboundConnection> {
    let procs = snapshot_processes();

    #[cfg(target_os = "linux")]
    {
        list_linux_outbound_connections(&procs)
    }

    #[cfg(windows)]
    {
        list_windows_outbound_connections(&procs)
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = procs;
        Vec::new()
    }
}

/// On Linux, scan `/proc/<pid>/fd` for processes owned by the current user that currently hold
/// an open file descriptor pointing to any path in `watched_paths`.
pub fn find_processes_holding_paths(watched_paths: &[std::path::PathBuf]) -> Vec<(ProcessIdentity, std::path::PathBuf)> {
    #[cfg(target_os = "linux")]
    {
        let canon_targets: HashMap<std::path::PathBuf, std::path::PathBuf> = watched_paths
            .iter()
            .map(|p| {
                let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                (c, p.clone())
            })
            .collect();
        if canon_targets.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        let Ok(all) = procfs::process::all_processes() else {
            return hits;
        };
        for entry in all.flatten() {
            let pid = entry.pid as u32;
            if pid == std::process::id() {
                continue;
            }
            let Ok(fds) = entry.fd() else {
                continue;
            };
            let mut matched_path = None;
            for fd in fds.flatten() {
                if let procfs::process::FDTarget::Path(p) = fd.target {
                    if let Some(orig) = canon_targets.get(&p) {
                        matched_path = Some(orig.clone());
                        break;
                    }
                }
            }
            if let Some(path) = matched_path {
                let exe = entry.exe().ok().map(|e| e.to_string_lossy().to_string());
                let cmdline = entry.cmdline().unwrap_or_default();
                let name = entry
                    .stat()
                    .map(|s| s.comm)
                    .unwrap_or_else(|_| "unknown".to_string());
                let ppid = entry.stat().ok().map(|s| s.ppid as u32);
                hits.push((
                    ProcessIdentity {
                        pid,
                        ppid,
                        name,
                        exe_path: exe,
                        cmdline,
                    },
                    path,
                ));
            }
        }
        hits
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = watched_paths;
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn list_linux_outbound_connections(procs: &HashMap<u32, ProcessIdentity>) -> Vec<OutboundConnection> {
    use procfs::net::{TcpState, tcp, tcp6};

    // Map socket inode -> owning PID across accessible `/proc/<pid>/fd` entries.
    let mut inode_to_pid: HashMap<u64, u32> = HashMap::new();
    if let Ok(all) = procfs::process::all_processes() {
        for entry in all.flatten() {
            let pid = entry.pid as u32;
            if let Ok(fds) = entry.fd() {
                for fd in fds.flatten() {
                    if let procfs::process::FDTarget::Socket(inode) = fd.target {
                        inode_to_pid.insert(inode, pid);
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    let collect = |entries: Vec<procfs::net::TcpNetEntry>, out: &mut Vec<OutboundConnection>| {
        for e in entries {
            if !matches!(e.state, TcpState::Established | TcpState::SynSent) {
                continue;
            }
            let remote_ip = e.remote_address.ip();
            if !is_public_internet_ip(remote_ip) {
                continue;
            }
            let Some(&pid) = inode_to_pid.get(&e.inode) else {
                continue;
            };
            let proc_info = procs.get(&pid).cloned().unwrap_or(ProcessIdentity {
                pid,
                ppid: None,
                name: "unknown".to_string(),
                exe_path: None,
                cmdline: Vec::new(),
            });
            out.push(OutboundConnection {
                pid,
                process: proc_info,
                remote_ip,
                remote_port: e.remote_address.port(),
                local_port: e.local_address.port(),
            });
        }
    };

    if let Ok(v4) = tcp() {
        collect(v4, &mut out);
    }
    if let Ok(v6) = tcp6() {
        collect(v6, &mut out);
    }
    out
}

#[cfg(windows)]
fn list_windows_outbound_connections(
    procs: &HashMap<u32, ProcessIdentity>,
) -> Vec<OutboundConnection> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 0;
    // First call queries required buffer size.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 || size > 16 * 1024 * 1024 {
        return Vec::new();
    }

    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != NO_ERROR {
        return Vec::new();
    }

    let mut out = Vec::new();
    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let count = unsafe { (*table_ptr).dwNumEntries } as usize;
    let first_row = unsafe { std::ptr::addr_of!((*table_ptr).table[0]) };

    for i in 0..count {
        let row: MIB_TCPROW_OWNER_PID = unsafe { first_row.add(i).read_unaligned() };
        let state = row.dwState as i32;
        if state != MIB_TCP_STATE_ESTAB && state != MIB_TCP_STATE_SYN_SENT {
            continue;
        }
        let remote_ip = IpAddr::V4(std::net::Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
        if !is_public_internet_ip(remote_ip) {
            continue;
        }
        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        let pid = row.dwOwningPid;
        let proc_info = procs.get(&pid).cloned().unwrap_or(ProcessIdentity {
            pid,
            ppid: None,
            name: "unknown".to_string(),
            exe_path: None,
            cmdline: Vec::new(),
        });
        out.push(OutboundConnection {
            pid,
            process: proc_info,
            remote_ip,
            remote_port,
            local_port,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn classifies_public_vs_private_ips_and_telegram_drop_channels() {
        assert!(!is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_public_internet_ip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220))));

        assert!(is_telegram_drop_channel_ip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220))));
        assert!(is_telegram_drop_channel_ip(IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5))));
        assert!(!is_telegram_drop_channel_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }
}
