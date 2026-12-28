#![cfg(windows)]

use crate::backend::PortBackend;
use crate::classify::{classify_tags, is_critical_system_process, make_entry_id};
use crate::types::{
    BackendKind, ChildProcessInfo, PortEntry, PortEyeError, ProcessDetails, Protocol, Result,
    SocketState,
};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub struct WinApiBackend {
    kind: BackendKind,
    sys: Mutex<System>,
}

impl WinApiBackend {
    pub fn new(kind: BackendKind) -> Self {
        Self {
            kind,
            sys: Mutex::new(System::new()),
        }
    }
}

fn map_win_tcp_state(state: u32) -> SocketState {
    match state {
        1 => SocketState::Closed,
        2 => SocketState::Listen,
        3 => SocketState::SynSent,
        4 => SocketState::SynRecv,
        5 => SocketState::Established,
        6 => SocketState::FinWait1,
        7 => SocketState::FinWait2,
        8 => SocketState::CloseWait,
        9 => SocketState::Closing,
        10 => SocketState::LastAck,
        11 => SocketState::TimeWait,
        12 => SocketState::DeleteTcb,
        _ => SocketState::Unknown,
    }
}

#[inline]
fn ntohs_from_u32(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

struct RawSocket {
    protocol: Protocol,
    local_addr: String,
    local_port: u16,
    remote_addr: Option<String>,
    remote_port: Option<u16>,
    state: SocketState,
    pid: u32,
    is_ipv6: bool,
}

fn query_tcp_v4() -> Vec<RawSocket> {
    let mut size: u32 = 0;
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
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 1024];
    let mut buf_len = buf.len() as u32;
    let ret = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_len,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != NO_ERROR {
        if ret == ERROR_INSUFFICIENT_BUFFER && buf_len > 0 {
            buf.resize(buf_len as usize + 1024, 0);
            buf_len = buf.len() as u32;
            let ret2 = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut buf_len,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if ret2 != NO_ERROR {
                return Vec::new();
            }
        } else {
            return Vec::new();
        }
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

    rows.iter()
        .map(|row: &MIB_TCPROW_OWNER_PID| {
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let local_port = ntohs_from_u32(row.dwLocalPort);
            let state = map_win_tcp_state(row.dwState);
            let r_port_val = ntohs_from_u32(row.dwRemotePort);
            let (remote_addr, remote_port) = if state == SocketState::Listen || r_port_val == 0 {
                (None, None)
            } else {
                (
                    Some(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string()),
                    Some(r_port_val),
                )
            };
            RawSocket {
                protocol: Protocol::Tcp,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr,
                remote_port,
                state,
                pid: row.dwOwningPid,
                is_ipv6: false,
            }
        })
        .collect()
}

fn query_tcp_v6() -> Vec<RawSocket> {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 1024];
    let mut buf_len = buf.len() as u32;
    let ret = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_len,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != NO_ERROR {
        return Vec::new();
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    rows.iter()
        .map(|row: &MIB_TCP6ROW_OWNER_PID| {
            let local_ip = Ipv6Addr::from(row.ucLocalAddr);
            let local_port = ntohs_from_u32(row.dwLocalPort);
            let state = map_win_tcp_state(row.dwState);
            let r_port_val = ntohs_from_u32(row.dwRemotePort);
            let (remote_addr, remote_port) = if state == SocketState::Listen || r_port_val == 0 {
                (None, None)
            } else {
                (
                    Some(Ipv6Addr::from(row.ucRemoteAddr).to_string()),
                    Some(r_port_val),
                )
            };
            RawSocket {
                protocol: Protocol::Tcp,
                local_addr: local_ip.to_string(),
                local_port,
                remote_addr,
                remote_port,
                state,
                pid: row.dwOwningPid,
                is_ipv6: true,
            }
        })
        .collect()
}

fn query_udp_v4() -> Vec<RawSocket> {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 1024];
    let mut buf_len = buf.len() as u32;
    let ret = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_len,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != NO_ERROR {
        return Vec::new();
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    rows.iter()
        .map(|row: &MIB_UDPROW_OWNER_PID| RawSocket {
            protocol: Protocol::Udp,
            local_addr: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
            local_port: ntohs_from_u32(row.dwLocalPort),
            remote_addr: None,
            remote_port: None,
            state: SocketState::Bound,
            pid: row.dwOwningPid,
            is_ipv6: false,
        })
        .collect()
}

fn query_udp_v6() -> Vec<RawSocket> {
    let mut size: u32 = 0;
    unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize + 1024];
    let mut buf_len = buf.len() as u32;
    let ret = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_len,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != NO_ERROR {
        return Vec::new();
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    rows.iter()
        .map(|row: &MIB_UDP6ROW_OWNER_PID| RawSocket {
            protocol: Protocol::Udp,
            local_addr: Ipv6Addr::from(row.ucLocalAddr).to_string(),
            local_port: ntohs_from_u32(row.dwLocalPort),
            remote_addr: None,
            remote_port: None,
            state: SocketState::Bound,
            pid: row.dwOwningPid,
            is_ipv6: true,
        })
        .collect()
}

/// Fast Win32 Toolhelp32 snapshot for PID -> (name, parent_pid).
fn snapshot_process_tree() -> HashMap<u32, (String, u32)> {
    let mut map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                map.insert(entry.th32ProcessID, (name, entry.th32ParentProcessID));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

fn query_exe_path_win32(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok != 0 && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

struct EnrichedProc {
    name: String,
    exe_path: Option<String>,
    cwd: Option<String>,
    cmdline: Option<String>,
    parent_pid: Option<u32>,
}

impl PortBackend for WinApiBackend {
    fn kind(&self) -> BackendKind {
        self.kind
    }

    fn scan_all(&self) -> Result<Vec<PortEntry>> {
        let mut raw = Vec::with_capacity(256);
        raw.extend(query_tcp_v4());
        raw.extend(query_tcp_v6());
        raw.extend(query_udp_v4());
        raw.extend(query_udp_v6());

        let tree_map = snapshot_process_tree();

        // Only enrich PIDs that actually hold sockets (keeps CPU tiny!)
        let mut unique_pids: Vec<Pid> = raw
            .iter()
            .map(|r| r.pid)
            .filter(|&p| p > 4)
            .map(Pid::from_u32)
            .collect();
        unique_pids.sort_unstable();
        unique_pids.dedup();

        let proc_map: HashMap<u32, EnrichedProc> = {
            let mut sys = self
                .sys
                .lock()
                .map_err(|_| PortEyeError::Backend("sysinfo lock poisoned".into()))?;
            let refresh_kind = ProcessRefreshKind::nothing()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_cwd(UpdateKind::OnlyIfNotSet);
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&unique_pids),
                true,
                refresh_kind,
            );

            let mut out = HashMap::with_capacity(unique_pids.len() + 2);
            for pid_obj in &unique_pids {
                let pid = pid_obj.as_u32();
                let tree_info = tree_map.get(&pid);
                if let Some(p) = sys.process(*pid_obj) {
                    let cmd_parts: Vec<String> = p
                        .cmd()
                        .iter()
                        .map(|s| s.to_string_lossy().into_owned())
                        .collect();
                    let cmdline = if cmd_parts.is_empty() {
                        None
                    } else {
                        Some(cmd_parts.join(" "))
                    };
                    let exe_path = p
                        .exe()
                        .map(|path| path.to_string_lossy().into_owned())
                        .or_else(|| query_exe_path_win32(pid));
                    let cwd = p.cwd().map(|path| path.to_string_lossy().into_owned());
                    let name = p.name().to_string_lossy().into_owned();
                    let parent_pid = p
                        .parent()
                        .map(|pp| pp.as_u32())
                        .or_else(|| tree_info.map(|(_, pp)| *pp));
                    out.insert(
                        pid,
                        EnrichedProc {
                            name,
                            exe_path,
                            cwd,
                            cmdline,
                            parent_pid,
                        },
                    );
                } else if let Some((name, ppid)) = tree_info {
                    out.insert(
                        pid,
                        EnrichedProc {
                            name: name.clone(),
                            exe_path: query_exe_path_win32(pid),
                            cwd: None,
                            cmdline: None,
                            parent_pid: Some(*ppid),
                        },
                    );
                }
            }
            out
        };

        let mut entries = Vec::with_capacity(raw.len());
        for s in raw {
            let info = proc_map.get(&s.pid);
            let process_name = match info {
                Some(i) => i.name.clone(),
                None if s.pid == 0 => "System Idle".to_string(),
                None if s.pid == 4 => "System".to_string(),
                None => tree_map
                    .get(&s.pid)
                    .map(|(n, _)| n.clone())
                    .unwrap_or_else(|| format!("PID {}", s.pid)),
            };

            let cmdline = info.and_then(|i| i.cmdline.clone());
            let (tags, is_critical_system) = classify_tags(
                s.pid,
                &process_name,
                cmdline.as_deref(),
                s.state,
                s.local_port,
            );
            let id = make_entry_id(
                s.protocol,
                &s.local_addr,
                s.local_port,
                s.remote_addr.as_deref(),
                s.remote_port,
                s.pid,
                s.state,
            );

            entries.push(PortEntry {
                id,
                protocol: s.protocol,
                local_addr: s.local_addr,
                local_port: s.local_port,
                remote_addr: s.remote_addr,
                remote_port: s.remote_port,
                state: s.state,
                pid: s.pid,
                process_name,
                exe_path: info.and_then(|i| i.exe_path.clone()),
                cwd: info.and_then(|i| i.cwd.clone()),
                cmdline,
                parent_pid: info
                    .and_then(|i| i.parent_pid)
                    .or_else(|| tree_map.get(&s.pid).map(|(_, pp)| *pp)),
                tags,
                is_critical_system,
                is_ipv6: s.is_ipv6,
            });
        }

        entries.sort_by_key(|e| (e.local_port, e.protocol as u8, e.pid));
        Ok(entries)
    }

    fn process_details(&self, pid: u32, all_entries: &[PortEntry]) -> Result<ProcessDetails> {
        let tree_map = snapshot_process_tree();
        let ports: Vec<PortEntry> = all_entries
            .iter()
            .filter(|e| e.pid == pid)
            .cloned()
            .collect();

        // Collect child PIDs from Toolhelp32
        let child_pids: Vec<(u32, String)> = tree_map
            .iter()
            .filter(|(&c_pid, (_, ppid))| *ppid == pid && c_pid != pid)
            .map(|(&c_pid, (name, _))| (c_pid, name.clone()))
            .collect();

        let mut pids_to_refresh: Vec<Pid> = vec![Pid::from_u32(pid)];
        for (c_pid, _) in &child_pids {
            pids_to_refresh.push(Pid::from_u32(*c_pid));
        }

        let mut sys = self
            .sys
            .lock()
            .map_err(|_| PortEyeError::Backend("sysinfo lock poisoned".into()))?;
        let refresh_kind = ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_memory()
            .with_cpu();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&pids_to_refresh),
            true,
            refresh_kind,
        );

        let mut children: Vec<ChildProcessInfo> = child_pids
            .into_iter()
            .map(|(c_pid, c_name)| {
                let cmdline = sys.process(Pid::from_u32(c_pid)).and_then(|p| {
                    let parts: Vec<String> = p
                        .cmd()
                        .iter()
                        .map(|s| s.to_string_lossy().into_owned())
                        .collect();
                    if parts.is_empty() {
                        None
                    } else {
                        Some(parts.join(" "))
                    }
                });
                ChildProcessInfo {
                    pid: c_pid,
                    name: c_name,
                    cmdline,
                }
            })
            .collect();
        children.sort_by_key(|c| c.pid);

        let parent_pid = tree_map.get(&pid).map(|(_, pp)| *pp).filter(|&pp| pp != 0);
        let parent_name = parent_pid.and_then(|pp| tree_map.get(&pp).map(|(n, _)| n.clone()));

        if let Some(p) = sys.process(Pid::from_u32(pid)) {
            let name = p.name().to_string_lossy().into_owned();
            let exe_path = p
                .exe()
                .map(|path| path.to_string_lossy().into_owned())
                .or_else(|| query_exe_path_win32(pid));
            let cwd = p.cwd().map(|path| path.to_string_lossy().into_owned());
            let cmd_parts: Vec<String> = p
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            let cmdline = if cmd_parts.is_empty() {
                None
            } else {
                Some(cmd_parts.join(" "))
            };
            let state = ports
                .first()
                .map(|e| e.state)
                .unwrap_or(SocketState::Unknown);
            let port = ports.first().map(|e| e.local_port).unwrap_or(0);
            let (tags, is_critical_system) =
                classify_tags(pid, &name, cmdline.as_deref(), state, port);

            Ok(ProcessDetails {
                pid,
                name,
                exe_path,
                cwd,
                cmdline,
                parent_pid,
                parent_name,
                children,
                memory_bytes: p.memory(),
                cpu_usage: p.cpu_usage(),
                is_critical_system,
                tags,
                ports,
            })
        } else {
            let fallback_name = tree_map
                .get(&pid)
                .map(|(n, _)| n.clone())
                .or_else(|| ports.first().map(|e| e.process_name.clone()))
                .unwrap_or_else(|| {
                    if pid == 4 {
                        "System".into()
                    } else {
                        format!("PID {pid}")
                    }
                });
            let is_critical_system = is_critical_system_process(pid, &fallback_name);
            let (tags, _) = classify_tags(
                pid,
                &fallback_name,
                None,
                ports
                    .first()
                    .map(|e| e.state)
                    .unwrap_or(SocketState::Unknown),
                ports.first().map(|e| e.local_port).unwrap_or(0),
            );
            Ok(ProcessDetails {
                pid,
                name: fallback_name,
                exe_path: query_exe_path_win32(pid),
                cwd: None,
                cmdline: None,
                parent_pid,
                parent_name,
                children,
                memory_bytes: 0,
                cpu_usage: 0.0,
                is_critical_system,
                tags,
                ports,
            })
        }
    }
}
