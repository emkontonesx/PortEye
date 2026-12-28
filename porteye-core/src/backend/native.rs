use crate::backend::PortBackend;
use crate::classify::{classify_tags, is_critical_system_process, make_entry_id};
use crate::types::{
    BackendKind, ChildProcessInfo, PortEntry, PortEyeError, ProcessDetails, Protocol, Result,
    SocketState,
};
use netstat2::{
    get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub struct NativeBackend {
    sys: Mutex<System>,
}

impl NativeBackend {
    pub fn new() -> Self {
        Self {
            sys: Mutex::new(System::new()),
        }
    }

    fn refresh_processes(sys: &mut System) {
        let kind = ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_cwd(UpdateKind::OnlyIfNotSet)
            .with_memory()
            .with_cpu();
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    }
}

impl Default for NativeBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn map_tcp_state(state: TcpState) -> SocketState {
    match state {
        TcpState::Closed => SocketState::Closed,
        TcpState::Listen => SocketState::Listen,
        TcpState::SynSent => SocketState::SynSent,
        TcpState::SynReceived => SocketState::SynRecv,
        TcpState::Established => SocketState::Established,
        TcpState::FinWait1 => SocketState::FinWait1,
        TcpState::FinWait2 => SocketState::FinWait2,
        TcpState::CloseWait => SocketState::CloseWait,
        TcpState::Closing => SocketState::Closing,
        TcpState::LastAck => SocketState::LastAck,
        TcpState::TimeWait => SocketState::TimeWait,
        TcpState::DeleteTcb => SocketState::DeleteTcb,
        TcpState::Unknown => SocketState::Unknown,
    }
}

struct ProcInfoLite {
    name: String,
    exe_path: Option<String>,
    cwd: Option<String>,
    cmdline: Option<String>,
    parent_pid: Option<u32>,
}

impl PortBackend for NativeBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Native
    }

    fn scan_all(&self) -> Result<Vec<PortEntry>> {
        let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
        let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;
        let sockets = get_sockets_info(af_flags, proto_flags)
            .map_err(|e| PortEyeError::Backend(format!("netstat2 failed: {e}")))?;

        let proc_map: HashMap<u32, ProcInfoLite> = {
            let mut sys = self
                .sys
                .lock()
                .map_err(|_| PortEyeError::Backend("sysinfo lock poisoned".into()))?;
            Self::refresh_processes(&mut sys);
            sys.processes()
                .iter()
                .map(|(pid, p)| {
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
                    (
                        pid.as_u32(),
                        ProcInfoLite {
                            name: p.name().to_string_lossy().into_owned(),
                            exe_path: p.exe().map(|path| path.to_string_lossy().into_owned()),
                            cwd: p.cwd().map(|path| path.to_string_lossy().into_owned()),
                            cmdline,
                            parent_pid: p.parent().map(|pp| pp.as_u32()),
                        },
                    )
                })
                .collect()
        };

        let mut entries = Vec::with_capacity(sockets.len());
        for si in sockets {
            let pid = si.associated_pids.first().copied().unwrap_or(0);
            let proc_info = proc_map.get(&pid);
            let process_name = match proc_info {
                Some(info) => info.name.clone(),
                None if pid == 0 => "System Idle".to_string(),
                None if pid == 4 => "System".to_string(),
                None => format!("PID {pid}"),
            };

            let (protocol, local_ip, local_port, remote_addr, remote_port, state) =
                match si.protocol_socket_info {
                    ProtocolSocketInfo::Tcp(tcp) => {
                        let r_addr = if tcp.remote_port > 0 {
                            Some(tcp.remote_addr.to_string())
                        } else {
                            None
                        };
                        let r_port = if tcp.remote_port > 0 {
                            Some(tcp.remote_port)
                        } else {
                            None
                        };
                        (
                            Protocol::Tcp,
                            tcp.local_addr,
                            tcp.local_port,
                            r_addr,
                            r_port,
                            map_tcp_state(tcp.state),
                        )
                    }
                    ProtocolSocketInfo::Udp(udp) => (
                        Protocol::Udp,
                        udp.local_addr,
                        udp.local_port,
                        None,
                        None,
                        SocketState::Bound,
                    ),
                };

            let is_ipv6 = matches!(local_ip, IpAddr::V6(_));
            let local_addr = local_ip.to_string();
            let cmdline = proc_info.and_then(|i| i.cmdline.clone());
            let (tags, is_critical_system) =
                classify_tags(pid, &process_name, cmdline.as_deref(), state, local_port);
            let id = make_entry_id(
                protocol,
                &local_addr,
                local_port,
                remote_addr.as_deref(),
                remote_port,
                pid,
                state,
            );

            entries.push(PortEntry {
                id,
                protocol,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                state,
                pid,
                process_name,
                exe_path: proc_info.and_then(|i| i.exe_path.clone()),
                cwd: proc_info.and_then(|i| i.cwd.clone()),
                cmdline,
                parent_pid: proc_info.and_then(|i| i.parent_pid),
                tags,
                is_critical_system,
                is_ipv6,
            });
        }

        entries.sort_by_key(|e| (e.local_port, e.protocol as u8, e.pid));
        Ok(entries)
    }

    fn process_details(&self, pid: u32, all_entries: &[PortEntry]) -> Result<ProcessDetails> {
        let mut sys = self
            .sys
            .lock()
            .map_err(|_| PortEyeError::Backend("sysinfo lock poisoned".into()))?;
        Self::refresh_processes(&mut sys);

        let target_pid = Pid::from_u32(pid);
        let ports: Vec<PortEntry> = all_entries
            .iter()
            .filter(|e| e.pid == pid)
            .cloned()
            .collect();

        if let Some(proc_) = sys.process(target_pid) {
            let name = proc_.name().to_string_lossy().into_owned();
            let exe_path = proc_.exe().map(|p| p.to_string_lossy().into_owned());
            let cwd = proc_.cwd().map(|p| p.to_string_lossy().into_owned());
            let cmd_parts: Vec<String> = proc_
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            let cmdline = if cmd_parts.is_empty() {
                None
            } else {
                Some(cmd_parts.join(" "))
            };
            let parent_pid = proc_.parent().map(|p| p.as_u32());
            let parent_name = parent_pid
                .and_then(|pp| sys.process(Pid::from_u32(pp)))
                .map(|p| p.name().to_string_lossy().into_owned());

            let mut children = Vec::new();
            for (c_pid, c_proc) in sys.processes() {
                if c_proc.parent() == Some(target_pid) {
                    let c_cmd: Vec<String> = c_proc
                        .cmd()
                        .iter()
                        .map(|s| s.to_string_lossy().into_owned())
                        .collect();
                    children.push(ChildProcessInfo {
                        pid: c_pid.as_u32(),
                        name: c_proc.name().to_string_lossy().into_owned(),
                        cmdline: if c_cmd.is_empty() {
                            None
                        } else {
                            Some(c_cmd.join(" "))
                        },
                    });
                }
            }
            children.sort_by_key(|c| c.pid);

            let state = ports
                .first()
                .map(|p| p.state)
                .unwrap_or(SocketState::Unknown);
            let port = ports.first().map(|p| p.local_port).unwrap_or(0);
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
                memory_bytes: proc_.memory(),
                cpu_usage: proc_.cpu_usage(),
                is_critical_system,
                tags,
                ports,
            })
        } else {
            // Fallback for PID 4 / System or already-exited processes present in socket table
            let fallback_name = ports
                .first()
                .map(|p| p.process_name.clone())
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
                    .map(|p| p.state)
                    .unwrap_or(SocketState::Unknown),
                ports.first().map(|p| p.local_port).unwrap_or(0),
            );
            Ok(ProcessDetails {
                pid,
                name: fallback_name,
                exe_path: None,
                cwd: None,
                cmdline: None,
                parent_pid: None,
                parent_name: None,
                children: Vec::new(),
                memory_bytes: 0,
                cpu_usage: 0.0,
                is_critical_system,
                tags,
                ports,
            })
        }
    }
}
