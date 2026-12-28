use crate::types::{PortEntry, PortTag, Protocol, ScanSummary, SocketState};
use std::collections::{HashMap, HashSet};

const CRITICAL_SYSTEM_PROCESSES: &[&str] = &[
    "system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "svchost.exe",
    "dwm.exe",
    "registry",
    "memory compression",
    "systemd",
    "init",
    "launchd",
];

const DEV_SERVER_HINTS: &[&str] = &[
    "node",
    "bun",
    "deno",
    "python",
    "uvicorn",
    "gunicorn",
    "cargo",
    "rustc",
    "go",
    "java",
    "dotnet",
    "ruby",
    "php",
    "vite",
    "next",
    "webpack",
    "esbuild",
    "nginx",
    "caddy",
    "httpd",
    "apache",
    "traefik",
];

const DATABASE_HINTS: &[&str] = &[
    "postgres",
    "mysqld",
    "mariadbd",
    "mongod",
    "redis-server",
    "memurai",
    "sqlservr",
    "clickhouse",
    "cockroach",
    "etcd",
    "meilisearch",
    "qdrant",
    "surreal",
];

pub fn is_critical_system_process(pid: u32, name: &str) -> bool {
    if pid == 0 || pid == 4 {
        return true;
    }
    let lower = name.trim().to_lowercase();
    CRITICAL_SYSTEM_PROCESSES.iter().any(|&p| lower == p)
}

pub fn classify_tags(
    pid: u32,
    name: &str,
    cmdline: Option<&str>,
    state: SocketState,
    local_port: u16,
) -> (Vec<PortTag>, bool) {
    let mut tags = Vec::new();
    let lower_name = name.trim().to_lowercase();
    let lower_cmd = cmdline.unwrap_or("").to_lowercase();
    let is_critical = is_critical_system_process(pid, name);

    if is_critical {
        tags.push(PortTag::System);
        tags.push(PortTag::Critical);
    }

    // Windows HTTP.sys kernel listener (PID 4 / System on web/API ports)
    if pid == 4 || lower_name == "system" {
        if matches!(local_port, 80 | 443 | 5985 | 5986 | 8080 | 8443 | 5000..=5999)
            || state == SocketState::Listen
        {
            tags.push(PortTag::HttpSys);
        }
    }

    // WSL2 port forwarding
    if lower_name.contains("wslrelay")
        || lower_name.contains("wslhost")
        || lower_name.contains("wslservice")
        || lower_cmd.contains("wslrelay")
    {
        tags.push(PortTag::Wsl);
    }

    // Docker / container port proxies
    if lower_name.contains("docker")
        || lower_name.contains("vpnkit")
        || lower_name.contains("containerd")
        || lower_name.contains("podman")
        || lower_name.contains("limactl")
        || lower_cmd.contains("docker")
    {
        tags.push(PortTag::Docker);
    }

    // Databases
    if DATABASE_HINTS
        .iter()
        .any(|h| lower_name.contains(h) || lower_cmd.contains(h))
        || matches!(local_port, 5432 | 3306 | 27017 | 6379 | 1433 | 9200 | 5672)
    {
        if !tags.contains(&PortTag::System) {
            tags.push(PortTag::Database);
        }
    }

    // Dev servers
    if DEV_SERVER_HINTS
        .iter()
        .any(|h| lower_name.starts_with(h) || lower_name == format!("{h}.exe"))
    {
        tags.push(PortTag::DevServer);
    }

    if state == SocketState::TimeWait {
        tags.push(PortTag::TimeWait);
    }

    tags.sort_by_key(|t| *t as u8);
    tags.dedup();
    (tags, is_critical)
}

pub fn make_entry_id(
    protocol: Protocol,
    local_addr: &str,
    local_port: u16,
    remote_addr: Option<&str>,
    remote_port: Option<u16>,
    pid: u32,
    state: SocketState,
) -> String {
    format!(
        "{}:{}:{}-{}:{}:{}:{:?}",
        protocol,
        local_addr,
        local_port,
        remote_addr.unwrap_or("*"),
        remote_port.unwrap_or(0),
        pid,
        state
    )
}

pub fn compute_summary(entries: &[PortEntry]) -> ScanSummary {
    let mut summary = ScanSummary {
        total_entries: entries.len(),
        ..Default::default()
    };

    // Track distinct PIDs listening on the same port (potential reuse/conflict)
    let mut port_pids: HashMap<(Protocol, u16), HashSet<u32>> = HashMap::new();

    for e in entries {
        if e.state.is_listening() {
            summary.listening_count += 1;
            match e.protocol {
                Protocol::Tcp => summary.tcp_listening += 1,
                Protocol::Udp => summary.udp_bound += 1,
            }
            port_pids
                .entry((e.protocol, e.local_port))
                .or_default()
                .insert(e.pid);
        }
        if e.state == SocketState::Established {
            summary.established_count += 1;
        }
        if e.state == SocketState::TimeWait {
            summary.time_wait_count += 1;
        }
        if e.tags.contains(&PortTag::Docker) || e.tags.contains(&PortTag::Wsl) {
            summary.docker_wsl_count += 1;
        }
        if e.tags.contains(&PortTag::HttpSys) {
            summary.http_sys_count += 1;
        }
    }

    let mut conflicts: Vec<u16> = port_pids
        .into_iter()
        .filter(|(_, pids)| pids.len() > 1)
        .map(|((_, port), _)| port)
        .collect();
    conflicts.sort_unstable();
    conflicts.dedup();
    summary.conflict_ports = conflicts;

    summary
}

pub fn diff_ids(previous: &HashSet<String>, current: &[PortEntry]) -> (Vec<String>, Vec<String>) {
    let curr_set: HashSet<&str> = current.iter().map(|e| e.id.as_str()).collect();
    let added = current
        .iter()
        .filter(|e| !previous.contains(&e.id))
        .map(|e| e.id.clone())
        .collect();
    let removed = previous
        .iter()
        .filter(|id| !curr_set.contains(id.as_str()))
        .cloned()
        .collect();
    (added, removed)
}
