use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Error type returned by `porteye-core` operations.
#[derive(Debug, Error)]
pub enum PortEyeError {
    #[error("backend error: {0}")]
    Backend(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("process {0} not found")]
    ProcessNotFound(u32),

    #[error("feature requires administrator privileges: {0}")]
    ElevationRequired(String),

    #[error("unsupported on this platform: {0}")]
    Unsupported(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, PortEyeError>;

/// Backend engine used to inspect sockets and processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Cross-platform backend (`netstat2` + `sysinfo`).
    Native,
    /// Windows-native Win32 `iphlpapi` + PEB forensics backend.
    #[default]
    WinApi,
    /// Windows-native `iphlpapi` + Event Tracing for Windows (ETW) live trigger backend (requires Admin).
    WinApiEtw,
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackendKind::Native => write!(f, "native"),
            BackendKind::WinApi => write!(f, "win_api"),
            BackendKind::WinApiEtw => write!(f, "win_api_etw"),
        }
    }
}

/// Transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
        }
    }
}

/// Socket connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SocketState {
    Listen,
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Closed,
    CloseWait,
    LastAck,
    Closing,
    DeleteTcb,
    Bound,
    Unknown,
}

impl SocketState {
    pub fn is_listening(self) -> bool {
        matches!(self, SocketState::Listen | SocketState::Bound)
    }
}

/// Semantic tag for special/hidden port holders and developer tooling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortTag {
    System,
    HttpSys,
    Wsl,
    Docker,
    DevServer,
    Database,
    TimeWait,
    Critical,
}

/// A single socket/port entry enriched with process context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortEntry {
    /// Stable unique key for diffing across scans.
    pub id: String,
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub state: SocketState,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub cwd: Option<String>,
    pub cmdline: Option<String>,
    pub parent_pid: Option<u32>,
    pub tags: Vec<PortTag>,
    pub is_critical_system: bool,
    pub is_ipv6: bool,
}

/// Detailed forensic inspection of a single process and all ports it owns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessDetails {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub cwd: Option<String>,
    pub cmdline: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub children: Vec<ChildProcessInfo>,
    pub memory_bytes: u64,
    pub cpu_usage: f32,
    pub is_critical_system: bool,
    pub tags: Vec<PortTag>,
    pub ports: Vec<PortEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cmdline: Option<String>,
}

/// Filter options when scanning ports.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanFilter {
    /// If set, only match this exact local port.
    pub port: Option<u16>,
    /// Filter by protocol (`None` = both TCP and UDP).
    pub protocol: Option<Protocol>,
    /// Only return listening TCP / bound UDP sockets.
    pub listening_only: bool,
    /// Only return `TIME_WAIT` sockets.
    pub time_wait_only: bool,
    /// Case-insensitive substring filter over port, PID, process name, cmdline, cwd, tags.
    pub query: Option<String>,
}

impl ScanFilter {
    pub fn listening() -> Self {
        Self {
            listening_only: true,
            ..Default::default()
        }
    }

    pub fn for_port(port: u16) -> Self {
        Self {
            port: Some(port),
            ..Default::default()
        }
    }

    pub fn matches(&self, entry: &PortEntry) -> bool {
        if let Some(p) = self.port {
            if entry.local_port != p {
                return false;
            }
        }
        if let Some(proto) = self.protocol {
            if entry.protocol != proto {
                return false;
            }
        }
        if self.listening_only && !entry.state.is_listening() {
            return false;
        }
        if self.time_wait_only && entry.state != SocketState::TimeWait {
            return false;
        }
        if let Some(ref q) = self.query {
            let q = q.trim().to_lowercase();
            if !q.is_empty() {
                let port_match = entry.local_port.to_string().contains(&q);
                let pid_match = entry.pid.to_string().contains(&q);
                let name_match = entry.process_name.to_lowercase().contains(&q);
                let cmd_match = entry
                    .cmdline
                    .as_deref()
                    .map(|c| c.to_lowercase().contains(&q))
                    .unwrap_or(false);
                let cwd_match = entry
                    .cwd
                    .as_deref()
                    .map(|c| c.to_lowercase().contains(&q))
                    .unwrap_or(false);
                let addr_match = entry.local_addr.to_lowercase().contains(&q);
                let tag_match = entry
                    .tags
                    .iter()
                    .any(|t| format!("{t:?}").to_lowercase().contains(&q));

                if !(port_match
                    || pid_match
                    || name_match
                    || cmd_match
                    || cwd_match
                    || addr_match
                    || tag_match)
                {
                    return false;
                }
            }
        }
        true
    }
}

/// Summary metrics computed across a full scan snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanSummary {
    pub total_entries: usize,
    pub listening_count: usize,
    pub tcp_listening: usize,
    pub udp_bound: usize,
    pub established_count: usize,
    pub time_wait_count: usize,
    pub docker_wsl_count: usize,
    pub http_sys_count: usize,
    pub conflict_ports: Vec<u16>,
}

/// Snapshot returned by a scan, including diff IDs relative to the previous scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub timestamp_ms: u64,
    pub backend_used: BackendKind,
    pub etw_active: bool,
    pub entries: Vec<PortEntry>,
    pub added_ids: Vec<String>,
    pub removed_ids: Vec<String>,
    pub summary: ScanSummary,
}

/// How to terminate a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillMode {
    /// Terminate only the target PID.
    Single,
    /// Terminate the target PID and all descendant processes.
    Tree,
}

/// Result of a kill operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillReport {
    pub target_pid: u32,
    pub mode: KillMode,
    pub killed_pids: Vec<u32>,
    pub failed_pids: Vec<(u32, String)>,
}

/// Condition for watching a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchCondition {
    /// Notify when the port becomes free (no process listening on it).
    WhenFreed,
    /// Notify when any process starts listening on the port.
    WhenOccupied,
    /// Notify on any state/owner change on the port.
    AnyChange,
}

/// A watch rule configured by the user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchRule {
    pub id: String,
    pub port: u16,
    pub condition: WatchCondition,
    pub enabled: bool,
    pub label: Option<String>,
}

/// Event emitted when a watched port changes state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchEvent {
    pub rule_id: String,
    pub port: u16,
    pub condition: WatchCondition,
    pub timestamp_ms: u64,
    pub occupied: bool,
    pub owner_pid: Option<u32>,
    pub owner_name: Option<String>,
    pub message: String,
}

/// System theme and accent color metadata (for Windows 11 integration).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemThemeInfo {
    pub is_dark: bool,
    pub accent_hex: String,
    pub is_windows_11: bool,
}
