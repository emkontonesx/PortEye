//! # PortEye Core
//!
//! Ergonomic, sync-first Rust library for inspecting active TCP/UDP ports,
//! identifying the owning processes (with CWD, command line, parent/child tree,
//! WSL/Docker/HTTP.sys tags), terminating processes, and watching port state changes.
//!
//! Enable the optional `async` Cargo feature for Tokio-compatible async wrappers.

pub mod backend;
pub mod classify;
pub mod config;
pub mod system;
pub mod types;
pub mod watch;

pub use config::{AppConfig, Language, RefreshMode, ThemePreference};
pub use types::{
    BackendKind, ChildProcessInfo, KillMode, KillReport, PortEntry, PortEyeError, PortTag,
    ProcessDetails, Protocol, Result, ScanFilter, ScanSnapshot, ScanSummary, SocketState,
    SystemThemeInfo, WatchCondition, WatchEvent, WatchRule,
};

use backend::{create_backend, PortBackend};
use classify::{compute_summary, diff_ids};
use std::collections::HashSet;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Main entry point for `porteye-core` (designed for effortless use in both CLI and GUI).
///
/// # Example (for `porteye-cli`)
/// ```no_run
/// use porteye_core::{PortEye, BackendKind, KillMode};
///
/// let mut eye = PortEye::new(BackendKind::Native);
/// let hits = eye.find_port(3000).unwrap();
/// for h in hits {
///     println!("Port {} -> {} (PID {})", h.local_port, h.process_name, h.pid);
/// }
/// ```
pub struct PortEye {
    backend_kind: BackendKind,
    backend: Box<dyn PortBackend>,
    last_ids: HashSet<String>,
    last_entries: Vec<PortEntry>,
    #[cfg(windows)]
    etw_session: Option<backend::etw::EtwSession>,
}

impl PortEye {
    /// Create a new `PortEye` instance using the chosen backend.
    pub fn new(kind: BackendKind) -> Self {
        Self {
            backend_kind: kind,
            backend: create_backend(kind),
            last_ids: HashSet::new(),
            last_entries: Vec::new(),
            #[cfg(windows)]
            etw_session: None,
        }
    }

    /// Create an instance using the recommended backend for the current OS.
    pub fn auto() -> Self {
        #[cfg(windows)]
        let kind = BackendKind::WinApi;
        #[cfg(not(windows))]
        let kind = BackendKind::Native;
        Self::new(kind)
    }

    pub fn backend_kind(&self) -> BackendKind {
        self.backend_kind
    }

    /// Switch backend dynamically (e.g., Native <-> WinAPI <-> WinAPI+ETW).
    pub fn set_backend(&mut self, kind: BackendKind) -> Result<()> {
        #[cfg(windows)]
        {
            // Stop existing ETW if switching away
            if kind != BackendKind::WinApiEtw {
                self.etw_session = None;
            }
        }
        self.backend_kind = kind;
        self.backend = create_backend(kind);
        self.last_ids.clear();
        Ok(())
    }

    /// Enable real-time ETW network event trigger (Windows Admin only).
    /// Returns a receiver that ticks whenever kernel TCP/UDP activity occurs.
    #[cfg(windows)]
    pub fn start_etw(&mut self) -> Result<mpsc::Receiver<u64>> {
        let (tx, rx) = mpsc::channel();
        let session = backend::etw::EtwSession::start(Some(tx))?;
        self.etw_session = Some(session);
        Ok(rx)
    }

    #[cfg(windows)]
    pub fn stop_etw(&mut self) {
        self.etw_session = None;
    }

    pub fn is_etw_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.etw_session
                .as_ref()
                .map(|s| s.is_active())
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Run a full scan, compute diff vs previous scan, and filter entries if needed.
    pub fn scan(&mut self, filter: &ScanFilter) -> Result<ScanSnapshot> {
        let all = self.backend.scan_all()?;
        let summary = compute_summary(&all);
        let filtered: Vec<PortEntry> = all.iter().filter(|e| filter.matches(e)).cloned().collect();

        let (added_ids, removed_ids) = if self.last_ids.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            diff_ids(&self.last_ids, &all)
        };

        self.last_ids = all.iter().map(|e| e.id.clone()).collect();
        self.last_entries = all;

        Ok(ScanSnapshot {
            timestamp_ms: now_ms(),
            backend_used: self.backend_kind,
            etw_active: self.is_etw_active(),
            entries: filtered,
            added_ids,
            removed_ids,
            summary,
        })
    }

    /// Return all unfiltered entries from the latest scan (or run a fresh scan if empty).
    pub fn scan_all_raw(&mut self) -> Result<ScanSnapshot> {
        self.scan(&ScanFilter::default())
    }

    /// Convenience helper for CLI: find everything touching a specific port.
    pub fn find_port(&mut self, port: u16) -> Result<Vec<PortEntry>> {
        let snap = self.scan(&ScanFilter::for_port(port))?;
        Ok(snap.entries)
    }

    /// Get rich forensic details for a specific PID (CWD, cmdline, children, all its ports).
    pub fn inspect_pid(&mut self, pid: u32) -> Result<ProcessDetails> {
        if self.last_entries.is_empty() {
            let _ = self.scan_all_raw();
        }
        self.backend.process_details(pid, &self.last_entries)
    }

    /// Terminate a process (single PID or full child tree).
    pub fn kill_pid(&self, pid: u32, mode: KillMode) -> Result<KillReport> {
        system::kill_process(pid, mode)
    }

    /// Convenience helper for CLI: kill every listening process holding `port`.
    pub fn kill_port(&mut self, port: u16, mode: KillMode) -> Result<Vec<KillReport>> {
        let hits = self.find_port(port)?;
        let mut pids: Vec<u32> = hits
            .into_iter()
            .filter(|e| e.state.is_listening() && e.pid > 4)
            .map(|e| e.pid)
            .collect();
        pids.sort_unstable();
        pids.dedup();

        let mut reports = Vec::new();
        for pid in pids {
            reports.push(self.kill_pid(pid, mode)?);
        }
        Ok(reports)
    }

    /// Blocking watch helper ideal for CLI commands like `porteye watch 3000`.
    /// Polls at `interval` until `condition` fires and returns the `WatchEvent`.
    pub fn wait_for_port(
        &mut self,
        port: u16,
        condition: WatchCondition,
        interval: Duration,
    ) -> Result<WatchEvent> {
        let mut engine = watch::WatchEngine::new();
        engine.add_rule(WatchRule {
            id: format!("cli-watch-{port}"),
            port,
            condition,
            enabled: true,
            label: None,
        });
        loop {
            let snap = self.scan_all_raw()?;
            let events = engine.evaluate(&snap.entries, snap.timestamp_ms);
            if let Some(ev) = events.into_iter().next() {
                return Ok(ev);
            }
            std::thread::sleep(interval);
        }
    }
}

/// Optional Tokio async facade enabled via `--features async`.
#[cfg(feature = "async")]
pub mod r#async {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    pub struct AsyncPortEye {
        inner: Arc<Mutex<PortEye>>,
    }

    impl AsyncPortEye {
        pub fn new(kind: BackendKind) -> Self {
            Self {
                inner: Arc::new(Mutex::new(PortEye::new(kind))),
            }
        }

        pub async fn scan(&self, filter: ScanFilter) -> Result<ScanSnapshot> {
            let inner = Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || {
                let mut guard = inner
                    .lock()
                    .map_err(|_| PortEyeError::Backend("PortEye lock poisoned".into()))?;
                guard.scan(&filter)
            })
            .await
            .map_err(|e| PortEyeError::Backend(format!("join error: {e}")))?
        }

        pub async fn find_port(&self, port: u16) -> Result<Vec<PortEntry>> {
            let snap = self.scan(ScanFilter::for_port(port)).await?;
            Ok(snap.entries)
        }

        pub async fn inspect_pid(&self, pid: u32) -> Result<ProcessDetails> {
            let inner = Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || {
                let mut guard = inner
                    .lock()
                    .map_err(|_| PortEyeError::Backend("PortEye lock poisoned".into()))?;
                guard.inspect_pid(pid)
            })
            .await
            .map_err(|e| PortEyeError::Backend(format!("join error: {e}")))?
        }

        pub async fn kill_pid(&self, pid: u32, mode: KillMode) -> Result<KillReport> {
            tokio::task::spawn_blocking(move || system::kill_process(pid, mode))
                .await
                .map_err(|e| PortEyeError::Backend(format!("join error: {e}")))?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn scans_listening_socket_with_native_and_winapi() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();

        let mut native = PortEye::new(BackendKind::Native);
        let hits = native.find_port(port).expect("native scan");
        assert!(
            hits.iter()
                .any(|e| e.local_port == port && e.state == SocketState::Listen),
            "Native backend should detect our bound TCP port {port}"
        );

        #[cfg(windows)]
        {
            let mut win = PortEye::new(BackendKind::WinApi);
            let win_hits = win.find_port(port).expect("winapi scan");
            assert!(
                win_hits.iter()
                    .any(|e| e.local_port == port && e.state == SocketState::Listen),
                "WinAPI backend should detect our bound TCP port {port}"
            );
            let our_pid = std::process::id();
            let details = win.inspect_pid(our_pid).expect("inspect current pid");
            assert_eq!(details.pid, our_pid);
            assert!(details.exe_path.is_some());
        }

        drop(listener);
    }
}
