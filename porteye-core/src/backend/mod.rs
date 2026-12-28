pub mod native;

#[cfg(windows)]
pub mod etw;
#[cfg(windows)]
pub mod winapi;

use crate::types::{BackendKind, PortEntry, ProcessDetails, Result};

/// Trait implemented by platform/engine backends.
pub trait PortBackend: Send + Sync {
    fn kind(&self) -> BackendKind;
    fn scan_all(&self) -> Result<Vec<PortEntry>>;
    fn process_details(&self, pid: u32, all_entries: &[PortEntry]) -> Result<ProcessDetails>;
}

pub fn create_backend(kind: BackendKind) -> Box<dyn PortBackend> {
    match kind {
        BackendKind::Native => Box::new(native::NativeBackend::new()),
        #[cfg(windows)]
        BackendKind::WinApi | BackendKind::WinApiEtw => Box::new(winapi::WinApiBackend::new(kind)),
        #[cfg(not(windows))]
        BackendKind::WinApi | BackendKind::WinApiEtw => Box::new(native::NativeBackend::new()),
    }
}
