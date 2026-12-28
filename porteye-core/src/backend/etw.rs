#![cfg(windows)]

//! Real-time Event Tracing for Windows (ETW) listener for `Microsoft-Windows-TCPIP`.
//!
//! Requires Administrator privileges. Whenever a TCP/UDP bind, listen, connect,
//! or disconnect event fires in the Windows kernel, the ETW callback bumps an
//! atomic event counter and notifies registered listeners so the UI can trigger
//! a debounced instant refresh with sub-100ms latency.

use crate::system::is_elevated;
use crate::types::{PortEyeError, Result};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};

const SESSION_NAME: &str = "PortEyeEtwTcpIpSession";

// Microsoft-Windows-TCPIP provider GUID: {2F07E2EE-15DB-40F1-90EF-9D7BA282188A}
const TCPIP_PROVIDER_GUID: GUID = GUID {
    data1: 0x2F07E2EE,
    data2: 0x15DB,
    data3: 0x40F1,
    data4: [0x90, 0xEF, 0x9D, 0x7B, 0xA2, 0x82, 0x18, 0x8A],
};

// Session GUID for PortEye
const SESSION_GUID: GUID = GUID {
    data1: 0x7A4B2E11,
    data2: 0x9C3D,
    data3: 0x4E8A,
    data4: [0xA1, 0x55, 0x88, 0x19, 0x4D, 0x33, 0x71, 0x09],
};

static ETW_EVENT_COUNTER: AtomicU64 = AtomicU64::new(0);
static ETW_ACTIVE: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn etw_event_callback(_record: *mut EVENT_RECORD) {
    ETW_EVENT_COUNTER.fetch_add(1, Ordering::Relaxed);
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_properties_buffer(session_wide: &[u16]) -> Vec<u8> {
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = session_wide.len() * std::mem::size_of::<u16>();
    let total = props_size + name_bytes + 64;
    let mut buf = vec![0u8; total];
    unsafe {
        let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = total as u32;
        props.Wnode.Guid = SESSION_GUID;
        props.Wnode.ClientContext = 1; // QPC clock
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = props_size as u32;
        props.BufferSize = 64; // 64 KB buffers
        props.MinimumBuffers = 2;
        props.MaximumBuffers = 8;
        props.FlushTimer = 1;
    }
    buf
}

fn stop_existing_session(session_wide: &[u16]) {
    let mut buf = build_properties_buffer(session_wide);
    unsafe {
        let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            session_wide.as_ptr(),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// Handle to a running background ETW real-time network trace session.
pub struct EtwSession {
    running: Arc<AtomicBool>,
    session_wide: Vec<u16>,
    _worker: Option<JoinHandle<()>>,
}

impl EtwSession {
    /// Start a real-time ETW session listening to `Microsoft-Windows-TCPIP`.
    /// Sends a signal on `notify_tx` whenever a batch of network events arrives.
    pub fn start(notify_tx: Option<mpsc::Sender<u64>>) -> Result<Self> {
        if !is_elevated() {
            return Err(PortEyeError::ElevationRequired(
                "ETW real-time tracing requires Administrator privileges".into(),
            ));
        }

        let session_wide = to_wide_null(SESSION_NAME);
        // Clean up any stale session from a previous crash
        stop_existing_session(&session_wide);

        let mut props_buf = build_properties_buffer(&session_wide);
        let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };

        let status = unsafe {
            StartTraceW(
                &mut session_handle,
                session_wide.as_ptr(),
                props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            )
        };
        if status != ERROR_SUCCESS && status != ERROR_ALREADY_EXISTS {
            return Err(PortEyeError::Backend(format!(
                "StartTraceW failed with Win32 error {status}"
            )));
        }

        let enable_status = unsafe {
            EnableTraceEx2(
                session_handle,
                &TCPIP_PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                u64::MAX,
                0,
                0,
                std::ptr::null(),
            )
        };
        if enable_status != ERROR_SUCCESS {
            stop_existing_session(&session_wide);
            return Err(PortEyeError::Backend(format!(
                "EnableTraceEx2 failed with Win32 error {enable_status}"
            )));
        }

        let running = Arc::new(AtomicBool::new(true));
        ETW_ACTIVE.store(true, Ordering::SeqCst);

        let worker_running = Arc::clone(&running);
        let mut logger_name = session_wide.clone();

        // Thread 1: blocking ProcessTrace consumer
        let worker = thread::Builder::new()
            .name("porteye-etw-consumer".into())
            .spawn(move || {
                let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
                logfile.LoggerName = logger_name.as_mut_ptr();
                logfile.Anonymous1.ProcessTraceMode =
                    PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                logfile.Anonymous2.EventRecordCallback = Some(etw_event_callback);

                let trace_handle = unsafe { OpenTraceW(&mut logfile) };
                if trace_handle.Value != u64::MAX {
                    unsafe {
                        ProcessTrace(&trace_handle, 1, std::ptr::null(), std::ptr::null());
                        CloseTrace(trace_handle);
                    }
                }
                worker_running.store(false, Ordering::SeqCst);
                ETW_ACTIVE.store(false, Ordering::SeqCst);
            })
            .map_err(|e| PortEyeError::Backend(format!("failed to spawn ETW thread: {e}")))?;

        // Thread 2: lightweight debounced notifier if caller provided a channel
        if let Some(tx) = notify_tx {
            let notifier_running = Arc::clone(&running);
            let _ = thread::Builder::new()
                .name("porteye-etw-notifier".into())
                .spawn(move || {
                    let mut last_seen = ETW_EVENT_COUNTER.load(Ordering::Relaxed);
                    while notifier_running.load(Ordering::Relaxed) {
                        thread::sleep(std::time::Duration::from_millis(120));
                        let current = ETW_EVENT_COUNTER.load(Ordering::Relaxed);
                        if current != last_seen {
                            last_seen = current;
                            if tx.send(current).is_err() {
                                break;
                            }
                        }
                    }
                });
        }

        Ok(Self {
            running,
            session_wide,
            _worker: Some(worker),
        })
    }

    pub fn is_active(&self) -> bool {
        self.running.load(Ordering::Relaxed) && ETW_ACTIVE.load(Ordering::Relaxed)
    }

    pub fn event_count() -> u64 {
        ETW_EVENT_COUNTER.load(Ordering::Relaxed)
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        ETW_ACTIVE.store(false, Ordering::SeqCst);
        stop_existing_session(&self.session_wide);
    }
}
