use crate::types::{KillMode, KillReport, PortEyeError, Result, SystemThemeInfo};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::process::Command;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Returns `true` if the current process is running with elevated/Administrator rights.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        std::env::var("USER").map(|u| u == "root").unwrap_or(false)
    }
}

/// Relaunch the current executable with Administrator privileges (UAC prompt on Windows).
pub fn relaunch_elevated() -> Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe()?;
        let exe_w: Vec<u16> = exe
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();

        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb_w.as_ptr(),
                exe_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res as isize) <= 32 {
            return Err(PortEyeError::PermissionDenied(
                "UAC elevation was cancelled or failed".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(PortEyeError::Unsupported(
            "relaunch_elevated is only implemented for Windows".into(),
        ))
    }
}

/// Detect system dark/light theme, accent color, and Windows 11 availability.
pub fn get_system_theme() -> SystemThemeInfo {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
            HKEY_LOCAL_MACHINE, KEY_READ,
        };

        fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
            let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
            let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe {
                let mut hkey: HKEY = std::ptr::null_mut();
                if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                    return None;
                }
                let mut data: u32 = 0;
                let mut size = std::mem::size_of::<u32>() as u32;
                let status = RegQueryValueExW(
                    hkey,
                    val_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    &mut data as *mut u32 as *mut u8,
                    &mut size,
                );
                RegCloseKey(hkey);
                if status == 0 {
                    Some(data)
                } else {
                    None
                }
            }
        }

        fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
            let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
            let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe {
                let mut hkey: HKEY = std::ptr::null_mut();
                if RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                    return None;
                }
                let mut buf = [0u16; 128];
                let mut size = (buf.len() * 2) as u32;
                let status = RegQueryValueExW(
                    hkey,
                    val_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    buf.as_mut_ptr() as *mut u8,
                    &mut size,
                );
                RegCloseKey(hkey);
                if status == 0 {
                    let len = (size as usize / 2).saturating_sub(1);
                    Some(String::from_utf16_lossy(&buf[..len.min(buf.len())]))
                } else {
                    None
                }
            }
        }

        // AppsUseLightTheme == 0 => Dark mode
        let is_dark = read_reg_dword(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            "AppsUseLightTheme",
        )
        .map(|v| v == 0)
        .unwrap_or(true);

        // DWM AccentColor is stored as ABGR (0xAABBGGRR)
        let accent_hex = read_reg_dword(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\DWM",
            "AccentColor",
        )
        .map(|abgr| {
            let r = abgr & 0xFF;
            let g = (abgr >> 8) & 0xFF;
            let b = (abgr >> 16) & 0xFF;
            format!("#{r:02x}{g:02x}{b:02x}")
        })
        .unwrap_or_else(|| "#60cdff".to_string());

        let build_num: u32 = read_reg_string(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
        )
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);

        SystemThemeInfo {
            is_dark,
            accent_hex,
            is_windows_11: build_num >= 22000,
        }
    }

    #[cfg(not(windows))]
    {
        SystemThemeInfo {
            is_dark: true,
            accent_hex: "#60cdff".to_string(),
            is_windows_11: false,
        }
    }
}

/// Kill a single process or its entire process tree (children terminated bottom-up).
pub fn kill_process(pid: u32, mode: KillMode) -> Result<KillReport> {
    if pid == 0 || pid == 4 {
        return Err(PortEyeError::PermissionDenied(
            "cannot terminate Windows kernel / System process (PID 0 or 4)".into(),
        ));
    }

    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());

    let root = Pid::from_u32(pid);
    if sys.process(root).is_none() {
        return Err(PortEyeError::ProcessNotFound(pid));
    }

    let mut target_pids: Vec<u32> = Vec::new();
    match mode {
        KillMode::Single => target_pids.push(pid),
        KillMode::Tree => {
            // BFS to collect all descendants, then reverse to kill children before parents
            let mut visited = HashSet::new();
            let mut queue = VecDeque::new();
            visited.insert(pid);
            queue.push_back(pid);
            let mut order = Vec::new();

            while let Some(curr) = queue.pop_front() {
                order.push(curr);
                let curr_pid = Pid::from_u32(curr);
                for (c_pid, c_proc) in sys.processes() {
                    if c_proc.parent() == Some(curr_pid) {
                        let cid = c_pid.as_u32();
                        if visited.insert(cid) {
                            queue.push_back(cid);
                        }
                    }
                }
            }
            order.reverse();
            target_pids = order;
        }
    }

    let mut killed_pids = Vec::new();
    let mut failed_pids = Vec::new();

    for tpid in target_pids {
        match terminate_pid(tpid, &sys) {
            Ok(()) => killed_pids.push(tpid),
            Err(err) => failed_pids.push((tpid, err)),
        }
    }

    if killed_pids.is_empty() && !failed_pids.is_empty() {
        let (_, ref first_err) = failed_pids[0];
        return Err(PortEyeError::PermissionDenied(first_err.clone()));
    }

    Ok(KillReport {
        target_pid: pid,
        mode,
        killed_pids,
        failed_pids,
    })
}

fn terminate_pid(pid: u32, sys: &System) -> std::result::Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };

        let _ = sys;
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                let err = GetLastError();
                return Err(if err == 5 {
                    format!("Access denied for PID {pid} (try running as Administrator)")
                } else {
                    format!("OpenProcess failed for PID {pid} (Win32 error {err})")
                });
            }
            let ok = TerminateProcess(handle, 1);
            let err = GetLastError();
            CloseHandle(handle);
            if ok != 0 {
                Ok(())
            } else {
                Err(format!(
                    "TerminateProcess failed for PID {pid} (Win32 error {err})"
                ))
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(proc_) = sys.process(Pid::from_u32(pid)) {
            if proc_.kill() {
                Ok(())
            } else {
                Err(format!("failed to kill PID {pid} (permission denied)"))
            }
        } else {
            Err(format!("PID {pid} no longer exists"))
        }
    }
}

/// Open a directory (or the parent directory of an executable) in the OS file manager.
pub fn open_folder(path_str: &str) -> Result<()> {
    let path = Path::new(path_str);
    let target_dir = if path.is_file() {
        path.parent().unwrap_or(path)
    } else {
        path
    };

    #[cfg(windows)]
    {
        if path.is_file() {
            Command::new("explorer")
                .args(["/select,", path_str])
                .spawn()?;
        } else {
            Command::new("explorer").arg(target_dir).spawn()?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(target_dir).spawn()?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(target_dir).spawn()?;
        Ok(())
    }
}
