# PortEye

A fast, lightweight port and process monitor built in Rust for the *"address already in use"* problem.

Instead of guessing which zombie `node.exe` or hidden `wslrelay` is holding port `3000`, PortEye shows the exact working directory (CWD), full command line, process tree, and lets you terminate or watch it cleanly.

<p align="center">
  <img src="assets/demo.gif" alt="PortEye Demo" width="900" />
</p>

## Why PortEye?

Running `netstat -ano` and then cross-referencing PIDs in Task Manager gets old fast — especially when you have five `node.exe` or `python.exe` processes running at the same time.

PortEye focuses on the context developers actually need:

- **Real process context** — Working directory (`CWD`), executable path, full command-line arguments, parent/child process tree, and every port owned by that PID.
- **Hidden port holders tagged** — Automatically spots `TIME_WAIT` sockets, Windows `HTTP.sys` (`PID 4`), `WSL2` (`wslrelay`), `Docker` port proxies, databases, and dev servers.
- **Three inspection engines** — Switch anytime in Settings:
  - **Windows API (`iphlpapi`)** — Direct Win32 TCP/UDP table queries (IPv4 + IPv6), low overhead, no Admin required.
  - **Windows API + ETW** — Real-time kernel network events via `Microsoft-Windows-TCPIP` (requires Administrator).
  - **Native** — Cross-platform backend (`netstat2` + `sysinfo`).
- **Auto & Manual modes** — Auto-refresh (`500ms` / `1s` / `2s` / `5s`) with live diff highlights, or Manual mode (`F5` / Refresh button) for zero background polling.
- **Safe process termination** — Confirmation dialog on every kill, choice between single PID or full process tree, plus explicit warnings on critical system processes.
- **Port Watch & Tray** — Watch any port for *freed* / *occupied* / *changed* events with native Windows notifications and optional minimize-to-tray.
- **Windows 11 Fluent UI** — Follows your system Dark/Light theme, Windows accent color, and Mica backdrop. Available in **English**, **Türkçe**, and **Русский**.

## Download

Grab the latest portable release from the [Releases](../../releases) page — no installer, no Node.js or extra runtime needed (uses Windows' built-in WebView2).

1. Download `PortEye-v0.1.0-windows-x64.zip` and `SHA256SUMS.txt`.
2. Verify the archive hash (PowerShell):
   ```powershell
   Get-FileHash .\PortEye-v0.1.0-windows-x64.zip -Algorithm SHA256
   ```
3. Extract and run `PortEye.exe` (keep `WebView2Loader.dll` in the same folder).

> **Note on Admin privileges:** PortEye starts as a Standard User by default. Click **Standard** in the bottom-right status bar (or **Restart as Admin** in Settings) if you want to enable ETW live tracing or inspect/terminate elevated processes.

## Architecture

The workspace is split so the core engine can be reused directly by other frontends (such as a standalone CLI):

```text
PortEye/
├── porteye-core/   # Reusable Rust library (sync API + optional `async` feature)
├── porteye-gui/    # Tauri v2 + Vanilla HTML/CSS/JS desktop app (zero npm build step)
├── porteye-cli/    # Terminal client (Coming soon)
└── assets/         # README media
```

Using `porteye-core` directly in Rust:

```rust
use porteye_core::{BackendKind, KillMode, PortEye};

fn main() -> porteye_core::Result<()> {
    let mut eye = PortEye::new(BackendKind::WinApi); // or BackendKind::Native
    for entry in eye.find_port(3000)? {
        println!(":{} -> {} (PID {}) {:?}", entry.local_port, entry.process_name, entry.pid, entry.cwd);
    }
    // eye.kill_port(3000, KillMode::Tree)?;
    Ok(())
}
```

## Building from Source

Only the Rust toolchain (`cargo`) is required — no Node.js or npm needed.

```bash
# Run tests for the core library
cargo test -p porteye-core --all-features

# Run the GUI
cargo run -p porteye-gui

# Build optimized release binary
cargo build --release -p porteye-gui
```

## Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+F` | Focus port / process search |
| `F5` | Instant scan |
| `Esc` | Clear selection, search, or close dialog |

## Roadmap

- [x] `porteye-core` library (`Native`, `WinAPI`, `WinAPI + ETW`, kill tree, watch)
- [x] Windows 11 Fluent desktop GUI (`porteye-gui`)
- [ ] `porteye-cli` — terminal client powered by `porteye-core` *(Coming soon)*

## License

Licensed under the [MIT License](LICENSE). Contributions and forks are welcome.
