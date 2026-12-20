# Desktop Protection (`minuki-guard` & Shell Hooks)

Minuki provides two local, 100% offline layers of protection against ClickFix, FileFix, and disguised copy-paste commands on **Linux** and **Windows**:

1. **Event-driven clipboard guard (`minuki-guard`):** inspects newly copied text in `< 1 ms` (`libminuki` + POSIX-only Wasm sandbox) before you paste it into `Win+R`, File Explorer (`Ctrl+L`), PowerShell, or a terminal.
   - **`Alarm` (obfuscated/hidden ClickFix or credential theft):** replaces the clipboard immediately with a safe warning placeholder, notifies you with the defanged target host, and keeps the original text **only in RAM** for 60 seconds so you can explicitly restore it (tray menu on Windows or `minuki-guard restore` on Linux). Expired entries are zeroed and dropped automatically.
   - **`Suspicious` (unobfuscated `curl ... | sh`):** leaves your clipboard intact and shows a non-blocking warning notification.
   - **`Clean` / `Uncertain`:** silent.
2. **Shell `Enter`-key pre-exec hooks (`minuki install-hooks`):** intercepts pasted or typed commands on `Enter` in **Bash**, **Zsh**, **Fish**, and **PowerShell (`PSReadLine`)** *before* the shell parses or executes them.

---

## Privacy Guarantees

- **Zero network calls, zero telemetry, zero clipboard history files.** On Linux, the bundled `systemd --user` unit sets `PrivateNetwork=yes`, `ProtectSystem=strict`, and `NoNewPrivileges=yes`.
- **Password managers are never read:**
  - **Windows:** checks `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, and `Clipboard Viewer Ignore` *before* calling `GetClipboardData`.
  - **Linux:** checks `x-kde-passwordManagerHint` MIME type on both X11 (`TARGETS`) and Wayland (`zwlr_data_control_offer_v1`) before reading any clipboard bytes.
- **Oversized copies (`> 64 KiB`)** and non-text clipboard items (images, files) are ignored without reading.

---

## Platform Notes

### Windows (`minuki-guard.exe`)
- Uses `HWND_MESSAGE` + `AddClipboardFormatListener` (`WM_CLIPBOARDUPDATE`) — **0% idle CPU**, zero polling, native tray icon + balloon notifications, no admin/UAC required.
- Right-click the tray icon to **Restore quarantined clipboard**, **Pause / Resume**, or **Quit**.
- Install via the Inno Setup installer (`packaging/windows/minuki.iss`) or run `minuki-guard.exe` directly plus `minuki.exe install-hooks --shell powershell`.

### Linux (`minuki-guard`)
- **X11:** uses pure-Rust `x11rb` + `XFixesSelectSelectionInput` (event-driven).
- **Wayland (`KDE Plasma 6`, `Sway`, `Hyprland`, `wlroots`, `COSMIC`):** uses pure-Rust `wayland-client` + `zwlr_data_control_manager_v1`.
- **GNOME Wayland (Ubuntu default):** GNOME Mutter intentionally blocks background clipboard watchers. `minuki-guard` detects this honestly instead of silently failing and recommends shell `Enter`-key hooks (`minuki install-hooks`), which work identically on GNOME Wayland, X11, tmux, and SSH.
- Local control commands (over `$XDG_RUNTIME_DIR/minuki-guard.sock`, mode `0600`):
  ```bash
  minuki-guard status
  minuki-guard restore
  minuki-guard pause
  minuki-guard resume
  minuki-guard quit
  ```

---

## Shell Hooks

```bash
# Install Enter-key pre-exec hooks for detected shells (idempotent; preview with --dry-run)
minuki install-hooks

# Or target specific shells
minuki install-hooks --shell bash --shell zsh
minuki install-hooks --shell powershell

# Remove cleanly (restores original rc/profile files)
minuki uninstall-hooks
```
