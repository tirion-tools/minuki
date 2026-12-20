use std::cell::RefCell;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HGLOBAL, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    GetClipboardOwner, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
    RemoveClipboardFormatListener, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, HWND_MESSAGE, IDI_SHIELD, LoadIconW, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MSG, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetTimer,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLIPBOARDUPDATE,
    WM_COMMAND, WM_DESTROY, WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
};

use crate::engine::{GuardAction, GuardConfig, GuardEngine};
use crate::platform::ControlCommand;

const CF_UNICODETEXT: u32 = 13;
const WM_TRAYICON: u32 = WM_APP + 1;
const TIMER_SWEEP_ID: usize = 1;
const MENU_RESTORE: usize = 1001;
const MENU_TOGGLE_PAUSE: usize = 1002;
const MENU_QUIT: usize = 1003;

struct WinGuardState {
    engine: GuardEngine,
    fmt_exclude_monitor: u32,
    fmt_clipboard_history: u32,
    fmt_viewer_ignore: u32,
}

thread_local! {
    static STATE: RefCell<Option<WinGuardState>> = const { RefCell::new(None) };
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_wide_into(dst: &mut [u16], s: &str) {
    dst.fill(0);
    let max = dst.len().saturating_sub(1);
    for (slot, ch) in dst.iter_mut().take(max).zip(s.encode_utf16()) {
        *slot = ch;
    }
}

unsafe fn open_clipboard_with_retry(hwnd: HWND) -> bool {
    for _ in 0..3 {
        if unsafe { OpenClipboard(hwnd) } != 0 {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

unsafe fn read_clipboard_unicode(hwnd: HWND, exclude_fmts: &[u32]) -> Option<String> {
    // Check password-manager exclusion formats BEFORE reading clipboard data!
    for &fmt in exclude_fmts {
        if fmt != 0 && unsafe { IsClipboardFormatAvailable(fmt) } != 0 {
            return None;
        }
    }
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
        return None;
    }
    if !unsafe { open_clipboard_with_retry(hwnd) } {
        return None;
    }
    let result = (|| {
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle.is_null() {
            return None;
        }
        let ptr = unsafe { GlobalLock(handle) } as *const u16;
        if ptr.is_null() {
            return None;
        }
        // Bound scan strictly by GlobalSize(handle) so a non-NUL-terminated clipboard block
        // from a hostile app can never cause an out-of-bounds read.
        let alloc_bytes = unsafe { GlobalSize(handle) };
        let max_u16 = (alloc_bytes / std::mem::size_of::<u16>()).min(65_536);
        let mut len = 0usize;
        while len < max_u16 && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let text = String::from_utf16_lossy(slice);
        unsafe { GlobalUnlock(handle) };
        Some(text)
    })();
    unsafe { CloseClipboard() };
    result
}

unsafe fn write_clipboard_unicode(hwnd: HWND, text: &str) -> bool {
    let wide = to_wide_null(text);
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    if !unsafe { open_clipboard_with_retry(hwnd) } {
        return false;
    }
    let ok = (|| {
        if unsafe { EmptyClipboard() } == 0 {
            return false;
        }
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        if hmem.is_null() {
            return false;
        }
        let dst = unsafe { GlobalLock(hmem) } as *mut u16;
        if dst.is_null() {
            return false;
        }
        unsafe {
            ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            GlobalUnlock(hmem);
            !SetClipboardData(CF_UNICODETEXT, hmem).is_null()
        }
    })();
    unsafe { CloseClipboard() };
    ok
}

unsafe fn show_tray_balloon(hwnd: HWND, title: &str, body: &str, critical: bool) {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = if critical { NIIF_WARNING } else { NIIF_INFO };
    copy_wide_into(&mut nid.szInfoTitle, title);
    copy_wide_into(&mut nid.szInfo, body);
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
}

unsafe fn show_context_menu(hwnd: HWND) {
    let hmenu = unsafe { CreatePopupMenu() };
    if hmenu.is_null() {
        return;
    }
    let (paused, q_secs) = STATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        if let Some(st) = guard.as_mut() {
            let status = st.engine.status(Instant::now());
            (status.paused, status.quarantine_seconds_left)
        } else {
            (false, None)
        }
    });

    let restore_label = match q_secs {
        Some(s) => format!("Restore quarantined clipboard ({s}s left)"),
        None => "Restore quarantined clipboard (none)".to_string(),
    };
    let restore_w = to_wide_null(&restore_label);
    let pause_w = to_wide_null(if paused {
        "Resume Minuki Guard"
    } else {
        "Pause Minuki Guard"
    });
    let quit_w = to_wide_null("Quit Minuki Guard");

    unsafe {
        AppendMenuW(
            hmenu,
            MF_STRING | if q_secs.is_none() { MF_GRAYED } else { 0 },
            MENU_RESTORE,
            restore_w.as_ptr(),
        );
        AppendMenuW(hmenu, MF_STRING, MENU_TOGGLE_PAUSE, pause_w.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(hmenu, MF_STRING, MENU_QUIT, quit_w.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            ptr::null(),
        );
        DestroyMenu(hmenu);
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            if unsafe { GetClipboardOwner() } == hwnd {
                return 0;
            }
            let exclude_fmts = STATE.with(|cell| {
                cell.borrow().as_ref().map_or([0; 3], |st| {
                    [
                        st.fmt_exclude_monitor,
                        st.fmt_clipboard_history,
                        st.fmt_viewer_ignore,
                    ]
                })
            });
            if let Some(text) = unsafe { read_clipboard_unicode(hwnd, &exclude_fmts) } {
                let action = STATE.with(|cell| {
                    cell.borrow_mut()
                        .as_mut()
                        .map_or(GuardAction::Ignore, |st| {
                            st.engine.on_clipboard_text(&text, Instant::now())
                        })
                });
                match action {
                    GuardAction::Quarantine {
                        replacement,
                        title,
                        body,
                        ..
                    } => {
                        unsafe {
                            write_clipboard_unicode(hwnd, &replacement);
                            show_tray_balloon(hwnd, &title, &body, true);
                        }
                    }
                    GuardAction::Warn { title, body, .. } => unsafe {
                        show_tray_balloon(hwnd, &title, &body, false);
                    },
                    GuardAction::Allow | GuardAction::Ignore => {}
                }
            }
            0
        }
        WM_TIMER => {
            if wparam == TIMER_SWEEP_ID {
                STATE.with(|cell| {
                    if let Some(st) = cell.borrow_mut().as_mut() {
                        st.engine.sweep_expired(Instant::now());
                    }
                });
            }
            0
        }
        WM_TRAYICON => {
            if (lparam as u32) == WM_RBUTTONUP {
                unsafe { show_context_menu(hwnd) };
            }
            0
        }
        WM_COMMAND => {
            match wparam & 0xffff {
                MENU_RESTORE => {
                    let restored = STATE.with(|cell| {
                        cell.borrow_mut()
                            .as_mut()
                            .and_then(|st| st.engine.restore(Instant::now()))
                    });
                    if let Some(orig) = restored {
                        unsafe {
                            write_clipboard_unicode(hwnd, &orig);
                            show_tray_balloon(
                                hwnd,
                                "Minuki Guard",
                                "Restored quarantined clipboard text (10s grace window).",
                                false,
                            );
                        }
                    }
                }
                MENU_TOGGLE_PAUSE => {
                    STATE.with(|cell| {
                        if let Some(st) = cell.borrow_mut().as_mut() {
                            let next = !st.engine.is_paused();
                            st.engine.set_paused(next);
                        }
                    });
                }
                MENU_QUIT => {
                    unsafe { DestroyWindow(hwnd) };
                }
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                RemoveClipboardFormatListener(hwnd);
                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

pub fn run_daemon(cfg: GuardConfig) -> Result<(), String> {
    unsafe {
        let hinstance = GetModuleHandleW(ptr::null());
        let class_name = to_wide_null("MinukiGuardHiddenWindow");

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: LoadIconW(ptr::null_mut(), IDI_SHIELD),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        if RegisterClassW(&wc) == 0 {
            return Err("RegisterClassW failed".to_string());
        }

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        );
        if hwnd.is_null() {
            return Err("CreateWindowExW(HWND_MESSAGE) failed".to_string());
        }

        let fmt_exclude_monitor =
            RegisterClipboardFormatW(to_wide_null("ExcludeClipboardContentFromMonitorProcessing").as_ptr());
        let fmt_clipboard_history =
            RegisterClipboardFormatW(to_wide_null("CanIncludeInClipboardHistory").as_ptr());
        let fmt_viewer_ignore =
            RegisterClipboardFormatW(to_wide_null("Clipboard Viewer Ignore").as_ptr());

        STATE.with(|cell| {
            *cell.borrow_mut() = Some(WinGuardState {
                engine: GuardEngine::new(cfg),
                fmt_exclude_monitor,
                fmt_clipboard_history,
                fmt_viewer_ignore,
            });
        });

        if AddClipboardFormatListener(hwnd) == 0 {
            DestroyWindow(hwnd);
            return Err("AddClipboardFormatListener failed".to_string());
        }

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = LoadIconW(ptr::null_mut(), IDI_SHIELD);
        copy_wide_into(&mut nid.szTip, "Minuki Clipboard Guard — active");
        Shell_NotifyIconW(NIM_ADD, &nid);

        SetTimer(hwnd, TIMER_SWEEP_ID, 5_000, None);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

pub fn send_control(_cmd: ControlCommand) -> Result<String, String> {
    Err("On Windows, control Minuki Guard via its system tray icon (Restore / Pause / Quit).".to_string())
}
