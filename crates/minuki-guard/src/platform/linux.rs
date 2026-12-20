#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wayland_client::protocol::{wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, QueueHandle, event_created_child};
use wayland_protocols_wlr::data_control::v1::client::{
    zwlr_data_control_device_v1, zwlr_data_control_manager_v1, zwlr_data_control_offer_v1,
    zwlr_data_control_source_v1,
};
use x11rb::connection::Connection as X11Connection;
use x11rb::protocol::Event as X11Event;
use x11rb::protocol::xfixes::{self, ConnectionExt as XFixesExt};
use x11rb::protocol::xproto::{
    AtomEnum, ConnectionExt as XProtoExt, CreateWindowAux, PropMode, SelectionNotifyEvent,
    SelectionRequestEvent, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as WrapperExt;

use crate::engine::{DEFAULT_MAX_CLIPBOARD_BYTES, GuardAction, GuardConfig, GuardEngine};
use crate::platform::ControlCommand;

const PASSWORD_HINT_MIME: &str = "x-kde-passwordManagerHint";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxBackend {
    WaylandDataControl,
    X11XFixes,
}

impl LinuxBackend {
    fn label(self) -> &'static str {
        match self {
            Self::WaylandDataControl => "wayland (zwlr_data_control_v1)",
            Self::X11XFixes => "x11 (XFixes)",
        }
    }
}

struct SharedState {
    engine: GuardEngine,
    backend: LinuxBackend,
    pending_clipboard_set: Option<String>,
    quit: bool,
}

pub fn control_socket_path() -> PathBuf {
    if let Some(dir) = env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(dir).join("minuki-guard.sock");
    }
    let user = env::var("USER").unwrap_or_else(|_| "user".into());
    env::temp_dir()
        .join(format!("minuki-guard-{user}"))
        .join("control.sock")
}

pub fn send_control(cmd: ControlCommand) -> Result<String, String> {
    let sock = control_socket_path();
    let mut stream = UnixStream::connect(&sock).map_err(|e| {
        format!(
            "minuki-guard is not running (could not connect to {}): {e}",
            sock.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(format!("{}\n", cmd.as_wire()).as_bytes())
        .map_err(|e| format!("failed to send command: {e}"))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("failed to read response: {e}"))?;
    Ok(resp.trim_end().to_string())
}

fn spawn_control_server(shared: Arc<Mutex<SharedState>>) -> Result<PathBuf, String> {
    let sock = control_socket_path();
    // Create private 0o700 parent directory when falling back to /tmp so no TOCTOU window exists.
    if let Some(parent) = sock.parent()
        && env::var_os("XDG_RUNTIME_DIR").is_none()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod {}: {e}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(&sock) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to bind control socket over symlink {}",
                sock.display()
            ));
        }
        let _ = fs::remove_file(&sock);
    }
    let listener = UnixListener::bind(&sock)
        .map_err(|e| format!("failed to bind control socket {}: {e}", sock.display()))?;
    let _ = fs::set_permissions(&sock, fs::Permissions::from_mode(0o600));

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = String::new();
            if s.read_to_string(&mut buf).is_err() {
                continue;
            }
            let reply = match ControlCommand::from_wire(&buf) {
                Some(ControlCommand::Status) => {
                    let mut st = shared.lock().unwrap();
                    let status = st.engine.status(Instant::now());
                    let q_info = match status.quarantine_seconds_left {
                        Some(secs) => format!(
                            "quarantined ({secs}s left, targets: {})",
                            if status.quarantine_hosts.is_empty() {
                                "unknown".to_string()
                            } else {
                                status.quarantine_hosts.join(", ")
                            }
                        ),
                        None => "none".to_string(),
                    };
                    format!(
                        "state: {}\nbackend: {}\ninspected: {}\nquarantined: {}\nwarned: {}\nactive_quarantine: {q_info}\n",
                        if status.paused { "paused" } else { "active" },
                        st.backend.label(),
                        status.total_inspected,
                        status.total_quarantined,
                        status.total_warned,
                    )
                }
                Some(ControlCommand::Restore) => {
                    let mut st = shared.lock().unwrap();
                    match st.engine.restore(Instant::now()) {
                        Some(original) => {
                            st.pending_clipboard_set = Some(original);
                            "Restored quarantined clipboard text (10s grace window).\n".to_string()
                        }
                        None => "No active quarantined clipboard entry (expired or empty).\n"
                            .to_string(),
                    }
                }
                Some(ControlCommand::Pause) => {
                    shared.lock().unwrap().engine.set_paused(true);
                    "Minuki clipboard guard paused.\n".to_string()
                }
                Some(ControlCommand::Resume) => {
                    shared.lock().unwrap().engine.set_paused(false);
                    "Minuki clipboard guard resumed.\n".to_string()
                }
                Some(ControlCommand::Quit) => {
                    shared.lock().unwrap().quit = true;
                    "Shutting down minuki-guard.\n".to_string()
                }
                None => "Unknown command (expected status|restore|pause|resume|quit).\n".to_string(),
            };
            let _ = s.write_all(reply.as_bytes());
        }
    });

    Ok(sock)
}

fn send_notification(critical: bool, title: &str, body: &str) {
    let urgency = if critical { "critical" } else { "normal" };
    let _ = Command::new("notify-send")
        .args([
            "--app-name=Minuki",
            &format!("--urgency={urgency}"),
            "--",
            title,
            body,
        ])
        .status();
}

pub fn run_daemon(cfg: GuardConfig) -> Result<(), String> {
    let wayland = env::var_os("WAYLAND_DISPLAY").is_some();
    let x11 = env::var_os("DISPLAY").is_some();

    if wayland {
        match try_run_wayland(cfg.clone()) {
            Ok(()) => return Ok(()),
            Err(WaylandExit::NoDataControl) => {
                // Honest GNOME Wayland handling: Mutter blocks background clipboard watchers.
                eprintln!(
                    "minuki-guard: Wayland compositor does not expose zwlr_data_control_manager_v1 (e.g. GNOME Mutter)."
                );
                eprintln!(
                    "minuki-guard: Run `minuki install-hooks` for Enter-key shell protection on GNOME Wayland."
                );
                send_notification(
                    false,
                    "Minuki Guard: GNOME Wayland clipboard restricted",
                    "This Wayland compositor blocks background clipboard listeners. Run `minuki install-hooks` for Enter-key terminal protection.",
                );
                return Err(
                    "Wayland compositor does not advertise zwlr_data_control_manager_v1; use `minuki install-hooks`."
                        .to_string(),
                );
            }
            Err(WaylandExit::Fatal(msg)) => return Err(msg),
        }
    }

    if x11 {
        return run_x11(cfg);
    }

    Err("No graphical session found (neither WAYLAND_DISPLAY nor DISPLAY is set).".to_string())
}

// ============================================================================
// X11 backend (pure-Rust x11rb + XFixesSelectSelectionInput — zero polling!)
// ============================================================================

fn run_x11(cfg: GuardConfig) -> Result<(), String> {
    let (conn, screen_num) =
        RustConnection::connect(None).map_err(|e| format!("failed to connect to X11: {e}"))?;
    let screen = &conn.setup().roots[screen_num];

    xfixes::query_version(&conn, 5, 0)
        .map_err(|e| format!("xfixes query failed: {e}"))?
        .reply()
        .map_err(|e| format!("xfixes extension unavailable: {e}"))?;

    let atom = |name: &[u8]| -> Result<u32, String> {
        conn.intern_atom(false, name)
            .map_err(|e| format!("intern_atom failed: {e}"))?
            .reply()
            .map(|r| r.atom)
            .map_err(|e| format!("intern_atom reply failed: {e}"))
    };

    let a_clipboard = atom(b"CLIPBOARD")?;
    let a_utf8 = atom(b"UTF8_STRING")?;
    let a_targets = atom(b"TARGETS")?;
    let a_string = AtomEnum::STRING.into();
    let a_prop = atom(b"MINUKI_CLIP_DATA")?;
    let a_pw_hint = atom(PASSWORD_HINT_MIME.as_bytes())?;

    let win = conn
        .generate_id()
        .map_err(|e| format!("generate_id failed: {e}"))?;
    conn.create_window(
        x11rb::COPY_DEPTH_FROM_PARENT,
        win,
        screen.root,
        0,
        0,
        1,
        1,
        0,
        WindowClass::INPUT_OUTPUT,
        0,
        &CreateWindowAux::new(),
    )
    .map_err(|e| format!("create_window failed: {e}"))?;

    conn.xfixes_select_selection_input(
        win,
        a_clipboard,
        xfixes::SelectionEventMask::SET_SELECTION_OWNER,
    )
    .map_err(|e| format!("xfixes_select_selection_input failed: {e}"))?;
    conn.flush().map_err(|e| format!("X11 flush failed: {e}"))?;

    let shared = Arc::new(Mutex::new(SharedState {
        engine: GuardEngine::new(cfg),
        backend: LinuxBackend::X11XFixes,
        pending_clipboard_set: None,
        quit: false,
    }));
    let sock = spawn_control_server(Arc::clone(&shared))?;

    let mut owned_clip_text: Option<String> = None;
    let mut awaiting_targets = false;
    let mut awaiting_utf8 = false;

    eprintln!("minuki-guard: active on X11 (XFixes, control socket: {})", sock.display());

    loop {
        // Handle pending control commands (restore / quit / expiry sweep)
        {
            let mut st = shared.lock().unwrap();
            st.engine.sweep_expired(Instant::now());
            if st.quit {
                break;
            }
            if let Some(text) = st.pending_clipboard_set.take() {
                owned_clip_text = Some(text);
                let _ = conn.set_selection_owner(win, a_clipboard, x11rb::CURRENT_TIME);
                let _ = conn.flush();
            }
        }

        // Poll for X11 event with a short non-blocking drain + 50ms sleep only when idle
        // (zero clipboard reads until XFixes fires SelectionNotify!).
        let ev = match conn.poll_for_event() {
            Ok(Some(e)) => e,
            Ok(None) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                let _ = fs::remove_file(&sock);
                return Err(format!("X11 connection error: {e}"));
            }
        };

        match ev {
            X11Event::XfixesSelectionNotify(n) if n.selection == a_clipboard => {
                if n.owner == win || n.owner == x11rb::NONE {
                    continue;
                }
                // Query TARGETS first so we NEVER read password-manager-marked entries!
                awaiting_targets = true;
                awaiting_utf8 = false;
                let _ = conn.convert_selection(win, a_clipboard, a_targets, a_prop, n.timestamp);
                let _ = conn.flush();
            }
            X11Event::SelectionNotify(sn) if sn.selection == a_clipboard => {
                if sn.property == x11rb::NONE {
                    awaiting_targets = false;
                    awaiting_utf8 = false;
                    continue;
                }
                if awaiting_targets && sn.target == a_targets {
                    awaiting_targets = false;
                    if let Ok(cookie) = conn.get_property(
                        true,
                        win,
                        a_prop,
                        AtomEnum::ATOM,
                        0,
                        1024,
                    ) && let Ok(reply) = cookie.reply()
                        && let Some(atoms) = reply.value32()
                    {
                        let list: Vec<u32> = atoms.collect();
                        if list.contains(&a_pw_hint) {
                            // Password manager hint present — never read secret!
                            continue;
                        }
                        if list.contains(&a_utf8) || list.contains(&a_string) {
                            let req_target = if list.contains(&a_utf8) { a_utf8 } else { a_string };
                            awaiting_utf8 = true;
                            let _ = conn.convert_selection(
                                win,
                                a_clipboard,
                                req_target,
                                a_prop,
                                sn.time,
                            );
                            let _ = conn.flush();
                        }
                    }
                } else if awaiting_utf8 {
                    awaiting_utf8 = false;
                    if let Ok(cookie) = conn.get_property(
                        true,
                        win,
                        a_prop,
                        AtomEnum::ANY,
                        0,
                        (DEFAULT_MAX_CLIPBOARD_BYTES / 4) as u32 + 64,
                    ) && let Ok(reply) = cookie.reply()
                    {
                        if let Ok(text) = String::from_utf8(reply.value) {
                            let action = shared
                                .lock()
                                .unwrap()
                                .engine
                                .on_clipboard_text(&text, Instant::now());
                            match action {
                                GuardAction::Quarantine {
                                    replacement,
                                    title,
                                    body,
                                    ..
                                } => {
                                    owned_clip_text = Some(replacement);
                                    let _ = conn.set_selection_owner(
                                        win,
                                        a_clipboard,
                                        x11rb::CURRENT_TIME,
                                    );
                                    let _ = conn.flush();
                                    send_notification(true, &title, &body);
                                }
                                GuardAction::Warn { title, body, .. } => {
                                    send_notification(false, &title, &body);
                                }
                                GuardAction::Allow | GuardAction::Ignore => {}
                            }
                        }
                    }
                }
            }
            X11Event::SelectionRequest(req) if req.selection == a_clipboard => {
                serve_x11_selection_request(
                    &conn,
                    &req,
                    owned_clip_text.as_deref(),
                    a_targets,
                    a_utf8,
                    a_string,
                );
            }
            _ => {}
        }
    }

    let _ = fs::remove_file(&sock);
    Ok(())
}

fn serve_x11_selection_request(
    conn: &RustConnection,
    req: &SelectionRequestEvent,
    text: Option<&str>,
    a_targets: u32,
    a_utf8: u32,
    a_string: u32,
) {
    let prop = if req.property == x11rb::NONE {
        req.target
    } else {
        req.property
    };
    let mut notify_prop = x11rb::NONE;

    if let Some(payload) = text {
        if req.target == a_targets {
            let supported = [a_targets, a_utf8, a_string];
            if conn
                .change_property32(PropMode::REPLACE, req.requestor, prop, AtomEnum::ATOM, &supported)
                .is_ok()
            {
                notify_prop = prop;
            }
        } else if req.target == a_utf8 || req.target == a_string {
            if conn
                .change_property8(PropMode::REPLACE, req.requestor, prop, req.target, payload.as_bytes())
                .is_ok()
            {
                notify_prop = prop;
            }
        }
    }

    let notify = SelectionNotifyEvent {
        response_type: x11rb::protocol::xproto::SELECTION_NOTIFY_EVENT,
        sequence: 0,
        time: req.time,
        requestor: req.requestor,
        selection: req.selection,
        target: req.target,
        property: notify_prop,
    };
    let _ = conn.send_event(
        false,
        req.requestor,
        x11rb::protocol::xproto::EventMask::NO_EVENT,
        notify,
    );
    let _ = conn.flush();
}

// ============================================================================
// Wayland backend (pure-Rust wayland-client + zwlr_data_control_manager_v1)
// ============================================================================

enum WaylandExit {
    NoDataControl,
    Fatal(String),
}

struct WaylandState {
    manager: Option<zwlr_data_control_manager_v1::ZwlrDataControlManagerV1>,
    seat: Option<wl_seat::WlSeat>,
    device: Option<zwlr_data_control_device_v1::ZwlrDataControlDeviceV1>,
    current_mimes: Vec<String>,
    pending_offer: Option<zwlr_data_control_offer_v1::ZwlrDataControlOfferV1>,
    owned_source: Option<(zwlr_data_control_source_v1::ZwlrDataControlSourceV1, String)>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for WaylandState {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            if interface == "zwlr_data_control_manager_v1" && state.manager.is_none() {
                state.manager = Some(registry.bind::<
                    zwlr_data_control_manager_v1::ZwlrDataControlManagerV1,
                    _,
                    _,
                >(name, version.min(2), qh, ()));
            } else if interface == "wl_seat" && state.seat.is_none() {
                state.seat = Some(registry.bind::<wl_seat::WlSeat, _, _>(name, version.min(7), qh, ()));
            }
        }
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for WaylandState {
    fn event(
        _: &mut Self,
        _: &wl_seat::WlSeat,
        _: wl_seat::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zwlr_data_control_manager_v1::ZwlrDataControlManagerV1, ()> for WaylandState {
    fn event(
        _: &mut Self,
        _: &zwlr_data_control_manager_v1::ZwlrDataControlManagerV1,
        _: zwlr_data_control_manager_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zwlr_data_control_offer_v1::ZwlrDataControlOfferV1, ()> for WaylandState {
    fn event(
        state: &mut Self,
        _: &zwlr_data_control_offer_v1::ZwlrDataControlOfferV1,
        event: zwlr_data_control_offer_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let zwlr_data_control_offer_v1::Event::Offer { mime_type } = event
            && state.current_mimes.len() < 64
        {
            state.current_mimes.push(mime_type);
        }
    }
}

impl Dispatch<zwlr_data_control_source_v1::ZwlrDataControlSourceV1, ()> for WaylandState {
    fn event(
        state: &mut Self,
        _: &zwlr_data_control_source_v1::ZwlrDataControlSourceV1,
        event: zwlr_data_control_source_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_data_control_source_v1::Event::Send { fd, .. } => {
                if let Some((_, ref text)) = state.owned_source {
                    let mut file = fs::File::from(fd);
                    let _ = file.write_all(text.as_bytes());
                }
            }
            zwlr_data_control_source_v1::Event::Cancelled => {
                state.owned_source = None;
            }
            _ => {}
        }
    }
}

impl Dispatch<zwlr_data_control_device_v1::ZwlrDataControlDeviceV1, ()> for WaylandState {
    event_created_child!(WaylandState, zwlr_data_control_device_v1::ZwlrDataControlDeviceV1, [
        zwlr_data_control_device_v1::EVT_DATA_OFFER_OPCODE => (zwlr_data_control_offer_v1::ZwlrDataControlOfferV1, ())
    ]);

    fn event(
        state: &mut Self,
        _: &zwlr_data_control_device_v1::ZwlrDataControlDeviceV1,
        event: zwlr_data_control_device_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_data_control_device_v1::Event::DataOffer { id } => {
                state.current_mimes.clear();
                state.pending_offer = Some(id);
            }
            zwlr_data_control_device_v1::Event::Selection { id } => {
                let Some(offer) = id else {
                    state.current_mimes.clear();
                    return;
                };
                if state
                    .current_mimes
                    .iter()
                    .any(|m| m == PASSWORD_HINT_MIME)
                {
                    offer.destroy();
                    state.current_mimes.clear();
                    return;
                }
                let mime = state
                    .current_mimes
                    .iter()
                    .find(|m| m.as_str() == "text/plain;charset=utf-8")
                    .or_else(|| state.current_mimes.iter().find(|m| m.as_str() == "text/plain"))
                    .cloned();
                state.current_mimes.clear();
                if let Some(m) = mime {
                    // Stage offer for pipe read outside dispatch
                    state.pending_offer = Some(offer);
                    let _ = m;
                } else {
                    offer.destroy();
                }
            }
            _ => {}
        }
    }
}

fn try_run_wayland(cfg: GuardConfig) -> Result<(), WaylandExit> {
    let conn = Connection::connect_to_env()
        .map_err(|e| WaylandExit::Fatal(format!("failed to connect to Wayland: {e}")))?;
    let mut queue = conn.new_event_queue();
    let qh = queue.handle();
    let display = conn.display();
    let _registry = display.get_registry(&qh, ());

    let shared = Arc::new(Mutex::new(SharedState {
        engine: GuardEngine::new(cfg),
        backend: LinuxBackend::WaylandDataControl,
        pending_clipboard_set: None,
        quit: false,
    }));

    let mut state = WaylandState {
        manager: None,
        seat: None,
        device: None,
        current_mimes: Vec::new(),
        pending_offer: None,
        owned_source: None,
    };

    queue
        .roundtrip(&mut state)
        .map_err(|e| WaylandExit::Fatal(format!("Wayland roundtrip failed: {e}")))?;

    let (Some(mgr), Some(seat)) = (state.manager.clone(), state.seat.clone()) else {
        return Err(WaylandExit::NoDataControl);
    };

    let dev = mgr.get_data_device(&seat, &qh, ());
    state.device = Some(dev.clone());
    queue
        .roundtrip(&mut state)
        .map_err(|e| WaylandExit::Fatal(format!("Wayland device setup failed: {e}")))?;

    let sock = spawn_control_server(Arc::clone(&shared)).map_err(WaylandExit::Fatal)?;
    eprintln!(
        "minuki-guard: active on Wayland (zwlr_data_control_v1, control socket: {})",
        sock.display()
    );

    loop {
        let pending_set = {
            let mut st = shared.lock().unwrap();
            st.engine.sweep_expired(Instant::now());
            if st.quit {
                break;
            }
            st.pending_clipboard_set.take()
        };

        if let Some(text) = pending_set {
            let src = mgr.create_data_source(&qh, ());
            src.offer("text/plain;charset=utf-8".to_string());
            src.offer("text/plain".to_string());
            dev.set_selection(Some(&src));
            state.owned_source = Some((src, text));
            let _ = conn.flush();
        }

        let _ = queue.dispatch_pending(&mut state);
        if let Some(offer) = state.pending_offer.take() {
            // Read clipboard text over an OS pipe with a strict 200 ms timeout so a stalled or
            // hostile Wayland clipboard owner can never hang the daemon.
            if let Ok((mut rx, tx)) = std::io::pipe() {
                offer.receive("text/plain;charset=utf-8".to_string(), tx.as_fd());
                let _ = conn.flush();
                drop(tx);
                let (done_tx, done_rx) = std::sync::mpsc::channel();
                thread::spawn(move || {
                    let mut buf = Vec::new();
                    let _ = (&mut rx)
                        .take((DEFAULT_MAX_CLIPBOARD_BYTES + 1) as u64)
                        .read_to_end(&mut buf);
                    let _ = done_tx.send(buf);
                });
                let buf = done_rx
                    .recv_timeout(Duration::from_millis(200))
                    .unwrap_or_default();
                offer.destroy();
                if let Ok(text) = String::from_utf8(buf) {
                    let action = shared
                        .lock()
                        .unwrap()
                        .engine
                        .on_clipboard_text(&text, Instant::now());
                    match action {
                        GuardAction::Quarantine {
                            replacement,
                            title,
                            body,
                            ..
                        } => {
                            let src = mgr.create_data_source(&qh, ());
                            src.offer("text/plain;charset=utf-8".to_string());
                            src.offer("text/plain".to_string());
                            dev.set_selection(Some(&src));
                            state.owned_source = Some((src, replacement));
                            let _ = conn.flush();
                            send_notification(true, &title, &body);
                        }
                        GuardAction::Warn { title, body, .. } => {
                            send_notification(false, &title, &body);
                        }
                        GuardAction::Allow | GuardAction::Ignore => {}
                    }
                }
            } else {
                offer.destroy();
            }
        }

        if let Some(guard) = conn.prepare_read() {
            let _ = guard.read();
        }
        thread::sleep(Duration::from_millis(50));
    }

    let _ = fs::remove_file(&sock);
    Ok(())
}
