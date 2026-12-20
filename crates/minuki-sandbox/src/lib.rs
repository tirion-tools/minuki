#![forbid(unsafe_code)]

//! Air-gapped Tier 2 Wasm honey-sandbox for Minuki.
//!
//! Runs pure-Rust `wasm32-wasip1` guests (POSIX honey-shell via `brush-parser` and ES2024
//! JavaScript honey-VM via `boa_engine`) inside `wasmi` with:
//! - Zero JIT / zero RWX memory pages (`#![forbid(unsafe_code)]` on the entire host)
//! - Zero real network, filesystem, environment, clock, or RNG access
//! - Hard deterministic Wasm fuel metering and linear memory caps
//! - Hard host heap/event caps and per-invocation nonced taint tokens (unforgeable by input)
//! - Unified Stage 1 Display segment routing and `libminuki` allowlist parity

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use libminuki::{
    ExtractedUrl, Finding, InspectConfig, Report, RuleId, SegmentLang, Severity, UrlClassification,
    Verdict, classify_url_with_config, defang_host, extract_rendered_segments, inspect_with_config,
};
use wasmi::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

#[cfg(feature = "posix")]
const POSIX_GUEST_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/minuki_wasm_sh.wasm"));
#[cfg(feature = "js")]
const JS_GUEST_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/minuki_wasm_js.wasm"));

const MAX_GUEST_INPUT_BYTES: usize = 64 * 1024;
const MAX_FETCHES: usize = 32;
const MAX_WRITES: usize = 64;
const MAX_EXECS: usize = 32;
const MAX_URL_BYTES: usize = 2048;
const MAX_PATH_BYTES: usize = 512;
const MAX_CMD_BYTES: usize = 8192;
const MAX_TOTAL_TRACE_BYTES: usize = 128 * 1024;
const HOST_CALL_FUEL_PENALTY: u64 = 10_000;

static RUN_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestKind {
    Posix,
    JavaScript,
}

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Fuel budget for the POSIX honey-shell guest.
    pub posix_fuel_limit: u64,
    /// Linear memory cap for the POSIX honey-shell guest.
    pub posix_max_memory_bytes: usize,
    /// Fuel budget for the Boa JS honey-VM guest.
    pub js_fuel_limit: u64,
    /// Linear memory cap for the Boa JS honey-VM guest.
    pub js_max_memory_bytes: usize,
    /// Maximum number of segments to sandbox per document/comment (prevents multi-block fan-out DoS).
    pub max_segments_per_doc: usize,
    /// Enable POSIX honey-shell guest.
    pub enable_posix: bool,
    /// Enable JavaScript honey-VM guest.
    pub enable_js: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            posix_fuel_limit: 5_000_000,
            posix_max_memory_bytes: 4 * 1024 * 1024,
            // Boa VM init uses ~45M Wasm instructions; 150M leaves generous headroom for
            // multi-layer unpackers while trapping loops/bombs in well under 250 ms.
            js_fuel_limit: 150_000_000,
            js_max_memory_bytes: 16 * 1024 * 1024,
            max_segments_per_doc: 4,
            enable_posix: cfg!(feature = "posix"),
            enable_js: cfg!(feature = "js"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneyFetch {
    pub taint_id: u32,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneyWrite {
    pub path: String,
    pub tainted_ids: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneyExec {
    pub interpreter: String,
    pub command: String,
    pub tainted_ids: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedExecution {
    pub taint_id: u32,
    pub url: String,
    pub interpreter: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Termination {
    Completed,
    GuestError,
    FuelExhausted,
    MemoryLimitExceeded,
    Trapped(String),
}

#[derive(Debug, Clone)]
pub struct SandboxTrace {
    pub guest: GuestKind,
    pub fetches: Vec<HoneyFetch>,
    pub writes: Vec<HoneyWrite>,
    pub execs: Vec<HoneyExec>,
    pub linked: Vec<LinkedExecution>,
    pub termination: Termination,
    pub fuel_consumed: u64,
    pub elapsed_us: u64,
    pub events_truncated: bool,
}

struct HostState {
    input: Vec<u8>,
    limits: StoreLimits,
    taint_prefix: String,
    next_taint_id: u32,
    trace_bytes: usize,
    events_truncated: bool,
    fetches: Vec<HoneyFetch>,
    writes: Vec<HoneyWrite>,
    execs: Vec<HoneyExec>,
}

impl HostState {
    fn account_bytes(&mut self, n: usize) -> bool {
        if self.trace_bytes.saturating_add(n) > MAX_TOTAL_TRACE_BYTES {
            self.events_truncated = true;
            return false;
        }
        self.trace_bytes += n;
        true
    }
}

struct CompiledGuest {
    engine: Engine,
    module: Module,
}

#[cfg(feature = "posix")]
fn posix_guest() -> &'static CompiledGuest {
    static GUEST: OnceLock<CompiledGuest> = OnceLock::new();
    GUEST.get_or_init(|| {
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg);
        let module = Module::new(&engine, POSIX_GUEST_WASM)
            .expect("embedded minuki_wasm_sh.wasm must be valid WebAssembly");
        CompiledGuest { engine, module }
    })
}

#[cfg(feature = "js")]
fn js_guest() -> &'static CompiledGuest {
    static GUEST: OnceLock<CompiledGuest> = OnceLock::new();
    GUEST.get_or_init(|| {
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg);
        let module = Module::new(&engine, JS_GUEST_WASM)
            .expect("embedded minuki_wasm_js.wasm must be valid WebAssembly");
        CompiledGuest { engine, module }
    })
}

fn make_taint_prefix(input: &str) -> String {
    let seq = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
    // Mix sequence counter with FNV-1a of input so markers are unique per invocation and
    // never collide with static strings in comments (e.g. discussions of Minuki's own code).
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325 ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for &b in input.as_bytes().iter().take(1024) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("__MNK_T_{hash:016x}_")
}

fn read_guest_str(caller: &mut Caller<'_, HostState>, ptr: u32, len: u32, cap: usize) -> String {
    let Some(wasmi::Extern::Memory(mem)) = caller.get_export("memory") else {
        return String::new();
    };
    let n = (len as usize).min(cap);
    let mut buf = vec![0u8; n];
    if mem.read(&*caller, ptr as usize, &mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn write_guest_bytes(caller: &mut Caller<'_, HostState>, ptr: u32, cap: u32, bytes: &[u8]) -> u32 {
    let Some(wasmi::Extern::Memory(mem)) = caller.get_export("memory") else {
        return 0;
    };
    let n = bytes.len().min(cap as usize);
    if mem.write(&mut *caller, ptr as usize, &bytes[..n]).is_err() {
        return 0;
    }
    n as u32
}

fn charge_host_fuel(caller: &mut Caller<'_, HostState>, penalty: u64) {
    if let Ok(rem) = caller.get_fuel() {
        let _ = caller.set_fuel(rem.saturating_sub(penalty));
    }
}

fn extract_taint_ids(text: &str, prefix: &str) -> Vec<u32> {
    let mut ids = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        if let Some(end) = after.find("__")
            && let Ok(id) = after[..end].parse::<u32>()
        {
            if !ids.contains(&id) {
                ids.push(id);
            }
            rest = &after[end + 2..];
            continue;
        }
        rest = after;
    }
    ids
}

fn run_guest(
    guest_kind: GuestKind,
    compiled: &CompiledGuest,
    script: &str,
    fuel_limit: u64,
    max_memory_bytes: usize,
    trailing_newline_on_taint: bool,
) -> SandboxTrace {
    let started = Instant::now();

    let capped_bytes = &script.as_bytes()[..script.len().min(MAX_GUEST_INPUT_BYTES)];
    let taint_prefix = make_taint_prefix(script);

    let limits = StoreLimitsBuilder::new()
        .memory_size(max_memory_bytes)
        .tables(16)
        .instances(2)
        .build();

    let state = HostState {
        input: capped_bytes.to_vec(),
        limits,
        taint_prefix: taint_prefix.clone(),
        next_taint_id: 1,
        trace_bytes: 0,
        events_truncated: false,
        fetches: Vec::new(),
        writes: Vec::new(),
        execs: Vec::new(),
    };

    let mut store = Store::new(&compiled.engine, state);
    store.limiter(|s| &mut s.limits);
    let _ = store.set_fuel(fuel_limit);

    let mut linker: Linker<HostState> = Linker::new(&compiled.engine);

    linker
        .func_wrap(
            "minuki",
            "read_input",
            |mut caller: Caller<'_, HostState>, ptr: u32, cap: u32| -> u32 {
                let data = caller.data().input.clone();
                write_guest_bytes(&mut caller, ptr, cap, &data)
            },
        )
        .expect("register read_input");

    linker
        .func_wrap(
            "minuki",
            "honey_fetch",
            move |mut caller: Caller<'_, HostState>,
                  url_ptr: u32,
                  url_len: u32,
                  out_ptr: u32,
                  out_cap: u32|
                  -> u32 {
                charge_host_fuel(&mut caller, HOST_CALL_FUEL_PENALTY);
                let url = read_guest_str(&mut caller, url_ptr, url_len, MAX_URL_BYTES);
                let prefix = caller.data().taint_prefix.clone();
                let id = caller.data().next_taint_id;
                caller.data_mut().next_taint_id = id.saturating_add(1);
                if caller.data().fetches.len() < MAX_FETCHES && caller.data_mut().account_bytes(url.len()) {
                    caller.data_mut().fetches.push(HoneyFetch { taint_id: id, url });
                } else {
                    caller.data_mut().events_truncated = true;
                }
                let marker = if trailing_newline_on_taint {
                    format!("{prefix}{id}__\n")
                } else {
                    format!("{prefix}{id}__")
                };
                write_guest_bytes(&mut caller, out_ptr, out_cap, marker.as_bytes())
            },
        )
        .expect("register honey_fetch");

    linker
        .func_wrap(
            "minuki",
            "honey_write",
            |mut caller: Caller<'_, HostState>,
             path_ptr: u32,
             path_len: u32,
             data_ptr: u32,
             data_len: u32| {
                charge_host_fuel(&mut caller, HOST_CALL_FUEL_PENALTY);
                let path = read_guest_str(&mut caller, path_ptr, path_len, MAX_PATH_BYTES);
                let data = read_guest_str(&mut caller, data_ptr, data_len, MAX_CMD_BYTES);
                let prefix = caller.data().taint_prefix.clone();
                let tainted_ids = extract_taint_ids(&data, &prefix);
                if caller.data().writes.len() < MAX_WRITES && caller.data_mut().account_bytes(path.len()) {
                    caller.data_mut().writes.push(HoneyWrite { path, tainted_ids });
                } else {
                    caller.data_mut().events_truncated = true;
                }
            },
        )
        .expect("register honey_write");

    linker
        .func_wrap(
            "minuki",
            "honey_exec",
            |mut caller: Caller<'_, HostState>,
             interp_ptr: u32,
             interp_len: u32,
             cmd_ptr: u32,
             cmd_len: u32| {
                charge_host_fuel(&mut caller, HOST_CALL_FUEL_PENALTY);
                let interpreter = read_guest_str(&mut caller, interp_ptr, interp_len, 64);
                let command = read_guest_str(&mut caller, cmd_ptr, cmd_len, MAX_CMD_BYTES);
                let prefix = caller.data().taint_prefix.clone();
                let tainted_ids = extract_taint_ids(&command, &prefix);
                let cost = interpreter.len() + command.len();
                if caller.data().execs.len() < MAX_EXECS && caller.data_mut().account_bytes(cost) {
                    caller.data_mut().execs.push(HoneyExec {
                        interpreter,
                        command,
                        tainted_ids,
                    });
                } else {
                    caller.data_mut().events_truncated = true;
                }
            },
        )
        .expect("register honey_exec");

    // Minimal deterministic WASI stubs (zero host FS, network, env, clock, or real RNG)
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "random_get",
            |mut caller: Caller<'_, HostState>, ptr: u32, len: u32| -> u32 {
                let bytes = vec![0x42u8; (len as usize).min(4096)];
                let _ = write_guest_bytes(&mut caller, ptr, len, &bytes);
                0
            },
        )
        .expect("register random_get");

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_sizes_get",
            |mut caller: Caller<'_, HostState>, count_ptr: u32, buf_ptr: u32| -> u32 {
                let z = 0u32.to_le_bytes();
                let _ = write_guest_bytes(&mut caller, count_ptr, 4, &z);
                let _ = write_guest_bytes(&mut caller, buf_ptr, 4, &z);
                0
            },
        )
        .expect("register environ_sizes_get");

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_get",
            |_caller: Caller<'_, HostState>, _env: u32, _buf: u32| -> u32 { 0 },
        )
        .expect("register environ_get");

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "clock_time_get",
            |mut caller: Caller<'_, HostState>,
             _clock_id: u32,
             _precision: u64,
             out_ptr: u32|
             -> u32 {
                let z = 0u64.to_le_bytes();
                let _ = write_guest_bytes(&mut caller, out_ptr, 8, &z);
                0
            },
        )
        .expect("register clock_time_get");

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_write",
            |mut caller: Caller<'_, HostState>,
             _fd: u32,
             _iovs: u32,
             _iovs_len: u32,
             nwritten_ptr: u32|
             -> u32 {
                let z = 0u32.to_le_bytes();
                let _ = write_guest_bytes(&mut caller, nwritten_ptr, 4, &z);
                0
            },
        )
        .expect("register fd_write");

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "poll_oneoff",
            |mut caller: Caller<'_, HostState>,
             _in_ptr: u32,
             _out_ptr: u32,
             _nsub: u32,
             nevents_ptr: u32|
             -> u32 {
                let z = 0u32.to_le_bytes();
                let _ = write_guest_bytes(&mut caller, nevents_ptr, 4, &z);
                0
            },
        )
        .expect("register poll_oneoff");

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "sched_yield",
            |_caller: Caller<'_, HostState>| -> u32 { 0 },
        )
        .expect("register sched_yield");

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "proc_exit",
            |_caller: Caller<'_, HostState>, code: u32| -> Result<(), wasmi::Error> {
                Err(wasmi::Error::new(format!("proc_exit({code})")))
            },
        )
        .expect("register proc_exit");

    let termination = match linker.instantiate_and_start(&mut store, &compiled.module) {
        Ok(instance) => match instance.get_typed_func::<(), i32>(&store, "run") {
            Ok(run_fn) => match run_fn.call(&mut store, ()) {
                Ok(0) => Termination::Completed,
                Ok(_) => Termination::GuestError,
                Err(err) => classify_wasmi_err(&err),
            },
            Err(err) => Termination::Trapped(err.to_string()),
        },
        Err(err) => classify_wasmi_err(&err),
    };

    let fuel_remaining = store.get_fuel().unwrap_or(0);
    let fuel_consumed = fuel_limit.saturating_sub(fuel_remaining);
    let elapsed_us = started.elapsed().as_micros() as u64;

    let data = store.into_data();
    let mut linked = Vec::new();
    for ex in &data.execs {
        for &tid in &ex.tainted_ids {
            if let Some(f) = data.fetches.iter().find(|f| f.taint_id == tid)
                && !linked
                    .iter()
                    .any(|l: &LinkedExecution| l.taint_id == tid && l.interpreter == ex.interpreter)
            {
                linked.push(LinkedExecution {
                    taint_id: tid,
                    url: f.url.clone(),
                    interpreter: ex.interpreter.clone(),
                });
            }
        }
    }

    SandboxTrace {
        guest: guest_kind,
        fetches: data.fetches,
        writes: data.writes,
        execs: data.execs,
        linked,
        termination,
        fuel_consumed,
        elapsed_us,
        events_truncated: data.events_truncated,
    }
}

fn classify_wasmi_err(err: &wasmi::Error) -> Termination {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("out of fuel") || lower.contains("fuel") {
        Termination::FuelExhausted
    } else if lower.contains("memory") || lower.contains("alloc") || lower.contains("oom") {
        Termination::MemoryLimitExceeded
    } else {
        Termination::Trapped(msg)
    }
}

/// Run a POSIX/Bash snippet directly in the air-gapped Wasm honey-shell.
#[cfg(feature = "posix")]
pub fn run_posix_sandbox(script: &str, cfg: &SandboxConfig) -> SandboxTrace {
    run_guest(
        GuestKind::Posix,
        posix_guest(),
        script,
        cfg.posix_fuel_limit,
        cfg.posix_max_memory_bytes,
        true,
    )
}

/// Run a JavaScript snippet directly in the air-gapped Wasm Boa honey-VM.
#[cfg(feature = "js")]
pub fn run_js_sandbox(script: &str, cfg: &SandboxConfig) -> SandboxTrace {
    run_guest(
        GuestKind::JavaScript,
        js_guest(),
        script,
        cfg.js_fuel_limit,
        cfg.js_max_memory_bytes,
        false,
    )
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || bytes.len() < wb.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_';
        let end = abs + wb.len();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_';
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

#[cfg(feature = "posix")]
fn has_shell_param_expansion(s: &str) -> bool {
    // Match `${var...}` while ignoring GitHub Actions `${{ ... }}` template expressions.
    let mut rest = s;
    while let Some(pos) = rest.find("${") {
        let after = &rest[pos + 2..];
        if !after.starts_with('{') {
            return true;
        }
        rest = after;
    }
    false
}

#[cfg(feature = "posix")]
fn looks_like_dynamic_posix_segment(seg_text: &str, lang: SegmentLang) -> bool {
    if matches!(lang, SegmentLang::JavaScript | SegmentLang::PowerShell | SegmentLang::Cmd) {
        return false;
    }
    let lower = seg_text.to_ascii_lowercase();
    let has_transform = contains_word(&lower, "tr")
        || contains_word(&lower, "rev")
        || contains_word(&lower, "sed")
        || contains_word(&lower, "awk")
        || contains_word(&lower, "xargs")
        || contains_word(&lower, "base64")
        || contains_word(&lower, "xxd")
        || has_shell_param_expansion(&lower)
        || lower.contains("$(")
        || contains_word(&lower, "for")
        || contains_word(&lower, "eval")
        || lower.contains("() {")
        || lower.contains("(){");
    if !has_transform {
        return false;
    }
    contains_word(&lower, "curl")
        || contains_word(&lower, "wget")
        || contains_word(&lower, "nc")
        || contains_word(&lower, "ncat")
        || contains_word(&lower, "netcat")
        || (contains_word(&lower, "openssl") && lower.contains("s_client"))
        || contains_word(&lower, "eval")
        || (lower.contains('|') && (contains_word(&lower, "sh") || contains_word(&lower, "bash")))
}

#[cfg(feature = "js")]
fn looks_like_dynamic_js_segment(seg_text: &str, lang: SegmentLang) -> bool {
    if matches!(lang, SegmentLang::Bash | SegmentLang::PowerShell | SegmentLang::Cmd) {
        return false;
    }
    let lower = seg_text.to_ascii_lowercase();
    let has_js_syntax = lang == SegmentLang::JavaScript
        || lower.contains("require(")
        || lower.contains("require (")
        || lower.contains("fromcharcode")
        || lower.contains("buffer.from")
        || lower.contains("textdecoder")
        || lower.contains("xmlhttprequest")
        || lower.contains("atob(")
        || lower.contains("new function")
        || lower.contains(".constructor(")
        || lower.contains("=>")
        || lower.contains("function(")
        || lower.contains("function ");
    if !has_js_syntax {
        return false;
    }

    // Require an actual JS code-execution or child-process sink (never match plain `function foo()`,
    // `RegExp.exec()`, or ordinary `fetch()` without dynamic eval/timer/child_process!).
    let has_exec_sink = contains_word(&lower, "eval")
        || lower.contains("new function")
        || lower.contains(".constructor(")
        || lower.contains("child_process")
        || lower.contains("execsync")
        || lower.contains("execfile")
        || lower.contains("spawnsync")
        || lower.contains("runinthiscontext")
        || lower.contains("runinnewcontext")
        || lower.contains("vm.script");

    let has_network_or_decode = lower.contains("fetch(")
        || lower.contains("xmlhttprequest")
        || lower.contains("fromcharcode")
        || lower.contains("buffer.from")
        || lower.contains("textdecoder")
        || lower.contains("atob(")
        || lower.contains("resolvetxt")
        || lower.contains("node:http")
        || lower.contains("require(\"http")
        || lower.contains("require('http");

    let has_timer_with_net =
        (lower.contains("settimeout(") || lower.contains("setinterval(")) && has_network_or_decode;

    has_exec_sink || has_timer_with_net
}

fn host_appeared_verbatim(input: &str, host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    input.to_ascii_lowercase().contains(&host.to_ascii_lowercase())
}

fn push_unique_url(dst: &mut Vec<ExtractedUrl>, url: ExtractedUrl) {
    if !dst.iter().any(|u| u.normalized == url.normalized) {
        dst.push(url);
    }
}

/// Production Tier 1 + Tier 2 inspection (supports both raw command and Markdown/HTML document modes,
/// honors `InspectConfig::extra_allowlist`, enforces per-document Wasm budgets, and never runs Wasm
/// on plain prose or already-confirmed Tier 1 Alarms).
pub fn inspect_with_sandbox(
    input: &str,
    inspect_cfg: &InspectConfig,
    sandbox_cfg: &SandboxConfig,
) -> (Report, Vec<SandboxTrace>) {
    let mut report = inspect_with_config(input, inspect_cfg);
    // Short-circuit immediately when Tier 1 already confirmed an Alarm with resolved IOC(s).
    // If Tier 1 returned Alarm *without* resolving the target URL (e.g. `UnresolvedDynamicTarget`),
    // allow Tier 2 to enrich `extracted_urls` for maintainer/T&S reporting.
    if report.verdict == Verdict::Alarm
        && (!report.extracted_urls.is_empty() || report.uncertainties.is_empty())
    {
        return (report, Vec::new());
    }

    let segments = extract_rendered_segments(input, inspect_cfg);
    if segments.is_empty() {
        return (report, Vec::new());
    }

    let tier1_unresolved = report.verdict == Verdict::Uncertain
        || !report.uncertainties.is_empty();

    let mut traces = Vec::new();
    let mut sandbox_runs = 0usize;

    for seg in &segments {
        if sandbox_runs >= sandbox_cfg.max_segments_per_doc {
            break;
        }
        let text = seg.text.trim();
        if text.is_empty() {
            continue;
        }

        // 1. POSIX honey-shell guest
        #[cfg(feature = "posix")]
        if sandbox_cfg.enable_posix
            && sandbox_runs < sandbox_cfg.max_segments_per_doc
            && (tier1_unresolved
                && !matches!(
                    seg.lang,
                    SegmentLang::JavaScript | SegmentLang::PowerShell | SegmentLang::Cmd
                )
                || looks_like_dynamic_posix_segment(text, seg.lang))
        {
            let trace = run_posix_sandbox(text, sandbox_cfg);
            sandbox_runs += 1;
            let upgraded = apply_trace_to_report(input, inspect_cfg, &trace, &mut report);
            traces.push(trace);
            if upgraded && report.verdict == Verdict::Alarm {
                return (report, traces);
            }
        }

        // 2. Boa JavaScript honey-VM guest
        #[cfg(feature = "js")]
        if sandbox_cfg.enable_js
            && sandbox_runs < sandbox_cfg.max_segments_per_doc
            && looks_like_dynamic_js_segment(text, seg.lang)
        {
            let trace = run_js_sandbox(text, sandbox_cfg);
            sandbox_runs += 1;
            let upgraded = apply_trace_to_report(input, inspect_cfg, &trace, &mut report);
            traces.push(trace);
            if upgraded && report.verdict == Verdict::Alarm {
                return (report, traces);
            }
        }
    }

    (report, traces)
}

fn apply_trace_to_report(
    original_input: &str,
    inspect_cfg: &InspectConfig,
    trace: &SandboxTrace,
    report: &mut Report,
) -> bool {
    let guest_label = match trace.guest {
        GuestKind::Posix => "Wasm POSIX sandbox",
        GuestKind::JavaScript => "Wasm JS sandbox",
    };

    // 1. Check tainted Fetch -> Exec links directly through `libminuki::classify_url_with_config`
    //    (zero string-synthesis command injection, full built-in + `extra_allowlist` parity!).
    let mut untrusted_links: Vec<(ExtractedUrl, &str, bool)> = Vec::new();
    let mut all_allowlisted = !trace.linked.is_empty();

    for link in &trace.linked {
        if let Some(url) = classify_url_with_config(&link.url, inspect_cfg) {
            if url.classification == UrlClassification::Allowlisted {
                continue;
            }
            all_allowlisted = false;
            let was_obfuscated = !host_appeared_verbatim(original_input, &url.host)
                || trace.guest == GuestKind::JavaScript;
            untrusted_links.push((url, &link.interpreter, was_obfuscated));
        } else {
            all_allowlisted = false;
        }
    }

    if !untrusted_links.is_empty() {
        let any_obfuscated = untrusted_links.iter().any(|(_, _, obf)| *obf);
        let mut hosts = Vec::new();
        let mut findings = Vec::new();
        for (url, interp, obf) in untrusted_links {
            let dh = defang_host(&url.host);
            if !hosts.contains(&dh) {
                hosts.push(dh.clone());
            }
            let (rule, sev) = if obf {
                (RuleId::R1, Severity::Critical)
            } else {
                (RuleId::R3, Severity::High)
            };
            findings.push(Finding {
                rule,
                severity: sev,
                summary: format!(
                    "Resolved dynamic fetch from {dh} executed via {interp} ({guest_label})."
                ),
                detail: format!(
                    "Tainted data from {} flowed to `{interp}` inside {guest_label}.",
                    url.defanged
                ),
            });
            push_unique_url(&mut report.extracted_urls, url);
        }

        let host_display = hosts.join(", ");
        if any_obfuscated {
            report.verdict = Verdict::Alarm;
            report.severity = Severity::Critical;
            report.summary = format!(
                "Uses dynamic obfuscation (resolved in {guest_label}) to download and run code from {host_display}."
            );
        } else if report.verdict <= Verdict::Suspicious {
            report.verdict = Verdict::Suspicious;
            report.severity = Severity::High;
            report.summary = format!(
                "Downloads and runs code from {host_display} (resolved in {guest_label})."
            );
        }
        report.findings = findings;
        return true;
    }

    // If Tier 1 only saw an unresolved variable that Tier 2 proved resolved cleanly to an
    // allowlisted HTTPS installer (with no untrusted fetches anywhere), keep it clean!
    if all_allowlisted
        && report.verdict == Verdict::Suspicious
        && !report.uncertainties.is_empty()
        && trace.fetches.iter().all(|f| {
            classify_url_with_config(&f.url, inspect_cfg)
                .is_some_and(|u| u.classification == UrlClassification::Allowlisted)
        })
    {
        report.verdict = Verdict::Clean;
        report.severity = Severity::Info;
        report.findings.clear();
        report.uncertainties.clear();
        report.summary = format!(
            "Verified official allowlisted installer (resolved in {guest_label})."
        );
        return true;
    }

    // 2. Re-inspect every unfolded command passed to `eval` / `sh` / `child_process` / interpreters
    //    through Tier 1 (`libminuki::inspect_with_config`). This bridges Wasm dynamic decoding
    //    straight into all Tier 1 rules (credential exfil, Defender tamper, mshta/msiexec, etc.)!
    let mut inner_cfg = inspect_cfg.clone();
    inner_cfg.document_mode = false;

    for ex in &trace.execs {
        // Skip raw taint markers (already handled above)
        if !ex.tainted_ids.is_empty() && ex.command.trim().starts_with("__MNK_T_") {
            continue;
        }
        let inner = inspect_with_config(&ex.command, &inner_cfg);
        if inner.verdict >= Verdict::Suspicious {
            let unpacked_obf = trace.guest == GuestKind::JavaScript
                || inner.verdict == Verdict::Alarm
                || inner
                    .extracted_urls
                    .iter()
                    .any(|u| !host_appeared_verbatim(original_input, &u.host));
            for u in inner.extracted_urls {
                push_unique_url(&mut report.extracted_urls, u);
            }
            if unpacked_obf {
                report.verdict = Verdict::Alarm;
                report.severity = Severity::Critical;
                report.summary = format!(
                    "Unfolded obfuscated payload in {guest_label}: {}",
                    inner.summary
                );
            } else if report.verdict < inner.verdict {
                report.verdict = inner.verdict;
                report.severity = inner.severity;
                report.summary = format!(
                    "Unfolded payload in {guest_label}: {}",
                    inner.summary
                );
            }
            report.findings = inner.findings;
            return true;
        }
    }

    false
}
