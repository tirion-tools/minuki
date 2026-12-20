//! Stage 4: Effect & Dataflow Intermediate Representation (`BehaviorGraph`).
//!
//! Every front-end grammar (Bash, PowerShell, `cmd.exe`, JavaScript) lowers its statically
//! evaluated AST into one shared `BehaviorGraph` of **effects** linked by **dataflow**.
//!
//! Stage 5 (`decide.rs`) reads ONLY this graph and structured `LureSignals` — never raw text.
//! Two unrelated commands in the same script (`curl https://api.example/x` and `bash build.sh`)
//! produce separate effects with NO dataflow link between them, eliminating bag-of-words FPs
//! structurally.

use std::collections::{HashMap, HashSet};

use crate::types::{ExtractedUrl, ObfuscationKind, Uncertainty, UrlClassification};

pub(crate) type ValueId = u32;
pub(crate) type EffectId = usize;

/// Classification of a normalized path's directory prefix so two paths are only declared
/// *different* when we can prove they cannot refer to the same file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum DirKind {
    /// No directory specified (`a.sh`, `./a.sh`).
    Bare,
    /// Fully resolved absolute directory with no unresolved variables (`/tmp`, `/root`, `c:/temp`).
    Absolute(String),
    /// Relative directory (`scripts`, `x`) plus whether a `cd` occurred earlier in the script.
    Relative { dir: String, after_cd: bool },
    /// Home directory (`~`, `$HOME`, `${HOME}`) with optional normalized relative subdirectory.
    Home(Option<String>),
    /// Temp directory (`$env:TEMP`, `%TEMP%`, `$TMPDIR`) with optional normalized relative subdir.
    Temp(Option<String>),
    /// Directory containing an unresolved variable (`$PWD/x`, `$DIR/x`).
    Dynamic,
}

/// Canonicalized local file path key for matching `Write(path)` -> `Run(path)` across lines
/// and code blocks (`./setup.sh`, `/tmp/setup.sh`, `$env:TEMP\setup.ps1`, `~/setup.sh`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NormalizedPath {
    /// Lowercased basename (`setup.sh`, `a.exe`).
    pub basename: String,
    /// Structured directory kind for sound folder matching.
    pub dir: DirKind,
    /// Lowercased canonical full path key.
    pub full: String,
}

impl NormalizedPath {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        Self::parse_with_cwd(raw, None, false)
    }

    pub(crate) fn parse_with_cwd(raw: &str, cwd: Option<&str>, after_cd: bool) -> Option<Self> {
        let trimmed = raw
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ';' | ',' | ')' | '('));
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed == "/dev/null"
            || trimmed == "nul"
            || trimmed == "-"
        {
            return None;
        }
        let cleaned = trimmed.replace('\\', "/").to_ascii_lowercase();
        let is_unix_abs = cleaned.starts_with('/');
        let is_win_abs = cleaned.len() >= 2
            && cleaned.as_bytes()[0].is_ascii_alphabetic()
            && cleaned.as_bytes()[1] == b':';

        // MR-30: Never use `cwd` from `cd` to manufacture an `Absolute` path that could later
        // declare two paths *different* (since `cd` may fail, run in a subshell, or be overridden
        // by `--output-dir` / `-P`). Track `after_cd` so relative paths after `cd` match cleanly.
        let _ = cwd;
        let combined = cleaned;

        let is_abs = is_unix_abs || is_win_abs;

        // Split and canonicalize `.` and `..` segments cleanly.
        let mut segments: Vec<&str> = Vec::new();
        for seg in combined.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if let Some(&prev) = segments.last()
                    && prev != ".."
                    && !(is_win_abs && segments.len() == 1)
                {
                    segments.pop();
                } else if !is_abs {
                    segments.push("..");
                }
                continue;
            }
            segments.push(seg);
        }

        // Canonicalize macOS `/private/tmp/...` -> `/tmp/...` and `/private/var/...` -> `/var/...`
        if is_unix_abs
            && segments.len() >= 2
            && segments[0] == "private"
            && matches!(segments[1], "tmp" | "var")
        {
            segments.remove(0);
        }

        let basename = segments.pop()?.to_string();
        if basename.is_empty() || basename == "." || basename == ".." {
            return None;
        }

        let dir = if segments.is_empty() {
            if is_abs {
                DirKind::Absolute("/".to_string())
            } else {
                DirKind::Bare
            }
        } else {
            let first = segments[0];
            let has_unresolved_var = segments.iter().any(|s| {
                (s.contains('$')
                    && !matches!(
                        *s,
                        "$home" | "${home}" | "$env:temp" | "$env:tmp" | "$tmpdir" | "${tmpdir}"
                    ))
                    || (s.starts_with('%')
                        && s.ends_with('%')
                        && !matches!(*s, "%temp%" | "%tmp%"))
            });
            if has_unresolved_var {
                DirKind::Dynamic
            } else if matches!(first, "~" | "$home" | "${home}") {
                let sub = if segments.len() > 1 {
                    Some(segments[1..].join("/"))
                } else {
                    None
                };
                DirKind::Home(sub)
            } else if matches!(
                first,
                "$env:temp" | "$env:tmp" | "%temp%" | "%tmp%" | "$tmpdir" | "${tmpdir}"
            ) {
                let sub = if segments.len() > 1 {
                    Some(segments[1..].join("/"))
                } else {
                    None
                };
                DirKind::Temp(sub)
            } else if is_abs {
                if combined.starts_with('/') {
                    DirKind::Absolute(format!("/{}", segments.join("/")))
                } else {
                    DirKind::Absolute(segments.join("/"))
                }
            } else {
                DirKind::Relative {
                    dir: segments.join("/"),
                    after_cd,
                }
            }
        };

        let full = match &dir {
            DirKind::Bare => basename.clone(),
            DirKind::Absolute(d) if d == "/" => format!("/{basename}"),
            DirKind::Absolute(d) => format!("{d}/{basename}"),
            DirKind::Relative { dir: d, .. } => format!("{d}/{basename}"),
            DirKind::Home(None) => format!("~/{basename}"),
            DirKind::Home(Some(s)) => format!("~/{s}/{basename}"),
            DirKind::Temp(None) => format!("$temp/{basename}"),
            DirKind::Temp(Some(s)) => format!("$temp/{s}/{basename}"),
            DirKind::Dynamic => format!("$dyn/{basename}"),
        };

        Some(Self {
            basename,
            dir,
            full,
        })
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        if self.basename != other.basename {
            return false;
        }
        match (&self.dir, &other.dir) {
            // Bare filename or unresolved dynamic prefix (`$PWD/x/a`) matches any folder.
            (DirKind::Bare, _)
            | (_, DirKind::Bare)
            | (DirKind::Dynamic, _)
            | (_, DirKind::Dynamic) => true,

            // Two fully known absolute directories: must match after `.`/`..` canonicalization.
            (DirKind::Absolute(a), DirKind::Absolute(b)) => a == b,

            // Home vs Home / Temp vs Temp: subdirs must match.
            (DirKind::Home(a), DirKind::Home(b)) => a == b,
            (DirKind::Temp(a), DirKind::Temp(b)) => a == b,

            // Home (`~/a`) vs Absolute (`/root/a`, `/home/user/a`, `/users/user/a`):
            // `~` resolves to a user home directory, never `/tmp`, `/opt`, `/usr`, etc.
            (DirKind::Home(sub), DirKind::Absolute(abs))
            | (DirKind::Absolute(abs), DirKind::Home(sub)) => home_can_match_abs(sub.as_deref(), abs),

            // Temp (`$env:TEMP\a`, `$TMPDIR/a`) vs Absolute (`/tmp/a`, `/var/tmp/a`, `c:/users/.../temp/a`).
            (DirKind::Temp(sub), DirKind::Absolute(abs))
            | (DirKind::Absolute(abs), DirKind::Temp(sub)) => temp_can_match_abs(sub.as_deref(), abs),

            // Home vs Temp are disjoint directories.
            (DirKind::Home(_), DirKind::Temp(_)) | (DirKind::Temp(_), DirKind::Home(_)) => false,

            // Relative vs Relative: match if identical, or if a `cd` occurred.
            (
                DirKind::Relative {
                    dir: a,
                    after_cd: cd_a,
                },
                DirKind::Relative {
                    dir: b,
                    after_cd: cd_b,
                },
            ) => a == b || *cd_a || *cd_b,

            // Relative vs Absolute: match if `cd` occurred OR if the absolute path ends with
            // `/<rel>` (e.g. `x/a` and `/tmp/x/a`). Otherwise (`/tmp/build.sh` vs `./scripts/build.sh`
            // with no `cd`) they are provably different folders.
            (DirKind::Relative { dir: rel, after_cd }, DirKind::Absolute(abs))
            | (DirKind::Absolute(abs), DirKind::Relative { dir: rel, after_cd }) => {
                *after_cd || abs_ends_with_rel(abs, rel)
            }

            // Relative vs Home/Temp: match if `cd` occurred or subdir overlaps.
            (DirKind::Relative { dir: rel, after_cd }, DirKind::Home(sub))
            | (DirKind::Home(sub), DirKind::Relative { dir: rel, after_cd })
            | (DirKind::Relative { dir: rel, after_cd }, DirKind::Temp(sub))
            | (DirKind::Temp(sub), DirKind::Relative { dir: rel, after_cd }) => {
                *after_cd || sub.as_deref() == Some(rel.as_str())
            }
        }
    }
}

fn abs_ends_with_rel(abs: &str, rel: &str) -> bool {
    if rel.starts_with("..") {
        return true;
    }
    let suffix = format!("/{rel}");
    abs == rel || abs.ends_with(&suffix)
}

fn home_can_match_abs(sub: Option<&str>, abs: &str) -> bool {
    let base = match sub {
        Some(s) => {
            let suffix = format!("/{s}");
            let Some(stripped) = abs.strip_suffix(&suffix) else {
                return false;
            };
            stripped
        }
        None => abs,
    };
    base == "/root"
        || base.starts_with("/home/")
        || base.starts_with("/users/")
        || base.contains(":/users/")
}

fn temp_can_match_abs(sub: Option<&str>, abs: &str) -> bool {
    let base = match sub {
        Some(s) => {
            let suffix = format!("/{s}");
            let Some(stripped) = abs.strip_suffix(&suffix) else {
                return false;
            };
            stripped
        }
        None => abs,
    };
    base == "/tmp"
        || base == "/var/tmp"
        || base.starts_with("/tmp/")
        || base.ends_with("/temp")
        || base.ends_with("/tmp")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FetchSource {
    Url(ExtractedUrl),
    RawSocket { host: String, port: String },
    DnsTxt { label: String },
    UncShare { host: String, raw: String },
    Finger { host: String },
    Dynamic { raw: String },
}

impl FetchSource {
    pub(crate) fn is_allowlisted(&self) -> bool {
        matches!(
            self,
            FetchSource::Url(u) if u.classification == UrlClassification::Allowlisted
        )
    }

    pub(crate) fn defanged_host(&self) -> Option<String> {
        match self {
            FetchSource::Url(u) => Some(crate::urls::defang_host(&u.host)),
            FetchSource::RawSocket { host, .. }
            | FetchSource::UncShare { host, .. }
            | FetchSource::Finger { host } => Some(crate::urls::defang_host(host)),
            FetchSource::DnsTxt { .. } | FetchSource::Dynamic { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecTarget {
    /// Output of an upstream `Fetch` / `Decode` / `ReadSecret` value (pipe, `$(...)`, var, arg).
    Value(ValueId),
    /// Execution of a local file path (linked only if an upstream `Write` targeted this path).
    Path(NormalizedPath),
    /// An encoded/Base64 literal that could not be decoded before execution.
    UndecodedBlob,
    /// Self-executing remote primitive (`mshta http://...`, `msiexec /i http://...`, `regsvr32 /i:http...`).
    DirectRemote(FetchSource),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EffectKind {
    Fetch {
        source: FetchSource,
        output: ValueId,
        tool: String,
    },
    Decode {
        input: Option<ValueId>,
        output: ValueId,
        decodable: bool,
        kind: String,
    },
    Write {
        input: ValueId,
        path: NormalizedPath,
    },
    Run {
        target: ExecTarget,
        interpreter: String,
    },
    ReadSecret {
        label: String,
        output: ValueId,
    },
    Send {
        input: Option<ValueId>,
        destination: FetchSource,
    },
    Weaken {
        mechanism: String,
    },
    Hide {
        mechanism: String,
        stealth: bool,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Effect {
    pub kind: EffectKind,
    pub obfuscations: Vec<ObfuscationKind>,
}

/// Tracked file write entry preserving every distinct `(path, source_sig)` write without
/// letting repeated identical writes cause quadratic blowup or letting later allowlisted writes
/// hide an earlier untrusted write.
#[derive(Debug, Clone)]
struct WrittenEntry {
    path: NormalizedPath,
    effect_id: EffectId,
    source_sig: String,
    is_allowlisted_only: bool,
}

const MAX_WRITTEN_PER_BASENAME: usize = 64;
const MAX_PRODUCERS_PER_VALUE: usize = 64;

/// Complete behavioral model of one inspected command or document.
#[derive(Debug, Clone, Default)]
pub(crate) struct BehaviorGraph {
    pub effects: Vec<Effect>,
    /// Incoming dataflow edges indexed by `to_effect` (`O(1)` lookup, prevents `O(n^4)` blowups).
    incoming: Vec<Vec<EffectId>>,
    pub extracted_urls: Vec<ExtractedUrl>,
    seen_urls: HashSet<String>,
    pub decoded_payloads: Vec<String>,
    pub obfuscations: Vec<ObfuscationKind>,
    pub uncertainties: Vec<Uncertainty>,
    pub unfolded_snippets: Vec<String>,
    /// Safety net: set when a single pipeline contains both a downloader and an interpreter that
    /// executes stdin, so `decide.rs` can report `PossibleMissedLink` if no link was established.
    pub saw_dl_exec_pipeline: bool,
    /// Tracks ALL effects that produced each `ValueId` (capped at 64, keeping untrusted first).
    value_producers: HashMap<ValueId, Vec<EffectId>>,
    /// Distinct `Write` effects indexed by basename (preserves multiple writes to the same path
    /// when their sources differ, while deduplicating identical repeated writes).
    written_by_basename: HashMap<String, Vec<WrittenEntry>>,
    next_value_id: ValueId,
}

impl BehaviorGraph {
    pub(crate) fn alloc_value(&mut self) -> ValueId {
        let id = self.next_value_id;
        self.next_value_id = self.next_value_id.saturating_add(1);
        id
    }

    fn record_value_producer(&mut self, output: ValueId, eff_id: EffectId, is_allowlisted: bool) -> bool {
        let list = self.value_producers.entry(output).or_default();
        if list.contains(&eff_id) {
            return false;
        }
        if list.len() < MAX_PRODUCERS_PER_VALUE {
            list.push(eff_id);
            return false;
        }
        // MR-33: Cap producers per value at 64, never letting allowlisted decoys evict untrusted sources.
        if !is_allowlisted
            && let Some(pos) = list.iter().position(|&pid| {
                matches!(
                    &self.effects.get(pid).map(|e| &e.kind),
                    Some(EffectKind::Fetch { source, .. }) if source.is_allowlisted()
                )
            })
        {
            list[pos] = eff_id;
        }
        true
    }

    /// Return ALL upstream `ValueId`s written to paths matching `path` (MR-29 unified lookup).
    pub(crate) fn all_written_values(&self, path: &NormalizedPath) -> Vec<ValueId> {
        let mut out = Vec::new();
        if let Some(candidates) = self.written_by_basename.get(&path.basename) {
            for w in candidates {
                if w.path.matches(path)
                    && let EffectKind::Write { input, .. } = &self.effects[w.effect_id].kind
                    && !out.contains(input)
                {
                    out.push(*input);
                }
            }
        }
        out
    }

    /// Combine multiple upstream `ValueId`s into one `ValueId` linked to ALL their producers (MR-29).
    pub(crate) fn merge_values(&mut self, vals: &[ValueId]) -> Option<ValueId> {
        match vals.len() {
            0 => None,
            1 => Some(vals[0]),
            _ => {
                let merged = self.alloc_value();
                let mut combined: Vec<EffectId> = Vec::new();
                for &v in vals {
                    if let Some(prods) = self.value_producers.get(&v) {
                        for &pid in prods {
                            if !combined.contains(&pid) {
                                combined.push(pid);
                            }
                        }
                    }
                }
                let mut hit_cap = false;
                for pid in combined {
                    let is_allow = matches!(
                        self.effects.get(pid).map(|e| &e.kind),
                        Some(EffectKind::Fetch { source, .. }) if source.is_allowlisted()
                    );
                    if self.record_value_producer(merged, pid, is_allow) {
                        hit_cap = true;
                    }
                }
                if hit_cap {
                    self.record_uncertainty(Uncertainty::EvalBudgetExceeded);
                }
                Some(merged)
            }
        }
    }

    /// Compute a compact signature + allowlist flag for the upstream producer(s) of `input`.
    fn write_source_signature(&self, input: ValueId) -> (String, bool) {
        let Some(prods) = self.value_producers.get(&input) else {
            return (String::new(), false);
        };
        let mut parts: Vec<String> = Vec::new();
        let mut all_allowlisted = !prods.is_empty();
        for &pid in prods {
            match &self.effects[pid].kind {
                EffectKind::Fetch { source, .. } => {
                    if !source.is_allowlisted() {
                        all_allowlisted = false;
                    }
                    if parts.len() < 8 {
                        let key = match source {
                            FetchSource::Url(u) => u.normalized.clone(),
                            FetchSource::RawSocket { host, port } => format!("tcp:{host}:{port}"),
                            FetchSource::DnsTxt { label } => format!("dns:{label}"),
                            FetchSource::UncShare { host, raw } => format!("smb:{host}:{raw}"),
                            FetchSource::Finger { host } => format!("finger:{host}"),
                            FetchSource::Dynamic { raw } => format!("dyn:{raw}"),
                        };
                        if !parts.contains(&key) {
                            parts.push(key);
                        }
                    }
                }
                EffectKind::Decode { kind, .. } => {
                    all_allowlisted = false;
                    if parts.len() < 8 {
                        parts.push(format!("dec:{kind}:{pid}"));
                    }
                }
                EffectKind::ReadSecret { label, .. } => {
                    all_allowlisted = false;
                    if parts.len() < 8 {
                        parts.push(format!("sec:{label}"));
                    }
                }
                _ => {
                    all_allowlisted = false;
                    if parts.len() < 8 {
                        parts.push(format!("eff:{pid}"));
                    }
                }
            }
        }
        (parts.join("|"), all_allowlisted)
    }

    pub(crate) fn has_write_for(&self, input: ValueId, path: &NormalizedPath) -> bool {
        self.effects.iter().rev().take(16).any(|e| match &e.kind {
            EffectKind::Write { input: i, path: p } => *i == input && p.full == path.full,
            _ => false,
        })
    }

    pub(crate) fn add_effect(&mut self, kind: EffectKind, obf: Vec<ObfuscationKind>) -> EffectId {
        let id = self.effects.len();
        let mut parents: Vec<EffectId> = Vec::new();
        for o in &obf {
            self.record_obfuscation(*o);
        }
        let mut hit_cap = false;
        match &kind {
            EffectKind::Fetch { source, output, .. } => {
                let is_allow = source.is_allowlisted();
                if self.record_value_producer(*output, id, is_allow) {
                    hit_cap = true;
                }
                self.record_fetch_source_url(source);
            }
            EffectKind::Decode { input, output, .. } => {
                if self.record_value_producer(*output, id, false) {
                    hit_cap = true;
                }
                if let Some(inp) = input
                    && let Some(prods) = self.value_producers.get(inp)
                {
                    for &prod in prods {
                        if !parents.contains(&prod) {
                            parents.push(prod);
                        }
                    }
                }
            }
            EffectKind::Write { input, path } => {
                if let Some(prods) = self.value_producers.get(input) {
                    for &prod in prods {
                        if !parents.contains(&prod) {
                            parents.push(prod);
                        }
                    }
                }
                let (source_sig, is_allowlisted_only) = self.write_source_signature(*input);
                let entry = self
                    .written_by_basename
                    .entry(path.basename.clone())
                    .or_default();
                if let Some(existing) = entry
                    .iter_mut()
                    .find(|w| w.path.full == path.full && w.source_sig == source_sig)
                {
                    existing.effect_id = id;
                } else if entry.len() < MAX_WRITTEN_PER_BASENAME {
                    entry.push(WrittenEntry {
                        path: path.clone(),
                        effect_id: id,
                        source_sig,
                        is_allowlisted_only,
                    });
                } else {
                    hit_cap = true;
                    // Never let allowlisted decoy writes evict or block an untrusted write.
                    if !is_allowlisted_only
                        && let Some(pos) = entry.iter().position(|w| w.is_allowlisted_only)
                    {
                        entry[pos] = WrittenEntry {
                            path: path.clone(),
                            effect_id: id,
                            source_sig,
                            is_allowlisted_only,
                        };
                    }
                }
            }
            EffectKind::Run { target, .. } => match target {
                ExecTarget::Value(val) => {
                    if let Some(prods) = self.value_producers.get(val) {
                        for &prod in prods {
                            if !parents.contains(&prod) {
                                parents.push(prod);
                            }
                        }
                    }
                }
                ExecTarget::Path(path) => {
                    if let Some(candidates) = self.written_by_basename.get(&path.basename) {
                        for w in candidates {
                            if w.path.matches(path) && !parents.contains(&w.effect_id) {
                                parents.push(w.effect_id);
                            }
                        }
                    }
                }
                ExecTarget::DirectRemote(src) => {
                    self.record_fetch_source_url(src);
                }
                ExecTarget::UndecodedBlob => {}
            },
            EffectKind::ReadSecret { output, .. } => {
                if self.record_value_producer(*output, id, false) {
                    hit_cap = true;
                }
            }
            EffectKind::Send { input, destination } => {
                if let Some(inp) = input
                    && let Some(prods) = self.value_producers.get(inp)
                {
                    for &prod in prods {
                        if !parents.contains(&prod) {
                            parents.push(prod);
                        }
                    }
                }
                if let FetchSource::Url(u) = destination {
                    self.record_url(u.clone());
                }
            }
            EffectKind::Weaken { .. } | EffectKind::Hide { .. } => {}
        }
        if hit_cap {
            self.record_uncertainty(Uncertainty::EvalBudgetExceeded);
        }
        self.effects.push(Effect {
            kind,
            obfuscations: obf,
        });
        self.incoming.push(parents);
        id
    }

    pub(crate) fn has_written_path(&self, path: &NormalizedPath) -> bool {
        self.written_by_basename
            .get(&path.basename)
            .is_some_and(|list| list.iter().any(|w| w.path.matches(path)))
    }

    pub(crate) fn record_fetch_source_url(&mut self, source: &FetchSource) {
        match source {
            FetchSource::Url(u) => self.record_url(u.clone()),
            FetchSource::Finger { host } => {
                let norm = format!("finger://{host}");
                self.record_url(ExtractedUrl {
                    raw: norm.clone(),
                    defanged: crate::urls::defang_url(&norm),
                    normalized: norm,
                    host: host.clone(),
                    classification: UrlClassification::Untrusted,
                });
            }
            FetchSource::UncShare { host, raw } => {
                let norm = format!("smb://{host}");
                self.record_url(ExtractedUrl {
                    raw: raw.clone(),
                    defanged: crate::urls::defang_url(&norm),
                    normalized: norm,
                    host: host.clone(),
                    classification: UrlClassification::Untrusted,
                });
            }
            FetchSource::RawSocket { host, port }
                if host != "dynamic-url" && host != "unverified-operand" =>
            {
                let norm = format!("tcp://{host}:{port}");
                self.record_url(ExtractedUrl {
                    raw: norm.clone(),
                    defanged: crate::urls::defang_url(&norm),
                    normalized: norm,
                    host: host.clone(),
                    classification: UrlClassification::Untrusted,
                });
            }
            FetchSource::DnsTxt { label } => {
                let norm = format!("dns://{label}");
                self.record_url(ExtractedUrl {
                    raw: norm.clone(),
                    defanged: crate::urls::defang_url(&norm),
                    normalized: norm,
                    host: label.clone(),
                    classification: UrlClassification::Untrusted,
                });
            }
            _ => {}
        }
    }

    /// Promote HTTPS URLs matching caller-configured `extra_allowlist` hostnames to `Allowlisted`.
    /// HTTP URLs are never promoted (preventing downgrade attacks even on allowlisted domains).
    pub(crate) fn apply_extra_allowlist(&mut self, domains: &[String]) {
        if domains.is_empty() {
            return;
        }
        let matches_extra = |u: &ExtractedUrl| -> bool {
            u.normalized.starts_with("https://")
                && domains.iter().any(|d| u.host.eq_ignore_ascii_case(d))
        };
        for u in &mut self.extracted_urls {
            if matches_extra(u) {
                u.classification = UrlClassification::Allowlisted;
            }
        }
        for eff in &mut self.effects {
            match &mut eff.kind {
                EffectKind::Fetch {
                    source: FetchSource::Url(u),
                    ..
                }
                | EffectKind::Run {
                    target: ExecTarget::DirectRemote(FetchSource::Url(u)),
                    ..
                } if matches_extra(u) => {
                    u.classification = UrlClassification::Allowlisted;
                }
                _ => {}
            }
        }
    }

    pub(crate) fn record_url(&mut self, url: ExtractedUrl) {
        if self.seen_urls.insert(url.normalized.clone()) {
            self.extracted_urls.push(url);
        }
    }

    pub(crate) fn record_obfuscation(&mut self, kind: ObfuscationKind) {
        if !self.obfuscations.contains(&kind) {
            self.obfuscations.push(kind);
        }
    }

    pub(crate) fn record_uncertainty(&mut self, u: Uncertainty) {
        if !self.uncertainties.contains(&u) {
            self.uncertainties.push(u);
        }
    }

    pub(crate) fn record_decoded_payload(&mut self, payload: String) {
        if !payload.is_empty() && !self.decoded_payloads.contains(&payload) {
            self.decoded_payloads.push(payload);
        }
    }

    pub(crate) fn incoming_edges(&self, target_effect: EffectId) -> &[EffectId] {
        self.incoming
            .get(target_effect)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Return all ancestor effects reachable backward through `DataLink`s from `target_effect`.
    pub(crate) fn upstream_effects(&self, target_effect: EffectId) -> Vec<EffectId> {
        let mut visited = HashSet::new();
        let mut stack = vec![target_effect];
        let mut ancestors = Vec::new();
        while let Some(curr) = stack.pop() {
            if let Some(parents) = self.incoming.get(curr) {
                for &from_eff in parents {
                    if visited.insert(from_eff) {
                        ancestors.push(from_eff);
                        stack.push(from_eff);
                    }
                }
            }
        }
        ancestors
    }

    /// True if any effect in `ids` (or the graph globally for document-level obfuscations) carries
    /// obfuscation evidence.
    pub(crate) fn chain_has_obfuscation(&self, chain_ids: &[EffectId]) -> bool {
        chain_ids
            .iter()
            .any(|&id| !self.effects[id].obfuscations.is_empty())
    }
}
