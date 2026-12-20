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

/// Canonicalized local file path key for matching `Write(path)` -> `Run(path)` across lines
/// and code blocks (`./setup.sh`, `/tmp/setup.sh`, `$env:TEMP\setup.ps1`, `~/setup.sh`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NormalizedPath {
    /// Lowercased basename (`setup.sh`, `a.exe`).
    pub basename: String,
    /// Optional explicit directory prefix (`"/tmp"`, `"scripts"`, `"~"`, `"$temp"`).
    /// `None` for bare relative names (`setup.sh`, `./setup.sh`).
    pub dir: Option<String>,
    /// Lowercased full normalized path when available.
    pub full: String,
}

impl NormalizedPath {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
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
        let cleaned = trimmed.replace('\\', "/");
        let without_dot = cleaned.strip_prefix("./").unwrap_or(&cleaned);
        let full = without_dot.to_ascii_lowercase();
        let (raw_dir, basename) = match full.rsplit_once('/') {
            Some((d, b)) => (Some(d), b.to_string()),
            None => (None, full.clone()),
        };
        if basename.is_empty() || basename == "." || basename == ".." {
            return None;
        }
        let dir = raw_dir.and_then(|d| {
            let trimmed_d = d.trim_end_matches('/');
            if trimmed_d.is_empty() && d.starts_with('/') {
                return Some("/".to_string());
            }
            if trimmed_d.is_empty() || trimmed_d == "." {
                return None;
            }
            // Canonicalize equivalent home / temp variable directory prefixes
            let canonical = if matches!(trimmed_d, "~" | "$home" | "${home}") {
                "~".to_string()
            } else if matches!(
                trimmed_d,
                "$env:temp" | "$env:tmp" | "%temp%" | "%tmp%" | "$tmpdir" | "${tmpdir}"
            ) {
                "$temp".to_string()
            } else {
                trimmed_d.to_string()
            };
            Some(canonical)
        });
        let canonical_full = match &dir {
            Some(d) if d == "/" => format!("/{basename}"),
            Some(d) => format!("{d}/{basename}"),
            None => basename.clone(),
        };
        Some(Self {
            basename,
            dir,
            full: canonical_full,
        })
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        if self.basename != other.basename {
            return false;
        }
        match (&self.dir, &other.dir) {
            (Some(a), Some(b)) => a == b,
            // If either side is a bare filename (`x.sh`, `./x.sh`), allow matching against a
            // write or exec that specified a folder (e.g. `-OutFile $env:TEMP\x.sh` + `bash x.sh`
            // or `-o /usr/local/bin/x` + `x`), while conflicting explicit folders (`/tmp/build.sh`
            // vs `scripts/build.sh`) never match!
            _ => true,
        }
    }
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

/// Complete behavioral model of one inspected command or document.
#[derive(Debug, Clone, Default)]
pub(crate) struct BehaviorGraph {
    pub effects: Vec<Effect>,
    /// Incoming dataflow edges indexed by `to_effect` (`O(1)` lookup, prevents `O(n^4)` blowups).
    incoming: Vec<Vec<EffectId>>,
    pub extracted_urls: Vec<ExtractedUrl>,
    pub decoded_payloads: Vec<String>,
    pub obfuscations: Vec<ObfuscationKind>,
    pub uncertainties: Vec<Uncertainty>,
    pub unfolded_snippets: Vec<String>,
    /// Tracks which effect produced each `ValueId`.
    value_producers: HashMap<ValueId, EffectId>,
    /// Latest `Write` effect(s) indexed by basename (overwrites duplicate `full` paths in place).
    written_by_basename: HashMap<String, Vec<(NormalizedPath, EffectId)>>,
    next_value_id: ValueId,
}

impl BehaviorGraph {
    pub(crate) fn alloc_value(&mut self) -> ValueId {
        let id = self.next_value_id;
        self.next_value_id = self.next_value_id.saturating_add(1);
        id
    }

    pub(crate) fn add_effect(&mut self, kind: EffectKind, obf: Vec<ObfuscationKind>) -> EffectId {
        let id = self.effects.len();
        let mut parents: Vec<EffectId> = Vec::new();
        for o in &obf {
            self.record_obfuscation(*o);
        }
        match &kind {
            EffectKind::Fetch { source, output, .. } => {
                self.value_producers.insert(*output, id);
                self.record_fetch_source_url(source);
            }
            EffectKind::Decode { input, output, .. } => {
                self.value_producers.insert(*output, id);
                if let Some(inp) = input
                    && let Some(&prod) = self.value_producers.get(inp)
                {
                    parents.push(prod);
                }
            }
            EffectKind::Write { input, path } => {
                if let Some(&prod) = self.value_producers.get(input) {
                    parents.push(prod);
                }
                let entry = self
                    .written_by_basename
                    .entry(path.basename.clone())
                    .or_default();
                if let Some(existing) = entry.iter_mut().find(|(wp, _)| wp.full == path.full) {
                    existing.1 = id;
                } else if entry.len() < 8 {
                    entry.push((path.clone(), id));
                }
            }
            EffectKind::Run { target, .. } => match target {
                ExecTarget::Value(val) => {
                    if let Some(&prod) = self.value_producers.get(val) {
                        parents.push(prod);
                    }
                }
                ExecTarget::Path(path) => {
                    if let Some(candidates) = self.written_by_basename.get(&path.basename) {
                        for (wp, wid) in candidates {
                            if wp.matches(path) && !parents.contains(wid) {
                                parents.push(*wid);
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
                self.value_producers.insert(*output, id);
            }
            EffectKind::Send { input, destination } => {
                if let Some(inp) = input
                    && let Some(&prod) = self.value_producers.get(inp)
                {
                    parents.push(prod);
                }
                if let FetchSource::Url(u) = destination {
                    self.record_url(u.clone());
                }
            }
            EffectKind::Weaken { .. } | EffectKind::Hide { .. } => {}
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
            .is_some_and(|list| list.iter().any(|(wp, _)| wp.matches(path)))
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

    pub(crate) fn record_url(&mut self, url: ExtractedUrl) {
        if !self
            .extracted_urls
            .iter()
            .any(|u| u.normalized == url.normalized)
        {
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
