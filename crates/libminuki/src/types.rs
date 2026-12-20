use core::fmt;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Default maximum bytes accepted per inspection (64 KiB).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 65_536;
/// Default maximum bytes accepted in document mode (264 KiB).
///
/// A GitHub body may hold 65,536 characters of up to 4 UTF-8 bytes each (256 KiB), and the
/// shield prepends the title. A smaller limit lets padding push a payload out of view.
pub const DOCUMENT_MAX_INPUT_BYTES: usize = 270_336;
/// Hard ceiling for `InspectConfig::max_input_bytes` and `max_expanded_bytes` (512 KiB).
pub const HARD_MAX_INPUT_BYTES: usize = 524_288;
/// Default maximum static deobfuscation rounds.
pub const DEFAULT_MAX_ROUNDS: usize = 8;
/// Default maximum decoded Base64 payload size (16 KiB).
pub const DEFAULT_MAX_DECODED_B64_BYTES: usize = 16_384;
/// Default maximum expanded text buffer size during unfolding (128 KiB).
pub const DEFAULT_MAX_EXPANDED_BYTES: usize = 131_072;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Verdict {
    /// No linked malicious behavior or lure detected.
    Clean,
    /// Input hit a bound, parse limit, or unresolved dynamic target ("Couldn't tell").
    /// Never triggers automated moderation by itself.
    Uncertain,
    /// Unobfuscated untrusted download-and-execute, standalone tampering, or archive-password lure.
    Suspicious,
    /// Obfuscated/hidden/ClickFix-linked attack, credential exfiltration, or undecodable executed payload.
    Alarm,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Uncertain => "uncertain",
            Verdict::Suspicious => "suspicious",
            Verdict::Alarm => "alarm",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason why static analysis could not fully resolve an input ("Couldn't tell").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Uncertainty {
    InputTruncated,
    ParseTimeout { grammar: String },
    EvalBudgetExceeded,
    UndecodableEncodedPayload,
    UnresolvedDynamicTarget { interpreter: String },
    PossibleMissedLink,
}

impl Uncertainty {
    pub fn describe(&self) -> String {
        match self {
            Uncertainty::InputTruncated => "input exceeded maximum inspection size".to_string(),
            Uncertainty::ParseTimeout { grammar } => {
                format!("{grammar} parser hit time or complexity cap")
            }
            Uncertainty::EvalBudgetExceeded => {
                "static AST evaluator hit step or depth cap".to_string()
            }
            Uncertainty::UndecodableEncodedPayload => {
                "encoded payload fed into execution could not be decoded".to_string()
            }
            Uncertainty::UnresolvedDynamicTarget { interpreter } => {
                format!("dynamic target passed to {interpreter} could not be resolved statically")
            }
            Uncertainty::PossibleMissedLink => {
                "a single pipeline contains both a downloader and an interpreter, but no dataflow link was established (possible missed link)".to_string()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum RuleId {
    /// Obfuscated download-and-execute (Critical).
    R1,
    /// Encoded shell execution (Critical when malicious).
    R2,
    /// Unobfuscated download-and-execute from untrusted host (High).
    R3,
    /// ClickFix / Run-box social engineering lure framing.
    R4,
    /// Credential, wallet, or Defender/AMSI tampering primitives.
    R5,
}

impl RuleId {
    pub fn code(self) -> &'static str {
        match self {
            RuleId::R1 => "R1",
            RuleId::R2 => "R2",
            RuleId::R3 => "R3",
            RuleId::R4 => "R4",
            RuleId::R5 => "R5",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            RuleId::R1 => "Obfuscated download-and-execute",
            RuleId::R2 => "Encoded shell execution",
            RuleId::R3 => "Unobfuscated download-and-execute from untrusted host",
            RuleId::R4 => "ClickFix / Run-box lure framing",
            RuleId::R5 => "Credential, wallet, or security-tampering primitive",
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum ObfuscationKind {
    BidiOverride,
    InvisibleUnicode,
    Homoglyph,
    FullwidthAscii,
    BacktickEscape,
    CaretEscape,
    QuoteOrBackslashSplit,
    AnsiCQuote,
    FormatOperator,
    StringConcat,
    CharCodeJoin,
    StringReplace,
    StringReverse,
    VariableFold,
    EnvVarSlice,
    Base64Decode,
    EncodedCommand,
    IfsSplit,
    BraceExpansion,
    GlobbedBinary,
    DynamicLookup,
    GzipDecompress,
}

impl ObfuscationKind {
    pub fn label(self) -> &'static str {
        match self {
            ObfuscationKind::BidiOverride => "Unicode bidirectional override",
            ObfuscationKind::InvisibleUnicode => "invisible zero-width Unicode characters",
            ObfuscationKind::Homoglyph => "Cyrillic/Greek homoglyph spoofing",
            ObfuscationKind::FullwidthAscii => "fullwidth Unicode characters",
            ObfuscationKind::BacktickEscape => "PowerShell backtick evasion",
            ObfuscationKind::CaretEscape => "Windows cmd caret escaping",
            ObfuscationKind::QuoteOrBackslashSplit => "shell quote/backslash command splitting",
            ObfuscationKind::AnsiCQuote => "ANSI-C / hex-octal character encoding",
            ObfuscationKind::FormatOperator => "PowerShell -f format string obfuscation",
            ObfuscationKind::StringConcat => "string concatenation assembly",
            ObfuscationKind::CharCodeJoin => "character-code array assembly",
            ObfuscationKind::StringReplace => "dynamic string replacement",
            ObfuscationKind::StringReverse => "reversed string payload",
            ObfuscationKind::VariableFold => "variable-split command assembly",
            ObfuscationKind::EnvVarSlice => "cmd environment-variable slicing",
            ObfuscationKind::Base64Decode => "Base64-encoded payload",
            ObfuscationKind::EncodedCommand => "PowerShell -EncodedCommand",
            ObfuscationKind::IfsSplit => "POSIX $IFS separator obfuscation",
            ObfuscationKind::BraceExpansion => "Bash brace-expansion command obfuscation",
            ObfuscationKind::GlobbedBinary => "globbed executable path evasion",
            ObfuscationKind::DynamicLookup => "dynamic command/alias lookup evasion",
            ObfuscationKind::GzipDecompress => "compressed payload stream decompression",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum UrlClassification {
    Allowlisted,
    RawIp,
    UrlShortener,
    PasteOrRawHost,
    WebhookSink,
    Untrusted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ExtractedUrl {
    pub raw: String,
    pub normalized: String,
    pub host: String,
    pub defanged: String,
    pub classification: UrlClassification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Finding {
    pub rule: RuleId,
    pub severity: Severity,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct InspectConfig {
    pub max_input_bytes: usize,
    pub max_rounds: usize,
    pub max_decoded_b64_bytes: usize,
    pub max_expanded_bytes: usize,
    pub document_mode: bool,
    /// Optional caller-configured HTTPS installer hostnames (e.g. `mytool.dev`) treated as
    /// allowlisted when fetched over HTTPS without obfuscation. HTTP downgrades are never allowed.
    #[cfg_attr(feature = "serde", serde(default))]
    pub extra_allowlist: Vec<String>,
}

impl Default for InspectConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_rounds: DEFAULT_MAX_ROUNDS,
            max_decoded_b64_bytes: DEFAULT_MAX_DECODED_B64_BYTES,
            max_expanded_bytes: DEFAULT_MAX_EXPANDED_BYTES,
            document_mode: false,
            extra_allowlist: Vec::new(),
        }
    }
}

impl InspectConfig {
    pub fn document() -> Self {
        Self {
            document_mode: true,
            max_input_bytes: DOCUMENT_MAX_INPUT_BYTES,
            max_expanded_bytes: 2 * DEFAULT_MAX_EXPANDED_BYTES + DEFAULT_MAX_INPUT_BYTES,
            ..Self::default()
        }
    }

    pub(crate) fn clamped(&self) -> Self {
        let extra_allowlist = self
            .extra_allowlist
            .iter()
            .take(128)
            .map(|d| {
                // Preserve optional path prefix (e.g. `raw.githubusercontent.com/acme/tool`
                // or `https://github.com/acme/tool/releases`) so allowing one repo never trusts
                // the whole host (MR-39).
                let stripped = d
                    .trim()
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split(['?', '#'])
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('/');
                if let Some((host, path)) = stripped.split_once('/') {
                    let clean_host = host.trim_end_matches('.').to_ascii_lowercase();
                    let clean_path = path.trim_matches('/');
                    if clean_path.is_empty() {
                        clean_host
                    } else {
                        format!("{clean_host}/{}", clean_path.to_ascii_lowercase())
                    }
                } else {
                    stripped.trim_end_matches('.').to_ascii_lowercase()
                }
            })
            .filter(|d| {
                let host = d.split('/').next().unwrap_or("");
                !host.is_empty() && host.contains('.') && !d.contains(char::is_whitespace)
            })
            .collect();
        Self {
            max_input_bytes: self.max_input_bytes.clamp(64, HARD_MAX_INPUT_BYTES),
            max_rounds: self.max_rounds.clamp(1, 16),
            max_decoded_b64_bytes: self.max_decoded_b64_bytes.clamp(64, 65_536),
            max_expanded_bytes: self.max_expanded_bytes.clamp(256, HARD_MAX_INPUT_BYTES),
            document_mode: self.document_mode,
            extra_allowlist,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Report {
    pub verdict: Verdict,
    pub severity: Severity,
    pub summary: String,
    pub original: String,
    pub deobfuscated: String,
    pub decoded_payloads: Vec<String>,
    pub extracted_urls: Vec<ExtractedUrl>,
    pub obfuscations: Vec<ObfuscationKind>,
    pub findings: Vec<Finding>,
    pub uncertainties: Vec<Uncertainty>,
    pub rounds: usize,
    /// True when part of the input was not inspected. Verdict is then at least `Uncertain`.
    pub truncated: bool,
}

impl Report {
    /// Returns true if the report meets or exceeds the given severity threshold.
    pub fn is_at_least(&self, min: Severity) -> bool {
        self.severity >= min
    }

    /// Returns true if the given rule triggered.
    pub fn has_rule(&self, rule: RuleId) -> bool {
        self.findings.iter().any(|f| f.rule == rule)
    }

    /// Returns true if the given obfuscation kind was recorded.
    pub fn has_obfuscation(&self, kind: ObfuscationKind) -> bool {
        self.obfuscations.contains(&kind)
    }
}
