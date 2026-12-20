//! Stages 3 & 4: Bounded AST static evaluation and lowering into [`BehaviorGraph`].
//!
//! All grammar front-ends (Bash, PowerShell, `cmd.exe`, and optional JavaScript) lower their
//! evaluated commands into one shared [`lower_simple_command`] recognizer so wrapper peeling,
//! download/exec/write/decode/secret/tamper semantics, and dataflow linking live in ONE place.

pub(crate) mod bash;
pub(crate) mod cmd;
#[cfg(feature = "js")]
pub(crate) mod js;
pub(crate) mod powershell;

use std::collections::HashMap;
use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder};

use crate::base64::{decode_utf8_base64, decode_utf16le_base64};
use crate::credentials::credential_access_hits;
use crate::display::DisplaySegment;
use crate::ir::{
    BehaviorGraph, EffectKind, ExecTarget, FetchSource, NormalizedPath, ValueId,
};
use crate::parse::{Grammar, ParsedSnippet, choose_grammars, parse_with_grammar};
use crate::types::{ObfuscationKind, Uncertainty, UrlClassification};
use crate::urls::extract_urls;

/// Hard caps on static AST evaluation to prevent DoS / infinite loops / zip bombs.
pub(crate) const MAX_RECURSION_DEPTH: usize = 6;
pub(crate) const MAX_AST_DEPTH: usize = 48;
pub(crate) const MAX_EVAL_STEPS: usize = 20_000;
pub(crate) const MAX_DOC_TOTAL_STEPS: usize = 100_000;
pub(crate) const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024;
pub(crate) const MAX_ENV_VARS: usize = 1_024;

/// A statically evaluated value with optional dataflow producer and obfuscation provenance.
#[derive(Debug, Clone, Default)]
pub(crate) struct EvalVal {
    pub text: Option<String>,
    pub value_id: Option<ValueId>,
    pub obfuscations: Vec<ObfuscationKind>,
}

impl EvalVal {
    pub(crate) fn literal(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            value_id: None,
            obfuscations: Vec::new(),
        }
    }

    pub(crate) fn dynamic(value_id: Option<ValueId>) -> Self {
        Self {
            text: None,
            value_id,
            obfuscations: Vec::new(),
        }
    }

    pub(crate) fn push_obf(&mut self, kind: ObfuscationKind) {
        if !self.obfuscations.contains(&kind) {
            self.obfuscations.push(kind);
        }
    }
}

/// Shared evaluation environment across a document or script.
#[derive(Debug, Default)]
pub(crate) struct EvalEnv {
    pub vars: HashMap<String, EvalVal>,
    /// PowerShell `sal`/`Set-Alias` remappings (`alias -> target`).
    pub aliases: HashMap<String, String>,
    /// File-descriptor producers (e.g. `exec 3<>/dev/tcp/host/port` -> `FD 3`).
    pub fd_values: HashMap<u8, ValueId>,
    /// Obfuscation context inherited from an outer decoded/unwrapped layer (e.g. `base64 -d | sh`, `-enc`).
    pub inherited_obf: Vec<ObfuscationKind>,
    /// Piped stdin inherited by an inner command wrapped in `sh -c sh` / `bash -c 'bash -s'`.
    pub inherited_stdin: Option<(ValueId, Option<String>)>,
    /// Current working directory tracked across `cd` / `Set-Location` / `pushd`.
    pub cwd: Option<String>,
    /// True once any `cd` / `pushd` / `popd` / `Set-Location` has been seen in the script.
    pub saw_cd: bool,
    /// Decoded literal payload text written to a local file (`echo <b64> | base64 -d > a; sh a`),
    /// keyed by `path.full`.
    pub written_texts: HashMap<String, (String, Vec<ObfuscationKind>)>,
    /// Caller-configured extra HTTPS installer allowlist entries (applied during lowering so
    /// built-in evasion/extra-operand checks run identically on user-allowed domains — MR-40).
    pub extra_allowlist: Vec<String>,
    pub steps: usize,
    pub total_steps: usize,
    pub depth: usize,
    pub ast_depth: usize,
}

impl EvalEnv {
    pub(crate) fn reset_segment_budget(&mut self) {
        self.steps = 0;
    }
    pub(crate) fn parse_path(&self, raw: &str) -> Option<NormalizedPath> {
        NormalizedPath::parse_with_cwd(raw, self.cwd.as_deref(), self.saw_cd)
    }

    pub(crate) fn apply_cd(&mut self, target: Option<&str>) {
        self.saw_cd = true;
        let Some(raw) = target else {
            self.cwd = None;
            return;
        };
        let t = raw
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
            .replace('\\', "/")
            .to_ascii_lowercase();
        if t.is_empty() || t == "-" || t.starts_with(['~', '$', '%']) {
            self.cwd = None;
            return;
        }
        let is_abs = t.starts_with('/')
            || (t.len() >= 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':');
        let combined = if is_abs {
            t
        } else if let Some(ref cur) = self.cwd {
            format!("{}/{}", cur.trim_end_matches('/'), t)
        } else {
            self.cwd = None;
            return;
        };
        let mut segs: Vec<&str> = Vec::new();
        for seg in combined.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                segs.pop();
            } else {
                segs.push(seg);
            }
        }
        if combined.starts_with('/') {
            self.cwd = Some(format!("/{}", segs.join("/")));
        } else if !segs.is_empty() {
            self.cwd = Some(segs.join("/"));
        } else {
            self.cwd = None;
        }
    }
    pub(crate) fn tick(&mut self, graph: &mut BehaviorGraph) -> bool {
        self.steps += 1;
        self.total_steps += 1;
        if self.steps > MAX_EVAL_STEPS || self.total_steps > MAX_DOC_TOTAL_STEPS {
            graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
            return false;
        }
        true
    }

    pub(crate) fn enter_ast(&mut self, graph: &mut BehaviorGraph) -> bool {
        if self.ast_depth >= MAX_AST_DEPTH {
            graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
            return false;
        }
        self.ast_depth += 1;
        true
    }

    pub(crate) fn leave_ast(&mut self) {
        self.ast_depth = self.ast_depth.saturating_sub(1);
    }

    pub(crate) fn set_var(&mut self, name: &str, val: EvalVal, graph: &mut BehaviorGraph) {
        let key = name
            .trim_start_matches('$')
            .trim_matches(|c| c == '{' || c == '}')
            .to_ascii_lowercase();
        if key.is_empty() || key.len() > 64 {
            return;
        }
        if let Some(ref t) = val.text
            && t.len() > 16_384
        {
            graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
            return;
        }
        if self.vars.len() < MAX_ENV_VARS || self.vars.contains_key(&key) {
            self.vars.insert(key, val);
        } else {
            graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
        }
    }

    pub(crate) fn get_var(&self, name: &str) -> Option<&EvalVal> {
        let key = name
            .trim_start_matches('$')
            .trim_matches(|c| c == '{' || c == '}')
            .to_ascii_lowercase();
        self.vars.get(&key)
    }
}

/// Lower one [`DisplaySegment`] into the shared [`BehaviorGraph`].
pub(crate) fn lower_segment(
    seg: &DisplaySegment,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) {
    // MR-31/MR-10: Give each code block its own step budget while bounding total document work.
    env.reset_segment_budget();
    let stripped = strip_prompt_and_label(&seg.text);
    if stripped.is_empty() {
        return;
    }
    let grammars = choose_grammars(stripped, seg.lang_hint);
    for grammar in grammars {
        lower_text_with_grammar(stripped, grammar, env, graph);
    }
}

/// Parse and lower arbitrary command text using auto-detected grammar(s) (`choose_grammars`).
pub(crate) fn lower_text_auto(text: &str, env: &mut EvalEnv, graph: &mut BehaviorGraph) {
    let trimmed = strip_prompt_and_label(text);
    if trimmed.is_empty() {
        return;
    }
    for g in choose_grammars(trimmed, crate::display::LangHint::Unknown) {
        lower_text_with_grammar(trimmed, g, env, graph);
    }
}

/// Parse and lower arbitrary command text using a specific grammar (also used recursively
/// for unwrapped `bash -c "..."`, `powershell -enc ...`, `base64 -d | sh`, etc.).
pub(crate) fn lower_text_with_grammar(
    text: &str,
    grammar: Grammar,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) {
    if env.depth >= MAX_RECURSION_DEPTH {
        graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
        return;
    }
    if !env.tick(graph) {
        return;
    }
    let trimmed = strip_prompt_and_label(text);
    if trimmed.is_empty() {
        return;
    }
    env.depth += 1;
    match grammar {
        Grammar::Bash => bash::lower_bash_text(trimmed, env, graph),
        Grammar::PowerShell => {
            match parse_with_grammar(trimmed, Grammar::PowerShell) {
                ParsedSnippet::TreeSitter {
                    tree, truncated, ..
                } => {
                    if truncated {
                        graph.record_uncertainty(Uncertainty::InputTruncated);
                    }
                    powershell::lower_ps_tree(trimmed, &tree, env, graph);
                }
                ParsedSnippet::TimedOut => {
                    graph.record_uncertainty(Uncertainty::ParseTimeout {
                        grammar: "powershell".into(),
                    });
                }
                ParsedSnippet::Cmd { .. } => {}
            }
        }
        Grammar::Cmd => {
            match parse_with_grammar(trimmed, Grammar::Cmd) {
                ParsedSnippet::Cmd { script, truncated } => {
                    if truncated {
                        graph.record_uncertainty(Uncertainty::InputTruncated);
                    }
                    cmd::lower_cmd_script(&script, env, graph);
                }
                _ => {}
            }
        }
        #[cfg(feature = "js")]
        Grammar::JavaScript => {
            match parse_with_grammar(trimmed, Grammar::JavaScript) {
                ParsedSnippet::TreeSitter {
                    tree, truncated, ..
                } => {
                    if truncated {
                        graph.record_uncertainty(Uncertainty::InputTruncated);
                    }
                    js::lower_js_tree(trimmed, &tree, env, graph);
                }
                ParsedSnippet::TimedOut => {
                    graph.record_uncertainty(Uncertainty::ParseTimeout {
                        grammar: "javascript".into(),
                    });
                }
                ParsedSnippet::Cmd { .. } => {}
            }
        }
    }
    env.depth -= 1;
}

/// Strip interactive prompts (`$ `, `user@host:~$ `, `PS C:\> `) and short imperative labels
/// (`Run: `, `Fix: `, `Step 1: `) before parsing.
pub(crate) fn strip_prompt_and_label(mut s: &str) -> &str {
    loop {
        let prev = s;
        s = crate::display::strip_markdown_line_prefix(s);
        // Root shell prompt `# <cmd>` (only when followed by a plausible command/shell token)
        if let Some(rest) = s.strip_prefix("# ") {
            let first = rest.split_whitespace().next().unwrap_or("");
            if looks_like_shell_or_lolbin(first) || first.starts_with('&') || first.starts_with('(') {
                s = rest.trim_start();
                continue;
            }
        }
        if let Some((label, rest)) = s.split_once(':')
            && rest.starts_with(char::is_whitespace)
            && label.len() <= 24
            && !label.contains('/')
            && !label.contains('\\')
            && !label.contains('.')
            && !label.contains('=')
            && !label.eq_ignore_ascii_case("http")
            && !label.eq_ignore_ascii_case("https")
            && !label.eq_ignore_ascii_case("javascript")
            && !label.eq_ignore_ascii_case("vbscript")
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-'))
            && !is_known_command_word(&label.trim().to_ascii_lowercase())
        {
            let trimmed_rest = rest.trim();
            if !trimmed_rest.is_empty() {
                s = trimmed_rest;
            }
        }
        if s == prev {
            break;
        }
    }
    s
}

fn is_known_command_word(w: &str) -> bool {
    matches!(
        w,
        "curl" | "wget" | "sh" | "bash" | "zsh" | "irm" | "iwr" | "iex" | "cmd" | "powershell"
            | "pwsh" | "mshta" | "certutil" | "bitsadmin" | "msiexec" | "regsvr32" | "rundll32"
            | "python" | "python3" | "perl" | "ruby" | "php" | "node" | "echo" | "printf"
    )
}

/// A single evaluated simple command ready for unified lowering into [`BehaviorGraph`].
#[derive(Debug, Clone)]
pub(crate) struct SimpleCmd {
    pub name: String,
    pub args: Vec<EvalVal>,
    pub stdin_val: Option<ValueId>,
    /// Literal stdin text when known (e.g. `echo <b64> | base64 -d`).
    pub stdin_text: Option<String>,
    /// Output redirect target (`> file`, `>> file`).
    pub redirect_out: Option<String>,
    /// Input redirect target (`< file` or `<&fd`).
    pub redirect_in: Option<String>,
    /// Obfuscation signals observed while assembling this command's name/args.
    pub obfuscations: Vec<ObfuscationKind>,
    /// True if this command is invoked via PowerShell call operator `&(...)` / `. (...)`.
    pub ps_call_operator: bool,
    /// True if stdout is piped into a downstream command in the same pipeline.
    pub piped_out: bool,
}

/// Unified command-to-effect lowerer shared across Bash, PowerShell, `cmd.exe`, and JS.
/// Returns `(Option<ValueId>, Option<String>)` = output value ID + known literal output text
/// to pass down a pipeline (`|`), command substitution (`$(...)`), or variable assignment.
pub(crate) fn lower_simple_command(
    mut cmd: SimpleCmd,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> (Option<ValueId>, Option<String>) {
    if !env.tick(graph) || !env.enter_ast(graph) {
        return (None, None);
    }
    // MR-28/MR-32: Offer outer piped stdin to every command inside `sh -c '...'`, `( ... )`,
    // `{ ...; }`, or `while ...` (do NOT consume it on the first non-reading command like `cd` or `true`).
    if cmd.stdin_val.is_none()
        && let Some((vid, txt)) = env.inherited_stdin.clone()
    {
        cmd.stdin_val = Some(vid);
        if cmd.stdin_text.is_none() {
            cmd.stdin_text = txt;
        }
    }
    let redirect_out = cmd.redirect_out.clone();
    let cmd_obf = cmd.obfuscations.clone();
    let (out_val, out_text) = lower_simple_command_inner(cmd, env, graph);
    // MR-25: Handle output redirection (`> a`, `>> a`) uniformly in one place whenever ANY
    // command (`cat`, `gunzip`, `rev`, `xxd`, `base64 -d`, `tr`, `sed`, `curl`, etc.) returns
    // a tracked `ValueId`, so early returns can never drop the file-write link.
    if let (Some(vid), Some(redir)) = (out_val, redirect_out.as_deref())
        && let Some(path) = env.parse_path(redir)
    {
        if !graph.has_write_for(vid, &path) {
            graph.add_effect(EffectKind::Write { input: vid, path: path.clone() }, cmd_obf.clone());
        }
        if let Some(ref txt) = out_text
            && !txt.trim().is_empty()
            && env.written_texts.len() < MAX_ENV_VARS
        {
            env.written_texts
                .insert(path.full.clone(), (txt.clone(), cmd_obf));
        }
    }
    env.leave_ast();
    (out_val, out_text)
}

fn lower_simple_command_inner(
    mut cmd: SimpleCmd,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> (Option<ValueId>, Option<String>) {

    // Resolve any PowerShell `sal` alias mapping on the command name
    let name_lower = cmd.name.to_ascii_lowercase();
    if let Some(mapped) = env.aliases.get(&name_lower).cloned() {
        cmd.name = mapped;
    }

    // Build flat token list (name + string args) for uniform wrapper peeling & flag parsing.
    let mut raw_tokens: Vec<String> = Vec::with_capacity(cmd.args.len() + 1);
    raw_tokens.push(cmd.name.clone());
    for a in &cmd.args {
        raw_tokens.push(a.text.clone().unwrap_or_default());
    }

    // Collect any upstream ValueIds passed directly as arguments (`iex (irm ...)`, `eval $(curl ...)`)
    let arg_value_ids: Vec<ValueId> = cmd.args.iter().filter_map(|a| a.value_id).collect();
    let mut obf = cmd.obfuscations.clone();
    for &o in &env.inherited_obf {
        if !obf.contains(&o) {
            obf.push(o);
        }
    }
    for a in &cmd.args {
        for o in &a.obfuscations {
            if !obf.contains(o) {
                obf.push(*o);
            }
        }
    }
    if !obf.is_empty() && !raw_tokens.is_empty() {
        let unfolded_line = raw_tokens.join(" ");
        if !unfolded_line.is_empty() && !graph.unfolded_snippets.contains(&unfolded_line) {
            graph.unfolded_snippets.push(unfolded_line);
        }
    }

    // 1. Peel transparent command wrappers (`sudo`, `env`, `timeout`, `nohup`, `wsl`, `su -c`,
    //    `bash -lc`, `cmd /c`, `powershell -c`/`-enc`, `conhost --headless`, `start /min`).
    if let Some(unwrapped) = try_peel_wrapper(&raw_tokens, &cmd, &obf, env, graph) {
        return unwrapped;
    }

    let base = command_base_name(&raw_tokens[0]);
    let arg_strs: Vec<&str> = raw_tokens[1..].iter().map(String::as_str).collect();
    let joined_cmd = raw_tokens.join(" ");
    let joined_lower = joined_cmd.to_ascii_lowercase();

    // Check for package-manager / lookup invocations that name tools as inert data (`apt install curl`)
    if is_inert_package_or_lookup(&base, &arg_strs) {
        return (None, None);
    }

    // Record stealth hiding flags on the command itself
    detect_stealth_flags(&base, &arg_strs, &joined_lower, &obf, graph);

    // Check R5: Defender / AMSI / Gatekeeper tampering
    detect_weaken_effects(&base, &arg_strs, &joined_lower, &obf, graph);

    // Check R5: Credential access + exfiltration (include stdin redirect target e.g. `ssh host < ~/.ssh/id_rsa`)
    let cred_text = match &cmd.redirect_in {
        Some(rin) => format!("{joined_lower} < {}", rin.to_ascii_lowercase()),
        None => joined_lower.clone(),
    };
    let secret_val = detect_credential_effects(&base, &cred_text, &obf, graph);

    // If the command explicitly invokes a path that matches a previously downloaded file in
    // the graph (e.g. `curl -so gc.exe ... && ./gc.exe`), execute it directly rather than
    // letting a builtin name like `gc` / `cat` / `sl` / `echo` shadow the downloaded binary!
    if (cmd.name.contains('/') || cmd.name.contains('\\'))
        && let Some(path) = env.parse_path(&cmd.name)
        && !graph.all_written_values(&path).is_empty()
    {
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::Path(path),
                interpreter: "direct".into(),
            },
            obf,
        );
        return (None, None);
    }

    // Handle `echo` / `printf` producing literal text for downstream pipe decoders (`echo <b64> | base64 -d`)
    if matches!(base.as_str(), "echo" | "printf" | "write-output") && cmd.piped_out {
        let lit = extract_echo_payload(&base, &arg_strs);
        if let Some(payload_text) = lit {
            let vid = graph.alloc_value();
            return (Some(vid), Some(payload_text));
        }
    }

    // Track `cd` / `pushd` / `popd` / `Set-Location` so relative paths resolve cleanly (MR-23)
    if matches!(base.as_str(), "cd" | "pushd" | "set-location" | "sl" | "chdir") {
        let dir_arg = arg_strs.iter().copied().find(|a| !a.starts_with('-'));
        env.apply_cd(dir_arg);
        return (None, None);
    }
    if base == "popd" {
        env.apply_cd(None);
        return (None, None);
    }

    // MR-32: Handle `read [-r] [-p prompt] var` inside `curl ... | while read l; do eval "$l"; done`
    if base == "read" && cmd.stdin_val.is_some() {
        let mut target_vars: Vec<&str> = Vec::new();
        let mut ri = 0usize;
        while ri < arg_strs.len() {
            let a = arg_strs[ri];
            if a == "--" {
                target_vars.extend_from_slice(&arg_strs[ri + 1..]);
                break;
            }
            if a.starts_with('-') {
                if matches!(a, "-p" | "-d" | "-n" | "-N" | "-t" | "-u" | "-a") {
                    ri += 2;
                } else {
                    ri += 1;
                }
                continue;
            }
            target_vars.push(a);
            ri += 1;
        }
        if target_vars.is_empty() {
            target_vars.push("REPLY");
        }
        let val = EvalVal {
            text: cmd.stdin_text.clone(),
            value_id: cmd.stdin_val,
            obfuscations: obf.clone(),
        };
        for vname in target_vars {
            env.set_var(vname, val.clone(), graph);
        }
        return (None, None);
    }

    // Handle `cat <&3` reading from a tracked file descriptor, OR `cat x.sh | bash` / `cat x.sh > y.sh`
    // reading ALL previously downloaded writes to that file (MR-29 unified lookup)!
    if matches!(base.as_str(), "cat" | "type" | "get-content" | "gc") {
        if let Some(ref rin) = cmd.redirect_in
            && let Some(fd) = parse_fd_ref(rin)
            && let Some(&fd_val) = env.fd_values.get(&fd)
        {
            return (Some(fd_val), None);
        }
        if cmd.piped_out || cmd.redirect_out.is_some() {
            let mut all_vals: Vec<ValueId> = Vec::new();
            for a in &arg_strs {
                if !a.starts_with('-')
                    && let Some(path) = env.parse_path(a)
                {
                    for v in graph.all_written_values(&path) {
                        if !all_vals.contains(&v) {
                            all_vals.push(v);
                        }
                    }
                }
            }
            if let Some(merged) = graph.merge_values(&all_vals) {
                return (Some(merged), None);
            }
        }
        return (cmd.stdin_val, cmd.stdin_text);
    }

    // Handle `tee <file>` passing stdin through AND writing to `<file>`
    if base == "tee" {
        if let Some(in_val) = cmd.stdin_val {
            for a in &arg_strs {
                if !a.starts_with('-')
                    && let Some(p) = env.parse_path(a)
                {
                    graph.add_effect(EffectKind::Write { input: in_val, path: p }, obf.clone());
                }
            }
            return (Some(in_val), cmd.stdin_text);
        }
        return (None, None);
    }

    // Handle `base64 -d`, `xxd -r -p`, `rev`, `gunzip` / `gzip -d` decoders
    if let Some(decoded_out) = try_lower_decoder(&base, &arg_strs, &cmd, &obf, env, graph) {
        return decoded_out;
    }

    // Handle `mv` / `cp` / `ln` / `install` / `Move-Item` propagating ALL written values (MR-29)
    // and handling directory targets (`mv /tmp/a /opt/`, `cp -t /opt /tmp/a`) (MR-30)!
    if matches!(
        base.as_str(),
        "mv" | "cp" | "ln" | "install" | "move" | "copy" | "ren" | "rename" | "move-item"
            | "copy-item" | "rename-item" | "mi" | "cpi" | "rni"
    ) {
        let mut target_dir: Option<&str> = None;
        let mut pos_args: Vec<&str> = Vec::new();
        let mut ai = 0usize;
        while ai < arg_strs.len() {
            let a = arg_strs[ai];
            if a == "--" {
                pos_args.extend_from_slice(&arg_strs[ai + 1..]);
                break;
            }
            if let Some(td) = a.strip_prefix("--target-directory=") {
                target_dir = Some(td);
                ai += 1;
                continue;
            }
            if a == "-t" || a == "--target-directory" {
                if let Some(dir) = arg_strs.get(ai + 1) {
                    target_dir = Some(dir);
                }
                ai += 2;
                continue;
            }
            if a.starts_with('-') {
                // Flags taking an argument (e.g. `install -m 755 src dst`)
                if matches!(a, "-m" | "-o" | "-g" | "-S" | "--mode" | "--owner" | "--group") {
                    ai += 2;
                    continue;
                }
                ai += 1;
                continue;
            }
            // Skip Windows `/Y`, `/F` flags on cmd file tools, while keeping Unix `/tmp/...` paths!
            if matches!(base.as_str(), "move" | "copy" | "ren" | "rename")
                && a.starts_with('/')
                && a.len() <= 3
            {
                ai += 1;
                continue;
            }
            pos_args.push(a);
            ai += 1;
        }

        if let Some(td) = target_dir {
            // `cp -t /opt /tmp/a` -> every positional arg is a source copied into `td/<basename>`
            for src_raw in &pos_args {
                if let Some(src_p) = env.parse_path(src_raw) {
                    let vals = graph.all_written_values(&src_p);
                    if !vals.is_empty() {
                        let joined = format!("{}/{}", td.trim_end_matches('/'), src_p.basename);
                        if let Some(dst_p) = env.parse_path(&joined) {
                            for v in vals {
                                graph.add_effect(
                                    EffectKind::Write {
                                        input: v,
                                        path: dst_p.clone(),
                                    },
                                    obf.clone(),
                                );
                            }
                        }
                    }
                }
            }
        } else if pos_args.len() >= 2 {
            let dst_raw = pos_args[pos_args.len() - 1];
            let srcs = &pos_args[..pos_args.len() - 1];
            let dst_is_explicit_dir = dst_raw.ends_with('/') || dst_raw.ends_with('\\') || srcs.len() > 1;
            for src_raw in srcs {
                if let Some(src_p) = env.parse_path(src_raw) {
                    let vals = graph.all_written_values(&src_p);
                    if vals.is_empty() {
                        continue;
                    }
                    let mut dst_paths: Vec<NormalizedPath> = Vec::new();
                    if dst_is_explicit_dir {
                        let joined = format!(
                            "{}/{}",
                            dst_raw.trim_end_matches(['/', '\\']),
                            src_p.basename
                        );
                        if let Some(p) = env.parse_path(&joined) {
                            dst_paths.push(p);
                        }
                    } else {
                        if let Some(p) = env.parse_path(dst_raw) {
                            dst_paths.push(p);
                        }
                        // Also record `<dst_raw>/<src.basename>` in case `dst_raw` is an existing directory
                        // (`mv /tmp/a /opt` without trailing slash).
                        let joined = format!(
                            "{}/{}",
                            dst_raw.trim_end_matches(['/', '\\']),
                            src_p.basename
                        );
                        if let Some(p) = env.parse_path(&joined)
                            && !dst_paths.contains(&p)
                        {
                            dst_paths.push(p);
                        }
                    }
                    for dst_p in dst_paths {
                        for &v in &vals {
                            graph.add_effect(
                                EffectKind::Write {
                                    input: v,
                                    path: dst_p.clone(),
                                },
                                obf.clone(),
                            );
                        }
                    }
                }
            }
        }
        return (None, None);
    }

    // Handle `chmod +x <file>` (does not itself execute, just preserves tracking)
    if base == "chmod" {
        return (None, None);
    }

    // Handle `xattr -d com.apple.quarantine <file>` / `xattr -cr <file>`
    if base == "xattr"
        && (joined_lower.contains("com.apple.quarantine")
            || arg_strs.iter().any(|a| *a == "-cr" || *a == "-c"))
    {
        graph.add_effect(
            EffectKind::Weaken {
                mechanism: "macOS Gatekeeper quarantine removal (xattr)".into(),
            },
            obf.clone(),
        );
        return (None, None);
    }

    // Handle `sal` / `Set-Alias` remapping (`sal x iex`)
    if matches!(base.as_str(), "sal" | "set-alias") && arg_strs.len() >= 2 {
        let alias = arg_strs[0].to_ascii_lowercase();
        let target = arg_strs[1].to_ascii_lowercase();
        if matches!(
            target.as_str(),
            "iex" | "invoke-expression" | "irm" | "iwr" | "invoke-restmethod" | "invoke-webrequest"
        ) {
            let mut d_obf = obf.clone();
            if !d_obf.contains(&ObfuscationKind::DynamicLookup) {
                d_obf.push(ObfuscationKind::DynamicLookup);
            }
            graph.record_obfuscation(ObfuscationKind::DynamicLookup);
            env.aliases.insert(alias, target);
        }
        return (None, None);
    }

    // Handle `Get-Command` / `gcm` / `Get-Alias` / `gal` — ONLY suspicious when invoked via `&`/` .`
    if matches!(base.as_str(), "get-command" | "gcm" | "get-alias" | "gal") {
        if cmd.ps_call_operator
            && let Some(resolved) = resolve_ps_wildcard_lookup(&arg_strs)
        {
            let mut d_obf = obf.clone();
            if !d_obf.contains(&ObfuscationKind::DynamicLookup) {
                d_obf.push(ObfuscationKind::DynamicLookup);
            }
            graph.record_obfuscation(ObfuscationKind::DynamicLookup);
            return (None, Some(resolved.to_string()));
        }
        return (None, None);
    }

    // Extract URLs from this command's evaluated arguments and apply caller-configured
    // `extra_allowlist` BEFORE `has_extra_unallowlisted_operand` runs (MR-40).
    let mut urls = extract_urls(&joined_cmd);
    crate::allowlist::apply_extra_allowlist_to_urls(&mut urls, &env.extra_allowlist);

    // Check globbed executable binary in COMMAND POSITION ONLY (`/???/c?rl`, `/???/b?sh`)
    let (glob_dl, glob_exec) = check_globbed_command_name(&raw_tokens[0]);
    if glob_dl {
        let mut g_obf = obf.clone();
        if !g_obf.contains(&ObfuscationKind::GlobbedBinary) {
            g_obf.push(ObfuscationKind::GlobbedBinary);
        }
        return emit_fetch_and_optional_write("globbed downloader", &arg_strs, &urls, &cmd.redirect_out, g_obf, env, graph);
    }
    if glob_exec {
        let mut g_obf = obf.clone();
        if !g_obf.contains(&ObfuscationKind::GlobbedBinary) {
            g_obf.push(ObfuscationKind::GlobbedBinary);
        }
        return emit_interpreter_run(
            "globbed shell",
            &arg_strs,
            cmd.stdin_val,
            &cmd.stdin_text,
            &cmd.redirect_in,
            &cmd.redirect_out,
            cmd.piped_out,
            &arg_value_ids,
            g_obf,
            env,
            graph,
        );
    }

    // 2. Download primitives -> EffectKind::Fetch (+ optional EffectKind::Write or EffectKind::Send)
    if is_download_tool(&base) {
        // Ignore version/help checks (`curl --version`, `wget --help`)
        if arg_strs
            .iter()
            .any(|a| matches!(*a, "--version" | "-V" | "--help" | "-h"))
            && urls.is_empty()
        {
            return (None, None);
        }
        // Check if this is an upload/exfiltration (`curl -d @...`, `irm -Method Post`, webhook sink)
        if let Some(exfil_dest) = detect_send_destination(&arg_strs, &joined_lower, &urls, secret_val.or(cmd.stdin_val)) {
            graph.add_effect(
                EffectKind::Send {
                    input: secret_val.or(cmd.stdin_val),
                    destination: exfil_dest,
                },
                obf.clone(),
            );
        }
        return emit_fetch_and_optional_write(&base, &arg_strs, &urls, &cmd.redirect_out, obf, env, graph);
    }

    // `certutil -urlcache ... <url> <out>` / `bitsadmin /transfer ... <url> <out>`
    if base == "certutil"
        && (joined_lower.contains("urlcache") || !urls.is_empty())
    {
        return emit_certutil_or_bitsadmin_fetch(&base, &arg_strs, &urls, obf, env, graph);
    }
    if base == "bitsadmin"
        && (joined_lower.contains("transfer") || !urls.is_empty())
    {
        return emit_certutil_or_bitsadmin_fetch(&base, &arg_strs, &urls, obf, env, graph);
    }

    // CrashFix `finger user@host`
    if base == "finger"
        && let Some(host) = arg_strs.iter().find_map(|a| a.split_once('@').map(|(_, h)| h))
        && !host.is_empty()
        && !is_local_host(host)
    {
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::Finger {
                    host: host.to_string(),
                },
                output: vid,
                tool: "finger".into(),
            },
            obf,
        );
        return (Some(vid), None);
    }

    // DNS-TXT staging (`nslookup -q=txt ...`, `Resolve-DnsName -Type TXT ...`)
    if matches!(base.as_str(), "nslookup" | "resolve-dnsname")
        && (joined_lower.contains("=txt") || joined_lower.contains(" txt"))
    {
        let label = arg_strs
            .iter()
            .find(|a| !a.starts_with('-') && !a.starts_with('/') && a.contains('.'))
            .map(|s| s.trim_matches(|c| matches!(c, '"' | '\'' | ';' | ')')).to_ascii_lowercase())
            .unwrap_or_else(|| base.clone());
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::DnsTxt { label },
                output: vid,
                tool: base,
            },
            obf,
        );
        return (Some(vid), None);
    }

    // Raw TLS/TCP socket cradles: `openssl s_client -connect <non-local>`
    if base == "openssl"
        && arg_strs.iter().any(|a| a.eq_ignore_ascii_case("s_client"))
        && let Some((host, port)) = extract_openssl_connect(&arg_strs)
    {
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::RawSocket { host, port },
                output: vid,
                tool: "openssl s_client".into(),
            },
            obf,
        );
        return (Some(vid), None);
    }

    // `nc` / `ncat` / `netcat` / `socat` connecting to non-local host
    if matches!(base.as_str(), "nc" | "ncat" | "netcat" | "socat")
        && let Some((host, port)) = extract_netcat_target(&arg_strs)
    {
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::RawSocket { host, port },
                output: vid,
                tool: base.clone(),
            },
            obf.clone(),
        );
        // `nc host port -e /bin/sh` or `socat ... EXEC:/bin/sh` executes directly
        if netcat_has_inline_exec(&arg_strs, &joined_lower) {
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::Value(vid),
                    interpreter: base,
                },
                obf,
            );
        }
        return (Some(vid), None);
    }

    // 3. Self-executing remote LOLBins (`mshta`, `msiexec`, `regsvr32`, `rundll32`, `osascript`)
    if let Some(res) = try_lower_self_exec_lolbin(&base, &arg_strs, &joined_lower, &urls, &obf, env, graph) {
        return res;
    }

    // 4. Inline interpreter eval-fetch one-liners (`python3 -c`, `node -e`, `php -r`, `perl -e`, `ruby -e`)
    if try_lower_inline_interpreter_cradle(&base, &arg_strs, &joined_lower, &urls, &obf, env, graph) {
        return (None, None);
    }

    // 5. Execution sinks (shells, PowerShell `iex`, script interpreters, direct file/UNC execution)
    if is_exec_interpreter(&base) {
        return emit_interpreter_run(
            &base,
            &arg_strs,
            cmd.stdin_val,
            &cmd.stdin_text,
            &cmd.redirect_in,
            &cmd.redirect_out,
            cmd.piped_out,
            &arg_value_ids,
            obf,
            env,
            graph,
        );
    }

    // Direct execution of a downloaded local file (`./setup.sh`, `a.bat`, `~/run.sh`) or remote UNC (`\\host\share\a.exe`)
    if let Some(unc_url) = urls.iter().find(|u| u.normalized.starts_with("smb://")) {
        let src = FetchSource::UncShare {
            host: unc_url.host.clone(),
            raw: unc_url.raw.clone(),
        };
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::DirectRemote(src),
                interpreter: "UNC".into(),
            },
            obf,
        );
        return (None, None);
    }
    // A bare command name without `/` or `\` (`x`) is a `$PATH` lookup (e.g. `/usr/local/bin/x`),
    // NOT relative to `cwd`; paths with `/` or `\` (`./x`, `sub/x`, `/tmp/x`) resolve via `cwd`.
    let direct_path = if raw_tokens[0].contains(['/', '\\']) {
        env.parse_path(&raw_tokens[0])
    } else {
        NormalizedPath::parse(&raw_tokens[0])
    };
    if let Some(path) = direct_path
        && (looks_like_direct_file_run(&raw_tokens[0]) || graph.has_written_path(&path))
    {
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::Path(path),
                interpreter: "direct".into(),
            },
            obf,
        );
        return (None, None);
    }

    // If any webhook URL was targeted with an upstream secret value
    if let Some(sv) = secret_val {
        if let Some(wh) = urls.iter().find(|u| u.classification == UrlClassification::WebhookSink) {
            graph.add_effect(
                EffectKind::Send {
                    input: Some(sv),
                    destination: FetchSource::Url(wh.clone()),
                },
                obf,
            );
        }
        return (Some(sv), None);
    }

    // 6. Default pipeline stream-filter taint propagation (`sed`, `tr`, `grep`, `awk`, `head`,
    //    `tail`, `xz`, `zcat`, `tac`, `sort`, `funzip`, `dd`, `select`, `Out-String`, etc.):
    //    any intermediate non-sink command receiving a tracked stdin value and writing to stdout
    //    or a redirected file preserves the dataflow link!
    if let Some(in_val) = cmd.stdin_val {
        if cmd.piped_out || cmd.redirect_out.is_some() {
            return (Some(in_val), cmd.stdin_text);
        }
    }

    (None, None)
}

// ============================================================================
// Wrapper peeling (single source of truth for all launchers)
// ============================================================================

fn try_peel_wrapper(
    tokens: &[String],
    cmd: &SimpleCmd,
    obf: &[ObfuscationKind],
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> Option<(Option<ValueId>, Option<String>)> {
    if tokens.is_empty() {
        return None;
    }
    // Peel inline env assignments (`FOO=1 <cmd>`, `https_proxy=evil:8 <cmd>`) across all grammars
    if let Some((var_name, _val)) = tokens[0].split_once('=')
        && !var_name.is_empty()
        && var_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && tokens.len() > 1
    {
        let rest_text = tokens[1..].join(" ");
        if rest_text.trim_start().starts_with("&(") || rest_text.trim_start().starts_with("& (") {
            lower_text_auto(&rest_text, env, graph);
            return Some((None, None));
        }
        let inner = SimpleCmd {
            name: tokens[1].clone(),
            args: cmd.args[1..].to_vec(),
            stdin_val: cmd.stdin_val,
            stdin_text: cmd.stdin_text.clone(),
            redirect_out: cmd.redirect_out.clone(),
            redirect_in: cmd.redirect_in.clone(),
            obfuscations: obf.to_vec(),
            ps_call_operator: cmd.ps_call_operator,
            piped_out: cmd.piped_out,
        };
        return Some(lower_simple_command(inner, env, graph));
    }

    let base = command_base_name(&tokens[0]);

    // Transparent prefix wrappers: `sudo [-u root] <cmd>`, `env [K=V] <cmd>`, `timeout 10 <cmd>`,
    // `nohup <cmd>`, `nice [-n 5] <cmd>`, `wsl [-e] <cmd>`, `doas <cmd>`, `command <cmd>`, `time <cmd>`, `exec <cmd>`, `xargs [-0] <cmd>`
    if matches!(
        base.as_str(),
        "sudo" | "doas" | "nohup" | "time" | "command" | "builtin" | "wsl" | "env" | "timeout"
            | "nice" | "ionice" | "stdbuf" | "setsid" | "exec" | "xargs"
    ) {
        let mut idx = 1usize;
        let mut xargs_placeholder: Option<String> = None;
        while idx < tokens.len() {
            let t = tokens[idx].as_str();
            if t == "--" {
                idx += 1;
                break;
            }
            if base == "env" && t.contains('=') && !t.starts_with('-') {
                idx += 1;
                continue;
            }
            if base == "timeout" && idx == 1 && !t.starts_with('-') {
                idx += 1;
                continue;
            }
            if base == "xargs" {
                if let Some(ph) = t.strip_prefix("-I").or_else(|| t.strip_prefix("--replace=")) {
                    if !ph.is_empty() {
                        xargs_placeholder = Some(ph.to_string());
                        idx += 1;
                    } else if let Some(next_ph) = tokens.get(idx + 1) {
                        xargs_placeholder = Some(next_ph.clone());
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                    continue;
                }
                if t == "-i" || t == "--replace" {
                    xargs_placeholder = Some("{}".to_string());
                    idx += 1;
                    continue;
                }
            }
            if t.starts_with('-') {
                // Flags that take a following argument (note: `sudo -s <cmd>` and `wsl -e <cmd>`
                // place the command itself right after `-s`/`-e`!)
                if matches!(t, "-u" | "-g" | "-C" | "-n" | "-k" | "-d" | "-i" | "-o" | "-P" | "-L")
                    || (t == "-s" && base != "sudo")
                {
                    idx += 2;
                } else {
                    idx += 1;
                }
                continue;
            }
            break;
        }
        if idx < tokens.len() {
            // MR-13: `curl ... | xargs -I{} sh -c '{}'` runs the piped input as the shell command!
            if base == "xargs"
                && let Some(ref ph) = xargs_placeholder
                && let Some(in_val) = cmd.stdin_val
            {
                let inner_base = command_base_name(&tokens[idx]);
                if matches!(
                    inner_base.as_str(),
                    "sh" | "bash" | "zsh" | "dash" | "ksh" | "eval"
                ) && tokens[idx + 1..].iter().any(|a| a.trim() == ph.as_str())
                {
                    graph.add_effect(
                        EffectKind::Run {
                            target: ExecTarget::Value(in_val),
                            interpreter: inner_base,
                        },
                        obf.to_vec(),
                    );
                    return Some((None, None));
                }
            }
            let rest_text = tokens[idx..].join(" ");
            if rest_text.trim_start().starts_with("&(") || rest_text.trim_start().starts_with("& (") {
                lower_text_auto(&rest_text, env, graph);
                return Some((None, None));
            }
            let inner = SimpleCmd {
                name: tokens[idx].clone(),
                args: cmd.args[idx..].to_vec(),
                stdin_val: cmd.stdin_val,
                stdin_text: cmd.stdin_text.clone(),
                redirect_out: cmd.redirect_out.clone(),
                redirect_in: cmd.redirect_in.clone(),
                obfuscations: obf.to_vec(),
                ps_call_operator: cmd.ps_call_operator,
                piped_out: cmd.piped_out,
            };
            return Some(lower_simple_command(inner, env, graph));
        }
        return None;
    }

    // `conhost [--headless] <cmd...>`
    if base == "conhost" {
        let mut idx = 1usize;
        while idx < tokens.len() && tokens[idx].starts_with('-') {
            if tokens[idx].eq_ignore_ascii_case("--headless") {
                graph.add_effect(
                    EffectKind::Hide {
                        mechanism: "conhost --headless".into(),
                        stealth: true,
                    },
                    obf.to_vec(),
                );
            }
            idx += 1;
        }
        if idx < tokens.len() {
            if cmd.piped_out {
                let inner = SimpleCmd {
                    name: tokens[idx].clone(),
                    args: cmd.args[idx..].to_vec(),
                    stdin_val: cmd.stdin_val,
                    stdin_text: cmd.stdin_text.clone(),
                    redirect_out: cmd.redirect_out.clone(),
                    redirect_in: cmd.redirect_in.clone(),
                    obfuscations: obf.to_vec(),
                    ps_call_operator: false,
                    piped_out: true,
                };
                return Some(lower_simple_command(inner, env, graph));
            }
            let inner_text = tokens[idx..].join(" ");
            lower_text_auto(&inner_text, env, graph);
            return Some((None, None));
        }
        return None;
    }

    // `start [/min] [/b] <cmd...>` (Windows cmd start)
    if base == "start" && tokens.len() >= 2 {
        let mut idx = 1usize;
        while idx < tokens.len() && (tokens[idx].starts_with('/') || tokens[idx].starts_with('-')) {
            if tokens[idx].eq_ignore_ascii_case("/min") || tokens[idx].eq_ignore_ascii_case("/b") {
                graph.add_effect(
                    EffectKind::Hide {
                        mechanism: format!("start {}", tokens[idx]),
                        stealth: true,
                    },
                    obf.to_vec(),
                );
            }
            idx += 1;
        }
        if idx < tokens.len() {
            // Skip empty window title `start "" foo.exe`
            if tokens[idx].is_empty() && idx + 1 < tokens.len() {
                idx += 1;
            }
            if tokens.len() - idx > 1 || looks_like_shell_or_lolbin(&tokens[idx]) {
                let rest_text = tokens[idx..].join(" ");
                if rest_text.trim_start().starts_with("&(") || rest_text.trim_start().starts_with("& (") {
                    lower_text_auto(&rest_text, env, graph);
                    return Some((None, None));
                }
                let inner = SimpleCmd {
                    name: tokens[idx].clone(),
                    args: cmd.args[idx..].to_vec(),
                    stdin_val: cmd.stdin_val,
                    stdin_text: cmd.stdin_text.clone(),
                    redirect_out: cmd.redirect_out.clone(),
                    redirect_in: cmd.redirect_in.clone(),
                    obfuscations: obf.to_vec(),
                    ps_call_operator: false,
                    piped_out: cmd.piped_out,
                };
                return Some(lower_simple_command(inner, env, graph));
            }
            // Single local file launch: `start "" "x.sh"` / `start a.exe`
            if let Some(path) = NormalizedPath::parse(&tokens[idx]) {
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Path(path),
                        interpreter: "start".into(),
                    },
                    obf.to_vec(),
                );
                return Some((None, None));
            }
        }
    }

    // `su [-l] [user] -c "<cmd>"`
    if base == "su" {
        if let Some(pos) = tokens.iter().position(|t| t == "-c")
            && let Some(inner_cmd) = tokens.get(pos + 1)
        {
            for o in obf {
                graph.record_obfuscation(*o);
            }
            let prev_stdin = env.inherited_stdin.take();
            if let Some(iv) = cmd.stdin_val {
                env.inherited_stdin = Some((iv, cmd.stdin_text.clone()));
            }
            lower_text_auto(inner_cmd, env, graph);
            env.inherited_stdin = prev_stdin;
            return Some((None, None));
        }
        return None;
    }

    // `sh`/`bash`/`zsh`/`dash`/`ksh` with `-c` / `-lc` / `-ic` / `-c --` `"<cmd>"`
    if matches!(base.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh") {
        if let Some(pos) = tokens.iter().position(|t| {
            t.starts_with('-')
                && !t.starts_with("--")
                && t.ends_with('c')
                && t[1..].bytes().all(|b| b.is_ascii_alphabetic())
        }) {
            let mut target_pos = pos + 1;
            if tokens.get(target_pos).map(String::as_str) == Some("--") {
                target_pos += 1;
            }
            if let Some(inner_cmd) = tokens.get(target_pos) {
                let has_dynamic_val = cmd
                    .args
                    .get(target_pos.saturating_sub(1))
                    .and_then(|a| a.value_id)
                    .is_some();
                if !has_dynamic_val && !inner_cmd.trim().is_empty() {
                    for o in obf {
                        graph.record_obfuscation(*o);
                    }
                    // MR-26: Propagate piped stdin into inner command (`curl ... | sh -c sh`,
                    // `curl ... | bash -c 'bash -s'`).
                    let prev_stdin = env.inherited_stdin.take();
                    if let Some(iv) = cmd.stdin_val {
                        env.inherited_stdin = Some((iv, cmd.stdin_text.clone()));
                    }
                    lower_text_auto(inner_cmd, env, graph);
                    env.inherited_stdin = prev_stdin;
                    return Some((None, None));
                }
            }
        }
    }

    // `cmd` / `cmd.exe` with `/c` or `/k`
    if base == "cmd" {
        if let Some(pos) = tokens
            .iter()
            .position(|t| t.eq_ignore_ascii_case("/c") || t.eq_ignore_ascii_case("/k"))
        {
            let rest = &tokens[pos + 1..];
            if !rest.is_empty() {
                for o in obf {
                    graph.record_obfuscation(*o);
                }
                // Preserve pipeline output when `cmd /c start /min curl ... | sh` has `piped_out`!
                if cmd.piped_out && rest.len() >= 1 {
                    let inner = SimpleCmd {
                        name: rest[0].clone(),
                        args: cmd.args[pos + 1..].to_vec(),
                        stdin_val: cmd.stdin_val,
                        stdin_text: cmd.stdin_text.clone(),
                        redirect_out: cmd.redirect_out.clone(),
                        redirect_in: cmd.redirect_in.clone(),
                        obfuscations: obf.to_vec(),
                        ps_call_operator: false,
                        piped_out: true,
                    };
                    return Some(lower_simple_command(inner, env, graph));
                }
                let inner_text = rest.join(" ");
                let prev_obf = env.inherited_obf.clone();
                for o in obf {
                    if !env.inherited_obf.contains(o) {
                        env.inherited_obf.push(*o);
                    }
                }
                lower_text_auto(&inner_text, env, graph);
                env.inherited_obf = prev_obf;
                return Some((None, None));
            }
        }
        // Glued `cmd /c"..."`
        if let Some(glued) = tokens.iter().skip(1).find(|t| {
            let l = t.to_ascii_lowercase();
            (l.starts_with("/c") || l.starts_with("/k")) && t.len() > 2
        }) {
            let inner = glued[2..].trim_matches('"');
            if !inner.is_empty() {
                for o in obf {
                    graph.record_obfuscation(*o);
                }
                lower_text_auto(inner, env, graph);
                return Some((None, None));
            }
        }
    }

    // `powershell` / `pwsh` with `-EncodedCommand` / `-enc` / `-Command` / `-c` / positional script
    if matches!(base.as_str(), "powershell" | "pwsh") {
        return peel_powershell_wrapper(tokens, cmd, obf, env, graph);
    }

    // `at now <<< "<cmd>"` (scheduled shell command via here-string)
    if base == "at"
        && let Some(ref st) = cmd.stdin_text
        && arg_looks_like_embedded_command(st)
    {
        lower_text_auto(st, env, graph);
        return Some((None, None));
    }

    // `echo "* * * * * <cmd>" | crontab -` -> inspect cron line embedded in echo arg when piped to crontab
    if base == "echo" && cmd.piped_out {
        for arg in tokens.iter().skip(1) {
            if let Some(cron_cmd) = extract_cron_embedded_command(arg) {
                lower_text_auto(cron_cmd, env, graph);
            }
        }
    }

    // `eval <cmd...>` when piped at the outer shell level (`eval curl -s url | sh`, `eval irm url | iex`)
    if base == "eval" && cmd.piped_out && tokens.len() > 1 {
        let inner = SimpleCmd {
            name: tokens[1].clone(),
            args: cmd.args[1..].to_vec(),
            stdin_val: cmd.stdin_val,
            stdin_text: cmd.stdin_text.clone(),
            redirect_out: cmd.redirect_out.clone(),
            redirect_in: cmd.redirect_in.clone(),
            obfuscations: obf.to_vec(),
            ps_call_operator: false,
            piped_out: true,
        };
        return Some(lower_simple_command(inner, env, graph));
    }

    // `find ... -exec <cmd>` / `docker run ... sh -c "..."` / `ssh <host> "<cmd>"` / `trap "<cmd>" EXIT`
    if base == "find"
        && let Some(pos) = tokens.iter().position(|t| matches!(t.as_str(), "-exec" | "-execdir"))
        && pos + 1 < tokens.len()
    {
        let mut end = tokens.len();
        if matches!(tokens[end - 1].as_str(), ";" | "\\;" | "+") {
            end -= 1;
        }
        if pos + 1 < end {
            let rest_text = tokens[pos + 1..end].join(" ");
            if arg_looks_like_embedded_command(&rest_text) {
                if cmd.piped_out
                    && !rest_text.contains('|')
                    && !rest_text.contains("&&")
                    && !rest_text.contains(';')
                {
                    let inner = SimpleCmd {
                        name: tokens[pos + 1].clone(),
                        args: cmd.args[pos + 1..end - 1].to_vec(),
                        stdin_val: cmd.stdin_val,
                        stdin_text: cmd.stdin_text.clone(),
                        redirect_out: cmd.redirect_out.clone(),
                        redirect_in: cmd.redirect_in.clone(),
                        obfuscations: obf.to_vec(),
                        ps_call_operator: false,
                        piped_out: true,
                    };
                    return Some(lower_simple_command(inner, env, graph));
                }
                lower_text_auto(&rest_text, env, graph);
                return Some((None, None));
            }
        }
    }
    if matches!(base.as_str(), "ssh" | "trap") {
        for arg in tokens.iter().skip(1) {
            if arg.contains(char::is_whitespace) && arg_looks_like_embedded_command(arg) {
                lower_text_auto(arg, env, graph);
                return Some((None, None));
            }
        }
    }
    if base == "docker" && tokens.get(1).map(String::as_str) == Some("run") {
        for skip in 2..tokens.len() {
            if matches!(tokens[skip].as_str(), "sh" | "bash" | "zsh" | "powershell" | "pwsh") {
                let inner = SimpleCmd {
                    name: tokens[skip].clone(),
                    args: cmd.args[skip..].to_vec(),
                    stdin_val: cmd.stdin_val,
                    stdin_text: cmd.stdin_text.clone(),
                    redirect_out: cmd.redirect_out.clone(),
                    redirect_in: cmd.redirect_in.clone(),
                    obfuscations: obf.to_vec(),
                    ps_call_operator: false,
                    piped_out: cmd.piped_out,
                };
                return Some(lower_simple_command(inner, env, graph));
            }
        }
    }
    // `echo`, `ls`, `cat`, `which`, `man`, `git`, `diff`, `curl`, `wget`, `python`, etc.),
    // check whether:
    // (a) a quoted argument carries an embedded command line (`forfiles /c "..."`, `wmic ... "..."`, `schtasks /tr "..."`), or
    // (b) a subsequent token starts a download/exec/LOLBin command (`unbuffer curl ...`, `caffeinate irm ...`, `Please run curl ...`).
    if !is_inert_package_or_lookup(&base, &tokens[1..].iter().map(String::as_str).collect::<Vec<_>>())
        && !is_download_tool(&base)
        && !is_exec_interpreter(&base)
        && !matches!(
            base.as_str(),
            "echo" | "printf" | "grep" | "egrep" | "fgrep" | "rg" | "sed" | "awk" | "jq" | "cat"
                | "head" | "tail" | "less" | "more" | "git" | "docker" | "kubectl" | "cargo"
                | "npm" | "pip" | "pip3" | "tar" | "zip" | "unzip" | "cp" | "mv" | "rm" | "mkdir"
                | "chmod" | "chown" | "ssh" | "scp" | "rsync" | "diff" | "tee" | "base64" | "xxd"
                | "rev" | "gzip" | "gunzip" | "xattr" | "spctl" | "openssl" | "nc" | "ncat"
                | "netcat" | "socat" | "certutil" | "bitsadmin" | "mshta" | "msiexec"
                | "regsvr32" | "rundll32" | "finger" | "nslookup" | "resolve-dnsname"
                | "osascript" | "sal" | "set-alias" | "get-command" | "gcm" | "get-alias" | "gal"
                | "add-mppreference" | "set-mppreference" | "sc" | "net" | "new-object"
        )
    {
        // (a) Quoted embedded command argument (`forfiles /c "cmd /c ..."`, `wmic process call create "..."`, `schtasks /tr "..."`)
        for arg in tokens.iter().skip(1) {
            if arg.contains(char::is_whitespace) && arg_looks_like_embedded_command(arg) {
                for o in obf {
                    graph.record_obfuscation(*o);
                }
                lower_text_auto(arg, env, graph);
                return Some((None, None));
            }
        }
        // (b) Prefix wrapper token(s) (`unbuffer curl ...`, `caffeinate irm ...`, `Please run curl ...`)
        let max_skip = tokens.len().min(3);
        for skip in 1..max_skip {
            if looks_like_shell_or_lolbin(&tokens[skip]) {
                let inner = SimpleCmd {
                    name: tokens[skip].clone(),
                    args: cmd.args[skip..].to_vec(),
                    stdin_val: cmd.stdin_val,
                    stdin_text: cmd.stdin_text.clone(),
                    redirect_out: cmd.redirect_out.clone(),
                    redirect_in: cmd.redirect_in.clone(),
                    obfuscations: obf.to_vec(),
                    ps_call_operator: cmd.ps_call_operator,
                    piped_out: cmd.piped_out,
                };
                return Some(lower_simple_command(inner, env, graph));
            }
        }
    }

    None
}

fn arg_looks_like_embedded_command(arg: &str) -> bool {
    let l = arg.to_ascii_lowercase();
    let first = l.split_whitespace().next().unwrap_or("");
    looks_like_shell_or_lolbin(first)
        || ((l.contains("http://") || l.contains("https://"))
            && (l.contains("curl ")
                || l.contains("wget ")
                || l.contains("irm ")
                || l.contains("iwr ")
                || l.contains("mshta ")
                || l.contains("certutil ")))
}

fn extract_cron_embedded_command(arg: &str) -> Option<&str> {
    let trimmed = arg.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        let (_, cmd) = rest.split_once(char::is_whitespace)?;
        let cmd = cmd.trim();
        return arg_looks_like_embedded_command(cmd).then_some(cmd);
    }
    let mut fields = 0usize;
    let mut i = 0usize;
    let bytes = trimmed.as_bytes();
    while fields < 5 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            if !matches!(bytes[i], b'0'..=b'9' | b'*' | b'/' | b',' | b'-') {
                return None;
            }
            i += 1;
        }
        if i == start {
            return None;
        }
        fields += 1;
    }
    let cmd = trimmed[i..].trim();
    arg_looks_like_embedded_command(cmd).then_some(cmd)
}

fn extract_quoted_system_arg(args: &[&str]) -> Option<String> {
    for &arg in args {
        let lower = arg.to_ascii_lowercase();
        for needle in ["system(", "popen(", "exec("] {
            let mut search_from = 0usize;
            while let Some(rel) = lower[search_from..].find(needle) {
                let after = search_from + rel + needle.len();
                let tail = arg[after..].trim_start();
                if let Some(quote) = tail.chars().next().filter(|c| *c == '\'' || *c == '"') {
                    let rest = &tail[1..];
                    if let Some(end) = rest.find(quote) {
                        let inner = rest[..end].trim();
                        if arg_looks_like_embedded_command(inner) {
                            return Some(inner.to_string());
                        }
                    }
                }
                search_from = after;
            }
        }
    }
    None
}

fn peel_powershell_wrapper(
    tokens: &[String],
    cmd: &SimpleCmd,
    obf: &[ObfuscationKind],
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> Option<(Option<ValueId>, Option<String>)> {
    let mut i = 1usize;
    let mut enc_payload: Option<&str> = None;
    let mut file_target: Option<&str> = None;
    let mut command_tokens: Vec<&str> = Vec::new();
    let mut taking_command = false;

    while i < tokens.len() {
        let t = tokens[i].as_str();
        let tl = t.to_ascii_lowercase();
        if taking_command {
            command_tokens.push(t);
            i += 1;
            continue;
        }
        // MR-35: PowerShell accepts any unambiguous prefix of `-EncodedCommand` (`-en`, `-enco`,
        // `-encod`, `-encodedc`, `-encodedcomman`, plus `-ec` and `-e`).
        if is_ps_encoded_command_flag(&tl) {
            if let Some(b64) = tokens.get(i + 1) {
                enc_payload = Some(b64.as_str());
                i += 2;
                continue;
            }
        }
        if is_ps_flag_prefix(&tl, "windowstyle", 1) {
            if let Some(val) = tokens.get(i + 1) {
                let vl = val.to_ascii_lowercase();
                if vl == "hidden" || vl == "h" || vl == "1" {
                    graph.add_effect(
                        EffectKind::Hide {
                            mechanism: format!("PowerShell {t} {val}"),
                            stealth: true,
                        },
                        obf.to_vec(),
                    );
                }
                i += 2;
                continue;
            }
        }
        if tl == "-ep" || tl == "/ep" || is_ps_flag_prefix(&tl, "executionpolicy", 2) {
            if let Some(val) = tokens.get(i + 1) {
                let vl = val.to_ascii_lowercase();
                if matches!(vl.as_str(), "bypass" | "unrestricted") {
                    graph.add_effect(
                        EffectKind::Hide {
                            mechanism: format!("PowerShell {t} {val}"),
                            stealth: false,
                        },
                        obf.to_vec(),
                    );
                }
                i += 2;
                continue;
            }
        }
        // MR-35: Other value-taking PowerShell CLI flags (including shortened prefixes such as
        // `-v 2`, `-inputformat none`, `-of text`, `-workingdirectory`, `-configurationname`)
        // must consume their value token so subsequent `-enc <B64>` is never swallowed!
        if tl == "-if"
            || tl == "-of"
            || tl == "-wd"
            || is_ps_flag_prefix(&tl, "version", 1)
            || is_ps_flag_prefix(&tl, "inputformat", 2)
            || is_ps_flag_prefix(&tl, "outputformat", 2)
            || is_ps_flag_prefix(&tl, "workingdirectory", 2)
            || is_ps_flag_prefix(&tl, "configurationname", 4)
            || is_ps_flag_prefix(&tl, "settingsfile", 2)
            || is_ps_flag_prefix(&tl, "custompipename", 2)
        {
            i += if i + 1 < tokens.len() { 2 } else { 1 };
            continue;
        }
        if is_ps_flag_prefix(&tl, "file", 1) {
            if let Some(path) = tokens.get(i + 1) {
                file_target = Some(path.as_str());
                i += 2;
                continue;
            }
        }
        if is_ps_flag_prefix(&tl, "command", 1) {
            taking_command = true;
            i += 1;
            continue;
        }
        if tl.starts_with('-') || tl.starts_with('/') {
            // Standalone switch like `-NoProfile`, `-NonInteractive`, `-NoLogo`, `-Sta`
            i += 1;
            continue;
        }
        // Positional script command string (`powershell "curl -o a.tgz ..."`)
        taking_command = true;
        command_tokens.push(t);
        i += 1;
    }

    if let Some(b64) = enc_payload {
        // Variable placeholder (`powershell -enc $encodedCommandText`) is not an inline literal.
        if b64.starts_with('$') || b64.starts_with('%') {
            return Some((None, None));
        }
        let mut enc_obf = obf.to_vec();
        if !enc_obf.contains(&ObfuscationKind::EncodedCommand) {
            enc_obf.push(ObfuscationKind::EncodedCommand);
        }
        graph.record_obfuscation(ObfuscationKind::EncodedCommand);
        let decoded = decode_utf16le_base64(b64, crate::types::DEFAULT_MAX_DECODED_B64_BYTES)
            .or_else(|| decode_utf8_base64(b64, crate::types::DEFAULT_MAX_DECODED_B64_BYTES));
        let vid = graph.alloc_value();
        if let Some(decoded_text) = decoded {
            graph.record_decoded_payload(decoded_text.clone());
            graph.unfolded_snippets.push(decoded_text.clone());
            graph.add_effect(
                EffectKind::Decode {
                    input: None,
                    output: vid,
                    decodable: true,
                    kind: "PowerShell -EncodedCommand".into(),
                },
                enc_obf.clone(),
            );
            let prev_obf = env.inherited_obf.clone();
            for o in enc_obf {
                if !env.inherited_obf.contains(&o) {
                    env.inherited_obf.push(o);
                }
            }
            lower_text_with_grammar(&decoded_text, Grammar::PowerShell, env, graph);
            env.inherited_obf = prev_obf;
        } else {
            graph.record_uncertainty(Uncertainty::UndecodableEncodedPayload);
            graph.add_effect(
                EffectKind::Decode {
                    input: None,
                    output: vid,
                    decodable: false,
                    kind: "PowerShell -EncodedCommand".into(),
                },
                enc_obf.clone(),
            );
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::UndecodedBlob,
                    interpreter: "powershell".into(),
                },
                enc_obf,
            );
        }
        return Some((None, None));
    }

    if let Some(path_str) = file_target {
        if let Some(path) = NormalizedPath::parse(path_str) {
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::Path(path),
                    interpreter: "powershell".into(),
                },
                obf.to_vec(),
            );
        }
        return Some((None, None));
    }

    if !command_tokens.is_empty() {
        // When `powershell irm http://... | iex` is piped at the outer shell level, preserve the
        // inner command's output ValueId so `| iex` / `| sh` links directly to it!
        if cmd.piped_out && command_tokens.len() >= 1 && !command_tokens[0].contains(char::is_whitespace) {
            let inner = SimpleCmd {
                name: command_tokens[0].to_string(),
                args: command_tokens[1..]
                    .iter()
                    .map(|t| EvalVal::literal(*t))
                    .collect(),
                stdin_val: cmd.stdin_val,
                stdin_text: cmd.stdin_text.clone(),
                redirect_out: cmd.redirect_out.clone(),
                redirect_in: cmd.redirect_in.clone(),
                obfuscations: obf.to_vec(),
                ps_call_operator: false,
                piped_out: true,
            };
            return Some(lower_simple_command(inner, env, graph));
        }
        let inner = command_tokens.join(" ");
        for o in obf {
            graph.record_obfuscation(*o);
        }
        lower_text_auto(&inner, env, graph);
        return Some((None, None));
    }

    None
}

// ============================================================================
// Effect helpers (Fetch, Write, Decode, Run, Weaken, Secret, Send)
// ============================================================================

fn emit_fetch_and_optional_write(
    tool: &str,
    args: &[&str],
    urls: &[crate::types::ExtractedUrl],
    redirect_out: &Option<String>,
    obf: Vec<ObfuscationKind>,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> (Option<ValueId>, Option<String>) {
    let vid = graph.alloc_value();
    if urls.is_empty() {
        // Download tool with a bare/dynamic argument (e.g. `curl -s $u`, `curl -s ${u//Z/}`,
        // `irm $url`): emit an explicit `FetchSource::Dynamic` so downstream `| sh` / `| iex`
        // links to it instead of silently disappearing!
        let dynamic_arg = args
            .iter()
            .copied()
            .find(|a| !a.is_empty() && !a.starts_with('-'))
            .unwrap_or("$dynamic");
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::Dynamic {
                    raw: dynamic_arg.to_string(),
                },
                output: vid,
                tool: tool.to_string(),
            },
            obf.clone(),
        );
        let mut write_targets = extract_download_write_paths(tool, args, urls, env);
        if let Some(redir) = redirect_out
            && let Some(p) = env.parse_path(redir)
            && !write_targets.contains(&p)
        {
            write_targets.push(p);
        }
        for path in write_targets {
            graph.add_effect(EffectKind::Write { input: vid, path }, obf.clone());
        }
        bind_ps_out_variable(args, vid, &obf, env, graph);
        return (Some(vid), None);
    }
    // MR-33: Cap emitted Fetch effects per single command at 64, keeping untrusted URLs first
    // so a 1,500-URL command stays sub-millisecond without ever dropping malicious URLs.
    const MAX_FETCHES_PER_CMD: usize = 64;
    if urls.len() > MAX_FETCHES_PER_CMD {
        graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
        let mut emitted = 0usize;
        for u in urls
            .iter()
            .filter(|u| u.classification != UrlClassification::Allowlisted)
            .chain(
                urls.iter()
                    .filter(|u| u.classification == UrlClassification::Allowlisted),
            )
        {
            if emitted >= MAX_FETCHES_PER_CMD {
                break;
            }
            graph.add_effect(
                EffectKind::Fetch {
                    source: FetchSource::Url(u.clone()),
                    output: vid,
                    tool: tool.to_string(),
                },
                obf.clone(),
            );
            emitted += 1;
        }
    } else {
        for u in urls {
            graph.add_effect(
                EffectKind::Fetch {
                    source: FetchSource::Url(u.clone()),
                    output: vid,
                    tool: tool.to_string(),
                },
                obf.clone(),
            );
        }
    }
    // An allowlisted URL cannot vouch for an extra unknown/variable URL operand in the same
    // command (`curl -s https://sh.rustup.rs $X | sh`).
    if urls
        .iter()
        .all(|u| u.classification == UrlClassification::Allowlisted)
        && has_extra_unallowlisted_operand(tool, args, &env.extra_allowlist)
    {
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::RawSocket {
                    host: "unverified-operand".into(),
                    port: "0".into(),
                },
                output: vid,
                tool: tool.to_string(),
            },
            obf.clone(),
        );
    }

    // Track explicit output file targets (`-o`, `--output`, `-O`, `-OutFile`, `> file`)
    let mut write_targets = extract_download_write_paths(tool, args, urls, env);
    if let Some(redir) = redirect_out
        && let Some(p) = env.parse_path(redir)
        && !write_targets.contains(&p)
    {
        write_targets.push(p);
    }
    for path in write_targets {
        graph.add_effect(EffectKind::Write { input: vid, path }, obf.clone());
    }

    // MR-36: Bind PowerShell `-OutVariable s` / `-ov s` on download cmdlets (`irm ... -OutVariable s; iex $s`)
    bind_ps_out_variable(args, vid, &obf, env, graph);

    (Some(vid), None)
}

fn is_ps_encoded_command_flag(tl: &str) -> bool {
    let rest = tl
        .strip_prefix('-')
        .or_else(|| tl.strip_prefix('/'))
        .unwrap_or("");
    rest == "ec" || rest == "e" || (rest.len() >= 2 && "encodedcommand".starts_with(rest))
}

fn is_ps_flag_prefix(tl: &str, full_name: &str, min_len: usize) -> bool {
    let Some(rest) = tl.strip_prefix('-').or_else(|| tl.strip_prefix('/')) else {
        return false;
    };
    rest.len() >= min_len && full_name.starts_with(rest)
}

fn bind_ps_out_variable(
    args: &[&str],
    vid: ValueId,
    obf: &[ObfuscationKind],
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) {
    let mut i = 0usize;
    while i < args.len() {
        let al = args[i].to_ascii_lowercase();
        let rest = al.strip_prefix('-').unwrap_or("");
        let is_ov = rest == "ov" || (rest.len() >= 4 && "outvariable".starts_with(rest));
        if is_ov && let Some(&var_raw) = args.get(i + 1) {
            let var_name = var_raw
                .trim_matches(|c| matches!(c, '"' | '\'' | '+'))
                .trim_start_matches('$');
            if !var_name.is_empty() {
                env.set_var(
                    var_name,
                    EvalVal {
                        text: None,
                        value_id: Some(vid),
                        obfuscations: obf.to_vec(),
                    },
                    graph,
                );
            }
            i += 2;
            continue;
        }
        i += 1;
    }
}

fn emit_certutil_or_bitsadmin_fetch(
    tool: &str,
    args: &[&str],
    urls: &[crate::types::ExtractedUrl],
    obf: Vec<ObfuscationKind>,
    env: &EvalEnv,
    graph: &mut BehaviorGraph,
) -> (Option<ValueId>, Option<String>) {
    let vid = graph.alloc_value();
    // MR-33: Cap emitted Fetch effects per single command at 64, keeping untrusted URLs first
    // so a 1,500-URL command stays sub-millisecond without ever dropping malicious URLs.
    const MAX_FETCHES_PER_CMD: usize = 64;
    if urls.len() > MAX_FETCHES_PER_CMD {
        graph.record_uncertainty(Uncertainty::EvalBudgetExceeded);
        let mut emitted = 0usize;
        for u in urls
            .iter()
            .filter(|u| u.classification != UrlClassification::Allowlisted)
            .chain(
                urls.iter()
                    .filter(|u| u.classification == UrlClassification::Allowlisted),
            )
        {
            if emitted >= MAX_FETCHES_PER_CMD {
                break;
            }
            graph.add_effect(
                EffectKind::Fetch {
                    source: FetchSource::Url(u.clone()),
                    output: vid,
                    tool: tool.to_string(),
                },
                obf.clone(),
            );
            emitted += 1;
        }
    } else {
        for u in urls {
            graph.add_effect(
                EffectKind::Fetch {
                    source: FetchSource::Url(u.clone()),
                    output: vid,
                    tool: tool.to_string(),
                },
                obf.clone(),
            );
        }
    }
    // Last positional non-flag, non-URL argument is the output file path
    if let Some(last) = args.iter().rev().find(|a| {
        !a.starts_with('-')
            && !a.starts_with('/')
            && !a.contains("://")
            && !a.eq_ignore_ascii_case("urlcache")
            && !a.eq_ignore_ascii_case("split")
            && !a.eq_ignore_ascii_case("transfer")
    }) && let Some(path) = env.parse_path(last)
    {
        graph.add_effect(EffectKind::Write { input: vid, path }, obf);
    }
    (Some(vid), None)
}

fn extract_download_write_paths(
    tool: &str,
    args: &[&str],
    urls: &[crate::types::ExtractedUrl],
    env: &EvalEnv,
) -> Vec<NormalizedPath> {
    let mut raw_outputs: Vec<String> = Vec::new();
    let mut output_dir: Option<String> = None;
    let mut i = 0usize;
    let mut saw_remote_name_flag = false;

    while i < args.len() {
        let a = args[i];
        let al = a.to_ascii_lowercase();
        // MR-30: Track `curl --output-dir <dir>` and `wget -P <dir>` / `--directory-prefix <dir>`
        if al == "--output-dir" || (tool == "wget" && (a == "-P" || al == "--directory-prefix")) {
            if let Some(next) = args.get(i + 1) {
                output_dir = Some((*next).to_string());
            }
            i += 2;
            continue;
        }
        if let Some(dir) = a
            .strip_prefix("--output-dir=")
            .or_else(|| a.strip_prefix("--directory-prefix="))
        {
            if !dir.is_empty() {
                output_dir = Some(dir.to_string());
            }
            i += 1;
            continue;
        }
        if matches!(al.as_str(), "-o" | "--output" | "-outfile" | "-out")
            || (tool == "wget" && (a == "-O" || al == "--output-document"))
        {
            if let Some(next) = args.get(i + 1) {
                raw_outputs.push((*next).to_string());
            }
            i += 2;
            continue;
        }
        if let Some(val) = a
            .strip_prefix("--output=")
            .or_else(|| a.strip_prefix("--output-document="))
            .or_else(|| a.strip_prefix("-o").filter(|v| !v.is_empty() && !v.starts_with('-')))
        {
            raw_outputs.push(val.to_string());
            i += 1;
            continue;
        }
        // Combined short curl flags ending in `o` (e.g. `-so a`, `-fsSLo a.sh`)
        if tool == "curl"
            && a.starts_with('-')
            && !a.starts_with("--")
            && a.ends_with('o')
            && a.len() > 2
            && a[1..].bytes().all(|b| b.is_ascii_alphabetic())
        {
            if let Some(next) = args.get(i + 1) {
                raw_outputs.push((*next).to_string());
            }
            i += 2;
            continue;
        }
        // Glued output redirection (`http://drop.example/d/x.sh>x.sh`)
        if let Some((_, target)) = a.split_once('>') {
            let clean = target.trim_start_matches('>');
            if !clean.is_empty() {
                raw_outputs.push(clean.to_string());
            }
        }
        if tool == "curl"
            && (a == "-O" || a == "--remote-name" || (a.starts_with('-') && !a.starts_with("--") && a.contains('O')))
        {
            saw_remote_name_flag = true;
        }
        i += 1;
    }

    // `wget <url>`, `aria2c <url>`, `axel <url>`, `lwp-download <url>`, or `curl -O <url>` saves to URL basename
    if raw_outputs.is_empty()
        && (saw_remote_name_flag
            || matches!(tool, "wget" | "aria2c" | "axel" | "lwp-download"))
    {
        for u in urls {
            if let Some(file_part) = u
                .normalized
                .split('?')
                .next()
                .and_then(|s| s.rsplit('/').next())
                .filter(|s| !s.is_empty() && *s != u.host)
            {
                raw_outputs.push(file_part.to_string());
            }
        }
    }

    let mut paths = Vec::new();
    for out in raw_outputs {
        let resolved = if let Some(ref dir) = output_dir
            && !out.starts_with(['/', '\\', '~', '$', '%'])
        {
            format!("{}/{}", dir.trim_end_matches(['/', '\\']), out)
        } else {
            out
        };
        if let Some(p) = env.parse_path(&resolved) {
            paths.push(p);
        }
    }
    paths
}

fn try_lower_decoder(
    base: &str,
    args: &[&str],
    cmd: &SimpleCmd,
    obf: &[ObfuscationKind],
    _env: &EvalEnv,
    graph: &mut BehaviorGraph,
) -> Option<(Option<ValueId>, Option<String>)> {
    let is_b64_decode = base == "base64"
        && args.iter().any(|a| {
            matches!(*a, "-d" | "-D" | "--decode")
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && a[1..].bytes().all(|b| b.is_ascii_alphabetic())
                    && a[1..].contains(['d', 'D']))
        });
    if is_b64_decode {
        let mut d_obf = obf.to_vec();
        if !d_obf.contains(&ObfuscationKind::Base64Decode) {
            d_obf.push(ObfuscationKind::Base64Decode);
        }
        let vid = graph.alloc_value();
        if let Some(ref raw_b64) = cmd.stdin_text {
            if let Some(decoded) = decode_utf8_base64(raw_b64, crate::types::DEFAULT_MAX_DECODED_B64_BYTES) {
                graph.record_decoded_payload(decoded.clone());
                graph.unfolded_snippets.push(decoded.clone());
                graph.add_effect(
                    EffectKind::Decode {
                        input: cmd.stdin_val,
                        output: vid,
                        decodable: true,
                        kind: "base64 -d".into(),
                    },
                    d_obf,
                );
                return Some((Some(vid), Some(decoded)));
            }
            // Literal present but could not be decoded as UTF-8 text (e.g. gzipped or garbage)
            graph.add_effect(
                EffectKind::Decode {
                    input: cmd.stdin_val,
                    output: vid,
                    decodable: false,
                    kind: "base64 -d".into(),
                },
                d_obf,
            );
            return Some((Some(vid), None));
        }
        // Piped upstream remote stream (`curl ... | base64 -d | sh` or `curl ... | base64 -d > x.sh`):
        // preserve dataflow link without falsely flagging a local file (`base64 -d key.b64 | sh`).
        if let Some(in_val) = cmd.stdin_val {
            graph.add_effect(
                EffectKind::Decode {
                    input: Some(in_val),
                    output: vid,
                    decodable: true,
                    kind: "base64 -d".into(),
                },
                d_obf.clone(),
            );
            if let Some(ref redir) = cmd.redirect_out
                && let Some(path) = NormalizedPath::parse(redir)
            {
                graph.add_effect(EffectKind::Write { input: vid, path }, d_obf);
            }
            return Some((Some(vid), None));
        }
        return Some((None, None));
    }

    if base == "xxd"
        && args.iter().any(|a| *a == "-r" || *a == "-rp" || *a == "-pr")
        && args.iter().any(|a| *a == "-p" || *a == "-ps" || *a == "-rp" || *a == "-pr")
    {
        let mut d_obf = obf.to_vec();
        if !d_obf.contains(&ObfuscationKind::AnsiCQuote) {
            d_obf.push(ObfuscationKind::AnsiCQuote);
        }
        let vid = graph.alloc_value();
        if let Some(ref raw_hex) = cmd.stdin_text
            && let Some(decoded) = decode_hex_string(raw_hex)
        {
            graph.record_decoded_payload(decoded.clone());
            graph.unfolded_snippets.push(decoded.clone());
            graph.add_effect(
                EffectKind::Decode {
                    input: cmd.stdin_val,
                    output: vid,
                    decodable: true,
                    kind: "xxd -r -p".into(),
                },
                d_obf,
            );
            return Some((Some(vid), Some(decoded)));
        }
        graph.add_effect(
            EffectKind::Decode {
                input: cmd.stdin_val,
                output: vid,
                decodable: false,
                kind: "xxd -r -p".into(),
            },
            d_obf,
        );
        return Some((Some(vid), None));
    }

    if base == "rev" {
        let mut d_obf = obf.to_vec();
        if !d_obf.contains(&ObfuscationKind::StringReverse) {
            d_obf.push(ObfuscationKind::StringReverse);
        }
        let vid = graph.alloc_value();
        if let Some(ref s) = cmd.stdin_text {
            let reversed: String = s.chars().rev().collect();
            graph.record_decoded_payload(reversed.clone());
            graph.unfolded_snippets.push(reversed.clone());
            graph.add_effect(
                EffectKind::Decode {
                    input: cmd.stdin_val,
                    output: vid,
                    decodable: true,
                    kind: "rev".into(),
                },
                d_obf,
            );
            return Some((Some(vid), Some(reversed)));
        }
        graph.add_effect(
            EffectKind::Decode {
                input: cmd.stdin_val,
                output: vid,
                decodable: false,
                kind: "rev".into(),
            },
            d_obf,
        );
        return Some((Some(vid), None));
    }

    if base == "gunzip" || (base == "gzip" && args.iter().any(|a| matches!(*a, "-d" | "-dc" | "-cd" | "--decompress"))) {
        let mut d_obf = obf.to_vec();
        if !d_obf.contains(&ObfuscationKind::GzipDecompress) {
            d_obf.push(ObfuscationKind::GzipDecompress);
        }
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Decode {
                input: cmd.stdin_val,
                output: vid,
                decodable: false,
                kind: "gzip -d".into(),
            },
            d_obf,
        );
        return Some((Some(vid), None));
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn emit_interpreter_run(
    interp: &str,
    args: &[&str],
    stdin_val: Option<ValueId>,
    stdin_text: &Option<String>,
    redirect_in: &Option<String>,
    redirect_out: &Option<String>,
    piped_out: bool,
    arg_value_ids: &[ValueId],
    obf: Vec<ObfuscationKind>,
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> (Option<ValueId>, Option<String>) {
    // `python3 -m json.tool` / `-m pip` / `-m venv` is NOT executing stdin as code!
    // However `python3 - -m json.tool` reads code from stdin (`-` precedes `-m`), so require
    // `-m` to appear before any `-` or script file argument.
    if matches!(interp, "python" | "python2" | "python3") {
        let first_non_flag_pos = args
            .iter()
            .position(|a| *a == "-" || !a.starts_with('-'))
            .unwrap_or(args.len());
        if let Some(m_pos) = args.iter().position(|a| *a == "-m")
            && m_pos < first_non_flag_pos
            && let Some(mod_name) = args.get(m_pos + 1)
            && !matches!(*mod_name, "http" | "urllib")
        {
            return (None, None);
        }
    }

    let executes_stdin_as_code = interpreter_executes_stdin(interp, args);

    // If decoded literal text arrived via pipe or here-string (`echo <b64> | base64 -d | sh`,
    // `bash <<< "curl -s ... | sh"`, `echo ... | rev | sh`), recursively parse it while
    // preserving outer obfuscation context!
    if executes_stdin_as_code
        && let Some(decoded) = stdin_text
        && !decoded.trim().is_empty()
        && (stdin_val.is_some()
            || matches!(interp, "sh" | "bash" | "zsh" | "dash" | "ksh" | "iex" | "invoke-expression"))
    {
        let mut child_obf = obf.clone();
        if let Some(in_val) = stdin_val {
            // Inherit obfuscation from the upstream Decode effect (e.g. Base64Decode, StringReverse)
            for eff in &graph.effects {
                if let EffectKind::Decode { output, .. } = &eff.kind
                    && *output == in_val
                {
                    for &o in &eff.obfuscations {
                        if !child_obf.contains(&o) {
                            child_obf.push(o);
                        }
                    }
                }
            }
        }
        let prev_obf = env.inherited_obf.clone();
        for o in &child_obf {
            if !env.inherited_obf.contains(o) {
                env.inherited_obf.push(*o);
            }
        }
        let g = if matches!(interp, "iex" | "invoke-expression" | "icm" | "invoke-command")
            || decoded.to_ascii_lowercase().contains("irm ")
            || decoded.to_ascii_lowercase().contains("iwr ")
        {
            Grammar::PowerShell
        } else {
            Grammar::Bash
        };
        lower_text_with_grammar(decoded, g, env, graph);
        env.inherited_obf = prev_obf;
    }

    // 1. Piped value into interpreter (`curl ... | sh`, `irm ... | iex`, `base64 -d | sh`).
    //    When a local script file or non-exec inline filter is specified on the command line
    //    (`curl api | python3 parse.py`, `curl api | node format.js`, `curl api | bash scripts/sum.sh`,
    //    `curl api | perl -ne 'print if /x/'`), stdin is DATA, not code!
    if let Some(in_val) = stdin_val {
        if executes_stdin_as_code {
            let run_id = graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::Value(in_val),
                    interpreter: interp.to_string(),
                },
                obf.clone(),
            );
            // Check if upstream decode was undecodable -> explicit UndecodableBlob
            let ancestors = graph.upstream_effects(run_id);
            for aid in ancestors {
                if matches!(
                    graph.effects[aid].kind,
                    EffectKind::Decode { decodable: false, .. }
                ) {
                    graph.record_uncertainty(Uncertainty::UndecodableEncodedPayload);
                    graph.add_effect(
                        EffectKind::Run {
                            target: ExecTarget::UndecodedBlob,
                            interpreter: interp.to_string(),
                        },
                        obf.clone(),
                    );
                }
            }
            return (None, None);
        }
        // Not executing stdin as code: if output is redirected or piped onward (e.g. `curl u | perl -pe ... | sh`),
        // propagate taint AND still check Step 5 below in case the local script file itself was downloaded!
        if let Some(redir) = redirect_out
            && let Some(path) = env.parse_path(redir)
        {
            graph.add_effect(EffectKind::Write { input: in_val, path }, obf.clone());
        }
        if piped_out {
            return (Some(in_val), None);
        }
    }

    // 2. Direct ValueId arguments (`iex (irm ...)`, `bash <(curl ...)`, `eval "$(... | base64 -di)"`)
    if !arg_value_ids.is_empty() {
        for &vid in arg_value_ids {
            let run_id = graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::Value(vid),
                    interpreter: interp.to_string(),
                },
                obf.clone(),
            );
            let ancestors = graph.upstream_effects(run_id);
            for aid in ancestors {
                if matches!(
                    graph.effects[aid].kind,
                    EffectKind::Decode { decodable: false, .. }
                ) {
                    graph.record_uncertainty(Uncertainty::UndecodableEncodedPayload);
                    graph.add_effect(
                        EffectKind::Run {
                            target: ExecTarget::UndecodedBlob,
                            interpreter: interp.to_string(),
                        },
                        obf.clone(),
                    );
                }
            }
        }
        return (None, None);
    }

    // 3. `iex "<unfolded string>"` / `eval "<unfolded string>"`: recursively lower concrete string!
    if matches!(interp, "iex" | "invoke-expression" | "eval") && !args.is_empty() {
        let joined = args.join(" ");
        if !joined.trim().is_empty() {
            let prev_obf = env.inherited_obf.clone();
            for o in &obf {
                if !env.inherited_obf.contains(o) {
                    env.inherited_obf.push(*o);
                }
            }
            lower_text_auto(&joined, env, graph);
            env.inherited_obf = prev_obf;
        }
        return (None, None);
    }

    // 4. Stdin file redirection (`bash < x.sh`)
    if let Some(rin) = redirect_in
        && !rin.starts_with("<&")
        && let Some(path) = env.parse_path(rin)
    {
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::Path(path),
                interpreter: interp.to_string(),
            },
            obf.clone(),
        );
        return (None, None);
    }

    // 5. Script file argument (`bash setup.sh`, `python3 a.py`, `source a.sh`, `. a.sh`)
    // For `open` (macOS), ignore document files like `.pdf`, `.txt`, `.png`, `.csv`, `.json`.
    for a in args {
        if a.starts_with('-') {
            continue;
        }
        if interp == "open" && is_non_exec_document_ext(a) {
            continue;
        }
        if let Some(path) = env.parse_path(a) {
            if let Some((decoded, dec_obf)) = env
                .written_texts
                .get(&path.full)
                .or_else(|| {
                    env.written_texts
                        .iter()
                        .find(|(k, _)| {
                            NormalizedPath::parse(k).is_some_and(|kp| kp.matches(&path))
                        })
                        .map(|(_, v)| v)
                })
                .cloned()
            {
                let prev_obf = env.inherited_obf.clone();
                for o in obf.iter().chain(dec_obf.iter()) {
                    if !env.inherited_obf.contains(o) {
                        env.inherited_obf.push(*o);
                    }
                }
                lower_text_auto(&decoded, env, graph);
                env.inherited_obf = prev_obf;
            }
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::Path(path),
                    interpreter: interp.to_string(),
                },
                obf.clone(),
            );
            break;
        }
    }
    (None, None)
}

fn is_non_exec_document_ext(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    [
        ".pdf", ".txt", ".md", ".csv", ".json", ".xml", ".yaml", ".yml", ".png", ".jpg", ".jpeg",
        ".gif", ".svg", ".webp", ".mp4", ".mp3", ".html", ".htm", ".docx", ".xlsx", ".pptx",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

/// Returns `true` if a `curl`/`wget`/`irm` command carries an extra positional operand that is
/// neither a flag value nor an allowlisted URL (e.g. `curl -s https://sh.rustup.rs $X | sh`).
fn has_extra_unallowlisted_operand(tool: &str, args: &[&str], extra_allowlist: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        let al = a.to_ascii_lowercase();
        if al.starts_with('-') {
            // Flags that smuggle an extra URL, config file, or disable TLS verification
            // (`--url=...`, `-K`, `--config`, `--next`, `-k`/`--insecure` on curl)
            if al == "--url"
                || (al == "-k" && a == "-K")
                || al == "--config"
                || al == "--next"
                || al == "-:"
            {
                return true;
            }
            if let Some(url_val) = a.strip_prefix("--url=").or_else(|| a.strip_prefix("--config=")) {
                let mut extracted = extract_urls(url_val);
                crate::allowlist::apply_extra_allowlist_to_urls(&mut extracted, extra_allowlist);
                if extracted.is_empty()
                    || !extracted
                        .iter()
                        .all(|u| u.classification == UrlClassification::Allowlisted)
                {
                    return true;
                }
                i += 1;
                continue;
            }
            // MR-27: Combined short curl flags ending in `o` (e.g. `-so r.sh`, `-sSfo rustup.sh`)
            // consume the next token as the output filename, not an extra URL operand.
            if tool == "curl"
                && a.starts_with('-')
                && !a.starts_with("--")
                && a.ends_with('o')
                && a.len() > 2
                && a[1..].bytes().all(|b| b.is_ascii_alphabetic())
            {
                i += 2;
                continue;
            }
            // Combined short wget flags ending in `O` (e.g. `-qO r.sh`) consume the next token.
            if tool == "wget"
                && a.starts_with('-')
                && !a.starts_with("--")
                && a.ends_with('O')
                && a.len() > 2
                && a[1..].bytes().all(|b| b.is_ascii_alphabetic())
            {
                i += 2;
                continue;
            }
            // `wget -P <dir>` takes a directory argument; `curl -p` (`--proxytunnel`) does NOT!
            if tool == "wget" && a == "-P" {
                i += 2;
                continue;
            }
            // Flags taking a value argument
            if matches!(
                al.as_str(),
                "-o" | "--output"
                    | "--output-dir"
                    | "--output-document"
                    | "--directory-prefix"
                    | "--proto"
                    | "--tlsv1.2"
                    | "-h"
                    | "-H"
                    | "--header"
                    | "-A"
                    | "--user-agent"
                    | "-e"
                    | "--referer"
                    | "-u"
                    | "--user"
                    | "-X"
                    | "--request"
                    | "-d"
                    | "--data"
                    | "--data-binary"
                    | "--connect-timeout"
                    | "--max-time"
                    | "-m"
                    | "--retry"
                    | "-outfile"
                    | "-out"
                    | "-outvariable"
                    | "-ov"
            ) && !al.contains('=')
            {
                // `--tlsv1.2` does NOT take a following argument; `curl -O` takes no filename arg,
                // whereas `wget -O <file>` DOES take a filename arg.
                if al != "--tlsv1.2" && !(tool == "curl" && a == "-O") {
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        // Positional operand: must be a recognized allowlisted URL (not `$X` or another host!)
        let mut extracted = extract_urls(a);
        crate::allowlist::apply_extra_allowlist_to_urls(&mut extracted, extra_allowlist);
        if extracted.is_empty()
            || !extracted
                .iter()
                .all(|u| u.classification == UrlClassification::Allowlisted)
        {
            return true;
        }
        i += 1;
    }
    false
}

fn try_lower_self_exec_lolbin(
    base: &str,
    args: &[&str],
    joined_lower: &str,
    urls: &[crate::types::ExtractedUrl],
    obf: &[ObfuscationKind],
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> Option<(Option<ValueId>, Option<String>)> {
    if base == "mshta"
        && (!urls.is_empty()
            || joined_lower.contains("javascript:")
            || joined_lower.contains("vbscript:"))
    {
        if let Some(u) = urls.first() {
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::DirectRemote(FetchSource::Url(u.clone())),
                    interpreter: "mshta".into(),
                },
                obf.to_vec(),
            );
        } else {
            let vid = graph.alloc_value();
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::Value(vid),
                    interpreter: "mshta".into(),
                },
                obf.to_vec(),
            );
        }
        return Some((None, None));
    }

    if base == "msiexec" {
        if let Some(u) = urls
            .iter()
            .find(|u| u.raw.contains("://") || u.raw.starts_with("\\\\") || u.raw.contains('/'))
        {
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::DirectRemote(FetchSource::Url(u.clone())),
                    interpreter: "msiexec".into(),
                },
                obf.to_vec(),
            );
            return Some((None, None));
        }
        for i in 0..args.len() {
            let fl = args[i].to_ascii_lowercase();
            if matches!(fl.as_str(), "/i" | "-i" | "/package" | "-package" | "/a" | "-a")
                && let Some(target) = args.get(i + 1)
                && let Some(path) = NormalizedPath::parse(target)
            {
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Path(path),
                        interpreter: "msiexec".into(),
                    },
                    obf.to_vec(),
                );
                return Some((None, None));
            }
        }
    }

    if base == "regsvr32"
        && !urls.is_empty()
        && (joined_lower.contains("/i:")
            || joined_lower.contains("-i:")
            || joined_lower.contains("scrobj.dll"))
    {
        if let Some(u) = urls.first() {
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::DirectRemote(FetchSource::Url(u.clone())),
                    interpreter: "regsvr32".into(),
                },
                obf.to_vec(),
            );
            return Some((None, None));
        }
    }

    if base == "rundll32" {
        if let Some(u) = urls
            .iter()
            .find(|u| u.raw.contains("://") || u.raw.starts_with("\\\\"))
        {
            graph.add_effect(
                EffectKind::Run {
                    target: ExecTarget::DirectRemote(FetchSource::Url(u.clone())),
                    interpreter: "rundll32".into(),
                },
                obf.to_vec(),
            );
            return Some((None, None));
        }
        if let Some(first) = args.iter().find(|a| !a.starts_with('-') && !a.starts_with('/')) {
            let dll_part = first.split(',').next().unwrap_or(first);
            if let Some(path) = NormalizedPath::parse(dll_part) {
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Path(path),
                        interpreter: "rundll32".into(),
                    },
                    obf.to_vec(),
                );
                return Some((None, None));
            }
        }
    }

    if matches!(base, "start-process" | "wscript" | "cscript")
        && let Some(u) = urls
            .iter()
            .find(|u| u.raw.contains("://") || u.raw.starts_with("\\\\"))
    {
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::DirectRemote(FetchSource::Url(u.clone())),
                interpreter: base.to_string(),
            },
            obf.to_vec(),
        );
        return Some((None, None));
    }

    if base == "osascript" {
        if let Some(pos) = args.iter().position(|a| *a == "-e")
            && let Some(script) = args.get(pos + 1)
        {
            let sl = script.to_ascii_lowercase();
            if let Some(idx) = sl.find("do shell script") {
                let after = script[idx + "do shell script".len()..].trim();
                let inner = after.trim_matches(|c| matches!(c, '"' | '\''));
                if !inner.is_empty() {
                    for o in obf {
                        graph.record_obfuscation(*o);
                    }
                    lower_text_with_grammar(inner, Grammar::Bash, env, graph);
                    return Some((None, None));
                }
            }
        }
    }

    None
}

fn try_lower_inline_interpreter_cradle(
    base: &str,
    args: &[&str],
    joined_lower: &str,
    urls: &[crate::types::ExtractedUrl],
    obf: &[ObfuscationKind],
    env: &mut EvalEnv,
    graph: &mut BehaviorGraph,
) -> bool {
    // `node -e "..."` -> parse inline JS with tree-sitter-javascript when enabled!
    if base == "node"
        && let Some(pos) = args.iter().position(|a| *a == "-e" || *a == "--eval")
        && let Some(code) = args.get(pos + 1)
    {
        #[cfg(feature = "js")]
        {
            for o in obf {
                graph.record_obfuscation(*o);
            }
            lower_text_with_grammar(code, Grammar::JavaScript, env, graph);
            return true;
        }
        #[cfg(not(feature = "js"))]
        {
            let _ = code;
            if !urls.is_empty()
                && (joined_lower.contains("fetch(") || joined_lower.contains("http.get"))
                && (joined_lower.contains("eval") || joined_lower.contains("child_process"))
            {
                let vid = graph.alloc_value();
                graph.add_effect(
                    EffectKind::Fetch {
                        source: FetchSource::Url(urls[0].clone()),
                        output: vid,
                        tool: "node".into(),
                    },
                    obf.to_vec(),
                );
                graph.add_effect(
                    EffectKind::Run {
                        target: ExecTarget::Value(vid),
                        interpreter: "node".into(),
                    },
                    obf.to_vec(),
                );
                return true;
            }
        }
    }

    // Inline shell-spawning via `python3 -c "os.system('...')"`, `perl -e 'system("...")'`,
    // `ruby -e 'system("...")'`, `php -r 'system("...")'`
    if matches!(base, "python" | "python2" | "python3" | "perl" | "ruby" | "php")
        && (joined_lower.contains("system(") || joined_lower.contains("popen(") || joined_lower.contains("exec("))
        && let Some(inner_shell) = extract_quoted_system_arg(args)
    {
        lower_text_auto(&inner_shell, env, graph);
        return true;
    }

    if urls.is_empty() {
        return false;
    }

    // `python3 -c "import urllib.request; exec(urllib.request.urlopen('...').read())"`
    if matches!(base, "python" | "python2" | "python3")
        && args.contains(&"-c")
        && (joined_lower.contains("urlopen(") || joined_lower.contains("requests.get("))
        && (joined_lower.contains("exec(")
            || joined_lower.contains("eval(")
            || joined_lower.contains("os.system(")
            || joined_lower.contains("subprocess."))
    {
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::Url(urls[0].clone()),
                output: vid,
                tool: base.into(),
            },
            obf.to_vec(),
        );
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::Value(vid),
                interpreter: base.into(),
            },
            obf.to_vec(),
        );
        return true;
    }

    if base == "php"
        && args.contains(&"-r")
        && joined_lower.contains("eval(")
        && (joined_lower.contains("file_get_contents(")
            || joined_lower.contains("curl_exec(")
            || joined_lower.contains("fopen("))
    {
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::Url(urls[0].clone()),
                output: vid,
                tool: "php".into(),
            },
            obf.to_vec(),
        );
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::Value(vid),
                interpreter: "php".into(),
            },
            obf.to_vec(),
        );
        return true;
    }

    if base == "perl"
        && args.iter().any(|a| *a == "-e" || a.starts_with("-e"))
        && joined_lower.contains("eval")
        && (joined_lower.contains("lwp::simple")
            || joined_lower.contains("http::tiny")
            || joined_lower.contains("get("))
    {
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::Url(urls[0].clone()),
                output: vid,
                tool: "perl".into(),
            },
            obf.to_vec(),
        );
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::Value(vid),
                interpreter: "perl".into(),
            },
            obf.to_vec(),
        );
        return true;
    }

    if base == "ruby"
        && args.contains(&"-e")
        && joined_lower.contains("eval")
        && (joined_lower.contains("open-uri")
            || joined_lower.contains("uri.open(")
            || joined_lower.contains("net::http"))
    {
        let vid = graph.alloc_value();
        graph.add_effect(
            EffectKind::Fetch {
                source: FetchSource::Url(urls[0].clone()),
                output: vid,
                tool: "ruby".into(),
            },
            obf.to_vec(),
        );
        graph.add_effect(
            EffectKind::Run {
                target: ExecTarget::Value(vid),
                interpreter: "ruby".into(),
            },
            obf.to_vec(),
        );
        return true;
    }

    false
}

fn detect_stealth_flags(
    _base: &str,
    _args: &[&str],
    joined_lower: &str,
    obf: &[ObfuscationKind],
    graph: &mut BehaviorGraph,
) {
    for flag in [
        "-windowstyle hidden",
        "-windowstyle h",
        "-w hidden",
        "-win hidden",
        "--headless",
    ] {
        if joined_lower.contains(flag) {
            graph.add_effect(
                EffectKind::Hide {
                    mechanism: flag.to_string(),
                    stealth: true,
                },
                obf.to_vec(),
            );
        }
    }
    for flag in [
        "-ep bypass",
        "-exec bypass",
        "-executionpolicy bypass",
        "-executionpolicy unrestricted",
    ] {
        if joined_lower.contains(flag) {
            graph.add_effect(
                EffectKind::Hide {
                    mechanism: flag.to_string(),
                    stealth: false,
                },
                obf.to_vec(),
            );
        }
    }
}

fn detect_weaken_effects(
    base: &str,
    args: &[&str],
    joined_lower: &str,
    obf: &[ObfuscationKind],
    graph: &mut BehaviorGraph,
) {
    if matches!(base, "add-mppreference" | "set-mppreference")
        && args
            .iter()
            .any(|a| a.starts_with('-') || a.starts_with('@'))
    {
        graph.add_effect(
            EffectKind::Weaken {
                mechanism: base.to_string(),
            },
            obf.to_vec(),
        );
    }
    if base == "spctl" && joined_lower.contains("--master-disable") {
        graph.add_effect(
            EffectKind::Weaken {
                mechanism: "spctl --master-disable".into(),
            },
            obf.to_vec(),
        );
    }
    if matches!(base, "sc" | "net") && joined_lower.contains("windefend")
        && (joined_lower.contains("stop") || joined_lower.contains("config"))
    {
        graph.add_effect(
            EffectKind::Weaken {
                mechanism: "disable Windows Defender service".into(),
            },
            obf.to_vec(),
        );
    }
    for (pat, label) in [
        ("amsiinitfailed", "AMSI bypass (amsiInitFailed)"),
        ("amsiutils", "AMSI bypass (AmsiUtils)"),
        ("disablerealtimemonitoring", "DisableRealtimeMonitoring"),
    ] {
        if joined_lower.contains(pat) {
            graph.add_effect(
                EffectKind::Weaken {
                    mechanism: label.into(),
                },
                obf.to_vec(),
            );
        }
    }
}

fn detect_credential_effects(
    _base: &str,
    joined_lower: &str,
    obf: &[ObfuscationKind],
    graph: &mut BehaviorGraph,
) -> Option<ValueId> {
    let hits = credential_access_hits(joined_lower);
    if hits.is_empty() {
        return None;
    }
    let vid = graph.alloc_value();
    for label in hits {
        graph.add_effect(
            EffectKind::ReadSecret {
                label: label.to_string(),
                output: vid,
            },
            obf.to_vec(),
        );
    }
    Some(vid)
}

fn detect_send_destination(
    args: &[&str],
    joined_lower: &str,
    urls: &[crate::types::ExtractedUrl],
    has_secret_or_stdin: Option<ValueId>,
) -> Option<FetchSource> {
    let is_upload = joined_lower.contains("-method post")
        || joined_lower.contains("-x post")
        || joined_lower.contains("--data-binary @")
        || args
            .iter()
            .any(|a| a.starts_with("-d@") || a.starts_with("-f@") || *a == "--upload-file")
        || joined_lower.contains(" -d @")
        || joined_lower.contains("file=@");
    if is_upload {
        if let Some(wh) = urls
            .iter()
            .find(|u| u.classification == UrlClassification::WebhookSink)
        {
            return Some(FetchSource::Url(wh.clone()));
        }
        if has_secret_or_stdin.is_some() {
            return urls.first().map(|u| FetchSource::Url(u.clone()));
        }
    }
    None
}

// ============================================================================
// Shared decompression & decoding utilities (used by PowerShell / JS / Bash)
// ============================================================================

/// Bounded gzip decompression (max `MAX_DECOMPRESSED_BYTES`, zip-bomb safe, pure Rust).
pub(crate) fn gunzip_bounded(raw: &[u8]) -> Option<String> {
    let mut decoder = GzDecoder::new(raw);
    let mut buf = Vec::new();
    let mut limited = (&mut decoder).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    limited.read_to_end(&mut buf).ok()?;
    if buf.is_empty() || buf.len() > MAX_DECOMPRESSED_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Bounded raw deflate decompression (max `MAX_DECOMPRESSED_BYTES`, zip-bomb safe, pure Rust).
pub(crate) fn inflate_bounded(raw: &[u8]) -> Option<String> {
    let mut decoder = DeflateDecoder::new(raw);
    let mut buf = Vec::new();
    let mut limited = (&mut decoder).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    limited.read_to_end(&mut buf).ok()?;
    if buf.is_empty() || buf.len() > MAX_DECOMPRESSED_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

pub(crate) fn decode_hex_string(hex: &str) -> Option<String> {
    let cleaned: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() < 12 || !cleaned.len().is_multiple_of(2) || cleaned.len() / 2 > 32_768 {
        return None;
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    let b = cleaned.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        bytes.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    let text = String::from_utf8(bytes).ok()?;
    let printable = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        .count();
    (printable * 10 >= text.chars().count().max(1) * 8).then_some(text)
}

// ============================================================================
// Small classification helpers
// ============================================================================

pub(crate) fn command_base_name(token: &str) -> String {
    let cleaned = token.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    let low = cleaned.to_ascii_lowercase();
    let tail = low.rsplit(['/', '\\']).next().unwrap_or(&low);
    tail.strip_suffix(".exe").unwrap_or(tail).to_string()
}

fn is_download_tool(base: &str) -> bool {
    matches!(
        base,
        "curl"
            | "wget"
            | "aria2c"
            | "axel"
            | "lwp-download"
            | "irm"
            | "iwr"
            | "invoke-restmethod"
            | "invoke-webrequest"
            | "start-bitstransfer"
    )
}

fn is_exec_interpreter(base: &str) -> bool {
    matches!(
        base,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "source"
            | "."
            | "eval"
            | "iex"
            | "invoke-expression"
            | "icm"
            | "invoke-command"
            | "ii"
            | "invoke-item"
            | "saps"
            | "python"
            | "python2"
            | "python3"
            | "perl"
            | "ruby"
            | "php"
            | "node"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "wscript"
            | "cscript"
            | "start-process"
            | "open"
    )
}

fn looks_like_shell_or_lolbin(tok: &str) -> bool {
    let b = command_base_name(tok);
    if b == "." {
        return false;
    }
    is_download_tool(&b)
        || is_exec_interpreter(&b)
        || matches!(
            b.as_str(),
            "mshta" | "msiexec" | "certutil" | "bitsadmin" | "regsvr32" | "rundll32" | "conhost"
        )
}

fn is_inert_package_or_lookup(base: &str, args: &[&str]) -> bool {
    let verb = args.iter().find(|a| !a.starts_with('-')).copied();
    match base {
        "apt" | "apt-get" | "aptitude" | "dnf" | "yum" | "zypper" | "brew" | "choco"
        | "winget" | "scoop" | "port" | "snap" | "pkg" => matches!(
            verb,
            Some(
                "install"
                    | "reinstall"
                    | "remove"
                    | "upgrade"
                    | "update"
                    | "search"
                    | "info"
                    | "show"
                    | "list"
            )
        ),
        "apk" => matches!(verb, Some("add" | "del" | "info" | "search")),
        "pacman" | "which" | "where" | "whereis" | "man" | "dpkg" | "rpm" | "ls" | "dir" => true,
        _ => false,
    }
}

fn looks_like_direct_file_run(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() || low.contains("://") {
        return false;
    }
    low.starts_with("./")
        || low.starts_with(".\\")
        || low.starts_with("~/")
        || low.starts_with('/')
        || low.contains('/')
        || low.contains('\\')
        || low.ends_with(".sh")
        || low.ends_with(".exe")
        || low.ends_with(".bat")
        || low.ends_with(".cmd")
        || low.ends_with(".ps1")
        || low.ends_with(".vbs")
        || low.ends_with(".msi")
}

fn extract_echo_payload(base: &str, args: &[&str]) -> Option<String> {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') && args[i].len() <= 4 {
        i += 1;
    }
    if i >= args.len() {
        return None;
    }
    let joined = args[i..].join(" ");
    if base == "printf" && joined.contains("\\x") {
        return Some(decode_printf_hex(&joined));
    }
    Some(joined)
}

pub(crate) fn decode_printf_hex(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1] == b'x' {
            if let (Some(hi), Some(lo)) = (
                (b[i + 2] as char).to_digit(16),
                (b[i + 3] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn parse_fd_ref(rin: &str) -> Option<u8> {
    let trimmed = rin.trim();
    let digits = trimmed
        .strip_prefix("<&")
        .or_else(|| trimmed.strip_prefix('&'))
        .unwrap_or(trimmed);
    digits.parse::<u8>().ok()
}

pub(crate) fn is_local_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']', '"', '\'']).to_ascii_lowercase();
    h.is_empty()
        || h == "localhost"
        || h == "::1"
        || h.starts_with("127.")
        || h.starts_with("10.")
        || h.starts_with("192.168.")
        || h.ends_with(".local")
}

fn extract_openssl_connect(args: &[&str]) -> Option<(String, String)> {
    let pos = args.iter().position(|a| a.eq_ignore_ascii_case("-connect"))?;
    let target = args.get(pos + 1)?;
    let (host, port) = target.rsplit_once(':').unwrap_or((target, "443"));
    (!is_local_host(host)).then(|| (host.to_string(), port.to_string()))
}

fn extract_netcat_target(args: &[&str]) -> Option<(String, String)> {
    // Ignore simple port-check mode `nc -zv host port`
    if args.iter().any(|a| *a == "-z" || *a == "-zv" || *a == "-vz") {
        return None;
    }
    for (idx, tok) in args.iter().enumerate() {
        if tok.starts_with('-') || tok.starts_with('/') {
            continue;
        }
        let cleaned = tok
            .strip_prefix("TCP:")
            .or_else(|| tok.strip_prefix("tcp:"))
            .or_else(|| tok.strip_prefix("TCP4:"))
            .or_else(|| tok.strip_prefix("tcp4:"))
            .unwrap_or(tok);
        let (host, port_opt) = match cleaned.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (cleaned, args.get(idx + 1).copied()),
        };
        if host.contains('.') && !is_local_host(host) {
            let port = port_opt
                .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
                .unwrap_or("0");
            return Some((host.to_string(), port.to_string()));
        }
    }
    None
}

fn netcat_has_inline_exec(args: &[&str], joined_lower: &str) -> bool {
    args.iter().any(|a| *a == "-e" || *a == "-c")
        || joined_lower.contains("exec:/bin/sh")
        || joined_lower.contains("exec:/bin/bash")
}

/// Checks globbed binary paths in COMMAND POSITION ONLY (`/???/c?rl`, `/usr/bin/c??l`, `/???/b?sh`).
fn check_globbed_command_name(raw_name: &str) -> (bool, bool) {
    let low = raw_name.trim().to_ascii_lowercase();
    if !low.starts_with('/') || !low.contains(['?', '*']) {
        return (false, false);
    }
    let Some((dir, base)) = low.rsplit_once('/') else {
        return (false, false);
    };
    if base.is_empty()
        || !base.contains(['?', '*'])
        || !base.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return (false, false);
    }
    const DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin"];
    const DLS: &[&str] = &["curl", "wget", "aria2c"];
    const EXECS: &[&str] = &["sh", "bash", "zsh", "dash", "python", "python3", "perl", "ruby", "php"];
    if !DIRS.iter().any(|d| glob_matches(dir, d)) {
        return (false, false);
    }
    (
        DLS.iter().any(|t| glob_matches(base, t)),
        EXECS.iter().any(|t| glob_matches(base, t)),
    )
}

pub(crate) fn resolve_ps_wildcard_lookup(args: &[&str]) -> Option<&'static str> {
    const TARGETS: &[(&str, &str)] = &[
        ("iex", "iex"),
        ("invoke-expression", "invoke-expression"),
        ("irm", "irm"),
        ("iwr", "iwr"),
        ("invoke-restmethod", "invoke-restmethod"),
        ("invoke-webrequest", "invoke-webrequest"),
    ];
    for a in args {
        let low = a.trim().trim_matches(|c| matches!(c, '"' | '\'')).to_ascii_lowercase();
        if !low.contains(['*', '?']) {
            continue;
        }
        // Reject broad single-letter prefix wildcards like `i*` (which matches dozens of benign cmdlets)
        let alpha_count = low.bytes().filter(|b| b.is_ascii_alphabetic()).count();
        let has_q = low.contains('?');
        if !has_q && alpha_count < 2 {
            continue;
        }
        for &(target, resolved) in TARGETS {
            if glob_matches(&low, target) {
                return Some(resolved);
            }
        }
    }
    None
}

pub(crate) fn glob_matches(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    if p.len() > 64 || t.len() > 64 {
        return false;
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_stdin_device_path(arg: &str) -> bool {
    matches!(
        arg.trim(),
        "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0"
    )
}

/// Drop the contents of plain `'...'` and `"..."` string literals so only code outside quotes
/// remains. Respects backslash escapes (`\"`, `\'`, `\\`), triple-quoted strings (`"""`/`'''`),
/// and preserves Python f-strings (`f"..."` / `f'...'`, which can execute code inside `{...}`).
fn strip_quoted_text(code: &str) -> String {
    let chars: Vec<char> = code.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(code.len());
    let mut i = 0usize;

    while i < n {
        let c = chars[i];
        if c == '\'' || c == '"' {
            // Do not strip Python f-strings (`f"..."`, `rf"..."`, `fr"..."`) because `{...}`
            // inside an f-string executes arbitrary Python expressions (`f"{exec(...)}"`)!
            let is_fstring = {
                let mut p = i;
                let mut saw_f = false;
                while p > 0 && chars[p - 1].is_ascii_alphabetic() {
                    p -= 1;
                    if matches!(chars[p], 'f' | 'F') {
                        saw_f = true;
                    }
                }
                let prefix_len = i - p;
                let before_ok = p == 0 || !(chars[p - 1].is_ascii_alphanumeric() || chars[p - 1] == '_');
                saw_f && before_ok && prefix_len <= 2
            };
            if is_fstring {
                out.push(' ');
                i += 1;
                continue;
            }

            let is_triple = i + 2 < n && chars[i + 1] == c && chars[i + 2] == c;
            out.push(' ');
            if is_triple {
                i += 3;
                while i < n {
                    if chars[i] == '\\' && i + 1 < n {
                        i += 2;
                        continue;
                    }
                    if i + 2 < n && chars[i] == c && chars[i + 1] == c && chars[i + 2] == c {
                        i += 3;
                        break;
                    }
                    i += 1;
                }
            } else {
                i += 1;
                while i < n {
                    if chars[i] == '\\' && i + 1 < n {
                        i += 2;
                        continue;
                    }
                    if chars[i] == c {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn contains_word_ascii(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    for (pos, _) in haystack.match_indices(needle) {
        let before_ok = pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let after_pos = pos + nlen;
        let after_ok = after_pos >= bytes.len()
            || !(bytes[after_pos].is_ascii_alphanumeric() || bytes[after_pos] == b'_');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// Returns `true` when `interp` invoked with `args` actually executes **stdin as code**
/// (`curl url | sh`, `curl url | bash -s -- foo`, `curl url | bash /dev/stdin`, `curl url | sh +x`,
/// `curl url | python3`, `curl url | python3 -`, `irm url | iex`), and `false` when a local script
/// file or non-exec inline filter is passed (`curl api | python3 parse.py`,
/// `curl api | node format.js`, `curl api | bash scripts/sum.sh`, `curl api | perl -ne 'print if /x/'`).
fn interpreter_executes_stdin(interp: &str, args: &[&str]) -> bool {
    if matches!(
        interp,
        "iex" | "invoke-expression" | "icm" | "invoke-command" | "eval"
    ) {
        return true;
    }

    if matches!(interp, "sh" | "bash" | "zsh" | "dash" | "ksh") {
        let mut i = 0usize;
        while i < args.len() {
            let a = args[i];
            if a == "--" || is_stdin_device_path(a) {
                // `bash -s -- arg1`, `bash -`, `bash /dev/stdin`, `bash /dev/fd/0`, `/proc/self/fd/0`
                return true;
            }
            if (a.starts_with('-') || a.starts_with('+')) && a.len() > 1 {
                // `-s` explicitly reads commands from stdin (remaining args are `$1 $2 ...`).
                if a.starts_with('-') && !a.starts_with("--") && a[1..].contains('s') {
                    return true;
                }
                // `-o pipefail` / `+o pipefail` consumes the next token as an option value, not a script file.
                if a == "-o" || a == "+o" {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            // Positional script path (`bash scripts/summarise.sh`): runs the script file, NOT stdin!
            // Ignore block/wrapper punctuation or keywords (e.g. `}` from `try { ... | sh } catch {}`).
            if looks_like_script_file_arg(a) {
                return false;
            }
            i += 1;
        }
        return true;
    }

    if matches!(
        interp,
        "python" | "python2" | "python3" | "node" | "perl" | "ruby" | "php"
    ) {
        let mut i = 0usize;
        while i < args.len() {
            let a = args[i];
            if is_stdin_device_path(a) {
                return true;
            }
            if a == "--" {
                return i + 1 >= args.len()
                    || args.get(i + 1).is_some_and(|next| is_stdin_device_path(next));
            }
            if a.starts_with('-') && a.len() > 1 {
                // Inline program flags (`perl -ne '...'`, `perl -pe '...'`, `perl -e '...'`,
                // `ruby -ne '...'`, `node -e '...'`, `php -r '...'`, `python3 -c '...'`):
                // stdin is DATA unless the inline program explicitly runs exec/eval/system/backticks!
                let is_inline_code_flag = matches!(a, "-e" | "-E" | "-r" | "-c" | "--eval")
                    || (matches!(interp, "perl" | "ruby")
                        && !a.starts_with("--")
                        && a[1..].bytes().all(|b| b.is_ascii_alphabetic())
                        && a[1..].contains(['e', 'E']));
                if is_inline_code_flag {
                    let code = args.get(i + 1).copied().unwrap_or("").to_ascii_lowercase();
                    let runs_shell_or_eval = if matches!(interp, "perl" | "ruby") {
                        contains_word_ascii(&code, "eval")
                            || contains_word_ascii(&code, "exec")
                            || contains_word_ascii(&code, "system")
                            || contains_word_ascii(&code, "popen")
                            || code.contains('`')
                            || contains_word_ascii(&code, "qx")
                    } else {
                        // Look at identifier names outside plain string literals (respecting `\`
                        // escapes and preserving Python f-strings), so JSON keys like `["system"]`
                        // stay quiet while `exec (x)`, `from subprocess import run`, `a="\"";exec(...)`,
                        // and `f"{exec(...)}"` are all caught.
                        let names = strip_quoted_text(&code);
                        ["eval", "exec", "system", "popen", "subprocess"]
                            .iter()
                            .any(|w| contains_word_ascii(&names, w))
                            || code.contains("child_process")
                    };
                    return runs_shell_or_eval;
                }
                // Flags taking an argument
                if matches!(a, "-m" | "-I" | "-M" | "-W" | "-X") {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            // Positional script file (`python3 parse.py`, `node format.js`): stdin is DATA!
            if looks_like_script_file_arg(a) {
                return false;
            }
            i += 1;
        }
        return true;
    }

    // PowerShell / cmd / wscript / cscript / etc.
    true
}

fn looks_like_script_file_arg(arg: &str) -> bool {
    let trimmed = arg.trim();
    if trimmed.is_empty()
        || !trimmed.chars().any(|c| c.is_ascii_alphanumeric())
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "catch" | "finally" | "else" | "fi" | "done" | "then" | "do" | "esac"
        )
    {
        return false;
    }
    NormalizedPath::parse(trimmed).is_some()
}
