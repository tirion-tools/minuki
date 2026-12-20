use std::collections::BTreeMap;
use std::io::Cursor;

use base64::Engine as _;
use brush_parser::ast::{
    self, AndOr, AssignmentName, AssignmentValue, Command, CommandPrefixOrSuffixItem,
    CompoundCommand, CompoundList, FunctionDefinition, IoFileRedirectKind, IoFileRedirectTarget,
    IoRedirect, Pipeline, SimpleCommand,
};
use brush_parser::word::{
    self, Parameter, ParameterExpr, SpecialParameter, SubstringMatchKind, WordPiece,
    WordPieceWithSource,
};

const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_EVAL_DEPTH: usize = 6;
const MAX_LOOP_ITERS: usize = 256;

#[link(wasm_import_module = "minuki")]
unsafe extern "C" {
    fn read_input(ptr: *mut u8, cap: usize) -> usize;
    fn honey_fetch(url_ptr: *const u8, url_len: usize, out_ptr: *mut u8, out_cap: usize) -> usize;
    fn honey_write(path_ptr: *const u8, path_len: usize, data_ptr: *const u8, data_len: usize);
    fn honey_exec(interp_ptr: *const u8, interp_len: usize, cmd_ptr: *const u8, cmd_len: usize);
}

fn host_read_input() -> String {
    let mut buf = vec![0u8; MAX_INPUT_BYTES];
    let n = unsafe { read_input(buf.as_mut_ptr(), buf.len()) };
    buf.truncate(n.min(buf.len()));
    String::from_utf8_lossy(&buf).into_owned()
}

fn host_fetch(url: &str) -> String {
    let mut out = vec![0u8; 256];
    let n = unsafe { honey_fetch(url.as_ptr(), url.len(), out.as_mut_ptr(), out.len()) };
    out.truncate(n.min(out.len()));
    String::from_utf8_lossy(&out).into_owned()
}

fn host_write(path: &str, data: &str) {
    let capped = cap_str(data, 4096);
    unsafe { honey_write(path.as_ptr(), path.len(), capped.as_ptr(), capped.len()) };
}

fn host_exec(interp: &str, cmd: &str) {
    let capped = cap_str(cmd, 8192);
    unsafe { honey_exec(interp.as_ptr(), interp.len(), capped.as_ptr(), capped.len()) };
}

fn cap_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn push_capped(dst: &mut String, src: &str) {
    if dst.len() >= MAX_OUTPUT_BYTES {
        return;
    }
    let rem = MAX_OUTPUT_BYTES - dst.len();
    dst.push_str(cap_str(src, rem));
}

#[derive(Default)]
struct Shell {
    vars: BTreeMap<String, String>,
    vfs: BTreeMap<String, String>,
    funcs: BTreeMap<String, FunctionDefinition>,
    positional: Vec<String>,
    taint_markers: Vec<String>,
    last_status: i32,
    depth: usize,
}

impl Shell {
    fn new() -> Self {
        let mut s = Self::default();
        s.vars.insert("IFS".into(), " \t\n".into());
        s.vars.insert("HOME".into(), "/home/user".into());
        s.vars.insert("PWD".into(), "/work".into());
        s.vars.insert("TMPDIR".into(), "/tmp".into());
        s
    }

    fn fetch_tainted(&mut self, url: &str) -> String {
        let marker = host_fetch(url);
        let trimmed = marker.trim().to_string();
        if !trimmed.is_empty() && !self.taint_markers.contains(&trimmed) {
            self.taint_markers.push(trimmed);
        }
        marker
    }

    fn is_pure_taint(&self, text: &str) -> bool {
        let t = text.trim();
        !t.is_empty() && self.taint_markers.iter().any(|m| m == t)
    }

    fn eval_script(&mut self, script: &str) -> Result<String, ()> {
        if self.depth >= MAX_EVAL_DEPTH {
            return Ok(String::new());
        }
        self.depth += 1;
        let res = self.eval_script_inner(script);
        self.depth -= 1;
        res
    }

    fn eval_script_inner(&mut self, script: &str) -> Result<String, ()> {
        let mut parser = brush_parser::Parser::new(
            Cursor::new(script.as_bytes()),
            &brush_parser::ParserOptions::default(),
        );
        let program = parser.parse_program().map_err(|_| ())?;
        let mut out = String::new();
        for cc in &program.complete_commands {
            let chunk = self.eval_compound_list(cc, "");
            push_capped(&mut out, &chunk);
        }
        Ok(out)
    }

    fn eval_compound_list(&mut self, list: &CompoundList, stdin: &str) -> String {
        let mut out = String::new();
        for item in &list.0 {
            let chunk = self.eval_and_or(&item.0, stdin);
            push_capped(&mut out, &chunk);
        }
        out
    }

    fn eval_and_or(&mut self, list: &AndOrListRef<'_>, stdin: &str) -> String {
        let mut out = self.eval_pipeline(&list.first, stdin);
        for next in &list.additional {
            match next {
                AndOr::And(p) => {
                    if self.last_status == 0 {
                        let chunk = self.eval_pipeline(p, stdin);
                        push_capped(&mut out, &chunk);
                    }
                }
                AndOr::Or(p) => {
                    if self.last_status != 0 {
                        let chunk = self.eval_pipeline(p, stdin);
                        push_capped(&mut out, &chunk);
                    }
                }
            }
        }
        out
    }

    fn eval_pipeline(&mut self, pipeline: &Pipeline, initial_stdin: &str) -> String {
        let mut current = initial_stdin.to_string();
        for cmd in &pipeline.seq {
            current = self.eval_command(cmd, &current);
        }
        if pipeline.bang {
            self.last_status = if self.last_status == 0 { 1 } else { 0 };
        }
        current
    }

    fn eval_command(&mut self, cmd: &Command, stdin: &str) -> String {
        match cmd {
            Command::Simple(sc) => self.eval_simple(sc, stdin),
            Command::Compound(cc, redirs) => {
                let mut out = self.eval_compound(cc, stdin);
                if let Some(rlist) = redirs {
                    self.apply_output_redirs(&rlist.0, &mut out);
                }
                out
            }
            Command::Function(fd) => {
                if self.funcs.len() < 32 {
                    self.funcs.insert(fd.fname.value.clone(), fd.clone());
                }
                self.last_status = 0;
                String::new()
            }
        }
    }

    fn eval_compound(&mut self, cc: &CompoundCommand, stdin: &str) -> String {
        match cc {
            CompoundCommand::BraceGroup(bg) => self.eval_compound_list(&bg.list, stdin),
            CompoundCommand::Subshell(sub) => {
                let saved_vars = self.vars.clone();
                let out = self.eval_compound_list(&sub.list, stdin);
                self.vars = saved_vars;
                out
            }
            CompoundCommand::ForClause(fc) => {
                let mut out = String::new();
                let items: Vec<String> = match &fc.values {
                    Some(words) => words.iter().flat_map(|w| self.expand_word_split(&w.value)).collect(),
                    None => self.positional.clone(),
                };
                for val in items.into_iter().take(MAX_LOOP_ITERS) {
                    self.vars.insert(fc.variable_name.clone(), val);
                    let chunk = self.eval_compound_list(&fc.body.list, stdin);
                    push_capped(&mut out, &chunk);
                }
                out
            }
            CompoundCommand::ArithmeticForClause(afc) => {
                let mut out = String::new();
                if let Some(init) = &afc.initializer {
                    eval_arith_stmt(&init.value, &mut self.vars);
                }
                for _ in 0..MAX_LOOP_ITERS {
                    if let Some(cond) = &afc.condition
                        && eval_arith_cond(&cond.value, &self.vars) == 0
                    {
                        break;
                    }
                    let chunk = self.eval_compound_list(&afc.body.list, stdin);
                    push_capped(&mut out, &chunk);
                    if let Some(upd) = &afc.updater {
                        eval_arith_stmt(&upd.value, &mut self.vars);
                    }
                }
                out
            }
            CompoundCommand::WhileClause(wc) => {
                let mut out = String::new();
                for _ in 0..MAX_LOOP_ITERS {
                    let _ = self.eval_compound_list(&wc.0, stdin);
                    if self.last_status != 0 {
                        break;
                    }
                    let chunk = self.eval_compound_list(&wc.1.list, stdin);
                    push_capped(&mut out, &chunk);
                }
                out
            }
            CompoundCommand::UntilClause(uc) => {
                let mut out = String::new();
                for _ in 0..MAX_LOOP_ITERS {
                    let _ = self.eval_compound_list(&uc.0, stdin);
                    if self.last_status == 0 {
                        break;
                    }
                    let chunk = self.eval_compound_list(&uc.1.list, stdin);
                    push_capped(&mut out, &chunk);
                }
                out
            }
            CompoundCommand::IfClause(ic) => {
                let _ = self.eval_compound_list(&ic.condition, stdin);
                if self.last_status == 0 {
                    return self.eval_compound_list(&ic.then, stdin);
                }
                if let Some(elses) = &ic.elses {
                    for e in elses {
                        if let Some(cond) = &e.condition {
                            let _ = self.eval_compound_list(cond, stdin);
                            if self.last_status == 0 {
                                return self.eval_compound_list(&e.body, stdin);
                            }
                        } else {
                            return self.eval_compound_list(&e.body, stdin);
                        }
                    }
                }
                String::new()
            }
            _ => String::new(),
        }
    }

    fn eval_simple(&mut self, sc: &SimpleCommand, stdin: &str) -> String {
        let mut assignments: Vec<(String, String, bool)> = Vec::new();
        let mut redirs: Vec<&IoRedirect> = Vec::new();
        let mut words: Vec<String> = Vec::new();

        if let Some(prefix) = &sc.prefix {
            for item in &prefix.0 {
                match item {
                    CommandPrefixOrSuffixItem::AssignmentWord(assign, _) => {
                        if let AssignmentName::VariableName(name) = &assign.name {
                            let val = match &assign.value {
                                AssignmentValue::Scalar(w) => self.expand_word(&w.value),
                                AssignmentValue::Array(elems) => elems
                                    .iter()
                                    .map(|(_, w)| self.expand_word(&w.value))
                                    .collect::<Vec<_>>()
                                    .join(" "),
                            };
                            assignments.push((name.clone(), val, assign.append));
                        }
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(r) => redirs.push(r),
                    CommandPrefixOrSuffixItem::Word(w) => {
                        words.extend(self.expand_word_split(&w.value));
                    }
                    CommandPrefixOrSuffixItem::ProcessSubstitution(_, sub) => {
                        let sub_out = self.eval_compound_list(&sub.list, "");
                        let path = format!("/dev/fd/{}", 60 + self.vfs.len());
                        self.vfs.insert(path.clone(), sub_out);
                        words.push(path);
                    }
                }
            }
        }

        if let Some(w) = &sc.word_or_name {
            words.extend(self.expand_word_split(&w.value));
        }

        if let Some(suffix) = &sc.suffix {
            for item in &suffix.0 {
                match item {
                    CommandPrefixOrSuffixItem::Word(w) => {
                        words.extend(self.expand_word_split(&w.value));
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(r) => redirs.push(r),
                    CommandPrefixOrSuffixItem::AssignmentWord(assign, w) => {
                        if words.is_empty() {
                            if let AssignmentName::VariableName(name) = &assign.name {
                                let val = match &assign.value {
                                    AssignmentValue::Scalar(sw) => self.expand_word(&sw.value),
                                    AssignmentValue::Array(_) => String::new(),
                                };
                                assignments.push((name.clone(), val, assign.append));
                            }
                        } else {
                            words.extend(self.expand_word_split(&w.value));
                        }
                    }
                    CommandPrefixOrSuffixItem::ProcessSubstitution(_, sub) => {
                        let sub_out = self.eval_compound_list(&sub.list, "");
                        let path = format!("/dev/fd/{}", 60 + self.vfs.len());
                        self.vfs.insert(path.clone(), sub_out);
                        words.push(path);
                    }
                }
            }
        }

        if words.is_empty() {
            for (k, v, append) in assignments {
                if append {
                    let entry = self.vars.entry(k).or_default();
                    push_capped(entry, &v);
                } else {
                    self.vars.insert(k, v);
                }
            }
            self.last_status = 0;
            return String::new();
        }

        // Compute effective stdin from input redirects (if any)
        let mut effective_stdin = stdin.to_string();
        for r in &redirs {
            match r {
                IoRedirect::HereString(_, w) => {
                    effective_stdin = format!("{}\n", self.expand_word(&w.value));
                }
                IoRedirect::HereDocument(_, hd) => {
                    effective_stdin = self.expand_word(&hd.doc.value);
                }
                IoRedirect::File(_, IoFileRedirectKind::Read, IoFileRedirectTarget::Filename(w)) => {
                    let expanded = self.expand_word(&w.value);
                    let path = self.normalize_path(&expanded);
                    if let Some(data) = self.vfs.get(&path) {
                        effective_stdin = data.clone();
                    }
                }
                IoRedirect::File(
                    _,
                    IoFileRedirectKind::Read,
                    IoFileRedirectTarget::ProcessSubstitution(_, sub),
                ) => {
                    effective_stdin = self.eval_compound_list(&sub.list, "");
                }
                _ => {}
            }
        }

        // Temporarily apply prefix env assignments
        let saved: Vec<(String, Option<String>)> = assignments
            .iter()
            .map(|(k, _, _)| (k.clone(), self.vars.get(k).cloned()))
            .collect();
        for (k, v, append) in assignments {
            if append {
                let entry = self.vars.entry(k).or_default();
                push_capped(entry, &v);
            } else {
                self.vars.insert(k, v);
            }
        }

        let mut out = self.dispatch_command(&words, &effective_stdin);

        for (k, prev) in saved {
            match prev {
                Some(v) => {
                    self.vars.insert(k, v);
                }
                None => {
                    self.vars.remove(&k);
                }
            }
        }

        self.apply_output_redirs_refs(&redirs, &mut out);
        out
    }

    fn apply_output_redirs(&mut self, redirs: &[IoRedirect], out: &mut String) {
        let refs: Vec<&IoRedirect> = redirs.iter().collect();
        self.apply_output_redirs_refs(&refs, out);
    }

    fn apply_output_redirs_refs(&mut self, redirs: &[&IoRedirect], out: &mut String) {
        for r in redirs {
            let (target_word, append) = match r {
                IoRedirect::File(
                    fd,
                    IoFileRedirectKind::Write | IoFileRedirectKind::Clobber,
                    IoFileRedirectTarget::Filename(w),
                ) if fd.is_none() || *fd == Some(1) => (w, false),
                IoRedirect::File(
                    fd,
                    IoFileRedirectKind::Append,
                    IoFileRedirectTarget::Filename(w),
                ) if fd.is_none() || *fd == Some(1) => (w, true),
                IoRedirect::OutputAndError(w, app) => (w, *app),
                _ => continue,
            };
            let expanded = self.expand_word(&target_word.value);
            let path = self.normalize_path(&expanded);
            if path == "/dev/null" {
                out.clear();
                continue;
            }
            if append {
                let entry = self.vfs.entry(path.clone()).or_default();
                push_capped(entry, out);
                let data = entry.clone();
                host_write(&path, &data);
            } else {
                self.vfs.insert(path.clone(), out.clone());
                host_write(&path, out);
            }
            out.clear();
        }
    }

    fn dispatch_command(&mut self, words: &[String], stdin: &str) -> String {
        if words.is_empty() {
            return String::new();
        }
        let mut idx = 0;
        // Peel common transparent wrappers
        while idx < words.len() {
            let base = basename(&words[idx]);
            match base {
                "sudo" | "doas" | "nohup" | "command" | "builtin" => {
                    idx += 1;
                    while idx < words.len() && words[idx].starts_with('-') {
                        let f = &words[idx];
                        idx += 1;
                        if matches!(f.as_str(), "-u" | "-g" | "-C" | "-p") && idx < words.len() {
                            idx += 1;
                        }
                    }
                }
                "env" => {
                    idx += 1;
                    while idx < words.len()
                        && (words[idx].starts_with('-') || words[idx].contains('='))
                    {
                        idx += 1;
                    }
                }
                "nice" => {
                    idx += 1;
                    if idx < words.len() && words[idx] == "-n" {
                        idx += 2;
                    }
                }
                "timeout" => {
                    idx += 1;
                    while idx < words.len() && words[idx].starts_with('-') {
                        idx += 1;
                    }
                    if idx < words.len() {
                        idx += 1; // duration
                    }
                }
                _ => break,
            }
        }
        if idx >= words.len() {
            return String::new();
        }
        let cmd = &words[idx];
        let args = &words[idx + 1..];
        let base = basename(cmd);
        self.last_status = 0;

        match base {
            "true" | ":" | "chmod" | "chown" | "sleep" => String::new(),
            "false" => {
                self.last_status = 1;
                String::new()
            }
            "export" | "local" | "declare" | "typeset" => {
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.vars.insert(k.to_string(), v.to_string());
                    }
                }
                String::new()
            }
            "echo" => builtin_echo(args),
            "printf" => builtin_printf(args),
            "tr" => builtin_tr(args, stdin),
            "rev" => builtin_rev(stdin),
            "base64" => builtin_base64(args, stdin),
            "xxd" => builtin_xxd(args, stdin),
            "sed" => builtin_sed(args, stdin),
            "awk" | "gawk" | "mawk" => builtin_awk(args, stdin),
            "xargs" => self.builtin_xargs(args, stdin),
            "cut" => builtin_cut(args, stdin),
            "head" => builtin_head(args, stdin),
            "tail" => builtin_tail(args, stdin),
            "cat" => self.builtin_cat(args, stdin),
            "tee" => self.builtin_tee(args, stdin),
            "cp" | "mv" => self.builtin_cp_mv(base == "mv", args),
            "curl" => self.honey_curl(args),
            "wget" => self.honey_wget(args),
            "nc" | "ncat" | "netcat" => self.honey_netcat(args),
            "openssl" => self.honey_openssl(args),
            "eval" => {
                let joined = args.join(" ");
                host_exec("eval", &joined);
                self.eval_script(&joined).unwrap_or_default()
            }
            "source" | "." => {
                if let Some(p) = args.first() {
                    self.run_vfs_file("source", p)
                } else {
                    String::new()
                }
            }
            "sh" | "bash" | "dash" | "zsh" | "ksh" => self.honey_shell_exec(base, args, stdin),
            "python" | "python3" | "node" | "perl" | "ruby" | "php" => {
                self.honey_interp_exec(base, args, stdin)
            }
            _ => {
                // User-defined shell function invocation (`f() { ...; }; f arg`)
                if let Some(func) = self.funcs.get(cmd).cloned() {
                    if self.depth < MAX_EVAL_DEPTH {
                        self.depth += 1;
                        let saved_pos = std::mem::replace(&mut self.positional, args.to_vec());
                        let mut out = self.eval_compound(&func.body.0, stdin);
                        if let Some(rlist) = &func.body.1 {
                            self.apply_output_redirs(&rlist.0, &mut out);
                        }
                        self.positional = saved_pos;
                        self.depth -= 1;
                        return out;
                    }
                    return String::new();
                }
                // Direct execution of a downloaded file in VFS (e.g. `./a`, `/tmp/a`)
                let norm = self.normalize_path(cmd);
                if let Some(contents) = self.vfs.get(&norm).cloned() {
                    host_exec("direct", &contents);
                    if !self.is_pure_taint(&contents) {
                        return self.eval_script(&contents).unwrap_or_default();
                    }
                }
                String::new()
            }
        }
    }

    fn honey_curl(&mut self, args: &[String]) -> String {
        let mut out_file: Option<String> = None;
        let mut remote_name = false;
        let mut urls: Vec<String> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "-o" || a == "--output" {
                if let Some(p) = args.get(i + 1) {
                    out_file = Some(p.clone());
                    i += 2;
                    continue;
                }
            } else if a == "-O" || a == "--remote-name" {
                remote_name = true;
            } else if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 {
                let flags = &a[1..];
                if let Some(pos) = flags.find('o') {
                    let rest = &flags[pos + 1..];
                    if !rest.is_empty() {
                        out_file = Some(rest.to_string());
                    } else if let Some(p) = args.get(i + 1) {
                        out_file = Some(p.clone());
                        i += 2;
                        continue;
                    }
                }
                if flags.contains('O') {
                    remote_name = true;
                }
                // Skip option argument for value-taking short flags
                if flags.ends_with(|c| matches!(c, 'H' | 'A' | 'X' | 'd' | 'u' | 'e' | 'b' | 'm'))
                    && i + 1 < args.len()
                {
                    i += 2;
                    continue;
                }
            } else if a.starts_with("--") {
                if matches!(
                    a.as_str(),
                    "--header" | "--user-agent" | "--request" | "--data" | "--data-binary" | "--max-time"
                ) && i + 1 < args.len()
                {
                    i += 2;
                    continue;
                }
            } else if looks_like_url(a) {
                urls.push(a.clone());
            }
            i += 1;
        }

        let mut combined = String::new();
        for u in &urls {
            let taint = self.fetch_tainted(u);
            push_capped(&mut combined, &taint);
        }
        if let Some(path) = out_file {
            if path != "-" {
                let norm = self.normalize_path(&path);
                self.vfs.insert(norm.clone(), combined.clone());
                host_write(&norm, &combined);
                return String::new();
            }
        } else if remote_name && let Some(u) = urls.first() {
            let fname = u.rsplit('/').next().unwrap_or("index.html");
            let norm = self.normalize_path(fname);
            self.vfs.insert(norm.clone(), combined.clone());
            host_write(&norm, &combined);
            return String::new();
        }
        combined
    }

    fn honey_wget(&mut self, args: &[String]) -> String {
        let mut out_file: Option<String> = None;
        let mut urls: Vec<String> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "-O" || a == "--output-document" {
                if let Some(p) = args.get(i + 1) {
                    out_file = Some(p.clone());
                    i += 2;
                    continue;
                }
            } else if let Some(rest) = a.strip_prefix("-O") {
                out_file = Some(rest.to_string());
            } else if a.starts_with('-') && !a.starts_with("--") && a.contains('O') {
                if let Some(pos) = a.find('O') {
                    let rest = &a[pos + 1..];
                    if !rest.is_empty() {
                        out_file = Some(rest.to_string());
                    } else if let Some(p) = args.get(i + 1) {
                        out_file = Some(p.clone());
                        i += 2;
                        continue;
                    }
                }
            } else if !a.starts_with('-') && looks_like_url(a) {
                urls.push(a.clone());
            }
            i += 1;
        }

        let mut combined = String::new();
        for u in &urls {
            let taint = self.fetch_tainted(u);
            push_capped(&mut combined, &taint);
        }
        match out_file.as_deref() {
            Some("-") => combined,
            Some(path) => {
                let norm = self.normalize_path(path);
                self.vfs.insert(norm.clone(), combined.clone());
                host_write(&norm, &combined);
                String::new()
            }
            None => {
                if let Some(u) = urls.first() {
                    let fname = u.rsplit('/').next().unwrap_or("index.html");
                    let norm = self.normalize_path(fname);
                    self.vfs.insert(norm.clone(), combined.clone());
                    host_write(&norm, &combined);
                }
                String::new()
            }
        }
    }

    fn honey_shell_exec(&mut self, interp: &str, args: &[String], stdin: &str) -> String {
        // Check for `-c <script>` (or `-lc`, `-ec`, etc.)
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "-c" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c')) {
                if let Some(script) = args.get(i + 1) {
                    host_exec(interp, script);
                    return self.eval_script(script).unwrap_or_default();
                }
            }
            if !a.starts_with('-') {
                // File argument: only tainted if that path was written in VFS
                return self.run_vfs_file(interp, a);
            }
            i += 1;
        }
        // No file or -c arg: shell executes stdin!
        if !stdin.trim().is_empty() {
            host_exec(interp, stdin);
            if !self.is_pure_taint(stdin) {
                return self.eval_script(stdin).unwrap_or_default();
            }
        }
        String::new()
    }

    fn honey_netcat(&mut self, args: &[String]) -> String {
        let mut positional = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if matches!(a.as_str(), "-e" | "-c" | "-w" | "-p" | "-s") {
                i += 2;
                continue;
            }
            if a.starts_with('-') {
                // `-z` / `-zv` is a port probe, not a download
                if a.contains('z') {
                    return String::new();
                }
                i += 1;
                continue;
            }
            positional.push(a.as_str());
            i += 1;
        }
        if positional.len() >= 2 {
            let host = positional[0];
            let port = positional[1];
            if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
                return self.fetch_tainted(&format!("http://{host}:{port}/"));
            }
        }
        String::new()
    }

    fn honey_openssl(&mut self, args: &[String]) -> String {
        if !args.iter().any(|a| a == "s_client") {
            return String::new();
        }
        for i in 0..args.len() {
            if args[i] == "-connect"
                && let Some(target) = args.get(i + 1)
            {
                return self.fetch_tainted(&format!("https://{target}/"));
            }
        }
        String::new()
    }

    fn builtin_xargs(&mut self, args: &[String], stdin: &str) -> String {
        let mut replace_str: Option<String> = None;
        let mut cmd_start = 0;
        while cmd_start < args.len() {
            let a = &args[cmd_start];
            if a == "-I" && let Some(rep) = args.get(cmd_start + 1) {
                replace_str = Some(rep.clone());
                cmd_start += 2;
                continue;
            }
            if let Some(rep) = a.strip_prefix("-I") {
                replace_str = Some(rep.to_string());
                cmd_start += 1;
                continue;
            }
            if a.starts_with('-') {
                cmd_start += 1;
                continue;
            }
            break;
        }
        let template = &args[cmd_start..];
        if template.is_empty() {
            return stdin.to_string();
        }
        let mut out = String::new();
        if let Some(rep) = replace_str {
            for line in stdin.lines().take(32) {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let built: Vec<String> = template.iter().map(|w| w.replace(&rep, t)).collect();
                let chunk = self.dispatch_command(&built, "");
                push_capped(&mut out, &chunk);
            }
        } else {
            let mut built = template.to_vec();
            built.extend(stdin.split_whitespace().take(64).map(str::to_string));
            out = self.dispatch_command(&built, "");
        }
        out
    }

    fn honey_interp_exec(&mut self, interp: &str, args: &[String], stdin: &str) -> String {
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if matches!(a.as_str(), "-c" | "-e" | "-r") {
                if let Some(code) = args.get(i + 1) {
                    host_exec(interp, code);
                }
                return String::new();
            }
            if a == "-" {
                if !stdin.trim().is_empty() {
                    host_exec(interp, stdin);
                }
                return String::new();
            }
            if !a.starts_with('-') {
                let norm = self.normalize_path(a);
                if let Some(contents) = self.vfs.get(&norm).cloned() {
                    host_exec(interp, &contents);
                }
                return String::new();
            }
            i += 1;
        }
        if !stdin.trim().is_empty() {
            host_exec(interp, stdin);
        }
        String::new()
    }

    fn run_vfs_file(&mut self, interp: &str, path: &str) -> String {
        let norm = self.normalize_path(path);
        if let Some(contents) = self.vfs.get(&norm).cloned() {
            host_exec(interp, &contents);
            if !self.is_pure_taint(&contents) {
                return self.eval_script(&contents).unwrap_or_default();
            }
        }
        String::new()
    }

    fn builtin_cat(&self, args: &[String], stdin: &str) -> String {
        let files: Vec<&String> = args.iter().filter(|a| !a.starts_with('-') || *a == "-").collect();
        if files.is_empty() {
            return stdin.to_string();
        }
        let mut out = String::new();
        for f in files {
            if f == "-" {
                push_capped(&mut out, stdin);
            } else {
                let norm = self.normalize_path(f);
                if let Some(data) = self.vfs.get(&norm) {
                    push_capped(&mut out, data);
                }
            }
        }
        out
    }

    fn builtin_tee(&mut self, args: &[String], stdin: &str) -> String {
        let append = args.iter().any(|a| a == "-a" || a == "--append");
        for a in args {
            if a.starts_with('-') {
                continue;
            }
            let norm = self.normalize_path(a);
            if append {
                let entry = self.vfs.entry(norm.clone()).or_default();
                push_capped(entry, stdin);
                let data = entry.clone();
                host_write(&norm, &data);
            } else {
                self.vfs.insert(norm.clone(), stdin.to_string());
                host_write(&norm, stdin);
            }
        }
        stdin.to_string()
    }

    fn builtin_cp_mv(&mut self, remove_src: bool, args: &[String]) -> String {
        let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
        if paths.len() >= 2 {
            let src = self.normalize_path(paths[0]);
            let dst = self.normalize_path(paths[1]);
            let data = if remove_src {
                self.vfs.remove(&src)
            } else {
                self.vfs.get(&src).cloned()
            };
            if let Some(d) = data {
                self.vfs.insert(dst.clone(), d.clone());
                host_write(&dst, &d);
            }
        }
        String::new()
    }

    fn normalize_path(&self, raw: &str) -> String {
        let expanded = if let Some(rest) = raw.strip_prefix("~/") {
            format!("/home/user/{rest}")
        } else if raw == "~" {
            "/home/user".to_string()
        } else if raw.starts_with('/') {
            raw.to_string()
        } else {
            format!("/work/{raw}")
        };
        let mut parts: Vec<&str> = Vec::new();
        for seg in expanded.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                s => parts.push(s),
            }
        }
        format!("/{}", parts.join("/"))
    }

    fn expand_word_split(&mut self, raw: &str) -> Vec<String> {
        let opts = brush_parser::ParserOptions::default();
        let Ok(pieces) = word::parse(raw, &opts) else {
            return vec![raw.to_string()];
        };
        let has_quotes = pieces.iter().any(|p| {
            matches!(
                p.piece,
                WordPiece::SingleQuotedText(_)
                    | WordPiece::DoubleQuotedSequence(_)
                    | WordPiece::AnsiCQuotedText(_)
            )
        });
        let expanded = self.expand_pieces(&pieces);
        if has_quotes {
            return vec![expanded];
        }
        let ifs = self.vars.get("IFS").cloned().unwrap_or_else(|| " \t\n".into());
        if ifs.is_empty() {
            return if expanded.is_empty() { vec![] } else { vec![expanded] };
        }
        expanded
            .split(|c: char| ifs.contains(c))
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn expand_word(&mut self, raw: &str) -> String {
        let opts = brush_parser::ParserOptions::default();
        let Ok(pieces) = word::parse(raw, &opts) else {
            return raw.to_string();
        };
        self.expand_pieces(&pieces)
    }

    fn expand_pieces(&mut self, pieces: &[WordPieceWithSource]) -> String {
        let mut out = String::new();
        for p in pieces {
            let part = self.expand_piece(&p.piece);
            push_capped(&mut out, &part);
        }
        out
    }

    fn expand_piece(&mut self, piece: &WordPiece) -> String {
        match piece {
            WordPiece::Text(s) | WordPiece::SingleQuotedText(s) => s.clone(),
            WordPiece::AnsiCQuotedText(s) => unescape_ansi_c(s),
            WordPiece::EscapeSequence(s) => s.strip_prefix('\\').unwrap_or(s).to_string(),
            WordPiece::DoubleQuotedSequence(inner)
            | WordPiece::GettextDoubleQuotedSequence(inner) => self.expand_pieces(inner),
            WordPiece::TildeExpansion(_) => "/home/user".to_string(),
            WordPiece::ParameterExpansion(pe) => self.eval_param_expr(pe),
            WordPiece::CommandSubstitution(cmd) | WordPiece::BackquotedCommandSubstitution(cmd) => {
                let out = self.eval_script(cmd).unwrap_or_default();
                out.trim_end_matches('\n').to_string()
            }
            WordPiece::ArithmeticExpression(expr) => {
                eval_simple_arith(&expr.value, &self.vars).to_string()
            }
        }
    }

    fn get_param(&self, param: &Parameter) -> Option<String> {
        match param {
            Parameter::Named(name) => self.vars.get(name).cloned(),
            Parameter::Positional(n) => {
                if *n == 0 {
                    Some("sh".to_string())
                } else {
                    self.positional.get((*n - 1) as usize).cloned()
                }
            }
            Parameter::Special(sp) => match sp {
                SpecialParameter::AllPositionalParameters { .. } => {
                    Some(self.positional.join(" "))
                }
                SpecialParameter::PositionalParameterCount => {
                    Some(self.positional.len().to_string())
                }
                SpecialParameter::LastExitStatus => Some(self.last_status.to_string()),
                _ => None,
            },
            _ => None,
        }
    }

    fn eval_param_expr(&mut self, pe: &ParameterExpr) -> String {
        match pe {
            ParameterExpr::Parameter { parameter, indirect } => {
                let v = self.get_param(parameter).unwrap_or_default();
                if *indirect {
                    self.vars.get(&v).cloned().unwrap_or_default()
                } else {
                    v
                }
            }
            ParameterExpr::UseDefaultValues {
                parameter,
                default_value,
                ..
            } => {
                let v = self.get_param(parameter).unwrap_or_default();
                if v.is_empty() {
                    default_value.as_deref().map(|d| self.expand_word(d)).unwrap_or_default()
                } else {
                    v
                }
            }
            ParameterExpr::ParameterLength { parameter, .. } => {
                self.get_param(parameter).map_or(0, |v| v.chars().count()).to_string()
            }
            ParameterExpr::Substring {
                parameter,
                offset,
                length,
                ..
            } => {
                let val = self.get_param(parameter).unwrap_or_default();
                let chars: Vec<char> = val.chars().collect();
                let len_i = chars.len() as i64;
                let mut off = eval_simple_arith(&offset.value, &self.vars);
                if off < 0 {
                    off = (len_i + off).max(0);
                }
                let start = (off as usize).min(chars.len());
                let end = match length {
                    Some(l) => {
                        let lv = eval_simple_arith(&l.value, &self.vars);
                        if lv < 0 {
                            (len_i + lv).max(start as i64) as usize
                        } else {
                            (start + lv as usize).min(chars.len())
                        }
                    }
                    None => chars.len(),
                };
                chars[start..end].iter().collect()
            }
            ParameterExpr::ReplaceSubstring {
                parameter,
                pattern,
                replacement,
                match_kind,
                ..
            } => {
                let val = self.get_param(parameter).unwrap_or_default();
                let pat = self.expand_word(pattern);
                let rep = replacement.as_deref().map(|r| self.expand_word(r)).unwrap_or_default();
                if pat.is_empty() {
                    return val;
                }
                match match_kind {
                    SubstringMatchKind::Anywhere => val.replace(&pat, &rep),
                    SubstringMatchKind::FirstOccurrence => val.replacen(&pat, &rep, 1),
                    SubstringMatchKind::Prefix => val
                        .strip_prefix(&pat)
                        .map(|rest| format!("{rep}{rest}"))
                        .unwrap_or(val),
                    SubstringMatchKind::Suffix => val
                        .strip_suffix(&pat)
                        .map(|rest| format!("{rest}{rep}"))
                        .unwrap_or(val),
                }
            }
            ParameterExpr::RemoveSmallestPrefixPattern { parameter, pattern, .. }
            | ParameterExpr::RemoveLargestPrefixPattern { parameter, pattern, .. } => {
                let val = self.get_param(parameter).unwrap_or_default();
                let pat = pattern.as_deref().map(|p| self.expand_word(p)).unwrap_or_default();
                val.strip_prefix(&pat).unwrap_or(&val).to_string()
            }
            ParameterExpr::RemoveSmallestSuffixPattern { parameter, pattern, .. }
            | ParameterExpr::RemoveLargestSuffixPattern { parameter, pattern, .. } => {
                let val = self.get_param(parameter).unwrap_or_default();
                let pat = pattern.as_deref().map(|p| self.expand_word(p)).unwrap_or_default();
                val.strip_suffix(&pat).unwrap_or(&val).to_string()
            }
            ParameterExpr::LowercasePattern { parameter, .. }
            | ParameterExpr::LowercaseFirstChar { parameter, .. } => {
                self.get_param(parameter).unwrap_or_default().to_ascii_lowercase()
            }
            ParameterExpr::UppercasePattern { parameter, .. }
            | ParameterExpr::UppercaseFirstChar { parameter, .. } => {
                self.get_param(parameter).unwrap_or_default().to_ascii_uppercase()
            }
            _ => String::new(),
        }
    }
}

type AndOrListRef<'a> = ast::AndOrList;

fn basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

fn looks_like_url(s: &str) -> bool {
    s.contains("://")
        || s.starts_with("http:")
        || s.starts_with("https:")
        || (s.contains('.') && !s.starts_with('/') && !s.starts_with('.'))
}

fn builtin_echo(args: &[String]) -> String {
    let mut no_nl = false;
    let mut escapes = false;
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') && args[i].len() > 1 {
        let flags = &args[i][1..];
        if flags.chars().all(|c| matches!(c, 'n' | 'e' | 'E')) {
            if flags.contains('n') {
                no_nl = true;
            }
            if flags.contains('e') {
                escapes = true;
            }
            if flags.contains('E') {
                escapes = false;
            }
            i += 1;
        } else {
            break;
        }
    }
    let joined = args[i..].join(" ");
    let mut out = if escapes { unescape_ansi_c(&joined) } else { joined };
    if !no_nl {
        out.push('\n');
    }
    out
}

fn builtin_printf(args: &[String]) -> String {
    let Some(fmt) = args.first() else {
        return String::new();
    };
    let rest = &args[1..];
    let mut out = String::new();
    let mut arg_idx = 0;
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('s') => {
                    if let Some(a) = rest.get(arg_idx) {
                        out.push_str(a);
                        arg_idx += 1;
                    }
                }
                Some('b') => {
                    if let Some(a) = rest.get(arg_idx) {
                        out.push_str(&unescape_ansi_c(a));
                        arg_idx += 1;
                    }
                }
                Some('c') => {
                    if let Some(a) = rest.get(arg_idx) {
                        if let Some(ch) = a.chars().next() {
                            out.push(ch);
                        }
                        arg_idx += 1;
                    }
                }
                Some('d' | 'i') => {
                    if let Some(a) = rest.get(arg_idx) {
                        out.push_str(a);
                        arg_idx += 1;
                    }
                }
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else if c == '\\' {
            let mut tmp = String::from("\\");
            if let Some(n) = chars.next() {
                tmp.push(n);
                if n == 'x' {
                    for _ in 0..2 {
                        if let Some(&h) = chars.peek()
                            && h.is_ascii_hexdigit()
                        {
                            tmp.push(chars.next().unwrap());
                        }
                    }
                } else if ('0'..='7').contains(&n) {
                    for _ in 0..2 {
                        if let Some(&o) = chars.peek()
                            && ('0'..='7').contains(&o)
                        {
                            tmp.push(chars.next().unwrap());
                        }
                    }
                }
            }
            out.push_str(&unescape_ansi_c(&tmp));
        } else {
            out.push(c);
        }
    }
    out
}

fn expand_tr_set(spec: &str) -> Vec<char> {
    let unescaped = unescape_ansi_c(spec);
    let chars: Vec<char> = unescaped.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i + 1] == '-' {
            let start = chars[i] as u32;
            let end = chars[i + 2] as u32;
            if start <= end && end - start <= 256 {
                for cp in start..=end {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
                i += 3;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn builtin_tr(args: &[String], stdin: &str) -> String {
    let mut delete = false;
    let mut sets: Vec<&String> = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && sets.is_empty() {
            if a.contains('d') {
                delete = true;
            }
        } else {
            sets.push(a);
        }
    }
    if delete {
        let Some(s1) = sets.first() else {
            return stdin.to_string();
        };
        let del = expand_tr_set(s1);
        return stdin.chars().filter(|c| !del.contains(c)).collect();
    }
    if sets.len() >= 2 {
        let s1 = expand_tr_set(sets[0]);
        let s2 = expand_tr_set(sets[1]);
        if s1.is_empty() || s2.is_empty() {
            return stdin.to_string();
        }
        return stdin
            .chars()
            .map(|c| match s1.iter().position(|&x| x == c) {
                Some(pos) => s2[pos.min(s2.len() - 1)],
                None => c,
            })
            .collect();
    }
    stdin.to_string()
}

fn builtin_rev(stdin: &str) -> String {
    let trailing_nl = stdin.ends_with('\n');
    let mut out = stdin
        .lines()
        .map(|l| l.chars().rev().collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    if trailing_nl {
        out.push('\n');
    }
    out
}

fn builtin_base64(args: &[String], stdin: &str) -> String {
    let decode = args.iter().any(|a| a == "-d" || a == "-D" || a == "--decode");
    if decode {
        let cleaned: String = stdin.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned))
            .unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        base64::engine::general_purpose::STANDARD.encode(stdin.as_bytes())
    }
}

fn builtin_xxd(args: &[String], stdin: &str) -> String {
    let revert = args.iter().any(|a| a.starts_with('-') && a.contains('r'));
    if !revert {
        return stdin.to_string();
    }
    let hex: String = stdin.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    for chunk in raw.chunks_exact(2) {
        if let Ok(s) = std::str::from_utf8(chunk)
            && let Ok(b) = u8::from_str_radix(s, 16)
        {
            bytes.push(b);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn builtin_sed(args: &[String], stdin: &str) -> String {
    let mut exprs: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-e" {
            if let Some(e) = args.get(i + 1) {
                exprs.push(e);
                i += 2;
                continue;
            }
        } else if !args[i].starts_with('-') {
            exprs.push(&args[i]);
        }
        i += 1;
    }
    let mut cur = stdin.to_string();
    for e in exprs {
        let mut chars = e.chars();
        match chars.next() {
            Some('s') => {
                let Some(delim) = chars.next() else { continue };
                let parts: Vec<&str> = e[2..].split(delim).collect();
                if parts.len() >= 2 {
                    let pat = parts[0];
                    let rep = parts[1];
                    let global = parts.get(2).is_some_and(|f| f.contains('g'));
                    if !pat.is_empty() {
                        cur = if global {
                            cur.replace(pat, rep)
                        } else {
                            cur.replacen(pat, rep, 1)
                        };
                    }
                }
            }
            Some('y') => {
                let Some(delim) = chars.next() else { continue };
                let parts: Vec<&str> = e[2..].split(delim).collect();
                if parts.len() >= 2 {
                    let s1: Vec<char> = parts[0].chars().collect();
                    let s2: Vec<char> = parts[1].chars().collect();
                    if s1.len() == s2.len() {
                        cur = cur
                            .chars()
                            .map(|c| match s1.iter().position(|&x| x == c) {
                                Some(pos) => s2[pos],
                                None => c,
                            })
                            .collect();
                    }
                }
            }
            _ => {}
        }
    }
    cur
}

fn builtin_cut(args: &[String], stdin: &str) -> String {
    let mut delim = '\t';
    let mut field: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-d" {
            if let Some(d) = args.get(i + 1) {
                delim = d.chars().next().unwrap_or('\t');
                i += 2;
                continue;
            }
        } else if let Some(d) = a.strip_prefix("-d") {
            delim = d.chars().next().unwrap_or('\t');
        } else if a == "-f" {
            if let Some(f) = args.get(i + 1) {
                field = f.parse().ok();
                i += 2;
                continue;
            }
        } else if let Some(f) = a.strip_prefix("-f") {
            field = f.parse().ok();
        }
        i += 1;
    }
    let Some(idx) = field.and_then(|f| f.checked_sub(1)) else {
        return stdin.to_string();
    };
    stdin
        .lines()
        .map(|l| l.split(delim).nth(idx).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn builtin_head(args: &[String], stdin: &str) -> String {
    let mut n_lines = 10usize;
    let mut n_bytes: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" && let Some(v) = args.get(i + 1) {
            n_lines = v.parse().unwrap_or(10);
            i += 2;
            continue;
        }
        if args[i] == "-c" && let Some(v) = args.get(i + 1) {
            n_bytes = v.parse().ok();
            i += 2;
            continue;
        }
        i += 1;
    }
    if let Some(b) = n_bytes {
        return cap_str(stdin, b).to_string();
    }
    stdin.lines().take(n_lines).collect::<Vec<_>>().join("\n")
}

fn builtin_tail(args: &[String], stdin: &str) -> String {
    let mut skip_from: Option<usize> = None;
    let mut last_n = 10usize;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" && let Some(v) = args.get(i + 1) {
            if let Some(plus) = v.strip_prefix('+') {
                skip_from = plus.parse::<usize>().ok().map(|k| k.saturating_sub(1));
            } else {
                last_n = v.parse().unwrap_or(10);
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    let lines: Vec<&str> = stdin.lines().collect();
    if let Some(skip) = skip_from {
        return lines.into_iter().skip(skip).collect::<Vec<_>>().join("\n");
    }
    let start = lines.len().saturating_sub(last_n);
    lines[start..].join("\n")
}

fn unescape_ansi_c(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('x') => {
                let mut hex = String::new();
                for _ in 0..2 {
                    if let Some(&h) = chars.peek()
                        && h.is_ascii_hexdigit()
                    {
                        hex.push(chars.next().unwrap());
                    }
                }
                if let Ok(b) = u8::from_str_radix(&hex, 16) {
                    out.push(b as char);
                }
            }
            Some(d) if ('0'..='7').contains(&d) => {
                let mut oct = String::from(d);
                for _ in 0..2 {
                    if let Some(&o) = chars.peek()
                        && ('0'..='7').contains(&o)
                    {
                        oct.push(chars.next().unwrap());
                    }
                }
                if let Ok(b) = u8::from_str_radix(&oct, 8) {
                    out.push(b as char);
                }
            }
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

fn builtin_awk(args: &[String], stdin: &str) -> String {
    let mut fs: Option<&str> = None;
    let mut prog: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-F" && let Some(sep) = args.get(i + 1) {
            fs = Some(sep.as_str());
            i += 2;
            continue;
        }
        if let Some(sep) = a.strip_prefix("-F") {
            fs = Some(sep);
            i += 1;
            continue;
        }
        if !a.starts_with('-') && prog.is_none() {
            prog = Some(a.as_str());
        }
        i += 1;
    }
    let Some(prog) = prog.map(str::trim) else {
        return stdin.to_string();
    };
    if prog == "1" || prog == "{print}" || prog == "{ print }" || prog == "{print $0}" {
        return stdin.to_string();
    }
    // Simple `{print $N}` field extraction
    if let Some(inner) = prog.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let trimmed = inner.trim();
        if let Some(rest) = trimmed.strip_prefix("print")
            && let Some(num) = rest.trim().strip_prefix('$')
            && let Ok(n) = num.trim().parse::<usize>()
        {
            if n == 0 {
                return stdin.to_string();
            }
            return stdin
                .lines()
                .map(|line| {
                    let fields: Vec<&str> = match fs {
                        Some(sep) if !sep.is_empty() => line.split(sep).collect(),
                        _ => line.split_whitespace().collect(),
                    };
                    fields.get(n - 1).copied().unwrap_or("")
                })
                .collect::<Vec<_>>()
                .join("\n");
        }
    }
    stdin.to_string()
}

fn eval_arith_stmt(stmt: &str, vars: &mut BTreeMap<String, String>) {
    let s = stmt.trim();
    if let Some(var) = s.strip_suffix("++").or_else(|| s.strip_prefix("++")) {
        let k = var.trim().to_string();
        let cur = eval_simple_arith(&k, vars);
        vars.insert(k, (cur.saturating_add(1)).to_string());
        return;
    }
    if let Some(var) = s.strip_suffix("--").or_else(|| s.strip_prefix("--")) {
        let k = var.trim().to_string();
        let cur = eval_simple_arith(&k, vars);
        vars.insert(k, (cur.saturating_sub(1)).to_string());
        return;
    }
    if let Some((lhs, rhs)) = s.split_once("+=") {
        let k = lhs.trim().to_string();
        let cur = eval_simple_arith(&k, vars);
        let inc = eval_simple_arith(rhs, vars);
        vars.insert(k, cur.saturating_add(inc).to_string());
        return;
    }
    if let Some((lhs, rhs)) = s.split_once('=')
        && !lhs.ends_with(['<', '>', '!', '='])
    {
        let k = lhs.trim().to_string();
        let val = eval_simple_arith(rhs, vars);
        vars.insert(k, val.to_string());
    }
}

fn eval_arith_cond(cond: &str, vars: &BTreeMap<String, String>) -> i64 {
    let s = cond.trim();
    for (op, cmp) in [
        ("<=", (|a, b| a <= b) as fn(i64, i64) -> bool),
        (">=", |a, b| a >= b),
        ("==", |a, b| a == b),
        ("!=", |a, b| a != b),
        ("<", |a, b| a < b),
        (">", |a, b| a > b),
    ] {
        if let Some((l, r)) = s.split_once(op) {
            return i64::from(cmp(eval_simple_arith(l, vars), eval_simple_arith(r, vars)));
        }
    }
    eval_simple_arith(s, vars)
}

fn eval_simple_arith(expr: &str, vars: &BTreeMap<String, String>) -> i64 {
    let s = expr.trim();
    if let Ok(n) = s.parse::<i64>() {
        return n;
    }
    if let Some((a, b)) = s.split_once('+') {
        return eval_simple_arith(a, vars).saturating_add(eval_simple_arith(b, vars));
    }
    if let Some((a, b)) = s.rsplit_once('-')
        && !a.trim().is_empty()
    {
        return eval_simple_arith(a, vars).saturating_sub(eval_simple_arith(b, vars));
    }
    if let Some((a, b)) = s.split_once('*') {
        return eval_simple_arith(a, vars).saturating_mul(eval_simple_arith(b, vars));
    }
    let var_name = s.strip_prefix('$').unwrap_or(s);
    vars.get(var_name)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn run() -> i32 {
    let input = host_read_input();
    let mut shell = Shell::new();
    match shell.eval_script(&input) {
        Ok(_) => 0,
        Err(_) => 1,
    }
}
