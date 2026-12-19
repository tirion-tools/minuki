//! Follows downloaded files by name and reports when one of them is executed.
//!
//! "A download, then some program on a later line" describes most bug reports and setup guides.
//! What makes a chain dangerous is that the *same file* is fetched and then run, so this module
//! records where each download lands and looks for that name being executed.

use std::collections::HashSet;

const MAX_NESTING: usize = 3;

/// Returns true if `lower` (already lowercased) downloads a file and then runs that file.
pub(crate) fn runs_downloaded_file(lower: &str) -> bool {
    let mut tracker = Tracker::default();
    tracker.scan(lower, 0)
}

/// Persistent cross-snippet filename tracker for document mode (e.g. code block 1 fetches `x.sh`,
/// code block 2 executes `bash x.sh`).
#[derive(Default)]
pub(crate) struct CrossBlockTracker {
    tracker: Tracker,
}

impl CrossBlockTracker {
    /// Scan a lowercased snippet, recording any newly downloaded filenames and returning true if
    /// it executes a filename downloaded in an earlier (or the current) snippet.
    pub(crate) fn scan_snippet(&mut self, lower: &str) -> bool {
        self.tracker.scan(lower, 0)
    }

    pub(crate) fn has_tracked_files(&self) -> bool {
        !self.tracker.files.is_empty()
    }
}

/// Returns the download tools that `lower` runs or may run.
///
/// Any mention counts, however it is wrapped (`powershell -w hidden "irm ..."`, `wsl curl`,
/// `PS C:\> iwr`), except as an argument of a command known not to run it, such as
/// `apt install curl`. An unknown wrapper must never make a download invisible.
pub(crate) fn download_tool_hits(lower: &str) -> Vec<&'static str> {
    let mut hits = Vec::new();
    collect_download_tools(lower, 0, &mut hits);
    hits
}

fn collect_download_tools(text: &str, depth: usize, hits: &mut Vec<&'static str>) {
    for cmd in split_commands(text) {
        if names_tools_without_running_them(&cmd.tokens) {
            continue;
        }
        for token in &cmd.tokens {
            if depth < MAX_NESTING && token.contains(char::is_whitespace) {
                collect_download_tools(nested_command(token), depth + 1, hits);
                continue;
            }
            for word in token.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))) {
                if let Some(label) = download_tool_label(word) {
                    if !hits.contains(&label) {
                        hits.push(label);
                    }
                }
            }
        }
    }
}

/// The command line held in a quoted argument. `cmd /c"..."` glues the switch to it.
fn nested_command(token: &str) -> &str {
    token
        .strip_prefix("/c")
        .or_else(|| token.strip_prefix("/k"))
        .unwrap_or(token)
}

fn download_tool_label(word: &str) -> Option<&'static str> {
    Some(match word.trim_end_matches('.') {
        "curl" => "curl",
        "curl.exe" => "curl.exe",
        "wget" => "wget",
        "wget.exe" => "wget.exe",
        "aria2c" => "aria2c",
        "axel" => "axel",
        "lwp-download" => "lwp-download",
        "irm" => "irm",
        "iwr" => "iwr",
        "invoke-restmethod" => "Invoke-RestMethod",
        "invoke-webrequest" => "Invoke-WebRequest",
        "start-bitstransfer" => "Start-BitsTransfer",
        _ => return None,
    })
}

/// Package managers and lookups that take tool names as arguments. Keep this list short: a command
/// that can run its arguments must never be on it.
fn names_tools_without_running_them(tokens: &[String]) -> bool {
    let tokens = &tokens[skip_wrappers(tokens).min(tokens.len())..];
    let Some(first) = tokens.first() else {
        return false;
    };
    // A quoted argument can hold a whole command line, so only plain words qualify.
    if tokens.iter().any(|t| t.contains(char::is_whitespace)) {
        return false;
    }
    let verb = tokens.iter().skip(1).find(|t| !t.starts_with('-')).map(String::as_str);
    match base_name(first) {
        "apt" | "apt-get" | "aptitude" | "dnf" | "yum" | "zypper" | "brew" | "choco" | "winget"
        | "scoop" | "port" | "snap" | "pkg" => matches!(
            verb,
            Some("install" | "reinstall" | "remove" | "upgrade" | "update" | "search" | "info" | "show" | "list")
        ),
        "apk" => matches!(verb, Some("add" | "del" | "info" | "search")),
        "pacman" | "which" | "where" | "whereis" | "man" | "dpkg" | "rpm" => true,
        _ => false,
    }
}

/// Shortest literal treated as an encoded payload rather than an ordinary argument.
const MIN_ENCODED_LEN: usize = 16;

/// Returns true if `lower` still decodes a Base64 *literal* after unfolding, which means we could
/// not read it: too large, compressed, or garbled in a way the real decoder tolerates.
///
/// Literals only. `base64 -d key.b64` and `echo $SECRET | base64 -d` are ordinary administration.
pub(crate) fn has_undecoded_base64(lower: &str) -> bool {
    has_undecoded_base64_at(lower, 0)
}

fn has_undecoded_base64_at(lower: &str, depth: usize) -> bool {
    if let Some(at) = lower.find("frombase64string(") {
        let arg = lower[at + "frombase64string(".len()..].trim_start();
        if let Some(quote) = arg.chars().next().filter(|c| matches!(c, '"' | '\'')) {
            let literal = arg[1..].split(quote).next().unwrap_or("");
            if literal.len() >= MIN_ENCODED_LEN && !literal.starts_with('$') {
                return true;
            }
        }
    }
    if !lower.contains("base64") {
        return false;
    }

    let is_literal = |t: &String| t.len() >= MIN_ENCODED_LEN && !t.contains(['$', ' ']);
    let mut pipeline_has_literal = false;
    for cmd in split_commands(lower) {
        if !cmd.piped {
            pipeline_has_literal = false;
        }
        // `eval "$(echo ... | base64 -d)"` holds the pipeline in one quoted argument.
        if depth < MAX_NESTING
            && cmd
                .tokens
                .iter()
                .any(|t| t.contains(char::is_whitespace) && has_undecoded_base64_at(t, depth + 1))
        {
            return true;
        }
        let tokens = &cmd.tokens[skip_wrappers(&cmd.tokens).min(cmd.tokens.len())..];
        let Some(first) = tokens.first() else {
            continue;
        };
        let head = base_name(first);
        let args = &tokens[1..];
        let decodes = (matches!(head, "base64" | "gbase64")
            || (head == "openssl" && args.iter().any(|a| a.contains("base64"))))
            && args
                .iter()
                .any(|a| a == "--decode" || (a.starts_with('-') && !a.starts_with("--") && a.contains('d')));
        if decodes {
            let here_string = args
                .iter()
                .skip_while(|a| !a.starts_with("<<<"))
                .any(|a| is_literal(&a.trim_start_matches('<').to_string()));
            if pipeline_has_literal || here_string {
                return true;
            }
        } else if matches!(head, "echo" | "printf") {
            pipeline_has_literal |= args.iter().any(is_literal);
        }
    }
    false
}

/// Returns true if PowerShell's `-EncodedCommand` receives a literal (not a variable).
pub(crate) fn has_encoded_command_literal(lower: &str) -> bool {
    split_commands(lower).iter().any(|cmd| {
        cmd.tokens.windows(2).any(|pair| {
            let flag = pair[0].trim_start_matches(['-', '/']);
            flag.len() < pair[0].len()
                && !flag.is_empty()
                && (flag == "ec" || "encodedcommand".starts_with(flag))
                && pair[1].len() >= MIN_ENCODED_LEN
                && !pair[1].contains(['$', ' '])
        })
    })
}

/// Base name of a command or file: `"/usr/bin/curl"` -> `curl`, `$env:temp\a.exe` -> `a.exe`.
pub(crate) fn base_name(token: &str) -> &str {
    let token = token.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    token.rsplit(['/', '\\']).next().unwrap_or(token)
}

/// Interpreters that execute a script operand or their standard input.
pub(crate) fn is_interpreter(base: &str) -> bool {
    matches!(
        base.strip_suffix(".exe").unwrap_or(base),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
            | "fish"
            | "perl"
            | "ruby"
            | "node"
            | "php"
            | "lua"
            | "osascript"
            | "cmd"
            | "powershell"
            | "pwsh"
    ) || is_python(base)
}

/// `python`, `python3`, `python3.12`, `py`.
pub(crate) fn is_python(base: &str) -> bool {
    let base = base.strip_suffix(".exe").unwrap_or(base);
    base == "py"
        || base
            .strip_prefix("python")
            .is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// Skips leading `KEY=VAL` env assignments and wrapper programs (`sudo -u root`, `nohup`,
/// `env A=b`, `then`) and returns the index of the command that really runs.
pub(crate) fn skip_wrappers<S: AsRef<str>>(tokens: &[S]) -> usize {
    let mut i = 0usize;
    while let Some(tok) = tokens.get(i) {
        let raw = tok.as_ref();
        // Leading POSIX inline env assignment: `https_proxy=host:80 curl ...`
        if let Some((lhs, _)) = raw.split_once('=') {
            if !lhs.is_empty()
                && lhs
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                i += 1;
                continue;
            }
        }
        let value_flags: &[&str] = match base_name(raw) {
            "sudo" | "doas" => &[
                "-u", "--user", "-g", "--group", "-p", "-C", "-c", "-h", "-r", "-t", "-U", "-D",
            ],
            "env" => &["-u", "-C", "-c"],
            "xargs" => &["-I", "-i", "-n", "-P", "-p", "-L", "-l", "-d", "-a", "-s"],
            "nice" | "ionice" => &["-n", "-c"],
            "timeout" => &["-k", "-s"],
            "stdbuf" => &["-i", "-o", "-e"],
            "exec" => &["-a"],
            "nohup" | "command" | "builtin" | "time" | "setsid" | "busybox" | "toybox" | "call"
            | "conhost" | "conhost.exe" | "run" | "if" | "then" | "do" | "else" | "while"
            | "until" | "!" | "$" | ">" => &[],
            _ => return i,
        };
        let wrapper = base_name(tok.as_ref());
        i += 1;
        while let Some(arg) = tokens.get(i) {
            let arg = arg.as_ref();
            if arg.starts_with('-') && arg.len() > 1 {
                i += 1;
                // `xargs -i` and `-l` take an optional value only when glued on.
                let optional = wrapper == "xargs" && matches!(arg, "-i" | "-l" | "-p");
                if value_flags.contains(&arg) && !optional {
                    i += 1;
                }
            } else if (matches!(wrapper, "env" | "sudo" | "doas") && arg.contains('='))
                || (wrapper == "timeout" && arg.starts_with(|c: char| c.is_ascii_digit()))
            {
                i += 1;
            } else {
                break;
            }
        }
    }
    i
}

#[derive(Default)]
struct Tracker {
    files: HashSet<String>,
}

impl Tracker {
    fn scan(&mut self, text: &str, depth: usize) -> bool {
        let mut from_download = false;
        let mut from_tracked_file = false;
        let mut previous_head = String::new();

        for cmd in split_commands(text) {
            let carries_download = cmd.piped && from_download;
            let carries_tracked_file = cmd.piped && from_tracked_file;
            let only_names_tools = names_tools_without_running_them(&cmd.tokens);
            let mut tokens = &cmd.tokens[..];
            // `$r = iwr ...` and `r=...`
            if tokens.len() > 2 && tokens[1] == "=" {
                tokens = &tokens[2..];
            }
            let tokens = &tokens[skip_wrappers(tokens).min(tokens.len())..];
            let Some(first) = tokens.first() else {
                continue;
            };
            let args = &tokens[1..];
            let base = base_name(first);
            let head = base.strip_suffix(".exe").unwrap_or(base);

            // A quoted argument may itself be a command line: `powershell -w hidden "iwr ...; ./a"`.
            if depth < MAX_NESTING {
                for token in cmd.tokens.iter().filter(|t| t.contains(char::is_whitespace)) {
                    if self.scan(nested_command(token), depth + 1) {
                        return true;
                    }
                }
            }

            let mut is_download = self.record_download(head, args);
            // `wsl curl -o a ...`, `powershell iwr ...`, `$x=iwr ...`: record the output file even
            // when the wrapper is not one we know.
            if !is_download && !only_names_tools {
                let tool = tokens.iter().enumerate().find_map(|(i, t)| {
                    let name = base_name(t.rsplit('=').next().unwrap_or(t));
                    download_tool_label(name).map(|_| (i, name.trim_end_matches(".exe").to_string()))
                });
                if let Some((i, name)) = tool {
                    is_download = self.record_download(&name, &tokens[i + 1..]);
                }
            }
            let reads_tracked = matches!(
                head,
                "cat" | "type" | "get-content" | "gc" | "head" | "tail" | "more"
            ) && args.iter().any(|a| self.is_tracked(a));
            from_download = is_download || carries_download;
            from_tracked_file = reads_tracked || carries_tracked_file;

            // `cat <downloaded_file> | bash` or `type <downloaded_file> | iex`
            // (Direct `curl ... | interpreter` is handled by `detect_pipe_to_interpreter`.)
            if carries_tracked_file
                && (matches!(head, "iex" | "invoke-expression")
                    || (is_interpreter(head) && !is_benign_python_pipe(head, args)))
            {
                return true;
            }

            if from_download {
                for target in redirect_targets(tokens, '>') {
                    self.track(target);
                }
                if matches!(
                    head,
                    "tee" | "tee-object" | "out-file" | "set-content" | "dd"
                ) {
                    for arg in args.iter().filter(|a| !a.starts_with('-')) {
                        self.track(arg.strip_prefix("of=").unwrap_or(arg));
                    }
                }
            }

            // `(New-Object Net.WebClient).DownloadFile('url', 'a.exe')`: the arguments follow `(`.
            if previous_head.ends_with(".downloadfile") {
                for arg in tokens.iter().filter(|a| !a.contains("://")) {
                    self.track(arg);
                }
                previous_head.clear();
                continue;
            } else if previous_head.ends_with("::start") && self.is_tracked(first) {
                return true;
            }
            previous_head = tokens.last().cloned().unwrap_or_default();

            // `mv a b` and `cp a b` keep the content.
            if matches!(
                head,
                "mv" | "cp"
                    | "move"
                    | "copy"
                    | "ren"
                    | "rename"
                    | "install"
                    | "ln"
                    | "move-item"
                    | "copy-item"
                    | "rename-item"
            ) {
                if args.iter().any(|a| self.is_tracked(a)) {
                    if let Some(dest) = args.last() {
                        self.track(dest);
                    }
                }
                continue;
            }

            if !is_download && self.is_execution(head, first, tokens, args, depth) {
                return true;
            }
        }
        false
    }

    /// Records output files of a download command. Returns false if `head` is not one.
    fn record_download(&mut self, head: &str, args: &[String]) -> bool {
        match head {
            "curl" | "wget" | "aria2c" | "axel" | "lwp-download" => {
                let is_curl = head == "curl";
                let (short, long) = if is_curl {
                    ('o', "--output")
                } else {
                    ('o', "--output-document") // `-O`, lowercased
                };
                let mut named = false;
                let mut remote_name = !is_curl;
                let mut i = 0usize;
                while i < args.len() {
                    let arg = args[i].as_str();
                    if arg == long {
                        i += 1;
                        if let Some(value) = args.get(i) {
                            self.track(value);
                            named = true;
                        }
                    } else if let Some(value) =
                        arg.strip_prefix(long).and_then(|r| r.strip_prefix('='))
                    {
                        self.track(value);
                        named = true;
                    } else if arg.starts_with("--remote-name") {
                        remote_name = true;
                    } else if arg.starts_with('-') && !arg.starts_with("--") {
                        // Input is lowercased, so curl's `-O` (URL name) and `-o file` look alike.
                        // Recording both readings is safe: a name only matters if it is run.
                        if let Some(at) = arg.find(short) {
                            remote_name = true;
                            let glued = &arg[at + 1..];
                            if glued.is_empty() {
                                if let Some(value) = args.get(i + 1) {
                                    self.track(value);
                                }
                            } else {
                                self.track(glued);
                            }
                        }
                    }
                    i += 1;
                }
                if remote_name || !named {
                    for url in args.iter().filter(|a| !a.starts_with('-')) {
                        if remote_name && looks_like_remote_url(url) {
                            self.track(url.split(['?', '#']).next().unwrap_or(url));
                        }
                    }
                }
                true
            }
            "irm" | "iwr" | "invoke-restmethod" | "invoke-webrequest" => {
                for pair in args.windows(2) {
                    if pair[0].starts_with("-o") {
                        self.track(&pair[1]);
                    }
                }
                true
            }
            "start-bitstransfer" | "certutil" | "bitsadmin" => {
                let has_remote = args.iter().any(|a| a.contains("://") || a.contains("\\\\"));
                for arg in args.iter().filter(|a| has_remote && !a.starts_with('-')) {
                    self.track(arg);
                }
                has_remote
            }
            _ => false,
        }
    }

    fn is_execution(
        &mut self,
        head: &str,
        first: &str,
        tokens: &[String],
        args: &[String],
        depth: usize,
    ) -> bool {
        if self.is_tracked(first) {
            return true;
        }
        let operand = |skip_slash: bool| {
            args.iter().find(|a| {
                !a.is_empty() && !a.starts_with('-') && !(skip_slash && a.starts_with('/'))
            })
        };

        if matches!(head, "source" | ".") {
            return args.first().is_some_and(|a| self.is_tracked(a));
        }
        if matches!(
            head,
            "start" | "start-process" | "saps" | "ii" | "invoke-item" | "open"
        ) {
            return operand(head == "start")
                .is_some_and(|a| !is_data_file(a) && self.is_tracked(a));
        }
        if matches!(
            head,
            "wscript" | "cscript" | "mshta" | "rundll32" | "regsvr32" | "msiexec" | "installutil"
        ) {
            return args.iter().any(|a| self.is_tracked(a));
        }
        if head == "wmic" || head == "forfiles" {
            return args.iter().any(|a| self.is_tracked(a));
        }
        if !is_interpreter(head) {
            return false;
        }

        if redirect_targets(tokens, '<').any(|f| self.is_tracked(f)) {
            return true;
        }
        // Inline code: `bash -c "..."`, `cmd /c ...`, `powershell -command ...`.
        let is_shell = !matches!(head, "perl" | "ruby" | "node" | "php" | "lua" | "osascript")
            && !is_python(head);
        if is_shell {
            let code_at = args.iter().position(|a| {
                matches!(a.as_str(), "/c" | "/k" | "/r" | "-command")
                    || (a.starts_with('-')
                        && !a.starts_with("--")
                        && a.len() <= 5
                        && a.ends_with('c'))
            });
            if let Some(at) = code_at {
                return depth < MAX_NESTING && self.scan(&args[at + 1..].join(" "), depth + 1);
            }
        }
        // PowerShell flags take values, so the script follows `-File` or any of its prefixes.
        if matches!(head, "powershell" | "pwsh") {
            let file_flag = args
                .windows(2)
                .find(|w| w[0].len() > 1 && "-file".starts_with(w[0].as_str()));
            if let Some(pair) = file_flag {
                return self.is_tracked(&pair[1]);
            }
            return args.iter().any(|a| self.is_tracked(a));
        }
        // Only the script itself: `python3 train.py data.csv` does not execute `data.csv`.
        operand(head == "cmd").is_some_and(|a| self.is_tracked(a))
    }

    fn track(&mut self, path: &str) {
        let name = base_name(path);
        if !matches!(name, "" | "-" | "." | ".." | "null" | "nul" | "$null") {
            self.files.insert(name.to_string());
        }
    }

    fn is_tracked(&self, path: &str) -> bool {
        let name = base_name(path);
        self.files.contains(name) || (!self.files.is_empty() && looks_like_file_glob(name))
    }
}

/// True for a URL or `host.tld/path`, false for English slash-words like `and/or` or `wget/curl`.
fn looks_like_remote_url(token: &str) -> bool {
    if token.contains("://") {
        return true;
    }
    token
        .split_once('/')
        .is_some_and(|(host, path)| !path.is_empty() && host.contains('.'))
}

/// True for filename globs like `*.sh` or `setup*.exe`, false for sed/regex expressions like `s@.*<span`.
fn looks_like_file_glob(name: &str) -> bool {
    name.contains('*')
        && !name.contains(['@', '=', '<', '>', ';', '(', ')', '{', '}', ' '])
}

/// Matches `python3 -m json.tool` / `python3 -m pprint` (only when `-m` comes immediately).
fn is_benign_python_pipe(head: &str, args: &[String]) -> bool {
    is_python(head)
        && args.first().map(String::as_str) == Some("-m")
        && matches!(args.get(1).map(String::as_str), Some("json.tool" | "pprint"))
}

/// Files that a launcher opens in a viewer rather than runs.
fn is_data_file(path: &str) -> bool {
    path.rsplit('.').next().is_some_and(|ext| {
        matches!(
            ext,
            "csv"
                | "json"
                | "pdf"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "svg"
                | "txt"
                | "md"
                | "log"
                | "xml"
                | "yaml"
                | "yml"
                | "zip"
                | "mp4"
        )
    })
}

/// Targets of `> file`, `>file`, `>> file`, `< file`. Skips `2>&1` and process substitution.
fn redirect_targets<'a>(tokens: &'a [String], op: char) -> impl Iterator<Item = &'a str> {
    tokens.iter().enumerate().filter_map(move |(i, tok)| {
        let at = tok.find(op)?;
        if !tok[..at]
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'&')
        {
            return None;
        }
        let glued = tok[at..].trim_start_matches(op);
        let target = if glued.is_empty() {
            tokens.get(i + 1)?.as_str()
        } else {
            glued
        };
        (!target.starts_with('&')).then_some(target)
    })
}

struct Command {
    tokens: Vec<String>,
    /// True if this command reads the previous one's output.
    piped: bool,
}

/// Removes a copied shell prompt: `PS C:\> `, `C:\Users\me>`, `user@host:~$ `, `# `, `% `.
/// A leading `# ` is a root prompt only if a pipeline or chain follows; otherwise it is a comment.
fn strip_prompt(line: &str) -> &str {
    let line = line.trim_start();
    for marker in ["$ ", "% ", "> ", "\u{276f} ", "\u{279c} "] {
        if let Some(rest) = line.strip_prefix(marker) {
            return rest;
        }
    }
    if let Some(rest) = line.strip_prefix("# ") {
        let is_command = rest.contains(['|', ';']) || rest.contains("&&");
        return if is_command { rest } else { line };
    }
    let bytes = line.as_bytes();
    let drive_at = if line.starts_with("ps ") { 3 } else { 0 };
    let has_drive = bytes.get(drive_at).is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(drive_at + 1) == Some(&b':')
        && bytes.get(drive_at + 2) == Some(&b'\\');
    if has_drive {
        if let Some((path, rest)) = line.split_once('>') {
            if !path.contains(['"', '\'', '|', '&']) {
                return rest;
            }
        }
    }
    let first_word = line.split(char::is_whitespace).next().unwrap_or("");
    if first_word.contains('@') && first_word.ends_with(['$', '#', '%']) {
        return &line[first_word.len()..];
    }
    line
}

/// Splits shell-like text into commands. Quoted separators do not split, quotes are removed,
/// and backslashes stay literal because they are path separators on Windows.
fn split_commands(text: &str) -> Vec<Command> {
    let mut commands = Vec::new();
    let mut piped = false;

    for line in text.lines() {
        let line = strip_prompt(line);
        let mut tokens: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut quoted_empty = false;
        // True once `current` holds more than a redirection such as `2>`. Tracked rather than
        // recomputed, because rescanning `current` made a run of `>` quadratic.
        let mut has_word = false;
        // Set once a quote has no partner on this line, so the search runs at most once per kind.
        let (mut lone_single, mut lone_double) = (false, false);
        let mut chars = line.char_indices().peekable();

        macro_rules! end_token {
            () => {
                if !current.is_empty() || quoted_empty {
                    tokens.push(std::mem::take(&mut current));
                }
                quoted_empty = false;
                has_word = false;
            };
        }
        macro_rules! end_command {
            ($next_piped:expr) => {
                end_token!();
                if !tokens.is_empty() {
                    commands.push(Command {
                        tokens: std::mem::take(&mut tokens),
                        piped,
                    });
                    piped = $next_piped;
                } else if $next_piped {
                    piped = true;
                }
            };
        }

        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' | '\'' => {
                    let lone = if ch == '"' {
                        &mut lone_double
                    } else {
                        &mut lone_single
                    };
                    let close = if *lone {
                        None
                    } else if ch == '"' {
                        find_unescaped_double_quote(&line[idx + 1..])
                    } else {
                        line[idx + 1..].find(ch)
                    };
                    let Some(len) = close else {
                        *lone = true;
                        continue;
                    };
                    let end = idx + 1 + len;
                    current.push_str(&line[idx + 1..end]);
                    quoted_empty |= len == 0;
                    has_word |= len > 0;
                    while chars.next_if(|(i, _)| *i <= end).is_some() {}
                }
                '#' if current.is_empty() => break,
                '&' if current.ends_with('>') || chars.peek().is_some_and(|(_, c)| *c == '>') => {
                    current.push(ch); // `2>&1`, `&> file`
                }
                '|' => {
                    let is_or = chars.next_if(|(_, c)| *c == '|').is_some();
                    end_command!(!is_or);
                }
                '(' | ')' | '{' | '}' | ';' | '&' => {
                    let keep_pipe = piped && tokens.is_empty() && current.is_empty() && ch == '&';
                    end_command!(keep_pipe);
                }
                ',' => {
                    end_token!();
                }
                c if c.is_whitespace() => {
                    end_token!();
                }
                '`' => {}
                // `bash<a` and `curl ...>a` need no spaces. Keep `2>` and `<(` intact.
                '<' | '>' if has_word => {
                    end_token!();
                    current.push(ch);
                }
                c => {
                    has_word |= !c.is_ascii_digit() && !matches!(c, '<' | '>');
                    current.push(c);
                }
            }
        }
        end_command!(false);
        let _ = (quoted_empty, has_word);
    }
    commands
}

fn find_unescaped_double_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_commands_and_respects_quotes() {
        let cmds = split_commands(
            "curl \"http://a.example/x?a=1&b=2\" -o a 2>&1 | tee b; echo 'c;d' # e; f",
        );
        let tokens: Vec<_> = cmds.iter().map(|c| c.tokens.join(" ")).collect();
        assert_eq!(
            tokens,
            [
                "curl http://a.example/x?a=1&b=2 -o a 2>&1",
                "tee b",
                "echo c;d"
            ]
        );
        assert!(cmds[1].piped && !cmds[2].piped);
    }

    #[test]
    fn wrappers_are_skipped_with_their_flags() {
        for (text, expected) in [
            ("sudo -u root bash", "bash"),
            ("env -S bash", "bash"),
            ("env A=b nohup sh", "sh"),
            ("timeout -k 5 30s sh", "sh"),
            ("xargs -0 -I {} sh -c", "sh"),
            ("apt install curl", "apt"),
        ] {
            let tokens: Vec<&str> = text.split(' ').collect();
            assert_eq!(tokens[skip_wrappers(&tokens)], expected, "{text}");
        }
    }
}
