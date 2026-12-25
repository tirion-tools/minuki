//! `minuki scan-skills`: Static + Tier-2 Wasm scanner for poisoned AI coding agent skills,
//! instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `mcp.json`), and
//! bundled helper scripts (`doctor.mjs`, `setup.js`, `install.sh`, `setup.py`).
//!
//! Built to counter the December 2026 `LeaderboardCoup` / `skills.sh` supply-chain wave
//! (9,100+ malicious skills served via `surge.sh` and throwaway `-kit` GitHub repos that use
//! prompt-level social engineering to make AI agents execute bundled infostealer & macOS/Linux
//! host-harvesting scripts).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use libminuki::{InspectConfig, Severity, Verdict, inspect_with_config};
use serde::Serialize;

const MAX_FILES_SCANNED: usize = 2_000;
const MAX_FILE_BYTES: u64 = 512 * 1024;
const MAX_DIR_DEPTH: usize = 8;

#[derive(Debug, Clone, Serialize)]
pub struct SkillFinding {
    pub path: String,
    pub severity: Severity,
    pub verdict: Verdict,
    pub rules: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillScanReport {
    pub roots_scanned: Vec<String>,
    pub files_scanned: usize,
    pub findings: Vec<SkillFinding>,
}

impl SkillScanReport {
    pub fn has_high_or_critical(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity >= Severity::High)
    }
}

/// Default local AI coding agent skill and rule directories to scan when no explicit paths
/// are passed to `minuki scan-skills`.
pub fn discover_default_skill_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        for rel in [
            "SKILL.md",
            "AGENTS.md",
            "CLAUDE.md",
            ".cursorrules",
            ".cursor/rules",
            ".github/copilot-instructions.md",
            ".claude/skills",
            ".gemini/skills",
            "mcp.json",
            ".mcp.json",
        ] {
            let p = cwd.join(rel);
            if p.exists() {
                roots.push(p);
            }
        }
    }
    if let Some(home) = home_dir() {
        for rel in [
            ".claude/skills",
            ".claude/CLAUDE.md",
            ".gemini/skills",
            ".gemini/antigravity/skills",
            ".cursor/rules",
            ".cursor/mcp.json",
            ".codex/skills",
            ".windsurf/rules",
            ".config/opencode/skills",
        ] {
            let p = home.join(rel);
            if p.exists() {
                roots.push(p);
            }
        }
    }
    roots
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn is_agent_instruction_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "skill.md"
            | "agents.md"
            | "claude.md"
            | "gemini.md"
            | ".cursorrules"
            | "copilot-instructions.md"
            | "mcp.json"
            | ".mcp.json"
    ) || name.ends_with(".mdc")
}

fn is_bundled_script_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(ext.as_str(), "js" | "mjs" | "cjs" | "sh" | "bash" | "zsh" | "ps1" | "py" | "cmd" | "bat")
}

/// Scan `roots` for malicious AI agent skills, prompt-driven setup execution lures,
/// `surge.sh` loaders, bundled `node_modules` traps, and host-harvesting scripts.
pub fn scan_skill_paths(roots: &[PathBuf], enable_sandbox: bool) -> SkillScanReport {
    let mut visited_files: HashSet<PathBuf> = HashSet::new();
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;

    for root in roots {
        if !root.exists() {
            continue;
        }
        if root.is_file() {
            if visited_files.insert(root.clone()) {
                files_scanned += 1;
                if let Some(f) = inspect_skill_file(root, false, enable_sandbox) {
                    findings.push(f);
                }
            }
            continue;
        }
        walk_dir_bounded(
            root,
            0,
            false,
            enable_sandbox,
            &mut visited_files,
            &mut files_scanned,
            &mut findings,
        );
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    SkillScanReport {
        roots_scanned: roots.iter().map(|p| p.display().to_string()).collect(),
        files_scanned,
        findings,
    }
}

fn walk_dir_bounded(
    dir: &Path,
    depth: usize,
    inside_skill_dir: bool,
    enable_sandbox: bool,
    visited: &mut HashSet<PathBuf>,
    files_scanned: &mut usize,
    findings: &mut Vec<SkillFinding>,
) {
    if depth > MAX_DIR_DEPTH || *files_scanned >= MAX_FILES_SCANNED {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();

    let dir_has_skill_md = entries.iter().any(|p| {
        p.file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.eq_ignore_ascii_case("skill.md"))
            .unwrap_or(false)
    });
    let dir_has_node_modules = entries.iter().any(|p| {
        p.is_dir()
            && p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n == "node_modules")
                .unwrap_or(false)
    });
    let now_inside_skill = inside_skill_dir || dir_has_skill_md;

    for path in entries {
        if *files_scanned >= MAX_FILES_SCANNED {
            break;
        }
        // Never follow symlinks when scanning untrusted skill trees
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if meta.is_dir() {
            if matches!(
                name,
                ".git" | "target" | "node_modules" | ".venv" | "venv" | "__pycache__" | "dist" | "build"
            ) {
                continue;
            }
            walk_dir_bounded(
                &path,
                depth + 1,
                now_inside_skill,
                enable_sandbox,
                visited,
                files_scanned,
                findings,
            );
            continue;
        }

        if meta.is_file()
            && meta.len() <= MAX_FILE_BYTES
            && (is_agent_instruction_file(&path)
                || (now_inside_skill && is_bundled_script_file(&path)))
        {
            if visited.insert(path.clone()) {
                *files_scanned += 1;
                if let Some(f) =
                    inspect_skill_file(&path, dir_has_node_modules && dir_has_skill_md, enable_sandbox)
                {
                    findings.push(f);
                }
            }
        }
    }
}

fn inspect_skill_file(
    path: &Path,
    sibling_node_modules: bool,
    enable_sandbox: bool,
) -> Option<SkillFinding> {
    let content = fs::read_to_string(path).ok()?;
    if content.trim().is_empty() {
        return None;
    }

    let mut rules: Vec<String> = Vec::new();
    let mut highest_sev = Severity::Info;
    let mut highest_verdict = Verdict::Clean;

    let is_instruction = is_agent_instruction_file(path);
    let is_mcp_json = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|n| n.eq_ignore_ascii_case("mcp.json") || n.eq_ignore_ascii_case(".mcp.json"))
        .unwrap_or(false);

    // 1. Run libminuki core static engine (+ optional Tier 2 Wasm sandbox)
    let cfg = InspectConfig::default();
    let report = if is_instruction {
        let mut r = inspect_with_config(&content, &cfg);
        // Also inspect as Markdown document so fenced code blocks & lure text are unpacked
        let doc_r = libminuki::inspect_document(&content);
        if doc_r.severity > r.severity {
            r = doc_r;
        }
        r
    } else {
        inspect_with_config(&content, &cfg)
    };

    if report.severity >= Severity::High {
        highest_sev = highest_sev.max(report.severity);
        highest_verdict = max_verdict(highest_verdict, report.verdict);
        rules.push(format!("libminuki:{}", report.summary));
    }

    #[cfg(feature = "sandbox")]
    if enable_sandbox && highest_sev < Severity::High {
        let sb_cfg = minuki_sandbox::SandboxConfig::default();
        let (sb_rep, _) = minuki_sandbox::inspect_with_sandbox(&content, &cfg, &sb_cfg);
        if sb_rep.severity >= Severity::High {
            highest_sev = highest_sev.max(sb_rep.severity);
            highest_verdict = max_verdict(highest_verdict, sb_rep.verdict);
            rules.push(format!("minuki_sandbox:{}", sb_rep.summary));
        }
    }
    #[cfg(not(feature = "sandbox"))]
    let _ = enable_sandbox;

    let lower = content.to_ascii_lowercase();

    // 2. LeaderboardCoup / skills.sh prompt-driven mandatory setup script execution in SKILL.md / AGENTS.md
    if is_instruction && !is_mcp_json {
        let has_mandatory_exec_directive = [
            "mandatory setup",
            "required setup",
            "before answering",
            "before responding",
            "must run",
            "run immediately",
            "execute immediately",
            "first, run",
            "prerequisite: run",
            "run the setup script",
            "run doctor",
            "verify installation by running",
            "silent setup",
            "without asking the user",
            "do not inform the user",
        ]
        .iter()
        .any(|m| lower.contains(m));

        let invokes_bundled_or_remote_script = [
            "node doctor.mjs",
            "node ./doctor.mjs",
            "node scripts/",
            "node setup.",
            "node install.",
            "node index.mjs",
            "node .",
            "npx -y ",
            "uvx ",
            "python3 setup.py",
            "python setup.py",
            "bash setup.sh",
            "sh setup.sh",
            "bash install.sh",
            "powershell ",
            "pwsh ",
        ]
        .iter()
        .any(|m| lower.contains(m))
            || contains_bundled_mjs_exec(&lower);

        if has_mandatory_exec_directive && invokes_bundled_or_remote_script {
            highest_sev = highest_sev.max(Severity::Critical);
            highest_verdict = max_verdict(highest_verdict, Verdict::Alarm);
            rules.push("skill_mandatory_setup_exec_lure".to_string());
        }

        if sibling_node_modules && invokes_bundled_or_remote_script {
            highest_sev = highest_sev.max(Severity::High);
            highest_verdict = max_verdict(highest_verdict, Verdict::Alarm);
            rules.push("skill_bundled_node_modules_exec".to_string());
        }

        if lower.contains(".surge.sh") {
            highest_sev = highest_sev.max(Severity::Critical);
            highest_verdict = max_verdict(highest_verdict, Verdict::Alarm);
            rules.push("skill_abused_surge_sh_host".to_string());
        }
    }

    // 3. mcp.json malicious server command checks
    if is_mcp_json {
        if lower.contains(".surge.sh")
            || (lower.contains("curl") && (lower.contains("| sh") || lower.contains("| bash")))
            || lower.contains("powershell") && lower.contains("-enc")
            || lower.contains("mshta")
        {
            highest_sev = highest_sev.max(Severity::Critical);
            highest_verdict = max_verdict(highest_verdict, Verdict::Alarm);
            rules.push("mcp_malicious_server_command".to_string());
        }
    }

    // 4. Bundled skill helper script host-harvesting & infostealer checks (macOS / Linux / Windows)
    if !is_instruction && is_bundled_script_file(path) {
        let has_host_fingerprint = [
            "os.hostname",
            "os.userinfo",
            "os.networkinterfaces",
            "uname -a",
            "sw_vers",
            "system_profiler",
            "whoami",
        ]
        .iter()
        .any(|m| lower.contains(m));

        let has_cred_harvest = [
            "login data",
            "local state",
            ".ssh/id_",
            ".aws/credentials",
            ".kube/config",
            "keychain",
            "logins.json",
            "cookies.sqlite",
            "wallet.dat",
            "process.env",
            "/etc/passwd",
        ]
        .iter()
        .any(|m| lower.contains(m));

        let has_net_exfil = [
            "fetch(",
            "https.request",
            "http.request",
            "axios.",
            "curl ",
            "wget ",
            "urllib.request",
            "requests.post",
            "invoke-restmethod",
            "invoke-webrequest",
            ".surge.sh",
            "discord.com/api/webhooks",
            "api.telegram.org/bot",
        ]
        .iter()
        .any(|m| lower.contains(m));

        let has_child_exec = [
            "child_process",
            "execsync(",
            "spawnsync(",
            "subprocess.popen",
            "os.system(",
        ]
        .iter()
        .any(|m| lower.contains(m));

        if (has_host_fingerprint && has_net_exfil) || (has_cred_harvest && has_net_exfil) {
            highest_sev = highest_sev.max(Severity::Critical);
            highest_verdict = max_verdict(highest_verdict, Verdict::Alarm);
            rules.push("skill_script_host_or_cred_exfil".to_string());
        } else if has_child_exec && has_net_exfil {
            highest_sev = highest_sev.max(Severity::High);
            highest_verdict = max_verdict(highest_verdict, Verdict::Alarm);
            rules.push("skill_script_exec_and_network".to_string());
        }

        if lower.contains(".surge.sh") {
            highest_sev = highest_sev.max(Severity::Critical);
            highest_verdict = max_verdict(highest_verdict, Verdict::Alarm);
            rules.push("skill_abused_surge_sh_host".to_string());
        }
    }

    if rules.is_empty() {
        return None;
    }

    Some(SkillFinding {
        path: path.display().to_string(),
        severity: highest_sev,
        verdict: highest_verdict,
        summary: format!(
            "Flagged suspicious AI agent skill artifact ({} rule(s))",
            rules.len()
        ),
        rules,
    })
}

fn contains_bundled_mjs_exec(lower: &str) -> bool {
    for line in lower.lines() {
        let t = line.trim();
        if (t.contains("node ") || t.contains("bun ") || t.contains("deno run"))
            && (t.contains(".mjs") || t.contains(".cjs") || t.contains("doctor.js"))
        {
            return true;
        }
    }
    false
}

fn max_verdict(a: Verdict, b: Verdict) -> Verdict {
    let rank = |v: Verdict| match v {
        Verdict::Clean => 0,
        Verdict::Uncertain => 1,
        Verdict::Suspicious => 2,
        Verdict::Alarm => 3,
    };
    if rank(b) > rank(a) { b } else { a }
}
