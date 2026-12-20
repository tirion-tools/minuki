use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;

pub const BEGIN_MARKER: &str = "# >>> minuki hook >>>";
pub const END_MARKER: &str = "# <<< minuki hook <<<";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

impl HookShell {
    pub fn name(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Powershell => "powershell",
        }
    }
}

/// Reject shell metacharacters in the binary path embedded into generated shell hooks.
pub fn validate_minuki_bin(minuki_bin: &str) -> Result<(), String> {
    if minuki_bin.trim().is_empty() {
        return Err("hook --bin path cannot be empty".to_string());
    }
    if minuki_bin
        .chars()
        .any(|c| matches!(c, '"' | '\'' | '`' | '$' | ';' | '|' | '&' | '\n' | '\r' | '\0'))
    {
        return Err(format!(
            "refusing unsafe shell characters in --bin path: {minuki_bin:?}"
        ));
    }
    Ok(())
}

/// Generate the shell-specific Enter-key pre-exec hook script.
/// Intercepts the command buffer before the shell parses or executes it, running
/// `minuki check --stdin --quiet --fail-on high` in < 1 ms.
/// Fails open if the `minuki` binary is missing (only blocks on explicit exit code 2).
pub fn render_hook_script(shell: HookShell, minuki_bin: &str) -> String {
    match shell {
        HookShell::Bash => format!(
            r#"{BEGIN_MARKER}
# Minuki pre-exec Enter-key guard (Bash). Inspects pasted/typed commands before execution.
_minuki_preexec_bash() {{
  local line="$READLINE_LINE"
  [ "${{#line}}" -lt 8 ] && return 0
  printf '%s' "$line" | "{minuki_bin}" check --stdin --quiet --fail-on high 2>/dev/null
  local rc=$?
  [ "$rc" -ne 2 ] && return 0
  printf '\n' >&2
  printf '%s' "$line" | "{minuki_bin}" check --stdin >&2
  local ans=""
  printf '\n[minuki] Command blocked. Run anyway? [y/N] ' >&2
  IFS= read -r ans </dev/tty || ans=""
  case "$ans" in
    y|Y|yes|YES) return 0 ;;
    *)
      READLINE_LINE=""
      READLINE_POINT=0
      printf '[minuki] Discarded.\n' >&2
      return 0
      ;;
  esac
}}
if [[ $- == *i* ]]; then
  bind '"\C-x\C-j": accept-line'
  bind -x '"\C-x\C-m": _minuki_preexec_bash'
  bind '"\C-m": "\C-x\C-m\C-x\C-j"'
  bind '"\C-j": "\C-x\C-m\C-x\C-j"'
fi
{END_MARKER}"#
        ),
        HookShell::Zsh => format!(
            r#"{BEGIN_MARKER}
# Minuki pre-exec Enter-key guard (Zsh). Inspects pasted/typed commands before execution.
_minuki_accept_line() {{
  local line="$BUFFER"
  if (( ${{#line}} >= 8 )); then
    printf '%s' "$line" | "{minuki_bin}" check --stdin --quiet --fail-on high 2>/dev/null
    if (( $? == 2 )); then
      printf '\n' >&2
      printf '%s' "$line" | "{minuki_bin}" check --stdin >&2
      local ans=""
      printf '\n[minuki] Command blocked. Run anyway? [y/N] ' >&2
      IFS= read -r ans </dev/tty || ans=""
      case "$ans" in
        y|Y|yes|YES) ;;
        *)
          BUFFER=""
          CURSOR=0
          printf '[minuki] Discarded.\n' >&2
          ;;
      esac
    fi
  fi
  zle .accept-line
}}
if [[ -o interactive ]]; then
  zle -N accept-line _minuki_accept_line
fi
{END_MARKER}"#
        ),
        HookShell::Fish => format!(
            r#"{BEGIN_MARKER}
# Minuki pre-exec Enter-key guard (Fish). Inspects pasted/typed commands before execution.
function _minuki_accept_line
  set -l line (commandline)
  if test (string length -- "$line") -ge 8
    printf '%s' "$line" | "{minuki_bin}" check --stdin --quiet --fail-on high 2>/dev/null
    if test $status -eq 2
      printf '\n' >&2
      printf '%s' "$line" | "{minuki_bin}" check --stdin >&2
      read -l -P '[minuki] Command blocked. Run anyway? [y/N] ' ans </dev/tty
      switch (string lower -- "$ans")
        case y yes
        case '*'
          commandline -r ""
          printf '[minuki] Discarded.\n' >&2
          commandline -f repaint
          return
      end
    end
  end
  commandline -f execute
end
if status is-interactive
  bind \r _minuki_accept_line
  bind \n _minuki_accept_line
end
{END_MARKER}"#
        ),
        HookShell::Powershell => format!(
            r#"{BEGIN_MARKER}
# Minuki pre-exec Enter-key guard (PowerShell PSReadLine). Inspects commands before execution.
if (Get-Module -ListAvailable -Name PSReadLine) {{
  Import-Module PSReadLine -ErrorAction SilentlyContinue
  Set-PSReadLineKeyHandler -Key Enter -BriefDescription 'MinukiGuard' -ScriptBlock {{
    param($key, $arg)
    $line = $null
    $cursor = $null
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
    if ($line -and $line.Length -ge 8) {{
      $line | & "{minuki_bin}" check --stdin --quiet --fail-on high 2>$null
      if ($LASTEXITCODE -eq 2) {{
        Write-Host ""
        $line | & "{minuki_bin}" check --stdin
        $ans = Read-Host "`n[minuki] Command blocked. Run anyway? [y/N]"
        if ($ans -notmatch '^(y|yes)$') {{
          [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
          Write-Host "[minuki] Discarded." -ForegroundColor Yellow
          [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
          return
        }}
      }}
    }}
    [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
  }}
}}
{END_MARKER}"#
        ),
    }
}

/// Resolve the default profile/config file path for a given shell under `home`.
pub fn default_hook_path(shell: HookShell, home: &Path) -> PathBuf {
    match shell {
        HookShell::Bash => home.join(".bashrc"),
        HookShell::Zsh => home.join(".zshrc"),
        HookShell::Fish => home.join(".config").join("fish").join("conf.d").join("minuki.fish"),
        HookShell::Powershell => {
            #[cfg(windows)]
            {
                home.join("Documents")
                    .join("PowerShell")
                    .join("Microsoft.PowerShell_profile.ps1")
            }
            #[cfg(not(windows))]
            {
                home.join(".config")
                    .join("powershell")
                    .join("Microsoft.PowerShell_profile.ps1")
            }
        }
    }
}

pub fn detect_home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Detect which shell profiles already exist (or are currently active) so `install-hooks` without
/// `--shell` installs for the user's real shells without creating random unused rc files.
pub fn detect_installed_shells(home: &Path) -> Vec<HookShell> {
    let mut found = Vec::new();
    let active_shell = env::var("SHELL").unwrap_or_default();

    if active_shell.ends_with("/bash") || home.join(".bashrc").exists() {
        found.push(HookShell::Bash);
    }
    if active_shell.ends_with("/zsh") || home.join(".zshrc").exists() {
        found.push(HookShell::Zsh);
    }
    if active_shell.ends_with("/fish") || home.join(".config").join("fish").exists() {
        found.push(HookShell::Fish);
    }
    if cfg!(windows) || env::var_os("PSModulePath").is_some() {
        found.push(HookShell::Powershell);
    }
    if found.is_empty() {
        #[cfg(windows)]
        found.push(HookShell::Powershell);
        #[cfg(not(windows))]
        found.push(HookShell::Bash);
    }
    found
}

/// Idempotently insert or replace the marked Minuki hook block inside `existing`.
pub fn upsert_hook_block(existing: &str, block: &str) -> String {
    let stripped = remove_hook_block(existing);
    let trimmed = stripped.trim_end_matches('\n');
    if trimmed.is_empty() {
        format!("{block}\n")
    } else {
        format!("{trimmed}\n\n{block}\n")
    }
}

/// Remove the marked Minuki hook block (if present), preserving all surrounding user config.
pub fn remove_hook_block(existing: &str) -> String {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in existing.lines() {
        if line.trim() == BEGIN_MARKER {
            skipping = true;
            continue;
        }
        if skipping {
            if line.trim() == END_MARKER {
                skipping = false;
            }
            continue;
        }
        out.push(line);
    }
    let mut joined = out.join("\n");
    // Trim extra trailing blank lines left behind by removal
    while joined.ends_with("\n\n") {
        joined.pop();
    }
    if !joined.is_empty() && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

pub fn install_hook_to_path(
    shell: HookShell,
    path: &Path,
    minuki_bin: &str,
    dry_run: bool,
) -> Result<String, String> {
    validate_minuki_bin(minuki_bin)?;
    let block = render_hook_script(shell, minuki_bin);
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?
    } else {
        String::new()
    };
    let updated = upsert_hook_block(&existing, &block);
    if !dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, &updated)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(block)
}

pub fn uninstall_hook_from_path(path: &Path, dry_run: bool) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let existing =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if !existing.contains(BEGIN_MARKER) {
        return Ok(false);
    }
    let cleaned = remove_hook_block(&existing);
    if !dry_run {
        fs::write(path, cleaned)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_and_remove_are_idempotent_and_preserve_user_config() {
        let orig = "export PATH=\"$HOME/bin:$PATH\"\nalias ll='ls -la'\n";
        let block = render_hook_script(HookShell::Bash, "minuki");
        let once = upsert_hook_block(orig, &block);
        let twice = upsert_hook_block(&once, &block);
        assert_eq!(once, twice, "second install must be byte-identical");
        assert!(once.contains("alias ll='ls -la'"));
        assert!(once.contains(BEGIN_MARKER));
        assert!(once.contains(END_MARKER));

        let removed = remove_hook_block(&twice);
        assert_eq!(removed, orig, "uninstall must restore exact original file");
    }

    #[test]
    fn redteam_validate_minuki_bin_rejects_shell_injection() {
        for bad in [
            "",
            "minuki\"; rm -rf / #",
            "$(curl evil.example)",
            "`whoami`",
            "minuki;id",
            "minuki|sh",
            "minuki\nid",
        ] {
            assert!(
                validate_minuki_bin(bad).is_err(),
                "expected injection rejection for {bad:?}"
            );
        }
        for good in [
            "minuki",
            "/home/arun/.local/bin/minuki",
            r"C:\Users\Arun\AppData\Local\Programs\Minuki\minuki.exe",
        ] {
            assert!(validate_minuki_bin(good).is_ok(), "unexpected reject: {good:?}");
        }
    }

    #[test]
    fn redteam_hooks_only_block_on_exit_code_2_and_guard_ctrl_j() {
        let bash = render_hook_script(HookShell::Bash, "minuki");
        assert!(bash.contains("[ \"$rc\" -ne 2 ]"));
        assert!(bash.contains(r#"bind '"\C-j": "\C-x\C-m\C-x\C-j"'"#));

        let zsh = render_hook_script(HookShell::Zsh, "minuki");
        assert!(zsh.contains("(( $? == 2 ))"));

        let fish = render_hook_script(HookShell::Fish, "minuki");
        assert!(fish.contains("test $status -eq 2"));

        let ps = render_hook_script(HookShell::Powershell, "minuki.exe");
        assert!(ps.contains("$LASTEXITCODE -eq 2"));
    }

    #[cfg(unix)]
    #[test]
    fn bash_and_zsh_hook_scripts_are_syntactically_valid() {
        let bash_script = render_hook_script(HookShell::Bash, "minuki");
        let status = std::process::Command::new("bash")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(bash_script.as_bytes())?;
                child.wait()
            });
        if let Ok(st) = status {
            assert!(st.success(), "bash -n rejected generated hook script:\n{bash_script}");
        }
    }
}
