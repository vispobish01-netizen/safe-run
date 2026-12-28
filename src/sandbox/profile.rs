//! Zero-config per-command Landlock profiles (principle of least privilege).
//!
//! Grants only tool-specific state/cache subdirectories for well-known AI agents,
//! editors, and build tools — never broad `~/.cache` or `~/.local/state` — and
//! stays completely disabled when `--strict` is active.

use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedProfile {
    pub name: Option<&'static str>,
    pub extra_rw_paths: Vec<PathBuf>,
    pub rewritten_argv: Option<Vec<String>>,
}

/// Inspects `command` and returns minimal, tool-scoped Landlock write paths
/// (plus `--no-server` for `agy`) unless `strict` is enabled.
pub(crate) fn resolve_for_command(command: &[String], strict: bool) -> ResolvedProfile {
    if strict || command.is_empty() {
        return ResolvedProfile::default();
    }

    let tool = detect_tool_name(command);
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return ResolvedProfile::default();
    };

    let (name, rel_paths): (&'static str, &[&str]) = match tool.as_str() {
        "agy" => (
            "agy",
            &[
                ".gemini",
                ".config/antigravity",
                ".config/Antigravity",
                ".cache/antigravity",
                ".local/state/antigravity",
            ],
        ),
        "opencode" => (
            "opencode",
            &[
                ".local/share/opencode",
                ".config/opencode",
                ".cache/opencode",
                ".local/state/opencode",
            ],
        ),
        "claude" => ("claude", &[".claude", ".claude.json", ".cache/claude"]),
        "codex" => ("codex", &[".codex", ".cache/codex"]),
        "gemini" => ("gemini", &[".gemini", ".cache/gemini"]),
        "aider" => ("aider", &[".cache/aider"]),
        "nvim" | "omarchy-launch-editor" => (
            "nvim",
            &[".local/state/nvim", ".local/share/nvim", ".cache/nvim"],
        ),
        "vim" | "vi" => ("vim", &[".vim", ".viminfo"]),
        "hx" | "helix" => ("helix", &[".cache/helix", ".config/helix"]),
        "micro" => ("micro", &[".config/micro"]),
        "nano" => ("nano", &[".local/share/nano", ".local/state/nano"]),
        "emacs" => ("emacs", &[".emacs.d", ".config/emacs"]),
        "cargo" | "rustc" | "rustup" => ("cargo", &[".cargo", ".rustup"]),
        "npm" | "npx" | "pnpm" | "yarn" | "bun" => (
            "node",
            &[
                ".npm",
                ".cache/npm",
                ".cache/yarn",
                ".local/share/pnpm",
                ".bun",
            ],
        ),
        "uv" | "pip" | "pip3" | "pytest" => {
            ("python", &[".cache/uv", ".cache/pip", ".cache/pytest"])
        }
        "go" => ("go", &["go", ".cache/go-build"]),
        _ => return ResolvedProfile::default(),
    };

    let mut candidates: Vec<PathBuf> = rel_paths.iter().map(|rel| home.join(rel)).collect();

    // Respect custom toolchain env overrides (`CARGO_HOME`, `RUSTUP_HOME`, `GOPATH`)
    // so NixOS / custom-XDG setups stay zero-config without widening permissions.
    match name {
        "cargo" => {
            for var in ["CARGO_HOME", "RUSTUP_HOME"] {
                if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                    candidates.push(PathBuf::from(val));
                }
            }
        }
        "go" => {
            for var in ["GOPATH", "GOMODCACHE", "GOCACHE"] {
                if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                    candidates.push(PathBuf::from(val));
                }
            }
        }
        _ => {}
    }

    let mut extra_rw_paths = Vec::new();
    for p in candidates {
        if let Ok(canon) = p.canonicalize()
            && !extra_rw_paths.contains(&canon)
        {
            extra_rw_paths.push(canon);
        }
    }

    let rewritten_argv = if name == "agy" {
        inject_agy_no_server(command)
    } else {
        None
    };

    ResolvedProfile {
        name: Some(name),
        extra_rw_paths,
        rewritten_argv,
    }
}

fn detect_tool_name(command: &[String]) -> String {
    let first_base = basename(&command[0]);
    if matches!(first_base.as_str(), "sh" | "bash" | "zsh" | "fish" | "dash")
        && command.len() >= 3
        && command[1] == "-c"
        && let Some(first_word) = skip_env_prefix(&command[2]).split_whitespace().next()
    {
        return basename(first_word);
    }
    first_base
}

/// Strips leading whitespace, `env` wrapper, and shell `KEY=VALUE` assignments so
/// `RUST_LOG=debug cargo test` or `FOO=1 agy -p hi` still resolves the real tool profile.
fn skip_env_prefix(script: &str) -> &str {
    let mut rest = script.trim_start();
    loop {
        let Some((tok, tail)) = split_first_shell_token(rest) else {
            return rest;
        };
        if tok == "env" || is_env_assignment(tok) {
            rest = tail.trim_start();
            continue;
        }
        return rest;
    }
}

fn split_first_shell_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            return Some((&s[..i], &s[i..]));
        }
        i += 1;
    }
    Some((s, ""))
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((key, _val)) = tok.split_once('=') else {
        return false;
    };
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn basename(s: &str) -> String {
    s.rsplit('/').next().unwrap_or(s).to_ascii_lowercase()
}

fn inject_agy_no_server(command: &[String]) -> Option<Vec<String>> {
    let first_base = basename(&command[0]);
    if first_base == "agy" {
        if command
            .iter()
            .any(|a| a == "--no-server" || a == "--server")
        {
            return None;
        }
        let mut out = Vec::with_capacity(command.len() + 1);
        out.push(command[0].clone());
        out.push("--no-server".into());
        out.extend_from_slice(&command[1..]);
        return Some(out);
    }

    if command.len() >= 3 && command[1] == "-c" {
        let script = command[2].as_str();
        let after_prefix = skip_env_prefix(script);
        let prefix_len = script.len().saturating_sub(after_prefix.len());
        let has_server_flag = after_prefix
            .split_whitespace()
            .any(|tok| tok == "--no-server" || tok == "--server");
        if !has_server_flag
            && let Some(first_word) = after_prefix.split_whitespace().next()
            && basename(first_word) == "agy"
        {
            let prefix = &script[..prefix_len];
            let rest = &after_prefix[first_word.len()..];
            let mut out = command.to_vec();
            out[2] = format!("{prefix}{first_word} --no-server{rest}");
            return Some(out);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_agy_direct_and_shell_wrapped_and_injects_no_server() {
        let direct = vec!["agy".to_string(), "--mode".into(), "auto".into()];
        let prof = resolve_for_command(&direct, false);
        assert_eq!(prof.name, Some("agy"));
        assert_eq!(
            prof.rewritten_argv.expect("rewritten"),
            vec!["agy", "--no-server", "--mode", "auto"]
        );

        let wrapped = vec!["/bin/bash".into(), "-c".into(), "agy -p hello".into()];
        let prof2 = resolve_for_command(&wrapped, false);
        assert_eq!(prof2.name, Some("agy"));
        assert_eq!(
            prof2.rewritten_argv.expect("rewritten"),
            vec!["/bin/bash", "-c", "agy --no-server -p hello"]
        );

        let wrapped_abs = vec![
            "/bin/sh".into(),
            "-c".into(),
            "/usr/local/bin/agy\t-p hi".into(),
        ];
        let prof3 = resolve_for_command(&wrapped_abs, false);
        assert_eq!(prof3.name, Some("agy"));
        assert_eq!(
            prof3.rewritten_argv.expect("rewritten"),
            vec!["/bin/sh", "-c", "/usr/local/bin/agy --no-server\t-p hi"]
        );

        let wrapped_env = vec![
            "/bin/sh".into(),
            "-c".into(),
            "FOO=1 BAR=\"a b\" agy -p hi".into(),
        ];
        let prof4 = resolve_for_command(&wrapped_env, false);
        assert_eq!(prof4.name, Some("agy"));
        assert_eq!(
            prof4.rewritten_argv.expect("rewritten"),
            vec!["/bin/sh", "-c", "FOO=1 BAR=\"a b\" agy --no-server -p hi"]
        );

        let cargo_env = vec![
            "/bin/bash".into(),
            "-c".into(),
            "RUST_LOG=debug cargo test".into(),
        ];
        assert_eq!(resolve_for_command(&cargo_env, false).name, Some("cargo"));
    }

    #[test]
    fn strict_mode_disables_all_auto_profiles() {
        let cmd = vec!["agy".to_string()];
        let prof = resolve_for_command(&cmd, true);
        assert_eq!(prof.name, None);
        assert!(prof.extra_rw_paths.is_empty());
        assert!(prof.rewritten_argv.is_none());
    }

    #[test]
    fn auto_profiles_never_grant_blanket_cache_or_state_dirs() {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return;
        };
        let broad_cache = home.join(".cache").canonicalize().ok();
        let broad_state = home.join(".local/state").canonicalize().ok();

        for tool in [
            "agy", "opencode", "claude", "codex", "gemini", "nvim", "vim", "hx", "micro", "nano",
            "cargo", "npm", "uv",
        ] {
            let prof = resolve_for_command(&[tool.to_string()], false);
            if let Some(ref c) = broad_cache {
                assert!(
                    !prof.extra_rw_paths.contains(c),
                    "profile `{tool}` must not grant blanket ~/.cache"
                );
            }
            if let Some(ref s) = broad_state {
                assert!(
                    !prof.extra_rw_paths.contains(s),
                    "profile `{tool}` must not grant blanket ~/.local/state"
                );
            }
        }
    }
}
