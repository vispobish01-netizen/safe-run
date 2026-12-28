use clap::Parser;
use std::path::PathBuf;

/// Rootless Linux sandbox cockpit with OverlayFS diffing, Landlock confinement, and undo.
///
/// Examples:
///   safe-run                                       # Open Sandbox Cockpit on current dir
///   safe-run --no-net cargo fmt                    # Run command & review changes
///   safe-run claude                                # Sandbox an AI coding agent
#[derive(Debug, Parser)]
#[command(
    name = "safe-run",
    version,
    about,
    trailing_var_arg = true,
    after_help = "BUILT-IN COMMANDS:\n  safe-run undo      Revert the last applied session for --dir\n  safe-run history   List stored undo snapshots for --dir\n\nEXAMPLES:\n  safe-run                    Open interactive Sandbox Cockpit\n  safe-run agy                Sandbox Antigravity CLI (zero-config)\n  safe-run --strict sh bad.sh Maximum lockdown (no-net, no auto-profiles)"
)]
pub struct Cli {
    /// Directory to isolate and protect (defaults to current working directory).
    #[arg(short = 'd', long = "dir", default_value = ".")]
    pub dir: PathBuf,

    /// Disable all network access inside the sandbox (`CLONE_NEWNET`).
    #[arg(long = "no-net")]
    pub no_net: bool,

    /// Expose host credential paths (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.netrc, etc.).
    /// By default, `safe-run` masks these paths with empty read-only bind mounts.
    #[arg(long = "allow-secrets")]
    pub allow_secrets: bool,

    /// Deprecated no-op alias (secrets are now masked by default).
    #[arg(long = "hide-secrets", hide = true)]
    pub _hide_secrets: bool,

    /// Disable Landlock filesystem confinement (for debugging or older kernels).
    #[arg(long = "no-landlock")]
    pub no_landlock: bool,

    /// Maximum lockdown: isolate network (`--no-net`), isolate `$HOME` (`--isolate-home`),
    /// mask host secrets, and disable automatic per-tool write profiles (`agy`, `claude`,
    /// `opencode`, `cargo`, `nvim`, etc.).
    #[arg(long = "strict")]
    pub strict: bool,

    /// Mount an empty `tmpfs` over `$HOME`, exposing only `--dir`, `--allow-read`,
    /// `--allow-write`, and (unless `--strict`) tool profile paths.
    #[arg(long = "isolate-home")]
    pub isolate_home: bool,

    /// Additional host path(s) exposed read-only under `--isolate-home` (repeatable).
    #[arg(short = 'r', long = "allow-read", value_name = "PATH")]
    pub allow_read: Vec<PathBuf>,

    /// Additional host path(s) allowed for Landlock write access (repeatable),
    /// e.g. `--allow-write ~/.claude` for AI agent state/history directories.
    #[arg(short = 'w', long = "allow-write", value_name = "PATH")]
    pub allow_write: Vec<PathBuf>,

    /// Allow `--yes` to apply deferred-execution files (`.git/hooks/*`, `.git/config`,
    /// `.envrc`, `build.rs`, `.cargo/config.toml`, `.vscode/tasks.json`, `.gitattributes`,
    /// `.gitmodules`).
    #[arg(long = "allow-exec-configs")]
    pub allow_exec_configs: bool,

    /// TUI color theme: auto, midnight, tokyo-night, catppuccin, terminal-ansi.
    #[arg(long = "theme", default_value = "auto")]
    pub theme: String,

    /// Apply changes automatically without interactive confirmation.
    #[arg(short = 'y', long = "yes", conflicts_with = "dry_run")]
    pub yes: bool,

    /// Run inside sandbox and show diff, but always discard changes.
    #[arg(long = "dry-run", conflicts_with = "yes")]
    pub dry_run: bool,

    /// Disable the interactive TUI and use plain line-oriented output.
    #[arg(long = "plain")]
    pub plain: bool,

    /// Command and arguments to run inside the sandbox.
    /// Omit to launch the interactive Sandbox Cockpit directly on `--dir`.
    #[arg(allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_command_flags_without_stealing_them() {
        let cli = Cli::try_parse_from(["safe-run", "--no-net", "rm", "-rf", "-y", "foo"])
            .expect("should parse flags belonging to child command");

        assert!(cli.no_net);
        assert!(!cli.yes);
        assert_eq!(cli.command, vec!["rm", "-rf", "-y", "foo"]);
    }

    #[test]
    fn rejects_conflicting_yes_and_dry_run() {
        let res = Cli::try_parse_from(["safe-run", "--yes", "--dry-run", "ls"]);
        assert!(res.is_err());
    }

    #[test]
    fn parses_repeatable_allow_write_without_stealing_child_flags() {
        let cli = Cli::try_parse_from([
            "safe-run",
            "-w",
            "/tmp/a",
            "--allow-write",
            "/tmp/b",
            "claude",
            "-w",
            "child-arg",
        ])
        .expect("should parse repeatable allow-write flags");

        assert_eq!(
            cli.allow_write,
            vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]
        );
        assert_eq!(cli.command, vec!["claude", "-w", "child-arg"]);
    }

    #[test]
    fn allows_empty_command_for_direct_cockpit_mode() {
        let cli = Cli::try_parse_from(["safe-run", "--no-net"])
            .expect("empty command should be accepted for interactive cockpit");
        assert!(cli.command.is_empty());
        assert!(cli.no_net);
        assert!(!cli.allow_secrets);
    }
}
