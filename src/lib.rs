//! `safe-run` library crate: rootless Linux OverlayFS + Landlock sandbox cockpit,
//! behavioral diff engine, atomic apply, and undo history.

pub mod apply;
pub mod cli;
pub mod diff;
pub mod error;
pub mod history;
pub mod sandbox;
pub mod ui;

use apply::{ApplyDecision, apply_changes, prompt_decision};
use clap::Parser;
use cli::Cli;
use diff::render::{print_summary, print_unified_diff};
use diff::{ChangeSet, compute_changeset};
use error::{Result, SafeRunError};
use owo_colors::OwoColorize;
use sandbox::overlay::OverlaySession;
use sandbox::{SandboxConfig, SandboxSession};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use ui::{RunMeta, TuiOutcome};

/// Runs the `safe-run` CLI/TUI application and returns the process exit code.
pub fn run() -> Result<i32> {
    let cli = Cli::parse();

    let target_dir = cli
        .dir
        .canonicalize()
        .map_err(|_| SafeRunError::InvalidTargetDir(cli.dir.clone()))?;

    if !target_dir.is_dir() {
        return Err(SafeRunError::InvalidTargetDir(target_dir));
    }

    // Handle built-in `safe-run undo` and `safe-run history` commands when no
    // execution-only flags were specified.
    let no_exec_flags = !cli.no_net
        && !cli.dry_run
        && !cli.yes
        && !cli.strict
        && !cli.isolate_home
        && !cli.no_landlock
        && !cli.allow_secrets
        && !cli.allow_exec_configs
        && cli.allow_write.is_empty()
        && cli.allow_read.is_empty();
    if no_exec_flags && cli.command.len() == 1 {
        match cli.command[0].as_str() {
            "undo" => return run_undo(&target_dir),
            "history" => return run_history(&target_dir),
            _ => {}
        }
    }

    let mut extra_rw_paths = Vec::with_capacity(cli.allow_write.len());
    for raw_path in &cli.allow_write {
        let canonical = raw_path
            .canonicalize()
            .map_err(|_| SafeRunError::InvalidWritePath(raw_path.clone()))?;
        extra_rw_paths.push(canonical);
    }

    let mut extra_ro_paths = Vec::with_capacity(cli.allow_read.len());
    for raw_path in &cli.allow_read {
        let canonical = raw_path
            .canonicalize()
            .map_err(|_| SafeRunError::InvalidReadPath(raw_path.clone()))?;
        extra_ro_paths.push(canonical);
    }

    let is_tty = io::stdin().is_terminal() && io::stdout().is_terminal();
    let use_tui = !cli.plain && !cli.yes && !cli.dry_run && is_tty;

    if cli.command.is_empty() && !use_tui {
        return Err(SafeRunError::EmptyCommand);
    }

    let config = SandboxConfig {
        target_dir: target_dir.clone(),
        disable_network: cli.no_net || cli.strict,
        enable_landlock: !cli.no_landlock,
        hide_secrets: !cli.allow_secrets || cli.strict,
        isolate_home: cli.isolate_home || cli.strict,
        extra_rw_paths: extra_rw_paths.clone(),
        extra_ro_paths,
        strict: cli.strict,
    };

    let mut session = OverlaySession::create(config.clone())?;

    if !use_tui
        && let sandbox::landlock::LandlockEnforcement::PartiallyEnforced {
            kernel_abi,
            missing,
        } = session.landlock_status()
    {
        let _ = writeln!(
            io::stderr(),
            "{} warning: Landlock partially enforced (kernel ABI v{kernel_abi}; missing: {missing})",
            "[safe-run]".yellow().bold()
        );
    }

    let (exit_code, elapsed_ms, run_count, command_line) = if cli.command.is_empty() {
        (0, 0, 0, "interactive cockpit".to_string())
    } else {
        let outcome = session.exec(&cli.command)?;
        (
            outcome.exit_code,
            outcome.elapsed_ms,
            1,
            cli.command.join(" "),
        )
    };

    let changeset = compute_changeset(&target_dir, session.upper_dir())?;

    if cli.dry_run {
        print_summary(&changeset);
        if !changeset.is_empty() {
            let _ = writeln!(
                io::stdout(),
                "{}",
                "Dry-run mode: all changes discarded.".cyan()
            );
        }
        return Ok(exit_code);
    }

    if cli.yes {
        print_summary(&changeset);
        if !cli.allow_exec_configs {
            let blocked = changeset.deferred_exec_changes();
            if !blocked.is_empty() {
                let list = blocked
                    .iter()
                    .map(|c| c.rel_path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(SafeRunError::DeferredExecBlocked(list));
            }
        }
        if !changeset.is_empty() {
            apply_with_undo_backup(&target_dir, session.upper_dir(), &changeset)?;
        }
        return Ok(exit_code);
    }

    if !use_tui && changeset.is_empty() {
        print_summary(&changeset);
        return Ok(exit_code);
    }

    if use_tui {
        if run_count > 0 && changeset.is_empty() {
            print_summary(&changeset);
            return Ok(exit_code);
        }

        let meta = RunMeta {
            command_line,
            exit_code,
            elapsed_ms,
            run_count,
            network_isolated: config.disable_network,
            landlock: session.landlock_status(),
            home_isolated: config.isolate_home,
            ipc_masked: session.ipc_masked_count(),
            tiocsti_guarded: sandbox::seccomp::is_supported_arch(),
            masked_secrets: session.masked_secrets().to_vec(),
            extra_rw_paths,
        };

        let started_with_cmd = !cli.command.is_empty();
        let tui_exit = match ui::run_tui(&target_dir, &mut session, meta, changeset, &cli.theme)? {
            TuiOutcome::Apply {
                changeset: selected,
                exit_code: last_code,
            } if !selected.is_empty() => {
                apply_with_undo_backup(&target_dir, session.upper_dir(), &selected)?;
                last_code
            }
            TuiOutcome::Apply {
                exit_code: last_code,
                ..
            }
            | TuiOutcome::Rollback {
                exit_code: last_code,
            } => {
                let _ = writeln!(
                    io::stdout(),
                    "{} Changes discarded (host directory untouched).",
                    "[safe-run]".yellow().bold()
                );
                last_code
            }
        };
        return Ok(if started_with_cmd { tui_exit } else { 0 });
    }

    // Plain mode or non-interactive fallback.
    print_summary(&changeset);
    loop {
        match prompt_decision(&target_dir)? {
            ApplyDecision::Apply => {
                apply_with_undo_backup(&target_dir, session.upper_dir(), &changeset)?;
                break;
            }
            ApplyDecision::Rollback => {
                let _ = writeln!(
                    io::stdout(),
                    "{}",
                    "Changes discarded (host directory untouched).".yellow()
                );
                break;
            }
            ApplyDecision::ShowDiff => {
                print_unified_diff(&target_dir, session.upper_dir(), &changeset);
            }
        }
    }

    Ok(exit_code)
}

fn apply_with_undo_backup(
    target_dir: &Path,
    upper_dir: &Path,
    changeset: &ChangeSet,
) -> Result<()> {
    // Validate traversal & symlink-ancestor invariants BEFORE writing an undo snapshot.
    apply::validate_changeset(target_dir, changeset)?;
    let history_root = history::default_history_root()?;
    let snap = history::record_snapshot(&history_root, target_dir, changeset)?;
    apply_changes(target_dir, upper_dir, changeset)?;
    let _ = writeln!(
        io::stdout(),
        "{} Applied {} change(s) (snapshot {} saved — run `safe-run undo` to revert).",
        "[safe-run]".green().bold(),
        changeset.changes.len(),
        snap.id
    );
    Ok(())
}

fn run_undo(target_dir: &Path) -> Result<i32> {
    let history_root = history::default_history_root()?;
    let restored = history::undo_latest(&history_root, target_dir)?;
    let _ = writeln!(
        io::stdout(),
        "{} Reverted snapshot {} ({} entry/entries restored in {}).",
        "[safe-run]".green().bold(),
        restored.id,
        restored.entry_count,
        target_dir.display()
    );
    Ok(0)
}

fn run_history(target_dir: &Path) -> Result<i32> {
    let history_root = history::default_history_root()?;
    let snaps = history::list_snapshots(&history_root, target_dir)?;
    let mut out = io::stdout().lock();
    if snaps.is_empty() {
        let _ = writeln!(
            out,
            "{} No undo snapshots stored for {}.",
            "[safe-run]".dimmed(),
            target_dir.display()
        );
        return Ok(0);
    }
    let _ = writeln!(
        out,
        "{} {} snapshot(s) for {} (newest first):",
        "[safe-run]".cyan().bold(),
        snaps.len(),
        target_dir.display()
    );
    for snap in snaps {
        if writeln!(
            out,
            "  {}  ({} entries · unix:{})",
            snap.id.bold(),
            snap.entry_count,
            snap.timestamp_secs
        )
        .is_err()
        {
            break;
        }
    }
    Ok(0)
}
