mod dashboard;
mod highlight;
mod input;
mod popups;
mod state;
mod theme;
mod tree;

pub use state::{RunMeta, TuiOutcome};

use crate::diff::{ChangeSet, compute_changeset};
use crate::error::Result;
use crate::sandbox::SandboxSession;
use crossterm::event::{self, DisableMouseCapture, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use input::InputAction;
use nix::sys::signal::{SigHandler, Signal, signal};
use owo_colors::OwoColorize;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use state::AppState;
use std::io::{self, Stdout};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_terminate_signal(_: libc::c_int) {
    TERMINATE_REQUESTED.store(true, Ordering::Relaxed);
}

/// RAII guard guaranteeing terminal restoration on Drop and panic.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;

        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
            prev_hook(info);
        }));

        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = self.terminal.show_cursor();
    }
}

/// Launches the persistent Sandbox Cockpit TUI.
/// Supports multi-turn execution (`!` / `$`) against the live `session` by cleanly
/// suspending the TUI, running the child command with full TTY passthrough, and
/// resuming with refreshed diffs and project tree.
pub fn run_tui<S: SandboxSession>(
    target_dir: &Path,
    session: &mut S,
    meta: RunMeta,
    changeset: ChangeSet,
    requested_theme: &str,
) -> Result<TuiOutcome> {
    TERMINATE_REQUESTED.store(false, Ordering::Relaxed);
    // SAFETY: `handle_terminate_signal` only executes an async-signal-safe `AtomicBool::store`.
    let _ = unsafe {
        signal(
            Signal::SIGTERM,
            SigHandler::Handler(handle_terminate_signal),
        )
    };
    // SAFETY: Same async-signal-safe `AtomicBool::store` handler for `SIGHUP`.
    let _ = unsafe { signal(Signal::SIGHUP, SigHandler::Handler(handle_terminate_signal)) };

    let mut guard = Some(TerminalGuard::enter()?);
    let mut app = AppState::new(target_dir.to_path_buf(), meta, changeset, requested_theme);

    loop {
        if TERMINATE_REQUESTED.load(Ordering::Relaxed) {
            drop(guard);
            return Ok(TuiOutcome::Rollback);
        }

        app.ensure_preview_loaded(target_dir, session.upper_dir());
        if let Some(ref mut g) = guard {
            g.terminal.draw(|frame| dashboard::render(frame, &app))?;
        }

        if event::poll(Duration::from_millis(120))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            match input::handle_key(&mut app, key, target_dir, session.upper_dir()) {
                InputAction::Continue => {}
                InputAction::Apply => {
                    drop(guard);
                    return Ok(TuiOutcome::Apply(app.into_selected_changeset()));
                }
                InputAction::Rollback => {
                    drop(guard);
                    return Ok(TuiOutcome::Rollback);
                }
                InputAction::RunInSandbox { argv, label } => {
                    // Cleanly leave alternate screen so the sandboxed agent/shell gets real TTY.
                    drop(guard.take());
                    eprintln!(
                        "{} running inside sandbox: {}",
                        "[safe-run]".cyan().bold(),
                        label
                    );

                    match session.exec(&argv) {
                        Ok(outcome) => {
                            let refreshed = compute_changeset(target_dir, session.upper_dir())?;
                            app.refresh_after_exec(
                                refreshed,
                                label,
                                outcome.exit_code,
                                outcome.elapsed_ms,
                                outcome.profile,
                            );
                        }
                        Err(err) => {
                            app.status_toast = Some(format!("Sandbox exec failed: {err}"));
                        }
                    }

                    guard = Some(TerminalGuard::enter()?);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{ChangeKind, FileChange, RiskLevel};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use state::{DiffViewMode, Modal, SidebarMode};
    use std::path::PathBuf;

    fn sample_state() -> AppState {
        let meta = RunMeta {
            command_line: "sh -c test".into(),
            exit_code: 0,
            elapsed_ms: 12,
            run_count: 1,
            network_isolated: true,
            landlock_enabled: true,
            masked_secrets: vec![],
            extra_rw_paths: vec![],
        };
        let changes = vec![
            FileChange {
                rel_path: "a_new.txt".into(),
                kind: ChangeKind::Added,
                is_dir: false,
                is_ignored: false,
                risk: RiskLevel::Low,
                risk_reason: "new entry",
                lines_added: 5,
                lines_removed: 0,
                size_delta: 40,
            },
            FileChange {
                rel_path: "z_deleted.rs".into(),
                kind: ChangeKind::Deleted,
                is_dir: false,
                is_ignored: false,
                risk: RiskLevel::High,
                risk_reason: "deletion",
                lines_added: 0,
                lines_removed: 20,
                size_delta: -300,
            },
            FileChange {
                rel_path: "target/debug/build_script_build".into(),
                kind: ChangeKind::Added,
                is_dir: false,
                is_ignored: true,
                risk: RiskLevel::Low,
                risk_reason: "build/ignored artifact",
                lines_added: 0,
                lines_removed: 0,
                size_delta: 4_000_000,
            },
        ];
        AppState::new(
            PathBuf::from("/tmp"),
            meta,
            ChangeSet { changes },
            "midnight",
        )
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn sorts_high_risk_first_and_x_drops_high_risk() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");
        assert_eq!(
            app.current_change().unwrap().rel_path.to_str(),
            Some("z_deleted.rs")
        );

        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Char('x')), dummy, dummy),
            InputAction::Continue
        );
        assert_eq!(app.selected_count(), 1);
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Enter), dummy, dummy),
            InputAction::Apply
        );
    }

    #[test]
    fn command_palette_tree_toggle_and_run_prompt_work() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");

        // Toggle Full Project Tree with `f`.
        assert_eq!(app.sidebar_mode, SidebarMode::Changes);
        input::handle_key(&mut app, key(KeyCode::Char('f')), dummy, dummy);
        assert_eq!(app.sidebar_mode, SidebarMode::ProjectTree);

        // Execute `:view split` through Command Palette.
        for c in ":view split".chars() {
            input::handle_key(&mut app, key(KeyCode::Char(c)), dummy, dummy);
        }
        input::handle_key(&mut app, key(KeyCode::Enter), dummy, dummy);
        assert_eq!(app.diff_mode, DiffViewMode::SideBySide);

        // `!` prompt dispatches RunInSandbox action.
        for c in "!cargo test".chars() {
            input::handle_key(&mut app, key(KeyCode::Char(c)), dummy, dummy);
        }
        let act = input::handle_key(&mut app, key(KeyCode::Enter), dummy, dummy);
        assert!(matches!(
            act,
            InputAction::RunInSandbox { ref label, .. } if label == "cargo test"
        ));
    }

    #[test]
    fn hides_and_unchecks_build_artifacts_by_default_and_toggles_with_shift_i() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");
        // 3 total changes, 1 is ignored (`target/debug/...`) -> hidden & unchecked by default!
        assert_eq!(app.visible.len(), 2);
        assert_eq!(app.selected_count(), 2);
        assert_eq!(app.ignored_count(), 1);

        // Shift+I reveals ignored build artifacts without auto-selecting them.
        input::handle_key(&mut app, key(KeyCode::Char('I')), dummy, dummy);
        assert_eq!(app.visible.len(), 3);
        assert_eq!(app.selected_count(), 2);
    }

    #[test]
    fn confirm_modal_guards_high_risk_apply() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Enter), dummy, dummy),
            InputAction::Continue
        );
        assert_eq!(app.modal, Modal::ConfirmApply);
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Char('y')), dummy, dummy),
            InputAction::Apply
        );
    }
}
