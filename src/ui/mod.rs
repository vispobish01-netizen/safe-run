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
use std::io::{self, IsTerminal, Stdout, Write};
use std::path::Path;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);
static RESIZE_REQUESTED: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_INSTALLED: Once = Once::new();

extern "C" fn handle_terminate_signal(_: libc::c_int) {
    TERMINATE_REQUESTED.store(true, Ordering::Relaxed);
}

extern "C" fn handle_winch_signal(_: libc::c_int) {
    RESIZE_REQUESTED.store(true, Ordering::Relaxed);
}

/// Restores `SIGTERM`/`SIGHUP`/`SIGWINCH` handlers when `run_tui` exits (normally or via error).
struct SignalGuard {
    prev_sigterm: Option<SigHandler>,
    prev_sighup: Option<SigHandler>,
    prev_sigwinch: Option<SigHandler>,
}

impl SignalGuard {
    fn install() -> Self {
        TERMINATE_REQUESTED.store(false, Ordering::Relaxed);
        RESIZE_REQUESTED.store(false, Ordering::Relaxed);
        // SAFETY: `handle_terminate_signal` only executes an async-signal-safe `AtomicBool::store`.
        let prev_sigterm = unsafe {
            signal(
                Signal::SIGTERM,
                SigHandler::Handler(handle_terminate_signal),
            )
        }
        .ok();
        // SAFETY: Same async-signal-safe `AtomicBool::store` handler for `SIGHUP`.
        let prev_sighup =
            unsafe { signal(Signal::SIGHUP, SigHandler::Handler(handle_terminate_signal)) }.ok();
        // SAFETY: Same async-signal-safe `AtomicBool::store` handler for `SIGWINCH`.
        let prev_sigwinch =
            unsafe { signal(Signal::SIGWINCH, SigHandler::Handler(handle_winch_signal)) }.ok();
        Self {
            prev_sigterm,
            prev_sighup,
            prev_sigwinch,
        }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        if let Some(prev) = self.prev_sigterm {
            // SAFETY: Restoring exact previous `SIGTERM` handler saved during `install()`.
            let _ = unsafe { signal(Signal::SIGTERM, prev) };
        }
        if let Some(prev) = self.prev_sighup {
            // SAFETY: Restoring exact previous `SIGHUP` handler saved during `install()`.
            let _ = unsafe { signal(Signal::SIGHUP, prev) };
        }
        if let Some(prev) = self.prev_sigwinch {
            // SAFETY: Restoring exact previous `SIGWINCH` handler saved during `install()`.
            let _ = unsafe { signal(Signal::SIGWINCH, prev) };
        }
    }
}

/// RAII guard guaranteeing terminal restoration on Drop and panic.
struct TerminalGuard {
    terminal: Option<Terminal<CrosstermBackend<Stdout>>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }

        // Install panic cleanup hook exactly once (avoid stacking hooks across `!`/`$`/`e` turns).
        PANIC_HOOK_INSTALLED.call_once(|| {
            let prev_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
                prev_hook(info);
            }));
        });

        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(err) => {
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
                return Err(err);
            }
        };
        Ok(Self {
            terminal: Some(terminal),
        })
    }

    fn draw<F>(&mut self, f: F) -> io::Result<()>
    where
        F: FnOnce(&mut ratatui::Frame),
    {
        if let Some(ref mut term) = self.terminal {
            term.draw(f)?;
        }
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if let Some(mut term) = self.terminal.take() {
            if tty_disconnected() {
                // Avoid `ratatui::Terminal::drop` writing to a hung-up PTY stderr
                // (which panics with EIO); the controlling terminal is already closed.
                std::mem::forget(term);
                return;
            }
            let _ = disable_raw_mode();
            let _ = execute!(
                term.backend_mut(),
                DisableMouseCapture,
                LeaveAlternateScreen
            );
            let _ = term.show_cursor();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TtyWait {
    Readable,
    TimeoutOrSignal,
    Disconnected,
}

/// Polls `STDIN_FILENO` and `STDOUT_FILENO` directly via `libc::poll` before ever
/// calling into `crossterm::event::poll`.
///
/// Why this is critical: `crossterm 0.28`'s Unix `mio` event source loops forever
/// at 100% CPU when `read()` returns `Ok(0)` (EOF) or `Err(EIO)` after a PTY hangup
/// (e.g. closing the terminal window without pressing `q`). Waiting on `libc::poll`
/// first detects `POLLHUP | POLLERR | POLLNVAL` instantaneously and exits cleanly
/// with 0% CPU.
fn poll_tty(timeout_ms: libc::c_int) -> TtyWait {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return TtyWait::Disconnected;
    }
    let mut fds = [
        libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: 0,
            revents: 0,
        },
    ];
    // SAFETY: `fds` is a valid mutable stack array of 2 `libc::pollfd` structs.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return if err.kind() == io::ErrorKind::Interrupted {
            TtyWait::TimeoutOrSignal
        } else {
            TtyWait::Disconnected
        };
    }
    let dead = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
    if (fds[0].revents & dead) != 0 || (fds[1].revents & dead) != 0 {
        return TtyWait::Disconnected;
    }
    if (fds[0].revents & libc::POLLIN) != 0 {
        TtyWait::Readable
    } else {
        TtyWait::TimeoutOrSignal
    }
}

fn tty_disconnected() -> bool {
    poll_tty(0) == TtyWait::Disconnected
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
    let _signal_guard = SignalGuard::install();

    let mut guard = Some(TerminalGuard::enter()?);
    let mut app = AppState::new(target_dir.to_path_buf(), meta, changeset, requested_theme);
    let mut needs_redraw = true;

    loop {
        if TERMINATE_REQUESTED.load(Ordering::Relaxed) || tty_disconnected() {
            drop(guard);
            return Ok(TuiOutcome::Rollback {
                exit_code: app.meta.exit_code,
            });
        }

        if RESIZE_REQUESTED.swap(false, Ordering::Relaxed) {
            needs_redraw = true;
        }

        if needs_redraw {
            app.ensure_preview_loaded(target_dir, session.upper_dir());
            if let Some(ref mut g) = guard {
                g.draw(|frame| dashboard::render(frame, &app))?;
            }
            needs_redraw = false;
        }

        match poll_tty(200) {
            TtyWait::Disconnected => {
                drop(guard);
                return Ok(TuiOutcome::Rollback {
                    exit_code: app.meta.exit_code,
                });
            }
            TtyWait::TimeoutOrSignal => continue,
            TtyWait::Readable => {}
        }

        // Drain the ready input event (and any additional key events already parsed into
        // crossterm's buffer) without ever blocking on a closed PTY.
        let mut poll_budget = Duration::from_millis(15);
        loop {
            if TERMINATE_REQUESTED.load(Ordering::Relaxed) || tty_disconnected() {
                drop(guard);
                return Ok(TuiOutcome::Rollback {
                    exit_code: app.meta.exit_code,
                });
            }

            let ready = match event::poll(poll_budget) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                Err(_) => {
                    drop(guard);
                    return Ok(TuiOutcome::Rollback {
                        exit_code: app.meta.exit_code,
                    });
                }
            };
            if !ready {
                break;
            }
            poll_budget = Duration::ZERO;

            let ev = match event::read() {
                Ok(ev) => ev,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                Err(_) => {
                    drop(guard);
                    return Ok(TuiOutcome::Rollback {
                        exit_code: app.meta.exit_code,
                    });
                }
            };

            match ev {
                Event::Resize(_, _) | Event::FocusGained => {
                    needs_redraw = true;
                }
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    needs_redraw = true;
                    match input::handle_key(&mut app, key, target_dir, session.upper_dir()) {
                        InputAction::Continue => {}
                        InputAction::Apply => {
                            drop(guard);
                            let exit_code = app.meta.exit_code;
                            return Ok(TuiOutcome::Apply {
                                changeset: app.into_selected_changeset(),
                                exit_code,
                            });
                        }
                        InputAction::Rollback => {
                            drop(guard);
                            return Ok(TuiOutcome::Rollback {
                                exit_code: app.meta.exit_code,
                            });
                        }
                        InputAction::RunInSandbox {
                            argv,
                            label,
                            notice,
                        } => {
                            // Cleanly leave alternate screen so the sandboxed agent/shell gets real TTY.
                            drop(guard.take());
                            let _ = writeln!(
                                io::stderr(),
                                "{} running inside sandbox: {}",
                                "[safe-run]".cyan().bold(),
                                label
                            );

                            match session.exec(&argv) {
                                Ok(outcome) => {
                                    let refreshed =
                                        compute_changeset(target_dir, session.upper_dir())?;
                                    app.refresh_after_exec(
                                        refreshed,
                                        label,
                                        outcome.exit_code,
                                        outcome.elapsed_ms,
                                        outcome.profile,
                                    );
                                    if let Some(msg) = notice {
                                        app.status_toast = Some(match app.status_toast.take() {
                                            Some(prev) => format!("{msg} · {prev}"),
                                            None => msg,
                                        });
                                    }
                                }
                                Err(err) => {
                                    app.status_toast = Some(format!("Sandbox exec failed: {err}"));
                                }
                            }

                            if TERMINATE_REQUESTED.load(Ordering::Relaxed)
                                || crate::sandbox::overlay::exec_terminated_by_signal()
                                || tty_disconnected()
                            {
                                return Ok(TuiOutcome::Rollback {
                                    exit_code: app.meta.exit_code,
                                });
                            }

                            guard = Some(TerminalGuard::enter()?);
                            break;
                        }
                    }
                }
                _ => {}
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
            landlock: crate::sandbox::landlock::LandlockEnforcement::FullyEnforced {
                kernel_abi: 6,
            },
            home_isolated: false,
            ipc_masked: 2,
            tiocsti_guarded: true,
            masked_secrets: vec![],
            extra_rw_paths: vec![],
        };
        let changes = vec![
            FileChange {
                rel_path: "a_new.txt".into(),
                kind: ChangeKind::Added,
                is_dir: false,
                is_ignored: false,
                is_deferred_exec: false,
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
                is_deferred_exec: false,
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
                is_deferred_exec: false,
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
        // 3 total changes, 1 is ignored (`target/debug/...`), so hidden and unchecked by default.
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

    #[test]
    fn diff_scroll_clamps_within_bounds_and_switches_view_safely() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");
        app.cached_diff.unified = vec![
            state::DiffLine::Hunk("@@ -1,2 +1,2 @@".into()),
            state::DiffLine::Removed(1, "old".into()),
            state::DiffLine::Added(1, "new".into()),
            state::DiffLine::Context(
                Some(2),
                Some(2),
                highlight::HighlightedLine::plain("same".into()),
            ),
        ];
        app.cached_diff.split = vec![
            state::SplitRow {
                left: None,
                right: None,
                is_hunk: Some("@@ -1,2 +1,2 @@".into()),
            },
            state::SplitRow {
                left: Some((1, "old".into(), true)),
                right: Some((1, "new".into(), true)),
                is_hunk: None,
            },
        ];

        // Ctrl+d and PageDown must clamp to max_diff_scroll (3 in unified).
        let ctrl_d = KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL);
        for _ in 0..5 {
            input::handle_key(&mut app, ctrl_d, dummy, dummy);
        }
        assert_eq!(app.diff_scroll, 3);

        // Switching to split (2 rows) clamps diff_scroll down to 1.
        input::handle_key(&mut app, key(KeyCode::Char('v')), dummy, dummy);
        assert_eq!(app.diff_mode, DiffViewMode::SideBySide);
        assert_eq!(app.diff_scroll, 1);
    }

    #[test]
    fn edit_key_blocks_deleted_file_and_guards_leading_dash_filename() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");
        // Cursor starts on `z_deleted.rs` (High risk, Deleted).
        let act = input::handle_key(&mut app, key(KeyCode::Char('e')), dummy, dummy);
        assert_eq!(act, InputAction::Continue);
        assert!(
            app.status_toast
                .as_deref()
                .unwrap_or("")
                .contains("Cannot edit deleted")
        );

        // Add a leading-dash file and select it.
        app.changes.push(FileChange {
            rel_path: "-weird.txt".into(),
            kind: ChangeKind::Added,
            is_dir: false,
            is_ignored: false,
            is_deferred_exec: false,
            risk: RiskLevel::Low,
            risk_reason: "new entry",
            lines_added: 1,
            lines_removed: 0,
            size_delta: 4,
        });
        app.selected.push(true);
        app.rebuild_views();
        let weird_pos = app
            .visible
            .iter()
            .position(|&i| app.changes[i].rel_path == Path::new("-weird.txt"))
            .expect("find -weird.txt");
        app.cursor = weird_pos;

        let act2 = input::handle_key(&mut app, key(KeyCode::Char('e')), dummy, dummy);
        match act2 {
            InputAction::RunInSandbox { argv, .. } => {
                assert_eq!(argv.last().map(String::as_str), Some("./-weird.txt"));
            }
            other => panic!("expected RunInSandbox, got {other:?}"),
        }
    }

    #[test]
    fn raw_patch_preserves_tabs_and_uses_dev_null_headers() {
        let lower = tempfile::tempdir().unwrap();
        let upper = tempfile::tempdir().unwrap();
        std::fs::write(upper.path().join("Makefile"), "all:\n\techo ok\n").unwrap();

        let change = FileChange {
            rel_path: "Makefile".into(),
            kind: ChangeKind::Added,
            is_dir: false,
            is_ignored: false,
            is_deferred_exec: false,
            risk: RiskLevel::High,
            risk_reason: "sensitive config/script",
            lines_added: 2,
            lines_removed: 0,
            size_delta: 14,
        };
        let preview = state::build_diff_preview(lower.path(), upper.path(), &change);
        assert!(
            preview
                .raw_patch
                .starts_with("--- /dev/null\n+++ b/Makefile\n")
        );
        assert!(
            preview.raw_patch.contains("+\techo ok\n"),
            "raw_patch must preserve literal tab characters for git apply"
        );
        // Terminal display line still expands tabs to spaces so ratatui cells stay aligned.
        assert!(
            preview
                .unified
                .iter()
                .any(|l| matches!(l, state::DiffLine::Added(_, t) if t == "    echo ok"))
        );
    }

    #[test]
    fn refresh_after_exec_auto_switches_to_changes_on_subsequent_runs() {
        let meta = RunMeta {
            command_line: "interactive cockpit".into(),
            exit_code: 0,
            elapsed_ms: 0,
            run_count: 0,
            network_isolated: true,
            landlock: crate::sandbox::landlock::LandlockEnforcement::FullyEnforced {
                kernel_abi: 6,
            },
            home_isolated: false,
            ipc_masked: 2,
            tiocsti_guarded: true,
            masked_secrets: vec![],
            extra_rw_paths: vec![],
        };
        let mut app = AppState::new(
            PathBuf::from("/tmp"),
            meta,
            ChangeSet { changes: vec![] },
            "midnight",
        );
        assert_eq!(app.sidebar_mode, SidebarMode::ProjectTree);

        // Run #1 produces 0 changes -> stays in ProjectTree.
        app.refresh_after_exec(ChangeSet { changes: vec![] }, "ls".into(), 0, 5, None);
        assert_eq!(app.sidebar_mode, SidebarMode::ProjectTree);

        // Run #2 produces first real change -> switches to Changes automatically.
        let ch = FileChange {
            rel_path: "a.rs".into(),
            kind: ChangeKind::Added,
            is_dir: false,
            is_ignored: false,
            is_deferred_exec: false,
            risk: RiskLevel::Low,
            risk_reason: "new entry",
            lines_added: 1,
            lines_removed: 0,
            size_delta: 10,
        };
        app.refresh_after_exec(
            ChangeSet { changes: vec![ch] },
            "touch a.rs".into(),
            0,
            5,
            None,
        );
        assert_eq!(app.sidebar_mode, SidebarMode::Changes);
    }

    #[test]
    fn esc_clears_filter_and_quit_confirms_rollback_only_when_unsaved_changes_exist() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");
        app.filter_query = "new".into();
        app.rebuild_views();

        // Esc with active filter clears filter without exiting or prompting rollback.
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Esc), dummy, dummy),
            InputAction::Continue
        );
        assert!(app.filter_query.is_empty());
        assert_eq!(app.modal, Modal::None);

        // `q` with active unsaved changes opens ConfirmRollback modal.
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Char('q')), dummy, dummy),
            InputAction::Continue
        );
        assert_eq!(app.modal, Modal::ConfirmRollback);

        // `n` cancels back to cockpit.
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Char('n')), dummy, dummy),
            InputAction::Continue
        );
        assert_eq!(app.modal, Modal::None);

        // `Esc` -> ConfirmRollback -> `y` confirms rollback.
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Esc), dummy, dummy),
            InputAction::Continue
        );
        assert_eq!(app.modal, Modal::ConfirmRollback);
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Char('y')), dummy, dummy),
            InputAction::Rollback
        );

        // With 0 active changes, `q` rolls back immediately without prompting.
        app.changes.clear();
        app.selected.clear();
        app.rebuild_views();
        app.modal = Modal::None;
        assert_eq!(
            input::handle_key(&mut app, key(KeyCode::Char('q')), dummy, dummy),
            InputAction::Rollback
        );
    }

    #[test]
    fn deselecting_type_changed_dir_deselects_dependent_children() {
        let mut app = sample_state();
        let dummy = Path::new("/tmp");
        app.changes = vec![
            FileChange {
                rel_path: "swap".into(),
                kind: ChangeKind::TypeChanged,
                is_dir: true,
                is_ignored: false,
                is_deferred_exec: false,
                risk: RiskLevel::High,
                risk_reason: "type replaced",
                lines_added: 0,
                lines_removed: 0,
                size_delta: 0,
            },
            FileChange {
                rel_path: "swap/child.txt".into(),
                kind: ChangeKind::Added,
                is_dir: false,
                is_ignored: false,
                is_deferred_exec: false,
                risk: RiskLevel::Low,
                risk_reason: "new entry",
                lines_added: 1,
                lines_removed: 0,
                size_delta: 5,
            },
        ];
        app.selected = vec![true, true];
        app.rebuild_views();

        // Cursor starts on High-risk `swap` directory; pressing `x` deselects it and its child.
        input::handle_key(&mut app, key(KeyCode::Char('x')), dummy, dummy);
        assert_eq!(app.selected, vec![false, false]);

        // Re-select both and test Space toggle as well.
        app.selected = vec![true, true];
        input::handle_key(&mut app, key(KeyCode::Char(' ')), dummy, dummy);
        assert_eq!(app.selected, vec![false, false]);
    }

    #[test]
    fn raw_patch_emits_no_newline_marker() {
        let lower = tempfile::tempdir().unwrap();
        let upper = tempfile::tempdir().unwrap();
        std::fs::write(upper.path().join("no_nl.txt"), "hello").unwrap();

        let change = FileChange {
            rel_path: "no_nl.txt".into(),
            kind: ChangeKind::Added,
            is_dir: false,
            is_ignored: false,
            is_deferred_exec: false,
            risk: RiskLevel::Low,
            risk_reason: "new entry",
            lines_added: 1,
            lines_removed: 0,
            size_delta: 5,
        };
        let preview = state::build_diff_preview(lower.path(), upper.path(), &change);
        assert!(
            preview
                .raw_patch
                .contains("+hello\n\\ No newline at end of file\n"),
            "raw_patch was: {}",
            preview.raw_patch
        );
    }

    #[test]
    fn deferred_exec_starts_unchecked_and_sorts_first() {
        let meta = RunMeta {
            command_line: "git init".into(),
            exit_code: 0,
            elapsed_ms: 5,
            run_count: 1,
            network_isolated: true,
            landlock: crate::sandbox::landlock::LandlockEnforcement::FullyEnforced {
                kernel_abi: 6,
            },
            home_isolated: true,
            ipc_masked: 2,
            tiocsti_guarded: true,
            masked_secrets: vec![],
            extra_rw_paths: vec![],
        };
        let changes = vec![
            FileChange {
                rel_path: "a_deleted.rs".into(),
                kind: ChangeKind::Deleted,
                is_dir: false,
                is_ignored: false,
                is_deferred_exec: false,
                risk: RiskLevel::High,
                risk_reason: "deletion",
                lines_added: 0,
                lines_removed: 3,
                size_delta: -20,
            },
            FileChange {
                rel_path: ".git/hooks/post-checkout".into(),
                kind: ChangeKind::Added,
                is_dir: false,
                is_ignored: false,
                is_deferred_exec: true,
                risk: RiskLevel::High,
                risk_reason: "deferred execution",
                lines_added: 2,
                lines_removed: 0,
                size_delta: 30,
            },
        ];
        let mut app = AppState::new(
            PathBuf::from("/tmp"),
            meta,
            ChangeSet { changes },
            "midnight",
        );
        assert_eq!(app.selected, vec![true, false]);
        assert_eq!(app.visible, vec![1, 0]);

        // `refresh_after_exec` must also keep new deferred-exec entries unchecked.
        let hook2 = FileChange {
            rel_path: ".envrc".into(),
            kind: ChangeKind::Added,
            is_dir: false,
            is_ignored: false,
            is_deferred_exec: true,
            risk: RiskLevel::High,
            risk_reason: "deferred execution",
            lines_added: 1,
            lines_removed: 0,
            size_delta: 12,
        };
        app.refresh_after_exec(
            ChangeSet {
                changes: vec![hook2],
            },
            "touch .envrc".into(),
            0,
            2,
            None,
        );
        assert_eq!(app.selected, vec![false]);
    }
}
