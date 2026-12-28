use crate::diff::{ChangeKind, RiskLevel};
use crate::ui::state::{
    AppState, DiffViewMode, FocusPane, InputMode, Modal, SidebarMode, SortMode,
};
use crate::ui::theme::{next_theme_name, osc52_copy, resolve_theme};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InputAction {
    Continue,
    Apply,
    Rollback,
    RunInSandbox {
        argv: Vec<String>,
        label: String,
        notice: Option<String>,
    },
}

pub(crate) fn handle_key(
    app: &mut AppState,
    key: KeyEvent,
    target_dir: &Path,
    upper_dir: &Path,
) -> InputAction {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return InputAction::Rollback;
    }

    app.status_toast = None;

    // 1. Active modal takes priority.
    match app.modal {
        Modal::Help | Modal::Audit => {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('q' | '?' | 'i') | KeyCode::Enter
            ) {
                app.modal = Modal::None;
            }
            return InputAction::Continue;
        }
        Modal::ConfirmApply => {
            match key.code {
                KeyCode::Char('y') | KeyCode::Enter => return InputAction::Apply,
                KeyCode::Char('n' | 'q') | KeyCode::Esc => app.modal = Modal::None,
                _ => {}
            }
            return InputAction::Continue;
        }
        Modal::ConfirmRollback => {
            match key.code {
                KeyCode::Char('y' | 'q') | KeyCode::Enter => return InputAction::Rollback,
                KeyCode::Char('n') | KeyCode::Esc => app.modal = Modal::None,
                _ => {}
            }
            return InputAction::Continue;
        }
        Modal::None => {}
    }

    // 2. Prompt input modes (`/`, `:`, `!`).
    match app.input_mode {
        InputMode::Filter => {
            match key.code {
                KeyCode::Enter => app.input_mode = InputMode::Normal,
                KeyCode::Esc => {
                    app.input_mode = InputMode::Normal;
                    app.filter_query.clear();
                    app.rebuild_views();
                }
                KeyCode::Backspace => {
                    app.filter_query.pop();
                    app.rebuild_views();
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.filter_query.clear();
                    app.rebuild_views();
                }
                KeyCode::Char(c) => {
                    app.filter_query.push(c);
                    app.rebuild_views();
                }
                _ => {}
            }
            return InputAction::Continue;
        }
        InputMode::Command => {
            match key.code {
                KeyCode::Esc => {
                    app.input_mode = InputMode::Normal;
                    app.command_input.clear();
                }
                KeyCode::Backspace => {
                    if app.command_input.pop().is_none() {
                        app.input_mode = InputMode::Normal;
                    }
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.command_input.clear();
                }
                KeyCode::Enter => {
                    let cmd = std::mem::take(&mut app.command_input);
                    app.input_mode = InputMode::Normal;
                    return execute_palette_command(app, cmd.trim(), target_dir, upper_dir);
                }
                KeyCode::Char(c) => app.command_input.push(c),
                _ => {}
            }
            return InputAction::Continue;
        }
        InputMode::RunCommand => {
            match key.code {
                KeyCode::Esc => {
                    app.input_mode = InputMode::Normal;
                    app.run_input.clear();
                }
                KeyCode::Backspace => {
                    if app.run_input.pop().is_none() {
                        app.input_mode = InputMode::Normal;
                    }
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.run_input.clear();
                }
                KeyCode::Enter => {
                    let raw = std::mem::take(&mut app.run_input);
                    let trimmed = raw.trim().to_string();
                    app.input_mode = InputMode::Normal;
                    if !trimmed.is_empty() {
                        let shell = resolve_shell();
                        return InputAction::RunInSandbox {
                            argv: vec![shell, "-c".into(), trimmed.clone()],
                            label: trimmed,
                            notice: None,
                        };
                    }
                }
                KeyCode::Char(c) => app.run_input.push(c),
                _ => {}
            }
            return InputAction::Continue;
        }
        InputMode::Normal => {}
    }

    // 3. Global Ctrl shortcuts (scroll diff from any pane).
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('d') => {
                app.scroll_diff_by(12);
                return InputAction::Continue;
            }
            KeyCode::Char('u') => {
                app.scroll_diff_by(-12);
                return InputAction::Continue;
            }
            _ => {}
        }
    }

    // 4. Normal mode keyboard-first shortcuts.
    match key.code {
        KeyCode::Esc => {
            if !app.filter_query.is_empty() {
                app.filter_query.clear();
                app.rebuild_views();
                app.status_toast = Some("Filter cleared.".into());
            } else {
                return request_rollback(app);
            }
        }
        KeyCode::Char('q') => return request_rollback(app),
        KeyCode::Char('?') => app.modal = Modal::Help,
        KeyCode::Char('i' | 'H') => app.modal = Modal::Audit,
        KeyCode::Char('I') => {
            app.hide_ignored = !app.hide_ignored;
            app.rebuild_views();
            let ign = app.ignored_count();
            app.status_toast = Some(if app.hide_ignored {
                format!("Hiding {ign} build/ignored artifact(s).")
            } else {
                format!("Showing {ign} build/ignored artifact(s).")
            });
        }
        KeyCode::Char('/') => app.input_mode = InputMode::Filter,
        KeyCode::Char(':') => {
            app.command_input.clear();
            app.input_mode = InputMode::Command;
        }
        KeyCode::Char('!') => {
            app.run_input.clear();
            app.input_mode = InputMode::RunCommand;
        }
        KeyCode::Char('$') => {
            let shell = resolve_shell();
            return InputAction::RunInSandbox {
                label: format!("{shell} (interactive shell)"),
                argv: vec![shell],
                notice: None,
            };
        }
        KeyCode::Char('e') => {
            if app
                .current_change()
                .is_some_and(|ch| ch.kind == ChangeKind::Deleted)
            {
                app.status_toast =
                    Some("Cannot edit deleted entry — press Space to uncheck deletion.".into());
            } else if let Some(rel) = app.current_rel_path().map(Path::to_path_buf)
                && !app.current_is_dir()
            {
                let rel_str = rel.display().to_string();
                let arg_path = if rel_str.starts_with('-') {
                    format!("./{rel_str}")
                } else {
                    rel_str.clone()
                };
                let (mut argv, fallback_notice) = resolve_sandbox_editor();
                argv.push(arg_path);
                return InputAction::RunInSandbox {
                    label: format!("{} {rel_str}", argv[0]),
                    argv,
                    notice: fallback_notice,
                };
            } else {
                app.status_toast = Some("Select a file to edit inside sandbox (e).".into());
            }
        }
        KeyCode::Char('f' | 'F') => {
            app.sidebar_mode = match app.sidebar_mode {
                SidebarMode::Changes => SidebarMode::ProjectTree,
                SidebarMode::ProjectTree => SidebarMode::Changes,
            };
            app.cursor = 0;
            app.diff_scroll = 0;
        }
        KeyCode::Char(']') => app.jump_hunk(true),
        KeyCode::Char('[') => app.jump_hunk(false),
        KeyCode::Char('1') => app.focus = FocusPane::Files,
        KeyCode::Char('2') => app.focus = FocusPane::Diff,
        KeyCode::Tab => {
            app.focus = match app.focus {
                FocusPane::Files => FocusPane::Diff,
                FocusPane::Diff => FocusPane::Files,
            };
        }
        KeyCode::Char('h') | KeyCode::Left => app.focus = FocusPane::Files,
        KeyCode::Char('l') | KeyCode::Right => app.focus = FocusPane::Diff,
        KeyCode::Char('v') => {
            app.diff_mode = match app.diff_mode {
                DiffViewMode::Unified => DiffViewMode::SideBySide,
                DiffViewMode::SideBySide => DiffViewMode::Unified,
            };
            app.clamp_diff_scroll();
        }
        KeyCode::Char('s') => {
            app.sort_mode = match app.sort_mode {
                SortMode::RiskDesc => SortMode::PathAsc,
                SortMode::PathAsc => SortMode::RiskDesc,
            };
            app.rebuild_views();
        }
        KeyCode::Char('t') => {
            let next = next_theme_name(&app.theme.label);
            app.theme = resolve_theme(next);
            app.status_toast = Some(format!("Theme: {}", app.theme.label));
        }
        KeyCode::Char('c') => {
            if app.cached_diff.raw_patch.is_empty() {
                app.status_toast = Some("Nothing to copy for this entry.".into());
            } else if osc52_copy(&app.cached_diff.raw_patch).is_ok() {
                app.status_toast = Some("Copied current diff to clipboard (OSC 52).".into());
            } else {
                app.status_toast = Some("Failed to write OSC 52 clipboard sequence.".into());
            }
        }
        KeyCode::Char(' ') => {
            if app.sidebar_mode == SidebarMode::ProjectTree
                && let Some(entry) = app.current_tree_entry().cloned()
                && entry.is_dir
            {
                if app.collapsed_dirs.contains(&entry.rel_path) {
                    app.collapsed_dirs.remove(&entry.rel_path);
                } else {
                    app.collapsed_dirs.insert(entry.rel_path);
                }
                app.rebuild_views();
            } else if let Some(idx) = app.current_change_idx() {
                let new_state = !app.selected[idx];
                app.selected[idx] = new_state;
                if !new_state
                    && app.changes[idx].is_dir
                    && app.changes[idx].kind == ChangeKind::TypeChanged
                {
                    let dir_rel = app.changes[idx].rel_path.clone();
                    deselect_dependent_children(app, &dir_rel);
                }
            }
        }
        KeyCode::Char('a') => {
            for &idx in &app.visible {
                app.selected[idx] = true;
            }
        }
        KeyCode::Char('n') => {
            for &idx in &app.visible {
                app.selected[idx] = false;
            }
        }
        KeyCode::Char('x') => {
            let mut dropped = 0;
            let mut dropped_type_dirs = Vec::new();
            for (i, ch) in app.changes.iter().enumerate() {
                if ch.risk == RiskLevel::High && app.selected[i] {
                    app.selected[i] = false;
                    dropped += 1;
                    if ch.is_dir && ch.kind == ChangeKind::TypeChanged {
                        dropped_type_dirs.push(ch.rel_path.clone());
                    }
                }
            }
            for dir_rel in dropped_type_dirs {
                deselect_dependent_children(app, &dir_rel);
            }
            app.status_toast = Some(format!("Deselected {dropped} high-risk item(s)."));
        }
        KeyCode::PageDown => app.scroll_diff_by(12),
        KeyCode::PageUp => app.scroll_diff_by(-12),
        KeyCode::Char('j') | KeyCode::Down => match app.focus {
            FocusPane::Files => {
                let len = app.active_list_len();
                if len > 0 && app.cursor + 1 < len {
                    app.cursor += 1;
                    app.diff_scroll = 0;
                }
            }
            FocusPane::Diff => app.scroll_diff_by(1),
        },
        KeyCode::Char('k') | KeyCode::Up => match app.focus {
            FocusPane::Files => {
                if app.cursor > 0 {
                    app.cursor -= 1;
                    app.diff_scroll = 0;
                }
            }
            FocusPane::Diff => app.scroll_diff_by(-1),
        },
        KeyCode::Char('g') | KeyCode::Home => match app.focus {
            FocusPane::Files => {
                app.cursor = 0;
                app.diff_scroll = 0;
            }
            FocusPane::Diff => app.diff_scroll = 0,
        },
        KeyCode::Char('G') | KeyCode::End => match app.focus {
            FocusPane::Files => {
                let len = app.active_list_len();
                if len > 0 {
                    app.cursor = len - 1;
                    app.diff_scroll = 0;
                }
            }
            FocusPane::Diff => {
                app.diff_scroll = app.max_diff_scroll();
            }
        },
        KeyCode::Enter | KeyCode::Char('y') => return request_apply(app),
        _ => {}
    }

    InputAction::Continue
}

fn request_rollback(app: &mut AppState) -> InputAction {
    if app.active_change_count() > 0 {
        app.modal = Modal::ConfirmRollback;
        InputAction::Continue
    } else {
        InputAction::Rollback
    }
}

fn deselect_dependent_children(app: &mut AppState, dir_rel: &Path) {
    for (j, child) in app.changes.iter().enumerate() {
        if child.rel_path != dir_rel && child.rel_path.starts_with(dir_rel) {
            app.selected[j] = false;
        }
    }
}

fn request_apply(app: &mut AppState) -> InputAction {
    let (total, deletions, high_risk) = app.selected_risk_summary();
    if total == 0 {
        app.status_toast =
            Some("No changes selected to apply (press ! to run or q to exit).".into());
        return InputAction::Continue;
    }
    if deletions > 0 || high_risk > 0 {
        app.modal = Modal::ConfirmApply;
        InputAction::Continue
    } else {
        InputAction::Apply
    }
}

fn execute_palette_command(
    app: &mut AppState,
    raw: &str,
    target_dir: &Path,
    upper_dir: &Path,
) -> InputAction {
    if raw.is_empty() {
        return InputAction::Continue;
    }
    let (cmd_raw, rest) = raw
        .split_once(char::is_whitespace)
        .map_or((raw, ""), |(c, r)| (c, r.trim()));
    let cmd = cmd_raw.to_ascii_lowercase();

    match cmd.as_str() {
        "apply" | "w" | "wq" => return request_apply(app),
        "rollback" | "q" | "q!" | "quit" | "discard" => return InputAction::Rollback,
        "audit" | "info" => app.modal = Modal::Audit,
        "ignored" => {
            app.hide_ignored = !app.hide_ignored;
            app.rebuild_views();
        }
        "help" => app.modal = Modal::Help,
        "tree" => {
            app.sidebar_mode = SidebarMode::ProjectTree;
            app.cursor = 0;
            app.diff_scroll = 0;
        }
        "changes" => {
            app.sidebar_mode = SidebarMode::Changes;
            app.cursor = 0;
            app.diff_scroll = 0;
        }
        "shell" => {
            let shell = resolve_shell();
            return InputAction::RunInSandbox {
                label: format!("{shell} (interactive shell)"),
                argv: vec![shell],
                notice: None,
            };
        }
        "run" | "exec" => {
            if rest.is_empty() {
                app.status_toast = Some("Usage: :run <command>".into());
            } else {
                let shell = resolve_shell();
                return InputAction::RunInSandbox {
                    argv: vec![shell, "-c".into(), rest.to_string()],
                    label: rest.to_string(),
                    notice: None,
                };
            }
        }
        "drop-high" => {
            let mut dropped_type_dirs = Vec::new();
            for (i, ch) in app.changes.iter().enumerate() {
                if ch.risk == RiskLevel::High {
                    app.selected[i] = false;
                    if ch.is_dir && ch.kind == ChangeKind::TypeChanged {
                        dropped_type_dirs.push(ch.rel_path.clone());
                    }
                }
            }
            for dir_rel in dropped_type_dirs {
                deselect_dependent_children(app, &dir_rel);
            }
            app.status_toast = Some("Deselected all high-risk items.".into());
        }
        "sort" => match rest.to_ascii_lowercase().as_str() {
            "risk" => {
                app.sort_mode = SortMode::RiskDesc;
                app.rebuild_views();
            }
            "path" => {
                app.sort_mode = SortMode::PathAsc;
                app.rebuild_views();
            }
            _ => app.status_toast = Some("Usage: :sort risk|path".into()),
        },
        "view" => match rest.to_ascii_lowercase().as_str() {
            "split" | "side" => {
                app.diff_mode = DiffViewMode::SideBySide;
                app.clamp_diff_scroll();
            }
            "unified" => {
                app.diff_mode = DiffViewMode::Unified;
                app.clamp_diff_scroll();
            }
            _ => app.status_toast = Some("Usage: :view split|unified".into()),
        },
        "theme" => {
            let target = if rest.is_empty() || rest.eq_ignore_ascii_case("next") {
                next_theme_name(&app.theme.label)
            } else {
                rest
            };
            app.theme = resolve_theme(target);
            app.status_toast = Some(format!("Theme: {}", app.theme.label));
        }
        "export" => {
            let out_path = if rest.is_empty() {
                "safe-run.patch"
            } else {
                rest
            };
            let patch = app.export_selected_patch(target_dir, upper_dir);
            if patch.is_empty() {
                app.status_toast = Some("No selected text diffs to export.".into());
            } else {
                match fs::write(out_path, patch) {
                    Ok(()) => app.status_toast = Some(format!("Exported patch -> {out_path}")),
                    Err(e) => app.status_toast = Some(format!("Export failed: {e}")),
                }
            }
        }
        _ => {
            app.status_toast = Some(format!("Unknown command: :{cmd} (try :help)"));
        }
    }

    InputAction::Continue
}

const IPC_GUI_EDITORS: &[&str] = &[
    "code",
    "code-insiders",
    "codium",
    "cursor",
    "windsurf",
    "zed",
    "zeditor",
    "subl",
    "sublime_text",
    "kate",
    "gedit",
    "gnome-text-editor",
];

const TERMINAL_EDITOR_FALLBACKS: &[&str] = &["nvim", "vim", "hx", "helix", "micro", "nano", "vi"];

/// Resolves an isolated terminal editor argv for the `e` keybinding.
/// Priority: `SAFE_RUN_EDITOR` -> `VISUAL` -> `EDITOR` -> first installed terminal editor.
/// Skips IPC GUI editors (`code`, `zed`, `subl`, etc.) that would open files in a host
/// window outside the sandbox mount namespace.
pub(crate) fn resolve_shell() -> String {
    let raw = std::env::var("SHELL").ok();
    resolve_shell_from_spec(raw.as_deref())
}

pub(crate) fn resolve_shell_from_spec(spec: Option<&str>) -> String {
    spec.map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| "/bin/sh".to_string(), String::from)
}

pub(crate) fn resolve_sandbox_editor() -> (Vec<String>, Option<String>) {
    let raw = ["SAFE_RUN_EDITOR", "VISUAL", "EDITOR"]
        .into_iter()
        .find_map(|var| std::env::var(var).ok().filter(|v| !v.trim().is_empty()));
    resolve_editor_from_spec(raw.as_deref())
}

pub(crate) fn resolve_editor_from_spec(spec: Option<&str>) -> (Vec<String>, Option<String>) {
    if let Some(raw) = spec {
        let mut parts: Vec<String> = raw.split_whitespace().map(String::from).collect();
        if let Some(first) = parts.first() {
            let base = first
                .rsplit('/')
                .next()
                .unwrap_or(first)
                .to_ascii_lowercase();
            if IPC_GUI_EDITORS.contains(&base.as_str()) {
                let fallback = find_installed_terminal_editor();
                return (
                    vec![fallback.clone()],
                    Some(format!(
                        "Skipped GUI editor '{base}' (bypasses mount sandbox) — using {fallback}"
                    )),
                );
            }
            if base == "omarchy-launch-editor" && !parts.iter().any(|a| a == "--terminal") {
                if let Some(pos) = parts.iter().position(|a| a == "--inline") {
                    parts[pos] = "--terminal".into();
                } else {
                    parts.insert(1, "--terminal".into());
                }
            }
            return (parts, None);
        }
    }

    (vec![find_installed_terminal_editor()], None)
}

fn find_installed_terminal_editor() -> String {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for candidate in TERMINAL_EDITOR_FALLBACKS {
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(candidate);
            if let Ok(meta) = fs::metadata(&full)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111) != 0
            {
                return (*candidate).to_string();
            }
        }
    }
    "vi".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_multi_word_editor_and_upgrades_omarchy_launcher_to_terminal() {
        let (argv, notice) = resolve_editor_from_spec(Some("omarchy-launch-editor --inline"));
        assert_eq!(argv, vec!["omarchy-launch-editor", "--terminal"]);
        assert!(notice.is_none());

        let (argv2, notice2) = resolve_editor_from_spec(Some("nvim -u NONE"));
        assert_eq!(argv2, vec!["nvim", "-u", "NONE"]);
        assert!(notice2.is_none());
    }

    #[test]
    fn guards_against_ipc_gui_editors_that_escape_mount_namespace() {
        let (argv, notice) = resolve_editor_from_spec(Some("code --wait"));
        assert_eq!(argv.len(), 1);
        assert_ne!(argv[0], "code");
        assert!(
            notice
                .expect("should warn about GUI editor fallback")
                .contains("Skipped GUI editor 'code'")
        );
    }

    #[test]
    fn empty_shell_and_editor_specs_fall_back_safely() {
        assert_eq!(resolve_shell_from_spec(Some("")), "/bin/sh");
        assert_eq!(resolve_shell_from_spec(Some("   ")), "/bin/sh");
        assert_eq!(resolve_shell_from_spec(None), "/bin/sh");
        assert_eq!(resolve_shell_from_spec(Some("/bin/zsh")), "/bin/zsh");

        let (argv, notice) = resolve_editor_from_spec(Some("   "));
        assert_eq!(argv.len(), 1);
        assert!(!argv[0].trim().is_empty());
        assert!(notice.is_none());
    }
}
