use crate::diff::{ChangeKind, ChangeSet, FileChange, RiskLevel};
use crate::ui::highlight::Lang;
use crate::ui::theme::{Theme, resolve_theme};
use crate::ui::tree::{TreeEntry, build_project_tree};
use similar::{ChangeTag, TextDiff};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_PREVIEW_BYTES: u64 = 1024 * 1024;

/// Telemetry metadata shown in the header and Security Audit popup.
#[derive(Debug, Clone)]
pub struct RunMeta {
    pub command_line: String,
    pub exit_code: i32,
    pub elapsed_ms: u128,
    pub run_count: usize,
    pub network_isolated: bool,
    pub landlock_enabled: bool,
    pub masked_secrets: Vec<PathBuf>,
    pub extra_rw_paths: Vec<PathBuf>,
}

/// Outcome returned when the user exits the TUI.
#[derive(Debug)]
pub enum TuiOutcome {
    Apply {
        changeset: ChangeSet,
        exit_code: i32,
    },
    Rollback {
        exit_code: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FocusPane {
    Files,
    Diff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SidebarMode {
    Changes,
    ProjectTree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffViewMode {
    Unified,
    SideBySide,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SortMode {
    RiskDesc,
    PathAsc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputMode {
    Normal,
    Filter,
    Command,
    RunCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Modal {
    None,
    Help,
    ConfirmApply,
    ConfirmRollback,
    Audit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PreviewKey {
    Change(usize),
    UnchangedFile(PathBuf),
    Dir(PathBuf),
    Empty,
}

#[derive(Debug, Clone)]
pub(crate) enum DiffLine {
    Hunk(String),
    Context(Option<usize>, Option<usize>, String),
    Added(usize, String),
    Removed(usize, String),
    Notice(String),
}

#[derive(Debug, Clone)]
pub(crate) struct SplitRow {
    pub left: Option<(usize, String, bool)>,
    pub right: Option<(usize, String, bool)>,
    pub is_hunk: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedDiff {
    pub unified: Vec<DiffLine>,
    pub split: Vec<SplitRow>,
    pub raw_patch: String,
    pub is_unchanged_preview: bool,
    pub lang: Lang,
}

impl Default for CachedDiff {
    fn default() -> Self {
        Self {
            unified: Vec::new(),
            split: Vec::new(),
            raw_patch: String::new(),
            is_unchanged_preview: false,
            lang: Lang::Plain,
        }
    }
}

pub(crate) struct AppState {
    pub target_dir: PathBuf,
    pub meta: RunMeta,
    pub theme: Theme,
    pub changes: Vec<FileChange>,
    pub selected: Vec<bool>,
    pub hide_ignored: bool,
    pub visible: Vec<usize>,
    pub sidebar_mode: SidebarMode,
    pub tree_entries: Vec<TreeEntry>,
    pub collapsed_dirs: HashSet<PathBuf>,
    pub cursor: usize,
    pub focus: FocusPane,
    pub diff_mode: DiffViewMode,
    pub sort_mode: SortMode,
    pub diff_scroll: u16,
    pub input_mode: InputMode,
    pub filter_query: String,
    pub command_input: String,
    pub run_input: String,
    pub status_toast: Option<String>,
    pub modal: Modal,
    pub cached_key: PreviewKey,
    pub cached_diff: CachedDiff,
}

impl AppState {
    pub fn new(
        target_dir: PathBuf,
        meta: RunMeta,
        changeset: ChangeSet,
        requested_theme: &str,
    ) -> Self {
        let len = changeset.changes.len();
        let initial_selected: Vec<bool> = changeset.changes.iter().map(|c| !c.is_ignored).collect();
        let active_non_ignored = changeset.changes.iter().filter(|c| !c.is_ignored).count();
        let initial_sidebar = if active_non_ignored == 0 {
            SidebarMode::ProjectTree
        } else {
            SidebarMode::Changes
        };

        let mut state = Self {
            target_dir,
            meta,
            theme: resolve_theme(requested_theme),
            changes: changeset.changes,
            selected: initial_selected,
            hide_ignored: true,
            visible: Vec::with_capacity(len),
            sidebar_mode: initial_sidebar,
            tree_entries: Vec::new(),
            collapsed_dirs: HashSet::new(),
            cursor: 0,
            focus: FocusPane::Files,
            diff_mode: DiffViewMode::Unified,
            sort_mode: SortMode::RiskDesc,
            diff_scroll: 0,
            input_mode: InputMode::Normal,
            filter_query: String::new(),
            command_input: String::new(),
            run_input: String::new(),
            status_toast: None,
            modal: Modal::None,
            cached_key: PreviewKey::Empty,
            cached_diff: CachedDiff::default(),
        };
        state.rebuild_views();
        state
    }

    /// Rebuilds both the Risk Radar flat list and the Full Project Tree.
    pub fn rebuild_views(&mut self) {
        let needle = self.filter_query.to_ascii_lowercase();
        self.visible.clear();

        for (i, ch) in self.changes.iter().enumerate() {
            if self.hide_ignored && ch.is_ignored {
                continue;
            }
            if needle.is_empty()
                || ch
                    .rel_path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(&needle)
                || ch.risk_reason.to_ascii_lowercase().contains(&needle)
            {
                self.visible.push(i);
            }
        }

        match self.sort_mode {
            SortMode::RiskDesc => {
                self.visible.sort_by(|&a, &b| {
                    self.changes[b]
                        .risk
                        .cmp(&self.changes[a].risk)
                        .then_with(|| self.changes[a].rel_path.cmp(&self.changes[b].rel_path))
                });
            }
            SortMode::PathAsc => {
                self.visible
                    .sort_by(|&a, &b| self.changes[a].rel_path.cmp(&self.changes[b].rel_path));
            }
        }

        self.tree_entries = build_project_tree(
            &self.target_dir,
            &self.changes,
            self.hide_ignored,
            &self.collapsed_dirs,
            &self.filter_query,
        );

        let list_len = self.active_list_len();
        if list_len == 0 {
            self.cursor = 0;
        } else if self.cursor >= list_len {
            self.cursor = list_len - 1;
        }
        self.diff_scroll = 0;
    }

    /// Refreshes state after running another command inside the same persistent sandbox,
    /// preserving previous checkbox selections for matching relative paths.
    pub fn refresh_after_exec(
        &mut self,
        changeset: ChangeSet,
        cmd_label: String,
        exit_code: i32,
        elapsed_ms: u128,
        profile: Option<&'static str>,
    ) {
        let prev_sel: HashMap<PathBuf, bool> = self
            .changes
            .iter()
            .zip(self.selected.iter())
            .map(|(c, &s)| (c.rel_path.clone(), s))
            .collect();

        let new_selected: Vec<bool> = changeset
            .changes
            .iter()
            .map(|c| prev_sel.get(&c.rel_path).copied().unwrap_or(!c.is_ignored))
            .collect();

        let had_visible_changes = self.changes.iter().any(|c| !c.is_ignored);

        self.changes = changeset.changes;
        self.selected = new_selected;
        self.meta.command_line = cmd_label;
        self.meta.exit_code = exit_code;
        self.meta.elapsed_ms = elapsed_ms;
        self.meta.run_count += 1;
        self.cached_key = PreviewKey::Empty;

        let visible_changes = self.changes.iter().filter(|c| !c.is_ignored).count();
        let ignored_changes = self.ignored_count();

        if !had_visible_changes && visible_changes > 0 {
            self.sidebar_mode = SidebarMode::Changes;
        }

        let prof_tag = profile.map_or_else(String::new, |p| format!(" [profile:{p}]"));
        self.rebuild_views();
        self.status_toast = Some(if ignored_changes > 0 {
            format!(
                "Run #{}{} finished (exit {} · {}ms · {} change(s), {} ignored [I])",
                self.meta.run_count,
                prof_tag,
                exit_code,
                elapsed_ms,
                visible_changes,
                ignored_changes
            )
        } else {
            format!(
                "Run #{}{} finished (exit {} · {}ms · {} change(s))",
                self.meta.run_count, prof_tag, exit_code, elapsed_ms, visible_changes
            )
        });
    }

    pub fn ignored_count(&self) -> usize {
        self.changes.iter().filter(|c| c.is_ignored).count()
    }

    pub fn active_change_count(&self) -> usize {
        self.changes.iter().filter(|c| !c.is_ignored).count()
    }

    pub fn active_list_len(&self) -> usize {
        match self.sidebar_mode {
            SidebarMode::Changes => self.visible.len(),
            SidebarMode::ProjectTree => self.tree_entries.len(),
        }
    }

    pub fn current_change_idx(&self) -> Option<usize> {
        match self.sidebar_mode {
            SidebarMode::Changes => self.visible.get(self.cursor).copied(),
            SidebarMode::ProjectTree => self
                .tree_entries
                .get(self.cursor)
                .and_then(|e| e.change_idx),
        }
    }

    pub fn current_change(&self) -> Option<&FileChange> {
        self.current_change_idx().map(|i| &self.changes[i])
    }

    pub fn current_tree_entry(&self) -> Option<&TreeEntry> {
        if self.sidebar_mode == SidebarMode::ProjectTree {
            self.tree_entries.get(self.cursor)
        } else {
            None
        }
    }

    pub fn current_rel_path(&self) -> Option<&Path> {
        if let Some(ch) = self.current_change() {
            Some(&ch.rel_path)
        } else if let Some(entry) = self.current_tree_entry() {
            Some(&entry.rel_path)
        } else {
            None
        }
    }

    pub fn current_is_dir(&self) -> bool {
        if let Some(ch) = self.current_change() {
            ch.is_dir
        } else if let Some(entry) = self.current_tree_entry() {
            entry.is_dir
        } else {
            false
        }
    }

    pub fn selected_count(&self) -> usize {
        self.selected.iter().filter(|&&s| s).count()
    }

    pub fn selected_risk_summary(&self) -> (usize, usize, usize) {
        let mut total = 0;
        let mut deletions = 0;
        let mut high_risk = 0;
        for (ch, &sel) in self.changes.iter().zip(self.selected.iter()) {
            if sel {
                total += 1;
                if ch.kind == ChangeKind::Deleted {
                    deletions += 1;
                }
                if ch.risk == RiskLevel::High {
                    high_risk += 1;
                }
            }
        }
        (total, deletions, high_risk)
    }

    pub fn diff_line_count(&self) -> usize {
        match self.diff_mode {
            DiffViewMode::Unified => self.cached_diff.unified.len(),
            DiffViewMode::SideBySide => self.cached_diff.split.len(),
        }
    }

    pub fn max_diff_scroll(&self) -> u16 {
        self.diff_line_count()
            .saturating_sub(1)
            .min(u16::MAX as usize) as u16
    }

    pub fn clamp_diff_scroll(&mut self) {
        let max = self.max_diff_scroll();
        if self.diff_scroll > max {
            self.diff_scroll = max;
        }
    }

    pub fn scroll_diff_by(&mut self, delta: i32) {
        let cur = i32::from(self.diff_scroll);
        let max = i32::from(self.max_diff_scroll());
        self.diff_scroll = u16::try_from(cur.saturating_add(delta).clamp(0, max)).unwrap_or(0);
    }

    /// Jumps to the next (`forward = true`) or previous (`forward = false`) `@@` hunk.
    pub fn jump_hunk(&mut self, forward: bool) {
        let cur = self.diff_scroll as usize;
        let hunk_lines: Vec<usize> = match self.diff_mode {
            DiffViewMode::Unified => self
                .cached_diff
                .unified
                .iter()
                .enumerate()
                .filter_map(|(i, l)| matches!(l, DiffLine::Hunk(_)).then_some(i))
                .collect(),
            DiffViewMode::SideBySide => self
                .cached_diff
                .split
                .iter()
                .enumerate()
                .filter_map(|(i, r)| r.is_hunk.is_some().then_some(i))
                .collect(),
        };

        let target = if forward {
            hunk_lines.into_iter().find(|&idx| idx > cur)
        } else {
            hunk_lines.into_iter().rev().find(|&idx| idx < cur)
        };

        if let Some(pos) = target {
            self.diff_scroll = pos.min(u16::MAX as usize) as u16;
        }
    }

    pub fn ensure_preview_loaded(&mut self, target_dir: &Path, upper_dir: &Path) {
        let desired = match self.sidebar_mode {
            SidebarMode::Changes => self
                .current_change_idx()
                .map_or(PreviewKey::Empty, PreviewKey::Change),
            SidebarMode::ProjectTree => match self.tree_entries.get(self.cursor) {
                Some(entry) if let Some(idx) = entry.change_idx => PreviewKey::Change(idx),
                Some(entry) if entry.is_dir => PreviewKey::Dir(entry.rel_path.clone()),
                Some(entry) => PreviewKey::UnchangedFile(entry.rel_path.clone()),
                None => PreviewKey::Empty,
            },
        };

        if desired == self.cached_key {
            return;
        }

        self.cached_key = desired.clone();
        self.cached_diff = match desired {
            PreviewKey::Change(idx) => build_diff_preview(target_dir, upper_dir, &self.changes[idx]),
            PreviewKey::UnchangedFile(rel) => build_unchanged_file_preview(target_dir, &rel),
            PreviewKey::Dir(rel) => notice_diff(format!(
                "Directory: {}/  (press Space to expand/collapse, or ! to run a command)",
                sanitize_inline(&rel.to_string_lossy())
            )),
            PreviewKey::Empty => notice_diff(
                "No changes yet. Press ! to run a command/agent (e.g. claude, cargo test) or $ for a sandbox shell."
                    .into(),
            ),
        };
    }

    pub fn export_selected_patch(&self, target_dir: &Path, upper_dir: &Path) -> String {
        let mut out = String::new();
        for (ch, &sel) in self.changes.iter().zip(self.selected.iter()) {
            if !sel || ch.is_dir {
                continue;
            }
            let preview = build_diff_preview(target_dir, upper_dir, ch);
            if !preview.raw_patch.is_empty() {
                out.push_str(&preview.raw_patch);
                out.push('\n');
            }
        }
        out
    }

    pub fn into_selected_changeset(self) -> ChangeSet {
        let changes = self
            .changes
            .into_iter()
            .zip(self.selected)
            .filter_map(|(c, sel)| sel.then_some(c))
            .collect();
        ChangeSet { changes }
    }
}

fn read_bounded_preview_text(path: &Path) -> std::result::Result<String, String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Err("<unavailable>".into());
    };
    if meta.file_type().is_symlink() {
        let dst =
            fs::read_link(path).map_or_else(|_| "<unreadable>".into(), |p| p.display().to_string());
        return Err(format!("symlink -> {}", sanitize_inline(&dst)));
    }
    if !meta.is_file() {
        return Err("<special file>".into());
    }
    if meta.len() > MAX_PREVIEW_BYTES {
        return Err(format!("<large file: {} bytes>", meta.len()));
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return Err("<unreadable file>".into());
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("<special file>".into());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    if file
        .take(MAX_PREVIEW_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Err("<unreadable file>".into());
    }
    if bytes.len() as u64 > MAX_PREVIEW_BYTES {
        return Err(format!("<large file: >{} bytes>", MAX_PREVIEW_BYTES));
    }
    if bytes.contains(&0) {
        return Err(format!("<binary file: {} bytes>", bytes.len()));
    }
    String::from_utf8(bytes).map_err(|e| format!("<binary file: {} bytes>", e.as_bytes().len()))
}

fn build_unchanged_file_preview(target_dir: &Path, rel_path: &Path) -> CachedDiff {
    let full = target_dir.join(rel_path);
    let text = match read_bounded_preview_text(&full) {
        Ok(t) => t,
        Err(msg) => return notice_diff(msg),
    };

    let mut unified = Vec::new();
    let mut split = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let clean = sanitize_inline(line);
        let ln = i + 1;
        unified.push(DiffLine::Context(Some(ln), Some(ln), clean.clone()));
        split.push(SplitRow {
            left: Some((ln, clean.clone(), false)),
            right: Some((ln, clean, false)),
            is_hunk: None,
        });
    }

    if unified.is_empty() {
        return notice_diff("<empty file>".into());
    }

    CachedDiff {
        unified,
        split,
        raw_patch: String::new(),
        is_unchanged_preview: true,
        lang: Lang::from_path(rel_path),
    }
}

pub(crate) fn build_diff_preview(
    target_dir: &Path,
    upper_dir: &Path,
    change: &FileChange,
) -> CachedDiff {
    if change.is_dir {
        let label = match change.kind {
            ChangeKind::Added => "New directory created inside sandbox.",
            ChangeKind::Deleted => "Directory deleted inside sandbox.",
            ChangeKind::TypeChanged => "Entry replaced with a directory.",
            ChangeKind::Modified => "Directory metadata changed.",
        };
        return notice_diff(label.into());
    }

    let lower_path = target_dir.join(&change.rel_path);
    let upper_path = upper_dir.join(&change.rel_path);

    let read_side = |p: &Path| -> std::result::Result<String, String> {
        if fs::symlink_metadata(p).is_err() {
            return Ok(String::new());
        }
        read_bounded_preview_text(p)
    };

    let (old_res, new_res) = match change.kind {
        ChangeKind::Added => (Ok(String::new()), read_side(&upper_path)),
        ChangeKind::Deleted => (read_side(&lower_path), Ok(String::new())),
        ChangeKind::Modified | ChangeKind::TypeChanged => {
            (read_side(&lower_path), read_side(&upper_path))
        }
    };

    let (old_text, new_text) = match (old_res, new_res) {
        (Ok(o), Ok(n)) => (o, n),
        (Err(o), Err(n)) => return notice_diff(format!("- {o}  |  + {n}")),
        (Err(o), Ok(_)) => return notice_diff(format!("Old: {o}")),
        (Ok(_), Err(n)) => return notice_diff(format!("New: {n}")),
    };

    let diff = TextDiff::from_lines(&old_text, &new_text);
    let mut unified = Vec::new();
    let mut split = Vec::new();
    let rel_str = change.rel_path.display().to_string();
    let mut raw_patch = match change.kind {
        ChangeKind::Added => format!("--- /dev/null\n+++ b/{rel_str}\n"),
        ChangeKind::Deleted => format!("--- a/{rel_str}\n+++ /dev/null\n"),
        ChangeKind::Modified | ChangeKind::TypeChanged => {
            format!("--- a/{rel_str}\n+++ b/{rel_str}\n")
        }
    };

    for hunk in diff.unified_diff().context_radius(3).iter_hunks() {
        let hdr = hunk.header().to_string().trim_end().to_string();
        raw_patch.push_str(&hdr);
        raw_patch.push('\n');
        unified.push(DiffLine::Hunk(hdr.clone()));
        split.push(SplitRow {
            left: None,
            right: None,
            is_hunk: Some(hdr),
        });

        let mut pending_del: Vec<(usize, String)> = Vec::new();
        let mut pending_ins: Vec<(usize, String)> = Vec::new();

        let flush_pairs = |del: &mut Vec<(usize, String)>,
                           ins: &mut Vec<(usize, String)>,
                           out: &mut Vec<SplitRow>| {
            let max_len = del.len().max(ins.len());
            for i in 0..max_len {
                let left = del.get(i).map(|(n, s)| (*n, s.clone(), true));
                let right = ins.get(i).map(|(n, s)| (*n, s.clone(), true));
                out.push(SplitRow {
                    left,
                    right,
                    is_hunk: None,
                });
            }
            del.clear();
            ins.clear();
        };

        for ch in hunk.iter_changes() {
            // Preserve exact original bytes (including tabs) in `raw_patch` so `git apply` works,
            // while sanitizing control chars & tabs ONLY for terminal display lines.
            let raw_line = ch.value().trim_end_matches(['\r', '\n']);
            let text = sanitize_inline(raw_line);
            match ch.tag() {
                ChangeTag::Equal => {
                    flush_pairs(&mut pending_del, &mut pending_ins, &mut split);
                    raw_patch.push(' ');
                    raw_patch.push_str(raw_line);
                    raw_patch.push('\n');
                    if ch.missing_newline() {
                        raw_patch.push_str("\\ No newline at end of file\n");
                    }
                    let old_ln = ch.old_index().map(|i| i + 1);
                    let new_ln = ch.new_index().map(|i| i + 1);
                    unified.push(DiffLine::Context(old_ln, new_ln, text.clone()));
                    split.push(SplitRow {
                        left: old_ln.map(|n| (n, text.clone(), false)),
                        right: new_ln.map(|n| (n, text, false)),
                        is_hunk: None,
                    });
                }
                ChangeTag::Delete => {
                    raw_patch.push('-');
                    raw_patch.push_str(raw_line);
                    raw_patch.push('\n');
                    if ch.missing_newline() {
                        raw_patch.push_str("\\ No newline at end of file\n");
                    }
                    let ln = ch.old_index().map_or(0, |i| i + 1);
                    unified.push(DiffLine::Removed(ln, text.clone()));
                    pending_del.push((ln, text));
                }
                ChangeTag::Insert => {
                    raw_patch.push('+');
                    raw_patch.push_str(raw_line);
                    raw_patch.push('\n');
                    if ch.missing_newline() {
                        raw_patch.push_str("\\ No newline at end of file\n");
                    }
                    let ln = ch.new_index().map_or(0, |i| i + 1);
                    unified.push(DiffLine::Added(ln, text.clone()));
                    pending_ins.push((ln, text));
                }
            }
        }
        flush_pairs(&mut pending_del, &mut pending_ins, &mut split);
    }

    if unified.is_empty() {
        return notice_diff("File permissions changed (content identical).".into());
    }

    CachedDiff {
        unified,
        split,
        raw_patch,
        is_unchanged_preview: false,
        lang: Lang::from_path(&change.rel_path),
    }
}

fn notice_diff(msg: String) -> CachedDiff {
    CachedDiff {
        unified: vec![DiffLine::Notice(msg.clone())],
        split: vec![SplitRow {
            left: None,
            right: None,
            is_hunk: Some(msg),
        }],
        raw_patch: String::new(),
        is_unchanged_preview: false,
        lang: Lang::Plain,
    }
}

/// Replaces tabs with 4 spaces and strips ASCII control characters (including
/// newlines and ANSI escapes) so untrusted file contents or command strings
/// can never corrupt `ratatui` cell geometry or inject terminal escapes.
pub(crate) fn sanitize_inline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\t' => out.push_str("    "),
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}
