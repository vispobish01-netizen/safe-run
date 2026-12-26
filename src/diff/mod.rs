pub mod render;

use crate::error::Result;
use similar::{ChangeTag, TextDiff};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAX_STATS_BYTES: u64 = 1024 * 1024; // 1 MiB cap for line-count calculation

/// Classification of a single filesystem mutation observed in the sandbox upperdir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    /// e.g. a regular file was replaced with a directory or symlink.
    TypeChanged,
}

/// Risk level assigned to each mutation by the Risk Radar heuristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Low = 0,
    Medium = 1,
    High = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    /// Path relative to `target_dir`.
    pub rel_path: PathBuf,
    pub kind: ChangeKind,
    pub is_dir: bool,
    pub is_ignored: bool,
    pub risk: RiskLevel,
    pub risk_reason: &'static str,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub size_delta: i64,
}

/// Complete behavioral filesystem diff produced by a sandbox run.
#[derive(Debug, Default)]
pub struct ChangeSet {
    pub changes: Vec<FileChange>,
}

impl ChangeSet {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut added = 0;
        let mut modified = 0;
        let mut deleted = 0;

        for change in &self.changes {
            match change.kind {
                ChangeKind::Added => added += 1,
                ChangeKind::Modified | ChangeKind::TypeChanged => modified += 1,
                ChangeKind::Deleted => deleted += 1,
            }
        }

        (added, modified, deleted)
    }

    pub fn high_risk_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.risk == RiskLevel::High)
            .count()
    }
}

/// Computes the exact filesystem changes by scanning `upper_dir` in O(changed_files).
/// Correctly handles overlayfs whiteouts (`char 0,0`) and opaque directories
/// (`user.overlay.opaque = "y"`).
pub fn compute_changeset(target_dir: &Path, upper_dir: &Path) -> Result<ChangeSet> {
    let ignore_rules = load_ignore_rules(target_dir);
    let mut changes = Vec::new();
    scan_dir(
        target_dir,
        upper_dir,
        Path::new(""),
        &ignore_rules,
        &mut changes,
    )?;

    changes.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(ChangeSet { changes })
}

struct IgnoreRules {
    dirs: Vec<String>,
    exts: Vec<String>,
}

fn load_ignore_rules(target_dir: &Path) -> IgnoreRules {
    let mut dirs: Vec<String> = [
        "target",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".parcel-cache",
        ".gradle",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut exts: Vec<String> = vec!["pyc".into(), "pyo".into(), "swp".into()];

    if let Ok(raw) = fs::read_to_string(target_dir.join(".gitignore")) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                continue;
            }
            if let Some(ext) = trimmed.strip_prefix("*.") {
                if !ext.contains('/') && !ext.contains('*') && !exts.iter().any(|e| e == ext) {
                    exts.push(ext.to_string());
                }
            } else {
                let clean = trimmed.trim_start_matches('/').trim_end_matches('/');
                if !clean.is_empty()
                    && !clean.contains('*')
                    && !clean.contains('/')
                    && !dirs.iter().any(|d| d == clean)
                {
                    dirs.push(clean.to_string());
                }
            }
        }
    }

    IgnoreRules { dirs, exts }
}

fn is_ignored_path(rel_path: &Path, rules: &IgnoreRules) -> bool {
    for comp in rel_path.components() {
        if let Some(name) = comp.as_os_str().to_str()
            && rules.dirs.iter().any(|d| d == name)
        {
            return true;
        }
    }
    if let Some(ext) = rel_path.extension().and_then(|e| e.to_str())
        && rules.exts.iter().any(|e| e == ext)
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn build_change(
    target_dir: &Path,
    upper_dir: &Path,
    rel_path: PathBuf,
    kind: ChangeKind,
    is_dir: bool,
    lower_meta: Option<&fs::Metadata>,
    upper_meta: Option<&fs::Metadata>,
    rules: &IgnoreRules,
) -> FileChange {
    let is_ignored = is_ignored_path(&rel_path, rules);
    let (risk, risk_reason) = if is_ignored {
        (RiskLevel::Low, "build/ignored artifact")
    } else {
        assess_risk(&rel_path, kind, is_dir, lower_meta, upper_meta)
    };
    let (lines_added, lines_removed, size_delta) = if is_dir || is_ignored {
        (0, 0, 0)
    } else {
        compute_file_metrics(
            &target_dir.join(&rel_path),
            &upper_dir.join(&rel_path),
            kind,
            lower_meta,
            upper_meta,
        )
    };

    FileChange {
        rel_path,
        kind,
        is_dir,
        is_ignored,
        risk,
        risk_reason,
        lines_added,
        lines_removed,
        size_delta,
    }
}

fn assess_risk(
    rel_path: &Path,
    kind: ChangeKind,
    is_dir: bool,
    lower_meta: Option<&fs::Metadata>,
    upper_meta: Option<&fs::Metadata>,
) -> (RiskLevel, &'static str) {
    if kind == ChangeKind::Deleted {
        return (RiskLevel::High, "deletion");
    }
    if kind == ChangeKind::TypeChanged {
        return (RiskLevel::High, "type replaced");
    }
    if upper_meta.is_some_and(|m| m.file_type().is_symlink()) {
        return (RiskLevel::High, "symlink");
    }
    if is_sensitive_path(rel_path) {
        return (RiskLevel::High, "sensitive config/script");
    }
    if !is_dir
        && let Some(um) = upper_meta
        && (um.permissions().mode() & 0o111) != 0
        && lower_meta.is_none_or(|lm| (lm.permissions().mode() & 0o111) == 0)
    {
        return (RiskLevel::High, "executable bit added");
    }

    match kind {
        ChangeKind::Modified => (RiskLevel::Medium, "modified"),
        ChangeKind::Added => (RiskLevel::Low, "new entry"),
        ChangeKind::Deleted | ChangeKind::TypeChanged => unreachable!(),
    }
}

fn is_sensitive_path(rel_path: &Path) -> bool {
    let name = rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let path_str = rel_path.to_string_lossy().to_ascii_lowercase();

    if name.starts_with(".env")
        || name.ends_with(".sh")
        || name.ends_with(".bash")
        || name.ends_with(".zsh")
        || name.ends_with(".pem")
        || name.ends_with(".key")
    {
        return true;
    }

    matches!(
        name.as_str(),
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "pyproject.toml"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "makefile"
            | "justfile"
            | ".gitignore"
            | ".npmrc"
    ) || path_str.starts_with(".github/")
        || path_str.starts_with(".git/")
}

fn compute_file_metrics(
    lower_path: &Path,
    upper_path: &Path,
    kind: ChangeKind,
    lower_meta: Option<&fs::Metadata>,
    upper_meta: Option<&fs::Metadata>,
) -> (usize, usize, i64) {
    let old_size = lower_meta.filter(|m| m.is_file()).map_or(0, |m| m.len()) as i64;
    let new_size = upper_meta.filter(|m| m.is_file()).map_or(0, |m| m.len()) as i64;
    let size_delta = match kind {
        ChangeKind::Added => new_size,
        ChangeKind::Deleted => -old_size,
        ChangeKind::Modified | ChangeKind::TypeChanged => new_size - old_size,
    };

    let read_small_text = |p: &Path, meta: Option<&fs::Metadata>| -> Option<String> {
        let m = meta?;
        if !m.is_file() || m.len() > MAX_STATS_BYTES {
            return None;
        }
        let bytes = fs::read(p).ok()?;
        if bytes.contains(&0) {
            return None;
        }
        String::from_utf8(bytes).ok()
    };

    match kind {
        ChangeKind::Added => {
            let added = read_small_text(upper_path, upper_meta).map_or(0, |s| s.lines().count());
            (added, 0, size_delta)
        }
        ChangeKind::Deleted => {
            let removed = read_small_text(lower_path, lower_meta).map_or(0, |s| s.lines().count());
            (0, removed, size_delta)
        }
        ChangeKind::Modified | ChangeKind::TypeChanged => {
            match (
                read_small_text(lower_path, lower_meta),
                read_small_text(upper_path, upper_meta),
            ) {
                (Some(old_t), Some(new_t)) => {
                    let diff = TextDiff::from_lines(&old_t, &new_t);
                    let mut added = 0;
                    let mut removed = 0;
                    for change in diff.iter_all_changes() {
                        match change.tag() {
                            ChangeTag::Insert => added += 1,
                            ChangeTag::Delete => removed += 1,
                            ChangeTag::Equal => {}
                        }
                    }
                    (added, removed, size_delta)
                }
                _ => (0, 0, size_delta),
            }
        }
    }
}

fn scan_dir(
    target_dir: &Path,
    upper_dir: &Path,
    rel_dir: &Path,
    rules: &IgnoreRules,
    out: &mut Vec<FileChange>,
) -> Result<()> {
    let current_upper = upper_dir.join(rel_dir);
    let entries = fs::read_dir(&current_upper)?;

    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let rel_path = rel_dir.join(&name);
        let upper_path = current_upper.join(&name);
        let lower_path = target_dir.join(&rel_path);

        let upper_meta = fs::symlink_metadata(&upper_path)?;
        let lower_meta = fs::symlink_metadata(&lower_path).ok();

        // 1. OverlayFS whiteout (character device 0,0) represents deletion.
        if is_whiteout(&upper_meta) {
            if let Some(ref lm) = lower_meta {
                out.push(build_change(
                    target_dir,
                    upper_dir,
                    rel_path,
                    ChangeKind::Deleted,
                    lm.is_dir(),
                    Some(lm),
                    None,
                    rules,
                ));
            }
            continue;
        }

        // 2. Directory handling (including opaque directories created by `rm -rf dir && mkdir dir`).
        if upper_meta.is_dir() {
            match lower_meta {
                None => {
                    out.push(build_change(
                        target_dir,
                        upper_dir,
                        rel_path.clone(),
                        ChangeKind::Added,
                        true,
                        None,
                        Some(&upper_meta),
                        rules,
                    ));
                    scan_dir(target_dir, upper_dir, &rel_path, rules, out)?;
                }
                Some(ref lm) if !lm.is_dir() => {
                    out.push(build_change(
                        target_dir,
                        upper_dir,
                        rel_path.clone(),
                        ChangeKind::TypeChanged,
                        true,
                        Some(lm),
                        Some(&upper_meta),
                        rules,
                    ));
                    scan_dir(target_dir, upper_dir, &rel_path, rules, out)?;
                }
                Some(_) => {
                    if is_opaque_dir(&upper_path) {
                        collect_opaque_deletions(target_dir, upper_dir, &rel_path, rules, out)?;
                    }
                    scan_dir(target_dir, upper_dir, &rel_path, rules, out)?;
                }
            }
            continue;
        }

        // 3. Non-directory entry (regular file, symlink, etc.).
        match lower_meta {
            None => out.push(build_change(
                target_dir,
                upper_dir,
                rel_path,
                ChangeKind::Added,
                false,
                None,
                Some(&upper_meta),
                rules,
            )),
            Some(ref lm) => {
                if !same_entry_type(lm, &upper_meta) {
                    out.push(build_change(
                        target_dir,
                        upper_dir,
                        rel_path,
                        ChangeKind::TypeChanged,
                        false,
                        Some(lm),
                        Some(&upper_meta),
                        rules,
                    ));
                } else if !entries_identical(&lower_path, lm, &upper_path, &upper_meta)? {
                    out.push(build_change(
                        target_dir,
                        upper_dir,
                        rel_path,
                        ChangeKind::Modified,
                        false,
                        Some(lm),
                        Some(&upper_meta),
                        rules,
                    ));
                }
            }
        }
    }

    Ok(())
}

/// For an opaque directory (`user.overlay.opaque == "y"`), every pre-existing entry
/// in `target_dir/rel_dir` that does not exist in `upper_dir/rel_dir` was deleted.
fn collect_opaque_deletions(
    target_dir: &Path,
    upper_dir: &Path,
    rel_dir: &Path,
    rules: &IgnoreRules,
    out: &mut Vec<FileChange>,
) -> Result<()> {
    let lower_cur = target_dir.join(rel_dir);
    let upper_cur = upper_dir.join(rel_dir);

    for entry in fs::read_dir(&lower_cur)? {
        let entry = entry?;
        let name = entry.file_name();
        let rel_path = rel_dir.join(&name);
        let lower_path = lower_cur.join(&name);
        let upper_path = upper_cur.join(&name);

        let lm = fs::symlink_metadata(&lower_path)?;
        let upper_exists = fs::symlink_metadata(&upper_path)
            .map(|m| !is_whiteout(&m))
            .unwrap_or(false);

        if !upper_exists {
            if lm.is_dir() {
                collect_all_lower_entries(target_dir, upper_dir, &rel_path, rules, out)?;
            }
            out.push(build_change(
                target_dir,
                upper_dir,
                rel_path,
                ChangeKind::Deleted,
                lm.is_dir(),
                Some(&lm),
                None,
                rules,
            ));
        } else if lm.is_dir()
            && let Ok(um) = fs::symlink_metadata(&upper_path)
            && um.is_dir()
        {
            collect_opaque_deletions(target_dir, upper_dir, &rel_path, rules, out)?;
        }
    }

    Ok(())
}

fn collect_all_lower_entries(
    target_dir: &Path,
    upper_dir: &Path,
    rel_dir: &Path,
    rules: &IgnoreRules,
    out: &mut Vec<FileChange>,
) -> Result<()> {
    for entry in fs::read_dir(target_dir.join(rel_dir))? {
        let entry = entry?;
        let rel_path = rel_dir.join(entry.file_name());
        let lm = fs::symlink_metadata(target_dir.join(&rel_path))?;
        if lm.is_dir() {
            collect_all_lower_entries(target_dir, upper_dir, &rel_path, rules, out)?;
        }
        out.push(build_change(
            target_dir,
            upper_dir,
            rel_path,
            ChangeKind::Deleted,
            lm.is_dir(),
            Some(&lm),
            None,
            rules,
        ));
    }
    Ok(())
}

fn is_whiteout(meta: &fs::Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == 0
}

fn is_opaque_dir(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buf = [0u8; 8];
    for attr in [
        b"user.overlay.opaque\0".as_slice(),
        b"trusted.overlay.opaque\0".as_slice(),
    ] {
        // SAFETY: `c_path` and `attr` are NUL-terminated C strings valid for the call,
        // and `buf` is a valid writable stack buffer of length `buf.len()`.
        let n = unsafe {
            libc::lgetxattr(
                c_path.as_ptr(),
                attr.as_ptr().cast(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n == 1 && buf[0] == b'y' {
            return true;
        }
    }
    false
}

fn same_entry_type(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    let ta = a.file_type();
    let tb = b.file_type();
    (ta.is_file() && tb.is_file())
        || (ta.is_symlink() && tb.is_symlink())
        || (ta.is_dir() && tb.is_dir())
}

fn entries_identical(
    lower: &Path,
    lm: &fs::Metadata,
    upper: &Path,
    um: &fs::Metadata,
) -> Result<bool> {
    if lm.file_type().is_symlink() {
        return Ok(fs::read_link(lower)? == fs::read_link(upper)?);
    }
    if lm.file_type().is_file() {
        if lm.len() != um.len() || lm.permissions().mode() != um.permissions().mode() {
            return Ok(false);
        }
        return Ok(fs::read(lower)? == fs::read(upper)?);
    }
    Ok(false)
}
