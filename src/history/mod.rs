//! Pre-apply backup snapshots powering `safe-run undo` and `safe-run history`.
//!
//! Snapshots are stored under `$XDG_DATA_HOME/safe-run/history/` (fallback
//! `~/.local/share/safe-run/history/`) with strict owner-only `0700` permissions.
//! Restores enforce the same traversal and symlink-ancestor guards as `apply`.

use crate::apply::{assert_no_symlink_ancestors, atomic_copy_file, validate_rel_path};
use crate::diff::{ChangeKind, ChangeSet};
use crate::error::{Result, SafeRunError};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_HISTORY_SNAPSHOTS: usize = 20;
const MANIFEST_NAME: &str = "manifest.tsv";

/// Summary of one stored undo snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotSummary {
    pub id: String,
    pub dir: PathBuf,
    pub target_dir: PathBuf,
    pub timestamp_secs: u64,
    pub entry_count: usize,
}

#[derive(Debug, Clone)]
enum UndoOp {
    RemoveAdded { rel: PathBuf, is_dir: bool },
    RestoreFile { rel: PathBuf },
    RestoreSymlink { rel: PathBuf },
    RestoreDir { rel: PathBuf, mode: u32 },
}

/// Returns the default history root directory (`$XDG_DATA_HOME/safe-run/history`).
pub fn default_history_root() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("safe-run/history"));
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| SafeRunError::Undo("HOME environment variable is not set".into()))?;
    Ok(home.join(".local/share/safe-run/history"))
}

/// Captures the pre-apply host state for every path in `changeset` so `safe-run undo`
/// can revert an applied session cleanly.
pub fn record_snapshot(
    history_root: &Path,
    target_dir: &Path,
    changeset: &ChangeSet,
) -> Result<SnapshotSummary> {
    if changeset.is_empty() {
        return Err(SafeRunError::Undo("nothing to snapshot".into()));
    }

    ensure_private_dir(history_root)?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let now_secs = u64::try_from(now_ms / 1000).unwrap_or(0);
    let id = format!("{now_ms:016}-{}", std::process::id());
    let snap_dir = history_root.join(&id);
    let files_dir = snap_dir.join("files");

    ensure_private_dir(&snap_dir)?;
    ensure_private_dir(&files_dir)?;

    let mut manifest_lines = Vec::with_capacity(changeset.changes.len() + 2);
    manifest_lines.push(format!(
        "TARGET\t{}",
        escape_tsv(&target_dir.to_string_lossy())
    ));
    manifest_lines.push(format!("TIMESTAMP\t{now_secs}"));

    let mut entry_count = 0usize;
    for change in &changeset.changes {
        validate_rel_path(&change.rel_path)?;
        let host_path = target_dir.join(&change.rel_path);
        let rel_escaped = escape_tsv(&change.rel_path.to_string_lossy());

        match change.kind {
            ChangeKind::Added => {
                // Path did not exist on host before Apply -> undo removes it.
                let tag = if change.is_dir {
                    "REMOVE_ADDED_DIR"
                } else {
                    "REMOVE_ADDED_FILE"
                };
                manifest_lines.push(format!("{tag}\t{rel_escaped}"));
                entry_count += 1;
            }
            ChangeKind::Modified | ChangeKind::Deleted | ChangeKind::TypeChanged => {
                let Ok(meta) = fs::symlink_metadata(&host_path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    let backup = files_dir.join(&change.rel_path);
                    if let Some(parent) = backup.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let link_target = fs::read_link(&host_path)?;
                    symlink(link_target, &backup)?;
                    manifest_lines.push(format!("RESTORE_SYMLINK\t{rel_escaped}"));
                    entry_count += 1;
                } else if meta.is_dir() {
                    let mode = meta.permissions().mode() & 0o777;
                    manifest_lines.push(format!("RESTORE_DIR\t{mode:o}\t{rel_escaped}"));
                    entry_count += 1;
                } else if meta.is_file() {
                    let backup = files_dir.join(&change.rel_path);
                    if let Some(parent) = backup.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    atomic_copy_file(&host_path, &backup, &meta)?;
                    manifest_lines.push(format!("RESTORE_FILE\t{rel_escaped}"));
                    entry_count += 1;
                }
            }
        }
    }

    let manifest_path = snap_dir.join(MANIFEST_NAME);
    let mut mf = fs::File::create(&manifest_path)?;
    for line in &manifest_lines {
        writeln!(mf, "{line}")?;
    }
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;

    prune_old_snapshots(history_root, target_dir);

    Ok(SnapshotSummary {
        id,
        dir: snap_dir,
        target_dir: target_dir.to_path_buf(),
        timestamp_secs: now_secs,
        entry_count,
    })
}

/// Lists stored undo snapshots for `target_dir`, newest first.
pub fn list_snapshots(history_root: &Path, target_dir: &Path) -> Result<Vec<SnapshotSummary>> {
    if !history_root.is_dir() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for entry in fs::read_dir(history_root)? {
        let entry = entry?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        if let Ok((snap_target, ts, ops)) = parse_manifest(&dir.join(MANIFEST_NAME))
            && snap_target == target_dir
        {
            out.push(SnapshotSummary {
                id: entry.file_name().to_string_lossy().into_owned(),
                dir,
                target_dir: snap_target,
                timestamp_secs: ts,
                entry_count: ops.len(),
            });
        }
    }

    out.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(out)
}

/// Reverts the most recent applied snapshot for `target_dir` and removes that snapshot.
pub fn undo_latest(history_root: &Path, target_dir: &Path) -> Result<SnapshotSummary> {
    let snapshots = list_snapshots(history_root, target_dir)?;
    let Some(latest) = snapshots.into_iter().next() else {
        return Err(SafeRunError::Undo(format!(
            "no applied snapshots found for {}",
            target_dir.display()
        )));
    };

    let (snap_target, _, ops) = parse_manifest(&latest.dir.join(MANIFEST_NAME))?;
    if snap_target != target_dir {
        return Err(SafeRunError::Undo("snapshot target mismatch".into()));
    }

    // Phase 0: Validate every path before mutating host.
    for op in &ops {
        let rel = match op {
            UndoOp::RemoveAdded { rel, .. }
            | UndoOp::RestoreFile { rel }
            | UndoOp::RestoreSymlink { rel }
            | UndoOp::RestoreDir { rel, .. } => rel,
        };
        validate_rel_path(rel)?;
    }

    let files_dir = latest.dir.join("files");

    // Phase 1: Remove files/dirs that were newly added during Apply (deepest first).
    let mut added: Vec<(&Path, bool)> = ops
        .iter()
        .filter_map(|op| match op {
            UndoOp::RemoveAdded { rel, is_dir } => Some((rel.as_path(), *is_dir)),
            _ => None,
        })
        .collect();
    added.sort_by_key(|(rel, _)| std::cmp::Reverse(rel.components().count()));

    for (rel, is_dir) in added {
        assert_no_symlink_ancestors(target_dir, rel)?;
        let dst = target_dir.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if is_dir && meta.is_dir() {
                let _ = fs::remove_dir(&dst);
            } else if !meta.is_dir() {
                fs::remove_file(&dst)?;
            } else {
                fs::remove_dir_all(&dst)?;
            }
        }
    }

    // Phase 2: Restore directories (shallowest first).
    let mut dirs: Vec<(&Path, u32)> = ops
        .iter()
        .filter_map(|op| match op {
            UndoOp::RestoreDir { rel, mode } => Some((rel.as_path(), *mode)),
            _ => None,
        })
        .collect();
    dirs.sort_by_key(|(rel, _)| rel.components().count());

    for (rel, mode) in dirs {
        assert_no_symlink_ancestors(target_dir, rel)?;
        let dst = target_dir.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&dst)
            && !meta.is_dir()
        {
            fs::remove_file(&dst)?;
        }
        fs::create_dir_all(&dst)?;
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode));
    }

    // Phase 3: Restore overwritten/deleted files and symlinks atomically.
    for op in &ops {
        match op {
            UndoOp::RestoreFile { rel } => {
                assert_no_symlink_ancestors(target_dir, rel)?;
                let src = files_dir.join(rel);
                let dst = target_dir.join(rel);
                if let Ok(meta) = fs::symlink_metadata(&dst)
                    && meta.is_dir()
                {
                    fs::remove_dir_all(&dst)?;
                }
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                let src_meta = fs::symlink_metadata(&src)?;
                atomic_copy_file(&src, &dst, &src_meta)?;
            }
            UndoOp::RestoreSymlink { rel } => {
                assert_no_symlink_ancestors(target_dir, rel)?;
                let src = files_dir.join(rel);
                let dst = target_dir.join(rel);
                if let Ok(meta) = fs::symlink_metadata(&dst) {
                    if meta.is_dir() {
                        fs::remove_dir_all(&dst)?;
                    } else {
                        fs::remove_file(&dst)?;
                    }
                }
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                let link_target = fs::read_link(&src)?;
                symlink(link_target, &dst)?;
            }
            UndoOp::RemoveAdded { .. } | UndoOp::RestoreDir { .. } => {}
        }
    }

    // Consume snapshot after successful restore.
    let _ = fs::remove_dir_all(&latest.dir);
    Ok(latest)
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn prune_old_snapshots(history_root: &Path, target_dir: &Path) {
    if let Ok(list) = list_snapshots(history_root, target_dir) {
        for stale in list.into_iter().skip(MAX_HISTORY_SNAPSHOTS) {
            let _ = fs::remove_dir_all(&stale.dir);
        }
    }
}

fn parse_manifest(path: &Path) -> Result<(PathBuf, u64, Vec<UndoOp>)> {
    let raw = fs::read_to_string(path)?;
    let mut target: Option<PathBuf> = None;
    let mut ts: u64 = 0;
    let mut ops = Vec::new();

    for line in raw.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["TARGET", p] => target = Some(PathBuf::from(unescape_tsv(p))),
            ["TIMESTAMP", s] => ts = s.parse().unwrap_or(0),
            ["REMOVE_ADDED_FILE", p] => ops.push(UndoOp::RemoveAdded {
                rel: PathBuf::from(unescape_tsv(p)),
                is_dir: false,
            }),
            ["REMOVE_ADDED_DIR", p] => ops.push(UndoOp::RemoveAdded {
                rel: PathBuf::from(unescape_tsv(p)),
                is_dir: true,
            }),
            ["RESTORE_FILE", p] => ops.push(UndoOp::RestoreFile {
                rel: PathBuf::from(unescape_tsv(p)),
            }),
            ["RESTORE_SYMLINK", p] => ops.push(UndoOp::RestoreSymlink {
                rel: PathBuf::from(unescape_tsv(p)),
            }),
            ["RESTORE_DIR", mode_oct, p] => {
                let mode = u32::from_str_radix(mode_oct, 8).unwrap_or(0o755);
                ops.push(UndoOp::RestoreDir {
                    rel: PathBuf::from(unescape_tsv(p)),
                    mode,
                });
            }
            _ => {}
        }
    }

    let target_dir = target
        .ok_or_else(|| SafeRunError::Undo(format!("corrupt manifest: {}", path.display())))?;
    Ok((target_dir, ts, ops))
}

fn escape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_tsv(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::apply_changes;
    use crate::diff::compute_changeset;
    use crate::sandbox::overlay::OverlaySession;
    use crate::sandbox::{SandboxConfig, SandboxSession};

    #[test]
    fn record_apply_and_undo_restores_exact_original_host_state() {
        let hist = tempfile::tempdir().expect("temp history");
        let host = tempfile::tempdir().expect("temp host");
        let target = host.path().canonicalize().expect("canonical target");

        fs::write(target.join("edit.txt"), "original\n").expect("write edit");
        fs::write(target.join("delete.txt"), "do not lose\n").expect("write delete");

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target.clone(),
            disable_network: true,
            enable_landlock: false,
            hide_secrets: false,
            extra_rw_paths: vec![],
            strict: false,
        })
        .expect("create session");

        let exec = session
            .exec(&[
                "sh".into(),
                "-c".into(),
                "echo mutated > edit.txt && rm delete.txt && mkdir newdir && echo added > newdir/x.txt"
                    .into(),
            ])
            .expect("exec");
        assert_eq!(exec.exit_code, 0);

        let changeset = compute_changeset(&target, session.upper_dir()).expect("diff");
        let snap = record_snapshot(hist.path(), &target, &changeset).expect("record snapshot");
        assert_eq!(snap.entry_count, 4);

        // Apply mutations to host.
        apply_changes(&target, session.upper_dir(), &changeset).expect("apply");
        assert_eq!(
            fs::read_to_string(target.join("edit.txt")).expect("read"),
            "mutated\n"
        );
        assert!(!target.join("delete.txt").exists());
        assert!(target.join("newdir/x.txt").exists());

        // Undo must restore every single byte and remove newly created files/dirs!
        let restored = undo_latest(hist.path(), &target).expect("undo");
        assert_eq!(restored.id, snap.id);
        assert_eq!(
            fs::read_to_string(target.join("edit.txt")).expect("read"),
            "original\n"
        );
        assert_eq!(
            fs::read_to_string(target.join("delete.txt")).expect("read"),
            "do not lose\n"
        );
        assert!(!target.join("newdir/x.txt").exists());
        assert!(!target.join("newdir").exists());
        assert!(
            list_snapshots(hist.path(), &target)
                .expect("list")
                .is_empty()
        );
    }
}
