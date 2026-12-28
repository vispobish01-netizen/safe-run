use crate::diff::{ChangeKind, ChangeSet};
use crate::error::{Result, SafeRunError};
use crate::sandbox::remove_dir_all_force;
use owo_colors::OwoColorize;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SYMLINK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// User decision after inspecting the behavioral diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyDecision {
    Apply,
    Rollback,
    ShowDiff,
}

/// Prompts the user interactively when stdin is a TTY.
/// Defaults safely to `Rollback` in non-interactive shells.
pub fn prompt_decision(target_dir: &Path) -> Result<ApplyDecision> {
    if !io::stdin().is_terminal() {
        eprintln!(
            "{} non-interactive stdin detected; rolling back (pass --yes to auto-apply).",
            "[safe-run]".yellow().bold()
        );
        return Ok(ApplyDecision::Rollback);
    }

    loop {
        print!(
            "\nApply changes to {}? {}es / {}o (rollback) / {}iff: ",
            target_dir.display().bold(),
            "[y]".green().bold(),
            "[n]".red().bold(),
            "[d]".cyan().bold(),
        );
        io::stdout().flush()?;

        let mut input = String::new();
        if io::stdin().read_line(&mut input)? == 0 {
            return Ok(ApplyDecision::Rollback);
        }

        match input.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(ApplyDecision::Apply),
            "n" | "no" | "" => return Ok(ApplyDecision::Rollback),
            "d" | "diff" => return Ok(ApplyDecision::ShowDiff),
            _ => println!("Please enter y, n, or d."),
        }
    }
}

/// Validates all relative paths, symlink-ancestor invariants, and parent-type
/// compatibility across `changeset` before any snapshot is written or any host path
/// is mutated.
pub(crate) fn validate_changeset(target_dir: &Path, changeset: &ChangeSet) -> Result<()> {
    let type_changed_to_dir: HashSet<&Path> = changeset
        .changes
        .iter()
        .filter(|c| c.is_dir && c.kind == ChangeKind::TypeChanged)
        .map(|c| c.rel_path.as_path())
        .collect();

    for change in &changeset.changes {
        validate_rel_path(&change.rel_path)?;
        assert_no_symlink_ancestors(target_dir, &change.rel_path)?;

        if matches!(
            change.kind,
            ChangeKind::Added | ChangeKind::Modified | ChangeKind::TypeChanged
        ) {
            let comps: Vec<_> = change.rel_path.components().collect();
            let mut rel_anc = PathBuf::new();
            for comp in comps.iter().take(comps.len().saturating_sub(1)) {
                rel_anc.push(comp);
                if type_changed_to_dir.contains(rel_anc.as_path()) {
                    continue;
                }
                let host_anc = target_dir.join(&rel_anc);
                if let Ok(meta) = fs::symlink_metadata(&host_anc)
                    && !meta.is_dir()
                {
                    return Err(SafeRunError::Io(io::Error::new(
                        io::ErrorKind::NotADirectory,
                        format!(
                            "cannot apply {} because parent {} is not a directory on host (re-select parent directory change)",
                            change.rel_path.display(),
                            rel_anc.display()
                        ),
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Applies `changeset` from `upper_dir` into `target_dir`.
///
/// Security invariants:
/// 1. Every relative path is validated against traversal (`..`, root, prefix, empty).
/// 2. No ancestor component inside `target_dir` may be a symlink (prevents symlink escape).
/// 3. Regular files and symlinks are written via same-directory temp entry + atomic `rename`.
/// 4. `Deleted` directories use `remove_dir` (never `remove_dir_all`) so selective apply
///    never destroys unchecked children inside a deleted directory.
pub fn apply_changes(target_dir: &Path, upper_dir: &Path, changeset: &ChangeSet) -> Result<()> {
    // Phase 0: Validate every path and symlink ancestor before mutating anything on host.
    validate_changeset(target_dir, changeset)?;

    // Phase 1: Deletions and type replacements (deepest paths first).
    let mut removals: Vec<_> = changeset
        .changes
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Deleted | ChangeKind::TypeChanged))
        .collect();

    // If a host directory scheduled for deletion is read-only (e.g. `0o555`), temporarily
    // grant owner RWX so its selected children can be unlinked; restore the original mode
    // if selective apply preserves an unchecked child inside it.
    let mut relaxed_del_dirs: Vec<(std::path::PathBuf, u32)> = Vec::new();
    for change in &removals {
        if change.kind == ChangeKind::Deleted {
            let dst = target_dir.join(&change.rel_path);
            if let Ok(meta) = fs::symlink_metadata(&dst)
                && meta.is_dir()
            {
                let orig_mode = meta.permissions().mode() & 0o7777;
                if (orig_mode & 0o700) != 0o700
                    && fs::set_permissions(&dst, fs::Permissions::from_mode(orig_mode | 0o700))
                        .is_ok()
                {
                    relaxed_del_dirs.push((dst, orig_mode));
                }
            }
        }
    }

    removals.sort_by_key(|a| std::cmp::Reverse(a.rel_path.components().count()));

    for change in removals {
        assert_no_symlink_ancestors(target_dir, &change.rel_path)?;
        let dst = target_dir.join(&change.rel_path);
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if meta.is_dir() {
                if change.kind == ChangeKind::Deleted {
                    // Children selected for deletion were already removed deepest-first.
                    // If the user kept an unchecked child inside this dir during selective apply,
                    // `remove_dir` returns DirectoryNotEmpty and preserves that child safely.
                    match fs::remove_dir(&dst) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {}
                        Err(e) => return Err(e.into()),
                    }
                } else {
                    // TypeChanged (directory replaced by file/symlink) must remove the entire dir.
                    remove_dir_all_force(&dst)?;
                }
            } else {
                fs::remove_file(&dst)?;
            }
        }
    }

    // Restore original mode on any read-only deleted dir that survived (selective apply).
    for (dst, orig_mode) in relaxed_del_dirs.into_iter().rev() {
        if dst.is_dir() {
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(orig_mode));
        }
    }

    // Phase 2: Create directories (shallowest first) with owner RWX so Phase 3 can write
    // files into directories whose final mode is read-only (e.g. `0o555`).
    let mut dirs: Vec<_> = changeset
        .changes
        .iter()
        .filter(|c| c.is_dir && matches!(c.kind, ChangeKind::Added | ChangeKind::TypeChanged))
        .collect();
    dirs.sort_by_key(|a| a.rel_path.components().count());

    let mut deferred_dir_perms = Vec::with_capacity(dirs.len());
    for change in dirs {
        assert_no_symlink_ancestors(target_dir, &change.rel_path)?;
        let src = upper_dir.join(&change.rel_path);
        let dst = target_dir.join(&change.rel_path);
        fs::create_dir_all(&dst)?;
        if let Ok(meta) = fs::symlink_metadata(&src) {
            let final_mode = meta.permissions().mode() & 0o7777;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(final_mode | 0o700));
            deferred_dir_perms.push((dst, final_mode));
        }
    }

    // Phase 3: Write regular files and symlinks atomically.
    for change in changeset.changes.iter().filter(|c| {
        !c.is_dir
            && matches!(
                c.kind,
                ChangeKind::Added | ChangeKind::Modified | ChangeKind::TypeChanged
            )
    }) {
        assert_no_symlink_ancestors(target_dir, &change.rel_path)?;
        let src = upper_dir.join(&change.rel_path);
        let dst = target_dir.join(&change.rel_path);
        let src_meta = fs::symlink_metadata(&src)?;

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }

        if src_meta.file_type().is_symlink() {
            let link_target = fs::read_link(&src)?;
            atomic_write_symlink(&link_target, &dst)?;
        } else if src_meta.is_file() {
            atomic_copy_file(&src, &dst, &src_meta)?;
        }
    }

    // Phase 4: Apply exact directory modes deepest-first (after all children are in place).
    for (dst, mode) in deferred_dir_perms.into_iter().rev() {
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode));
    }

    Ok(())
}

/// Atomically writes or replaces a symlink at `dst` using a same-directory temp symlink + `rename`.
pub(crate) fn atomic_write_symlink(link_target: &Path, dst: &Path) -> Result<()> {
    let parent = dst
        .parent()
        .ok_or_else(|| SafeRunError::PathEscape(dst.to_path_buf()))?;
    if let Ok(meta) = fs::symlink_metadata(dst)
        && meta.is_dir()
    {
        remove_dir_all_force(dst)?;
    }

    let pid = std::process::id();
    for _ in 0..16 {
        let seq = SYMLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".safe-run-link-{pid}-{seq}"));
        match symlink(link_target, &tmp) {
            Ok(()) => {
                if let Err(e) = fs::rename(&tmp, dst) {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }

    Err(SafeRunError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique temp symlink name",
    )))
}

pub(crate) fn atomic_copy_file(src: &Path, dst: &Path, src_meta: &fs::Metadata) -> Result<()> {
    let parent = dst
        .parent()
        .ok_or_else(|| SafeRunError::PathEscape(dst.to_path_buf()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".safe-run-apply-")
        .tempfile_in(parent)?;

    // Open source with O_NOFOLLOW | O_NONBLOCK and re-verify regular file via fstat
    // to eliminate TOCTOU symlink swaps or blocking on FIFOs.
    let mut reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)?;
    if !reader.metadata()?.is_file() {
        return Err(SafeRunError::PathEscape(src.to_path_buf()));
    }

    io::copy(&mut reader, &mut tmp)?;
    tmp.as_file().set_permissions(src_meta.permissions())?;
    tmp.persist(dst).map_err(|e| SafeRunError::Io(e.error))?;
    Ok(())
}

pub(crate) fn validate_rel_path(rel: &Path) -> Result<()> {
    if rel.as_os_str().is_empty() {
        return Err(SafeRunError::PathEscape(rel.to_path_buf()));
    }
    let mut has_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => return Err(SafeRunError::PathEscape(rel.to_path_buf())),
        }
    }
    if !has_normal {
        return Err(SafeRunError::PathEscape(rel.to_path_buf()));
    }
    Ok(())
}

/// Ensures no existing parent directory between `target_dir` and `rel` is a symlink.
pub(crate) fn assert_no_symlink_ancestors(target_dir: &Path, rel: &Path) -> Result<()> {
    let mut cur = target_dir.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    if comps.len() <= 1 {
        return Ok(());
    }

    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(SafeRunError::PathEscape(cur));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::compute_changeset;
    use crate::sandbox::overlay::OverlaySession;
    use crate::sandbox::{SandboxConfig, SandboxSession};

    #[test]
    fn rejects_empty_root_and_parent_traversal() {
        for bad in ["", "/", ".", "../escape.txt", "a/../b"] {
            assert!(
                matches!(
                    validate_rel_path(Path::new(bad)),
                    Err(SafeRunError::PathEscape(_))
                ),
                "path `{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn selective_apply_preserves_unchecked_file_inside_deleted_directory() {
        let host = tempfile::tempdir().unwrap();
        let target = host.path().canonicalize().unwrap();
        fs::create_dir(target.join("mydir")).unwrap();
        fs::write(target.join("mydir/keep.txt"), "precious\n").unwrap();
        fs::write(target.join("mydir/drop.txt"), "bye\n").unwrap();

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target.clone(),
            disable_network: true,
            enable_landlock: false,
            hide_secrets: false,
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
            strict: false,
        })
        .unwrap();
        let outcome = session
            .exec(&["sh".into(), "-c".into(), "rm -rf mydir".into()])
            .unwrap();
        assert_eq!(outcome.exit_code, 0);

        let full = compute_changeset(&target, session.upper_dir()).unwrap();
        // User unchecks `mydir/keep.txt` while leaving `mydir` and `mydir/drop.txt` checked.
        let selected = ChangeSet {
            changes: full
                .changes
                .into_iter()
                .filter(|c| c.rel_path != Path::new("mydir/keep.txt"))
                .collect(),
        };

        apply_changes(&target, session.upper_dir(), &selected).unwrap();
        assert!(
            !target.join("mydir/drop.txt").exists(),
            "checked file must be deleted"
        );
        assert_eq!(
            fs::read_to_string(target.join("mydir/keep.txt")).unwrap(),
            "precious\n",
            "unchecked file inside deleted dir must survive selective apply"
        );
    }

    #[test]
    fn applies_readonly_dir_with_children_and_atomic_symlink_over_dir() {
        let host = tempfile::tempdir().unwrap();
        let target = host.path().canonicalize().unwrap();
        fs::create_dir(target.join("was_dir")).unwrap();
        fs::write(target.join("was_dir/old.txt"), "x").unwrap();

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target.clone(),
            disable_network: true,
            enable_landlock: false,
            hide_secrets: false,
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
            strict: false,
        })
        .unwrap();
        let script = "mkdir ro_dir && echo locked > ro_dir/file.txt && chmod 0555 ro_dir \
                      && rm -rf was_dir && ln -s ro_dir/file.txt was_dir";
        let outcome = session
            .exec(&["sh".into(), "-c".into(), script.into()])
            .unwrap();
        assert_eq!(outcome.exit_code, 0);

        let cs = compute_changeset(&target, session.upper_dir()).unwrap();
        apply_changes(&target, session.upper_dir(), &cs).unwrap();

        assert_eq!(
            fs::read_to_string(target.join("ro_dir/file.txt")).unwrap(),
            "locked\n"
        );
        let ro_mode = fs::metadata(target.join("ro_dir"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ro_mode, 0o555);
        assert!(
            fs::symlink_metadata(target.join("was_dir"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // Relax mode so tempdir Drop cleans up cleanly.
        let _ = fs::set_permissions(target.join("ro_dir"), fs::Permissions::from_mode(0o755));
    }

    #[test]
    fn full_roundtrip_diff_and_apply_including_opaque_dir() {
        let host = tempfile::tempdir().unwrap();
        let target = host.path().canonicalize().unwrap();

        fs::write(target.join("keep.txt"), "v1\n").unwrap();
        fs::write(target.join("remove.txt"), "bye\n").unwrap();
        fs::create_dir(target.join("sub")).unwrap();
        fs::write(target.join("sub/old.txt"), "old\n").unwrap();

        let script = "
            echo v2 > keep.txt
            rm remove.txt
            echo fresh > added.txt
            rm -rf sub
            mkdir sub
            echo reborn > sub/new.txt
        ";

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target.clone(),
            disable_network: true,
            enable_landlock: false,
            hide_secrets: false,
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
            strict: false,
        })
        .unwrap();
        let outcome = session
            .exec(&["sh".into(), "-c".into(), script.into()])
            .unwrap();

        assert_eq!(outcome.exit_code, 0);

        let changeset = compute_changeset(&target, session.upper_dir()).unwrap();
        let (added, modified, deleted) = changeset.counts();
        assert_eq!((added, modified, deleted), (2, 1, 2));

        // Before apply: host is completely untouched.
        assert_eq!(fs::read_to_string(target.join("keep.txt")).unwrap(), "v1\n");
        assert!(target.join("remove.txt").exists());
        assert!(target.join("sub/old.txt").exists());

        // Apply approved changes.
        apply_changes(&target, session.upper_dir(), &changeset).unwrap();

        assert_eq!(fs::read_to_string(target.join("keep.txt")).unwrap(), "v2\n");
        assert!(!target.join("remove.txt").exists());
        assert_eq!(
            fs::read_to_string(target.join("added.txt")).unwrap(),
            "fresh\n"
        );
        assert!(!target.join("sub/old.txt").exists());
        assert_eq!(
            fs::read_to_string(target.join("sub/new.txt")).unwrap(),
            "reborn\n"
        );
    }

    #[test]
    fn blocks_symlink_ancestor_escape_on_apply() {
        let outside = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        let target = host.path().canonicalize().unwrap();

        // Pre-existing symlink inside target pointing outside.
        symlink(outside.path(), target.join("escape_link")).unwrap();

        let upper = tempfile::tempdir().unwrap();
        fs::create_dir(upper.path().join("escape_link")).unwrap();
        fs::write(upper.path().join("escape_link/pwned.txt"), "bad").unwrap();

        let changeset = ChangeSet {
            changes: vec![crate::diff::FileChange {
                rel_path: "escape_link/pwned.txt".into(),
                kind: ChangeKind::Added,
                is_dir: false,
                is_ignored: false,
                is_deferred_exec: false,
                risk: crate::diff::RiskLevel::High,
                risk_reason: "symlink",
                lines_added: 1,
                lines_removed: 0,
                size_delta: 3,
            }],
        };

        let err = apply_changes(&target, upper.path(), &changeset).unwrap_err();
        assert!(matches!(err, SafeRunError::PathEscape(_)));
        assert!(!outside.path().join("pwned.txt").exists());
    }

    #[test]
    fn validate_changeset_rejects_child_under_host_regular_file_unless_type_changed() {
        let host = tempfile::tempdir().unwrap();
        let target = host.path().canonicalize().unwrap();
        fs::write(target.join("foo"), "regular file").unwrap();

        let child_only = ChangeSet {
            changes: vec![crate::diff::FileChange {
                rel_path: "foo/child.txt".into(),
                kind: ChangeKind::Added,
                is_dir: false,
                is_ignored: false,
                is_deferred_exec: false,
                risk: crate::diff::RiskLevel::Low,
                risk_reason: "new entry",
                lines_added: 1,
                lines_removed: 0,
                size_delta: 2,
            }],
        };
        assert!(validate_changeset(&target, &child_only).is_err());

        let with_parent_swap = ChangeSet {
            changes: vec![
                crate::diff::FileChange {
                    rel_path: "foo".into(),
                    kind: ChangeKind::TypeChanged,
                    is_dir: true,
                    is_ignored: false,
                    is_deferred_exec: false,
                    risk: crate::diff::RiskLevel::High,
                    risk_reason: "type replaced",
                    lines_added: 0,
                    lines_removed: 0,
                    size_delta: 0,
                },
                crate::diff::FileChange {
                    rel_path: "foo/child.txt".into(),
                    kind: ChangeKind::Added,
                    is_dir: false,
                    is_ignored: false,
                    is_deferred_exec: false,
                    risk: crate::diff::RiskLevel::Low,
                    risk_reason: "new entry",
                    lines_added: 1,
                    lines_removed: 0,
                    size_delta: 2,
                },
            ],
        };
        assert!(validate_changeset(&target, &with_parent_swap).is_ok());
    }
}
