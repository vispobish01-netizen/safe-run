use crate::diff::{ChangeKind, ChangeSet};
use crate::error::{Result, SafeRunError};
use owo_colors::OwoColorize;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::path::{Component, Path};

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

/// Applies `changeset` from `upper_dir` into `target_dir`.
///
/// Security invariants:
/// 1. Every relative path is validated against traversal (`..`, root, prefix).
/// 2. No ancestor component inside `target_dir` may be a symlink (prevents symlink escape).
/// 3. Regular files are written via same-directory temp file + atomic `rename`.
pub fn apply_changes(target_dir: &Path, upper_dir: &Path, changeset: &ChangeSet) -> Result<()> {
    // Phase 0: Validate every path before mutating anything on host.
    for change in &changeset.changes {
        validate_rel_path(&change.rel_path)?;
    }

    // Phase 1: Deletions and type replacements (deepest paths first).
    let mut removals: Vec<_> = changeset
        .changes
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Deleted | ChangeKind::TypeChanged))
        .collect();
    removals.sort_by_key(|a| std::cmp::Reverse(a.rel_path.components().count()));

    for change in removals {
        assert_no_symlink_ancestors(target_dir, &change.rel_path)?;
        let dst = target_dir.join(&change.rel_path);
        if let Ok(meta) = fs::symlink_metadata(&dst) {
            if meta.is_dir() {
                fs::remove_dir_all(&dst)?;
            } else {
                fs::remove_file(&dst)?;
            }
        }
    }

    // Phase 2: Create directories (shallowest first).
    let mut dirs: Vec<_> = changeset
        .changes
        .iter()
        .filter(|c| c.is_dir && matches!(c.kind, ChangeKind::Added | ChangeKind::TypeChanged))
        .collect();
    dirs.sort_by_key(|a| a.rel_path.components().count());

    for change in dirs {
        assert_no_symlink_ancestors(target_dir, &change.rel_path)?;
        let src = upper_dir.join(&change.rel_path);
        let dst = target_dir.join(&change.rel_path);
        fs::create_dir_all(&dst)?;
        if let Ok(meta) = fs::symlink_metadata(&src) {
            let _ = fs::set_permissions(&dst, meta.permissions());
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
            if fs::symlink_metadata(&dst).is_ok() {
                fs::remove_file(&dst)?;
            }
            symlink(link_target, &dst)?;
        } else if src_meta.is_file() {
            atomic_copy_file(&src, &dst, &src_meta)?;
        }
    }

    Ok(())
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
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(SafeRunError::PathEscape(rel.to_path_buf())),
        }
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

    for comp in &comps[..comps.len() - 1] {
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
    fn rejects_parent_traversal() {
        assert!(matches!(
            validate_rel_path(Path::new("../escape.txt")),
            Err(SafeRunError::PathEscape(_))
        ));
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
            extra_rw_paths: vec![],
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
}
