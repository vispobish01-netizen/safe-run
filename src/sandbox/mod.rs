pub mod landlock;
pub mod overlay;
pub mod profile;

use crate::error::Result;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Configuration passed into any sandbox isolation backend.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Canonical absolute path of the host directory being protected.
    pub target_dir: PathBuf,
    /// If true, isolate network namespace (CLONE_NEWNET).
    pub disable_network: bool,
    /// If true, restrict writes outside the sandbox via Landlock LSM.
    pub enable_landlock: bool,
    /// If true, mask host credential paths (~/.ssh, ~/.aws, etc.) inside the mount namespace.
    pub hide_secrets: bool,
    /// Additional canonical host paths explicitly granted write access under Landlock.
    pub extra_rw_paths: Vec<PathBuf>,
    /// If true, disable automatic per-tool Landlock profiles.
    pub strict: bool,
}

/// RAII guard for a sandbox session directory (`upper/`, `work/`, `tmp/`).
/// Guarantees cleanup on Drop — including `overlayfs`'s `0000`-mode `work/work` dir.
#[derive(Debug)]
pub struct SessionGuard {
    session_dir: PathBuf,
}

impl SessionGuard {
    pub fn new(session_dir: PathBuf) -> Self {
        Self { session_dir }
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.session_dir
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let _ = remove_dir_all_force(&self.session_dir);
    }
}

/// Recursively relaxes restrictive directory permissions (like overlayfs `work/work`
/// created with mode `0000`) so unprivileged cleanup never fails with `EACCES`.
pub(crate) fn remove_dir_all_force(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }

    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_dir()
    {
        let mode = meta.permissions().mode();
        if (mode & 0o700) != 0o700 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700));
        }
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let child_path = entry.path();
                if let Ok(child_meta) = fs::symlink_metadata(&child_path)
                    && child_meta.is_dir()
                {
                    let _ = remove_dir_all_force(&child_path);
                }
            }
        }
    }

    fs::remove_dir_all(path)
}

/// Result of executing a single command inside a persistent sandbox session.
#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub exit_code: i32,
    pub elapsed_ms: u128,
    pub profile: Option<&'static str>,
}

/// Persistent sandbox session supporting one or more sequential command executions
/// against the same copy-on-write `upper_dir` before final Apply or Rollback.
pub trait SandboxSession {
    fn exec(&mut self, command: &[String]) -> Result<ExecOutcome>;
    fn upper_dir(&self) -> &Path;
    fn masked_secrets(&self) -> &[PathBuf];
}
