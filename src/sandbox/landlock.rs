use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus,
};
use std::path::{Path, PathBuf};

/// Confines the current process (called in the forked child right before `execvp`)
/// using Linux Landlock LSM:
/// - Read + Execute allowed on `/` (system binaries, libraries, configs).
/// - Full Read + Write allowed ONLY on `target_dir` (the overlay mount), `/tmp`
///   (the private sandbox tmp mount), and any user-approved `extra_rw_paths`.
/// - Standard character devices (`/dev/null`, `/dev/zero`, `/dev/tty`, `/dev/pts`)
///   remain usable so normal CLI tools and interactive shells work cleanly.
///
/// Any attempt to write elsewhere (e.g. `~/.bashrc`, `~/.ssh`) fails with `EACCES`
/// enforced directly by the Linux kernel.
pub fn enforce_confinement(
    target_dir: &Path,
    extra_rw_paths: &[PathBuf],
) -> Result<RulesetStatus, String> {
    let abi = ABI::V5;

    let read_exec = AccessFs::from_read(abi);
    let full_rw = AccessFs::from_all(abi);
    let file_rw = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate;

    let mut ruleset = Ruleset::default()
        .handle_access(full_rw)
        .map_err(|e| format!("landlock handle_access failed: {e}"))?
        .create()
        .map_err(|e| format!("landlock create ruleset failed: {e}"))?;

    // Allow read/execute across the filesystem so normal CLI tools can run.
    let root_fd = PathFd::new("/").map_err(|e| format!("landlock open / failed: {e}"))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(root_fd, read_exec))
        .map_err(|e| format!("landlock add / read rule failed: {e}"))?;

    // Allow full read/write on the overlay-mounted target_dir and private /tmp.
    for rw_path in [target_dir, Path::new("/tmp")] {
        if let Ok(fd) = PathFd::new(rw_path) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, full_rw))
                .map_err(|e| {
                    format!("landlock add rw rule for {} failed: {e}", rw_path.display())
                })?;
        }
    }

    // Allow explicitly approved extra write paths (e.g. `--allow-write ~/.claude`).
    // Directory rights cannot be attached to a regular file fd, so branch on metadata.
    for extra in extra_rw_paths {
        let rights = if extra.is_dir() { full_rw } else { file_rw };
        let fd = PathFd::new(extra).map_err(|e| {
            format!(
                "landlock open --allow-write path {} failed: {e}",
                extra.display()
            )
        })?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, rights))
            .map_err(|e| {
                format!(
                    "landlock add --allow-write rule for {} failed: {e}",
                    extra.display()
                )
            })?;
    }

    // Standard character device nodes (file-only rights; ReadDir is invalid on non-dirs).
    // Include `IoctlDev` (Landlock ABI v5+) so interactive tools like `nvim`, `claude`,
    // `agy`, and PTY-allocating programs (`/dev/ptmx`) can run terminal ioctls.
    let dev_file_rw = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev;
    for dev_file in [
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/tty",
        "/dev/ptmx",
        "/dev/urandom",
    ] {
        if let Ok(fd) = PathFd::new(dev_file) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, dev_file_rw))
                .map_err(|e| format!("landlock add rule for {dev_file} failed: {e}"))?;
        }
    }

    // PTY directory for interactive tools (requires `IoctlDev` for terminal ioctls).
    if let Ok(fd) = PathFd::new("/dev/pts") {
        let pts_rw =
            AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::ReadDir | AccessFs::IoctlDev;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, pts_rw))
            .map_err(|e| format!("landlock add rule for /dev/pts failed: {e}"))?;
    }

    let status = ruleset.restrict_self().map_err(|e| {
        format!(
            "landlock restrict_self failed: {e} (re-run with `--no-landlock` if your kernel/container blocks Landlock)"
        )
    })?;

    Ok(status.ruleset)
}
