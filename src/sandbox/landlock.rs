use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, Scope,
};
use std::path::{Path, PathBuf};

/// Effective Landlock enforcement state reported by the running kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockEnforcement {
    /// Explicitly disabled by `--no-landlock`.
    Disabled,
    /// Kernel does not support Landlock or it is disabled at boot.
    NotEnforced,
    /// Kernel supports an older Landlock ABI than the protections requested.
    PartiallyEnforced {
        kernel_abi: u32,
        missing: &'static str,
    },
    /// Kernel supports all requested Landlock features.
    FullyEnforced { kernel_abi: u32 },
}

/// Queries the running kernel for its highest supported Landlock ABI version.
/// Returns `None` if Landlock is unavailable or disabled at boot.
pub fn probe_kernel_abi() -> Option<u32> {
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    // SAFETY: Passing null attr, size 0, and `LANDLOCK_CREATE_RULESET_VERSION` performs
    // a read-only ABI version query without mutating process state.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if v > 0 { u32::try_from(v).ok() } else { None }
}

/// Probes the running kernel and classifies Landlock enforcement for the given options.
///
/// When `disable_network` is true, `CLONE_NEWNET` already isolates abstract Unix sockets,
/// so ABI v5 is sufficient. When network is enabled, ABI v6 (`Scope::AbstractUnixSocket`)
/// is needed to prevent sandboxed processes from connecting to host abstract sockets.
pub fn probe_enforcement(enable_landlock: bool, disable_network: bool) -> LandlockEnforcement {
    if !enable_landlock {
        return LandlockEnforcement::Disabled;
    }
    classify_abi(probe_kernel_abi(), disable_network)
}

fn classify_abi(abi: Option<u32>, disable_network: bool) -> LandlockEnforcement {
    let Some(kernel_abi) = abi else {
        return LandlockEnforcement::NotEnforced;
    };
    let needed = if disable_network { 5 } else { 6 };
    if kernel_abi >= needed {
        return LandlockEnforcement::FullyEnforced { kernel_abi };
    }
    let missing = match (kernel_abi, disable_network) {
        (1, true) => "refer, truncate, ioctl_dev",
        (1, false) => "refer, truncate, ioctl_dev, abstract_unix",
        (2, true) => "truncate, ioctl_dev",
        (2, false) => "truncate, ioctl_dev, abstract_unix",
        (3 | 4, true) => "ioctl_dev",
        (3 | 4, false) => "ioctl_dev, abstract_unix",
        _ => "abstract_unix",
    };
    LandlockEnforcement::PartiallyEnforced {
        kernel_abi,
        missing,
    }
}

/// Confines the current process (called in the forked child right before `execvp`)
/// using Linux Landlock LSM:
/// - Read + Execute allowed on `/` (system binaries, libraries, configs).
/// - Full Read + Write allowed ONLY on `target_dir` (the overlay mount), `/tmp`
///   (the private sandbox tmp mount), and any user-approved `extra_rw_paths`.
/// - Standard character devices (`/dev/null`, `/dev/zero`, `/dev/tty`, `/dev/pts`)
///   remain usable so normal CLI tools and interactive shells work cleanly.
/// - When `disable_network` is false, requests `Scope::AbstractUnixSocket` (ABI v6+)
///   to block connecting to host abstract Unix domain sockets.
///
/// Fails closed if the kernel returns `RulesetStatus::NotEnforced`.
pub fn enforce_confinement(
    target_dir: &Path,
    extra_rw_paths: &[PathBuf],
    disable_network: bool,
) -> Result<RulesetStatus, String> {
    let abi = ABI::V5;

    let read_exec = AccessFs::from_read(abi);
    let full_rw = AccessFs::from_all(abi);
    let file_rw = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate;

    let mut base_ruleset = Ruleset::default()
        .handle_access(full_rw)
        .map_err(|e| format!("landlock handle_access failed: {e}"))?;

    if !disable_network {
        base_ruleset = base_ruleset
            .scope(Scope::AbstractUnixSocket)
            .map_err(|e| format!("landlock scope(AbstractUnixSocket) failed: {e}"))?;
    }

    let mut ruleset = base_ruleset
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

    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(
            "Landlock LSM is not enforced on this kernel; pass --no-landlock to run without write confinement"
                .into(),
        );
    }

    Ok(status.ruleset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_abi_distinguishes_full_partial_and_missing_features() {
        assert_eq!(classify_abi(None, true), LandlockEnforcement::NotEnforced);
        assert_eq!(classify_abi(None, false), LandlockEnforcement::NotEnforced);

        assert_eq!(
            classify_abi(Some(5), true),
            LandlockEnforcement::FullyEnforced { kernel_abi: 5 }
        );
        assert_eq!(
            classify_abi(Some(5), false),
            LandlockEnforcement::PartiallyEnforced {
                kernel_abi: 5,
                missing: "abstract_unix",
            }
        );
        assert_eq!(
            classify_abi(Some(6), false),
            LandlockEnforcement::FullyEnforced { kernel_abi: 6 }
        );
        assert_eq!(
            classify_abi(Some(2), true),
            LandlockEnforcement::PartiallyEnforced {
                kernel_abi: 2,
                missing: "truncate, ioctl_dev",
            }
        );
        assert_eq!(
            classify_abi(Some(1), false),
            LandlockEnforcement::PartiallyEnforced {
                kernel_abi: 1,
                missing: "refer, truncate, ioctl_dev, abstract_unix",
            }
        );
        assert_eq!(
            classify_abi(Some(3), false),
            LandlockEnforcement::PartiallyEnforced {
                kernel_abi: 3,
                missing: "ioctl_dev, abstract_unix",
            }
        );
        assert_eq!(
            probe_enforcement(false, true),
            LandlockEnforcement::Disabled
        );
    }
}
