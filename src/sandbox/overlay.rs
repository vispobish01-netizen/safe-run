use crate::error::{Result, SafeRunError};
use crate::sandbox::landlock::enforce_confinement;
use crate::sandbox::profile::resolve_for_command;
use crate::sandbox::{
    ExecOutcome, SandboxConfig, SandboxSession, SessionGuard, remove_dir_all_force,
};
use nix::fcntl::OFlag;
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::signal::{SigHandler, Signal, signal};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, chdir, execvp, fork, getgid, getuid, pipe2, read, write};
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

const SECRET_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".config/gh",
    ".config/gcloud",
];

const SECRET_FILES: &[&str] = &[".netrc", ".git-credentials", ".npmrc", ".pypirc"];

#[derive(Debug, Clone)]
struct SecretMask {
    host_path: PathBuf,
    is_dir: bool,
}

/// Persistent Rootless Linux OverlayFS sandbox session.
///
/// Multiple commands (e.g., an AI coding agent followed by `cargo test` or a shell)
/// can run sequentially via `exec()` against the exact same `upper_dir` while the
/// host directory stays 100% untouched until explicit Apply.
#[derive(Debug)]
pub struct OverlaySession {
    config: SandboxConfig,
    upper_dir: PathBuf,
    work_dir: PathBuf,
    sandbox_tmp: PathBuf,
    empty_dir: PathBuf,
    empty_file: PathBuf,
    secret_masks: Vec<SecretMask>,
    masked_paths: Vec<PathBuf>,
    _session: SessionGuard,
}

impl OverlaySession {
    pub fn create(config: SandboxConfig) -> Result<Self> {
        let session_dir = create_session_dir(&config.target_dir)?;
        let session_guard = SessionGuard::new(session_dir.clone());
        let upper_dir = session_dir.join("upper");
        let work_dir = session_dir.join("work");
        let sandbox_tmp = session_dir.join("tmp");
        fs::create_dir(&upper_dir)?;
        fs::create_dir(&work_dir)?;
        fs::create_dir(&sandbox_tmp)?;

        let secret_masks = if config.hide_secrets {
            discover_host_secrets(&config.target_dir)
        } else {
            Vec::new()
        };
        let empty_dir = session_dir.join("empty_dir");
        let empty_file = session_dir.join("empty_file");
        if !secret_masks.is_empty() {
            fs::create_dir(&empty_dir)?;
            fs::set_permissions(&empty_dir, fs::Permissions::from_mode(0o500))?;
            fs::write(&empty_file, b"")?;
            fs::set_permissions(&empty_file, fs::Permissions::from_mode(0o400))?;
        }

        let masked_paths = secret_masks.iter().map(|m| m.host_path.clone()).collect();

        Ok(Self {
            config,
            upper_dir,
            work_dir,
            sandbox_tmp,
            empty_dir,
            empty_file,
            secret_masks,
            masked_paths,
            _session: session_guard,
        })
    }

    #[cfg(test)]
    pub fn session_root(&self) -> &Path {
        self._session.path()
    }
}

impl SandboxSession for OverlaySession {
    fn upper_dir(&self) -> &Path {
        &self.upper_dir
    }

    fn masked_secrets(&self) -> &[PathBuf] {
        &self.masked_paths
    }

    fn exec(&mut self, command: &[String]) -> Result<ExecOutcome> {
        if command.is_empty() {
            return Err(SafeRunError::EmptyCommand);
        }

        // Reset `work/` before each remount so overlayfs always gets a clean workdir
        // while `upper/` preserves all mutations from previous commands in this session.
        let _ = remove_dir_all_force(&self.work_dir);
        fs::create_dir_all(&self.work_dir)?;

        // Auto-resolve minimal per-tool Landlock profile (e.g. `agy`, `claude`, `opencode`, `nvim`)
        // unless `--strict` is active, so users get true zero-config execution.
        let auto_profile = resolve_for_command(command, self.config.strict);
        let effective_cmd = auto_profile.rewritten_argv.as_deref().unwrap_or(command);
        let mut effective_rw_paths = self.config.extra_rw_paths.clone();
        for p in auto_profile.extra_rw_paths {
            if !effective_rw_paths.contains(&p) {
                effective_rw_paths.push(p);
            }
        }

        let c_args: Vec<CString> = effective_cmd
            .iter()
            .map(|arg| {
                CString::new(arg.as_str()).map_err(|_| {
                    SafeRunError::SandboxSetup("command contains interior NUL byte".into())
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let mount_opts = format!(
            "lowerdir={},upperdir={},workdir={},userxattr",
            escape_overlay_opt(&self.config.target_dir)?,
            escape_overlay_opt(&self.upper_dir)?,
            escape_overlay_opt(&self.work_dir)?,
        );

        let uid = getuid().as_raw();
        let gid = getgid().as_raw();
        let uid_map = format!("{uid} {uid} 1\n");
        let gid_map = format!("{gid} {gid} 1\n");
        let isolate_tmp = !self.config.target_dir.starts_with("/tmp");

        let (err_read_fd, err_write_fd) = pipe2(OFlag::O_CLOEXEC)
            .map_err(|e| SafeRunError::SandboxSetup(format!("pipe2 failed: {e}")))?;

        let mut clone_flags = CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS;
        if self.config.disable_network {
            clone_flags |= CloneFlags::CLONE_NEWNET;
        }

        let started = Instant::now();

        // SAFETY: `safe-run` is strictly single-threaded before calling `fork()`,
        // and the child only calls async-signal-safe / pre-exec setup before `execvp`/`_exit`.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                drop(err_read_fd);

                let setup_result: std::result::Result<(), String> = (|| {
                    unshare(clone_flags).map_err(|e| format_unshare_error(clone_flags, e))?;

                    fs::write("/proc/self/setgroups", "deny")
                        .map_err(|e| format!("failed to write /proc/self/setgroups: {e}"))?;
                    fs::write("/proc/self/uid_map", &uid_map)
                        .map_err(|e| format!("failed to write /proc/self/uid_map: {e}"))?;
                    fs::write("/proc/self/gid_map", &gid_map)
                        .map_err(|e| format!("failed to write /proc/self/gid_map: {e}"))?;

                    mount::<str, str, str, str>(
                        None,
                        "/",
                        None,
                        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                        None,
                    )
                    .map_err(|e| format!("mount --make-rprivate / failed: {e}"))?;

                    mount(
                        Some("overlay"),
                        &self.config.target_dir,
                        Some("overlay"),
                        MsFlags::empty(),
                        Some(mount_opts.as_str()),
                    )
                    .map_err(|e| format_overlay_mount_error(&self.config.target_dir, e))?;

                    for mask in &self.secret_masks {
                        let stub = if mask.is_dir {
                            &self.empty_dir
                        } else {
                            &self.empty_file
                        };
                        mount::<Path, Path, str, str>(
                            Some(stub),
                            &mask.host_path,
                            None,
                            MsFlags::MS_BIND,
                            None,
                        )
                        .map_err(|e| {
                            format!(
                                "failed to mask secret path {}: {e}",
                                mask.host_path.display()
                            )
                        })?;
                    }

                    if isolate_tmp && Path::new("/tmp").is_dir() {
                        mount::<Path, str, str, str>(
                            Some(&self.sandbox_tmp),
                            "/tmp",
                            None,
                            MsFlags::MS_BIND,
                            None,
                        )
                        .map_err(|e| format!("private /tmp bind mount failed: {e}"))?;
                    }

                    chdir(&self.config.target_dir).map_err(|e| {
                        format!("chdir({}) failed: {e}", self.config.target_dir.display())
                    })?;

                    if self.config.enable_landlock {
                        enforce_confinement(&self.config.target_dir, &effective_rw_paths)?;
                    }

                    Ok(())
                })();

                if let Err(msg) = setup_result {
                    write_child_error(&err_write_fd, &msg);
                    // SAFETY: Terminating the forked child immediately without running parent destructors.
                    unsafe { libc::_exit(126) };
                }

                match execvp(&c_args[0], &c_args) {
                    Ok(infallible) => match infallible {},
                    Err(e) => {
                        write_child_error(
                            &err_write_fd,
                            &format!("failed to exec '{}': {e}", command[0]),
                        );
                        // SAFETY: Terminating the forked child after failed `execvp`.
                        unsafe { libc::_exit(127) };
                    }
                }
            }
            Ok(ForkResult::Parent { child }) => {
                drop(err_write_fd);

                // SAFETY: Setting `SIGINT` to `SigIgn` is always valid and async-signal-safe.
                let prev_sigint = unsafe { signal(Signal::SIGINT, SigHandler::SigIgn) }.ok();

                let mut err_buf = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    match read(err_read_fd.as_raw_fd(), &mut chunk) {
                        Ok(0) => break,
                        Ok(n) => err_buf.extend_from_slice(&chunk[..n]),
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(_) => break,
                    }
                }
                drop(err_read_fd);

                let status = loop {
                    match waitpid(child, None) {
                        Ok(st) => break st,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(e) => {
                            if let Some(prev) = prev_sigint {
                                // SAFETY: Restoring the exact previous `SIGINT` handler saved above.
                                let _ = unsafe { signal(Signal::SIGINT, prev) };
                            }
                            return Err(SafeRunError::SandboxSetup(format!("waitpid failed: {e}")));
                        }
                    }
                };

                if let Some(prev) = prev_sigint {
                    // SAFETY: Restoring the exact previous `SIGINT` handler saved above.
                    let _ = unsafe { signal(Signal::SIGINT, prev) };
                }

                if !err_buf.is_empty() {
                    let msg = String::from_utf8_lossy(&err_buf).into_owned();
                    return Err(SafeRunError::SandboxSetup(msg));
                }

                let exit_code = match status {
                    WaitStatus::Exited(_, code) => code,
                    WaitStatus::Signaled(_, sig, _) => 128 + (sig as i32),
                    _ => 1,
                };

                Ok(ExecOutcome {
                    exit_code,
                    elapsed_ms: started.elapsed().as_millis(),
                    profile: auto_profile.name,
                })
            }
            Err(e) => Err(SafeRunError::SandboxSetup(format!("fork failed: {e}"))),
        }
    }
}

/// Escape characters that have special meaning inside overlayfs mount options (`,`, `:`, `\`).
fn escape_overlay_opt(path: &Path) -> std::result::Result<String, SafeRunError> {
    let raw = path.to_str().ok_or_else(|| {
        SafeRunError::SandboxSetup(format!("non-UTF-8 path not supported: {}", path.display()))
    })?;

    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | ',' | ':' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    Ok(escaped)
}

fn format_unshare_error(flags: CloneFlags, err: nix::errno::Errno) -> String {
    if matches!(err, nix::errno::Errno::EPERM | nix::errno::Errno::EACCES) {
        format!(
            "unshare({flags:?}) failed: {err} (unprivileged user namespaces are restricted on this host — on Ubuntu 24.04+ check AppArmor `kernel.apparmor_restrict_unprivileged_userns`, or on Debian/hardened kernels check `sysctl kernel.unprivileged_userns_clone=1`)"
        )
    } else {
        format!("unshare({flags:?}) failed: {err}")
    }
}

fn format_overlay_mount_error(target_dir: &Path, err: nix::errno::Errno) -> String {
    match err {
        nix::errno::Errno::EINVAL | nix::errno::Errno::EOPNOTSUPP => format!(
            "overlayfs mount over {} failed: {err} (requires Linux >= 5.11 with rootless overlayfs `userxattr` support; lowerdir on FUSE/ecryptfs/nested overlayfs may be unsupported — try setting `SAFE_RUN_TMPDIR` to a local ext4/btrfs/xfs path)",
            target_dir.display()
        ),
        nix::errno::Errno::ENOSPC => format!(
            "overlayfs mount over {} failed: {err} (sandbox scratch filesystem is full — set `SAFE_RUN_TMPDIR` to a directory with more free space)",
            target_dir.display()
        ),
        _ => format!(
            "overlayfs mount over {} failed: {err}",
            target_dir.display()
        ),
    }
}

fn create_session_dir(target_dir: &Path) -> Result<PathBuf> {
    let candidates: Vec<PathBuf> = [
        std::env::var_os("SAFE_RUN_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        Some(std::env::temp_dir()),
    ]
    .into_iter()
    .flatten()
    .filter_map(|dir| {
        let canon = dir.canonicalize().ok()?;
        (canon.is_dir() && !canon.starts_with(target_dir)).then_some(canon)
    })
    .collect();

    for base in candidates {
        if let Ok(tmp) = tempfile::Builder::new()
            .prefix("safe-run-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&base)
        {
            return Ok(tmp.keep());
        }
    }

    Err(SafeRunError::SandboxSetup(format!(
        "could not create sandbox session directory outside {} (set `SAFE_RUN_TMPDIR` to a writable directory with free space)",
        target_dir.display()
    )))
}

fn discover_host_secrets(target_dir: &Path) -> Vec<SecretMask> {
    let Some(raw_home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    let home = raw_home.canonicalize().unwrap_or(raw_home);
    let mut masks = Vec::new();

    for rel in SECRET_DIRS {
        let p = home.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.is_dir()
            && !p.starts_with(target_dir)
            && !target_dir.starts_with(&p)
        {
            masks.push(SecretMask {
                host_path: p,
                is_dir: true,
            });
        }
    }

    for rel in SECRET_FILES {
        let p = home.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.is_file()
            && !p.starts_with(target_dir)
            && !target_dir.starts_with(&p)
        {
            masks.push(SecretMask {
                host_path: p,
                is_dir: false,
            });
        }
    }

    masks
}

fn write_child_error(fd: impl AsFd, msg: &str) {
    let _ = write(fd, msg.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_overlay_option_special_chars() {
        let p = Path::new("/tmp/a,b:c\\d");
        assert_eq!(escape_overlay_opt(p).unwrap(), r"/tmp/a\,b\:c\\d");
    }

    #[test]
    fn discover_host_secrets_never_masks_ancestor_of_target_dir() {
        let fake_home = tempfile::tempdir().unwrap();
        let ssh_sub = fake_home.path().join(".ssh/my-keys");
        fs::create_dir_all(&ssh_sub).unwrap();
        let target = ssh_sub.canonicalize().unwrap();

        let orig_home = std::env::var_os("HOME");
        // SAFETY: Unit tests execute serially (`--test-threads=1`); env is restored below.
        unsafe { std::env::set_var("HOME", fake_home.path()) };
        let masks = discover_host_secrets(&target);
        if let Some(h) = orig_home {
            // SAFETY: Restoring original `HOME` in single-threaded test run.
            unsafe { std::env::set_var("HOME", h) };
        }

        assert!(
            masks.is_empty(),
            "must never mask ~/.ssh when target_dir is inside ~/.ssh"
        );
    }

    #[test]
    fn kernel_error_formatters_include_actionable_diagnostics() {
        let u = format_unshare_error(CloneFlags::CLONE_NEWUSER, nix::errno::Errno::EPERM);
        assert!(u.contains("apparmor_restrict_unprivileged_userns"));

        let o = format_overlay_mount_error(Path::new("/proj"), nix::errno::Errno::ENOSPC);
        assert!(o.contains("SAFE_RUN_TMPDIR"));
    }

    #[test]
    fn isolates_relative_and_absolute_writes_without_touching_host() {
        let host_dir = tempfile::tempdir().expect("create temp host dir");
        let keep = host_dir.path().join("keep.txt");
        let del = host_dir.path().join("del.txt");
        fs::write(&keep, "original\n").unwrap();
        fs::write(&del, "delete me\n").unwrap();

        let target = host_dir.path().canonicalize().unwrap();
        let script = format!(
            "echo modified > '{}/keep.txt' && rm del.txt && echo created > added.txt",
            target.display()
        );

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target.clone(),
            disable_network: true,
            enable_landlock: true,
            hide_secrets: false,
            extra_rw_paths: vec![],
            strict: false,
        })
        .expect("create session");

        let outcome = session
            .exec(&["sh".into(), "-c".into(), script])
            .expect("sandbox run should succeed");

        assert_eq!(outcome.exit_code, 0);
        assert_eq!(fs::read_to_string(&keep).unwrap(), "original\n");
        assert!(del.exists());
        assert!(!target.join("added.txt").exists());

        assert_eq!(
            fs::read_to_string(session.upper_dir().join("keep.txt")).unwrap(),
            "modified\n"
        );
        assert_eq!(
            fs::read_to_string(session.upper_dir().join("added.txt")).unwrap(),
            "created\n"
        );

        let session_path = session.session_root().to_path_buf();
        let mode = fs::metadata(&session_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "session directory must be owner-only (0700)");
        drop(session);
        assert!(!session_path.exists());
    }

    #[test]
    fn persistent_session_accumulates_changes_across_multiple_commands() {
        let host_dir = tempfile::tempdir().unwrap();
        let target = host_dir.path().canonicalize().unwrap();
        fs::write(target.join("app.txt"), "v1\n").unwrap();

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target.clone(),
            disable_network: true,
            enable_landlock: true,
            hide_secrets: false,
            extra_rw_paths: vec![],
            strict: false,
        })
        .unwrap();

        // Turn 1: agent creates/modifies files.
        let r1 = session
            .exec(&[
                "sh".into(),
                "-c".into(),
                "echo v2 > app.txt && echo step1 > log.txt".into(),
            ])
            .unwrap();
        assert_eq!(r1.exit_code, 0);

        // Turn 2: follow-up test/command sees Turn 1's edits in the SAME sandbox!
        let r2 = session
            .exec(&[
                "sh".into(),
                "-c".into(),
                "grep -q v2 app.txt && echo step2 >> log.txt".into(),
            ])
            .unwrap();
        assert_eq!(r2.exit_code, 0);

        // Host must remain 100% untouched.
        assert_eq!(fs::read_to_string(target.join("app.txt")).unwrap(), "v1\n");
        assert!(!target.join("log.txt").exists());
        assert_eq!(
            fs::read_to_string(session.upper_dir().join("log.txt")).unwrap(),
            "step1\nstep2\n"
        );
    }

    #[test]
    fn landlock_blocks_writes_outside_target_dir() {
        let base = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache");
        let project = tempfile::Builder::new()
            .prefix("sr-proj-")
            .tempdir_in(&base)
            .unwrap();
        let outside = tempfile::Builder::new()
            .prefix("sr-out-")
            .tempdir_in(&base)
            .unwrap();

        let target = project.path().canonicalize().unwrap();
        let escape_file = outside.path().join("pwned.txt");

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target,
            disable_network: true,
            enable_landlock: true,
            hide_secrets: false,
            extra_rw_paths: vec![],
            strict: false,
        })
        .unwrap();

        let script = format!(
            "echo ok > inside.txt && echo tmp > /tmp/ok.txt && echo bad > '{}'",
            escape_file.display()
        );
        let outcome = session
            .exec(&["sh".into(), "-c".into(), script])
            .expect("sandbox run should complete");

        assert_ne!(
            outcome.exit_code, 0,
            "write outside target_dir must be blocked by Landlock"
        );
        assert!(!escape_file.exists(), "outside file must never be created");
        assert_eq!(
            fs::read_to_string(session.upper_dir().join("inside.txt")).unwrap(),
            "ok\n"
        );
    }

    #[test]
    fn hide_secrets_masks_ssh_dir_and_netrc_file() {
        let base = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache");
        let fake_home = tempfile::Builder::new()
            .prefix("sr-home-")
            .tempdir_in(&base)
            .unwrap();
        let project = tempfile::Builder::new()
            .prefix("sr-proj-")
            .tempdir_in(&base)
            .unwrap();

        let ssh_dir = fake_home.path().join(".ssh");
        fs::create_dir(&ssh_dir).unwrap();
        fs::write(ssh_dir.join("id_ed25519"), "TOP_SECRET_KEY\n").unwrap();
        let netrc = fake_home.path().join(".netrc");
        fs::write(&netrc, "password supersecret\n").unwrap();

        let orig_home = std::env::var_os("HOME");
        // SAFETY: Unit tests execute serially (`--test-threads=1`); env is restored below.
        unsafe { std::env::set_var("HOME", fake_home.path()) };

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: project.path().canonicalize().unwrap(),
            disable_network: true,
            enable_landlock: true,
            hide_secrets: true,
            extra_rw_paths: vec![],
            strict: false,
        })
        .unwrap();

        let script = format!(
            "test ! -e '{}/id_ed25519' && test ! -s '{}'",
            ssh_dir.display(),
            netrc.display()
        );
        let outcome = session
            .exec(&["sh".into(), "-c".into(), script])
            .expect("sandbox run should complete");

        if let Some(h) = orig_home {
            // SAFETY: Restoring original `HOME` in single-threaded test run.
            unsafe { std::env::set_var("HOME", h) };
        }

        assert_eq!(outcome.exit_code, 0);
        assert_eq!(session.masked_secrets().len(), 2);
        assert_eq!(
            fs::read_to_string(ssh_dir.join("id_ed25519")).unwrap(),
            "TOP_SECRET_KEY\n"
        );
        assert_eq!(
            fs::read_to_string(&netrc).unwrap(),
            "password supersecret\n"
        );
    }

    #[test]
    fn landlock_allow_write_permits_only_listed_extra_path() {
        let base = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache");
        let project = tempfile::Builder::new()
            .prefix("sr-proj-")
            .tempdir_in(&base)
            .unwrap();
        let allowed = tempfile::Builder::new()
            .prefix("sr-allow-")
            .tempdir_in(&base)
            .unwrap();
        let blocked = tempfile::Builder::new()
            .prefix("sr-block-")
            .tempdir_in(&base)
            .unwrap();

        let allowed_path = allowed.path().canonicalize().unwrap();
        let allowed_file = allowed_path.join("agent_state.json");
        let blocked_file = blocked.path().join("pwned.txt");

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: project.path().canonicalize().unwrap(),
            disable_network: true,
            enable_landlock: true,
            hide_secrets: false,
            extra_rw_paths: vec![allowed_path],
            strict: false,
        })
        .unwrap();

        let script = format!(
            "echo ok > '{}' && ! (echo bad > '{}')",
            allowed_file.display(),
            blocked_file.display()
        );
        let outcome = session
            .exec(&["sh".into(), "-c".into(), script])
            .expect("sandbox run should succeed");

        assert_eq!(outcome.exit_code, 0);
        assert_eq!(fs::read_to_string(&allowed_file).unwrap(), "ok\n");
        assert!(!blocked_file.exists());
    }

    #[test]
    fn blocks_network_when_no_net_is_enabled() {
        let host_dir = tempfile::tempdir().expect("create temp host dir");
        let target = host_dir.path().canonicalize().unwrap();

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target,
            disable_network: true,
            enable_landlock: true,
            hide_secrets: false,
            extra_rw_paths: vec![],
            strict: false,
        })
        .unwrap();

        let outcome = session
            .exec(&[
                "sh".into(),
                "-c".into(),
                "test $(ip -o link show | wc -l) -eq 1".into(),
            ])
            .expect("sandbox run should succeed");

        assert_eq!(outcome.exit_code, 0);
    }
}
