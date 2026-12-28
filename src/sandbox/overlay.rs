use crate::error::{Result, SafeRunError};
use crate::sandbox::landlock::{LandlockEnforcement, enforce_confinement, probe_enforcement};
use crate::sandbox::profile::resolve_for_command;
use crate::sandbox::seccomp;
use crate::sandbox::{
    ExecOutcome, SandboxConfig, SandboxSession, SessionGuard, remove_dir_all_force,
};
use nix::fcntl::OFlag;
use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{
    ForkResult, Pid, chdir, execvp, fork, getgid, getpid, getppid, getuid, pipe2, read, write,
};
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Instant;

/// PID of the user command (PID 2 inside the sandbox PID namespace) so the
/// PID-1 mini-init can forward `SIGTERM`/`SIGHUP` cleanly.
static SANDBOX_MAIN_CHILD_PID: AtomicI32 = AtomicI32::new(0);

/// Active outer supervisor child PID and termination signal in the parent
/// process so `SIGTERM`/`SIGHUP` in direct CLI mode forwards to the sandbox,
/// unwinds cleanly, and runs `SessionGuard::drop`.
static EXEC_ACTIVE_CHILD: AtomicI32 = AtomicI32::new(0);
static EXEC_TERM_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Returns true if the most recent `OverlaySession::exec` was interrupted by `SIGTERM`/`SIGHUP`.
pub(crate) fn exec_terminated_by_signal() -> bool {
    EXEC_TERM_SIGNAL.load(Ordering::Relaxed) != 0
}

extern "C" fn forward_signal_to_sandbox_child(sig: libc::c_int) {
    let pid = SANDBOX_MAIN_CHILD_PID.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: `libc::kill` is async-signal-safe; `pid` is our direct child inside the PID ns.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

extern "C" fn handle_exec_term(sig: libc::c_int) {
    EXEC_TERM_SIGNAL.store(sig, Ordering::Relaxed);
    let pid = EXEC_ACTIVE_CHILD.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: `libc::kill` is async-signal-safe; `pid` is our direct supervisor child.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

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

const SYSTEM_IPC_DIRS: &[&str] = &["/run/dbus", "/run/libvirt"];

const SYSTEM_IPC_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/dbus/system_bus_socket",
];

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
    home_stage: PathBuf,
    empty_dir: PathBuf,
    empty_file: PathBuf,
    secret_masks: Vec<SecretMask>,
    ipc_masks: Vec<SecretMask>,
    runtime_dirs: Vec<PathBuf>,
    masked_paths: Vec<PathBuf>,
    landlock_status: LandlockEnforcement,
    _session: SessionGuard,
}

impl OverlaySession {
    pub fn create(config: SandboxConfig) -> Result<Self> {
        let landlock_status = probe_enforcement(config.enable_landlock, config.disable_network);
        if config.enable_landlock {
            if landlock_status == LandlockEnforcement::NotEnforced {
                return Err(SafeRunError::SandboxSetup(
                    "Landlock LSM is not supported or not enabled on this kernel (pass --no-landlock to run without write confinement)"
                        .into(),
                ));
            }
            if config.strict
                && let LandlockEnforcement::PartiallyEnforced { kernel_abi, .. } = landlock_status
                && kernel_abi < 3
            {
                return Err(SafeRunError::SandboxSetup(format!(
                    "--strict requires Landlock ABI >= v3 (Linux >= 6.2); kernel reports v{kernel_abi} (pass --no-landlock to override)"
                )));
            }
        }

        let session_dir = create_session_dir(&config.target_dir, config.isolate_home)?;
        let session_guard = SessionGuard::new(session_dir.clone());
        let upper_dir = session_dir.join("upper");
        let work_dir = session_dir.join("work");
        let sandbox_tmp = session_dir.join("tmp");
        let home_stage = session_dir.join("home_stage");
        fs::create_dir(&upper_dir)?;
        fs::create_dir(&work_dir)?;
        fs::create_dir(&sandbox_tmp)?;
        if config.isolate_home {
            fs::create_dir(&home_stage)?;
        }

        let secret_masks = if config.hide_secrets {
            discover_host_secrets(&config.target_dir)
        } else {
            Vec::new()
        };
        let ipc_masks = discover_system_ipc_masks(&config);
        let runtime_dirs = discover_runtime_dirs(&config);

        let empty_dir = session_dir.join("empty_dir");
        let empty_file = session_dir.join("empty_file");
        fs::create_dir(&empty_dir)?;
        fs::set_permissions(&empty_dir, fs::Permissions::from_mode(0o500))?;
        fs::write(&empty_file, b"")?;
        fs::set_permissions(&empty_file, fs::Permissions::from_mode(0o400))?;

        let masked_paths = secret_masks.iter().map(|m| m.host_path.clone()).collect();

        Ok(Self {
            config,
            upper_dir,
            work_dir,
            sandbox_tmp,
            home_stage,
            empty_dir,
            empty_file,
            secret_masks,
            ipc_masks,
            runtime_dirs,
            masked_paths,
            landlock_status,
            _session: session_guard,
        })
    }

    #[cfg(test)]
    pub fn session_root(&self) -> &Path {
        self._session.path()
    }
}

struct ExecSignalGuard {
    prev_sigint: Option<SigHandler>,
    prev_sigterm: Option<SigHandler>,
    prev_sighup: Option<SigHandler>,
}

impl ExecSignalGuard {
    fn install(child: Pid) -> Self {
        EXEC_TERM_SIGNAL.store(0, Ordering::Relaxed);
        EXEC_ACTIVE_CHILD.store(child.as_raw(), Ordering::Relaxed);

        // SAFETY: `SigIgn` and `handle_exec_term` (atomics + `libc::kill`) are async-signal-safe.
        let prev_sigint = unsafe { signal(Signal::SIGINT, SigHandler::SigIgn) }.ok();
        // SAFETY: `handle_exec_term` only performs atomic operations and `libc::kill`.
        let prev_sigterm =
            unsafe { signal(Signal::SIGTERM, SigHandler::Handler(handle_exec_term)) }.ok();
        // SAFETY: Same async-signal-safe `handle_exec_term` handler for `SIGHUP`.
        let prev_sighup =
            unsafe { signal(Signal::SIGHUP, SigHandler::Handler(handle_exec_term)) }.ok();

        Self {
            prev_sigint,
            prev_sigterm,
            prev_sighup,
        }
    }
}

impl Drop for ExecSignalGuard {
    fn drop(&mut self) {
        EXEC_ACTIVE_CHILD.store(0, Ordering::Relaxed);
        if let Some(prev) = self.prev_sigint {
            // SAFETY: Restoring the exact previous `SIGINT` handler saved in `install`.
            let _ = unsafe { signal(Signal::SIGINT, prev) };
        }
        if let Some(prev) = self.prev_sigterm {
            // SAFETY: Restoring the exact previous `SIGTERM` handler saved in `install`.
            let _ = unsafe { signal(Signal::SIGTERM, prev) };
        }
        if let Some(prev) = self.prev_sighup {
            // SAFETY: Restoring the exact previous `SIGHUP` handler saved in `install`.
            let _ = unsafe { signal(Signal::SIGHUP, prev) };
        }
    }
}

struct ExecSpec<'a> {
    parent_pid: Pid,
    clone_flags: CloneFlags,
    uid_map: &'a str,
    gid_map: &'a str,
    mount_opts: &'a str,
    isolate_tmp: bool,
    effective_rw_paths: &'a [PathBuf],
    c_args: &'a [CString],
    cmd_name: &'a str,
}

impl OverlaySession {
    fn run_supervisor(&self, spec: &ExecSpec<'_>, err_write_fd: OwnedFd) -> ! {
        // Ensure the supervisor exits if the parent `safe-run` process is killed abruptly.
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` takes a valid signal number.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        }
        if getppid() != spec.parent_pid {
            // SAFETY: Parent exited before `prctl` took effect; terminate child immediately.
            unsafe { libc::_exit(126) };
        }

        if let Err(msg) = self.setup_namespaces_and_mounts(spec) {
            write_child_error(&err_write_fd, &msg);
            // SAFETY: Immediate child exit without running parent destructors.
            unsafe { libc::_exit(126) };
        }

        // Fork into the unshared PID namespace so the inner child runs as PID 1.
        // When PID 1 exits, the kernel sends `SIGKILL` to all remaining descendants.
        // SAFETY: Single-threaded child process entering the new PID namespace.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => self.run_pid1_init(spec, err_write_fd),
            Ok(ForkResult::Parent { child: init_pid }) => {
                drop(err_write_fd);
                // SAFETY: Supervisor ignores `SIGINT` while waiting for PID 1.
                unsafe {
                    let _ = signal(Signal::SIGINT, SigHandler::SigIgn);
                }
                let exit_code = loop {
                    match waitpid(init_pid, None) {
                        Ok(WaitStatus::Exited(_, code)) => break code,
                        Ok(WaitStatus::Signaled(_, sig, _)) => break 128 + (sig as i32),
                        Ok(_) => continue,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(_) => break 1,
                    }
                };
                // SAFETY: Supervisor exits with the sandboxed command's exit code.
                unsafe { libc::_exit(exit_code) };
            }
            Err(e) => {
                write_child_error(
                    &err_write_fd,
                    &format!("fork into PID namespace failed: {e}"),
                );
                // SAFETY: Immediate exit on failed PID-namespace fork.
                unsafe { libc::_exit(126) };
            }
        }
    }

    fn setup_namespaces_and_mounts(&self, spec: &ExecSpec<'_>) -> std::result::Result<(), String> {
        unshare(spec.clone_flags).map_err(|e| format_unshare_error(spec.clone_flags, e))?;

        fs::write("/proc/self/setgroups", "deny")
            .map_err(|e| format!("failed to write /proc/self/setgroups: {e}"))?;
        fs::write("/proc/self/uid_map", spec.uid_map)
            .map_err(|e| format!("failed to write /proc/self/uid_map: {e}"))?;
        fs::write("/proc/self/gid_map", spec.gid_map)
            .map_err(|e| format!("failed to write /proc/self/gid_map: {e}"))?;

        mount::<str, str, str, str>(None, "/", None, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None)
            .map_err(|e| format!("mount --make-rprivate / failed: {e}"))?;

        if self.config.isolate_home {
            self.isolate_home_dir(spec.effective_rw_paths)?;
        }

        mount(
            Some("overlay"),
            &self.config.target_dir,
            Some("overlay"),
            MsFlags::empty(),
            Some(spec.mount_opts),
        )
        .map_err(|e| format_overlay_mount_error(&self.config.target_dir, e))?;

        for mask in &self.secret_masks {
            // When `--isolate-home` is active, masked secrets are already absent
            // unless an ancestor directory was explicitly exposed.
            if fs::symlink_metadata(&mask.host_path).is_err() {
                continue;
            }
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

        for mask in &self.ipc_masks {
            if fs::symlink_metadata(&mask.host_path).is_err() {
                continue;
            }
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
            .map_err(|e| format!("failed to mask IPC path {}: {e}", mask.host_path.display()))?;
        }

        if spec.isolate_tmp && Path::new("/tmp").is_dir() {
            mount::<Path, str, str, str>(
                Some(&self.sandbox_tmp),
                "/tmp",
                None,
                MsFlags::MS_BIND,
                None,
            )
            .map_err(|e| format!("private /tmp bind mount failed: {e}"))?;
        }

        // Mask runtime directories LAST because `session_dir` itself may live under
        // `$XDG_RUNTIME_DIR`. Existing mounts retain their kernel dentries/superblocks.
        for rdir in &self.runtime_dirs {
            if !rdir.is_dir() {
                continue;
            }
            let res = mount::<str, Path, str, str>(
                Some("tmpfs"),
                rdir,
                Some("tmpfs"),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                Some("size=64k,mode=0500"),
            );
            if let Err(nix::errno::Errno::EPERM) = res {
                mount::<Path, Path, str, str>(
                    Some(&self.empty_dir),
                    rdir,
                    None,
                    MsFlags::MS_BIND,
                    None,
                )
                .map_err(|e| format!("failed to mask runtime dir {}: {e}", rdir.display()))?;
            } else {
                res.map_err(|e| format!("failed to mask runtime dir {}: {e}", rdir.display()))?;
            }
        }

        chdir(&self.config.target_dir)
            .map_err(|e| format!("chdir({}) failed: {e}", self.config.target_dir.display()))?;

        Ok(())
    }

    fn isolate_home_dir(&self, effective_rw_paths: &[PathBuf]) -> std::result::Result<(), String> {
        let Some(raw_home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) else {
            return Ok(());
        };
        let home = PathBuf::from(raw_home)
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()));
        if home == Path::new("/") || !home.is_dir() || self.config.target_dir == home {
            return Ok(());
        }

        mount::<str, Path, str, str>(
            Some("tmpfs"),
            &self.home_stage,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some("size=4m,mode=0755"),
        )
        .map_err(|e| format!("isolate-home tmpfs mount failed: {e}"))?;

        let mut exposed: Vec<PathBuf> = Vec::new();
        for p in std::iter::once(&self.config.target_dir)
            .chain(effective_rw_paths.iter())
            .chain(self.config.extra_ro_paths.iter())
        {
            if p.starts_with(&home) && p != &home && fs::symlink_metadata(p).is_ok() {
                exposed.push(p.clone());
            }
        }
        exposed.sort_by(|a, b| {
            a.components()
                .count()
                .cmp(&b.components().count())
                .then(a.cmp(b))
        });

        let mut mounted_dirs: Vec<PathBuf> = Vec::new();
        for p in exposed {
            if mounted_dirs.iter().any(|d| p.starts_with(d)) {
                continue;
            }
            let Ok(rel) = p.strip_prefix(&home) else {
                continue;
            };
            let staged = self.home_stage.join(rel);
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| format!("isolate-home stat {} failed: {e}", p.display()))?;
            let is_dir = p.is_dir() && !meta.file_type().is_symlink();
            if is_dir {
                fs::create_dir_all(&staged)
                    .map_err(|e| format!("isolate-home mkdir {} failed: {e}", staged.display()))?;
                mount::<Path, Path, str, str>(
                    Some(&p),
                    &staged,
                    None,
                    MsFlags::MS_BIND | MsFlags::MS_REC,
                    None,
                )
                .map_err(|e| format!("isolate-home bind {} failed: {e}", p.display()))?;
                mounted_dirs.push(p);
            } else if meta.is_file() {
                if let Some(parent) = staged.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("isolate-home mkdir {} failed: {e}", parent.display())
                    })?;
                }
                fs::write(&staged, b"")
                    .map_err(|e| format!("isolate-home create {} failed: {e}", staged.display()))?;
                mount::<Path, Path, str, str>(Some(&p), &staged, None, MsFlags::MS_BIND, None)
                    .map_err(|e| format!("isolate-home bind {} failed: {e}", p.display()))?;
            }
        }

        mount::<Path, Path, str, str>(Some(&self.home_stage), &home, None, MsFlags::MS_MOVE, None)
            .map_err(|e| format!("isolate-home MS_MOVE onto {} failed: {e}", home.display()))?;

        Ok(())
    }

    fn run_pid1_init(&self, spec: &ExecSpec<'_>, err_write_fd: OwnedFd) -> ! {
        // SAFETY: Kill the entire PID namespace if the outer supervisor dies unexpectedly.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        }

        // Best-effort private `/proc` mount; ignored on hosts that overmount masked `/proc` entries.
        let _ = mount::<str, str, str, str>(
            Some("proc"),
            "/proc",
            Some("proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None,
        );

        // Run the user command as PID 2 so default fatal signal dispositions work normally.
        // SAFETY: Single-threaded PID-1 init forking the sandboxed command.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => self.exec_sandboxed_command(spec, err_write_fd),
            Ok(ForkResult::Parent { child: cmd_pid }) => {
                drop(err_write_fd);
                SANDBOX_MAIN_CHILD_PID.store(cmd_pid.as_raw(), Ordering::Relaxed);
                // SAFETY: Ignore `SIGINT` (delivered directly by TTY) and forward `SIGTERM`/`SIGHUP`.
                unsafe {
                    let _ = signal(Signal::SIGINT, SigHandler::SigIgn);
                    let _ = signal(
                        Signal::SIGTERM,
                        SigHandler::Handler(forward_signal_to_sandbox_child),
                    );
                    let _ = signal(
                        Signal::SIGHUP,
                        SigHandler::Handler(forward_signal_to_sandbox_child),
                    );
                }

                let exit_code = loop {
                    match waitpid(Pid::from_raw(-1), None) {
                        Ok(WaitStatus::Exited(pid, code)) if pid == cmd_pid => break code,
                        Ok(WaitStatus::Signaled(pid, sig, _)) if pid == cmd_pid => {
                            break 128 + (sig as i32);
                        }
                        Ok(_) => continue,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(_) => break 1,
                    }
                };
                // SAFETY: Exiting PID 1 terminates all remaining descendants in the PID namespace.
                unsafe { libc::_exit(exit_code) };
            }
            Err(e) => {
                write_child_error(
                    &err_write_fd,
                    &format!("inner fork for command failed: {e}"),
                );
                // SAFETY: Immediate exit on failed inner fork.
                unsafe { libc::_exit(126) };
            }
        }
    }

    fn exec_sandboxed_command(&self, spec: &ExecSpec<'_>, err_write_fd: OwnedFd) -> ! {
        // SAFETY: Restore default signal handlers before executing the target command.
        unsafe {
            let _ = signal(Signal::SIGINT, SigHandler::SigDfl);
            let _ = signal(Signal::SIGTERM, SigHandler::SigDfl);
            let _ = signal(Signal::SIGHUP, SigHandler::SigDfl);
        }

        // Close inherited descriptors (> 2) so open parent write handles cannot bypass Landlock.
        close_inherited_fds(err_write_fd.as_raw_fd());

        // SAFETY: Single-threaded child process immediately prior to `execvp`.
        unsafe {
            std::env::remove_var("DBUS_SESSION_BUS_ADDRESS");
            if self.config.hide_secrets {
                std::env::remove_var("SSH_AUTH_SOCK");
                std::env::remove_var("GPG_AGENT_INFO");
            }
        }

        if self.config.enable_landlock
            && let Err(msg) = enforce_confinement(
                &self.config.target_dir,
                spec.effective_rw_paths,
                self.config.disable_network,
            )
        {
            write_child_error(&err_write_fd, &msg);
            // SAFETY: Immediate child exit after confinement setup failure.
            unsafe { libc::_exit(126) };
        }

        // Best-effort seccomp-BPF filter blocking legacy `TIOCSTI`/`TIOCLINUX` injection.
        let _ = seccomp::block_tiocsti();

        match execvp(&spec.c_args[0], spec.c_args) {
            Ok(infallible) => match infallible {},
            Err(e) => {
                write_child_error(
                    &err_write_fd,
                    &format!("failed to exec '{}': {e}", spec.cmd_name),
                );
                // SAFETY: Immediate child exit after failed `execvp`.
                unsafe { libc::_exit(127) };
            }
        }
    }
}

impl SandboxSession for OverlaySession {
    fn upper_dir(&self) -> &Path {
        &self.upper_dir
    }

    fn masked_secrets(&self) -> &[PathBuf] {
        &self.masked_paths
    }

    fn landlock_status(&self) -> LandlockEnforcement {
        self.landlock_status
    }

    fn ipc_masked_count(&self) -> usize {
        self.ipc_masks.len() + self.runtime_dirs.len()
    }

    fn exec(&mut self, command: &[String]) -> Result<ExecOutcome> {
        if command.is_empty() {
            return Err(SafeRunError::EmptyCommand);
        }

        // Reset `work/` before each remount; `upper/` retains changes across turns.
        let _ = remove_dir_all_force(&self.work_dir);
        fs::create_dir_all(&self.work_dir)?;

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
        let isolate_tmp = !self.config.target_dir.starts_with("/tmp")
            && !effective_rw_paths.iter().any(|p| p.starts_with("/tmp"))
            && !self
                .config
                .extra_ro_paths
                .iter()
                .any(|p| p.starts_with("/tmp"));

        let (err_read_fd, err_write_fd) = pipe2(OFlag::O_CLOEXEC)
            .map_err(|e| SafeRunError::SandboxSetup(format!("pipe2 failed: {e}")))?;

        let mut clone_flags =
            CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID;
        if self.config.disable_network {
            clone_flags |= CloneFlags::CLONE_NEWNET;
        }

        let spec = ExecSpec {
            parent_pid: getpid(),
            clone_flags,
            uid_map: &uid_map,
            gid_map: &gid_map,
            mount_opts: &mount_opts,
            isolate_tmp,
            effective_rw_paths: &effective_rw_paths,
            c_args: &c_args,
            cmd_name: &command[0],
        };

        let started = Instant::now();

        // SAFETY: `safe-run` is single-threaded prior to `fork()`.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                drop(err_read_fd);
                self.run_supervisor(&spec, err_write_fd);
            }
            Ok(ForkResult::Parent { child }) => {
                drop(err_write_fd);
                let _sig_guard = ExecSignalGuard::install(child);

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
                            let _ = kill(child, Signal::SIGKILL);
                            return Err(SafeRunError::SandboxSetup(format!("waitpid failed: {e}")));
                        }
                    }
                };

                drop(_sig_guard);

                let term_sig = EXEC_TERM_SIGNAL.load(Ordering::Relaxed);
                if term_sig != 0 {
                    return Err(SafeRunError::SandboxSetup(format!(
                        "terminated by signal {term_sig}"
                    )));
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

fn is_noexec_mount(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is a properly aligned
    // writable `statvfs` buffer valid for the duration of the syscall.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc == 0 {
        // SAFETY: `libc::statvfs` returned 0, so `stat` is fully initialized by the kernel.
        let st = unsafe { stat.assume_init() };
        (st.f_flag & libc::ST_NOEXEC) != 0
    } else {
        false
    }
}

fn create_session_dir(target_dir: &Path, isolate_home: bool) -> Result<PathBuf> {
    let mut candidates = Vec::new();
    let explicit_tmp = std::env::var_os("SAFE_RUN_TMPDIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let has_explicit = explicit_tmp.is_some();
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| {
        let p = PathBuf::from(h);
        p.canonicalize().unwrap_or(p)
    });

    let raw_candidates = [
        explicit_tmp,
        std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        Some(std::env::temp_dir()),
        if isolate_home {
            None
        } else {
            home.as_ref().map(|h| h.join(".cache"))
        },
    ];

    for (idx, dir) in raw_candidates.into_iter().enumerate() {
        let Some(dir) = dir else {
            continue;
        };
        if let Ok(canon) = dir.canonicalize()
            && canon.is_dir()
            && !canon.starts_with(target_dir)
            && !candidates.contains(&canon)
        {
            if isolate_home
                && !(has_explicit && idx == 0)
                && home.as_ref().is_some_and(|h| canon.starts_with(h))
            {
                continue;
            }
            candidates.push(canon);
        }
    }

    // Prefer exec-capable scratch directories so running freshly compiled binaries
    // inside `/tmp` (e.g. `cargo test` build scripts) works even if `/tmp` or
    // `/run/user/$UID` is mounted `noexec`. Respect an explicit `SAFE_RUN_TMPDIR`
    // as highest priority.
    let mut ordered = Vec::with_capacity(candidates.len());
    let mut noexec_fallback = Vec::new();
    for (idx, cand) in candidates.into_iter().enumerate() {
        if (has_explicit && idx == 0) || !is_noexec_mount(&cand) {
            ordered.push(cand);
        } else {
            noexec_fallback.push(cand);
        }
    }
    ordered.extend(noexec_fallback);

    for base in ordered {
        if let Ok(tmp) = tempfile::Builder::new()
            .prefix("safe-run-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&base)
        {
            let kept = tmp.keep();
            if isolate_home && home.as_ref().is_some_and(|h| kept.starts_with(h)) {
                let _ = remove_dir_all_force(&kept);
                return Err(SafeRunError::SandboxSetup(
                    "cannot use --isolate-home when scratch directory is inside $HOME; set `SAFE_RUN_TMPDIR` to a path outside $HOME (e.g. /tmp)"
                        .into(),
                ));
            }
            return Ok(kept);
        }
    }

    Err(SafeRunError::SandboxSetup(format!(
        "could not create sandbox session directory outside {} (set `SAFE_RUN_TMPDIR` to a writable directory with free space)",
        target_dir.display()
    )))
}

fn overlaps_any(path: &Path, config: &SandboxConfig) -> bool {
    std::iter::once(&config.target_dir)
        .chain(config.extra_rw_paths.iter())
        .chain(config.extra_ro_paths.iter())
        .any(|p| p.starts_with(path) || path.starts_with(p))
}

fn discover_system_ipc_masks(config: &SandboxConfig) -> Vec<SecretMask> {
    let mut masks = Vec::new();
    let mut seen = Vec::new();

    for raw in SYSTEM_IPC_DIRS {
        let p = PathBuf::from(raw);
        let canon = p.canonicalize().unwrap_or(p);
        if let Ok(meta) = fs::symlink_metadata(&canon)
            && meta.is_dir()
            && !overlaps_any(&canon, config)
            && !seen.contains(&canon)
        {
            seen.push(canon.clone());
            masks.push(SecretMask {
                host_path: canon,
                is_dir: true,
            });
        }
    }

    let mut sock_candidates: Vec<PathBuf> = SYSTEM_IPC_SOCKETS.iter().map(PathBuf::from).collect();
    if config.hide_secrets
        && let Some(ssh_sock) = std::env::var_os("SSH_AUTH_SOCK").filter(|v| !v.is_empty())
    {
        sock_candidates.push(PathBuf::from(ssh_sock));
    }

    for p in sock_candidates {
        let canon = p.canonicalize().unwrap_or(p);
        if let Ok(meta) = fs::symlink_metadata(&canon)
            && !meta.is_dir()
            && !overlaps_any(&canon, config)
            && !seen.contains(&canon)
        {
            seen.push(canon.clone());
            masks.push(SecretMask {
                host_path: canon,
                is_dir: false,
            });
        }
    }

    masks
}

fn discover_runtime_dirs(config: &SandboxConfig) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut candidates = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(xdg));
    }
    candidates.push(PathBuf::from(format!("/run/user/{}", getuid().as_raw())));

    for p in candidates {
        if let Ok(canon) = p.canonicalize()
            && canon.is_dir()
            && !overlaps_any(&canon, config)
            && !dirs.contains(&canon)
        {
            dirs.push(canon);
        }
    }
    dirs
}

fn close_inherited_fds(keep_fd: i32) {
    let rc1 = if keep_fd > 3 {
        // SAFETY: `close_range` closes only descriptors strictly above `2` and below `keep_fd`.
        // Runs in the single-threaded child process immediately before `execvp`.
        unsafe { libc::syscall(libc::SYS_close_range, 3u32, (keep_fd - 1) as u32, 0u32) }
    } else {
        0
    };
    let start_hi = if keep_fd >= 3 {
        (keep_fd + 1) as u32
    } else {
        3u32
    };
    // SAFETY: Closing remaining descriptors above `keep_fd` in single-threaded child.
    let rc2 = unsafe { libc::syscall(libc::SYS_close_range, start_hi, u32::MAX, 0u32) };

    if rc1 == 0 && rc2 == 0 {
        return;
    }

    // Fallback for kernels older than Linux 5.9 (no `close_range`).
    if let Ok(entries) = fs::read_dir("/proc/self/fd") {
        let fds: Vec<i32> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
            .filter(|&fd| fd > 2 && fd != keep_fd)
            .collect();
        for fd in fds {
            // SAFETY: Valid inherited open descriptor strictly above stdio and not `keep_fd`.
            unsafe {
                libc::close(fd);
            }
        }
    }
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
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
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
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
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

        // Turn 2: follow-up command sees Turn 1's edits in the same sandbox.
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

    fn test_cache_dir() -> PathBuf {
        let base = PathBuf::from(std::env::var("HOME").unwrap()).join(".cache");
        fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn landlock_blocks_writes_outside_target_dir() {
        let base = test_cache_dir();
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
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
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
        let base = test_cache_dir();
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
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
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
        let base = test_cache_dir();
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
            isolate_home: false,
            extra_rw_paths: vec![allowed_path],
            extra_ro_paths: vec![],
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
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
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

    #[test]
    fn pid_namespace_kills_background_grandchildren_on_exit() {
        let host_dir = tempfile::tempdir().unwrap();
        let target = host_dir.path().canonicalize().unwrap();
        let marker = format!("sr_grandchild_marker_{}", std::process::id());

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target,
            disable_network: true,
            enable_landlock: true,
            hide_secrets: false,
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
            strict: false,
        })
        .unwrap();

        // Spawn a detached background child inside the sandbox, then exit the main command.
        let script = format!("sh -c 'sleep 30 # {marker}' >/dev/null 2>&1 & echo done");
        let outcome = session
            .exec(&["sh".into(), "-c".into(), script])
            .expect("sandbox run should succeed");
        assert_eq!(outcome.exit_code, 0);

        // Give the kernel a brief slice to complete PID namespace teardown, then verify
        // no process with our unique marker survived in `/proc`.
        std::thread::sleep(std::time::Duration::from_millis(80));
        let mut leaked = false;
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                if let Ok(cmd) = fs::read(entry.path().join("cmdline"))
                    && String::from_utf8_lossy(&cmd).contains(&marker)
                {
                    leaked = true;
                }
            }
        }
        assert!(
            !leaked,
            "PID namespace must kill all background grandchildren when main command exits"
        );
    }

    #[test]
    fn private_pid_ns_runs_user_command_as_pid_2_so_sigint_works() {
        let host_dir = tempfile::tempdir().unwrap();
        let target = host_dir.path().canonicalize().unwrap();

        let mut session = OverlaySession::create(SandboxConfig {
            target_dir: target,
            disable_network: true,
            enable_landlock: true,
            hide_secrets: false,
            isolate_home: false,
            extra_rw_paths: vec![],
            extra_ro_paths: vec![],
            strict: false,
        })
        .unwrap();

        // User command runs as PID 2 (not PID 1), so default `SIGINT` kills it with 130.
        let outcome = session
            .exec(&[
                "sh".into(),
                "-c".into(),
                "test $$ -ne 1 && kill -INT $$".into(),
            ])
            .expect("sandbox run should complete");
        assert_eq!(
            outcome.exit_code, 130,
            "SIGINT must terminate sandboxed command with 128+2=130"
        );
    }
}
