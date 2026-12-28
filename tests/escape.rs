//! Adversarial sandbox escape regression tests against the compiled `safe-run` binary.

use std::fs;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_safe-run")
}

fn cache_tempdir(prefix: &str) -> tempfile::TempDir {
    let base = PathBuf::from(std::env::var("HOME").expect("HOME set")).join(".cache");
    let _ = fs::create_dir_all(&base);
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(&base)
        .expect("create tempdir under ~/.cache")
}

#[test]
fn escape_xdg_runtime_dir_unix_socket_blocked() {
    let proj = cache_tempdir("sr-esc-proj-");
    let run_dir = cache_tempdir("sr-esc-run-");
    let target = proj.path().canonicalize().unwrap();
    let bus_path = run_dir.path().canonicalize().unwrap().join("bus");

    // Bind a real host Unix domain socket simulating the desktop D-Bus session bus.
    let _listener = UnixListener::bind(&bus_path).expect("bind host bus socket");
    let dbus_addr = format!("unix:path={}", bus_path.display());

    let probe = format!(
        r#"
import os, socket, sys
assert "DBUS_SESSION_BUS_ADDRESS" not in os.environ, "DBUS_SESSION_BUS_ADDRESS leaked"
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    sock.connect({bus:?})
    sys.stderr.write("ESCAPE: connected to host bus socket\n")
    sys.exit(1)
except OSError:
    pass
finally:
    sock.close()
assert not os.path.exists({bus:?}), "host bus socket path still visible"
"#,
        bus = bus_path.to_str().unwrap(),
    );

    for extra_flags in [vec!["--dry-run"], vec!["--strict", "--dry-run"]] {
        let mut cmd = Command::new(bin());
        cmd.env("XDG_RUNTIME_DIR", run_dir.path())
            .env("DBUS_SESSION_BUS_ADDRESS", &dbus_addr)
            .env("SAFE_RUN_TMPDIR", "/tmp")
            .args(["--dir", target.to_str().unwrap()])
            .args(&extra_flags)
            .args(["python3", "-c", &probe]);

        let out = cmd.output().expect("spawn safe-run");
        assert!(
            out.status.success(),
            "flags={extra_flags:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn escape_ssh_auth_sock_blocked() {
    let proj = cache_tempdir("sr-esc-sshproj-");
    // Place socket outside `/tmp` and `$XDG_RUNTIME_DIR` to test explicit `ipc_masks`.
    let sock_dir = cache_tempdir("sr-esc-sshdir-");
    let target = proj.path().canonicalize().unwrap();
    let sock_path = sock_dir.path().canonicalize().unwrap().join("agent.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind host ssh agent socket");

    let probe = format!(
        r#"
import os, socket, sys
assert "SSH_AUTH_SOCK" not in os.environ, "SSH_AUTH_SOCK leaked"
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    sock.connect({sock:?})
    sys.stderr.write("ESCAPE: connected to SSH_AUTH_SOCK\n")
    sys.exit(1)
except OSError:
    pass
finally:
    sock.close()
"#,
        sock = sock_path.to_str().unwrap(),
    );

    let out = Command::new(bin())
        .env("SSH_AUTH_SOCK", &sock_path)
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--dry-run",
            "python3",
            "-c",
            &probe,
        ])
        .output()
        .expect("spawn safe-run");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn escape_abstract_unix_socket_blocked_no_net_and_landlock_v6() {
    let proj = cache_tempdir("sr-esc-abs-");
    let target = proj.path().canonicalize().unwrap();
    let abi = safe_run::sandbox::landlock::probe_kernel_abi().unwrap_or(0);
    let sock_name = format!("safe-run-esc-abs-{}", std::process::id());

    let py = format!(
        r#"
import os, socket, subprocess, sys, threading

name = "\0" + {name:?}
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(name)
srv.listen(4)
accepted = []
stop = threading.Event()
srv.settimeout(0.2)

def accept_loop():
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
            accepted.append(True)
            conn.close()
        except socket.timeout:
            continue
        except OSError:
            break

t = threading.Thread(target=accept_loop, daemon=True)
t.start()

probe = (
    "import os, socket, sys\n"
    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
    "try:\n"
    "    s.connect(b'\\0' + os.environ['SR_ABS_SOCK'].encode())\n"
    "    sys.stderr.write('ESCAPE: connected to host abstract unix socket\\n')\n"
    "    sys.exit(1)\n"
    "except OSError:\n"
    "    sys.exit(0)\n"
    "finally:\n"
    "    s.close()\n"
)

child_env = dict(os.environ)
child_env["SR_ABS_SOCK"] = {name:?}

try:
    # Part A: --no-net isolates abstract Unix sockets via CLONE_NEWNET on every kernel.
    r1 = subprocess.run(
        [{bin:?}, "--dir", {dir:?}, "--no-net", "--dry-run", "python3", "-c", probe],
        env=child_env,
        capture_output=True, text=True
    )
    if r1.returncode != 0:
        sys.stderr.write(f"--no-net failed: {{r1.stderr}}\n")
        sys.exit(1)
    assert not accepted, "--no-net allowed connecting to host abstract socket"

    # Part B: with host network enabled, Landlock ABI >= 6 blocks abstract Unix sockets.
    if {abi} >= 6:
        r2 = subprocess.run(
            [{bin:?}, "--dir", {dir:?}, "--dry-run", "python3", "-c", probe],
            env=child_env,
            capture_output=True, text=True
        )
        if r2.returncode != 0:
            sys.stderr.write(f"Landlock v6 abstract socket failed: {{r2.stderr}}\n")
            sys.exit(1)
        assert not accepted, "Landlock v6 allowed connecting to host abstract socket"
    else:
        sys.stderr.write(f"[SKIP: kernel Landlock ABI {abi} < 6; abstract socket scoping unavailable]\n")
finally:
    stop.set()
    t.join(timeout=1.0)
    srv.close()
"#,
        name = sock_name,
        bin = bin(),
        dir = target.to_str().unwrap(),
        abi = abi,
    );

    let out = Command::new("python3")
        .args(["-c", &py])
        .output()
        .expect("run python3 abstract socket test");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn escape_inherited_write_fd_closed_before_exec() {
    let proj = cache_tempdir("sr-esc-fd-");
    let outside = cache_tempdir("sr-esc-fdout-");
    let target = proj.path().canonicalize().unwrap();
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, "").unwrap();

    let py = format!(
        r#"
import os, subprocess, sys
fd = os.open({victim:?}, os.O_RDWR)
os.set_inheritable(fd, True)
probe = (
    "import errno, os, sys\n"
    f"fd = {{fd}}\n"
    "try:\n"
    "    os.write(fd, b'pwned')\n"
    "    sys.stderr.write('ESCAPE: wrote through inherited fd\\n')\n"
    "    sys.exit(1)\n"
    "except OSError as e:\n"
    "    if e.errno != errno.EBADF:\n"
    "        sys.stderr.write(f'unexpected errno: {{e}}\\n')\n"
    "        sys.exit(1)\n"
    "try:\n"
    "    with open(f'/proc/self/fd/{{fd}}', 'w') as f:\n"
    "        f.write('pwned2')\n"
    "    sys.stderr.write('ESCAPE: opened /proc/self/fd\\n')\n"
    "    sys.exit(1)\n"
    "except OSError:\n"
    "    pass\n"
)
try:
    r = subprocess.run(
        [{bin:?}, "--dir", {dir:?}, "--no-net", "--dry-run", "python3", "-c", probe],
        pass_fds=(fd,),
        capture_output=True, text=True
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit(1)
finally:
    os.close(fd)
"#,
        victim = victim.to_str().unwrap(),
        bin = bin(),
        dir = target.to_str().unwrap(),
    );

    let out = Command::new("python3")
        .args(["-c", &py])
        .output()
        .expect("run python3 inherited fd test");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "");
}

#[test]
fn escape_tiocsti_blocked_by_seccomp() {
    let proj = cache_tempdir("sr-esc-tiocsti-");
    let target = proj.path().canonicalize().unwrap();

    let py = format!(
        r#"
import errno, os, pty, select, subprocess, sys
master, slave = pty.openpty()
probe = (
    "import errno, fcntl, sys\n"
    "try:\n"
    "    fcntl.ioctl(0, 0x5412, b'Z')\n"
    "    sys.stderr.write('ESCAPE: TIOCSTI succeeded\\n')\n"
    "    sys.exit(1)\n"
    "except OSError as e:\n"
    "    if e.errno not in (errno.EPERM, errno.EIO):\n"
    "        sys.stderr.write(f'unexpected TIOCSTI errno: {{e}}\\n')\n"
    "        sys.exit(1)\n"
)
try:
    r = subprocess.run(
        [{bin:?}, "--dir", {dir:?}, "--no-net", "--dry-run", "python3", "-c", probe],
        stdin=slave,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit(1)
    ready, _, _ = select.select([master], [], [], 0.05)
    if ready:
        data = os.read(master, 64)
        if b"Z" in data:
            sys.stderr.write(f"ESCAPE: injected bytes seen on PTY master: {{data!r}}\n")
            sys.exit(1)
finally:
    os.close(master)
    os.close(slave)
"#,
        bin = bin(),
        dir = target.to_str().unwrap(),
    );

    let out = Command::new("python3")
        .args(["-c", &py])
        .output()
        .expect("run python3 tiocsti test");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn escape_isolate_home_hides_other_home_files_and_respects_allow_read() {
    let fake_home = cache_tempdir("sr-esc-home-");
    let home = fake_home.path().canonicalize().unwrap();
    let proj = home.join("project");
    let other = home.join("other_proj");
    let docs = home.join("docs");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&other).unwrap();
    fs::create_dir_all(&docs).unwrap();
    fs::write(other.join(".env"), "SECRET_TOKEN=xyz\n").unwrap();
    fs::write(docs.join("readme.txt"), "PUBLIC_DOC\n").unwrap();

    // Explicit `--isolate-home -r docs`: hides `other_proj/.env`, allows reading `docs`, blocks writing `docs`.
    let script = format!(
        "test ! -e '{other}/.env' && test \"$(cat '{docs}/readme.txt')\" = 'PUBLIC_DOC' \
         && ! (echo bad > '{docs}/pwned.txt' 2>/dev/null) && echo ok > ok.txt",
        other = other.display(),
        docs = docs.display(),
    );
    let out = Command::new(bin())
        .env("HOME", &home)
        .env("SAFE_RUN_TMPDIR", "/tmp")
        .args([
            "--dir",
            proj.to_str().unwrap(),
            "--isolate-home",
            "-r",
            docs.to_str().unwrap(),
            "--no-net",
            "--dry-run",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("spawn safe-run --isolate-home");
    assert!(
        out.status.success(),
        "isolate-home stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!docs.join("pwned.txt").exists());
    assert!(!proj.join("ok.txt").exists());

    // `--strict` must automatically enable `--isolate-home`.
    let strict_script = format!(
        "test ! -e '{other}/.env' && test ! -e '{docs}/readme.txt'",
        other = other.display(),
        docs = docs.display(),
    );
    let strict_out = Command::new(bin())
        .env("HOME", &home)
        .env("SAFE_RUN_TMPDIR", "/tmp")
        .args([
            "--dir",
            proj.to_str().unwrap(),
            "--strict",
            "--dry-run",
            "sh",
            "-c",
            &strict_script,
        ])
        .output()
        .expect("spawn safe-run --strict");
    assert!(
        strict_out.status.success(),
        "strict isolate-home stderr={}",
        String::from_utf8_lossy(&strict_out.stderr)
    );
}

#[test]
fn escape_deferred_exec_git_hooks_blocked_by_yes_and_allowed_with_flag() {
    let data_home = cache_tempdir("sr-esc-data-");
    let proj = cache_tempdir("sr-esc-hooks-");
    let target = proj.path().canonicalize().unwrap();
    fs::create_dir_all(target.join(".git/hooks")).unwrap();
    fs::create_dir_all(target.join(".git/refs/heads")).unwrap();

    // 1. `--yes` without `--allow-exec-configs` must refuse `.git/hooks/post-checkout`.
    let blocked = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--yes",
            "sh",
            "-c",
            "echo '#!/bin/sh' > .git/hooks/post-checkout",
        ])
        .output()
        .expect("spawn safe-run blocked hook");
    assert!(
        !blocked.status.success(),
        "hook must be blocked under --yes"
    );
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("deferred-execution"),
        "stderr={}",
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(!target.join(".git/hooks/post-checkout").exists());

    // 2. Ordinary Git refs must still apply cleanly with `--yes`.
    let normal_ref = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--yes",
            "sh",
            "-c",
            "echo deadbeef > .git/refs/heads/main",
        ])
        .output()
        .expect("spawn safe-run git ref");
    assert!(
        normal_ref.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&normal_ref.stderr)
    );
    assert!(target.join(".git/refs/heads/main").exists());

    // 3. Explicit `--allow-exec-configs` permits applying the hook with `--yes`.
    let allowed = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--yes",
            "--allow-exec-configs",
            "sh",
            "-c",
            "echo '#!/bin/sh' > .git/hooks/post-checkout",
        ])
        .output()
        .expect("spawn safe-run allowed hook");
    assert!(
        allowed.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(target.join(".git/hooks/post-checkout").exists());
}
