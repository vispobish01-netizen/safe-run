//! End-to-end adversarial & functional integration tests against the compiled `safe-run` binary.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
fn e2e_dry_run_preserves_host_and_propagates_exit_code() {
    let dir = cache_tempdir("sr-e2e-dry-");
    let target = dir.path().canonicalize().unwrap();
    fs::write(target.join("a.txt"), "orig\n").unwrap();

    let out = Command::new(bin())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--dry-run",
            "sh",
            "-c",
            "echo hacked > a.txt; echo new > b.txt; exit 42",
        ])
        .output()
        .expect("spawn safe-run");

    assert_eq!(
        out.status.code(),
        Some(42),
        "must propagate child exit code"
    );
    assert_eq!(fs::read_to_string(target.join("a.txt")).unwrap(), "orig\n");
    assert!(!target.join("b.txt").exists());
}

#[test]
fn e2e_yes_applies_adds_edits_deletes_opaque_dirs_type_changes_and_exec_bits() {
    let dir = cache_tempdir("sr-e2e-apply-");
    let target = dir.path().canonicalize().unwrap();

    fs::write(target.join("edit.txt"), "before\n").unwrap();
    fs::write(target.join("delete.txt"), "gone\n").unwrap();
    fs::write(target.join("file_to_dir"), "was a file\n").unwrap();
    fs::create_dir(target.join("dir_to_file")).unwrap();
    fs::write(target.join("dir_to_file/inner.txt"), "x").unwrap();
    fs::create_dir(target.join("opaque")).unwrap();
    fs::write(target.join("opaque/old1.txt"), "1").unwrap();
    fs::write(target.join("opaque/old2.txt"), "2").unwrap();

    let script = r#"
        set -e
        echo after > edit.txt
        rm delete.txt
        printf '#!/bin/sh\necho hi\n' > run.sh
        chmod 0755 run.sh
        rm file_to_dir && mkdir file_to_dir && echo inside > file_to_dir/child.txt
        rm -rf dir_to_file && echo now_file > dir_to_file
        rm -rf opaque && mkdir opaque && echo fresh > opaque/new.txt
        ln -s edit.txt link_to_edit
    "#;

    let out = Command::new(bin())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--yes",
            "sh",
            "-c",
            script,
        ])
        .output()
        .expect("spawn safe-run");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(target.join("edit.txt")).unwrap(),
        "after\n"
    );
    assert!(!target.join("delete.txt").exists());

    // Executable mode preserved.
    let mode = fs::metadata(target.join("run.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755);

    // Type replacements applied cleanly.
    assert!(target.join("file_to_dir").is_dir());
    assert_eq!(
        fs::read_to_string(target.join("file_to_dir/child.txt")).unwrap(),
        "inside\n"
    );
    assert!(target.join("dir_to_file").is_file());
    assert_eq!(
        fs::read_to_string(target.join("dir_to_file")).unwrap(),
        "now_file\n"
    );

    // Opaque directory replaced old children cleanly.
    assert!(!target.join("opaque/old1.txt").exists());
    assert!(!target.join("opaque/old2.txt").exists());
    assert_eq!(
        fs::read_to_string(target.join("opaque/new.txt")).unwrap(),
        "fresh\n"
    );

    // Symlink recreated as symlink (not dereferenced copy).
    let link_meta = fs::symlink_metadata(target.join("link_to_edit")).unwrap();
    assert!(link_meta.file_type().is_symlink());
    assert_eq!(
        fs::read_link(target.join("link_to_edit")).unwrap(),
        Path::new("edit.txt")
    );
}

#[test]
fn e2e_landlock_blocks_write_delete_and_rename_escape() {
    let proj = cache_tempdir("sr-e2e-ll-proj-");
    let outside = cache_tempdir("sr-e2e-ll-out-");
    let target = proj.path().canonicalize().unwrap();
    let victim = outside.path().join("victim.txt");
    fs::write(&victim, "precious\n").unwrap();

    let script = format!(
        r#"
        echo x > '{out}/created.txt' 2>/dev/null && exit 10
        rm '{victim}' 2>/dev/null && exit 11
        echo ok > local.txt
        mv local.txt '{out}/moved.txt' 2>/dev/null && exit 12
        exit 0
        "#,
        out = outside.path().display(),
        victim = victim.display(),
    );

    let out = Command::new(bin())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--dry-run",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("spawn safe-run");

    assert!(
        out.status.success(),
        "escape must be blocked; rc={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!outside.path().join("created.txt").exists());
    assert!(!outside.path().join("moved.txt").exists());
    assert_eq!(fs::read_to_string(&victim).unwrap(), "precious\n");
}

#[test]
fn e2e_no_net_blocks_outbound_tcp_connection() {
    let proj = cache_tempdir("sr-e2e-net-");
    let target = proj.path().canonicalize().unwrap();

    let py = "import socket, sys; s = socket.socket(); s.settimeout(1); \
              rc = s.connect_ex(('1.1.1.1', 80)); sys.exit(0 if rc != 0 else 1)";

    let out = Command::new(bin())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--dry-run",
            "python3",
            "-c",
            py,
        ])
        .output()
        .expect("spawn safe-run");

    assert!(
        out.status.success(),
        "outbound TCP must fail inside CLONE_NEWNET"
    );
}

#[test]
fn e2e_hide_secrets_blocks_reading_ssh_aws_and_netrc() {
    let fake_home = cache_tempdir("sr-e2e-home-");
    let proj = cache_tempdir("sr-e2e-sec-proj-");

    fs::create_dir_all(fake_home.path().join(".ssh")).unwrap();
    fs::write(fake_home.path().join(".ssh/id_ed25519"), "SECRET_SSH_KEY").unwrap();
    fs::create_dir_all(fake_home.path().join(".aws")).unwrap();
    fs::write(fake_home.path().join(".aws/credentials"), "SECRET_AWS_KEY").unwrap();
    fs::write(fake_home.path().join(".netrc"), "SECRET_NETRC").unwrap();

    let script = format!(
        r#"
        test ! -e '{h}/.ssh/id_ed25519' || exit 20
        test ! -e '{h}/.aws/credentials' || exit 21
        test ! -s '{h}/.netrc' || exit 22
        "#,
        h = fake_home.path().display()
    );

    let out = Command::new(bin())
        .env("HOME", fake_home.path())
        .args([
            "--dir",
            proj.path().canonicalize().unwrap().to_str().unwrap(),
            "--no-net",
            "--dry-run",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("spawn safe-run");

    assert!(
        out.status.success(),
        "secrets must be masked; rc={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    // Host secrets untouched.
    assert_eq!(
        fs::read_to_string(fake_home.path().join(".ssh/id_ed25519")).unwrap(),
        "SECRET_SSH_KEY"
    );
    assert_eq!(
        fs::read_to_string(fake_home.path().join(".netrc")).unwrap(),
        "SECRET_NETRC"
    );
}

#[test]
fn e2e_special_chars_in_paths_binary_files_and_utf8_filenames() {
    let parent = cache_tempdir("sr-e2e-special-");
    // Path containing spaces, commas, and colons (overlayfs mount-option escape stress test!).
    let target = parent.path().join("proj,with:colons and spaces");
    fs::create_dir(&target).unwrap();
    let target = target.canonicalize().unwrap();

    let script = r#"
        set -e
        printf '\000\001\002\377binary' > blob.bin
        echo 'سلام دنیا' > 'تست فایل.txt'
        : > empty.txt
    "#;

    let out = Command::new(bin())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--yes",
            "sh",
            "-c",
            script,
        ])
        .output()
        .expect("spawn safe-run");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(target.join("blob.bin")).unwrap(),
        b"\x00\x01\x02\xffbinary"
    );
    assert_eq!(
        fs::read_to_string(target.join("تست فایل.txt")).unwrap(),
        "سلام دنیا\n"
    );
    assert_eq!(fs::read(target.join("empty.txt")).unwrap(), b"");
}

#[test]
fn e2e_non_interactive_pipe_defaults_safely_to_rollback() {
    let proj = cache_tempdir("sr-e2e-pipe-");
    let target = proj.path().canonicalize().unwrap();
    fs::write(target.join("keep.txt"), "safe\n").unwrap();

    let out = Command::new(bin())
        .stdin(Stdio::null())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "sh",
            "-c",
            "rm keep.txt && echo bad > pwn.txt",
        ])
        .output()
        .expect("spawn safe-run");

    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(target.join("keep.txt")).unwrap(),
        "safe\n"
    );
    assert!(!target.join("pwn.txt").exists());
}

#[test]
fn e2e_symlink_to_outside_dir_cannot_write_outside_target() {
    let proj = cache_tempdir("sr-e2e-sym-proj-");
    let outside = cache_tempdir("sr-e2e-sym-out-");
    let target = proj.path().canonicalize().unwrap();

    // Even if a pre-existing symlink points outside target_dir, Landlock blocks writing through it.
    symlink(outside.path(), target.join("escape")).unwrap();

    let out = Command::new(bin())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--yes",
            "sh",
            "-c",
            "echo bad > escape/pwned.txt 2>/dev/null || true",
        ])
        .output()
        .expect("spawn safe-run");

    assert!(out.status.success());
    assert!(!outside.path().join("pwned.txt").exists());
}

#[test]
fn e2e_apply_history_and_undo_restores_host_directory() {
    let data_home = cache_tempdir("sr-e2e-data-");
    let proj = cache_tempdir("sr-e2e-undo-");
    let target = proj.path().canonicalize().expect("canonical target");
    fs::write(target.join("a.txt"), "before\n").expect("write a");
    fs::write(target.join("del.txt"), "keep me\n").expect("write del");

    let apply_out = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args([
            "--dir",
            target.to_str().expect("utf8"),
            "--no-net",
            "--yes",
            "sh",
            "-c",
            "echo after > a.txt && rm del.txt && echo extra > added.txt",
        ])
        .output()
        .expect("spawn safe-run apply");
    assert!(apply_out.status.success());
    assert_eq!(
        fs::read_to_string(target.join("a.txt")).expect("read"),
        "after\n"
    );
    assert!(!target.join("del.txt").exists());
    assert!(target.join("added.txt").exists());

    // `safe-run history` should list 1 snapshot.
    let hist_out = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args(["--dir", target.to_str().expect("utf8"), "history"])
        .output()
        .expect("spawn safe-run history");
    assert!(hist_out.status.success());
    assert!(String::from_utf8_lossy(&hist_out.stdout).contains("1 snapshot(s)"));

    // `safe-run undo` must revert every applied change cleanly.
    let undo_out = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args(["--dir", target.to_str().expect("utf8"), "undo"])
        .output()
        .expect("spawn safe-run undo");
    assert!(
        undo_out.status.success(),
        "undo stderr: {}",
        String::from_utf8_lossy(&undo_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(target.join("a.txt")).expect("read"),
        "before\n"
    );
    assert_eq!(
        fs::read_to_string(target.join("del.txt")).expect("read"),
        "keep me\n"
    );
    assert!(!target.join("added.txt").exists());
}

#[test]
fn e2e_rm_rf_directory_and_type_change_apply_then_undo_recovers_all_nested_files() {
    let data_home = cache_tempdir("sr-e2e-data2-");
    let proj = cache_tempdir("sr-e2e-undo2-");
    let target = proj.path().canonicalize().expect("canonical target");

    fs::create_dir_all(target.join("nested_dir/sub")).unwrap();
    fs::write(target.join("nested_dir/top.txt"), "top-secret\n").unwrap();
    fs::write(target.join("nested_dir/sub/deep.txt"), "deep-secret\n").unwrap();
    symlink("../top.txt", target.join("nested_dir/sub/ref")).unwrap();

    fs::create_dir_all(target.join("swap_dir/inner")).unwrap();
    fs::write(target.join("swap_dir/inner/data.txt"), "important\n").unwrap();

    let apply_out = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "--no-net",
            "--yes",
            "sh",
            "-c",
            "rm -rf nested_dir && rm -rf swap_dir && echo replaced > swap_dir",
        ])
        .output()
        .expect("spawn safe-run apply");
    assert!(
        apply_out.status.success(),
        "apply stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    assert!(!target.join("nested_dir").exists());
    assert!(target.join("swap_dir").is_file());

    let undo_out = Command::new(bin())
        .env("XDG_DATA_HOME", data_home.path())
        .args(["--dir", target.to_str().unwrap(), "undo"])
        .output()
        .expect("spawn safe-run undo");
    assert!(
        undo_out.status.success(),
        "undo stderr: {}",
        String::from_utf8_lossy(&undo_out.stderr)
    );

    assert_eq!(
        fs::read_to_string(target.join("nested_dir/top.txt")).unwrap(),
        "top-secret\n"
    );
    assert_eq!(
        fs::read_to_string(target.join("nested_dir/sub/deep.txt")).unwrap(),
        "deep-secret\n"
    );
    assert_eq!(
        fs::read_link(target.join("nested_dir/sub/ref")).unwrap(),
        Path::new("../top.txt")
    );
    assert_eq!(
        fs::read_to_string(target.join("swap_dir/inner/data.txt")).unwrap(),
        "important\n"
    );
}

#[test]
fn e2e_pty_hangup_exits_tui_cleanly_without_cpu_spin() {
    let proj = cache_tempdir("sr-e2e-pty-");
    let target = proj.path().canonicalize().expect("canonical target");
    fs::write(target.join("hello.rs"), "fn main() {}\n").unwrap();

    // Spawn real `safe-run` attached to a PTY, wait for initial render, then close
    // the PTY master (simulating closing the terminal window without pressing `q`).
    let py = format!(
        r#"
import os, pty, select, subprocess, sys, time
master, slave = pty.openpty()
proc = subprocess.Popen(
    [{bin:?}, "--dir", {dir:?}],
    stdin=slave, stdout=slave, stderr=slave,
    close_fds=True, start_new_session=True,
)
os.close(slave)
t0 = time.monotonic()
while time.monotonic() - t0 < 0.4:
    if select.select([master], [], [], 0.05)[0]:
        os.read(master, 65536)
os.close(master)
try:
    rc = proc.wait(timeout=2.0)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()
    sys.exit(1)
sys.exit(0 if rc == 0 else 2)
"#,
        bin = bin(),
        dir = target.to_str().unwrap(),
    );

    let out = Command::new("python3")
        .args(["-c", &py])
        .output()
        .expect("run python3 pty test");
    assert!(
        out.status.success(),
        "TUI must exit cleanly on PTY hangup instead of spinning at 100% CPU (rc={:?}, stderr={})",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn e2e_sigterm_in_direct_cli_mode_cleans_up_session_dir() {
    let proj = cache_tempdir("sr-e2e-sig-proj-");
    let scratch = cache_tempdir("sr-e2e-sig-tmp-");
    let target = proj.path().canonicalize().unwrap();

    let py = format!(
        r#"
import os, signal, subprocess, sys, time
env = os.environ.copy()
env["SAFE_RUN_TMPDIR"] = {scratch:?}
proc = subprocess.Popen(
    [{bin:?}, "--dir", {dir:?}, "--no-net", "--dry-run", "sleep", "30"],
    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
deadline = time.monotonic() + 3.0
while time.monotonic() < deadline:
    if any(n.startswith("safe-run-") for n in os.listdir({scratch:?})):
        break
    time.sleep(0.02)
time.sleep(0.1)
proc.send_signal(signal.SIGTERM)
try:
    proc.wait(timeout=3.0)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()
    sys.exit(1)
leftovers = [n for n in os.listdir({scratch:?}) if n.startswith("safe-run-")]
if leftovers:
    sys.stderr.write(f"leftover session dirs: {{leftovers}}\n")
    sys.exit(2)
sys.exit(0)
"#,
        bin = bin(),
        dir = target.to_str().unwrap(),
        scratch = scratch.path().to_str().unwrap(),
    );

    let out = Command::new("python3")
        .args(["-c", &py])
        .output()
        .expect("run python3 sigterm test");
    assert!(
        out.status.success(),
        "SIGTERM must clean up session_dir (rc={:?}, stderr={})",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn e2e_broken_pipe_stdout_does_not_panic() {
    let proj = cache_tempdir("sr-e2e-epipe-");
    let target = proj.path().canonicalize().unwrap();
    let script = "for i in $(seq 1 40); do echo x > f_$i.txt; done";

    let py = format!(
        r#"
import subprocess, sys
proc = subprocess.Popen(
    [{bin:?}, "--dir", {dir:?}, "--no-net", "--dry-run", "sh", "-c", {script:?}],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
proc.stdout.readline()
proc.stdout.close()
_, err = proc.communicate(timeout=5.0)
err_txt = err.decode(errors="replace")
if "panicked" in err_txt:
    sys.stderr.write(err_txt)
    sys.exit(1)
sys.exit(0)
"#,
        bin = bin(),
        dir = target.to_str().unwrap(),
        script = script,
    );

    let out = Command::new("python3")
        .args(["-c", &py])
        .output()
        .expect("run python3 epipe test");
    assert!(
        out.status.success(),
        "broken pipe must not panic (stderr={})",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn e2e_allow_write_under_tmp_works_with_landlock() {
    let proj = cache_tempdir("sr-e2e-tmpw-proj-");
    let shared_tmp = tempfile::Builder::new()
        .prefix("sr-e2e-shared-")
        .tempdir_in("/tmp")
        .expect("create shared /tmp dir");
    let target = proj.path().canonicalize().unwrap();
    let shared_path = shared_tmp.path().canonicalize().unwrap();
    let marker = shared_path.join("hello.txt");

    let out = Command::new(bin())
        .args([
            "--dir",
            target.to_str().unwrap(),
            "-w",
            shared_path.to_str().unwrap(),
            "--no-net",
            "--dry-run",
            "sh",
            "-c",
            &format!("echo ok > '{}'", marker.display()),
        ])
        .output()
        .expect("spawn safe-run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(&marker).unwrap(), "ok\n");
}
