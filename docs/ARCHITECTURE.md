# `safe-run` Architecture

`safe-run` is a single-binary, zero-daemon Linux sandbox cockpit built in Rust.

## Execution Lifecycle

```text
Parent (`safe-run`)
  ├── 1. Create owner-only `0700` session dir (`upper/`, `work/`, `tmp/`, optional RO stubs)
  │      via `SAFE_RUN_TMPDIR` -> `XDG_RUNTIME_DIR` -> `/tmp` -> `~/.cache` (preferring non-`noexec`)
  │      wrapped in RAII `SessionGuard` (handles `0000`-mode `work/work` on Drop)
  ├── 2. Create `O_CLOEXEC` error pipe and `fork()` (3-process PID-namespace hierarchy)
  │      ├── Child 1 (Supervisor, outside new PID ns; `PR_SET_PDEATHSIG(SIGKILL)`):
  │      │     ├── `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID [| CLONE_NEWNET])`
  │      │     ├── Write identity UID/GID maps (`uid uid 1`)
  │      │     ├── `mount(MS_REC | MS_PRIVATE)` on `/`
  │      │     ├── Optional `--isolate-home` / `--strict`: stage `tmpfs` over `$HOME` with exposed binds, then `MS_MOVE`
  │      │     ├── Self-overlay: `mount("overlay", target_dir, lowerdir=target, upperdir=upper, workdir=work, userxattr)`
  │      │     ├── Default-on secret masking & system IPC socket masking (`/run/dbus`, `docker.sock`, `podman.sock`, `SSH_AUTH_SOCK`)
  │      │     ├── Private `/tmp`: bind-mount `session/tmp` onto `/tmp` (skipped when `-w`/`-r /tmp/...`)
  │      │     ├── Mask `$XDG_RUNTIME_DIR` / `/run/user/$UID` LAST with empty read-only `tmpfs`
  │      │     ├── `chdir(target_dir)`
  │      │     └── `fork()` into new PID namespace:
  │      │           ├── Child 2 (PID 1 mini-init; `PR_SET_PDEATHSIG(SIGKILL)`):
  │      │           │     ├── Best-effort private `/proc` mount
  │      │           │     ├── Reaps zombies & forwards `SIGTERM`/`SIGHUP` to PID 2
  │      │           │     └── On exit, kernel atomically `SIGKILL`s all remaining sandbox descendants
  │      │           └── Child 3 (PID 2 — actual user command):
  │      │                 ├── Restores default `SIGINT`/`SIGTERM`/`SIGHUP` disposition
  │      │                 ├── Closes inherited FDs (`> 2`) via `close_range` and scrubs IPC env vars
  │      │                 ├── Landlock LSM (`ABI::V5` + `ABI::V6` `Scope::AbstractUnixSocket` when network is open)
  │      │                 ├── Minimal seccomp-BPF filter blocking `TIOCSTI`/`TIOCLINUX`
  │      │                 └── `execvp(command)` (kernel drops namespace `CAP_SYS_ADMIN` automatically)
  ├── 3. `waitpid(child)` (parent ignores `SIGINT` and forwards `SIGTERM`/`SIGHUP` for clean teardown)
  ├── 4. `diff::compute_changeset`: O(changed_files) walk of `upper/`
  │      ├── `char(0,0)` whiteouts -> `Deleted` (recursive on deleted dirs)
  │      ├── `user.overlay.opaque == "y"` -> opaque directory replacement diff
  │      ├── Streaming `64 KiB` byte comparison (O(1) RAM), skips sockets/FIFOs/devices
  │      └── Risk Radar classification + `.gitignore` / build-artifact filtering
  ├── 5. Interactive keyboard-first TUI (`ratatui` + direct `libc::poll` PTY hangup guard) or `--plain` / `--yes` / `--dry-run`
  └── 6. `validate_changeset` -> `history::record_snapshot` (`0700`) -> 4-phase atomic `apply::apply_changes` (or 0ms rollback via `SessionGuard::drop`)
```

## Module Layout

| Module | Responsibility |
| :--- | :--- |
| `src/cli.rs` | `clap` parser with `trailing_var_arg` so child flags are never stolen |
| `src/error.rs` | Domain error types (`SafeRunError`, including first-class `PathEscape`) |
| `src/sandbox/mod.rs` | `SandboxConfig`, `SandboxSession`, `SessionGuard`, `remove_dir_all_force` |
| `src/sandbox/overlay.rs` | Rootless `userns`/`mountns`/`pidns`/`netns`, self-overlay, `--isolate-home`, secret/IPC/runtime masking, FD closure |
| `src/sandbox/landlock.rs` | Landlock ABI probe, fail-closed write confinement (`ABI::V5`), and `Scope::AbstractUnixSocket` (`ABI::V6+`) |
| `src/sandbox/seccomp.rs` | Zero-dependency seccomp-BPF filter blocking `TIOCSTI`/`TIOCLINUX` (`x86_64`/`aarch64`) |
| `src/sandbox/profile.rs` | Zero-config tool-scoped write profiles (`agy` `--no-server`, `claude`, `opencode`, `cargo`, `nvim`, etc.) |
| `src/diff/mod.rs` | `upperdir` walker, whiteout & opaque dir resolver, streaming compare, Risk Radar |
| `src/diff/render.rs` | Broken-pipe-safe plain summary & unified diff renderer |
| `src/apply/mod.rs` | 4-phase traversal-checked, symlink-safe, `O_NOFOLLOW` atomic file/symlink applier |
| `src/history/mod.rs` | Owner-only `0700` pre-apply snapshot store powering `safe-run undo` & `safe-run history` |
| `src/ui/mod.rs` | Persistent multi-turn TUI loop, `TerminalGuard`, `SignalGuard`, `libc::poll` `POLLHUP` guard |
| `src/ui/state.rs` | `AppState`, diff cache, clamped scroll, `git apply`-compatible `raw_patch` generator |
| `src/ui/input.rs` | Keybindings, palette commands, editor IPC guard, dependent-child deselection |
| `src/ui/dashboard.rs` | Viewport-sliced Unified/Split renderer with Unicode-accurate rail alignment |
| `src/ui/popups.rs` | `Help`, `Audit`, `ConfirmApply`, and `ConfirmRollback` modals (`TestBackend`-tested) |
| `src/ui/tree.rs` | Combined host + overlay Full Project Tree builder |
| `src/ui/highlight.rs` | Stateful multi-line TextMate syntax highlighter (`syntect` + `two-face` `bat` grammars) mapped onto `Theme` |
| `src/ui/theme.rs` | Adaptive TOML/system/pywal/built-in themes and OSC 52 clipboard helper |
