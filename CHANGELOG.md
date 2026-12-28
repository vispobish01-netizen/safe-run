# Changelog

## [0.1.0] - 2026-12-29

### Added
- **Rootless Self-OverlayFS Sandbox (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID`)**: 0ms workspace snapshot with no `sudo`, no Docker, and no repository copying; blocks both relative and absolute path mutations to the host directory, isolates `/proc`, and atomically `SIGKILL`s all background grandchildren on exit via a PID-1 mini-init (with `PR_SET_PDEATHSIG(SIGKILL)` and `SAFE_RUN_TMPDIR` exec-capable scratch selection).
- **Landlock LSM Write Jail (`ABI::V5`)**: Kernel-enforced write confinement to `target_dir` and private `/tmp` (with `IoctlDev` enabled on `/dev/tty`, `/dev/ptmx`, and `/dev/pts` for interactive TUI/editor compatibility; skips private `/tmp` bind mount when `-w /tmp/...` is requested).
- **Default-On Host Secret Masking**: Read-only empty bind mounts over `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gh`, `~/.config/gcloud`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, and `~/.pypirc` (opt-out via `--allow-secrets`).
- **Network Kill-Switch (`--no-net`) & Maximum Lockdown (`--strict`)**: Isolates child into an empty `CLONE_NEWNET` namespace and disables automatic tool profiles.
- **Persistent Multi-Turn Sandbox Cockpit (`ratatui`)**:
  - Launch directly with `safe-run` or `safe-run <agent>` (zero flags; recognizes `KEY=VALUE` / `env` prefixes in auto-profiles).
  - Run sequential commands/agents (`!`), interactive shell (`$`), or isolated `$EDITOR` (`e`, guarding against IPC GUI editors) against the exact same live `upperdir`.
  - Toggle **Changes (Risk Radar)** ⇄ **Full Project Tree (`f`)** with zero-dependency theme-harmonized syntax highlighting.
  - Auto-hides and auto-deselects `.gitignore` / build artifacts (`target/`, `node_modules/`, `__pycache__/`, etc.) with `Shift+I` (`I`) toggle.
  - Unified & Side-by-Side Split diff (`v`, viewport-sliced and Unicode-width aligned), hunk jumping (`]` / `[`), live filter (`/`), Vim Command Palette (`:`), Sandbox Security & Audit Inspector (`i`), `ConfirmApply` & `ConfirmRollback` modals (`TestBackend`-verified), OSC 52 clipboard (`c`), `git apply`-compatible patch export (`\ No newline at end of file` + tab preservation), and adaptive themes (`t`).
  - Zero-idle-CPU rendering and instant `POLLHUP`/`POLLERR`/`POLLNVAL` PTY hangup exit (avoiding `crossterm 0.28` EOF spin).
- **Safe 4-Phase Atomic Apply & Post-Apply `safe-run undo` / `safe-run history`**: Traversal checks, empty-path rejection, symlink-ancestor checks, parent-type compatibility validation, `O_NOFOLLOW | O_NONBLOCK`, streaming `64 KiB` diff comparison (O(1) RAM), ephemeral FIFO/socket skipping, atomic temp-file/symlink `rename`, selective-apply child preservation, broken-pipe-safe CLI output, and owner-only `0700` pre-apply undo snapshots (including recursive backup of deleted/`TypeChanged` directories and read-only `0555` directory handling).
- **Static `musl` Release Pipeline & `PKGBUILD`**: GitHub Actions builds 100% static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` archives with `SHA-256` checksums and installer script.
- **69 Automated Unit & Adversarial E2E Tests** (55 unit + 14 E2E) covering Landlock escapes, network isolation, secret masking, PID namespace teardown, `SIGTERM` cleanup, PTY hangup exit, broken-pipe safety, opaque directories, symlink attacks, special paths, `TestBackend` modal layout, and full apply/undo roundtrips.
