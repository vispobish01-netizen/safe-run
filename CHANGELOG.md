# Changelog

## [0.1.0] - 2026-12-27

### Added
- **Rootless Self-OverlayFS Sandbox (`CLONE_NEWUSER | CLONE_NEWNS`)**: 0ms workspace snapshot with no `sudo`, no Docker, and no repository copying; blocks both relative and absolute path mutations to the host directory.
- **Landlock LSM Write Jail (`ABI::V5`)**: Kernel-enforced write confinement to `target_dir` and private `/tmp` (with `IoctlDev` enabled on `/dev/tty` and `/dev/pts` for interactive TUI/editor compatibility).
- **Default-On Host Secret Masking**: Read-only empty bind mounts over `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gh`, `~/.config/gcloud`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, and `~/.pypirc` (opt-out via `--allow-secrets`).
- **Network Kill-Switch (`--no-net`) & Maximum Lockdown (`--strict`)**: Isolates child into an empty `CLONE_NEWNET` namespace and disables automatic tool profiles.
- **Persistent Multi-Turn Sandbox Cockpit (`ratatui`)**:
  - Launch directly with `safe-run` or `safe-run <agent>` (zero flags).
  - Run sequential commands/agents (`!`), interactive shell (`$`), or isolated `$EDITOR` (`e`) against the exact same live `upperdir`.
  - Toggle **Changes (Risk Radar)** ⇄ **Full Project Tree (`f`)** with zero-dependency theme-harmonized syntax highlighting.
  - Auto-hides and auto-deselects `.gitignore` / build artifacts (`target/`, `node_modules/`, `__pycache__/`, etc.) with `Shift+I` (`I`) toggle.
  - Unified & Side-by-Side Split diff (`v`), hunk jumping (`]` / `[`), live filter (`/`), Vim Command Palette (`:`), Sandbox Security & Audit Inspector (`i`), OSC 52 clipboard (`c`), and adaptive themes (`t`).
- **Safe Atomic Apply & Post-Apply `safe-run undo` / `safe-run history`**: Traversal checks, symlink-ancestor checks, `O_NOFOLLOW | O_NONBLOCK`, atomic temp-file `rename`, and automatic `0700` pre-apply undo snapshots.
- **36 Automated Unit & Adversarial E2E Tests** covering Landlock escapes, network isolation, secret masking, opaque directories, symlink attacks, special paths, and full apply/undo roundtrips.
