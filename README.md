# safe-run

**Linux-native, zero-config rootless sandbox cockpit with instant behavioral diff, Risk Radar, multi-turn verification, and one-command undo — built for AI coding agents and risky shell commands.**

No `sudo`. No Docker. No copying your 50 GB repository. Single **1.5 MB** Rust binary.

```bash
safe-run              # Open interactive Sandbox Cockpit (OverlayFS + Landlock + Secret Masking ON)
safe-run agy          # Zero-config AI agent sandbox (also supports claude, opencode, codex, gemini)
safe-run undo         # Revert even AFTER pressing Apply!
```

![safe-run Behavioral Diff & Risk Radar](docs/assets/cockpit-diff.jpg)

![safe-run Full Project Tree & Syntax Highlighting](docs/assets/cockpit-tree.jpg)

## Why `safe-run`?

- **0ms Snapshot (`Rootless Self-OverlayFS`)**: Mounts `overlayfs` directly over your target directory inside a private `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID` namespace (with private `/proc` and automatic teardown of all background child processes on exit). Both relative and absolute paths hit the overlay while your real directory stays untouched.
- **Kernel-Enforced Write Jail (`Landlock LSM`)**: Blocks any write outside your workspace and private `/tmp` (`~/.bashrc`, `~/.ssh`, etc.) directly in the Linux kernel (`EACCES`).
- **Network Kill-Switch (`--no-net`)**: Drops the child into an isolated `CLONE_NEWNET` namespace.
- **Credential Masking (ON by default)**: Bind-mounts empty read-only stubs over `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, and more so agents cannot read your host secrets (pass `--allow-secrets` only when explicitly needed).
- **Keyboard-First Power-User TUI**:
  - **Risk Radar**: Automatically surfaces deletions, sensitive configs (`Cargo.toml`, `package.json`, `.env*`, `.github/`, `*.sh`), symlinks, and added executable bits at the top.
  - **Selective Apply (`Space` / `x`)**: Approve individual files, drop all `[HIGH]` risk items in one keystroke (`x`), or export a `.patch` (`:export`).
  - **Split & Unified Diff (`v`)**, live filter (`/`), Vim Command Palette (`:`), Sandbox Security Audit Inspector (`i`), OSC 52 clipboard (`c`), and adaptive themes (`t`).
- **Safe Atomic Apply & 0ms Rollback**: Enforces traversal checks, symlink-ancestor checks, `O_NOFOLLOW | O_NONBLOCK`, and atomic temp-file `rename`.

## Requirements

- Linux kernel `>= 5.13` with unprivileged user namespaces, rootless `overlayfs` (`userxattr`), and `Landlock LSM`.
- Optional: set `SAFE_RUN_TMPDIR` to choose a custom scratch filesystem (useful when `/run/user/$UID` or `/tmp` is small or mounted `noexec`).
- **Ubuntu 24.04+**: if AppArmor blocks unprivileged user namespaces with `EPERM`, temporarily allow them with:
  ```bash
  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
  ```

## Install

### Prebuilt static binary (any Linux `x86_64` / `aarch64`, no Rust required)

Download the latest `safe-run-v*-linux-musl.tar.gz` from [GitHub Releases](https://github.com/vispobish01-netizen/safe-run/releases), then:

```bash
tar -xzf safe-run-*.tar.gz && ./safe-run-*/install.sh
```

### Build from source

```bash
./install.sh
# or
cargo install --path .
```

## Usage

```bash
# Open the interactive Sandbox Cockpit directly on the current project
# (OverlayFS + Landlock + Secret Masking are ALL active by default!)
safe-run

# Zero-config AI agent sandboxing (auto-detects agy, opencode, claude, codex, gemini, nvim, cargo)
safe-run agy
safe-run claude
safe-run opencode

# Maximum lockdown for untrusted scripts (adds --no-net + disables auto-profiles)
safe-run --strict <command...>

# Revert the last applied session (even after pressing Enter / Apply!)
safe-run undo
safe-run history

# Preview changes without prompting (always rollback)
safe-run --dry-run <command...>

# Plain line-oriented output (for scripts / non-TTY)
safe-run --plain <command...>

# Choose a specific TUI theme
safe-run --theme tokyo-night <command...>
```

## Keybindings (TUI)

| Key | Action |
| :--- | :--- |
| `!` | Run any command or AI agent inside the **same live sandbox** (e.g. `agy`, `claude`, `cargo test`) |
| `$` / `e` | Drop into sandbox shell (`$`) or edit selected file in isolated terminal `$EDITOR` (`e`, override via `SAFE_RUN_EDITOR`) |
| `f` | Toggle **Changes (Risk Radar)** ⇄ **Full Project Tree** (syntax-highlighted preview of any file) |
| `I` | Toggle hidden `.gitignore` / build artifacts (`target/`, `node_modules/`, `__pycache__/`, etc.) |
| `j` / `k` / `↑` / `↓` | Move cursor or scroll focused diff |
| `Ctrl+d` / `Ctrl+u` | Half-page scroll diff from any pane |
| `]` / `[` | Jump to next / previous `@@` diff hunk |
| `Tab` / `h` / `l` / `1` / `2` | Switch focus between Files and Diff |
| `Space` | Toggle apply checkbox (or collapse/expand directory in Project Tree) |
| `a` / `n` / `x` | Select all / none / deselect all `[HIGH]` risk |
| `v` / `s` / `t` | Toggle Split diff / Sort (`Risk` \| `Path`) / Cycle theme |
| `c` | Copy current file diff via OSC 52 |
| `/` | Live filter by path or risk reason |
| `:` | Command palette (`:run`, `:shell`, `:tree`, `:changes`, `:apply`, `:rollback`, `:export <file>`, `:theme <name>`, `:audit`, `:drop-high`) |
| `i` | Open Sandbox Security & Audit Inspector |
| `?` | Toggle Keyboard Shortcuts overlay |
| `Enter` / `y` | Apply selected (with confirm modal on deletions/high-risk) |
| `q` / `Esc` | Clear active filter (`Esc`), or discard all changes (prompts confirmation when unsaved changes exist; `:q!` / `Ctrl+C` discards immediately) |

## Themes

Built-in themes: `midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi` (press `t` or run `:theme <name>` inside the TUI).
In default `auto` mode, `safe-run` adapts cleanly to any Linux setup:
1. `~/.config/safe-run/theme.toml` (custom user palette)
2. Active system/wallpaper palettes if present (`pywal`/`wallust`, `Omarchy`)
3. Built-in `midnight` fallback (or pass `--theme terminal-ansi` to inherit your terminal emulator's 16-color palette directly)

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security Model](docs/SECURITY.md)
