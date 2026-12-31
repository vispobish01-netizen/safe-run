<div align="center">

# safe-run

**Rootless Linux sandbox cockpit with OverlayFS diffing, Landlock write confinement, secret masking, and pre-apply undo snapshots.**

*Built for running AI coding agents and risky commands without `sudo`, Docker, or copying repositories.*

[![CI](https://github.com/vispobish01-netizen/safe-run/actions/workflows/ci.yml/badge.svg)](https://github.com/vispobish01-netizen/safe-run/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vispobish01-netizen/safe-run?style=flat-square)](https://github.com/vispobish01-netizen/safe-run/releases)
[![License](https://img.shields.io/github/license/vispobish01-netizen/safe-run?style=flat-square)](LICENSE)
![Rust](https://img.shields.io/badge/Rust-Edition_2024-DEA584?style=flat-square&logo=rust&logoColor=white)
![Linux](https://img.shields.io/badge/Linux_Kernel-%E2%89%A55.13-161616?style=flat-square&logo=linux&logoColor=white)

[Features](#features) · [Requirements](#requirements) · [Install](#install) · [Usage](#usage) · [Keybindings](#keybindings) · [Themes](#themes) · [Limitations](#limitations) · [Documentation](#documentation)

</div>

---

```bash
safe-run              # Open interactive cockpit on the current directory
safe-run agy          # Sandbox an AI agent (also claude, opencode, codex, gemini)
safe-run undo         # Revert the most recent applied session
```

<p align="center">
  <img src="docs/assets/cockpit-diff.jpg" alt="safe-run Behavioral Diff and Risk Radar" width="100%" />
  <br />
  <sub><em>Behavioral Diff &amp; Risk Radar — review every staged write, risk flag, and deferred-execution config before applying.</em></sub>
</p>

<p align="center">
  <img src="docs/assets/cockpit-tree.jpg" alt="safe-run Project Tree and Syntax Highlighting" width="100%" />
  <br />
  <sub><em>Project Tree &amp; Stateful Syntax Highlighting — inspect workspace changes inside the interactive cockpit.</em></sub>
</p>

---

## Features

- **Self-OverlayFS isolation**: Mounts `overlayfs` directly over the target directory inside `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID` (with private `/proc` and automatic teardown of background child processes on exit). Both relative and absolute writes hit `upperdir`; the host directory stays untouched until you apply changes.
- **Landlock write & socket confinement (`ABI::V5` / `ABI::V6`)**: Restricts writes to the target directory, private `/tmp`, explicitly passed `--allow-write` paths, and tool-scoped profiles (disabled under `--strict`). Probes kernel Landlock ABI at startup, fails closed when `NotEnforced`, reports exact ABI status in the header/Audit modal, and enables `Scope::AbstractUnixSocket` (`ABI::V6+`) when host networking is left open.
- **IPC, runtime dir & credential isolation**: Mounts an empty read-only `tmpfs` over `$XDG_RUNTIME_DIR`, masks `/run/dbus`, `/run/libvirt`, `/var/run/docker.sock`, `/run/podman/podman.sock`, `/run/containerd/containerd.sock`, and `SSH_AUTH_SOCK`, scrubs `DBUS_SESSION_BUS_ADDRESS`/`SSH_AUTH_SOCK`/`GPG_AGENT_INFO`, closes inherited file descriptors (`> 2`), and installs a seccomp-BPF guard against legacy `TIOCSTI`/`TIOCLINUX`. Also bind-mounts empty read-only stubs over `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gh`, `~/.config/gcloud`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, and `~/.pypirc` (opt out with `--allow-secrets`).
- **Home isolation (`--isolate-home`, enabled in `--strict`)**: Mounts an empty `tmpfs` over `$HOME`, exposing only `--dir`, `--allow-read`, `--allow-write`, and (outside `--strict`) tool-profile paths.
- **Network isolation (`--no-net`)**: Runs commands inside an empty `CLONE_NEWNET` namespace.
- **Review and selective apply**: Flags deletions, type replacements, symlinks, sensitive files (`Cargo.toml`, `package.json`, `.env*`, `.github/`, `*.sh`), and added executable bits. Deferred-execution configs (`.git/hooks/*`, `.git/config`, `.gitattributes`, `.gitmodules`, `.envrc`, `.vscode/tasks.json`, `build.rs`, `.cargo/config.toml`) get a dedicated `[EXEC]` badge, start unchecked in the TUI, and are blocked under `--yes` unless `--allow-exec-configs` is passed. Supports per-file selection, unified/split diff, patch export (`git apply`-compatible), and owner-only `0700` undo snapshots.

---

## Requirements

- Linux kernel `>= 5.13` with unprivileged user namespaces, rootless `overlayfs` (`userxattr`), and Landlock LSM.
- Optional: set `SAFE_RUN_TMPDIR` to override the scratch filesystem (default order: `SAFE_RUN_TMPDIR`, `XDG_RUNTIME_DIR`, `/tmp`, `~/.cache`, preferring non-`noexec` mounts).

> [!NOTE]
> **Ubuntu 24.04+**: if AppArmor blocks unprivileged user namespaces (`EPERM`):
> ```bash
> sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
> ```

---

## Install

### Prebuilt static binary (`x86_64` / `aarch64`, no `glibc` dependency)

```bash
TAG="v0.1.0"
ARCH="$(uname -m)" # x86_64 or aarch64
PKG="safe-run-${TAG}-${ARCH}-unknown-linux-musl"
URL="https://github.com/vispobish01-netizen/safe-run/releases/download/${TAG}"

curl -fsSLO "${URL}/${PKG}.tar.gz" -fsSLO "${URL}/${PKG}.tar.gz.sha256"
sha256sum -c "${PKG}.tar.gz.sha256"
tar -xzf "${PKG}.tar.gz"
./"${PKG}"/install.sh          # installs to ~/.local/bin (pass --system for /usr/local/bin)
```

### Cargo (from Git)

```bash
cargo install --git https://github.com/vispobish01-netizen/safe-run
```

### Build from source

```bash
git clone https://github.com/vispobish01-netizen/safe-run.git
cd safe-run
./install.sh                   # installs to ${PREFIX:-$HOME/.local}/bin (pass --system for /usr/local/bin)
```

### Arch Linux (`PKGBUILD`)

```bash
git clone https://github.com/vispobish01-netizen/safe-run.git
cd safe-run
makepkg -si
```

### Uninstall

```bash
rm -f ~/.local/bin/safe-run    # or /usr/local/bin/safe-run if installed with --system
# optional: remove undo snapshots and theme configuration
rm -rf ~/.local/share/safe-run ~/.config/safe-run
```

---

## Usage

```bash
safe-run                       # Launch interactive cockpit on current directory
safe-run agy                   # Sandbox a command with tool-scoped Landlock profile
safe-run --strict <command...> # Enable --no-net, secret masking, and disable auto-profiles
safe-run --dry-run <command..> # Show diff and always discard
safe-run --plain <command...>  # Line-oriented output for scripts and non-TTY usage
safe-run --theme tokyo-night   # Select a built-in TUI theme
safe-run history               # List undo snapshots for --dir
safe-run undo                  # Revert the latest applied snapshot for --dir
```

### Common Workflows

- **AI coding agents (`agy`, `claude`, `opencode`, `codex`, `gemini`)**: run `safe-run <agent>` inside a repository. Host secrets stay masked by default, writes outside the workspace are restricted by Landlock (aside from tool-scoped state paths), and you review every file before applying.
- **Untrusted scripts**: run `safe-run --strict --dry-run sh script.sh` to disable networking and automatic tool profiles, inspect the behavioral diff and risk flags, and discard everything on exit.
- **Multi-turn cockpit session**: launch `safe-run`, run sequential commands with `!`, open a shell with `$`, edit a file with `e`, export a `git apply`-compatible patch via `:export changes.patch`, and press `Enter` to apply only checked files.
- **Post-apply recovery**: run `safe-run history` to list stored `0700` pre-apply snapshots for `--dir`, and `safe-run undo` to revert the most recent one.

### Flags & Environment Variables

| Option | Description |
| :--- | :--- |
| `-d`, `--dir <DIR>` | Directory to isolate and protect (default: `.`) |
| `--no-net` | Disable network access inside the sandbox (`CLONE_NEWNET`) |
| `--strict` | Enable `--no-net`, `--isolate-home`, keep secrets masked, and disable automatic per-tool write profiles |
| `--isolate-home` | Mount an empty `tmpfs` over `$HOME`, exposing only `--dir`, `--allow-read`, `--allow-write`, and tool profiles |
| `-r`, `--allow-read <PATH>` | Additional host path exposed read-only under `--isolate-home` (repeatable) |
| `-w`, `--allow-write <PATH>` | Additional host path allowed for Landlock write access (repeatable) |
| `--allow-exec-configs` | Allow `--yes` to apply deferred-execution files (`.git/hooks/*`, `.git/config`, `.envrc`, `build.rs`, `.cargo/config.toml`, `.vscode/tasks.json`, `.gitattributes`, `.gitmodules`) |
| `--allow-secrets` | Expose host credential paths instead of masking them |
| `--no-landlock` | Disable Landlock filesystem confinement (debugging or older kernels) |
| `--theme <THEME>` | TUI color theme: `auto`, `midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi` |
| `-y`, `--yes` | Apply changes without interactive confirmation (conflicts with `--dry-run`) |
| `--dry-run` | Show diff and always discard changes (conflicts with `--yes`) |
| `--plain` | Disable the interactive TUI and emit line-oriented output |

| Environment variable | Description |
| :--- | :--- |
| `SAFE_RUN_TMPDIR` | Override the scratch directory used for `overlayfs` `upperdir`/`workdir` |
| `SAFE_RUN_EDITOR` | Override the terminal editor launched by `e` inside the cockpit |
| `PREFIX` | Override the install prefix used by `install.sh` (default: `$HOME/.local` for source, `$HOME/.local/bin` for release tarball) |

---

## Keybindings

| Key | Action |
| :--- | :--- |
| `!` | Run a command or agent inside the active sandbox session |
| `$` / `e` | Open sandbox shell (`$`) or edit selected file in terminal `$EDITOR` (`e`, override with `SAFE_RUN_EDITOR`) |
| `f` | Toggle Changes list / Project Tree |
| `I` | Toggle hidden `.gitignore` and build-artifact entries |
| `j` / `k` / `↑` / `↓` | Move cursor or scroll focused diff |
| `Ctrl+d` / `Ctrl+u` | Half-page scroll diff from either pane |
| `]` / `[` | Jump to next / previous `@@` hunk |
| `Tab` / `h` / `l` / `1` / `2` | Switch focus between sidebar and diff pane |
| `Space` | Toggle apply checkbox (or collapse/expand directory in Project Tree) |
| `a` / `n` / `x` | Select all / none / deselect all `[HIGH]` risk entries |
| `v` / `s` / `t` | Toggle split diff / sort (`Risk` \| `Path`) / cycle theme |
| `c` | Copy current file patch via OSC 52 |
| `/` | Filter entries by path or risk reason |
| `:` | Command palette (`:run`, `:shell`, `:tree`, `:changes`, `:apply`, `:rollback`, `:export <file>`, `:theme <name>`, `:audit`, `:drop-high`, `:q!`) |
| `i` | Open Sandbox Security & Audit Inspector |
| `?` | Toggle keyboard shortcuts modal |
| `Enter` / `y` | Apply selected changes (prompts confirmation for deletions/high-risk) |
| `q` / `Esc` | Clear active filter (`Esc`), or discard changes (prompts confirmation when unsaved changes exist; `:q!` / `Ctrl+C` discards immediately) |

---

## Themes

Built-in themes: `midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi`.
In default `auto` mode, `safe-run` checks in order:
1. `~/.config/safe-run/theme.toml`
2. System/wallpaper palettes if present (`pywal`/`wallust`, `Omarchy`)
3. `midnight` fallback (`--theme terminal-ansi` inherits the terminal's 16-color palette)

---

## Limitations

> [!WARNING]
> **Not a microVM boundary**: do not use `safe-run` to detonate hostile kernel exploits or malware.

- Linux only; requires kernel `>= 5.13` with rootless `overlayfs` (`userxattr`) and Landlock.
- Not a microVM boundary: do not use it to detonate hostile kernel exploits or malware.
- Non-UTF-8 filenames are not supported in `overlayfs` mount options or the TSV undo manifest.
- Project Tree previews are capped at 8,000 nodes; file diffs and previews are capped at 1 MiB.

---

## Documentation

| Document | Summary |
| :--- | :--- |
| [Architecture](docs/ARCHITECTURE.md) | Sandbox namespaces, OverlayFS layering, and TUI state design |
| [Security Model](docs/SECURITY.md) | Threat model, Landlock ABI probing, IPC isolation, and deferred-exec guards |
| [Changelog](CHANGELOG.md) | Release history and versioned changes |
