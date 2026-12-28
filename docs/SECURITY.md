# Security Model (`safe-run`)

## Threat Model

`safe-run` protects a developer's host workspace and personal credentials from unintended or destructive mutations made by **AI coding agents, untrusted build scripts, and risky shell commands** running locally.

## Enforced Kernel Boundaries

| Boundary | Kernel Mechanism | Guarantee |
| :--- | :--- | :--- |
| **Workspace isolation** | Rootless `overlayfs` mounted directly over `target_dir` inside `CLONE_NEWNS` | Both relative (`rm a.txt`) and absolute (`rm /full/path/a.txt`) writes hit `upperdir`; host remains untouched until explicit approval. |
| **Process & PID isolation** | `CLONE_NEWPID` + private `/proc` + `PR_SET_PDEATHSIG(SIGKILL)` | Sandboxed commands run as PID 2 under a PID 1 mini-init; when the command exits (or parent dies), the kernel atomically `SIGKILL`s every remaining background process/daemon. |
| **PTY hangup / signal cleanup** | Direct `libc::poll` (`POLLHUP`/`POLLERR`/`POLLNVAL`) + `SIGTERM`/`SIGHUP` forwarding | Closing a terminal window exits cleanly in milliseconds (avoiding `crossterm 0.28` EOF spin) and removes scratch `session_dir` via `SessionGuard::drop`. |
| **Session privacy** | Owner-only `0700` session dir (`tempfile::Builder::permissions(0o700)`) | Prevents other local users from reading `upperdir` on shared `/tmp`. |
| **Host write jail** | `Landlock LSM` (`ABI::V5`) | Writes outside `target_dir`, private `/tmp`, and explicitly approved paths fail with `EACCES`. |
| **Host credential reads** | Private bind mounts (ON by default; opt-out via `--allow-secrets`) | Masks `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.config/gh`, `~/.config/gcloud`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc` with empty read-only stubs. |
| **Network exfiltration** | `CLONE_NEWNET` (`--no-net` / `--strict`) | Isolated empty network namespace with zero outbound routes. |
| **Privilege dropping** | Identity UID/GID mapping (`uid uid 1`) | Namespace `CAP_SYS_ADMIN` is held only during mount setup and automatically dropped by the kernel upon `execvp` (`CapEff = 0`). |
| **Safe host apply & undo** | `validate_rel_path` + `assert_no_symlink_ancestors` + `O_NOFOLLOW \| O_NONBLOCK` + atomic temp-file `rename` | Prevents `..` traversal, symlink ancestor escapes, FIFO hangs, and partial writes when applying or reverting (`safe-run undo`). |

## Auto-Profiles vs `--strict` (Honest Trade-Off)

Real-world AI CLI agents and compilers write session state, OAuth locks, or build caches outside `target_dir`. To keep `safe-run agy`, `safe-run claude`, and `safe-run opencode` genuinely zero-config, `src/sandbox/profile.rs` grants **tool-scoped** Landlock write access strictly for that child process (never blanket `~/.cache` or `~/.local/state`):

| Tool | Scoped Landlock Write Paths (if present on host) | Extra Isolation |
| :--- | :--- | :--- |
| `agy` | `~/.gemini`, `~/.config/antigravity`, `~/.config/Antigravity`, `~/.cache/antigravity`, `~/.local/state/antigravity` | Auto-injects `--no-server` so the embedded server stays inside the mount namespace |
| `opencode` | `~/.local/share/opencode`, `~/.config/opencode`, `~/.cache/opencode`, `~/.local/state/opencode` | — |
| `claude` | `~/.claude`, `~/.claude.json`, `~/.cache/claude` | — |
| `codex` | `~/.codex`, `~/.cache/codex` | — |
| `nvim` / `vim` | `~/.local/state/nvim`, `~/.local/share/nvim`, `~/.cache/nvim` | — |
| `cargo` / `npm` / `uv` / `go` | Tool-specific cache dirs only (`~/.cargo`, `~/.npm`, `~/.cache/uv`, `~/go`, `~/.cache/go-build`) | — |

**Trade-off:** A compromised agent can still modify its *own* config/state directory (for example `~/.claude` or `~/.gemini`) when running in default mode. For **untrusted code or maximum lockdown**, always pass **`--strict`**, which:
1. Disables all automatic tool profiles (zero extra Landlock write paths),
2. Enables `--no-net` (`CLONE_NEWNET`), and
3. Enforces secret masking (`hide_secrets = true`).

## Undo Snapshot Storage

Before `apply_changes` mutates the host, `safe-run` stores a pre-apply snapshot under `$XDG_DATA_HOME/safe-run/history/` (fallback `~/.local/share/safe-run/history/`) with mode `0700` (`manifest.tsv` mode `0600`), retaining up to 20 snapshots per target directory.

## Non-Goals / Out of Scope

- Kernel exploits or side-channel attacks (use a full VM / microVM for hostile malware detonation).
- Blocking arbitrary host reads outside masked credential paths (Landlock permits read-only access to `/` so compilers, runtimes, and shared libraries execute normally).
