# `safe-run` Architecture

`safe-run` is a single-binary, zero-daemon Linux sandbox wrapper built in Rust.

## Execution Lifecycle

```text
Parent (`safe-run`)
  ├── 1. Create isolated session dir (`upper/`, `work/`, `tmp/`, optional RO stubs)
  │      wrapped in RAII `SessionGuard` (handles 0000-mode `work/work` on Drop)
  ├── 2. Create `O_CLOEXEC` error pipe and `fork()` while strictly single-threaded
  │      └── Child:
  │            ├── `unshare(CLONE_NEWUSER | CLONE_NEWNS [| CLONE_NEWNET])`
  │            ├── Write identity UID/GID maps (`uid uid 1`)
  │            ├── `mount(MS_REC | MS_PRIVATE)` on `/`
  │            ├── Self-overlay: `mount("overlay", target_dir, lowerdir=target, upperdir=upper, workdir=work, userxattr)`
  │            ├── Optional `--hide-secrets`: bind-mount empty RO stubs over host credentials
  │            ├── Private `/tmp`: bind-mount `session/tmp` onto `/tmp`
  │            ├── `chdir(target_dir)`
  │            ├── Landlock LSM (`ABI::V5`): RO+X on `/`, RW only on `target_dir` & private `/tmp`
  │            └── `execvp(command)` (kernel drops namespace `CAP_SYS_ADMIN` automatically)
  ├── 3. `waitpid(child)` (with `SIGINT` deferred in parent until cleanup completes)
  ├── 4. `diff::compute_changeset`: O(changed_files) walk of `upper/`
  │      ├── `char(0,0)` whiteouts -> `Deleted`
  │      ├── `user.overlay.opaque == "y"` -> opaque directory replacement diff
  │      └── Risk Radar classification + exact line/byte deltas
  ├── 5. Interactive keyboard-first TUI (`ratatui`) or `--plain` / `--yes` / `--dry-run`
  └── 6. Atomic `apply::apply_changes` (or 0ms rollback via `SessionGuard::drop`)
```

## Module Layout

| Module | Responsibility |
| :--- | :--- |
| `src/cli.rs` | `clap` parser with `trailing_var_arg` so child flags are never stolen |
| `src/error.rs` | Domain error types (`SafeRunError`, including first-class `PathEscape`) |
| `src/sandbox/overlay.rs` | Rootless `userns`/`mountns`/`netns`, self-overlay mount, `--hide-secrets`, private `/tmp` |
| `src/sandbox/landlock.rs` | Landlock LSM write confinement (`ABI::V5`) |
| `src/diff/` | `upperdir` walker, whiteout & opaque dir resolver, Risk Radar, plain renderer |
| `src/apply/` | Traversal-checked, symlink-safe, `O_NOFOLLOW` atomic file applier |
| `src/ui/` | 6-module TUI (`theme.rs`, `state.rs`, `input.rs`, `dashboard.rs`, `popups.rs`, `mod.rs`) |
