use std::path::PathBuf;
use thiserror::Error;

/// Domain-specific errors for `safe-run`.
/// Separating security and sandbox failures from generic I/O errors lets callers
/// handle rollback and exit codes deterministically.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SafeRunError {
    #[error("target directory does not exist or is not a directory: {0}")]
    InvalidTargetDir(PathBuf),

    #[error("allow-write path does not exist: {0}")]
    InvalidWritePath(PathBuf),

    #[error("allow-read path does not exist: {0}")]
    InvalidReadPath(PathBuf),

    #[error(
        "refusing to apply deferred-execution file(s) with --yes: {0} (review interactively or pass --allow-exec-configs)"
    )]
    DeferredExecBlocked(String),

    #[error("no command provided to execute")]
    EmptyCommand,

    #[error("sandbox setup failed: {0}")]
    SandboxSetup(String),

    #[error("undo operation failed: {0}")]
    Undo(String),

    #[error("security violation: path escaped target directory: {0}")]
    PathEscape(PathBuf),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, SafeRunError>;
