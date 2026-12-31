#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
safe-run source installer

Usage:
  ./install.sh [--system] [--prefix <DIR>]

Options:
  --system         Install to /usr/local/bin (may require sudo)
  --prefix <DIR>   Override install prefix (default: $HOME/.local)
  -h, --help       Show this help message
EOF
}

PREFIX="${PREFIX:-$HOME/.local}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --system)
      PREFIX="/usr/local"
      shift
      ;;
    --prefix)
      if [[ $# -lt 2 ]]; then
        echo "[safe-run] Error: --prefix requires a directory argument." >&2
        exit 1
      fi
      PREFIX="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[safe-run] Error: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! command -v cargo >/dev/null 2>&1; then
  echo "[safe-run] Error: 'cargo' not found in PATH. Install Rust via https://rustup.rs first." >&2
  exit 1
fi

BIN_DIR="$PREFIX/bin"

echo "[safe-run] Building optimized release binary..."
cargo build --release --locked

mkdir -p "$BIN_DIR"
install -m 0755 target/release/safe-run "$BIN_DIR/safe-run"
echo "[safe-run] Installed to $BIN_DIR/safe-run"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "[safe-run] Note: $BIN_DIR is not currently in your PATH."
    echo "[safe-run] Add this line to your shell profile: export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac
