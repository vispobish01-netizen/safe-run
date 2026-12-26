#!/usr/bin/env bash
set -euo pipefail

PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"

echo "[safe-run] Building optimized release binary..."
cargo build --release --locked

mkdir -p "$BIN_DIR"
install -m 0755 target/release/safe-run "$BIN_DIR/safe-run"
echo "[safe-run] Installed to $BIN_DIR/safe-run"
