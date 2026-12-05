#!/usr/bin/env bash
# Rebuild the sovereignty image and run the three QEMU proofs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
env -u CARGO_TARGET_DIR scripts/build.sh --features horizon
env -u CARGO_TARGET_DIR python3 scripts/test_sovereignty_domain.py
env -u CARGO_TARGET_DIR python3 scripts/test_sovereignty_nodes.py
env -u CARGO_TARGET_DIR python3 scripts/test_sovereignty_aurum.py
env -u CARGO_TARGET_DIR python3 scripts/test_sovereignty_phase2_local.py
env -u CARGO_TARGET_DIR python3 scripts/test_sovereignty_fed_gui.py
env -u CARGO_TARGET_DIR python3 scripts/test_sovereignty_faults.py
env -u CARGO_TARGET_DIR python3 scripts/test_sovereignty_mercatus.py
echo "[accept] OK"
