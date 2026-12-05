#!/usr/bin/env bash
# Build Veltrix OS 0.3.0 (Horizon — Mature Native OS) ARM64 image.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/scripts/build.sh" --features horizon "$@"
