#!/usr/bin/env bash
# Build Veltrix OS 0.2.0 (Genesis Day — Native Developer Preview) ARM64 image.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/scripts/build.sh" --features genesis_day "$@"
