#!/bin/sh
# Boot the puritas candidate image. Does not rebuild and does not claim a release.
cd "$(dirname "$0")/.." || exit 1
exec ./start-vos.sh "$@"
