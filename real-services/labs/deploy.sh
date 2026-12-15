#!/usr/bin/env bash
# Retired installer: fail closed. Only audit local config / existing Docker state.
set -euo pipefail
here="$(cd -- "$(dirname -- "$0")" && pwd)"
exec python3 -I -B "$here/verify.py" "$@"
