#!/usr/bin/env bash
# Read-only snapshot of khoros-cantata-python (committed HEAD only; the source repo is never written to).
set -euo pipefail
SRC=${KHOROS_SRC:-/workspace/khoros-cantata-python}
REF=${KHOROS_REF:-a9ba65c}
cd "$(dirname "$0")/.."
rm -rf .deps && mkdir -p .deps
git -C "$SRC" archive "$REF" khoros_cantata | tar -x -C .deps
SP=$(.venv/bin/python -c "import sysconfig;print(sysconfig.get_paths()['purelib'])")
echo "$PWD/.deps" > "$SP/khoros_cantata_ro.pth"
echo "khoros_cantata snapshot $REF -> .deps"
