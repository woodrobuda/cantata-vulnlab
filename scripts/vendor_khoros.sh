#!/usr/bin/env bash
# Optional read-only snapshot of the public Apache-2.0 khoros-cantata-python
# library (pinned commit). The source repository is never written to. Prefer
# installing from GitHub (see README) unless you need an offline .deps/ tree.
set -euo pipefail
REF=${KHOROS_REF:-a9ba65c}
PUB=${KHOROS_GIT:-https://github.com/woodrobuda/khoros-cantata-python.git}
cd "$(dirname "$0")/.."
rm -rf .deps && mkdir -p .deps
if [ -n "${KHOROS_SRC:-}" ]; then
  git -C "$KHOROS_SRC" archive "$REF" khoros_cantata | tar -x -C .deps
else
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  git clone --filter=blob:none --no-checkout "$PUB" "$tmp"
  git -C "$tmp" fetch --depth 1 origin "$REF"
  git -C "$tmp" archive FETCH_HEAD khoros_cantata | tar -x -C .deps
fi
if [ -x .venv/bin/python ]; then
  SP=$(.venv/bin/python -c "import sysconfig;print(sysconfig.get_paths()['purelib'])")
  echo "$PWD/.deps" > "$SP/khoros_cantata_ro.pth"
fi
echo "khoros_cantata snapshot $REF -> .deps (read-only; not committed)"
