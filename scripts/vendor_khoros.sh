#!/usr/bin/env bash
# Optional read-only snapshot of the public Apache-2.0 khoros-cantata-python
# library (pinned commit a9ba65c). The source repository is never written to.
#
# pip install of that commit's repo root fails setuptools auto-discovery
# (extra top-level dirs: audit, reports, validation). This script unpacks
# only the khoros_cantata package into gitignored .deps/.
set -euo pipefail
REF=${KHOROS_REF:-a9ba65c}
PUB=${KHOROS_GIT:-https://github.com/woodrobuda/khoros-cantata-python}
cd "$(dirname "$0")/.."
rm -rf .deps && mkdir -p .deps
if [ -n "${KHOROS_SRC:-}" ]; then
  git -C "$KHOROS_SRC" archive "$REF" khoros_cantata | tar -x -C .deps
else
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  # Commit SHAs are not advertised as fetch refs; the GitHub archive tarball is.
  curl -fsSL "${PUB}/archive/${REF}.tar.gz" | tar -xz -C "$tmp" --strip-components=1
  if [ ! -d "$tmp/khoros_cantata" ]; then
    echo "khoros_cantata package missing from ${PUB} @ ${REF}" >&2
    exit 1
  fi
  cp -a "$tmp/khoros_cantata" .deps/
fi
if [ -x .venv/bin/python ]; then
  PY=.venv/bin/python
else
  PY=${PYTHON:-python3}
fi
SP=$("$PY" -c "import sysconfig;print(sysconfig.get_paths()['purelib'])")
echo "$PWD/.deps" > "$SP/khoros_cantata_ro.pth"
echo "khoros_cantata snapshot $REF -> .deps (read-only; not committed)"
