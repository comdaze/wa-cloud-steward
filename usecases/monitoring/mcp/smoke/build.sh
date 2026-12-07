#!/usr/bin/env bash
# Build the smoke-gate code package (arm64, Python 3.12) -> $OUT/ssmon-smoke.zip
# usage: build.sh <outdir> [fastmcp-version]
set -euo pipefail
OUT=${1:?outdir}; FM=${2:-4.2.7}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../.." && pwd)
STAGE=$OUT/stage; rm -rf "$STAGE"; mkdir -p "$STAGE/skills"
uv pip install --quiet --target "$STAGE" --python-platform aarch64-manylinux2014 \
  --python-version 3.12 --only-binary :all: "fastmcp==$FM" starlette
cp "$HERE/server.py" "$STAGE/"
rsync -a --exclude __pycache__ --exclude '*.pyc' "$REPO/skills/aws-service-screener" "$STAGE/skills/"
# shortcut: FastMCP rejects frontmatter `compatibility` > 500 chars (Agent Skills spec); the real
# SKILL.md has 582. The smoke copy truncates it; the canonical file is untouched.
python3 - "$STAGE/skills/aws-service-screener/SKILL.md" <<'P'
import re, sys
p = sys.argv[1]; t = open(p, encoding="utf-8").read()
def fix(m):
    v = m.group(2)
    return m.group(1) + (v if len(v) <= 500 else v[:497] + "...") + "\n"
t2 = re.sub(r"^(compatibility: )(.*)\n", fix, t, count=1, flags=re.M)
open(p, "w", encoding="utf-8").write(t2)
P
(cd "$STAGE" && rm -f "$OUT/ssmon-smoke.zip" && zip -qr "$OUT/ssmon-smoke.zip" . -x '*/__pycache__/*')
ls -l "$OUT/ssmon-smoke.zip"
