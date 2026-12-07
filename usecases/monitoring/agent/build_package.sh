#!/usr/bin/env bash
# Build the agent Runtime code package directory (arm64, Python 3.12) for AgentCore code deployment.
#   ./build_package.sh [OUT_DIR]        default OUT_DIR: ./dist/package
# Contents: pinned dependencies for aarch64 (requirements.lock), the agent modules, the Skill bundle copied from the
# same commit (design 4.2) and the remediation template library. The CDK stage `agent` zips and uploads this directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
out="${1:-$here/dist/package}"
rm -rf "$out"
mkdir -p "$out/bundle" "$out/remediation"

uv pip install --target "$out" --python-version 3.12 --python-platform aarch64-manylinux2014 \
  --only-binary :all: --no-deps -r "$here/requirements.lock"

for f in "$here"/*.py; do
  case "$(basename "$f")" in compat_test.py) continue ;; esac
  cp "$f" "$out/"
done
python3 "$here/skill_bundle.py" "$repo" "$out/bundle"
cp "$repo/usecases/monitoring/remediation/template_library.py" "$out/remediation/"
cp -r "$repo/usecases/monitoring/remediation/templates" "$out/remediation/templates"
echo "package ready: $out"
