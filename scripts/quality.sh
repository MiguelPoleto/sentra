#!/usr/bin/env bash
# Run from the repository root on Linux x86-64.
set -euo pipefail
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

uv lock --check
uv sync --locked --all-groups
# reference-zt-1.0.1. A policy change requires review and a new version.
echo 'c9a10d4f5fb7b79712d8ec9703c388bd09e30846f790d46fd28cd49ca5c6bff1  policies/reference_zt/v1/authz.rego' | sha256sum --check
opa=$(uv run --no-sync python scripts/install_opa.py)
"$opa" version
"$opa" check --strict policies/reference_zt/v1
"$opa" test policies/reference_zt/v1
uv run --no-sync sentra cases validate packs/org-workspace-authz/1.0.0
uv run --no-sync pytest -q

# Protect historical versions too. A fresh export alone cannot catch a rewritten snapshot.
sha256sum --check scripts/schemas.sha256
uv run --no-sync sentra schema export "$scratch/export"
for name in batch-attempt-1.0 manifest-1.{0,1,2} trace-event-1.0; do
    test ! -e "$scratch/export/$name.json"
    cp "schemas/v1/$name.json" "$scratch/export/"
done
diff -qr schemas/v1 "$scratch/export"

uv build --no-sources --out-dir "$scratch/dist"
# Smoke-test the built distribution with locked dependencies outside the source tree.
export UV_PROJECT_ENVIRONMENT="$scratch/wheel"
uv sync --locked --no-install-project --no-dev
uv pip install --python "$scratch/wheel/bin/python" --no-deps "$scratch"/dist/*.whl
uv pip check --python "$scratch/wheel/bin/python"
(cd "$scratch" && "$scratch/wheel/bin/sentra" --help)
