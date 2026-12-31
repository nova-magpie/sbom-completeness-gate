#!/usr/bin/env bash
# Healthy fixture passes; broken fixture must fail. Exit 0 only if both hold.
set -u
cd "$(dirname "$0")"

echo "== healthy (expect PASS) =="
python3 sbom_gate.py --sbom fixtures/healthy.syft.json \
  --repo fixtures/repo-healthy --expect cargo,npm \
  --baseline fixtures/baseline.json || exit 1

echo
echo "== broken syft#5787 shape (expect FAIL) =="
if python3 sbom_gate.py --sbom fixtures/broken-unknowns.syft.json \
  --repo fixtures/repo-broken --expect cargo \
  --baseline fixtures/baseline.json; then
  echo "DEMO FAILED: broken SBOM passed the gate" >&2
  exit 1
fi

echo
echo "Demo OK: healthy passes, fail-open SBOM is caught."
