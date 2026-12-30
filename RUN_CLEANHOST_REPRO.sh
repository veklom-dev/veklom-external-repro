#!/usr/bin/env bash
# VEKLOM External Clean-Host Reproduction Runner (Linux / macOS)
# Runs offline with zero external npm installs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

echo "=== VEKLOM Clean-Host Reproduction (POSIX) ==="
sha256sum -c SHA256SUMS.txt

node scripts/verify-receipt-v2.mjs proofs/unified_proof_v01.jsonl proofs/issuer_public.pem --checkpoint proofs/checkpoint.json >/dev/null
echo "VERIFY_WITH_KEY_EXIT=0"

if node scripts/verify-receipt-v2.mjs proofs/unified_proof_v01.jsonl >/dev/null 2>&1; then
  echo "ERROR: verifier without public key must fail closed"
  exit 1
fi
echo "VERIFY_NO_KEY_EXIT=1"

node --test test/vuep-001.test.mjs test/src-001.test.mjs test/pillars-p2-sentinel-m2w.test.mjs test/rcpt-1429-1430.test.mjs test/native-primitives.test.mjs
node scripts/prove-aug2026-gaps-closed.mjs
node scripts/prove-crash-and-bypass.mjs
node scripts/prove-cappo-conc-001.mjs
echo "OVERALL_PASS=true"
