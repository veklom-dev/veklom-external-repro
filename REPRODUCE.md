# VEKLOM Windows Evaluation Package v0.1 — Clean-Host Reproduction Guide

**Proposition:** VEKLOM: Governed AI Execution and Verifiable Evidence for Windows  
**Status:** `LOCAL_VERIFIED` · **Independent Reproduction:** `PENDING` · **Code Signing:** `UNSIGNED_OPEN_GATE`  
**Live Microsoft Sentinel Tenant Ingestion:** `NOT_DEMONSTRATED` (DCR schema, KQL queries, and verified JSON batch included)  
**Physical Robotics Actuation:** `DISABLED` (`PHYSICAL_ACTUATION_ENABLED = false`)

## Prerequisites
- Node.js `v22+` (zero external npm packages required for verification)

## 1. Verify Archive Integrity
PowerShell (Windows):
```powershell
Get-Content .\SHA256SUMS.txt | ForEach-Object {
  $hash, $rel = $_ -split '  ', 2
  $actual = (Get-FileHash -Algorithm SHA256 $rel).Hash.ToLower()
  if ($actual -ne $hash) { throw "TAMPER DETECTED: $rel" }
}
Write-Host "ALL SHA-256 SUMS VERIFIED"
```

## 2. Independently Verify Signed Cross-Domain Receipts (Offline, Zero Network)
```powershell
node scripts/verify-receipt-v2.mjs proofs/unified_proof_v01.jsonl proofs/issuer_public.pem --checkpoint proofs/checkpoint.json
```
Expected: `exit 0`, `"ok": true`, `"count": 5`, `"domains": ["browser", "kinetic3d_sim"]`.

Confirm fail-closed rejection without a public key:
```powershell
node scripts/verify-receipt-v2.mjs proofs/unified_proof_v01.jsonl
```
Expected: `exit 1`, `"ok": false`, `"errors": ["PUBLIC_KEY_REQUIRED"]`.

## 3. Re-Run Full Acceptance Suites (111 Tests, Zero External Dependencies)
```powershell
node --test test/vuep-001.test.mjs test/src-001.test.mjs
```
Expected: `exit 0`, `111/111 pass` (`51/51` `VUEP-001` + `60/60` `SRC-001`).

## 4. Inspect Sentinel DCR Schema, KQL Queries & Exported Batch
- `sentinel/generated/veklom_receipt_v2_dcr.json`
- `sentinel/generated/sentinel-queries.kql`
- `sentinel/generated/sentinel_ingestion_batch.json`
