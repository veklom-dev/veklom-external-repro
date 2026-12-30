# VEKLOM External Clean-Host Reproduction Runner (Windows PowerShell)
# Runs offline with zero external npm installs. Outputs CLEANHOST_REPRO_REPORT.json.
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Set-Location $root

Write-Host "=== VEKLOM Clean-Host Reproduction (Windows) ==="
$report = [ordered]@{
  schema = "veklom.cleanhost-repro-report.v1"
  capturedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
  os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
  arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
  nodeVersion = (& node -v).Trim()
  sha256Check = $null
  verifierWithKeyExit = $null
  verifierNoKeyExit = $null
  testsExit = $null
  testsSummary = $null
  overallPass = $false
}

# 1. Verify SHA-256 manifest
$lines = Get-Content (Join-Path $root "SHA256SUMS.txt") | Where-Object { $_ -and $_.Trim().Length -gt 0 }
$checked = 0
$mismatches = @()
foreach ($line in $lines) {
  $hash, $rel = $line -split "  ", 2
  $target = Join-Path $root $rel
  if (-not (Test-Path $target)) {
    $mismatches += "MISSING: $rel"
    continue
  }
  $actual = (Get-FileHash -Algorithm SHA256 -Path $target).Hash.ToLower()
  $checked++
  if ($actual -ne $hash.ToLower()) {
    $mismatches += "MISMATCH: $rel"
  }
}
$report.sha256Check = [ordered]@{ indexed = $lines.Count; checked = $checked; mismatches = $mismatches }
if ($mismatches.Count -gt 0) {
  Write-Error "SHA-256 verification failed: $($mismatches -join '; ')"
  exit 2
}
Write-Host "SHA256: $checked/$($lines.Count) PASS (0 mismatches)"

# 2. Offline receipt verifier (with key + checkpoint = 0; without key = 1)
$null = & node "scripts/verify-receipt-v2.mjs" "proofs/unified_proof_v01.jsonl" "proofs/issuer_public.pem" "--checkpoint" "proofs/checkpoint.json"
$report.verifierWithKeyExit = $LASTEXITCODE
$null = & node "scripts/verify-receipt-v2.mjs" "proofs/unified_proof_v01.jsonl" 2>&1
$report.verifierNoKeyExit = $LASTEXITCODE
Write-Host "Verifier: with_key_exit=$($report.verifierWithKeyExit) no_key_exit=$($report.verifierNoKeyExit)"

# 3. Full zero-dep test suite (134 tests)
$testOutput = & node --test "test/vuep-001.test.mjs" "test/src-001.test.mjs" "test/pillars-p2-sentinel-m2w.test.mjs" "test/rcpt-1429-1430.test.mjs" "test/native-primitives.test.mjs" 2>&1
$report.testsExit = $LASTEXITCODE
$summaryLines = $testOutput | Where-Object { $_ -match "^# (tests|pass|fail|skipped|duration_ms) " }
$report.testsSummary = ($summaryLines -join " | ")
Write-Host $report.testsSummary

# 4. v1.1.0 Multi-process concurrency, crash-consistency, bypass & regression proofs
$null = & node "scripts/prove-aug2026-gaps-closed.mjs"
$augExit = $LASTEXITCODE
$null = & node "scripts/prove-crash-and-bypass.mjs"
$crashExit = $LASTEXITCODE
$null = & node "scripts/prove-cappo-conc-001.mjs"
$concExit = $LASTEXITCODE
Write-Host "Proofs: aug2026_exit=$augExit crash_bypass_exit=$crashExit cappo_conc_001_exit=$concExit"

$report.overallPass = ($mismatches.Count -eq 0) -and ($report.verifierWithKeyExit -eq 0) -and ($report.verifierNoKeyExit -eq 1) -and ($report.testsExit -eq 0) -and ($augExit -eq 0) -and ($crashExit -eq 0) -and ($concExit -eq 0)
$outPath = Join-Path $root "CLEANHOST_REPRO_REPORT.json"
$report | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding utf8
Write-Host "REPORT_WRITTEN=$outPath OVERALL_PASS=$($report.overallPass)"
if (-not $report.overallPass) { exit 1 }
exit 0
