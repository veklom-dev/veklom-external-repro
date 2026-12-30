# VEKLOM External Clean-Host Reproduction — Reviewer Handoff Guide

**Purpose:** Independent third-party verification on a separate clean host (Windows 11 or Linux, Node.js `v22+`).  
**Estimated Time:** `< 5 minutes` (offline, zero external npm installs, zero private corporate dossier included).

---

## 1. What Is Included in This Bundle (Public Evaluation Surface Only)
- `PROCUREMENT_BRIEF_WINDOWS.md` — 1-page buyer brief (Primary / Supporting / Research)
- `src/`, `scripts/`, `test/`, `proofs/`, `sentinel/` — zero-dependency cross-domain receipt verifier (`VUEP-001`, `SRC-001`, `P2 ROS 2 shadow`, `Sentinel DCR/KQL`, `RCPT-1429`, `RCPT-1430`, `native-primitive-matrix`)
- `RUN_CLEANHOST_REPRO.ps1` (Windows) & `RUN_CLEANHOST_REPRO.sh` (Linux/macOS)
- `SHA256SUMS.txt` — integrity manifest for every indexed file

*Explicitly excluded (private due diligence only):* `ACQUISITION_DOSSIER_INDEX.json` and `PROCUREMENT_ACQUISITION_PACKAGE.md`.

---

## 2. How to Reproduce (Pick Your OS)

### Windows (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File .\RUN_CLEANHOST_REPRO.ps1
```
Expected: `OVERALL_PASS=True`, `VERIFY_WITH_KEY_EXIT=0`, `VERIFY_NO_KEY_EXIT=1`, `134/134` tests pass, `CLEANHOST_REPRO_REPORT.json` generated.

### Linux / macOS
```bash
bash ./RUN_CLEANHOST_REPRO.sh
```
Expected: `sha256sum -c` OK, `VERIFY_WITH_KEY_EXIT=0`, `VERIFY_NO_KEY_EXIT=1`, `134/134` tests pass, `OVERALL_PASS=true`.

---

## 3. Optional Companion GitHub CI Check
- **Triad by Veklom (`a80ba7c`):** `https://github.com/veklom-dev/triad-by-veklom/commit/a80ba7c`
- **Passing CI Run (`5 / 5` jobs):** `https://github.com/veklom-dev/triad-by-veklom/actions/runs/52649606125`
- **Known gated workflow:** `Triad Google Cloud Run Deploy (Montreal)` (`52649605926`) requires GCP Workload Identity secrets (`CREDENTIALS_REQUIRED`).

---

## 4. What to Return
Please reply with:
1. `CLEANHOST_REPRO_REPORT.json` (or unedited terminal stdout)
2. Your OS / CPU / Node.js version
3. Confirmation of any failures, warnings, or unexpected assumptions discovered

*Do not mark hardware enforcement (TPM remote attestation, Win32 Job Object child-OOM, bare-metal Linux PKU/WRPKRU/eBPF/Firecracker) as verified unless you directly execute them on supporting hardware.*
