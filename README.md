# VEKLOM External Clean-Host Reproduction Kit (`v1.1.0`)

Public, zero-dependency evaluation and verification kit for **VEKLOM: Governed AI Execution and Verifiable Evidence for Windows**.

- **Private corporate / IP due-diligence files are explicitly excluded.**
- **Zero external npm dependencies required** (Node.js `v22+`).
- **Frozen Pre-Fix Baseline Preserved:** Tag [`v1.0.1`](https://github.com/veklom-dev/veklom-external-repro/releases/tag/v1.0.1) (`f968e59`) remains immutable and contains the earlier single-process `receipt-v2.mjs` implementation. Do **not** cite `v1.0.1` CI results as proof of the cross-process lock fix.
- **What `v1.1.0` Adds:**
  - Atomic cross-process `.authority.lock` (`O_CREAT | O_EXCL`) + inside-lock state reload in `src/receipt-v2.mjs`
  - `CAPPO-CONC-001` real multi-process contention suite (`2`-worker & `10`-worker same-permit races, crash-after-consume, duplicate `executionId`, concurrent E-Stop, concurrent epoch advance)
  - 5-window multi-process crash-consistency & adapter authority-bypass proof (`scripts/prove-crash-and-bypass.mjs`)
  - 4 successor regression scenarios corresponding to historical CAPPO × n8n evidence gaps (`scripts/prove-aug2026-gaps-closed.mjs`)
- **Known Limitation (Lock Recovery):** PID-liveness cleanup in `_withExclusiveLock` is heuristic on OSes with rapid PID reuse; production multi-host deployments should use kernel-level locks or a dedicated single-writer daemon.
- **Companion CI-verified repo:** [`veklom-dev/triad-by-veklom`](https://github.com/veklom-dev/triad-by-veklom/releases/tag/v2.0.2-ci-verified) (`a80ba7c`, `Triad CI & ISM Verification` `5/5 PASS`).

## Quick Reproduction (< 5 min, Offline)

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy Bypass -File .\RUN_CLEANHOST_REPRO.ps1
```

**Linux / macOS:**
```bash
bash ./RUN_CLEANHOST_REPRO.sh
```

## Honest Scope Notice
Hosted GitHub Actions runners (`ubuntu-latest`, `windows-latest`) provide **clean-room virtualized OS reproduction**, not independent human audit or bare-metal silicon proof (`WRPKRU`/PKU, eBPF LSM, `/dev/kvm`, TPM EK/AK remote attestation, or Win32 Job Object child-OOM rejection).

---

## For the Engineer Who Looks Deeper
Most evaluation packages ask you to confirm that something works. This one asks a different question:

*Can you prove that an AI agent did not acquire authority it was never granted — even when the system crashes, the world changes, and two processes race to execute the same action?*

See [**VEKLOM Engineering Challenge 001: `LAST-MILE`**](./challenges/last-mile/README.md) (optional falsification exercise; zero privileged access or credentials required).

*Discoverable ≠ Authorized ≠ Executed ≠ Verified.*
