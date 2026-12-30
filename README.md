# VEKLOM External Clean-Host Reproduction Kit (`v1.0.0`)

Public, zero-dependency evaluation and verification kit for **VEKLOM: Governed AI Execution and Verifiable Evidence for Windows**.

- **Private corporate / IP due-diligence files are explicitly excluded.**
- **Zero external npm dependencies required** (Node.js `v22+`).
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

See [EXTERNAL_REVIEWER_HANDOFF.md](./EXTERNAL_REVIEWER_HANDOFF.md) and [PROCUREMENT_BRIEF_WINDOWS.md](./PROCUREMENT_BRIEF_WINDOWS.md).

## Honest Scope Notice
Hosted GitHub Actions runners (`ubuntu-latest`, `windows-latest`) provide **clean-room virtualized OS reproduction**, not bare-metal silicon proof (`WRPKRU`/PKU, eBPF LSM, `/dev/kvm`, TPM EK/AK remote attestation, or Win32 Job Object child-OOM rejection).
