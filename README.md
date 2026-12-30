# VEKLOM — Governed AI Execution & Verifiable Evidence (`Windows` & `Linux`)

> **Windows and Linux can restrict what an agent is allowed to access. VEKLOM focuses on proving which consequential actions were authorized, which actually occurred, and which remain uncertain — even across crashes, restarts, and competing processes.**

---

## 1. Why This Exists *(Reason to Care)*
Autonomous AI agents are moving from generating text to invoking real tools, files, and APIs. A valid identity or container boundary does not by itself produce an independently verifiable, crash-safe record proving **which** request authorized **which** state change.

VEKLOM develops a complementary execution-governance and evidence layer designed to work **alongside** native Windows and Linux containment — offline-first, zero GPU cluster required, zero external npm dependencies in this verification kit.

---

## 2. Reproducible Evidence *(Reason to Believe)*
Run offline in under 5 minutes (Node.js `v22+`):

```bash
# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File .\RUN_CLEANHOST_REPRO.ps1

# Linux / macOS
bash ./RUN_CLEANHOST_REPRO.sh
```

| Release | Commit | What It Proves | Cross-OS CI (`ubuntu-latest` + `windows-latest`) |
| :--- | :--- | :--- | :--- |
| **[`v1.1.0`](https://github.com/veklom-dev/veklom-external-repro/releases/tag/v1.1.0)** *(current baseline)* | `a5217c8` | `134/134` acceptance tests + atomic cross-process `.authority.lock` (`O_CREAT \| O_EXCL`) + `CAPPO-CONC-001` (`2`- & `10`-worker races) + 5-window crash/bypass proof + 4 successor regression proofs | **[Run `52750803550`](https://github.com/veklom-dev/veklom-external-repro/actions/runs/52750803550): `ubuntu-latest` `success` · `windows-latest` `success`** |
| **[`v1.0.1`](https://github.com/veklom-dev/veklom-external-repro/releases/tag/v1.0.1)** *(preserved pre-fix)* | `f968e59` | Fixed hardcoded-path portability defect caught in `v1.0.0` (`7ac53a7`). **Contains the pre-fix single-process `receipt-v2.mjs` implementation** — retained intentionally for race traceability | **[Run `52653918213`](https://github.com/veklom-dev/veklom-external-repro/actions/runs/52653918213): `ubuntu-latest` `success` · `windows-latest` `success`** |

- **Companion Repo:** [`veklom-dev/triad-by-veklom`](https://github.com/veklom-dev/triad-by-veklom/releases/tag/v2.0.2-ci-verified) (`a80ba7c`, `Triad CI & ISM Verification` `5/5` jobs green).
- **Private corporate / IP diligence files are strictly excluded.**

### Explicit Limitations (Nothing Hidden)
- Hosted GitHub Actions runners provide **clean-room virtualized OS reproduction**, not independent human audit or bare-metal hardware isolation (`PKU/WRPKRU`, eBPF LSM, `/dev/kvm`, TPM EK/AK remote attestation, or Win32 Job Object child-OOM rejection).
- PID-liveness cleanup in `_withExclusiveLock` (`v1.1.0`) is heuristic under rapid PID reuse; production multi-host deployments should use kernel locks or a dedicated single-writer daemon.
- Adapter-level permit enforcement governs callers routed through the supported adapter — it does **not** claim universal OS-kernel mediation against arbitrary processes with direct NTFS/POSIX write permissions.
- Windows PE binary signing, live Microsoft Sentinel tenant ingestion, external security audit, and paying enterprise pilots remain open.

---

## 3. For the Engineer Who Looks Deeper *(Reason to Remember)*
Most evaluation packages ask you to confirm that something works. This one invites you to challenge it.

- **Stage 1 — [`Challenge 0x1430` (Four Dormant Locks)](./docs/CHALLENGE_0x1430.md):** Four understated clues leading through Windows 11's dormant, zero-driver, zero-reboot primitives and this repo's own files.
- **Stage 2 — [`0x1431 / VEKLOM-LM-001` (`LAST-MILE`)](./challenges/last-mile/README.md):** An optional 3-level falsification exercise covering missing completeness checkpoints, multi-process permit races, and crash-before-receipt uncertainty.

*Optional. Zero privileged access, credentials, or production secrets required. Discoverable ≠ Authorized ≠ Executed ≠ Verified.*

**Contact:** `anthony@veklom.com` · Veklom Inc. (`CBCA #1846466-9`, Ontario, Canada)
