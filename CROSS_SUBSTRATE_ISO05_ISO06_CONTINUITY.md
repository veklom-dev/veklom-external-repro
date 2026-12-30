# VEKLOM Cross-Substrate Continuity — `ISO-05` Delta/Attribute Fusion + `ISO-06` Kinetic Proofreading

**Date:** 2026-12-29  
**Epistemic Rule:** Separates **verified local implementations** from **planned hardware targets** and **unreproduced lab-receipt hypotheses** (no synthetic `4 PB` / `500`-concurrency figures claimed as local benchmarks).

---

## One Pattern Across Every Substrate

> **Fast Delta Index (`ISO-05`) + Compact Interactive Attribute Fusion + Pre-Dispatch Kinetic Proofreading (`ISO-06`)**  
> Never stream the whole world on every step, and never act blindly on a stale single-pass summary.

| Substrate | Fast Delta Channel (`ISO-05`) | Compact Attribute Fusion (Kills Blind Spots) | Pre-Dispatch Kinetic Proofreading (`ISO-06`) | Real Win on Windows | Status |
|---|---|---|---|---|---|
| **Browser (`veklom-browser-agent`)** | Selective CDP Delta (`5.756 ms` avg, `45 B`/step, `0% r_miss`) & Hybrid ROI (`10.460 ms`, `48 B`) | `dom_text` pseudo-link fusion (`alink`, `cursor: pointer`, `onclick`, `<a>`, `<button>`, `<input>`) in `bench-miniwob-browsergym.py` | `RCPT-1425` `uiStateId`/`capabilityId` + `0→1` permit + `ZOrderOcclusionMask` (`1.619 µs`) | Stops Copilot/browser agents from missing CSS pseudo-links **and** blocks spoofed/rebound clicks | **Implemented & Locally Tested** (`MiniWoB++ v5`: `5/5`, `0` LLM calls) |
| **Windows OS (`veklomd` / CapabilityOS)** | **NTFS USN Journal** unprivileged delta stream (only changed FileIDs, zero full-disk crawl) | Win32 metadata fusion (`FileId`, `AccessMask`, `ProcessToken`, `TPM 2.0 CNG` availability) | **`AuthzAccessCheck`** + **`MATH-03`** 3-state gate (`src/cappo.rs`) + atomic SQLite WAL / `.cborlog` outbox (`P0-1..4`) | **Massive Windows win:** `9.86 MB` RSS, zero kernel driver hacks, instant file-change awareness + fail-closed authorization | **CI-Runtime-Verified** (Win CI `#28`: `52` pass, Linux `#7`: `51` pass; PE signing open) |
| **Visual Studio 2026 Pro (MCP)** | Solution delta index via `veklomd` USN watcher (replaces full-solution re-reads) | AST symbol / diagnostic / file-hash attributes | `VUEP-001` durable intent + `SRC-001` Signed Replay Cartridge + `HTTP 423` E-Stop | Compile refactor/build workflows once, replay across dev teams with `0` LLM calls & audit-ready PR receipts | **Design & Core Contracts Verified** (`VUEP-001` `51/51`, `SRC-001` `60/60`; VS Pro commercial pkg open) |
| **Kinetic 3D / ROS 2 Sim (`kinetic3d`)** | Fixed `1/60 s` quantized rigid-body ticks + `192 B` `3×64 B` lock-free Seqlock | Contact/pose/frame-stamp fusion (`sensorPhysicsGuard.ts` 60 Hz Butterworth + `5 m/s²` clamp) | `shadowExecutionVerifier.ts` (`120`-frame shadow rollout, `rk <= 1.19 mm`) + `ros2-shadow-gate.mjs` (`PHYSICAL_ACTUATION_ENABLED = false`) | Zero-torn-frame telemetry & simulation-only safety gate before any physical hardware | **Locally Verified (SW)** (`kinetic3d`: `93/93`, `P2`: `5/5`; physical HW required) |
| **Microsoft Sentinel (`P1` SIEM)** | Signed `veklom.receipt.v2` delta batches (verified offline before export) | `Domain`, `RuleId`, `AuthorizationDecision`, `ExpectedEpoch`, `WorldStateEpoch`, `ReceiptHash` | `ingest-sentinel-live.mjs` refuses tampered ledgers before network call | Plugs governed Windows AI actions straight into existing Microsoft SOC workflows | **Exporter & Uploader Verified Locally** (`SEN-01..03`, `DRY_RUN_EXIT=0`; live tenant `NOT_DEMONSTRATED`) |

---

## Key Anti-Trap Check (`RCPT-1413` Review Note)
- **`RCPT-1413` audit recording** included lab-synthesis prose referencing `4 PB cross-cloud egress (~$348,160K)` and `500-concurrency [45.4, 72.3] ms` — those are **NOT** locally measured benchmarks in this repo and are excluded from all VEKLOM external claims.
- Only **real, on-disk verified numbers** are cited above.
- **Confirmed on disk:** `bench-miniwob-browsergym.py` **already** fuses `dom_text` pseudo-link attributes (`alink`, `cursor: pointer`, `onclick`, `<a `, `<button`, `<input`) and Cartridges `1–5` (producing `miniwob_tier1_proof_v5.txt` at **`5/5 PASS`, `0` LLM calls**).
