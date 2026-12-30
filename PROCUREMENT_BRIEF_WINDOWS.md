# VEKLOM for Windows — Buyer Procurement Brief (1-Page)

**Classification:** `PRIVATE_DUE_DILIGENCE_PACKAGE`  
**Operational Status:** `LOCAL_AND_CI_EVIDENCE_REPORTED` · `EXTERNAL_SECURITY_REVIEW_PENDING` · `IP_AND_LICENSING_HOLD_OPEN` · `PRODUCTION_DEPLOYMENT_NOT_ESTABLISHED`  
**Entity:** Veklom Inc. (Canada, CBCA `#1846466-9`)

---

## Structure (Narrow Evaluation Surface)
- **Primary:** Governed AI execution and verifiable evidence for Windows (`veklom-unified-receipt-v2` + `veklomd` + `triad-by-veklom`).
- **Supporting:** Windows-native enforcement primitives (NTFS USN, Authz, `VirtualLock` SHM, Win32 Job Object, opt-in process mitigations) and Linux-native container/sandbox parity.
- **Research (Out of Evaluation Boundary):** Advanced hardware isolation (`PKU/WRPKRU`, eBPF LSM, Firecracker `/dev/kvm`), robotics shadow gating (`PHYSICAL_ACTUATION_ENABLED = false`), and mathematical assurance (`MATH-01..04`).

---

## Six Buyer Procurement Questions — Direct Honest Answers

| # | Buyer Question | Honest Answer |
| :--- | :--- | :--- |
| **1** | **What problem does this solve?** | Stops autonomous AI agents from executing unauthorized actions or silently mutating state by placing deterministic pre-execution authorization and tamper-evident Ed25519 / RFC 8785 JCS receipts between AI intent and execution. |
| **2** | **Does it work in our environment?** | **Local & CI evidence reported.** Zero-dependency Node 22+ verifier (`134/134 PASS` local, `29/29` SHA-256 manifest) + Windows/Linux CI runs. **Not yet demonstrated:** independent clean-host reproduction on a separate buyer/third-party machine, or production deployment. |
| **3** | **Is it safe to deploy?** | **Conditional — not unrestricted production.** Fail-closed defaults (`HTTP 423` E-Stop, `MISSING_ENV_KEY_FAIL_CLOSED` on encrypted vaults, mandatory public key on receipt verification). **Open gates:** unsigned Windows PE binaries (`CREDENTIALS_REQUIRED`), no third-party penetration audit yet, and open `HOLD_SECRET_ROTATION_OPEN` items in specific repos. |
| **4** | **Who supports it?** | Veklom Inc. (founder-led, Canada). Commercial SLA, dedicated enterprise support, and disaster-recovery commitments are **not yet established** until first paid pilot contracting. |
| **5** | **What does it cost?** | Proposed pilot model (not yet live mainnet/Stripe billing): Sovereign Free tier (`10,000` governed actions/month, `$0.00`), Attack Immunity (`$0.00` for blocked calls), `$49.00/mo` auto-cap on metered testnet engine. Enterprise licensing & pilot pricing quoted separately per scope. |
| **6** | **What evidence supports the claims?** | Exact reproducible test suites (`134/134` local in `veklom-unified-receipt-v2`, `b10a1d6` on `triad-by-veklom`, live loopback JSON `/health` on `:7000`, `:4400`, `:47821`), live host probe (`proofs/NATIVE_PRIMITIVES_HOST_PROBE.json`), and strict claim labels (`API_PRESENT` ≠ `FEATURE_CONFIGURED` ≠ `LOCAL_TEST_PASSED` ≠ `HARDWARE_ENFORCEMENT_OBSERVED` ≠ `INDEPENDENTLY_REPRODUCED`). |

---

## Key Technical Precision Note (Job Object vs. V8 Heap Cap)
- **Win32 Job Object (`triad-core/tests/rcpt1428_job_object_falsification.rs`):** Verified **`FEATURE_CONFIGURED`** (`CreateJobObjectW` + `SetInformationJobObject` 64 MB limit + `QueryInformationJobObject` kernel readback asserting `os_enforced == true`). It does **not** yet spawn a child process inside that Job Object to prove OS-enforced allocation rejection.
- **Node Child OOM Probe (`test/rcpt-1429-1430.test.mjs`, `RCPT-1430-04`):** Verified **`LOCAL_TEST_PASSED`** (`--max-old-space-size=32` vs `48 MB` attempt, `exitCode: 134`). This proves a **V8 userspace heap cap**, not a Win32 Job Object.
- **Public HTTP 200 Status (`14/14 *.veklom.com`):** Classified strictly as **reachability evidence only** — not authentication correctness, reliability, isolation, monitoring, disaster recovery, or support.
