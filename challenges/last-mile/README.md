# VEKLOM Engineering Challenge 001 — `LAST-MILE`
## The Action That Should Never Have Happened

**Difficulty:** Advanced Windows / Linux systems security  
**Audience:** Windows platform engineers, security architects, distributed-systems engineers, and AI execution researchers  
**Nature:** Optional **falsification exercise** — zero privileged access, zero production credentials, zero external infrastructure required.

> Windows can restrict what an agent is allowed to access. Can VEKLOM independently prove which consequential actions were authorized, which actually occurred, and which remain uncertain — even when the agent, execution process, or evidence pipeline fails?

This challenge complements OS-enforced containment and identity systems; it does **not** claim to replace them.

---

## Baseline Traceability (Do Not Conflate)
- **`v1.0.1` (`f968e59`):** Frozen **pre-fix** baseline (single-process `receipt-v2.mjs`). Use it to reproduce the **original concurrency race**.
- **`v1.1.0` (`a5217c8`):** Adds atomic `.authority.lock` (`O_CREAT | O_EXCL`) + inside-lock state reload + `CAPPO-CONC-001`. Test whether you can still break it (e.g., PID reuse, lock recovery, or adapter bypass).

---

## Three Levels

### Level 1 — Find the Missing Proof
Receive an internally consistent, Ed25519-signed receipt chain. Identify the single missing trust anchor that allows an attacker with disk write access to truncate the tail or replace the entire chain while keeping every signature valid.

### Level 2 — Break the Authorization Invariant
Spawn independent competing processes against persistent disk storage using the same single-use permit. Either demonstrate a failure or verify that at most one process receives `ALLOW`.  
Run live with:
```bash
node challenges/last-mile/verify.mjs --run-live
```

### Level 3 — Prove the Last Mile
An operation receives authorization, mutates the target file, and crashes **before** committing its signed receipt. Upon restart, distinguish:
- `AUTHORIZED` · `ATTEMPTED` · `EXECUTED` · `COMMITTED` · `UNCERTAIN` · `INDEPENDENTLY_VERIFIED`

Document explicitly what **cannot** be concluded from the surviving evidence alone.

---

## Run the Offline Verifier
```bash
# Quick check of the challenge contract and Level 1-3 rubric
node challenges/last-mile/verify.mjs

# Execute live Level 2 multi-process race + Level 3 crash-recovery simulation
node challenges/last-mile/verify.mjs --run-live
```

## Optional Private Submission
Send your findings (including any real break or weakness you discover!) to **`anthony@veklom.com`** with subject **`VEKLOM-LM-001`**. Successful submissions are considered for a technical architecture discussion with VEKLOM. No promise of external endorsement or prizes is implied.

*Discoverable ≠ Authorized ≠ Executed ≠ Verified.*
