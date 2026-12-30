#!/usr/bin/env node
/**
 * VEKLOM-LM-001 (LAST-MILE) — Self-Contained Falsification Verifier
 *
 * Runs with zero external npm dependencies on Windows, Linux, and macOS (Node 22+).
 * Tests Level 1 (missing completeness checkpoint), Level 2 (live multi-process
 * single-use permit race), and Level 3 (crash-before-receipt uncertainty preservation).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  PersistentAuthorityStore,
  generateEd25519Keypair,
  verifyReceiptLedgerText,
} from "../../src/receipt-v2.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../..");
const challengePath = path.join(__dirname, "challenge.json");
const runLive = process.argv.includes("--run-live");

const contract = JSON.parse(fs.readFileSync(challengePath, "utf8"));

const report = {
  challenge: contract.id,
  codename: contract.codename,
  mode: runLive ? "LIVE_FALSIFICATION" : "CONTRACT_ONLY",
  levels: {},
  epistemicBoundary: "Discoverable != Authorized != Executed != Verified",
  ok: true,
};

// Level 1: Demonstrate that an internally valid truncated ledger passes WITHOUT a checkpoint
// and FAILS WITH an externally anchored checkpoint.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lm-l1-"));
  try {
    const keys = generateEd25519Keypair();
    const store = new PersistentAuthorityStore({
      stateDir: dir,
      privateKeyPem: keys.privateKeyPem,
      publicKeyPem: keys.publicKeyPem,
      keyId: keys.keyId,
      allowedDomains: ["last_mile"],
      initialize: true,
    });
    for (let i = 1; i <= 2; i++) {
      const a = store.authorizeAndPersistIntent({
        executionId: `lm-${i}`,
        domain: "last_mile",
        capabilityId: "CAP-TEST",
        permitNonce: `nonce-${i}`,
        expectedEpoch: 1,
        stateSnapshot: { i },
        actionPayload: { i },
      });
      store.commitAndSeal({
        executionId: `lm-${i}`,
        domain: "last_mile",
        capabilityId: "CAP-TEST",
        permitNonce: `nonce-${i}`,
        expectedEpoch: 1,
        decision: a.decision,
        httpStatus: a.httpStatus,
        ruleId: a.ruleId,
        stateSnapshot: { i },
        actionPayload: { i },
        executionResult: { status: "EXECUTED" },
      });
    }
    const fullText = fs.readFileSync(store.ledgerPath, "utf8");
    const checkpoint = store.getCheckpoint();
    const truncated = fullText.trim().split("\n")[0] + "\n";
    const withoutCheckpoint = verifyReceiptLedgerText(truncated, keys.publicKeyPem, null);
    const withCheckpoint = verifyReceiptLedgerText(truncated, keys.publicKeyPem, checkpoint);
    report.levels.level1MissingCheckpoint = {
      truncatedPassesWithoutCheckpoint: withoutCheckpoint.ok,
      truncatedFailsWithCheckpoint: !withCheckpoint.ok,
      checkpointErrors: withCheckpoint.errors,
      demonstrated: withoutCheckpoint.ok && !withCheckpoint.ok,
    };
    if (!report.levels.level1MissingCheckpoint.demonstrated) report.ok = false;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

if (runLive) {
  // Level 2: Run CAPPO-CONC-001 live against current src/receipt-v2.mjs
  const l2 = spawnSync(process.execPath, [path.join(rootDir, "scripts", "prove-cappo-conc-001.mjs")], {
    encoding: "utf8",
    timeout: 60_000,
  });
  report.levels.level2ConcurrencyRace = {
    exitCode: l2.status,
    passed: l2.status === 0,
    note: l2.status === 0
      ? "At most 1 ALLOW observed under tested 2- and 10-worker races (PID-reuse lock caveat still applies)."
      : "FALSIFIED: concurrency invariant failed — see stderr.",
  };
  if (l2.status !== 0) report.ok = false;

  // Level 3: Run 5-window crash-consistency & adapter bypass harness
  const l3 = spawnSync(process.execPath, [path.join(rootDir, "scripts", "prove-crash-and-bypass.mjs")], {
    encoding: "utf8",
    timeout: 60_000,
  });
  report.levels.level3LastMileRecovery = {
    exitCode: l3.status,
    passed: l3.status === 0,
    distinctionRequired: [
      "AUTHORIZED",
      "ATTEMPTED",
      "EXECUTED",
      "COMMITTED",
      "UNCERTAIN",
      "INDEPENDENTLY_VERIFIED",
    ],
  };
  if (l3.status !== 0) report.ok = false;
}

console.log(JSON.stringify(report, null, 2));
process.exit(report.ok ? 0 : 1);
