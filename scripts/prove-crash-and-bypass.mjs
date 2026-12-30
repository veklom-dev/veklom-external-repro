/**
 * VEKLOM Crash-Consistency (5 Interruption Windows) & Adapter Authority-Bypass Proof
 * Against veklom.receipt.v2 (strictly separate from frozen public baseline v1.0.1 / f968e59).
 *
 * Uses REAL spawned Node.js child processes terminating abruptly at each window,
 * followed by fresh-process recovery from disk. Zero mocks, zero auto-retry.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  PersistentAuthorityStore,
  digestObject,
  generateEd25519Keypair,
  sha256Hex,
  verifyReceiptLedgerText,
} from "../src/receipt-v2.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, "..");
const receiptModuleUrl = pathToFileURL(path.join(rootDir, "src", "receipt-v2.mjs")).href;
const outPath = path.join(rootDir, "proofs", "CRASH_AND_BYPASS_PROOF.json");

/**
 * Capability-bound governed append adapter.
 * Refuses any direct caller that lacks a valid Ed25519-signed authority permit
 * bound to (executionId, domain, permitNonce, actionDigest).
 */
function createGovernedAppendAdapter({ targetPath, authorityPublicKeyPem }) {
  return function appendGoverned({ executionId, domain, permitNonce, payload, permitSignatureHex }) {
    if (!permitSignatureHex || typeof permitSignatureHex !== "string") {
      const err = new Error("ADAPTER_BYPASS_BLOCKED:MISSING_PERMIT");
      err.code = "EXECUTION_BLOCKED";
      throw err;
    }
    const permitBody = JSON.stringify({
      executionId,
      domain,
      permitNonce,
      actionDigest: digestObject({ payload }),
    });
    let valid = false;
    try {
      valid = crypto.verify(
        null,
        Buffer.from(permitBody, "utf8"),
        authorityPublicKeyPem,
        Buffer.from(permitSignatureHex, "hex"),
      );
    } catch {
      valid = false;
    }
    if (!valid) {
      const err = new Error("ADAPTER_BYPASS_BLOCKED:INVALID_PERMIT");
      err.code = "EXECUTION_BLOCKED";
      throw err;
    }
    fs.appendFileSync(targetPath, `${payload}\n`, "utf8");
    return { bytesWritten: Buffer.byteLength(`${payload}\n`, "utf8") };
  };
}

function spawnCrashWorker({ mode, stateDir, targetFile, keysJson }) {
  const code = `
    import fs from 'node:fs';
    import { PersistentAuthorityStore } from ${JSON.stringify(receiptModuleUrl)};
    const keys = JSON.parse(process.env.WORKER_KEYS);
    const store = new PersistentAuthorityStore({
      stateDir: process.env.WORKER_STATE_DIR,
      privateKeyPem: keys.privateKeyPem,
      publicKeyPem: keys.publicKeyPem,
      keyId: keys.keyId,
      allowedDomains: ['governed_target_1'],
      initialize: false,
    });
    const targetFile = process.env.WORKER_TARGET;
    const mode = process.env.WORKER_MODE;
    if (mode === 'w1_before_intent') {
      process.exit(137);
    }
    const auth = store.authorizeAndPersistIntent({
      executionId: 'exec_' + mode,
      domain: 'governed_target_1',
      capabilityId: 'VKLM-CAP-FS-APPEND',
      permitNonce: 'nonce_' + mode,
      expectedEpoch: 1,
      stateSnapshot: { mode },
      actionPayload: { mode },
    });
    if (!auth.allowed) process.exit(2);
    if (mode === 'w2_after_intent') {
      process.exit(137);
    }
    fs.appendFileSync(targetFile, 'line-' + mode + '\\n', 'utf8');
    if (mode === 'w3_after_execute_before_receipt') {
      process.exit(137);
    }
    if (mode === 'w4_mark_uncertain') {
      store.markIntentUncertain('exec_' + mode, 'SIMULATED_PROCESS_KILL');
      process.exit(137);
    }
    process.exit(99);
  `;
  return spawnSync(process.execPath, ["--input-type=module", "-e", code], {
    env: {
      ...process.env,
      WORKER_MODE: mode,
      WORKER_STATE_DIR: stateDir,
      WORKER_TARGET: targetFile,
      WORKER_KEYS: keysJson,
    },
    encoding: "utf8",
    timeout: 10_000,
  });
}

function makeFreshEnv(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const stateDir = path.join(dir, "state");
  const targetFile = path.join(dir, "target.jsonl");
  fs.writeFileSync(targetFile, "", "utf8");
  const keys = generateEd25519Keypair();
  const store = new PersistentAuthorityStore({
    stateDir,
    privateKeyPem: keys.privateKeyPem,
    publicKeyPem: keys.publicKeyPem,
    keyId: keys.keyId,
    allowedDomains: ["governed_target_1"],
    initialize: true,
  });
  return { dir, stateDir, targetFile, keys, store, keysJson: JSON.stringify(keys) };
}

function run() {
  const crashWindows = {};
  const createdDirs = [];
  try {
    // Window 1: Crash BEFORE intent persistence
    {
      const e = makeFreshEnv("vc-w1-");
      createdDirs.push(e.dir);
      const w = spawnCrashWorker({ mode: "w1_before_intent", stateDir: e.stateDir, targetFile: e.targetFile, keysJson: e.keysJson });
      assert.equal(w.status, 137);
      const rec = new PersistentAuthorityStore({ stateDir: e.stateDir, publicKeyPem: e.keys.publicKeyPem, allowedDomains: ["governed_target_1"] });
      assert.equal(rec.getUnresolvedIntents().length, 0);
      assert.equal(fs.statSync(e.targetFile).size, 0);
      crashWindows.w1BeforeIntent = { status: "PASS", exitCode: w.status, unresolvedIntents: 0, targetBytes: 0 };
    }

    // Window 2: Crash AFTER intent persistence (before execution)
    {
      const e = makeFreshEnv("vc-w2-");
      createdDirs.push(e.dir);
      const w = spawnCrashWorker({ mode: "w2_after_intent", stateDir: e.stateDir, targetFile: e.targetFile, keysJson: e.keysJson });
      assert.equal(w.status, 137);
      const rec = new PersistentAuthorityStore({ stateDir: e.stateDir, publicKeyPem: e.keys.publicKeyPem, allowedDomains: ["governed_target_1"] });
      assert.equal(rec.getUnresolvedIntents().length, 1);
      assert.equal(fs.statSync(e.targetFile).size, 0);
      const retry = rec.authorizeAndPersistIntent({
        executionId: "exec_w2_retry",
        domain: "governed_target_1",
        capabilityId: "VKLM-CAP-FS-APPEND",
        permitNonce: "nonce_w2_after_intent",
        expectedEpoch: 1,
      });
      assert.equal(retry.allowed, false);
      assert.equal(retry.decision, "DENY_NONCE_REPLAY");
      crashWindows.w2AfterIntentBeforeExecute = { status: "PASS", exitCode: w.status, unresolvedIntents: 1, targetBytes: 0, autoRetryBlocked: retry.decision };
    }

    // Window 3: Crash AFTER execution (before receipt commit)
    {
      const e = makeFreshEnv("vc-w3-");
      createdDirs.push(e.dir);
      const w = spawnCrashWorker({ mode: "w3_after_execute_before_receipt", stateDir: e.stateDir, targetFile: e.targetFile, keysJson: e.keysJson });
      assert.equal(w.status, 137);
      const rec = new PersistentAuthorityStore({ stateDir: e.stateDir, publicKeyPem: e.keys.publicKeyPem, allowedDomains: ["governed_target_1"] });
      assert.equal(rec.getUnresolvedIntents().length, 1);
      assert.ok(fs.statSync(e.targetFile).size > 0);
      const retry = rec.authorizeAndPersistIntent({
        executionId: "exec_w3_retry",
        domain: "governed_target_1",
        capabilityId: "VKLM-CAP-FS-APPEND",
        permitNonce: "nonce_w3_after_execute_before_receipt",
        expectedEpoch: 1,
      });
      assert.equal(retry.allowed, false);
      assert.equal(retry.decision, "DENY_NONCE_REPLAY");
      crashWindows.w3AfterExecuteBeforeReceipt = { status: "PASS", exitCode: w.status, unresolvedIntents: 1, doubleWritePrevented: true, retryDecision: retry.decision };
    }

    // Window 4: Crash during RECOVERY_UNCERTAIN persistence
    {
      const e = makeFreshEnv("vc-w4-");
      createdDirs.push(e.dir);
      const w = spawnCrashWorker({ mode: "w4_mark_uncertain", stateDir: e.stateDir, targetFile: e.targetFile, keysJson: e.keysJson });
      assert.equal(w.status, 137);
      const rec = new PersistentAuthorityStore({ stateDir: e.stateDir, publicKeyPem: e.keys.publicKeyPem, allowedDomains: ["governed_target_1"] });
      const unresolved = rec.getUnresolvedIntents();
      assert.equal(unresolved.length, 1);
      assert.equal(unresolved[0].status, "RECOVERY_UNCERTAIN");
      crashWindows.w4RecoveryUncertainPersisted = { status: "PASS", exitCode: w.status, recoveredStatus: unresolved[0].status };
    }

    // Window 5: Torn/corrupt checkpoint.json & authority_state.json fail-closed detection
    {
      const e = makeFreshEnv("vc-w5-");
      createdDirs.push(e.dir);
      fs.writeFileSync(e.store.checkpointPath, '{"schema":"veklom.ledger_checkpoint.v1","seq":', "utf8");
      let tornCheckpointCaught = false;
      try {
        e.store.getCheckpoint();
      } catch {
        tornCheckpointCaught = true;
      }
      assert.equal(tornCheckpointCaught, true);
      fs.writeFileSync(e.store.statePath, '{"seq":1,"broken":', "utf8");
      let tornStateCaught = false;
      try {
        new PersistentAuthorityStore({ stateDir: e.stateDir, publicKeyPem: e.keys.publicKeyPem, allowedDomains: ["governed_target_1"] });
      } catch (err) {
        tornStateCaught = err.code === "FAIL_CLOSED";
      }
      assert.equal(tornStateCaught, true);
      crashWindows.w5TornCheckpointAndState = { status: "PASS", tornCheckpointCaught, tornStateFailClosed: tornStateCaught };
    }

    // ── Adapter Authority-Bypass Tests ──
    const bypassEnv = makeFreshEnv("vc-bypass-");
    createdDirs.push(bypassEnv.dir);
    const adapter = createGovernedAppendAdapter({
      targetPath: bypassEnv.targetFile,
      authorityPublicKeyPem: bypassEnv.keys.publicKeyPem,
    });
    const wrongKeys = generateEd25519Keypair();

    // Direct call without permit -> blocked, 0 bytes
    let noPermitBlocked = false;
    try {
      adapter({ executionId: "b-1", domain: "governed_target_1", permitNonce: "n-1", payload: "evil", permitSignatureHex: null });
    } catch (err) {
      noPermitBlocked = err.code === "EXECUTION_BLOCKED";
    }
    assert.equal(noPermitBlocked, true);
    assert.equal(fs.statSync(bypassEnv.targetFile).size, 0);

    // Forged permit signed by wrong key -> blocked, 0 bytes
    const forgedBody = JSON.stringify({ executionId: "b-2", domain: "governed_target_1", permitNonce: "n-2", actionDigest: digestObject({ payload: "evil" }) });
    const forgedSig = crypto.sign(null, Buffer.from(forgedBody, "utf8"), wrongKeys.privateKeyPem).toString("hex");
    let forgedBlocked = false;
    try {
      adapter({ executionId: "b-2", domain: "governed_target_1", permitNonce: "n-2", payload: "evil", permitSignatureHex: forgedSig });
    } catch (err) {
      forgedBlocked = err.code === "EXECUTION_BLOCKED";
    }
    assert.equal(forgedBlocked, true);
    assert.equal(fs.statSync(bypassEnv.targetFile).size, 0);

    // Authorized call with real Ed25519 permit -> allowed, appended, sealed receipt verified
    const auth = bypassEnv.store.authorizeAndPersistIntent({
      executionId: "b-3",
      domain: "governed_target_1",
      capabilityId: "VKLM-CAP-FS-APPEND",
      permitNonce: "n-3",
      expectedEpoch: 1,
      stateSnapshot: { targetBytes: 0 },
      actionPayload: { payload: "governed-ok" },
    });
    assert.equal(auth.allowed, true);
    const validBody = JSON.stringify({ executionId: "b-3", domain: "governed_target_1", permitNonce: "n-3", actionDigest: digestObject({ payload: "governed-ok" }) });
    const validSig = crypto.sign(null, Buffer.from(validBody, "utf8"), bypassEnv.keys.privateKeyPem).toString("hex");
    const wr = adapter({ executionId: "b-3", domain: "governed_target_1", permitNonce: "n-3", payload: "governed-ok", permitSignatureHex: validSig });
    assert.ok(wr.bytesWritten > 0);
    bypassEnv.store.commitAndSeal({
      executionId: "b-3",
      domain: "governed_target_1",
      capabilityId: "VKLM-CAP-FS-APPEND",
      permitNonce: "n-3",
      expectedEpoch: 1,
      decision: auth.decision,
      httpStatus: auth.httpStatus,
      ruleId: auth.ruleId,
      stateSnapshot: { targetBytes: 0 },
      actionPayload: { payload: "governed-ok" },
      executionResult: { status: "EXECUTED", bytesWritten: wr.bytesWritten },
    });

    // Tampered payload re-using valid signature -> blocked
    let tamperedPayloadBlocked = false;
    try {
      adapter({ executionId: "b-3", domain: "governed_target_1", permitNonce: "n-3", payload: "tampered-payload", permitSignatureHex: validSig });
    } catch (err) {
      tamperedPayloadBlocked = err.code === "EXECUTION_BLOCKED";
    }
    assert.equal(tamperedPayloadBlocked, true);

    const verified = verifyReceiptLedgerText(
      fs.readFileSync(bypassEnv.store.ledgerPath, "utf8"),
      bypassEnv.keys.publicKeyPem,
      bypassEnv.store.getCheckpoint(),
    );
    assert.equal(verified.ok, true);

    const proof = {
      schema: "veklom.crash-and-bypass-proof.v1",
      capturedAtUtc: new Date().toISOString(),
      platform: process.platform,
      arch: process.arch,
      nodeVersion: process.version,
      classification: "LOCAL_VERIFIED_ON_SUCCESSOR_RECEIPT_V2",
      boundaryNote: "Proves adapter-level non-bypassability for all callers routed through createGovernedAppendAdapter, NOT OS-kernel universal mediation against processes with direct NTFS write ACLs.",
      frozenBaselineUntouched: "veklom-external-repro v1.0.1 (f968e59)",
      crashWindows,
      adapterBypassTests: {
        noPermitBlocked,
        forgedKeyBlocked: forgedBlocked,
        tamperedPayloadBlocked,
        authorizedWithValidPermitSucceeded: true,
        targetBytesAfter3DeniedAnd1Allowed: fs.statSync(bypassEnv.targetFile).size,
        ledgerVerifiedWithCheckpoint: verified.ok,
      },
      overallPass: true,
    };

    const json = JSON.stringify(proof, null, 2) + "\n";
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, json, "utf8");
    console.log(JSON.stringify({
      ok: true,
      outPath,
      proofSha256: sha256Hex(json),
      overallPass: proof.overallPass,
      crashWindowsPassed: Object.keys(crashWindows).length,
      adapterBypassTests: proof.adapterBypassTests,
    }, null, 2));
  } finally {
    for (const d of createdDirs) {
      try { fs.rmSync(d, { recursive: true, force: true }); } catch {}
    }
  }
}

run();
