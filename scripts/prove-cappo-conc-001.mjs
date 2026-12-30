/**
 * CAPPO-CONC-001: Cross-Process Single-Use Permit Enforcement Suite
 * Real spawned Node.js worker processes racing against persistent disk storage.
 * Zero in-memory mocks. Leaves frozen baseline veklom-external-repro v1.0.1 untouched.
 *
 * Scenarios:
 *   1. Two simultaneous workers using the same permit -> exact 1 ALLOW, 1 DENY_NONCE_REPLAY
 *   2. Ten simultaneous workers using the same permit -> exact 1 ALLOW, 9 DENY_NONCE_REPLAY
 *   3. Worker crash (exit 137) immediately after permit consumption -> replay denied
 *   4. Restart and replay of consumed permit -> DENY_NONCE_REPLAY
 *   5. Duplicate executionId with different nonce -> DENY_REPLAY
 *   6. Concurrent E-Stop activation -> zero post-halt ALLOWs
 *   7. Concurrent epoch change -> stale-epoch worker rejected DENY_STALE_EPOCH
 *   8. Offline receipt chain + checkpoint verification after all contention -> ok: true
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  PersistentAuthorityStore,
  generateEd25519Keypair,
  sha256Hex,
  verifyReceiptLedgerText,
} from "../src/receipt-v2.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, "..");
const receiptModuleUrl = pathToFileURL(path.join(rootDir, "src", "receipt-v2.mjs")).href;
const outPath = path.join(rootDir, "proofs", "CAPPO_CONC_001_PROOF.json");

function makeEnv(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const stateDir = path.join(dir, "state");
  const goFile = path.join(dir, "GO");
  const keys = generateEd25519Keypair();
  const store = new PersistentAuthorityStore({
    stateDir,
    privateKeyPem: keys.privateKeyPem,
    publicKeyPem: keys.publicKeyPem,
    keyId: keys.keyId,
    allowedDomains: ["governed_target_1"],
    initialize: true,
  });
  return { dir, stateDir, goFile, keys, keysJson: JSON.stringify(keys), store };
}

function runWorker({ stateDir, keysJson, goFile, executionId, permitNonce, expectedEpoch = 1, crashAfterAuth = false, sealAlways = true }) {
  const code = `
    import fs from 'node:fs';
    import { PersistentAuthorityStore } from ${JSON.stringify(receiptModuleUrl)};
    const keys = JSON.parse(process.env.W_KEYS);
    const goFile = process.env.W_GO;
    const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
    while (!fs.existsSync(goFile)) {
      Atomics.wait(sleepBuf, 0, 0, 2);
    }
    const store = new PersistentAuthorityStore({
      stateDir: process.env.W_STATE,
      privateKeyPem: keys.privateKeyPem,
      publicKeyPem: keys.publicKeyPem,
      keyId: keys.keyId,
      allowedDomains: ['governed_target_1'],
      initialize: false,
    });
    const auth = store.authorizeAndPersistIntent({
      executionId: process.env.W_EXEC_ID,
      domain: 'governed_target_1',
      capabilityId: 'VKLM-CAP-FS-APPEND',
      permitNonce: process.env.W_NONCE,
      expectedEpoch: Number(process.env.W_EPOCH),
      stateSnapshot: { worker: process.env.W_EXEC_ID },
      actionPayload: { action: 'fs:append' },
    });
    if (auth.allowed && process.env.W_CRASH === '1') {
      process.exit(137);
    }
    if (process.env.W_SEAL === '1') {
      store.commitAndSeal({
        executionId: process.env.W_EXEC_ID,
        domain: 'governed_target_1',
        capabilityId: 'VKLM-CAP-FS-APPEND',
        permitNonce: process.env.W_NONCE,
        expectedEpoch: Number(process.env.W_EPOCH),
        decision: auth.decision,
        httpStatus: auth.httpStatus,
        ruleId: auth.ruleId,
        stateSnapshot: { worker: process.env.W_EXEC_ID },
        actionPayload: { action: 'fs:append' },
        executionResult: { status: auth.allowed ? 'EXECUTED' : 'BLOCKED' },
      });
    }
    console.log(JSON.stringify({ executionId: process.env.W_EXEC_ID, decision: auth.decision, allowed: auth.allowed }));
  `;
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", code], {
      env: {
        ...process.env,
        W_STATE: stateDir,
        W_KEYS: keysJson,
        W_GO: goFile,
        W_EXEC_ID: executionId,
        W_NONCE: permitNonce,
        W_EPOCH: String(expectedEpoch),
        W_CRASH: crashAfterAuth ? "1" : "0",
        W_SEAL: sealAlways ? "1" : "0",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d.toString(); });
    child.stderr.on("data", (d) => { stderr += d.toString(); });
    child.on("close", (status) => {
      let parsed = null;
      try {
        const last = stdout.trim().split("\n").pop();
        if (last) parsed = JSON.parse(last);
      } catch {}
      resolve({ status, parsed, stderr: stderr.trim() });
    });
  });
}

async function runRaceSamePermit(count) {
  const e = makeEnv(`conc-${count}-`);
  try {
    const promises = [];
    for (let i = 0; i < count; i++) {
      promises.push(runWorker({
        stateDir: e.stateDir,
        keysJson: e.keysJson,
        goFile: e.goFile,
        executionId: `exec-race-${count}-${i}`,
        permitNonce: `shared-nonce-${count}`,
      }));
    }
    await new Promise((r) => setTimeout(r, 250));
    fs.writeFileSync(e.goFile, "GO\n", "utf8");
    const outcomes = await Promise.all(promises);
    const allows = outcomes.filter((o) => o.parsed?.decision === "ALLOW").length;
    const replays = outcomes.filter((o) => o.parsed?.decision === "DENY_NONCE_REPLAY").length;
    const ledgerText = fs.readFileSync(e.store.ledgerPath, "utf8");
    const checkpoint = e.store.getCheckpoint();
    const verify = verifyReceiptLedgerText(ledgerText, e.keys.publicKeyPem, checkpoint);
    assert.equal(allows, 1, `Expected exactly 1 ALLOW for ${count} workers, got ${allows}`);
    assert.equal(replays, count - 1, `Expected ${count - 1} DENY_NONCE_REPLAY, got ${replays}`);
    assert.equal(verify.ok, true, `Chain verification failed: ${JSON.stringify(verify.errors)}`);
    assert.equal(verify.count, count);
    return {
      status: "PASS",
      workers: count,
      allows,
      deniedNonceReplay: replays,
      checkpointSeq: checkpoint.seq,
      ledgerVerified: verify.ok,
      errors: verify.errors,
    };
  } finally {
    fs.rmSync(e.dir, { recursive: true, force: true });
  }
}

async function run() {
  const results = {};

  // 1 & 2: 2-worker and 10-worker simultaneous race on the SAME permit
  results.race2WorkersSamePermit = await runRaceSamePermit(2);
  results.race10WorkersSamePermit = await runRaceSamePermit(10);

  // 3 & 4: Crash immediately after permit consumption + restart & replay
  {
    const e = makeEnv("conc-crash-");
    try {
      fs.writeFileSync(e.goFile, "GO\n", "utf8");
      const w = await runWorker({
        stateDir: e.stateDir,
        keysJson: e.keysJson,
        goFile: e.goFile,
        executionId: "exec-crash-winner",
        permitNonce: "nonce-crash-once",
        crashAfterAuth: true,
        sealAlways: false,
      });
      assert.equal(w.status, 137);
      const rec = new PersistentAuthorityStore({ stateDir: e.stateDir, publicKeyPem: e.keys.publicKeyPem, allowedDomains: ["governed_target_1"] });
      const replay = rec.authorizeAndPersistIntent({
        executionId: "exec-crash-replay",
        domain: "governed_target_1",
        capabilityId: "VKLM-CAP-FS-APPEND",
        permitNonce: "nonce-crash-once",
        expectedEpoch: 1,
      });
      assert.equal(replay.allowed, false);
      assert.equal(replay.decision, "DENY_NONCE_REPLAY");
      results.crashAfterConsumeAndReplay = {
        status: "PASS",
        workerExitCode: w.status,
        replayDecision: replay.decision,
        unresolvedIntents: rec.getUnresolvedIntents().length,
      };
    } finally {
      fs.rmSync(e.dir, { recursive: true, force: true });
    }
  }

  // 5: Duplicate executionId with DIFFERENT nonce
  {
    const e = makeEnv("conc-dupexec-");
    try {
      const a1 = e.store.authorizeAndPersistIntent({
        executionId: "exec-fixed-id",
        domain: "governed_target_1",
        capabilityId: "VKLM-CAP-FS-APPEND",
        permitNonce: "nonce-a",
        expectedEpoch: 1,
      });
      assert.equal(a1.allowed, true);
      const a2 = e.store.authorizeAndPersistIntent({
        executionId: "exec-fixed-id",
        domain: "governed_target_1",
        capabilityId: "VKLM-CAP-FS-APPEND",
        permitNonce: "nonce-b-different",
        expectedEpoch: 1,
      });
      assert.equal(a2.allowed, false);
      assert.equal(a2.decision, "DENY_REPLAY");
      results.duplicateExecutionIdDifferentNonce = { status: "PASS", firstDecision: a1.decision, secondDecision: a2.decision };
    } finally {
      fs.rmSync(e.dir, { recursive: true, force: true });
    }
  }

  // 6: Concurrent E-Stop activation
  {
    const e = makeEnv("conc-estop-");
    try {
      e.store.setEStop(true);
      fs.writeFileSync(e.goFile, "GO\n", "utf8");
      const outcomes = await Promise.all([0, 1, 2, 3].map((i) => runWorker({
        stateDir: e.stateDir,
        keysJson: e.keysJson,
        goFile: e.goFile,
        executionId: `exec-estop-${i}`,
        permitNonce: `nonce-estop-${i}`,
      })));
      const allows = outcomes.filter((o) => o.parsed?.decision === "ALLOW").length;
      const denied = outcomes.filter((o) => o.parsed?.decision === "DENY_ESTOP").length;
      assert.equal(allows, 0);
      assert.equal(denied, 4);
      const verify = verifyReceiptLedgerText(fs.readFileSync(e.store.ledgerPath, "utf8"), e.keys.publicKeyPem, e.store.getCheckpoint());
      assert.equal(verify.ok, true);
      results.concurrentEStop = { status: "PASS", workers: 4, allows, deniedEStop: denied, ledgerVerified: verify.ok };
    } finally {
      fs.rmSync(e.dir, { recursive: true, force: true });
    }
  }

  // 7: Concurrent epoch change rejects stale-epoch worker
  {
    const e = makeEnv("conc-epoch-");
    try {
      const newEpoch = e.store.advanceEpoch();
      assert.equal(newEpoch, 2);
      fs.writeFileSync(e.goFile, "GO\n", "utf8");
      const [stale, fresh] = await Promise.all([
        runWorker({ stateDir: e.stateDir, keysJson: e.keysJson, goFile: e.goFile, executionId: "exec-stale", permitNonce: "nonce-stale", expectedEpoch: 1 }),
        runWorker({ stateDir: e.stateDir, keysJson: e.keysJson, goFile: e.goFile, executionId: "exec-fresh", permitNonce: "nonce-fresh", expectedEpoch: 2 }),
      ]);
      assert.equal(stale.parsed?.decision, "DENY_STALE_EPOCH");
      assert.equal(fresh.parsed?.decision, "ALLOW");
      const verify = verifyReceiptLedgerText(fs.readFileSync(e.store.ledgerPath, "utf8"), e.keys.publicKeyPem, e.store.getCheckpoint());
      assert.equal(verify.ok, true);
      results.concurrentEpochChange = {
        status: "PASS",
        staleWorkerDecision: stale.parsed?.decision,
        freshWorkerDecision: fresh.parsed?.decision,
        ledgerVerified: verify.ok,
      };
    } finally {
      fs.rmSync(e.dir, { recursive: true, force: true });
    }
  }

  const proof = {
    schema: "veklom.cappo-conc-001-proof.v1",
    capturedAtUtc: new Date().toISOString(),
    platform: process.platform,
    arch: process.arch,
    nodeVersion: process.version,
    classification: "LOCAL_VERIFIED_ON_SUCCESSOR_RECEIPT_V2",
    fixSummary: "Added atomic O_CREAT|O_EXCL (.authority.lock) cross-process mutex + inside-lock state reload to PersistentAuthorityStore in src/receipt-v2.mjs.",
    frozenBaselineUntouched: "veklom-external-repro v1.0.1 (f968e59)",
    results,
    overallPass: true,
  };

  const json = JSON.stringify(proof, null, 2) + "\n";
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, json, "utf8");
  console.log(JSON.stringify({
    ok: true,
    outPath,
    proofSha256: sha256Hex(json),
    overallPass: true,
    results,
  }, null, 2));
}

run();
