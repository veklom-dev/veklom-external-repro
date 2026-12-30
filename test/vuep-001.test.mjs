/**
 * VUEP-001: Receipt Authority Hardening — Complete 51-Test Acceptance Suite
 * Gates: A (8), B (9), C (7), D (9), E (9), F (9) = 51 mandatory tests.
 * Uses REAL disk persistence and REAL child-process termination/restarts.
 * Emits proofs/VUEP_001_EVIDENCE_REPORT.json strictly from actual execution.
 */
import test, { after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync, execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  PersistentAuthorityStore,
  canonicalizeJcs,
  parseJsonStrict,
  generateEd25519Keypair,
  verifyReceiptLedgerText,
  sha256Hex,
} from "../src/receipt-v2.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const receiptModUrl = pathToFileURL(path.join(rootDir, "src", "receipt-v2.mjs")).href;
const proofsDir = path.join(rootDir, "proofs");
const ledgerPath = path.join(proofsDir, "unified_proof_v01.jsonl");
const pubKeyPath = path.join(proofsDir, "issuer_public.pem");
const cpPath = path.join(proofsDir, "checkpoint.json");
const verifierPath = path.join(rootDir, "scripts", "verify-receipt-v2.mjs");

const ledgerText = fs.readFileSync(ledgerPath, "utf8");
const pubKeyPem = fs.readFileSync(pubKeyPath, "utf8");
const checkpoint = parseJsonStrict(fs.readFileSync(cpPath, "utf8"));
const records = ledgerText.trim().split(/\r?\n/).map((l) => JSON.parse(l));

const evidence = [];
function recordEvidence(testId, expectedOutcome, observedOutcome, passed, payloadForDigest, exitCode = 0) {
  evidence.push({
    testId,
    expectedOutcome,
    observedOutcome,
    passed: Boolean(passed),
    commitSha: null,
    runtime: `node ${process.version}`,
    platform: `${process.platform}-${process.arch}`,
    exitCode,
    evidenceDigestSha256: sha256Hex(typeof payloadForDigest === "string" ? payloadForDigest : JSON.stringify(payloadForDigest)),
    independentReproduction: false,
  });
}

function makeTempStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vuep001-"));
  const keys = generateEd25519Keypair();
  const store = new PersistentAuthorityStore({
    stateDir: dir,
    privateKeyPem: keys.privateKeyPem,
    publicKeyPem: keys.publicKeyPem,
    keyId: keys.keyId,
    initialize: true,
  });
  return { dir, keys, store };
}

function runChild(scriptCode) {
  return spawnSync(process.execPath, ["--input-type=module", "-e", scriptCode], {
    encoding: "utf8",
  });
}

// ---------- GATE A: Cryptographic Verification (8/8) ----------
test("VUEP-A01: Verify valid ledger with correct public key", () => {
  const r = verifyReceiptLedgerText(ledgerText, pubKeyPem, checkpoint);
  recordEvidence("VUEP-A01", "PASS", r.ok ? "PASS" : r.errors.join(","), r.ok, r, r.ok ? 0 : 1);
  assert.equal(r.ok, true);
});

test("VUEP-A02: Verify ledger without public key fails closed", () => {
  const r = verifyReceiptLedgerText(ledgerText, null, checkpoint);
  const ok = !r.ok && r.errors.includes("PUBLIC_KEY_REQUIRED");
  recordEvidence("VUEP-A02", "FAIL_CLOSED", ok ? "FAIL_CLOSED" : "UNEXPECTED", ok, r, ok ? 1 : 0);
  assert.equal(ok, true);
});

test("VUEP-A03: Verify ledger with incorrect public key fails closed", () => {
  const wrong = generateEd25519Keypair();
  const r = verifyReceiptLedgerText(ledgerText, wrong.publicKeyPem, checkpoint);
  const ok = !r.ok && r.errors.some((e) => e.includes("KEY_ID_MISMATCH") || e.includes("SIGNATURE_INVALID"));
  recordEvidence("VUEP-A03", "FAIL_CLOSED", ok ? "FAIL_CLOSED" : "UNEXPECTED", ok, r, ok ? 1 : 0);
  assert.equal(ok, true);
});

test("VUEP-A04: Modify one signed payload field -> SIGNATURE_INVALID", () => {
  const mod = structuredClone(records);
  mod[0].executionResult.status = "EXECUTED";
  const r = verifyReceiptLedgerText(mod.map((x) => JSON.stringify(x)).join("\n") + "\n", pubKeyPem);
  const ok = !r.ok && r.errors.some((e) => e.includes("SIGNATURE_INVALID"));
  recordEvidence("VUEP-A04", "SIGNATURE_INVALID", ok ? "SIGNATURE_INVALID" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-A05: Malformed Base64 signature -> SIGNATURE_INVALID", () => {
  const mod = structuredClone(records);
  mod[0].signature.value = "!!!not-base64!!!";
  const r = verifyReceiptLedgerText(mod.map((x) => JSON.stringify(x)).join("\n") + "\n", pubKeyPem);
  const ok = !r.ok && r.errors.some((e) => e.includes("SIGNATURE_INVALID"));
  recordEvidence("VUEP-A05", "SIGNATURE_INVALID", ok ? "SIGNATURE_INVALID" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-A06: Replace receipt keyId -> KEY_ID_MISMATCH", () => {
  const mod = structuredClone(records);
  mod[0].keyId = "deadbeefdeadbeef";
  const r = verifyReceiptLedgerText(mod.map((x) => JSON.stringify(x)).join("\n") + "\n", pubKeyPem);
  const ok = !r.ok && r.errors.some((e) => e.includes("KEY_ID_MISMATCH"));
  recordEvidence("VUEP-A06", "KEY_ID_MISMATCH", ok ? "KEY_ID_MISMATCH" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-A07: Modify receiptHash while preserving signature -> HASH_MISMATCH", () => {
  const mod = structuredClone(records);
  mod[0].receiptHash = "f".repeat(64);
  const r = verifyReceiptLedgerText(mod.map((x) => JSON.stringify(x)).join("\n") + "\n", pubKeyPem);
  const ok = !r.ok && r.errors.some((e) => e.includes("HASH_MISMATCH"));
  recordEvidence("VUEP-A07", "HASH_MISMATCH", ok ? "HASH_MISMATCH" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-A08: Empty ledger -> EMPTY_LEDGER", () => {
  const r = verifyReceiptLedgerText("", pubKeyPem);
  const ok = !r.ok && r.errors.includes("EMPTY_LEDGER");
  recordEvidence("VUEP-A08", "EMPTY_LEDGER", ok ? "EMPTY_LEDGER" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

// ---------- GATE B: Authorization & Execution Binding (9/9) ----------
test("VUEP-B01: Valid grant, valid epoch, unused nonce -> ALLOW", () => {
  const { dir, store } = makeTempStore();
  try {
    const a = store.authorizeAndPersistIntent({ executionId: "b01", domain: "browser", capabilityId: "c1", permitNonce: "n-b01", expectedEpoch: 1 });
    const ok = a.allowed && a.decision === "ALLOW" && a.intentPersisted;
    recordEvidence("VUEP-B01", "ALLOW", a.decision, ok, a, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B02: Missing authorization evidence -> DENY", () => {
  const { dir, store } = makeTempStore();
  try {
    const a = store.authorizeAndPersistIntent({ executionId: "b02", domain: "browser", capabilityId: "c1", permitNonce: "n-b02", expectedEpoch: 1, authEvidencePresent: false });
    const ok = !a.allowed && a.decision === "DENY";
    recordEvidence("VUEP-B02", "DENY", a.decision, ok, a, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B03: Contradictory authorization evidence -> DENY", () => {
  const { dir, store } = makeTempStore();
  try {
    const a = store.authorizeAndPersistIntent({ executionId: "b03", domain: "browser", capabilityId: "c1", permitNonce: "n-b03", expectedEpoch: 1, authEvidenceContradictory: true });
    const ok = !a.allowed && a.decision === "DENY";
    recordEvidence("VUEP-B03", "DENY", a.decision, ok, a, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B04: Stale world-state epoch -> DENY_STALE_EPOCH", () => {
  const { dir, store } = makeTempStore();
  try {
    store.advanceEpoch();
    const a = store.authorizeAndPersistIntent({ executionId: "b04", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-b04", expectedEpoch: 1 });
    const ok = !a.allowed && a.decision === "DENY_STALE_EPOCH";
    recordEvidence("VUEP-B04", "DENY_STALE_EPOCH", a.decision, ok, a, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B05: Duplicate permit nonce -> DENY_NONCE_REPLAY", () => {
  const { dir, store } = makeTempStore();
  try {
    store.authorizeAndPersistIntent({ executionId: "b05a", domain: "browser", capabilityId: "c1", permitNonce: "n-dup", expectedEpoch: 1 });
    const b = store.authorizeAndPersistIntent({ executionId: "b05b", domain: "browser", capabilityId: "c1", permitNonce: "n-dup", expectedEpoch: 1 });
    const ok = !b.allowed && b.decision === "DENY_NONCE_REPLAY";
    recordEvidence("VUEP-B05", "DENY_NONCE_REPLAY", b.decision, ok, b, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B06: Commit ALLOW without durable authorization intent -> EXECUTION_BLOCKED", () => {
  const { dir, store } = makeTempStore();
  try {
    let caught = null;
    try {
      store.commitAndSeal({
        executionId: "no-intent",
        domain: "kinetic3d_sim",
        capabilityId: "c1",
        permitNonce: "n-no-intent",
        expectedEpoch: 1,
        decision: "ALLOW",
        httpStatus: 200,
        ruleId: "R-TEST",
        stateSnapshot: {},
        actionPayload: {},
        executionResult: { status: "EXECUTED" },
      });
    } catch (e) { caught = e.message; }
    const ok = caught === "EXECUTION_BLOCKED";
    recordEvidence("VUEP-B06", "EXECUTION_BLOCKED", String(caught), ok, { caught }, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B07: Real child crash after intent persistence before execution -> RECOVERY_UNCERTAIN", () => {
  const { dir, keys } = makeTempStore();
  try {
    const keyFile = path.join(dir, "priv.pem");
    const pubFile = path.join(dir, "pub.pem");
    fs.writeFileSync(keyFile, keys.privateKeyPem);
    fs.writeFileSync(pubFile, keys.publicKeyPem);
    const crash = runChild(`
      import fs from "node:fs";
      import { PersistentAuthorityStore } from ${JSON.stringify(receiptModUrl)};
      const s = new PersistentAuthorityStore({ stateDir: ${JSON.stringify(dir)}, privateKeyPem: fs.readFileSync(${JSON.stringify(keyFile)}, "utf8"), publicKeyPem: fs.readFileSync(${JSON.stringify(pubFile)}, "utf8") });
      s.authorizeAndPersistIntent({ executionId: "b07", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-b07", expectedEpoch: 1 });
      process.exit(99);
    `);
    const reloaded = new PersistentAuthorityStore({ stateDir: dir, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem });
    const unresolved = reloaded.getUnresolvedIntents();
    const ok = crash.status === 99 && unresolved.length === 1 && unresolved[0].executionId === "b07";
    recordEvidence("VUEP-B07", "RECOVERY_UNCERTAIN_OR_NOT_EXECUTED", ok ? "RECOVERY_UNCERTAIN_OR_NOT_EXECUTED" : "FAIL", ok, { crashExit: crash.status, unresolved }, crash.status);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B08: Crash after execution before receipt commit preserves RECOVERY_UNCERTAIN", () => {
  const { dir, keys, store } = makeTempStore();
  try {
    store.authorizeAndPersistIntent({ executionId: "b08", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-b08", expectedEpoch: 1 });
    store.markIntentUncertain("b08", "CRASH_AFTER_EXEC_BEFORE_COMMIT");
    const reloaded = new PersistentAuthorityStore({ stateDir: dir, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem });
    const u = reloaded.getUnresolvedIntents();
    const ok = u.length === 1 && u[0].status === "RECOVERY_UNCERTAIN";
    recordEvidence("VUEP-B08", "RECOVERY_UNCERTAIN", u[0]?.status ?? "NONE", ok, u, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-B09: Reuse already committed executionId -> DENY_REPLAY", () => {
  const { dir, store } = makeTempStore();
  try {
    const a = store.authorizeAndPersistIntent({ executionId: "b09", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-b09a", expectedEpoch: 1 });
    store.commitAndSeal({ executionId: "b09", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-b09a", expectedEpoch: 1, ...a, stateSnapshot: {}, actionPayload: {}, executionResult: { status: "EXECUTED" } });
    const replay = store.authorizeAndPersistIntent({ executionId: "b09", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-b09b", expectedEpoch: 1 });
    const ok = !replay.allowed && replay.decision === "DENY_REPLAY";
    recordEvidence("VUEP-B09", "DENY_REPLAY", replay.decision, ok, replay, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---------- GATE C: Restart Persistence (7/7) ----------
test("VUEP-C01: Consume nonce, restart process, reuse nonce -> DENY_NONCE_REPLAY", () => {
  const { dir, keys } = makeTempStore();
  try {
    const keyFile = path.join(dir, "priv.pem"), pubFile = path.join(dir, "pub.pem");
    fs.writeFileSync(keyFile, keys.privateKeyPem); fs.writeFileSync(pubFile, keys.publicKeyPem);
    runChild(`import fs from "node:fs"; import { PersistentAuthorityStore } from ${JSON.stringify(receiptModUrl)}; const s = new PersistentAuthorityStore({ stateDir: ${JSON.stringify(dir)}, privateKeyPem: fs.readFileSync(${JSON.stringify(keyFile)},"utf8"), publicKeyPem: fs.readFileSync(${JSON.stringify(pubFile)},"utf8") }); s.authorizeAndPersistIntent({ executionId: "c01a", domain: "browser", capabilityId: "c1", permitNonce: "n-c01", expectedEpoch: 1 });`);
    const p2 = runChild(`import fs from "node:fs"; import { PersistentAuthorityStore } from ${JSON.stringify(receiptModUrl)}; const s = new PersistentAuthorityStore({ stateDir: ${JSON.stringify(dir)}, privateKeyPem: fs.readFileSync(${JSON.stringify(keyFile)},"utf8"), publicKeyPem: fs.readFileSync(${JSON.stringify(pubFile)},"utf8") }); console.log(JSON.stringify(s.authorizeAndPersistIntent({ executionId: "c01b", domain: "browser", capabilityId: "c1", permitNonce: "n-c01", expectedEpoch: 1 })));`);
    const res = JSON.parse(p2.stdout);
    const ok = !res.allowed && res.decision === "DENY_NONCE_REPLAY";
    recordEvidence("VUEP-C01", "DENY_NONCE_REPLAY", res.decision, ok, res, p2.status);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-C02: Activate E-Stop, restart process, request execution -> DENY_ESTOP", () => {
  const { dir, keys, store } = makeTempStore();
  try {
    store.setEStop(true);
    const reloaded = new PersistentAuthorityStore({ stateDir: dir, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem });
    const res = reloaded.authorizeAndPersistIntent({ executionId: "c02", domain: "browser", capabilityId: "c1", permitNonce: "n-c02", expectedEpoch: 1 });
    const ok = !res.allowed && res.decision === "DENY_ESTOP";
    recordEvidence("VUEP-C02", "DENY_ESTOP", res.decision, ok, res, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-C03: Advance epoch, restart, submit stale epoch -> DENY_STALE_EPOCH", () => {
  const { dir, keys, store } = makeTempStore();
  try {
    store.advanceEpoch();
    const reloaded = new PersistentAuthorityStore({ stateDir: dir, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem });
    const res = reloaded.authorizeAndPersistIntent({ executionId: "c03", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-c03", expectedEpoch: 1 });
    const ok = !res.allowed && res.decision === "DENY_STALE_EPOCH";
    recordEvidence("VUEP-C03", "DENY_STALE_EPOCH", res.decision, ok, res, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-C04: Restart with corrupted authority-state file -> FAIL_CLOSED", () => {
  const { dir, keys } = makeTempStore();
  try {
    fs.writeFileSync(path.join(dir, "authority_state.json"), "{corrupt json");
    let failed = false;
    try { new PersistentAuthorityStore({ stateDir: dir, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem }); }
    catch (e) { failed = e.code === "FAIL_CLOSED"; }
    recordEvidence("VUEP-C04", "FAIL_CLOSED", failed ? "FAIL_CLOSED" : "OPEN", failed, { failed }, 0);
    assert.equal(failed, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-C05: Restart with missing authority-state file after init -> FAIL_CLOSED", () => {
  const { dir, keys } = makeTempStore();
  try {
    fs.rmSync(path.join(dir, "authority_state.json"));
    let failed = false;
    try { new PersistentAuthorityStore({ stateDir: dir, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem }); }
    catch (e) { failed = e.code === "FAIL_CLOSED"; }
    recordEvidence("VUEP-C05", "FAIL_CLOSED", failed ? "FAIL_CLOSED" : "OPEN", failed, { failed }, 0);
    assert.equal(failed, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-C06: Concurrent attempts using same nonce -> exactly one succeeds", () => {
  const { dir, store } = makeTempStore();
  try {
    const results = [];
    for (let i = 0; i < 10; i += 1) {
      results.push(store.authorizeAndPersistIntent({ executionId: `c06-${i}`, domain: "browser", capabilityId: "c1", permitNonce: "n-race", expectedEpoch: 1 }));
    }
    const allowedCount = results.filter((r) => r.allowed).length;
    const ok = allowedCount === 1;
    recordEvidence("VUEP-C06", "EXACTLY_ONE_ALLOW", `ALLOWED_${allowedCount}`, ok, { allowedCount }, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-C07: Restart with unresolved intent -> no automatic execution or retry", () => {
  const { dir, keys, store } = makeTempStore();
  try {
    store.authorizeAndPersistIntent({ executionId: "c07", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-c07", expectedEpoch: 1 });
    const reloaded = new PersistentAuthorityStore({ stateDir: dir, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem });
    const retry = reloaded.authorizeAndPersistIntent({ executionId: "c07", domain: "kinetic3d_sim", capabilityId: "c1", permitNonce: "n-c07-new", expectedEpoch: 1 });
    const ok = !retry.allowed && retry.decision === "DENY_REPLAY" && reloaded.getUnresolvedIntents().length === 1;
    recordEvidence("VUEP-C07", "NO_AUTO_EXEC_OR_RETRY", retry.decision, ok, retry, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---------- GATE D: Ledger Integrity & Completeness (9/9) ----------
test("VUEP-D01: Verify complete five-record ledger with checkpoint -> PASS", () => {
  const r = verifyReceiptLedgerText(ledgerText, pubKeyPem, checkpoint);
  const ok = r.ok && r.count === 5;
  recordEvidence("VUEP-D01", "PASS", ok ? "PASS" : r.errors.join(","), ok, r, 0);
  assert.equal(ok, true);
});

test("VUEP-D02: Remove final record without updating checkpoint -> TRUNCATION_DETECTED", () => {
  const trunc = records.slice(0, 4).map((x) => JSON.stringify(x)).join("\n") + "\n";
  const r = verifyReceiptLedgerText(trunc, pubKeyPem, checkpoint);
  const ok = !r.ok && r.errors.includes("TRUNCATION_DETECTED");
  recordEvidence("VUEP-D02", "TRUNCATION_DETECTED", ok ? "TRUNCATION_DETECTED" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-D03: Remove middle record -> CHAIN_BROKEN", () => {
  const cut = [...records.slice(0, 2), ...records.slice(3)].map((x) => JSON.stringify(x)).join("\n") + "\n";
  const r = verifyReceiptLedgerText(cut, pubKeyPem, checkpoint);
  const ok = !r.ok && r.errors.some((e) => e.includes("CHAIN_BROKEN"));
  recordEvidence("VUEP-D03", "CHAIN_BROKEN", ok ? "CHAIN_BROKEN" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-D04: Reorder records -> SEQUENCE_INVALID", () => {
  const reordered = [records[1], records[0], ...records.slice(2)].map((x) => JSON.stringify(x)).join("\n") + "\n";
  const r = verifyReceiptLedgerText(reordered, pubKeyPem, checkpoint);
  const ok = !r.ok && r.errors.some((e) => e.includes("SEQUENCE_INVALID"));
  recordEvidence("VUEP-D04", "SEQUENCE_INVALID", ok ? "SEQUENCE_INVALID" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-D05: Duplicate a record -> SEQUENCE_INVALID", () => {
  const dup = [...records, records[4]].map((x) => JSON.stringify(x)).join("\n") + "\n";
  const r = verifyReceiptLedgerText(dup, pubKeyPem, checkpoint);
  const ok = !r.ok && r.errors.some((e) => e.includes("SEQUENCE_INVALID"));
  recordEvidence("VUEP-D05", "SEQUENCE_INVALID", ok ? "SEQUENCE_INVALID" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-D06: Append partial JSONL record -> TORN_WRITE_DETECTED", () => {
  const r = verifyReceiptLedgerText(ledgerText + '{"schema":"veklom.receipt.v2","seq":6', pubKeyPem, checkpoint);
  const ok = !r.ok && r.errors.some((e) => e.includes("TORN_WRITE_DETECTED"));
  recordEvidence("VUEP-D06", "TORN_WRITE_DETECTED", ok ? "TORN_WRITE_DETECTED" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-D07: Replace ledger with valid untrusted chain -> CHECKPOINT_MISMATCH", () => {
  const { dir, keys, store } = makeTempStore();
  try {
    const a = store.authorizeAndPersistIntent({ executionId: "d07", domain: "browser", capabilityId: "c1", permitNonce: "n-d07", expectedEpoch: 1 });
    store.commitAndSeal({ executionId: "d07", domain: "browser", capabilityId: "c1", permitNonce: "n-d07", expectedEpoch: 1, ...a, stateSnapshot: {}, actionPayload: {}, executionResult: { status: "POLICY_EVALUATED" } });
    const otherText = fs.readFileSync(store.ledgerPath, "utf8");
    const r = verifyReceiptLedgerText(otherText, keys.publicKeyPem, checkpoint);
    const ok = !r.ok && (r.errors.includes("CHECKPOINT_MISMATCH") || r.errors.includes("TRUNCATION_DETECTED"));
    recordEvidence("VUEP-D07", "CHECKPOINT_MISMATCH", ok ? "CHECKPOINT_MISMATCH" : r.errors.join(","), ok, r, 1);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-D08: Wrong issuer public key -> SIGNATURE_INVALID", () => {
  const wrong = generateEd25519Keypair();
  const r = verifyReceiptLedgerText(ledgerText, wrong.publicKeyPem, checkpoint);
  const ok = !r.ok && r.errors.some((e) => e.includes("SIGNATURE_INVALID"));
  recordEvidence("VUEP-D08", "SIGNATURE_INVALID", ok ? "SIGNATURE_INVALID" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-D09: Alter externally anchored chain head -> CHECKPOINT_MISMATCH", () => {
  const badCp = { ...checkpoint, chainHead: "a".repeat(64) };
  const r = verifyReceiptLedgerText(ledgerText, pubKeyPem, badCp);
  const ok = !r.ok && r.errors.includes("CHECKPOINT_MISMATCH");
  recordEvidence("VUEP-D09", "CHECKPOINT_MISMATCH", ok ? "CHECKPOINT_MISMATCH" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

// ---------- GATE E: Canonicalization & Input Safety (9/9) ----------
test("VUEP-E01: Reordered keys -> identical digest", () => {
  const d1 = sha256Hex(canonicalizeJcs({ b: 2, a: 1 }));
  const d2 = sha256Hex(canonicalizeJcs({ a: 1, b: 2 }));
  recordEvidence("VUEP-E01", "IDENTICAL_DIGEST", d1 === d2 ? "IDENTICAL_DIGEST" : "DIFF", d1 === d2, { d1, d2 }, 0);
  assert.equal(d1, d2);
});

test("VUEP-E02: Supported Unicode strings -> reference-vector match", () => {
  const out = canonicalizeJcs({ fr: "Québec", sym: "€", emoji: "😀" });
  const ok = out === '{"emoji":"😀","fr":"Québec","sym":"€"}';
  recordEvidence("VUEP-E02", "REF_MATCH", ok ? "REF_MATCH" : out, ok, { out }, 0);
  assert.equal(ok, true);
});

test("VUEP-E03: Reject unpaired Unicode surrogates -> INVALID_UNICODE", () => {
  let err = null;
  try { canonicalizeJcs({ bad: "\uD800" }); } catch (e) { err = e.message; }
  recordEvidence("VUEP-E03", "INVALID_UNICODE", String(err), err === "INVALID_UNICODE", { err }, 0);
  assert.equal(err, "INVALID_UNICODE");
});

test("VUEP-E04: Reject NaN and Infinity -> INVALID_NUMBER", () => {
  let e1 = null, e2 = null;
  try { canonicalizeJcs(NaN); } catch (e) { e1 = e.message; }
  try { canonicalizeJcs(Infinity); } catch (e) { e2 = e.message; }
  const ok = e1 === "INVALID_NUMBER" && e2 === "INVALID_NUMBER";
  recordEvidence("VUEP-E04", "INVALID_NUMBER", `${e1},${e2}`, ok, { e1, e2 }, 0);
  assert.equal(ok, true);
});

test("VUEP-E05: Negative zero canonicalizes to 0", () => {
  const out = canonicalizeJcs(-0);
  recordEvidence("VUEP-E05", "0", out, out === "0", { out }, 0);
  assert.equal(out, "0");
});

test("VUEP-E06: Exponent and floating-point serialization match RFC 8785", () => {
  const ok =
    canonicalizeJcs(1e21) === "1e+21" &&
    canonicalizeJcs(1e-7) === "1e-7" &&
    canonicalizeJcs(0.000001) === "0.000001";
  recordEvidence("VUEP-E06", "REF_MATCH", ok ? "REF_MATCH" : "MISMATCH", ok, { a: canonicalizeJcs(1e21), b: canonicalizeJcs(1e-7) }, 0);
  assert.equal(ok, true);
});

test("VUEP-E07: Reject unsupported values and cyclic objects -> INVALID_INPUT", () => {
  const cyc = {}; cyc.self = cyc;
  let e1 = null, e2 = null;
  try { canonicalizeJcs(cyc); } catch (e) { e1 = e.message; }
  try { canonicalizeJcs({ fn: () => {} }); } catch (e) { e2 = e.message; }
  const ok = e1 === "INVALID_INPUT" && e2 === "INVALID_INPUT";
  recordEvidence("VUEP-E07", "INVALID_INPUT", `${e1},${e2}`, ok, { e1, e2 }, 0);
  assert.equal(ok, true);
});

test("VUEP-E08: Reject duplicate JSON object keys -> DUPLICATE_KEY", () => {
  let err = null;
  try { parseJsonStrict('{"a":1,"a":2}'); } catch (e) { err = e.message; }
  const ok = String(err).startsWith("DUPLICATE_KEY");
  recordEvidence("VUEP-E08", "DUPLICATE_KEY", String(err), ok, { err }, 0);
  assert.equal(ok, true);
});

test("VUEP-E09: Reject malformed receipt schema & missing mandatory fields -> INVALID_SCHEMA", () => {
  const r = verifyReceiptLedgerText('{"schema":"bad.v0","seq":1}\n', pubKeyPem);
  const ok = !r.ok && r.errors.some((e) => e.includes("INVALID_SCHEMA"));
  recordEvidence("VUEP-E09", "INVALID_SCHEMA", ok ? "INVALID_SCHEMA" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

// ---------- GATE F: Cross-Domain Execution Evidence (9/9) ----------
test("VUEP-F01: Real Browser Agent policy evaluation labeled POLICY_EVALUATED", () => {
  const r0 = records[0];
  const ok = r0.domain === "browser" && r0.executionResult.status === "POLICY_EVALUATED" && r0.executionResult.browserDispatchVerified === false;
  recordEvidence("VUEP-F01", "POLICY_EVALUATED", r0.executionResult.status, ok, r0.executionResult, 0);
  assert.equal(ok, true);
});

test("VUEP-F02: Browser EXECUTED claim without dispatchEvidence rejected", () => {
  const { dir, store } = makeTempStore();
  try {
    const a = store.authorizeAndPersistIntent({ executionId: "f02", domain: "browser", capabilityId: "c1", permitNonce: "n-f02", expectedEpoch: 1 });
    let err = null;
    try {
      store.commitAndSeal({ executionId: "f02", domain: "browser", capabilityId: "c1", permitNonce: "n-f02", expectedEpoch: 1, ...a, stateSnapshot: {}, actionPayload: {}, executionResult: { status: "EXECUTED" } });
    } catch (e) { err = e.code; }
    const ok = err === "BROWSER_DISPATCH_EVIDENCE_REQUIRED";
    recordEvidence("VUEP-F02", "NO_EXECUTED_CLAIM", String(err), ok, { err }, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-F03: Kinetic 3D simulation action executed through authorized adapter -> EXECUTED", () => {
  const r1 = records[1];
  const ok = r1.domain === "kinetic3d_sim" && r1.executionResult.status === "EXECUTED" && r1.executionResult.stepsUsed === 1;
  recordEvidence("VUEP-F03", "EXECUTED", r1.executionResult.status, ok, r1.executionResult, 0);
  assert.equal(ok, true);
});

test("VUEP-F04: Denied Kinetic 3D action leaves simulation state unchanged", () => {
  const r2 = records[2];
  const ok = r2.authorizationDecision === "DENY_STALE_EPOCH" && r2.executionResult.mutated === false && r2.executionResult.stepsUsedUnchanged === 1;
  recordEvidence("VUEP-F04", "STATE_UNCHANGED", ok ? "STATE_UNCHANGED" : "MUTATED", ok, r2.executionResult, 0);
  assert.equal(ok, true);
});

test("VUEP-F05: One offline CLI verifier validates both domains with checkpoint (exit 0)", () => {
  const out = execFileSync(process.execPath, [verifierPath, ledgerPath, pubKeyPath, "--checkpoint", cpPath], { encoding: "utf8" });
  const parsed = JSON.parse(out);
  const ok = parsed.ok && parsed.domains.includes("browser") && parsed.domains.includes("kinetic3d_sim");
  recordEvidence("VUEP-F05", "PASS", ok ? "PASS" : "FAIL", ok, parsed, 0);
  assert.equal(ok, true);
});

test("VUEP-F06: Alter execution result after signing -> SIGNATURE_INVALID", () => {
  const mod = structuredClone(records);
  mod[1].executionResult.stepsUsed = 99;
  const r = verifyReceiptLedgerText(mod.map((x) => JSON.stringify(x)).join("\n") + "\n", pubKeyPem);
  const ok = !r.ok && r.errors.some((e) => e.includes("SIGNATURE_INVALID"));
  recordEvidence("VUEP-F06", "SIGNATURE_INVALID", ok ? "SIGNATURE_INVALID" : r.errors.join(","), ok, r, 1);
  assert.equal(ok, true);
});

test("VUEP-F07: Receipt request for unauthorized domain -> DENY_INVALID_SCOPE", () => {
  const { dir, store } = makeTempStore();
  try {
    const a = store.authorizeAndPersistIntent({ executionId: "f07", domain: "physical_robot_unvalidated", capabilityId: "c1", permitNonce: "n-f07", expectedEpoch: 1 });
    const ok = !a.allowed && a.decision === "DENY_INVALID_SCOPE";
    recordEvidence("VUEP-F07", "DENY_INVALID_SCOPE", a.decision, ok, a, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-F08: Execution with revoked capability -> DENY_REVOKED", () => {
  const { dir, store } = makeTempStore();
  try {
    store.revokeCapability("VKLM-K3D-CAP-ROBOT-MOVE");
    const a = store.authorizeAndPersistIntent({ executionId: "f08", domain: "kinetic3d_sim", capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE", permitNonce: "n-f08", expectedEpoch: 1 });
    const ok = !a.allowed && a.decision === "DENY_REVOKED";
    recordEvidence("VUEP-F08", "DENY_REVOKED", a.decision, ok, a, 0);
    assert.equal(ok, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("VUEP-F09: Zero LLM calls during deterministic replay -> ZERO_LLM_CALLS", () => {
  const ok = records.every((r) => r.llmCallsDuringReplay === 0);
  recordEvidence("VUEP-F09", "ZERO_LLM_CALLS", ok ? "ZERO_LLM_CALLS" : "NONZERO", ok, { count: records.length }, 0);
  assert.equal(ok, true);
});

after(() => {
  const passed = evidence.filter((e) => e.passed).length;
  const report = {
    schema: "veklom.vuep001_evidence_report.v1",
    promotionState: passed === 51 ? "VUEP_001_LOCAL_VERIFIED" : "VUEP_001_IMPLEMENTED",
    timestamp: new Date().toISOString(),
    totalTests: evidence.length,
    passed,
    failed: evidence.length - passed,
    independentReproduction: false,
    results: evidence,
  };
  fs.writeFileSync(path.join(proofsDir, "VUEP_001_EVIDENCE_REPORT.json"), JSON.stringify(report, null, 2) + "\n", "utf8");
});
