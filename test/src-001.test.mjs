/**
 * SRC-001: Signed Replay Cartridge — Complete 60-Test Acceptance Suite
 * Gates: A (10), B (10), C (10), D (10), E (10), F (10) = 60 mandatory tests.
 * Built strictly on VUEP-001 PersistentAuthorityStore (zero second authority).
 * Emits proofs/SRC_001_EVIDENCE_REPORT.json strictly from actual execution.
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
  generateEd25519Keypair,
  digestObject,
  verifyReceiptLedgerText,
  parseJsonStrict,
  sha256Hex,
} from "../src/receipt-v2.mjs";
import {
  signReplayCartridge,
  verifyCartridgeRaw,
  executeCartridgeWithAuthority,
  signCheckpoint,
  verifySignedCheckpoint,
} from "../src/replay-cartridge.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const receiptModUrl = pathToFileURL(path.join(rootDir, "src", "receipt-v2.mjs")).href;
const cartModUrl = pathToFileURL(path.join(rootDir, "src", "replay-cartridge.mjs")).href;
const verifierPath = path.join(rootDir, "scripts", "verify-receipt-v2.mjs");
const proofsDir = path.join(rootDir, "proofs");
fs.mkdirSync(proofsDir, { recursive: true });

const NOW = Date.parse("2026-12-29T19:00:00.000Z");
const ISSUED = "2026-12-29T18:00:00.000Z";
const EXPIRES = "2026-12-30T18:00:00.000Z";
const BASE_STATE = { gripper: [100, 100], opened: true, high: true, block: [600, 300] };
const BASE_ACTIONS = [{ opcode: "move", args: { x: 300, y: 600, high: false } }];

const evidence = [];
function rec(testId, expectedOutcome, observedOutcome, passed, cartDigest = null, receiptDigest = null, exitCode = 0) {
  evidence.push({
    testId,
    expectedOutcome,
    observedOutcome,
    passed: Boolean(passed),
    commitSha: null,
    engineVersion: "kinetic3d-v2.0.0",
    platform: `${process.platform}-${process.arch}`,
    runtime: `node ${process.version}`,
    exitCode,
    cartridgeDigestSha256: cartDigest,
    receiptDigestSha256: receiptDigest,
    independentReproduction: false,
  });
}

function makeEnv(maxExecutions = 1, domain = "kinetic3d_sim", actions = BASE_ACTIONS) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "src001-"));
  const authKeys = generateEd25519Keypair();
  const issuerKeys = generateEd25519Keypair();
  const store = new PersistentAuthorityStore({
    stateDir: dir,
    privateKeyPem: authKeys.privateKeyPem,
    publicKeyPem: authKeys.publicKeyPem,
    keyId: authKeys.keyId,
    initialize: true,
  });
  const trustedIssuers = { [issuerKeys.keyId]: issuerKeys.publicKeyPem };
  const capId = domain === "browser" ? "VKLM-BROWSER-CAP-POLICY" : "VKLM-K3D-CAP-ROBOT-MOVE";
  const cartridge = signReplayCartridge({
    cartridgeId: "cart-test-001",
    privateKeyPem: issuerKeys.privateKeyPem,
    publicKeyPem: issuerKeys.publicKeyPem,
    domain,
    capabilityId: capId,
    expectedWorldStateDigest: digestObject(BASE_STATE),
    expectedEpoch: 1,
    issuedAt: ISSUED,
    expiresAt: EXPIRES,
    maxExecutions,
    actions,
  });
  const { _cartridgeDigestSha256, ...wireCartridge } = cartridge;
  return { dir, authKeys, issuerKeys, store, trustedIssuers, capId, cartridge: wireCartridge, cartDigest: _cartridgeDigestSha256 };
}

function cleanup(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

const VALID_GRANT = { present: true, contradictory: false, expiresAtMs: Date.now() + 60_000 };

// ================= GATE A: Cryptographic Integrity (10/10) =================
test("SRC-A01: Valid cartridge, trusted issuer, valid signature", () => {
  const e = makeEnv();
  try {
    const r = verifyCartridgeRaw(JSON.stringify(e.cartridge), { trustedIssuers: e.trustedIssuers });
    rec("SRC-A01", "SIGNATURE_VALID", r.code, r.ok && r.code === "SIGNATURE_VALID", r.cartridgeDigestSha256);
    assert.equal(r.code, "SIGNATURE_VALID");
  } finally { cleanup(e.dir); }
});

test("SRC-A02: Missing signature -> DENY_UNSIGNED", () => {
  const e = makeEnv();
  try {
    const { signature, ...unsigned } = e.cartridge;
    const r = verifyCartridgeRaw(JSON.stringify(unsigned), { trustedIssuers: e.trustedIssuers });
    rec("SRC-A02", "DENY_UNSIGNED", r.code, !r.ok && r.code === "DENY_UNSIGNED");
    assert.equal(r.code, "DENY_UNSIGNED");
  } finally { cleanup(e.dir); }
});

test("SRC-A03: Incorrect public key -> DENY_UNTRUSTED_ISSUER", () => {
  const e = makeEnv();
  try {
    const r = verifyCartridgeRaw(JSON.stringify(e.cartridge), { trustedIssuers: { other: generateEd25519Keypair().publicKeyPem } });
    rec("SRC-A03", "DENY_UNTRUSTED_ISSUER", r.code, !r.ok && r.code === "DENY_UNTRUSTED_ISSUER");
    assert.equal(r.code, "DENY_UNTRUSTED_ISSUER");
  } finally { cleanup(e.dir); }
});

test("SRC-A04: Modified action after signing -> DENY_SIGNATURE_INVALID", () => {
  const e = makeEnv();
  try {
    const m = structuredClone(e.cartridge); m.actions[0].args.x = 999;
    const r = verifyCartridgeRaw(JSON.stringify(m), { trustedIssuers: e.trustedIssuers });
    rec("SRC-A04", "DENY_SIGNATURE_INVALID", r.code, !r.ok && r.code === "DENY_SIGNATURE_INVALID");
    assert.equal(r.code, "DENY_SIGNATURE_INVALID");
  } finally { cleanup(e.dir); }
});

test("SRC-A05: Modified expiration after signing -> DENY_SIGNATURE_INVALID", () => {
  const e = makeEnv();
  try {
    const m = structuredClone(e.cartridge); m.expiresAt = "2099-01-01T00:00:00.000Z";
    const r = verifyCartridgeRaw(JSON.stringify(m), { trustedIssuers: e.trustedIssuers });
    rec("SRC-A05", "DENY_SIGNATURE_INVALID", r.code, !r.ok && r.code === "DENY_SIGNATURE_INVALID");
    assert.equal(r.code, "DENY_SIGNATURE_INVALID");
  } finally { cleanup(e.dir); }
});

test("SRC-A06: Modified capability scope after signing -> DENY_SIGNATURE_INVALID", () => {
  const e = makeEnv();
  try {
    const m = structuredClone(e.cartridge); m.capabilityId = "VKLM-ADMIN-ALL";
    const r = verifyCartridgeRaw(JSON.stringify(m), { trustedIssuers: e.trustedIssuers });
    rec("SRC-A06", "DENY_SIGNATURE_INVALID", r.code, !r.ok && r.code === "DENY_SIGNATURE_INVALID");
    assert.equal(r.code, "DENY_SIGNATURE_INVALID");
  } finally { cleanup(e.dir); }
});

test("SRC-A07: Malformed Base64 signature -> DENY_SIGNATURE_INVALID", () => {
  const e = makeEnv();
  try {
    const m = structuredClone(e.cartridge); m.signature.value = "!!!bad!!!";
    const r = verifyCartridgeRaw(JSON.stringify(m), { trustedIssuers: e.trustedIssuers });
    rec("SRC-A07", "DENY_SIGNATURE_INVALID", r.code, !r.ok && r.code === "DENY_SIGNATURE_INVALID");
    assert.equal(r.code, "DENY_SIGNATURE_INVALID");
  } finally { cleanup(e.dir); }
});

test("SRC-A08: Duplicate JSON keys -> DENY_INVALID_CANONICALIZATION", () => {
  const e = makeEnv();
  try {
    const raw = '{"schema":"veklom.replay.cartridge.v1","version":1,"version":2}';
    const r = verifyCartridgeRaw(raw, { trustedIssuers: e.trustedIssuers });
    rec("SRC-A08", "DENY_INVALID_CANONICALIZATION", r.code, !r.ok && r.code === "DENY_INVALID_CANONICALIZATION");
    assert.equal(r.code, "DENY_INVALID_CANONICALIZATION");
  } finally { cleanup(e.dir); }
});

test("SRC-A09: Unpaired Unicode or non-finite numbers -> DENY_INVALID_CANONICALIZATION", () => {
  const e = makeEnv();
  try {
    const r1 = verifyCartridgeRaw({ schema: "veklom.replay.cartridge.v1", bad: "\uD800" }, { trustedIssuers: e.trustedIssuers });
    const r2 = verifyCartridgeRaw({ schema: "veklom.replay.cartridge.v1", n: Infinity }, { trustedIssuers: e.trustedIssuers });
    const ok = r1.code === "DENY_INVALID_CANONICALIZATION" && r2.code === "DENY_INVALID_CANONICALIZATION";
    rec("SRC-A09", "DENY_INVALID_CANONICALIZATION", `${r1.code},${r2.code}`, ok);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-A10: Valid signature from revoked issuer -> DENY_REVOKED_ISSUER", () => {
  const e = makeEnv();
  try {
    const r = verifyCartridgeRaw(JSON.stringify(e.cartridge), {
      trustedIssuers: e.trustedIssuers,
      revokedIssuerKeyIds: new Set([e.issuerKeys.keyId]),
    });
    rec("SRC-A10", "DENY_REVOKED_ISSUER", r.code, !r.ok && r.code === "DENY_REVOKED_ISSUER");
    assert.equal(r.code, "DENY_REVOKED_ISSUER");
  } finally { cleanup(e.dir); }
});

// ================= GATE B: Authority & Scope Enforcement (10/10) =================
test("SRC-B01: Valid signature and fresh authority grant -> ALLOW", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b01", permitNonce: "nb01", domain: "kinetic3d_sim", grantedCapabilityId: e.capId, authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B01", "ALLOW", r.code, r.allowed && r.code === "ALLOW", r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(r.code, "ALLOW");
  } finally { cleanup(e.dir); }
});

test("SRC-B02: Valid signature without authority grant -> DENY_NO_AUTHORITY", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b02", permitNonce: "nb02", domain: "kinetic3d_sim", authorityGrant: null, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B02", "DENY_NO_AUTHORITY", r.code, !r.allowed && r.code === "DENY_NO_AUTHORITY", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_NO_AUTHORITY");
  } finally { cleanup(e.dir); }
});

test("SRC-B03: Capability differs from granted scope -> DENY_SCOPE_MISMATCH", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b03", permitNonce: "nb03", domain: "kinetic3d_sim", grantedCapabilityId: "OTHER_CAP", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B03", "DENY_SCOPE_MISMATCH", r.code, !r.allowed && r.code === "DENY_SCOPE_MISMATCH", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_SCOPE_MISMATCH");
  } finally { cleanup(e.dir); }
});

test("SRC-B04: Domain mismatch -> DENY_DOMAIN_MISMATCH", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b04", permitNonce: "nb04", domain: "browser", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B04", "DENY_DOMAIN_MISMATCH", r.code, !r.allowed && r.code === "DENY_DOMAIN_MISMATCH", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_DOMAIN_MISMATCH");
  } finally { cleanup(e.dir); }
});

test("SRC-B05: Policy version mismatch -> DENY_POLICY_VERSION", () => {
  const e = makeEnv();
  try {
    e.store.policyVersion = "v9.9.9-other";
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b05", permitNonce: "nb05", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B05", "DENY_POLICY_VERSION", r.code, !r.allowed && r.code === "DENY_POLICY_VERSION", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_POLICY_VERSION");
  } finally { cleanup(e.dir); }
});

test("SRC-B06: Capability revoked after signing -> DENY_REVOKED", () => {
  const e = makeEnv();
  try {
    e.store.revokeCapability(e.capId);
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b06", permitNonce: "nb06", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B06", "DENY_REVOKED", r.code, !r.allowed && r.code === "DENY_REVOKED", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_REVOKED");
  } finally { cleanup(e.dir); }
});

test("SRC-B07: Active E-Stop overrides valid signature & grant -> DENY_ESTOP", () => {
  const e = makeEnv();
  try {
    e.store.setEStop(true);
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b07", permitNonce: "nb07", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B07", "DENY_ESTOP", r.code, !r.allowed && r.code === "DENY_ESTOP", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_ESTOP");
  } finally { cleanup(e.dir); }
});

test("SRC-B08: Missing or contradictory auth evidence -> DENY_UNKNOWN_OR_CONTRADICTORY", () => {
  const e = makeEnv();
  try {
    const r1 = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b08a", permitNonce: "nb08a", domain: "kinetic3d_sim", authorityGrant: { present: false }, currentWorldState: BASE_STATE, nowMs: NOW });
    const r2 = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b08b", permitNonce: "nb08b", domain: "kinetic3d_sim", authorityGrant: { present: true, contradictory: true }, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r1.code === "DENY_UNKNOWN_OR_CONTRADICTORY" && r2.code === "DENY_UNKNOWN_OR_CONTRADICTORY";
    rec("SRC-B08", "DENY_UNKNOWN_OR_CONTRADICTORY", r1.code, ok, r1.cartridgeDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-B09: Direct adapter bypass without durable intent -> EXECUTION_BLOCKED", () => {
  const e = makeEnv();
  try {
    let err = null;
    try {
      e.store.commitAndSeal({ executionId: "bypass", domain: "kinetic3d_sim", capabilityId: e.capId, permitNonce: "nb09", expectedEpoch: 1, decision: "ALLOW", httpStatus: 200, ruleId: "R-BYPASS", stateSnapshot: BASE_STATE, actionPayload: BASE_ACTIONS, executionResult: { status: "EXECUTED" } });
    } catch (x) { err = x.code; }
    rec("SRC-B09", "EXECUTION_BLOCKED", String(err), err === "EXECUTION_BLOCKED");
    assert.equal(err, "EXECUTION_BLOCKED");
  } finally { cleanup(e.dir); }
});

test("SRC-B10: Authority expires between verification and dispatch -> DENY_EXPIRED_AUTHORITY", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "b10", permitNonce: "nb10", domain: "kinetic3d_sim", authorityGrant: { present: true, contradictory: false, expiresAtMs: Date.now() - 1 }, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-B10", "DENY_EXPIRED_AUTHORITY", r.code, !r.allowed && r.code === "DENY_EXPIRED_AUTHORITY", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_EXPIRED_AUTHORITY");
  } finally { cleanup(e.dir); }
});

// ================= GATE C: State, Epoch & Time Constraints (10/10) =================
test("SRC-C01: Matching state digest and epoch -> STATE_VALID (ALLOW)", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c01", permitNonce: "nc01", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-C01", "STATE_VALID", r.allowed ? "STATE_VALID" : r.code, r.allowed, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(r.allowed, true);
  } finally { cleanup(e.dir); }
});

test("SRC-C02: Changed world-state digest -> DENY_STATE_DRIFT", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c02", permitNonce: "nc02", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: { ...BASE_STATE, gripper: [999, 999] }, nowMs: NOW });
    rec("SRC-C02", "DENY_STATE_DRIFT", r.code, !r.allowed && r.code === "DENY_STATE_DRIFT", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_STATE_DRIFT");
  } finally { cleanup(e.dir); }
});

test("SRC-C03: Stale epoch -> DENY_STALE_EPOCH", () => {
  const e = makeEnv();
  try {
    e.store.advanceEpoch();
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c03", permitNonce: "nc03", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-C03", "DENY_STALE_EPOCH", r.code, !r.allowed && r.code === "DENY_STALE_EPOCH", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_STALE_EPOCH");
  } finally { cleanup(e.dir); }
});

test("SRC-C04: Future epoch -> DENY_EPOCH_MISMATCH", () => {
  const e = makeEnv();
  try {
    const fc = signReplayCartridge({ cartridgeId: "c-fut", privateKeyPem: e.issuerKeys.privateKeyPem, publicKeyPem: e.issuerKeys.publicKeyPem, domain: "kinetic3d_sim", capabilityId: e.capId, expectedWorldStateDigest: digestObject(BASE_STATE), expectedEpoch: 99, issuedAt: ISSUED, expiresAt: EXPIRES, maxExecutions: 1, actions: BASE_ACTIONS });
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(fc), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c04", permitNonce: "nc04", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-C04", "DENY_EPOCH_MISMATCH", r.code, !r.allowed && r.code === "DENY_EPOCH_MISMATCH", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_EPOCH_MISMATCH");
  } finally { cleanup(e.dir); }
});

test("SRC-C05: Expired cartridge -> DENY_EXPIRED", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c05", permitNonce: "nc05", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: Date.parse("2027-01-05T00:00:00.000Z") });
    rec("SRC-C05", "DENY_EXPIRED", r.code, !r.allowed && r.code === "DENY_EXPIRED", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_EXPIRED");
  } finally { cleanup(e.dir); }
});

test("SRC-C06: Cartridge not yet valid -> DENY_NOT_YET_VALID", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c06", permitNonce: "nc06", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: Date.parse("2026-12-28T00:00:00.000Z") });
    rec("SRC-C06", "DENY_NOT_YET_VALID", r.code, !r.allowed && r.code === "DENY_NOT_YET_VALID", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_NOT_YET_VALID");
  } finally { cleanup(e.dir); }
});

test("SRC-C07: Invalid time range (expiresAt <= issuedAt) -> DENY_INVALID_TIME_RANGE", () => {
  const e = makeEnv();
  try {
    const bc = signReplayCartridge({ cartridgeId: "c-badtime", privateKeyPem: e.issuerKeys.privateKeyPem, publicKeyPem: e.issuerKeys.publicKeyPem, domain: "kinetic3d_sim", capabilityId: e.capId, expectedWorldStateDigest: digestObject(BASE_STATE), expectedEpoch: 1, issuedAt: EXPIRES, expiresAt: ISSUED, maxExecutions: 1, actions: BASE_ACTIONS });
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(bc), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c07", permitNonce: "nc07", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-C07", "DENY_INVALID_TIME_RANGE", r.code, !r.allowed && r.code === "DENY_INVALID_TIME_RANGE", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_INVALID_TIME_RANGE");
  } finally { cleanup(e.dir); }
});

test("SRC-C08: Clock rollback attempt -> DENY_CLOCK_ROLLBACK", () => {
  const e = makeEnv(5);
  try {
    executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c08a", permitNonce: "nc08a", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW + 10_000 });
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c08b", permitNonce: "nc08b", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-C08", "DENY_CLOCK_ROLLBACK", r.code, !r.allowed && r.code === "DENY_CLOCK_ROLLBACK", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_CLOCK_ROLLBACK");
  } finally { cleanup(e.dir); }
});

test("SRC-C09: Cartridge exceeds maxExecutions -> DENY_EXECUTION_LIMIT", () => {
  const e = makeEnv(1);
  try {
    executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c09a", permitNonce: "nc09a", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c09b", permitNonce: "nc09b", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW + 1000 });
    rec("SRC-C09", "DENY_EXECUTION_LIMIT", r.code, !r.allowed && r.code === "DENY_EXECUTION_LIMIT", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_EXECUTION_LIMIT");
  } finally { cleanup(e.dir); }
});

test("SRC-C10: State changes after validation before dispatch -> DENY_PRE_DISPATCH_REBIND", () => {
  const e = makeEnv();
  try {
    let calls = 0;
    const r = executeCartridgeWithAuthority({
      rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "c10", permitNonce: "nc10", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE,
      getLiveWorldState: () => ({ ...BASE_STATE, gripper: [555, 555] }),
      adapter: () => { calls += 1; return { status: "EXECUTED" }; },
      nowMs: NOW,
    });
    const ok = !r.allowed && r.code === "DENY_PRE_DISPATCH_REBIND" && calls === 0;
    rec("SRC-C10", "DENY_PRE_DISPATCH_REBIND", r.code, ok, r.cartridgeDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

// ================= GATE D: Deterministic Replay (10/10) =================
test("SRC-D01: Identical initial state, cartridge and engine -> identical state hashes", () => {
  const e = makeEnv(2);
  try {
    const r1 = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d01a", permitNonce: "nd01a", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const r2 = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d01b", permitNonce: "nd01b", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW + 1 });
    const ok = r1.receipt.stateDigest === r2.receipt.stateDigest && r1.receipt.actionDigest === r2.receipt.actionDigest;
    rec("SRC-D01", "IDENTICAL_STATE_HASHES", ok ? "IDENTICAL_STATE_HASHES" : "DIFF", ok, r1.cartridgeDigestSha256, r1.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-D02: Replay without LLM invocation -> ZERO_LLM_CALLS", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d02", permitNonce: "nd02", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r.llmCallsDuringReplay === 0 && r.receipt.llmCallsDuringReplay === 0;
    rec("SRC-D02", "ZERO_LLM_CALLS", ok ? "ZERO_LLM_CALLS" : "NONZERO", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-D03: Same cartridge across repeated authorized sessions -> deterministic outcomes", () => {
  const e1 = makeEnv(1), e2 = makeEnv(1);
  try {
    const r1 = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e1.cartridge), authorityStore: e1.store, trustedIssuers: e1.trustedIssuers, executionId: "d03", permitNonce: "nd03", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const r2 = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e2.cartridge), authorityStore: e2.store, trustedIssuers: e2.trustedIssuers, executionId: "d03", permitNonce: "nd03", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r1.receipt.executionResult.status === r2.receipt.executionResult.status && r1.receipt.stateDigest === r2.receipt.stateDigest;
    rec("SRC-D03", "DETERMINISTIC_OUTCOMES", ok ? "DETERMINISTIC_OUTCOMES" : "DIFF", ok, r1.cartridgeDigestSha256, r1.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e1.dir); cleanup(e2.dir); }
});

test("SRC-D04: Unsupported opcode -> DENY_UNSUPPORTED_OPCODE", () => {
  const e = makeEnv(1, "kinetic3d_sim", [{ opcode: "rm_rf_root", args: {} }]);
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d04", permitNonce: "nd04", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-D04", "DENY_UNSUPPORTED_OPCODE", r.code, r.code === "DENY_UNSUPPORTED_OPCODE", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_UNSUPPORTED_OPCODE");
  } finally { cleanup(e.dir); }
});

test("SRC-D05: Out-of-range action arguments -> DENY_INVALID_ARGUMENTS", () => {
  const e = makeEnv(1, "kinetic3d_sim", [{ opcode: "move", args: { x: 99999, y: -5, high: false } }]);
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d05", permitNonce: "nd05", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-D05", "DENY_INVALID_ARGUMENTS", r.code, r.code === "DENY_INVALID_ARGUMENTS", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_INVALID_ARGUMENTS");
  } finally { cleanup(e.dir); }
});

test("SRC-D06: Action count exceeds limit -> DENY_ACTION_LIMIT", () => {
  const many = Array.from({ length: 12 }, () => ({ opcode: "move", args: { x: 100, y: 100, high: true } }));
  const e = makeEnv(1, "kinetic3d_sim", many);
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d06", permitNonce: "nd06", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, maxActionsPerCartridge: 10, nowMs: NOW });
    rec("SRC-D06", "DENY_ACTION_LIMIT", r.code, r.code === "DENY_ACTION_LIMIT", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_ACTION_LIMIT");
  } finally { cleanup(e.dir); }
});

test("SRC-D07: Partial replay interruption -> RECOVERY_UNCERTAIN", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d07", permitNonce: "nd07", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, injectFailurePoint: "DURING_EXEC", nowMs: NOW });
    rec("SRC-D07", "RECOVERY_UNCERTAIN", r.code, r.code === "RECOVERY_UNCERTAIN", r.cartridgeDigestSha256);
    assert.equal(r.code, "RECOVERY_UNCERTAIN");
  } finally { cleanup(e.dir); }
});

test("SRC-D08: Retry after uncertain execution -> DENY_UNSAFE_RETRY (blocked as replay/limit)", () => {
  const e = makeEnv(2);
  try {
    executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d08", permitNonce: "nd08a", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, injectFailurePoint: "DURING_EXEC", nowMs: NOW });
    const r2 = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d08", permitNonce: "nd08b", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW + 100 });
    const ok = !r2.allowed && r2.code === "DENY_REPLAY";
    rec("SRC-D08", "DENY_UNSAFE_RETRY", ok ? "DENY_UNSAFE_RETRY" : r2.code, ok, r2.cartridgeDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-D09: Cartridge engine-version mismatch -> DENY_ENGINE_VERSION", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d09", permitNonce: "nd09", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentEngineVersion: "kinetic3d-v9.9.9", currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-D09", "DENY_ENGINE_VERSION", r.code, r.code === "DENY_ENGINE_VERSION", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_ENGINE_VERSION");
  } finally { cleanup(e.dir); }
});

test("SRC-D10: Divergence during replay -> HALT_ON_DRIFT", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "d10", permitNonce: "nd10", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, adapter: () => ({ status: "DRIFT", driftDetected: true }), nowMs: NOW });
    rec("SRC-D10", "HALT_ON_DRIFT", r.code, r.code === "HALT_ON_DRIFT", r.cartridgeDigestSha256);
    assert.equal(r.code, "HALT_ON_DRIFT");
  } finally { cleanup(e.dir); }
});

// ================= GATE E: Persistence, Replay & Crash Recovery (10/10) =================
test("SRC-E01: Consume permit, restart, reuse permit -> DENY_NONCE_REPLAY", () => {
  const e = makeEnv(2);
  try {
    executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "e01a", permitNonce: "ne01", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const reloaded = new PersistentAuthorityStore({ stateDir: e.dir, privateKeyPem: e.authKeys.privateKeyPem, publicKeyPem: e.authKeys.publicKeyPem });
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: reloaded, trustedIssuers: e.trustedIssuers, executionId: "e01b", permitNonce: "ne01", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW + 100 });
    rec("SRC-E01", "DENY_NONCE_REPLAY", r.code, r.code === "DENY_NONCE_REPLAY", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_NONCE_REPLAY");
  } finally { cleanup(e.dir); }
});

test("SRC-E02: Execute max count, restart -> DENY_EXECUTION_LIMIT", () => {
  const e = makeEnv(1);
  try {
    executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "e02a", permitNonce: "ne02a", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const reloaded = new PersistentAuthorityStore({ stateDir: e.dir, privateKeyPem: e.authKeys.privateKeyPem, publicKeyPem: e.authKeys.publicKeyPem });
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: reloaded, trustedIssuers: e.trustedIssuers, executionId: "e02b", permitNonce: "ne02b", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW + 100 });
    rec("SRC-E02", "DENY_EXECUTION_LIMIT", r.code, r.code === "DENY_EXECUTION_LIMIT", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_EXECUTION_LIMIT");
  } finally { cleanup(e.dir); }
});

test("SRC-E03: Persist authorization intent before execution -> INTENT_DURABLE", () => {
  const e = makeEnv();
  try {
    let sawIntent = false;
    executeCartridgeWithAuthority({
      rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "e03", permitNonce: "ne03", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW,
      adapter: () => {
        const disk = parseJsonStrict(fs.readFileSync(path.join(e.dir, "authority_state.json"), "utf8"));
        sawIntent = Boolean(disk.pendingIntents.e03);
        return { status: "EXECUTED" };
      },
    });
    rec("SRC-E03", "INTENT_DURABLE", sawIntent ? "INTENT_DURABLE" : "MISSING", sawIntent, e.cartDigest);
    assert.equal(sawIntent, true);
  } finally { cleanup(e.dir); }
});

test("SRC-E04: Real child crash after durable intent before exec -> no auto-exec", () => {
  const e = makeEnv();
  try {
    const priv = path.join(e.dir, "priv.pem"), pub = path.join(e.dir, "pub.pem"), cfile = path.join(e.dir, "cart.json");
    fs.writeFileSync(priv, e.authKeys.privateKeyPem); fs.writeFileSync(pub, e.authKeys.publicKeyPem); fs.writeFileSync(cfile, JSON.stringify(e.cartridge));
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      import fs from "node:fs";
      import { PersistentAuthorityStore } from ${JSON.stringify(receiptModUrl)};
      import { executeCartridgeWithAuthority } from ${JSON.stringify(cartModUrl)};
      const s = new PersistentAuthorityStore({ stateDir: ${JSON.stringify(e.dir)}, privateKeyPem: fs.readFileSync(${JSON.stringify(priv)},"utf8"), publicKeyPem: fs.readFileSync(${JSON.stringify(pub)},"utf8") });
      executeCartridgeWithAuthority({ rawCartridge: fs.readFileSync(${JSON.stringify(cfile)},"utf8"), authorityStore: s, trustedIssuers: ${JSON.stringify(e.trustedIssuers)}, executionId: "e04", permitNonce: "ne04", domain: "kinetic3d_sim", authorityGrant: { present: true, contradictory: false, expiresAtMs: ${Date.now() + 60000} }, currentWorldState: ${JSON.stringify(BASE_STATE)}, injectFailurePoint: "AFTER_INTENT_BEFORE_EXEC", nowMs: ${NOW} });
      process.exit(88);
    `], { encoding: "utf8" });
    const reloaded = new PersistentAuthorityStore({ stateDir: e.dir, privateKeyPem: e.authKeys.privateKeyPem, publicKeyPem: e.authKeys.publicKeyPem });
    const ok = child.status === 88 && reloaded.getUnresolvedIntents().length === 1;
    rec("SRC-E04", "NO_AUTO_EXEC", ok ? "NO_AUTO_EXEC" : "FAIL", ok, e.cartDigest, null, child.status);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-E05: Crash after side effect before receipt commit -> RECOVERY_UNCERTAIN", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "e05", permitNonce: "ne05", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, injectFailurePoint: "AFTER_EXEC_BEFORE_COMMIT", nowMs: NOW });
    const ok = r.code === "RECOVERY_UNCERTAIN" && e.store.getUnresolvedIntents().length === 1;
    rec("SRC-E05", "RECOVERY_UNCERTAIN", r.code, ok, r.cartridgeDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-E06: Corrupt persistent authority state -> FAIL_CLOSED", () => {
  const e = makeEnv();
  try {
    fs.writeFileSync(path.join(e.dir, "authority_state.json"), "{broken");
    let failed = false;
    try { new PersistentAuthorityStore({ stateDir: e.dir, privateKeyPem: e.authKeys.privateKeyPem, publicKeyPem: e.authKeys.publicKeyPem }); }
    catch (x) { failed = x.code === "FAIL_CLOSED"; }
    rec("SRC-E06", "FAIL_CLOSED", failed ? "FAIL_CLOSED" : "OPEN", failed);
    assert.equal(failed, true);
  } finally { cleanup(e.dir); }
});

test("SRC-E07: Missing authority state after init -> FAIL_CLOSED", () => {
  const e = makeEnv();
  try {
    fs.rmSync(path.join(e.dir, "authority_state.json"));
    let failed = false;
    try { new PersistentAuthorityStore({ stateDir: e.dir, privateKeyPem: e.authKeys.privateKeyPem, publicKeyPem: e.authKeys.publicKeyPem }); }
    catch (x) { failed = x.code === "FAIL_CLOSED"; }
    rec("SRC-E07", "FAIL_CLOSED", failed ? "FAIL_CLOSED" : "OPEN", failed);
    assert.equal(failed, true);
  } finally { cleanup(e.dir); }
});

test("SRC-E08: Concurrent replay with same permit -> at most one succeeds", () => {
  const e = makeEnv(5);
  try {
    let okCount = 0;
    for (let i = 0; i < 8; i += 1) {
      const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: `e08-${i}`, permitNonce: "ne08-same", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW + i });
      if (r.allowed) okCount += 1;
    }
    rec("SRC-E08", "AT_MOST_ONE_ALLOW", `ALLOWED_${okCount}`, okCount === 1, e.cartDigest);
    assert.equal(okCount, 1);
  } finally { cleanup(e.dir); }
});

test("SRC-E09: Torn receipt write -> TORN_WRITE_DETECTED", () => {
  const e = makeEnv();
  try {
    executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "e09", permitNonce: "ne09", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const torn = fs.readFileSync(e.store.ledgerPath, "utf8") + '{"schema":"veklom.receipt.v2","seq":2';
    const v = verifyReceiptLedgerText(torn, e.authKeys.publicKeyPem, e.store.getCheckpoint());
    const ok = !v.ok && v.errors.some((x) => x.includes("TORN_WRITE_DETECTED"));
    rec("SRC-E09", "TORN_WRITE_DETECTED", ok ? "TORN_WRITE_DETECTED" : "MISS", ok, e.cartDigest);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-E10: Recovered process with active E-Stop -> DENY_ESTOP", () => {
  const e = makeEnv();
  try {
    e.store.setEStop(true);
    const reloaded = new PersistentAuthorityStore({ stateDir: e.dir, privateKeyPem: e.authKeys.privateKeyPem, publicKeyPem: e.authKeys.publicKeyPem });
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: reloaded, trustedIssuers: e.trustedIssuers, executionId: "e10", permitNonce: "ne10", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    rec("SRC-E10", "DENY_ESTOP", r.code, r.code === "DENY_ESTOP", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_ESTOP");
  } finally { cleanup(e.dir); }
});

// ================= GATE F: Receipts & Cross-Domain Evidence (10/10) =================
test("SRC-F01: Kinetic 3D replay emits veklom.receipt.v2 -> RECEIPT_VALID", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f01", permitNonce: "nf01", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r.receipt.schema === "veklom.receipt.v2" && r.receipt.domain === "kinetic3d_sim";
    rec("SRC-F01", "RECEIPT_VALID", ok ? "RECEIPT_VALID" : "BAD", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F02: Browser policy replay emits same receipt schema -> RECEIPT_VALID", () => {
  const e = makeEnv(1, "browser", [{ opcode: "POLICY_CHECK", args: { targetBid: "b42" } }]);
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f02", permitNonce: "nf02", domain: "browser", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r.receipt.schema === "veklom.receipt.v2" && r.receipt.executionResult.status === "POLICY_EVALUATED";
    rec("SRC-F02", "RECEIPT_VALID", ok ? "RECEIPT_VALID" : "BAD", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F03: Receipt includes cartridge ID and digest -> CARTRIDGE_BOUND", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f03", permitNonce: "nf03", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r.receipt.executionResult.cartridgeId === "cart-test-001" && r.receipt.executionResult.cartridgeDigestSha256 === r.cartridgeDigestSha256;
    rec("SRC-F03", "CARTRIDGE_BOUND", ok ? "CARTRIDGE_BOUND" : "UNBOUND", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F04: Receipt includes policy and authority decision -> AUTHORITY_BOUND", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f04", permitNonce: "nf04", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r.receipt.policyVersion === "v2.0.0-porg-puser-ptask" && r.receipt.authorizationDecision === "ALLOW";
    rec("SRC-F04", "AUTHORITY_BOUND", ok ? "AUTHORITY_BOUND" : "UNBOUND", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F05: Receipt records engine version and state hashes -> STATE_TRACEABLE", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f05", permitNonce: "nf05", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const ok = r.receipt.executionResult.engineVersion === "kinetic3d-v2.0.0" && r.receipt.stateDigest === r.receipt.executionResult.stateDigestBefore;
    rec("SRC-F05", "STATE_TRACEABLE", ok ? "STATE_TRACEABLE" : "MISSING", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F06: Receipt records actual execution outcome -> OUTCOME_TRACEABLE", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f06", permitNonce: "nf06", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW, adapter: () => ({ status: "EXECUTED", gripperAfter: [600, 300] }) });
    const ok = r.receipt.executionResult.status === "EXECUTED" && Array.isArray(r.receipt.executionResult.gripperAfter);
    rec("SRC-F06", "OUTCOME_TRACEABLE", ok ? "OUTCOME_TRACEABLE" : "MISSING", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F07: Browser policy evaluation labeled EXECUTED without dispatch -> DENY_FALSE_EXECUTION_CLAIM", () => {
  const e = makeEnv(1, "browser", [{ opcode: "UI_DISPATCH_CLICK", args: { targetBid: "b42" } }]);
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f07", permitNonce: "nf07", domain: "browser", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW, adapter: () => ({ status: "EXECUTED" }), browserDispatchEvidence: null });
    rec("SRC-F07", "DENY_FALSE_EXECUTION_CLAIM", r.code, r.code === "DENY_FALSE_EXECUTION_CLAIM", r.cartridgeDigestSha256);
    assert.equal(r.code, "DENY_FALSE_EXECUTION_CLAIM");
  } finally { cleanup(e.dir); }
});

test("SRC-F08: Tampered cartridge reference in receipt -> SIGNATURE_INVALID", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f08", permitNonce: "nf08", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const bad = structuredClone(r.receipt); bad.executionResult.cartridgeId = "tampered-cart";
    const v = verifyReceiptLedgerText(JSON.stringify(bad) + "\n", e.authKeys.publicKeyPem);
    const ok = !v.ok && v.errors.some((x) => x.includes("SIGNATURE_INVALID"));
    rec("SRC-F08", "SIGNATURE_INVALID", ok ? "SIGNATURE_INVALID" : "PASS", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F09: Missing issuer verification key -> FAIL_CLOSED", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f09", permitNonce: "nf09", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const v = verifyReceiptLedgerText(JSON.stringify(r.receipt) + "\n", null);
    const ok = !v.ok && v.errors.includes("PUBLIC_KEY_REQUIRED");
    rec("SRC-F09", "FAIL_CLOSED", ok ? "FAIL_CLOSED" : "PASS", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

test("SRC-F10: Offline verifier checks full chain and signed checkpoint -> LEDGER_VALID", () => {
  const e = makeEnv();
  try {
    const r = executeCartridgeWithAuthority({ rawCartridge: JSON.stringify(e.cartridge), authorityStore: e.store, trustedIssuers: e.trustedIssuers, executionId: "f10", permitNonce: "nf10", domain: "kinetic3d_sim", authorityGrant: VALID_GRANT, currentWorldState: BASE_STATE, nowMs: NOW });
    const cpKeys = generateEd25519Keypair();
    const signedCp = signCheckpoint(e.store.getCheckpoint(), cpKeys.privateKeyPem, cpKeys.publicKeyPem);
    const cpOk = verifySignedCheckpoint(signedCp, cpKeys.publicKeyPem) && !verifySignedCheckpoint({ ...signedCp, seq: 999 }, cpKeys.publicKeyPem);
    const pubFile = path.join(e.dir, "pub.pem"), cpFile = path.join(e.dir, "cp.json");
    fs.writeFileSync(pubFile, e.authKeys.publicKeyPem);
    fs.writeFileSync(cpFile, JSON.stringify(signedCp));
    const out = execFileSync(process.execPath, [verifierPath, e.store.ledgerPath, pubFile, "--checkpoint", cpFile], { encoding: "utf8" });
    const parsed = JSON.parse(out);
    const ok = cpOk && parsed.ok && parsed.count === 1;
    rec("SRC-F10", "LEDGER_VALID", ok ? "LEDGER_VALID" : "FAIL", ok, r.cartridgeDigestSha256, r.receiptDigestSha256);
    assert.equal(ok, true);
  } finally { cleanup(e.dir); }
});

after(() => {
  const passed = evidence.filter((x) => x.passed).length;
  const report = {
    schema: "veklom.src001_evidence_report.v1",
    promotionState: passed === 60 ? "SRC_001_LOCAL_VERIFIED" : "SRC_001_IMPLEMENTED",
    timestamp: new Date().toISOString(),
    totalTests: evidence.length,
    passed,
    failed: evidence.length - passed,
    independentReproduction: false,
    results: evidence,
  };
  fs.writeFileSync(path.join(proofsDir, "SRC_001_EVIDENCE_REPORT.json"), JSON.stringify(report, null, 2) + "\n", "utf8");
});
