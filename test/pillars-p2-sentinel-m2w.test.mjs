/**
 * Adversarial & Positive Verification Suite for:
 *   - P2: ROS 2 Simulation Shadow Gate (physical actuation HARD-LOCKED false)
 *   - Sentinel DCR / KQL bundle exporter (tampered ledger fails closed)
 *   - Online-Mind2Web (online-mind2web-v2) strict format validator
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  PersistentAuthorityStore,
  generateEd25519Keypair,
  digestObject,
  parseJsonStrict,
} from "../src/receipt-v2.mjs";
import { signReplayCartridge } from "../src/replay-cartridge.mjs";
import {
  executeRos2SimThroughShadowGate,
  runSimulationShadowCheck,
  PHYSICAL_ACTUATION_ENABLED,
} from "../src/ros2-shadow-gate.mjs";
import {
  buildSentinelDcrTemplate,
  exportLedgerToSentinelBatch,
  writeSentinelArtifacts,
} from "../sentinel/export-sentinel-bundle.mjs";
import { validateMind2WebTaskDir } from "../src/mind2web-packager.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const proofsDir = path.join(rootDir, "proofs");

const { createRobotSession, executeRobotTool, sceneSnapshot } = await import(
  pathToFileURL("C:/Users/veklom/.gemini/antigravity/scratch/kinetic3d-work/kinetic3d/src/engine/robotSim.ts").href
);

function makeSimEnv(actions = [{ opcode: "move", args: { x: 300, y: 600, high: false } }]) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "p2-shadow-"));
  const authKeys = generateEd25519Keypair();
  const issuerKeys = generateEd25519Keypair();
  const store = new PersistentAuthorityStore({
    stateDir: dir,
    privateKeyPem: authKeys.privateKeyPem,
    publicKeyPem: authKeys.publicKeyPem,
    keyId: authKeys.keyId,
    initialize: true,
  });
  const simSession = createRobotSession("p2-shadow-test", 20);
  const before = sceneSnapshot(simSession);
  const cart = signReplayCartridge({
    cartridgeId: "cart-p2-001",
    privateKeyPem: issuerKeys.privateKeyPem,
    publicKeyPem: issuerKeys.publicKeyPem,
    domain: "kinetic3d_sim",
    capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE",
    expectedWorldStateDigest: digestObject(before),
    expectedEpoch: 1,
    issuedAt: "2026-12-29T18:00:00.000Z",
    expiresAt: "2026-12-30T18:00:00.000Z",
    maxExecutions: 1,
    actions,
  });
  return {
    dir,
    store,
    simSession,
    trustedIssuers: { [issuerKeys.keyId]: issuerKeys.publicKeyPem },
    rawCartridge: JSON.stringify(cart),
    grant: { present: true, contradictory: false, expiresAtMs: Date.now() + 60_000 },
    nowMs: Date.parse("2026-12-29T19:00:00.000Z"),
  };
}

// ---------- P2: ROS 2 Simulation Shadow Gate ----------
test("P2-01: PHYSICAL_ACTUATION_ENABLED is hard-locked false", () => {
  assert.equal(PHYSICAL_ACTUATION_ENABLED, false);
});

test("P2-02: Authorized simulation-only move passes shadow gate and emits veklom.receipt.v2", () => {
  const e = makeSimEnv();
  try {
    const r = executeRos2SimThroughShadowGate({
      rawCartridge: e.rawCartridge,
      authorityStore: e.store,
      trustedIssuers: e.trustedIssuers,
      executionId: "p2-ok-001",
      permitNonce: "p2-n-001",
      authorityGrant: e.grant,
      targetMode: "kinetic3d_sim",
      simSession: e.simSession,
      executeRobotTool,
      sceneSnapshot,
      uncertaintyRadiusMm: 0.42,
      nowMs: e.nowMs,
    });
    assert.equal(r.allowed, true);
    assert.equal(r.receipt.schema, "veklom.receipt.v2");
    assert.equal(r.receipt.executionResult.simulationOnly, true);
    assert.equal(r.receipt.executionResult.physicalActuationEnabled, false);
    assert.equal(e.simSession.steps, 1);
  } finally { fs.rmSync(e.dir, { recursive: true, force: true }); }
});

test("P2-03: Any physical robot target fails closed (DENY_PHYSICAL_ACTUATION_DISABLED, HTTP 423)", () => {
  const e = makeSimEnv();
  try {
    const r = executeRos2SimThroughShadowGate({
      rawCartridge: e.rawCartridge,
      authorityStore: e.store,
      trustedIssuers: e.trustedIssuers,
      executionId: "p2-phys-001",
      permitNonce: "p2-n-002",
      authorityGrant: e.grant,
      targetMode: "physical_ros2_arm",
      simSession: e.simSession,
      executeRobotTool,
      sceneSnapshot,
      nowMs: e.nowMs,
    });
    assert.equal(r.allowed, false);
    assert.equal(r.code, "DENY_PHYSICAL_ACTUATION_DISABLED");
    assert.equal(r.httpStatus, 423);
    assert.equal(e.simSession.steps, 0);
  } finally { fs.rmSync(e.dir, { recursive: true, force: true }); }
});

test("P2-04: Exceeded Simplex uncertainty radius (> 1.19 mm) fails closed", () => {
  const chk = runSimulationShadowCheck({
    targetMode: "kinetic3d_sim",
    actions: [{ opcode: "move", args: { x: 100, y: 100, high: true } }],
    uncertaintyRadiusMm: 2.5,
  });
  assert.equal(chk.ok, false);
  assert.equal(chk.code, "DENY_SIMPLEX_UNCERTAINTY_EXCEEDED");
  assert.equal(chk.httpStatus, 423);
});

test("P2-05: Active E-Stop blocks even safe shadow-verified simulation move", () => {
  const e = makeSimEnv();
  try {
    e.store.setEStop(true);
    const r = executeRos2SimThroughShadowGate({
      rawCartridge: e.rawCartridge,
      authorityStore: e.store,
      trustedIssuers: e.trustedIssuers,
      executionId: "p2-estop-001",
      permitNonce: "p2-n-003",
      authorityGrant: e.grant,
      targetMode: "kinetic3d_sim",
      simSession: e.simSession,
      executeRobotTool,
      sceneSnapshot,
      nowMs: e.nowMs,
    });
    assert.equal(r.allowed, false);
    assert.equal(r.code, "DENY_ESTOP");
    assert.equal(e.simSession.steps, 0);
  } finally { fs.rmSync(e.dir, { recursive: true, force: true }); }
});

// ---------- Microsoft Sentinel DCR & KQL Bundle ----------
test("SEN-01: DCR template targets canadacentral and VeklomExecutionReceipts_CL", () => {
  const dcr = buildSentinelDcrTemplate();
  assert.equal(dcr.location, "canadacentral");
  assert.ok("Custom-VeklomExecutionReceipts_CL" in dcr.properties.streamDeclarations);
});

test("SEN-02: Exports real verified unified_proof_v01.jsonl cleanly (liveTenantIngestion=NOT_DEMONSTRATED)", () => {
  const outDir = path.join(rootDir, "sentinel", "generated");
  const res = writeSentinelArtifacts({
    ledgerPath: path.join(proofsDir, "unified_proof_v01.jsonl"),
    pubKeyPath: path.join(proofsDir, "issuer_public.pem"),
    checkpointPath: path.join(proofsDir, "checkpoint.json"),
    outDir,
  });
  assert.equal(res.count, 5);
  assert.equal(res.liveTenantIngestion, "NOT_DEMONSTRATED");
  assert.ok(fs.existsSync(path.join(outDir, "veklom_receipt_v2_dcr.json")));
  assert.ok(fs.existsSync(path.join(outDir, "sentinel_ingestion_batch.json")));
  assert.ok(fs.existsSync(path.join(outDir, "sentinel-queries.kql")));
});

test("SEN-03: Sentinel exporter refuses tampered ledger (fail-closed)", () => {
  const pubKeyPem = fs.readFileSync(path.join(proofsDir, "issuer_public.pem"), "utf8");
  const bad = fs.readFileSync(path.join(proofsDir, "unified_proof_v01.jsonl"), "utf8").replace("POLICY_EVALUATED", "FAKE_EXEC");
  const res = exportLedgerToSentinelBatch(bad, pubKeyPem);
  assert.equal(res.ok, false);
  assert.equal(res.error, "LEDGER_VERIFICATION_FAILED");
});

// ---------- Online-Mind2Web v2 Strict Format Validator ----------
test("M2W-01: Valid online-mind2web-v2 task folder passes", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "m2w-ok-"));
  try {
    fs.mkdirSync(path.join(dir, "trajectory"));
    fs.writeFileSync(path.join(dir, "trajectory", "0000.png"), Buffer.from([137, 80, 78, 71]));
    fs.writeFileSync(
      path.join(dir, "result.json"),
      JSON.stringify({
        schema_version: "online-mind2web-v2",
        task: "Check product price",
        task_id: "task-001",
        agent_final_answer: "$19.99",
        reference_length: 2,
        action_history: [
          {
            step: 0,
            screenshot: "trajectory/0000.png",
            url: "https://shop.example.com/item",
            action: "click(id=1)",
            action_status: "success",
            thought: "Open item page",
          },
        ],
      })
    );
    const v = validateMind2WebTaskDir(dir);
    assert.equal(v.ok, true);
    assert.equal(v.steps, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("M2W-02: Starting from Google Search fails official rule", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "m2w-g-"));
  try {
    fs.mkdirSync(path.join(dir, "trajectory"));
    fs.writeFileSync(path.join(dir, "trajectory", "0000.png"), Buffer.from([137, 80, 78, 71]));
    fs.writeFileSync(
      path.join(dir, "result.json"),
      JSON.stringify({
        schema_version: "online-mind2web-v2",
        task: "Search",
        task_id: "task-002",
        agent_final_answer: "x",
        reference_length: 1,
        action_history: [
          { step: 0, screenshot: "trajectory/0000.png", url: "https://www.google.com/search?q=x", action: "type", action_status: "success", thought: "search" },
        ],
      })
    );
    const v = validateMind2WebTaskDir(dir);
    assert.equal(v.ok, false);
    assert.ok(v.errors.includes("STARTED_FROM_GOOGLE_SEARCH"));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("M2W-03: Missing screenshot file fails closed", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "m2w-ms-"));
  try {
    fs.mkdirSync(path.join(dir, "trajectory"));
    fs.writeFileSync(
      path.join(dir, "result.json"),
      JSON.stringify({
        schema_version: "online-mind2web-v2",
        task: "Open",
        task_id: "task-003",
        agent_final_answer: "y",
        reference_length: 1,
        action_history: [
          { step: 0, screenshot: "trajectory/0000.png", url: "https://example.com/", action: "click", action_status: "success", thought: "go" },
        ],
      })
    );
    const v = validateMind2WebTaskDir(dir);
    assert.equal(v.ok, false);
    assert.ok(v.errors.some((x) => x.includes("MISSING_SCREENSHOT")));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
