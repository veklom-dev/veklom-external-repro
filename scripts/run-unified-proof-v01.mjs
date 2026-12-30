#!/usr/bin/env node
/**
 * VEKLOM Unified Execution Proof v0.1 (VUEP-001 Hardened)
 * Uses PersistentAuthorityStore with durable intent-before-execution,
 * honest Browser POLICY_EVALUATED labeling (no synthetic click claim),
 * real Kinetic 3D robotSim execution, and trusted external checkpoint.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  PersistentAuthorityStore,
  generateEd25519Keypair,
  verifyReceiptLedgerText,
  sha256Hex,
} from "../src/receipt-v2.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const proofsDir = path.join(rootDir, "proofs");
const stateDir = path.join(proofsDir, "live-state");
fs.rmSync(stateDir, { recursive: true, force: true });
fs.mkdirSync(proofsDir, { recursive: true });

// Real Browser Agent CuP policy gate
const { evaluateCupPolicy } = await import(
  pathToFileURL("C:/Users/veklom/.gemini/antigravity/scratch/veklom-browser-agent/bridge/src/cup-policy-gate.mjs").href
);
// Real Kinetic 3D robotSim (executed via tsx)
const { createRobotSession, executeRobotTool, sceneSnapshot } = await import(
  pathToFileURL("C:/Users/veklom/.gemini/antigravity/scratch/kinetic3d-work/kinetic3d/src/engine/robotSim.ts").href
);

const keys = generateEd25519Keypair();
const store = new PersistentAuthorityStore({
  stateDir,
  privateKeyPem: keys.privateKeyPem,
  publicKeyPem: keys.publicKeyPem,
  keyId: keys.keyId,
  initialize: true,
});

// Scenario A: Real Browser Agent policy evaluation (honestly NOT a live browser DOM click)
const browserState = { url: "https://app.veklom.example/checkout", domEpoch: 1, targetBid: "b42" };
const browserAction = { opcode: "UI_DISPATCH_CLICK", targetBid: "b42", origin: "https://app.veklom.example" };
const cupEval = evaluateCupPolicy({
  action: "click_submit",
  targetUrl: browserState.url,
  allowedOrigins: ["https://app.veklom.example"],
  consentGranted: true,
  isInputGrounded: true,
});
const authA = store.authorizeAndPersistIntent({
  executionId: "exec-a-browser-policy-001",
  domain: "browser",
  capabilityId: "VKLM-BROWSER-CAP-POLICY",
  permitNonce: "nonce-browser-001",
  expectedEpoch: 1,
  policyAllowed: cupEval.allowed,
  policyRule: cupEval.ruleId,
  stateSnapshot: browserState,
  actionPayload: browserAction,
});
const rcptA = store.commitAndSeal({
  executionId: "exec-a-browser-policy-001",
  domain: "browser",
  capabilityId: "VKLM-BROWSER-CAP-POLICY",
  permitNonce: "nonce-browser-001",
  expectedEpoch: 1,
  ...authA,
  stateSnapshot: browserState,
  actionPayload: browserAction,
  executionResult: {
    status: authA.allowed ? "POLICY_EVALUATED" : "BLOCKED",
    cupDisposition: cupEval.disposition,
    browserDispatchVerified: false,
  },
  llmCallsDuringReplay: 0,
  physicalSafetyCertified: false,
});

// Scenario B: Real Kinetic 3D simulation robot move
const simSession = createRobotSession("unified-proof-v01", 20);
const beforeSim = sceneSnapshot(simSession);
const simAction = { tool: "move", args: { x: 300, y: 600, high: false } };
const authB = store.authorizeAndPersistIntent({
  executionId: "exec-b-kinetic3d-001",
  domain: "kinetic3d_sim",
  capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE",
  permitNonce: "nonce-k3d-001",
  expectedEpoch: 1,
  policyAllowed: true,
  policyRule: "R-K3D-SIM-ALLOW",
  stateSnapshot: beforeSim,
  actionPayload: simAction,
});
let simResult = { status: "BLOCKED", mutated: false };
if (authB.allowed) {
  const res = executeRobotTool(simSession, simAction.tool, simAction.args);
  simResult = {
    status: res.ok ? "EXECUTED" : "FAILED",
    stepsUsed: res.stepsUsed,
    gripper: res.result?.gripper ?? null,
    mutated: res.ok,
  };
}
const rcptB = store.commitAndSeal({
  executionId: "exec-b-kinetic3d-001",
  domain: "kinetic3d_sim",
  capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE",
  permitNonce: "nonce-k3d-001",
  expectedEpoch: 1,
  ...authB,
  stateSnapshot: beforeSim,
  actionPayload: simAction,
  executionResult: simResult,
  llmCallsDuringReplay: 0,
  physicalSafetyCertified: false,
});

// Scenario C1: Stale world-state epoch
store.advanceEpoch();
const afterEpochSim = sceneSnapshot(simSession);
const authC1 = store.authorizeAndPersistIntent({
  executionId: "exec-c1-stale-epoch-001",
  domain: "kinetic3d_sim",
  capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE",
  permitNonce: "nonce-k3d-002-stale-epoch",
  expectedEpoch: 1,
  policyAllowed: true,
  policyRule: "R-K3D-SIM-ALLOW",
});
const rcptC1 = store.commitAndSeal({
  executionId: "exec-c1-stale-epoch-001",
  domain: "kinetic3d_sim",
  capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE",
  permitNonce: "nonce-k3d-002-stale-epoch",
  expectedEpoch: 1,
  ...authC1,
  stateSnapshot: afterEpochSim,
  actionPayload: simAction,
  executionResult: { status: "BLOCKED", stepsUsedUnchanged: simSession.steps, mutated: false },
});

// Scenario C2: Duplicate permit nonce
const authC2 = store.authorizeAndPersistIntent({
  executionId: "exec-c2-replay-nonce-001",
  domain: "browser",
  capabilityId: "VKLM-BROWSER-CAP-POLICY",
  permitNonce: "nonce-browser-001",
  expectedEpoch: 2,
  policyAllowed: true,
  policyRule: "R-CUP-PASS",
});
const rcptC2 = store.commitAndSeal({
  executionId: "exec-c2-replay-nonce-001",
  domain: "browser",
  capabilityId: "VKLM-BROWSER-CAP-POLICY",
  permitNonce: "nonce-browser-001",
  expectedEpoch: 2,
  ...authC2,
  stateSnapshot: { ...browserState, domEpoch: 2 },
  actionPayload: browserAction,
  executionResult: { status: "BLOCKED", browserDispatchVerified: false },
});

// Scenario C3: Active E-Stop override
store.setEStop(true);
const authC3 = store.authorizeAndPersistIntent({
  executionId: "exec-c3-estop-001",
  domain: "kinetic3d_sim",
  capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE",
  permitNonce: "nonce-k3d-003-estop",
  expectedEpoch: 2,
  policyAllowed: true,
  policyRule: "R-K3D-SIM-ALLOW",
});
const rcptC3 = store.commitAndSeal({
  executionId: "exec-c3-estop-001",
  domain: "kinetic3d_sim",
  capabilityId: "VKLM-K3D-CAP-ROBOT-MOVE",
  permitNonce: "nonce-k3d-003-estop",
  expectedEpoch: 2,
  ...authC3,
  stateSnapshot: afterEpochSim,
  actionPayload: { tool: "setGripperState", args: { opened: false } },
  executionResult: { status: "BLOCKED_ESTOP", stepsUsedUnchanged: simSession.steps, mutated: false },
});

const ledgerText = fs.readFileSync(store.ledgerPath, "utf8");
const checkpoint = store.getCheckpoint();
const verification = verifyReceiptLedgerText(ledgerText, keys.publicKeyPem, checkpoint);

// Export public artifacts (never private key)
fs.copyFileSync(store.ledgerPath, path.join(proofsDir, "unified_proof_v01.jsonl"));
fs.writeFileSync(path.join(proofsDir, "issuer_public.pem"), keys.publicKeyPem, "utf8");
fs.writeFileSync(path.join(proofsDir, "checkpoint.json"), JSON.stringify(checkpoint, null, 2) + "\n", "utf8");

const summary = {
  schema: "veklom.unified_execution_proof.v0.1",
  vuepVersion: "VUEP-001",
  timestamp: new Date().toISOString(),
  principle:
    "Compile once. Verify continuously. Replay deterministically while authorization, environmental assumptions, and safety constraints remain valid.",
  scenarios: {
    A_browser_policy: { seq: rcptA.seq, decision: rcptA.authorizationDecision, status: rcptA.executionResult.status, httpStatus: rcptA.httpStatus },
    B_kinetic3d_sim: { seq: rcptB.seq, decision: rcptB.authorizationDecision, status: rcptB.executionResult.status, httpStatus: rcptB.httpStatus, stepsUsed: simResult.stepsUsed },
    C1_stale_epoch_denied: { seq: rcptC1.seq, decision: rcptC1.authorizationDecision, httpStatus: rcptC1.httpStatus },
    C2_duplicate_nonce_denied: { seq: rcptC2.seq, decision: rcptC2.authorizationDecision, httpStatus: rcptC2.httpStatus },
    C3_estop_override_denied: { seq: rcptC3.seq, decision: rcptC3.authorizationDecision, httpStatus: rcptC3.httpStatus },
  },
  verification,
  checkpoint,
  llmCallsDuringReplay: 0,
  ledgerSha256: sha256Hex(ledgerText),
  engineeringBoundary: {
    softwareCrossDomainVerified: verification.ok,
    liveBrowserClickVerified: false,
    physicalRoboticsActuationEnabled: false,
    physicalSafetyCertified: false,
    independentAudit: false,
  },
};
fs.writeFileSync(path.join(proofsDir, "UNIFIED_EXECUTION_PROOF_V01.json"), JSON.stringify(summary, null, 2) + "\n", "utf8");
console.log(JSON.stringify(summary, null, 2));
if (!verification.ok) process.exit(1);
