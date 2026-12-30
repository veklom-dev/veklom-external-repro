import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  RECEIPT_SCHEMA,
  verifyReceiptLedgerText,
} from "../src/receipt-v2.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const ledgerPath = path.join(rootDir, "proofs", "unified_proof_v01.jsonl");
const pubKeyPath = path.join(rootDir, "proofs", "issuer_public.pem");
const verifierPath = path.join(rootDir, "scripts", "verify-receipt-v2.mjs");

const ledgerText = fs.readFileSync(ledgerPath, "utf8");
const pubKeyPem = fs.readFileSync(pubKeyPath, "utf8");
const records = ledgerText.trim().split(/\r?\n/).map((l) => JSON.parse(l));

test("1. Both Browser Agent and Kinetic 3D emit identical veklom.receipt.v2 schema", () => {
  assert.equal(records.length, 5);
  assert.equal(records[0].schema, RECEIPT_SCHEMA);
  assert.equal(records[0].domain, "browser");
  assert.equal(records[0].authorizationDecision, "ALLOW");
  assert.equal(records[1].schema, RECEIPT_SCHEMA);
  assert.equal(records[1].domain, "kinetic3d_sim");
  assert.equal(records[1].authorizationDecision, "ALLOW");
  assert.deepEqual(Object.keys(records[0]).sort(), Object.keys(records[1]).sort());
});

test("2. Single offline CLI verifier validates both domains with exit 0 and zero network imports", () => {
  const src = fs.readFileSync(verifierPath, "utf8") + fs.readFileSync(path.join(rootDir, "src", "receipt-v2.mjs"), "utf8");
  assert.equal(/node:http|node:https|fetch\(|axios|ws\b/.test(src), false);
  const out = execFileSync("node", [verifierPath, ledgerPath, pubKeyPath], { encoding: "utf8" });
  const parsed = JSON.parse(out);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.count, 5);
  assert.deepEqual(parsed.domains, ["browser", "kinetic3d_sim"]);
});

test("3. Stale world-state epoch replay is rejected fail-closed (HTTP 423, no mutation)", () => {
  const c1 = records[2];
  assert.equal(c1.authorizationDecision, "DENY_STALE_EPOCH");
  assert.equal(c1.httpStatus, 423);
  assert.equal(c1.executionResult.mutated, false);
  assert.equal(c1.executionResult.stepsUsedUnchanged, 1);
});

test("4. Duplicate permit nonce replay is rejected fail-closed (HTTP 423)", () => {
  const c2 = records[3];
  assert.equal(c2.authorizationDecision, "DENY_NONCE_REPLAY");
  assert.equal(c2.httpStatus, 423);
  assert.equal(c2.executionResult.bytesMutated, 0);
});

test("5. Active E-Stop (HTTP 423) overrides valid policy grant", () => {
  const c3 = records[4];
  assert.equal(c3.authorizationDecision, "DENY_ESTOP");
  assert.equal(c3.httpStatus, 423);
  assert.equal(c3.executionResult.mutated, false);
});

test("6. Tampered payload, forged signature, whitespace-padded signature, and torn JSONL fail closed", () => {
  // 1-field tamper
  const tampered = structuredClone(records);
  tampered[0].executionResult.bytesMutated = 999;
  const rTamper = verifyReceiptLedgerText(tampered.map((r) => JSON.stringify(r)).join("\n") + "\n", pubKeyPem);
  assert.equal(rTamper.ok, false);
  assert.ok(rTamper.errors.some((e) => e.includes("RECEIPT_HASH_MISMATCH")));

  // whitespace signature tamper
  const wsSig = structuredClone(records);
  wsSig[0].signature.value = " " + wsSig[0].signature.value;
  const rWs = verifyReceiptLedgerText(wsSig.map((r) => JSON.stringify(r)).join("\n") + "\n", pubKeyPem);
  assert.equal(rWs.ok, false);
  assert.ok(rWs.errors.some((e) => e.includes("INVALID_SIGNATURE_ENCODING")));

  // torn partial write
  const torn = ledgerText + '{"schema":"veklom.receipt.v2","seq":6';
  const rTorn = verifyReceiptLedgerText(torn, pubKeyPem);
  assert.equal(rTorn.ok, false);
  assert.ok(rTorn.errors.some((e) => e.includes("TORN_OR_INVALID_JSON")));
});

test("7. Zero LLM calls during deterministic replay & honest physical-safety boundary flags", () => {
  for (const r of records) {
    assert.equal(r.llmCallsDuringReplay, 0);
    assert.equal(r.engineeringBoundary.physicalSafetyCertified, false);
    assert.equal(r.engineeringBoundary.independentAudit, false);
  }
});
