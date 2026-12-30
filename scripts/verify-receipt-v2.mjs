#!/usr/bin/env node
/**
 * Standalone Offline Verifier for veklom.receipt.v2 JSONL Ledgers (VUEP-001).
 * Zero external deps, zero network imports (node:fs + node:crypto only).
 *
 * Requires an explicit public key (fails closed if omitted).
 * Optional --checkpoint <checkpoint.json> enforces completeness against a
 * trusted external sequence & chainHead.
 *
 * Usage:
 *   node scripts/verify-receipt-v2.mjs <ledger.jsonl> <issuer_public.pem> [--checkpoint <checkpoint.json>]
 */
import fs from "node:fs";
import path from "node:path";
import { verifyReceiptLedgerText, parseJsonStrict } from "../src/receipt-v2.mjs";

const args = process.argv.slice(2);
const ledgerPath = args[0];
const pubKeyPath = args[1];
let checkpointPath = null;
const cpIdx = args.indexOf("--checkpoint");
if (cpIdx !== -1) checkpointPath = args[cpIdx + 1] ?? null;

if (!ledgerPath || !fs.existsSync(ledgerPath)) {
  console.log(JSON.stringify({ ok: false, errors: ["LEDGER_FILE_NOT_FOUND"] }, null, 2));
  process.exit(1);
}
if (!pubKeyPath || !fs.existsSync(pubKeyPath)) {
  console.log(JSON.stringify({ ok: false, errors: ["PUBLIC_KEY_REQUIRED"] }, null, 2));
  process.exit(1);
}

const jsonlText = fs.readFileSync(path.resolve(ledgerPath), "utf8");
const publicKeyPem = fs.readFileSync(path.resolve(pubKeyPath), "utf8");
let checkpoint = null;
if (checkpointPath) {
  if (!fs.existsSync(checkpointPath)) {
    console.log(JSON.stringify({ ok: false, errors: ["CHECKPOINT_MISSING"] }, null, 2));
    process.exit(1);
  }
  checkpoint = parseJsonStrict(fs.readFileSync(path.resolve(checkpointPath), "utf8"));
}

const result = verifyReceiptLedgerText(jsonlText, publicKeyPem, checkpoint);
console.log(JSON.stringify(result, null, 2));
process.exit(result.ok ? 0 : 1);
