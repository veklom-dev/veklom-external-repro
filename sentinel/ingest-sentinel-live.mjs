#!/usr/bin/env node
/**
 * Microsoft Sentinel Logs Ingestion API uploader for verified veklom.receipt.v2 ledgers.
 * Zero hardcoded credentials — reads strictly from environment variables:
 *   - AZURE_DCE_ENDPOINT   (e.g. https://<name>.canadacentral-1.ingest.monitor.azure.com)
 *   - AZURE_DCR_ID         (dcr-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx)
 *   - AZURE_STREAM_NAME    (default: Custom-VeklomExecutionReceipts_CL)
 *   - AZURE_BEARER_TOKEN   (short-lived OAuth token for https://monitor.azure.com/.default)
 *
 * Usage:
 *   node sentinel/ingest-sentinel-live.mjs <ledger.jsonl> <issuer_public.pem> [--checkpoint <checkpoint.json>] [--dry-run]
 */
import fs from "node:fs";
import path from "node:path";
import { parseJsonStrict } from "../src/receipt-v2.mjs";
import { exportLedgerToSentinelBatch, SENTINEL_TABLE_NAME } from "./export-sentinel-bundle.mjs";

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const filtered = args.filter((a) => a !== "--dry-run");
const cpIdx = filtered.indexOf("--checkpoint");
let checkpointPath = null;
if (cpIdx !== -1) {
  checkpointPath = filtered[cpIdx + 1] ?? null;
  filtered.splice(cpIdx, 2);
}

const [ledgerPath, pubKeyPath] = filtered;
if (!ledgerPath || !fs.existsSync(ledgerPath)) {
  console.log(JSON.stringify({ ok: false, error: "LEDGER_FILE_NOT_FOUND" }, null, 2));
  process.exit(1);
}
if (!pubKeyPath || !fs.existsSync(pubKeyPath)) {
  console.log(JSON.stringify({ ok: false, error: "PUBLIC_KEY_REQUIRED" }, null, 2));
  process.exit(1);
}

const jsonlText = fs.readFileSync(path.resolve(ledgerPath), "utf8");
const pubKeyPem = fs.readFileSync(path.resolve(pubKeyPath), "utf8");
const checkpoint = checkpointPath
  ? parseJsonStrict(fs.readFileSync(path.resolve(checkpointPath), "utf8"))
  : null;

// Fail closed: refuse to upload any ledger that fails offline cryptographic verification
const exported = exportLedgerToSentinelBatch(jsonlText, pubKeyPem, checkpoint);
if (!exported.ok) {
  console.log(JSON.stringify({ ok: false, error: exported.error, details: exported.details }, null, 2));
  process.exit(1);
}

if (dryRun) {
  console.log(
    JSON.stringify(
      {
        ok: true,
        mode: "DRY_RUN",
        table: exported.table,
        recordCount: exported.count,
        batchSha256: exported.batchSha256,
        liveTenantIngestion: "NOT_DEMONSTRATED",
      },
      null,
      2
    )
  );
  process.exit(0);
}

const dce = process.env.AZURE_DCE_ENDPOINT;
const dcr = process.env.AZURE_DCR_ID;
const stream = process.env.AZURE_STREAM_NAME || `Custom-${SENTINEL_TABLE_NAME}`;
const token = process.env.AZURE_BEARER_TOKEN;

if (!dce || !dcr || !token) {
  console.log(
    JSON.stringify(
      {
        ok: false,
        error: "AZURE_CREDENTIALS_REQUIRED",
        requiredEnv: ["AZURE_DCE_ENDPOINT", "AZURE_DCR_ID", "AZURE_BEARER_TOKEN"],
      },
      null,
      2
    )
  );
  process.exit(2);
}

const url = `${dce.replace(/\/+$/, "")}/dataCollectionRules/${encodeURIComponent(dcr)}/streams/${encodeURIComponent(stream)}?api-version=2023-01-01`;
const resp = await fetch(url, {
  method: "POST",
  headers: {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify(exported.records),
});

console.log(
  JSON.stringify(
    {
      ok: resp.status === 204,
      httpStatus: resp.status,
      table: exported.table,
      recordCount: exported.count,
      batchSha256: exported.batchSha256,
      liveTenantIngestion: resp.status === 204 ? "INGESTED_HTTP_204" : "FAILED",
    },
    null,
    2
  )
);
process.exit(resp.status === 204 ? 0 : 1);
