/**
 * Microsoft Sentinel DCR Schema & veklom.receipt.v2 Ingestion Exporter.
 * Zero network calls, zero fake tenant claims:
 *   - SCHEMA_AND_EXPORT_VERIFIED_LOCAL = true
 *   - LIVE_TENANT_INGESTION = NOT_DEMONSTRATED (requires real Azure Log Analytics workspace + DCR endpoint)
 */
import fs from "node:fs";
import { verifyReceiptLedgerText, parseJsonStrict, sha256Hex } from "../src/receipt-v2.mjs";

export const SENTINEL_TABLE_NAME = "VeklomExecutionReceipts_CL";

export function buildSentinelDcrTemplate() {
  return {
    type: "Microsoft.Insights/dataCollectionRules",
    apiVersion: "2023-03-11",
    name: "dcr-veklom-receipt-v2",
    location: "canadacentral",
    properties: {
      streamDeclarations: {
        [`Custom-${SENTINEL_TABLE_NAME}`]: {
          columns: [
            { name: "TimeGenerated", type: "datetime" },
            { name: "Schema", type: "string" },
            { name: "Seq", type: "int" },
            { name: "ExecutionId", type: "string" },
            { name: "Domain", type: "string" },
            { name: "CapabilityId", type: "string" },
            { name: "PermitNonce", type: "string" },
            { name: "AuthorizationDecision", type: "string" },
            { name: "HttpStatus", type: "int" },
            { name: "RuleId", type: "string" },
            { name: "PolicyVersion", type: "string" },
            { name: "ExpectedEpoch", type: "int" },
            { name: "WorldStateEpoch", type: "int" },
            { name: "StateDigest", type: "string" },
            { name: "ActionDigest", type: "string" },
            { name: "PrevReceiptHash", type: "string" },
            { name: "ReceiptHash", type: "string" },
            { name: "SignatureAlg", type: "string" },
            { name: "KeyId", type: "string" },
            { name: "SignatureValue", type: "string" },
            { name: "PhysicalSafetyCertified", type: "boolean" },
            { name: "IndependentAudit", type: "boolean" },
          ],
        },
      },
      dataFlows: [
        {
          streams: [`Custom-${SENTINEL_TABLE_NAME}`],
          destinations: ["la-veklom-workspace"],
          transformKql: "source",
          outputStream: `Custom-${SENTINEL_TABLE_NAME}`,
        },
      ],
    },
  };
}

/**
 * Transform a verified veklom.receipt.v2 JSONL ledger into a Sentinel DCR batch.
 * Fails closed if offline cryptographic verification fails.
 */
export function exportLedgerToSentinelBatch(jsonlText, publicKeyPem, checkpoint = null) {
  const verification = verifyReceiptLedgerText(jsonlText, publicKeyPem, checkpoint);
  if (!verification.ok) {
    return {
      ok: false,
      error: "LEDGER_VERIFICATION_FAILED",
      details: verification.errors,
      records: [],
    };
  }

  const lines = jsonlText.split(/\r?\n/).filter((l) => l.length > 0);
  const records = lines.map((line) => {
    const r = parseJsonStrict(line);
    return {
      TimeGenerated: r.timestamp,
      Schema: r.schema,
      Seq: r.seq,
      ExecutionId: r.executionId,
      Domain: r.domain,
      CapabilityId: r.capabilityId,
      PermitNonce: r.permitNonce,
      AuthorizationDecision: r.authorizationDecision,
      HttpStatus: r.httpStatus,
      RuleId: r.ruleId,
      PolicyVersion: r.policyVersion,
      ExpectedEpoch: r.expectedEpoch,
      WorldStateEpoch: r.worldStateEpoch,
      StateDigest: r.stateDigest,
      ActionDigest: r.actionDigest,
      PrevReceiptHash: r.prevReceiptHash,
      ReceiptHash: r.receiptHash,
      SignatureAlg: r.signature.alg,
      KeyId: r.signature.keyId,
      SignatureValue: r.signature.value,
      PhysicalSafetyCertified: Boolean(r.engineeringBoundary?.physicalSafetyCertified),
      IndependentAudit: Boolean(r.engineeringBoundary?.independentAudit),
    };
  });

  const payload = JSON.stringify(records, null, 2) + "\n";
  return {
    ok: true,
    table: SENTINEL_TABLE_NAME,
    count: records.length,
    batchSha256: sha256Hex(payload),
    liveTenantIngestion: "NOT_DEMONSTRATED",
    records,
    payload,
  };
}

export function writeSentinelArtifacts({ ledgerPath, pubKeyPath, checkpointPath, outDir }) {
  fs.mkdirSync(outDir, { recursive: true });
  const jsonlText = fs.readFileSync(ledgerPath, "utf8");
  const pubKeyPem = fs.readFileSync(pubKeyPath, "utf8");
  const cp = checkpointPath ? parseJsonStrict(fs.readFileSync(checkpointPath, "utf8")) : null;

  const dcr = buildSentinelDcrTemplate();
  fs.writeFileSync(`${outDir}/veklom_receipt_v2_dcr.json`, JSON.stringify(dcr, null, 2) + "\n", "utf8");

  const exported = exportLedgerToSentinelBatch(jsonlText, pubKeyPem, cp);
  if (!exported.ok) {
    throw new Error(`SENTINEL_EXPORT_FAILED:${exported.details.join(",")}`);
  }
  fs.writeFileSync(`${outDir}/sentinel_ingestion_batch.json`, exported.payload, "utf8");

  const kql = [
    "// VEKLOM CapabilityOS — Microsoft Sentinel KQL Detection Pack",
    "// Schema: VeklomExecutionReceipts_CL (veklom.receipt.v2)",
    "",
    "// 1. Summary: ALLOW vs DENY (HTTP 423) by domain and rule",
    `${SENTINEL_TABLE_NAME}`,
    "| summarize Count = count() by Domain, AuthorizationDecision, HttpStatus, RuleId",
    "| order by Count desc",
    "",
    "// 2. TOCTOU / Stale-Epoch / Nonce Replay attempts",
    `${SENTINEL_TABLE_NAME}`,
    "| where AuthorizationDecision in ('DENY_STALE_EPOCH', 'DENY_NONCE_REPLAY', 'DENY_PRE_DISPATCH_REBIND')",
    "| project TimeGenerated, Seq, Domain, ExecutionId, ExpectedEpoch, WorldStateEpoch, RuleId, ReceiptHash",
    "| order by TimeGenerated desc",
    "",
    "// 3. Emergency-Stop (HTTP 423) overrides",
    `${SENTINEL_TABLE_NAME}`,
    "| where AuthorizationDecision == 'DENY_ESTOP'",
    "| project TimeGenerated, Seq, Domain, CapabilityId, RuleId, KeyId, ReceiptHash",
    "",
  ].join("\n");
  fs.writeFileSync(`${outDir}/sentinel-queries.kql`, kql, "utf8");

  return {
    table: SENTINEL_TABLE_NAME,
    count: exported.count,
    batchSha256: exported.batchSha256,
    liveTenantIngestion: "NOT_DEMONSTRATED",
  };
}
