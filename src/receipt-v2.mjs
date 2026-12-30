/**
 * VEKLOM Unified Receipt Envelope (veklom.receipt.v2) — VUEP-001 Hardened
 * Zero external dependencies — Node.js built-ins (node:crypto, node:fs, node:path) only.
 *
 * Principle:
 *   "Compile once. Verify continuously. Replay deterministically while
 *    authorization, environmental assumptions, and safety constraints remain valid."
 *
 * Security Invariant:
 *   No consequential execution without valid durable authorization intent,
 *   and no EXECUTED claim without independently verifiable evidence.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const RECEIPT_SCHEMA = "veklom.receipt.v2";
export const GENESIS_HASH = "0".repeat(64);
export const DEFAULT_ALLOWED_DOMAINS = Object.freeze(["browser", "kinetic3d_sim"]);

/**
 * Reject unpaired UTF-16 surrogates in JS strings (RFC 8785 Section 3.2.2.2).
 */
function assertValidUnicode(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error("INVALID_UNICODE");
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("INVALID_UNICODE");
    }
  }
}

/**
 * Strict JSON parser rejecting duplicate object keys at ANY nesting level
 * before returning the parsed value.
 */
export function parseJsonStrict(rawText) {
  if (typeof rawText !== "string") throw new Error("INVALID_INPUT");
  const s = rawText;
  let i = 0;

  function skipWs() {
    while (i < s.length) {
      const ch = s.charCodeAt(i);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) i += 1;
      else break;
    }
  }

  function parseString() {
    if (s[i] !== '"') throw new Error("INVALID_JSON");
    const start = i;
    i += 1;
    while (i < s.length) {
      const ch = s[i];
      if (ch === "\\") {
        i += 2;
      } else if (ch === '"') {
        i += 1;
        return JSON.parse(s.slice(start, i));
      } else {
        i += 1;
      }
    }
    throw new Error("INVALID_JSON");
  }

  function parseValue() {
    skipWs();
    if (i >= s.length) throw new Error("INVALID_JSON");
    const ch = s[i];
    if (ch === "{") {
      i += 1;
      skipWs();
      const obj = {};
      const seenKeys = new Set();
      if (s[i] === "}") {
        i += 1;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (seenKeys.has(key)) throw new Error(`DUPLICATE_KEY:${key}`);
        seenKeys.add(key);
        skipWs();
        if (s[i] !== ":") throw new Error("INVALID_JSON");
        i += 1;
        obj[key] = parseValue();
        skipWs();
        if (s[i] === ",") {
          i += 1;
        } else if (s[i] === "}") {
          i += 1;
          return obj;
        } else {
          throw new Error("INVALID_JSON");
        }
      }
    }
    if (ch === "[") {
      i += 1;
      skipWs();
      const arr = [];
      if (s[i] === "]") {
        i += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        if (s[i] === ",") {
          i += 1;
        } else if (s[i] === "]") {
          i += 1;
          return arr;
        } else {
          throw new Error("INVALID_JSON");
        }
      }
    }
    if (ch === '"') return parseString();
    if (ch === "t" && s.slice(i, i + 4) === "true") {
      i += 4;
      return true;
    }
    if (ch === "f" && s.slice(i, i + 5) === "false") {
      i += 5;
      return false;
    }
    if (ch === "n" && s.slice(i, i + 4) === "null") {
      i += 4;
      return null;
    }
    const m = s.slice(i).match(/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/);
    if (m) {
      i += m[0].length;
      return Number(m[0]);
    }
    throw new Error("INVALID_JSON");
  }

  const val = parseValue();
  skipWs();
  if (i !== s.length) throw new Error("INVALID_JSON");
  return val;
}

/**
 * RFC 8785 JCS serializer with:
 *   - Unpaired Unicode surrogate rejection (INVALID_UNICODE)
 *   - NaN / Infinity rejection (INVALID_NUMBER)
 *   - Negative zero -> "0"
 *   - Cyclic object & unsupported type rejection (INVALID_INPUT)
 *   - Exact ECMAScript UTF-16 code-unit key sorting
 */
export function canonicalizeJcs(value, seen = new WeakSet()) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error("INVALID_NUMBER");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") {
    assertValidUnicode(value);
    return JSON.stringify(value);
  }
  if (t !== "object") {
    throw new Error("INVALID_INPUT");
  }
  if (seen.has(value)) throw new Error("INVALID_INPUT");
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const parts = [];
      for (let i = 0; i < value.length; i += 1) {
        const el = value[i];
        if (el === undefined || typeof el === "function" || typeof el === "symbol" || typeof el === "bigint") {
          throw new Error("INVALID_INPUT");
        }
        parts.push(canonicalizeJcs(el, seen));
      }
      return "[" + parts.join(",") + "]";
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error("INVALID_INPUT");
    }
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = [];
    for (const k of keys) {
      assertValidUnicode(k);
      const v = value[k];
      if (typeof v === "function" || typeof v === "symbol" || typeof v === "bigint") {
        throw new Error("INVALID_INPUT");
      }
      entries.push(`${JSON.stringify(k)}:${canonicalizeJcs(v, seen)}`);
    }
    return "{" + entries.join(",") + "}";
  } finally {
    seen.delete(value);
  }
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function digestObject(obj) {
  return sha256Hex(canonicalizeJcs(obj));
}

export function publicKeyIdFromPem(publicKeyPem) {
  const pubObj = crypto.createPublicKey(publicKeyPem);
  const spkiPem = pubObj.export({ type: "spki", format: "pem" }).toString();
  return sha256Hex(spkiPem).slice(0, 16);
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    publicKeyPem,
    privateKeyPem,
    keyId: publicKeyIdFromPem(publicKeyPem),
  };
}

let _tmpWriteSeq = 0;
const _sleepBuf = new Int32Array(new SharedArrayBuffer(4));

function renameWithWindowsRetrySync(tmpPath, filePath) {
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      fs.renameSync(tmpPath, filePath);
      return;
    } catch (err) {
      const code = err?.code;
      if ((code === "EPERM" || code === "EBUSY" || code === "EACCES") && attempt < 5) {
        Atomics.wait(_sleepBuf, 0, 0, 5 * (attempt + 1));
        continue;
      }
      throw err;
    }
  }
}

function atomicWriteJsonSync(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  _tmpWriteSeq += 1;
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}.${_tmpWriteSeq}`;
  const fd = fs.openSync(tmpPath, "w");
  try {
    fs.writeFileSync(fd, JSON.stringify(obj, null, 2) + "\n", "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  renameWithWindowsRetrySync(tmpPath, filePath);
}

function fsyncAppendSync(filePath, line) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const fd = fs.openSync(filePath, "a");
  try {
    fs.writeFileSync(fd, line + "\n", "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Durable, disk-backed cross-domain authority store with:
 *   - Atomic temp-write + fsync + rename for authority state
 *   - Fail-closed startup on missing (after init) or corrupted state
 *   - Persistent usedNonces, committedExecutionIds, worldStateEpoch, eStopHalted,
 *     revokedCapabilities, and unresolved pendingIntents (never auto-retried!)
 *   - Two-phase Intent -> Execute -> Commit / Uncertain binding
 *   - Independently persisted trusted checkpoint file (seq + chainHead)
 */
export class PersistentAuthorityStore {
  constructor({
    stateDir,
    privateKeyPem,
    publicKeyPem,
    keyId,
    policyVersion = "v2.0.0-porg-puser-ptask",
    allowedDomains = DEFAULT_ALLOWED_DOMAINS,
    initialize = false,
  }) {
    if (!stateDir) throw new Error("STATE_DIR_REQUIRED");
    if (!publicKeyPem) throw new Error("PUBLIC_KEY_REQUIRED");
    this.stateDir = path.resolve(stateDir);
    this.statePath = path.join(this.stateDir, "authority_state.json");
    this.initMarkerPath = path.join(this.stateDir, ".initialized");
    this.ledgerPath = path.join(this.stateDir, "receipts.jsonl");
    this.checkpointPath = path.join(this.stateDir, "checkpoint.json");
    this.lockPath = path.join(this.stateDir, ".authority.lock");

    this.privateKeyPem = privateKeyPem;
    this.publicKeyPem = publicKeyPem;
    this.keyId = keyId || publicKeyIdFromPem(publicKeyPem);
    this.policyVersion = policyVersion;
    this.allowedDomains = new Set(allowedDomains);

    if (initialize && !fs.existsSync(this.initMarkerPath)) {
      fs.mkdirSync(this.stateDir, { recursive: true });
      this.state = {
        schema: "veklom.authority_state.v1",
        seq: 0,
        prevHash: GENESIS_HASH,
        worldStateEpoch: 1,
        eStopHalted: false,
        usedNonces: [],
        committedExecutionIds: [],
        revokedCapabilities: [],
        pendingIntents: {},
      };
      this._persistState();
      fs.writeFileSync(this.initMarkerPath, new Date().toISOString() + "\n", "utf8");
      this._persistCheckpoint();
    } else {
      this._loadStateFailClosed();
    }
  }

  _loadStateFailClosed() {
    if (!fs.existsSync(this.statePath)) {
      const err = new Error("AUTHORITY_STATE_MISSING");
      err.code = "FAIL_CLOSED";
      throw err;
    }
    let parsed;
    try {
      parsed = parseJsonStrict(fs.readFileSync(this.statePath, "utf8"));
    } catch {
      const err = new Error("AUTHORITY_STATE_CORRUPT");
      err.code = "FAIL_CLOSED";
      throw err;
    }
    const mustHave = [
      "seq",
      "prevHash",
      "worldStateEpoch",
      "eStopHalted",
      "usedNonces",
      "committedExecutionIds",
      "revokedCapabilities",
      "pendingIntents",
    ];
    for (const k of mustHave) {
      if (!(k in parsed)) {
        const err = new Error(`AUTHORITY_STATE_CORRUPT:${k}`);
        err.code = "FAIL_CLOSED";
        throw err;
      }
    }
    if (
      typeof parsed.seq !== "number" ||
      typeof parsed.worldStateEpoch !== "number" ||
      typeof parsed.eStopHalted !== "boolean" ||
      !Array.isArray(parsed.usedNonces) ||
      !Array.isArray(parsed.committedExecutionIds) ||
      !Array.isArray(parsed.revokedCapabilities) ||
      typeof parsed.pendingIntents !== "object" ||
      parsed.pendingIntents === null
    ) {
      const err = new Error("AUTHORITY_STATE_CORRUPT:TYPE");
      err.code = "FAIL_CLOSED";
      throw err;
    }
    this.state = parsed;
  }

  _persistState() {
    atomicWriteJsonSync(this.statePath, this.state);
  }

  _persistCheckpoint() {
    const checkpoint = {
      schema: "veklom.ledger_checkpoint.v1",
      seq: this.state.seq,
      chainHead: this.state.prevHash,
      keyId: this.keyId,
      updatedAt: new Date().toISOString(),
    };
    atomicWriteJsonSync(this.checkpointPath, checkpoint);
    return checkpoint;
  }

  /**
   * Cross-process atomic critical section via exclusive lockfile (O_CREAT | O_EXCL).
   * Reloads authoritative state from disk INSIDE the lock so competing processes
   * never observe stale usedNonces, committedExecutionIds, seq, prevHash, epoch, or eStopHalted.
   */
  _withExclusiveLock(fn, timeoutMs = 15_000) {
    const deadline = Date.now() + timeoutMs;
    const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
    let fd = null;
    while (fd === null) {
      try {
        fd = fs.openSync(this.lockPath, "wx");
        fs.writeSync(fd, `${process.pid}:${Date.now()}\n`);
      } catch (err) {
        if (err && (err.code === "EEXIST" || err.code === "EPERM" || err.code === "EBUSY" || err.code === "EACCES")) {
          // Recover only genuinely orphaned lockfiles whose recorded PID is dead
          if (err.code === "EEXIST") {
            try {
              const raw = fs.readFileSync(this.lockPath, "utf8").trim();
              const [pidStr, tsStr] = raw.split(":");
              const ownerPid = Number(pidStr);
              const lockAgeMs = Date.now() - Number(tsStr || 0);
              if (Number.isInteger(ownerPid) && ownerPid > 0 && ownerPid !== process.pid && lockAgeMs > 500) {
                let alive = true;
                try {
                  process.kill(ownerPid, 0);
                } catch (killErr) {
                  if (killErr && killErr.code === "ESRCH") alive = false;
                }
                if (!alive) {
                  fs.unlinkSync(this.lockPath);
                  continue;
                }
              }
            } catch {
              // Lock was released or is being created; retry cleanly
            }
          }
          if (Date.now() >= deadline) {
            const lockErr = new Error("AUTHORITY_LOCK_TIMEOUT");
            lockErr.code = "FAIL_CLOSED";
            throw lockErr;
          }
          Atomics.wait(sleepBuf, 0, 0, 5 + (process.pid % 7));
        } else {
          throw err;
        }
      }
    }
    try {
      this._loadStateFailClosed();
      return fn();
    } finally {
      try { fs.closeSync(fd); } catch {}
      try { fs.unlinkSync(this.lockPath); } catch {}
    }
  }

  getCheckpoint() {
    return parseJsonStrict(fs.readFileSync(this.checkpointPath, "utf8"));
  }

  getUnresolvedIntents() {
    this._loadStateFailClosed();
    return Object.values(this.state.pendingIntents);
  }

  advanceEpoch() {
    return this._withExclusiveLock(() => {
      this.state.worldStateEpoch += 1;
      this._persistState();
      return this.state.worldStateEpoch;
    });
  }

  setEStop(active) {
    return this._withExclusiveLock(() => {
      this.state.eStopHalted = Boolean(active);
      this._persistState();
    });
  }

  revokeCapability(capabilityId) {
    return this._withExclusiveLock(() => {
      if (!this.state.revokedCapabilities.includes(capabilityId)) {
        this.state.revokedCapabilities.push(capabilityId);
        this._persistState();
      }
    });
  }

  /**
   * Phase 1: Authorize & durably persist intent BEFORE execution.
   * Never mutates world state on denial.
   */
  authorizeAndPersistIntent({
    executionId,
    domain,
    capabilityId,
    permitNonce,
    expectedEpoch,
    authEvidencePresent = true,
    authEvidenceContradictory = false,
    policyAllowed = true,
    policyRule = "R-POLICY-ALLOW",
    stateSnapshot = {},
    actionPayload = {},
  }) {
    return this._withExclusiveLock(() => {
      const deny = (decision, httpStatus, ruleId) => ({
        allowed: false,
        decision,
        httpStatus,
        ruleId,
        intentPersisted: false,
      });

      if (this.state.eStopHalted) return deny("DENY_ESTOP", 423, "R-CAPPO-ESTOP-423");
      if (!authEvidencePresent) return deny("DENY", 423, "R-CAPPO-MISSING-AUTH");
      if (authEvidenceContradictory) return deny("DENY", 423, "R-CAPPO-CONTRADICTORY-AUTH");
      if (!this.allowedDomains.has(domain)) return deny("DENY_INVALID_SCOPE", 403, "R-CAPPO-INVALID-DOMAIN");
      if (this.state.revokedCapabilities.includes(capabilityId)) {
        return deny("DENY_REVOKED", 423, "R-CAPPO-CAPABILITY-REVOKED");
      }
      if (typeof expectedEpoch !== "number" || expectedEpoch !== this.state.worldStateEpoch) {
        return deny("DENY_STALE_EPOCH", 423, "R-CAPPO-STALE-EPOCH");
      }
      if (!permitNonce || typeof permitNonce !== "string") {
        return deny("DENY_MISSING_NONCE", 423, "R-CAPPO-NO-NONCE");
      }
      if (this.state.usedNonces.includes(permitNonce)) {
        return deny("DENY_NONCE_REPLAY", 423, "R-CAPPO-NONCE-REPLAY");
      }
      if (!executionId || typeof executionId !== "string") {
        return deny("DENY_INVALID_SCOPE", 400, "R-CAPPO-NO-EXEC-ID");
      }
      if (
        this.state.committedExecutionIds.includes(executionId) ||
        executionId in this.state.pendingIntents
      ) {
        return deny("DENY_REPLAY", 423, "R-CAPPO-EXEC-ID-REPLAY");
      }
      if (!policyAllowed) return deny("DENY_POLICY", 423, policyRule);

      // Durable commit of nonce + pending intent BEFORE returning ALLOW
      this.state.usedNonces.push(permitNonce);
      this.state.pendingIntents[executionId] = {
        executionId,
        domain,
        capabilityId,
        permitNonce,
        expectedEpoch,
        worldStateEpoch: this.state.worldStateEpoch,
        stateDigest: digestObject(stateSnapshot),
        actionDigest: digestObject(actionPayload),
        ruleId: policyRule,
        status: "INTENT_DURABLE",
        createdAt: new Date().toISOString(),
      };
      this._persistState();

      return {
        allowed: true,
        decision: "ALLOW",
        httpStatus: 200,
        ruleId: policyRule,
        intentPersisted: true,
      };
    });
  }

  /**
   * Mark an existing durable intent as RECOVERY_UNCERTAIN (never auto-success, never auto-retry).
   */
  markIntentUncertain(executionId, reason = "CRASH_BEFORE_COMMIT") {
    return this._withExclusiveLock(() => {
      const intent = this.state.pendingIntents[executionId];
      if (!intent) throw new Error("EXECUTION_BLOCKED");
      intent.status = "RECOVERY_UNCERTAIN";
      intent.reason = reason;
      intent.updatedAt = new Date().toISOString();
      this._persistState();
      return intent;
    });
  }

  /**
   * Phase 2: Require durable intent before sealing an ALLOW execution receipt.
   * Rejects EXECUTED claims for browser without dispatchEvidence.
   */
  commitAndSeal({
    executionId,
    domain,
    capabilityId,
    permitNonce,
    expectedEpoch,
    decision,
    httpStatus,
    ruleId,
    stateSnapshot,
    actionPayload,
    executionResult,
    dispatchEvidence = null,
    llmCallsDuringReplay = 0,
    physicalSafetyCertified = false,
  }) {
    return this._withExclusiveLock(() => {
      if (decision === "ALLOW") {
        if (!(executionId in this.state.pendingIntents)) {
          const err = new Error("EXECUTION_BLOCKED");
          err.code = "EXECUTION_BLOCKED";
          throw err;
        }
        if (domain === "browser" && executionResult?.status === "EXECUTED" && !dispatchEvidence) {
          const err = new Error("BROWSER_DISPATCH_EVIDENCE_REQUIRED");
          err.code = "BROWSER_DISPATCH_EVIDENCE_REQUIRED";
          throw err;
        }
      }

      this.state.seq += 1;
      const body = {
        schema: RECEIPT_SCHEMA,
        seq: this.state.seq,
        timestamp: new Date().toISOString(),
        executionId,
        domain,
        capabilityId,
        permitNonce,
        authorizationDecision: decision,
        httpStatus,
        ruleId,
        policyVersion: this.policyVersion,
        expectedEpoch,
        worldStateEpoch: this.state.worldStateEpoch,
        stateDigest: digestObject(stateSnapshot),
        actionDigest: digestObject(actionPayload),
        executionResult,
        llmCallsDuringReplay,
        prevReceiptHash: this.state.prevHash,
        keyId: this.keyId,
        engineeringBoundary: {
          verificationScope: "SOFTWARE_LOCAL_ONLY",
          physicalSafetyCertified,
          independentAudit: false,
        },
      };
      const canonical = canonicalizeJcs(body);
      const receiptHash = sha256Hex(canonical);
      const sig = crypto
        .sign(null, Buffer.from(canonical, "utf8"), this.privateKeyPem)
        .toString("base64");

      const signed = {
        ...body,
        receiptHash,
        signature: {
          alg: "Ed25519",
          keyId: this.keyId,
          value: sig,
        },
      };

      // Append receipt with fsync BEFORE clearing pendingIntent
      fsyncAppendSync(this.ledgerPath, JSON.stringify(signed));
      this.state.prevHash = receiptHash;
      if (decision === "ALLOW") {
        delete this.state.pendingIntents[executionId];
        if (!this.state.committedExecutionIds.includes(executionId)) {
          this.state.committedExecutionIds.push(executionId);
        }
      }
      this._persistState();
      this._persistCheckpoint();
      return signed;
    });
  }
}

/**
 * Pure offline verifier for a JSONL ledger of veklom.receipt.v2 records.
 *
 * FAIL-CLOSED RULES (VUEP-001):
 *   - Missing or invalid publicKeyPem -> FAIL_CLOSED (PUBLIC_KEY_REQUIRED)
 *   - Duplicate JSON keys in any record -> DUPLICATE_KEY
 *   - Invalid/missing schema fields -> INVALID_SCHEMA
 *   - Sequence gap / reorder / duplicate -> SEQUENCE_INVALID
 *   - Broken prevReceiptHash -> CHAIN_BROKEN
 *   - Tampered receiptHash -> HASH_MISMATCH
 *   - Key ID mismatch vs publicKeyPem -> KEY_ID_MISMATCH
 *   - Bad Ed25519 signature or malformed Base64/whitespace -> SIGNATURE_INVALID
 *   - Partial/torn JSONL line -> TORN_WRITE_DETECTED
 *   - Truncated / replaced / altered vs trusted checkpoint -> TRUNCATION_DETECTED / CHECKPOINT_MISMATCH
 */
export function verifyReceiptLedgerText(jsonlText, publicKeyPem, checkpoint = null) {
  const errors = [];

  if (!publicKeyPem || typeof publicKeyPem !== "string" || !publicKeyPem.trim()) {
    return {
      ok: false,
      schema: RECEIPT_SCHEMA,
      count: 0,
      domains: [],
      errors: ["PUBLIC_KEY_REQUIRED"],
    };
  }

  let expectedKeyId;
  try {
    expectedKeyId = publicKeyIdFromPem(publicKeyPem);
  } catch {
    return {
      ok: false,
      schema: RECEIPT_SCHEMA,
      count: 0,
      domains: [],
      errors: ["PUBLIC_KEY_INVALID"],
    };
  }

  const lines = jsonlText.split(/\r?\n/).filter((l) => l.length > 0);
  if (lines.length === 0) {
    return { ok: false, schema: RECEIPT_SCHEMA, count: 0, domains: [], errors: ["EMPTY_LEDGER"] };
  }

  let expectedPrev = GENESIS_HASH;
  let expectedSeq = 1;
  const seenAllowNonces = new Set();
  const domains = new Set();
  const requiredFields = [
    "schema",
    "seq",
    "timestamp",
    "executionId",
    "domain",
    "capabilityId",
    "permitNonce",
    "authorizationDecision",
    "httpStatus",
    "ruleId",
    "policyVersion",
    "expectedEpoch",
    "worldStateEpoch",
    "stateDigest",
    "actionDigest",
    "executionResult",
    "prevReceiptHash",
    "keyId",
    "receiptHash",
    "signature",
  ];

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    let rec;
    try {
      rec = parseJsonStrict(lines[i]);
    } catch (e) {
      if (String(e.message).startsWith("DUPLICATE_KEY")) {
        errors.push(`DUPLICATE_KEY_AT_LINE_${lineNo}`);
      } else {
        errors.push(`TORN_WRITE_DETECTED_AT_LINE_${lineNo}`);
      }
      continue;
    }

    if (!rec || typeof rec !== "object" || Array.isArray(rec)) {
      errors.push(`INVALID_SCHEMA_AT_LINE_${lineNo}`);
      continue;
    }

    let schemaOk = true;
    for (const f of requiredFields) {
      if (!(f in rec)) {
        errors.push(`INVALID_SCHEMA_MISSING_${f}_AT_LINE_${lineNo}`);
        schemaOk = false;
      }
    }
    if (rec.schema !== RECEIPT_SCHEMA) {
      errors.push(`INVALID_SCHEMA_AT_LINE_${lineNo}`);
      schemaOk = false;
    }
    if (!schemaOk) continue;

    if (rec.seq !== expectedSeq) {
      errors.push(`SEQUENCE_INVALID_AT_LINE_${lineNo}:expected=${expectedSeq},got=${rec.seq}`);
    }
    if (rec.prevReceiptHash !== expectedPrev) {
      errors.push(`CHAIN_BROKEN_AT_LINE_${lineNo}`);
    }
    if (rec.keyId !== expectedKeyId || rec.signature?.keyId !== expectedKeyId) {
      errors.push(`KEY_ID_MISMATCH_AT_LINE_${lineNo}`);
    }

    const { receiptHash, signature, ...body } = rec;
    let canonical;
    try {
      canonical = canonicalizeJcs(body);
    } catch (e) {
      errors.push(`JCS_ERROR_AT_LINE_${lineNo}:${e.message}`);
      continue;
    }
    const recomputedHash = sha256Hex(canonical);
    if (recomputedHash !== receiptHash) {
      errors.push(`HASH_MISMATCH_AT_LINE_${lineNo}`);
    }

    const sigVal = signature?.value;
    if (
      signature?.alg !== "Ed25519" ||
      typeof sigVal !== "string" ||
      sigVal.length === 0 ||
      sigVal.trim() !== sigVal ||
      !/^[A-Za-z0-9+/=]+$/.test(sigVal) ||
      sigVal.length % 4 !== 0
    ) {
      errors.push(`SIGNATURE_INVALID_AT_LINE_${lineNo}`);
    } else {
      try {
        const rawSig = Buffer.from(sigVal, "base64");
        const okSig =
          rawSig.length === 64 &&
          crypto.verify(null, Buffer.from(canonical, "utf8"), publicKeyPem, rawSig);
        if (!okSig) errors.push(`SIGNATURE_INVALID_AT_LINE_${lineNo}`);
      } catch {
        errors.push(`SIGNATURE_INVALID_AT_LINE_${lineNo}`);
      }
    }

    if (rec.authorizationDecision === "ALLOW") {
      if (rec.expectedEpoch !== rec.worldStateEpoch) {
        errors.push(`EPOCH_MISMATCH_ON_ALLOW_AT_LINE_${lineNo}`);
      }
      if (seenAllowNonces.has(rec.permitNonce)) {
        errors.push(`DUPLICATE_ALLOW_NONCE_AT_LINE_${lineNo}`);
      }
      seenAllowNonces.add(rec.permitNonce);
    }

    domains.add(rec.domain);
    expectedPrev = receiptHash;
    expectedSeq += 1;
  }

  // Trusted external checkpoint completeness verification
  if (checkpoint) {
    if (typeof checkpoint.seq !== "number" || typeof checkpoint.chainHead !== "string") {
      errors.push("CHECKPOINT_MISMATCH");
    } else if (lines.length < checkpoint.seq) {
      errors.push("TRUNCATION_DETECTED");
    } else if (lines.length !== checkpoint.seq || expectedPrev !== checkpoint.chainHead) {
      errors.push("CHECKPOINT_MISMATCH");
    }
  }

  return {
    ok: errors.length === 0,
    schema: RECEIPT_SCHEMA,
    count: lines.length,
    domains: [...domains].sort(),
    chainHead: expectedPrev,
    keyId: expectedKeyId,
    errors,
  };
}
