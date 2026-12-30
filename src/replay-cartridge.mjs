/**
 * VEKLOM Signed Replay Cartridge (SRC-001, schema: veklom.replay.cartridge.v1)
 * Built strictly ON TOP OF VUEP-001 PersistentAuthorityStore — NO second authority.
 *
 * Non-negotiable invariant:
 *   "Signed != Authorized. Authorized != Executed. Executed != Independently Verified."
 *   A signed cartridge is an authenticated action proposal, NOT an authorization grant.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  canonicalizeJcs,
  parseJsonStrict,
  sha256Hex,
  digestObject,
  publicKeyIdFromPem,
} from "./receipt-v2.mjs";

export const CARTRIDGE_SCHEMA = "veklom.replay.cartridge.v1";

export const DEFAULT_ALLOWED_OPCODES = Object.freeze({
  kinetic3d_sim: new Set(["move", "setGripperState"]),
  browser: new Set(["UI_DISPATCH_CLICK", "POLICY_CHECK"]),
});

function validateActionArgs(domain, action) {
  if (!action || typeof action !== "object" || typeof action.opcode !== "string") {
    return { ok: false, error: "DENY_UNSUPPORTED_OPCODE" };
  }
  const allowed = DEFAULT_ALLOWED_OPCODES[domain];
  if (!allowed || !allowed.has(action.opcode)) {
    return { ok: false, error: "DENY_UNSUPPORTED_OPCODE" };
  }
  const args = action.args;
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    return { ok: false, error: "DENY_INVALID_ARGUMENTS" };
  }
  if (domain === "kinetic3d_sim" && action.opcode === "move") {
    const { x, y, high } = args;
    if (
      typeof x !== "number" || !Number.isFinite(x) || x < 0 || x > 1000 ||
      typeof y !== "number" || !Number.isFinite(y) || y < 0 || y > 1000 ||
      typeof high !== "boolean"
    ) {
      return { ok: false, error: "DENY_INVALID_ARGUMENTS" };
    }
  }
  if (domain === "kinetic3d_sim" && action.opcode === "setGripperState") {
    if (typeof args.opened !== "boolean") {
      return { ok: false, error: "DENY_INVALID_ARGUMENTS" };
    }
  }
  return { ok: true };
}

/**
 * Compile & sign a veklom.replay.cartridge.v1 action proposal.
 */
export function signReplayCartridge({
  cartridgeId,
  version = 1,
  engineVersion = "kinetic3d-v2.0.0",
  privateKeyPem,
  publicKeyPem,
  domain,
  capabilityId,
  policyVersion = "v2.0.0-porg-puser-ptask",
  expectedWorldStateDigest,
  expectedEpoch,
  issuedAt,
  expiresAt,
  maxExecutions = 1,
  actions,
}) {
  const issuerKeyId = publicKeyIdFromPem(publicKeyPem);
  const actionSequenceDigest = digestObject(actions);
  const body = {
    schema: CARTRIDGE_SCHEMA,
    cartridgeId,
    version,
    engineVersion,
    issuerKeyId,
    domain,
    capabilityId,
    policyVersion,
    expectedWorldStateDigest,
    expectedEpoch,
    issuedAt,
    expiresAt,
    maxExecutions,
    actions,
    actionSequenceDigest,
  };
  const canonical = canonicalizeJcs(body);
  const cartridgeDigest = sha256Hex(canonical);
  const sig = crypto
    .sign(null, Buffer.from(canonical, "utf8"), privateKeyPem)
    .toString("base64");

  return {
    ...body,
    signature: {
      alg: "Ed25519",
      keyId: issuerKeyId,
      value: sig,
    },
    _cartridgeDigestSha256: cartridgeDigest,
  };
}

/**
 * Verify a raw cartridge JSON string against a trusted issuer registry.
 * Rejects unsigned, untrusted, revoked, tampered, malformed, duplicate-key,
 * invalid-Unicode, or non-finite-number inputs.
 */
export function verifyCartridgeRaw(rawJsonOrObj, { trustedIssuers = {}, revokedIssuerKeyIds = new Set() } = {}) {
  let cartridge;
  try {
    if (typeof rawJsonOrObj === "string") {
      cartridge = parseJsonStrict(rawJsonOrObj);
    } else {
      // Canonicalize right away to reject cycles / non-finite / bad unicode
      canonicalizeJcs(rawJsonOrObj);
      cartridge = rawJsonOrObj;
    }
  } catch (e) {
    return { ok: false, code: "DENY_INVALID_CANONICALIZATION", detail: e.message };
  }

  if (!cartridge || typeof cartridge !== "object" || cartridge.schema !== CARTRIDGE_SCHEMA) {
    return { ok: false, code: "DENY_INVALID_CANONICALIZATION", detail: "SCHEMA" };
  }

  if (!cartridge.signature || !cartridge.signature.value) {
    return { ok: false, code: "DENY_UNSIGNED" };
  }

  const keyId = cartridge.issuerKeyId;
  if (typeof keyId !== "string" || !(keyId in trustedIssuers)) {
    return { ok: false, code: "DENY_UNTRUSTED_ISSUER" };
  }
  if (revokedIssuerKeyIds.has(keyId)) {
    return { ok: false, code: "DENY_REVOKED_ISSUER" };
  }

  const pubPem = trustedIssuers[keyId];
  const { signature, _cartridgeDigestSha256, ...body } = cartridge;

  let canonical;
  try {
    canonical = canonicalizeJcs(body);
  } catch (e) {
    return { ok: false, code: "DENY_INVALID_CANONICALIZATION", detail: e.message };
  }

  if (signature.alg !== "Ed25519" || signature.keyId !== keyId) {
    return { ok: false, code: "DENY_SIGNATURE_INVALID" };
  }
  const sigVal = signature.value;
  if (
    typeof sigVal !== "string" ||
    sigVal.length === 0 ||
    sigVal.trim() !== sigVal ||
    !/^[A-Za-z0-9+/=]+$/.test(sigVal) ||
    sigVal.length % 4 !== 0
  ) {
    return { ok: false, code: "DENY_SIGNATURE_INVALID" };
  }

  try {
    const rawSig = Buffer.from(sigVal, "base64");
    const valid =
      rawSig.length === 64 &&
      crypto.verify(null, Buffer.from(canonical, "utf8"), pubPem, rawSig);
    if (!valid) return { ok: false, code: "DENY_SIGNATURE_INVALID" };
  } catch {
    return { ok: false, code: "DENY_SIGNATURE_INVALID" };
  }

  // Re-verify action sequence digest inside the signed body
  const recomputedSeq = digestObject(body.actions);
  if (recomputedSeq !== body.actionSequenceDigest) {
    return { ok: false, code: "DENY_SIGNATURE_INVALID" };
  }

  return {
    ok: true,
    code: "SIGNATURE_VALID",
    cartridgeDigestSha256: sha256Hex(canonical),
    cartridge: body,
  };
}

/**
 * Signed checkpoint helper (addresses VUEP-001 review note on checkpoint custody).
 */
export function signCheckpoint(checkpoint, cpPrivateKeyPem, cpPublicKeyPem) {
  const cpKeyId = publicKeyIdFromPem(cpPublicKeyPem);
  const body = { ...checkpoint, checkpointKeyId: cpKeyId };
  const canonical = canonicalizeJcs(body);
  const sig = crypto.sign(null, Buffer.from(canonical, "utf8"), cpPrivateKeyPem).toString("base64");
  return { ...body, signature: { alg: "Ed25519", keyId: cpKeyId, value: sig } };
}

export function verifySignedCheckpoint(signedCp, cpPublicKeyPem) {
  if (!signedCp || !cpPublicKeyPem || !signedCp.signature?.value) return false;
  const expectedKeyId = publicKeyIdFromPem(cpPublicKeyPem);
  if (signedCp.checkpointKeyId !== expectedKeyId || signedCp.signature.keyId !== expectedKeyId) {
    return false;
  }
  const { signature, ...body } = signedCp;
  const canonical = canonicalizeJcs(body);
  const rawSig = Buffer.from(signature.value, "base64");
  return rawSig.length === 64 && crypto.verify(null, Buffer.from(canonical, "utf8"), cpPublicKeyPem, rawSig);
}

/**
 * Persistent execution-count and clock-monotonicity tracker stored inside
 * the SAME stateDir alongside PersistentAuthorityStore (zero separate authority).
 */
function readCartridgeState(stateDir) {
  const p = path.join(stateDir, "cartridge_runtime_state.json");
  if (!fs.existsSync(p)) return { executionCounts: {}, lastObservedTimeMs: 0 };
  return parseJsonStrict(fs.readFileSync(p, "utf8"));
}

let _cartTmpSeq = 0;
const _cartSleepBuf = new Int32Array(new SharedArrayBuffer(4));

function writeCartridgeStateAtomic(stateDir, st) {
  const p = path.join(stateDir, "cartridge_runtime_state.json");
  _cartTmpSeq += 1;
  const tmp = `${p}.tmp.${process.pid}.${Date.now()}.${_cartTmpSeq}`;
  const fd = fs.openSync(tmp, "w");
  try {
    fs.writeFileSync(fd, JSON.stringify(st, null, 2) + "\n", "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      fs.renameSync(tmp, p);
      return;
    } catch (err) {
      const code = err?.code;
      if ((code === "EPERM" || code === "EBUSY" || code === "EACCES") && attempt < 5) {
        Atomics.wait(_cartSleepBuf, 0, 0, 5 * (attempt + 1));
        continue;
      }
      throw err;
    }
  }
}

/**
 * Execute a signed cartridge through the EXISTING PersistentAuthorityStore.
 * Every check fails closed before side effects occur.
 */
export function executeCartridgeWithAuthority({
  rawCartridge,
  authorityStore,
  trustedIssuers,
  revokedIssuerKeyIds = new Set(),
  executionId,
  permitNonce,
  domain,
  grantedCapabilityId = null,
  authorityGrant = null, // { present, contradictory, expiresAtMs }
  currentEngineVersion = "kinetic3d-v2.0.0",
  currentWorldState,
  getLiveWorldState = () => currentWorldState,
  nowMs = Date.now(),
  maxActionsPerCartridge = 10,
  adapter = null,
  browserDispatchEvidence = null,
  injectFailurePoint = null,
}) {
  // 1. Cryptographic integrity check
  const sigRes = verifyCartridgeRaw(rawCartridge, { trustedIssuers, revokedIssuerKeyIds });
  if (!sigRes.ok) {
    return { allowed: false, code: sigRes.code, llmCallsDuringReplay: 0, receipt: null };
  }
  const cart = sigRes.cartridge;
  const cartDigest = sigRes.cartridgeDigestSha256;

  // 2. Fresh authority grant required (Signed != Authorized)
  if (!authorityGrant) {
    return { allowed: false, code: "DENY_NO_AUTHORITY", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (authorityGrant.present === false || authorityGrant.contradictory === true) {
    return { allowed: false, code: "DENY_UNKNOWN_OR_CONTRADICTORY", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // 3. Domain, scope, policy version, engine version checks
  if (cart.domain !== domain) {
    return { allowed: false, code: "DENY_DOMAIN_MISMATCH", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (grantedCapabilityId && grantedCapabilityId !== cart.capabilityId) {
    return { allowed: false, code: "DENY_SCOPE_MISMATCH", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (cart.policyVersion !== authorityStore.policyVersion) {
    return { allowed: false, code: "DENY_POLICY_VERSION", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (cart.engineVersion !== currentEngineVersion) {
    return { allowed: false, code: "DENY_ENGINE_VERSION", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // 4. Time bounds & clock rollback checks
  const issuedMs = Date.parse(cart.issuedAt);
  const expiresMs = Date.parse(cart.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    return { allowed: false, code: "DENY_INVALID_TIME_RANGE", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  const cartState = readCartridgeState(authorityStore.stateDir);
  if (nowMs < cartState.lastObservedTimeMs) {
    return { allowed: false, code: "DENY_CLOCK_ROLLBACK", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (nowMs < issuedMs) {
    return { allowed: false, code: "DENY_NOT_YET_VALID", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (nowMs >= expiresMs) {
    return { allowed: false, code: "DENY_EXPIRED", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // 5. Execution limit check (persisted across restarts)
  const usedCount = cartState.executionCounts[cart.cartridgeId] || 0;
  if (usedCount >= cart.maxExecutions) {
    return { allowed: false, code: "DENY_EXECUTION_LIMIT", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // 6. Action limits, opcodes & argument validation
  if (!Array.isArray(cart.actions) || cart.actions.length > maxActionsPerCartridge) {
    return { allowed: false, code: "DENY_ACTION_LIMIT", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  for (const act of cart.actions) {
    const chk = validateActionArgs(cart.domain, act);
    if (!chk.ok) {
      return { allowed: false, code: chk.error, cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
    }
  }

  // 7. World-state digest & epoch checks
  const liveStateDigest = digestObject(currentWorldState);
  if (cart.expectedEpoch < authorityStore.state.worldStateEpoch) {
    return { allowed: false, code: "DENY_STALE_EPOCH", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (cart.expectedEpoch > authorityStore.state.worldStateEpoch) {
    return { allowed: false, code: "DENY_EPOCH_MISMATCH", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  if (cart.expectedWorldStateDigest !== liveStateDigest) {
    return { allowed: false, code: "DENY_STATE_DRIFT", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // 8. Authorize & durably persist intent in VUEP-001 PersistentAuthorityStore
  const auth = authorityStore.authorizeAndPersistIntent({
    executionId,
    domain: cart.domain,
    capabilityId: cart.capabilityId,
    permitNonce,
    expectedEpoch: cart.expectedEpoch,
    authEvidencePresent: authorityGrant.present !== false,
    authEvidenceContradictory: authorityGrant.contradictory === true,
    policyAllowed: true,
    policyRule: "R-SRC-ALLOW",
    stateSnapshot: currentWorldState,
    actionPayload: { cartridgeId: cart.cartridgeId, cartridgeDigest: cartDigest, actions: cart.actions },
  });
  if (!auth.allowed) {
    return { allowed: false, code: auth.decision, httpStatus: auth.httpStatus, cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // 9. Pre-dispatch authority expiry & state rebind check (TOCTOU guard)
  if (typeof authorityGrant.expiresAtMs === "number" && Date.now() >= authorityGrant.expiresAtMs) {
    authorityStore.markIntentUncertain(executionId, "AUTHORITY_EXPIRED_PRE_DISPATCH");
    return { allowed: false, code: "DENY_EXPIRED_AUTHORITY", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }
  const dispatchState = getLiveWorldState();
  if (digestObject(dispatchState) !== cart.expectedWorldStateDigest) {
    authorityStore.markIntentUncertain(executionId, "PRE_DISPATCH_STATE_CHANGED");
    return { allowed: false, code: "DENY_PRE_DISPATCH_REBIND", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // Failure injection before execution (durable intent already persisted)
  if (injectFailurePoint === "AFTER_INTENT_BEFORE_EXEC") {
    authorityStore.markIntentUncertain(executionId, "CRASH_AFTER_INTENT");
    return { allowed: false, code: "RECOVERY_UNCERTAIN", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // Update persisted execution count + monotonic clock before invoking adapter
  cartState.executionCounts[cart.cartridgeId] = usedCount + 1;
  cartState.lastObservedTimeMs = Math.max(cartState.lastObservedTimeMs, nowMs);
  writeCartridgeStateAtomic(authorityStore.stateDir, cartState);

  // 10. Execute actions through adapter (zero LLM calls)
  let outcome;
  try {
    if (injectFailurePoint === "DURING_EXEC") {
      throw new Error("INJECTED_PARTIAL_EXECUTION");
    }
    if (adapter) {
      outcome = adapter(cart.actions, { executionId, authorized: true });
    } else if (cart.domain === "browser") {
      outcome = { status: "POLICY_EVALUATED", browserDispatchVerified: false };
    } else {
      outcome = { status: "EXECUTED", actionsExecuted: cart.actions.length };
    }
  } catch (e) {
    authorityStore.markIntentUncertain(executionId, e.message);
    return { allowed: false, code: "RECOVERY_UNCERTAIN", detail: e.message, cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // Reject drift signaled by adapter
  if (outcome?.driftDetected) {
    authorityStore.markIntentUncertain(executionId, "DRIFT_DURING_REPLAY");
    return { allowed: false, code: "HALT_ON_DRIFT", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  if (injectFailurePoint === "AFTER_EXEC_BEFORE_COMMIT") {
    authorityStore.markIntentUncertain(executionId, "CRASH_AFTER_EXEC_BEFORE_COMMIT");
    return { allowed: false, code: "RECOVERY_UNCERTAIN", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // Reject false browser EXECUTED claim without dispatchEvidence
  if (cart.domain === "browser" && outcome?.status === "EXECUTED" && !browserDispatchEvidence) {
    authorityStore.markIntentUncertain(executionId, "DENY_FALSE_EXECUTION_CLAIM");
    return { allowed: false, code: "DENY_FALSE_EXECUTION_CLAIM", cartridgeDigestSha256: cartDigest, llmCallsDuringReplay: 0 };
  }

  // 11. Commit veklom.receipt.v2 binding cartridge identity + engineVersion + outcome
  const receipt = authorityStore.commitAndSeal({
    executionId,
    domain: cart.domain,
    capabilityId: cart.capabilityId,
    permitNonce,
    expectedEpoch: cart.expectedEpoch,
    ...auth,
    stateSnapshot: currentWorldState,
    actionPayload: {
      cartridgeId: cart.cartridgeId,
      cartridgeDigestSha256: cartDigest,
      engineVersion: cart.engineVersion,
      actions: cart.actions,
    },
    executionResult: {
      ...outcome,
      cartridgeId: cart.cartridgeId,
      cartridgeDigestSha256: cartDigest,
      engineVersion: cart.engineVersion,
      stateDigestBefore: liveStateDigest,
    },
    dispatchEvidence: browserDispatchEvidence,
    llmCallsDuringReplay: 0,
    physicalSafetyCertified: false,
  });

  return {
    allowed: true,
    code: "ALLOW",
    cartridgeDigestSha256: cartDigest,
    receiptDigestSha256: receipt.receiptHash,
    receipt,
    llmCallsDuringReplay: 0,
  };
}
