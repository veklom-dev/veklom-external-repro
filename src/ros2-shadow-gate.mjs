/**
 * P2: ROS 2 Simulation-Only Shadow Gate (veklom-unified-receipt-v2).
 *
 * Non-negotiable physical safety rule:
 *   A successful simulated rollout NEVER authorizes physical robot movement.
 *   physicalActuationEnabled is HARD-LOCKED to false.
 *   Routes simulation commands through VUEP-001 PersistentAuthorityStore
 *   + SRC-001 Signed Replay Cartridge.
 */
import { executeCartridgeWithAuthority } from "./replay-cartridge.mjs";

export const PHYSICAL_ACTUATION_ENABLED = false;
export const MAX_UNCERTAINTY_RADIUS_MM = 1.19; // Simplex fence threshold (Kinetic 3D)

/**
 * Evaluate a simulation-only shadow rollout BEFORE dispatching to robotSim.
 * Rejects physical targets, out-of-range coordinates, exceeded uncertainty, or maxSteps violations.
 */
export function runSimulationShadowCheck({
  targetMode = "kinetic3d_sim",
  actions = [],
  uncertaintyRadiusMm = 0.42,
  stepsUsed = 0,
  maxSteps = 20,
}) {
  if (targetMode !== "kinetic3d_sim") {
    return {
      ok: false,
      code: "DENY_PHYSICAL_ACTUATION_DISABLED",
      httpStatus: 423,
      physicalActuationEnabled: PHYSICAL_ACTUATION_ENABLED,
    };
  }
  if (!Number.isFinite(uncertaintyRadiusMm) || uncertaintyRadiusMm > MAX_UNCERTAINTY_RADIUS_MM) {
    return {
      ok: false,
      code: "DENY_SIMPLEX_UNCERTAINTY_EXCEEDED",
      httpStatus: 423,
      uncertaintyRadiusMm,
      thresholdMm: MAX_UNCERTAINTY_RADIUS_MM,
    };
  }
  if (stepsUsed + actions.length > maxSteps) {
    return {
      ok: false,
      code: "DENY_MAX_STEPS_EXCEEDED",
      httpStatus: 423,
      stepsUsed,
      maxSteps,
    };
  }
  for (const act of actions) {
    if (act.opcode === "move") {
      const { x, y, high } = act.args ?? {};
      if (
        typeof x !== "number" || !Number.isFinite(x) || x < 0 || x > 1000 ||
        typeof y !== "number" || !Number.isFinite(y) || y < 0 || y > 1000 ||
        typeof high !== "boolean"
      ) {
        return { ok: false, code: "DENY_SHADOW_BOUNDS_VIOLATION", httpStatus: 423 };
      }
    } else if (act.opcode === "setGripperState") {
      if (typeof act.args?.opened !== "boolean") {
        return { ok: false, code: "DENY_SHADOW_BOUNDS_VIOLATION", httpStatus: 423 };
      }
    } else {
      return { ok: false, code: "DENY_UNSUPPORTED_OPCODE", httpStatus: 423 };
    }
  }
  return {
    ok: true,
    code: "SHADOW_ROLLOUT_SAFE",
    uncertaintyRadiusMm,
    physicalActuationEnabled: PHYSICAL_ACTUATION_ENABLED,
  };
}

/**
 * Full P2 gated execution: Shadow Check -> SRC-001 -> VUEP-001 -> robotSim adapter.
 */
export function executeRos2SimThroughShadowGate({
  rawCartridge,
  authorityStore,
  trustedIssuers,
  executionId,
  permitNonce,
  authorityGrant,
  targetMode = "kinetic3d_sim",
  simSession,
  executeRobotTool,
  sceneSnapshot,
  uncertaintyRadiusMm = 0.42,
  nowMs = Date.now(),
}) {
  if (targetMode !== "kinetic3d_sim") {
    return {
      allowed: false,
      code: "DENY_PHYSICAL_ACTUATION_DISABLED",
      httpStatus: 423,
      physicalActuationEnabled: false,
      mutated: false,
    };
  }

  let parsedActions = [];
  try {
    const obj = typeof rawCartridge === "string" ? JSON.parse(rawCartridge) : rawCartridge;
    parsedActions = Array.isArray(obj.actions) ? obj.actions : [];
  } catch {
    return { allowed: false, code: "DENY_INVALID_CANONICALIZATION", mutated: false };
  }

  const shadow = runSimulationShadowCheck({
    targetMode,
    actions: parsedActions,
    uncertaintyRadiusMm,
    stepsUsed: simSession.steps,
    maxSteps: simSession.maxSteps,
  });
  if (!shadow.ok) {
    return {
      allowed: false,
      code: shadow.code,
      httpStatus: shadow.httpStatus,
      physicalActuationEnabled: false,
      mutated: false,
    };
  }

  const beforeState = sceneSnapshot(simSession);
  return executeCartridgeWithAuthority({
    rawCartridge,
    authorityStore,
    trustedIssuers,
    executionId,
    permitNonce,
    domain: "kinetic3d_sim",
    authorityGrant,
    currentWorldState: beforeState,
    getLiveWorldState: () => sceneSnapshot(simSession),
    nowMs,
    adapter: (actions) => {
      const stepResults = [];
      for (const act of actions) {
        const res = executeRobotTool(simSession, act.opcode, act.args);
        stepResults.push({ tool: act.opcode, ok: res.ok, stepsUsed: res.stepsUsed });
        if (!res.ok) {
          return { status: "FAILED", stepResults, driftDetected: true };
        }
      }
      return {
        status: "EXECUTED",
        simulationOnly: true,
        physicalActuationEnabled: false,
        shadowUncertaintyRadiusMm: uncertaintyRadiusMm,
        stepResults,
      };
    },
  });
}
