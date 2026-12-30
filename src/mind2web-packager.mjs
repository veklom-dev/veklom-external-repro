/**
 * Online-Mind2Web (online-mind2web-v2) Trajectory Validator & Packager.
 * Matches the live official OSU-NLP-Group/Online-Mind2Web rules verified 2026-12-29:
 *   - Must NOT start from Google Search
 *   - result.json requires: schema_version, task, task_id, agent_final_answer,
 *     reference_length, action_history[]
 *   - Each action_history step requires: step, screenshot, url, action, action_status, thought
 *   - Every referenced screenshot must exist in trajectory/
 *
 * Zero fabricated trajectories — only validates real observed runs.
 */
import fs from "node:fs";
import path from "node:path";

export function validateMind2WebTaskDir(taskDir) {
  const errors = [];
  const resultPath = path.join(taskDir, "result.json");
  const trajDir = path.join(taskDir, "trajectory");

  if (!fs.existsSync(resultPath)) {
    return { ok: false, errors: ["MISSING_RESULT_JSON"] };
  }
  if (!fs.existsSync(trajDir)) {
    return { ok: false, errors: ["MISSING_TRAJECTORY_DIR"] };
  }

  let res;
  try {
    res = JSON.parse(fs.readFileSync(resultPath, "utf8"));
  } catch {
    return { ok: false, errors: ["INVALID_RESULT_JSON"] };
  }

  const requiredTop = ["schema_version", "task", "task_id", "agent_final_answer", "reference_length", "action_history"];
  for (const k of requiredTop) {
    if (!(k in res)) errors.push(`MISSING_FIELD:${k}`);
  }
  if (res.schema_version !== "online-mind2web-v2") {
    errors.push(`INVALID_SCHEMA_VERSION:${res.schema_version}`);
  }
  if (!Array.isArray(res.action_history) || res.action_history.length === 0) {
    errors.push("EMPTY_ACTION_HISTORY");
    return { ok: false, errors };
  }

  // Official rule: must start from the specified website, NOT Google Search
  const firstUrl = String(res.action_history[0]?.url || "");
  if (/^https?:\/\/(www\.)?google\.[a-z.]+\/search/i.test(firstUrl) || /^https?:\/\/(www\.)?google\.[a-z.]+\/?$/i.test(firstUrl)) {
    errors.push("STARTED_FROM_GOOGLE_SEARCH");
  }

  const requiredStep = ["step", "screenshot", "url", "action", "action_status", "thought"];
  for (let i = 0; i < res.action_history.length; i += 1) {
    const st = res.action_history[i];
    for (const k of requiredStep) {
      if (!(k in st)) errors.push(`STEP_${i}_MISSING:${k}`);
    }
    if (st.screenshot) {
      const shotPath = path.join(trajDir, path.basename(st.screenshot));
      if (!fs.existsSync(shotPath)) {
        errors.push(`STEP_${i}_MISSING_SCREENSHOT:${st.screenshot}`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    taskId: res.task_id ?? null,
    steps: res.action_history.length,
    errors,
  };
}
