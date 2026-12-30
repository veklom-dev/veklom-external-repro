/**
 * Portable zero-dependency ESM port of Kinetic 3D's deterministic simulated robot tool API
 * (originally src/engine/robotSim.ts). Eliminates hardcoded local machine paths so
 * clean-host reproduction works identically on Windows, Linux, and macOS.
 */

export const ROBOT_DEFAULT_MAX_STEPS = 20;
export const ROBOT_HARD_MAX_STEPS = 100;
const GRAB_RADIUS = 60;
const BIN_POINT = [800, 800];

export function createRobotSession(id, maxSteps) {
  const cap = Math.max(1, Math.min(ROBOT_HARD_MAX_STEPS, Math.floor(maxSteps ?? ROBOT_DEFAULT_MAX_STEPS)));
  return {
    id,
    maxSteps: cap,
    steps: 0,
    gripper: { point: [100, 100], opened: true, high: true },
    objects: [
      { label: 'red_block', point: [600, 300], held: false },
      { label: 'bin', point: BIN_POINT, held: false },
    ],
    goal: 'Pick up the red_block and place it in the bin.',
    done: false,
  };
}

const dist = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1]);

export function classifyProgress(s) {
  const block = s.objects.find((o) => o.label === 'red_block');
  if (!block.held && dist(block.point, BIN_POINT) <= GRAB_RADIUS) return { bracket: '80-100', reason: 'block is in the bin' };
  if (block.held && dist(s.gripper.point, BIN_POINT) <= GRAB_RADIUS * 2) return { bracket: '60-80', reason: 'block held near the bin' };
  if (block.held) return { bracket: '40-60', reason: 'block is grasped' };
  if (dist(s.gripper.point, block.point) <= GRAB_RADIUS * 2) return { bracket: '20-40', reason: 'gripper is near the block' };
  return { bracket: '0-20', reason: 'gripper far from block' };
}

function receipt(s, tool, ok, result, error) {
  return { ok, tool, behavior: 'BLOCKING', stepsUsed: s.steps, stepsRemaining: s.maxSteps - s.steps, result, error };
}

export function sceneSnapshot(s) {
  return {
    goal: s.goal,
    gripper: { point: s.gripper.point, opened: s.gripper.opened, high: s.gripper.high },
    objects: s.objects.map((o) => ({ label: o.label, point: o.point, held: o.held })),
    coordinateFormat: '[y, x] normalized 0-1000',
  };
}

export function executeRobotTool(s, tool, args = {}) {
  if (tool === 'getScene') return receipt(s, tool, true, sceneSnapshot(s));
  if (tool === 'classifyProgress') return receipt(s, tool, true, classifyProgress(s));
  if (tool !== 'move' && tool !== 'setGripperState') return receipt(s, tool, false, undefined, `Unknown robot tool "${tool}"`);
  if (s.steps >= s.maxSteps) return receipt(s, tool, false, undefined, `max_steps (${s.maxSteps}) reached; session is locked`);

  if (tool === 'move') {
    const { x, y, high } = args;
    if (typeof x !== 'number' || typeof y !== 'number' || typeof high !== 'boolean' || !Number.isFinite(x) || !Number.isFinite(y)) {
      return receipt(s, tool, false, undefined, 'move requires numeric x, y and boolean high');
    }
    if (x < 0 || x > 1000 || y < 0 || y > 1000) return receipt(s, tool, false, undefined, 'x and y must be within 0-1000');
    s.steps++;
    s.gripper.point = [y, x];
    s.gripper.high = high;
    for (const o of s.objects) if (o.held) o.point = [y, x];
    return receipt(s, tool, true, { gripper: s.gripper.point });
  }

  const { opened } = args;
  if (typeof opened !== 'boolean') return receipt(s, tool, false, undefined, 'setGripperState requires boolean opened');
  s.steps++;
  s.gripper.opened = opened;
  const block = s.objects.find((o) => o.label === 'red_block');
  if (!opened && !s.gripper.high && !block.held && dist(s.gripper.point, block.point) <= GRAB_RADIUS) {
    block.held = true;
  } else if (opened && block.held) {
    block.held = false;
  }
  s.done = classifyProgress(s).bracket === '80-100';
  return receipt(s, tool, true, { opened, grasped: block.held, done: s.done });
}
