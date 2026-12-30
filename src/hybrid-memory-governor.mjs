/**
 * RCPT-1430: Hybrid Memory Governor (User-Space Atomic Pre-emption + OS/Runtime Boundary).
 *
 * Design:
 *   1. Fast-path user-space homeostatic monitor: SharedArrayBuffer Int32Array counter
 *      tracking committed bytes in lock-free O(1) atomic CAS BEFORE allocating.
 *   2. Fail-closed heartbeat watchdog: stale monitor heartbeat triggers THROTTLE_FAIL_CLOSED.
 *   3. Secondary hard boundary: real spawned child process bounded with --max-old-space-size
 *      (and on Windows paired with Triad's kernel32.dll Win32 Job Object flags=0x2300).
 *
 * Zero fabricated numbers — every latency measurement comes from process.hrtime.bigint().
 */
import { spawnSync } from "node:child_process";

export class AtomicShmMemoryGovernor {
  /**
   * @param {object} opts
   * @param {number} [opts.capBytes=67108864] 64 MB default cap
   * @param {number} [opts.heartbeatTimeoutMs=10] stale monitor threshold
   */
  constructor({ capBytes = 64 * 1024 * 1024, heartbeatTimeoutMs = 10 } = {}) {
    if (!Number.isInteger(capBytes) || capBytes <= 0) {
      throw new Error("INVALID_CAP_BYTES");
    }
    this.capBytes = capBytes;
    this.heartbeatTimeoutMs = heartbeatTimeoutMs;
    // 64-byte cache-line aligned control buffer: [0]=usedBytes, [1]=lastHeartbeatMs32, [2]=halted
    this.sab = new SharedArrayBuffer(64);
    this.ctrl = new Int32Array(this.sab);
    Atomics.store(this.ctrl, 0, 0);
    Atomics.store(this.ctrl, 1, Date.now() & 0x7fffffff);
    Atomics.store(this.ctrl, 2, 0);
  }

  heartbeat(nowMs = Date.now()) {
    Atomics.store(this.ctrl, 1, nowMs & 0x7fffffff);
  }

  isHeartbeatStale(nowMs = Date.now()) {
    const last = Atomics.load(this.ctrl, 1);
    const cur = nowMs & 0x7fffffff;
    const delta = (cur - last) & 0x7fffffff;
    return delta > this.heartbeatTimeoutMs;
  }

  usedBytes() {
    return Atomics.load(this.ctrl, 0);
  }

  /**
   * Lock-free CAS reservation BEFORE heap allocation.
   * Rejects immediately if halted, heartbeat stale, invalid size, or > capBytes.
   */
  tryReserve(bytes, nowMs = Date.now()) {
    if (Atomics.load(this.ctrl, 2) !== 0) {
      return { allowed: false, code: "DENY_HALTED", usedBytes: this.usedBytes() };
    }
    if (!Number.isInteger(bytes) || bytes < 0) {
      return { allowed: false, code: "DENY_INVALID_SIZE", usedBytes: this.usedBytes() };
    }
    if (this.isHeartbeatStale(nowMs)) {
      return { allowed: false, code: "THROTTLE_MONITOR_STALE", usedBytes: this.usedBytes() };
    }
    if (bytes > this.capBytes) {
      return { allowed: false, code: "DENY_EXCEEDS_CAP_SINGLE_REQUEST", usedBytes: this.usedBytes() };
    }
    while (true) {
      const cur = Atomics.load(this.ctrl, 0);
      const next = cur + bytes;
      if (next > this.capBytes) {
        return { allowed: false, code: "DENY_BUDGET_EXHAUSTED", usedBytes: cur };
      }
      if (Atomics.compareExchange(this.ctrl, 0, cur, next) === cur) {
        return { allowed: true, code: "RESERVED", usedBytes: next };
      }
    }
  }

  release(bytes) {
    if (!Number.isInteger(bytes) || bytes <= 0) return;
    while (true) {
      const cur = Atomics.load(this.ctrl, 0);
      const next = Math.max(0, cur - bytes);
      if (Atomics.compareExchange(this.ctrl, 0, cur, next) === cur) return;
    }
  }

  halt() {
    Atomics.store(this.ctrl, 2, 1);
  }
}

/**
 * Measure real p50/p95/p99 latency of tryReserve()+release() in microseconds.
 */
export function benchmarkAtomicReserve(iterations = 10000) {
  const gov = new AtomicShmMemoryGovernor({ capBytes: 64 * 1024 * 1024, heartbeatTimeoutMs: 5000 });
  const samples = new Array(iterations);
  for (let i = 0; i < iterations; i += 1) {
    const t0 = process.hrtime.bigint();
    const r = gov.tryReserve(4096);
    if (r.allowed) gov.release(4096);
    const t1 = process.hrtime.bigint();
    samples[i] = Number(t1 - t0) / 1000;
  }
  samples.sort((a, b) => a - b);
  const pct = (p) => samples[Math.min(samples.length - 1, Math.floor(samples.length * p))];
  return {
    iterations,
    p50Us: Number(pct(0.5).toFixed(3)),
    p95Us: Number(pct(0.95).toFixed(3)),
    p99Us: Number(pct(0.99).toFixed(3)),
    maxUs: Number(samples[samples.length - 1].toFixed(3)),
  };
}

/**
 * Bounded real child-process over-allocation probe (safe on 95%-RAM hosts:
 * caps V8 heap to 32 MB and attempts 48 MB allocation, verifying hard rejection).
 */
export function runBoundedChildOomProbe() {
  const child = spawnSync(
    process.execPath,
    [
      "--max-old-space-size=32",
      "-e",
      "const arr = []; for (let i = 0; i < 48; i++) arr.push(new Array(262144).fill(1)); console.log('UNEXPECTED_SURVIVAL');",
    ],
    { encoding: "utf8", timeout: 15000 }
  );
  return {
    heapCapMb: 32,
    attemptedMb: 48,
    exitCode: child.status,
    signal: child.signal,
    rejectedByBoundary: child.status !== 0 && !(child.stdout || "").includes("UNEXPECTED_SURVIVAL"),
  };
}
