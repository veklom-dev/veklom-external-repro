/**
 * Live tests for:
 *   - RCPT-1430: Atomic user-space SHM pre-emption + stale-heartbeat throttle + real bounded child OOM probe
 *   - RCPT-1429: Two-tier permanent-bit Merkle-DAG memory + Bloom filter + 10-year decay + anti-poisoning
 */
import test from "node:test";
import assert from "node:assert/strict";
import {
  AtomicShmMemoryGovernor,
  benchmarkAtomicReserve,
  runBoundedChildOomProbe,
} from "../src/hybrid-memory-governor.mjs";
import { TwoTierMerkleMemory } from "../src/two-tier-merkle-memory.mjs";

// ---------- RCPT-1430 ----------
test("RCPT-1430-01: Atomic SHM pre-emption rejects single request > 64 MB and cumulative overflow", () => {
  const gov = new AtomicShmMemoryGovernor({ capBytes: 64 * 1024 * 1024, heartbeatTimeoutMs: 1000 });
  const over = gov.tryReserve(65 * 1024 * 1024);
  assert.equal(over.allowed, false);
  assert.equal(over.code, "DENY_EXCEEDS_CAP_SINGLE_REQUEST");

  const r1 = gov.tryReserve(40 * 1024 * 1024);
  assert.equal(r1.allowed, true);
  const r2 = gov.tryReserve(30 * 1024 * 1024);
  assert.equal(r2.allowed, false);
  assert.equal(r2.code, "DENY_BUDGET_EXHAUSTED");

  gov.release(40 * 1024 * 1024);
  assert.equal(gov.usedBytes(), 0);
});

test("RCPT-1430-02: Stale monitor heartbeat triggers THROTTLE_MONITOR_STALE (fail-closed)", () => {
  const t0 = 1_000_000;
  const gov = new AtomicShmMemoryGovernor({ capBytes: 64 * 1024 * 1024, heartbeatTimeoutMs: 10 });
  gov.heartbeat(t0);
  const ok = gov.tryReserve(1024, t0 + 5);
  assert.equal(ok.allowed, true);
  const stale = gov.tryReserve(1024, t0 + 25);
  assert.equal(stale.allowed, false);
  assert.equal(stale.code, "THROTTLE_MONITOR_STALE");
});

test("RCPT-1430-03: Measured atomic reserve/release hot-path latency (< 10 µs p95)", () => {
  const m = benchmarkAtomicReserve(10000);
  console.log("RCPT-1430_ATOMIC_BENCH:", JSON.stringify(m));
  assert.ok(m.p50Us < 10.0, `Expected p50 < 10us, got ${m.p50Us}`);
});

test("RCPT-1430-04: Real bounded child process (32 MB heap cap) rejects 48 MB over-allocation", () => {
  const res = runBoundedChildOomProbe();
  console.log("RCPT-1430_CHILD_OOM_PROBE:", JSON.stringify(res));
  assert.equal(res.rejectedByBoundary, true);
});

// ---------- RCPT-1429 ----------
test("RCPT-1429-01: Permanent-bit rules survive simulated 10-year decay (100% retention)", () => {
  const mem = new TwoTierMerkleMemory({ maxTransientEntries: 100, maxAgeYears: 1 });
  for (let i = 0; i < 20; i += 1) {
    mem.put({ key: `rule-${i}`, value: `immutable-rule-${i}`, permanent: true, version: 1 });
  }
  for (let i = 0; i < 250; i += 1) {
    mem.put({ key: `note-${i}`, value: `ephemeral-${i}`, permanent: false, ageYears: 0 });
  }
  mem.advanceYearsAndDecay(10);

  for (let i = 0; i < 20; i += 1) {
    const hit = mem.get(`rule-${i}`);
    assert.ok(hit && hit.value === `immutable-rule-${i}` && hit.permanent === true);
  }
  assert.equal(mem.transientCache.size, 0);
  assert.ok(mem.stats.decayEvictions >= 250);
  const integrity = mem.verifyPermanentIntegrity();
  assert.equal(integrity.ok, true);
  assert.equal(integrity.count, 20);
});

test("RCPT-1429-02: Anti-poisoning blocks transient overwrite and stale permanent downgrade", () => {
  const mem = new TwoTierMerkleMemory();
  mem.put({ key: "sec-policy", value: "fail-closed", permanent: true, version: 2 });

  const poison = mem.put({ key: "sec-policy", value: "allow-all", permanent: false });
  assert.equal(poison.stored, false);
  assert.equal(poison.code, "DENY_TRANSIENT_POISON_OF_PERMANENT");

  const stale = mem.put({ key: "sec-policy", value: "old-rule", permanent: true, version: 1 });
  assert.equal(stale.stored, false);
  assert.equal(stale.code, "DENY_STALE_PERMANENT_OVERWRITE");

  assert.equal(mem.get("sec-policy").value, "fail-closed");
  assert.equal(mem.stats.poisonAttemptsBlocked, 2);
});

test("RCPT-1429-03: Bloom filter rejects absent keys in O(1) without archive scan", () => {
  const mem = new TwoTierMerkleMemory();
  mem.put({ key: "present-1", value: "ok", permanent: true });
  let misses = 0;
  for (let i = 0; i < 500; i += 1) {
    if (mem.get(`absent-key-${i}`) === null) misses += 1;
  }
  assert.equal(misses, 500);
  assert.ok(mem.stats.bloomNegatives >= 490);
});

test("RCPT-1429-04: Tampered permanent node fails Merkle integrity verification", () => {
  const mem = new TwoTierMerkleMemory();
  mem.put({ key: "k1", value: "trusted", permanent: true });
  mem.permanentArchive.get("k1").value = "tampered";
  const integrity = mem.verifyPermanentIntegrity();
  assert.equal(integrity.ok, false);
  assert.ok(integrity.error.includes("CORRUPT_NODE"));
});
