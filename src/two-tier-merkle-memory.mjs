/**
 * RCPT-1429: Two-Tier Content-Addressed Merkle-DAG Long-Term Memory
 *
 * Design:
 *   - Tier 1 (Permanent Archive): Immutable SHA-256 content-addressed entries with
 *     permanent=true. Immune to LRU/age decay regardless of simulated years elapsed.
 *   - Tier 2 (Transient Cache): Bounded LRU / age-decaying cache for permanent=false notes.
 *   - Fixed-Depth Bloom Filter: O(1) negative lookup rejecting absent keys without scan.
 *   - Anti-Poisoning Rule: Transient notes NEVER overwrite or shadow a permanent rule
 *     sharing the same key; conflicting newer permanent rules require explicit version bump.
 */
import crypto from "node:crypto";

function sha256(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

export class FixedDepthBloomFilter {
  constructor(bitSize = 8192, hashCount = 4) {
    this.bitSize = bitSize;
    this.hashCount = hashCount;
    this.bits = new Uint8Array(Math.ceil(bitSize / 8));
  }

  _indexes(key) {
    const h = sha256(String(key));
    const idx = [];
    for (let i = 0; i < this.hashCount; i += 1) {
      const slice = parseInt(h.slice(i * 8, i * 8 + 8), 16);
      idx.push(slice % this.bitSize);
    }
    return idx;
  }

  add(key) {
    for (const bit of this._indexes(key)) {
      this.bits[bit >> 3] |= 1 << (bit & 7);
    }
  }

  mightContain(key) {
    for (const bit of this._indexes(key)) {
      if ((this.bits[bit >> 3] & (1 << (bit & 7))) === 0) return false;
    }
    return true;
  }
}

export class TwoTierMerkleMemory {
  constructor({ maxTransientEntries = 256, maxAgeYears = 1, bloomBits = 8192 } = {}) {
    this.maxTransientEntries = maxTransientEntries;
    this.maxAgeYears = maxAgeYears;
    this.bloom = new FixedDepthBloomFilter(bloomBits, 4);
    /** @type {Map<string, object>} key -> permanent DAG node */
    this.permanentArchive = new Map();
    /** @type {Map<string, object>} key -> transient LRU entry */
    this.transientCache = new Map();
    this.merkleRoot = "0".repeat(64);
    this.stats = {
      permanentWrites: 0,
      transientWrites: 0,
      poisonAttemptsBlocked: 0,
      decayEvictions: 0,
      bloomNegatives: 0,
      lookups: 0,
    };
  }

  _recomputeRoot() {
    const hashes = [...this.permanentArchive.values()]
      .map((n) => n.nodeHash)
      .sort();
    this.merkleRoot = hashes.length === 0 ? "0".repeat(64) : sha256(hashes.join("|"));
    return this.merkleRoot;
  }

  put({ key, value, permanent = false, ageYears = 0, version = 1 }) {
    if (!key || typeof key !== "string") throw new Error("INVALID_KEY");

    if (permanent) {
      const existing = this.permanentArchive.get(key);
      if (existing && version <= existing.version) {
        this.stats.poisonAttemptsBlocked += 1;
        return { stored: false, code: "DENY_STALE_PERMANENT_OVERWRITE", nodeHash: existing.nodeHash };
      }
      const parentHash = existing ? existing.nodeHash : "0".repeat(64);
      const nodeHash = sha256(JSON.stringify({ key, value, permanent: true, version, parentHash }));
      this.permanentArchive.set(key, {
        key,
        value,
        permanent: true,
        ageYears,
        version,
        parentHash,
        nodeHash,
      });
      // Purge any conflicting transient note for this key
      this.transientCache.delete(key);
      this.bloom.add(key);
      this.stats.permanentWrites += 1;
      this._recomputeRoot();
      return { stored: true, tier: "PERMANENT_DAG", nodeHash, merkleRoot: this.merkleRoot };
    }

    // Anti-poisoning: transient note cannot shadow or overwrite a permanent rule
    if (this.permanentArchive.has(key)) {
      this.stats.poisonAttemptsBlocked += 1;
      return { stored: false, code: "DENY_TRANSIENT_POISON_OF_PERMANENT" };
    }

    if (this.transientCache.has(key)) this.transientCache.delete(key);
    this.transientCache.set(key, { key, value, permanent: false, ageYears, version });
    this.bloom.add(key);
    this.stats.transientWrites += 1;

    while (this.transientCache.size > this.maxTransientEntries) {
      const oldestKey = this.transientCache.keys().next().value;
      this.transientCache.delete(oldestKey);
      this.stats.decayEvictions += 1;
    }
    return { stored: true, tier: "TRANSIENT_CACHE" };
  }

  /**
   * Simulate advancing clock by `deltaYears`: evict expired transient entries
   * while preserving 100% of permanent_bit=true archive nodes.
   */
  advanceYearsAndDecay(deltaYears) {
    for (const [k, entry] of this.permanentArchive.entries()) {
      entry.ageYears += deltaYears;
      this.permanentArchive.set(k, entry);
    }
    for (const [k, entry] of [...this.transientCache.entries()]) {
      entry.ageYears += deltaYears;
      if (entry.ageYears > this.maxAgeYears) {
        this.transientCache.delete(k);
        this.stats.decayEvictions += 1;
      }
    }
  }

  get(key) {
    this.stats.lookups += 1;
    if (!this.bloom.mightContain(key)) {
      this.stats.bloomNegatives += 1;
      return null;
    }
    if (this.permanentArchive.has(key)) {
      return this.permanentArchive.get(key);
    }
    if (this.transientCache.has(key)) {
      const e = this.transientCache.get(key);
      // Touch LRU order
      this.transientCache.delete(key);
      this.transientCache.set(key, e);
      return e;
    }
    return null;
  }

  verifyPermanentIntegrity() {
    const hashes = [];
    for (const n of this.permanentArchive.values()) {
      const recomputed = sha256(
        JSON.stringify({
          key: n.key,
          value: n.value,
          permanent: true,
          version: n.version,
          parentHash: n.parentHash,
        })
      );
      if (recomputed !== n.nodeHash) {
        return { ok: false, error: `CORRUPT_NODE:${n.key}` };
      }
      hashes.push(recomputed);
    }
    hashes.sort();
    const root = hashes.length === 0 ? "0".repeat(64) : sha256(hashes.join("|"));
    if (root !== this.merkleRoot) {
      return { ok: false, error: "MERKLE_ROOT_MISMATCH" };
    }
    return { ok: true, count: hashes.length, merkleRoot: root };
  }
}
