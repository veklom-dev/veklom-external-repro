#!/usr/bin/env node
/**
 * Challenge 0x1430 — Four Dormant Locks (Offline Deterministic Verifier)
 *
 * Strictly zero secrets, zero backdoors, zero external dependencies.
 * Verifies the exact canonical SHA-256 digest of the 4-primitive Windows
 * systems answer tuple using RFC 8785 canonical JSON serialization.
 */
import { canonicalizeJcs, sha256Hex } from "../src/receipt-v2.mjs";

const EXPECTED_DIGEST = "f64fa04ca6af1968b889be0d2dafeb592faa7a6e4f6b15a696aa74922176e854";
const args = process.argv.slice(2);

if (args.length !== 4) {
  console.error("Usage: node scripts/challenge-0x1430.mjs <LOCK_1> <LOCK_2> <LOCK_3> <LOCK_4>");
  console.error("See docs/CHALLENGE_0x1430.md for the four clues.");
  process.exit(2);
}

const tuple = {
  challenge: "0x1430",
  lock1_confinement: args[0].trim().toUpperCase(),
  lock2_provenance: args[1].trim(),
  lock3_mutex: args[2].trim().toLowerCase(),
  lock4_halt: Number(args[3].trim()),
};

const canonical = canonicalizeJcs(tuple);
const digest = sha256Hex(canonical);

if (digest !== EXPECTED_DIGEST) {
  console.log(JSON.stringify({
    ok: false,
    challenge: "0x1430",
    verdict: "LOCKED",
    message: "Not quite. Check the exact primitives in src/native-primitive-matrix.mjs and src/receipt-v2.mjs.",
  }, null, 2));
  process.exit(1);
}

console.log(JSON.stringify({
  ok: true,
  challenge: "0x1430",
  verdict: "UNLOCKED",
  proofDigest: digest,
  statement: "You traced the Windows confinement pair, NTFS provenance stream, cross-process atomic mutex, and fail-closed halt contract. Zero kernel drivers, zero reboots.",
  nextStage: {
    id: "0x1431 / VEKLOM-LM-001",
    codename: "LAST-MILE — The Consequence Boundary",
    question: "Four Windows primitives can strengthen execution control without a kernel driver. Which security property remains unproven when an authorized operation completes and the process crashes before its evidence is committed?",
    entry: "challenges/last-mile/README.md",
    command: "node challenges/last-mile/verify.mjs --run-live",
  },
  invitation: "Send this proofDigest (plus your Stage 2 reasoning, if you tackle it) to anthony@veklom.com (subject: 0x1430). With your written permission, your name joins the VEKLOM Founding Challenge Roll.",
}, null, 2));
