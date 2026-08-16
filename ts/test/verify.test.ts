// Conformance: the TS verifier must agree with the Python verifier on the
// committed golden vectors — same accepts, same rejects.
import assert from "node:assert/strict";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

import { canonicalize, entryHash, parseLossless, sha256, DOMAIN_TAG, VERSION } from "../src/canonical.ts";
import { verifyLog } from "../src/verify.ts";
import { localizeEntry } from "../src/localize.ts";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const RECORDS = path.join(ROOT, "conformance", "records");
const CHAINS = path.join(ROOT, "conformance", "chains");
const manifest = JSON.parse(readFileSync(path.join(CHAINS, "manifest.json"), "utf8"));
const TRUSTED_FP: string = manifest.signer.spki_sha256;

// --- golden record vectors: canonical bytes + hashes must reproduce exactly --

for (const f of readdirSync(RECORDS).filter((f) => f.endsWith(".json"))) {
  test(`record vector reproduces: ${f}`, () => {
    const vec = JSON.parse(readFileSync(path.join(RECORDS, f), "utf8"));
    // Parse the record LOSSLESSLY (BigInt) from its canonical bytes — parsing
    // vec.record via JSON.parse would round uint64s through doubles.
    const rec = parseLossless(vec.canonical_utf8);
    const canonical = canonicalize(rec);
    assert.equal(canonical.toString("utf8"), vec.canonical_utf8);
    const eh = sha256(canonical).toString("hex");
    assert.equal(eh, vec.entry_hash);
    const sd = sha256(Buffer.concat([DOMAIN_TAG, Buffer.from([0]), Buffer.from(eh, "hex")])).toString("hex");
    assert.equal(sd, vec.signed_digest);
  });
}

// --- golden chains verify (pinned) ------------------------------------------

// This port implements v0 only. A v0.1 chain is not a failure to fix by
// loosening the verifier — it must be REFUSED loudly (see the unsupported-
// version test below), so drive this loop from the chain's declared version.
const V0_CHAINS = Object.keys(manifest.chains).filter(
  (n) => manifest.chains[n].version === undefined || manifest.chains[n].version === VERSION,
);
assert.ok(V0_CHAINS.length > 0, "manifest lists no v0 chains");

for (const name of V0_CHAINS) {
  test(`golden chain verifies pinned: ${name}`, () => {
    const res = verifyLog(path.join(CHAINS, name), { trustedSpkiSha256: TRUSTED_FP });
    assert.equal(res.ok, true, res.reason ?? "");
    assert.equal(res.count, manifest.chains[name].entries);
    assert.equal(res.ended, manifest.chains[name].ended);
  });
}

for (const name of Object.keys(manifest.chains).filter((n) => !V0_CHAINS.includes(n))) {
  test(`unsupported contract version refused, not guessed at: ${name}`, () => {
    const res = verifyLog(path.join(CHAINS, name), { trustedSpkiSha256: TRUSTED_FP });
    assert.equal(res.ok, false);
    assert.match(res.reason ?? "", /unsupported contract version/);
  });
}

test("wrong pin fails", () => {
  const res = verifyLog(path.join(CHAINS, "valid_basic.jsonl"), { trustedSpkiSha256: "0".repeat(64) });
  assert.equal(res.ok, false);
});

// --- tamper detection + recovery --------------------------------------------

function tamperCopy(mutate: (lines: string[]) => void): string {
  const lines = readFileSync(path.join(CHAINS, "valid_basic.jsonl"), "utf8")
    .split("\n").filter((l) => l.trim() !== "");
  mutate(lines);
  const p = path.join(tmpdir(), `smoke-verify-test-${process.pid}-${Math.random().toString(36).slice(2)}.jsonl`);
  writeFileSync(p, lines.join("\n") + "\n");
  return p;
}

test("field edit detected and localized", () => {
  let tamperedRecord: any;
  let storedHash = "";
  const p = tamperCopy((lines) => {
    const env = parseLossless(lines[2]); // entry index 1
    env.record.tool_name = env.record.tool_name === "Read" ? "Bash" : "Read";
    tamperedRecord = env.record;
    storedHash = env.entry_hash;
    // Re-serialize losslessly via canonicalize (record) inside an envelope shell:
    const rec = canonicalize(env.record).toString("utf8");
    lines[2] = `{"entry_hash":${JSON.stringify(env.entry_hash)},"public_key":${JSON.stringify(env.public_key)},"record":${rec},"signature":${JSON.stringify(env.signature)}}`;
  });
  const res = verifyLog(p, { trustedSpkiSha256: TRUSTED_FP });
  assert.equal(res.ok, false);
  assert.equal(res.brokenIndex, 1);
  assert.match(res.reason ?? "", /record mutated/);

  const loc = localizeEntry(tamperedRecord, storedHash, manifest.signer.key_id);
  assert.equal(loc.recovered, true);
  assert.equal(loc.changes[0].field, "tool_name");
});

test("header-only log fails closed", () => {
  const p = tamperCopy((lines) => lines.splice(1)); // keep header only
  const res = verifyLog(p, { trustedSpkiSha256: TRUSTED_FP });
  assert.equal(res.ok, false);
  assert.match(res.reason ?? "", /no entries/);
});

test("dropped entry detected", () => {
  const p = tamperCopy((lines) => lines.splice(3, 1));
  const res = verifyLog(p, { trustedSpkiSha256: TRUSTED_FP });
  assert.equal(res.ok, false);
});

test("truncated final line fails closed", () => {
  const p = tamperCopy((lines) => {
    lines[lines.length - 1] = lines[lines.length - 1].slice(0, -25);
  });
  const res = verifyLog(p, { trustedSpkiSha256: TRUSTED_FP });
  assert.equal(res.ok, false);
  assert.match(res.reason ?? "", /malformed|truncated/);
});

// --- declared contract fields must match what is actually verified ----------
//
// Mirrors python/tests/test_contract_assertions.py one-for-one. Both verifiers
// must reject the SAME inputs: a log one accepts and the other refuses is a
// cross-implementation divergence, which SECURITY.md treats as a real bug.

/** Rewrite one envelope line, preserving uint64s (JSON.parse would round them). */
function rewriteEnvelope(line: string, mutate: (env: any) => void): string {
  const env = parseLossless(line) as any;
  mutate(env);
  const rec = canonicalize(env.record).toString("utf8");
  return `{"entry_hash":${JSON.stringify(env.entry_hash)},"public_key":${JSON.stringify(env.public_key)},`
    + `"record":${rec},"signature":${JSON.stringify(env.signature)}}`;
}

function withEnvelope(mutate: (env: any) => void): string {
  return tamperCopy((lines) => { lines[1] = rewriteEnvelope(lines[1], mutate); });
}

function withHeader(mutate: (h: any) => void): string {
  // The header carries only strings, so plain JSON round-tripping is lossless.
  return tamperCopy((lines) => {
    const h = JSON.parse(lines[0]);
    mutate(h);
    lines[0] = JSON.stringify(h);
  });
}

function expectRejected(p: string, pattern: RegExp) {
  const res = verifyLog(p, { trustedSpkiSha256: TRUSTED_FP });
  assert.equal(res.ok, false, "expected rejection, got VALID");
  assert.match(res.reason ?? "", pattern);
}

test("signature.alg must match what is verified", () => {
  expectRejected(withEnvelope((e) => { e.signature.alg = "ECDSA-P521-SHA512"; }), /signature\.alg/);
});

test("signature.encoding must match", () => {
  expectRejected(withEnvelope((e) => { e.signature.encoding = "der"; }), /signature\.encoding/);
});

test("public_key.alg must match", () => {
  expectRejected(withEnvelope((e) => { e.public_key.alg = "Ed25519"; }), /public_key\.alg/);
});

for (const [label, mangle] of [
  ["surrounding whitespace", (h: string) => `  ${h}  `],
  ["underscore", (h: string) => h.slice(0, 8) + "_" + h.slice(8)],
  ["0x prefix", (h: string) => "0x" + h.slice(2)],
  ["uppercase", (h: string) => h.toUpperCase()],
  ["short by one", (h: string) => h.slice(0, -1)],
] as [string, (h: string) => string][]) {
  test(`signature.r is strict hex32: ${label}`, () => {
    // Buffer.from(x,"hex") TRUNCATES silently rather than throwing, so without
    // an explicit regex these produced a wrong-length signature and a confusing
    // "does not verify" instead of a precise structural reason.
    expectRejected(withEnvelope((e) => { e.signature.r = mangle(e.signature.r); }), /signature\.r/);
  });
}

test("entry_hash must be hex32", () => {
  expectRejected(withEnvelope((e) => { e.entry_hash = "not-a-hash"; }), /entry_hash/);
});

test("record field values are validated, not merely present", () => {
  // validateRecord existed but was never called from the verify path, so an
  // out-of-contract enum verified here while Python rejected it.
  expectRejected(withEnvelope((e) => { e.record.actor = "hacker"; }), /actor/);
});

for (const [field, bogus] of [["alg", "RSA-2048"], ["hash", "MD5"], ["sig_alg", "RSA-PKCS1-MD5"]]) {
  test(`header.${field} claim must match`, () => {
    expectRejected(withHeader((h) => { h[field] = bogus; }), new RegExp(`header\\.${field}`));
  });
}

test("absent header algorithm fields keep the documented default", () => {
  // Not spec'd as required: absence makes no false claim, so this stays VALID.
  const p = withHeader((h) => { delete h.alg; delete h.hash; delete h.sig_alg; });
  const res = verifyLog(p, { trustedSpkiSha256: TRUSTED_FP });
  assert.equal(res.ok, true, res.reason ?? "");
});

test("header version relabel is refused", () => {
  expectRejected(withHeader((h) => { h.version = "smoke.attestation.v0.2"; }),
    /unsupported contract version/);
});

for (const key of ["signature", "public_key"]) {
  test(`null ${key} fails closed instead of crashing`, () => {
    // `"alg" in null` throws TypeError; fail-closed means REPORTING, not dying.
    const p = tamperCopy((lines) => {
      const env = parseLossless(lines[1]) as any;
      const rec = canonicalize(env.record).toString("utf8");
      const parts: Record<string, string> = {
        entry_hash: JSON.stringify(env.entry_hash),
        public_key: JSON.stringify(env.public_key),
        record: rec,
        signature: JSON.stringify(env.signature),
      };
      parts[key] = "null";
      lines[1] = `{"entry_hash":${parts.entry_hash},"public_key":${parts.public_key},`
        + `"record":${parts.record},"signature":${parts.signature}}`;
    });
    const res = verifyLog(p, { trustedSpkiSha256: TRUSTED_FP });
    assert.equal(res.ok, false);
    assert.match(res.reason ?? "", new RegExp(`${key} is not an object`));
  });
}
