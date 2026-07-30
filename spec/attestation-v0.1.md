# smoke.attestation.v0.1 — Attestation Wire Contract

**Status**: FROZEN (v0.1). Changing any rule below is a new version, never an
in-place edit.

v0.1 is [v0](attestation-v0.md) with two changes, both in the record:

1. the plain payload hashes `tool_input_sha256` / `tool_output_sha256` are
   replaced by **keyed HMAC commitments** `tool_input_commitment` /
   `tool_output_commitment` (+ `commitment_alg`, `commit_key_id`), so a log
   can be published without revealing payloads and the commitments can be
   made permanently unopenable by destroying the commit key;
2. each record carries a **`provenance_grade`** — the writer's declared
   strength of evidence for the event.

Everything else — canonicalization, `entry_hash`, the envelope shape, the
chain rule, the signature encoding, the trust-anchor semantics — is identical
to v0. The signing **domain tag differs** (`...-V0.1`), so a signature from one
version can never be replayed as the other.

The Python reference implementation (`python/smoke_verify/schema_v0_1.py`),
the committed fixture (`conformance/chains/valid_v0_1.jsonl`), and any port
MUST agree byte-for-byte with what is written here.

## Record — `AttestationRecordV0_1`

All 17 fields are **always present**. Nullable fields carry JSON `null` when
not applicable. **An absent field is NOT equivalent to a null field.**

| field | type | notes |
|-------|------|-------|
| `version` | const string | always `"smoke.attestation.v0.1"` |
| `event_id` | string (non-empty) | unique-ish id |
| `session_id` | string (non-empty) | one chain per session |
| `sequence` | uint64 | 0-based, monotonic, no gaps |
| `event_type` | enum | `pre_tool_use` \| `post_tool_use` \| `session_start` \| `session_end` |
| `tool_name` | string \| null | null for session events |
| `tool_input_commitment` | hex32 | `HMAC-SHA256(commit_key, canonical(input))` |
| `tool_output_commitment` | hex32 \| null | present on `post_tool_use`; null otherwise |
| `commitment_alg` | const string | always `"hmac-sha256"` |
| `commit_key_id` | string | exactly 16 lowercase hex chars — public handle for the commit key |
| `provenance_grade` | enum | `asserted` \| `witnessed` \| `enforced` |
| `timestamp_unix_ns` | uint64 | signer wall-clock, self-asserted |
| `actor` | enum | `claude-code` \| `sdk` \| `user` \| `system` |
| `cwd` | string \| null | working directory |
| `repo` | string \| null | repo identifier |
| `prev_entry_hash` | hex32 \| null | previous record's `entry_hash`; `null` only at genesis |
| `signer_key_id` | string (non-empty) | which signing key attested this record |

`hex32` = exactly 64 lowercase hex characters (a 32-byte value).

## Commitments

A commitment hides a payload while binding the record to it:

```
commitment    = HMAC-SHA256( commit_key, canonical_payload_bytes(value) )   # 32 bytes, hex
commit_key    = 32 secret bytes, per session, held by the WRITER only
commit_key_id = SHA256( b"smoke-commit-key-id" || commit_key )[:16 hex chars]
```

`canonical_payload_bytes(value)` is the same rule v0 hashed: `null → b""`,
`bytes → verbatim`, `str → UTF-8`, any JSON value → RFC 8785 canonical bytes.

- **The commit key is never written to the log.** Only `commit_key_id` (a
  public, non-secret handle that reveals nothing about the key) appears.
- **Opening** a commitment — checking it against a candidate plaintext by
  recomputing the HMAC — requires the off-log commit key and is an
  out-of-band auditor operation. It is NOT part of chain verification.
- **Erasure**: destroying the commit key makes every commitment under it
  permanently unopenable. The log stays verifiable (integrity is intact) but
  no party can ever again demonstrate what a committed payload was. This is
  the intended GDPR/PII-erasure mechanism.

### What the verifier does with commitments

At verify time the verifier **does not hold the commit key** and does **not**
recompute the HMAC. `tool_input_commitment` / `tool_output_commitment` are
validated only as opaque `hex32` and folded into the canonical bytes the
signature covers — exactly as v0's plain `*_sha256` hashes were. Their
integrity is protected by the entry signature; their *meaning* is recoverable
only out-of-band, by a party holding the key.

## Provenance grade

`provenance_grade` is the **writer's claim** about how the event was observed:

- `asserted` — the actor/wrapper says the action occurred.
- `witnessed` — an independent process observed evidence of it.
- `enforced` — the writer was in the execution path and could allow or deny.

A verifier **REPORTS** the grades (they are signed, so they cannot be silently
changed) but **MUST NOT elevate trust** based on them. Verification proves the
grade was recorded and unaltered; it cannot prove the grade was truthful.

## Canonicalization, hashing, chain rule

Identical to v0 in every respect except the domain tag:

```
entry_hash    = SHA256( canonical_record_bytes )                          # 32 bytes
signed_digest = SHA256( b"SMOKE-AGENT-ATTESTATION-V0.1" || 0x00 || entry_hash )
```

The same load-bearing cross-language integer rule applies: `timestamp_unix_ns`
and `sequence` exceed 2⁵³ and MUST be parsed/serialized as arbitrary-precision
integers, never IEEE-754 doubles. Chain rule (`prev_entry_hash` linkage,
`sequence == i`, genesis `null`) is unchanged.

Because the domain tag differs from v0's, a v0.1 signature is not a valid v0
signature over the same `entry_hash` and vice versa: re-labelling a v0.1 record
as v0 (or the reverse) makes the signature fail.

## Envelope

Byte-identical to v0 (`record`, `entry_hash`, `signature{alg,r,s,encoding}`,
`public_key{key_id,alg,spki_sha256}`), with a v0.1 `record` inside and the
header `version` set to `"smoke.attestation.v0.1"`. The v0.1 header parser
additionally REQUIRES `version == "smoke.attestation.v0.1"` (v0's header
parser did not assert its own version; v0.1 tightens this).

## Verification (summary)

A chain is valid iff, for every record `i` in order: `sequence == i`;
`prev_entry_hash` links; recomputed `entry_hash` matches stored; ECDSA-P256
verify of the signature over `signed_digest(entry_hash)` succeeds under the
header key; and `signer_key_id == public_key.key_id == header.key_id` with
`record.session_id == header.session_id`. Fail-closed: any single failure makes
the whole chain INVALID.

**Trust anchor**: same as v0. Internal consistency proves the log is
consistent under whatever key it carries; pin `trusted_spki_sha256` to make an
authenticity claim.

## Out of scope (v0.1)

- Opening commitments (needs the off-log commit key).
- External timestamping — see the separate anchor/witness layer, which pins a
  chain head to trusted time and is independent of record version.
- Multi-writer chains, revocation lists, mid-chain key rotation.

## Fixtures

`conformance/chains/valid_v0_1.jsonl` is the committed golden chain (4 entries,
`provenance_grade: witnessed`), signed by the same test key as the v0 chains so
one pinned anchor verifies the whole `conformance/chains/` directory. It was
produced once by the private writer SDK with pinned seed/commit-key/clock/ids
and committed static; signature bytes are not deterministic (random `k`), so
regeneration verifies equivalently but is not byte-identical.
