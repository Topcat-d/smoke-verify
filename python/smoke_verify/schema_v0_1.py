"""Attestation wire contract (smoke.attestation.v0.1) — verifier side.

v0.1 is v0 with privacy-preserving payload commitments and an evidence-grade
label. The canonicalization, hashing and signature mechanics are IDENTICAL to
v0 (this module imports them from `schema` rather than restating them); the
record shape and the signing domain tag differ.

Delta from v0 (14 fields -> 17):

    REMOVED   tool_input_sha256, tool_output_sha256   (plain hashes)
    ADDED     tool_input_commitment   hex32           HMAC-SHA256, keyed
              tool_output_commitment  hex32 | null
              commitment_alg          "hmac-sha256"   (const)
              commit_key_id           16 lowercase hex chars
              provenance_grade        asserted | witnessed | enforced

Commitments are keyed HMACs over the same canonical payload bytes v0 hashed:
    commitment    = HMAC-SHA256(commit_key, canonical_payload_bytes(value))
    commit_key    = 32 secret bytes, held by the WRITER only, never in the log
    commit_key_id = SHA256(b"smoke-commit-key-id" || commit_key)[:16 hex]

THE VERIFIER NEVER HOLDS THE COMMIT KEY. At verify time commitments are
opaque hex — format-validated, folded into the canonical bytes the signature
covers, and NOT recomputed. That is the design, not a shortcut: it is what
lets a relying party check integrity without the log revealing payloads, and
it is why destroying the commit key is an erasure mechanism (an unopenable
commitment proves nothing about content, forever). Opening a commitment
against a candidate plaintext is an out-of-band auditor operation.

Cross-version separation: the signing domain tag is
b"SMOKE-AGENT-ATTESTATION-V0.1" (v0: ...-V0), so a signature from one
version can never be replayed as the other.

Spec: spec/attestation-v0.1.md (frozen — changes mean a new version).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Optional

from .schema import (
    DOMAIN_SEP,
    PUBLIC_KEY_ALG,
    SIGNATURE_ALG,
    AttestationError,
    _require_hex32,
    _require_str,
    _require_str_or_none,
    _require_u64,
    canonicalize,
    sha256_hex,
)

# --- constants (part of the frozen v0.1 contract) ----------------------------

VERSION = "smoke.attestation.v0.1"
DOMAIN_TAG = b"SMOKE-AGENT-ATTESTATION-V0.1"

COMMITMENT_ALG = "hmac-sha256"
PROVENANCE_GRADES = ("asserted", "witnessed", "enforced")

EVENT_TYPES = ("pre_tool_use", "post_tool_use", "session_start", "session_end")
ACTORS = ("claude-code", "sdk", "user", "system")

RECORD_FIELDS = (
    "version",
    "event_id",
    "session_id",
    "sequence",
    "event_type",
    "tool_name",
    "tool_input_commitment",
    "tool_output_commitment",
    "commitment_alg",
    "commit_key_id",
    "provenance_grade",
    "timestamp_unix_ns",
    "actor",
    "cwd",
    "repo",
    "prev_entry_hash",
    "signer_key_id",
)

_COMMIT_KEY_ID_RE = re.compile(r"\A[0-9a-f]{16}\Z")


@dataclass(frozen=True)
class AttestationRecordV0_1:
    """One v0.1 record. Immutable; validated on construction (fail-closed)."""

    event_id: str
    session_id: str
    sequence: int
    event_type: str
    tool_input_commitment: str
    commitment_alg: str
    commit_key_id: str
    provenance_grade: str
    timestamp_unix_ns: int
    actor: str
    signer_key_id: str
    tool_name: Optional[str] = None
    tool_output_commitment: Optional[str] = None
    cwd: Optional[str] = None
    repo: Optional[str] = None
    prev_entry_hash: Optional[str] = None
    version: str = VERSION

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.version != VERSION:
            raise AttestationError(f"version must be {VERSION!r}, got {self.version!r}")
        _require_str("event_id", self.event_id, allow_empty=False)
        _require_str("session_id", self.session_id, allow_empty=False)
        _require_str("signer_key_id", self.signer_key_id, allow_empty=False)
        _require_u64("sequence", self.sequence)
        _require_u64("timestamp_unix_ns", self.timestamp_unix_ns)
        if self.event_type not in EVENT_TYPES:
            raise AttestationError(
                f"event_type must be one of {EVENT_TYPES}, got {self.event_type!r}")
        if self.actor not in ACTORS:
            raise AttestationError(f"actor must be one of {ACTORS}, got {self.actor!r}")
        if self.commitment_alg != COMMITMENT_ALG:
            raise AttestationError(
                f"commitment_alg must be {COMMITMENT_ALG!r}, got {self.commitment_alg!r}")
        if not isinstance(self.commit_key_id, str) \
                or not _COMMIT_KEY_ID_RE.match(self.commit_key_id):
            raise AttestationError(
                f"commit_key_id must be 16 lowercase hex chars, got {self.commit_key_id!r}")
        if self.provenance_grade not in PROVENANCE_GRADES:
            raise AttestationError(
                f"provenance_grade must be one of {PROVENANCE_GRADES}, "
                f"got {self.provenance_grade!r}")
        _require_hex32("tool_input_commitment", self.tool_input_commitment, nullable=False)
        _require_hex32("tool_output_commitment", self.tool_output_commitment, nullable=True)
        _require_hex32("prev_entry_hash", self.prev_entry_hash, nullable=True)
        _require_str_or_none("tool_name", self.tool_name)
        _require_str_or_none("cwd", self.cwd)
        _require_str_or_none("repo", self.repo)

    def to_dict(self) -> dict[str, Any]:
        """All 17 fields, nullable ones as None — the canonicalized object."""
        return {
            "version": self.version,
            "event_id": self.event_id,
            "session_id": self.session_id,
            "sequence": self.sequence,
            "event_type": self.event_type,
            "tool_name": self.tool_name,
            "tool_input_commitment": self.tool_input_commitment,
            "tool_output_commitment": self.tool_output_commitment,
            "commitment_alg": self.commitment_alg,
            "commit_key_id": self.commit_key_id,
            "provenance_grade": self.provenance_grade,
            "timestamp_unix_ns": self.timestamp_unix_ns,
            "actor": self.actor,
            "cwd": self.cwd,
            "repo": self.repo,
            "prev_entry_hash": self.prev_entry_hash,
            "signer_key_id": self.signer_key_id,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AttestationRecordV0_1":
        if not isinstance(d, dict):
            raise AttestationError(f"record must be an object, got {type(d).__name__}")
        missing = [f for f in RECORD_FIELDS if f not in d]
        if missing:
            raise AttestationError(f"record missing fields: {missing}")
        extra = [k for k in d if k not in RECORD_FIELDS]
        if extra:
            raise AttestationError(f"record has unknown fields: {extra}")
        return cls(
            version=d["version"],
            event_id=d["event_id"],
            session_id=d["session_id"],
            sequence=d["sequence"],
            event_type=d["event_type"],
            tool_name=d["tool_name"],
            tool_input_commitment=d["tool_input_commitment"],
            tool_output_commitment=d["tool_output_commitment"],
            commitment_alg=d["commitment_alg"],
            commit_key_id=d["commit_key_id"],
            provenance_grade=d["provenance_grade"],
            timestamp_unix_ns=d["timestamp_unix_ns"],
            actor=d["actor"],
            cwd=d["cwd"],
            repo=d["repo"],
            prev_entry_hash=d["prev_entry_hash"],
            signer_key_id=d["signer_key_id"],
        )

    def canonical_bytes(self) -> bytes:
        return canonicalize(self.to_dict())

    def entry_hash(self) -> bytes:
        return hashlib.sha256(self.canonical_bytes()).digest()

    def entry_hash_hex(self) -> str:
        return self.entry_hash().hex()

    def signed_digest(self) -> bytes:
        return signed_digest_v0_1(self.entry_hash())


def signed_digest_v0_1(entry_hash: bytes) -> bytes:
    """signed_digest = SHA256(b"SMOKE-AGENT-ATTESTATION-V0.1" || 0x00 || entry_hash)."""
    if len(entry_hash) != 32:
        raise AttestationError(f"entry_hash must be 32 bytes, got {len(entry_hash)}")
    return hashlib.sha256(DOMAIN_TAG + DOMAIN_SEP + entry_hash).digest()


__all__ = [
    "VERSION",
    "DOMAIN_TAG",
    "COMMITMENT_ALG",
    "PROVENANCE_GRADES",
    "EVENT_TYPES",
    "ACTORS",
    "RECORD_FIELDS",
    "AttestationRecordV0_1",
    "signed_digest_v0_1",
    "sha256_hex",
    "SIGNATURE_ALG",
    "PUBLIC_KEY_ALG",
]
