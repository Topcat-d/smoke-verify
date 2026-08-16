"""Attestation envelope + chain header.

The envelope is the stored/transported form (one JSONL line per event):

    {record, entry_hash, signature{alg,r,s,encoding}, public_key{key_id,alg,spki_sha256}}

The chain header is the first line of a log file and carries the FULL signing
public key (SPKI DER, hex) so the chain is self-verifying given trust in that
key. Per-envelope `public_key` carries only the fingerprint, bound to the
header by `spki_sha256` + `key_id`.

(This is the VERIFIER-side copy: parsing and shape validation only. The
envelope *producer* lives in the private writer SDK and is intentionally not
part of this repository.)

DECLARED vs VERIFIED
--------------------
`signature.alg`, `signature.encoding` and `public_key.alg` are constants in
the spec, not free-form labels. This verifier only ever checks ECDSA-P256 over
SHA-256 with raw r||s components, so a log declaring anything else is a log
this code cannot verify — and accepting it while silently checking something
different is the defect, even though the signature must still verify under
P-256 for the chain to pass.

The relying party quotes the *file*, not our source. A log that reads
`"alg": "ECDSA-P521-SHA512"` next to a green VALID is an evidence artifact
that says one thing and was checked as another. Every declared field is
therefore asserted against the single value implemented here, and anything
else fails closed.

`r`/`s` are parsed STRICTLY as hex32 for the same reason plus a concrete one:
Python's `int(x, 16)` accepts `"  0a_1b  "` (whitespace, underscores, sign,
`0x` prefix) while Node's `Buffer.from(x, "hex")` silently truncates at the
first invalid character. Lenient parsing here meant the two verifiers
disagreed on the same bytes — the exact cross-implementation divergence
SECURITY.md asks people to report.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .schema import (
    PUBLIC_KEY_ALG,
    SIGNATURE_ALG,
    VERSION,
    AttestationError,
    AttestationRecordV0,
    _require_hex32,
    _require_str,
)

HEADER_TYPE = "smoke-attest-header"
HASH_ALG = "SHA-256"
SIG_ENCODING = "raw-rs"

# SPKI DER as lowercase hex: even length, no separators.
_HEX_DER_RE = re.compile(r"\A(?:[0-9a-f]{2})+\Z")


def _require_const(name: str, got: Any, expected: str) -> None:
    """A declared algorithm/encoding must equal the one value implemented here.

    See the module docstring: a declaration nobody checks is a claim the
    artifact makes and the verifier silently ignores.
    """
    if got != expected:
        raise AttestationError(f"{name} must be {expected!r}, got {got!r}")


def _require_hex_der(name: str, v: Any) -> None:
    if not isinstance(v, str) or not _HEX_DER_RE.match(v):
        raise AttestationError(
            f"{name} must be an even-length lowercase hex string, got {v!r}")


@dataclass(frozen=True)
class SignatureV0:
    alg: str
    r: str  # hex32
    s: str  # hex32
    encoding: str = "raw-rs"

    def to_dict(self) -> dict[str, str]:
        return {"alg": self.alg, "r": self.r, "s": self.s, "encoding": self.encoding}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SignatureV0":
        if not isinstance(d, dict):
            raise AttestationError(f"signature must be an object, got {type(d).__name__}")
        for k in ("alg", "r", "s", "encoding"):
            if k not in d:
                raise AttestationError(f"signature missing {k!r}")
        _require_const("signature.alg", d["alg"], SIGNATURE_ALG)
        _require_const("signature.encoding", d["encoding"], SIG_ENCODING)
        _require_hex32("signature.r", d["r"], nullable=False)
        _require_hex32("signature.s", d["s"], nullable=False)
        return cls(alg=d["alg"], r=d["r"], s=d["s"], encoding=d["encoding"])


@dataclass(frozen=True)
class PublicKeyRefV0:
    key_id: str
    alg: str
    spki_sha256: str  # hex32 fingerprint

    def to_dict(self) -> dict[str, str]:
        return {"key_id": self.key_id, "alg": self.alg, "spki_sha256": self.spki_sha256}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "PublicKeyRefV0":
        if not isinstance(d, dict):
            raise AttestationError(f"public_key must be an object, got {type(d).__name__}")
        for k in ("key_id", "alg", "spki_sha256"):
            if k not in d:
                raise AttestationError(f"public_key missing {k!r}")
        _require_str("public_key.key_id", d["key_id"], allow_empty=False)
        _require_const("public_key.alg", d["alg"], PUBLIC_KEY_ALG)
        _require_hex32("public_key.spki_sha256", d["spki_sha256"], nullable=False)
        return cls(key_id=d["key_id"], alg=d["alg"], spki_sha256=d["spki_sha256"])


@dataclass(frozen=True)
class AttestationEnvelopeV0:
    record: AttestationRecordV0
    entry_hash: str  # hex32 (recompute on verify; stored for convenience)
    signature: SignatureV0
    public_key: PublicKeyRefV0

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict(),
            "entry_hash": self.entry_hash,
            "signature": self.signature.to_dict(),
            "public_key": self.public_key.to_dict(),
        }

    def to_json_line(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AttestationEnvelopeV0":
        if not isinstance(d, dict):
            raise AttestationError(f"envelope must be an object, got {type(d).__name__}")
        for k in ("record", "entry_hash", "signature", "public_key"):
            if k not in d:
                raise AttestationError(f"envelope missing {k!r}")
        _require_hex32("entry_hash", d["entry_hash"], nullable=False)
        return cls(
            record=AttestationRecordV0.from_dict(d["record"]),
            entry_hash=d["entry_hash"],
            signature=SignatureV0.from_dict(d["signature"]),
            public_key=PublicKeyRefV0.from_dict(d["public_key"]),
        )

    @classmethod
    def from_json_line(cls, line: str) -> "AttestationEnvelopeV0":
        return cls.from_dict(json.loads(line))


@dataclass(frozen=True)
class ChainHeaderV0:
    session_id: str
    key_id: str
    spki_der_hex: str
    spki_sha256: str
    alg: str = "P-256"
    hash: str = HASH_ALG
    sig_alg: str = SIGNATURE_ALG
    version: str = VERSION
    type: str = HEADER_TYPE

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "version": self.version,
            "session_id": self.session_id,
            "key_id": self.key_id,
            "alg": self.alg,
            "hash": self.hash,
            "sig_alg": self.sig_alg,
            "spki_der_hex": self.spki_der_hex,
            "spki_sha256": self.spki_sha256,
        }

    def to_json_line(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ChainHeaderV0":
        if not isinstance(d, dict):
            raise AttestationError(f"header must be an object, got {type(d).__name__}")
        if d.get("type") != HEADER_TYPE:
            raise AttestationError(f"not a chain header (type={d.get('type')!r})")
        for k in ("version", "session_id", "key_id", "spki_der_hex", "spki_sha256"):
            if k not in d:
                raise AttestationError(f"header missing {k!r}")
        # v0 originally did NOT assert its own version (v0.1 tightened this, see
        # spec/attestation-v0.1.md). Leaving it lax meant a v0 log whose header
        # was relabelled to an unimplemented version still verified VALID
        # through `verify_log`, which is version confusion — the header is
        # unsigned, so relabelling it costs an attacker nothing.
        if d["version"] != VERSION:
            raise AttestationError(
                f"header version must be {VERSION!r}, got {d['version']!r}")
        _require_str("header.session_id", d["session_id"], allow_empty=False)
        _require_str("header.key_id", d["key_id"], allow_empty=False)
        _require_hex_der("header.spki_der_hex", d["spki_der_hex"])
        _require_hex32("header.spki_sha256", d["spki_sha256"], nullable=False)
        # alg/hash/sig_alg are not spec'd as REQUIRED header fields, so absence
        # keeps the documented default. A field that IS present, however, is a
        # claim about how this log was signed and must match what we check.
        if "alg" in d:
            _require_const("header.alg", d["alg"], PUBLIC_KEY_ALG)
        if "hash" in d:
            _require_const("header.hash", d["hash"], HASH_ALG)
        if "sig_alg" in d:
            _require_const("header.sig_alg", d["sig_alg"], SIGNATURE_ALG)
        return cls(
            session_id=d["session_id"],
            key_id=d["key_id"],
            spki_der_hex=d["spki_der_hex"],
            spki_sha256=d["spki_sha256"],
            alg=d.get("alg", PUBLIC_KEY_ALG),
            hash=d.get("hash", HASH_ALG),
            sig_alg=d.get("sig_alg", SIGNATURE_ALG),
            version=d["version"],
        )

    @classmethod
    def from_json_line(cls, line: str) -> "ChainHeaderV0":
        return cls.from_dict(json.loads(line))


__all__ = [
    "HEADER_TYPE",
    "SignatureV0",
    "PublicKeyRefV0",
    "AttestationEnvelopeV0",
    "ChainHeaderV0",
]
