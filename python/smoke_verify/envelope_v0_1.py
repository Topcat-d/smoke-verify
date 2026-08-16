"""v0.1 envelope + chain header — verifier-side parsing only.

The envelope wrapper (record + entry_hash + signature + public_key) and the
header field set are byte-identical to v0; `SignatureV0` and `PublicKeyRefV0`
are reused unmodified. Two v0.1-specific behaviors:

  * the header parser REQUIRES version == "smoke.attestation.v0.1" (v0's
    header parser accepts whatever version string it carries — the v0.1
    contract tightened this),
  * the embedded record parses as AttestationRecordV0_1 (17 fields).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .envelope import (
    HASH_ALG,
    HEADER_TYPE,
    PublicKeyRefV0,
    SignatureV0,
    _require_const,
    _require_hex_der,
)
from .schema import (
    PUBLIC_KEY_ALG,
    SIGNATURE_ALG,
    AttestationError,
    _require_hex32,
    _require_str,
)
from .schema_v0_1 import VERSION, AttestationRecordV0_1


@dataclass(frozen=True)
class AttestationEnvelopeV0_1:
    record: AttestationRecordV0_1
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
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AttestationEnvelopeV0_1":
        if not isinstance(d, dict):
            raise AttestationError(f"envelope must be an object, got {type(d).__name__}")
        for k in ("record", "entry_hash", "signature", "public_key"):
            if k not in d:
                raise AttestationError(f"envelope missing {k!r}")
        _require_hex32("entry_hash", d["entry_hash"], nullable=False)
        return cls(
            record=AttestationRecordV0_1.from_dict(d["record"]),
            entry_hash=d["entry_hash"],
            signature=SignatureV0.from_dict(d["signature"]),
            public_key=PublicKeyRefV0.from_dict(d["public_key"]),
        )

    @classmethod
    def from_json_line(cls, line: str) -> "AttestationEnvelopeV0_1":
        return cls.from_dict(json.loads(line))


@dataclass(frozen=True)
class ChainHeaderV0_1:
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
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ChainHeaderV0_1":
        if not isinstance(d, dict):
            raise AttestationError(f"header must be an object, got {type(d).__name__}")
        if d.get("type") != HEADER_TYPE:
            raise AttestationError(f"not a chain header (type={d.get('type')!r})")
        for k in ("version", "session_id", "key_id", "spki_der_hex", "spki_sha256"):
            if k not in d:
                raise AttestationError(f"header missing {k!r}")
        if d["version"] != VERSION:
            raise AttestationError(
                f"header version must be {VERSION!r}, got {d['version']!r}")
        _require_str("header.session_id", d["session_id"], allow_empty=False)
        _require_str("header.key_id", d["key_id"], allow_empty=False)
        _require_hex_der("header.spki_der_hex", d["spki_der_hex"])
        _require_hex32("header.spki_sha256", d["spki_sha256"], nullable=False)
        # Present => it is a claim about how this log was signed; match or fail.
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
    def from_json_line(cls, line: str) -> "ChainHeaderV0_1":
        return cls.from_dict(json.loads(line))


__all__ = ["AttestationEnvelopeV0_1", "ChainHeaderV0_1"]
