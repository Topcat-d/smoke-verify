"""v0.1 chain verification. Fail-closed.

Identical check sequence to v0 (sequence → chain link → entry_hash →
key/session binding → ECDSA-P256 over the domain-separated digest), plus:

  * the header version is asserted to be v0.1 at verify time (belt and
    suspenders over the parser's own check),
  * each record's `provenance_grade` is collected and REPORTED in the result.

The grades are reported, never trusted: a grade is the WRITER'S claim about
how the event was observed (asserted/witnessed/enforced). Verification proves
the claim was recorded and not altered — it cannot prove the claim was true,
and this verifier does not elevate trust based on it.

Commitments (`tool_input_commitment` / `tool_output_commitment`) are opaque
hex at verify time — see schema_v0_1's module docstring for why the verifier
never holds the commit key.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    encode_dss_signature,
)

from .envelope_v0_1 import AttestationEnvelopeV0_1, ChainHeaderV0_1
from .keys import spki_fingerprint
from .schema import AttestationError
from .schema_v0_1 import VERSION

__all__ = ["VerifyResultV0_1", "verify_chain_v0_1", "verify_log_v0_1"]


@dataclass(frozen=True)
class VerifyResultV0_1:
    ok: bool
    count: int
    broken_index: Optional[int]
    reason: Optional[str]
    key_id: Optional[str] = None
    ended: bool = False
    provenance_grades: tuple[str, ...] = ()  # reported, never trust-elevating

    def __bool__(self) -> bool:
        return self.ok


def _fail(count: int, idx: Optional[int], reason: str,
          key_id: Optional[str] = None) -> VerifyResultV0_1:
    return VerifyResultV0_1(ok=False, count=count, broken_index=idx,
                            reason=reason, key_id=key_id)


def verify_chain_v0_1(
    header: ChainHeaderV0_1,
    envelopes: list[AttestationEnvelopeV0_1],
    *,
    trusted_spki_sha256: Optional[str] = None,
    trusted_key_id: Optional[str] = None,
) -> VerifyResultV0_1:
    """Verify a v0.1 chain. Same trust-anchor semantics as v0: internal
    consistency proves the log is consistent under WHATEVER key it carries;
    pass `trusted_spki_sha256` to prove it was signed by the EXPECTED key.
    `trusted_key_id` filters the header's label only and is NOT an anchor."""
    if trusted_spki_sha256 is not None and header.spki_sha256 != trusted_spki_sha256:
        return _fail(0, None,
                     f"header key {header.spki_sha256[:16]}… is not the trusted anchor "
                     f"{trusted_spki_sha256[:16]}…", header.key_id)
    if trusted_key_id is not None and header.key_id != trusted_key_id:
        return _fail(0, None,
                     f"header key_id {header.key_id!r} != trusted key_id {trusted_key_id!r}",
                     header.key_id)

    if header.version != VERSION:
        return _fail(0, None,
                     f"header version {header.version!r} is not {VERSION!r}",
                     header.key_id)

    try:
        spki_der = bytes.fromhex(header.spki_der_hex)
        pub = serialization.load_der_public_key(spki_der)
    except Exception as e:  # noqa: BLE001 - malformed header key is a hard fail
        return _fail(0, None, f"header public key unreadable: {e}", header.key_id)
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        return _fail(0, None, "header key is not an EC public key", header.key_id)
    if spki_fingerprint(spki_der) != header.spki_sha256:
        return _fail(0, None, "header spki_sha256 does not match spki_der", header.key_id)

    if not envelopes:
        return _fail(0, None,
                     "chain has a header but no entries — an empty log proves "
                     "nothing and is never a legitimate state (fail-closed)",
                     header.key_id)

    grades: list[str] = []
    prev_eh: Optional[str] = None
    for i, env in enumerate(envelopes):
        rec = env.record

        if rec.sequence != i:
            return _fail(i, i, f"sequence {rec.sequence} != expected {i}", header.key_id)
        if rec.prev_entry_hash != prev_eh:
            return _fail(i, i, "prev_entry_hash does not link to previous entry",
                         header.key_id)

        recomputed = rec.entry_hash_hex()
        if recomputed != env.entry_hash:
            return _fail(i, i, "stored entry_hash != recomputed (record mutated)",
                         header.key_id)

        if env.public_key.spki_sha256 != header.spki_sha256:
            return _fail(i, i, "envelope public_key fingerprint != header key",
                         header.key_id)
        if env.public_key.key_id != header.key_id or rec.signer_key_id != header.key_id:
            return _fail(i, i, "key_id mismatch (envelope/record vs header)",
                         header.key_id)
        if rec.session_id != header.session_id:
            return _fail(i, i, "record session_id != chain header session_id",
                         header.key_id)

        try:
            der_sig = encode_dss_signature(int(env.signature.r, 16),
                                           int(env.signature.s, 16))
            pub.verify(der_sig, rec.signed_digest(),
                       ec.ECDSA(Prehashed(hashes.SHA256())))
        except InvalidSignature:
            return _fail(i, i, "signature does not verify", header.key_id)
        except Exception as e:  # noqa: BLE001 - malformed r/s etc.
            return _fail(i, i, f"signature check error: {e}", header.key_id)

        grades.append(rec.provenance_grade)
        prev_eh = recomputed

    ended = bool(envelopes) and envelopes[-1].record.event_type == "session_end"
    return VerifyResultV0_1(ok=True, count=len(envelopes), broken_index=None,
                            reason=None, key_id=header.key_id, ended=ended,
                            provenance_grades=tuple(grades))


def verify_log_v0_1(
    path: Union[str, Path],
    *,
    trusted_spki_sha256: Optional[str] = None,
    trusted_key_id: Optional[str] = None,
) -> VerifyResultV0_1:
    """Verify a v0.1 `.jsonl` log: line 1 = header, rest = envelopes.
    Malformed/truncated lines fail closed at that entry index."""
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as e:
        return _fail(0, None, f"cannot read log: {e}")

    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if not lines:
        return _fail(0, None, "empty log (no header)")

    try:
        header = ChainHeaderV0_1.from_json_line(lines[0])
    except (AttestationError, ValueError) as e:
        return _fail(0, None, f"bad chain header: {e}")

    envelopes: list[AttestationEnvelopeV0_1] = []
    for j, line in enumerate(lines[1:]):
        try:
            envelopes.append(AttestationEnvelopeV0_1.from_json_line(line))
        except (AttestationError, ValueError) as e:
            return _fail(len(envelopes), j, f"malformed/truncated entry: {e}",
                         header.key_id)

    return verify_chain_v0_1(
        header, envelopes,
        trusted_spki_sha256=trusted_spki_sha256,
        trusted_key_id=trusted_key_id,
    )
