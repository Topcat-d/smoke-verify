"""Chain loading + version detection. Fail-closed.

This release verifies `smoke.attestation.v0` and `smoke.attestation.v0.1` —
each against a published spec (spec/attestation-v0.md, spec/attestation-v0.1.md)
and committed golden fixtures (conformance/chains/). That bar is the policy:
a version is supported here exactly when its spec and fixtures are published,
because a verifier for an unspecced wire format is a conformance hole, not a
feature.

`smoke.attestation.v0.2` (authorization-join) exists but its spec and
fixtures are not yet published, so this verifier REFUSES it loudly rather
than guessing.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Union

from .envelope import HEADER_TYPE, AttestationEnvelopeV0, ChainHeaderV0
from .envelope_v0_1 import AttestationEnvelopeV0_1, ChainHeaderV0_1
from .schema import VERSION as VERSION_V0
from .schema_v0_1 import VERSION as VERSION_V0_1
from .verify import verify_log
from .verify_v0_1 import verify_log_v0_1

__all__ = [
    "VERSION_V0",
    "VERSION_V0_1",
    "SUPPORTED_VERSIONS",
    "UnknownVersionError",
    "detect_version",
    "pick_verifier",
    "verify_log_any",
    "load_chain",
]

SUPPORTED_VERSIONS = (VERSION_V0, VERSION_V0_1)

_VERIFIERS: dict[str, Callable[..., Any]] = {
    VERSION_V0: verify_log,
    VERSION_V0_1: verify_log_v0_1,
}
_HEADER_CLASSES: dict[str, Any] = {VERSION_V0: ChainHeaderV0, VERSION_V0_1: ChainHeaderV0_1}
_ENVELOPE_CLASSES: dict[str, Any] = {VERSION_V0: AttestationEnvelopeV0,
                                     VERSION_V0_1: AttestationEnvelopeV0_1}


class UnknownVersionError(ValueError):
    """The log's header names a contract version this release does not verify."""


def _header_version(path: Union[str, Path]) -> str:
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as e:
        raise UnknownVersionError(f"cannot read log: {e}") from e
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if not lines:
        raise UnknownVersionError("empty log (no header)")
    try:
        head = json.loads(lines[0])
    except ValueError as e:
        raise UnknownVersionError(f"bad chain header: {e}") from e
    if not isinstance(head, dict) or head.get("type") != HEADER_TYPE:
        raise UnknownVersionError(f"not a chain header (type={head.get('type') if isinstance(head, dict) else head!r})")
    version = head.get("version")
    if not isinstance(version, str) or not version:
        raise UnknownVersionError("chain header carries no version")
    return version


def detect_version(path: Union[str, Path]) -> str:
    """Return the log's contract version, or raise UnknownVersionError if this
    release cannot verify it (fail-closed — never guess at an unknown format)."""
    version = _header_version(path)
    if version not in SUPPORTED_VERSIONS:
        raise UnknownVersionError(
            f"log version {version!r}: this release verifies "
            f"{', '.join(repr(v) for v in SUPPORTED_VERSIONS)} "
            "(a version is supported once its spec + golden fixtures are published)"
        )
    return version


def pick_verifier(version: str) -> Callable[..., Any]:
    try:
        return _VERIFIERS[version]
    except KeyError:
        raise UnknownVersionError(
            f"log version {version!r}: this release verifies "
            f"{', '.join(repr(v) for v in SUPPORTED_VERSIONS)}"
        ) from None


def verify_log_any(path: Union[str, Path], **kwargs) -> Any:
    """Verify a log after fail-closed version detection.

    Returns the version's result type (VerifyResult for v0, VerifyResultV0_1
    for v0.1) — both share ok/count/broken_index/reason/key_id/ended, and both
    are truthy exactly when the chain verified.
    """
    return pick_verifier(detect_version(path))(path, **kwargs)


def load_chain(path: Union[str, Path]) -> tuple[str, Any, list[Any]]:
    """Parse a supported log into (version, header, envelopes). Structural
    parse only — run the verifier for integrity/authenticity claims."""
    version = detect_version(path)
    lines = [ln for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    header = _HEADER_CLASSES[version].from_json_line(lines[0])
    env_cls = _ENVELOPE_CLASSES[version]
    envelopes = [env_cls.from_json_line(ln) for ln in lines[1:]]
    return version, header, envelopes
