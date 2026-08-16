"""smoke-verify — offline verifier for smoke.attestation.v0 / v0.1 action logs.

Verifier ONLY: this package can prove a log was not altered after commitment;
it cannot produce one. The writer SDK is a separate, private component — by
design, so relying parties never need to trust (or even possess) producer code
to check a chain.

Supports smoke.attestation.v0 and v0.1 (privacy-preserving HMAC commitments +
an evidence-grade label). Use `verify_log_any` to verify a log of either
version after fail-closed version detection.
"""
from .anchor import ANCHOR_TYPE, AnchorResult, check_anchor, make_anchor
from .chainio import (
    SUPPORTED_VERSIONS,
    UnknownVersionError,
    detect_version,
    load_chain,
    verify_log_any,
)
from .diff import ChainDiff, FieldDelta, diff_chains
from .envelope import (
    HEADER_TYPE,
    AttestationEnvelopeV0,
    ChainHeaderV0,
    PublicKeyRefV0,
    SignatureV0,
)
from .envelope_v0_1 import AttestationEnvelopeV0_1, ChainHeaderV0_1
from .keys import spki_fingerprint
from .localize import FieldChange, LocalizeResult, localize_entry
from .schema import (
    ACTORS,
    DOMAIN_TAG,
    EVENT_TYPES,
    RECORD_FIELDS,
    VERSION,
    AttestationError,
    AttestationRecordV0,
    canonicalize,
    sha256_hex,
    signed_digest,
)
from .schema_v0_1 import (
    PROVENANCE_GRADES,
    AttestationRecordV0_1,
    signed_digest_v0_1,
)
from .schema_v0_1 import VERSION as VERSION_V0_1
from .verify import VerifyResult, verify_chain, verify_log
from .verify_v0_1 import VerifyResultV0_1, verify_chain_v0_1, verify_log_v0_1
from .witness import (
    GitMirrorWitness,
    TSAClient,
    WitnessCheck,
    verify_anchor_witnesses,
)

__version__ = "0.2.0"

__all__ = [
    "ACTORS",
    "ANCHOR_TYPE",
    "AnchorResult",
    "AttestationEnvelopeV0",
    "AttestationEnvelopeV0_1",
    "AttestationError",
    "AttestationRecordV0",
    "AttestationRecordV0_1",
    "ChainDiff",
    "ChainHeaderV0",
    "ChainHeaderV0_1",
    "DOMAIN_TAG",
    "EVENT_TYPES",
    "FieldChange",
    "FieldDelta",
    "GitMirrorWitness",
    "HEADER_TYPE",
    "LocalizeResult",
    "PROVENANCE_GRADES",
    "PublicKeyRefV0",
    "RECORD_FIELDS",
    "SUPPORTED_VERSIONS",
    "SignatureV0",
    "TSAClient",
    "UnknownVersionError",
    "VERSION",
    "VERSION_V0_1",
    "VerifyResult",
    "VerifyResultV0_1",
    "WitnessCheck",
    "canonicalize",
    "check_anchor",
    "detect_version",
    "diff_chains",
    "load_chain",
    "localize_entry",
    "make_anchor",
    "sha256_hex",
    "signed_digest",
    "signed_digest_v0_1",
    "spki_fingerprint",
    "verify_anchor_witnesses",
    "verify_chain",
    "verify_chain_v0_1",
    "verify_log",
    "verify_log_any",
    "verify_log_v0_1",
]
