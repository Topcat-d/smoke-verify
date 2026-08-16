"""A log's DECLARED contract fields must match what the verifier actually checks.

The verifier only ever checks ECDSA-P256 over SHA-256 with raw r||s components.
Every field in which a log *declares* its algorithms, encodings and contract
version used to be parsed and then ignored, so a log could say one thing and be
verified as another while the CLI printed VALID.

That is not a signature-forgery path — the signature still has to verify under
P-256. It is an EVIDENCE defect, which for this product is the whole point: a
relying party quotes the artifact, and an artifact reading
`"alg": "ECDSA-P521-SHA512"` beside a green result is a log that says something
nobody checked.

Each test below mutates a copy of a GOLDEN VALID chain in exactly one way and
asserts the verifier now refuses it. If any of these ever returns ok=True again,
the corresponding hole has reopened.
"""
from __future__ import annotations

import json

import pytest

from smoke_verify import verify_log
from smoke_verify.chainio import verify_log_any


def _write(tmp_path, objs, name="mutated.jsonl"):
    p = tmp_path / name
    p.write_text(
        "\n".join(json.dumps(o, sort_keys=True, separators=(",", ":")) for o in objs) + "\n",
        encoding="utf-8",
    )
    return p


@pytest.fixture()
def chain_objs(basic_chain):
    """The golden basic chain as mutable JSON objects: [header, *envelopes]."""
    return [json.loads(ln) for ln in basic_chain.read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_baseline_unmutated_chain_still_verifies(tmp_path, chain_objs, trusted_fp):
    """Guard against these assertions being so strict they reject valid logs."""
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert res.ok, res.reason
    assert res.count == 6


# --- contract version -------------------------------------------------------

@pytest.mark.parametrize("bogus", [
    "smoke.attestation.v0.1",   # a real version, but not the one these records use
    "smoke.attestation.v0.2",   # exists, spec+fixtures unpublished -> must refuse
    "totally-made-up-format-v9",
])
def test_header_version_relabel_is_refused(tmp_path, chain_objs, trusted_fp, bogus):
    """The header is UNSIGNED, so relabelling its version costs an attacker
    nothing. v0's parser used to accept any version string (v0.1 tightened it);
    that made `verify_log` return VALID for a version-confused header."""
    chain_objs[0]["version"] = bogus
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert "version" in (res.reason or "")


def test_unknown_version_refused_through_the_dispatching_entrypoint(tmp_path, chain_objs, trusted_fp):
    chain_objs[0]["version"] = "smoke.attestation.v0.2"
    with pytest.raises(ValueError, match="v0.2"):
        verify_log_any(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)


# --- declared algorithms ----------------------------------------------------

def test_signature_alg_must_match_what_is_verified(tmp_path, chain_objs, trusted_fp):
    for env in chain_objs[1:]:
        env["signature"]["alg"] = "ECDSA-P521-SHA512"
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert "signature.alg" in (res.reason or "")


def test_signature_encoding_must_match(tmp_path, chain_objs, trusted_fp):
    """Bytes are raw r||s; a log claiming DER is claiming a different parse."""
    for env in chain_objs[1:]:
        env["signature"]["encoding"] = "der"
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert "signature.encoding" in (res.reason or "")


def test_public_key_alg_must_match(tmp_path, chain_objs, trusted_fp):
    for env in chain_objs[1:]:
        env["public_key"]["alg"] = "Ed25519"
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert "public_key.alg" in (res.reason or "")


@pytest.mark.parametrize("field,bogus", [
    ("alg", "RSA-2048"),
    ("hash", "MD5"),
    ("sig_alg", "RSA-PKCS1-MD5"),
])
def test_header_algorithm_claims_must_match(tmp_path, chain_objs, trusted_fp, field, bogus):
    chain_objs[0][field] = bogus
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert f"header.{field}" in (res.reason or "")


def test_absent_header_algorithm_fields_keep_the_documented_default(tmp_path, chain_objs, trusted_fp):
    """alg/hash/sig_alg are NOT spec'd as required header fields. Absent means
    the documented default applies and the log makes no false claim, so this
    stays VALID by design — the defect was a WRONG claim, not a missing one."""
    for f in ("alg", "hash", "sig_alg"):
        chain_objs[0].pop(f, None)
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert res.ok, res.reason


# --- strict hex (Python/TypeScript parity) ----------------------------------

@pytest.mark.parametrize("mangle,why", [
    (lambda h: f"  {h}  ",          "int(x,16) skips surrounding whitespace"),
    (lambda h: h[:8] + "_" + h[8:], "int(x,16) accepts PEP 515 underscores"),
    (lambda h: "0x" + h[2:],        "int(x,16) accepts an 0x prefix"),
    (lambda h: h.upper(),           "spec says LOWERCASE hex32"),
    (lambda h: h[:-1],              "63 chars is not a P-256 component"),
])
def test_signature_components_are_strict_hex32(tmp_path, chain_objs, trusted_fp, mangle, why):
    """Python's int(x, 16) is lenient where Node's Buffer.from(x, "hex") silently
    TRUNCATES at the first invalid character. Lenient parsing here meant the two
    verifiers returned different verdicts for the same bytes — the
    cross-implementation divergence SECURITY.md asks people to report."""
    chain_objs[1]["signature"]["r"] = mangle(chain_objs[1]["signature"]["r"])
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok, why
    assert "signature.r" in (res.reason or "")


def test_entry_hash_must_be_hex32(tmp_path, chain_objs, trusted_fp):
    chain_objs[1]["entry_hash"] = "not-a-hash"
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert "entry_hash" in (res.reason or "")


# --- malformed structure fails closed, never crashes ------------------------

@pytest.mark.parametrize("path_to_null", ["signature", "public_key", "record"])
def test_null_substructures_fail_closed_without_crashing(tmp_path, chain_objs, trusted_fp, path_to_null):
    """A crafted null must produce a verification FAILURE with a reason, not an
    uncaught exception. Fail-closed means reporting, not dying."""
    chain_objs[1][path_to_null] = None
    res = verify_log(_write(tmp_path, chain_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert res.reason


def test_non_object_header_fails_closed(tmp_path, chain_objs, trusted_fp):
    res = verify_log(_write(tmp_path, ["not-an-object"] + chain_objs[1:]),
                     trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert res.reason


# --- v0.1 inherits every assertion above ------------------------------------
#
# v0.1 reuses SignatureV0/PublicKeyRefV0 and mirrors the header parser, so it
# SHOULD inherit all of this. "Should" is what regression tests are for: the
# original gap existed precisely because v0.1 tightened a check that v0 did not.

@pytest.fixture()
def v0_1_objs():
    from tests.conftest import CHAINS_DIR
    src = CHAINS_DIR / "valid_v0_1.jsonl"
    return [json.loads(ln) for ln in src.read_text(encoding="utf-8").splitlines() if ln.strip()]


def test_v0_1_baseline_verifies(tmp_path, v0_1_objs, trusted_fp):
    res = verify_log_any(_write(tmp_path, v0_1_objs), trusted_spki_sha256=trusted_fp)
    assert res.ok, res.reason


@pytest.mark.parametrize("mutate,expect", [
    (lambda o: o[1]["signature"].__setitem__("alg", "ECDSA-P521-SHA512"), "signature.alg"),
    (lambda o: o[1]["signature"].__setitem__("encoding", "der"), "signature.encoding"),
    (lambda o: o[1]["public_key"].__setitem__("alg", "Ed25519"), "public_key.alg"),
    (lambda o: o[1]["signature"].__setitem__("r", "  " + o[1]["signature"]["r"] + "  "), "signature.r"),
    (lambda o: o[0].__setitem__("hash", "MD5"), "header.hash"),
])
def test_v0_1_inherits_the_contract_assertions(tmp_path, v0_1_objs, trusted_fp, mutate, expect):
    mutate(v0_1_objs)
    res = verify_log_any(_write(tmp_path, v0_1_objs), trusted_spki_sha256=trusted_fp)
    assert not res.ok
    assert expect in (res.reason or "")
