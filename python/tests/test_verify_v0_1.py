"""v0.1 verification against the committed golden chain, plus the tamper
classes and cross-version isolation the verifier must enforce.

The fixture `conformance/chains/valid_v0_1.jsonl` was produced ONCE by the
private writer SDK (pinned signer seed, commit key, clock, event ids) and
committed static — this repo has no writer. That a log the verifier never
produced verifies here is the actual cross-implementation conformance signal.
Mutations happen on tmp copies only.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from smoke_verify import (
    UnknownVersionError,
    verify_log,
    verify_log_any,
    verify_log_v0_1,
)

from .conftest import CHAINS_DIR

V0_1 = "valid_v0_1.jsonl"


@pytest.fixture(scope="session")
def v0_1_fp(manifest) -> str:
    fp = manifest["chains"][V0_1]["signer_spki_sha256"]
    # The v0.1 chain is signed by the same test key as the v0 chains, so the
    # whole conformance directory shares one anchor (see manifest note).
    assert fp == manifest["signer"]["spki_sha256"]
    return fp


def _lines(p: Path) -> list[str]:
    return [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _write(p: Path, lines: list[str]) -> None:
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture()
def v0_1_copy(tmp_path) -> Path:
    dst = tmp_path / V0_1
    dst.write_text((CHAINS_DIR / V0_1).read_text(encoding="utf-8"), encoding="utf-8")
    return dst


# --- the golden chain verifies ----------------------------------------------


def test_golden_v0_1_verifies_pinned(v0_1_fp, manifest):
    res = verify_log_v0_1(CHAINS_DIR / V0_1, trusted_spki_sha256=v0_1_fp)
    meta = manifest["chains"][V0_1]
    assert res.ok, res.reason
    assert res.count == meta["entries"]
    assert res.ended == meta["ended"]


def test_golden_v0_1_reports_provenance_grades(v0_1_fp, manifest):
    res = verify_log_v0_1(CHAINS_DIR / V0_1, trusted_spki_sha256=v0_1_fp)
    assert res.provenance_grades == (meta_grade(manifest),) * res.count


def meta_grade(manifest) -> str:
    return manifest["chains"][V0_1]["provenance_grade"]


def test_verify_log_any_dispatches_to_v0_1(v0_1_fp):
    res = verify_log_any(CHAINS_DIR / V0_1, trusted_spki_sha256=v0_1_fp)
    assert res.ok
    # v0.1 result type carries grades; v0's does not
    assert hasattr(res, "provenance_grades")


def test_unpinned_verifies_but_is_consistency_only(v0_1_copy):
    assert verify_log_v0_1(v0_1_copy).ok


def test_wrong_pin_rejected(v0_1_copy):
    res = verify_log_v0_1(v0_1_copy, trusted_spki_sha256="0" * 64)
    assert not res.ok
    assert "trusted anchor" in res.reason


# --- tamper classes the verifier must catch ---------------------------------


def _mutate_record_field(copy: Path, entry_idx: int, field: str, value):
    lines = _lines(copy)
    env = json.loads(lines[1 + entry_idx])
    env["record"][field] = value
    lines[1 + entry_idx] = json.dumps(env, sort_keys=True, separators=(",", ":"))
    _write(copy, lines)


def test_tampered_commitment_breaks_the_entry_hash(v0_1_copy, v0_1_fp):
    """Editing a commitment must invalidate the entry it sits in."""
    _mutate_record_field(v0_1_copy, 1, "tool_input_commitment", "a" * 64)
    res = verify_log_v0_1(v0_1_copy, trusted_spki_sha256=v0_1_fp)
    assert not res.ok
    assert res.broken_index == 1
    assert "entry_hash" in res.reason


def test_tampered_provenance_grade_breaks_the_entry_hash(v0_1_copy, v0_1_fp):
    """A grade is signed like any other field — you cannot upgrade it silently."""
    _mutate_record_field(v0_1_copy, 2, "provenance_grade", "enforced")
    res = verify_log_v0_1(v0_1_copy, trusted_spki_sha256=v0_1_fp)
    assert not res.ok
    assert res.broken_index == 2


def test_illegal_provenance_grade_is_rejected_at_parse(v0_1_copy, v0_1_fp):
    _mutate_record_field(v0_1_copy, 0, "provenance_grade", "attested")  # not a v0.1 grade
    res = verify_log_v0_1(v0_1_copy, trusted_spki_sha256=v0_1_fp)
    assert not res.ok
    assert "provenance_grade" in res.reason


def test_illegal_commitment_alg_is_rejected(v0_1_copy, v0_1_fp):
    _mutate_record_field(v0_1_copy, 0, "commitment_alg", "sha256")
    res = verify_log_v0_1(v0_1_copy, trusted_spki_sha256=v0_1_fp)
    assert not res.ok
    assert "commitment_alg" in res.reason


def test_bad_commit_key_id_shape_is_rejected(v0_1_copy, v0_1_fp):
    _mutate_record_field(v0_1_copy, 0, "commit_key_id", "TOOLONG" * 4)
    res = verify_log_v0_1(v0_1_copy, trusted_spki_sha256=v0_1_fp)
    assert not res.ok
    assert "commit_key_id" in res.reason


def test_reordered_entries_fail(v0_1_copy, v0_1_fp):
    lines = _lines(v0_1_copy)
    lines[1], lines[2] = lines[2], lines[1]
    _write(v0_1_copy, lines)
    res = verify_log_v0_1(v0_1_copy, trusted_spki_sha256=v0_1_fp)
    assert not res.ok


# --- cross-version isolation -------------------------------------------------


def test_v0_verifier_refuses_a_v0_1_log(v0_1_copy):
    """The v0-only entrypoint must not silently accept a v0.1 record."""
    res = verify_log(v0_1_copy)  # v0 path
    assert not res.ok


def test_domain_tag_prevents_cross_version_signature_replay(v0_1_copy, v0_1_fp):
    """A v0.1 entry re-labelled as v0 must fail: the signature was made under
    the v0.1 domain tag, so the v0 digest will not verify."""
    lines = _lines(v0_1_copy)
    for i, ln in enumerate(lines):
        d = json.loads(ln)
        if d.get("type") == "smoke-attest-header":
            d["version"] = "smoke.attestation.v0"
        else:
            d["record"]["version"] = "smoke.attestation.v0"
        lines[i] = json.dumps(d, sort_keys=True, separators=(",", ":"))
    _write(v0_1_copy, lines)
    # It no longer parses as v0.1, and as v0 the signatures don't verify.
    res = verify_log_any(v0_1_copy, trusted_spki_sha256=v0_1_fp)
    assert not res.ok


def test_v0_2_is_still_refused(tmp_path):
    """v0.2 has no published spec/fixtures here — it must fail closed."""
    log = tmp_path / "v0_2.jsonl"
    log.write_text(json.dumps({
        "type": "smoke-attest-header", "version": "smoke.attestation.v0.2",
        "session_id": "s", "key_id": "k", "spki_der_hex": "00", "spki_sha256": "0" * 64,
    }) + "\n", encoding="utf-8")
    with pytest.raises(UnknownVersionError):
        verify_log_any(log)
