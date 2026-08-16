# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning is on the *package*; the **wire contract** is versioned separately
and independently (`smoke.attestation.v0`, `v0.1`) and is never edited in place.

## [0.2.0] — 2026-08-16

**First release published to PyPI.** `0.1.0` was packaged, tagged and
release-drafted but never uploaded, so `pip install smoke-verify` starts here.
This release verifies both `smoke.attestation.v0` and `v0.1`.

### Security — declared vs. verified

A log carries fields *declaring* which algorithms, encoding and contract
version it used. Those fields were parsed and then ignored, so a log could
declare one thing and be verified as another while the verifier reported
`VALID`. No forgery was possible — a signature still had to verify under
ECDSA-P256 — but for an evidence artifact a claim nobody checked is the defect:
a relying party quotes the file, not this source tree.

All of the following now **fail closed** in *both* the Python and TypeScript
verifiers:

- `signature.alg` other than `ECDSA-P256-SHA256`.
- `signature.encoding` other than `raw-rs`.
- `public_key.alg` other than `P-256`.
- `header.alg` / `header.hash` / `header.sig_alg` present but naming anything
  other than what is actually checked. (They are not spec'd as *required*
  header fields, so **absent** still keeps the documented default — the defect
  was a wrong claim, not a missing one.)
- A chain header whose `version` is not the version its records use. v0's
  header parser previously accepted any version string (v0.1 already tightened
  this); a relabelled header verified as `VALID` through `verify_log`, which is
  version confusion — the header is unsigned, so relabelling it is free.
- `signature.r` / `signature.s` / `entry_hash` / `spki_sha256` that are not
  exactly 64 lowercase hex characters, as the spec's `hex32` requires.
- Malformed substructures (`"signature": null`, a non-object `record` or
  header) now produce a verification failure *with a reason* instead of an
  uncaught exception. Fail-closed means reporting, not dying.

**Cross-implementation divergence (Python vs TypeScript).** Python's
`int(x, 16)` accepted `"  0a_1b  "` — whitespace, PEP 515 underscores, a `0x`
prefix — where Node's `Buffer.from(x, "hex")` silently *truncates* at the first
invalid character. The same log therefore got opposite verdicts from the two
verifiers. Separately, the TypeScript port defined `validateRecord()` and never
called it from the verify path, so a signed record with an out-of-contract
`actor` or `event_type` verified in TypeScript and was rejected in Python. Both
are closed, and `scripts/parity_check.py` now runs both verifiers over the
golden chains plus 25 one-field mutations each and fails CI on any
disagreement.

- **`--tsa-url` is restricted to `http`/`https`.** `urlopen()` honours `file:`,
  `ftp:` and any registered handler, so a local path could be presented as a
  timestamp authority. A witness is only meaningful if it came from a party the
  operator does not control.

#### Upgrading

This release only ever turns `VALID` into a refusal, never the reverse. Every
committed golden vector still verifies unchanged. A log that stops verifying
was making a declaration that did not match how it was actually signed — the
fix belongs in whatever produced it.

### Added

- Verification of `smoke.attestation.v0.1`: privacy-preserving payload
  commitments (keyed HMAC instead of plain hashes, so a log can be published
  without exposing payloads and destroying the commit key makes them
  permanently unopenable) and a `provenance_grade` label that the verifier
  reports but never treats as a trust elevation.
- `scripts/parity_check.py` — differential Python/TypeScript harness, wired
  into CI as its own job.
- Regression coverage for every gap above: `python/tests/test_contract_assertions.py`
  (v0 and v0.1) and the mirrored TypeScript cases. Python 70 → 104 tests,
  TypeScript 14 → 31.
- `py.typed` (PEP 561), so the package's inline type hints reach consumers.
- CodeQL (`security-extended`) and Dependabot for both GitHub Actions and pip.
- `ruff` + `mypy` as a blocking CI gate. Ruff is configured to bug rules only
  (`E9,F,B,S`) — see the rationale in `python/pyproject.toml`.

### Fixed

- TypeScript CI was **red**: the v0-only TS verifier was being handed the new
  `valid_v0_1.jsonl` fixture. It now refuses unsupported contract versions with
  an explicit reason, and the suite asserts that refusal rather than skipping.
- Removed an unused import in `chainio.py`; resolved all 8 `mypy` findings.

### Changed

- All GitHub Actions pinned to commit SHAs. Tags are mutable, and the release
  workflow holds an OIDC identity that can publish to PyPI.
- PyPI publishing now emits PEP 740 attestations (`attestations: true`).

## [0.1.0] — 2026-07-30 — *never published to PyPI*

- First packaged release: `smoke.attestation.v0` verifier, CLI
  (`verify`/`verify-all`/`inspect`/`diff`/`anchor`/`export`/`tamper`),
  RFC 3161 + git-mirror anchor witnesses, zero-dependency TypeScript port,
  golden conformance vectors.
