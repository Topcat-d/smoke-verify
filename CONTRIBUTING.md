# Contributing

This is a **verifier**. The bar for a change is not "does it work" but "can a
relying party still trust a green result" — so the guidance below is mostly
about what must *not* drift.

## The one rule

**A `VALID` result must mean the contract held.** Anything that makes the
verifier accept more than the spec allows is a bug, even if no forgery is
possible. If a log *declares* something (an algorithm, an encoding, a contract
version), the verifier either checks it or refuses the log. A declaration
nobody checks is a claim the artifact makes on our behalf.

Corollaries:

- **Fail closed.** Unknown version, malformed line, unparseable field, missing
  trust anchor → refuse, with a reason and a nonzero exit. Never skip, never
  default to permissive, never "partially valid".
- **Fail closed means reporting, not crashing.** A crafted input must produce a
  failure *with a reason*, not an uncaught exception.
- **Never widen a rule to make a test pass.** If a fixture stops verifying, the
  fixture or its producer is what's wrong.

## Setup

```bash
pip install ./python[dev,lint]
```

```bash
cd ts && npm test
```

The TypeScript verifier is zero-dependency, runtime *and* dev — Node ≥ 22 runs
the `.ts` sources natively. Please keep it that way.

## Before you open a PR

```bash
pytest python/tests -q && ruff check python && mypy --config-file python/pyproject.toml
```

```bash
python scripts/parity_check.py
```

The parity script runs **both** verifiers over every golden chain plus 25
one-field mutations each and fails on any disagreement. Same bytes, same
verdict — a log that Python accepts and TypeScript rejects (or vice versa) is a
real bug regardless of which side is the lenient one, and this repo has shipped
that bug before. If you touch either verifier, run it.

## Changing the wire format

Don't — not in place. The specs in `spec/` are **frozen**. Any change to
canonicalization, hashing, the signed digest, or the record shape is a **new
contract version** with:

1. its own published spec in `spec/`,
2. its own committed golden fixtures in `conformance/`,
3. its own signing domain tag, so a signature from one version can never be
   replayed as another,
4. fail-closed rejection by every release that predates it.

A verifier for an unspecced format is a conformance hole, not a feature.

## Tests

New behavior needs a test that **fails before the fix**. For verifier changes,
prefer a test that mutates a copy of a golden chain in exactly one way and
asserts the refusal — see `python/tests/test_contract_assertions.py` for the
shape. Mirror it in `ts/test/verify.test.ts` when both verifiers are affected.

Never edit files in `conformance/` to make a test pass. Those bytes are the
contract; tests mutate *copies*.

## Security issues

Please don't open a public issue first — see [SECURITY.md](SECURITY.md).

## Scope

Deliberately **out of scope**: the writer/recorder SDK, signing code, and key
material. This repository is verify-only, and a relying party checking a chain
never needs producer code. See "Where's the writer?" in the README.
