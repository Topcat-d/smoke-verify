#!/usr/bin/env python3
"""Differential test: the Python and TypeScript verifiers must agree.

SECURITY.md names "canonicalization divergence between the Python and
TypeScript implementations (same bytes, different verdicts)" as a top-value bug
class, but nothing enforced it — the two verifiers were only ever run against
the *valid* golden chains, where agreement is easy. Divergence lives in the
REJECT paths, and this repository shipped several:

  * Python's `int(x, 16)` accepted `"  0a_1b  "` for a signature component;
    Node's `Buffer.from(x, "hex")` silently truncates it. Same log, opposite
    verdicts.
  * The TS port defined `validateRecord()` and never called it from the verify
    path, so a signed record with an out-of-contract enum verified in TS and
    was rejected in Python.
  * A crafted `"signature": null` crashed the TS verifier with an uncaught
    TypeError instead of failing closed with a reason.

So: build a corpus of the golden chains plus one-field mutations of each,
run BOTH verifiers over every case, and fail if they ever disagree on
accept/reject. Exit code is nonzero on any disagreement.

Scope note: the TypeScript port implements v0 only and refuses v0.1 by design,
so v0.1 inputs are excluded from the parity requirement (that asymmetry is
intentional and is asserted in the TS test suite instead).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CHAINS = REPO / "conformance" / "chains"
sys.path.insert(0, str(REPO / "python"))

from smoke_verify import verify_log  # noqa: E402
from smoke_verify.schema import VERSION as V0  # noqa: E402

MANIFEST = json.loads((CHAINS / "manifest.json").read_text(encoding="utf-8"))
TRUSTED_FP: str = MANIFEST["signer"]["spki_sha256"]

# A driver kept in-line so the corpus and the two verifiers can never drift.
NODE_DRIVER = r"""
import { verifyLog } from "../ts/src/verify.ts";
const res = verifyLog(process.argv[2], { trustedSpkiSha256: process.argv[3] });
process.stdout.write(JSON.stringify({ ok: res.ok, reason: res.reason }));
"""


def mutations(objs: list) -> list[tuple[str, list]]:
    """One-field mutations spanning every field class both verifiers parse."""
    def clone() -> list:
        return json.loads(json.dumps(objs))

    cases: list[tuple[str, list]] = [("pristine", clone())]

    def add(label: str, fn) -> None:
        o = clone()
        fn(o)
        cases.append((label, o))

    sig_r = objs[1]["signature"]["r"]
    add("hex/whitespace", lambda o: o[1]["signature"].__setitem__("r", f"  {sig_r}  "))
    add("hex/underscore", lambda o: o[1]["signature"].__setitem__("r", sig_r[:8] + "_" + sig_r[8:]))
    add("hex/0x-prefix", lambda o: o[1]["signature"].__setitem__("r", "0x" + sig_r[2:]))
    add("hex/uppercase", lambda o: o[1]["signature"].__setitem__("r", sig_r.upper()))
    add("hex/short", lambda o: o[1]["signature"].__setitem__("r", sig_r[:-1]))
    add("sig/alg", lambda o: o[1]["signature"].__setitem__("alg", "ECDSA-P521-SHA512"))
    add("sig/encoding", lambda o: o[1]["signature"].__setitem__("encoding", "der"))
    add("sig/null", lambda o: o[1].__setitem__("signature", None))
    add("pubkey/alg", lambda o: o[1]["public_key"].__setitem__("alg", "Ed25519"))
    add("pubkey/null", lambda o: o[1].__setitem__("public_key", None))
    add("envelope/entry_hash", lambda o: o[1].__setitem__("entry_hash", "not-a-hash"))
    add("record/null", lambda o: o[1].__setitem__("record", None))
    add("record/bad-actor", lambda o: o[1]["record"].__setitem__("actor", "hacker"))
    add("record/bad-event-type", lambda o: o[1]["record"].__setitem__("event_type", "nope"))
    add("record/unknown-field", lambda o: o[1]["record"].__setitem__("smuggled", 1))
    add("record/mutated-tool", lambda o: o[1]["record"].__setitem__("tool_name", "Bash"))
    add("header/version", lambda o: o[0].__setitem__("version", "smoke.attestation.v0.2"))
    add("header/alg", lambda o: o[0].__setitem__("alg", "RSA-2048"))
    add("header/hash", lambda o: o[0].__setitem__("hash", "MD5"))
    add("header/sig_alg", lambda o: o[0].__setitem__("sig_alg", "RSA-PKCS1-MD5"))
    add("header/no-alg-fields", lambda o: [o[0].pop(k, None) for k in ("alg", "hash", "sig_alg")])
    add("header/session_id", lambda o: o[0].__setitem__("session_id", "somebody-elses-session"))
    add("chain/dropped-entry", lambda o: o.pop(2))
    add("chain/header-only", lambda o: o.__setitem__(slice(1, None), []))
    return cases


def run_node(path: Path, driver: Path) -> bool:
    out = subprocess.run(
        ["node", str(driver), str(path), TRUSTED_FP],
        capture_output=True, text=True, cwd=REPO / "scripts",
    )
    if out.returncode != 0:
        # A crash is itself a divergence: fail-closed means REPORTING a reason,
        # not dying. Surface it rather than scoring it as a "reject".
        raise RuntimeError(f"node verifier crashed (exit {out.returncode}): {out.stderr.strip()[:400]}")
    return bool(json.loads(out.stdout)["ok"])


def main() -> int:
    tmp = Path(tempfile.mkdtemp())
    driver = REPO / "scripts" / "_parity_driver.mts"
    driver.write_text(NODE_DRIVER, encoding="utf-8")

    v0_chains = [n for n, m in MANIFEST["chains"].items() if m.get("version", V0) == V0]
    disagreements: list[str] = []
    crashes: list[str] = []
    checked = 0

    try:
        for name in v0_chains:
            objs = [json.loads(ln) for ln
                    in (CHAINS / name).read_text(encoding="utf-8").splitlines() if ln.strip()]
            for label, mutated in mutations(objs):
                p = tmp / f"{name}.{label.replace('/', '_')}.jsonl"
                p.write_text(
                    "\n".join(json.dumps(o, sort_keys=True, separators=(",", ":"))
                              for o in mutated) + "\n",
                    encoding="utf-8")
                py_ok = verify_log(p, trusted_spki_sha256=TRUSTED_FP).ok
                try:
                    ts_ok = run_node(p, driver)
                except RuntimeError as exc:
                    crashes.append(f"{name} [{label}]: {exc}")
                    continue
                checked += 1
                if py_ok != ts_ok:
                    disagreements.append(
                        f"{name} [{label}]: python={'VALID' if py_ok else 'reject'} "
                        f"ts={'VALID' if ts_ok else 'reject'}")
    finally:
        driver.unlink(missing_ok=True)

    for c in crashes:
        print(f"CRASH  {c}")
    for d in disagreements:
        print(f"DIVERGE  {d}")

    if disagreements or crashes:
        print(f"\nFAIL — {len(disagreements)} divergence(s), {len(crashes)} crash(es) "
              f"across {checked} compared case(s)")
        return 1
    print(f"OK — Python and TypeScript agreed on all {checked} cases "
          f"({len(v0_chains)} golden v0 chains x {checked // max(len(v0_chains), 1)} variants)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
