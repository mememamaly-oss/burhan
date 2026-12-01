"""PR #147 (TDD) — the report signing key separation (P0), pinned by the
independent audit of 2026-11-30/2026-12-01:

  1. a signature whose keypair is derived from the PUBLIC run seed is a
     forgery primitive, not a proof — verification must reject it;
  2. verification must fail closed: pinned pubkey or explicit rejection;
     a report-embedded key is never a trust source;
  3. a missing signing key produces NO report at all (fail-closed at the
     source: audit_block/enrich_report raise) — and the verifier rejects
     unsigned reports wherever they may come from;
  4. legacy (pre-fix) reports are forgeable -> rejected by default, with a
     forensic opt-in (--allow-legacy-seed-derived);
  5. the published pubkey must match the private secret (key_id = first
     16 hex of the public key).

The verifier is exercised as a SUBPROCESS (tools/independent_verify.py)
exactly like an external auditor would — zero shared code with the signer.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from burhan.audit import (REPORT_SIGNING_KEY_ENV, REPORT_SIGNATURE_SCHEME,
                          MissingSigningKeyError, audit_block, derive_keypair,
                          enrich_report, key_id_of, merkle_root_of_records,
                          signed_message)
from burhan.proof import ed25519_public_key, ed25519_sign

TEST_KEY = "1f" * 32          # MUST equal tests/conftest.py
VERIFIER = ROOT / "tools" / "independent_verify.py"


# ---------------------------------------------------------------- helpers
def _report(findings=None, seed="aa" * 32) -> dict:
    return {"run_id": "run-test0", "seed": seed, "scanner": "burhan-test",
            "target": "http://127.0.0.1:8777/",
            "findings": findings if findings is not None else []}


def _pinned(tmp_path, pubkey: bytes, extra=()) -> Path:
    """A pinned report-pubkey file: first line = current key, further
    lines = trusted history (the rotation keyring)."""
    p = tmp_path / "report-pubkey.hex"
    p.write_text("\n".join([pubkey.hex(), *extra]) + "\n",
                 encoding="utf-8")
    return p


def _verify(report_path: Path, pinned: Path,
            *flags: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(VERIFIER), "verify-report",
         str(report_path), "--pubkey", str(pinned), *flags],
        capture_output=True, text=True, timeout=120, cwd=str(ROOT))


def _legacy_audit_block(report: dict) -> dict:
    """Reproduce the PRE-FIX audit block: keypair derived from the run
    seed (the forgeable scheme) — used to emulate legacy/attacker output."""
    findings = report["findings"]
    root = merkle_root_of_records(findings)
    priv, pub = derive_keypair(report["seed"])
    msg = signed_message(report["run_id"], root, len(findings), report)
    sig = ed25519_sign(priv, msg)
    return {"merkle_root": root, "findings_count": len(findings),
            "public_key_b64": base64.b64encode(pub).decode("ascii"),
            "signature_b64": base64.b64encode(sig).decode("ascii")}


# ---------------------------------------------------------------- 1) forgery
def test_report_signature_cannot_be_forged_from_seed(tmp_path):
    """Attacker holds a v2-signed report, tampers the findings, re-derives
    the keypair from the PUBLIC seed and re-signs — verification must
    REJECT (the old scheme accepted exactly this)."""
    findings = [{"id": "F1", "type": "sql_injection", "severity": "critical",
                 "url": "http://t/search", "evidence": "union select"}]
    report = _report(findings)
    report["audit"] = audit_block(report)
    assert report["audit"]["signature_status"] == "signed"

    # the attacker erases the finding and re-signs with the seed key
    tampered = dict(report)
    tampered["findings"] = [{"id": "F1", "type": "info",
                             "severity": "none", "url": "http://t/search",
                             "evidence": "nothing to see"}]
    tampered["audit"] = _legacy_audit_block(tampered)
    rp = tmp_path / "forged-seed.json"
    rp.write_text(json.dumps(tampered), encoding="utf-8")

    pinned = _pinned(tmp_path,
                     base64.b64decode(report["audit"]["public_key_b64"]))
    r = _verify(rp, pinned)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "LEGACY" in r.stdout or "seed-derived" in r.stdout

    # second forgery vector: a freshly generated (non seed-derived) key
    forged2 = dict(tampered)
    attacker_priv = bytes(range(32))            # any 32 bytes the attacker picks
    forged2["audit"] = dict(tampered["audit"])
    forged2["audit"]["public_key_b64"] = base64.b64encode(
        ed25519_public_key(attacker_priv)).decode("ascii")
    forged2["audit"]["signature_b64"] = base64.b64encode(
        ed25519_sign(attacker_priv, b"x" * 32)).decode("ascii")
    rp2 = tmp_path / "forged-freepick.json"
    rp2.write_text(json.dumps(forged2), encoding="utf-8")
    r2 = _verify(rp2, pinned)
    assert r2.returncode == 1, r2.stdout + r2.stderr
    assert "NOT one of the pinned" in r2.stdout


# ------------------------------------------------- 2) verify with pinned key
def test_report_verify_with_published_pubkey(tmp_path):
    findings = [
        {"id": "F1", "type": "xss", "severity": "high",
         "url": "http://t/", "evidence": "reflected"},
        {"id": "F2", "type": "csrf", "severity": "medium",
         "url": "http://t/form", "evidence": "no token"},
    ]
    report = _report(findings)
    report["audit"] = audit_block(report)
    pubkey = base64.b64decode(report["audit"]["public_key_b64"])
    rp = tmp_path / "result.json"
    rp.write_text(json.dumps(report), encoding="utf-8")

    # (a) pinned exactly
    r = _verify(rp, _pinned(tmp_path, pubkey))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "pinned" in r.stdout

    # (b) rotation keyring: a retired key line above the current key still
    # verifies (old signed reports survive rotation; revocation = removal)
    retired = ed25519_public_key(bytes(range(32)))
    r_rot = _verify(rp, _pinned(tmp_path, pubkey, extra=[retired.hex()]))
    assert r_rot.returncode == 0, r_rot.stdout + r_rot.stderr

    # (c) a tampered finding fails even with the right pinned key
    bad = json.loads(rp.read_text(encoding="utf-8"))
    bad["findings"][0]["severity"] = "informational"
    rp_bad = tmp_path / "tampered.json"
    rp_bad.write_text(json.dumps(bad), encoding="utf-8")
    r_bad = _verify(rp_bad, _pinned(tmp_path, pubkey))
    assert r_bad.returncode == 1, r_bad.stdout + r_bad.stderr


# ------------------------------------------- 3) missing key fails closed
def test_missing_signing_key_fails_closed(tmp_path, monkeypatch):
    """Fail-closed AT THE SOURCE (audit correction #3): a missing signing
    key produces NO report at all — audit_block/enrich_report RAISE, the
    CLI/SIEM/bilingual/orchestrator callers refuse loudly, and a report
    that could be mistaken for a signed one is never emitted."""
    monkeypatch.delenv(REPORT_SIGNING_KEY_ENV, raising=False)
    report = _report([{"id": "F1", "type": "xss", "severity": "high",
                       "url": "http://t/", "evidence": "reflected"}])

    # audit_block itself raises — no unsigned block is ever returned
    with pytest.raises(MissingSigningKeyError) as excinfo:
        audit_block(report)
    assert REPORT_SIGNING_KEY_ENV in str(excinfo.value)

    # enrich_report (the orchestrator report() path) propagates the same
    # refusal — the scan aborts loudly instead of record-and-continue
    with pytest.raises(MissingSigningKeyError):
        enrich_report(report)

    # the verifier stays fail-closed on its own side too: wherever an
    # unsigned report may come from (a foreign tool, a hand-crafted file),
    # it never passes as signed
    unsigned = dict(report)
    unsigned["audit"] = {
        "merkle_root": merkle_root_of_records(report["findings"]),
        "findings_count": len(report["findings"]),
        "public_key_b64": None, "signature_b64": None}
    rp = tmp_path / "unsigned.json"
    rp.write_text(json.dumps(unsigned), encoding="utf-8")
    pinned = _pinned(tmp_path, ed25519_public_key(bytes(32)))
    r = _verify(rp, pinned)          # subprocess sees NO key either
    assert r.returncode == 1, r.stdout + r.stderr
    assert "unsigned" in r.stdout or "MISSING" in r.stdout


# --------------------------------------------------- 4) backward compat
def test_backward_compat_existing_reports(tmp_path):
    report = _report([{"id": "F1", "type": "xss", "severity": "high",
                       "url": "http://t/", "evidence": "reflected"}])
    report["audit"] = _legacy_audit_block(report)   # a genuine pre-fix run
    rp = tmp_path / "legacy.json"
    rp.write_text(json.dumps(report), encoding="utf-8")
    pinned = _pinned(tmp_path, ed25519_public_key(bytes(32)))

    # default: rejected — the legacy keypair is forgeable
    r1 = _verify(rp, pinned)
    assert r1.returncode == 1, r1.stdout + r1.stderr
    assert "LEGACY" in r1.stdout

    # forensic opt-in: verifies (with the insecure verdict disclosed)
    r2 = _verify(rp, pinned, "--allow-legacy-seed-derived")
    assert r2.returncode == 0, r2.stdout + r2.stderr
    assert "legacy-insecure" in r2.stdout


# ------------------------------------------------- 5) pubkey <-> secret
def test_pubkey_matches_private(tmp_path):
    secret = bytes.fromhex(TEST_KEY)
    expected_pub = ed25519_public_key(secret)
    report = _report([{"id": "F1", "type": "xss", "severity": "high",
                       "url": "http://t/", "evidence": "reflected"}])
    report["audit"] = audit_block(report)
    audit = report["audit"]

    assert base64.b64decode(audit["public_key_b64"]) == expected_pub
    assert audit["key_id"] == key_id_of(expected_pub)
    assert audit["signature_scheme"] == REPORT_SIGNATURE_SCHEME
    assert audit["key_source"] == REPORT_SIGNING_KEY_ENV

    # end-to-end: the pinned file derived from the SAME secret verifies
    rp = tmp_path / "match.json"
    rp.write_text(json.dumps(report), encoding="utf-8")
    r = _verify(rp, _pinned(tmp_path, expected_pub))
    assert r.returncode == 0, r.stdout + r.stderr
