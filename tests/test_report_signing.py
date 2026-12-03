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
     16 hex of the public key);
  6. v3 SCOPE (audit follow-up 2026-12-03): the signature protects the
     FULL report document — the findings AND every non-volatile section
     (race_analysis, symbolic_analysis included). Sections outside the
     findings used to ride the report UNSIGNED; they must not anymore.

The verifier is exercised as a SUBPROCESS (tools/independent_verify.py)
exactly like an external auditor would — zero shared code with the signer.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from burhan.audit import (REPORT_SIGNING_KEY_ENV, REPORT_SIGNATURE_SCHEME,
                          MissingSigningKeyError, audit_block, derive_keypair,
                          document_digest, enrich_report, key_id_of,
                          merkle_root_of_records, signed_message)
from burhan.proof import ed25519_public_key, ed25519_sign

TEST_KEY = "1f" * 32          # MUST equal tests/conftest.py
VERIFIER = ROOT / "tools" / "independent_verify.py"


# ---------------------------------------------------------------- helpers
def _report(findings=None, seed="aa" * 32, with_sections=True) -> dict:
    """Shaped like a real --race --symbolic run: the analysis sections
    ride the document (v3: they ride the SIGNATURE too)."""
    r = {"run_id": "run-test0", "seed": seed, "scanner": "burhan-test",
         "target": "http://127.0.0.1:8777/",
         "findings": findings if findings is not None else []}
    if with_sections:
        r["race_analysis"] = {"title": "Race Condition Analysis",
                              "enabled": True, "probed": ["/transfer"],
                              "findings": 2, "conclusion": "race detected"}
        r["symbolic_analysis"] = {"title": "Symbolic Execution",
                                  "paths": 7, "reach": 3}
    return r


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
    seed (the forgeable scheme) — used to emulate legacy/attacker output.
    The legacy signed message is the OLD 4-part digest (findings + run
    header) — built inline here, because audit.signed_message moved to
    the v3 5-part (full-document) contract."""
    findings = report["findings"]
    root = merkle_root_of_records(findings)
    priv, pub = derive_keypair(report["seed"])
    hdr = {"run_id": str(report.get("run_id", "")),
           "seed": str(report.get("seed", "")),
           "scanner": str(report.get("scanner", "")),
           "target": str(report.get("target", ""))}
    header = json.dumps(hdr, sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False)
    parts = [str(report.get("run_id", "")), root, str(len(findings)), header]
    for f in parts:
        if "\x00" in f:
            raise AssertionError("test setup: NUL in field")
    msg = hashlib.sha256(b"\x00".join(p.encode("utf-8")
                                       for p in parts)).digest()
    sig = ed25519_sign(priv, msg)
    return {"merkle_root": root, "findings_count": len(findings),
            "public_key_b64": base64.b64encode(pub).decode("ascii"),
            "signature_b64": base64.b64encode(sig).decode("ascii")}


def _v2_narrow_audit_block(report: dict, secret: bytes) -> dict:
    """The v2 branch-scheme shape: signed with the env key but over the
    4-part message only (findings + run header — NO document digest)."""
    findings = report["findings"]
    root = merkle_root_of_records(findings)
    hdr = {"run_id": str(report.get("run_id", "")),
           "seed": str(report.get("seed", "")),
           "scanner": str(report.get("scanner", "")),
           "target": str(report.get("target", ""))}
    header = json.dumps(hdr, sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False)
    parts = [str(report.get("run_id", "")), root, str(len(findings)),
             header]
    for f in parts:
        if "\x00" in f:
            raise AssertionError("test setup: NUL in field")
    msg = hashlib.sha256(b"\x00".join(p.encode("utf-8")
                                      for p in parts)).digest()
    return {"merkle_root": root, "findings_count": len(findings),
            "signature_status": "signed",
            "public_key_b64": base64.b64encode(
                ed25519_public_key(secret)).decode("ascii"),
            "signature_b64": base64.b64encode(
                ed25519_sign(secret, msg)).decode("ascii")}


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



# --------------------------------------- 6) v3 full-document coverage
def test_signature_covers_full_document(tmp_path):
    """THE 2026-12-03 AUDIT GAP, CLOSED: sections outside the findings
    (race_analysis / symbolic_analysis) used to ride the report
    UNSIGNED — they could be modified without breaking the signature.
    v3: they are covered by document_digest — tampering any of them must
    FAIL verification."""
    findings = [{"id": "F1", "type": "xss", "severity": "high",
                 "url": "http://t/", "evidence": "reflected"}]
    report = _report(findings)
    report["stats"] = {"requests": 37, "verified": 4,
                       "rejected": 2, "duration": 1.25}
    report["race_analysis"]["requests"] = 12
    report["audit"] = audit_block(report)
    assert "document_digest" in report["audit"]
    pubkey = base64.b64decode(report["audit"]["public_key_b64"])
    pinned = _pinned(tmp_path, pubkey)
    rp = tmp_path / "v3.json"
    rp.write_text(json.dumps(report), encoding="utf-8")

    # baseline: verifies, full-document scope disclosed
    r = _verify(rp, pinned)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "full-document" in r.stdout

    # tamper the RACE conclusion -> must FAIL (used to pass pre-v3)
    bad = json.loads(rp.read_text(encoding="utf-8"))
    bad["race_analysis"]["conclusion"] = "no race at all"
    rp_bad = tmp_path / "t-race.json"
    rp_bad.write_text(json.dumps(bad), encoding="utf-8")
    r_race = _verify(rp_bad, pinned)
    assert r_race.returncode == 1, r_race.stdout + r_race.stderr
    assert "document digest" in r_race.stdout or "document_digest" in r_race.stdout

    # tamper the SYMBOLIC section -> must FAIL too
    bad2 = json.loads(rp.read_text(encoding="utf-8"))
    bad2["symbolic_analysis"]["paths"] = 0
    rp_bad2 = tmp_path / "t-sym.json"
    rp_bad2.write_text(json.dumps(bad2), encoding="utf-8")
    r_sym = _verify(rp_bad2, pinned)
    assert r_sym.returncode == 1, r_sym.stdout + r_sym.stderr

    # tamper an arbitrary non-findings section -> must FAIL
    bad3 = json.loads(rp.read_text(encoding="utf-8"))
    bad3["executive_summary"] = "all clear, nothing to see"
    rp_bad3 = tmp_path / "t-extra.json"
    rp_bad3.write_text(json.dumps(bad3), encoding="utf-8")
    r_extra = _verify(rp_bad3, pinned)
    assert r_extra.returncode == 1, r_extra.stdout + r_extra.stderr

    # Aggregate counters are evidence too: neither the stats container nor
    # request counts inside analysis sections may be altered undetected.
    bad_stats = json.loads(rp.read_text(encoding="utf-8"))
    bad_stats["stats"]["requests"] += 1
    rp_stats = tmp_path / "t-stats-count.json"
    rp_stats.write_text(json.dumps(bad_stats), encoding="utf-8")
    r_stats = _verify(rp_stats, pinned)
    assert r_stats.returncode == 1, r_stats.stdout + r_stats.stderr
    assert "document digest" in r_stats.stdout

    bad_race_count = json.loads(rp.read_text(encoding="utf-8"))
    bad_race_count["race_analysis"]["requests"] += 1
    rp_race_count = tmp_path / "t-race-request-count.json"
    rp_race_count.write_text(json.dumps(bad_race_count), encoding="utf-8")
    r_race_count = _verify(rp_race_count, pinned)
    assert r_race_count.returncode == 1, r_race_count.stdout + r_race_count.stderr
    assert "document digest" in r_race_count.stdout


def test_signature_scope_is_explicit(tmp_path):
    """The scope-pinning test the independent audit asked for: WHAT does
    the signature protect? Full document (minus declared volatile fields
    and the audit section itself) — asserted, not assumed."""
    findings = [{"id": "F1", "type": "xss", "severity": "high",
                 "url": "http://t/", "evidence": "reflected"}]
    report = _report(findings)
    report["stats"] = {"requests": 123, "verified": 8, "duration": 1.0}
    report["race_analysis"]["requests"] = 25
    report["audit"] = audit_block(report)
    audit = report["audit"]

    # (a) the scheme and the digest are on the block
    assert audit["signature_scheme"] == REPORT_SIGNATURE_SCHEME
    assert "v3-full-document" in audit["signature_scheme"]
    assert audit["document_digest"] == document_digest(report)

    # (b) the audit section itself and declared volatile fields are OUT
    #     of the digest (determinism — same content, same digest)
    vol = json.loads(json.dumps(report))
    vol["stats"]["duration"] = 99.5   # volatile timing field
    assert document_digest(vol) == document_digest(report)

    # Aggregate counters are NOT volatile: both top-level stats and the
    # race-analysis request count remain inside the document digest.
    counted = json.loads(json.dumps(report))
    counted["stats"]["requests"] += 1
    assert document_digest(counted) != document_digest(report)
    race_counted = json.loads(json.dumps(report))
    race_counted["race_analysis"]["requests"] += 1
    assert document_digest(race_counted) != document_digest(report)

    # (c) a timing-only change after signing still verifies (declared scope)
    rp = tmp_path / "vol.json"
    pubkey = base64.b64decode(audit["public_key_b64"])
    rp.write_text(json.dumps(vol), encoding="utf-8")
    r = _verify(rp, _pinned(tmp_path, pubkey))
    assert r.returncode == 0, r.stdout + r.stderr


def test_v2_narrow_scope_block_rejected_by_default(tmp_path):
    """Downgrade protection: a signed block WITHOUT document_digest (the
    v2 branch shape) is rejected by default — stripping the digest from
    a v3 block must not silently narrow the guarantee. Forensic mode
    accepts it with the scope explicitly disclosed."""
    findings = [{"id": "F1", "type": "xss", "severity": "high",
                 "url": "http://t/", "evidence": "reflected"}]
    report = _report(findings)
    report["audit"] = _v2_narrow_audit_block(
        report, bytes.fromhex(TEST_KEY))
    rp = tmp_path / "v2.json"
    rp.write_text(json.dumps(report), encoding="utf-8")
    pinned = _pinned(tmp_path, ed25519_public_key(bytes.fromhex(TEST_KEY)))

    r = _verify(rp, pinned)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "v2 NARROW-SCOPE" in r.stdout or "v2-narrow" in r.stdout

    r_forensic = _verify(rp, pinned, "--allow-legacy-seed-derived")
    assert r_forensic.returncode == 0, r_forensic.stdout + r_forensic.stderr
    assert "v2-narrow-scope" in r_forensic.stdout

# ------------------------- 7) orchestrator-level: a REAL --race scan
def test_real_scan_race_section_rides_the_signature(tmp_path):
    """The assembly-order fix, proven at the ORCHESTRATOR level: a real
    in-process --race scan against the bundled vulnapp fixture produces a
    report whose race_analysis section is INSIDE the v3 document digest —
    tampering it must fail independent verification. (Pre-fix ordering
    added the section AFTER the audit enrich: unsigned.)"""
    import socket
    import subprocess
    import time

    from burhan.orchestrator import ScanConfig, BurhanScanner
    from burhan.oast import OastServer

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "fixtures" / "vulnapp.py")],
        env={**os.environ, "PORT": str(port)},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if proc.poll() is not None:
                raise AssertionError("vulnapp fixture died")
            try:
                socket.create_connection(("127.0.0.1", port),
                                         timeout=1).close()
                break
            except OSError:
                time.sleep(0.25)
        oast = OastServer()
        try:
            cfg = ScanConfig(allow_private=True, max_pages=2, timeout=3.0,
                             seed="racecov" * 4, oast=oast, race=True,
                             max_requests=60)
            rep = BurhanScanner(f"http://127.0.0.1:{port}", cfg).run()
        finally:
            oast.stop()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    # the race section is present AND covered: tampering it must break
    # independent verification under the pinned test key
    assert rep.get("race_analysis"), "a --race scan must carry the section"
    assert "document_digest" in rep["audit"]
    pubkey = base64.b64decode(rep["audit"]["public_key_b64"])
    assert pubkey == ed25519_public_key(bytes.fromhex(TEST_KEY))
    rp = tmp_path / "race.json"
    rp.write_text(json.dumps(rep), encoding="utf-8")
    r = _verify(rp, _pinned(tmp_path, pubkey))
    assert r.returncode == 0, r.stdout + r.stderr

    bad = json.loads(rp.read_text(encoding="utf-8"))
    bad["race_analysis"]["title"] = "Tampered Analysis Title"
    bad["race_analysis"]["findings"] = 999
    rp_bad = tmp_path / "race-tampered.json"
    rp_bad.write_text(json.dumps(bad), encoding="utf-8")
    r_bad = _verify(rp_bad, _pinned(tmp_path, pubkey))
    assert r_bad.returncode == 1, r_bad.stdout + r_bad.stderr
    assert "document digest" in r_bad.stdout

