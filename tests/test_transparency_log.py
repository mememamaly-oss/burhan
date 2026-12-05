"""Transparency-log gate (public-readiness order PART 4A.3, 2026-10-31).

Permanent CI version of the tamper battery:
  1. an untampered signed bundle + log verifies TRUE through the
     INDEPENDENT verifier (subprocess — zero shared code);
  2. a single-character tamper of the evidence is REJECTED;
  3. a single-character tamper of the signature is REJECTED;
  4. a single-character tamper of the Merkle path is REJECTED;
  5. an entry signed with a DIFFERENT keypair is REJECTED under the
     pinned public key;
  6. the independent verifier provably never imports the signer's code;
  7. a real committed scan report verifies through the independent
     verifier's report mode (dogfoods the audit recipe on a real
     artifact every run).
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from transparency_selftest import run_battery  # noqa: E402


def test_tamper_battery(tmp_path):
    results = run_battery(tmp_path / "battery")
    cases = results["cases"]
    assert cases["case_1_untampered"]["pass"], \
        "untampered bundle must verify: " + cases["case_1_untampered"]["verifier_output"]
    for name in ("case_2_tamper_evidence", "case_3_tamper_signature",
                 "case_4_tamper_merkle_path", "case_5_different_keypair"):
        assert cases[name]["pass"], \
            f"{name} must be rejected: " + cases[name]["verifier_output"]
    assert results["all_pass"]


def test_independent_verifier_never_imports_burhan():
    """The whole point of the independent verifier is that it shares NO
    code with the signer. Guard that property forever."""
    src = (ROOT / "tools" / "independent_verify.py").read_text(encoding="utf-8")
    for forbidden in ("import burhan", "from burhan", "import append_transparency",
                      "from append_transparency", "import transparency_selftest",
                      "from transparency_selftest"):
        assert forbidden not in src, \
            f"independent_verify.py must never contain {forbidden!r}"


def test_committed_real_report_verifies_independently(tmp_path):
    """The committed canonical fixture report is a REAL signed artifact.

    Hardening PR-1 (report-signing key separation): the committed report
    predates the fix, so its audit block carries a LEGACY seed-derived
    signature. The independent verifier must (a) REJECT it by default
    (fail-closed: a seed-derived key is forgeable — anyone can re-sign),
    and (b) accept it ONLY in forensic mode (--allow-legacy-seed-derived),
    classifying the verdict as legacy-insecure."""
    report = ROOT / "evidence" / "full-reverify" / "fixtures-vulnapp" / "scan.json"
    assert report.is_file(), "committed evidence report is missing"

    # the pinned key file: for the forensic path the pinned keys are not
    # consulted (the legacy branch verifies against the embedded key), but
    # the CLI requires the caller to pin one anyway — pin the report's OWN
    # embedded public key (hex) for this forensic self-consistency check.
    import base64 as _b64
    _audit = json.loads(report.read_text(encoding="utf-8"))["audit"]
    _pub_hex = _b64.b64decode(_audit["public_key_b64"]).hex()
    _keyfile = tmp_path / "forensic-pubkey.hex"
    _keyfile.write_text(_pub_hex, encoding="utf-8")

    # (a) default: legacy seed-derived signature is REJECTED fail-closed
    proc_default = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "independent_verify.py"),
         "verify-report", str(report), "--pubkey", str(_keyfile)],
        capture_output=True, text=True, cwd=str(ROOT))
    assert proc_default.returncode != 0, \
        ("default verification must REJECT the legacy seed-derived "
         "signature (fail-closed), but it passed:\n" + proc_default.stdout)
    assert "LEGACY" in proc_default.stdout or "legacy" in proc_default.stdout

    # (b) forensic mode: accepted, classified as legacy-insecure
    proc_forensic = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "independent_verify.py"),
         "verify-report", str(report), "--pubkey", str(_keyfile),
         "--allow-legacy-seed-derived"],
        capture_output=True, text=True, cwd=str(ROOT))
    assert proc_forensic.returncode == 0, \
        ("forensic verification of the committed report failed:\n"
         + proc_forensic.stdout)
    assert "legacy-insecure" in proc_forensic.stdout
