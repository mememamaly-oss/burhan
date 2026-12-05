"""Shared pytest configuration — put the repo root on sys.path so the
`burhan` package imports cleanly; pin a TEST-ONLY report-signing key."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# R19-2b: the engine's scan path gates on the owner password BEFORE its
# first request. Many suites drive `python -m burhan.cli scan` as a REAL
# subprocess (honest-exit codes, SIGINT/SIGTERM mid-scan, SSRF refusals,
# the browser-phase interrupt) and assert engine behavior PAST the gate —
# without a gate store they all die at exit 2 before doing anything.
# Session-wide throwaway store + password, exported so every spawned CLI
# inherits it. The gate's own refusal contract is tested ISOLATED in
# tests/test_r19_owner_cli.py, whose runner strips these two variables
# from the child env before each invocation (run_cli) — the session
# defaults never leak into the gate's negative tests.
if "BURHAN_OWNER_GATE" not in os.environ:
    import secrets as _secrets
    import tempfile
    _gate_dir = tempfile.mkdtemp(prefix="burhan-test-owner-gate-")
    _gate_path = os.path.join(_gate_dir, "gate.json")
    _gate_pw = _secrets.token_urlsafe(24)
    try:
        from burhan.owner_gate import OwnerGate
        OwnerGate.setup(_gate_path, _gate_pw)
        os.environ["BURHAN_OWNER_GATE"] = _gate_path
        os.environ["BURHAN_OWNER_PASSWORD"] = _gate_pw
    except Exception:  # noqa: BLE001 — never break collection
        os.environ.pop("BURHAN_OWNER_GATE", None)
        os.environ.pop("BURHAN_OWNER_PASSWORD", None)

# Report-signing key separation (hardening PR-1, ported from PR #146):
# every scan/report path that signs (orchestrator report enrich, --race
# battery signer, siem/bilingual exports) reads the secret
# BURHAN_REPORT_SIGNING_KEY_HEX. Tests pin a FIXED TEST-ONLY key so the
# signature path is exercised deterministically.
#
# This key is PUBLIC BY CONSTRUCTION (committed here) and is never a
# production key: production keys are generated in a secure environment
# (scripts/generate_report_signing_key.py) and provisioned as secrets —
# see docs/REPORT_SIGNING.md.
#
# MAIN-ADAPTATION (vs PR #146's dev-based conftest): set at MODULE level,
# the same session-wide pattern as BURHAN_OWNER_GATE above — main's suite
# runs IN-PROCESS scans inside MODULE-scoped fixtures (r14 battery's
# real_scan_result builds BurhanScanner directly), which run BEFORE any
# function-scoped autouse fixture could pin the key. The fail-closed
# absence path is still tested honestly: test_missing_signing_key_fails_closed
# strips this variable itself via monkeypatch.delenv before asserting the
# refusal.
TEST_REPORT_SIGNING_KEY_HEX = "1f" * 32   # TEST-ONLY — 64 hex chars, 32 bytes

if "BURHAN_REPORT_SIGNING_KEY_HEX" not in os.environ:
    os.environ["BURHAN_REPORT_SIGNING_KEY_HEX"] = TEST_REPORT_SIGNING_KEY_HEX
