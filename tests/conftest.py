"""Shared test environment for the report-signing key separation (PR #147).

Every scan/report path that signs (orchestrator report enrich, --race
battery signer, siem/bilingual exports) reads the secret
BURHAN_REPORT_SIGNING_KEY_HEX. Tests pin a FIXED TEST-ONLY key so the
signature path is exercised deterministically.

This key is PUBLIC BY CONSTRUCTION (committed here) and is never a
production key: production keys are generated in a secure environment
(scripts/generate_report_signing_key.py) and provisioned as secrets —
see docs/REPORT_SIGNING.md.
"""
from __future__ import annotations

import pytest

TEST_REPORT_SIGNING_KEY_HEX = "1f" * 32   # TEST-ONLY — 64 hex chars, 32 bytes


@pytest.fixture(autouse=True)
def _report_signing_key_env(monkeypatch):
    """Pin the TEST-ONLY report-signing key for every test (and every CLI
    subprocess they spawn — the environment is inherited)."""
    monkeypatch.setenv("BURHAN_REPORT_SIGNING_KEY_HEX",
                       TEST_REPORT_SIGNING_KEY_HEX)
