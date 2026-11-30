"""P0 authorization-gate tests for the API entry point (PR #144, review 2026-11-30).

Every refusal path must keep its promises:
  - a target the registry refuses            -> 403, no run_id, ZERO requests;
  - a missing / corrupt registry            -> 503, fail-closed, ZERO requests;
  - a non-boolean allow_private, or a public
    target trying to buy private egress      -> 400, ZERO requests;
  - an authorized loopback fixture           -> the scan proceeds (scanner
    constructed, OAST armed, run_id returned).

"ZERO requests" is proven in-process: the scanner class and the OAST factory
are monkeypatched with recorders — if the gate leaks, the recorders fire.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import burhan.api as api          # noqa: E402
import burhan.oast as oast_mod    # noqa: E402


# ------------------------------------------------------------------ helpers
def _write_registry(tmp_path, targets) -> str:
    p = tmp_path / "authorized-targets.json"
    p.write_text(json.dumps({"version": 1, "targets": targets}, indent=1),
                 encoding="utf-8")
    return str(p)


# 'loopback_or_private' is the format this branch ships; 'loopback' is the
# tightened form PR #148 introduces. Carrying both keeps this file correct
# before AND after that change.
SELF_HOSTED = {
    "id": "self-hosted-fixtures",
    "kind": "self-hosted",
    "match": {"loopback_or_private": True, "loopback": True,
              "ports": [8777, 8778]},
    "proof": {"type": "ownership",
              "statement": "the operator's own loopback fixtures"},
}


@pytest.fixture()
def recorded(monkeypatch):
    """Record every scanner construction / OAST arming attempt."""
    calls = {"scanner": 0, "oast": 0}

    class _FakeScanner:
        def __init__(self, target, cfg):
            calls["scanner"] += 1
            self.run_id = "run-fake"

        def run(self):
            return {"run_id": "run-fake", "findings": [], "stats": {}}

    def _fake_make_oast(host, mode="auto"):
        calls["oast"] += 1
        return None

    monkeypatch.setattr(api, "BurhanScanner", _FakeScanner)
    monkeypatch.setattr(oast_mod, "make_oast", _fake_make_oast)
    return calls


# ------------------------------------------------- 1. unauthorized target -> 403
def test_unauthorized_public_target_refused_403(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://8.8.8.8/")   # genuinely public IP
    assert res.get("http_status") == 403
    assert "run_id" not in res
    assert "authorization gate" in res["error"]
    assert recorded == {"scanner": 0, "oast": 0}   # zero requests, really


# ------------------------------------------- 2. missing registry -> 503 closed
def test_missing_registry_fails_closed_503(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       str(tmp_path / "does-not-exist.json"))
    res = api.launch_scan(None, "http://127.0.0.1:8777")
    assert res.get("http_status") == 503
    assert "run_id" not in res
    assert "registry unavailable" in res["error"]
    assert recorded == {"scanner": 0, "oast": 0}


def test_corrupt_registry_fails_closed_503(tmp_path, monkeypatch, recorded):
    p = tmp_path / "authorized-targets.json"
    p.write_text("{ this is not json", encoding="utf-8")
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS", str(p))
    res = api.launch_scan(None, "http://127.0.0.1:8777")
    assert res.get("http_status") == 503
    assert "run_id" not in res
    assert recorded == {"scanner": 0, "oast": 0}


# -------------------------------------- 3. strict-boolean allow_private -> 400
@pytest.mark.parametrize("bad", ["false", 1, None, "true", 0])
def test_non_boolean_allow_private_refused_400(bad, monkeypatch, recorded):
    res = api.launch_scan(None, "http://127.0.0.1:8777", allow_private=bad)
    assert res.get("http_status") == 400
    assert "run_id" not in res
    assert "allow_private" in res["error"]
    assert recorded == {"scanner": 0, "oast": 0}


def test_public_target_cannot_buy_private_egress_400(tmp_path, monkeypatch,
                                                      recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://8.8.8.8/", allow_private=True)
    assert res.get("http_status") == 400
    assert "run_id" not in res
    assert "only valid" in res["error"]
    assert recorded == {"scanner": 0, "oast": 0}


# ------------------------------------ 4. authorized loopback -> scan proceeds
def test_authorized_loopback_fixture_proceeds(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://127.0.0.1:8777", allow_private=True)
    assert res.get("run_id") == "run-fake"          # the scan was launched
    assert res.get("state") == "queued"
    assert recorded == {"scanner": 1, "oast": 1}    # gate passed, engine ran


# --------------------- 5. refusal payloads carry honest machine-readable data
def test_refusal_payload_shape(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS", _write_registry(tmp_path, [{
        "id": "permissioned-demo",
        "kind": "permissioned-public-demo",
        "match": {"host_suffix": "permissioned.example"},
        "proof": {"type": "scope_page", "page_url": "https://permissioned.example/",
                  "required_quote": "testing is allowed"}}]))
    res = api.launch_scan(None, "http://8.8.8.8/")
    # every field a client needs to act on the refusal:
    assert set(res) >= {"error", "http_status"}
    assert res["http_status"] == 403
    assert res.get("registry_entry") is None   # no entry ever matched


# --------------------- 6. port-scoped loopback allowlist (2026-11-30 P0 fix)
def test_loopback_postgres_port_refused_403(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://127.0.0.1:5432/", allow_private=True)
    assert res.get("http_status") == 403
    assert recorded == {"scanner": 0, "oast": 0}


def test_loopback_redis_port_refused_403(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://127.0.0.1:6379/", allow_private=True)
    assert res.get("http_status") == 403
    assert recorded == {"scanner": 0, "oast": 0}


def test_private_non_loopback_refused_403(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://192.168.1.1:8777/", allow_private=True)
    assert res.get("http_status") == 403
    assert recorded == {"scanner": 0, "oast": 0}


def test_metadata_endpoint_refused_403(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://169.254.169.254/latest/meta-data/",
                          allow_private=True)
    assert res.get("http_status") == 403
    assert recorded == {"scanner": 0, "oast": 0}


def test_loopback_no_explicit_port_refused_403(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://127.0.0.1/", allow_private=True)
    assert res.get("http_status") == 403
    assert recorded == {"scanner": 0, "oast": 0}


def test_second_allowlisted_port_8778_proceeds(tmp_path, monkeypatch, recorded):
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       _write_registry(tmp_path, [SELF_HOSTED]))
    res = api.launch_scan(None, "http://127.0.0.1:8778/", allow_private=True)
    assert res.get("run_id") == "run-fake"
    assert recorded == {"scanner": 1, "oast": 1}
