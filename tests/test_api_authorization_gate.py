"""D11 — REST API target-authorization gate (2026-12-03, owner order).

POST /api/scans → launch_scan is a live-scan entry point exactly like the
CLI scan command and the SaaS engine spawn: the authorized-targets
registry is the ONLY source of truth for what may be scanned live. These
tests pin the security properties the owner ordered:

  1. an unauthorized target is REFUSED (structured refusal, no run_id,
     no scan entry, HTTP 403 over the wire);
  2. the refusal performs ZERO scan-side network activity — instrumented
     spies prove make_oast was never armed, BurhanScanner (the object
     that would issue scan requests) was never constructed, and no
     non-loopback fetch fired. The scan layer never comes into
     existence, so the number of scan requests is ZERO BY CONSTRUCTION;
  3. loopback / private / metadata targets follow the registry's
     self-hosted entry (the project's ownership doctrine) — IPv4, IPv6,
     and hostname-resolved loopback alike; remove the entry and every
     one of them is refused fail-closed;
  4. a correct authorization works and ONLY within its scope: the
     dot-bounded host_suffix authorizes the apex host and real
     subdomains, never a lookalike string-suffix and never a
     public-suffix trick (no silent scope widening);
  5. REST and CLI enforce the SAME policy — the API gate consults the
     very same authorize() verdict the CLI gate (require_authorized)
     consults, pinned here target-by-target over the decision matrix;
  6. a missing/corrupt registry fails CLOSED at the API too (structured
     refusal, zero scan activity — the CLI exits 2 here);
  7. defense in depth below the gate: the scanner built for an
     authorized target pins its scope to exactly that host and never
     follows a cross-host redirect (http_engine refuses them), so a
     redirect to an unauthorized host cannot widen the scan.

No real network: DNS classification is pinned via monkeypatched
getaddrinfo, proof fetches never fire (the fake registries carry
signed_letter proofs), and the scanner itself is a spy.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import burhan.api as api                                    # noqa: E402
from burhan.authorized_targets import authorize            # noqa: E402


# ------------------------------------------------------------------ helpers
def _write_registry(path, with_self_hosted=True, extra_targets=()):
    targets = []
    if with_self_hosted:
        targets.append({
            "id": "self-hosted-fixtures", "kind": "self-hosted",
            "match": {"loopback_or_private": True},
            "covers": ["test fixtures"],
            "proof": {"type": "ownership",
                      "statement": "the operator's own host"},
            "added": "2026-12-03",
        })
    targets.extend(extra_targets)
    reg = {"version": 1, "updated": "2026-12-03",
           "policy": "test registry (D11)", "targets": targets}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(reg, f)
    return str(path)


def _drain_scans(timeout=10.0):
    """Wait until no scan entry is queued/running (stub work is instant)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        with api._LOCK:
            busy = any(e["state"] in ("queued", "running")
                       for e in api._SCANS.values())
        if not busy:
            return
        time.sleep(0.01)
    raise AssertionError("scan threads did not drain in time")


class _SpyOast:
    """Records OAST arming (a PUBLIC webhook channel for remote hosts);
    never touches the network itself."""

    def __init__(self):
        self.calls = 0

    def stop(self):
        pass


class _SpyScanner:
    """Stands in for BurhanScanner: records construction + run. If it is
    never built, the scan layer that would issue scan requests never
    exists — zero scan requests BY CONSTRUCTION."""

    built = 0
    instances = []

    def __init__(self, target, cfg):
        self.target, self.cfg = target, cfg
        type(self).built += 1
        type(self).instances.append(self)
        self.run_id = "spy-run-%d" % type(self).built

    def run(self):
        return {"run_id": self.run_id, "target": self.target,
                "stats": {"requests": 0, "verified": 0}}


class _FakeStore:
    """Records persistence; no sqlite needed for gate tests."""

    def __init__(self):
        self.saved = []

    def save_run(self, report):
        self.saved.append(report)


@pytest.fixture
def signed_letter_registry(tmp_path, monkeypatch):
    """A registry whose ONLY public entry is a signed_letter proof for
    allowed.example.com — proof verification never needs the network."""
    letter = tmp_path / "letter.txt"
    letter.write_text("I authorize scans of allowed.example.com (test letter)\n",
                      encoding="utf-8")
    digest = hashlib.sha256(letter.read_bytes()).hexdigest()
    # signed_letter proofs resolve the letter against REPO_ROOT; point the
    # module's REPO_ROOT at the tmp dir so the fake letter resolves
    # (restored automatically when the test ends).
    import burhan.authorized_targets as at
    monkeypatch.setattr(at, "REPO_ROOT", str(tmp_path))
    entry = {
        "id": "allowed.example.com", "kind": "permissioned",
        "match": {"host_suffix": "allowed.example.com"},
        "proof": {"type": "signed_letter", "file": "letter.txt",
                  "sha256": digest},
        "added": "2026-12-03",
    }
    reg = _write_registry(tmp_path / "registry.json", True, [entry])
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS", reg)
    return reg


@pytest.fixture
def spies(monkeypatch):
    """Instrument EVERY scan-side network-capable object:
    make_oast (arms a PUBLIC webhook channel), BurhanScanner (the engine
    that resolves + connects + probes), and urllib's opener (any
    residual fetch). A refusal must leave all three at zero; loopback
    fetches (the in-test HTTP server) stay allowed and are not counted."""
    import burhan.oast as oast_mod
    import urllib.request as _ur
    from urllib.parse import urlsplit

    spy_oast = _SpyOast()

    def _make_oast(host, mode="auto"):
        spy_oast.calls += 1
        return spy_oast

    monkeypatch.setattr(oast_mod, "make_oast", _make_oast)

    _SpyScanner.built = 0
    _SpyScanner.instances = []
    monkeypatch.setattr(api, "BurhanScanner", _SpyScanner)

    fetches = {"count": 0}
    real_urlopen = _ur.urlopen

    def _guarded_urlopen(req, *a, **k):
        url = getattr(req, "full_url", None) or str(req)
        host = urlsplit(url).hostname or ""
        if host in ("127.0.0.1", "localhost", "::1"):
            return real_urlopen(req, *a, **k)   # the in-test loopback server
        fetches["count"] += 1
        raise AssertionError("NON-LOOPBACK network fetch attempted: %s" % url)

    monkeypatch.setattr(_ur, "urlopen", _guarded_urlopen)

    # Pin DNS classification: loopback literals/localhost resolve to
    # loopback; every other hostname resolves to a PUBLIC IPv4. No real
    # DNS, no rebinding noise — classification is deterministic here.
    # The caller's PORT is passed through (http.client connects through
    # getaddrinfo too — the in-test server must stay reachable).
    def _resolve(host, port=None, *a, **k):
        if host in ("127.0.0.1", "localhost"):
            return [(socket.AF_INET, 1, 6, "", ("127.0.0.1", port or 0))]
        if host == "::1":
            return [(socket.AF_INET6, 1, 6, "", ("::1", port or 0))]
        return [(socket.AF_INET, 1, 6, "", ("93.184.216.34", port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _resolve)
    api._SCANS.clear()
    return {"oast": spy_oast, "scanner": _SpyScanner, "fetches": fetches}


# ------------------------------------------------------------ (1)+(2) refusal
def test_unauthorized_public_target_refused_with_zero_network(spies,
                                                              signed_letter_registry):
    """MANDATORY: an unauthorized public target is refused, and the
    refusal issued ZERO scan-side requests — the OAST channel was never
    armed, the scanner (the only object that issues scan requests) was
    never constructed, no fetch fired, no scan entry was registered and
    nothing was persisted."""
    store = _FakeStore()
    res = api.launch_scan(store, "https://forbidden.example.com/")
    assert res.get("refused") is True
    assert "run_id" not in res
    assert "NOT PRESENT" in res["error"]
    assert spies["oast"].calls == 0        # no OAST channel armed
    assert spies["scanner"].built == 0     # no scanner → ZERO scan requests
    assert spies["fetches"]["count"] == 0  # no fetch of any kind
    assert api._SCANS == {}                # no scan entry registered
    assert store.saved == []               # nothing persisted


def test_refusal_is_http_403_over_the_wire(spies, signed_letter_registry):
    """MANDATORY: the REST layer maps a gate refusal to HTTP 403
    (authorization failure) — NOT 202 (accepted-for-scanning) and not a
    server error — through a real ThreadingHTTPServer POST."""
    from http.server import ThreadingHTTPServer
    import urllib.error
    import urllib.request

    store = _FakeStore()
    prev_store, prev_token = api.ApiHandler.store, api.ApiHandler.token
    api.ApiHandler.store = store
    api.ApiHandler.token = ""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.ApiHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/scans" % port,
            data=json.dumps({"target": "https://forbidden.example.com/"}).encode(),
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10)
            raise AssertionError("expected HTTP 403 for an unauthorized target")
        except urllib.error.HTTPError as e:
            assert e.code == 403
            body = json.loads(e.read().decode())
            assert body.get("refused") is True
            assert "run_id" not in body
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)
        api.ApiHandler.store, api.ApiHandler.token = prev_store, prev_token
    assert spies["scanner"].built == 0     # zero scanners over the wire too


# --------------------------------- (2b) the exact refusal boundary, honestly
def test_gate_classification_dns_is_not_scan_activity(spies,
                                                       signed_letter_registry,
                                                       monkeypatch):
    """Round-23 honesty fix: the refusal boundary is the SCAN LAYER, not
    the gate's own classification traffic. authorize() resolves a
    HOSTNAME target via socket.getaddrinfo (inside
    _is_loopback_or_private) BEFORE refusing it — so the earlier "no
    DNS lookup" phrasing was NOT provable. What IS provable — pinned
    here — is: even while the gate classifies a hostname via DNS, a
    refused target still gets NO scanner, NO OAST channel, and ZERO
    scan requests (the gate's classification is the gate's own
    traffic, never scan traffic)."""
    calls = {"n": 0}
    patched_gai = socket.getaddrinfo   # the fixture's deterministic resolver

    def _counting_gai(host, *a, **k):
        calls["n"] += 1
        return patched_gai(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", _counting_gai)

    store = _FakeStore()
    # a HOSTNAME (not an IP literal) forces the classifier through DNS
    res = api.launch_scan(store, "https://forbidden.example.com/")
    assert res.get("refused") is True
    assert "run_id" not in res
    # the gate DID classify via a lookup — the corrected claim's premise
    # (DNS may happen INSIDE the gate; the old "no DNS" wording was wrong)
    assert calls["n"] >= 1, (
        "hostname classification was expected to hit getaddrinfo — "
        "if this fails, _is_loopback_or_private changed and this "
        "test's premise needs re-checking")
    # ...and STILL the scan layer never came into existence:
    assert spies["scanner"].built == 0     # no scanner → ZERO scan requests
    assert spies["oast"].calls == 0        # no OAST channel armed
    assert spies["fetches"]["count"] == 0  # no fetch of any kind
    assert api._SCANS == {}                # no scan entry registered
    assert store.saved == []               # nothing persisted


# ------------------------------------------------- (3) loopback/private policy
def test_loopback_private_metadata_follow_registry_policy(spies, monkeypatch,
                                                          tmp_path):
    """MANDATORY: private/loopback/metadata targets are treated per the
    PROJECT's policy — the registry's self-hosted entry (ownership
    doctrine). IPv4, IPv6 and hostname-resolved loopback all follow it;
    with the entry REMOVED, every one of them is refused fail-closed
    (no silent widening, IPv6 is no bypass)."""
    store = _FakeStore()
    reg = _write_registry(tmp_path / "with-self.json", True)
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS", reg)
    for t in ("http://127.0.0.1:8888/", "http://[::1]:8888/",
              "http://localhost:8888/", "http://169.254.169.254/",
              "http://10.1.2.3/", "http://[fd00::1]/"):
        res = api.launch_scan(store, t)
        assert "run_id" in res, (t, res)
        assert res.get("refused") is None
    _drain_scans()
    assert spies["scanner"].built == 6

    reg2 = _write_registry(tmp_path / "no-self.json", False)
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS", reg2)
    before = _SpyScanner.built
    for t in ("http://127.0.0.1:8888/", "http://[::1]:8888/",
              "http://localhost:8888/", "http://169.254.169.254/",
              "http://10.1.2.3/"):
        res = api.launch_scan(store, t)
        assert res.get("refused") is True, (t, res)
    assert _SpyScanner.built == before
    assert spies["fetches"]["count"] == 0


# ----------------------------------------------------------- (4) scoped grants
def test_authorized_target_scans_only_within_its_scope(spies,
                                                       signed_letter_registry):
    """MANDATORY: a correct authorization works — and ONLY within its
    scope. The dot-bounded host_suffix authorizes the apex host and real
    subdomains; a lookalike string-suffix and a public-suffix trick are
    both REFUSED with zero scan-side activity (no silent widening)."""
    store = _FakeStore()

    res = api.launch_scan(store, "https://allowed.example.com/")
    assert res.get("refused") is None and "run_id" in res
    res2 = api.launch_scan(store, "https://staging.allowed.example.com/")
    assert "run_id" in res2
    _drain_scans()
    assert _SpyScanner.built == 2
    assert len(store.saved) == 2

    before = _SpyScanner.built
    oast_before = spies["oast"].calls
    # lookalike string-suffix: must NOT inherit the entry (dot-bounded)
    res3 = api.launch_scan(store, "https://evilallowed.example.com/")
    assert res3.get("refused") is True
    # public-suffix trick: the entry does not authorize another registry
    res4 = api.launch_scan(store,
                           "https://allowed.example.com.attacker.test/")
    assert res4.get("refused") is True
    assert _SpyScanner.built == before          # zero new scanners
    assert spies["oast"].calls == oast_before   # zero new OAST channels
    assert spies["fetches"]["count"] == 0


# ------------------------------------------------------- (5) REST == CLI parity
def test_rest_and_cli_enforce_the_same_policy(spies, signed_letter_registry):
    """MANDATORY: REST and CLI enforce the SAME policy. The CLI gate
    (require_authorized) and the API gate both consult authorize()'s
    verdict; pinned here over the full decision matrix so neither path
    can drift from the other."""
    reg = os.environ["BURHAN_AUTHORIZED_TARGETS"]
    matrix = [
        ("http://127.0.0.1:8888/", True),            # ownership (self-hosted)
        ("http://[::1]:8888/", True),                # IPv6 loopback, same rule
        ("http://169.254.169.254/", True),           # metadata → private policy
        ("https://allowed.example.com/", True),      # signed_letter entry
        ("https://staging.allowed.example.com/", True),   # dot-bounded subdomain
        ("https://evilallowed.example.com/", False),     # lookalike suffix
        ("https://allowed.example.com.attacker.test/", False),  # suffix trick
        ("https://forbidden.example.com/", False),    # not in registry
        ("https://93.184.216.34/", False),            # public IPv4 literal
        ("https://[2606:2800:220:1:248:1893:25c8:1946]/", False),  # public IPv6
    ]
    for target, expected in matrix:
        ok_cli, reason_cli, _ = authorize(target, registry_path=reg)
        assert ok_cli == expected, (target, reason_cli)
        res_api = api.launch_scan(_FakeStore(), target)
        ok_api = res_api.get("refused") is None
        assert ok_api == ok_cli, (target, res_api)
    _drain_scans()
    # every authorized matrix entry built a scanner; every refused one
    # built none — REST and CLI verdicts are the same verdict.
    assert _SpyScanner.built == 5


# ------------------------------------------------------------ (6) fail-closed
def test_fail_closed_on_missing_or_corrupt_registry(spies, monkeypatch,
                                                     tmp_path):
    """MANDATORY: a missing or corrupt registry fails CLOSED — structured
    refusal, zero scan activity. The CLI gate exits 2 here; the API must
    refuse just as hard, without killing its worker thread."""
    store = _FakeStore()
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS",
                       str(tmp_path / "does-not-exist.json"))
    res = api.launch_scan(store, "http://127.0.0.1:8888/")
    assert res.get("refused") is True
    assert "run_id" not in res
    assert spies["scanner"].built == 0
    assert api._SCANS == {}
    assert store.saved == []

    bad = tmp_path / "corrupt.json"
    bad.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("BURHAN_AUTHORIZED_TARGETS", str(bad))
    res2 = api.launch_scan(store, "https://allowed.example.com/")
    assert res2.get("refused") is True
    assert spies["scanner"].built == 0
    assert spies["fetches"]["count"] == 0


# ------------------------------------------- (7) redirects cannot widen scope
def test_redirect_policy_pins_the_authorized_host_only(spies,
                                                       signed_letter_registry):
    """MANDATORY (defense in depth): a scan authorized for host A must
    not follow a redirect to host B. The scanner the API builds pins its
    scope rule to EXACTLY the authorized host with
    follow_cross_host=False (the engine refuses a cross-host Location —
    http_engine.py), and a redirect destination outside the authorized
    suffix fails the SAME gate. The registry grant is never widened by
    the scan that rides it."""
    from burhan.orchestrator import BurhanScanner, ScanConfig

    cfg = ScanConfig(allow_private=False, max_pages=25, timeout=1.0,
                     seed=None, strategy_path=None, oast=None)
    sc = BurhanScanner("https://allowed.example.com/", cfg)
    assert sc.scope.allowed_domains == ["allowed.example.com"]
    assert sc.scope.follow_cross_host is False
    assert sc.scope.allow_private is False

    reg = os.environ["BURHAN_AUTHORIZED_TARGETS"]
    ok, _, _ = authorize("https://allowed.example.com/", registry_path=reg)
    assert ok is True
    # the cross-host redirect DESTINATION fails the same gate:
    ok2, _, _ = authorize("https://redirect-escape.example.org/",
                           registry_path=reg)
    assert ok2 is False
