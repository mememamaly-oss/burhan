"""D6/D7 (2026-12-03) — license-metadata + Dependabot configuration gate.

D6 — LICENSE METADATA CONSISTENCY: the authoritative license of this
repository is the LICENSE file (PolyForm Shield License 1.0.0 — the legal
text, effective 2026-10-31). On 2026-12-03 the metadata conflicted with
it: pyproject.toml said "MIT" while LICENSE and package.json said
PolyForm Shield 1.0.0. Metadata that misrepresents the legal terms under
which the code is distributed is a defect; this gate makes any recurrence
red CI. The legal LICENSE file itself is OUT OF SCOPE here — changing it
is an owner decision, not a metadata fix.

D7 — DEPENDABOT COVERAGE: .github/dependabot.yml must (a) parse as valid
YAML, and (b) cover every actively used package ecosystem — pip
(requirements*.txt), npm (package.json + bun.lock) and github-actions
(.github/workflows — added 2026-12-03; before that, action updates were
not monitored at all). A silently broken or silently narrowed config
would silently stop updating the supply chain; this gate keeps the
coverage contract explicit.
"""
from __future__ import annotations

import json
import os
import tomllib

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The single source of truth: the LEGAL file. Everything else must agree.
EXPECTED_SPDX = "PolyForm-Shield-1.0.0"
EXPECTED_LEGAL_NAME = "PolyForm Shield License 1.0.0"
# PEP 639 / setuptools>=77 validates `license` as an SPDX EXPRESSION, and the
# SPDX license list does NOT carry PolyForm Shield (spdx.org/licenses 404s for
# the identifier — verified live 2026-12-03). The correct expression form for
# a license outside the SPDX list is the LicenseRef- prefix, so pyproject.toml
# carries the reference form while package.json carries the bare name (npm
# does not validate SPDX). Both name the SAME legal file.
EXPECTED_PYPROJECT = "LicenseRef-PolyForm-Shield-1.0.0"


def _license_text() -> str:
    with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as f:
        return f.read()


def _pyproject() -> dict:
    with open(os.path.join(ROOT, "pyproject.toml"), "rb") as f:
        return tomllib.load(f)


def _package_json() -> dict:
    with open(os.path.join(ROOT, "package.json"), encoding="utf-8") as f:
        return json.load(f)


def _dependabot() -> dict:
    with open(os.path.join(ROOT, ".github", "dependabot.yml"),
              encoding="utf-8") as f:
        return yaml.safe_load(f)


# ---------------------------------------------------------------------- D6
def test_license_file_is_the_authoritative_polyform_shield():
    """The legal file governs — if the OWNER ever changes the license,
    this test is the place that must be updated WITH their decision (and
    the metadata fields below must follow it, never lead it)."""
    text = _license_text()
    assert EXPECTED_LEGAL_NAME in text, (
        "LICENSE no longer states PolyForm Shield License 1.0.0 — if the "
        "owner changed the license deliberately, update this gate in the "
        "same change; a legal/metadata split is exactly what this test "
        "exists to catch")


def test_pyproject_license_metadata_matches_the_license_file():
    meta = _pyproject()["project"]
    # the LicenseRef- form (PEP 639) — see EXPECTED_PYPROJECT: the SPDX list
    # does not carry PolyForm Shield, and the bare identifier is REJECTED by
    # setuptools>=77's SPDX validation (verified live: the package build
    # fails with a configuration error on `project.license`).
    assert meta.get("license") == EXPECTED_PYPROJECT, (
        "pyproject.toml license metadata drifted from the LICENSE file "
        "(legal=%r, metadata=%r)" % (EXPECTED_LEGAL_NAME,
                                     meta.get("license")))
    assert meta.get("license-files") == ["LICENSE"]


def test_package_json_license_metadata_matches_the_license_file():
    assert _package_json().get("license") == EXPECTED_SPDX, (
        "package.json license metadata drifted from the LICENSE file "
        "(legal=%r, metadata=%r)"
        % (EXPECTED_LEGAL_NAME, _package_json().get("license")))


# ---------------------------------------------------------------------- D7
def test_dependabot_config_parses_as_valid_yaml():
    cfg = _dependabot()
    assert isinstance(cfg, dict)
    assert cfg.get("version") == 2
    assert isinstance(cfg.get("updates"), list) and cfg["updates"]


@pytest.mark.parametrize("ecosystem", ["pip", "npm", "github-actions"])
def test_dependabot_covers_every_active_ecosystem(ecosystem):
    cfg = _dependabot()
    entries = [u for u in cfg["updates"]
               if u.get("package-ecosystem") == ecosystem]
    assert len(entries) >= 1, (
        "Dependabot no longer monitors the %r ecosystem — coverage must "
        "include pip, npm and github-actions (D7, 2026-12-03)" % ecosystem)
    for entry in entries:
        assert entry.get("directory") == "/"
        sched = entry.get("schedule") or {}
        assert sched.get("interval") in ("daily", "weekly", "monthly")
