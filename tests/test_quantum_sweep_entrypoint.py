"""Round-12 close — the permanent detector self-test for the generalized
class-(d+) ENTRYPOINT_UNREACHABLE check.

Why a permanent test: the CLI-only class-(d) check reported ZERO holes while
the live dogfood run caught a real instance of the same bug class that the
static check could not see (the monitor scheduler never called
run_monitor_cycle). The generalized check exists BECAUSE of that miss — this
test makes sure the generalized check itself can never silently die the same
way: it feeds the detector a synthetic mini-tree containing the EXACT bug
shape (a module with a public function called only by tests, plus decoys that
must NOT be flagged) and asserts the verdict.

Decoys (each guards a real false-positive source fixed during calibration):
  - a non-entry script's `def main()` must NOT route its file (the "main"
    word-collision that hid the real bug in draft 1)
  - a from-imported class used via classmethod (Vault.init shape) IS routed
  - a private wrapper (_helper) propagates routing but is never flagged
  - a relative lazy import (from .mod import x) resolves
"""
from __future__ import annotations

import ast
import os
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.audit_quantum_sweep import entrypoint_wiring_report  # noqa: E402


def build_mini_tree(base: Path):
    (base / "burhan").mkdir()
    (base / "scripts").mkdir()
    (base / ".github/workflows").mkdir(parents=True)
    (base / "tests").mkdir()

    # the REAL bug shape: scheduler entry that imports the module but never
    # calls the alert-cycle function
    (base / "burhan/monitor.py").write_text(textwrap.dedent("""
        def load_config():
            return {}

        def run_monitor_cycle(store, target):
            return {"alerts": []}
        """), encoding="utf-8")
    (base / "scripts/run_due.py").write_text(textwrap.dedent("""
        from burhan.monitor import load_config

        def main():
            cfg = load_config()
            return cfg

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    # decoy 1: non-entry script with def main + private wrapper chain
    (base / "scripts/not_an_entry.py").write_text(textwrap.dedent("""
        from burhan.monitor import run_monitor_cycle

        def _helper():
            return run_monitor_cycle(None, "t")

        def main():
            return _helper()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    # decoy 2: from-imported class used via classmethod (Vault.init shape)
    (base / "burhan/vault.py").write_text(textwrap.dedent("""
        class Vault:
            @classmethod
            def init(cls, path):
                return cls()
        """), encoding="utf-8")
    (base / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.vault import Vault

        def main():
            v = Vault.init("p")
            return v

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    # decoy 3: relative lazy import inside a routed def
    (base / "burhan/other.py").write_text(textwrap.dedent("""
        def used_func():
            return 1
        """), encoding="utf-8")
    (base / "burhan/orch.py").write_text(textwrap.dedent("""
        def run():
            from .other import used_func
            return used_func()
        """), encoding="utf-8")
    # the workflows file names the two REAL entries only
    (base / ".github/workflows/ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n      - run: python3 scripts/run_due.py\n"
        "      - run: python3 -m burhan.cli\n", encoding="utf-8")
    # tests reference the bug-shape function (the flag condition)
    (base / "tests/test_monitor.py").write_text(
        "from burhan.monitor import run_monitor_cycle\n", encoding="utf-8")
    # decoy 1 counterweight: a tests reference to the decoy's main? none —
    # decoy functions are not test-referenced, so they are never candidates.


def list_py(base: Path):
    out = []
    for p in sorted(base.rglob("*.py")):
        out.append(str(p.relative_to(base)))
    return out


def test_entrypoint_detector_catches_the_real_bug_shape(tmp_path):
    build_mini_tree(tmp_path)
    import scripts.audit_quantum_sweep as aqs
    orig_root = aqs.ROOT
    aqs.ROOT = str(tmp_path)
    try:
        hits, info = entrypoint_wiring_report(list_py(tmp_path))
    finally:
        aqs.ROOT = orig_root
    flagged = {h.code for h in hits}
    # THE bug shape is caught
    assert "run_monitor_cycle" in flagged, (
        "detector missed the run_monitor_cycle shape — the exact round-12 "
        "dogfood catch; the generalized check has regressed")
    # decoys behave:
    assert "load_config" not in flagged          # routed by the entry
    assert "main" not in flagged                 # non-entry script main
    assert "Vault" not in flagged                # classmethod-use routes it
    assert "used_func" not in flagged            # relative lazy import routes
    assert "_helper" not in flagged              # private = never flagged
    assert "run" not in flagged                  # routed def, not test-ref'd


def test_entrypoint_detector_routes_http_handler_registration(tmp_path):
    """Round-23 (the PR-149 CI catch): the HTTP-handler registration shape.

    A routed def hands a handler CLASS to a framework as a VALUE —
    `ThreadingHTTPServer((host, port), ApiHandler)` — and the framework
    (not the code) invokes do_POST → launch_scan at request time. A
    call-graph-only routing model flagged exactly that shape on the real
    tree (ApiHandler + launch_scan in burhan/api.py, the two engine CI
    failures): no call edge exists from run_server to ApiHandler, and
    none from anywhere to launch_scan.

    RED (before the v1.2 edge): ApiHandler AND launch_scan flagged.
    BLUE (after): a VALUE reference (a bare Name load of a same-file def
    or a from-imported symbol) inside a ROUTED def routes the referenced
    def — handler/callback registration IS scheduling surface.

    Sharpness stays: dead_function is test-referenced but referenced
    NOWHERE in production (not as a call, not as a value) — it must
    STILL be flagged, and the round-12 bug shape must still be caught.
    """
    build_mini_tree(tmp_path)
    # the real CI-failure shape, miniaturized: cli (entry) → run_server →
    # HTTPServer(..., ApiHandler) [VALUE registration] → do_POST → launch_scan
    (tmp_path / "burhan/webapi.py").write_text(textwrap.dedent("""
        def launch_scan(store, target):
            return {}

        class ApiHandler:
            def do_POST(self):
                return launch_scan(None, "t")

        def run_server(host, port):
            from http.server import ThreadingHTTPServer
            srv = ThreadingHTTPServer((host, port), ApiHandler)
            return srv

        def dead_function():
            return None
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.webapi import run_server

        def main():
            return run_server("127.0.0.1", 8022)

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    # tests reference all three names — the flag condition is identical
    # for routed-vs-value-wired-vs-dead, so the verdicts below are ONLY
    # about the routing model, never about test referencing.
    (tmp_path / "tests/test_webapi.py").write_text(
        "from burhan.webapi import ApiHandler, launch_scan, dead_function\n",
        encoding="utf-8")
    import scripts.audit_quantum_sweep as aqs
    orig_root = aqs.ROOT
    aqs.ROOT = str(tmp_path)
    try:
        hits, info = entrypoint_wiring_report(list_py(tmp_path))
    finally:
        aqs.ROOT = orig_root
    flagged = {h.code for h in hits}
    # the round-12 bug shape is still caught (detector never weakens)
    assert "run_monitor_cycle" in flagged
    # the HTTP registration shape is now routed (the CI failure is fixed)
    assert "ApiHandler" not in flagged, (
        "handler-class VALUE registration is unrouted — the exact "
        "PR-149 engine CI failure (ThreadingHTTPServer((host, port), "
        "ApiHandler) has no call edge)")
    assert "launch_scan" not in flagged, (
        "a method of a value-registered handler class must inherit the "
        "class's routing (do_POST → launch_scan)")
    # sharpness: test-referenced but production-unreferenced stays flagged
    assert "dead_function" in flagged, (
        "value-reference routing over-routed: a def referenced NOWHERE "
        "in production must stay flagged")


# ---------------------------------------------------------------------------
# Round-24 (PR-149 follow-up): the _refs_of over-breadth tests. The v1.2
# VALUE-reference edge routed ANY name that TEXTUALLY appeared in a routed
# def — local variables, attributes of unrelated objects, aliases of
# external modules. Each test below pins one PROVABLE-reference rule:
# registration of a def as a VALUE is scheduling surface, but a name that
# merely COLLIDES (variable / attribute of an object / imported module
# alias) proves nothing about a same-file function.
# ---------------------------------------------------------------------------


def _flagged_in(tmp_path):
    """Run the detector over a mini tree and return (flagged, info)."""
    import scripts.audit_quantum_sweep as aqs
    orig_root = aqs.ROOT
    aqs.ROOT = str(tmp_path)
    try:
        hits, info = entrypoint_wiring_report(list_py(tmp_path))
    finally:
        aqs.ROOT = orig_root
    return {h.code for h in hits}, info


def test_attribute_name_collision_does_not_route_same_file_def(tmp_path):
    """C — `client.close()` never routes an unrelated `def close()`.

    An attribute access on an ordinary OBJECT (a base name not resolvable
    to an imported module/class) is a reference to THAT OBJECT's member —
    it proves nothing about a same-file function that happens to carry
    the member's name.
    """
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/clientapi.py").write_text(textwrap.dedent("""
        def close():
            return "closed"

        def build_client():
            return None

        def run_client():
            client = build_client()
            client.close()
            return client
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.clientapi import run_client

        def main():
            return run_client()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_clientapi.py").write_text(
        "from burhan.clientapi import close\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged   # the round-12 shape stays caught
    assert "close" in flagged, (
        "client.close() routed an unrelated same-file def close() — an "
        "attribute of an ordinary object is not a reference to a local "
        "function that shares the attribute's name")


def test_local_variable_shadowing_does_not_route_same_name_def(tmp_path):
    """D — a VARIABLE carrying a function's name is not a use of the
    function. `ApiHandler = build_handler()` binds a local variable; the
    later load `handlers = [ApiHandler]` reads the VARIABLE, never the
    same-file def that carries the same name."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/shadowapi.py").write_text(textwrap.dedent("""
        def ApiHandler():
            return None

        def build_handler():
            return None

        def run_shadow():
            ApiHandler = build_handler()
            handlers = [ApiHandler]
            return handlers
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.shadowapi import run_shadow

        def main():
            return run_shadow()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_shadowapi.py").write_text(
        "from burhan.shadowapi import ApiHandler\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "ApiHandler" in flagged, (
        "a local VARIABLE named ApiHandler routed the same-file def — a "
        "variable name alone proves nothing about the function")


def test_def_level_module_import_shadows_same_name_def(tmp_path):
    """G (imported module names) — `import json as json_mod` INSIDE a def
    binds a local module alias; json_mod.loads() refers to the MODULE,
    never a same-file `def json_mod()` that happens to share the alias."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/moduse.py").write_text(textwrap.dedent("""
        def json_mod():
            return None

        def run_moduse():
            import json as json_mod
            return json_mod.loads("{}")
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.moduse import run_moduse

        def main():
            return run_moduse()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_moduse.py").write_text(
        "from burhan.moduse import json_mod\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "json_mod" in flagged, (
        "a def-level import alias routed the same-file def carrying the "
        "alias's name — the alias names an imported module, not the def")


def test_explicit_callback_value_registration_routes_the_registered_def(tmp_path):
    """B — explicit VALUE registration inside a routed production def
    routes the registered def; a sibling registered NOWHERE stays flagged
    (no blanket routing from file- or symbol-level name matches)."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/cbmod.py").write_text(textwrap.dedent("""
        def on_event():
            return 1

        def ignored_callback():
            return 2
        """), encoding="utf-8")
    (tmp_path / "burhan/cbwire.py").write_text(textwrap.dedent("""
        from burhan.cbmod import on_event

        def run_dispatcher():
            handlers = [on_event]
            return handlers
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.cbwire import run_dispatcher

        def main():
            return run_dispatcher()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_cbmod.py").write_text(
        "from burhan.cbmod import on_event, ignored_callback\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "on_event" not in flagged, (
        "explicit VALUE registration (handlers = [on_event]) inside a "
        "routed def must route the registered def")
    assert "ignored_callback" in flagged, (
        "a def registered nowhere must stay flagged even though a "
        "sibling IS registered — registration is per-reference, never "
        "blanket")


def test_module_level_handler_table_routes_the_registered_defs(tmp_path):
    """B (module scope) — a module-level handler TABLE in an ENTRY script
    (`HANDLERS = [on_event]`) is explicit registration surface: a bare
    Name load at module level of the entry file routes the referenced
    def; the unregistered sibling stays flagged."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/cbmod.py").write_text(textwrap.dedent("""
        def on_event():
            return 1

        def ignored_callback():
            return 2
        """), encoding="utf-8")
    (tmp_path / "scripts/run_due.py").write_text(textwrap.dedent("""
        from burhan.cbmod import on_event

        HANDLERS = [on_event]

        def main():
            return HANDLERS

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_cbmod.py").write_text(
        "from burhan.cbmod import on_event, ignored_callback\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "on_event" not in flagged, (
        "a module-level handler table in an entry script must route the "
        "registered def")
    assert "ignored_callback" in flagged


def test_import_alias_routes_the_original_def_not_a_same_named_def_elsewhere(tmp_path):
    """E — `from module import handler as registered_handler` with a real
    registration routes THE ORIGINAL def in the exporting module; a
    same-named def in a DIFFERENT file stays flagged (cross-file name
    collisions never route)."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/realmod.py").write_text(textwrap.dedent("""
        def handler():
            return "real"
        """), encoding="utf-8")
    (tmp_path / "burhan/shadowmod.py").write_text(textwrap.dedent("""
        def registered_handler():
            return "shadow"
        """), encoding="utf-8")
    (tmp_path / "burhan/aliaswire.py").write_text(textwrap.dedent("""
        from burhan.realmod import handler as registered_handler

        def run_alias_dispatch():
            handlers = [registered_handler]
            return handlers
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.aliaswire import run_alias_dispatch

        def main():
            return run_alias_dispatch()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_aliaswire.py").write_text(
        "from burhan.realmod import handler\n"
        "from burhan.shadowmod import registered_handler\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "handler" not in flagged, (
        "the aliased registration must route the ORIGINAL def "
        "(burhan/realmod.handler), not a same-named def elsewhere")
    assert "registered_handler" in flagged, (
        "a def in ANOTHER file whose name equals the alias must stay "
        "flagged — cross-file name collisions never route")


def test_shadowed_def_by_later_import_stays_flagged(tmp_path):
    """E (binding order) — module-level LAST binding wins. A same-file
    `def registered_handler()` followed by `from realmod2 import handler
    as registered_handler` leaves the DEF shadowed: every later load of
    registered_handler is the IMPORT, so the def is production-unreferenced
    and must stay flagged — and the original def must be the one routed."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/realmod2.py").write_text(textwrap.dedent("""
        def handler():
            return "real"
        """), encoding="utf-8")
    (tmp_path / "burhan/shadowwire.py").write_text(textwrap.dedent("""
        def registered_handler():
            return "shadow"

        from burhan.realmod2 import handler as registered_handler

        def run_shadow_dispatch():
            handlers = [registered_handler]
            return handlers
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.shadowwire import run_shadow_dispatch

        def main():
            return run_shadow_dispatch()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_shadowwire.py").write_text(
        "from burhan.realmod2 import handler\n"
        "from burhan.shadowwire import registered_handler\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "registered_handler" in flagged, (
        "the same-file def was shadowed by a LATER from-import (module "
        "level, last binding wins) — it is production-unreferenced and "
        "must stay flagged")
    assert "handler" not in flagged, (
        "the registration load resolves to the LAST binding — the from-"
        "import — and must route the ORIGINAL def")


def test_comments_and_strings_are_not_programmatic_references(tmp_path):
    """G — references inside COMMENTS or STRING LITERALS are not code.
    An AST-based detector never sees them; this pin guards against any
    future text/regex regression in the reference model."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/docapi.py").write_text(textwrap.dedent("""
        def mentioned_only_in_prose():
            return 1

        def run_docs():
            # register(mentioned_only_in_prose) — a comment, not code
            s = "handlers: [mentioned_only_in_prose, ApiHandler]"
            return s
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.docapi import run_docs

        def main():
            return run_docs()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_docapi.py").write_text(
        "from burhan.docapi import mentioned_only_in_prose\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "mentioned_only_in_prose" in flagged, (
        "a name that appears only in a comment and a string literal is "
        "not a programmatic reference — the def stays unreachable")


def test_entrypoint_detector_clean_on_wired_tree(tmp_path):
    """BLUE side: wire the scheduler to call the cycle -> zero flags."""
    build_mini_tree(tmp_path)
    (tmp_path / "scripts/run_due.py").write_text(textwrap.dedent("""
        from burhan.monitor import load_config, run_monitor_cycle

        def main():
            cfg = load_config()
            run_monitor_cycle(None, "t")
            return cfg

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    import scripts.audit_quantum_sweep as aqs
    orig_root = aqs.ROOT
    aqs.ROOT = str(tmp_path)
    try:
        hits, info = entrypoint_wiring_report(list_py(tmp_path))
    finally:
        aqs.ROOT = orig_root
    flagged = {h.code for h in hits}
    assert "run_monitor_cycle" not in flagged, (
        "detector flags the WIRED shape — false positive on the fixed pattern")
