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


# ---------------------------------------------------------------------------
# Round-25 (PR-149 follow-up): the scope-isolation tests. The round-24 fix
# collected a def's imports and value references with ast.walk(), which
# enters NESTED def/class bodies — an import, parameter, or local inside a
# nested function leaked into the outer function's binding resolution (the
# governing example: `from burhan.other import handler` inside nested must
# never change what `handlers = [handler]` means in production_entry).
# Each test pins one rule of Python's own scoping:
#   - a nested def/class body is a SEPARATE scope (imports/params/locals
#     bind there, never in the enclosing def);
#   - if/try/for/while/with bodies create NO scope (followed);
#   - the nested def/class NAME binds in the enclosing scope;
#   - the nested def's decorators/defaults (and the nested class's bases)
#     evaluate in the ENCLOSING scope (they are the outer def's references).
# ---------------------------------------------------------------------------


def test_nested_def_import_does_not_rebind_outer_scope_name(tmp_path):
    """Round-25 RED — the governing example, verbatim shape.

    An import inside a nested def binds ONLY inside that def. The outer
    def's `handlers = [handler]` still refers to the module-level def
    handler — the nested import must never redirect that value reference.
    (At head ebb4b06 the leaked def-level import table made the outer
    load route burhan/legacy.handler instead, leaving the module-level
    def handler unrouted -> falsely flagged.)
    """
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/legacy.py").write_text(textwrap.dedent("""
        def handler():
            return "legacy"
        """), encoding="utf-8")
    (tmp_path / "burhan/dispatch.py").write_text(textwrap.dedent("""
        def handler():
            return "module handler"

        def production_entry():
            def nested():
                from burhan.legacy import handler
                return handler
            handlers = [handler]
            return handlers
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.dispatch import production_entry

        def main():
            return production_entry()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_dispatch.py").write_text(
        "from burhan.dispatch import handler\n", encoding="utf-8")
    flagged, info = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    # per-(file, name) assertion: TWO defs carry the name `handler`
    # (dispatch.py's module-level def and legacy.py's imported one) — a
    # bare name-set cannot distinguish them. The pairs pin which FILE's
    # binding the outer load truly resolves to.
    pairs = {(e["file"], e["name"]) for e in info["flagged"]}
    assert ("burhan/dispatch.py", "handler") not in pairs, (
        "an import inside a NESTED def leaked into the outer def's "
        "binding resolution: `handlers = [handler]` must still refer to "
        "the module-level def handler, never to the nested scope's "
        "import")
    assert ("burhan/legacy.py", "handler") in pairs, (
        "the leaked nested import wrongly routed legacy.handler too — "
        "with the leak closed, the imported symbol is referenced by "
        "nothing in production and must stay flagged")


def test_nested_def_external_import_does_not_shadow_outer_binding(tmp_path):
    """Round-25 RED — an EXTERNAL import inside a nested def binds only
    there. At head the leaked external binding marked the name 'bound'
    for the OUTER def too, so the outer value load read a local that
    does not exist in its scope — the module-level def stayed flagged."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/extfmt.py").write_text(textwrap.dedent("""
        def formatter():
            return "module formatter"

        def run_external_case():
            def inner():
                from some.external.pkg import formatter
                return formatter
            table = [formatter]
            return table
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.extfmt import run_external_case

        def main():
            return run_external_case()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_extfmt.py").write_text(
        "from burhan.extfmt import formatter\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "formatter" not in flagged, (
        "an EXTERNAL import inside a nested def made the name look "
        "locally bound in the outer def: the outer `table = [formatter]` "
        "must still read the module-level def")


def test_import_only_inside_unused_nested_def_does_not_route_imported_function(tmp_path):
    """Round-25 RED — an import visible only inside an UNUSED nested def
    proves nothing about the imported function's reachability. The outer
    def never invokes nor registers the nested def, so the nested body's
    reference is not the outer def's reference — the imported function
    must stay flagged (unproven connection), never silently routed."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/supplier.py").write_text(textwrap.dedent("""
        def supplied_tool():
            return 1
        """), encoding="utf-8")
    (tmp_path / "burhan/hostmod.py").write_text(textwrap.dedent("""
        def run_host():
            def dormant():
                from burhan.supplier import supplied_tool
                return supplied_tool
            inventory = ["ready"]
            return inventory
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.hostmod import run_host

        def main():
            return run_host()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_hostmod.py").write_text(
        "from burhan.supplier import supplied_tool\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "supplied_tool" in flagged, (
        "a reference that exists only inside an unused nested def was "
        "attributed to the outer def and routed the imported function — "
        "an unproven connection must stay flagged")


def test_nested_parameter_and_local_do_not_shadow_outer_scope(tmp_path):
    """Round-25 RED — a parameter or a local assignment inside a NESTED
    def shadows the name only inside that nested def. The outer def's
    value load still reads the module-level binding — a nested def's
    parameters and locals are not the outer def's locals."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/queuemod.py").write_text(textwrap.dedent("""
        def enqueue():
            return "module enqueue"

        def run_queue():
            def worker(enqueue):
                return enqueue
            def setter():
                enqueue = "local value"
                return enqueue
            jobs = [enqueue]
            return jobs
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.queuemod import run_queue

        def main():
            return run_queue()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_queuemod.py").write_text(
        "from burhan.queuemod import enqueue\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "enqueue" not in flagged, (
        "a nested def's parameter/local named enqueue was treated as a "
        "local of the OUTER def: `jobs = [enqueue]` must still refer to "
        "the module-level def enqueue")


def test_nested_def_same_name_is_a_local_binding_of_the_outer_scope(tmp_path):
    """Round-25 pin — a nested def carrying the SAME NAME as a
    module-level function is a LOCAL binding of the outer def. The outer
    `plans = [executor]` refers to the NESTED def, never the module-level
    one — the module-level def must STAY flagged (no production path to
    it was ever proven; under-routing is the conservative direction)."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/dupnames.py").write_text(textwrap.dedent("""
        def executor():
            return "module executor"

        def run_dup():
            def executor():
                return "nested executor"
            plans = [executor]
            return plans
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.dupnames import run_dup

        def main():
            return run_dup()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_dupnames.py").write_text(
        "from burhan.dupnames import executor\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "executor" in flagged, (
        "the outer `plans = [executor]` reads the NESTED def (a local "
        "binding of the outer scope) — it is not a production reference "
        "to the module-level def of the same name")


def test_own_scope_imports_in_if_try_and_loops_stay_discoverable(tmp_path):
    """Round-25 pin — if / try / for / with bodies create NO new scope:
    a lazy import inside them belongs to the enclosing def and must stay
    discoverable (scope isolation must only separate def/class bodies,
    never the def's own conditional blocks)."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/lazyload.py").write_text(textwrap.dedent("""
        def conditional_tool():
            return 1

        def retry_tool():
            return 2

        def loop_tool():
            return 3
        """), encoding="utf-8")
    (tmp_path / "burhan/runnermod.py").write_text(textwrap.dedent("""
        def run_guarded():
            result = None
            try:
                from burhan.lazyload import retry_tool
                result = retry_tool()
            except ImportError:
                result = None
            if result is None:
                from burhan.lazyload import conditional_tool
                result = conditional_tool()
            for _ in range(1):
                from burhan.lazyload import loop_tool
                result = loop_tool()
            return result
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.runnermod import run_guarded

        def main():
            return run_guarded()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_runnermod.py").write_text(
        "from burhan.lazyload import conditional_tool, retry_tool, "
        "loop_tool\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    for tool in ("conditional_tool", "retry_tool", "loop_tool"):
        assert tool not in flagged, (
            f"an own-scope lazy import inside if/try/for ({tool}) stopped "
            "resolving — if/try/loop bodies create no scope and must "
            "stay discoverable")


def test_nested_def_decorators_defaults_and_bases_evaluate_in_outer_scope(tmp_path):
    """Round-25 pin — a nested def's decorators and default values, and
    a nested class's bases, are evaluated in the ENCLOSING def's scope:
    they are value references OF the outer def (a handler registered as
    a decorator/default/base is scheduling surface), never part of the
    nested body's private scope."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/hookmod.py").write_text(textwrap.dedent("""
        def hook():
            return "module hook"

        def base_hook():
            return "module base hook"

        def run_hooks():
            @hook
            def inner(cb=hook):
                return cb
            class Inner(base_hook):
                pass
            return inner, Inner
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.hookmod import run_hooks

        def main():
            return run_hooks()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_hookmod.py").write_text(
        "from burhan.hookmod import hook, base_hook\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "hook" not in flagged, (
        "a nested def's DECORATOR (and default value) evaluates in the "
        "outer def's scope — @hook is a value reference of run_hooks "
        "and must route hook")
    assert "base_hook" not in flagged, (
        "a nested class's BASE evaluates in the outer def's scope — the "
        "base reference must route base_hook")


# ---------------------------------------------------------------------------
# Round-26 (PR-149 follow-up, the CALL-side scope isolation): the
# independent audit found two remaining leak paths after round-25 closed
# the reference/import side:
#   - _calls_of() collected a def's calls with ast.walk(), which enters
#     NESTED def bodies — a call inside a never-invoked nested function
#     leaked into the enclosing def's call set and silently wired the
#     callee (a dormant nested `cleanup_helper()` made the analyzer
#     believe `def cleanup_helper` is production-wired, hiding it from
#     the sweep's report);
#   - attr_calls was collected FILE-GLOBALLY (ast.walk(tree)) and then
#     consulted for EVERY routed def of the file — an attr call made in
#     an UNROUTED def or a DORMANT nested def wired cross-file targets
#     as if a DIFFERENT, connected function had made it.
# Each test pins one rule (fixture names are UNIQUE synthetic names:
# test-file words feed the sweep's test_words, so a fixture must never
# collide with a real engine def name — an unrouted real def would
# become flag-eligible through the fixture alone):
#   - a dormant nested def (never called, never loaded as a value in
#     the enclosing surface) contributes NOTHING — bare and attr calls;
#   - a USED nested def is real execution: CALLED (`nested()`) or loaded
#     as a VALUE (an executor job / a signal handler / a callback-table
#     entry) — its body IS the enclosing def's execution surface (the
#     real repo shapes: a concurrency battery's per-range helper handed
#     to an executor; a SIGINT monitor thread handed to Thread(target=));
#   - own-scope calls inside if/try/for stay discoverable (no scope
#     boundary), bare AND attr shapes;
#   - a module-scope attr call of an ENTRY file stays routed.
# ---------------------------------------------------------------------------


def test_dormant_nested_def_call_does_not_route_the_callee(tmp_path):
    """Round-26 RED — the audit's governing example, verbatim shape.

    `dormant_function` is never invoked and never loaded as a value in
    production_entry's execution surface, so the `cleanup_helper()`
    call inside it NEVER RUNS — it must not wire `def cleanup_helper`.
    At the merged head (dac6aa9) ast.walk() entered the nested body,
    leaked the call into production_entry's call set, and silently hid
    the unreachable function from the sweep's report."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/callleak.py").write_text(textwrap.dedent("""
        def cleanup_helper():
            return "clean"

        def production_entry():
            def dormant_function():
                return cleanup_helper()
            return "ready"
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.callleak import production_entry

        def main():
            return production_entry()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_callleak.py").write_text(
        "from burhan.callleak import cleanup_helper\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "cleanup_helper" in flagged, (
        "a call inside a NEVER-INVOKED nested def leaked into the outer "
        "def's call set and wired the callee — a dormant body's calls "
        "are not the enclosing def's execution")


def test_dormant_nested_and_sibling_attr_calls_bind_to_their_own_def(tmp_path):
    """Round-26 RED — the file-global attr_calls leak.

    attr calls were collected with ast.walk(tree) into ONE file-global
    set and then consulted for EVERY routed def of the file: an attr
    call made inside a DORMANT nested def (or an unrouted sibling def)
    wired its cross-file target as if a CONNECTED function had made it.
    attr calls must bind to the def that contains them."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/targetmod.py").write_text(textwrap.dedent("""
        def tool_fn():
            return 1

        def helper_fn():
            return 2
        """), encoding="utf-8")
    (tmp_path / "burhan/attrleak.py").write_text(textwrap.dedent("""
        import burhan.targetmod as targetmod

        def routed_entry():
            return "ready"

        def dormant_attr_caller():
            def dormant_nested():
                return targetmod.tool_fn()
            return "dormant"

        def idle_sibling():
            return targetmod.helper_fn()
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.attrleak import routed_entry

        def main():
            return routed_entry()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_attrleak.py").write_text(
        "from burhan.targetmod import tool_fn, helper_fn\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "tool_fn" in flagged, (
        "an attr call inside a DORMANT nested def leaked through the "
        "file-global attr_calls set and wired targetmod.tool_fn — attr "
        "calls must bind to the def that contains them")
    assert "helper_fn" in flagged, (
        "an attr call inside an UNROUTED sibling def leaked through "
        "the file-global attr_calls set — a connected function must "
        "never inherit another def's attr calls")


def test_invoked_nested_def_body_is_execution_surface(tmp_path):
    """Round-26 pin — a nested def the enclosing def CALLS is real
    execution: its body's calls ARE the enclosing def's call surface.
    (The real repo shape: a concurrency battery's nested per-range
    helper is invoked by its enclosing def, and the per-range body's
    single-send call is that single-send's only wiring.)"""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/nestedlive.py").write_text(textwrap.dedent("""
        def send_one():
            return 1

        def send_concurrent():
            def _run_range(i):
                return send_one()
            return _run_range(0)
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.nestedlive import send_concurrent

        def main():
            return send_concurrent()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_nestedlive.py").write_text(
        "from burhan.nestedlive import send_one\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "send_one" not in flagged, (
        "an INVOKED nested def's body is the enclosing def's execution "
        "surface — scope isolation must separate DORMANT nested bodies, "
        "never the calls of a nested def that actually runs")


def test_value_loaded_nested_def_body_is_execution_surface(tmp_path):
    """Round-26 pin — a nested def handed OUT as a VALUE (an executor
    job, a signal handler, a callback-table entry) is dispatched by the
    framework at runtime: its body is real execution surface of the
    enclosing def. (The real repo shapes: a concurrency battery submits
    its per-range helper to an executor; the browser module hands its
    SIGINT monitor to Thread(target=...) so the driver sweep keeps
    running.)"""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/valuelive.py").write_text(textwrap.dedent("""
        def stop_all_machines():
            return []

        def arm_monitor():
            def _monitor(signum, frame):
                return stop_all_machines()
            handlers = [_monitor]
            return handlers
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.valuelive import arm_monitor

        def main():
            return arm_monitor()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_valuelive.py").write_text(
        "from burhan.valuelive import stop_all_machines\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "stop_all_machines" not in flagged, (
        "a VALUE-loaded nested def (handed to a runtime dispatcher) is "
        "real execution — loading the nested name in the enclosing "
        "surface must keep its body's calls wired")


def test_module_scope_attr_call_in_entry_stays_routed(tmp_path):
    """Round-26 pin — a module-scope attr CALL in an ENTRY script
    (executes at import: REGISTRY = targetmod.tool_fn()) keeps routing
    the target. Removing the file-global attr_calls set must never
    lose a module-scope edge of an entry file."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/entryattr.py").write_text(textwrap.dedent("""
        def tool_fn():
            return 1
        """), encoding="utf-8")
    (tmp_path / "scripts/run_due.py").write_text(textwrap.dedent("""
        import burhan.entryattr as entryattr

        REGISTRY = entryattr.tool_fn()

        def main():
            return REGISTRY

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_entryattr.py").write_text(
        "from burhan.entryattr import tool_fn\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "tool_fn" not in flagged, (
        "a module-scope attr call of an ENTRY script executes at import "
        "and must keep routing its target")


def test_own_scope_calls_inside_if_try_and_loops_stay_discoverable(tmp_path):
    """Round-26 pin — if / try / for / while bodies create NO scope
    boundary: a call inside them belongs to the enclosing def's
    execution surface and must stay discoverable (scope isolation must
    separate def/class bodies only, never the def's own conditional
    blocks) — the call-side twin of the round-25 import pin."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/condcalls.py").write_text(textwrap.dedent("""
        def cond_tool_a():
            return 1

        def cond_tool_b():
            return 2

        def cond_tool_c():
            return 3

        def run_conditional_calls():
            result = None
            try:
                result = cond_tool_a()
            except Exception:
                result = None
            if result is None:
                result = cond_tool_b()
            for _ in range(1):
                result = cond_tool_c()
            return result
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.condcalls import run_conditional_calls

        def main():
            return run_conditional_calls()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_condcalls.py").write_text(
        "from burhan.condcalls import cond_tool_a, cond_tool_b, "
        "cond_tool_c\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    for tool in ("cond_tool_a", "cond_tool_b", "cond_tool_c"):
        assert tool not in flagged, (
            f"an own-scope call inside if/try/for ({tool}) stopped "
            "resolving — conditional blocks create no scope boundary and "
            "must stay discoverable")


def test_own_scope_attr_calls_inside_if_try_stay_discoverable(tmp_path):
    """Round-26 pin — the attr-call twin: an alias attr call inside
    if/try bodies of a ROUTED def is that def's own execution surface
    and must keep routing the aliased target (per-def attr binding
    must follow the def's own conditional blocks, never lose them)."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/condtarget.py").write_text(textwrap.dedent("""
        def cond_tool_x():
            return 1

        def cond_tool_y():
            return 2
        """), encoding="utf-8")
    (tmp_path / "burhan/condattr.py").write_text(textwrap.dedent("""
        import burhan.condtarget as condtarget

        def run_conditional_attr():
            result = None
            try:
                result = condtarget.cond_tool_x()
            except Exception:
                result = None
            if result is None:
                result = condtarget.cond_tool_y()
            return result
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.condattr import run_conditional_attr

        def main():
            return run_conditional_attr()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_condattr.py").write_text(
        "from burhan.condtarget import cond_tool_x, cond_tool_y\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    for tool in ("cond_tool_x", "cond_tool_y"):
        assert tool not in flagged, (
            f"an own-scope attr call inside if/try ({tool}) of a routed "
            "def stopped routing the aliased target — conditional "
            "blocks create no scope boundary")


# ---------------------------------------------------------------------------
# Round-27 (the independent audit of the round-26 fix): three remaining
# precision defects, each pinned by its own test —
#   (a) REDEFINITION: the r26 liveness rule was NAME-based — any load/call
#       of a nested def's NAME anywhere in the surface marked it used. A
#       nested def REBOUND to a non-def before the call
#       (`callback = lambda: None; callback()`) never executes — the
#       runtime runs the lambda — yet its body leaked into the wiring;
#   (b) CLASS MERGE: the r26 class-merge extension merged EVERY method's
#       calls (public AND private). A private method NO live method ever
#       reaches (`self._x()` / `cls._x()` / `ClassName._x()`) is DEAD
#       surface — its callees must not look production-wired through the
#       class (a dead private method hid a genuinely unwired function
#       from the report);
#   (c) IMPORT RESOLUTION: `from burhan import impact as impact_mod`
#       (a from-imported SUBMODULE of a repo package) never resolved —
#       the from-import logic only resolved module-as-FILE, so
#       `impact_mod.execute_impact_probes()` wired nothing and a
#       genuinely wired public function looked unreachable;
#   plus the r26 gap this audit found while reading: a USED nested def's
#   body closes over its SIBLINGS (`a()` is live, a's body calls `b()`)
#   — the r26 used-set scanned only the DIRECT stream, so b's body never
#   joined and b's callees were falsely flagged.
# ---------------------------------------------------------------------------


def test_shadowed_nested_def_name_does_not_route_the_callee(tmp_path):
    """Round-27 RED — the redefinition catch (a), verbatim shape.

    `callback` is REBOUND to a lambda BEFORE the call, so the call
    executes the LAMBDA — the nested def's body never runs, and its
    `important_helper()` call must not wire `def important_helper`. The
    r26 name-based liveness saw the `callback` NAME in the surface and
    wired the def anyway."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/shadowleak.py").write_text(textwrap.dedent("""
        def important_helper():
            return 1

        def process():
            def callback():
                return important_helper()
            callback = lambda: None
            callback()
            return "done"
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.shadowleak import process

        def main():
            return process()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_shadowleak.py").write_text(
        "from burhan.shadowleak import important_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "important_helper" in flagged, (
        "a nested def REBOUND to a lambda before the call never executes "
        "— its body's calls must not wire the callee (the r26 name-based "
        "liveness rule wired it)")


def test_nested_def_used_before_shadowing_stays_live(tmp_path):
    """Round-27 pin — ORDER matters: a use that PRECEDES the rebinding
    executes the def (`callback()` before `callback = lambda: None`).
    The fix must narrow liveness at the rebinding point, never blanket-
    kill the name."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/ordershape.py").write_text(textwrap.dedent("""
        def order_live_helper():
            return 1

        def process():
            def callback():
                return order_live_helper()
            callback()
            callback = lambda: None
            return "done"
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.ordershape import process

        def main():
            return process()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_ordershape.py").write_text(
        "from burhan.ordershape import order_live_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "order_live_helper" not in flagged, (
        "a use of the nested def BEFORE the rebinding executes the def — "
        "order-aware liveness must keep it wired")


def test_live_nested_body_sibling_closure_use_stays_wired(tmp_path):
    """Round-27 RED — the r26 gap this audit found: a USED nested def's
    body closes over its SIBLING. `a()` is live, a's body calls `b()` —
    b's body is outer's execution surface too. The r26 used-set scanned
    only the DIRECT stream, so b never became live and b's callee was
    FALSELY flagged."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/closurleak.py").write_text(textwrap.dedent("""
        def closure_target():
            return 1

        def process():
            def a():
                return b()
            def b():
                return closure_target()
            return a()
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.closurleak import process

        def main():
            return process()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_closurleak.py").write_text(
        "from burhan.closurleak import closure_target\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "closure_target" not in flagged, (
        "a live nested def's body closes over its SIBLING defs — the "
        "sibling's body is the enclosing def's execution surface and "
        "its callees must stay wired")


def test_live_nested_body_sibling_attr_use_stays_wired(tmp_path):
    """Round-27 RED — the attr twin: the sibling closure use rides an
    ALIAS attr call made inside the live nested def's body."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/cattrleak.py").write_text(textwrap.dedent("""
        import burhan.cattrmod as cattrmod

        def process():
            def a():
                return b()
            def b():
                return cattrmod.attr_target_helper()
            return a()
        """), encoding="utf-8")
    (tmp_path / "burhan/cattrmod.py").write_text(textwrap.dedent("""
        def attr_target_helper():
            return 1
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.cattrleak import process

        def main():
            return process()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_cattrleak.py").write_text(
        "from burhan.cattrmod import attr_target_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "attr_target_helper" not in flagged, (
        "an alias attr call inside a sibling-of-live nested body is the "
        "enclosing def's execution surface — it must keep routing the "
        "aliased target")


def test_unreached_private_method_does_not_wire_its_callees(tmp_path):
    """Round-27 RED — the class-merge catch (b): a private method NO
    live method ever reaches is DEAD surface; its callees must not look
    production-wired through the class. The r26 class-merge extension
    merged EVERY method (public AND private), so an unused private
    method's callee hid from the sweep's report."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/privleak.py").write_text(textwrap.dedent("""
        def important_helper():
            return 1

        class Widget:
            def run(self):
                return "ok"

            def _internal_unused(self):
                return important_helper()
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.privleak import Widget

        def main():
            return Widget()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_privleak.py").write_text(
        "from burhan.privleak import important_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "important_helper" in flagged, (
        "a private method no live method ever reaches is DEAD surface — "
        "its callees must not be wired through the class merge")


def test_self_called_private_method_stays_live(tmp_path):
    """Round-27 pin — the real repo shape (WeakRandomPhase._family_chain
    → jrand.*): a private method reached via `self._x()` from a live
    method keeps wiring its callees."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/selflive.py").write_text(textwrap.dedent("""
        def jrand_style_helper():
            return 1

        class Widget:
            def run(self):
                return self._family_chain()

            def _family_chain(self):
                return jrand_style_helper()
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.selflive import Widget

        def main():
            return Widget().run()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_selflive.py").write_text(
        "from burhan.selflive import jrand_style_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "jrand_style_helper" not in flagged, (
        "a private method reached via `self._x()` from a live method is "
        "the class's execution surface — its callees must stay wired")


def test_dunder_method_stays_live_surface(tmp_path):
    """Round-27 pin — `__init__` is framework-dispatched (the constructor
    runs on every instantiation): its calls are the class's execution
    surface even though no method ever calls `self.__init__()`."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/dunderlive.py").write_text(textwrap.dedent("""
        def ctor_used_helper():
            return 1

        class Widget:
            def __init__(self):
                self.v = ctor_used_helper()
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.dunderlive import Widget

        def main():
            return Widget()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_dunderlive.py").write_text(
        "from burhan.dunderlive import ctor_used_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "ctor_used_helper" not in flagged, (
        "`__init__` is runtime-dispatched on instantiation — its calls "
        "are the class's execution surface")


def test_private_chain_transitive_self_calls_stay_live(tmp_path):
    """Round-27 pin — liveness through self-calls is TRANSITIVE: run →
    self._step_one() → self._step_two() — the whole chain is the class's
    execution surface."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/chainlive.py").write_text(textwrap.dedent("""
        def chain_leaf_helper():
            return 1

        class Widget:
            def run(self):
                return self._step_one()

            def _step_one(self):
                return self._step_two()

            def _step_two(self):
                return chain_leaf_helper()
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.chainlive import Widget

        def main():
            return Widget().run()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_chainlive.py").write_text(
        "from burhan.chainlive import chain_leaf_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "chain_leaf_helper" not in flagged, (
        "a private→private self-call chain from a live method is the "
        "class's execution surface — the leaf's callees must stay wired")


def test_value_loaded_private_method_stays_live(tmp_path):
    """Round-27 pin — the value-load twin: a private method handed out
    as a VALUE (`handlers = [self._monitor]`) is dispatched by whoever
    receives it — its body is the class's execution surface."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/valuelive2.py").write_text(textwrap.dedent("""
        def value_target_helper():
            return 1

        class Widget:
            def run(self):
                handlers = [self._monitor]
                return handlers

            def _monitor(self):
                return value_target_helper()
        """), encoding="utf-8")
    (tmp_path / "burhan/cli.py").write_text(textwrap.dedent("""
        from burhan.valuelive2 import Widget

        def main():
            return Widget().run()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / "tests/test_valuelive2.py").write_text(
        "from burhan.valuelive2 import value_target_helper\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "value_target_helper" not in flagged, (
        "a private method loaded as a VALUE via self is dispatched at "
        "runtime — its callees must stay wired")


def test_aliased_package_submodule_import_resolves(tmp_path):
    """Round-27 RED — the import-resolution catch (c), verbatim shape:
    `from burhan import impact as impact_mod` + `impact_mod.
    execute_impact_probes()`. The from-import logic only resolved
    module-as-FILE, so the aliased SUBMODULE binding never resolved and
    a genuinely wired public function looked unreachable."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/impact.py").write_text(textwrap.dedent("""
        def execute_impact_probes():
            return 1
        """), encoding="utf-8")
    (tmp_path / "scripts/run_impact.py").write_text(textwrap.dedent("""
        from burhan import impact as impact_mod

        def main():
            return impact_mod.execute_impact_probes()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / ".github/workflows/ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n"
        "      - run: python3 scripts/run_impact.py\n"
        "      - run: python3 -m burhan.cli\n", encoding="utf-8")
    (tmp_path / "tests/test_impact.py").write_text(
        "from burhan.impact import execute_impact_probes\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "execute_impact_probes" not in flagged, (
        "`from burhan import impact as impact_mod` must resolve to the "
        "submodule file — the aliased attr call in an entry def is real "
        "wiring")


def test_unaliased_package_submodule_import_resolves(tmp_path):
    """Round-27 RED — the unaliased twin: `from burhan import impact` +
    `impact.execute_impact_probes()`."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/impact.py").write_text(textwrap.dedent("""
        def execute_impact_probes():
            return 1
        """), encoding="utf-8")
    (tmp_path / "scripts/run_impact.py").write_text(textwrap.dedent("""
        from burhan import impact

        def main():
            return impact.execute_impact_probes()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / ".github/workflows/ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n"
        "      - run: python3 scripts/run_impact.py\n"
        "      - run: python3 -m burhan.cli\n", encoding="utf-8")
    (tmp_path / "tests/test_impact.py").write_text(
        "from burhan.impact import execute_impact_probes\n",
        encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "execute_impact_probes" not in flagged, (
        "`from burhan import impact` (no alias) must resolve to the "
        "submodule file like the aliased form")


def test_package_init_symbol_from_import_resolves(tmp_path):
    """Round-27 RED — `from burhan.race import register` where race is a
    PACKAGE dir: the symbol lives in race/__init__.py. The old resolution
    only resolved module-as-FILE — a package dir resolved nothing, so a
    genuinely wired public function looked unreachable."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/race").mkdir()
    (tmp_path / "burhan/race/__init__.py").write_text(textwrap.dedent("""
        def register():
            return 1
        """), encoding="utf-8")
    (tmp_path / "scripts/run_race_reg.py").write_text(textwrap.dedent("""
        from burhan.race import register

        def main():
            return register()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / ".github/workflows/ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n"
        "      - run: python3 scripts/run_race_reg.py\n"
        "      - run: python3 -m burhan.cli\n", encoding="utf-8")
    (tmp_path / "tests/test_race_reg.py").write_text(
        "from burhan.race import register\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "register" not in flagged, (
        "`from burhan.race import register` must resolve to the package "
        "__init__ — a bare call of it in an entry def is real wiring")


def test_relative_submodule_import_resolves(tmp_path):
    """Round-27 RED — the relative twin: `from .race import engine as
    engine_mod` inside an engine module (race is a PACKAGE dir) must
    resolve the submodule so the real `engine_mod.fire_probe()` attr
    wiring routes the target."""
    build_mini_tree(tmp_path)
    (tmp_path / "burhan/race").mkdir()
    (tmp_path / "burhan/race/engine.py").write_text(textwrap.dedent("""
        def fire_probe():
            return 1
        """), encoding="utf-8")
    (tmp_path / "burhan/hostmod.py").write_text(textwrap.dedent("""
        from .race import engine as engine_mod

        def run_host():
            return engine_mod.fire_probe()
        """), encoding="utf-8")
    (tmp_path / "scripts/run_host_entry.py").write_text(textwrap.dedent("""
        from burhan.hostmod import run_host

        def main():
            return run_host()

        if __name__ == "__main__":
            main()
        """), encoding="utf-8")
    (tmp_path / ".github/workflows/ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n"
        "      - run: python3 scripts/run_host_entry.py\n"
        "      - run: python3 -m burhan.cli\n", encoding="utf-8")
    (tmp_path / "tests/test_hostmod.py").write_text(
        "from burhan.race.engine import fire_probe\n", encoding="utf-8")
    flagged, _ = _flagged_in(tmp_path)
    assert "run_monitor_cycle" in flagged
    assert "fire_probe" not in flagged, (
        "`from .race import engine as engine_mod` (a relative submodule "
        "of a package dir) must resolve to the submodule file — the "
        "attr call in the routed def is real wiring")
