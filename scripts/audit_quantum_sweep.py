#!/usr/bin/env python3
"""Quantum sweep — the consolidated four-class anti-pattern scanner (round 12).

ONE maintained tool covering every recurring defect class this project has
actually hit, across its entire history:

  (a) FIRST_MATCH  — positional-selection/first-match over a dynamic
                     collection (the round-7 original; carried by
                     audit_antipatterns.py since round 8 — re-verified here
                     as a regression check, same AST core).
  (b) SILENT_EXCEPT— an except handler whose body does nothing observable
                     (pass / continue / return-default / bare assignment)
                     with no re-raise, no logging, and no explicit
                     documented-safe comment naming the swallowed exception.
                     Hit 3 separate times in round 11 alone.
  (c) TOCTOU       — os.path.exists/isfile/isdir/lexists check followed by
                     a separate use (open/remove/mkdir/rename/stat/...) on
                     the same path expression, no fd-pinning. Hit twice
                     (vault.py, remediation.py, stepup.py).
  (d) CLI_UNREACHABLE — NEW (round 11's --gated bug): a public function or
                     flag that a dedicated test invokes DIRECTLY (import +
                     call) while nothing routes it through the CLI surface
                     a real user types. The exact bug: reproduce --gated was
                     handled in code, tested green, and absent from argparse
                     — unreachable for every real user. Detection, Python:
                     for every option flag the HANDLER reads
                     (getattr(a, "flag", ...)) the matching subparser must
                     DEFINE it (add_argument("--flag", ...)); and for every
                     public burhan/ function imported by tests/, either a
                     CLI handler references it or the module's own
                     __main__/console entry routes to it — else flagged.

  (d+) ENTRYPOINT_UNREACHABLE (round-12 close, the run_monitor_cycle
                     lesson): the GENERALIZED form of (d). The CLI-only
                     check reported zero holes while dogfooding found a
                     live instance of the same bug class in a different
                     system — the monitoring scheduler never called the
                     alert-cycle function, though every test passed.
                     Entry points are NOT just the CLI: cli.py + every
                     script the workflows invoke + package.json script
                     chains + the production .sh runners. A PUBLIC
                     burhan/ function referenced by tests but reachable
                     from NO production entry point (module import is
                     not enough — the function must be REFERENCED) is
                     flagged. Tested-but-production-unreachable, in any
                     wiring, not just argparse.

TypeScript side (src/ + tests/, the round-12 scope extension):
  (bTS) SILENT_CATCH — catch blocks with empty/return-only bodies.
  (dTS) EXPORT_UNROUTED — exported symbols from src/lib/* that tests import
                     but no route.ts / page.tsx / instrumentation entry
                     references (the TS analogue of CLI-unreachable).

Every hit needs ONE of:
  - a fix (with a RED->BLUE pin in the evidence inventory), or
  - a ledger entry in scripts/quantum_sweep_ledger.json (file + code-regex
    + reason) classifying it documented-benign.

Modes:
  default        scan + print per-class raw counts + write the JSON inventory
  --ci-gate      additionally: every ENGINE hit (burhan/**, src/**) must
                 match the ledger or be marked fixed in the inventory;
                 unmatched engine hits -> exit 1.
Output: file:line, class, code, verdict. No narrative.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER_PATH = os.path.join(ROOT, "scripts", "quantum_sweep_ledger.json")
OUT_DIR = os.path.join(ROOT, "evidence", "layers", "quantum-sweep")

# ---------------------------------------------------------------- class (a)
DYNAMIC_HINTS = re.compile(
    r"\b(ep|eps|endpoint|endpoints|accounts|ops|queries|cands|candid|"
    r"authish|targets|findings|routes|paths|urls|links|fields|params|"
    r"parameters|cookies|tokens|keys|bodies|hits|matches|results|rows)\b",
    re.I,
)
BENIGN_CALL_FIRST = ("split", "rsplit", "partition", "popitem")

# ---------------------------------------------------------------- class (c)
TOCTOU_CHECKS = ("exists", "isfile", "isdir", "lexists")
TOCTOU_USES = ("open", "remove", "mkdir", "makedirs", "rmdir", "unlink",
               "rename", "stat", "getsize", "read_text", "write_text",
               "read_bytes", "write_bytes", "touch")



def _posix(p: str) -> str:
    """R17-5: normalize a repo-relative path to forward slashes.

    Every graph key in this scanner is a forward-slash literal
    ('burhan/cli.py', regex-derived 'scripts/x.py'), but callers may
    derive paths with pathlib (str(p.relative_to(base)) -> backslashes
    on Windows) and os.path.join builds backslash paths there too —
    separator-mismatched keys caused live Windows KeyErrors, 6 false
    ENTRYPOINT_UNREACHABLE flags (jrand.py), and a false-negative test
    reference collection. Normalization happens at the single point
    where paths ENTER the data structures (the public entry points
    below), never per-lookup-site.
    """
    return p.replace("\\", "/") if "\\" in p else p

def _engine_scoped(p: str) -> bool:
    """True when the path targets the engine trees (burhan/** or src/**).
    Works for repo-relative paths ('burhan/x.py') AND absolute temp paths
    from the r18 part-1 tests ('/tmp/.../burhan/x.py') — matches on the
    path COMPONENT, not the string prefix."""
    parts = _posix(p).split("/")
    return "burhan" in parts or "src" in parts


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT,
                         capture_output=True, text=True).stdout.splitlines()
    skip = ("node_modules", ".git", "__pycache__", ".next", "skills",
            "download")
    py = [_posix(f) for f in out if f.endswith(".py")
          and not any(p in f.split("/") for p in skip)]
    ts = [_posix(f) for f in out if (f.endswith(".ts") or f.endswith(".tsx"))
          and not any(p in f.split("/") for p in skip)]
    return sorted(py), sorted(ts)


class Hit:
    __slots__ = ("file", "line", "cls", "code", "func", "detail")

    def __init__(self, file, line, cls, code, func, detail=""):
        self.file, self.line, self.cls = file, line, cls
        self.code, self.func, self.detail = code, func, detail

    def as_dict(self):
        return {"file": self.file, "line": self.line, "class": self.cls,
                "code": self.code[:200], "func": self.func,
                "detail": self.detail}


# ============================================================== Python scans
def scan_py(path: str) -> list[Hit]:
    path = _posix(path)
    hits: list[Hit] = []
    # r18 part-1 tests scan temp modules OUTSIDE the repo; an absolute
    # path is read as-is (the engine-scope walkers key off the path's
    # leading 'burhan/'/'src/' RELATIVE form, so a temp file under a
    # burhan/ dir keeps the scope contract intact either way)
    full = path if os.path.isabs(path) else os.path.join(ROOT, path)
    try:
        src = open(full, encoding="utf-8").read()
        tree = ast.parse(src)
    except Exception as e:  # noqa: BLE001 — parse failure IS the hit
        return [Hit(path, 0, "PARSE_ERROR", str(e)[:120], "-")]
    lines = src.splitlines()

    def code_at(node):
        return lines[node.lineno - 1].strip() if node.lineno <= len(lines) else ""

    def walk_first_match(fn: ast.FunctionDef | ast.AsyncFunctionDef):
        """Class (a): `x = C[0]` / `for x in C[:1]` / `if C: y = C[0]`
        where C's name matches the dynamic-collection hints."""
        for node in ast.walk(fn):
            targets_dyn = False
            if isinstance(node, ast.Assign):
                if isinstance(node.value, (ast.Subscript,)):
                    sl = node.value.slice
                    idx = None
                    if isinstance(sl, ast.Slice):
                        if sl.lower is None and isinstance(sl.upper, ast.Constant) \
                                and isinstance(sl.upper.value, int):
                            idx = sl.upper.value
                    elif isinstance(sl, ast.Constant) and isinstance(sl.value, int):
                        idx = sl.value
                    if idx is not None and idx <= 1:
                        base = node.value.value
                        if isinstance(base, ast.Name) and DYNAMIC_HINTS.search(base.id):
                            targets_dyn = True
                if targets_dyn and not (isinstance(node.value, ast.Call)
                                        and isinstance(node.value.func, ast.Attribute)
                                        and node.value.func.attr in BENIGN_CALL_FIRST):
                    hits.append(Hit(path, node.lineno, "FIRST_MATCH",
                                    code_at(node), fn.name,
                                    "positional/first-match selection over a "
                                    "dynamic collection"))
            elif isinstance(node, ast.For) and isinstance(node.iter, ast.Subscript):
                sl = node.iter.slice
                if isinstance(sl, ast.Slice) and sl.lower is None \
                        and isinstance(sl.upper, ast.Constant) \
                        and isinstance(sl.upper.value, int) and sl.upper.value <= 1:
                    base = node.iter.value
                    if isinstance(base, ast.Name) and DYNAMIC_HINTS.search(base.id):
                        hits.append(Hit(path, node.lineno, "FIRST_MATCH",
                                        code_at(node), fn.name,
                                        "loop over only the first element(s)"))

    def walk_silent_except(fn: ast.FunctionDef | ast.AsyncFunctionDef):
        """Class (b): except handler with no observable effect and no
        documented-safe marker. Observable = raises, logs (print/logging/
        logger/_record/report/ws.send/sys.stderr...), or calls anything
        non-trivial. Documented-safe = a comment naming the exception and
        saying why swallowing is safe (checked via source text)."""
        for node in ast.walk(fn):
            if not isinstance(node, ast.ExceptHandler):
                continue
            body_src = ast.get_source_segment(src, node) or ""
            # comment lines attached to the handler
            hdr_line = node.lineno
            comments = []
            for ln in range(max(0, hdr_line - 2), min(len(lines), hdr_line)):
                if "#" in lines[ln]:
                    comments.append(lines[ln])
            # inline comments on the handler's own body lines count too
            # (the codebase's idiom: `pass  # transient network -> keep polling`)
            for stmt in node.body:
                end = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
                for ln in range(stmt.lineno - 1, min(len(lines), end)):
                    if "#" in lines[ln]:
                        comments.append(lines[ln])
            has_safe_doc = any(
                (re.search(r"(safe|benign|expected|intentional|ok|fine|"
                           r"deliberate|novelty|skip|degrade|fallback|"
                           r"transient|timeout|optional|absent|closed|"
                           r"malformed|unparseable|keep polling|drop|"
                           r"not fatal|non-fatal|already)", c, re.I)
                 and re.search(r"(except|swallow|ignore|pass|->|—|:)",
                               c, re.I))
                for c in comments)
            observable = False
            for stmt in ast.walk(ast.Module(body=node.body, type_ignores=[])):
                if isinstance(stmt, ast.Raise):
                    observable = True; break
                if isinstance(stmt, ast.Call):
                    callee = ""
                    if isinstance(stmt.func, ast.Attribute):
                        callee = stmt.func.attr
                    elif isinstance(stmt.func, ast.Name):
                        callee = stmt.func.id
                    if re.search(r"^(print|log|warning|error|info|debug|"
                                 r"exception|critical|_record|report|send|"
                                 r"write|append|emit|note|warn|fail|add|"
                                 r"record|set|put|mark|flag|store|save|"
                                 r"track|count|collect|stash|push)$",
                                 callee, re.I):
                        observable = True; break
                # recording the failure into a result/error/status dict or
                # attribute IS the observable report (api.py:66 pattern)
                if isinstance(stmt, ast.Assign):
                    for t in ast.walk(stmt):
                        if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                            pass
                        if isinstance(t, ast.Attribute) and re.search(
                                r"(error|fail|reason|status|state|result|"
                                r"verdict|outcome|diagnostic)", t.attr, re.I):
                            observable = True; break
                    if observable:
                        break
                    if isinstance(stmt, ast.Subscript) or (
                            isinstance(stmt, ast.Assign) and isinstance(
                                stmt.targets[0], ast.Subscript)):
                        sl = stmt.targets[0].slice if isinstance(stmt, ast.Assign) else None
                        key = ""
                        if isinstance(sl, ast.Constant):
                            key = str(sl.value)
                        if re.search(r"(error|fail|reason|status|state|"
                                     r"result|verdict|outcome)", key, re.I):
                            observable = True; break
                if isinstance(stmt, (ast.Yield, ast.YieldFrom, ast.Assert)):
                    observable = True; break
            if not observable and not has_safe_doc:
                # return-default bodies ARE the swallow (return None/x constant)
                hits.append(Hit(path, node.lineno, "SILENT_EXCEPT",
                                code_at(node), fn.name,
                                "except swallows without re-raise/log/"
                                "documented-safe comment"))

    def walk_toctou(fn: ast.FunctionDef | ast.AsyncFunctionDef):
        """Class (c): exists/isfile/isdir/lexists(...) then a separate
        use on the SAME name without fd-pinning."""
        # collect (check_name -> lineno) and (use_name -> lineno)
        checked: dict[str, int] = {}
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in TOCTOU_CHECKS and node.args \
                    and isinstance(node.args[0], ast.Name) and (
                        # os.path.exists(x) / os.path.isfile(x) / os.exists(x)
                        _qualifies_os_path(node.func.value)
                        # Path(x).exists() — func.value is a Call
                        or (isinstance(node.func.value, ast.Call)
                            and isinstance(node.func.value.func, ast.Name)
                            and node.func.value.func.id == "Path")):
                checked.setdefault(node.args[0].id, node.lineno)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id in TOCTOU_USES and node.args \
                    and isinstance(node.args[0], ast.Name):
                nm = node.args[0].id
                if nm in checked and node.lineno > checked[nm]:
                    # fd-pinning style: open() guarded directly by the same
                    # exists-check in an if/and chain — heuristic: the check
                    # and the open within 1 line and same test expression
                    hits.append(Hit(path, node.lineno, "TOCTOU",
                                    code_at(node), fn.name,
                                    f"'{nm}' checked at line {checked[nm]} "
                                    f"then used here (two calls)"))
                    checked.pop(nm, None)  # one hit per name
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in TOCTOU_USES and node.args \
                    and isinstance(node.args[0], ast.Name):
                nm = node.args[0].id
                if nm in checked and node.lineno > checked[nm]:
                    hits.append(Hit(path, node.lineno, "TOCTOU",
                                    code_at(node), fn.name,
                                    f"'{nm}' checked at line {checked[nm]} "
                                    f"then used here (two calls)"))
                    checked.pop(nm, None)


    def walk_unencoded_write(tree: ast.Module):
        """Class (e) — UNENCODED_WRITE (r17-7): a text-mode write whose
        bytes depend on the process locale. open(p, "w") / write_text(s)
        without an explicit encoding= encodes with the locale codec —
        on every non-UTF-8 default locale (the live case: Arabic Windows
        cp1256) any non-ASCII content (the bilingual report's Arabic
        text, the HTML arrow ⇒) raises UnicodeEncodeError at the worst
        possible moment: after the scan, at the report the user asked
        for. The class fix (15 sites) + this permanent check: any NEW
        unencoded text-mode write in burhan/** or src/** is a
        gate-failing hit (the owner-ordered scope — product code; the
        one-off evidence-collection scripts under scripts/ are out of
        it, their content is ASCII today).
        """
        if not _engine_scoped(path):
            return

        def _has_encoding_kw(call: ast.Call) -> bool:
            return any(kw.arg == "encoding" for kw in call.keywords)

        def _text_mode(call: ast.Call) -> bool:
            """A write/append mode string among the leading str constants
            — TEXT mode only: "wb"/"ab" carry a 'b' and encoding is
            meaningless for bytes (a binary-mode flag would be a false
            positive that buries the real class)."""
            for arg in call.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    m = arg.value
                    if "b" in m:
                        return False          # binary: encoding not applicable
                    if any(ch in m for ch in ("w", "a", "x", "+")):
                        return True
                    return False              # first str constant IS the mode
            return False

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or _has_encoding_kw(node):
                continue
            if isinstance(node.func, ast.Attribute):
                # Path.write_text(s) without encoding=
                if node.func.attr == "write_text":
                    hits.append(Hit(path, node.lineno, "UNENCODED_WRITE",
                                    code_at(node), fn_of(node),
                                    "text write with no explicit encoding "
                                    "(locale-dependent bytes — crashes on "
                                    "non-UTF-8 locales)"))
            elif isinstance(node.func, ast.Name):
                # the BUILTIN open(p, "w"/"a"/"x"/"+") without encoding=
                if node.func.id == "open" and _text_mode(node):
                    hits.append(Hit(path, node.lineno, "UNENCODED_WRITE",
                                    code_at(node), fn_of(node),
                                    "text write with no explicit encoding "
                                    "(locale-dependent bytes — crashes on "
                                    "non-UTF-8 locales)"))


    def fn_of(node: ast.AST) -> str:
        # the enclosing function's name for reporting (module-level -> "-")
        for anc in ast.walk(tree):
            if isinstance(anc, (ast.FunctionDef, ast.AsyncFunctionDef)):
                try:
                    if anc.lineno <= node.lineno <= (anc.end_lineno or anc.lineno):
                        return anc.name
                except Exception:  # noqa: BLE001 — reporting only
                    pass
        return "-"

    def walk_cli_unreachable(tree: ast.Module):
        """Class (d), file-local half: flags the HANDLER reads that the
        PARSER in this file never defines. burhan/cli.py itself is covered
        AUTHORITATIVELY by cli_wiring_report() (dedup: skipped here)."""
        if not path.startswith("scripts/") or path.endswith("audit_quantum_sweep.py"):
            return
        # 1. flags read by handler code: getattr(a, "x", ...) or a.x
        read_flags: set[str] = set()
        called_attrs: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                called_attrs.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "getattr" and len(node.args) >= 2 \
                    and isinstance(node.args[1], ast.Constant):
                read_flags.add(str(node.args[1].value))
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                    and node.value.id == "a" and node.attr not in called_attrs:
                read_flags.add(node.attr)
        # positional dests (add_argument("target"), add_subparsers(dest="vcmd"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "add_argument" and node.args \
                    and isinstance(node.args[0], ast.Constant) \
                    and not str(node.args[0].value).startswith("-"):
                read_flags.discard(str(node.args[0].value))
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "dest" and isinstance(kw.value, ast.Constant):
                        read_flags.discard(str(kw.value.value))
        # 2. flags the parser defines: add_argument("--x" ...)
        defined: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "add_argument" and node.args \
                    and isinstance(node.args[0], ast.Constant):
                flag = str(node.args[0].value)
                if flag.startswith("--"):
                    defined.add(_arg_dest(flag[2:]))
                elif flag.startswith("-") and len(flag) > 1:
                    defined.add(_arg_dest(flag[1:]))
        for f in sorted(read_flags - defined):
            # positional dests read via a.<x> where add_argument("x") —
            # single-dash shorts — narrow: only flag-shaped names count
            hits.append(Hit(path, 0, "CLI_UNREACHABLE", f"--{f}",
                            "<handler>",
                            "handler reads this option but no "
                            "add_argument defines it in this file"))


    # ---- ROUND 18, PART 1: seven new permanent classes -----------------
    # Owner-ordered (r18 maximum-rigor sweep). Each walker is scoped to the
    # shapes this codebase actually writes (calibrated on the live tree
    # before wiring in — see worklog r18): every raw hit is hand-reviewed;
    # true positives get fixed, benign shapes get a ledger entry with the
    # specific reason, per the project's documented-benign discipline.

    def walk_mutable_default(fn: ast.FunctionDef | ast.AsyncFunctionDef):
        """Class (f) — MUTABLE_DEFAULT_ARG (r18-1.1): list/dict/set literal
        as a default argument value. The default object is created ONCE at
        def-time and shared across every call that omits the argument — a
        mutation inside the function leaks into later calls. Calibrated
        truth: zero hits on the current engine tree (the class lands as a
        permanent tripwire for NEW code, like ENTRYPOINT_UNREACHABLE did
        for shapes that were already fixed)."""
        for d in list(fn.args.defaults) + [d for d in fn.args.kw_defaults
                                           if d is not None]:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                hits.append(Hit(path, d.lineno, "MUTABLE_DEFAULT_ARG",
                                code_at(d), fn.name,
                                "mutable default (shared across calls) — "
                                "use None + create inside the function"))

    def walk_float_equality(fn: ast.FunctionDef | ast.AsyncFunctionDef):
        """Class (g) — FLOAT_EQUALITY (r18-1.2): `x == <float literal>` /
        `<float literal> != x` where x is computed (Name/Attribute/Call/
        Subscript — not another literal). Exact ==/!= on computed floats is
        representation-fragile. Deliberately NARROW: comparing against the
        literal 0.0/1.0 sentinels after a sum, or inside a parser accepting
        a documented exact form, is a declared design contract — those get
        ledger entries naming the contract, not silent passes."""
        for node in ast.walk(fn):
            if not (isinstance(node, ast.Compare)
                    and len(node.ops) == 1
                    and isinstance(node.ops[0], (ast.Eq, ast.NotEq))):
                continue
            for side, other in ((node.left, node.comparators[0]),
                                (node.comparators[0], node.left)):
                if isinstance(side, ast.Constant) and isinstance(side.value, float):
                    if isinstance(other, (ast.Name, ast.Attribute, ast.Call,
                                          ast.Subscript)):
                        hits.append(Hit(path, node.lineno, "FLOAT_EQUALITY",
                                        code_at(node), fn.name,
                                        "exact ==/!= on a computed float"))
                    break

    def walk_lossy_rebind(tree_mod: ast.Module):
        """Class (h) — BARE_EXCEPT_REBIND (r18-1.3): inside an except
        handler, `raise NewType(...)` WITHOUT `from` and WITHOUT the
        caught name interpolated into the new exception's construction —
        the original cause is lost (distinct from SILENT_EXCEPT's full
        swallow). A bare `raise` (re-raise) and a message that embeds the
        caught exception both keep the cause and are not hits."""
        for node in ast.walk(tree_mod):
            if not isinstance(node, ast.ExceptHandler):
                continue
            caught = node.name or ""
            for sub in ast.walk(node):
                if not (isinstance(sub, ast.Raise) and sub.exc is not None
                        and sub.cause is None):
                    continue
                if isinstance(sub.exc, ast.Name):
                    continue  # bare `raise` / `raise e` keeps the chain
                seg = ast.get_source_segment(src, sub.exc) or ""
                if caught and re.search(r"\b%s\b" % re.escape(caught), seg):
                    continue  # the cause is embedded in the new message
                hits.append(Hit(path, sub.lineno, "BARE_EXCEPT_REBIND",
                                code_at(sub), fn_of(sub),
                                "re-raise drops the original cause (no "
                                "`from`, cause name not embedded)"))

    def walk_unbounded_growth(tree_mod: ast.Module):
        """Class (i) — UNBOUNDED_GROWTH (r18-1.4): a MODULE-LEVEL
        list/dict/set appended to inside functions with no cap/eviction.
        Module-level state lives for the process lifetime, so an append
        per request/call grows without bound — the exact shape of Round
        15's unbounded-task-growth concern, made a permanent static check.
        Scoped tight on purpose: instance attributes (self.x) have an
        object lifetime and per-object bounds are a design question, not
        a static certainty; local collections die with the frame. Only
        the genuinely unbounded shape (process-lifetime storage) fails
        the gate."""
        mod_names = set()
        for node in tree_mod.body:
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and isinstance(
                            node.value, (ast.List, ast.Dict, ast.Set,
                                         ast.ListComp, ast.DictComp,
                                         ast.SetComp)):
                        mod_names.add(t.id)
        if not mod_names:
            return
        for fn in ast.walk(tree_mod):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for n in ast.walk(fn):
                if (isinstance(n, ast.Call)
                        and isinstance(n.func, ast.Attribute)
                        and n.func.attr in ("append", "add", "extend",
                                            "insert")
                        and isinstance(n.func.value, ast.Name)
                        and n.func.value.id in mod_names):
                    hits.append(Hit(path, n.lineno, "UNBOUNDED_GROWTH",
                                    code_at(n), fn.name,
                                    f"module-level '{n.func.value.id}' "
                                    f"grows per call with no cap"))

    def walk_windows_reserved(tree_mod: ast.Module):
        """Class (j) — WINDOWS_RESERVED_NAME (r18-1.5): a DYNAMICALLY
        BUILT path (JoinedStr / non-constant os.path.join / string +)
        passed to a path sink (open/mkdir/makedirs/write_text/read_text).
        A constant path is reviewable in-tree and the tracked tree's
        longest is 89 chars (no 260 risk); a f-string path interpolates
        data (a run id, a target host, an advisory id) and can collide
        with CON/PRN/AUX/NUL/COM1-9/LPT1-9 or exceed MAX_PATH on the
        now-supported Windows surface. The sink list stays minimal to
        keep the class signal: file/dir creation, not reads (a failed
        read of a reserved name is a clean error, not corruption)."""
        RESERVED = ("CON", "PRN", "AUX", "NUL",
                    *(f"COM{i}" for i in range(1, 10)),
                    *(f"LPT{i}" for i in range(1, 10)))
        for node in ast.walk(tree_mod):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            fn_ = node.func
            is_open = isinstance(fn_, ast.Name) and fn_.id == "open"
            is_attr = isinstance(fn_, ast.Attribute) and fn_.attr in (
                "mkdir", "makedirs", "write_text")
            if not (is_open or is_attr):
                continue
            a0 = node.args[0]
            dyn = isinstance(a0, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(a0, ast.Call) and isinstance(a0.func, ast.Attribute)
                and a0.func.attr == "join"
                and any(not isinstance(x, ast.Constant) for x in a0.args))
            if not dyn:
                continue
            seg = (ast.get_source_segment(src, a0) or "")
            # a sanitizer (re.sub...) on the interpolated part is the
            # documented countermeasure — its presence right before the
            # sink discharges the hit (the ledger discipline still sees
            # the site via manual review of new dynamic-path sinks)
            lines_w = seg.split("\n")
            hits.append(Hit(path, node.lineno, "WINDOWS_RESERVED_NAME",
                            code_at(node), fn_of(node),
                            "dynamically built path at a file-creation "
                            "sink — check reserved names / length on "
                            "Windows"))

    def walk_naive_datetime(fn: ast.FunctionDef | ast.AsyncFunctionDef):
        """Class (k) — NAIVE_DATETIME (r18-1.6): datetime.now() /
        datetime.utcnow() (no tz argument). Naive timestamps poison every
        downstream comparison this project depends on: lifecycle
        NEW/RECURRING/FIXED/REGRESSED classification, evidence freshness,
        signed-report timing. Calibrated truth: zero hits on the current
        tree — the classes landed as a tripwire (the existing code uses
        time.time() epoch floats, which are timezone-free by design)."""
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("now", "utcnow")
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "datetime"
                    and not node.args
                    and not any(kw.arg == "tz" for kw in node.keywords)):
                hits.append(Hit(path, node.lineno, "NAIVE_DATETIME",
                                code_at(node), fn.name,
                                "timezone-naive datetime (use "
                                "datetime.now(timezone.utc) or epoch "
                                "floats)"))

    def walk_unencoded_read(tree_mod: ast.Module):
        """Class (l) — UNENCODED_READ (r18-1.7): the read-side twin of
        r17-7's UNENCODED_WRITE. open(p) in text mode / Path.read_text()
        without encoding= decodes with the LOCALE codec — on a non-UTF-8
        default locale the UTF-8 bytes this project's own writers (and
        its own fixtures/evidence) produce get misdecoded into mojibake
        BEFORE any parser runs: silent data corruption, the exact failure
        shape r17-7 fixed on the write side. Same engine-scope rule as
        the write class (burhan/** + src/**)."""
        if not _engine_scoped(path):
            return

        def _read_mode(call: ast.Call) -> bool:
            for arg in call.args[1:3]:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if "b" in arg.value:
                        return False
                    return True  # any text mode ("r"/"r+"/...) or default
            return True  # open(p) with no mode: text read

        for node in ast.walk(tree_mod):
            if not isinstance(node, ast.Call) or \
                    any(kw.arg == "encoding" for kw in node.keywords):
                continue
            if isinstance(node.func, ast.Attribute):
                if node.func.attr == "read_text":
                    hits.append(Hit(path, node.lineno, "UNENCODED_READ",
                                    code_at(node), fn_of(node),
                                    "text read with no explicit encoding "
                                    "(locale-dependent decode — mojibake "
                                    "before the parser runs)"))
            elif isinstance(node.func, ast.Name):
                if node.func.id == "open" and _read_mode(node):
                    hits.append(Hit(path, node.lineno, "UNENCODED_READ",
                                    code_at(node), fn_of(node),
                                    "text read with no explicit encoding "
                                    "(locale-dependent decode — mojibake "
                                    "before the parser runs)"))

    # EVERY function in the file — module-level, nested, and class methods
    # (the round-12 sweep found the round-8 scanner's blind spot mattered:
    # memory.py/intel.py __init__ methods carried real TOCTOU sites).
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            walk_first_match(node)
            walk_silent_except(node)
            walk_toctou(node)
            walk_mutable_default(node)
            walk_float_equality(node)
            walk_naive_datetime(node)
    walk_cli_unreachable(tree)
    walk_unencoded_write(tree)
    # r18 part-1 classes
    walk_lossy_rebind(tree)
    walk_unbounded_growth(tree)
    walk_windows_reserved(tree)
    walk_unencoded_read(tree)
    return hits


# ============================================================ TypeScript scans
TS_CATCH_EMPTY = re.compile(
    r"catch\s*(\([^)]*\))?\s*\{\s*(//[^\n]*)?\s*\}")
TS_CATCH_RET = re.compile(
    r"catch\s*(\([^)]*\))?\s*\{\s*return(?:;|\s)")


def scan_ts(path: str) -> list[Hit]:
    path = _posix(path)
    src = open(os.path.join(ROOT, path), encoding="utf-8").read()
    hits: list[Hit] = []
    for i, line in enumerate(src.splitlines(), 1):
        if TS_CATCH_EMPTY.search(line) or TS_CATCH_RET.search(line):
            hits.append(Hit(path, i, "SILENT_CATCH", line.strip()[:120],
                            "-", "empty or return-only catch body"))
    return hits


def scan_ts_exports_routed(ts_files: list[str]) -> list[Hit]:
    """Class (dTS): src/lib exports imported ONLY by tests, never by an
    app entry (route.ts / page.tsx / layout / instrumentation / server
    scripts referenced by package.json)."""
    lib_files = [f for f in ts_files if f.startswith("src/lib/")]
    app_files = [f for f in ts_files if re.search(
        r"(route\.ts|page\.tsx|layout\.tsx|instrumentation\.ts|middleware\.ts"
        r"|opentelemetry\.ts)$", f)]
    test_files = [f for f in ts_files if "/tests/" in f or ".test." in f]
    routed_src = "".join(
        open(os.path.join(ROOT, f), encoding="utf-8").read()
        for f in app_files)
    # also: anything src/ (non-lib) importing from lib counts as routing
    consumer_src = "".join(
        open(os.path.join(ROOT, f), encoding="utf-8").read()
        for f in ts_files
        if f.startswith("src/") and not f.startswith("src/lib/"))
    # TRANSITIVE routing: a src/lib file whose exports are imported by an
    # app entry routes EVERYTHING it re-uses. Resolve the lib->lib import
    # graph to a fixed point (round-12 lesson: verifyPassword is imported by
    # src/lib/auth.ts, and auth() is NextAuth's entry — routed through a
    # chain the naive per-symbol check missed).
    lib_src = {f: open(os.path.join(ROOT, f), encoding="utf-8").read()
               for f in lib_files}
    routed_libs: set[str] = set()
    changed = True
    while changed:
        changed = False
        for lf in lib_files:
            if lf in routed_libs:
                continue
            # routed if any app entry references this module's path or any
            # of its exported symbol names
            mod_syms = set(re.findall(
                r"export\s+(?:async\s+)?(?:function|const|class)"
                r"\s+([A-Za-z_][A-Za-z0-9_]*)", lib_src[lf]))
            if any(re.search(rf"\b{re.escape(s)}\b", routed_src) for s in mod_syms) \
                    or re.search(rf"@[\w-]*lib/{re.escape(lf.split('src/lib/')[-1].rsplit('.', 1)[0])}", routed_src):
                routed_libs.add(lf); changed = True; continue
            # routed if a ROUTED lib imports from it
            mod_tail = re.escape(
                lf.split('src/lib/')[-1].rsplit('.', 1)[0])
            for other in routed_libs:
                if other != lf and re.search(
                        r"import\s[^;]*from\s+[\"'][^\"']*" + mod_tail,
                        lib_src[other]):
                    routed_libs.add(lf); changed = True; break
    hits: list[Hit] = []
    for lf in lib_files:
        for m in re.finditer(r"export\s+(?:async\s+)?(?:function|const|class)"
                             r"\s+([A-Za-z_][A-Za-z0-9_]*)",
                             lib_src[lf]):
            sym = m.group(1)
            used_in_app = re.search(rf"\b{re.escape(sym)}\b", routed_src)
            # symbol used ANYWHERE in a routed lib file = transitively routed
            used_transitively = any(
                lf2 != lf and re.search(rf"\b{re.escape(sym)}\b", lib_src[lf2])
                for lf2 in routed_libs)
            used_in_consumer = re.search(
                rf"import\s[^;]*\b{re.escape(sym)}\b[^;]*from",
                consumer_src, re.S)
            if not used_in_app and not used_in_consumer and not used_transitively:
                # flag only if a TEST imports it (tested-but-unrouted is the
                # bug shape; untested+unrouted is dead code for another tool)
                test_src = "".join(
                    open(os.path.join(ROOT, f), encoding="utf-8").read()
                    for f in test_files)
                if re.search(rf"import\s[^;]*\b{re.escape(sym)}\b", test_src):
                    hits.append(Hit(lf, 0, "EXPORT_UNROUTED", sym, "-",
                                    "exported symbol imported by tests but "
                                    "not routed through any app entry"))
    return hits


# ====================================================== class (d) cross-file
def cli_wiring_report() -> tuple[list[Hit], dict]:
    # R17-5: entry-set paths and file reads are separator-normalized below
    """The full class-(d) check for burhan/cli.py:
    every flag read by handler code must be defined by SOME add_argument
    in the same file (subparsers included). Returns hits + the sets for
    the inventory."""
    path = "burhan/cli.py"
    src = open(os.path.join(ROOT, path), encoding="utf-8").read()
    tree = ast.parse(src)
    read_flags, defined = set(), set()
    called_attrs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            called_attrs.add(node.func.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "getattr" and len(node.args) >= 2 \
                and isinstance(node.args[1], ast.Constant):
            read_flags.add(str(node.args[1].value))
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
                and node.value.id == "a" and node.attr not in called_attrs:
            read_flags.add(node.attr)
    # positional dests and add_subparsers(dest=...) are not --flags
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "add_argument" and node.args \
                and isinstance(node.args[0], ast.Constant) \
                and not str(node.args[0].value).startswith("-"):
            read_flags.discard(str(node.args[0].value))
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "dest" and isinstance(kw.value, ast.Constant):
                    read_flags.discard(str(kw.value.value))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "add_argument" and node.args \
                and isinstance(node.args[0], ast.Constant):
            flag = str(node.args[0].value)
            if flag.startswith("--"):
                defined.add(_arg_dest(flag[2:]))
            elif flag.startswith("-"):
                defined.add(_arg_dest(flag[1:]))
    # positional command names (a.cmd comparisons) are not flags
    cmds = set(re.findall(r'a\.cmd\s*==\s*"([a-z0-9_-]+)"', src))
    holes = sorted((read_flags - defined) - cmds - {"cmd"})
    hits = [Hit(path, 0, "CLI_UNREACHABLE", f"--{f}", "<handler>",
                "handler reads this option but no add_argument defines it")
             for f in holes]
    info = {"read_flags": sorted(read_flags), "defined_flags": sorted(defined),
            "commands": sorted(cmds), "holes": holes}
    return hits, info




def entrypoint_wiring_report(py_files: list[str]) -> tuple[list[Hit], dict]:
    py_files = [_posix(f) for f in py_files]
    """Class (d+) — ENTRYPOINT_UNREACHABLE, generalized from the CLI-only
    check after the round-12 dogfood catch: run_monitor_cycle had ZERO
    production callers (the scheduler imported its module for load_config
    and dropped the report) while its test suite was green. The CLI-only
    (d) check could not see it — it only checks argparse flag wiring.

    Routing semantics (RED-tuned against the REAL historical bug, then
    BLUE-verified on the fixed tree):
      - Entry files: burhan/cli.py + every scripts/**.py named by a
        workflow run: step, a package.json script (one .sh hop), or a
        production scripts/**/*.sh. Entry = the FILE is invoked.
      - The routing graph nodes are (file, defname) PAIRS, never bare
        names: the word "main" in an entry's text must not route
        `def main()` of a non-entry script (that false route hid the
        real bug in the first two detector drafts).
      - Edges: a routed def routes the defs it CALLS in the same file,
        plus cross-file calls resolved through that file's actual import
        statements (from-import by name, module.attr through the module
        alias) — imports ANYWHERE in the file, because lazy imports
        inside bodies are this codebase's documented pattern (module
        granularity: a from-import routes to the module file, not the
        exact defining file — v1's documented over-routing stance; it
        can only under-flag across module boundaries, and the ledger
        review is the backstop).
      - VALUE references (v1.3, round-24 — the _refs_of over-breadth
        fix): a routed def also routes the defs it provably references
        AS A VALUE — handler/callback registration (`ThreadingHTTPServer(
        (host, port), ApiHandler)`, `HANDLERS = [on_event]`). Provable =
        scope-resolved: a bare Name load that the binding map resolves
        to a same-file def or a repo-internal from-import. NOT routed,
        ever: attribute names of ordinary objects (client.close() is
        not a reference to a local def close()), locally-bound variable
        names, external imports, and names whose module-level binding
        is a variable (a def shadowed by a later from-import/assignment
        — last binding wins). Unprovable name collisions are NOT facts:
        the conservative direction is under-routing, never name-matching.
      - Flagged: a callable top-level FUNCTION in burhan/** (classes,
        enums, and exceptions are deliberately out of scope v1: tests
        consume them as type constructors and they are not "scheduling
        surface") that is unrouted AND referenced by tests/.
    """
    import glob as _glob

    # ---- 1. production entry files
    entries: set[str] = {"burhan/cli.py"}
    wf_text = ""
    for wf in _glob.glob(os.path.join(ROOT, ".github/workflows/*.yml")):
        wf_text += open(wf, encoding="utf-8").read()
    entries.update(re.findall(r"scripts/[\w./-]+\.py", wf_text))
    pkg_path = os.path.join(ROOT, "package.json")
    pkg_text = open(pkg_path, encoding="utf-8").read() if os.path.exists(pkg_path) else ""
    entries.update(re.findall(r"scripts/[\w./-]+\.py", pkg_text))
    sh_refs = set(re.findall(r"scripts/[\w./-]+\.sh", wf_text)) | \
              set(re.findall(r"scripts/[\w./-]+\.sh", pkg_text))
    for sh in sorted(sh_refs):
        p = os.path.join(ROOT, sh)
        if os.path.exists(p):
            entries.update(re.findall(r"scripts/[\w./-]+\.py",
                                      open(p, encoding="utf-8").read()))
    entries = {e for e in entries if os.path.exists(os.path.join(ROOT, e))}

    non_test = [f for f in py_files
                if not f.startswith(("tests/", "fixtures/"))]
    fmap = {f[:-3].replace("/", "."): f for f in non_test}

    def _bare_calls(stream) -> set[str]:
        """BARE-NAME call targets only (round-24, the _refs_of lesson
        applied to the call side): `client.close()` is a call on an
        OBJECT — the attr name alone must never route a same-file `def
        close()`. Attribute calls route only through the module-alias
        attr_calls mechanism (a resolved module/class base) — never by
        name collision."""
        return {n.func.id for n in stream
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}

    def _attr_calls(stream) -> set[tuple[str, str]]:
        """Round-26: the ALIAS attr calls of ONE execution stream —
        `alias.member()` with a bare-Name base, bound to the def whose
        stream it is (per-def / per-method / the merged stream of a
        class's public methods), resolved later against THAT file's
        mod_alias/from_imports tables. Never collected file-globally
        again (the round-26 audit catch): an attr call made inside an
        UNROUTED def or a DORMANT nested def used to leak into a
        file-global set consulted for EVERY routed def — wiring
        cross-file targets as if a connected function had made it."""
        return {(n.func.value.id, n.func.attr) for n in stream
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name)}

    def _own_scope_nodes(body_nodes):
        """Round-25 (the scope-isolation fix): yield the nodes of a
        statement list's OWN scope, in source order — WITHOUT entering
        nested def/async-def/class BODIES (a separate scope: their
        imports, parameters, and locals bind THERE, never here), but
        still yielding the nested def/class node itself (its NAME binds
        here) and its decorators/default values/bases/keywords (they
        evaluate HERE). if/try/for/while/with bodies create NO scope —
        they are followed like the enclosing statement list. Lambda
        bodies run in this scope too (walked; their arguments are
        expression-local and stay over-inclusively 'bound' per the
        documented conservative direction)."""
        for node in body_nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield node
                for d in node.decorator_list:
                    yield from _own_scope_nodes([d])
                for d in node.args.defaults:
                    yield from _own_scope_nodes([d])
                for d in node.args.kw_defaults:
                    if d:
                        yield from _own_scope_nodes([d])
                continue
            if isinstance(node, ast.ClassDef):
                yield node
                for d in node.decorator_list:
                    yield from _own_scope_nodes([d])
                for b in node.bases:
                    yield from _own_scope_nodes([b])
                for kw in node.keywords:
                    yield from _own_scope_nodes([kw.value])
                continue
            yield node
            yield from _own_scope_nodes(ast.iter_child_nodes(node))

    def _calls_own_nodes(body_nodes):
        """Round-26 (the call-side scope isolation): the statement
        stream of a scope's DIRECT EXECUTION. Unlike
        _own_scope_nodes (the round-25 BINDING traversal, which never
        enters a nested class body) this is the EXECUTION traversal:
          - a nested def/async-def statement runs HERE (its decorators,
          default values, annotations, returns evaluate in THIS scope
          and are walked) but its BODY does not — the body runs only
          when the nested def is invoked, a separate routing question
          (_exec_nodes answers it with the liveness rule);
          - a nested CLASS statement EXECUTES its body while this scope
          runs (class-creation time), so the class body IS entered —
          its plain statements run here; the METHODS inside it are
          again def statements (header only); a class-creation call is
          real execution, and the repo's 154 class-body-level calls
          (e.g. `field(...)`, `deque(...)`) ride this edge;
          - if/try/for/while/with bodies create NO scope — followed;
          - lambda bodies run in this scope — followed.
        (Governed by the round-26 audit: ast.walk() entered nested def
        bodies, leaking a dormant nested def's calls into the enclosing
        def's call set.)"""
        for node in body_nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield node
                for d in node.decorator_list:
                    yield from _calls_own_nodes([d])
                a = node.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs:
                    if arg.annotation:
                        yield from _calls_own_nodes([arg.annotation])
                if a.vararg and a.vararg.annotation:
                    yield from _calls_own_nodes([a.vararg.annotation])
                if a.kwarg and a.kwarg.annotation:
                    yield from _calls_own_nodes([a.kwarg.annotation])
                for d in a.defaults:
                    yield from _calls_own_nodes([d])
                for d in a.kw_defaults:
                    if d:
                        yield from _calls_own_nodes([d])
                if node.returns:
                    yield from _calls_own_nodes([node.returns])
                continue
            if isinstance(node, ast.ClassDef):
                yield node
                for d in node.decorator_list:
                    yield from _calls_own_nodes([d])
                for b in node.bases:
                    yield from _calls_own_nodes([b])
                for kw in node.keywords:
                    yield from _calls_own_nodes([kw.value])
                yield from _calls_own_nodes(node.body)
                continue
            yield node
            yield from _calls_own_nodes(ast.iter_child_nodes(node))

    def _scope_binding_events(body_nodes, in_class, out):
        """Round-27 (the redefinition-aware liveness): the ordered binding
        events of a def's OWN scope, in source order — 3-tuples:
          ("bind", name, node)   a nested def statement binds `name` here
          ("shadow", name, None) `name` rebound to a NON-def (an assignment
                                 target, a for/with target, an except name,
                                 a def-level import alias) — the nested def
                                 under that name is GONE from this position
                                 on (Python's own semantics)
          ("use", name, None)    `name` loaded here (a call or a value)
          ("classbind", ...)     same shapes INSIDE a nested class body —
                                 they bind the CLASS namespace, never this
                                 function scope (the tracker ignores them);
                                 loads inside the class body DO read this
                                 scope ("use" events still fire)
        A nested def's BODY is a separate scope — never entered here
        (liveness absorbs it). Comprehension targets bind the
        comprehension's OWN scope (Py3) — never a shadow here. Lambda
        bodies run in this scope — their loads count as uses."""
        for node in body_nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append(("bind" if not in_class else "classbind",
                            node.name, node))
                for d in node.decorator_list:
                    _scope_binding_events([d], in_class, out)
                a = node.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs:
                    if arg.annotation:
                        _scope_binding_events([arg.annotation], in_class,
                                              out)
                if a.vararg and a.vararg.annotation:
                    _scope_binding_events([a.vararg.annotation], in_class,
                                          out)
                if a.kwarg and a.kwarg.annotation:
                    _scope_binding_events([a.kwarg.annotation], in_class,
                                          out)
                for d in a.defaults:
                    _scope_binding_events([d], in_class, out)
                for d in a.kw_defaults:
                    if d:
                        _scope_binding_events([d], in_class, out)
                if node.returns:
                    _scope_binding_events([node.returns], in_class, out)
                continue
            if isinstance(node, ast.ClassDef):
                out.append(("bind" if not in_class else "classbind",
                            node.name, node))
                for d in node.decorator_list:
                    _scope_binding_events([d], in_class, out)
                for b in node.bases:
                    _scope_binding_events([b], in_class, out)
                for kw in node.keywords:
                    _scope_binding_events([kw.value], in_class, out)
                _scope_binding_events(node.body, True, out)
                continue
            if isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Store):
                    out.append(("shadow" if not in_class else "classbind",
                                node.id, None))
                else:
                    out.append(("use", node.id, None))
                continue
            if isinstance(node, ast.ExceptHandler):
                if node.name:
                    out.append(("shadow" if not in_class else "classbind",
                                node.name, None))
                if node.type:
                    _scope_binding_events([node.type], in_class, out)
                _scope_binding_events(node.body, in_class, out)
                continue
            if isinstance(node, ast.comprehension):
                # the target binds the comprehension's OWN scope (Py3) —
                # never a shadow here; iter/ifs still evaluate with lexical
                # lookups (their loads are uses)
                _scope_binding_events([node.iter], in_class, out)
                _scope_binding_events(node.ifs, in_class, out)
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                # a def-level import binds a module OBJECT / imported
                # symbol here — it shadows any same-named nested def from
                # this position on (Python's own semantics)
                if isinstance(node, ast.Import):
                    names = [a.asname or a.name.split(".")[0]
                             for a in node.names]
                else:
                    names = [a.asname or a.name for a in node.names]
                for nm in names:
                    out.append(("shadow" if not in_class else "classbind",
                                nm, None))
                continue
            for child in ast.iter_child_nodes(node):
                _scope_binding_events([child], in_class, out)

    def _exec_nodes(fn_node) -> list:
        """Round-26 + round-27: a def's full EXECUTION surface — the nodes
        whose execution belongs to `fn_node`:
          1. its header (decorators / default values / annotations /
             returns — they evaluate where the def statement executes);
          2. its DIRECT body stream (_calls_own_nodes: nested def headers,
             nested class bodies, if/try/loops, lambdas — but never nested
             def BODIES);
          3. the bodies of LIVE nested defs. Round-27 makes the round-26
             name-based liveness rule ORDER-AWARE (the audit catch: a
             nested def REBOUND to a non-def before the call —
             `callback = lambda: None; callback()` — never executes, yet
             its body leaked into the wiring): a use (a call or a value
             load) absorbs the nested def bound to that name AT THE
             USE'S POSITION; a non-def rebinding shadows it for every
             later use. Liveness is transitive and closure-aware — an
             absorbed def's own body may use FURTHER nested defs
             (recursively) and may close over SIBLING defs of this scope,
             resolved against the binding SNAPSHOT at the absorption
             point (the closure's late-binding semantics: the sibling
             binding visible where the enclosing def was invoked).
             Nested CLASS-body methods stay out — their names bind the
             class namespace ("classbind"), never this scope.
          A nested def used NOWHERE in this surface (nor inside any live
          nested def) is DORMANT: its body's calls are not this def's
          calls and must never wire the callee (the round-26 governing
          example: a never-invoked `dormant_function()` whose inner
          `cleanup_helper()` call must not route `def cleanup_helper`)."""
        out = list(_calls_own_nodes([fn_node])) \
            + list(_calls_own_nodes(fn_node.body))
        absorbed: set[int] = set()

        def _absorb(def_node, snap):
            # a live nested def: its header + body stream join, and its
            # own scope's events walk with the ENCLOSING snapshot seeded
            # in (its closure uses of this scope's names resolve against
            # the bindings visible at the absorption point)
            if id(def_node) in absorbed:
                return
            absorbed.add(id(def_node))
            out.extend(_calls_own_nodes([def_node]))
            out.extend(_calls_own_nodes(def_node.body))
            _walk(def_node.body, snap)

        def _walk(body_nodes, base):
            binding: dict[str, ast.AST] = dict(base)
            events: list = []
            _scope_binding_events(body_nodes, False, events)
            for kind, nm, nd in events:
                if kind == "bind":
                    binding[nm] = nd
                elif kind == "shadow":
                    binding[nm] = None
                elif kind == "use":
                    v = binding.get(nm)
                    if v is not None:
                        _absorb(v, dict(binding))
                # "classbind" — a class-namespace binding: ignored here

        _walk(fn_node.body, {})
        return out

    def _abs_mod(node, f):
        """Round-27: a from-import's ABSOLUTE dotted module against the
        importing file — relative imports resolve against the importing
        file's package (level-aware: `from .. import x` in burhan/race/a.py
        climbs TWO components — the old math always climbed one);
        absolute imports pass through. Returns "" when the climb leaves
        the engine package (nothing binds resolvable here)."""
        mod = node.module or ""
        if node.level and f.startswith("burhan/"):
            parts = f.split("/")[:-node.level]
            if len(parts) < 1:
                return ""
            pkg = ".".join(parts)
            return (pkg + "." + mod).lstrip(".") if mod else pkg
        return mod

    def _from_import_target(mod_abs, a):
        """Round-27: resolve ONE from-import binding (`from MOD import NAME
        (as ALIAS)`) against the repo tree — MOD as FILE (the classic
        round-24 rule: NAME is a symbol of that file), and NEW (the
        round-27 audit catch — the aliased-submodule shape
        `from burhan import impact as impact_mod` never resolved, so a
        genuinely wired public function looked unreachable):
          1. MOD is a repo file → NAME is its symbol;
          2. NAME is a repo-internal SUBMODULE of MOD (a file or a
             package __init__ under MOD's directory) → a MODULE alias
             binding (routes attr calls made on it);
          3. MOD is a repo-internal PACKAGE → NAME may be a symbol of
             its __init__ (from burhan.race import register).
        Returns ("sym", (file, orig)) / ("mod", file) / None (external)."""
        if mod_abs and fmap.get(mod_abs):
            return ("sym", (fmap[mod_abs], a.name))
        base = mod_abs.replace(".", "/") if mod_abs else ""
        if base:
            sub = _posix(os.path.join(base, a.name + ".py"))
            if os.path.exists(os.path.join(ROOT, sub)):
                return ("mod", sub)
            subi = _posix(os.path.join(base, a.name, "__init__.py"))
            if os.path.exists(os.path.join(ROOT, subi)):
                return ("mod", subi)
            pinit = _posix(os.path.join(base, "__init__.py"))
            if os.path.exists(os.path.join(ROOT, pinit)):
                return ("sym", (pinit, a.name))
        return None

    def _import_tables(body_nodes, f):
        """Round-24 + round-25 (the _refs_of over-breadth fix + the
        scope-isolation fix) + round-27 (the unified from-import
        resolution — see _from_import_target): the import bindings a
        statement list's OWN scope makes, resolved against the importing
        file's package. Returns (from_map, mod_map):
          from_map: local name -> (repo file, original symbol) for
            REPO-INTERNAL from-imports (symbol + alias aware); (None, None)
            for external ones — the binding exists but routes nowhere;
          mod_map:  local alias -> repo module file for `import x` /
            `from . import x` / `from PKG import SUBMODULE` when the
            module is repo-internal.
        Lazy imports INSIDE a def resolve ONLY within that def (a
        def-level alias never shadows module scope for other defs), and
        round-25 adds: an import inside a NESTED def/class body binds in
        THAT scope only — it never leaks into the enclosing def's table
        (the governing example: `from . import handler` inside a nested
        def must not change what `handler` means in the outer def);
        imports inside if/try/for/while/with belong to the enclosing
        scope and stay discoverable."""
        from_map, mod_map = {}, {}
        for node in _own_scope_nodes(list(body_nodes)):
            if isinstance(node, ast.ImportFrom):
                mod_abs = _abs_mod(node, f)
                if node.level and mod_abs == "":
                    continue   # climbed out of the package — nothing binds
                for a in node.names:
                    r = _from_import_target(mod_abs, a)
                    if r and r[0] == "sym":
                        from_map[a.asname or a.name] = r[1]
                    elif r and r[0] == "mod":
                        mod_map[a.asname or a.name] = r[1]
                    else:
                        from_map[a.asname or a.name] = (None, None)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    p = a.name.replace(".", "/") + ".py"
                    if os.path.exists(os.path.join(ROOT, p)):
                        mod_map[a.asname or a.name.split(".")[0]] = _posix(p)
        return from_map, mod_map

    def _module_scope(tree, f):
        """Round-24: the module scope, walked in SOURCE ORDER.

        Returns (value_refs, bindings):
          value_refs — the PROVABLE value references made at module level
            (def/class BODIES execute at call time and are resolved per-def
            in _def_value_refs; their decorators, defaults, and bases
            evaluate HERE and are walked), as (target file or None, name)
            pairs: (None, name) routes the same-file def; (file, name)
            routes the from-imported original.
          bindings — the module-level binding map, LAST-WINS by source
            order (Python's own semantics: a def shadowed by a later
            from-import, or by an assignment, is GONE for every later
            load):
              ("def", None, name)    a def/class statement
              ("var", None, None)    an assignment — a VARIABLE, never a
                                     def reference
              ("import", tgt, orig)  a repo-internal from-import
              ("import", None, None) an external from-import (binds,
                                     routes nowhere)
              ("modimport", tgt, N)  a repo-internal module alias
        """
        bindings: dict[str, tuple] = {}
        refs: set[tuple[str | None, str]] = set()

        def _scope_items(root):
            """(loads, stores, (base, attr) pairs) of a module-level
            statement WITHOUT descending into nested def/class scopes
            (their decorators/defaults/bases evaluate here); lambda bodies
            ARE walked (they run in this scope) with lambda args excluded."""
            loads, stores, attrs = [], [], []

            def visit(node, lam_bound):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                    for d in node.decorator_list:
                        visit(d, lam_bound)
                    if isinstance(node, ast.ClassDef):
                        for b in node.bases:
                            visit(b, lam_bound)
                        for k in node.keywords:
                            visit(k.value, lam_bound)
                    else:
                        for d in node.args.defaults:
                            visit(d, lam_bound)
                        for d in node.args.kw_defaults:
                            if d:
                                visit(d, lam_bound)
                    return
                if isinstance(node, ast.Lambda):
                    inner = set(lam_bound)
                    a = node.args
                    for arg in a.posonlyargs + a.args + a.kwonlyargs:
                        inner.add(arg.arg)
                    if a.vararg:
                        inner.add(a.vararg.arg)
                    if a.kwarg:
                        inner.add(a.kwarg.arg)
                    visit(node.body, frozenset(inner))
                    return
                if isinstance(node, ast.Name):
                    if isinstance(node.ctx, ast.Store):
                        stores.append(node.id)
                    elif isinstance(node.ctx, ast.Load) \
                            and node.id not in lam_bound:
                        loads.append(node.id)
                    return
                if isinstance(node, ast.Attribute) \
                        and isinstance(node.value, ast.Name):
                    attrs.append((node.value.id, node.attr))
                for child in ast.iter_child_nodes(node):
                    visit(child, lam_bound)

            visit(root, frozenset())
            return loads, stores, attrs

        for stmt in tree.body:
            loads, stores, attrs = _scope_items(stmt)
            for nm in loads:
                b = bindings.get(nm)
                if b is None:
                    continue        # builtin / external — no route
                if b[0] == "def":
                    refs.add((None, nm))
                elif b[0] == "import" and b[1]:
                    refs.add((b[1], b[2]))
                # "var" / "modimport" / external import — a load of a
                # variable or module OBJECT is not a def reference
            for (base, attr) in attrs:
                b = bindings.get(base)
                if b and b[0] == "modimport" and b[1]:
                    refs.add((b[1], attr))
                elif b and b[0] == "import" and b[1]:
                    # a from-imported CLASS: Class.method as a VALUE
                    # references the class AND its method def
                    refs.add((b[1], b[2]))
                    refs.add((b[1], f"{b[2]}.{attr}"))
            # apply this statement's bindings — LAST-WINS by order
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                bindings[stmt.name] = ("def", None, stmt.name)
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                fm, mm = _import_tables([stmt], f)
                for nm, (tgt, orig) in fm.items():
                    bindings[nm] = (("import", tgt, orig) if tgt
                                    else ("var", None, None))
                for nm, pth in mm.items():
                    bindings[nm] = ("modimport", pth, None)
                if isinstance(stmt, ast.Import):
                    # EXTERNAL `import x (as y)` aliases bind a module
                    # OBJECT — they shadow (and thus unroute) any earlier
                    # same-file def that carries the alias's name
                    for a in stmt.names:
                        nm = a.asname or a.name.split(".")[0]
                        if nm not in mm:
                            bindings[nm] = ("var", None, None)
            else:
                for nm in stores:
                    bindings[nm] = ("var", None, None)
        return refs, bindings

    def _def_value_refs(fn_node, f, module_bindings):
        """Round-24 + round-25: the PROVABLE value references a def makes
        — SCOPE-ISOLATED (round-25): only the def's OWN scope counts. A
        nested def/async-def/class body is a SEPARATE scope — its
        imports, parameters, and locals bind THERE and never leak into
        this def's resolution (the governing example: an import of
        `handler` inside `nested` never changes what `handlers =
        [handler]` means in the outer def); if/try/for/while/with bodies
        create NO scope and are followed; a nested def/class NAME binds
        here (a local, never a reference to a same-named module-level
        def); a nested def's decorators/default values and a nested
        class's bases evaluate HERE and are walked as this def's refs.

        Resolution order (Python's own, minus full closure precision —
        over-inclusive locally-bound = UNDER-routing, the conservative
        direction for an audit gate):
          1. a name bound in THIS def's own scope (its own parameters,
             local variables, comprehension targets, except-handler
             names, and the nested defs/classes it defines — the nested
             NAME binds here) is a LOCAL, never a def reference;
             `global`-declared names are module-scope again;
          2. a def-level import alias of this def's OWN scope (the
             lazy-import pattern, including inside if/try/loops)
             resolves to the imported symbol — repo-internal routes to
             the original, external imports bind locally (no route);
          3. otherwise the MODULE-level binding (last-wins) decides:
             def -> same-file reference, import -> the original symbol,
             var / modimport / absent -> no def reference.
        Attribute accesses (x.attr) NEVER route a same-file def by the
        attr's NAME — only bases resolvable to an imported module/class
        (a repo module alias or a from-imported symbol) make x.attr a
        provable cross-file reference. client.close() proves nothing
        about a local `def close()`."""
        def _def_own_nodes(fn_node):
            """Round-25: this def's OWN-scope node stream — its header
            (decorators / default values / annotations / returns: they
            evaluate where the def statement executes, and the old
            ast.walk(fn_node) always counted them) plus its body WITHOUT
            nested def/class bodies (yielded by _own_scope_nodes, which
            still walks the nested headers' decorators/defaults/bases)."""
            for d in fn_node.decorator_list:
                yield from _own_scope_nodes([d])
            a = fn_node.args
            for arg in a.posonlyargs + a.args + a.kwonlyargs:
                if arg.annotation:
                    yield from _own_scope_nodes([arg.annotation])
            if a.vararg and a.vararg.annotation:
                yield from _own_scope_nodes([a.vararg.annotation])
            if a.kwarg and a.kwarg.annotation:
                yield from _own_scope_nodes([a.kwarg.annotation])
            for d in a.defaults:
                yield from _own_scope_nodes([d])
            for d in a.kw_defaults:
                if d:
                    yield from _own_scope_nodes([d])
            if fn_node.returns:
                yield from _own_scope_nodes([fn_node.returns])
            yield from _own_scope_nodes(fn_node.body)

        bound: set[str] = set()
        declared_global: set[str] = set()
        # the def's OWN arguments bind in this scope (a NESTED def's
        # parameters are that nested scope's locals, never this def's)
        a = fn_node.args
        for arg in a.posonlyargs + a.args + a.kwonlyargs:
            bound.add(arg.arg)
        if a.vararg:
            bound.add(a.vararg.arg)
        if a.kwarg:
            bound.add(a.kwarg.arg)
        for n in _def_own_nodes(fn_node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                bound.add(n.id)
            elif isinstance(n, ast.arg):
                bound.add(n.arg)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                bound.add(n.name)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                ast.ClassDef)):
                bound.add(n.name)
            elif isinstance(n, ast.Global):
                declared_global.update(n.names)
        bound -= declared_global
        def_from, def_mod = _import_tables(fn_node.body, f)
        # external from-imports bind LOCALLY (no route); repo-internal
        # ones resolve below
        for nm, (tgt, orig) in def_from.items():
            if not tgt:
                bound.add(nm)
        # external `import x (as y)` aliases INSIDE the def bind a local
        # module OBJECT too — never a same-file def that shares the name
        # (round-25: only the def's OWN-scope imports count)
        for n in _def_own_nodes(fn_node):
            if isinstance(n, ast.Import):
                for a in n.names:
                    nm = a.asname or a.name.split(".")[0]
                    if nm not in def_mod:
                        bound.add(nm)
        refs: set[tuple[str | None, str]] = set()
        for n in _def_own_nodes(fn_node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                nm = n.id
                if nm in bound:
                    continue                # a local variable, not the def
                if nm in def_from:
                    tgt, orig = def_from[nm]
                    if tgt:
                        refs.add((tgt, orig))   # lazy import inside this def
                    continue
                if nm in def_mod:
                    continue             # an imported MODULE OBJECT, no route
                b = module_bindings.get(nm)
                if b is None:
                    continue             # builtin / external
                if b[0] == "def":
                    refs.add((None, nm))
                elif b[0] == "import" and b[1]:
                    refs.add((b[1], b[2]))
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                base = n.value.id
                if base in bound:
                    continue   # a LOCAL OBJECT: x.close() routes nothing
                tgt_file = def_mod.get(base)
                if tgt_file is None:
                    b = module_bindings.get(base)
                    if b and b[0] == "modimport" and b[1]:
                        tgt_file = b[1]
                    elif b and b[0] == "import" and b[1]:
                        # a from-imported CLASS: Class.method as a VALUE
                        refs.add((b[1], b[2]))
                        refs.add((b[1], f"{b[2]}.{n.attr}"))
                        continue
                if tgt_file:
                    refs.add((tgt_file, n.attr))
                # every other base (self, client, srv, a local object) is
                # an ordinary OBJECT: x.close() never routes a def close()
        return refs

    # ---- 2. per-file analysis (defs + calls + imports, cached once)
    info: dict[str, dict] = {}
    for f in non_test:
        try:
            tree = ast.parse(open(os.path.join(ROOT, f), encoding="utf-8").read())
        except Exception:  # noqa: BLE001 — other classes report parse errors
            continue
        # v1.3 (round-24): the module scope FIRST — per-def reference
        # resolution needs the module-level binding map (last-wins).
        module_refs, module_bindings = _module_scope(tree, f)
        defs: dict[str, set[str]] = {}
        # defs_attr (round-26): each def's OWN alias-attr-call edges —
        # bound to the def that makes them, never a file-global set (an
        # attr call in an UNROUTED def must not wire a connected
        # sibling's targets).
        defs_attr: dict[str, set[tuple[str, str]]] = {}
        # refs: the PROVABLE value-reference surface parallel to defs
        # (round-24): a routed def routes the defs it provably references
        # AS A VALUE (handler/callback registration), scope-resolved —
        # never by bare-name collision with a variable, an object's
        # attribute, or an imported module's alias.
        refs: dict[str, set[tuple[str | None, str]]] = {}
        # PRIVATE defs are routing NODES (a routed public def calls its
        # private helpers — they must propagate routing to what THEY call)
        # but are never FLAGGED: flagging is the public-API question only.
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # round-26: the scope-isolated execution stream, computed
                # ONCE per def — bare calls and attr calls ride the same
                # stream (nested def/class boundaries respected; USED
                # nested defs' bodies included per the liveness rule).
                stream = _exec_nodes(node)
                defs[node.name] = _bare_calls(stream)
                defs_attr[node.name] = _attr_calls(stream)
                refs[node.name] = _def_value_refs(node, f, module_bindings)
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                # v1.1 (calibration lesson): classes are routing nodes —
                # BurhanScanner.report() lazily imports and calls
                # apply_prioritization, and v1 (top-level functions only)
                # could not see it. A class routes the names its METHODS
                # call (merged), and its methods become separately routable
                # defs so the reachability is per-method, not per-file.
                methods = {m.name: m for m in node.body
                           if isinstance(m, (ast.FunctionDef,
                                             ast.AsyncFunctionDef))}
                # round-27 (the class-merge liveness): the class's merged
                # surface is its LIVE methods —
                #   - PUBLIC methods: the dispatch surface (the class used
                #     ⇒ any public method may be dispatched at runtime);
                #   - DUNDER methods (`__init__`, `__enter__`, ...): the
                #     framework dispatches them on instantiation/use;
                #   - a regular PRIVATE method joins only when a LIVE
                #     method reaches it through a self/cls/ClassName attr
                #     call or value load — TRANSITIVELY (the real repo
                #     shapes: WeakRandomPhase._family_chain → jrand.*,
                #     BurhanScanner._run_race_battery → race_pkg.register,
                #     BrowserEngine._ensure → register_driver).
                #     A private method NO live method ever reaches is DEAD
                #     surface: its calls must never wire the class's
                #     callees (the round-27 audit catch: an unused private
                #     method's callee looked production-wired through the
                #     merge and hid from the sweep's report). Private
                #     methods stay UNFLAGGED (the flag stage excludes
                #     "_"-prefixed and "."-containing names) — the class
                #     routes them, the sweep never flags them.
                streams = {nm: _exec_nodes(m) for nm, m in methods.items()}

                def _method_edges(m_stream):
                    # self/cls/ClassName attr references (a CALL or a VALUE
                    # load) — the provable method-dispatch surface inside
                    # this class
                    return {n.attr for n in m_stream
                            if isinstance(n, ast.Attribute)
                            and isinstance(n.value, ast.Name)
                            and n.value.id in ("self", "cls", node.name)}

                live = {nm for nm in methods
                        if not nm.startswith("_")
                        or (nm.startswith("__") and nm.endswith("__"))}
                changed = True
                while changed:
                    changed = False
                    for nm in sorted(live):
                        for attr in _method_edges(streams[nm]):
                            if attr in methods and attr not in live:
                                live.add(attr)
                                changed = True
                merged = set()
                merged_refs = set()
                merged_attr = set()
                for nm, m in methods.items():
                    if nm not in live:
                        continue    # dead private surface — never wired
                    m_stream = streams[nm]
                    merged |= _bare_calls(m_stream)
                    merged_attr |= _attr_calls(m_stream)
                    if not nm.startswith("_"):
                        defs[f"{node.name}.{nm}"] = _bare_calls(m_stream)
                        defs_attr[f"{node.name}.{nm}"] = \
                            _attr_calls(m_stream)
                        refs[f"{node.name}.{nm}"] = _def_value_refs(
                            m, f, module_bindings)
                        merged_refs |= refs[f"{node.name}.{nm}"]
                    else:
                        # a LIVE private method's value refs join the class's
                        # merged refs (its execution is the class's)
                        merged_refs |= _def_value_refs(m, f, module_bindings)
                defs[node.name] = merged
                refs[node.name] = merged_refs
                defs_attr[node.name] = merged_attr
        from_imports: dict[str, tuple] = {}
        mod_alias: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                # RELATIVE imports (from .prioritize import X — the engine's
                # documented lazy-import pattern) resolve against the
                # importing file's package (level-aware, round-27); absolute
                # ones against the tree. The resolution is the unified
                # _from_import_target (round-27): module-as-FILE symbol,
                # repo-internal SUBMODULE (from burhan import impact as
                # impact_mod — the audit catch), and package-__init__ symbol
                # (from burhan.race import register).
                mod_abs = _abs_mod(node, f)
                if node.level and mod_abs == "":
                    continue   # climbed out of the package — nothing binds
                for a in node.names:
                    # symbol import, ALIAS-AWARE: `from .evidence import
                    # build_proof as build_finding_proof` — the call site
                    # says build_finding_proof, the def says build_proof.
                    # Map local name -> (file, original name).
                    r = _from_import_target(mod_abs, a)
                    if not r:
                        continue       # external — no route (v1 stance)
                    if r[0] == "sym":
                        from_imports[a.asname or a.name] = r[1]
                    else:
                        mod_alias[a.asname or a.name] = r[1]
            elif isinstance(node, ast.Import):
                for a in node.names:
                    p = a.name.replace(".", "/") + ".py"
                    if os.path.exists(os.path.join(ROOT, p)):
                        mod_alias[a.asname or a.name.split(".")[0]] = p
        # round-26: the module scope's OWN execution stream — module
        # statements, top-level def/class HEADERS (they evaluate at
        # import), and top-level CLASS BODIES (a class statement runs
        # its body at import: the repo's 154 class-body-level calls
        # stay discoverable) — with NO def body entered, so no
        # subtraction trick is needed anymore (the old
        # `_calls_of(tree) - allcalls` walked every def body and
        # subtracted the per-def sets; with scope isolation the walk
        # never enters them, and a nested def's calls can no longer
        # fall through into module scope).
        module_stream = list(_calls_own_nodes(tree.body))
        info[f] = {"defs": defs,
                   "defs_attr": defs_attr,
                   "refs": refs,
                   "module_calls": _bare_calls(module_stream),
                   "module_refs": module_refs,
                   "from_imports": from_imports,
                   "mod_alias": mod_alias}

    # ---- 3. reachability from entry files
    routed: set[tuple[str, str]] = set()
    for e in entries:
        for d in info[e]["defs"]:
            routed.add((e, d))
        for c in info[e]["module_calls"]:
            if c in info[e]["defs"]:
                routed.add((e, c))
            elif c in info[e]["from_imports"]:
                tf, orig = info[e]["from_imports"][c]
                routed.add((tf, orig))
        # v1.3 (round-24): module-level VALUE references of an entry file
        # route the referenced def (e.g. `HANDLERS = [ApiHandler]` at
        # module scope of an entry script hands the class to the runtime
        # as a value) — scope-resolved, provable references only.
        for (tf, orig) in info[e]["module_refs"]:
            if tf is None:
                if orig in info[e]["defs"]:
                    routed.add((e, orig))
            elif tf in info and orig in info[tf]["defs"]:
                routed.add((tf, orig))

    changed = True
    rounds = 0
    while changed and rounds < 20:
        changed, rounds = False, rounds + 1
        for (f, d) in list(routed):
            di = info.get(f)
            if not di or d not in di["defs"]:
                continue
            for c in di["defs"][d]:
                if c in di["defs"]:
                    if (f, c) not in routed:
                        routed.add((f, c))
                        changed = True
                elif c in di["from_imports"]:
                    tgt, orig = di["from_imports"][c]
                    if tgt in info and orig in info[tgt]["defs"] \
                            and (tgt, orig) not in routed:
                        routed.add((tgt, orig))
                        changed = True
            # v1.3 (round-24 / PR-149 follow-up): VALUE references route
            # ONLY provable, scope-resolved references. `ThreadingHTTPServer(
            # (host, port), ApiHandler)` registers the handler CLASS as a
            # value and the framework dispatches do_POST → launch_scan at
            # request time, so a bare Name load of a same-file def, or of
            # a from-imported symbol, inside a ROUTED def is a routing
            # edge. NOT routed, ever: attribute names of ordinary objects
            # (client.close() never routes a def close()), names locally
            # bound as variables, external imports, and names whose
            # module-level binding is a variable (shadowed defs).
            for (tf, orig) in di["refs"].get(d, ()):
                if tf is None:
                    if orig in di["defs"] and (f, orig) not in routed:
                        routed.add((f, orig))
                        changed = True
                elif tf in info and orig in info[tf]["defs"] \
                        and (tf, orig) not in routed:
                    routed.add((tf, orig))
                    changed = True
            # round-26: attr calls are PER-DEF (defs_attr) — the routed
            # def's OWN alias attr-call edges only. (The audit catch: the
            # old file-global attr_calls set made an attr call inside an
            # UNROUTED def or a DORMANT nested def wire targets as if
            # THIS routed def had made it.)
            # resolve BOTH module aliases (import burhan.vault) and
            # from-imported names (from burhan.vault import Vault) —
            # Vault.init(...) in cli.main is a from-imported CLASS.
            # Using a from-imported class at all (even only via
            # classmethods) routes the CLASS, whose merged method calls
            # then route like any def.
            for (alias, attr) in di["defs_attr"].get(d, ()):
                src_f = di["mod_alias"].get(alias)
                if src_f is None and alias in di["from_imports"]:
                    src_f = di["from_imports"][alias][0]
                if src_f and src_f in info:
                    if alias in info[src_f]["defs"] \
                            and (src_f, alias) not in routed:
                        routed.add((src_f, alias))
                        changed = True
                    if attr in info[src_f]["defs"] \
                            and (src_f, attr) not in routed:
                        routed.add((src_f, attr))
                        changed = True

    # ---- 4. flag engine FUNCTIONS referenced only by tests
    word = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
    test_words: set[str] = set()
    for f in py_files:
        if f.startswith("tests/"):
            test_words |= set(word.findall(
                open(os.path.join(ROOT, f), encoding="utf-8").read()))

    hits: list[Hit] = []
    flagged = []
    for f in sorted(info):
        if not f.startswith("burhan/"):
            continue
        for name in sorted(info[f]["defs"]):
            if (f, name) in routed or name not in test_words:
                continue
            if name.startswith("_") or "." in name:
                # method symbols: flagged only via their class's flat call
                # merge is NOT meaningful — methods are not entry surface;
                # they route (or not) through the class. Not flagged v1.1.
                continue
            flagged.append({"file": f, "name": name})
            hits.append(Hit(f, 0, "ENTRYPOINT_UNREACHABLE", name, "-",
                            "public engine function referenced by tests "
                            "but reachable from NO production entry "
                            "point (cli/workflows/package.json/.sh; "
                            "import-resolution aware)"))
    info_out = {"entry_files": sorted(entries),
                "routed_defs": len(routed),
                "engine_public_functions": sum(len(i["defs"]) for f, i in
                                               info.items()
                                               if f.startswith("burhan/")),
                "flagged": flagged}
    return hits, info_out


def _qualifies_os_path(node: ast.AST) -> bool:
    """True for `os.path` (Attribute chain) or `os` (Name) — the import
    style varies across the tree (import os vs from os import path)."""
    if isinstance(node, ast.Name):
        return node.id == "os" or node.id == "path"
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id == "os" and node.attr == "path"
    return False

def _arg_dest(flag: str) -> str:
    """argparse dest normalization: --auth-header -> auth_header."""
    return flag.replace("-", "_")

# ================================================================== ledger
def load_ledger():
    if not os.path.exists(LEDGER_PATH):
        return []
    return json.load(open(LEDGER_PATH, encoding="utf-8"))["entries"]


def match_ledger(hit, entries):
    for e in entries:
        if hit["file"] != e["file"]:
            continue
        try:
            if re.search(e["code"], hit["code"]):
                return e
        except re.error:
            continue
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ci-gate", action="store_true",
                    help="engine hits (burhan/**, src/**) must all match the "
                         "review ledger or be marked fixed")
    args = ap.parse_args()

    py_files, ts_files = tracked_files()
    all_hits: list[dict] = []
    for f in py_files:
        all_hits.extend(h.as_dict() for h in scan_py(f))
    for f in ts_files:
        all_hits.extend(h.as_dict() for h in scan_ts(f))
    all_hits.extend(h.as_dict() for h in scan_ts_exports_routed(ts_files))
    cli_hits, cli_info = cli_wiring_report()
    all_hits.extend(h.as_dict() for h in cli_hits)
    ep_hits, ep_info = entrypoint_wiring_report(py_files)
    all_hits.extend(h.as_dict() for h in ep_hits)

    entries = load_ledger()
    ledgered, unmatched_engine, non_engine = [], [], []
    for h in all_hits:
        m = match_ledger(h, entries)
        if m:
            h["ledger"] = m["id"]
            h["verdict"] = "LEDGERED(%s)" % m["class"]
            ledgered.append(h)
        elif h["file"].startswith(("burhan/", "src/")):
            h["verdict"] = "UNMATCHED"
            unmatched_engine.append(h)
        else:
            h["verdict"] = "NON_ENGINE"
            non_engine.append(h)

    os.makedirs(OUT_DIR, exist_ok=True)
    out_json = os.path.join(OUT_DIR, "quantum-sweep-inventory.json")
    from collections import Counter
    inventory = {
        "when": subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"],
                               capture_output=True, text=True).stdout.strip(),
        "scanned": {"python_files": len(py_files), "ts_files": len(ts_files)},
        "raw_counts_by_class": dict(Counter(h["class"] for h in all_hits)),
        "cli_wiring": cli_info,
        "entrypoint_wiring": {"entry_files": len(ep_info["entry_files"]),
                              "routed_defs": ep_info["routed_defs"],
                              "engine_public_functions": ep_info["engine_public_functions"],
                              "flagged": ep_info["flagged"]},
        "total": len(all_hits),
        "hits": all_hits,
    }
    json.dump(inventory, open(out_json, "w"), indent=1, ensure_ascii=False)

    print("scanned: %d py + %d ts files | raw hits: %d" %
          (len(py_files), len(ts_files), len(all_hits)))
    print("raw counts by class:", dict(Counter(h["class"] for h in all_hits)))
    print("verdicts: ledgered=%d engine-unmatched=%d non-engine=%d" %
          (len(ledgered), len(unmatched_engine), len(non_engine)))
    print("engine-unmatched by class:",
          dict(Counter(h["class"] for h in unmatched_engine)))
    print("inventory -> %s" % out_json)

    if args.ci_gate:
        if unmatched_engine:
            print("\nCI GATE: %d engine hits without a ledger entry:" %
                  len(unmatched_engine))
            for h in unmatched_engine:
                print("  %s:%d %s | %s | %s" %
                      (h["file"], h["line"], h["class"], h["code"][:90],
                       h.get("detail", "")[:80]))
            return 1
        print("CI GATE: PASS — every engine hit is ledgered or fixed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
