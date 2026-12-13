# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Choose the database and isolation test files a pull request can affect.

Usage:
    python3 -I scripts/ci_select.py <base> <head>     (run at the root of the tree under test)

With ``--full <shards>`` it lists the whole suite, in at most that many shards. Either way it
prints the reasons, then these lines, which are also appended to ``$GITHUB_OUTPUT``:

    mode=full|selected
    db_shards=[{"shard": "1", "paths": "tests/m06/test_agents.py ..."}, ...]
    db_none=true|false
    isolation=tests/isolation/test_api_isolation.py ...
    isolation_none=true|false

WHAT DECIDES. Everything is FULL unless every changed path is one this file can trace:

* a ``.py`` file of a feature module (``src/oaf_api/mNN_*``, the event worker, the scheduler, or the
  two application factories), modified or added, outside migrations and outside ``SHARED``;
* a test file or a test helper, which is traced through the tests' own imports;
* ``openapi/v1.json``, which selects every test file that mentions the document;
* a workflow file other than ``test.yml``, which no heavy test reads (``tests/test_ci_select.py``
  holds that): it selects nothing;
* documentation, by the rule of ``ci_docs_only.py``'s extension list.

The kernel pin, the lock file, a migration, a data file under ``src``, a ``conftest.py``,
``tests/dbsupport.py``, ``test.yml``, a script, the gateway (``m12_outside_doors``), ``oaf_api/db``,
settings and every other shared file are not on that list, so they are FULL. So is a deleted or
renamed source file, an empty or unreadable range, and any exception. A new kind of path is FULL
until somebody traces it.

HOW A CHANGE IS TRACED. The graph is read from the tree under test with ``ast``; nothing is imported
and there is no table to maintain. Importing ``oaf_api.app`` imports every module, so a graph of
whole files would select everything for everything. The graph is therefore of SYMBOLS: a test file
reaches the functions, classes and constants it names, and whatever those name in turn. Using any
symbol of a module also reaches that module's own import-time code -- every top-level statement but
a plain literal, with class bodies, decorators, calls in annotations and defaults -- and its
decorated functions (a route handler is reachable through its router). Importing a module at all,
used or not, reaches that code when it calls a function or class of this package or is a bare
statement. Where the reader cannot tell which symbol is meant -- a module passed as a value,
``import *``, a dotted name in a string -- it takes the whole module. A test that reads the source
tree itself (``WIDE``) is always selected.

WHAT KEEPS IT HONEST. ``tests/ci_reach.py`` records, on every run, each test file's executed source
files, and FAILS the run if a test file executed one this graph says it cannot reach. The full suite
runs on every push to main, so a wrong edge turns main red rather than staying quiet.

THE LIMITS. A module that fails to import at all is caught by the unselected ``test`` job
(``tests/test_ci_select.py`` imports every one). Code a test starts in another process is traced
only through the names in its text. And the recorder sees function calls, not reads of a constant,
so an edge made only of a constant rests on the graph.

CI runs this file from the BASE revision, as it does ``ci_docs_only.py``: a pull request cannot edit
the selector to skip its own tests. A base without this file is FULL. Standard library only.
"""

import ast
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

# The two heavy jobs' test directories. tests/test_ci_select.py holds the lists in the workflows to
# this one, and holds every test directory to being in exactly one job.
DB_SUITES = (
    "tests/db",
    "tests/contract",
    "tests/m01",
    "tests/m02",
    "tests/m03",
    "tests/m04",
    "tests/m05",
    "tests/m06",
    "tests/m08",
    "tests/m13",
    "tests/m15",
    "tests/m17",
    "tests/m18",
    "tests/events",
    "tests/m12/test_rate_limit_db.py",
)
ISOLATION = "tests/isolation"

SHARDS = 3

PACKAGE = "oaf_api"
FEATURE = re.compile(r"^src/oaf_api/(m\d\d_\w+|events|scheduler|starters|transfer)/")
FACTORIES = frozenset({"src/oaf_api/app.py", "src/oaf_api/auth_app.py"})
# Feature directories treated as shared all the same: the gateway every request passes through.
SHARED = ("src/oaf_api/m12_outside_doors/",)
TEST_CODE = re.compile(r"^tests/(?:\w+/)*\w+\.py$")
# Test support that is not traced: fixtures reach a test by name, not by import.
TEST_SHARED = re.compile(
    r"(^|/)conftest\.py$|^tests/(dbsupport|conftest_seed|admission_file|ci_reach|__init__)\.py$"
)
OPENAPI = "openapi/v1.json"
MENTIONS_OPENAPI = re.compile(r"v1\.json|openapi")
# A test whose text matches reads the source tree, so any source change may matter to it.
WIDE = re.compile(
    r"""["']src/|["']src["'](?!\s*/\s*["']oaf_runner["'])|["']oaf_api["']|["']oaf_api/|walk_packages|iter_modules|glob\([^)]*\.py["']"""
)
DOTTED = re.compile(r"\b(?:oaf_api|tests)(?:\.\w+)+")
# Decorators that do not hand the function to anything: the function is reached only by its name.
PLAIN_DECORATORS = frozenset(
    "dataclass staticmethod classmethod property contextmanager asynccontextmanager cache "
    "lru_cache overload final runtime_checkable abstractmethod cached_property wraps".split()
)

INIT = "<init>"  # a module's import-time code, and what it hands out: reached by using the module
LOAD = "<load>"  # what merely importing a module runs: reached by importing it, used or not
ALL = "<all>"  # every symbol of a module
Node = tuple[str, str]  # (dotted module, symbol or INIT or ALL)


def module_name(path: str) -> str:
    parts = path.removesuffix(".py").split("/")
    if parts[0] == "src":
        parts = parts[1:]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _root(node: ast.expr) -> str | None:
    while isinstance(node, ast.Attribute | ast.Call | ast.Subscript):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else None


def _last(node: ast.expr) -> str | None:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else None


def _literal(node: ast.expr | None) -> bool:
    """Whether evaluating an assigned value runs nothing and reads nothing."""
    try:
        ast.literal_eval(node or "None")
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return False
    return True


def _called(annotations: Iterable[ast.expr | None]) -> list[ast.AST]:
    """The annotations that call something. Evaluating any other one only reads names."""
    return [a for a in annotations if a and any(isinstance(n, ast.Call) for n in ast.walk(a))]


def _import_time(stmt: ast.stmt) -> list[ast.AST]:
    """The parts of a top-level statement that run when its module is imported."""
    if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
        a = stmt.args
        named = [*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, (a.vararg, a.kwarg))]
        return [
            *stmt.decorator_list,
            *a.defaults,
            *(d for d in a.kw_defaults if d is not None),
            *_called([stmt.returns, *(arg.annotation for arg in named)]),
        ]
    if isinstance(stmt, ast.ClassDef):
        parts: list[ast.AST] = [
            *stmt.decorator_list,
            *stmt.bases,
            *(k.value for k in stmt.keywords),
        ]
        for inner in stmt.body:
            parts += _import_time(inner)
        return parts
    if isinstance(stmt, ast.Import | ast.ImportFrom | ast.TypeAlias):
        return []
    if isinstance(stmt, ast.Assign | ast.AnnAssign) and _literal(stmt.value):
        return _called([stmt.annotation]) if isinstance(stmt, ast.AnnAssign) else []
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return []  # a docstring
    return [stmt]


def _bound(target: ast.expr) -> list[str] | None:
    """The plain names an assignment target binds, or None when it does anything else."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Tuple | ast.List):
        out: list[str] = []
        for t in target.elts:
            names = _bound(t)
            if names is None:
                return None
            out += names
        return out
    return None


class Module:
    """One source file: its symbols and what each one's text refers to."""

    def __init__(self, name: str, path: str, tree: ast.Module) -> None:
        self.name, self.path = name, path
        self.package = name if path.endswith("/__init__.py") else name.rpartition(".")[0]
        # local name -> what an import bound it to: (module, symbol), or (module, None).
        self.aliases: dict[str, set[tuple[str, str | None]]] = {}
        self.star = False
        # symbol -> the statements that define it
        self.symbols: dict[str, list[ast.stmt]] = {}
        self.init: list[ast.AST] = []
        self.imports: list[ast.Import | ast.ImportFrom] = []  # that run when this one is imported
        self.exported: set[str] = set()  # decorated functions: reached by using the module at all
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                self._alias(node)
        for stmt in tree.body:
            self._define(stmt)
            self.init += _import_time(stmt)
            if not isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                self.imports += [
                    n for n in ast.walk(stmt) if isinstance(n, ast.Import | ast.ImportFrom)
                ]

    def import_base(self, node: ast.ImportFrom) -> str:
        if not node.level:
            return node.module or ""
        parts = self.package.split(".")
        parts = parts[: len(parts) - node.level + 1]
        return ".".join([*parts, node.module] if node.module else parts)

    def _alias(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for a in node.names:
                local = a.asname or a.name.split(".")[0]
                target = a.name if a.asname else a.name.split(".")[0]
                self.aliases.setdefault(local, set()).add((target, None))
            return
        base = self.import_base(node)
        for a in node.names:
            if a.name == "*":
                self.star = True
                self.aliases.setdefault("*", set()).add((base, "*"))
            else:
                self.aliases.setdefault(a.asname or a.name, set()).add((base, a.name))

    def _define(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            self.symbols.setdefault(stmt.name, []).append(stmt)
            if any(_last(d) not in PLAIN_DECORATORS for d in stmt.decorator_list):
                self.exported.add(stmt.name)
        elif isinstance(stmt, ast.Assign | ast.AnnAssign | ast.TypeAlias):
            if isinstance(stmt, ast.Assign):
                targets: list[ast.expr] = list(stmt.targets)
            else:
                targets = [stmt.target if isinstance(stmt, ast.AnnAssign) else stmt.name]
            names = [_bound(t) for t in targets]
            for name in (n for group in names for n in group or ()):
                self.symbols.setdefault(name, []).append(stmt)
        elif isinstance(stmt, ast.Import | ast.ImportFrom):
            return  # an import alone is not a use
        else:
            # An expression, `if`, `try`, loop: names it binds belong to INIT.
            for node in ast.walk(stmt):
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                    self.symbols.setdefault(node.name, []).append(node)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    self.symbols.setdefault(node.id, [])


class Graph:
    """The symbol graph of ``src/oaf_api`` and ``tests``."""

    def __init__(self, files: dict[str, str]) -> None:
        self.modules: dict[str, Module] = {}
        self.text = files
        for path, text in files.items():
            name = module_name(path)
            self.modules[name] = Module(name, path, ast.parse(text, path))
        self._edges: dict[Node, frozenset[Node]] = {}

    # ---- resolving a reference

    def symbol(self, module: str, name: str) -> set[Node]:
        """What ``module.name`` is."""
        if f"{module}.{name}" in self.modules and not self._defines(module, name):
            return {(f"{module}.{name}", ALL)}
        m = self.modules.get(module)
        if m is None:
            return set()
        return {(module, name if self._defines(module, name) else ALL)}

    def _defines(self, module: str, name: str) -> bool:
        m = self.modules.get(module)
        return m is not None and (name in m.symbols or name in m.aliases)

    def _dotted(self, dotted: str) -> set[Node]:
        """A dotted name in text: the longest module it starts with, whole."""
        while dotted:
            if dotted in self.modules:
                return {(dotted, ALL)} if dotted != PACKAGE else set()
            dotted = dotted.rpartition(".")[0]
        return set()

    def _chain(self, module: str, attrs: list[str]) -> set[Node]:
        """``module.a.b...`` where ``module`` is a module object."""
        while attrs and f"{module}.{attrs[0]}" in self.modules:
            module, attrs = f"{module}.{attrs[0]}", attrs[1:]
        if module not in self.modules:
            return set()
        return self.symbol(module, attrs[0]) if attrs else {(module, ALL)}

    def _name(self, m: Module, name: str, attrs: list[str]) -> set[Node]:
        out: set[Node] = set()
        if name in m.symbols:
            out.add((m.name, name))
        for target, sym in m.aliases.get(name, ()):
            if sym is None:
                out |= self._chain(target, attrs)
            elif f"{target}.{sym}" in self.modules and not self._defines(target, sym):
                out |= self._chain(f"{target}.{sym}", attrs)
            else:
                out |= self.symbol(target, sym)
        return out

    def refs(self, m: Module, body: ast.AST) -> set[Node]:
        out: set[Node] = set()
        chained: set[int] = set()
        for node in ast.walk(body):
            if isinstance(node, ast.Attribute) and id(node) not in chained:
                attrs: list[str] = []
                at: ast.expr = node
                while isinstance(at, ast.Attribute):
                    chained.add(id(at))
                    attrs.insert(0, at.attr)
                    at = at.value
                if isinstance(at, ast.Name):
                    chained.add(id(at))
                    out |= self._name(m, at.id, attrs)
            elif isinstance(node, ast.Name) and id(node) not in chained:
                out |= self._name(m, node.id, [])
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                for dotted in DOTTED.findall(node.value):
                    out |= self._dotted(dotted)
                # A quoted annotation, or a name handed to getattr/monkeypatch.
                if node.value.isidentifier():
                    out |= self._name(m, node.value, [])
        return out

    def _loaded(self, m: Module) -> set[Node]:
        """The modules that importing ``m`` imports."""
        out: set[Node] = {(m.name.rpartition(".")[0], LOAD)}
        for node in m.imports:
            if isinstance(node, ast.Import):
                out |= {(a.name, LOAD) for a in node.names}
            else:
                base = m.import_base(node)
                out |= {(base, LOAD), *((f"{base}.{a.name}", LOAD) for a in node.names)}
        return {(name, sym) for name, sym in out if name in self.modules}

    def runs_project_code(self, m: Module) -> bool:
        """Whether importing ``m`` calls a function or class of this package, or is a bare
        statement -- as against building a constant or a router out of libraries."""
        for part in m.init:
            if not isinstance(part, ast.expr | ast.Assign | ast.AnnAssign):
                return True
            for node in ast.walk(part):
                if not isinstance(node, ast.Call):
                    if node is part and isinstance(node, ast.Name | ast.Attribute):
                        called: ast.expr = node  # a bare decorator is a call
                    else:
                        continue
                else:
                    called = node.func
                if any(self._callable(n) for n in self.refs(m, called)):
                    return True
        return False

    def _callable(self, node: Node, depth: int = 0) -> bool:
        """Whether a symbol is a function or a class, or may be."""
        m = self.modules[node[0]]
        if not m.path.startswith("src/"):
            return False
        found = m.symbols.get(node[1])
        if found is not None:
            return any(not isinstance(s, ast.Assign | ast.AnnAssign | ast.TypeAlias) for s in found)
        return node[1] == ALL or (
            depth < 9 and any(self._callable(n, depth + 1) for n in self._name(m, node[1], []))
        )

    # ---- edges

    def edges(self, node: Node) -> frozenset[Node]:
        if node not in self._edges:
            self._edges[node] = frozenset(self._compute(node))
        return self._edges[node]

    def _compute(self, node: Node) -> set[Node]:
        name, sym = node
        m = self.modules.get(name)
        if m is None:
            return set()
        out: set[Node] = set()
        if sym == LOAD:
            out |= self._loaded(m)
            if self.runs_project_code(m):
                out.add((name, INIT))
            return out
        if sym == INIT:
            out.add((name, LOAD))
            for stmt in m.init:
                out |= self.refs(m, stmt)
            out |= {(name, s) for s in m.exported}
            parent = name.rpartition(".")[0]
            if parent in self.modules:
                out.add((parent, INIT))
            return out
        out.add((name, INIT))
        if m.star:
            for target, _ in m.aliases["*"]:
                out.add((target, ALL))
        if sym == ALL:
            out |= {(name, s) for s in (*m.symbols, *m.aliases)}
            return out
        for stmt in m.symbols.get(sym, ()):
            out |= self.refs(m, stmt)
        if sym not in m.symbols:
            out |= self._name(m, sym, [])  # a re-export
        return out

    def reach(self, roots: Iterable[Node]) -> set[Node]:
        seen = set(roots)
        stack = list(seen)
        while stack:
            for n in self.edges(stack.pop()):
                if n not in seen:
                    seen.add(n)
                    stack.append(n)
        return seen

    def files_of(self, nodes: Iterable[Node]) -> set[str]:
        """The files whose code is among these nodes. Being imported and no more is not."""
        return {self.modules[m].path for m, sym in nodes if m in self.modules and sym != LOAD}

    # ---- what one test file reaches

    def test_reach(self, path: str, scripts: dict[str, str]) -> set[str]:
        """Every file of the graph that one test file can reach, itself included."""
        support = self._support(path)
        roots: set[Node] = {(m, ALL) for m in support}
        for m in support:
            text = self.text[self.modules[m].path]
            for command, module in scripts.items():
                if command in text:
                    roots.add((module, ALL))
        return self.files_of(self.reach(roots))

    def _support(self, path: str) -> set[str]:
        """The test file, and every conftest above it."""
        out = {module_name(path)}
        parts = path.split("/")[:-1]
        while parts:
            name = ".".join([*parts, "conftest"])
            if name in self.modules:
                out.add(name)
            parts.pop()
        return out

    def is_wide(self, path: str, reached: set[str]) -> bool:
        """Whether a test file, or a test module it uses, reads the source tree."""
        own = (p for p in reached if p.startswith("tests/") and not TEST_SHARED.search(p))
        return any(WIDE.search(self.text[p]) for p in own)


# ------------------------------------------------------------------------------ the tree


def read_tree(root: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for top in ("src/oaf_api", "tests"):
        for p in sorted((root / top).rglob("*.py")):
            files[p.relative_to(root).as_posix()] = p.read_text(encoding="utf-8")
    return files


def console_scripts(pyproject: str) -> dict[str, str]:
    """``oaf-admin`` -> the module that implements it."""
    return dict(re.findall(r'^(oaf-[\w-]+) = "(oaf_api[\w.]*):', pyproject, re.M))


def test_files(files: Iterable[str], suites: Iterable[str]) -> list[str]:
    def within(path: str) -> bool:
        return any(path == s or path.startswith(s + "/") for s in suites)

    found = sorted(p for p in files if p.rsplit("/", 1)[-1].startswith("test_") and within(p))
    for p in found:  # they become words of a shell command and lines of $GITHUB_OUTPUT
        if not re.fullmatch(r"[\w./-]+", p):
            raise ValueError(f"not a path this selector will name: {p!r}")
    return found


# ------------------------------------------------------------------------------ deciding


OTHER_WORKFLOW = re.compile(r"^\.github/workflows/(?!test\.ya?ml$)[^/]+\.ya?ml$")


def traceable(path: str, status: str) -> str | None:
    """Why this changed path cannot be traced, or None when it can."""
    if status not in "AM":
        return "deleted, renamed or retyped"
    if path.endswith(".md") and not path.startswith(
        ("src/", "tests/", ".github/", "scripts/", "measurements/", "platform-packages/")
    ):
        return None
    if OTHER_WORKFLOW.match(path):
        return None
    if path.startswith(SHARED):
        return "shared code"
    if path in FACTORIES or path == OPENAPI:
        return None
    if FEATURE.match(path):
        if "/migrations/" in path:
            return "a migration"
        if path.endswith("/__init__.py"):
            return "a package's __init__"
        return None if path.endswith(".py") else "a data file, whose readers are not traced"
    if TEST_SHARED.search(path):
        return "shared test support"
    if TEST_CODE.match(path):
        return None
    return "not a path this selector traces"


def changed_files(changes: list[tuple[str, str]]) -> tuple[set[str], bool]:
    """(the ``.py`` files a change counts as touching, whether it touches the API document)."""
    touched: set[str] = set()
    document = False
    for _, path in changes:
        if path == OPENAPI:
            document = True
        elif path.endswith(".py"):
            touched.add(path)
        # documentation and another workflow touch nothing
    return touched, document


Reach = dict[str, tuple[set[str], bool]]


def reach_of(files: dict[str, str], pyproject: str, tests: Iterable[str]) -> Reach:
    """Per test file: every file it can reach, and whether it reads the source tree."""
    graph = Graph(files)
    scripts = console_scripts(pyproject)
    out: Reach = {}
    for test in tests:
        reached = graph.test_reach(test, scripts)
        out[test] = reached, graph.is_wide(test, reached)
    return out


def select(
    files: dict[str, str],
    pyproject: str,
    changes: list[tuple[str, str]],
    universe: list[str],
    reach: Reach | None = None,
) -> tuple[dict[str, str] | None, list[str]]:
    """({test file: why}, report lines), or (None, lines) for FULL.

    ``reach`` is ``reach_of`` this very tree, for a caller that asks more than once.
    """
    lines: list[str] = []
    if not changes:
        return None, ["full  <no changed paths: cannot tell>"]
    full = False
    for status, path in changes:
        why = traceable(path, status)
        lines.append(
            f"{'full ' if why else 'trace'}  {status} {path}" + (f"  ({why})" if why else "")
        )
        full = full or why is not None
    if full:
        return None, lines
    missing = [p for s, p in changes if p.endswith(".py") and p not in files]
    if missing:
        return None, [*lines, f"full  <changed but not in the tree under test: {missing}>"]
    touched, document = changed_files(changes)
    if not touched and not document:
        return {}, lines
    if reach is None:
        reach = reach_of(files, pyproject, universe)
    source = any(p.startswith("src/") for p in touched)
    chosen: dict[str, str] = {}
    unseen = {p for p in touched if p.startswith("src/")}
    for test in universe:
        reached, wide = reach[test]
        unseen -= reached
        hit = sorted(reached & touched)
        if hit:
            chosen[test] = hit[0]
        elif source and wide:
            chosen[test] = "reads the source tree"
        elif document and any(
            MENTIONS_OPENAPI.search(files[p]) for p in reached if p.startswith("tests/")
        ):
            chosen[test] = OPENAPI
    if unseen:  # more likely a hole in the graph than a file nothing tests
        return None, [*lines, f"full  <no test file reaches {', '.join(sorted(unseen))}>"]
    return chosen, lines


# ------------------------------------------------------------------------------ shards


def shard(tests: list[str], weights: dict[str, float], count: int) -> list[dict[str, str]]:
    """``tests`` in at most ``count`` groups of similar weight; one empty group when there are none.

    An unknown file weighs the median, so a new file is neither free nor enormous.
    """
    known = sorted(weights.values())
    default = known[len(known) // 2] if known else 1.0
    groups: list[tuple[float, list[str]]] = [(0.0, []) for _ in range(count)]
    for t in sorted(tests, key=lambda t: (-weights.get(t, default), t)):
        i = min(range(len(groups)), key=lambda i: groups[i][0])
        groups[i] = (groups[i][0] + weights.get(t, default), [*groups[i][1], t])
    filled = [sorted(g) for _, g in groups if g] or [[]]
    return [{"shard": str(i), "paths": " ".join(g)} for i, g in enumerate(filled, 1)]


# Worker-seconds per shard; four workers, so about eight minutes of a runner. Every extra shard is
# about two minutes of setup (sync, collection, and a template database per worker) that buys a
# shorter wait, so a selection smaller than this stays in one.
SHARD_SECONDS = 2000.0
# Each test file's seconds in a full run, from the REACH lines tests/ci_reach.py prints (run
# 46598118201). It only balances the shards and cannot change which files run.
WEIGHTS = "scripts/ci_test_seconds.json"


def shard_count(tests: list[str], weights: dict[str, float]) -> int:
    total = sum(weights.get(t, 0.0) for t in tests)
    return max(1, min(SHARDS, round(total / SHARD_SECONDS)))


def git(*args: str) -> str:
    r = subprocess.run(["git", *args], capture_output=True, check=True)
    return r.stdout.decode()


_SHA = re.compile(r"^[0-9a-f]{40,64}$")


def changes_of(base: str, head: str) -> list[tuple[str, str]]:
    """(status, path) from the merge base of base and head to head."""
    if not (_SHA.match(base) and _SHA.match(head)) or not base.strip("0"):
        raise ValueError(f"no usable range {base!r}...{head!r}")
    raw = git("diff", "--no-renames", "--name-status", "-z", f"{base}...{head}")
    fields = raw.split("\0")[:-1]
    return list(zip(fields[::2], fields[1::2], strict=True))


def plan(
    root: Path, span: tuple[str, str] | None, most: int = SHARDS
) -> tuple[dict[str, str], list[str]]:
    """(the outputs, report lines). ``span`` is (base, head); None asks for the whole suite.

    ``most`` is the most database shards to make.
    """
    files = read_tree(root)
    db = test_files(files, DB_SUITES)
    isolation = test_files(files, [ISOLATION])
    weights: dict[str, float] = {}
    lines: list[str] = []
    try:
        weights = {k: float(v) for k, v in json.loads((root / WEIGHTS).read_text()).items()}
    except (OSError, ValueError) as exc:  # balance only: never what runs
        lines.append(f"note   no shard weights ({exc})")
    chosen: dict[str, str] | None = None
    try:
        if span is None:
            lines.append("full  <asked for the whole suite>")
        else:
            pyproject = (root / "pyproject.toml").read_text()
            chosen, why = select(files, pyproject, changes_of(*span), db + isolation)
            lines += why
    except Exception as exc:  # any doubt is the full suite
        chosen = None
        lines.append(f"full  <error: {exc!r}: cannot tell>")
    if chosen is None:
        picked_db, picked_iso, mode = db, isolation, "full"
    else:
        picked_db = [t for t in db if t in chosen]
        picked_iso = [t for t in isolation if t in chosen]
        mode = "selected"
        lines += [f"run   {t}  ({w})" for t, w in sorted(chosen.items())]
    lines.append(
        f"{mode}: {len(picked_db)} of {len(db)} database test files, "
        f"{len(picked_iso)} of {len(isolation)} isolation test files"
    )
    shards = shard(picked_db, weights, min(most, shard_count(picked_db, weights)))
    return {
        "mode": mode,
        "db_shards": json.dumps(shards),
        "db_none": "false" if picked_db else "true",
        "isolation": " ".join(picked_iso),
        "isolation_none": "false" if picked_iso else "true",
    }, lines


def main(argv: list[str]) -> int:
    if argv[1:2] == ["--full"] and len(argv) == 3 and argv[2].isdigit() and int(argv[2]):
        outputs, lines = plan(Path.cwd(), None, int(argv[2]))
    elif len(argv) == 3:
        outputs, lines = plan(Path.cwd(), (argv[1], argv[2]))
    else:
        print("usage: ci_select.py <base> <head> | --full <shards>", file=sys.stderr)
        return 2
    text = "".join(f"{k}={v}\n" for k, v in outputs.items())
    print("\n".join(lines))
    print(text, end="")
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a") as f:
            f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
