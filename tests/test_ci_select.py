# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The test selection for a pull request (scripts/ci_select.py) and its wiring in test.yml.

``tests/ci_reach.py`` is the other half: it fails a heavy run in which a test executed a source file
the graph says it cannot reach. Its own cases are at the end.
"""

import ast
import functools
import importlib
import itertools
import json
import pkgutil
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import oaf_api
from tests import ci_reach

ROOT = Path(__file__).resolve().parent.parent
TEST_YML = (ROOT / ".github" / "workflows" / "test.yml").read_text()
MERGE_YML = (ROOT / ".github" / "workflows" / "merge-result.yml").read_text()

sel = ci_reach.load_selector()
FILES = sel.read_tree(ROOT)
PYPROJECT = (ROOT / "pyproject.toml").read_text()
UNIVERSE = sel.test_files(FILES, [*sel.DB_SUITES, sel.ISOLATION])


@functools.cache
def real_reach() -> Any:
    return sel.reach_of(FILES, PYPROJECT, UNIVERSE)


def chosen_for(*paths: str) -> dict[str, str] | None:
    """What a modification of these paths selects, on this tree."""
    changes = [("M", p) for p in paths]
    chosen: dict[str, str] | None = sel.select(FILES, PYPROJECT, changes, UNIVERSE, real_reach())[0]
    return chosen


# ------------------------------------------------------------------- one list of heavy suites


def _ignored(text: str) -> set[str]:
    return set(re.findall(r"--ignore=(\S+)", text))


def test_the_suites_listed_here_are_the_ones_the_light_jobs_leave_out() -> None:
    heavy = {*sel.DB_SUITES, sel.ISOLATION}
    assert _ignored(TEST_YML) == heavy
    assert _ignored(MERGE_YML) == heavy


def test_the_default_matrix_is_every_database_suite() -> None:
    m = re.search(r"outputs\.db_shards \|\| '(\[.*?\])'\)", TEST_YML)
    assert m is not None
    assert json.loads(m[1]) == [{"shard": "all", "paths": " ".join(sel.DB_SUITES)}]
    assert f"outputs.isolation || '{sel.ISOLATION}' }}}}" in TEST_YML


def test_every_suite_exists_and_holds_tests() -> None:
    for suite in (*sel.DB_SUITES, sel.ISOLATION):
        assert sel.test_files(FILES, [suite]), suite


def test_the_whole_suite_is_every_test_file_once() -> None:
    outputs, _ = sel.plan(ROOT, None)
    assert outputs["mode"] == "full"
    shards = [s["paths"].split() for s in json.loads(outputs["db_shards"])]
    listed = [p for s in shards for p in s] + outputs["isolation"].split()
    assert sorted(listed) == sorted(set(listed)) == sorted(UNIVERSE)
    on_disk = {
        p.relative_to(ROOT).as_posix()
        for suite in (*sel.DB_SUITES, sel.ISOLATION)
        for p in ([ROOT / suite] if suite.endswith(".py") else (ROOT / suite).rglob("test_*.py"))
    }
    assert set(listed) == on_disk
    assert (outputs["db_none"], outputs["isolation_none"]) == ("false", "false")


def test_one_shard_holds_the_whole_suite_too() -> None:
    (only,) = json.loads(sel.plan(ROOT, None, 1)[0]["db_shards"])
    assert only["paths"].split() == sel.test_files(FILES, sel.DB_SUITES)


# pytest also collects `*_test.py`: a file named that way would be in no shard.
def test_no_heavy_test_file_has_a_name_the_lists_would_miss() -> None:
    heavy = (*sel.DB_SUITES, sel.ISOLATION)
    assert [
        p for p in FILES if p.startswith(heavy) and re.search(r"/(?!test_)\w+_test\.py$", p)
    ] == []


# ---------------------------------------------------------------------- what is always FULL


@pytest.mark.parametrize(
    "path",
    [
        "pyproject.toml",
        "uv.lock",
        "Dockerfile",
        ".github/workflows/test.yml",
        ".github/workflows/nested/x.yml",
        ".github/actions/x/action.yml",
        "scripts/ci_select.py",
        "scripts/ci_test_seconds.json",
        "tests/conftest.py",
        "tests/isolation/conftest.py",
        "tests/dbsupport.py",
        "tests/conftest_seed.py",
        "tests/ci_reach.py",
        "src/oaf_api/settings.py",
        "src/oaf_api/internal_app.py",
        "src/oaf_api/change_risk.py",
        "src/oaf_api/__init__.py",
        "src/oaf_api/db/login.py",
        "src/oaf_api/db/guard/manifest.py",
        "src/oaf_api/m08_workflows/__init__.py",
        "src/oaf_api/m08_workflows/migrations/versions/0001_first.py",
        "src/oaf_api/m12_outside_doors/gateway.py",
        "src/oaf_api/m15_assistant/prompts/en.md",
        "src/oaf_api/m05_tools/kinds.json",
        "src/oaf_api/m13_observability/templates/en/alert.txt",
        "src/oaf_api/m99_new/migrations/env.py",
        "openapi/versions.json",
        "tests/m01/fixtures/oidc/README.md",
        "tests/m04/fixture_model_table.json",
        "measurements/vault_locking.py",
        "something/new.txt",
    ],
)
def test_a_change_to_this_is_the_full_suite(path: str) -> None:
    assert sel.traceable(path, "M") is not None
    assert sel.select(FILES, PYPROJECT, [("M", path)], UNIVERSE)[0] is None


@pytest.mark.parametrize("path", sorted(p for p in FILES if "/migrations/" in p)[:5])
def test_a_real_migration_is_the_full_suite(path: str) -> None:
    assert sel.traceable(path, "M") is not None


@pytest.mark.parametrize("status", ["D", "T", "U", "X"])
def test_a_status_other_than_added_or_modified_is_the_full_suite(status: str) -> None:
    changes = [(status, "src/oaf_api/m08_workflows/service.py")]
    assert sel.select(FILES, PYPROJECT, changes, UNIVERSE)[0] is None


def test_one_untraced_path_makes_the_whole_change_full() -> None:
    traced = "src/oaf_api/m08_workflows/service.py"
    assert chosen_for(traced) is not None
    assert chosen_for(traced, "uv.lock") is None


def test_an_empty_change_and_a_file_missing_from_the_tree_are_full() -> None:
    assert sel.select(FILES, PYPROJECT, [], UNIVERSE)[0] is None
    for path in ("src/oaf_api/m08_workflows/not_here.py", "tests/m08/not_here.py"):
        chosen, lines = sel.select(FILES, PYPROJECT, [("M", path)], UNIVERSE)
        assert chosen is None
        assert "not in the tree under test" in lines[-1]


def test_a_source_file_no_test_reaches_is_full() -> None:
    lonely = "src/oaf_api/m08_w/lonely.py"
    chosen, lines = sel.select({**BASE, lonely: ""}, SCRIPTS, [("A", lonely)], [ONLY])
    assert chosen is None
    assert f"no test file reaches {lonely}" in lines[-1]


def test_documentation_and_a_light_test_select_nothing_heavy() -> None:
    assert chosen_for("docs/SPEC.md", "tests/test_health.py") == {}


# ------------------------------------------------------------------------ on the real tree

TRACED_SOURCES = [p for p in FILES if p.startswith("src/") and sel.traceable(p, "M") is None]


def test_the_traced_sources_are_every_feature_module() -> None:
    """Every package directory is traced or named here as shared: a new one is a decision."""
    packages = {p.split("/")[2] for p in FILES if p.startswith("src/") and p.count("/") > 2}
    traced = {p.split("/")[2] for p in TRACED_SOURCES if p.count("/") > 2}
    assert packages - traced == {"db", "m12_outside_doors"}


def test_every_traced_source_file_is_reached_by_some_heavy_test() -> None:
    reached = set().union(*(files for files, _ in real_reach().values()))
    assert sorted(set(TRACED_SOURCES) - reached) == []
    assert len(TRACED_SOURCES) > 150, "the instrument found no source to check"


def test_a_module_selects_its_own_tests_and_its_importers_and_not_the_rest() -> None:
    chosen = chosen_for("src/oaf_api/m08_workflows/service.py")
    assert chosen is not None
    assert "tests/m08/test_publish.py" in chosen
    assert "tests/contract/test_m08_real.py" in chosen
    assert "tests/isolation/test_write_isolation.py" in chosen  # it builds the whole app
    assert "tests/m18/test_routes.py" not in chosen
    assert len(chosen) < len(UNIVERSE) / 2


# Why a workflow other than test.yml selects nothing: the heavy jobs are test.yml's, it uses no
# other workflow of .github, and no heavy test or source file names one. The one other file it does
# use, the pinned github.com host keys action (OpenAgenticFramework#712), and the key file that
# action reads are not workflows, so a change to either is FULL.
HOST_KEYS = "./.github/actions/github-host-keys"


def test_nothing_heavy_reads_another_workflow() -> None:
    assert chosen_for(".github/workflows/image.yml", ".github/workflows/ci.yml") == {}
    assert chosen_for(".github/workflows/image.yml", ".github/workflows/test.yml") is None
    others = TEST_YML.replace(f"uses: {HOST_KEYS}\n", "")
    assert re.findall(r"uses: +\./|workflow_call|\.github/(?!workflows/test\.yml)", others) == []
    for path in (".github/actions/github-host-keys/action.yml", ".github/github_known_hosts"):
        assert chosen_for(path) is None, path
    heavy = set().union(*(files for files, _ in real_reach().values()))
    heavy |= {p for p in FILES if p.startswith("src/") or sel.TEST_SHARED.search(p)}
    heavy -= {p for p in heavy if p.startswith(("tests/commands/", "tests/e2e/"))}
    workflows = {p.name for p in (ROOT / ".github" / "workflows").iterdir()}
    named = set()
    for path in heavy:
        for node in ast.walk(ast.parse(FILES[path])):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                parts = node.value.split("/") if "\n" not in node.value else []
                if ".github" in parts or workflows & set(parts):
                    named.add((path, node.value))
    assert named == {("tests/db/test_guard_coverage.py", ".github/workflows/test.yml")}


def test_the_public_document_selects_the_tests_that_read_it() -> None:
    chosen = chosen_for(sel.OPENAPI)
    assert chosen is not None
    assert "tests/isolation/test_api_isolation.py" in chosen
    assert "tests/m01/test_approval_links.py" in chosen
    assert "tests/m18/test_routes.py" not in chosen


# Importing a module without using it is not an edge, so a module that cannot be imported at all
# must be caught by a job that always runs. This file is in the `test` job.
def test_every_module_imports() -> None:
    names = [
        i.name
        for i in pkgutil.walk_packages(oaf_api.__path__, "oaf_api.")
        if ".migrations" not in i.name and not i.name.endswith("__main__")
    ]
    assert len(names) > 150
    for name in names:
        importlib.import_module(name)


def side_effect_imports(path: str, text: str) -> list[str]:
    """The ``oaf_api`` names a module imports and never uses: imported to run, not to use."""
    tree = ast.parse(text)
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value}
    aliases = sel.Module(sel.module_name(path), path, tree).aliases
    return [
        name
        for name, targets in aliases.items()
        if name not in used and any(t[0].startswith("oaf_api") for t in targets)
    ]


def test_no_module_is_imported_only_for_what_importing_it_does() -> None:
    assert side_effect_imports("src/oaf_api/a.py", "import oaf_api.b as b\n") == ["b"]
    assert side_effect_imports("src/oaf_api/a.py", "import oaf_api.b as b\nb.go()\n") == []
    found = {
        p: names
        for p, text in FILES.items()
        if p.startswith("src/") and (names := side_effect_imports(p, text))
    }
    assert found == {}


# ------------------------------------------------------------------ the graph, case by case

BASE = {
    "src/oaf_api/__init__.py": "",
    "src/oaf_api/m08_w/__init__.py": "",
    "src/oaf_api/m08_w/service.py": "LIMIT = 3\ndef publish():\n    return LIMIT\n",
    "src/oaf_api/m06_a/__init__.py": "",
    "src/oaf_api/m06_a/service.py": "def agent(): ...\n",
    "src/oaf_api/m06_a/routes.py": "",
    "src/oaf_api/app.py": "",
    "tests/__init__.py": "",
    "tests/m08/__init__.py": "",
    "tests/m08/test_w.py": "",
}
CHANGED = "src/oaf_api/m08_w/service.py"
ONLY = "tests/m08/test_w.py"
SCRIPTS = '[project.scripts]\noaf-worker = "oaf_api.m08_w.service:main"\n'


def reaches(files: dict[str, str], target: str = CHANGED) -> bool:
    graph = sel.Graph({**BASE, **files})
    return target in graph.test_reach(ONLY, sel.console_scripts(SCRIPTS))


@pytest.mark.parametrize(
    ("what", "files"),
    [
        ("from-import, used", {ONLY: "from oaf_api.m08_w.service import publish\npublish()"}),
        ("from-import, only imported", {ONLY: "from oaf_api.m08_w.service import publish"}),
        ("package import", {ONLY: "from oaf_api.m08_w import service"}),
        ("dotted import", {ONLY: "import oaf_api.m08_w.service\noaf_api.m08_w.service.publish()"}),
        ("aliased import", {ONLY: "import oaf_api.m08_w.service as s\ns.publish()"}),
        ("import inside a function", {ONLY: "def f():\n    from oaf_api.m08_w import service"}),
        ("star import", {ONLY: "from oaf_api.m08_w.service import *"}),
        ("a constant", {ONLY: "from oaf_api.m08_w.service import LIMIT\nassert LIMIT"}),
        ("a patched string", {ONLY: "patch('oaf_api.m08_w.service.LIMIT', 1)"}),
        ("a subprocess module", {ONLY: "run([exe, '-m', 'oaf_api.m08_w.service'])"}),
        ("a subprocess program", {ONLY: "run(['python', '-c', 'import oaf_api.m08_w.service'])"}),
        ("a console script", {ONLY: "run(['oaf-worker'])"}),
        (
            "a helper, one step away",
            {
                ONLY: "from tests.m08.harness import h",
                "tests/m08/harness.py": "from oaf_api.m08_w.service import publish\nh = publish",
            },
        ),
        (
            "a relative import in a helper",
            {
                ONLY: "from .harness import h",
                "tests/m08/harness.py": "from oaf_api.m08_w.service import publish\nh = publish",
            },
        ),
        (
            "a fixture of the conftest",
            {"tests/m08/conftest.py": "from oaf_api.m08_w.service import publish"},
        ),
        (
            "a fixture of the root conftest's plugin",
            {
                "tests/conftest.py": "pytest_plugins = ('tests.extra',)",
                "tests/extra.py": "from oaf_api.m08_w.service import publish",
            },
        ),
        (
            "another module's function",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "def agent():\n    return publish()\n",
            },
        ),
        (
            "another module's relative import",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from ..m08_w import service as w\n"
                "def agent():\n    return w.publish()\n",
            },
        ),
        (
            "a base class",
            {
                ONLY: "from oaf_api.m06_a.service import Agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "class Base:\n    def go(self):\n        publish()\nclass Agent(Base): ...\n",
            },
        ),
        (
            "a constant computed from it",
            {
                ONLY: "from oaf_api.m06_a.service import TOP",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import LIMIT\n"
                "TOP = LIMIT * 2\n",
            },
        ),
        (
            "a re-export",
            {
                ONLY: "from oaf_api.m06_a import publish",
                "src/oaf_api/m06_a/__init__.py": "from oaf_api.m08_w.service import publish\n",
            },
        ),
        (
            "a route of a router",
            {
                ONLY: "from oaf_api.m06_a.routes import router",
                "src/oaf_api/m06_a/routes.py": "from oaf_api.m08_w.service import publish\n"
                "router = R()\n@router.get('/x')\ndef x():\n    return publish()\n",
            },
        ),
        (
            "an import-time registration",
            {
                ONLY: "from oaf_api.m06_a.routes import router",
                "src/oaf_api/m06_a/routes.py": "from oaf_api.m08_w.service import publish\n"
                "router = R()\nrouter.add(publish)\n",
            },
        ),
        (
            "another module's star import",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import *\n"
                "def agent():\n    return publish()\n",
            },
        ),
        (
            "an assignment nobody names, run at import",
            {
                ONLY: "from oaf_api.m06_a.service import agent\nagent()",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "registration = publish()\ndef agent(): ...\n",
            },
        ),
        (
            "the import-time call of a module imported for something else",
            {
                ONLY: "from oaf_api.m06_a.service import agent\nagent()",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m06_a.routes import thing\n"
                "def agent(): ...\ndef unused():\n    thing\n",
                "src/oaf_api/m06_a/routes.py": "from oaf_api.m08_w.service import publish\n"
                "registration = publish()\nthing = 1\n",
            },
        ),
        (
            "a call in a class body",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "class C:\n    x = publish()\ndef agent(): ...\n",
            },
        ),
        (
            "a call in a default",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "def other(x=publish()): ...\ndef agent(): ...\n",
            },
        ),
        (
            "a call in an argument's annotation",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "def other(x: publish()): ...\ndef agent(): ...\n",
            },
        ),
        (
            "a call in a keyword argument's annotation",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "def other(*, x: publish()): ...\ndef agent(): ...\n",
            },
        ),
        (
            "a call in a return annotation",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "async def other() -> publish(): ...\ndef agent(): ...\n",
            },
        ),
        (
            "a call in a method's annotation",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "class C:\n    def other(self, *a: publish()): ...\ndef agent(): ...\n",
            },
        ),
        (
            "a call in a variable's annotation",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "x: publish() = 1\ndef agent(): ...\n",
            },
        ),
        (
            "a decorator",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "@publish\ndef other(): ...\ndef agent(): ...\n",
            },
        ),
        (
            "a module passed as a value",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w import service\n"
                "def agent(n):\n    return getattr(service, n)\n",
            },
        ),
        (
            "a quoted annotation",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "def agent(x: 'publish'): ...\n",
            },
        ),
        (
            "a name bound under an if",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "if True:\n    def agent():\n        publish()\n",
            },
        ),
        (
            "tuple assignment and an annotated one",
            {
                ONLY: "from oaf_api.m06_a.service import two, B",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "one, two = 1, 2\nB: object = publish\n",
            },
        ),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_the_graph_sees(what: str, files: dict[str, str]) -> None:
    assert reaches(files), what


@pytest.mark.parametrize(
    ("what", "files"),
    [
        ("nothing", {}),
        ("another module", {ONLY: "from oaf_api.m06_a.service import agent"}),
        (
            "a module that imports it for a function the test does not use",
            {
                ONLY: "from oaf_api.m06_a.service import agent",
                "src/oaf_api/m06_a/service.py": "from oaf_api.m08_w.service import publish\n"
                "def agent(): ...\ndef unused():\n    publish()\n",
            },
        ),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_the_graph_does_not_see(what: str, files: dict[str, str]) -> None:
    assert not reaches(files), what


@pytest.mark.parametrize(
    "text",
    [
        'SRC = ROOT / "src"\nfor p in SRC.rglob("*.py"): ...',
        'ROOT / "src/oaf_api/m08_w"',
        "ROOT / 'src' / 'oaf_api'",
        "pkgutil.walk_packages(oaf_api.__path__)",
    ],
)
def test_a_test_that_reads_the_source_tree_is_always_selected(text: str) -> None:
    files = {**BASE, ONLY: text, "tests/m06/test_a.py": "from oaf_api.m08_w.service import publish"}
    chosen, _ = sel.select(files, SCRIPTS, [("M", CHANGED)], [ONLY, "tests/m06/test_a.py"])
    assert chosen == {ONLY: "reads the source tree", "tests/m06/test_a.py": CHANGED}


def test_a_changed_helper_selects_its_users_only() -> None:
    files = {
        **BASE,
        "tests/m08/harness.py": "",
        ONLY: "from tests.m08.harness import h",
        "tests/m08/test_other.py": "",
    }
    chosen, _ = sel.select(
        files, SCRIPTS, [("M", "tests/m08/harness.py")], [ONLY, "tests/m08/test_other.py"]
    )
    assert chosen == {ONLY: "tests/m08/harness.py"}


# ------------------------------------------------------------------------------ the shards


def test_the_shards_hold_every_file_once_and_are_balanced() -> None:
    tests = [f"tests/t{i}.py" for i in range(20)]
    weights = {t: float(i) for i, t in enumerate(tests)}
    shards = sel.shard(tests, weights, 3)
    assert sorted(p for s in shards for p in s["paths"].split()) == sorted(tests)
    loads = [sum(weights[p] for p in s["paths"].split()) for s in shards]
    assert max(loads) - min(loads) <= 19


def test_no_test_is_one_empty_shard_and_an_unknown_file_weighs_the_median() -> None:
    assert sel.shard([], {}, 3) == [{"shard": "1", "paths": ""}]
    shards = sel.shard(["a", "b", "new"], {"a": 10.0, "b": 10.0}, 3)
    assert [s["paths"] for s in shards] == ["a", "b", "new"]


def test_a_small_selection_is_one_shard_and_the_suite_is_all_of_them() -> None:
    weights = json.loads((ROOT / sel.WEIGHTS).read_text())
    db = sel.test_files(FILES, sel.DB_SUITES)
    assert sel.shard_count(db, weights) == sel.SHARDS
    assert sel.shard_count(["tests/m18/test_routes.py"], weights) == 1


def test_a_path_that_could_not_be_a_shell_word_is_refused() -> None:
    with pytest.raises(ValueError):
        sel.test_files(["tests/m08/test_$(x).py"], ["tests/m08"])


# ------------------------------------------------------------- the workflow's own scripts


def _script(step: str) -> str:
    """A step's ``run: |`` block."""
    m = re.search(
        rf"      - name: {step}\n.*?        run: \|\n((?:          .*\n|\n)+)", TEST_YML, re.S
    )
    assert m is not None, step
    return re.sub(r"^          ", "", m[1], flags=re.M)


def test_the_required_db_tests_verdict() -> None:
    script = _script("every shard passed, or none was needed")
    cases = itertools.product(
        ["pull_request", "push", "workflow_dispatch"],
        ["success", "failure", "cancelled", "skipped", ""],
        ["success", "failure", "skipped"],
        ["true", "false", ""],
        ["true", "false", ""],
    )
    passed = 0
    for event, shards, changes, docs_only, db_none in cases:
        env = {"EVENT": event, "SHARDS": shards, "CHANGES": changes}
        env |= {"DOCS_ONLY": docs_only, "DB_NONE": db_none}
        run = subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True)
        excused = (
            shards == "skipped"
            and event == "pull_request"
            and changes == "success"
            and "true" in (docs_only, db_none)
        )
        assert (run.returncode == 0) == (shards == "success" or excused), env
        passed += run.returncode == 0
    assert passed == 3 * 3 * 9 + 5  # every case with the shards green, and the five excuses


class Repo:
    """A throwaway repository with the real selector and a small tree."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(path),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.com",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        r = subprocess.run(
            ["git", *args], cwd=self.path, env=self.env, capture_output=True, text=True, check=True
        )
        return r.stdout.strip()

    def commit(self, files: dict[str, str]) -> str:
        for name, text in files.items():
            (self.path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.path / name).write_text(text)
            self.git("add", "--", name)
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def select(self, base: str, head: str) -> dict[str, str]:
        """What the workflow's Select step publishes."""
        temp = self.path / ".git" / "runner"
        temp.mkdir(exist_ok=True)
        out = temp / "output"
        out.write_text("")
        subprocess.run(
            ["bash", "-c", _script("Select")],
            cwd=self.path,
            env={
                **self.env,
                "BASE": base,
                "HEAD": head,
                "FULL_SHARDS": "3",
                "RUNNER_TEMP": str(temp),
                "GITHUB_OUTPUT": str(out),
            },
            capture_output=True,
        )
        return dict(line.split("=", 1) for line in out.read_text().splitlines())


TREE = {
    **BASE,
    "pyproject.toml": SCRIPTS,
    "scripts/ci_select.py": (ROOT / "scripts" / "ci_select.py").read_text(),
    ONLY: "from oaf_api.m08_w.service import publish\n",
    "tests/m06/test_a.py": "from oaf_api.m06_a.service import agent\n",
    "tests/isolation/test_i.py": "from oaf_api.m06_a.service import agent\n",
}
EVERYTHING = ["tests/m06/test_a.py", "tests/m08/test_w.py"]


def _paths(outputs: dict[str, str]) -> list[str]:
    return sorted(p for s in json.loads(outputs["db_shards"]) for p in s["paths"].split())


def test_the_select_step_selects(tmp_path: Path) -> None:
    repo = Repo(tmp_path)
    base = repo.commit(TREE)
    head = repo.commit({CHANGED: "def publish():\n    return 2\n"})
    got = repo.select(base, head)
    assert (got["mode"], _paths(got)) == ("selected", [ONLY])
    assert (got["db_none"], got["isolation_none"], got["isolation"]) == ("false", "true", "")


def test_the_select_step_says_none_only_for_a_change_that_reaches_no_database_test(
    tmp_path: Path,
) -> None:
    repo = Repo(tmp_path)
    base = repo.commit(TREE)
    got = repo.select(base, repo.commit({"docs/a.md": "x\n"}))
    assert (got["mode"], got["db_none"], got["isolation_none"]) == ("selected", "true", "true")


@pytest.mark.parametrize(
    ("what", "files"),
    [
        ("a kernel pin", {"pyproject.toml": SCRIPTS + "\n# pin\n"}),
        ("a change to the selector", {"scripts/ci_select.py": "print('mode=selected')\n"}),
        ("a source file that does not parse", {CHANGED: "def (\n"}),
        ("a new kind of file", {"surprise.bin": "x"}),
    ],
)
def test_the_select_step_runs_everything_for(
    tmp_path: Path, what: str, files: dict[str, str]
) -> None:
    repo = Repo(tmp_path)
    base = repo.commit(TREE)
    head = repo.commit(files)
    got = repo.select(base, head)
    if what in ("a change to the selector", "a source file that does not parse"):
        # Nothing published at all is the whole suite too: the jobs' defaults are.
        assert got.get("mode") != "selected" and got.get("db_none") != "true", got
    else:
        assert (got["mode"], _paths(got)) == ("full", EVERYTHING)
        assert got["isolation"] == "tests/isolation/test_i.py"


def test_a_base_without_a_selector_or_with_a_broken_one_runs_everything(tmp_path: Path) -> None:
    repo = Repo(tmp_path)
    none = repo.commit({k: v for k, v in TREE.items() if k != "scripts/ci_select.py"})
    broken = repo.commit({"scripts/ci_select.py": "raise SystemExit(3)\n"})
    head = repo.commit({"scripts/ci_select.py": TREE["scripts/ci_select.py"]})
    for base in (none, broken, "", "0" * 40, "1" * 40, "not-a-sha"):
        got = repo.select(base, head)
        assert (got["mode"], _paths(got)) == ("full", EVERYTHING), base


def test_a_pull_request_cannot_select_with_its_own_copy(tmp_path: Path) -> None:
    repo = Repo(tmp_path)
    base = repo.commit(TREE)
    lying = TREE["scripts/ci_select.py"].replace(
        "chosen, why = select(", "chosen, why = {}, []\n            select("
    )
    assert lying != TREE["scripts/ci_select.py"]
    head = repo.commit({"scripts/ci_select.py": lying, CHANGED: "def publish(): ...\n"})
    got = repo.select(base, head)
    assert (got["mode"], _paths(got)) == ("full", EVERYTHING)


def test_an_error_while_selecting_is_the_whole_suite(tmp_path: Path) -> None:
    repo = Repo(tmp_path)
    base = repo.commit(TREE)
    outputs, lines = sel.plan(tmp_path, (base, "not-a-sha"))
    assert outputs["mode"] == "full"
    assert _paths(outputs) == EVERYTHING
    assert any("cannot tell" in line for line in lines), lines


# ----------------------------------------------- the recorder that holds the graph to the runs


def test_an_import_is_recorded_against_the_module_that_ran_it() -> None:
    def frame(path: str) -> Any:
        space: dict[str, Any] = {"sys": sys}
        exec(compile("def f():\n    return sys._getframe()\ngot = f()\n", path, "exec"), space)
        return space["got"]

    path = str(ROOT / "src" / "oaf_api" / "m06_a.py")
    assert ci_reach.importing_module(frame(path)) == "src/oaf_api/m06_a.py"
    assert ci_reach.importing_module(frame("/elsewhere/x.py")) is None
    assert ci_reach.importing_module(sys._getframe()) is None  # a test body is no import


def test_the_comparison_reports_only_a_traced_file_outside_the_reach() -> None:
    executed = {"t": {"src/a.py", "src/b.py", "src/mig.py"}, "u": {"src/a.py"}}
    reach = {"t": {"src/a.py"}, "u": {"src/a.py"}}
    assert ci_reach.unreachable(executed, reach, lambda p: p != "src/mig.py") == {"t": ["src/b.py"]}


_RUN = """
import json, sys
import pytest
from tests import ci_reach
lost, args = json.loads(sys.argv[1])
load = ci_reach.load_selector
def blind():
    selector = load()
    real = selector.Graph.test_reach
    selector.Graph.test_reach = lambda self, path, scripts: real(self, path, scripts) - set(lost)
    return selector
ci_reach.load_selector = blind
sys.exit(pytest.main(["-q", "-p", "tests.ci_reach", *args, "tests/test_m05_catalogue.py"]))
"""


def test_a_graph_that_loses_an_edge_fails_the_run() -> None:
    """The mutation: a selector that would wrongly skip this test file turns the run red.

    The message names the one lost file alone, so the file's other edges are the control.
    """
    lost = "src/oaf_api/m05_tools/catalogue.py"
    run = subprocess.run(
        [sys.executable, "-c", _RUN, json.dumps([[lost], ["-n", "1"]])],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=110,
    )
    out = run.stdout + run.stderr
    assert re.search(r"\d+ passed", out), out
    assert "src/oaf_api/m05_tools/kinds.py" in out, out  # ran too, and is not complained of
    assert f"REACH-ERROR tests/test_m05_catalogue.py ran {lost}, which" in out, out
    assert run.returncode == 1, out
