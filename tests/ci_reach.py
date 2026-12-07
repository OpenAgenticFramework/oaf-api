# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Hold the test selection to what the tests really run (``scripts/ci_select.py``).

A pytest plugin of the database and isolation jobs (``-p tests.ci_reach``). For each test file it
records the ``oaf_api`` source files whose functions ran, and the seconds it took. At the end of the
run it FAILS the run when a test file executed a source file the selector's import graph says that
test cannot reach: a pull request changing only that source file would have skipped that test.

It sees a function start, in the test's own process: from the first test of a file to its last, that
is the file's. Before any test -- conftests and collection -- it is recorded against the MODULE
whose import ran it, because a module imports once however many test files import it: the run fails
if the graph does not give that module's import that function's file. A read of a constant and a
subprocess are not seen; ``ci_select.py`` says how each is covered instead.
"""

import importlib.util
import json
import os
import sys
import time
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from types import CodeType, FrameType, ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
ROOT_PREFIX = str(ROOT) + os.sep
SRC = str(ROOT / "src") + os.sep
OWN = (SRC, str(ROOT / "tests") + os.sep)
#: ``CO_NEWLOCALS``: a function's body, and not a module's or a class's.
_FUNCTION = 0x0002


def load_selector() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_select", ROOT / "scripts" / "ci_select.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def unreachable(
    executed: dict[str, set[str]], reach: dict[str, set[str]], traced: Callable[[str], bool]
) -> dict[str, list[str]]:
    """The traced source files each test file ran that the graph does not say it reaches.

    A file that is not traced (a migration, ``oaf_api/db``) selects everything when it changes, so
    running one proves nothing about the graph.
    """
    found = {}
    for test, ran in sorted(executed.items()):
        if extra := sorted(p for p in ran - reach[test] if traced(p)):
            found[test] = extra
    return found


def importing_module(frame: FrameType | None) -> str | None:
    """The file of the source or test module whose import is running this frame, if one is."""
    while frame is not None:
        path = frame.f_code.co_filename
        if frame.f_code.co_name == "<module>" and path.startswith(OWN):
            return path[len(ROOT_PREFIX) :]
        frame = frame.f_back
    return None


class Recorder:
    """In the process that runs tests: which source files each test file executes."""

    def __init__(self) -> None:
        self.file: str | None = None
        self.executed: dict[str, set[str]] = defaultdict(set)
        self.seconds: dict[str, float] = defaultdict(float)
        self.imported: dict[str, set[str]] = defaultdict(set)
        self.tool = sys.monitoring.PROFILER_ID
        sys.monitoring.use_tool_id(self.tool, "oaf-ci-reach")
        started = sys.monitoring.events.PY_START
        sys.monitoring.register_callback(self.tool, started, self._start)
        sys.monitoring.set_events(self.tool, started)

    def _start(self, code: CodeType, _offset: int) -> Any:
        if code.co_flags & _FUNCTION and code.co_filename.startswith(SRC):
            ran = code.co_filename[len(ROOT_PREFIX) :]
            if self.file is not None:
                self.executed[self.file].add(ran)
            else:
                # A generator expression or a type parameter scope (`<generic parameters of f>`) is
                # part of its module's own statement; a function it calls is recorded by itself.
                if not code.co_name.startswith("<gen") and (
                    by := importing_module(sys._getframe(1))
                ):
                    self.imported[by].add(ran)
                return None  # another module's import may run it too
        return sys.monitoring.DISABLE  # once per code object, until the next restart

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_protocol(self, item: pytest.Item) -> Any:
        file = item.nodeid.split("::", 1)[0]
        if file != self.file:
            self.file = file
            sys.monitoring.restart_events()
        began = time.monotonic()
        yield
        self.seconds[file] += time.monotonic() - began

    def stop(self) -> dict[str, Any]:
        sys.monitoring.set_events(self.tool, 0)
        sys.monitoring.free_tool_id(self.tool)
        return {
            "executed": {k: sorted(v) for k, v in self.executed.items()},
            "seconds": dict(self.seconds),
            "imported": {k: sorted(v) for k, v in self.imported.items()},
        }


class Auditor:
    """In the controller: the workers' records together, and the verdict."""

    def __init__(self) -> None:
        self.executed: dict[str, set[str]] = defaultdict(set)
        self.seconds: dict[str, float] = defaultdict(float)
        self.imported: dict[str, set[str]] = defaultdict(set)
        self.found: dict[str, list[str]] = {}
        self.silent: list[str] = []

    def add(self, record: dict[str, Any]) -> None:
        for test, ran in record["executed"].items():
            self.executed[test] |= set(ran)
        for module, ran in record["imported"].items():
            self.imported[module] |= set(ran)
        for test, seconds in record["seconds"].items():
            self.seconds[test] += seconds

    @pytest.hookimpl(optionalhook=True)
    def pytest_testnodedown(self, node: Any, error: Any) -> None:
        raw = getattr(node, "workeroutput", {}).get("oaf_ci_reach")
        if raw:
            self.add(json.loads(raw))
        else:
            self.silent.append(str(node.gateway.id))

    def judge(self) -> None:
        selector = load_selector()
        files = selector.read_tree(ROOT)
        graph = selector.Graph(files)
        scripts = selector.console_scripts((ROOT / "pyproject.toml").read_text())
        reach = {test: graph.test_reach(test, scripts) for test in self.executed}
        loads = {
            module: graph.files_of(graph.reach({(selector.module_name(module), selector.LOAD)}))
            if module.startswith("src/")
            else graph.test_reach(module, scripts)
            for module in self.imported
        }
        self.found = unreachable(
            {**self.executed, **{f"import of {m}": ran for m, ran in self.imported.items()}},
            {**reach, **{f"import of {m}": files for m, files in loads.items()}},
            lambda path: selector.traceable(path, "M") is None,
        )

    def pytest_terminal_summary(self, terminalreporter: Any) -> None:
        write = terminalreporter.write_line
        for test in sorted(self.seconds):
            write(f"REACH {test} {self.seconds[test]:.1f} {' '.join(sorted(self.executed[test]))}")
        for test, extra in self.found.items():
            write(f"REACH-ERROR {test} ran {', '.join(extra)}, which ci_select.py says it cannot")
        for worker in self.silent:
            write(f"REACH-ERROR worker {worker} reported no record")
        for module in sorted(self.imported):
            write(f"LOAD {module} {' '.join(sorted(self.imported[module]))}")
        write(
            f"ci_reach: {len(self.seconds)} test files and the imports of {len(self.imported)} "
            f"modules audited, {len(self.found)} wrong"
        )


_recorder: Recorder | None = None


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests() -> None:
    """Before any conftest is imported, so that what their imports run is seen."""
    global _recorder
    _recorder = Recorder()


@pytest.hookimpl(trylast=True)
def pytest_configure(config: pytest.Config) -> None:
    assert _recorder is not None, "load this with -p, so that it starts before the conftests"
    worker = hasattr(config, "workerinput")
    if worker or not getattr(config.option, "numprocesses", None):
        config.pluginmanager.register(_recorder, "oaf-ci-recorder")
    else:
        _recorder.stop()  # the workers run the tests
    if not worker:
        config.pluginmanager.register(Auditor(), "oaf-ci-auditor")


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session) -> None:
    manager = session.config.pluginmanager
    recorder, auditor = manager.getplugin("oaf-ci-recorder"), manager.getplugin("oaf-ci-auditor")
    record = recorder.stop() if recorder is not None else None
    if auditor is None:
        session.config.workeroutput["oaf_ci_reach"] = json.dumps(record)  # type: ignore[attr-defined]
        return
    if record is not None:
        auditor.add(record)
    auditor.judge()
    if (auditor.found or auditor.silent or not auditor.seconds) and session.exitstatus == 0:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
