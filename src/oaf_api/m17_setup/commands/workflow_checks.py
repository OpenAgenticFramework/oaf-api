# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Published workflows in the pre-upgrade check and the restore drill (M17, phase 4 Task 9b).

Both of M17's checks restore the install somewhere of their own and then ask what the copy holds.
This is the half that asks M08: for every published workflow version in that copy, does this
release still provide the node kinds, built-in tool pins, expression language version and workflow
box image version it was published with -- and does every test of every published workflow still
pass there? That question is ``M08.check_upgrade_compatibility`` (oaf-api#61), and this module is
the one caller of it.

**The same answer, read two ways.** ``WorkflowsChecked`` carries both the report fragment and the
failure lines:

* ``oaf-admin upgrade-check`` **lists** them. Its verdict is about the migration, and a published
  version pinned to something the target release dropped is a decision for the operator -- which
  published workflows would stop working, against what they would gain -- not a thing this command
  can take for them. The lines go in the report and on stdout.
* ``oaf-admin restore-drill`` **fails** on them, naming each. The drill's whole claim is that what
  came back works, so a published workflow the restored copy cannot run is the drill's own failure
  (design 6.15: "every row, file and secret is there and every published workflow runs").

**What is proved, and what is not.** The pins are proved: they are read out of the copy and
checked against the release's own catalogues. A workflow **test** is only proved when a runner is
supplied, and a runner needs an orchestrator attached to the copy, which neither command has: the
copy is a throwaway database on the install's server, and M09 runs against the live one. So with no
runner the tests are **not run**, every result is counted in ``tests_not_run`` and that count is in
the report and in what each command prints. It is never counted as a pass: a check whose failure
mode is silence is indistinguishable from the healthy case, and the one thing this must not do is
let "nothing ran" read as "everything passed". When a runner *is* supplied, a run that could not
answer is a failure like any other -- that is an orchestrator that did not work, not a test nobody
started.

**R6.** No credential: M08's check runs as the maintenance role in the copy, through the kernel's
``maintenance_transaction``. Nothing here writes.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from oaf_kernel.contracts.m08_workflows import FrozenWorkflow, PlatformRelease
from oaf_kernel.testformat import RunOutput, TestCase
from pydantic import ValidationError
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from oaf_api.db.login import login_engine
from oaf_api.m08_workflows.upgrade import UpgradeTestResult, WorkflowUpgradeCheck
from oaf_api.m17_setup.release import release_payload

__all__ = [
    "TestRunsUnavailable",
    "UnavailableTestRuns",
    "WorkflowsChecked",
    "check_published_workflows",
    "summarise",
]

logger = logging.getLogger(__name__)


class TestRunsUnavailable(Exception):
    """No orchestrator is attached to the copy, so no workflow test run can be started there."""


class UnavailableTestRuns:
    """The ``UpgradeTestRun`` used when nothing can start a run against the copy.

    It raises rather than answering: M08 records each test as a run that could not answer, and the
    caller -- which knows it supplied this one -- counts those as **not run**. Returning an empty
    output instead would make every assertion fail and read as a broken install.
    """

    async def run(self, frozen: FrozenWorkflow, case: TestCase, node_id: str | None) -> RunOutput:
        raise TestRunsUnavailable(
            "no orchestrator is attached to this copy, so no test run can be started on it"
        )


@dataclass(frozen=True)
class WorkflowsChecked:
    """What the copy's published workflows say. ``failures`` is empty exactly when nothing broke.

    ``report`` is the fragment both commands record, and it states whether the check **ran**
    rather than leaving that to be inferred from empty lists.
    """

    failures: tuple[str, ...] = ()
    problems: int = 0
    tests_passed: int = 0
    tests_failed: int = 0
    tests_not_run: int = 0
    report: dict[str, Any] = field(default_factory=dict)


def _problem_line(workflow_id: str, version: int, kind: str, ref: str, release: str) -> str:
    return (
        f"published workflow {workflow_id} version {version} needs {ref}, which release "
        f"{release} does not provide ({kind})"
    )


def _test_line(result: UpgradeTestResult, *, could_not_run: bool) -> str:
    what = "could not be run" if could_not_run else "did not pass"
    return (
        f"published workflow {result.workflow_id} version {result.version}: test "
        f"{result.test_id} {what}"
    )


async def check_published_workflows(
    conninfo: str, release: PlatformRelease, *, tests: Any = None
) -> WorkflowsChecked:
    """Ask M08 about every published workflow in the copy ``conninfo`` is the maintenance login on.

    ``tests`` is an ``UpgradeTestRun`` for that copy, or ``None`` when nothing can start a run
    there (see the module docstring: then the tests are reported as not run, never as passed).
    """
    payload = release_payload(release)
    runner = tests if tests is not None else UnavailableTestRuns()
    # **Read off the runner, not off whether a runner was passed.** The two are the same thing
    # today and would drift the moment a caller passes the sentinel explicitly -- which is a
    # reasonable thing to do with an exported name, and would then count every test as a failure.
    nobody_ran = isinstance(runner, UnavailableTestRuns)
    engine = login_engine(conninfo, poolclass=NullPool)
    check = WorkflowUpgradeCheck(engine, runner)
    try:
        problems = await check.check_upgrade_compatibility(release)
    except (DBAPIError, ValidationError) as unreadable:
        # The type only. A driver error can quote the connection string and a validation error
        # quotes the value it refused, which here is a tenant's own workflow definition.
        kind = type(unreadable).__name__
        logger.warning("the copy's published workflows could not be read (%s)", kind)
        detail = f"the copy's published workflows could not be read ({kind})"
        return WorkflowsChecked(
            failures=(detail,), report={"ran": False, "release": payload, "error": detail}
        )
    finally:
        await engine.dispose()

    results = check.test_results
    # ``error`` is M08's "the run could not answer". With no runner of our own that is every test,
    # and it means nobody started one; with a runner it is a run that failed.
    could_not_run = [r for r in results if r.error is not None]
    failed = [r for r in results if r.error is None and not r.passed]
    passed = [r for r in results if r.passed]
    lines = [
        _problem_line(p.workflow_id, p.version, p.kind, p.ref, release.version) for p in problems
    ]
    lines += [_test_line(r, could_not_run=False) for r in failed]
    if not nobody_ran:
        lines += [_test_line(r, could_not_run=True) for r in could_not_run]
    report = {
        "ran": True,
        "release": payload,
        "problems": [
            {"workflow_id": p.workflow_id, "version": p.version, "kind": p.kind, "ref": p.ref}
            for p in problems
        ],
        "tests_passed": len(passed),
        # One entry per test that did not pass, and `tests_failed` counts exactly these -- a run
        # that could not answer is in here too when a runner was there to start it, flagged so
        # the line printed for it says which of the two happened.
        "tests_failed": [
            {
                "workflow_id": r.workflow_id,
                "version": r.version,
                "test_id": r.test_id,
                "could_not_run": r.error is not None,
            }
            for r in (failed if nobody_ran else [*failed, *could_not_run])
        ],
        "tests_not_run": len(could_not_run) if nobody_ran else 0,
    }
    return WorkflowsChecked(
        failures=tuple(lines),
        problems=len(problems),
        tests_passed=len(passed),
        tests_failed=len(failed) + (0 if nobody_ran else len(could_not_run)),
        tests_not_run=len(could_not_run) if nobody_ran else 0,
        report=report,
    )


def summarise(checked: WorkflowsChecked) -> str:
    """One line for an operator: what was checked and what it found."""
    return (
        f"{checked.problems} published workflow problem(s), "
        f"{checked.tests_passed} workflow test(s) passed, "
        f"{checked.tests_failed} failed, {checked.tests_not_run} not run"
    )
