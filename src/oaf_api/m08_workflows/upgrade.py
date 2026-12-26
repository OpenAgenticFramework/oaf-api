# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's pre-upgrade compatibility check (contract M08 section 2, ``check_upgrade_compatibility``;
design 6.15; oaf-api#61).

M17's ``oaf-admin upgrade-check`` restores the install into a dry-run database, migrates it, and
asks each module whether its published definitions would still run on the target release. M8's
answer has two halves.

**The pins** (the returned list). For every version in ``workflow_versions`` whose workflow is not
deleted -- a stopped workflow's versions stay runnable where something pins them, a deleted one's
never run again -- each of these is checked against the ``PlatformRelease`` M17 offers:

* every node's pinned kind version (``"<slug>@<version>"``) is in ``target.node_kinds``;
* every **built-in** tool pin (``package`` is ``None``) is in ``target.tools`` as
  ``(tool_id, schema_version)``. A packaged pin is the tenant's own package, which an upgrade does
  not ship or remove, so the release has nothing to say about it. A pin the tenant imported
  itself, from an MCP server or an OpenAPI document, is the same: it is looked for among that
  tenant's own versions (M5's ``imported_versions``, oaf-api#193);
* the expression language version is in ``target.expression_language_versions``;
* the workflow image version is in ``target.workflow_image_versions``.

The last two are ``None`` when the release does not say (the kernel's ``PlatformRelease``), and
then nothing is reported for that kind rather than every version.

**The tests** (``test_results``, never the return). Every test of every **published** workflow is
run against its current version, through the ``UpgradeTestRun`` M17's command supplies for the dry
run, and checked with the kernel's ``evaluate``. A failing test, or a run that could not answer,
is listed and never raised: the contract says the results never block the check's own return.

**R6.** No credential: the check runs as the maintenance role in the dry-run database, through
the kernel's ``maintenance_transaction``. ``oaf_maint`` is ``BYPASSRLS`` and a member of the
migration owner, so it reads every tenant's rows without a definer; nothing here writes.
"""

import logging
from collections.abc import Set
from dataclasses import dataclass
from typing import Literal, Protocol

from oaf_kernel.contracts.m08_workflows import (
    CompatibilityProblem,
    FrozenWorkflow,
    PlatformRelease,
)
from oaf_kernel.db.scope import maintenance_transaction
from oaf_kernel.ids import from_uuid
from oaf_kernel.testformat import ReviewerVerdict, RunOutput, TestCase, evaluate
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.imported_versions import imported_versions

SCHEMA = "m08_workflows"
logger = logging.getLogger(__name__)

ProblemKind = Literal[
    "node_kind_missing", "tool_missing", "expression_version_missing", "image_missing"
]


class UpgradeTestRun(Protocol):
    """Runs one workflow test against a published version in the dry run, and returns the output
    the test's assertions are checked against: the run's output when ``node_id`` is ``None``,
    otherwise ``{"items": [...]}`` of that node (section 3, ``WorkflowTest``). Supplied by M17's
    upgrade-check command; anything it raises is recorded as a failed run."""

    async def run(
        self, frozen: FrozenWorkflow, case: TestCase, node_id: str | None
    ) -> RunOutput: ...


@dataclass(frozen=True)
class UpgradeTestResult:
    """One test the check ran. ``error`` is ``"run_failed"`` when the run could not answer."""

    workflow_id: str
    version: int
    test_id: str
    passed: bool
    error: str | None = None


def problems_of(
    frozen: FrozenWorkflow, target: PlatformRelease, imported: Set[tuple[str, int]]
) -> list[CompatibilityProblem]:
    """What one published version pins that ``target`` does not provide, without duplicates, in
    the order found. ``imported`` is the tool versions this tenant imported itself."""
    version = frozen.version
    assert version is not None, "a test snapshot is never checked"
    found: list[CompatibilityProblem] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: ProblemKind, ref: str) -> None:
        if (kind, ref) in seen:
            return
        seen.add((kind, ref))
        found.append(
            CompatibilityProblem(
                workflow_id=frozen.workflow_id, version=version, kind=kind, ref=ref
            )
        )

    for node in frozen.nodes:
        if str(node.kind) not in target.node_kinds:
            add("node_kind_missing", str(node.kind))
    for pin in frozen.tool_pins.values():
        key = (pin.tool_id, pin.schema_version)
        if pin.package is None and key not in target.tools and key not in imported:
            add("tool_missing", f"{pin.tool_id}@{pin.schema_version}")
    languages = target.expression_language_versions
    if languages is not None and frozen.expression_language_version not in languages:
        add("expression_version_missing", frozen.expression_language_version)
    images = target.workflow_image_versions
    if images is not None and frozen.workflow_image_version not in images:
        add("image_missing", frozen.workflow_image_version)
    return found


_VERSIONS = text(
    f"SELECT v.tenant_id, v.frozen FROM {SCHEMA}.workflow_versions v "
    f"JOIN {SCHEMA}.workflows w ON w.tenant_id = v.tenant_id AND w.id = v.workflow_id "
    "WHERE w.state <> 'deleted' "
    "ORDER BY v.tenant_id, v.workflow_id, v.version"
)

# Every test of every published workflow, with the frozen current version it runs against.
_TESTS = text(
    f"SELECT t.id, t.node_id, t.test_case, v.frozen FROM {SCHEMA}.workflow_tests t "
    f"JOIN {SCHEMA}.workflows w ON w.tenant_id = t.tenant_id AND w.id = t.workflow_id "
    f"JOIN {SCHEMA}.workflow_versions v ON v.tenant_id = w.tenant_id AND v.workflow_id = w.id "
    "AND v.version = w.current_version "
    "WHERE w.state = 'published' "
    "ORDER BY t.tenant_id, t.workflow_id, t.created_at, t.id"
)


class WorkflowUpgradeCheck:
    """``check_upgrade_compatibility`` over the dry-run database. ``engine`` logs in as the
    maintenance role (``oaf_maint``); ``tests`` runs a workflow test there; ``reviewer`` judges a
    ``reviewer_judges`` assertion (without one that assertion fails as
    ``testformat.reviewer_unavailable``, as the kernel decides)."""

    def __init__(
        self,
        engine: AsyncEngine,
        tests: UpgradeTestRun,
        *,
        reviewer: ReviewerVerdict | None = None,
    ) -> None:
        self._engine = engine
        self._tests = tests
        self._reviewer = reviewer
        #: The last check's test runs, in the order they ran.
        self.test_results: list[UpgradeTestResult] = []

    async def check_upgrade_compatibility(
        self, target: PlatformRelease
    ) -> list[CompatibilityProblem]:
        async with maintenance_transaction(self._engine) as conn:
            versions = [
                (r.tenant_id, FrozenWorkflow.model_validate(r.frozen))
                for r in await conn.execute(_VERSIONS)
            ]
            imported = await imported_versions(conn)
            tests = list(await conn.execute(_TESTS))
        problems: list[CompatibilityProblem] = []
        for tenant_id, frozen in versions:
            problems.extend(problems_of(frozen, target, imported.get(tenant_id, frozenset())))
        results: list[UpgradeTestResult] = []
        for row in tests:
            frozen = FrozenWorkflow.model_validate(row.frozen)
            results.append(
                await self._run_one(
                    frozen,
                    from_uuid(row.id, "wtst"),
                    TestCase.model_validate(row.test_case),
                    row.node_id,
                )
            )
        self.test_results = results
        return problems

    async def _run_one(
        self, frozen: FrozenWorkflow, test_id: str, case: TestCase, node_id: str | None
    ) -> UpgradeTestResult:
        version = frozen.version
        assert version is not None, "tests run against a published version"
        try:
            output = await self._tests.run(frozen, case, node_id)
            outcome = await evaluate(case, output, self._reviewer)
        except Exception as exc:  # the results never block the check (section 2)
            # The type only: a run's error text may quote the workflow's data.
            logger.warning(
                "upgrade check: test %s of %s v%d could not run (%s)",
                test_id,
                frozen.workflow_id,
                version,
                type(exc).__name__,
            )
            return UpgradeTestResult(
                frozen.workflow_id, version, test_id, passed=False, error="run_failed"
            )
        return UpgradeTestResult(frozen.workflow_id, version, test_id, passed=outcome.passed)

    def failing_tests(self, workflow_id: str) -> list[str]:
        """The ids of the tests of ``workflow_id`` the last check found failing, in run order."""
        return [
            r.test_id for r in self.test_results if r.workflow_id == workflow_id and not r.passed
        ]
