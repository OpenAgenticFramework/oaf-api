# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Published workflows in the pre-upgrade check and the restore drill (oaf-api#69, phase 4 Task 9b).

The two commands ask the same question of a restored copy -- *would every published workflow still
run here?* -- and read the answer differently: ``upgrade-check`` **lists** it, ``restore-drill``
**fails** on it. Both readings are here, with each command's database calls replaced by a record of
what was asked, so what is measured is the command's own decisions.

**The database half is not repeated here.** M08's check over a real migrated database, as M17's
command runs it (as ``oaf_maint``, no credential, every tenant's rows), is
``tests/m08/test_upgrade_check.py``; what this module adds is the mapping from its answer to a
report, a failure list and an exit status, and the two places that mapping can lie: a test nobody
ran read as a pass, and a target release that said nothing read as a release that provides
everything.
"""

from __future__ import annotations

import argparse
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m08_workflows import CompatibilityProblem, PlatformRelease
from oaf_kernel.expressions.version import LANGUAGE_VERSION
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1
from pydantic import SecretStr

from oaf_api.m08_workflows.upgrade import UpgradeTestResult
from oaf_api.m17_setup.commands import (
    drill,
    dryrun_migrate,
    maintenance,
    maintenance_cli,
    oaf_admin,
    upgrade,
)
from oaf_api.m17_setup.commands import workflow_checks as wc
from oaf_api.m17_setup.commands.backup import (
    BACKUP_FORMAT,
    DUMP_NAME,
    KEYS_DIR,
    MANIFEST_NAME,
    BackupResult,
)
from oaf_api.m17_setup.commands.drill import DrillFailed, FilesChecked, KeysOpened, restore_drill
from oaf_api.m17_setup.commands.maintenance import MaintenanceError
from oaf_api.m17_setup.commands.upgrade import DryRunReport, upgrade_check
from oaf_api.m17_setup.commands.workflow_checks import (
    UnavailableTestRuns,
    WorkflowsChecked,
    check_published_workflows,
)
from oaf_api.m17_setup.release import platform_release, release_payload

NOW = datetime(2026, 11, 19, 10, 0, 0, tzinfo=UTC)
RUN = "0123abcd"
SCRATCH = f"oaf_dryrun_20261119100000_{RUN}"
DRILL_DB = "oaf_drill_20261119100000_0badcafe"
CONNINFO = "host=db.example port=5432 dbname=oaf user=oaf_maint password=s3cret"

WF = "wf_0123456789abcdef0123456789abcdef"
OTHER_WF = "wf_fedcba9876543210fedcba9876543210"

#: A release that provides nothing the install has: every pin is a problem.
BARE = release_payload(PlatformRelease(version="9.0.0"))


def _problem(workflow_id: str = WF, *, kind: str = "node_kind_missing", ref: str = "data.code@1"):
    return CompatibilityProblem(workflow_id=workflow_id, version=3, kind=kind, ref=ref)


# --- what the release says about itself ---------------------------------------------------------


def test_the_release_describes_itself_from_the_running_catalogues() -> None:
    """``platform_release`` is read from the code, not from a list somebody keeps up to date: a
    release that drops a node kind answers differently with no edit anywhere."""
    release = platform_release("0.9.0")
    assert release.node_kinds == frozenset(str(kind.ref) for kind in CATALOGUE_V1)
    assert release.expression_language_versions == frozenset({LANGUAGE_VERSION})
    assert release.workflow_image_versions and "oaf-box:1" in release.workflow_image_versions
    assert ("files.read", 1) in release.tools


def test_the_release_answers_the_engines_it_describes_rather_than_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``PlatformRelease.engines`` has no "does not say" state: left at its default it reads as a
    release with no engine at all, and M06's half of the check would answer that every published
    agent has lost its engine. So it comes from the descriptor file the release ships."""
    descriptor = tmp_path / "engines.json"
    descriptor.write_text(
        json.dumps(
            {
                "engines": [
                    {
                        "engine_id": "minimal",
                        "version": "1",
                        "image_digest": "sha256:" + "a" * 64,
                    }
                ]
            }
        )
    )
    monkeypatch.setenv("OAF_ENGINES_DESCRIPTOR", str(descriptor))
    assert platform_release("0.9.0").engines == frozenset({("minimal", "1")})
    monkeypatch.delenv("OAF_ENGINES_DESCRIPTOR")
    assert platform_release("0.9.0").engines == frozenset(), "no file, no engine described"


def test_only_the_installs_own_process_answers_for_the_box_image() -> None:
    """Which box image an install runs is the install's setting, and the upgrade does not change
    it. So the target image's container -- which holds the target's defaults and none of the
    install's -- says nothing, and M08 reports nothing for an image pin.

    Guessing instead would hand every published version of an install with its own box image an
    ``image_missing`` on every check, with nothing the operator could do about it, for workflows
    that go on running.
    """
    assert platform_release("0.9.0", images=False).workflow_image_versions is None
    assert (
        release_payload(platform_release("0.9.0", images=False))["workflow_image_versions"] is None
    )
    # The control: the install's own command does answer.
    assert platform_release("0.9.0").workflow_image_versions == frozenset({"oaf-box:1"})
    # And that is what the half running inside the target image reports.
    assert dryrun_migrate._platform_release()["workflow_image_versions"] is None


def test_the_payload_is_sorted_and_round_trips() -> None:
    """It is written into ``maintenance_records`` and read back by the host, so the order cannot
    be whatever a ``frozenset`` iterates: two processes must write the same bytes."""
    release = platform_release("0.9.0")
    payload = release_payload(release)
    assert payload["node_kinds"] == sorted(payload["node_kinds"])
    assert payload["tools"] == sorted(payload["tools"])
    assert json.loads(json.dumps(payload, sort_keys=True)) == payload
    assert PlatformRelease.model_validate(payload) == release


def test_the_dry_run_report_carries_the_target_releases_own_catalogues() -> None:
    """The release being checked is the **target's**, whose catalogues exist only in its image.

    So the program that runs inside that image reports them, and the host reads them back off the
    one report line rather than answering the question from its own code -- which would check
    every published workflow against the release the operator is upgrading *away* from.
    """
    body = {
        "modules": [{"module": "oaf", "ok": True}],
        "failure": None,
        "guard_findings": [],
        "module_edge_findings": [],
        "guard_ran": True,
        "release": dryrun_migrate._platform_release(),
    }
    report = DryRunReport.from_output(
        dryrun_migrate.REPORT_MARKER + json.dumps(body), exit_code=0, stderr="", seconds=1.0
    )
    assert report.failure is None
    assert report.release is not None
    assert set(report.release["node_kinds"]) == {str(kind.ref) for kind in CATALOGUE_V1}
    # One description serves both checks: the agents' half reads its tools from it too.
    assert ["files.read", 1] in report.release["tools"]


def test_the_one_release_description_says_when_it_names_no_engines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The dry run reports one description of the target, read by the workflows' check and the
    agents' check alike. With no engine descriptor configured it says ``engines: None`` -- "not
    named", which the agents' half reports as engines not checked -- never an empty list, which
    would read as a release that lost every engine."""
    monkeypatch.delenv("OAF_ENGINES_DESCRIPTOR", raising=False)
    release = dryrun_migrate._platform_release()
    assert release["engines"] is None
    assert release["workflow_image_versions"] is None
    assert set(release["node_kinds"]) == {str(kind.ref) for kind in CATALOGUE_V1}


@pytest.mark.parametrize("said", [None, {}, "a string", []])
def test_a_target_that_does_not_report_its_catalogues_is_read_as_silence(said: Any) -> None:
    """A target image older than this release writes no such key. That is "the release does not
    say" -- it must not fail an otherwise clean dry run, and it must not read as a release that
    provides everything either (the command records that it checked nothing; see below)."""
    body = {
        "modules": [{"module": "oaf", "ok": True}],
        "failure": None,
        "guard_findings": [],
        "module_edge_findings": [],
        "guard_ran": True,
        "release": said,
    }
    report = DryRunReport.from_output(
        dryrun_migrate.REPORT_MARKER + json.dumps(body), exit_code=0, stderr="", seconds=1.0
    )
    assert report.failure is None, "a missing document is not a failed dry run"
    assert report.release is None


# --- the answer: a test nobody ran is never a pass ----------------------------------------------


class _StubCheck:
    """M08's check, with what it would have found planted. ``WorkflowUpgradeCheck``'s shape."""

    planted: list[CompatibilityProblem] = []
    results: list[UpgradeTestResult] = []
    asked: list[PlatformRelease] = []

    def __init__(self, engine: Any, tests: Any, **_kw: Any) -> None:
        self.engine, self.tests = engine, tests
        self.test_results: list[UpgradeTestResult] = []

    async def check_upgrade_compatibility(
        self, target: PlatformRelease
    ) -> list[CompatibilityProblem]:
        type(self).asked.append(target)
        self.test_results = list(type(self).results)
        return list(type(self).planted)


@pytest.fixture
def stub_m08(monkeypatch: pytest.MonkeyPatch) -> type[_StubCheck]:
    _StubCheck.planted, _StubCheck.results, _StubCheck.asked = [], [], []
    monkeypatch.setattr(wc, "WorkflowUpgradeCheck", _StubCheck)
    monkeypatch.setattr(wc, "login_engine", lambda _c, **_kw: _FakeEngine())
    return _StubCheck


class _FakeEngine:
    async def dispose(self) -> None:
        return None


async def test_a_test_nobody_ran_is_counted_as_not_run_and_never_as_a_pass(
    stub_m08: type[_StubCheck],
) -> None:
    """With no runner every test comes back as a run that could not answer. That is **not run**:
    it is neither a pass (which would be a check whose failure mode is silence) nor a failure
    (which would fail every drill on every install that has a workflow test)."""
    stub_m08.results = [
        UpgradeTestResult(WF, 3, "wtst_a", passed=False, error="run_failed"),
        UpgradeTestResult(WF, 3, "wtst_b", passed=False, error="run_failed"),
    ]
    checked = await check_published_workflows(CONNINFO, PlatformRelease(version="9.0.0"))
    assert checked.failures == ()
    assert (checked.tests_passed, checked.tests_failed, checked.tests_not_run) == (0, 0, 2)
    assert checked.report["ran"] is True
    assert checked.report["tests_not_run"] == 2
    assert checked.report["tests_passed"] == 0


class _Runs:
    """A runner that can actually start a test run against the copy. Never called here: M08 is
    stubbed, and what is measured is that **having** one changes how its answer is read."""

    async def run(self, frozen: Any, case: Any, node_id: str | None) -> Any:  # pragma: no cover
        raise AssertionError("the stubbed check never runs a test")


async def test_with_a_runner_a_run_that_could_not_answer_is_a_failure(
    stub_m08: type[_StubCheck],
) -> None:
    """The control for the test above. "Nobody started one" and "the one that started did not
    answer" are the same row in M08's answer and different things: which it is, is whether a
    runner was there to start one, and only the caller knows that."""
    stub_m08.results = [
        UpgradeTestResult(WF, 3, "wtst_a", passed=False, error="run_failed"),
        UpgradeTestResult(WF, 3, "wtst_b", passed=True),
        UpgradeTestResult(WF, 3, "wtst_c", passed=False),
    ]
    checked = await check_published_workflows(
        CONNINFO, PlatformRelease(version="9.0.0"), tests=_Runs()
    )
    assert (checked.tests_passed, checked.tests_failed, checked.tests_not_run) == (1, 2, 0)
    assert [line.split(": test ")[1] for line in checked.failures] == [
        "wtst_c did not pass",
        "wtst_a could not be run",
    ]
    # The count and the list are the same set, so neither can quietly understate the other.
    assert len(checked.report["tests_failed"]) == checked.tests_failed
    assert [(r["test_id"], r["could_not_run"]) for r in checked.report["tests_failed"]] == [
        ("wtst_c", False),
        ("wtst_a", True),
    ]


async def test_the_sentinel_runner_reads_as_not_run_however_it_was_handed_over(
    stub_m08: type[_StubCheck],
) -> None:
    """``UnavailableTestRuns`` is exported, so a caller may pass it rather than leave ``tests``
    out -- and it must mean the same thing either way. Read off ``tests is None`` instead, the
    name would say "nobody could run these" and the count would say two failures."""
    stub_m08.results = [
        UpgradeTestResult(WF, 3, "wtst_a", passed=False, error="run_failed"),
        UpgradeTestResult(WF, 3, "wtst_b", passed=False, error="run_failed"),
    ]
    spelt_out = await check_published_workflows(
        CONNINFO, PlatformRelease(version="9.0.0"), tests=UnavailableTestRuns()
    )
    left_out = await check_published_workflows(CONNINFO, PlatformRelease(version="9.0.0"))
    assert spelt_out == left_out
    assert (spelt_out.tests_failed, spelt_out.tests_not_run) == (0, 2)


async def test_each_problem_names_the_workflow_its_version_and_what_is_missing(
    stub_m08: type[_StubCheck],
) -> None:
    stub_m08.planted = [
        _problem(kind="node_kind_missing", ref="data.code@1"),
        _problem(OTHER_WF, kind="image_missing", ref="oaf-box:1"),
    ]
    checked = await check_published_workflows(CONNINFO, PlatformRelease(version="9.0.0"))
    assert checked.problems == 2
    assert checked.failures == (
        f"published workflow {WF} version 3 needs data.code@1, which release 9.0.0 does not "
        f"provide (node_kind_missing)",
        f"published workflow {OTHER_WF} version 3 needs oaf-box:1, which release 9.0.0 does not "
        f"provide (image_missing)",
    )
    assert checked.report["problems"][0]["ref"] == "data.code@1"


async def test_a_copy_whose_workflows_cannot_be_read_is_a_failure_not_an_empty_answer(
    monkeypatch: pytest.MonkeyPatch, stub_m08: type[_StubCheck]
) -> None:
    """ "Could not look" is not "nothing is wrong", and the driver's own message never leaves: it
    can quote the connection string, and a refused definition quotes a tenant's workflow."""
    from sqlalchemy.exc import DBAPIError

    async def blind(self: Any, target: Any) -> Any:
        raise DBAPIError("SELECT 1", {}, Exception(f"nope {CONNINFO}"))

    monkeypatch.setattr(_StubCheck, "check_upgrade_compatibility", blind)
    checked = await check_published_workflows(CONNINFO, PlatformRelease(version="9.0.0"))
    assert checked.report["ran"] is False
    assert checked.failures == ("the copy's published workflows could not be read (DBAPIError)",)
    assert "s3cret" not in json.dumps(checked.report) + "".join(checked.failures)


async def test_the_runner_of_last_resort_never_answers_an_output() -> None:
    """``UnavailableTestRuns`` raises rather than returning ``{}``: an empty output would fail
    every assertion in every test and read as an install whose workflows are broken."""
    with pytest.raises(wc.TestRunsUnavailable):
        await UnavailableTestRuns().run(None, None, None)  # type: ignore[arg-type]


# --- oaf-admin upgrade-check: it lists ----------------------------------------------------------


class _Db:
    """``upgrade-check``'s database calls, replaced by a record of what was asked."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.records: list[dict[str, Any]] = []
        self.existing: set[str] = set()
        real_name = upgrade.scratch_name

        async def record(_engine: object, _statement: object, params: dict[str, Any]) -> None:
            self.records.append(dict(params))

        class _Lock:
            def close(self) -> None:
                return None

        monkeypatch.setattr(upgrade, "_record", record)
        monkeypatch.setattr(upgrade, "_sweep_leftovers", lambda _c: {"dropped": [], "in_use": []})
        monkeypatch.setattr(upgrade, "_database_size", lambda _c: ("oaf", 1000))
        monkeypatch.setattr(upgrade, "role_findings", lambda _c: [])
        monkeypatch.setattr(upgrade, "_create_scratch", lambda _c, n: self.existing.add(n))
        monkeypatch.setattr(upgrade, "drop_scratch", lambda _c, n: self.existing.discard(n))
        monkeypatch.setattr(upgrade, "scratch_exists", lambda _c, n: n in self.existing)
        monkeypatch.setattr(upgrade, "login_engine", lambda _c: _FakeEngine())
        monkeypatch.setattr(upgrade, "scratch_name", lambda now: real_name(now, RUN))
        monkeypatch.setattr(upgrade, "hold_scratch", lambda _c, _n: _Lock())

    @property
    def closed(self) -> dict[str, Any]:
        (close,) = [r for r in self.records if "result" in r]
        return close


def _clean_dry(**kw: Any) -> DryRunReport:
    fields: dict[str, Any] = {
        "modules": [{"module": "oaf", "ok": True}],
        "offline_sql": "SELECT 1;\n",
        "release": BARE,
        **kw,
    }
    return DryRunReport(**fields)


async def _check(
    tmp_path: Path, *, dry: DryRunReport | None = None, checked: Any = None, asked: Any = None
) -> Any:
    async def free_bytes() -> int:
        return 10_000

    async def take_backup(out: Path) -> BackupResult:
        out.mkdir()
        return BackupResult(
            out=out, record_id=uuid.uuid4(), sealed_key_count=0, started_at=NOW, finished_at=NOW
        )

    async def migrate(_scratch: str) -> DryRunReport:
        return dry if dry is not None else _clean_dry()

    async def check_workflows(conninfo: str, release: dict[str, Any]) -> WorkflowsChecked:
        if asked is not None:
            asked.append((conninfo, release))
        if isinstance(checked, Exception):
            raise checked
        return checked if checked is not None else WorkflowsChecked(report={"ran": True})

    return await upgrade_check(
        to_version="9.0.0",
        out=tmp_path / "check",
        conninfo=CONNINFO,
        from_version="0.8.3",
        clock=lambda: NOW,
        free_bytes=free_bytes,
        take_backup=take_backup,
        restore_into=lambda _c, _d: _noop(),
        reapply_state=lambda _c: None,
        migrate=migrate,
        check_workflows=check_workflows,
    )


async def _noop() -> None:
    return None


async def test_upgrade_check_lists_workflow_problems(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The named test (Task 9b). Every problem and every failing test is in the report and in the
    one line the operator reads -- and the check still **passes**.

    That is the decision this records: the verdict is about whether the new release migrates the
    install, and which published workflows would stop working is a judgement the operator makes
    against what the release brings. So the problems are listed and the result stays ``ok``. If
    they refused instead, nobody could ever upgrade past a release that retires a node kind, and
    the one command that proves an upgrade is safe would be the one nobody runs.
    """
    db = _Db(monkeypatch)
    asked: list[tuple[str, dict[str, Any]]] = []
    checked = WorkflowsChecked(
        failures=(
            f"published workflow {WF} version 3 needs data.code@1, which release 9.0.0 does not "
            f"provide (node_kind_missing)",
            f"published workflow {OTHER_WF} version 1: test wtst_a did not pass",
        ),
        problems=1,
        tests_passed=4,
        tests_failed=1,
        report={
            "ran": True,
            "release": BARE,
            "problems": [
                {"workflow_id": WF, "version": 3, "kind": "node_kind_missing", "ref": "data.code@1"}
            ],
            "tests_passed": 4,
            "tests_failed": [{"workflow_id": OTHER_WF, "version": 1, "test_id": "wtst_a"}],
            "tests_not_run": 0,
        },
    )
    result = await _check(tmp_path, checked=checked, asked=asked)

    # It was asked about the scratch copy, with the target's own catalogues.
    (conninfo, release) = asked[0]
    assert f"dbname={SCRATCH}" in conninfo
    assert release == BARE

    assert result.report["workflows"] == checked.report
    assert result.report["result"] == "ok", "a listed problem is not a refusal"
    assert db.closed["result"] == "ok"
    assert result.report["summary"] == (
        "the new release migrates the restored backup cleanly; 1 published workflow problem(s), "
        "4 workflow test(s) passed, 1 failed, 0 not run"
    )
    # And the same thing is on disk in the report the operator reads.
    written = json.loads((tmp_path / "check" / "report.json").read_text())
    assert written["workflows"]["problems"][0]["ref"] == "data.code@1"
    assert written["workflows"]["tests_failed"][0]["test_id"] == "wtst_a"


async def test_a_clean_check_says_what_was_checked_rather_than_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The negative control: with nothing wrong the fragment is still recorded and still states
    that the check ran, so silence can never be read as a pass."""
    _Db(monkeypatch)
    result = await _check(
        tmp_path,
        checked=WorkflowsChecked(
            tests_not_run=7, report={"ran": True, "problems": [], "tests_not_run": 7}
        ),
    )
    assert result.report["workflows"] == {"ran": True, "problems": [], "tests_not_run": 7}
    assert result.report["summary"] == (
        "the new release migrates the restored backup cleanly; 0 published workflow problem(s), "
        "0 workflow test(s) passed, 0 failed, 7 not run"
    ), "a clean verdict still says what the published workflows looked like"


@pytest.mark.parametrize(
    ("dry", "why"),
    [
        (_clean_dry(release=None), "the target release does not report its catalogues"),
        (
            _clean_dry(failure={"step": "migrate", "module": "m08_workflows"}),
            "the dry run's migrate step did not finish",
        ),
    ],
)
async def test_a_check_that_could_not_look_at_the_workflows_records_why(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, dry: DryRunReport, why: str
) -> None:
    """Two ways the question cannot be asked at all. Each is written down: an absent fragment, or
    one with empty lists, would tell the operator their published workflows are fine."""
    _Db(monkeypatch)
    asked: list[tuple[str, dict[str, Any]]] = []
    if dry.failure is None:
        result = await _check(tmp_path, dry=dry, asked=asked)
        report = result.report
    else:
        with pytest.raises(upgrade.UpgradeCheckRefused) as refused:
            await _check(tmp_path, dry=dry, asked=asked)
        report = refused.value.report
    assert report["workflows"] == {"ran": False, "skipped": why}
    assert asked == [], "nothing was asked of a copy the question does not apply to"


async def test_an_answer_that_could_not_look_is_not_summarised_as_a_clean_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A copy whose workflows will not read answers with ``ran: False`` and every counter at
    nought -- it does not raise. Summarising that would write "0 problem(s), 0 passed, 0 failed,
    0 not run" into the record of a check that saw nothing, which reads exactly like a clean one.
    """
    _Db(monkeypatch)
    could_not = WorkflowsChecked(
        failures=("the copy's published workflows could not be read (DBAPIError)",),
        report={"ran": False, "error": "the copy's published workflows could not be read"},
    )
    result = await _check(tmp_path, checked=could_not)
    assert result.report["workflows"] == could_not.report
    assert result.report["summary"].endswith("published definitions were not checked")
    assert "0 failed" not in result.report["summary"]


async def test_a_workflow_check_that_raises_is_recorded_and_does_not_fail_the_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """This step lists, so it cannot be the reason a clean migration is reported as a failure --
    and it cannot be silent about having fallen over either. The type only: the engine it builds
    carries the copy's connection string."""
    db = _Db(monkeypatch)
    result = await _check(tmp_path, checked=RuntimeError(f"boom {CONNINFO}"))
    assert result.report["workflows"] == {"ran": False, "error": "RuntimeError"}
    assert result.report["result"] == "ok"
    assert db.closed["result"] == "ok"
    assert "s3cret" not in json.dumps(result.report)
    assert result.report["summary"].endswith("published definitions were not checked")


async def test_the_workflows_are_read_while_the_copy_still_exists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The migrated copy is the only copy of the install's rows that will ever exist on the target
    release, and it is dropped in a ``finally``. So the question is asked before that, and the
    copy is still dropped afterwards."""
    db = _Db(monkeypatch)
    seen: list[bool] = []

    async def check_workflows(conninfo: str, _release: dict[str, Any]) -> WorkflowsChecked:
        seen.append(SCRATCH in db.existing)
        return WorkflowsChecked(report={"ran": True})

    async def free_bytes() -> int:
        return 10_000

    async def take_backup(out: Path) -> BackupResult:
        out.mkdir()
        return BackupResult(
            out=out, record_id=uuid.uuid4(), sealed_key_count=0, started_at=NOW, finished_at=NOW
        )

    await upgrade_check(
        to_version="9.0.0",
        out=tmp_path / "check",
        conninfo=CONNINFO,
        from_version="0.8.3",
        clock=lambda: NOW,
        free_bytes=free_bytes,
        take_backup=take_backup,
        restore_into=lambda _c, _d: _noop(),
        reapply_state=lambda _c: None,
        migrate=lambda _s: _dry(),
        check_workflows=check_workflows,
    )
    assert seen == [True]
    assert SCRATCH not in db.existing


async def _dry() -> DryRunReport:
    return _clean_dry()


# --- oaf-admin restore-drill: it fails ----------------------------------------------------------


@pytest.fixture(autouse=True)
def no_records(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every ``maintenance_records`` write the drill makes, dropped instead of sent."""

    async def write(self: Any, conninfo: str, statement: Any, params: Any) -> None:
        return None

    monkeypatch.setattr(maintenance.Record, "_write", write)


class _DrillDb:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.dropped: list[str] = []
        monkeypatch.setattr(drill.secrets, "token_hex", lambda _n: "0badcafe")
        monkeypatch.setattr(drill, "sweep_abandoned", lambda _c, **_kw: {"dropped": []})
        monkeypatch.setattr(drill, "hold_lock", lambda _c, _ns, _n: _Closeable())
        monkeypatch.setattr(maintenance, "create_database", lambda _c, _n: None)
        monkeypatch.setattr(drill, "checksums", lambda _c, _d=None: {"a.t": "1:x"})
        monkeypatch.setattr(drill, "database_exists", lambda _c, n: n not in self.dropped)
        monkeypatch.setattr(drill, "drop_database", lambda _c, n, *, prefix: self.dropped.append(n))


class _Closeable:
    def close(self) -> None:
        return None


def _set(out: Path) -> BackupResult:
    out.mkdir(parents=True)
    (out / KEYS_DIR).mkdir()
    (out / KEYS_DIR / "000.sealed").write_bytes(b"sealed")
    (out / DUMP_NAME).write_bytes(b"dump")
    (out / "objects").mkdir()
    (out / "objects" / "index.json").write_text("[]")
    (out / MANIFEST_NAME).write_text(
        f'{{"format": {BACKUP_FORMAT}, "sealed_key_count": 1, '
        f'"objects": "objects", "object_count": 0}}'
    )
    return BackupResult(
        out=out, record_id=uuid.uuid4(), sealed_key_count=1, started_at=NOW, finished_at=NOW
    )


async def _no_files(_c: str, _objects: Path, _keys: Path) -> FilesChecked:
    return FilesChecked(
        restored=0, missing=0, unreferenced=0, files_verified=0, installation_verified=0,
        failures=(), store_removed=True,
    )  # fmt: skip


async def _run_drill(tmp_path: Path, *, workflows: Any = None, asked: Any = None) -> Any:
    async def take(out: Path) -> BackupResult:
        return _set(out)

    async def open_keys(_c: str, blobs: list[bytes], _p: SecretStr, key_dir: Path) -> KeysOpened:
        (key_dir / "mk-000000000000.key").write_bytes(b"k")
        return KeysOpened(restored=len(blobs), active_key_file_ok=True)

    async def check_workflows(conninfo: str) -> WorkflowsChecked:
        if asked is not None:
            asked.append(conninfo)
        if isinstance(workflows, Exception):
            raise workflows
        return workflows if workflows is not None else WorkflowsChecked(report={"ran": True})

    return await restore_drill(
        out=tmp_path / "drill",
        conninfo=CONNINFO,
        passphrase=SecretStr("p"),
        take_backup=take,
        restore_into=lambda _c, _d: _noop(),
        reapply_state=lambda _c: None,
        guard=lambda _c: [],
        open_keys=open_keys,
        check_files=_no_files,
        check_workflows=check_workflows,
        clock=lambda: NOW,
    )


async def test_restore_drill_published_workflows_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The named test (Task 9b), both halves.

    A copy whose published workflows all run passes and records what was checked; a copy holding
    one that cannot run **fails the drill, naming it**, and the copy is still dropped. Design 6.15
    asks the drill to check that "every published workflow runs", so this is a restore that did
    not hold -- not a note in a report nobody opens.
    """
    db = _DrillDb(monkeypatch)
    asked: list[str] = []
    passed = await _run_drill(
        tmp_path / "ok",
        asked=asked,
        workflows=WorkflowsChecked(tests_passed=3, report={"ran": True, "tests_passed": 3}),
    )
    assert [f"dbname={DRILL_DB}" in conninfo for conninfo in asked] == [True]
    assert passed.workflow_tests_passed == 3
    assert db.dropped == [DRILL_DB]

    broken = _DrillDb(monkeypatch)
    line = (
        f"published workflow {WF} version 3 needs data.code@1, which release 0.8.3 does not "
        f"provide (node_kind_missing)"
    )
    with pytest.raises(DrillFailed) as failed:
        await _run_drill(
            tmp_path / "broken",
            workflows=WorkflowsChecked(
                failures=(line,), problems=1, report={"ran": True, "problems": [{"ref": "x"}]}
            ),
        )
    assert failed.value.failures == [f"workflows: {line}"]
    assert WF in str(failed.value), "the failure names the workflow"
    assert broken.dropped == [DRILL_DB], "a failing drill still drops its copy"


async def test_a_drill_that_could_not_ask_about_the_workflows_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """ "Could not look" is a statement about the drill, not about the install: a copy whose
    published workflows could not be read is not a copy whose published workflows are fine."""
    db = _DrillDb(monkeypatch)
    with pytest.raises(DrillFailed) as failed:
        await _run_drill(tmp_path, workflows=MaintenanceError("the copy would not answer"))
    assert failed.value.failures == ["workflows: the copy would not answer"]
    assert failed.value.report["workflows"] == {
        "ran": False,
        "error": "the copy would not answer",
    }
    assert db.dropped == [DRILL_DB]


async def test_a_drill_counts_the_tests_nobody_ran_rather_than_passing_quietly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The drill has no orchestrator for its copy, so by default no workflow test is run. That
    passes -- there is nothing failing -- and the count is carried out to the line the command
    prints, so "0 passed, 9 not run" can never be mistaken for nine passes."""
    _DrillDb(monkeypatch)
    result = await _run_drill(
        tmp_path,
        workflows=WorkflowsChecked(
            tests_not_run=9, report={"ran": True, "tests_passed": 0, "tests_not_run": 9}
        ),
    )
    assert (result.workflow_tests_passed, result.workflow_tests_not_run) == (0, 9)


async def test_many_broken_workflows_are_summarised_rather_than_printed_forever(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _DrillDb(monkeypatch)
    lines = tuple(f"published workflow wf_{n:032x} version 1 needs data.code@1" for n in range(25))
    with pytest.raises(DrillFailed) as failed:
        await _run_drill(tmp_path, workflows=WorkflowsChecked(failures=lines, problems=len(lines)))
    assert len(failed.value.failures) == drill.MAX_FAILURE_LINES + 1
    assert failed.value.failures[-1] == "workflows: 5 more failure(s)"


# --- what the operator actually reads -----------------------------------------------------------


def test_the_check_prints_every_workflow_finding_even_though_it_passed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The report is the record; **stdout is what gets read.** A check that passed while three
    published workflows would stop working must not look like one that found nothing, so the list
    goes on the same screen as the "passed" line rather than only into a file nobody opens."""
    oaf_admin._print_workflow_findings(
        {
            "workflows": {
                "ran": True,
                "release": {"version": "9.0.0"},
                "problems": [
                    {
                        "workflow_id": WF,
                        "version": 3,
                        "kind": "node_kind_missing",
                        "ref": "data.code@1",
                    }
                ],
                "tests_passed": 4,
                "tests_failed": [{"workflow_id": OTHER_WF, "version": 1, "test_id": "wtst_a"}],
                "tests_not_run": 2,
            }
        }
    )
    out = capsys.readouterr().out
    assert "published workflows: 1 problem(s), 4 test(s) passed, 1 failed, 2 not run" in out
    assert f"{WF} version 3 needs data.code@1, which release 9.0.0 does not provide" in out
    assert f"{OTHER_WF} version 1: test wtst_a did not pass" in out

    oaf_admin._print_workflow_findings(
        {
            "workflows": {
                "ran": True,
                "release": {"version": "9.0.0"},
                "problems": [],
                "tests_passed": 0,
                "tests_failed": [
                    {
                        "workflow_id": WF,
                        "version": 3,
                        "test_id": "wtst_b",
                        "could_not_run": True,
                    }
                ],
                "tests_not_run": 0,
            }
        }
    )
    assert f"{WF} version 3: test wtst_b could not be run" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("fragment", "expected"),
    [
        ({"ran": False, "skipped": "the target release does not report its catalogues"},
         "not checked (the target release does not report its catalogues)"),
        ({"ran": False, "error": "RuntimeError"}, "not checked (RuntimeError)"),
        ({"ran": False}, "not checked (no reason was recorded)"),
    ],
)  # fmt: skip
def test_a_check_that_did_not_look_says_so_on_the_screen(
    capsys: pytest.CaptureFixture[str], fragment: dict[str, Any], expected: str
) -> None:
    """Silence here would be read as "your published workflows are fine", which is the one thing
    a step that did not run must never say."""
    oaf_admin._print_workflow_findings({"workflows": fragment})
    assert expected in capsys.readouterr().out


async def test_a_refused_check_still_prints_the_findings_it_gathered(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A refusal over a guard finding is still a check that looked at the published workflows.

    ``main`` prints the refusal and the report's path and nothing else, so without this the
    findings sit in a file -- which for the person reading the terminal is the same as never
    having gathered them.
    """
    report = {
        "workflows": {
            "ran": True,
            "release": {"version": "9.0.0"},
            "problems": [
                {"workflow_id": WF, "version": 3, "kind": "tool_missing", "ref": "files.read@1"}
            ],
            "tests_passed": 0,
            "tests_failed": [],
            "tests_not_run": 1,
        }
    }

    async def refuse(**_kw: Any) -> Any:
        raise upgrade.UpgradeCheckRefused("upgrade.guard_failed", "the guard failed", report)

    monkeypatch.setattr(oaf_admin, "upgrade_check", refuse)
    monkeypatch.setattr(oaf_admin, "_maint_conninfo", lambda _s, *, prompt: CONNINFO)
    monkeypatch.setattr(oaf_admin, "resolve_image", lambda ref, to: {"id": "sha256:" + "a" * 64})
    monkeypatch.setattr(oaf_admin, "DockerMigrate", lambda **_kw: None)
    monkeypatch.setattr(oaf_admin, "_operator_vault", lambda _s, _c: (None, []))
    monkeypatch.setattr(oaf_admin, "_operator_files", lambda _s, _c: (None, _FakeEngine()))
    ns = argparse.Namespace(
        to="9.0.0",
        out=tmp_path / "check",
        no_prompt=True,
        data_path=tmp_path,
        postgres_container="pg",
        postgres_data_dir="/var/lib/postgresql/data",
        image=None,
        network="oaf-net",
        secrets_volume="oaf-secrets",
        db_host="postgres",
        db_port=5432,
    )
    with pytest.raises(upgrade.UpgradeCheckRefused):
        await oaf_admin._run_upgrade_check(ns)
    out = capsys.readouterr().out
    assert "published workflows: 1 problem(s)" in out
    assert f"{WF} version 3 needs files.read@1" in out


async def test_a_drill_whose_release_cannot_be_described_refuses_before_the_backup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``OAF_ENGINES_DESCRIPTOR`` pointing at nothing is an operator mistake, and the api process
    fails its start over it too. Here it has to stop the drill **before** the backup, and as a
    line the operator can read rather than a traceback out of a command."""
    monkeypatch.setenv("OAF_ENGINES_DESCRIPTOR", str(tmp_path / "not-here.json"))
    monkeypatch.setattr(
        maintenance_cli.oaf_admin, "_maint_conninfo", lambda _s, *, prompt: CONNINFO
    )
    monkeypatch.setattr(
        maintenance_cli.oaf_admin, "_backup_passphrase", lambda *, prompt: SecretStr("p")
    )
    monkeypatch.setattr(maintenance_cli.Settings, "vault_service_conninfo", lambda _self: CONNINFO)
    ns = argparse.Namespace(command="restore-drill", out=tmp_path / "drill", no_prompt=True)
    with pytest.raises(MaintenanceError, match="engine descriptors"):
        await maintenance_cli._run_drill(ns)
    assert not (tmp_path / "drill").exists(), "nothing was written"

    # Present and malformed is the same mistake and the same refusal: absent, not JSON, and not
    # the descriptor shape each raise something different out of the parser, and a guard that
    # named only the first would traceback out of the command on the other two.
    for written in ("{not json", json.dumps({"engines": [{"engine_id": ""}]})):
        broken = tmp_path / "broken.json"
        broken.write_text(written)
        monkeypatch.setenv("OAF_ENGINES_DESCRIPTOR", str(broken))
        with pytest.raises(MaintenanceError, match="engine descriptors"):
            await maintenance_cli._run_drill(ns)
