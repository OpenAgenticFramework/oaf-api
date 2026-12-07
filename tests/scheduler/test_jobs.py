# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The scheduled-job loop and the ``oaf-sweeper`` entry point, without a database (oaf-api#24).

The database halves -- the real advisory lock between two logins, the real sweep under the real
``oaf_sweeper`` login, and that login's privileges -- are in ``tests/db/test_sweeper_role.py``.
"""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from oaf_api.db.guard.manifest import SWEEPER
from oaf_api.scheduler import jobs, main
from oaf_api.scheduler.loop import (
    LOCK_CLASS,
    Lease,
    LockFactory,
    Outcome,
    Schedule,
    lock_object,
    run_every,
    run_forever,
    run_once,
)
from oaf_api.settings import Settings

SECRET = "s3cr3t-in-the-message"


class _Lease:
    """A lease that holds until ``lose`` is set, or raises when asked if ``broken``."""

    def __init__(self, *, broken: bool = False) -> None:
        self.lost = False
        self.broken = broken
        self.asked = 0

    async def still_held(self) -> bool:
        self.asked += 1
        if self.broken:
            raise ConnectionError(f"server closed the connection: password={SECRET}")
        return not self.lost


def _lock(held: bool, taken: list[str] | None = None, lease: _Lease | None = None) -> LockFactory:
    @asynccontextmanager
    async def lock(name: str) -> AsyncIterator[Lease | None]:
        if taken is not None:
            taken.append(name)
        yield (lease or _Lease()) if held else None

    return lock


def _broken_lock() -> LockFactory:
    @asynccontextmanager
    async def lock(name: str) -> AsyncIterator[Lease | None]:
        raise ConnectionError(f"could not connect: password={SECRET}")
        yield None  # pragma: no cover

    return lock


FAST = timedelta(milliseconds=10)


async def test_a_run_holding_the_lock_runs_the_job_and_records_its_count() -> None:
    taken: list[str] = []

    async def job() -> int:
        return 7

    outcome = await run_once(Schedule("j", timedelta(seconds=1), job), _lock(True, taken))
    assert taken == ["j"]  # the lock is keyed on the job's own name
    assert outcome.count == 7 and outcome.error is None and not outcome.skipped
    assert outcome.finished_at >= outcome.started_at


async def test_a_run_finding_the_lock_held_skips_the_job() -> None:
    calls: list[int] = []

    async def job() -> int:
        calls.append(1)
        return 1

    outcome = await run_once(Schedule("j", timedelta(seconds=1), job), _lock(False))
    assert calls == []
    assert outcome.skipped


async def test_failed_job_is_recorded_by_type_and_never_by_message(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A database error's message carries its statement's parameters; only the type is kept."""

    async def job() -> int:
        raise RuntimeError(f"DELETE ... WHERE token = '{SECRET}'")

    with caplog.at_level(logging.DEBUG):
        outcome = await run_once(Schedule("j", timedelta(seconds=1), job), _lock(True))
    assert outcome.error == "RuntimeError" and outcome.count is None and not outcome.skipped
    assert "RuntimeError" in caplog.text
    assert SECRET not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)  # no traceback carries it either


async def test_a_lock_that_cannot_be_taken_is_a_failed_run_not_a_crash(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[int] = []

    async def job() -> int:
        calls.append(1)
        return 1

    with caplog.at_level(logging.DEBUG):
        outcome = await run_once(Schedule("j", timedelta(seconds=1), job), _broken_lock())
    assert calls == []
    assert outcome.error == "ConnectionError"
    assert SECRET not in caplog.text


async def test_cancellation_is_not_swallowed() -> None:
    async def job() -> int:
        await asyncio.sleep(3600)
        return 0

    task = asyncio.create_task(run_once(Schedule("j", timedelta(seconds=1), job), _lock(True)))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.parametrize("broken", [False, True], ids=["lock-gone", "cannot-ask"])
async def test_a_lock_lost_while_the_job_runs_cancels_the_job(
    broken: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """The lock's connection went (or the lock is no longer listed for it): another process may
    take the lock now, so this run's job is cancelled and the run fails as LockLost."""
    lease = _Lease()
    cancelled = asyncio.Event()

    async def job() -> int:
        lease.lost, lease.broken = not broken, broken
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return 1  # pragma: no cover

    with caplog.at_level(logging.DEBUG):
        outcome = await asyncio.wait_for(
            run_once(Schedule("j", timedelta(1), job), _lock(True, lease=lease), probe_every=FAST),
            timeout=5,
        )
    assert outcome.error == "LockLost" and outcome.count is None
    assert cancelled.is_set()
    assert SECRET not in caplog.text


async def test_a_lock_lost_by_the_time_the_job_returns_is_a_failed_run() -> None:
    """A loss inside the last probe interval is recorded too, not reported as a clean run."""
    lease = _Lease()

    async def job() -> int:
        lease.lost = True
        return 1

    outcome = await run_once(
        Schedule("j", timedelta(1), job), _lock(True, lease=lease), probe_every=timedelta(hours=1)
    )
    assert outcome.error == "LockLost"


async def test_a_held_lock_is_asked_while_the_job_runs_and_the_run_succeeds() -> None:
    """The control for the two above: a lease that keeps holding is asked (that is the keepalive
    of the lock's connection) and the run finishes with its count."""
    lease = _Lease()

    async def job() -> int:
        await asyncio.sleep(0.1)
        return 2

    outcome = await run_once(
        Schedule("j", timedelta(1), job), _lock(True, lease=lease), probe_every=FAST
    )
    assert outcome.count == 2 and outcome.error is None
    assert lease.asked >= 3  # several probes while running, and one after


async def test_a_run_past_its_timeout_is_cancelled_and_recorded() -> None:
    cancelled = asyncio.Event()

    async def job() -> int:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return 1  # pragma: no cover

    schedule = Schedule("j", timedelta(1), job, timeout=timedelta(milliseconds=50))
    outcome = await asyncio.wait_for(run_once(schedule, _lock(True), probe_every=FAST), timeout=5)
    assert outcome.error == "TimeoutError"
    assert cancelled.is_set()


async def test_stop_is_answered_within_the_run_timeout() -> None:
    """SIGTERM sets ``stop``; a stuck job cannot hold the process past its schedule's timeout."""
    stop = asyncio.Event()

    async def job() -> int:
        stop.set()
        await asyncio.sleep(3600)
        return 1  # pragma: no cover

    schedule = Schedule("j", timedelta(hours=1), job, timeout=timedelta(milliseconds=100))
    await asyncio.wait_for(run_forever([schedule], _lock(True), stop), timeout=5)


async def test_a_failing_job_keeps_its_schedule() -> None:
    """A failure does not end the task: the next run comes ``every`` later, like any other."""
    outcomes: list[Outcome] = []
    stop = asyncio.Event()

    async def job() -> int:
        raise ValueError("no")

    def seen(outcome: Outcome) -> None:
        outcomes.append(outcome)
        if len(outcomes) == 3:
            stop.set()

    await asyncio.wait_for(
        run_every(
            Schedule("j", timedelta(milliseconds=5), job), _lock(True), stop, on_outcome=seen
        ),
        timeout=5,
    )
    assert [o.error for o in outcomes] == ["ValueError"] * 3


async def test_stop_ends_every_schedule_after_its_current_run() -> None:
    stop = asyncio.Event()
    runs: dict[str, int] = {"a": 0, "b": 0}

    def job(name: str) -> Schedule:
        async def run() -> int:
            runs[name] += 1
            if all(runs.values()):
                stop.set()
            return 0

        return Schedule(name, timedelta(hours=1), run)

    # Each runs once at start; then both are waiting an hour, and stop must end that wait.
    await asyncio.wait_for(run_forever([job("a"), job("b")], _lock(True), stop), timeout=5)
    assert runs == {"a": 1, "b": 1}


async def test_two_schedules_with_one_name_are_refused() -> None:
    async def job() -> int:
        return 0

    with pytest.raises(ValueError, match="unique"):
        await run_forever(
            [Schedule("j", timedelta(1), job), Schedule("j", timedelta(2), job)],
            _lock(True),
            asyncio.Event(),
        )


@pytest.mark.parametrize("every", [timedelta(0), timedelta(seconds=-1)])
def test_a_schedule_needs_a_positive_interval(every: timedelta) -> None:
    async def job() -> int:
        return 0

    with pytest.raises(ValueError):
        Schedule("j", every, job)


@pytest.mark.parametrize("timeout", [timedelta(0), timedelta(seconds=-1)])
def test_a_schedule_needs_a_positive_timeout(timeout: timedelta) -> None:
    async def job() -> int:
        return 0

    with pytest.raises(ValueError, match="timeout"):
        Schedule("j", timedelta(1), job, timeout=timeout)


def test_lock_keys_fit_postgres_int4_and_differ_per_job() -> None:
    names = [
        jobs.IDEMPOTENCY_SWEEP,
        jobs.SERVICE_TOKEN_SWEEP,
        jobs.KEY_WORKER,
        "master_key_rotation",
        "grace_end_purge",
        jobs.SEALED_LINK_REPORT,
        jobs.SEALED_SEED_REPORT,
        jobs.RETIRED_INSTALLATION_KEYS,
    ]
    keys = [lock_object(n) for n in names]
    assert len(set(keys)) == len(keys)
    for key in [*keys, LOCK_CLASS]:
        assert -(2**31) <= key < 2**31
    assert lock_object("j") == lock_object("j")  # stable across processes: no hash() salt


def test_the_job_intervals() -> None:
    """DECISIONS.md part (c) for the key worker and the master rotation check; an hour for the
    24-hour idempotency sweep."""
    assert jobs.KEY_WORKER_EVERY == timedelta(seconds=60)
    assert jobs.IDEMPOTENCY_SWEEP_EVERY == timedelta(hours=1)
    # oaf-api#172: an expired service token's row is gone within an hour of its overlap ending.
    assert jobs.SERVICE_TOKEN_SWEEP_EVERY == timedelta(hours=1)
    assert jobs.MASTER_ROTATION_EVERY == timedelta(hours=24)


def test_the_sweeper_holds_the_idempotency_and_service_token_sweeps_today() -> None:
    """The grace-end purge follows oaf-api#125; the key worker and the master rotation check run
    in the API process. A schedule added here must come with its definers pinned to
    ``oaf_sweeper``: both of these are (``oaf/0004``, ``m01_identity/0027``)."""
    schedules = jobs.sweeper_schedules(object())  # type: ignore[arg-type]
    assert [s.name for s in schedules] == [jobs.IDEMPOTENCY_SWEEP, jobs.SERVICE_TOKEN_SWEEP]


async def test_the_key_worker_schedule_runs_the_worker_pass() -> None:
    class Worker:
        async def run_once(self) -> int:
            return 3

    schedule = jobs.key_worker_schedule(Worker())  # type: ignore[arg-type]
    assert schedule.name == jobs.KEY_WORKER and schedule.every == jobs.KEY_WORKER_EVERY
    assert await schedule.run() == 3


# --------------------------------------------------------------------------- the entry point


@pytest.fixture(autouse=True)
def _no_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """The root conftest gives every test an ``oaf_app`` URL; these name their login themselves."""
    monkeypatch.delenv("OAF_DATABASE_URL", raising=False)


def _settings(tmp_path: Path, **kw: Any) -> Settings:
    pw = tmp_path / "pw"
    pw.write_text("not-a-real-password\n")
    return Settings(database_password_file=pw, **kw)


@pytest.mark.parametrize("role", ["oaf_app", "oaf_worker", "oaf_vault_service", "oaf_maint"])
def test_the_sweeper_refuses_any_login_but_its_own(tmp_path: Path, role: str) -> None:
    settings = _settings(tmp_path, database_user=role)
    assert settings.database_role() == role  # refused for the role, not for a stray URL
    with pytest.raises(main.WrongLogin, match=SWEEPER):
        main.check_role(settings)


def test_the_sweeper_accepts_its_own_login(tmp_path: Path) -> None:
    settings = _settings(tmp_path, database_user=SWEEPER)
    assert settings.database_role() == SWEEPER  # the control: the login really is the sweeper's
    conninfo = main.check_role(settings)
    assert f"user={SWEEPER}" in conninfo


def test_main_exits_2_on_the_wrong_login_without_printing_the_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pw = tmp_path / "pw"
    pw.write_text(SECRET)
    monkeypatch.setenv("OAF_DATABASE_USER", "oaf_app")
    monkeypatch.setenv("OAF_DATABASE_PASSWORD_FILE", str(pw))
    assert main.main([]) == 2
    out = capsys.readouterr()
    assert "oaf_sweeper" in out.err
    assert SECRET not in out.err + out.out


def test_main_exits_2_with_no_login_configured(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("OAF_DATABASE_PASSWORD_FILE", raising=False)
    monkeypatch.setenv("OAF_DATABASE_USER", SWEEPER)
    assert main.main([]) == 2
    assert "OAF_DATABASE_PASSWORD_FILE" in capsys.readouterr().err


# ------------------------------------------------------------- the key worker in the API process


def test_no_vault_means_no_vault_schedules() -> None:
    from oaf_api.app import VaultNotConfigured, VaultParts, scheduled_vault_jobs, vault_schedules

    parts = VaultParts(VaultNotConfigured(), None, None)
    assert vault_schedules(parts) == ()
    assert scheduled_vault_jobs(parts) is None


class _Rotations:
    """Stands in for ``Rotations`` in the job itself, with a scripted answer."""

    def __init__(self, answer: object = None, raises: Exception | None = None) -> None:
        self.answer = answer
        self.raises = raises
        self.calls = 0

    async def run_scheduled_master_rotation(self) -> object:
        self.calls += 1
        if self.raises is not None:
            raise self.raises
        return self.answer


def _vault_parts() -> Any:
    """A configured vault's parts; autospec makes ``isinstance(…, Rotations)`` true, as the real
    ``build_vault`` does."""
    from unittest.mock import create_autospec

    from oaf_api.app import VaultNotConfigured, VaultParts
    from oaf_api.m03_vault.key_worker import KeyWorker
    from oaf_api.m03_vault.rotation import Rotations

    return VaultParts(
        VaultNotConfigured(),
        object(),  # type: ignore[arg-type]  # the service engine: only passed to the lock
        None,
        key_worker=create_autospec(KeyWorker, instance=True),
        rotations=create_autospec(Rotations, instance=True),
    )


async def test_the_api_registers_the_rotation_check_under_the_vault_services_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The API process runs the key worker and the 24-hour master rotation check, one task each,
    every run under an advisory lock taken on M3's service login -- the login the jobs use."""
    import oaf_api.app as app

    parts = _vault_parts()
    locked_on: list[object] = []
    ran: list[tuple[list[str], object]] = []

    def lock_for(engine: object) -> object:
        locked_on.append(engine)
        return "the-lock"

    async def forever(schedules: Any, lock: object, stop: asyncio.Event) -> None:
        ran.append(([s.name for s in schedules], lock))

    monkeypatch.setattr(app, "advisory_lock", lock_for)
    monkeypatch.setattr(app, "run_forever", forever)
    run = app.scheduled_vault_jobs(parts)
    assert run is not None
    await run(asyncio.Event())

    assert locked_on == [parts.service]
    assert ran == [([jobs.KEY_WORKER, jobs.MASTER_ROTATION], "the-lock")]
    rotation = next(s for s in app.vault_schedules(parts) if s.name == jobs.MASTER_ROTATION)
    assert rotation.every == timedelta(hours=24)
    assert rotation.timeout == jobs.MASTER_ROTATION_TIMEOUT


async def test_the_rotation_check_counts_a_pass_and_nothing_when_nothing_is_due(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """1 when the vault rotated or resumed, 0 when nothing was due; rows a pass could not move are
    a warning with counts only."""
    from oaf_kernel.contracts.m03_vault import RotationProgress
    from oaf_kernel.time import utcnow

    idle = _Rotations(None)
    assert await jobs.master_rotation_schedule(idle).run() == 0  # type: ignore[arg-type]
    assert idle.calls == 1

    done = RotationProgress(kind="master", rows_left=0, damaged_rows=0, started_at=utcnow())
    assert await jobs.master_rotation_schedule(_Rotations(done)).run() == 1  # type: ignore[arg-type]
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]

    left = RotationProgress(kind="master", rows_left=2, damaged_rows=2, started_at=utcnow())
    with caplog.at_level(logging.WARNING):
        assert await jobs.master_rotation_schedule(_Rotations(left)).run() == 1  # type: ignore[arg-type]
    assert "left 2 rows off the active key (2 damaged)" in caplog.text


async def test_the_rotation_check_before_the_first_master_key_is_not_a_failure() -> None:
    """A fresh install has no ``vault_state`` row until its first admin; A122 answers
    ``vault.key_not_found``. That is nothing to rotate. Any other error still fails the run."""
    from oaf_api.m03_vault.errors import vault_error

    fresh = _Rotations(raises=vault_error("vault.key_not_found"))
    assert await jobs.master_rotation_schedule(fresh).run() == 0  # type: ignore[arg-type]

    broken = _Rotations(raises=vault_error("platform.internal"))
    with pytest.raises(Exception, match="platform.internal"):
        await jobs.master_rotation_schedule(broken).run()  # type: ignore[arg-type]


async def test_the_api_stops_a_stuck_schedule_within_its_grace() -> None:
    from oaf_api.app import _stop_schedule

    async def stuck() -> None:
        await asyncio.sleep(3600)

    task = asyncio.create_task(stuck())
    await asyncio.wait_for(_stop_schedule(task, grace_s=0.05), timeout=5)
    assert task.cancelled()


async def test_the_api_lets_a_stopping_schedule_finish_its_run() -> None:
    from oaf_api.app import _stop_schedule

    finished: list[bool] = []

    async def finishing() -> None:
        await asyncio.sleep(0.01)
        finished.append(True)

    task = asyncio.create_task(finishing())
    await _stop_schedule(task, grace_s=5)
    assert finished == [True] and not task.cancelled()


class _Counts:
    def __init__(self, active: int | None) -> None:
        self.active = active

    async def rotation_counts(self, ctx: object) -> Any:
        from oaf_kernel.errors import ApiError

        if self.active is None:
            raise ApiError("vault.key_not_found", status=404)
        return SimpleNamespace(active_installation_key_version=self.active)


class _Destroyer:
    def __init__(self, answers: dict[int, str | None]) -> None:
        self.answers = answers
        self.calls: list[tuple[object, int]] = []

    async def destroy_retired_installation_key(self, ctx: object, version: int) -> None:
        from oaf_kernel.errors import ApiError

        self.calls.append((ctx, version))
        code = self.answers[version]
        if code is not None:
            raise ApiError(code, status=409)


async def test_the_retired_key_destroy_offers_every_version_below_the_active_one() -> None:
    """M03 OQ 7's maintenance job (oaf-api#137): each version below the active one goes to A124
    under M3's service login (ctx None); a refusal or a version already gone is skipped, any other
    error fails the run, and the count is the versions destroyed."""
    keys = _Destroyer({1: "vault.key_not_found", 2: "vault.destroy_condition_not_met", 3: None})
    run = jobs.retired_installation_key_schedule(_Counts(4), keys).run  # type: ignore[arg-type]
    assert await run() == 1
    assert keys.calls == [(None, 1), (None, 2), (None, 3)]
    # No master key yet: nothing to destroy, not a failed run.
    idle = _Destroyer({})
    none = jobs.retired_installation_key_schedule(_Counts(None), idle).run  # type: ignore[arg-type]
    assert await none() == 0
    assert idle.calls == []
    # Anything but the two expected refusals is the run's failure.
    broken = _Destroyer({1: "platform.internal"})
    with pytest.raises(Exception, match="platform.internal"):
        await jobs.retired_installation_key_schedule(_Counts(2), broken).run()  # type: ignore[arg-type]
    schedule = jobs.retired_installation_key_schedule(_Counts(2), broken)  # type: ignore[arg-type]
    assert (schedule.name, schedule.every) == (jobs.RETIRED_INSTALLATION_KEYS, timedelta(hours=24))
    report = jobs.sealed_link_report_schedule(lambda: asyncio.sleep(0, 0))  # type: ignore[arg-type]
    assert (report.name, report.every) == (jobs.SEALED_LINK_REPORT, timedelta(hours=1))


async def test_the_sealed_seed_report_schedule_runs_m1s_job_hourly() -> None:
    """M1's report (oaf-api#360): hourly like M13's, its count the job's own answer, and a
    timeout long enough for a full re-seal batch at two calls to M3 per seed."""
    ran: list[str] = []

    async def report() -> int:
        ran.append("report")
        return 3

    schedule = jobs.sealed_seed_report_schedule(report)
    assert (schedule.name, schedule.every) == ("sealed_seed_report", timedelta(hours=1))
    assert schedule.timeout >= timedelta(minutes=15)
    assert await schedule.run() == 3
    assert ran == ["report"]
