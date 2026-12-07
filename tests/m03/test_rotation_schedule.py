# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The 24-hour master rotation check on the real scheduler, lock and vault (oaf-api#24).

``run_scheduled_master_rotation`` itself, and its resume of a pass a stopped process left, are
``tests/m03/test_rotation_concurrency.py``'s. This file holds what the schedule adds: every run
takes the job's advisory lock on M3's service login, a second holder makes a run skip, and a pass
the scheduler itself cuts short (its deadline; a lost lock or a shutdown cancel it the same way)
is finished by the schedule's next run rather than lost or restarted.
"""

import asyncio
from dataclasses import replace
from datetime import timedelta

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.db.scope import maintenance_transaction
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.app import create_app
from oaf_api.m03_vault import rotation
from oaf_api.scheduler import jobs
from oaf_api.scheduler.loop import LOCK_CLASS, advisory_lock, lock_object, run_once
from oaf_api.settings import Settings
from tests.m03.harness import RealVaultHarness

pytestmark = pytest.mark.asyncio

PERIOD = timedelta(days=365)
_TRY_LOCK = text("SELECT pg_try_advisory_xact_lock(:cls, :obj)")
_KEY = {"cls": LOCK_CLASS, "obj": lock_object(jobs.MASTER_ROTATION)}


def _rotations(harness: RealVaultHarness) -> rotation.Rotations:
    """The real ``Rotations`` over the harness's engines, built as ``build_vault`` builds it."""
    return rotation.Rotations(
        app=harness.app,
        service=harness.service,
        master=harness.master,
        rotation_period=PERIOD,
        clock=lambda: harness.now,
    )


async def _lock_free(harness: RealVaultHarness) -> bool:
    """Whether another session could take the rotation job's lock now (and gives it back)."""
    async with maintenance_transaction(harness.service) as conn:
        return bool((await conn.execute(_TRY_LOCK, _KEY)).scalar_one())


async def test_the_rotation_check_runs_under_its_lock_and_skips_while_another_holds_it(
    harness: RealVaultHarness,
) -> None:
    """A second replica holding the lock makes this run skip and touch nothing; once it lets go,
    the run resumes the pass, and while it does so nobody else can take the lock."""
    tenants = [await harness.tenant_with_key() for _ in range(3)]
    new_key = await harness.activate_new_master_key()  # a pass is owed
    rotations = _rotations(harness)
    schedule = jobs.master_rotation_schedule(rotations)
    lock = advisory_lock(harness.service)
    before = (await rotations.rotation_counts(None)).master_rows_left
    assert before >= len(tenants)

    async with maintenance_transaction(harness.service) as other:  # the other replica
        assert (await other.execute(_TRY_LOCK, _KEY)).scalar_one()
        skipped = await run_once(schedule, lock)
        assert skipped.skipped, skipped
        assert (await rotations.rotation_counts(None)).master_rows_left == before

    seen_free: list[bool] = []
    real = rotations._rewrap_one

    async def observing(active: str, row: object, stats: rotation.RotationStats) -> None:
        seen_free.append(await _lock_free(harness))
        await real(active, row, stats)

    rotations._rewrap_one = observing  # type: ignore[method-assign]
    ran = await run_once(schedule, lock)
    assert (ran.count, ran.error) == (1, None), ran
    assert seen_free and not any(seen_free), "the lock was free while the pass ran"
    assert set((await harness.tenant_key_master_ids()).values()) == {new_key}
    assert await _lock_free(harness)  # and it is given back when the run ends


async def test_a_master_pass_the_schedule_cut_short_is_resumed_by_its_next_run(
    harness: RealVaultHarness,
) -> None:
    """The run's deadline cancels the re-wrap after two rows. The rows it did not reach stay on the
    retired key; the next run finishes them onto the same active key and makes no new one."""
    tenants = [await harness.tenant_with_key() for _ in range(6)]
    new_key = await harness.activate_new_master_key()
    rotations = _rotations(harness)
    lock = advisory_lock(harness.service)
    real = rotations._rewrap_one
    moved = 0

    async def stalls_after_two(active: str, row: object, stats: rotation.RotationStats) -> None:
        nonlocal moved
        if moved >= 2:
            await asyncio.sleep(3600)
        await real(active, row, stats)
        moved += 1

    rotations._rewrap_one = stalls_after_two  # type: ignore[method-assign]
    short = replace(jobs.master_rotation_schedule(rotations), timeout=timedelta(seconds=2))
    cut = await run_once(short, lock)
    assert cut.error == "TimeoutError", cut
    left = (await rotations.rotation_counts(None)).master_rows_left
    assert moved == 2 and left >= len(tenants) - 2, (moved, left)

    del rotations._rewrap_one  # the class's own method again
    resumed = await run_once(jobs.master_rotation_schedule(rotations), lock)
    assert (resumed.count, resumed.error) == (1, None), resumed
    assert (await rotations.rotation_counts(None)).master_rows_left == 0
    assert await harness.active_master_key() == new_key
    assert set((await harness.tenant_key_master_ids()).values()) == {new_key}
    for tenant in tenants:
        assert await harness.tenant_key_opens(tenant), tenant


async def test_an_installation_pass_left_unfinished_is_resumed_by_the_schedule(
    harness: RealVaultHarness,
) -> None:
    """An operator's installation rotation stops after A117; the schedule's run picks the pass up,
    is itself cut short by its deadline, and the run after that finishes it. Every secret still
    opens to its value, and no further installation key is made."""
    operator = await harness.operator()
    values = {
        await harness.vault.store_installation_secret(
            operator,
            f"s{i}",
            "smtp",
            SecretValue(kind="api_key", fields={"api_key": SecretStr(f"value-{i}")}),
        ): f"value-{i}"
        for i in range(4)
    }
    crashing = _rotations(harness)

    async def stop(_stats: rotation.RotationStats) -> None:
        raise RuntimeError("the process stopped here")

    crashing._reencrypt_all = stop  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await crashing.run_installation_rotation(operator)
    rotations = _rotations(harness)
    assert (await rotations.rotation_counts(None)).installation_secrets_off_active == len(values)

    lock = advisory_lock(harness.service)
    real = rotations._reencrypt_one
    moved = 0

    async def stalls_after_one(row: object, stats: rotation.RotationStats) -> None:
        nonlocal moved
        if moved >= 1:
            await asyncio.sleep(3600)
        await real(row, stats)
        moved += 1

    rotations._reencrypt_one = stalls_after_one  # type: ignore[method-assign]
    short = replace(jobs.master_rotation_schedule(rotations), timeout=timedelta(seconds=2))
    cut = await run_once(short, lock)
    assert cut.error == "TimeoutError", cut
    counts = await rotations.rotation_counts(None)
    assert moved == 1 and counts.installation_secrets_off_active == len(values) - 1, counts

    del rotations._reencrypt_one
    resumed = await run_once(jobs.master_rotation_schedule(rotations), lock)
    assert (resumed.count, resumed.error) == (1, None), resumed
    after = await rotations.rotation_counts(None)
    assert (after.installation_secrets_off_active, after.active_installation_key_version) == (0, 2)
    assert set(await harness.installation_key_master_ids()) == {1, 2}
    for secret_id, value in values.items():
        opened = await harness.vault.read_installation_secret(secret_id)
        assert opened.fields["api_key"].get_secret_value() == value


async def test_the_rotation_check_with_nothing_due_does_nothing(
    harness: RealVaultHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The daily run on an install whose key is not due: count 0, the same active key, and no key
    created -- counted at the store, since a key made and removed on A112's refusal would leave
    the volume looking the same."""
    await harness.tenant_with_key()
    first = await harness.active_master_key()
    files = await harness.key_volume_files()
    made: list[str] = []
    real_create = harness.master.create_key

    def counting() -> str:
        made.append(real_create())
        return made[-1]

    monkeypatch.setattr(harness.master, "create_key", counting)
    idle = await run_once(
        jobs.master_rotation_schedule(_rotations(harness)), advisory_lock(harness.service)
    )
    assert (idle.count, idle.error) == (0, None), idle
    assert made == [], "a key was created for a rotation that was not due"
    assert await harness.active_master_key() == first
    assert await harness.key_volume_files() == files


async def test_the_api_process_starts_the_rotation_check_in_its_lifespan(
    harness: RealVaultHarness,
) -> None:
    """Through ``create_app`` and its lifespan, nothing stubbed: a pass is owed when the process
    starts, and the schedule's first run (at start) finishes it with nobody calling anything. With
    the rotation check left out of the lifespan the rows stay on the retired key and this fails."""
    tenants = [await harness.tenant_with_key() for _ in range(3)]
    new_key = await harness.activate_new_master_key()
    rotations = _rotations(harness)
    assert (await rotations.rotation_counts(None)).master_rows_left >= len(tenants)

    settings = Settings(
        env="dev",
        database_url=SecretStr(harness.install.url("oaf_app", harness.database)),
        master_key_dir=harness.key_dir,
        vault_service_password_file=harness.install.secrets_dir / "oaf_vault_service.password",
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        left = -1
        for _ in range(150):  # bounded: 30 s
            left = (await rotations.rotation_counts(None)).master_rows_left
            if left == 0:
                break
            await asyncio.sleep(0.2)
        assert left == 0, f"{left} rows still off the active key: the rotation check never ran"
    assert set((await harness.tenant_key_master_ids()).values()) == {new_key}
