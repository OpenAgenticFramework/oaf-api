# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``run_grace_end_purge``: what it calls, when it stops, and that it always ends (oaf-api#125).

The constraints from the review of oaf-api#206, which the definers do not enforce and this run must:

* **A26 only after every module purge and the authority purge succeeded.** A26 refuses nothing of
  the kind, and once it has deleted the ``tenants`` row the claim is gone, so a module whose purge
  had failed would keep that tenant's rows for good. Tested by making one module's purge fail and
  showing A26 never ran and the tenant is still claimed and claimable.
* **The run is bounded.** A25 has no lease, so a tenant that keeps failing is offered again at
  once. One always-failing tenant, and the publisher whose buyers still exist
  (OpenAgenticFramework/OpenAgenticFramework#194), are each tried once and the run ends.

Each run below is wrapped in a timeout, so a regression to an unbounded loop fails here instead of
hanging the suite.
"""

import asyncio
import os
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m02_tenancy import GRACE, MODULE_PURGE_SCHEMAS, error_code

from oaf_api.db.guard.manifest import PURGING_MODULES
from oaf_api.m02_tenancy.purge import (
    AUTHORITY_STEP,
    PURGE_ORDER,
    TENANCY_STEP,
    PurgeNotCovered,
    PurgeStep,
    run_grace_end_purge,
)
from tests.m02.harness import RealM02Harness
from tests.purge_rows import TENANT_TABLES, counts, seed_all

# What this release ships of the fourteen: the modules with a purge definer on main. M4's
# arrived with oaf-api#17, which is also what left this list with no phase 1 module to stand in
# for "due and not shipped" -- see the last test in this file.
CALLED_HERE = (
    "m01_identity",
    "m03_vault",
    "m04_providers",
    "m12_outside_doors",
    "m13_observability",
    # M18 landed at phase 2 with its purge_tenant_rows (oaf-api#29): the grace-end purge refuses a
    # landed module without one, so the landing revision brought it.
    "m18_files",
    # M5's and M6's, ahead of their phase 3 (oaf-api#372): their tables are here, so a workspace
    # with a connection or an agent stayed claimed for good until these purges existed.
    "m05_tools",
    "m06_agents",
    # M15's, landing with its tables ahead of phase 3 (oaf-api#52).
    "m15_assistant",
    # M8's, landing with its tables ahead of phase 4 (oaf-api#57).
    "m08_workflows",
)
RUN_TIMEOUT_S = 60


def test_the_order_is_the_contracts_list_and_the_guards() -> None:
    assert PURGE_ORDER == MODULE_PURGE_SCHEMAS
    assert set(PURGE_ORDER) == set(PURGING_MODULES)


async def _run(harness: RealM02Harness, **kw: Any) -> tuple[int, list[PurgeStep]]:
    seen: list[PurgeStep] = []
    if "module_steps" not in kw:
        # Every run takes the registered module steps (PURGE_STEPS): M18's, over an empty root.
        harness.files_root.mkdir(exist_ok=True)
        kw["module_steps"] = {"m18_files": _m18_step(harness, harness.files_root)}
    done = await asyncio.wait_for(
        run_grace_end_purge(harness.maint, on_step=seen.append, **kw), RUN_TIMEOUT_S
    )
    return done, seen


async def _deleted_and_due(harness: RealM02Harness, name: str) -> str:
    tenant = await harness.seed_tenant(name)
    owner = await harness.member(tenant, "owner")
    await harness.tenancy.delete_current_tenant(owner, name)
    return tenant


def _claimed(harness: RealM02Harness, tenant: str) -> bool:
    row = harness.su.execute(
        "SELECT claimed_at IS NOT NULL FROM m02_tenancy.purge_schedule WHERE tenant_id = %s",
        (to_uuid(tenant, "ten"),),
    ).fetchone()
    return bool(row and row[0])


def _purged_events(harness: RealM02Harness, tenant: str) -> int:
    row = harness.su.execute(
        "SELECT count(*) FROM m02_tenancy.outbox WHERE tenant_id = %s "
        "AND type = 'tenancy.tenant.purged'",
        (to_uuid(tenant, "ten"),),
    ).fetchone()
    return 0 if row is None else int(row[0])


def _fail_m13_purge_for(harness: RealM02Harness, tenant: str) -> None:
    """M13's purge fails for this tenant: a row of its log refuses to be deleted."""
    harness.su.execute(
        f"""CREATE FUNCTION t5_harness.refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.tenant_id = '{to_uuid(tenant, "ten")}'::uuid THEN
    RAISE EXCEPTION 'the planted purge failure';
  END IF;
  RETURN OLD;
END $$"""
    )
    harness.su.execute(
        "CREATE TRIGGER t5_refuse BEFORE DELETE ON m13_observability.audit_entries "
        "FOR EACH ROW EXECUTE FUNCTION t5_harness.refuse_delete()"
    )


def _unfail_m13_purge(harness: RealM02Harness) -> None:
    harness.su.execute("DROP TRIGGER t5_refuse ON m13_observability.audit_entries")
    harness.su.execute("DROP FUNCTION t5_harness.refuse_delete()")


async def test_each_module_is_called_or_named_for_why_it_is_not(harness: RealM02Harness) -> None:
    """What a tenant's purge did in each schema, on this release.

    The modules with a purge on main (``CALLED_HERE``) are called; the rest are later phases'. The
    suite's ``purge_steps`` counts every one of them as a step taken, so this is the assertion
    that says which steps actually deleted something.
    """
    tenant = await _deleted_and_due(harness, "Home")
    await harness.advance(GRACE)
    done, seen = await _run(harness)
    assert done == 1
    outcome = {p.step: p.outcome for p in seen if p.tenant_id == tenant}
    assert [p.step for p in seen] == [*PURGE_ORDER, AUTHORITY_STEP, TENANCY_STEP]
    assert {s for s, o in outcome.items() if o == "purged"} == {
        *CALLED_HERE,
        AUTHORITY_STEP,
        TENANCY_STEP,
    }
    assert {s for s, o in outcome.items() if o == "later_phase"} == {
        m for m, phase in PURGING_MODULES.items() if phase > 1 and m not in CALLED_HERE
    }


async def test_authority_rows_are_there_before_and_gone_after_and_another_tenant_keeps_its(
    harness: RealM02Harness,
) -> None:
    """The suite asserts zero after; this is the non-zero before it, so zero means removed."""
    user = await harness.user()
    tenant = (await harness.tenancy.create_personal_tenant("Ana", "en", user)).id
    owner = await harness.session(user, tenant)
    kept = await harness.seed_tenant("Kept")
    await harness.member(kept, "owner")
    await harness.tenancy.delete_current_tenant(owner, "Ana")
    before = await harness.authority_rows(tenant)
    for table in ("memberships", "credentials", "jobs", "lifecycle_ops", "tenant_links"):
        assert before[table] > 0, (table, before)
    kept_before = await harness.authority_rows(kept)
    await harness.advance(GRACE)
    assert (await _run(harness))[0] == 1
    assert {t: n for t, n in (await harness.authority_rows(tenant)).items() if n} == {}
    assert await harness.authority_rows(kept) == kept_before


async def test_the_tombstone_outlives_the_purge_and_the_id_cannot_be_reused(
    harness: RealM02Harness,
) -> None:
    """The half of ``test_create_tenant_refuses_tombstoned_id`` this repository can drive.

    The suite plants the next tenant id, which A56 draws from the built-in generator and no test
    can plant (see tests/contract/test_m02_real.py). What it relies on is reachable: after the
    purge the tombstone is still there, and ``oaf.tenant_id_tombstoned`` -- the check A56 makes
    before inserting a tenant, refusing with ``tenant.id_tombstoned`` -- answers true for that id
    under the sign-up login that creates tenants, and false for an id never used.
    """
    tenant = await _deleted_and_due(harness, "Gone")
    await harness.advance(GRACE)
    assert (await _run(harness))[0] == 1
    assert not await harness.tenant_row_exists(tenant)
    assert await harness.tombstoned(tenant)
    unused = "ten_0192f0aa4c3b7d6e8f9a0b1c2d3e4f50"
    for candidate, want in ((tenant, True), (unused, False)):
        harness.su.execute("SET ROLE oaf_auth")
        try:
            row = harness.su.execute(
                "SELECT oaf.tenant_id_tombstoned(%s)", (to_uuid(candidate, "ten"),)
            ).fetchone()
        finally:
            harness.su.execute("RESET ROLE")
        assert row == (want,), candidate


async def test_a_failing_module_purge_stops_the_tenant_before_a26(
    harness: RealM02Harness,
) -> None:
    tenant = await _deleted_and_due(harness, "Home")
    await harness.advance(GRACE)
    _fail_m13_purge_for(harness, tenant)

    done, seen = await _run(harness)
    assert done == 0
    steps = [p.step for p in seen if p.tenant_id == tenant]
    # Every module before M13 ran; M13 failed; nothing after it ran -- not the authority purge,
    # and above all not A26.
    assert steps == list(PURGE_ORDER[: PURGE_ORDER.index("m13_observability")])
    assert await harness.tenant_row_exists(tenant), "A26 ran after a module's purge failed"
    assert _purged_events(harness, tenant) == 0
    assert (await harness.authority_rows(tenant))["tenant_links"] == 1
    # Still claimed, and still offered: A27 answers true, and the next run takes it.
    assert _claimed(harness, tenant)
    row = harness.su.execute(
        "SELECT oaf.tenant_purge_claimed(%s)", (to_uuid(tenant, "ten"),)
    ).fetchone()
    assert row == (True,)

    _unfail_m13_purge(harness)
    done, seen = await _run(harness)
    assert done == 1
    assert [p.step for p in seen][-1] == TENANCY_STEP
    assert not await harness.tenant_row_exists(tenant)
    assert _purged_events(harness, tenant) == 1


async def test_a_tenant_that_always_fails_is_tried_once_and_the_run_ends(
    harness: RealM02Harness,
) -> None:
    bad = await _deleted_and_due(harness, "Bad")
    good = await _deleted_and_due(harness, "Good")
    await harness.advance(GRACE)
    _fail_m13_purge_for(harness, bad)
    for _ in range(2):  # and again: a run that has already failed it once still ends
        done, seen = await _run(harness)
        attempts = [p for p in seen if p.tenant_id == bad and p.step == PURGE_ORDER[0]]
        assert len(attempts) == 1, "the failing tenant was taken more than once in one run"
        assert await harness.tenant_row_exists(bad)
    assert not await harness.tenant_row_exists(good)
    assert done == 0  # the second run: only the failing tenant was left


async def test_a_publisher_is_purged_after_the_buyer_it_deleted_first(
    harness: RealM02Harness,
) -> None:
    """OpenAgenticFramework/OpenAgenticFramework#194, ruled option A (oaf-api#217): a publisher
    deletes its buyers before itself, so at the grace end the buyer comes up first and the
    publisher after it, in the same run, with nothing held on the buyer's foreign key."""
    pub_tenant = await harness.seed_tenant("Pub", is_publisher=True)
    publisher = await harness.member(pub_tenant, "owner")
    buyer = (await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")).tenant.id
    assert await error_code(harness.tenancy.delete_current_tenant(publisher, "Pub")) == (
        "tenant.has_buyers"
    )
    await harness.tenancy.delete_buyer_tenant(publisher, buyer)
    await harness.tenancy.delete_current_tenant(publisher, "Pub")
    other = await _deleted_and_due(harness, "Other")
    await harness.advance(GRACE)
    done, _ = await _run(harness)
    assert done == 3
    for tenant in (buyer, pub_tenant, other):
        assert not await harness.tenant_row_exists(tenant), tenant


async def test_the_limit_bounds_a_run(harness: RealM02Harness) -> None:
    first = await _deleted_and_due(harness, "One")
    second = await _deleted_and_due(harness, "Two")
    await harness.advance(GRACE)
    assert (await _run(harness, limit=1))[0] == 1
    remaining = [t for t in (first, second) if await harness.tenant_row_exists(t)]
    assert len(remaining) == 1
    assert (await _run(harness))[0] == 1
    assert not any([await harness.tenant_row_exists(t) for t in (first, second)])


async def test_nothing_due_is_nothing_done(harness: RealM02Harness) -> None:
    tenant = await _deleted_and_due(harness, "Home")
    await harness.advance(GRACE - timedelta(minutes=1))
    assert await _run(harness) == (0, [])
    assert not _claimed(harness, tenant)


async def test_a_module_purge_the_run_does_not_know_refuses_the_run_before_any_claim(
    harness: RealM02Harness,
) -> None:
    tenant = await _deleted_and_due(harness, "Home")
    await harness.advance(GRACE)
    harness.su.execute("CREATE SCHEMA t5_rogue")
    harness.su.execute(
        "CREATE FUNCTION t5_rogue.purge_tenant_rows(p_tenant uuid) RETURNS void "
        "LANGUAGE plpgsql AS $$ BEGIN END $$"
    )
    with pytest.raises(PurgeNotCovered, match="t5_rogue"):
        await _run(harness)
    assert not _claimed(harness, tenant)
    assert await harness.tenant_row_exists(tenant)


async def test_a_phase_1_module_with_tables_and_no_purge_never_completes_a_tenant(
    harness: RealM02Harness,
) -> None:
    """A schema that exists without its due purge means rows nobody removes, so the tenant is not
    completed -- and completes once the module's purge is there.

    It used to create an empty ``m04_providers`` schema, because that module shipped nothing.
    oaf-api#17 shipped it, and every phase 1 purge is now on main, so there is no module left to
    stand in: the definer is renamed out of the way instead and put back. That is a closer
    measurement than the old one anyway -- the schema has this module's real tables in it, so the
    rows the run must not abandon are really there.
    """
    moved = "purge_tenant_rows_moved_by_this_test"
    tenant = await _deleted_and_due(harness, "Home")
    await harness.advance(GRACE)
    harness.su.execute(f"ALTER FUNCTION m04_providers.purge_tenant_rows(uuid) RENAME TO {moved}")
    try:
        done, seen = await _run(harness)
        assert done == 0
        assert "m04_providers" not in [p.step for p in seen]
        assert await harness.tenant_row_exists(tenant)
        assert _claimed(harness, tenant)
    finally:
        harness.su.execute(
            f"ALTER FUNCTION m04_providers.{moved}(uuid) RENAME TO purge_tenant_rows"
        )
    assert (await _run(harness))[0] == 1


async def test_a_workspace_with_m05_and_m06_rows_is_purged_completely(
    harness: RealM02Harness,
) -> None:
    """oaf-api#372: a workspace holding rows in every M5 and M6 tenant table is completed, with no
    row of it left in either module, and a live workspace's rows in both are untouched.

    Before M5's and M6's purge definers this run stopped the tenant before A26 (oaf-api#368's
    fail-closed rule) and left it claimed for good: ``done`` was 0 and every row stayed.
    """
    tenant = await _deleted_and_due(harness, "Home")
    kept = await harness.seed_tenant("Kept")
    gone_id, kept_id = to_uuid(tenant, "ten"), to_uuid(kept, "ten")
    for t in (gone_id, kept_id):
        seed_all(harness.su, t)
    before = {s: {t: counts(harness.su, s, t) for t in (gone_id, kept_id)} for s in TENANT_TABLES}
    # The positive control: every table holds a row of each tenant before the run.
    for schema, by_tenant in before.items():
        for t, n in by_tenant.items():
            assert all(v > 0 for v in n.values()), (schema, t, n)
    await harness.advance(GRACE)

    done, seen = await _run(harness)
    assert done == 1
    outcome = {p.step: p.outcome for p in seen if p.tenant_id == tenant}
    assert outcome["m05_tools"] == outcome["m06_agents"] == "purged"
    for schema, tables in TENANT_TABLES.items():
        assert counts(harness.su, schema, gone_id) == dict.fromkeys(tables, 0), schema
        assert counts(harness.su, schema, kept_id) == before[schema][kept_id], schema
    assert not await harness.tenant_row_exists(tenant)
    assert not _claimed(harness, tenant)
    assert _purged_events(harness, tenant) == 1
    assert await harness.tenant_row_exists(kept)


# The module with no purge definer yet (oaf-api#25 review, P1). m09_orchestrator is the real case:
# its thin-slice tables hold tenant rows long before its phase 2 revision brings a purge. The test
# database never runs oaf-orchestrator's chain, so the schema is built here, owned as that chain
# leaves it, with one tenant table.
def _plant_m09_rows(harness: RealM02Harness, tenant: str | None) -> None:
    harness.su.execute("CREATE SCHEMA IF NOT EXISTS m09_orchestrator AUTHORIZATION oaf_owner")
    harness.su.execute("SET ROLE oaf_owner")
    harness.su.execute(
        "CREATE TABLE IF NOT EXISTS m09_orchestrator.t5_runs (id bigint, tenant_id uuid NOT NULL)"
    )
    harness.su.execute("RESET ROLE")
    if tenant is not None:
        harness.su.execute(
            "INSERT INTO m09_orchestrator.t5_runs VALUES (1, %s)", (to_uuid(tenant, "ten"),)
        )


async def test_an_unlanded_module_holding_the_tenants_rows_stops_the_tenant(
    harness: RealM02Harness,
) -> None:
    """No purge definer is owed yet, and the module still holds a row of the tenant: nothing could
    ever remove it once A26 has run, so the tenant is not completed and stays claimed. The same
    run completes it once the row is gone -- which is also the control that the stop was the row
    and not the schema."""
    tenant = await _deleted_and_due(harness, "Home")
    await harness.advance(GRACE)
    _plant_m09_rows(harness, tenant)
    try:
        done, seen = await _run(harness)
        assert done == 0
        assert "m09_orchestrator" not in [p.step for p in seen if p.tenant_id == tenant]
        assert await harness.tenant_row_exists(tenant)
        assert _claimed(harness, tenant)
        assert _purged_events(harness, tenant) == 0
        harness.su.execute("DELETE FROM m09_orchestrator.t5_runs")
        done, seen = await _run(harness)
        assert done == 1
        outcome = {p.step: p.outcome for p in seen if p.tenant_id == tenant}
        assert outcome["m09_orchestrator"] == "later_phase"
        assert not await harness.tenant_row_exists(tenant)
    finally:
        harness.su.execute("DROP SCHEMA IF EXISTS m09_orchestrator CASCADE")


async def test_an_unlanded_module_with_no_row_of_the_tenant_is_passed_over(
    harness: RealM02Harness,
) -> None:
    """Another tenant's row is not this tenant's: the module is passed over and the purge
    completes, and the other tenant's row is left alone."""
    tenant = await _deleted_and_due(harness, "Home")
    other = await harness.seed_tenant("Work")
    await harness.advance(GRACE)
    _plant_m09_rows(harness, other)
    try:
        done, seen = await _run(harness)
        assert done == 1
        outcome = {p.step: p.outcome for p in seen if p.tenant_id == tenant}
        assert outcome["m09_orchestrator"] == "later_phase"
        row = harness.su.execute("SELECT count(*) FROM m09_orchestrator.t5_runs").fetchone()
        assert row == (1,)
    finally:
        harness.su.execute("DROP SCHEMA IF EXISTS m09_orchestrator CASCADE")


async def test_a_module_table_the_purge_cannot_read_counts_as_holding_rows(
    harness: RealM02Harness,
) -> None:
    """Fail closed: a tenant table the maintenance login cannot read is not taken to be empty."""
    tenant = await _deleted_and_due(harness, "Home")
    await harness.advance(GRACE)
    harness.su.execute("CREATE SCHEMA m09_orchestrator AUTHORIZATION oaf_owner")
    # Owned by the administrator, which oaf_maint is not a member of: no SELECT for it.
    harness.su.execute("CREATE TABLE m09_orchestrator.t5_hidden (tenant_id uuid NOT NULL)")
    try:
        done, _ = await _run(harness)
        assert done == 0
        assert _claimed(harness, tenant)
    finally:
        harness.su.execute("DROP SCHEMA IF EXISTS m09_orchestrator CASCADE")


# --- M18's step: its rows and its stored objects (oaf-api#30, review round 1 on oaf-api#398) ----


def _plant_m18(harness: RealM02Harness, root: Path, tenant: str) -> Path:
    """One stored file of ``tenant``: its row, an outbox row, and its object on disk."""
    from oaf_api.m18_files.paths import object_path

    file_uuid = uuid.uuid4()
    file_id = f"fil_{file_uuid.hex}"
    salt = os.urandom(16)
    harness.su.execute(
        "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, content_type, "
        "max_size, size, digest, state, object_salt) VALUES "
        "(%s, %s, 'run', 'run_planted', 'p.txt', 'text/plain', 4, 4, %s, 'stored', %s)",
        (file_uuid, to_uuid(tenant, "ten"), "0" * 64, salt),
    )
    harness.su.execute(
        "INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload) "
        "VALUES (%s, %s, 'file.file.stored', '{}'::jsonb)",
        (to_uuid(tenant, "ten"), file_uuid),
    )
    path = root / object_path(tenant, file_id, salt)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"ciphertext")
    return path


def _m18_rows(harness: RealM02Harness, tenant: str) -> int:
    row = harness.su.execute(
        "SELECT (SELECT count(*) FROM m18_files.files WHERE tenant_id = %(t)s) "
        "+ (SELECT count(*) FROM m18_files.outbox WHERE tenant_id = %(t)s)",
        {"t": to_uuid(tenant, "ten")},
    ).fetchone()
    assert row is not None
    return int(row[0])


def _m18_step(harness: RealM02Harness, root: Path, *, leave: bool = False) -> Any:
    """M18's purge step over ``root``; ``leave`` makes the store's purge delete nothing, as a
    storage that answers without doing the work would."""
    from oaf_api.m18_files.purge import FilesMaintenance
    from oaf_api.m18_files.store_local import LocalDiskStore

    store = LocalDiskStore(root)

    class _Stores:
        def bound(self, database_tenant: str | None) -> Any:
            inner = store.bound(database_tenant)
            if not leave:
                return inner

            class _Failing:
                async def purge_prefix(self, tenant_id: str) -> int:
                    return 0

                async def count_prefix(self, tenant_id: str) -> int:
                    return int(await inner.count_prefix(tenant_id))

            return _Failing()

    return FilesMaintenance(
        harness.maint, store=_Stores(), installation=store.installation()
    ).purge_tenant_step


async def test_the_purge_completes_a_tenant_with_m18_rows_and_objects(
    harness: RealM02Harness, tmp_path: Path
) -> None:
    root = tmp_path / "objects"
    root.mkdir()
    kept = await harness.seed_tenant("Kept")
    kept_object = _plant_m18(harness, root, kept)
    tenant = await harness.seed_tenant("Gone")
    owner = await harness.member(tenant, "owner")
    gone_object = _plant_m18(harness, root, tenant)
    await harness.tenancy.delete_current_tenant(owner, "Gone")
    await harness.advance(GRACE)
    done, _ = await _run(harness, module_steps={"m18_files": _m18_step(harness, root)})
    assert done == 1
    assert not await harness.tenant_row_exists(tenant)
    # Every M18 row and every object of the tenant is gone; the tombstone stays, marked purged.
    assert _m18_rows(harness, tenant) == 0
    assert not gone_object.exists() and not (root / "tenants" / tenant).exists()
    row = harness.su.execute(
        "SELECT purged_at IS NOT NULL FROM m18_files.tenant_tombstones WHERE tenant_id = %s",
        (to_uuid(tenant, "ten"),),
    ).fetchone()
    assert row == (True,)
    # Another tenant keeps both halves.
    assert kept_object.exists() and _m18_rows(harness, kept) == 2


async def test_an_m18_step_that_leaves_objects_stops_the_tenant_before_a26(
    harness: RealM02Harness, tmp_path: Path
) -> None:
    root = tmp_path / "objects"
    root.mkdir()
    tenant = await _deleted_and_due(harness, "Stuck")
    stuck = _plant_m18(harness, root, tenant)
    await harness.advance(GRACE)
    done, _ = await _run(harness, module_steps={"m18_files": _m18_step(harness, root, leave=True)})
    assert done == 0
    assert stuck.exists() and _claimed(harness, tenant)
    assert await harness.tenant_row_exists(tenant)
    # The next run with a working store completes it.
    done, _ = await _run(harness, module_steps={"m18_files": _m18_step(harness, root)})
    assert done == 1 and not stuck.exists()


async def test_the_purge_refuses_to_run_without_a_registered_module_step(
    harness: RealM02Harness,
) -> None:
    """M18's step is not a parameter a caller may leave out (review round 2 on oaf-api#398)."""
    tenant = await _deleted_and_due(harness, "Unstepped")
    await harness.advance(GRACE)
    with pytest.raises(PurgeNotCovered, match="m18_files"):
        await _run(harness, module_steps={})
    assert not _claimed(harness, tenant)  # refused before any claim


async def test_the_production_entry_point_purges_m18_rows_and_objects(
    harness: RealM02Harness, tmp_path: Path
) -> None:
    """``oaf-files-maintenance``'s pass: M2's purge with M18's step, as production runs it."""
    from oaf_api.m18_files.maintenance import maintenance_pass
    from oaf_api.m18_files.store_local import LocalDiskStore

    root = tmp_path / "objects"
    root.mkdir()
    kept = await harness.seed_tenant("Kept")
    kept_object = _plant_m18(harness, root, kept)
    tenant = await harness.seed_tenant("Gone")
    owner = await harness.member(tenant, "owner")
    gone_object = _plant_m18(harness, root, tenant)
    await harness.tenancy.delete_current_tenant(owner, "Gone")
    await harness.advance(GRACE)
    purged, _, stalled, _ = await maintenance_pass(harness.maint, LocalDiskStore(root))
    assert purged == 1 and stalled == 0
    assert not await harness.tenant_row_exists(tenant)
    assert _m18_rows(harness, tenant) == 0 and not gone_object.exists()
    assert kept_object.exists() and _m18_rows(harness, kept) == 2


async def test_a_late_write_after_the_first_check_is_removed_by_the_recheck(
    harness: RealM02Harness, tmp_path: Path
) -> None:
    """An upload redeemed before the deletion can still write until its link expires. Inside
    that window the step purges, checks, and is refused completion, so the tenant stays claimed;
    a write that lands after that first check is removed by the next run's purge and check."""
    root = tmp_path / "objects"
    root.mkdir()
    tenant = await _deleted_and_due(harness, "Late")
    await harness.advance(GRACE)
    # The deletion was a moment ago as far as an upload link is concerned.
    harness.su.execute(
        "UPDATE m18_files.tenant_tombstones SET deleted_at = now() WHERE tenant_id = %s",
        (to_uuid(tenant, "ten"),),
    )
    done, _ = await _run(harness, module_steps={"m18_files": _m18_step(harness, root)})
    assert done == 0 and _claimed(harness, tenant)
    late = _plant_m18(harness, root, tenant)  # lands after the first emptiness check
    harness.su.execute(
        "UPDATE m18_files.tenant_tombstones SET deleted_at = now() - interval '1 hour' "
        "WHERE tenant_id = %s",
        (to_uuid(tenant, "ten"),),
    )
    done, _ = await _run(harness, module_steps={"m18_files": _m18_step(harness, root)})
    assert done == 1 and not late.exists() and _m18_rows(harness, tenant) == 0
    row = harness.su.execute(
        "SELECT purged_at IS NOT NULL FROM m18_files.tenant_tombstones WHERE tenant_id = %s",
        (to_uuid(tenant, "ten"),),
    ).fetchone()
    assert row == (True,)
