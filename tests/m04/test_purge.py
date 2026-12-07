# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m04_providers.purge_tenant_rows`` empties a claimed tenant's tables, and only that tenant's.

Ruled 2026-11-01 (coordinator, oaf-api#9 and oaf-api#109): this task creates the definer, so it
was to bring the manifest line that owns it; since oaf-api#109 every ``purge_tenant_rows`` pin is
owned by ``oaf_purge`` with no per-module list. The reason is measurable and this test is the
measurement: the tables' owner, ``oaf_owner``, is ``bypassrls=False``. Every table of this module
is ``FORCE`` row-level security and the grace-end purge is a maintenance call carrying no tenant
credential, so ``oaf.current_tenant()`` is NULL, the fail-closed policy matches no row, and an
``oaf_owner``-owned body would **delete nothing and return success**.

So the rows are counted per table, for a claimed tenant and an unclaimed one, before and after. A
no-op fails this test; an empty table would make it pass having measured nothing, which is why
every table is seeded and the seeding is asserted.
"""

import uuid
from decimal import Decimal

import psycopg
import pytest
from oaf_kernel.contracts.m04_providers import (
    ModelDefaultsUpdate,
    ModelRef,
    ProviderCreate,
    SpendLimit,
    SpendLimits,
    UsageRecordIn,
)
from oaf_kernel.ids import new_id, to_uuid
from psycopg import errors
from pydantic import SecretStr

from tests.dbsupport import admin, plant_claimed_purge
from tests.m04.harness import RealProvidersHarness

# Every table of this module: the seven the purge empties.
TABLES = (
    "providers",
    "models",
    "model_defaults",
    "spend_limits",
    "spend_limit_notices",
    "usage_records",
    "outbox",
)
KEY = "sk-planted-purge-0123456789abcdef"


def _counts(conn: psycopg.Connection, tenant: uuid.UUID) -> dict[str, int]:
    return {
        t: conn.execute(
            f"SELECT count(*) FROM m04_providers.{t} WHERE tenant_id = %s",  # noqa: S608
            (tenant,),
        ).fetchone()[0]  # type: ignore[index]
        for t in TABLES
    }


async def _seed(harness: RealProvidersHarness, label: str) -> uuid.UUID:
    """One tenant with a row in every table of this module, written through the real service."""
    admin_ctx = await harness.context(label, "session", "admin")
    run = await harness.context(label, "run")
    created = await harness.service.create_provider(
        admin_ctx, ProviderCreate(kind="openai", name=f"{label}-main", key=SecretStr(KEY))
    )
    priced = next(m for m in created.models if m.price_per_input_token is not None)
    ref = ModelRef(provider_id=created.id, model_name=priced.model_name)
    await harness.service.set_model_defaults(admin_ctx, ModelDefaultsUpdate(fallback_order=[ref]))
    # A limit the next call is certain to pass, so the notice table has a row of its own.
    await harness.service.set_spend_limits(
        admin_ctx,
        SpendLimits(limits=[SpendLimit(period="day", amount=Decimal("0.0000001"), currency="USD")]),
    )
    await harness.service.record_usage(
        run,
        UsageRecordIn(
            call_id=f"call-{label}",
            run_id=new_id("run"),
            version_ref=new_id("agv"),
            provider_id=created.id,
            requested_model=priced.model_name,
            answered_model=priced.model_name,
            input_tokens=1000,
            output_tokens=10,
            cached_tokens=None,
            latency_ms=5,
            status="ok",
        ),
    )
    return to_uuid(admin_ctx.tenant_id, "ten")


async def test_purge_empties_a_claimed_tenants_tables_and_refuses_an_unclaimed_one(
    harness: RealProvidersHarness,
) -> None:
    gone = await _seed(harness, "a")
    kept = await _seed(harness, "b")
    with admin(harness.database) as c:
        # Claimed for the one tenant, through M2's real claim state.
        plant_claimed_purge(c, gone)
        before = {t: _counts(c, t) for t in (gone, kept)}
        assert all(n > 0 for n in before[gone].values()), before  # every table has rows to lose
        assert all(n > 0 for n in before[kept].values()), before  # and the kept tenant does too
        c.autocommit = False
        with c.transaction():
            c.execute("SET LOCAL ROLE oaf_maint")
            with pytest.raises(errors.InsufficientPrivilege, match="not claimed"):
                with c.transaction():
                    c.execute("SELECT m04_providers.purge_tenant_rows(%s)", (kept,))
            c.execute("SELECT m04_providers.purge_tenant_rows(%s)", (gone,))
        c.autocommit = True
        assert _counts(c, gone) == dict.fromkeys(TABLES, 0)
        assert _counts(c, kept) == before[kept]
        # The API login cannot run it at all: the purge is the maintenance role's.
        c.execute("SET ROLE oaf_app")
        with pytest.raises(errors.InsufficientPrivilege):
            c.execute("SELECT m04_providers.purge_tenant_rows(%s)", (gone,))


async def test_the_purge_definer_is_owned_by_a_role_that_bypasses_the_wall(
    harness: RealProvidersHarness,
) -> None:
    """The control for the test above, read from the database rather than from the manifest.

    The test above would also pass with the definer owned by a bypassing role that nobody
    reviewed, and it would fail with ``oaf_owner`` -- but the failure would read as "the purge is
    broken" rather than "the owner is wrong". This names the fault.
    """
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT pg_get_userbyid(p.proowner), r.rolbypassrls "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "JOIN pg_roles r ON r.oid = p.proowner "
            "WHERE n.nspname = 'm04_providers' AND p.proname = 'purge_tenant_rows'"
        ).fetchone()
    assert row is not None, "m04_providers.purge_tenant_rows does not exist"
    owner, bypasses = row
    assert (owner, bypasses) == ("oaf_purge", True), (
        f"owned by {owner!r} (bypassrls={bypasses}): a purge owner that is held to the tenant "
        "wall deletes nothing and reports success"
    )
