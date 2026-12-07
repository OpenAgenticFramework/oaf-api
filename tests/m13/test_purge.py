# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m13_observability.purge_tenant_rows`` empties a claimed tenant's walled tables, and only that
tenant's (oaf-api#9).

The grace-end purge is a maintenance call carrying no tenant credential, so ``oaf.current_tenant()``
is NULL and the fail-closed policy matches no row. Both walled tables are ``FORCE`` row-level
security, which binds the table's owner too — so a body owned by ``oaf_owner`` would delete
**nothing and return success**. This test counts the rows in every walled table, for a claimed
tenant and an unclaimed one, before and after, so that no-op fails it.
"""

import uuid

import psycopg
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.ids import to_uuid
from psycopg import errors

from tests.dbsupport import admin, plant_claimed_purge
from tests.m13.harness import RealObservabilityHarness

# Every walled table of this module: the two the purge empties.
TABLES = ("audit_entries", "outbox")


def _counts(conn: psycopg.Connection, tenant: uuid.UUID) -> dict[str, int]:
    return {
        t: conn.execute(
            f"SELECT count(*) FROM m13_observability.{t} WHERE tenant_id = %s", (tenant,)
        ).fetchone()[0]  # type: ignore[index]
        for t in TABLES
    }


async def test_purge_empties_a_claimed_tenants_walled_tables_and_refuses_an_unclaimed_one(
    harness: RealObservabilityHarness,
) -> None:
    tenants = []
    for label in ("a", "b"):
        ctx = await harness.context(label, "session", "admin")
        await harness.audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action="secret.changed",
                target_kind="secret",
                target_id=f"sec_{label}",
                before=None,
                after=None,
                at=harness.m01.now(),
                request_id=ctx.request_id,
            ),
        )
        tenant = to_uuid(ctx.tenant_id, "ten")
        # This module's own outbox writer lands with its event consumers, so the row is planted
        # here: what is under test is that the purge empties the table, not who filled it.
        harness.su.execute(
            "INSERT INTO m13_observability.outbox "
            "(tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (%s, 'observability.audit.recorded', %s, %s, '{}'::jsonb)",
            (tenant, ctx.actor.kind, ctx.actor.id),
        )
        tenants.append(tenant)
    gone, kept = tenants

    with admin(harness.database) as c:
        # Claimed for the one tenant through M2's real claim state.
        plant_claimed_purge(c, gone)
        before = {t: _counts(c, t) for t in tenants}
        assert all(n > 0 for n in before[gone].values()), before  # every table has rows to lose
        assert all(n > 0 for n in before[kept].values()), before  # and the kept tenant does too
        c.autocommit = False
        with c.transaction():
            c.execute("SET LOCAL ROLE oaf_maint")
            with pytest.raises(errors.InsufficientPrivilege, match="not claimed"):
                with c.transaction():
                    c.execute("SELECT m13_observability.purge_tenant_rows(%s)", (kept,))
            c.execute("SELECT m13_observability.purge_tenant_rows(%s)", (gone,))
        c.autocommit = True
        assert _counts(c, gone) == dict.fromkeys(TABLES, 0)
        assert _counts(c, kept) == before[kept]
        c.execute("SET ROLE oaf_app")
        with pytest.raises(errors.InsufficientPrivilege):
            c.execute("SELECT m13_observability.purge_tenant_rows(%s)", (gone,))
