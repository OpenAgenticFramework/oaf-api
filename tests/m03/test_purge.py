# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m03_vault.purge_tenant_rows`` removes a claimed tenant's rows, and only those (oaf-api#109).

The maintenance call carries no tenant credential, so a purge held to the tenant wall would delete
nothing and still return: this test fails on such a no-op, because it counts the rows."""

import uuid

import psycopg
import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.ids import new_id, to_uuid
from psycopg import errors
from pydantic import SecretStr

from tests.dbsupport import admin, plant_claimed_purge
from tests.m03.harness import RealVaultHarness

# ``file_keys`` from oaf-api#28 and ``minted_tokens`` from oaf-api#40: each references the key
# versions ``ON DELETE RESTRICT``, so a purge that missed one would fail on the key versions rather
# than leave rows quietly.
TABLES = (
    "secrets",
    "file_keys",
    "minted_tokens",
    "minting_closed",
    "secret_access_log",
    "outbox",
    "tenant_key_state",
    "tenant_keys",
)


def _counts(conn: psycopg.Connection, tenant: uuid.UUID) -> dict[str, int]:
    return {
        t: conn.execute(
            f"SELECT count(*) FROM m03_vault.{t} WHERE tenant_id = %s", (tenant,)
        ).fetchone()[0]  # type: ignore[index]
        for t in TABLES
    }


async def test_purge_removes_a_claimed_tenants_rows_and_refuses_an_unclaimed_one(
    harness: RealVaultHarness,
) -> None:
    tenants = []
    for _ in range(2):
        tenant = await harness.tenant_with_key()
        ctx = await harness.context(tenant, "session", "admin")
        s = await harness.vault.create_secret(
            ctx, "k", SecretValue(kind="api_key", fields={"api_key": SecretStr("sk-purge")})
        )
        await harness.for_module("M4").use_secret(ctx, s.id, "key_test")
        await harness.vault.create_file_key(ctx, new_id("fil"))
        run = await harness.context(tenant, "run")
        await harness.bind_to_run(run, "con_planted_purge", s.id)
        await harness.vault.mint_for_run(run, "con_planted_purge")
        await harness.vault.revoke_minted_for_run(run, run.actor.id)  # run end's mark
        tenants.append(to_uuid(tenant, "ten"))
    gone, kept = tenants
    with admin(harness.database) as c:
        # Claimed for the one tenant through M2's real claim state.
        plant_claimed_purge(c, gone)
        before = {t: _counts(c, t) for t in tenants}
        assert all(n > 0 for n in before[gone].values()), before  # every table has rows to lose
        c.autocommit = False
        with c.transaction():
            c.execute("SET LOCAL ROLE oaf_maint")
            with pytest.raises(errors.InsufficientPrivilege, match="not claimed"):
                with c.transaction():
                    c.execute("SELECT m03_vault.purge_tenant_rows(%s)", (kept,))
            c.execute("SELECT m03_vault.purge_tenant_rows(%s)", (gone,))
        c.autocommit = True
        assert _counts(c, gone) == dict.fromkeys(TABLES, 0)
        assert _counts(c, kept) == before[kept]
        c.execute("SET ROLE oaf_app")
        with pytest.raises(errors.InsufficientPrivilege):
            c.execute("SELECT m03_vault.purge_tenant_rows(%s)", (gone,))
