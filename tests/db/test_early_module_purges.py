# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's and M6's ``purge_tenant_rows``: a claimed tenant's rows go, and nobody else's (oaf-api#372).

Before these definers existed the grace-end purge kept any workspace with an M5 connection or an M6
agent claimed for good (oaf-api#368's fail-closed rule). Each test here fails on a database without
them: the function is not there to call.

Every tenant table of each module is seeded for two tenants and counted before and after, so a
no-op body, a body that misses a table, and a body that reaches past its ``WHERE tenant_id`` all
fail. The set of tables is checked against the catalogue, so a table added later without a line in
the purge fails here rather than surviving the purge silently.
"""

import uuid

import psycopg
import pytest
from psycopg import errors

from tests.dbsupport import plant_claimed_purge
from tests.purge_rows import TENANT_TABLES, counts, seed, tenant_tables

SCHEMAS = tuple(TENANT_TABLES)


@pytest.mark.parametrize("schema", SCHEMAS)
def test_every_tenant_table_is_seeded(superuser: psycopg.Connection, schema: str) -> None:
    """The seed covers the catalogue, so "every table emptied" below means every table."""
    assert tenant_tables(superuser, schema) == set(TENANT_TABLES[schema])


@pytest.mark.parametrize("schema", SCHEMAS)
def test_purge_empties_a_claimed_tenant_and_refuses_an_unclaimed_one(
    superuser: psycopg.Connection, schema: str
) -> None:
    gone, kept = uuid.uuid4(), uuid.uuid4()
    for tenant in (gone, kept):
        seed(superuser, schema, tenant)
    plant_claimed_purge(superuser, gone)
    before = {t: counts(superuser, schema, t) for t in (gone, kept)}
    # The positive control: both tenants have a row in every table, so zero after means removed.
    assert all(n > 0 for n in before[gone].values()), before
    assert all(n > 0 for n in before[kept].values()), before

    superuser.autocommit = False
    with superuser.transaction():
        superuser.execute("SET LOCAL ROLE oaf_maint")
        for refused in (kept, None):
            with pytest.raises(errors.InsufficientPrivilege, match="not claimed"):
                with superuser.transaction():
                    superuser.execute(f"SELECT {schema}.purge_tenant_rows(%s)", (refused,))
        superuser.execute(f"SELECT {schema}.purge_tenant_rows(%s)", (gone,))
    superuser.autocommit = True

    assert counts(superuser, schema, gone) == dict.fromkeys(TENANT_TABLES[schema], 0)
    assert counts(superuser, schema, kept) == before[kept]


@pytest.mark.parametrize("schema", SCHEMAS)
def test_the_api_login_cannot_run_the_purge(superuser: psycopg.Connection, schema: str) -> None:
    gone = uuid.uuid4()
    seed(superuser, schema, gone)
    plant_claimed_purge(superuser, gone)
    superuser.execute("SET ROLE oaf_app")
    try:
        with pytest.raises(errors.InsufficientPrivilege):
            superuser.execute(f"SELECT {schema}.purge_tenant_rows(%s)", (gone,))
    finally:
        superuser.execute("RESET ROLE")
    assert all(n > 0 for n in counts(superuser, schema, gone).values())


@pytest.mark.parametrize("schema", SCHEMAS)
def test_the_purge_definer_is_owned_by_a_role_that_bypasses_the_wall(
    superuser: psycopg.Connection, schema: str
) -> None:
    """Names the fault the first test would only show as "deleted nothing" (oaf-api#109)."""
    row = superuser.execute(
        "SELECT pg_get_userbyid(p.proowner), r.rolbypassrls, p.prosecdef "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "JOIN pg_roles r ON r.oid = p.proowner "
        "WHERE n.nspname = %s AND p.proname = 'purge_tenant_rows'",
        (schema,),
    ).fetchone()
    assert row is not None, f"{schema}.purge_tenant_rows does not exist"
    assert row == ("oaf_purge", True, True), row
