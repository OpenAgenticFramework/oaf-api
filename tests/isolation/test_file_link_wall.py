# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A ``file_link`` at the database: M18's rows for its file, and nothing else (oaf-api#391).

Contract M18 section 1: "Under a ``file_link``, every other row of ``files``, every other outbox row
and every other tenant table is invisible at the database, whatever the application does." ADR 0014
amendment 1 says the same of the kind: it is admitted only by M18's ``files`` policy, for its one
row, and by M18's ``outbox`` policy, for rows about that file.

**The tables come from the catalogue, not from a list.** Every relation with row-level security on
and a policy that calls ``oaf.current_tenant()`` is a tenant-wall table, whichever module created
it and whether or not the manifest has heard of it yet. A table added tomorrow is in this sweep the
day its migration runs, and a table nobody planted a row in fails the control below by name, so it
cannot pass by being empty.

**The wall alone is measured.** ``SELECT`` is granted to the application login on every one of
those tables for this database, which this test owns alone, so a table shut by a grant (each
module's outbox, ``file_keys``) is asked the same question as the rest: the answer is the policy's,
not the privilege's.

The credentials are real ones, minted by M1's own ``oaf.mint_file_link_credential`` for tenant A's
session: a ``PUT`` link to a pending file of A's and a ``GET`` link to another. The paired tests
show the ``PUT`` one is live and reaches exactly what M18 admits, so the zeros are the walls
refusing it and not a dead credential.

**No exception.** An upload through a link creates its file's key under the link (M18 section 3
(a)). From ``m03_vault/0019_no_file_link_walls`` until oaf-api#405, M3's code read and counted on
the tenant's current key there itself, so ``tenant_keys`` and ``tenant_key_state`` admitted a
``PUT`` link. Since ``m03_vault/0021_link_key_definer`` that read and count go through A168, owned
by a role that bypasses the wall, and both tables refuse every link like every other wall here --
which the sweep below asserts with no table left out but M18's two, and the pairing shows A168
still answering the same link.
"""

import hashlib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field

import psycopg
import pytest
from oaf_kernel.db import scope_transaction
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.isolation.conftest import World, tenant_tables

# Every relation under row-level security with a policy that calls the tenant wall's function,
# in its USING or in its WITH CHECK alone (an INSERT-only policy has no USING). Read from pg_class
# and pg_policy, which carry no row policies of their own.
CATALOGUE_TENANT_TABLES = """
SELECT DISTINCT n.nspname || '.' || c.relname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_policy p ON p.polrelid = c.oid
 WHERE c.relkind IN ('r', 'p')
   AND c.relrowsecurity
   AND (COALESCE(pg_get_expr(p.polqual, p.polrelid), '') LIKE '%oaf.current_tenant()%'
        OR COALESCE(pg_get_expr(p.polwithcheck, p.polrelid), '') LIKE '%oaf.current_tenant()%')
 ORDER BY 1
"""
# Every view and materialized view outside the system schemas. A view runs as its owner unless it
# is ``security_invoker``, and a materialized view carries no row policy at all, so either can
# hand a link rows its tables' walls refuse.
CATALOGUE_VIEWS = """
SELECT n.nspname || '.' || c.relname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('v', 'm')
   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
   AND n.nspname NOT LIKE 'pg\\_%'
 ORDER BY 1
"""

#: The two tables whose policies admit a ``file_link`` (M18 section 1), each for its own file only.
M18_ADMITS = frozenset({"m18_files.files", "m18_files.outbox"})
#: M3's two key tables, which admitted a ``PUT`` link until oaf-api#405 and now admit no link.
KEY_TABLES = ("m03_vault.tenant_keys", "m03_vault.tenant_key_state")


def catalogue_tenant_tables(su: psycopg.Connection) -> list[str]:
    return [r[0] for r in su.execute(CATALOGUE_TENANT_TABLES).fetchall()]


@dataclass
class Linked:
    """Tenant A's world plus M18's rows for two of A's files, and a ``PUT`` link to one of them."""

    world: World
    tables: list[str]
    views: list[str]
    mine: uuid.UUID
    other: uuid.UUID
    credential_hash: SecretStr = field(repr=False)
    get_hash: SecretStr = field(repr=False)


@pytest.fixture
def linked(world: World) -> Iterator[Linked]:
    su = world.su
    a = world.a.uuid
    mine, other, link, get_link = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    issuer = su.execute(
        "SELECT credential_id FROM oaf.credentials WHERE hash = %s",
        (world.a.session.credential_hash.get_secret_value(),),
    ).fetchone()
    assert issuer is not None
    for file_id in (mine, other):
        su.execute(
            "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, "
            "content_type, max_size) VALUES (%s, %s, 'run', 'run_planted', %s, "
            "'text/plain', 4)",
            (file_id, a, world.a.marker),
        )
        su.execute(
            "INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload) "
            "VALUES (%s, %s, 'file.file.stored', '{}'::jsonb)",
            (a, file_id),
        )
    su.execute(
        "INSERT INTO m18_files.file_links (id, tenant_id, file_id, method, max_size, "
        "issuing_credential_id, secret_hash) VALUES (%s, %s, %s, 'PUT', 4, %s, repeat('a', 64)), "
        "(%s, %s, %s, 'GET', NULL, %s, repeat('b', 64))",
        (link, a, mine, issuer[0], get_link, a, other, issuer[0]),
    )
    # M3's file key of the other file, on the tenant's current key version.
    su.execute(
        "INSERT INTO m03_vault.file_keys (tenant_id, file_id, key_version, nonce, wrapped_key) "
        "SELECT %s, %s, max(key_version), '\\x00'::bytea, '\\x00'::bytea "
        "FROM m03_vault.tenant_keys WHERE tenant_id = %s",
        (a, other, a),
    )
    minted = su.execute(
        "SELECT credential FROM oaf.mint_file_link_credential(%s, %s, %s, %s, 'PUT', "
        "now() + interval '10 minutes')",
        (a, link, issuer[0], mine),
    ).fetchone()
    assert minted is not None
    bearer = minted[0]
    minted_get = su.execute(
        "SELECT credential FROM oaf.mint_file_link_credential(%s, %s, %s, %s, 'GET', "
        "now() + interval '10 minutes')",
        (a, get_link, issuer[0], other),
    ).fetchone()
    assert minted_get is not None
    tables = catalogue_tenant_tables(su)
    views = [r[0] for r in su.execute(CATALOGUE_VIEWS).fetchall()]
    for qualified in tables + views:
        su.execute(f"GRANT SELECT ON {qualified} TO oaf_app")  # noqa: S608
    yield Linked(
        world=world,
        tables=tables,
        views=views,
        mine=mine,
        other=other,
        credential_hash=SecretStr(hashlib.sha256(bearer.encode()).hexdigest()),
        get_hash=SecretStr(hashlib.sha256(minted_get[0].encode()).hexdigest()),
    )


async def _count(linked: Linked, credential_hash: SecretStr, qualified: str) -> int:
    async with scope_transaction(
        linked.world.observability.engine, credential_hash, linked.world.a.tenant_id
    ) as (conn, _kind):
        return int(
            (await conn.execute(text(f"SELECT count(*) FROM {qualified}"))).scalar_one()  # noqa: S608
        )


def test_the_catalogue_sweep_covers_every_tenant_table_the_manifest_knows(
    linked: Linked,
) -> None:
    """The instrument's control: the catalogue query finds at least what the manifest pins, and
    M18's tables, so a query that matched nothing could not pass for a clean sweep."""
    found = set(linked.tables)
    missing = set(tenant_tables()) - found
    assert missing == set(), f"pinned tenant tables the catalogue query missed: {sorted(missing)}"
    assert {"m18_files.files", "m18_files.outbox", "m18_files.file_links"} <= found
    assert "m03_vault.file_keys" in found


async def test_every_tenant_table_outside_m18_shows_tenant_a_its_rows(linked: Linked) -> None:
    """The control for the sweep below: under A's own session the same read sees rows in every
    one of those tables, so each zero below is a wall refusing the link and not an empty table, a
    shut grant or a query that reads nothing."""
    blind = [
        qualified
        for qualified in linked.tables
        if qualified not in M18_ADMITS
        and await _count(linked, linked.world.a.session.credential_hash, qualified) == 0
    ]
    assert blind == [], f"no row visible to tenant A's session, so nothing to refuse: {blind}"


async def test_a_put_link_reads_no_row_of_any_tenant_table_outside_m18(linked: Linked) -> None:
    """oaf-api#391: before it, every table under the plain tenant wall (and the delegation-refusing
    wall, which refuses only a delegation) showed a ``file_link`` its tenant's rows -- 34 tables.
    oaf-api#405: M3's two key tables are in the sweep too, with no exception left."""
    assert set(KEY_TABLES) <= set(linked.tables)
    admitted = [
        f"{qualified}: {seen} row(s)"
        for qualified in linked.tables
        if qualified not in M18_ADMITS
        and (seen := await _count(linked, linked.credential_hash, qualified))
    ]
    assert admitted == [], f"tables whose wall admits a PUT file_link: {admitted}"


async def test_a_get_link_reads_no_row_of_any_tenant_table_outside_m18(linked: Linked) -> None:
    """The same sweep under a ``GET`` link: only M18's ``files`` and ``outbox`` are left out."""
    admitted = [
        f"{qualified}: {seen} row(s)"
        for qualified in linked.tables
        if qualified not in M18_ADMITS
        and (seen := await _count(linked, linked.get_hash, qualified))
    ]
    assert admitted == [], f"tables whose wall admits a GET file_link: {admitted}"


async def test_a_put_link_reads_its_tenants_current_key_through_a168_alone(
    linked: Linked,
) -> None:
    """The pairing for the key tables: the link that reads no row of either table directly is
    answered by A168 with its own tenant's current key row (another tenant's key rows are
    planted the same way), and a ``GET`` link is refused it."""
    world = linked.world
    current = world.su.execute(
        "SELECT k.key_version, k.wrapped_dek FROM m03_vault.tenant_keys k "
        "JOIN m03_vault.tenant_key_state s ON s.tenant_id = k.tenant_id "
        "AND s.current_key_version = k.key_version WHERE k.tenant_id = %s",
        (world.a.uuid,),
    ).fetchone()
    assert current is not None
    others = world.su.execute(
        "SELECT count(*) FROM m03_vault.tenant_keys WHERE tenant_id <> %s", (world.a.uuid,)
    ).fetchone()
    assert others is not None and others[0] > 0
    for table in KEY_TABLES:
        assert await _count(linked, linked.credential_hash, table) == 0, table
    async with scope_transaction(
        world.observability.engine, linked.credential_hash, world.a.tenant_id
    ) as (conn, _kind):
        rows = (
            await conn.execute(
                text("SELECT key_version, wrapped_dek FROM m03_vault.current_key_for_link(0)")
            )
        ).all()
    assert [(r[0], bytes(r[1])) for r in rows] == [(current[0], bytes(current[1]))]
    with pytest.raises(DBAPIError, match="no upload link in scope"):
        await _run(linked, linked.get_hash, "SELECT * FROM m03_vault.current_key_for_link(0)")


async def test_no_view_shows_a_file_link_a_row(linked: Linked) -> None:
    """Views and materialized views, from the catalogue: under either link each shows nothing.
    (The guard also refuses a reachable view that is not ``security_invoker`` and any reachable
    materialized view; this asks the rows, whatever the grants say.)"""
    shown = [
        f"{view} ({method}): {seen} row(s)"
        for view in linked.views
        for method, credential in (("PUT", linked.credential_hash), ("GET", linked.get_hash))
        if (seen := await _count(linked, credential, view))
    ]
    assert shown == [], f"views showing a file_link rows: {shown}"


async def _run(linked: Linked, credential_hash: SecretStr, statement: str) -> int:
    async with scope_transaction(
        linked.world.observability.engine, credential_hash, linked.world.a.tenant_id
    ) as (conn, _kind):
        result = await conn.execute(text(statement))
        return len(result.all()) if result.returns_rows else int(result.rowcount)


async def test_a_put_link_neither_locks_nor_writes_the_key_tables(linked: Linked) -> None:
    """The write half (oaf-api#405). ``oaf_app`` holds INSERT and DELETE on both key tables,
    UPDATE on the key state and UPDATE (``encryptions``) on the key rows; under a PUT link the
    walls refuse all of it, the lock and the counter included, which until oaf-api#405 two
    policies admitted."""
    put = linked.credential_hash
    assert (
        await _run(
            linked, put, "SELECT current_key_version FROM m03_vault.tenant_key_state FOR SHARE"
        )
        == 0
    )
    assert (
        await _run(linked, put, "UPDATE m03_vault.tenant_keys SET encryptions = encryptions") == 0
    )
    assert (
        await _run(
            linked,
            put,
            "UPDATE m03_vault.tenant_key_state SET current_key_version = current_key_version",
        )
        == 0
    )
    for table in KEY_TABLES:
        assert await _run(linked, put, f"DELETE FROM {table}") == 0, table  # noqa: S608
    for statement in (
        "INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) "
        "SELECT oaf.current_tenant(), 99",
        "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek) "
        "SELECT oaf.current_tenant(), 99, 'planted', '\\x00'::bytea",
    ):
        with pytest.raises(DBAPIError, match="row-level security"):
            await _run(linked, put, statement)
    # The control: tenant A's own session reaches the rows the link could not.
    session = linked.world.a.session.credential_hash
    assert (
        await _run(
            linked, session, "SELECT current_key_version FROM m03_vault.tenant_key_state FOR SHARE"
        )
        == 1
    )


async def test_a_get_link_neither_locks_nor_counts_on_the_key_tables(linked: Linked) -> None:
    get = linked.get_hash
    assert (
        await _run(linked, get, "UPDATE m03_vault.tenant_keys SET encryptions = encryptions") == 0
    )
    assert (
        await _run(
            linked, get, "SELECT current_key_version FROM m03_vault.tenant_key_state FOR SHARE"
        )
        == 0
    )


async def test_a_file_link_cannot_write_an_audit_entry_directly(linked: Linked) -> None:
    """The write half on the table the report named: ``oaf_app`` holds INSERT on
    ``audit_entries``, and the link's own audit entry is written only through
    ``record_link_audit`` (owned by a role that bypasses the wall), never under the link."""
    with pytest.raises(DBAPIError, match="row-level security"):
        async with scope_transaction(
            linked.world.observability.engine, linked.credential_hash, linked.world.a.tenant_id
        ) as (conn, _kind):
            await conn.execute(
                text(
                    "INSERT INTO m13_observability.audit_entries (tenant_id, actor_kind, "
                    "actor_id, source, action, target_kind, target_id, at, request_id) "
                    "SELECT oaf.current_tenant(), 'user', 'usr_planted', 'file_link', "
                    "'file.file.stored', 'file', 'fil_planted', now(), 'req_planted'"
                )
            )


async def test_the_same_link_still_reaches_its_own_file_and_its_outbox_rows(
    linked: Linked,
) -> None:
    """The pairing: the credential above is live, and M18 admits it to its one file row (read and
    update, a ``PUT`` link) and its file's outbox rows, and to no other file's."""
    engine = linked.world.observability.engine
    async with scope_transaction(engine, linked.credential_hash, linked.world.a.tenant_id) as (
        conn,
        _kind,
    ):
        files = (await conn.execute(text("SELECT id FROM m18_files.files"))).scalars().all()
        outbox = (await conn.execute(text("SELECT file_id FROM m18_files.outbox"))).scalars().all()
        rename = text("UPDATE m18_files.files SET name = 'renamed' WHERE id = :id")
        renamed_mine = (await conn.execute(rename, {"id": linked.mine})).rowcount
        renamed_other = (await conn.execute(rename, {"id": linked.other})).rowcount
    assert files == [linked.mine]
    assert outbox == [linked.mine]
    assert (renamed_mine, renamed_other) == (1, 0)
