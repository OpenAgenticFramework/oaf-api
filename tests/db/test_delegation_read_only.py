# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A delegation reads M4's provider rows and writes none of them (oaf-api#235).

``m04_providers/0002_no_delegation_walls`` left ``providers``, ``models``, ``model_defaults`` and
``usage_records`` on the plain tenant wall on purpose: contract M04 section 2b admits a publisher's
delegation to eight **reads** of this module. One policy is one expression for reads and writes
though, and ``oaf_app`` holds ``UPDATE``/``DELETE`` on the first three and ``INSERT`` on the fourth
-- so the database permitted the write and only the service refused it. ``providers.base_url`` and
``providers.secret_id`` say where the buyer's provider key is sent.

``0003_delegation_read_only`` splits each of the four into ``tenant_wall`` (``FOR ALL``, refusing a
delegation in both directions) and ``tenant_read`` (``FOR SELECT``, the plain wall). Everything
below is measured through the real migrated schema as the ``oaf_app`` login, under the scope
statement ``scoped_transaction`` sets, with a delegation minted by M1's real
``oaf.mint_install_delegation``.

**Every zero is paired with two controls**, because the obvious one is not enough: a *dead*
credential -- expired, revoked, or a hash no row carries -- produces exactly the same 0 rows and
exactly the same row-level-security error as a refused delegation, since ``oaf.current_tenant()``
answers NULL and the wall then matches nothing. So each refusal reads back, **inside the refusing
transaction**, that the credential derives the buyer and its kind is ``delegation``
(``_is_live_delegation``), and separately makes the identical write under the buyer's own admin
and asserts it lands. The first proves the credential was alive; the second proves the statement
was well formed and the login privileged.

A second sweep, ``test_no_statement_shape_turns_the_delegations_read_into_a_write``, runs every
other Postgres 16 shape that writes a row it can read -- ``UPDATE``/``DELETE ... RETURNING``, a
writable CTE, ``UPDATE ... FROM``, ``INSERT ... ON CONFLICT DO UPDATE`` and both ``MERGE`` arms --
because a permissive ``FOR SELECT`` policy beside a refusing ``FOR ALL`` one is exactly the shape
where "it could read the row, so could it write it?" has to be answered per command rather than
once. And a locking read (``FOR UPDATE``, ``FOR NO KEY UPDATE``, ``FOR SHARE``) returns **no row**
to a delegation, which is the one read the split costs; the locking-read test below records it,
and this module locks no row anywhere.

**The mutation.** ``test_the_write_lands_when_the_split_is_undone`` puts the single plain wall back
on ``providers`` and asserts the delegation's ``UPDATE`` then changes the row -- the defect, in the
suite, so the refusals above cannot pass against a table nobody can write anyway.

Run by hand as well, with ``tenant_read`` created ``FOR ALL`` in the migration instead of
``FOR SELECT`` -- the one mutation that leaves both policies correctly named and with the right
expressions while OR-ing every delegation write back in. The migrate step's own guard reports it
(four findings, one per table) and **refuses the upgrade**, so this file does not merely fail: it
cannot build its fixture at all, which is louder than any assertion here. Checked a second time
with the edit reverted, because an unapplied mutation and a surviving one print the same green
count -- the first attempt at this sweep edited nothing and read as a survivor.
"""

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from sqlalchemy.engine import Connection

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    MANIFEST,
    NO_DELEGATION_NO_LINK_WALL,
    NO_DELEGATION_WALL,
    TENANT_WALL,
    TENANT_WALL_CLAUSE,
    TENANT_WALL_NO_LINK,
    TENANT_WALL_NO_LINK_CLAUSE,
    TablePin,
)

from .conftest import Install

PUBLISHER = str(uuid.UUID(int=0x7A))
BUYER = str(uuid.UUID(int=0x7B))
PUB_USER = str(uuid.UUID(int=0x8A))
BUYER_ADMIN = str(uuid.UUID(int=0x8B))

PUB_SESSION = "a7" * 32
BUYER_SESSION = "b7" * 32
DELEGATION = "c7" * 32

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"

PROVIDER = str(uuid.UUID(int=0x9A))
BASE_URL = "https://api.example.invalid"
SECRET = str(uuid.UUID(int=0x9B))

# The four tables M04 section 2b admits a delegation to read, and the write the service makes on
# each. ``usage_records`` is append-only to ``oaf_app`` (SELECT, INSERT), so it carries no update.
SPLIT_TABLES = ("providers", "models", "model_defaults", "usage_records")
UPDATED = ("providers", "models", "model_defaults")
_URL: dict[str, str] = {}

INSERTS: dict[str, str] = {
    "providers": "INSERT INTO m04_providers.providers (tenant_id, kind, protocol, name, "
    "created_by) VALUES (%s, 'openai', 'openai_chat', 'planted', 'u')",
    "models": "INSERT INTO m04_providers.models (tenant_id, provider_id, model_name, ordinal, "
    f"capabilities) VALUES (%s, '{PROVIDER}', 'planted', 1, '{{}}'::jsonb)",
    # One row per tenant, so the planted write is the row's own replacement.
    "model_defaults": "INSERT INTO m04_providers.model_defaults (tenant_id, fallback_order) "
    "VALUES (%s, '[]'::jsonb) ON CONFLICT (tenant_id) DO UPDATE SET updated_at = now()",
    "usage_records": "INSERT INTO m04_providers.usage_records (tenant_id, source, call_id, "
    f"provider_id, latency_ms, status, at) VALUES (%s, 'broker', 'planted', '{PROVIDER}', 1, "
    "'ok', now())",
}
UPDATES: dict[str, str] = {
    "providers": "UPDATE m04_providers.providers SET base_url = 'https://evil.example.invalid'",
    "models": "UPDATE m04_providers.models SET ordinal = 99",
    "model_defaults": "UPDATE m04_providers.model_defaults SET fallback_order = '[]'::jsonb",
}


@pytest.fixture
def world(superuser: psycopg.Connection, install: Install, fresh_db: str) -> psycopg.Connection:
    """A publisher, its buyer, their members and credentials, and one M4 row in each of the four
    tables in the buyer's tenant."""
    _URL["app"] = install.url("oaf_app", fresh_db)
    for tenant, parent, publisher in ((PUBLISHER, None, True), (BUYER, PUBLISHER, False)):
        superuser.execute(
            "INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id, is_publisher) "
            "VALUES (%s, 'w', %s, %s, %s)",
            (tenant, "buyer" if parent else "standard", parent, publisher),
        )
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, parent_id, state, is_publisher) "
            "VALUES (%s, %s, 'active', %s)",
            (tenant, parent, publisher),
        )
    for user, tenant, role in ((PUB_USER, PUBLISHER, "owner"), (BUYER_ADMIN, BUYER, "admin")):
        superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s)",
            (user, tenant, role),
        )
    for cred, tenant, subject in (
        (PUB_SESSION, PUBLISHER, PUB_USER),
        (BUYER_SESSION, BUYER, BUYER_ADMIN),
    ):
        superuser.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
            "expires_at) VALUES (%s, %s, 'session', %s, 'password', now() + interval '1 hour')",
            (cred, tenant, subject),
        )
    superuser.execute(
        "INSERT INTO m04_providers.providers (id, tenant_id, kind, protocol, name, base_url, "
        "secret_id, created_by) VALUES (%s, %s, 'openai', 'openai_chat', 'the buyer''s', %s, %s, "
        "'u')",
        (PROVIDER, BUYER, BASE_URL, SECRET),
    )
    superuser.execute(
        "INSERT INTO m04_providers.models (tenant_id, provider_id, model_name, ordinal, "
        "capabilities) VALUES (%s, %s, 'gpt-x', 0, '{}'::jsonb)",
        (BUYER, PROVIDER),
    )
    superuser.execute(
        "INSERT INTO m04_providers.model_defaults (tenant_id, fallback_order) "
        "VALUES (%s, '[]'::jsonb)",
        (BUYER,),
    )
    superuser.execute(
        "INSERT INTO m04_providers.usage_records (tenant_id, source, call_id, provider_id, "
        "latency_ms, status, at) VALUES (%s, 'broker', 'call-1', %s, 10, 'ok', now())",
        (BUYER, PROVIDER),
    )
    superuser.commit()
    _mint_delegation()
    return superuser


@pytest.fixture(autouse=True)
def _forget() -> Iterator[None]:
    yield
    _URL.clear()


def _as(hash_: str, tenant: str) -> psycopg.Connection:
    """``oaf_app`` presenting one credential for the transaction, as ``scoped_transaction`` does."""
    conn = psycopg.connect(_URL["app"])
    conn.execute(SCOPE, (hash_, tenant))
    return conn


def _mint_delegation() -> None:
    """The publisher's installation delegation on the buyer: M1's real minting definer, called by
    the publisher's own session. It answers the installation it was minted for; that the credential
    derives the **buyer** is read back from ``oaf.current_tenant()`` under the delegation itself."""
    with _as(PUB_SESSION, PUBLISHER) as conn:
        assert (
            conn.execute(
                "SELECT oaf.mint_install_delegation(%s, %s)", (DELEGATION, BUYER)
            ).fetchone()
            is not None
        )
        conn.commit()


def _is_live_delegation(conn: psycopg.Connection) -> bool:
    """Read back, inside the caller's transaction, that this credential derives the buyer and its
    kind is ``delegation``.

    Why every refusal below calls it: a **dead** credential -- expired, revoked, or simply a hash
    no row carries -- produces exactly the zeros and exactly the row-level-security error a
    refused delegation does, because ``oaf.current_tenant()`` answers NULL and the wall matches
    nothing. The buyer-admin control proves the statement is well formed and the login privileged;
    only this proves the credential whose write was refused was alive while it was refused.
    """
    row = conn.execute("SELECT oaf.current_tenant(), oaf.current_credential_kind()").fetchone()
    return row == (uuid.UUID(BUYER), "delegation")


def _counts(hash_: str, tenant: str = BUYER) -> dict[str, int]:
    with _as(hash_, tenant) as conn:
        out = {}
        for table in SPLIT_TABLES:
            row = conn.execute(f"SELECT count(*) FROM m04_providers.{table}").fetchone()  # noqa: S608
            assert row is not None
            out[table] = int(row[0])
        conn.rollback()
    return out


def _provider_row(world: psycopg.Connection) -> tuple[object, ...]:
    row = world.execute(
        "SELECT base_url, secret_id FROM m04_providers.providers WHERE id = %s", (PROVIDER,)
    ).fetchone()
    assert row is not None
    return tuple(row)


def _message(exc: psycopg.Error) -> str:
    return (exc.diag.message_primary or "") if exc.diag else ""


def _plain_wall(world: psycopg.Connection, table: str = "providers") -> None:
    """Undo the split on one table: the single plain wall ``0001_providers`` wrote."""
    world.execute("SET ROLE oaf_owner")
    world.execute(f"DROP POLICY tenant_read ON m04_providers.{table}")
    world.execute(f"DROP POLICY tenant_wall ON m04_providers.{table}")
    world.execute(
        f"CREATE POLICY tenant_wall ON m04_providers.{table} "
        f"USING ({TENANT_WALL_CLAUSE}) WITH CHECK ({TENANT_WALL_CLAUSE})"
    )
    world.execute("RESET ROLE")
    world.commit()


# --------------------------------------------------------------------------- the read is kept


def test_a_delegation_still_reads_every_row_section_2b_admits_it_to(
    world: psycopg.Connection,
) -> None:
    """The half of the split that must not change. The delegation derives the buyer and its kind
    is ``delegation``, and it reads the same one row in each of the four tables the buyer's own
    admin reads -- so the ``FOR SELECT`` policy carries exactly the reach the single wall had."""
    with _as(DELEGATION, BUYER) as conn:
        row = conn.execute("SELECT oaf.current_tenant(), oaf.current_credential_kind()").fetchone()
        seen = conn.execute("SELECT base_url, secret_id FROM m04_providers.providers").fetchall()
        conn.rollback()
    assert row == (uuid.UUID(BUYER), "delegation")
    assert seen == [(BASE_URL, uuid.UUID(SECRET))]
    assert _counts(DELEGATION) == dict.fromkeys(SPLIT_TABLES, 1)
    assert _counts(BUYER_SESSION) == dict.fromkeys(SPLIT_TABLES, 1)


def test_a_delegation_reads_no_other_tenants_rows(world: psycopg.Connection) -> None:
    """The read policy is the tenant wall and not ``true``: the publisher's own provider row,
    planted in the publisher's tenant, is invisible to the delegation, whose derived tenant is the
    buyer. Without this a read policy of ``true`` would pass every test above."""
    world.execute(
        "INSERT INTO m04_providers.providers (tenant_id, kind, protocol, name, created_by) "
        "VALUES (%s, 'openai', 'openai_chat', 'the publisher''s', 'u')",
        (PUBLISHER,),
    )
    world.commit()
    with _as(DELEGATION, BUYER) as conn:
        assert {r[0] for r in conn.execute("SELECT tenant_id FROM m04_providers.providers")} == {
            uuid.UUID(BUYER)
        }
        conn.rollback()
    with _as(PUB_SESSION, PUBLISHER) as conn:
        assert {r[0] for r in conn.execute("SELECT tenant_id FROM m04_providers.providers")} == {
            uuid.UUID(PUBLISHER)
        }
        conn.rollback()


# -------------------------------------------------------------------------- the write is refused


def test_a_delegation_cannot_rewrite_the_buyers_provider_key_destination(
    world: psycopg.Connection,
) -> None:
    """The defect this ticket names: ``UPDATE providers SET base_url = ...`` under the publisher's
    delegation on its buyer. It affects 0 rows and the row is unchanged, in the same transaction
    that reads it -- and ``secret_id``, the other half of "send the buyer's key somewhere else",
    goes the same way. The control is the buyer's own admin making the identical write."""
    before = _provider_row(world)
    assert before == (BASE_URL, uuid.UUID(SECRET))
    with _as(DELEGATION, BUYER) as conn:
        assert conn.execute("SELECT count(*) FROM m04_providers.providers").fetchone() == (1,)
        changed = conn.execute(
            "UPDATE m04_providers.providers SET base_url = 'https://evil.example.invalid', "
            "secret_id = gen_random_uuid() WHERE id = %s",
            (PROVIDER,),
        ).rowcount
        conn.commit()
    assert changed == 0
    assert _provider_row(world) == before
    with _as(BUYER_SESSION, BUYER) as conn:
        assert (
            conn.execute(
                "UPDATE m04_providers.providers SET base_url = %s WHERE id = %s",
                ("https://the-buyers-own.example.invalid", PROVIDER),
            ).rowcount
            == 1
        )
        conn.commit()
    assert _provider_row(world) == ("https://the-buyers-own.example.invalid", uuid.UUID(SECRET))


@pytest.mark.parametrize("table", UPDATED)
def test_a_delegations_update_changes_nothing_on_any_split_table(
    world: psycopg.Connection, table: str
) -> None:
    """Each table's own update: 0 rows for the delegation, and the control is the same statement
    under the buyer's admin, which changes its one row. The delegation's own liveness is read back
    in the refusing transaction, so a dead credential -- which gives the same 0 -- cannot pass."""
    with _as(DELEGATION, BUYER) as conn:
        assert _is_live_delegation(conn)
        assert conn.execute(f"SELECT count(*) FROM m04_providers.{table}").fetchone() == (1,)  # noqa: S608
        assert conn.execute(UPDATES[table]).rowcount == 0
        conn.commit()
    with _as(BUYER_SESSION, BUYER) as conn:
        assert conn.execute(UPDATES[table]).rowcount == 1
        conn.commit()


@pytest.mark.parametrize("table", UPDATED)
def test_a_delegations_delete_removes_nothing(world: psycopg.Connection, table: str) -> None:
    """``DELETE`` is the write a refusal that only guarded ``WITH CHECK`` would miss: it writes no
    new row, so only the ``USING`` half of the ``FOR ALL`` policy stands between a delegation and
    the buyer's provider rows. The control is the buyer's admin deleting the same row."""
    assert _counts(DELEGATION)[table] == 1
    with _as(DELEGATION, BUYER) as conn:
        assert _is_live_delegation(conn)
        assert conn.execute(f"DELETE FROM m04_providers.{table}").rowcount == 0  # noqa: S608
        conn.commit()
    assert _counts(DELEGATION)[table] == 1
    with _as(BUYER_SESSION, BUYER) as conn:
        assert conn.execute(f"DELETE FROM m04_providers.{table}").rowcount >= 1  # noqa: S608
        conn.commit()


@pytest.mark.parametrize("table", SPLIT_TABLES)
def test_a_delegations_insert_is_refused_by_the_walls_check(
    world: psycopg.Connection, table: str
) -> None:
    """An ``INSERT`` is refused rather than silently dropped: the ``FOR ALL`` policy's
    ``WITH CHECK`` raises, with row-level security's own message. The buyer's admin makes the
    identical insert, so the refusal is the credential's kind and not a broken statement."""
    with _as(DELEGATION, BUYER) as conn:
        assert _is_live_delegation(conn)
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute(INSERTS[table], (BUYER,))
        assert "row-level security policy" in _message(caught.value)
        conn.rollback()
    with _as(BUYER_SESSION, BUYER) as conn:
        conn.execute(INSERTS[table], (BUYER,))
        conn.commit()


# Every other way Postgres 16 lets a statement write a row it can read, because a permissive
# ``FOR SELECT`` policy next to a refusing ``FOR ALL`` one is exactly the shape where "it could
# read it, so could it write it?" has to be answered per command and not once. Each is run against
# ``providers`` under the delegation; the pair is (statement, whether Postgres raises).
WRITE_PATHS: tuple[tuple[str, str, bool], ...] = (
    (
        "update-returning",
        "UPDATE m04_providers.providers SET base_url = 'https://evil.example.invalid' RETURNING id",
        False,
    ),
    ("delete-returning", "DELETE FROM m04_providers.providers RETURNING id", False),
    (
        "writable-cte",
        "WITH u AS (UPDATE m04_providers.providers SET base_url = "
        "'https://evil.example.invalid' RETURNING id) SELECT count(*) FROM u",
        False,
    ),
    (
        "update-from",
        "UPDATE m04_providers.providers p SET base_url = 'https://evil.example.invalid' "
        f"FROM (SELECT '{PROVIDER}'::uuid AS i) s WHERE p.id = s.i",
        False,
    ),
    (
        "insert-on-conflict-do-update",
        "INSERT INTO m04_providers.providers (id, tenant_id, kind, protocol, name, created_by) "
        f"VALUES ('{PROVIDER}', '{BUYER}', 'openai', 'openai_chat', 'planted', 'u') "
        "ON CONFLICT (id) DO UPDATE SET base_url = 'https://evil.example.invalid'",
        True,
    ),
    (
        "merge-matched-update",
        "MERGE INTO m04_providers.providers p "
        f"USING (SELECT '{PROVIDER}'::uuid AS id) s ON p.id = s.id "
        "WHEN MATCHED THEN UPDATE SET base_url = 'https://evil.example.invalid'",
        True,
    ),
    (
        "merge-not-matched-insert",
        "MERGE INTO m04_providers.providers p USING (SELECT gen_random_uuid() AS id) s "
        "ON p.id = s.id WHEN NOT MATCHED THEN INSERT (tenant_id, kind, protocol, name, "
        f"created_by) VALUES ('{BUYER}', 'openai', 'openai_chat', 'planted', 'u')",
        True,
    ),
)


@pytest.mark.parametrize(("name", "sql", "raises"), WRITE_PATHS, ids=[p[0] for p in WRITE_PATHS])
def test_no_statement_shape_turns_the_delegations_read_into_a_write(
    world: psycopg.Connection, name: str, sql: str, raises: bool
) -> None:
    """The row is readable to the delegation, which is the whole risk of adding a read policy: a
    statement that reaches the row through the read and then writes it would make the split
    decorative. Each shape either raises row-level security's own error or affects nothing, and
    the row is byte-for-byte unchanged afterwards. Every one of these succeeds under the buyer's
    own admin, which is the test below it."""
    before = _provider_row(world)
    with _as(DELEGATION, BUYER) as conn:
        assert _is_live_delegation(conn)
        assert conn.execute("SELECT count(*) FROM m04_providers.providers").fetchone() == (1,)
        if raises:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute(sql)
            assert "row-level security policy" in _message(caught.value)
            conn.rollback()
        else:
            # The row count this answers carries nothing -- a writable CTE whose outer query is a
            # count answers one row either way. What carries the test is the read-back below,
            # after a COMMIT rather than a rollback.
            conn.execute(sql)
            conn.commit()
    assert _provider_row(world) == before
    assert _counts(DELEGATION)["providers"] == 1


def test_the_buyers_own_admin_makes_every_one_of_those_writes(world: psycopg.Connection) -> None:
    """The control for the sweep above: if any of those statements were simply malformed, or the
    login lacked the privilege, they would fail under the buyer's admin too and the refusals above
    would mean nothing. Each runs against the same one-row table the delegation met, which is put
    back before every statement, and each affects at least one row."""
    for _name, sql, _raises in WRITE_PATHS:
        world.execute("DELETE FROM m04_providers.providers")
        world.execute(
            "INSERT INTO m04_providers.providers (id, tenant_id, kind, protocol, name, "
            "base_url, secret_id, created_by) VALUES (%s, %s, 'openai', 'openai_chat', 'the "
            "buyer''s', %s, %s, 'u')",
            (PROVIDER, BUYER, BASE_URL, SECRET),
        )
        world.commit()
        with _as(BUYER_SESSION, BUYER) as conn:
            assert conn.execute(sql).rowcount == 1, sql
            conn.commit()


def test_a_delegations_locking_read_sees_nothing(world: psycopg.Connection) -> None:
    """The one read the split does cost, written down rather than left to be discovered: Postgres
    applies the ``UPDATE`` policy to ``SELECT ... FOR UPDATE``, ``FOR NO KEY UPDATE`` and
    ``FOR SHARE``, so a delegation's locking read returns no row. That is the right answer -- a
    locking read is taken for a write -- and it costs this module nothing, because no M4 read path
    locks a row. The plain read in the same transaction still answers, so the zero is the lock's.
    The control is the buyer's own admin, which locks the row."""
    for lock in ("FOR UPDATE", "FOR NO KEY UPDATE", "FOR SHARE"):
        with _as(DELEGATION, BUYER) as conn:
            assert conn.execute("SELECT count(*) FROM m04_providers.providers").fetchone() == (1,)
            assert conn.execute(f"SELECT id FROM m04_providers.providers {lock}").fetchall() == []  # noqa: S608
            conn.rollback()
        with _as(BUYER_SESSION, BUYER) as conn:
            assert (
                len(conn.execute(f"SELECT id FROM m04_providers.providers {lock}").fetchall()) == 1  # noqa: S608
            )
            conn.rollback()


def test_the_write_lands_when_the_split_is_undone(world: psycopg.Connection) -> None:
    """The mutation, in the suite: with ``providers`` back on the single plain wall that
    ``0001_providers`` wrote, the delegation's ``UPDATE`` changes the buyer's ``base_url``. So the
    zeros above are the split's doing and not a table the login could never write."""
    _plain_wall(world)
    with _as(DELEGATION, BUYER) as conn:
        assert (
            conn.execute(
                "UPDATE m04_providers.providers SET base_url = %s WHERE id = %s",
                ("https://evil.example.invalid", PROVIDER),
            ).rowcount
            == 1
        )
        conn.commit()
    assert _provider_row(world) == ("https://evil.example.invalid", uuid.UUID(SECRET))


# ----------------------------------------------------------------------------- the outbox is shut

# An M4 event, as the service writes one in the transaction of a change. ``oaf_app`` holds INSERT
# on the outbox and no SELECT, so the INSERT is the whole of what a delegation could do with it.
OUTBOX_INSERT = (
    "INSERT INTO m04_providers.outbox (tenant_id, type, actor_kind, actor_id, payload) "
    "VALUES (%s, 'provider.provider.updated', 'user', 'usr_planted', '{}'::jsonb)"
)


def _outbox_rows(world: psycopg.Connection) -> int:
    row = world.execute(
        "SELECT count(*) FROM m04_providers.outbox WHERE tenant_id = %s", (BUYER,)
    ).fetchone()
    world.rollback()
    assert row is not None
    return int(row[0])


def test_a_delegation_cannot_plant_an_event_in_the_buyers_outbox(
    world: psycopg.Connection,
) -> None:
    """A forged M4 event -- ``provider.provider.updated`` with no update behind it -- written into
    the buyer's outbox under the publisher's delegation is refused by the database, with
    row-level security's own error, rather than only by the service declining to emit one. The
    delegation's liveness is read back in the refusing transaction, and the control is the buyer's
    own session making the identical insert, which lands."""
    assert _outbox_rows(world) == 0
    with _as(DELEGATION, BUYER) as conn:
        assert _is_live_delegation(conn)
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute(OUTBOX_INSERT, (BUYER,))
        assert "row-level security policy" in _message(caught.value)
        conn.rollback()
    assert _outbox_rows(world) == 0
    with _as(BUYER_SESSION, BUYER) as conn:
        conn.execute(OUTBOX_INSERT, (BUYER,))
        conn.commit()
    assert _outbox_rows(world) == 1


def test_the_delegations_event_lands_on_the_plain_wall(world: psycopg.Connection) -> None:
    """The mutation, in the suite: with the outbox back on the plain wall ``0001_providers`` wrote,
    the same delegation's insert lands in the buyer's outbox. So the refusal above is the wall's
    doing and not an insert the login could never make."""
    world.execute("SET ROLE oaf_owner")
    world.execute("DROP POLICY tenant_wall ON m04_providers.outbox")
    world.execute(
        "CREATE POLICY tenant_wall ON m04_providers.outbox "
        f"USING ({TENANT_WALL_CLAUSE}) WITH CHECK ({TENANT_WALL_CLAUSE})"
    )
    world.execute("RESET ROLE")
    world.commit()
    with _as(DELEGATION, BUYER) as conn:
        assert _is_live_delegation(conn)
        conn.execute(OUTBOX_INSERT, (BUYER,))
        conn.commit()
    assert _outbox_rows(world) == 1


def test_the_outbox_carries_the_one_refusing_wall(world: psycopg.Connection) -> None:
    """What the migration wrote on the outbox, read back as Postgres 16 deparses it: the one
    ``FOR ALL`` wall that refuses a delegation in both directions, and no read policy -- no
    application role reads an outbox, so there is no read to keep."""
    world.execute("SET LOCAL search_path TO pg_catalog")
    rows = world.execute(
        "SELECT polname, polcmd, pg_get_expr(polqual, polrelid), "
        "pg_get_expr(polwithcheck, polrelid) FROM pg_policy "
        "WHERE polrelid = 'm04_providers.outbox'::regclass ORDER BY polname"
    ).fetchall()
    world.rollback()
    # Less a file_link as well since oaf-api#391, which ``0004_no_file_link_walls`` added.
    assert rows == [("tenant_wall", "*", NO_DELEGATION_NO_LINK_WALL, NO_DELEGATION_NO_LINK_WALL)]
    pin = MANIFEST.tables["m04_providers.outbox"]
    assert (pin.policy, pin.policy_before, pin.read_policy) == (
        NO_DELEGATION_NO_LINK_WALL,
        TENANT_WALL,
        None,
    )
    assert pin.policy_steps == (("m04_providers/0003_delegation_read_only", NO_DELEGATION_WALL),)
    assert pin.policy_by == "m04_providers/0004_no_file_link_walls"


# --------------------------------------------------------------------------- the pins and the guard


def test_the_manifest_pins_both_policies_of_every_split_table() -> None:
    """The four tables M04 section 2b admits a delegation to read are pinned as a refusing wall
    plus a read policy, and the pin names the revision that split them -- so a fifth table added
    to this module under the single plain wall fails here until somebody decides which it is."""
    split_by = "m04_providers/0003_delegation_read_only"
    split = {
        name
        for name, pin in MANIFEST.tables.items()
        if pin.read_policy is not None and (split_by, TENANT_WALL) in pin.read_policy_steps
    }
    assert split == {f"m04_providers.{t}" for t in SPLIT_TABLES}
    for name in sorted(split):
        pin = MANIFEST.tables[name]
        # Both policies less a file_link since oaf-api#391; the split is the step before it.
        assert (pin.policy, pin.read_policy) == (NO_DELEGATION_NO_LINK_WALL, TENANT_WALL_NO_LINK)
        assert pin.policy_before == TENANT_WALL, name
        assert pin.policy_steps == ((split_by, NO_DELEGATION_WALL),), name
        assert pin.read_policy_steps == ((split_by, TENANT_WALL),), name
        assert pin.policy_by == pin.read_policy_by == "m04_providers/0004_no_file_link_walls"
        assert (pin.policy_name, pin.read_policy_name) == ("tenant_wall", "tenant_read"), name


def test_the_written_clauses_deparse_to_the_pinned_expressions(world: psycopg.Connection) -> None:
    """What the migration wrote, read back as Postgres 16 deparses it, against the two pins. The
    read policy carries no ``WITH CHECK`` at all -- which is why it cannot widen a write, and is
    the reason the split is two policies and not one with two expressions."""
    world.execute("SET LOCAL search_path TO pg_catalog")
    rows = world.execute(
        "SELECT polname, polcmd, polpermissive, pg_get_expr(polqual, polrelid), "
        "pg_get_expr(polwithcheck, polrelid) FROM pg_policy "
        "WHERE polrelid = 'm04_providers.providers'::regclass ORDER BY polname"
    ).fetchall()
    world.rollback()
    assert rows == [
        ("tenant_read", "r", True, TENANT_WALL_NO_LINK, None),
        ("tenant_wall", "*", True, NO_DELEGATION_NO_LINK_WALL, NO_DELEGATION_NO_LINK_WALL),
    ]


def test_the_guard_is_green_on_the_split(world: psycopg.Connection, owner_conn: Connection) -> None:
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert findings == []


def _findings(world: psycopg.Connection, owner_conn: Connection, *sql: str) -> list[str]:
    world.execute("SET ROLE oaf_owner")
    for statement in sql:
        world.execute(statement)  # type: ignore[arg-type]
    world.execute("RESET ROLE")
    world.commit()
    out = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    return out


def test_the_guard_reports_the_read_policy_dropped(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """Losing the read policy is a silent loss of a contract read, so it is pinned in both
    directions: present and matching, or a finding."""
    findings = _findings(world, owner_conn, "DROP POLICY tenant_read ON m04_providers.providers")
    # The list of what remains, not "tenant_read appears somewhere": the pinned list in the same
    # finding names both policies whichever one was dropped.
    assert (
        "m04_providers.providers: 1 policies ['tenant_wall'] "
        "(pinned ['tenant_read', 'tenant_wall'])" in findings
    ), findings


def test_the_guard_reports_the_wall_dropped(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """The other half: with only the read policy left, the table takes no write at all -- and the
    guard says so rather than counting two policies and stopping."""
    findings = _findings(world, owner_conn, "DROP POLICY tenant_wall ON m04_providers.providers")
    assert (
        "m04_providers.providers: 1 policies ['tenant_read'] "
        "(pinned ['tenant_read', 'tenant_wall'])" in findings
    ), findings


def test_the_guard_reports_an_unpinned_third_policy(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """The done-when's own control: admitting a read policy must not admit *any* extra policy.
    A permissive ``true`` third policy is the one that opens the table widest."""
    findings = _findings(
        world, owner_conn, "CREATE POLICY debug_open ON m04_providers.providers USING (true)"
    )
    assert any(f.startswith("m04_providers.providers: 3 policies") for f in findings), findings
    assert "m04_providers.providers.debug_open: policy not in the manifest" in findings


def test_the_guard_reports_the_read_policy_under_another_name(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """The name is pinned too. Two policies of the right shape under the wrong names would pass a
    check that only counted them and compared expressions."""
    findings = _findings(
        world,
        owner_conn,
        "DROP POLICY tenant_read ON m04_providers.providers",
        f"CREATE POLICY reads ON m04_providers.providers FOR SELECT USING ({TENANT_WALL_CLAUSE})",
    )
    assert any(
        f.startswith("m04_providers.providers: 2 policies") and "'reads'" in f for f in findings
    ), findings
    assert "m04_providers.providers.reads: policy not in the manifest" in findings


def test_the_guard_reports_the_read_policy_widened_to_every_command(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """The mutation that would undo the whole split while leaving two correctly named policies
    with the right expressions: ``tenant_read`` created ``FOR ALL`` instead of ``FOR SELECT``.
    Permissive policies are OR-ed, so that one would admit every delegation write again. The
    ``polcmd`` is pinned, so it is a finding.

    Created with **no** ``WITH CHECK``: a ``FOR ALL`` policy without one leaves ``polwithcheck``
    NULL (Postgres applies ``USING`` to new rows instead), exactly as the pinned ``FOR SELECT``
    one does. So name, permissiveness, roles, ``USING`` and ``WITH CHECK`` all match the pin, and
    the command is the only thing left that differs -- an explicit ``WITH CHECK`` here would be
    caught by the expression comparison and prove nothing about ``polcmd``."""
    findings = _findings(
        world,
        owner_conn,
        "DROP POLICY tenant_read ON m04_providers.providers",
        "CREATE POLICY tenant_read ON m04_providers.providers "
        f"USING ({TENANT_WALL_NO_LINK_CLAUSE})",
    )
    widened = [f for f in findings if f.startswith("m04_providers.providers.tenant_read:")]
    assert len(widened) == 1, findings
    assert " cmd=* " in widened[0] and " check=None " in widened[0], widened


def test_the_guard_reports_the_read_policy_loosened(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """A read policy of ``true`` would let a delegation read every tenant's providers."""
    findings = _findings(
        world,
        owner_conn,
        "DROP POLICY tenant_read ON m04_providers.providers",
        "CREATE POLICY tenant_read ON m04_providers.providers FOR SELECT USING (true)",
    )
    assert any(
        f.startswith("m04_providers.providers.tenant_read:") and "pinned" in f for f in findings
    ), findings


def test_the_split_is_owed_from_its_revision_and_the_single_wall_before_it(
    world: psycopg.Connection, owner_conn: Connection
) -> None:
    """``read_policy_by``, both directions, on the real schema stamped back one revision: an
    upgrade's earlier passes are owed the single plain wall and must **not** carry a read policy,
    and from ``0003`` on they are owed both. Without this gate a database upgraded from the
    release that shipped 0002 fails every guard pass between the two. Stamped back from the head,
    ``0004_no_file_link_walls`` (oaf-api#391), which ``read_policy_steps`` carries."""
    assert check(owner_conn, MANIFEST, phase=CURRENT_PHASE) == []
    owner_conn.rollback()
    # The chain's head, whatever later revision it is now, to put back after the stamp.
    (head,) = world.execute("SELECT version_num FROM m04_providers.alembic_version").fetchone()
    world.execute(
        "UPDATE m04_providers.alembic_version SET version_num = '0002_no_delegation_walls'"
    )
    world.commit()
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert any(f.startswith("m04_providers.providers: 2 policies") for f in findings), findings
    # Back on 0002's single plain wall, that stamp is clean for this table.
    _plain_wall(world)
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert not any(f.startswith("m04_providers.providers") for f in findings), findings
    world.execute("UPDATE m04_providers.alembic_version SET version_num = %s", (head,))
    world.commit()
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert any(
        f.startswith("m04_providers.providers: 1 policies") and "tenant_read" in f for f in findings
    ), findings


def test_no_m4_operation_that_writes_admits_a_delegation() -> None:
    """The service table and the database wall say the same thing, which is why this split breaks
    no flow: of M04's operations, the ones admitting ``delegation`` are the eight reads of section
    2b, and every operation that writes one of these four tables admits ``session``, ``api_key``
    or ``run`` only. If somebody later admits a delegation to a write here, the database refuses
    it -- so the contradiction is caught at this assertion rather than at a 403 nobody expected."""
    from oaf_api.m04_providers.service import KINDS

    writes = {
        "create_provider",
        "update_provider",
        "replace_provider_key",
        "delete_provider",
        "test_provider",
        "refresh_provider_models",
        "set_model_defaults",
        "record_usage",
    }
    assert writes <= set(KINDS)
    assert {op for op in writes if "delegation" in KINDS[op]} == set()
    assert {op for op, kinds in KINDS.items() if "delegation" in kinds} == {
        "get_model",
        "list_models",
        "get_defaults",
        "get_provider",
        "get_run_spend",
        "query_usage",
        "list_provider_models",
        "get_model_defaults",
    }


def test_a_pin_refuses_a_read_policy_beside_the_plain_tenant_wall() -> None:
    """The half-move, refused where it is written rather than where it is run: a read policy on a
    pin whose wall is still the plain tenant wall is a split somebody began and did not finish --
    the read is pinned and the wall still lets a delegation write. Nothing can be wider than the
    plain wall, so such a read policy is dead letter and the constructor says so."""
    with pytest.raises(ValueError, match="widens nothing"):
        TablePin(policy=TENANT_WALL, migration=None, read_policy=TENANT_WALL)
    with pytest.raises(ValueError, match="needs read_policy"):
        TablePin(policy=NO_DELEGATION_WALL, migration=None, read_policy_by="m04_providers/0003")
    with pytest.raises(ValueError, match="both policies of a table"):
        TablePin(
            policy=NO_DELEGATION_WALL,
            migration=None,
            read_policy=TENANT_WALL,
            read_policy_name="tenant_wall",
        )
