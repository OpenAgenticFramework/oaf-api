# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's, M4's and M5's outbox readers name an alert event's subject, and nothing else of its body
(oaf-api#472).

Each reader returns ``subject_id`` for the one event type M13 alerts on -- M5's
``tools.connection.needs_attention`` and M3's ``vault.secret.mint_failed`` the connection, M4's
``provider.spend_limit.passed`` the provider -- only when the payload holds it as a string, and
NULL for every other type and shape. Each is planted to break the allowlist both ways: the same key
in a payload of another type, a non-string value on the listed type, and a key that merely
resembles it. The control is the listed type with a string id, planted the same way, which answers
it. Read as the event worker, the readers' one grantee (oaf-api#460).

M4's reader also became commit-safe here, as M3's did in ``0018``: an event committed after a
later-numbered one is deferred, never passed.
"""

import uuid
from typing import Any

import psycopg
import pytest
from oaf_kernel.ids import to_uuid

from tests.dbsupport import admin
from tests.events.conftest import World, world

__all__ = ["world"]

pytestmark = pytest.mark.usefixtures("install")

PLANT = "PLANT-secret-value-0123456789"

# (outbox, the alert event type, the payload key the reader hands over, another type of the module)
READERS = (
    ("m05_tools", "tools.connection.needs_attention", "connection_id", "tools.connection.created"),
    ("m03_vault", "vault.secret.mint_failed", "connection_id", "vault.secret.changed"),
    ("m04_providers", "provider.spend_limit.passed", "provider_id", "provider.key.replaced"),
)


def _worker(world: World) -> psycopg.Connection:
    return psycopg.connect(world.h.install.url("oaf_worker", world.h.database))


def _read(world: World, schema: str, after: int = 0) -> list[Any]:
    with _worker(world) as conn:
        cursor = conn.execute(
            f"SELECT * FROM {schema}.read_outbox(%s, 1000)",  # noqa: S608
            (after,),
        )
        names = [c.name for c in cursor.description or ()]
        return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]


def _plant(conn: psycopg.Connection, schema: str, tenant: str, type_: str, payload: str) -> None:
    conn.execute(
        f"INSERT INTO {schema}.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "  # noqa: S608
        "VALUES (%s, %s, %s, 'system', 'planted', %s::jsonb)",
        (uuid.uuid4(), to_uuid(tenant, "ten"), type_, payload),
    )


def _head(world: World, schema: str) -> int:
    return max((r["xact"] for r in _read(world, schema)), default=0)


@pytest.mark.parametrize(("schema", "alert", "key", "other"), READERS)
async def test_only_the_alert_type_with_a_string_id_names_a_subject(
    world: World, schema: str, alert: str, key: str, other: str
) -> None:
    head = _head(world, schema)
    tenant = world.publisher
    with admin(world.h.database) as conn:
        _plant(conn, schema, tenant, other, f'{{"{key}": "planted_other_type"}}')
        _plant(conn, schema, tenant, alert, f'{{"{key}": {{"value": "{PLANT}"}}}}')
        _plant(conn, schema, tenant, alert, f'{{"{key}s": "planted_lookalike"}}')
        _plant(conn, schema, tenant, alert, f'{{"{key}": "planted_ok", "reason": "{PLANT}"}}')
    rows = _read(world, schema, head)
    assert [(r["event_type"], r["subject_id"]) for r in rows] == [
        (other, None),
        (alert, None),
        (alert, None),
        (alert, "planted_ok"),
    ]
    assert "payload" not in rows[0]
    assert PLANT not in repr(rows)


async def test_m4_spend_event_committed_out_of_order_is_deferred_never_skipped(
    world: World,
) -> None:
    """A writer holds its transaction open across another's commit. While it is open, the later
    commit is not returned either, so the worker's cursor cannot move past the late row; once it
    commits, a read from that cursor returns both, in commit order of their transactions.

    The negative control is ``0001``'s reader: a ``seq`` cursor read between the commits returned
    the early-committed, higher-numbered row and moved past the late one for good."""
    schema = "m04_providers"
    tenant = world.publisher
    cursor = _head(world, schema)
    spend = "provider.spend_limit.passed"
    late = admin(world.h.database)
    late.autocommit = False
    try:
        _plant(late, schema, tenant, spend, '{"provider_id": "prv_late"}')
        with admin(world.h.database) as early:
            _plant(early, schema, tenant, spend, '{"provider_id": "prv_early"}')
        assert _read(world, schema, cursor) == [], "nothing past an open writer"
        late.commit()
    finally:
        late.close()
    after = _read(world, schema, cursor)
    assert [r["subject_id"] for r in after] == ["prv_late", "prv_early"]
    assert all(r["xact"] > cursor for r in after)


async def test_an_m4_event_cannot_be_written_behind_the_cursor(world: World) -> None:
    """The stamping trigger sets ``xact`` to the writing transaction whatever the writer
    supplied, and refuses to change it afterwards (as M3's ``0018``)."""
    with admin(world.h.database) as conn:
        row = conn.execute(
            "INSERT INTO m04_providers.outbox (tenant_id, type, actor_kind, actor_id, payload, "
            "xact) VALUES (%s, 'provider.spend_limit.passed', 'system', 'planted', '{}', '1') "
            "RETURNING id, xact::text::bigint",
            (to_uuid(world.publisher, "ten"),),
        ).fetchone()
        assert row is not None and row[1] > 1
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE m04_providers.outbox SET xact = '1' WHERE id = %s", (row[0],))
