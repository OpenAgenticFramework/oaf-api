# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An outbox event committed out of allocation order still reaches the cache (oaf-api#185).

Both outboxes number their rows with ``GENERATED ALWAYS AS IDENTITY``, which is allocation order:
a row numbered before another can become visible after it. A consumer that advanced its cursor to
the highest number it had seen put the late row behind the cursor for ever, so the event was never
applied. These tests hold one writer's transaction open across another's commit, poll in between,
and require the late event to be applied once it is visible -- for ``m02_tenancy.outbox`` (read by
``TenancyOutbox``) and for ``m01_identity.outbox`` (read by ``poll_identity_outbox``).

Two interleavings, because they break different fixes:

* **held open across a commit** -- the late row is allocated first and committed last. This is the
  one the ticket reproduced.
* **transaction id order differs from row order** -- the late row's transaction took its id
  *before* the early row's, but allocated its row *after* it. A watermark that compares each row's
  transaction to the reader's snapshot but still advances by row number fails this one: the early
  row's transaction is older than the in-flight one, so it is eligible, and its number moves the
  cursor past the late row. M2's definers write the lifecycle row after the tenant row in the same
  transaction, so a transaction id taken well before its outbox row is the normal case.

Each is a negative control against the cursor as it stood before this change: the poll between the
commits read the early row and moved the cursor past the late one.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import psycopg
import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

from tests.dbsupport import admin
from tests.m01.harness import RealM01Harness


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


@dataclass(frozen=True)
class _Outbox:
    """One outbox: how to plant a row in it, and the poll that reads it into the cache."""

    name: str
    insert: str  # one parameter: the tenant uuid; one more: the event type
    event_id: str  # the column ``read_outbox`` returns as ``event_id``
    late_type: str  # an event the cache acts on
    early_type: str  # an event the cache ignores
    poll: Callable[[RealM01Harness], Awaitable[int]]


async def _poll_tenancy(harness: RealM01Harness) -> int:
    return await harness.tenancy_events.poll(harness.resolver.invalidate_all)


async def _poll_identity(harness: RealM01Harness) -> int:
    return await harness.resolver.poll_identity_outbox()


OUTBOXES = (
    _Outbox(
        name="m02_tenancy",
        insert=(
            "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (gen_random_uuid(), %s, %s, 'session', 'operator', '{}'::jsonb)"
        ),
        event_id="id",
        late_type="tenancy.tenant.suspended",
        early_type="tenancy.support_grant.requested",
        poll=_poll_tenancy,
    ),
    _Outbox(
        name="m01_identity",
        insert=(
            "INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) "
            "VALUES (%s, %s, '{}'::jsonb, '{}'::jsonb)"
        ),
        event_id="event_id",
        # The only ``identity.*.revoked`` type the module emits (oaf-api#178); the cache drops the
        # tenant's admissions on it.
        late_type="identity.invitation.revoked",
        early_type="identity.member.added",
        poll=_poll_identity,
    ),
)


async def _stale_admission(harness: RealM01Harness, outbox: _Outbox) -> tuple[object, object]:
    """An admin admitted and cached, both outboxes drained, then the tenant suspended in M2's stub
    with nothing telling the cache: only the late event, once applied, can refuse the session."""
    harness.resolver._ttl = 60.0
    await harness.member("adm@example.com", "A", "admin")
    session = await harness.login("adm@example.com")
    assert (await harness.resolve(session)).tenant_id == harness.tenant("A")
    await harness.resolver.catch_up()
    assert await outbox.poll(harness) == 0
    harness.tenancy.states[harness.tenant("A")] = "suspended"
    assert await _code(harness.resolve(session)) is None  # still the cached admission
    return session, to_uuid(harness.tenant("A"), "ten")


def _writer(harness: RealM01Harness) -> psycopg.Connection:
    conn = admin(harness.database)
    conn.autocommit = False
    return conn


@pytest.mark.parametrize("outbox", OUTBOXES, ids=lambda o: o.name)
async def test_an_event_held_open_across_a_later_commit_is_applied_once_visible(
    harness: RealM01Harness, outbox: _Outbox
) -> None:
    session, tenant = await _stale_admission(harness, outbox)
    late = _writer(harness)
    try:
        late.execute(outbox.insert, (tenant, outbox.late_type))  # allocated first, held open
        harness.su.execute(outbox.insert, (tenant, outbox.early_type))  # allocated and committed
        await outbox.poll(harness)  # a reader between the two commits
        assert await _code(harness.resolve(session)) is None  # the late event is not visible yet
        late.commit()
    finally:
        late.close()
    assert await outbox.poll(harness) >= 1, "the late event was never read"
    assert await _code(harness.resolve(session)) == "tenant.suspended"


@pytest.mark.parametrize("outbox", OUTBOXES, ids=lambda o: o.name)
async def test_an_event_whose_transaction_began_first_but_wrote_last_is_applied_too(
    harness: RealM01Harness, outbox: _Outbox
) -> None:
    session, tenant = await _stale_admission(harness, outbox)
    early = _writer(harness)
    late = _writer(harness)
    try:
        # The early writer takes its transaction id first, and its row last.
        early.execute("SELECT pg_current_xact_id()")
        late.execute(outbox.insert, (tenant, outbox.late_type))
        early.execute(outbox.insert, (tenant, outbox.early_type))
        early.commit()
        await outbox.poll(harness)  # a reader between the two commits
        assert await _code(harness.resolve(session)) is None
        late.commit()
    finally:
        early.close()
        late.close()
    assert await outbox.poll(harness) >= 1, "the late event was never read"
    assert await _code(harness.resolve(session)) == "tenant.suspended"


@pytest.mark.parametrize("outbox", OUTBOXES, ids=lambda o: o.name)
async def test_a_rolled_back_event_stalls_nothing_behind_it(
    harness: RealM01Harness, outbox: _Outbox
) -> None:
    """The fix a contiguous-run cursor would be stalls for ever on a rolled-back row's number. A
    rolled-back row never exists, so the event committed after it must still be applied."""
    session, tenant = await _stale_admission(harness, outbox)
    gone = _writer(harness)
    try:
        gone.execute(outbox.insert, (tenant, outbox.early_type))  # a number taken, then given up
        gone.rollback()
    finally:
        gone.close()
    harness.su.execute(outbox.insert, (tenant, outbox.late_type))
    assert await outbox.poll(harness) >= 1
    assert await _code(harness.resolve(session)) == "tenant.suspended"


@pytest.mark.parametrize("outbox", OUTBOXES, ids=lambda o: o.name)
async def test_a_read_never_stops_inside_a_transaction(
    harness: RealM01Harness, outbox: _Outbox
) -> None:
    """The cursor is a transaction, so a read cut inside one would skip the rest of it. With a limit
    of one, a transaction of three rows -- the acting event last -- comes back whole."""
    session, tenant = await _stale_admission(harness, outbox)
    with harness.su.transaction():
        harness.su.execute(outbox.insert, (tenant, outbox.early_type))
        harness.su.execute(outbox.insert, (tenant, outbox.early_type))
        harness.su.execute(outbox.insert, (tenant, outbox.late_type))
    if outbox.name == "m02_tenancy":
        read = await harness.tenancy_events.poll(harness.resolver.invalidate_all, limit=1)
    else:
        read = await harness.resolver.poll_identity_outbox(limit=1)
    assert read == 3
    assert await _code(harness.resolve(session)) == "tenant.suspended"
    assert await outbox.poll(harness) == 0  # and nothing of it is read twice


def _plant(conn: psycopg.Connection, outbox: _Outbox, tenant: object, kind: str) -> object:
    """Insert one row and return the event id ``read_outbox`` reports for it."""
    row = conn.execute(f"{outbox.insert} RETURNING {outbox.event_id}", (tenant, kind)).fetchone()
    assert row is not None
    return row[0]


def _read(conn: psycopg.Connection, outbox: _Outbox, after: int) -> tuple[list[object], int]:
    """One ``read_outbox`` call: the event ids and the cursor to pass back."""
    rows = conn.execute(
        f"SELECT event_id, xact FROM {outbox.name}.read_outbox(%s, 1000)", (after,)
    ).fetchall()
    return [r[0] for r in rows], (rows[-1][1] if rows else after)


@pytest.mark.parametrize("outbox", OUTBOXES, ids=lambda o: o.name)
async def test_a_reader_never_passes_its_own_open_transaction(
    harness: RealM01Harness, outbox: _Outbox
) -> None:
    """A reader that wrote, read after a younger transaction committed, and then wrote again must
    not have moved its cursor past its own transaction: the second row commits with that
    transaction's id. A horizon that passed the reader's own open transaction loses that row."""
    tenant = to_uuid(harness.tenant("A"), "ten")
    harness.su.execute(outbox.insert, (tenant, outbox.early_type))
    cursor = 0
    for _ in range(50):  # drain, so the cursor is a real transaction id
        ids, cursor = _read(harness.su, outbox, cursor)
        if not ids:
            break
    else:
        pytest.fail("the outbox did not drain")
    assert cursor > 0
    own = _writer(harness)
    try:
        first = _plant(own, outbox, tenant, outbox.early_type)  # takes the older transaction id
        other = _plant(harness.su, outbox, tenant, outbox.early_type)  # younger, committed
        seen, cursor = _read(own, outbox, cursor)  # read inside the open transaction
        second = _plant(own, outbox, tenant, outbox.late_type)
        own.commit()
    finally:
        own.close()
    later, _ = _read(harness.su, outbox, cursor)
    assert {first, other, second} <= set(seen) | set(later), "a row was put behind the cursor"


@pytest.mark.parametrize("outbox", OUTBOXES, ids=lambda o: o.name)
async def test_a_supplied_xact_is_replaced_by_the_inserting_transactions_id(
    harness: RealM01Harness, outbox: _Outbox
) -> None:
    """A writer holds ``INSERT`` on the outbox. An old ``xact`` it supplies would put a committed
    event behind every cursor, so the inserting transaction's id is stored whatever was written,
    and the column cannot be changed afterwards."""
    session, tenant = await _stale_admission(harness, outbox)
    harness.su.execute(outbox.insert, (tenant, outbox.early_type))
    assert await outbox.poll(harness) >= 1  # the consumer's cursor is now a real transaction id
    # The same insert naming ``xact`` and an old transaction id for it.
    columns, values = outbox.insert.split(") VALUES (")
    planted = f"{columns}, xact) VALUES ({values[:-1]}, '3'::xid8)"
    writer = _writer(harness)
    try:
        event = writer.execute(
            f"{planted} RETURNING {outbox.event_id}", (tenant, outbox.late_type)
        ).fetchone()
        assert event is not None
        stored = writer.execute(
            f"SELECT xact = pg_current_xact_id() FROM {outbox.name}.outbox "
            f"WHERE {outbox.event_id} = %s",
            (event[0],),
        ).fetchone()
        assert stored == (True,)
        writer.commit()
    finally:
        writer.close()
    assert await outbox.poll(harness) >= 1, "the event with a supplied xact was never read"
    assert await _code(harness.resolve(session)) == "tenant.suspended"
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        harness.su.execute(
            f"UPDATE {outbox.name}.outbox SET xact = '3'::xid8 WHERE {outbox.event_id} = %s",
            (event[0],),
        )
