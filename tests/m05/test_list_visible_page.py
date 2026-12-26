# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``listConnections``, ``listConnectionAssignments`` and ``listTargetConnections`` page over the
rows the caller may read, and nothing they answer depends on a row the caller may not (oaf-api#186):
not the items, not whether there is a cursor, not what the cursor says."""

from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams, encode_cursor
from oaf_kernel.testing.m05_assignments import agent, workflow

from tests.dbsupport import Install
from tests.m05.assignments_harness import RealAssignmentsHarness

Pages = list[tuple[list[str], str | None]]


@pytest.fixture
async def h(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealAssignmentsHarness]:
    built = RealAssignmentsHarness(install, fresh_db, tmp_path / "keys", tmp_path / "files")
    await built.start()
    try:
        yield built
    finally:
        await built.close()


async def _pages(read: Callable[[PageParams], Awaitable[Any]], name: Callable[[Any], str]) -> Pages:
    """Every page of one, as its ids and its cursor, following the cursors to the end."""
    pages: Pages = []
    cursor: str | None = None
    for _ in range(30):
        page = await read(PageParams(limit=1, cursor=cursor))
        cursor = page.next_cursor
        pages.append(([name(i) for i in page.items], cursor))
        if cursor is None:
            return pages
    raise AssertionError("the cursors never end")


async def _connections(
    h: RealAssignmentsHarness, ctx: TenantContext, kind: str | None = None
) -> Pages:
    return await _pages(lambda p: h.service.list_connections(ctx, kind, None, p), lambda c: c.id)


async def _assignments(h: RealAssignmentsHarness, ctx: TenantContext, conn: str) -> Pages:
    return await _pages(
        lambda p: h.service.list_connection_assignments(ctx, conn, p), lambda a: a.target_id
    )


async def _of_target(
    h: RealAssignmentsHarness, ctx: TenantContext, target: AssignmentTarget
) -> Pages:
    return await _pages(
        lambda p: h.service.list_target_connections(ctx, target, p), lambda t: t.connection.id
    )


async def _make(h: RealAssignmentsHarness, owner: TenantContext, second: int) -> str:
    """A connection of ``owner`` placed ``second`` in the list order."""
    conn = await h.create_connection(owner, "http_bearer", name=f"c{second}", restricted=True)
    h.su.execute(
        "UPDATE m05_tools.connections SET created_at = '2026-01-01T00:00:00Z'::timestamptz "
        "+ make_interval(secs => %s) WHERE id = %s",
        (second, to_uuid(conn, "conn")),
    )
    return conn


async def _assign(
    h: RealAssignmentsHarness, conn: str, target: AssignmentTarget, second: int
) -> None:
    await h.assign("t1", conn, target)
    h.su.execute(
        "UPDATE m05_tools.connection_assignments "
        "SET assigned_at = '2026-01-01T00:00:00Z'::timestamptz + make_interval(secs => %s) "
        "WHERE connection_id = %s AND target_kind = %s AND target_id = %s",
        (second, to_uuid(conn, "conn"), target.target_kind, target.target_id),
    )


async def test_a_hidden_connection_changes_no_page_and_no_cursor(h: RealAssignmentsHarness) -> None:
    owner = await h.context("t1", "session", "owner")
    ana = await h.context("t1", "session", "builder")
    bea = await h.context("t1", "session", "builder")
    mine, shared = await _make(h, bea, 10), await _make(h, ana, 20)
    await h.let_read_connection(shared, bea)
    before = [await _connections(h, bea, kind) for kind in (None, "http_bearer")]

    hidden = [await _make(h, ana, second) for second in (5, 15, 16, 25)]
    # Shared for use only: it may not be read, so it is hidden too.
    await h.allow_use(hidden[1], bea)

    assert [await _connections(h, bea, kind) for kind in (None, "http_bearer")] == before
    assert [ids for ids, _ in before[0]] == [[mine], [shared]]
    # Below builder nobody reads a connection, and the answer does not say there are any.
    viewer = await h.context("t1", "session", "viewer")
    assert await _connections(h, viewer) == [([], None)]
    # The control: the owner's pages do hold them, in order.
    everything = await _connections(h, owner)
    assert [ids for ids, _ in everything] == [
        [c] for c in (hidden[0], mine, hidden[1], hidden[2], shared, hidden[3])
    ]


async def test_a_hidden_assignment_changes_no_page_and_no_cursor(h: RealAssignmentsHarness) -> None:
    owner = await h.context("t1", "session", "owner")
    bea = await h.context("t1", "session", "builder")
    conn = await _make(h, bea, 1)
    shown = [agent(), workflow()]
    for i, target in enumerate(shown):
        await h.add_target("t1", target, editors=[bea])
        await _assign(h, conn, target, 10 * (i + 1))
    before = await _assignments(h, bea, conn)

    hidden = [agent(), workflow(), agent(), workflow()]
    for second, target in zip((5, 15, 16, 25), hidden, strict=True):
        await h.add_target("t1", target, editors=[])
        await _assign(h, conn, target, second)
    # An id that is readable as the other kind is not readable as this one.
    crossed = AssignmentTarget(target_kind="workflow", target_id=shown[0].target_id)
    await _assign(h, conn, crossed, 17)

    assert await _assignments(h, bea, conn) == before
    assert [ids for ids, _ in before] == [[t.target_id] for t in shown]
    everything = [i for ids, _ in await _assignments(h, owner, conn) for i in ids]
    assert sorted(everything) == sorted(t.target_id for t in (*shown, *hidden, crossed))


async def test_a_hidden_connection_of_a_target_changes_no_page_and_no_cursor(
    h: RealAssignmentsHarness,
) -> None:
    owner = await h.context("t1", "session", "owner")
    ana = await h.context("t1", "session", "builder")
    bea = await h.context("t1", "session", "builder")
    target = agent()
    await h.add_target("t1", target, editors=[owner, bea])
    assigned, named = await _make(h, bea, 1), await _make(h, ana, 2)
    await h.let_read_connection(named, bea)
    await h.assign("t1", assigned, target)
    await h.name_connection("t1", target, named)
    before = await _of_target(h, bea, target)

    hidden = [await _make(h, ana, 3 + i) for i in range(4)]
    for i, conn in enumerate(hidden):
        if i % 2:
            await h.assign("t1", conn, target)
        else:
            await h.name_connection("t1", target, conn)

    assert await _of_target(h, bea, target) == before
    assert [ids for ids, _ in before] == [[c] for c in sorted((assigned, named))]
    everything = await _of_target(h, owner, target)
    assert [ids for ids, _ in everything] == [[c] for c in sorted((assigned, named, *hidden))]


async def test_access_that_ends_while_a_list_is_read_is_not_shown(
    h: RealAssignmentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M1 still decides every row read: a row its first answer named and its second refuses is
    left out."""
    ana = await h.context("t1", "session", "builder")
    bea = await h.context("t1", "session", "builder")
    conn, other = await _make(h, bea, 1), await _make(h, ana, 2)
    target, lost = agent(), agent()
    await h.add_target("t1", target, editors=[bea])
    await h.add_target("t1", lost, editors=[])
    for t in (target, lost):
        await h.assign("t1", conn, t)
    await h.assign("t1", other, target)

    async def everything(ctx: Any, action: str, kind: str) -> None:
        return None

    monkeypatch.setattr(h.service._authorizer, "reach", everything)
    params = PageParams(limit=50)
    connections = await h.service.list_connections(bea, None, None, params)
    assignments = await h.service.list_connection_assignments(bea, conn, params)
    of_target = await h.service.list_target_connections(bea, target, params)
    assert [c.id for c in connections.items] == [conn]
    assert [a.target_id for a in assignments.items] == [target.target_id]
    assert [t.connection.id for t in of_target.items] == [conn]


async def test_reach_names_the_connections_filter_authorized_admits(
    h: RealAssignmentsHarness,
) -> None:
    """The two answers agree for ``connection.read`` by role, credential kind and share."""
    owner = await h.context("t1", "session", "owner")
    people = {
        role: await h.context("t1", "session", role)  # type: ignore[arg-type]
        for role in ("admin", "builder", "operator", "viewer")
    }
    made = [await _make(h, owner, i) for i in range(3)]
    made.append(await _make(h, people["builder"], 3))
    for person in ("builder", "operator", "viewer"):
        await h.let_read_connection(made[0], people[person])
        await h.allow_use(made[1], people[person])
    credentials = {
        "owner": owner,
        **people,
        "delegation": await h.context("t1", "delegation"),
        "api_key": await h.context("t1", "api_key", "builder"),
        "admin_key": await h.context("t1", "api_key", "admin"),
        "far": await h.context("t2", "session", "builder"),
    }
    targets = [Target(ref=TargetRef(kind="connection", id=c)) for c in made]
    sizes = {}
    for name, ctx in credentials.items():
        authorizer = h.service._authorizer
        admitted = {
            t.ref.id for t in await authorizer.filter_authorized(ctx, "connection.read", targets)
        }
        reached = await authorizer.reach(ctx, "connection.read", "connection")
        assert (set(made) if reached is None else reached) == admitted, name
        sizes[name] = len(admitted)
    assert (sizes["owner"], sizes["admin"], sizes["admin_key"]) == (4, 4, 4)
    assert (sizes["builder"], sizes["viewer"], sizes["api_key"], sizes["far"]) == (2, 0, 0, 0)


async def test_a_cursor_that_stands_on_a_hidden_row_still_pages(h: RealAssignmentsHarness) -> None:
    """A cursor issued before oaf-api#186 is accepted and leads to the caller's next row."""
    ana = await h.context("t1", "session", "builder")
    bea = await h.context("t1", "session", "builder")
    made = [await _make(h, who, i) for i, who in enumerate((bea, ana, bea))]
    old = encode_cursor(
        {"at": "2026-01-01T00:00:01+00:00", "id": str(to_uuid(made[1], "conn"))}, bea
    )
    page = await h.service.list_connections(bea, None, None, PageParams(limit=1, cursor=old))
    assert ([c.id for c in page.items], page.next_cursor) == ([made[2]], None)
