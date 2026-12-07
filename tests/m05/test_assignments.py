# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Secret assignments, release 1 (OpenAgenticFramework#671 slice 1b): what the kernel suites do not
reach, over the real database (``tests/m05/assignments_harness.py``).

* the wall on ``connection_assignments``: another tenant, a delegation, a job and a file link read
  nothing, and a run may set the two first-use columns and nothing else;
* concurrent first uses of one instance write one record and one audit entry;
* a lost database during a check releases nothing, at M5 and through M3;
* **nothing changes for an unrestricted connection**: no statement touches
  ``connection_assignments`` and M1's run scope is never asked, whatever a run reads;
* ``ConnectionInfo`` of an unrestricted connection is byte for byte what it was;
* the public view's two new fields;
* the lists: every line of the suite name deselected against oaf-kernel#334 that M1 can hold.
"""

import asyncio
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.db import scope_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m05_assignments import agent, workflow
from pydantic import SecretStr
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError

from oaf_api.m05_tools.types import CreateConnectionRequest
from tests.dbsupport import Install
from tests.m05.assignments_harness import RealAssignmentsHarness, RealM03AssignmentsHarness

NAME = "Planted key"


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


@pytest.fixture
async def v(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealM03AssignmentsHarness]:
    built = RealM03AssignmentsHarness(install, fresh_db, tmp_path / "keys", tmp_path / "files")
    await built.start()
    try:
        yield built
    finally:
        await built.close()


async def _code(call: Any) -> str | None:
    try:
        await call
    except ApiError as exc:
        return exc.code
    return None


async def _as(h: RealAssignmentsHarness, ctx: TenantContext, statement: str, **params: Any) -> Any:
    """``statement`` as the API login under ``ctx``'s credential: the wall alone decides."""
    async with scope_transaction(h.engine, ctx.credential_hash, ctx.tenant_id) as (conn, _kind):
        result = await conn.execute(text(statement), params)
        return result.fetchall() if result.returns_rows else result.rowcount


@contextmanager
def _statements(h: RealAssignmentsHarness) -> Iterator[list[str]]:
    """Every statement the API login sends while the block runs."""
    seen: list[str] = []

    def record(_conn: Any, _cursor: Any, statement: str, *_: Any) -> None:
        seen.append(statement)

    sync = h.engine.sync_engine
    event.listen(sync, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(sync, "before_cursor_execute", record)


# --- the wall ---------------------------------------------------------------------------------


async def test_the_wall_admits_only_the_tenants_own_session_api_key_and_run(
    h: RealAssignmentsHarness,
) -> None:
    owner = await h.context("t1", "session", "builder")
    conn = await h.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    target = agent()
    await h.assign("t1", conn, target)
    count = "SELECT count(*) FROM m05_tools.connection_assignments"
    # The controls: the tenant's own session, key and run see the row.
    for ctx in (
        owner,
        await h.context("t1", "api_key", "builder"),
        await h.run_of("t1", f"agent:{target.target_id}:1", [conn]),
    ):
        assert (await _as(h, ctx, count))[0][0] == 1, ctx.credential
    # Another tenant's admin, a delegation, a job and a file link see nothing.
    refused = [
        await h.context("t2", "session", "admin"),
        await h.context("t1", "delegation", "admin"),
        await h.context("t1", "job"),
        await h.context("t1", "file_link"),
    ]
    for ctx in refused:
        assert (await _as(h, ctx, count))[0][0] == 0, (ctx.tenant_id, ctx.credential)


async def test_a_run_sets_the_two_first_use_columns_and_only_a_session_inserts_or_deletes(
    h: RealAssignmentsHarness,
) -> None:
    owner = await h.context("t1", "session", "builder")
    conn = await h.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    target = agent()
    await h.assign("t1", conn, target)
    run = await h.run_of("t1", f"agent:{target.target_id}:1", [conn])
    written = await _as(
        h,
        run,
        "UPDATE m05_tools.connection_assignments SET first_used_run = :r, first_used_at = now()",
        r=run.actor.id,
    )
    assert written == 1  # the control: the two columns are writable
    for column, value in (
        ("target_id", "'agt_other'"),
        ("target_kind", "'workflow'"),
        ("assigned_by", "'usr_x'"),
        ("assigned_at", "now()"),
        ("connection_id", "connection_id"),
        ("id", "gen_random_uuid()"),
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            await _as(h, run, f"UPDATE m05_tools.connection_assignments SET {column} = {value}")
    # Release 2 (slice 1c): the login inserts and deletes, and the wall gives both to a session
    # alone. A key and a run are refused the insert by the wall and their delete finds no row; the
    # owner's session, the control, does both.
    insert = (
        "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
        "target_id, assigned_by) SELECT tenant_id, connection_id, 'agent', 'agt_x', 'usr_x' "
        "FROM m05_tools.connection_assignments WHERE target_id = :t"
    )
    delete = "DELETE FROM m05_tools.connection_assignments"
    key = await h.context("t1", "api_key", "admin")
    for ctx in (run, key):
        with pytest.raises(DBAPIError, match="row-level security"):
            await _as(h, ctx, insert, t=target.target_id)
        assert await _as(h, ctx, delete) == 0, ctx.credential
    assert await _as(h, owner, insert, t=target.target_id) == 1
    assert await _as(h, owner, delete) == 2


# --- first use ----------------------------------------------------------------------------------


async def test_concurrent_first_uses_write_one_record_and_one_audit_entry(
    h: RealAssignmentsHarness,
) -> None:
    owner = await h.context("t1", "session", "builder")
    conn = await h.create_connection(owner, "http_api_key", name=NAME, restricted=True)
    target = workflow()
    instance = await h.assign("t1", conn, target)
    runs = [await h.run_of("t1", f"workflow:{target.target_id}:{n}", [conn]) for n in range(6)]
    await asyncio.gather(*(h.service.record_first_use(r, conn, instance) for r in runs))
    used, first_run = await h.first_use("t1", conn, target)
    assert used == instance and first_run in {r.actor.id for r in runs}
    entries = [e for e in await h.audit("t1") if e.action == "connection.first_use"]
    assert len(entries) == 1
    assert entries[0].after == {"assignment_id": instance, "run": first_run}
    # Nothing secret in it: the planted value appears in no audit row of the tenant at all.
    assert all(h.secret_value not in row for _a, row in h.all_audit_rows(owner.tenant_id))


# --- a check that cannot be read ----------------------------------------------------------------


async def test_a_lost_database_during_the_check_releases_nothing_through_m3(
    v: RealM03AssignmentsHarness,
) -> None:
    for way in ("connection", "mcp"):
        target = agent()
        run, conn, named = await v.bound("t1", target, way, restricted=True)  # type: ignore[arg-type]
        await v.assign("t1", conn, target)
        reads = v.secret_reads()
        await v.fail_next_assignment_read()
        assert await _code(v.credential(run, way, named)) == "platform.unavailable"  # type: ignore[arg-type]
        assert v.secret_reads() == reads, way  # refused before the value was read
        assert (await v.first_use("t1", conn, target))[1] is None
        # The control: the same request with the database back releases it.
        assert await _code(v.credential(run, way, named)) is None  # type: ignore[arg-type]
        assert v.secret_reads() == reads + 1


async def test_a_run_scope_that_cannot_be_read_is_unavailable_never_an_answer(
    h: RealAssignmentsHarness,
) -> None:
    owner = await h.context("t1", "session", "builder")
    conn = await h.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    target = agent()
    await h.assign("t1", conn, target)
    run = await h.run_of("t1", f"agent:{target.target_id}:1", [conn])
    real = h.service._scopes

    class Lost:
        async def run_scope(self, ctx: TenantContext, run_id: str) -> Any:
            raise ConnectionResetError("planted")

    h.service._scopes = Lost()
    try:
        assert await _code(h.service.get_connection(run, conn)) == "platform.unavailable"
        assert await _code(h.service.route_specs(run, [conn])) == "platform.unavailable"
        h.service._scopes = None
        assert await _code(h.service.get_connection(run, conn)) == "platform.unavailable"
    finally:
        h.service._scopes = real
    assert await _code(h.service.get_connection(run, conn)) is None


# --- nothing changes for an unrestricted connection -----------------------------------------------


async def test_an_unrestricted_connection_makes_no_assignment_read_and_no_scope_read(
    v: RealM03AssignmentsHarness,
) -> None:
    """Every read a run makes of an unrestricted connection, and publish's check: not one
    statement names ``connection_assignments``, and M1's run scope is never asked by M5. The
    restricted control below shows the probe sees both when they happen."""
    asked: list[str] = []
    real = v.service._scopes

    class Counting:
        async def run_scope(self, ctx: TenantContext, run_id: str) -> Any:
            asked.append(run_id)
            return await real.run_scope(ctx, run_id)

    v.service._scopes = Counting()
    owner = await v.context("t1", "session", "builder")
    target = agent()
    for kind in ("http_api_key", "http_bearer"):
        conn = await v.create_connection(owner, kind, name="Free", restricted=False)
        server = await v.register_server(owner, conn)
        run = await v.run_of(
            "t1", f"agent:{target.target_id}:1", [conn], tool_ids=[f"{server}.lookup"]
        )
        with _statements(v) as seen:
            await v.service.get_connection(run, conn)
            await v.service.route_specs(run, [conn])
            await v.mcp_routes.route(run, server)
            await v.mcp_routes.secret_connection(run, server)
            await v.service.check_usable(owner, [conn], target)
            await v.service.check_usable(owner, [conn], None)
            await v.service.usable_kinds(owner, [conn])
        assert seen, "the probe saw nothing"
        assert not [s for s in seen if "connection_assignments" in s], kind
        assert asked == [], kind
    # The control: a restricted one is read, and the scope asked.
    restricted = await v.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    await v.assign("t1", restricted, target)
    run = await v.run_of("t1", f"agent:{target.target_id}:1", [restricted])
    with _statements(v) as seen:
        await v.service.get_connection(run, restricted)
    assert [s for s in seen if "connection_assignments" in s]
    assert asked == [run.actor.id]


async def test_an_unrestricted_connection_is_answered_byte_for_byte_as_before(
    h: RealAssignmentsHarness,
) -> None:
    """``ConnectionInfo`` carries no ``assignment_id`` key at all, so the JSON an older reader
    (``oaf-orchestrator`` on the previous kernel) parses is exactly the old one: the literal key
    set of the previous kernel's model."""
    owner = await h.context("t1", "session", "builder")
    conn = await h.create_connection(owner, "http_bearer", name="Free", restricted=False)
    run = await h.run_of("t1", f"agent:{new_id('agt')}:1", [conn])
    for info in (
        await h.connections.get_connection(run, conn),
        await h.service.get_connection(run, conn),
    ):
        assert set(info.model_dump(mode="json")) == {
            "connection_id",
            "name",
            "kind",
            "status",
            "repository",
            "secret_hosts",
            "enters_box",
            "secret_id",
        }
        assert '"assignment_id"' not in info.model_dump_json()


# --- the view -----------------------------------------------------------------------------------


async def test_the_view_says_restricted_and_who_may_assign(h: RealAssignmentsHarness) -> None:
    owner = await h.context("t1", "session", "builder")
    admin = await h.context("t1", "session", "admin")
    reader = await h.context("t1", "session", "builder")
    key = await h.context("t1", "api_key", "admin")
    free = await h.create_connection(owner, "http_bearer", name="Free", restricted=False)
    conn = await h.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    await h.let_read_connection(conn, reader)
    await h.let_read_connection(free, reader)
    for who in (owner, admin, reader, key):
        seen = await h.service.get(who, free)
        assert (seen.assignment_required, seen.may_assign) == (False, False)
    expected = {owner: True, admin: True, reader: False, key: False}
    for who, may in expected.items():
        seen = await h.service.get(who, conn)
        assert (seen.assignment_required, seen.may_assign) == (True, may), who.credential
        listed = await h.service.list_connections(who, None, None, _params())
        mine = [c for c in listed.items if c.id == conn]
        assert [(c.assignment_required, c.may_assign) for c in mine] == [(True, may)]


def _params(cursor: str | None = None) -> Any:
    from oaf_kernel.pagination import PageParams

    return PageParams(limit=50, cursor=cursor)


# --- the lists ----------------------------------------------------------------------------------


async def test_assignments_are_listed_for_who_may_read_the_connection(
    h: RealAssignmentsHarness,
) -> None:
    """``test_a_connections_assignments_are_listed_only_for_who_may_read_it`` (oaf-kernel#334),
    every line but giving an API key a share of ``connection.read``, which M1 cannot hold: the key
    is refused before and after, as M1 decides."""
    owner = await h.context("t1", "session", "builder")
    admin = await h.context("t1", "session", "admin")
    conn = await h.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    target = agent()
    stranger = await h.context("t1", "session", "builder")
    key = await h.context("t1", "api_key", "builder")
    far = await h.context("t2", "session", "admin")
    await h.add_target("t1", target, editors=[owner, admin, stranger, key])
    instance = await h.assign("t1", conn, target)
    assert instance.startswith("asg_")
    for outsider in (stranger, key, far):
        hidden = await _refusal(h.list_connection_assignments(outsider, conn))
        absent = await _refusal(h.list_connection_assignments(outsider, new_id("conn")))
        assert hidden == absent == ("connection.not_found", 404, {})
    for reader in (owner, admin):
        rows = await h.list_connection_assignments(reader, conn)
        assert rows == [("agent", target.target_id, "usr_planted")]
    await h.allow_use(conn, stranger)
    assert await _code(h.list_connection_assignments(stranger, conn)) == "connection.not_found"
    await h.let_read_connection(conn, stranger)
    assert len(await h.list_connection_assignments(stranger, conn)) == 1
    assert await _code(h.list_connection_assignments(key, conn)) == "connection.not_found"
    free = await h.create_connection(owner, "http_bearer", name="F", restricted=False)
    assert await h.list_connection_assignments(owner, free) == []
    assert await _code(h.list_connection_assignments(stranger, free)) == "connection.not_found"


async def _refusal(call: Any) -> tuple[str, int, dict[str, Any]] | None:
    try:
        await call
    except ApiError as exc:
        return exc.code, exc.status, dict(exc.details)
    return None


async def test_the_lists_page_without_skipping_or_repeating(h: RealAssignmentsHarness) -> None:
    owner = await h.context("t1", "session", "admin")
    conn = await h.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    targets = [agent() for _ in range(5)]
    for t in targets:
        await h.assign("t1", conn, t)
    # ``list_connection_assignments`` pages by two (the harness): every row once.
    rows = await h.list_connection_assignments(owner, conn)
    assert sorted(tid for _k, tid, _b in rows) == sorted(t.target_id for t in targets)
    one = targets[0]
    await h.add_target("t1", one, editors=[owner])
    made = [conn]
    for n in range(4):
        other = await h.create_connection(owner, "http_bearer", name=f"c{n}", restricted=n % 2 == 0)
        made.append(other)
        await h.name_connection("t1", one, other)
    listed = await h.list_target_connections(owner, one)
    assert sorted(c for c, _a, _r in listed) == sorted(made)
    assert len(listed) == len(set(listed))
    assert {(c, a) for c, a, _r in listed} == {(c, c == conn) for c in made}


async def test_a_target_name_that_is_no_connection_names_nothing(
    h: RealAssignmentsHarness,
) -> None:
    owner = await h.context("t1", "session", "builder")
    target = workflow()
    await h.add_target("t1", target, editors=[owner])
    await h.name_connection("t1", target, "not-a-connection-id")
    await h.name_connection("t1", target, new_id("conn"))
    assert await h.list_target_connections(owner, target) == []


async def test_list_target_connections_without_a_target_reader_is_unavailable(
    h: RealAssignmentsHarness,
) -> None:
    owner = await h.context("t1", "session", "builder")
    h.service._targets = None
    target = AssignmentTarget(target_kind="agent", target_id=new_id("agt"))
    assert await _code(h.list_target_connections(owner, target)) == "platform.unavailable"


async def test_an_assignment_row_of_an_unrestricted_connection_confirms_nothing(
    h: RealAssignmentsHarness,
) -> None:
    """A row naming an unrestricted connection (none can exist through M5; planted here) is no
    instance: ``record_first_use`` refuses it and writes nothing, and reads stay unrestricted."""
    owner = await h.context("t1", "session", "builder")
    free = await h.create_connection(owner, "http_bearer", name="Free", restricted=False)
    target = agent()
    instance = await h.assign("t1", free, target)
    run = await h.run_of("t1", f"agent:{target.target_id}:1", [free])
    assert await _code(h.service.record_first_use(run, free, instance)) == "connection.not_assigned"
    assert await h.first_use("t1", free, target) == (instance, None)
    assert (await h.service.get_connection(run, free)).assignment_id is None


async def test_every_restricted_connection_of_a_list_is_checked_not_only_the_first(
    h: RealAssignmentsHarness,
) -> None:
    """Two restricted connections bound to one run, the first assigned: the second still refuses
    the whole list, in either order, and ``check_usable`` likewise."""
    owner = await h.context("t1", "session", "builder")
    first = await h.create_connection(owner, "http_bearer", name=NAME, restricted=True)
    second = await h.create_connection(owner, "http_api_key", name="Second", restricted=True)
    target = agent()
    await h.assign("t1", first, target)
    run = await h.run_of("t1", f"agent:{target.target_id}:1", [first, second])
    for order in ([first, second], [second, first]):
        refused = await _refusal(h.service.route_specs(run, order))
        assert refused == (
            "connection.not_assigned",
            403,
            {
                "connection_id": second,
                "connection_name": "Second",
                "target_kind": "agent",
                "target_id": target.target_id,
            },
        )
        assert await _code(h.service.check_usable(owner, order, target)) == (
            "connection.not_assigned"
        )
    await h.assign("t1", second, target)
    assert {s.connection_id for s in await h.service.route_specs(run, [first, second])} == {
        first,
        second,
    }


async def test_a_secret_replaced_while_it_is_read_is_not_released(
    v: RealM03AssignmentsHarness,
) -> None:
    """``replaceConnectionSecret`` committed after the vault read the old value and before M5 is
    asked again: the second answer names another secret, so the old value is dropped
    (``vault.not_bound_to_run``), restricted or not. The next request releases the new one."""
    from oaf_api.m05_tools.types import ConnectionSecret, ReplaceConnectionSecretRequest

    for restricted in (False, True):
        owner = await v.context("t1", "session", "builder")
        target = agent()
        conn = await v.create_connection(owner, "http_api_key", name=NAME, restricted=restricted)
        if restricted:
            await v.assign("t1", conn, target)
        run = await v.run_of("t1", f"agent:{target.target_id}:1", [conn])
        replaced: list[str] = []

        async def replace(
            conn: str = conn, owner: TenantContext = owner, replaced: list[str] = replaced
        ) -> None:
            body = ReplaceConnectionSecretRequest(
                secret=ConnectionSecret(api_key=SecretStr("planted-replacement-0123456789"))
            )
            await v.service.replace_secret(owner, conn, body)
            replaced.append(conn)

        v.between_read_and_second_check(replace)
        reads = v.secret_reads()
        assert await _code(v.credential(run, "connection", conn)) == "vault.not_bound_to_run"
        v.between_read_and_second_check(None)
        assert replaced == [conn], restricted  # the replacement really fell inside the request
        assert v.secret_reads() == reads + 1, restricted  # and after the old value was read
        if restricted:
            assert (await v.first_use("t1", conn, target))[1] is None  # nothing recorded
        released = await v.vault.credential_for_broker(run, conn)
        assert released.fields["api_key"].get_secret_value() == "planted-replacement-0123456789"


# --- release 2 (slice 1c) -----------------------------------------------------------------------

#: The fields of ``connection.create``'s audit ``after`` before this release, written out: every
#: field of the view except the caller's two (``_VIEW_ONLY``).
CREATE_AUDIT_FIELDS = {
    "allows_imported_operations",
    "created_at",
    "created_by",
    "enters_box",
    "id",
    "kind",
    "last_tested_at",
    "last_used_at",
    "limits",
    "name",
    "secret_hosts",
    "settings",
    "status",
}


def _write_h(install: Install, fresh_db: str, tmp_path: Path) -> Any:
    from tests.m05.assignments_harness import RealAssignmentWritesHarness

    return RealAssignmentWritesHarness(install, fresh_db, tmp_path / "keys", tmp_path / "files")


@contextmanager
def _m1_statements(h: Any) -> Iterator[list[tuple[str, Any]]]:
    """Every action M1's ``authorize`` is asked while the block runs, with its target."""
    asked: list[tuple[str, Any]] = []
    real = h.m01.authorizer.authorize

    async def authorize(ctx: Any, action: str, target: Any = None) -> Any:
        asked.append((action, target))
        return await real(ctx, action, target)

    h.m01.authorizer.authorize = authorize
    try:
        yield asked
    finally:
        h.m01.authorizer.authorize = real


def TargetRefFor(connection_id: str) -> TargetRef:  # noqa: N802 - reads as the type it builds
    return TargetRef(kind="connection", id=connection_id)


@pytest.fixture
async def w(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[Any]:
    built = _write_h(install, fresh_db, tmp_path)
    await built.start()
    try:
        yield built
    finally:
        await built.close()


async def test_an_unrestricted_kind_is_created_answered_and_recorded_as_before(w: Any) -> None:
    """Every kind but the two keys: created unrestricted, answered as ``getConnection`` answers it
    with ``may_assign`` false, audited and announced with the fields it always had, and no
    statement of the create touches ``connection_assignments`` or asks M1 for a run scope. A key
    kind made in the same way is the control: restricted, and the creator may assign it."""
    admin = await w.context("t1", "session", "admin")
    for kind in ("imap_smtp", "gmail", "github_token", "http_basic"):
        if kind == "github_token":
            body = CreateConnectionRequest.model_validate(
                {
                    "name": "Repo",
                    "kind": kind,
                    "secret": {"token": "ghp_planted0123456789abcdef"},
                    "settings": {"repository": "acme/site"},
                }
            )
        elif kind == "http_basic":
            body = CreateConnectionRequest.model_validate(
                {
                    "name": "Basic",
                    "kind": kind,
                    "secret": {"username": "u", "password": "p-planted-0123456789"},
                    "settings": {"base_url": "https://basic.assign.example"},
                }
            )
        else:
            body = w._request(kind, "Free", ())
        with _statements(w) as seen, _m1_statements(w) as m1_seen:
            made = await w.service.create(admin, body)
        # The sentinel: the capture saw the create's own insert, so its silence below is a reading.
        assert [s for s in seen if "INSERT INTO m05_tools.connections" in s], kind
        assert not [s for s in seen if "connection_assignments" in s or "run_scopes" in s], kind
        # And no question about assigning reached M1 after the row was written: the answer for an
        # unrestricted connection is the stored view. The capture saw the create's own question.
        assert [a for a, _ in m1_seen if a == "connection.manage"], kind
        assert not [a for a, _ in m1_seen if a == "connection.hosts"], kind
        assert made == await w.service.get(admin, made.id), kind
        assert (made.assignment_required, made.may_assign) == (False, False), kind
        assert not await w.is_restricted("t1", made.id), kind
        entry = next(
            e
            for e in await w.audit("t1")
            if e.action == "connection.create" and e.target_id == made.id
        )
        assert set(entry.after or {}) == CREATE_AUDIT_FIELDS, kind
        created = [
            e
            for e in await w.events("t1", "tools.connection.created")
            if e["connection_id"] == made.id
        ]
        assert created == [{"connection_id": made.id, "kind": kind, "name": body.name}], kind
    control = await w.service.create(admin, w._request("http_bearer", "Key", ()))
    assert (control.assignment_required, control.may_assign) == (True, True)


async def test_the_create_answer_is_the_callers_view(w: Any) -> None:
    """#698's follow-up: the creator, signed in, reads ``may_assign`` true in the answer to the
    create itself; a key creates the same kind and reads false, as it does after."""
    builder = await w.context("t1", "session", "builder")
    admin = await w.context("t1", "session", "admin")
    key = await _key(w, admin, "builder")
    mine = await w.service.create(builder, w._request("http_api_key", "Mine", ()))
    assert (mine.assignment_required, mine.may_assign) == (True, True)
    theirs = await w.service.create(key, w._request("http_api_key", "Key's", ()))
    assert (theirs.assignment_required, theirs.may_assign) == (True, False)
    assert theirs.created_by == key.actor.id != admin.actor.id


async def _key(w: Any, minter: TenantContext, role: str) -> TenantContext:
    """An API key of ``role`` minted by ``minter`` (only a session's admin mints one)."""
    _, value = await w.m01.create_api_key(minter, role, w.m01.now() + timedelta(days=1))
    return await w.m01.resolve_bearer(value)


async def test_a_key_made_connection_is_assigned_by_an_admin_only(w: Any) -> None:
    """Owner decision, 2 Dec 2026: the key is the creator and may not assign, so no person is the
    creator: a builder who may read, use and set the hosts of it by a share still may not assign
    or remove it, and reads ``may_assign`` false; an admin may, and reads true."""
    minter = await w.context("t1", "session", "admin")
    key = await _key(w, minter, "builder")
    conn = await w.create_as_released(key, "http_bearer")
    target = agent()
    person = await w.context("t1", "session", "builder")
    await w.add_target("t1", target, editors=[person])
    assert await _code(w.assign_connection(person, conn, target)) == "connection.not_found"
    await w.m01.share(
        TargetRefFor(conn),
        person.actor.id,
        ["connection.read", "connection.use", "connection.hosts"],
    )
    for call in (w.assign_connection, w.unassign_connection):
        assert await _code(call(person, conn, target)) == "connection.assign_forbidden"
    assert (await w.service.get(person, conn)).may_assign is False
    admin = await w.context("t1", "session", "admin")
    await w.add_target("t1", target, editors=[admin])
    assert (await w.service.get(admin, conn)).may_assign is True
    assert await w.assign_connection(admin, conn, target) == (target.target_id, admin.actor.id)
    assert await w.assigned("t1", conn) == {target}
    await w.unassign_connection(admin, conn, target)
    assert await w.assigned("t1", conn) == set()


async def test_assign_to_stores_nothing_when_a_target_is_refused(w: Any) -> None:
    """``assign_to`` is checked before the secret is stored: a refused target leaves no row, no
    secret and no M1 creator record, and a good list writes every assignment with the row."""
    person = await w.context("t1", "session", "builder")
    mine, other = agent(), workflow()
    await w.add_target("t1", mine, editors=[person])
    await w.let_read_target("t1", other, person)  # read, not edit
    creators = "SELECT count(*) FROM m01_identity.resources WHERE kind = 'connection'"
    before = (
        await w.connection_ids("t1"),
        await w.secret_count("t1"),
        w.su.execute(creators).fetchone(),
    )
    refused = await _code(w.create_as_released(person, "http_bearer", assign_to=[mine, other]))
    assert refused == "connection.assign_forbidden"
    after = (
        await w.connection_ids("t1"),
        await w.secret_count("t1"),
        w.su.execute(creators).fetchone(),
    )
    assert after == before
    made = await w.create_as_released(person, "http_bearer", assign_to=[mine])
    # The count moves when a create succeeds: the equality above is a reading, not a constant.
    assert w.su.execute(creators).fetchone()[0] == before[2][0] + 1  # type: ignore[index]
    assert await w.assigned("t1", made) == {mine}
    assert await w.secret_count("t1") == before[1] + 1


async def test_an_api_key_sending_assign_to_at_all_is_refused(w: Any) -> None:
    """``assign_to`` is a signed-in person's: from a key it is refused on the kind even when empty,
    and the same body without it is created (the control)."""
    admin = await w.context("t1", "session", "admin")
    key = await _key(w, admin, "admin")
    body = w._request("http_bearer", "Key's", ())
    empty = body.model_copy(update={"assign_to": []})
    before = await w.connection_ids("t1")
    assert await _code(w.service.create(key, empty)) == "auth.credential_kind_not_accepted"
    assert await w.connection_ids("t1") == before
    made = await w.service.create(key, body)
    assert made.id in await w.connection_ids("t1")
    # A session may send it empty: created, assigned to nothing.
    mine = await w.service.create(
        admin, w._request("http_bearer", "Mine", ()).model_copy(update={"assign_to": []})
    )
    assert await w.assigned("t1", mine.id) == set()


async def test_assign_to_counts_as_sent_whenever_the_field_is_there(w: Any) -> None:
    """Presence of the field decides, never its truthiness. From a key, ``"assign_to": null`` and
    ``[]`` are refused on the kind; on an unrestricted kind, a session's ``null`` or ``[]`` is
    ``connection.not_restricted``. The same bodies without the field are created (the controls)."""
    admin = await w.context("t1", "session", "admin")
    key = await _key(w, admin, "admin")

    def body(kind: str, **extra: Any) -> CreateConnectionRequest:
        raw = w._request(kind, f"Sent {kind}", ()).model_dump(mode="python", exclude_none=True)
        for field in ("secret",):
            if field in raw:
                raw[field] = {k: v.get_secret_value() for k, v in raw[field].items()}
        return CreateConnectionRequest.model_validate({**raw, **extra})

    before = await w.connection_ids("t1")
    for sent in ({"assign_to": None}, {"assign_to": []}):
        refused = await _code(w.service.create(key, body("http_bearer", **sent)))
        assert refused == "auth.credential_kind_not_accepted", sent
        for kind in ("imap_smtp", "github_token"):
            extra = {"settings": {"repository": "acme/site"}} if kind == "github_token" else {}
            made = body(kind, **sent, **extra) if kind != "github_token" else None
            if made is None:
                made = CreateConnectionRequest.model_validate(
                    {
                        "name": "Repo",
                        "kind": kind,
                        "secret": {"token": "ghp_planted0123456789abcdef"},
                        "settings": {"repository": "acme/site"},
                        **sent,
                    }
                )
            assert await _code(w.service.create(admin, made)) == "connection.not_restricted", (
                kind,
                sent,
            )
    assert await w.connection_ids("t1") == before
    # The controls: no field, created.
    assert (await w.service.create(key, body("http_bearer"))).assignment_required is True
    assert (await w.service.create(admin, body("imap_smtp"))).assignment_required is False


async def test_an_assign_that_meets_a_concurrent_removal_answers_consistently(w: Any) -> None:
    """Review round 2 (coordinator): an idempotent assign of a pair that exists, with a removal of
    that pair committed by another transaction right after the assign's write, must not answer a
    500. The removal is placed exactly there: after the assign's ``INSERT`` statement has run and
    before its transaction commits. The assign's write holds the row, so the removal waits (it is
    ordered after the assign) and the assign answers the instance that exists; the removal then
    removes it, and audits it once."""
    person = await w.context("t1", "session", "builder")
    conn = await w.create_as_released(person, "http_bearer")
    target = agent()
    await w.add_target("t1", target, editors=[person])
    await w.assign_connection(person, conn, target)
    kept = (await w.first_use("t1", conn, target))[0]
    blocked: list[bool] = []

    def removal(_c: Any, _cur: Any, statement: str, *_: Any) -> None:
        if blocked or not statement.startswith("INSERT INTO m05_tools.connection_assignments"):
            return
        try:
            with w.su.transaction():
                w.su.execute("SET LOCAL lock_timeout = '300ms'")
                w.su.execute(
                    "DELETE FROM m05_tools.connection_assignments WHERE id = %s",
                    (to_uuid(kept, "asg"),),
                )
            blocked.append(False)
        except Exception as exc:  # noqa: BLE001 - the lock timeout is the answer
            assert "lock timeout" in str(exc), exc
            blocked.append(True)

    sync = w.engine.sync_engine
    event.listen(sync, "after_cursor_execute", removal)
    try:
        answer = await w.assign_connection(person, conn, target)
    finally:
        event.remove(sync, "after_cursor_execute", removal)
    assert blocked == [True]  # the removal waited behind the assign's write
    assert answer == (target.target_id, person.actor.id)
    assert (await w.first_use("t1", conn, target))[0] == kept
    # The removal, now: it goes, once.
    await w.unassign_connection(person, conn, target)
    assert await w.assigned("t1", conn) == set()
    unassigns = [e for e in await w.audit("t1") if e.action == "connection.unassign"]
    assert len(unassigns) == 1
