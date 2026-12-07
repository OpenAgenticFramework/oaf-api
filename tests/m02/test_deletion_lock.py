# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The deleted-tenant lock: a self-deletion and a sign-up key, raced (ruled 2026-11-01).

M3's A107 refuses a deleted tenant and then inserts its first key. Without a lock the residual
recorded on oaf-api#116 is reachable: the deletion runs A62, the key's statements see the tenant
still active and insert, the deletion's key destruction cannot see that uncommitted row, and both
commit -- a deleted tenant with a key. ``m02_tenancy/0013`` and ``m03_vault/0008`` make both
transactions take ``pg_advisory_xact_lock(7, hashtext(tenant))``.

**These tests race two real transactions** on two logins, and decide the interleaving by waiting
on what the database reports -- a backend waiting for an advisory lock -- rather than by sleeping.
The ruling asked for exactly that: a test that asserts a lock is taken would pass over a lock taken
on the wrong key, or by one side only.

**And the control runs the same race against 0004's A107**, the body without the lock, and shows
the residual: the key survives the deletion. Without that, "no key after the deletion" could mean
the lock works or that this test never produced the race.
"""

import asyncio
import contextvars
import importlib
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from oaf_kernel.db import maintenance_transaction, scoped_transaction
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m03_vault.errors import raised_code
from tests.m02.harness import RealM02Harness

LOCK_CLASS = 7
BOUND_S = 30.0


async def _until(condition: Callable[[], Awaitable[bool]], what: str) -> None:
    """Poll ``condition`` until it holds, for at most ``BOUND_S``; a timeout is a failure."""
    for _ in range(int(BOUND_S / 0.05)):
        if await condition():
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"{what} did not happen within {BOUND_S}s")


# A107's two calls, naming only the three columns every revision of it answers: the control
# below plants ``0004``'s body back, which has no ``created_by`` (oaf-api#242 added it).
_CREATE_SQL = text(
    "SELECT outcome, target_tenant, active_master_key "
    "FROM m03_vault.create_signup_tenant_key(:row, :wrapped, :master_key)"
)


def _waiting_on_the_lock(harness: RealM02Harness) -> Callable[[], Awaitable[bool]]:
    async def check() -> bool:
        row = harness.su.execute(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
            "AND classid = %s AND objsubid = 2",
            (LOCK_CLASS,),
        ).fetchone()
        return bool(row and row[0])

    return check


def _detached(coro: Awaitable[Any]) -> asyncio.Task[Any]:
    """A task with an empty context: no credential bound by the transaction that started it."""
    return asyncio.get_running_loop().create_task(coro, context=contextvars.Context())  # type: ignore[arg-type]


def _plant_a107_from(harness: RealM02Harness, revision: str) -> None:
    """Put back the A107 body of an earlier revision, as the cluster administrator."""
    module = importlib.import_module(f"oaf_api.m03_vault.migrations.versions.{revision}")
    (body,) = [d for d in module.DEFINERS if "m03_vault.create_signup_tenant_key" in d]
    # Dropped and created again rather than replaced: oaf-api#242 added a result column, and a
    # function's result type cannot change in place. Owner and grant are put back as the
    # migrations leave them, so only the body differs.
    signature = "m03_vault.create_signup_tenant_key(uuid, bytea, text)"
    harness.su.execute(f"DROP FUNCTION {signature}")
    harness.su.execute(body)
    harness.su.execute(f"ALTER FUNCTION {signature} OWNER TO oaf_vault_lifecycle")
    harness.su.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")
    harness.su.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO oaf_vault_service")


async def _signed_up(harness: RealM02Harness) -> tuple[str, uuid.UUID, Any]:
    """A tenant signed up through oaf-auth: its sign-up row pending, no key yet."""
    user = await harness.user()
    signup = await harness.tenancy.create_personal_tenant("Ana", "en", user)
    owner = await harness.session(user, signup.id)
    assert await harness.key_versions(signup.id) == []
    return signup.id, uuid.UUID(signup.lifecycle_id), owner


async def _key_creation(
    harness: RealM02Harness,
    row: uuid.UUID,
    *,
    after_first: asyncio.Event | None = None,
    go: asyncio.Event | None = None,
    inserted: asyncio.Event | None = None,
    release: asyncio.Event | None = None,
) -> str:
    """M3's ``create_tenant_key_for_signup``, step by step, on ``oaf_vault_service``.

    The same two A107 calls in one transaction, with places to stop between them and before the
    commit, so a test can decide which transaction holds what when. Answers the outcome, or the
    M03 code A107 refused with.
    """
    try:
        async with maintenance_transaction(harness.m03.service) as conn:
            first = (
                await conn.execute(_CREATE_SQL, {"row": row, "wrapped": None, "master_key": None})
            ).one()
            if after_first is not None:
                after_first.set()
            if go is not None:
                await go.wait()
            wrapped = harness.m03.keys._wrap_new(first.target_tenant, first.active_master_key)  # noqa: SLF001
            second = (
                await conn.execute(
                    _CREATE_SQL,
                    {"row": row, "wrapped": wrapped, "master_key": first.active_master_key},
                )
            ).one()
            if inserted is not None:
                inserted.set()
            if release is not None:
                await release.wait()
    except DBAPIError as exc:
        code = raised_code(exc)
        if code is None:
            raise
        return code
    return str(second.outcome)


async def _deletion_first(harness: RealM02Harness) -> tuple[str, str]:
    """A62 runs and holds its transaction open; the key is attempted; then the deletion destroys
    the keys it can see and commits, and only then may the key's transaction commit.

    That last ordering is the residual's: the key commits *after* the deletion's destruction, so
    nothing in the deletion could have seen it. Answers (the key's outcome, the tenant).
    """
    tenant, row, owner = await _signed_up(harness)
    inserted, release = asyncio.Event(), asyncio.Event()
    async with scoped_transaction(harness.engine, owner) as conn:
        await conn.execute(text("SELECT * FROM m02_tenancy.delete_current_tenant('Ana')"))
        key = _detached(_key_creation(harness, row, inserted=inserted, release=release))
        waiting = _waiting_on_the_lock(harness)

        async def blocked_or_inserted() -> bool:
            return inserted.is_set() or await waiting()

        await _until(blocked_or_inserted, "the key creation blocking or inserting")
        async with harness.m03.real.joined(conn):
            await harness.m03.real.destroy_tenant_keys(owner)
    release.set()
    return await asyncio.wait_for(key, BOUND_S), tenant


async def test_a_key_attempted_during_a_deletion_waits_for_it_and_is_refused(
    harness: RealM02Harness,
) -> None:
    outcome, tenant = await _deletion_first(harness)
    assert outcome == "vault.tenant_deleted"
    assert await harness.key_versions(tenant) == []
    assert (await harness.tenancy.get_tenant_state(await harness.context(tenant, "job"))).state == (
        "deleted"
    )


async def test_control_without_the_lock_the_deleted_tenant_keeps_a_key(
    harness: RealM02Harness,
) -> None:
    """The same race against ``0004_signup_keys``'s A107: the residual, reproduced."""
    _plant_a107_from(harness, "0004_signup_keys")
    outcome, tenant = await _deletion_first(harness)
    assert outcome == "created"
    assert await harness.key_versions(tenant) == [1], "no race happened: this proves nothing"


async def test_a_deletion_during_a_key_waits_for_it_and_destroys_the_key(
    harness: RealM02Harness,
) -> None:
    """The other order, through the real service: the key holds the lock, the whole deletion
    waits, and once the key commits the deletion's own destruction removes it. Both finish: the
    two transactions never wait on each other."""
    tenant, row, owner = await _signed_up(harness)
    after_first, go = asyncio.Event(), asyncio.Event()
    key = _detached(_key_creation(harness, row, after_first=after_first, go=go))
    await asyncio.wait_for(after_first.wait(), BOUND_S)
    deletion = _detached(harness.tenancy.delete_current_tenant(owner, "Ana"))
    await _until(_waiting_on_the_lock(harness), "the deletion waiting for the key's lock")
    assert not deletion.done()
    go.set()
    assert await asyncio.wait_for(key, BOUND_S) == "created"
    state = await asyncio.wait_for(deletion, BOUND_S)
    assert state.state == "deleted"
    assert await harness.key_versions(tenant) == []


async def test_both_sides_take_the_same_lock_key(harness: RealM02Harness) -> None:
    """The lock is the tenant's, on both sides: a deletion of **another** tenant does not hold a
    key creation up. Without this a lock taken on a constant would pass every test above."""
    _, row, _ = await _signed_up(harness)
    other = await harness.seed_tenant("Other")
    other_owner = await harness.member(other, "owner")
    async with scoped_transaction(harness.engine, other_owner) as conn:
        await conn.execute(text("SELECT * FROM m02_tenancy.delete_current_tenant('Other')"))
        outcome = await asyncio.wait_for(_detached(_key_creation(harness, row)), BOUND_S)
    assert outcome == "created"
