# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A106, A107 and A108 (contract M03 *Sign-up's key*; rulings T11-T17).

Most of this ticket's invariants are asserted by the contract suite, which oaf-api#116 turned on in
``tests/contract/test_m03_real.py``. Two of its names could not be turned on, because each reads an
operation this repository has not built: ``start_master_rotation`` (oaf-api#119) and
``vault_health`` (oaf-api#118). Neither is stubbed here — a stub would make those names pass
against nothing.

What this file does instead is assert the half of each that belongs to the definers themselves:

* storage happens solely through a ``pending_key`` ``create`` row by ``signup``, and a key wrapped
  under a master key that is no longer active is refused. **Not** covered here: that the refusal
  still holds for the duration of a real rotation, which is oaf-api#119's name's own subject.
* a deleted tenant's job is cancelled, stays cancelled and is never retried. **Not** covered here:
  that ``vault_health`` leaves such a job out of its pending count, which is oaf-api#118's name's
  own subject.

Every refusal here is measured against a world where the same call has already succeeded once, so
"no key was stored" cannot pass merely because the table is empty.
"""

import asyncio
import uuid
from datetime import timedelta

import pytest
from oaf_kernel.db.scope import maintenance_transaction
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault.errors import vault_error
from oaf_api.m03_vault.key_worker import KeyWorker
from tests.m03.harness import RealVaultHarness

AN_HOUR = timedelta(hours=1)


async def _code(awaitable: object) -> str:
    """The M03 code a call was refused with; fails the test if it was not refused at all."""
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    raise AssertionError("the call was not refused")


async def test_signup_key_stored_only_via_its_pending_lifecycle_row(
    harness: RealVaultHarness,
) -> None:
    """A107 stores a key only for a ``pending_key`` ``create`` row by ``signup`` (T12) or, since
    oaf-api#242, by ``setup`` while it carries a key state. A ``setup`` row with none -- the shape a
    first workspace keyed in its own transaction has -- is refused like any non-sign-up row.

    The control runs first, so each refusal below is measured against a vault that has already
    stored a key through this very call.
    """
    good = await harness.sign_up()
    assert await harness.store_signup_key(good.lifecycle_id, wrapped_for=good.tenant_id) == (
        "created"
    )
    assert await harness.tenant_key_versions(good.tenant_id) == [1]
    assert await harness.tenant_key_opens(good.tenant_id) is True
    assert await harness.lifecycle_key_state(good.lifecycle_id) == "key_created"

    # A row of the wrong op, or by the wrong author, names no sign-up this definer may key.
    refused = await harness.sign_up()
    for op, by in (("create", "setup"), ("create", "publisher"), ("delete", "signup")):
        row = await harness.lifecycle_row(
            op=op,  # type: ignore[arg-type]
            target=refused.tenant_id if op == "delete" else "",
            by=by,
            current_transaction=False,
        )
        assert (
            await _code(harness.store_signup_key(row, wrapped_for=refused.tenant_id))
            == "vault.lifecycle_row_invalid"
        ), (op, by)
    # And a uuid naming no row at all.
    assert (
        await _code(harness.store_signup_key(str(uuid.uuid4()), wrapped_for=refused.tenant_id))
        == "vault.lifecycle_row_invalid"
    )
    assert await harness.tenant_key_versions(refused.tenant_id) == []
    assert await harness.lifecycle_key_state(refused.lifecycle_id) == "pending_key"

    # A key wrapped under a master key that is no longer the active one is refused, and the row
    # waits rather than being consumed. This drives A107's own guard, through the harness's
    # existing activation step; that the refusal also holds for the duration of a rotation is
    # oaf-api#119's name, still deselected, and is not claimed here.
    stale = await harness.active_master_key()
    await harness.activate_new_master_key()
    assert (
        await _code(
            harness.store_signup_key(
                refused.lifecycle_id, wrapped_for=refused.tenant_id, master_key_id=stale
            )
        )
        == "vault.rotation_in_progress"
    )
    assert await harness.tenant_key_versions(refused.tenant_id) == []
    assert await harness.lifecycle_key_state(refused.lifecycle_id) == "pending_key"
    # Control: under the key that is now active, the same row stores and opens.
    assert await harness.store_signup_key(refused.lifecycle_id, wrapped_for=refused.tenant_id) == (
        "created"
    )
    assert await harness.tenant_key_opens(refused.tenant_id) is True


async def test_second_use_of_a_stored_row_answers_already_created(
    harness: RealVaultHarness,
) -> None:
    """Single use, idempotently (T16): the row is consumed once and says so afterwards, never with
    a unique-key error."""
    signup = await harness.sign_up()
    assert await harness.store_signup_key(signup.lifecycle_id, wrapped_for=signup.tenant_id) == (
        "created"
    )
    for _ in range(2):
        assert await harness.store_signup_key(
            signup.lifecycle_id, wrapped_for=signup.tenant_id
        ) == ("already_created")
    assert await harness.tenant_key_versions(signup.tenant_id) == [1]


async def test_a_consumed_row_is_not_re_keyed_after_its_keys_are_destroyed(
    harness: RealVaultHarness,
) -> None:
    """Single use is a property of the row, not only of the key table (T16).

    A tenant that was keyed and later had its key versions destroyed, while staying live, has a
    ``key_created`` row and no key. A late retry of its job must still answer ``already_created``:
    the row was consumed, and re-keying it would hand a live tenant a key its old secrets cannot be
    read with. The row's own state is what says so, which is why A107 checks it as well as the key
    table.
    """
    signup = await harness.sign_up()
    assert await harness.store_signup_key(signup.lifecycle_id, wrapped_for=signup.tenant_id) == (
        "created"
    )
    ctx = await harness.context(signup.tenant_id, "session", "owner")
    await harness.vault.destroy_tenant_keys(ctx)
    assert await harness.tenant_key_versions(signup.tenant_id) == []
    assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"

    assert await harness.store_signup_key(signup.lifecycle_id, wrapped_for=signup.tenant_id) == (
        "already_created"
    )
    assert await harness.keys.create_tenant_key_for_signup(signup.lifecycle_id) == (
        "already_created"
    )
    assert await harness.tenant_key_versions(signup.tenant_id) == []


async def test_a_deleted_tenants_job_is_cancelled_and_never_retried(
    harness: RealVaultHarness,
) -> None:
    """``vault.tenant_deleted`` is terminal (T17).

    The live tenant beside it is the control: the same runs that refuse to touch the cancelled job
    must still key the other one, so "the job was not retried" cannot pass for a worker that does
    nothing at all.
    """
    gone, live = await harness.sign_up(), await harness.sign_up()
    await harness.delete_tenant(gone.tenant_id)

    # Selected by identity, never by position: the deleted tenant's job is never leased.
    assert await harness.dequeue_key_job() == (live.lifecycle_id, live.tenant_id)
    assert await harness.dequeue_key_job() is None
    assert await harness.key_job_states(gone.lifecycle_id) == ["cancelled"]

    # The fast path is refused for it too, and its row is left alone.
    assert (
        await _code(harness.keys.create_tenant_key_for_signup(gone.lifecycle_id))
        == "vault.tenant_deleted"
    )
    assert await harness.lifecycle_key_state(gone.lifecycle_id) == "pending_key"

    # Terminal: further runs neither retry it nor create anything, however often they are driven.
    for _ in range(2):
        assert await harness.run_key_worker() == 0
        assert await harness.key_job_states(gone.lifecycle_id) == ["cancelled"]
        assert await harness.tenant_key_versions(gone.tenant_id) == []

    # Control: the live tenant's leased job still finishes once its lease lapses.
    await harness.advance(AN_HOUR)
    assert await harness.run_key_worker() == 1
    assert await harness.tenant_key_versions(live.tenant_id) == [1]
    assert await harness.tenant_key_opens(live.tenant_id) is True


async def test_a_leased_job_is_held_until_its_lease_lapses_and_is_then_retaken(
    harness: RealVaultHarness,
) -> None:
    """A108 leases ``FOR UPDATE SKIP LOCKED``, and a lapsed lease is retaken, so a worker that dies
    mid-job delays the key and never loses it (T13)."""
    signup = await harness.sign_up()
    assert await harness.dequeue_key_job() == (signup.lifecycle_id, signup.tenant_id)
    assert await harness.key_job_states(signup.lifecycle_id) == ["taken"]
    # Held: a second worker does not take the same job while the lease is live.
    assert await harness.dequeue_key_job() is None
    assert await harness.tenant_key_versions(signup.tenant_id) == []

    await harness.advance(AN_HOUR)
    assert await harness.dequeue_key_job() == (signup.lifecycle_id, signup.tenant_id)


async def test_enqueue_refuses_a_lifecycle_row_of_an_earlier_transaction(
    harness: RealVaultHarness,
) -> None:
    """A106 keys the job on a row of the current transaction only, so the job and the row can never
    name different tenants."""
    committed = uuid.uuid4()
    async with harness.rooted() as conn:
        await harness._insert_lifecycle(conn, str(committed), "create", uuid.uuid4(), "signup")
    async with harness.rooted() as conn:
        await conn.execute(text("SET LOCAL ROLE oaf_auth"))
        with pytest.raises(DBAPIError, match="vault.lifecycle_row_invalid"):
            await conn.execute(text("SELECT oaf.enqueue_signup_key_job(:row)"), {"row": committed})
    assert await harness.key_job_states(str(committed)) == []

    # Control: the same call, as the same role, with the row written in the transaction that
    # enqueues — which is how sign-up does it.
    fresh = uuid.uuid4()
    async with harness.rooted() as conn:
        await harness._insert_lifecycle(conn, str(fresh), "create", uuid.uuid4(), "signup")
        await conn.execute(text("SET LOCAL ROLE oaf_auth"))
        await conn.execute(text("SELECT oaf.enqueue_signup_key_job(:row)"), {"row": fresh})
        await conn.execute(text("RESET ROLE"))
    assert await harness.key_job_states(str(fresh)) == ["queued"]


async def test_enqueue_leaves_one_queued_job_however_often_it_is_called(
    harness: RealVaultHarness,
) -> None:
    """A106 answers an existing queued or leased job rather than adding a second one, so a retried
    sign-up or a repeated restore cannot queue the same work twice."""
    signup = await harness.sign_up()
    assert await harness.key_job_states(signup.lifecycle_id) == ["queued"]
    for _ in range(2):
        await harness.restore_tenant(signup.tenant_id)
    assert await harness.key_job_states(signup.lifecycle_id) == ["queued"]


async def test_the_worker_stores_a_key_that_opens_and_clears_its_job(
    harness: RealVaultHarness,
) -> None:
    """The worker builds the associated data from the tenant A108 read out of the row, so the key
    it stores opens; a key built from any other tenant id would be stored under this row's tenant
    and never open, which the contract suite asserts directly."""
    signup = await harness.sign_up()
    assert await harness.run_key_worker() == 1
    assert await harness.tenant_key_versions(signup.tenant_id) == [1]
    assert await harness.tenant_key_opens(signup.tenant_id) is True
    assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"
    # The finished job is gone, not left leased.
    assert await harness.key_job_states(signup.lifecycle_id) == []
    # It is audited, against the tenant it was created for, and carries no key material.
    created = [e for e in harness.audit() if e.action == "vault.tenant_key.created"]
    assert [e.tenant_id for e in created] == [signup.tenant_id]
    assert [e.after for e in created] == [None]


async def test_the_worker_and_the_fast_path_racing_create_exactly_one_key(
    harness: RealVaultHarness,
) -> None:
    """Exactly one of the two creates the key, and neither raises (T16).

    ``asyncio.gather`` does not guarantee the two overlap inside A107, so this does not claim to
    exercise the row lock — it claims the weaker thing it can actually establish, which is that
    across both outcomes the key is created once. The two must agree on who did it: the pair
    ``(created, 0)`` and the pair ``(already_created, 1)`` are the only answers that describe one
    creation, and anything else means both believed they had created it or neither did. That the
    lock is what orders them, when they do overlap, is asserted by the two-call test above, where
    the overlap is forced rather than hoped for.
    """
    signup = await harness.sign_up()
    fast, worked = await asyncio.gather(
        harness.keys.create_tenant_key_for_signup(signup.lifecycle_id),
        harness.run_key_worker(),
    )
    assert (fast, worked) in (("created", 0), ("already_created", 1))
    assert await harness.tenant_key_versions(signup.tenant_id) == [1]
    assert await harness.tenant_key_opens(signup.tenant_id) is True
    assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"


async def test_the_service_login_is_refused_the_vault_tables_and_the_general_job_queue(
    harness: RealVaultHarness,
) -> None:
    """T15, asked as that login rather than read out of a grant table, because what matters is
    what the connection can do.

    This is a sample of what must be refused, not a proof that nothing else is reachable: it would
    stay green if the login could execute some third function nobody listed here. The exhaustive
    claim is ``test_vault_service_login_has_only_its_two_executes``, which compares the login's
    whole privilege list and is still deselected, because that list is finished by the rotation
    definers rather than by this change.
    """
    for statement in (
        "SELECT 1 FROM m03_vault.tenant_keys",
        "SELECT 1 FROM m03_vault.vault_state",
        "SELECT 1 FROM oaf.jobs",
        "SELECT 1 FROM oaf.lifecycle_ops",
        "SELECT oaf.dequeue_job()",
    ):
        with pytest.raises(DBAPIError, match="(?i)permission denied"):
            async with maintenance_transaction(harness.service) as conn:
                await conn.execute(text(statement))
    # Control: the two it is granted do answer under that same login.
    signup = await harness.sign_up()
    assert await harness.dequeue_key_job() == (signup.lifecycle_id, signup.tenant_id)
    assert await harness.keys.create_tenant_key_for_signup(signup.lifecycle_id) == "created"


class _AlwaysRefuses:
    """A ``SignupKeys`` that refuses every call with one code, to drive the retry policy."""

    def __init__(self, code: str) -> None:
        self.code = code
        self.calls = 0

    async def create_tenant_key_for_signup(self, lifecycle_id: str) -> str:
        self.calls += 1
        raise vault_error(self.code)


class _OneJobThenNone(KeyWorker):
    """A worker whose queue holds exactly one job, so ``run_once`` is driven without a database."""

    _served = False

    async def dequeue(self) -> tuple[str, str] | None:
        if self._served:
            return None
        self._served = True
        return (str(uuid.uuid4()), "ten_whatever")


@pytest.mark.parametrize(
    ("code", "attempts"),
    [("vault.tenant_deleted", 1), ("vault.lifecycle_row_invalid", 1), ("vault.unavailable", 4)],
)
async def test_a_terminal_refusal_is_not_retried_while_another_refusal_is(
    harness: RealVaultHarness, code: str, attempts: int
) -> None:
    """The worker stops on a terminal code and backs off on anything else (T17).

    Both directions are asserted, because a worker that retried everything and a worker that
    retried nothing each satisfy half of this on their own.
    """
    slept: list[float] = []

    async def record(seconds: float) -> None:
        slept.append(seconds)

    keys = _AlwaysRefuses(code)
    worker = _OneJobThenNone(
        keys=keys,  # type: ignore[arg-type]
        service=harness.service,
        backoff_s=(0.0, 0.0, 0.0),
        sleep=record,
    )
    assert await worker.run_once() == 0
    assert keys.calls == attempts
    assert len(slept) == attempts - 1


async def test_a_tenant_deleted_after_its_job_was_leased_ends_cancelled_without_a_key(
    harness: RealVaultHarness,
) -> None:
    """The order the reviewer of a leased job cares about: leased first, deleted second.

    A queued job is cancelled by the very next dequeue. One already leased keeps its lease, so it
    is cancelled by the first dequeue after the lease lapses. That is the delay this pins; what it
    must never be is a retry, or a key.
    """
    signup = await harness.sign_up()
    assert await harness.dequeue_key_job() == (signup.lifecycle_id, signup.tenant_id)
    await harness.delete_tenant(signup.tenant_id)

    # While the lease is live the job is held, so nothing touches it yet.
    assert await harness.run_key_worker() == 0
    assert await harness.key_job_states(signup.lifecycle_id) == ["taken"]
    assert await harness.tenant_key_versions(signup.tenant_id) == []

    await harness.advance(AN_HOUR)
    assert await harness.run_key_worker() == 0
    assert await harness.key_job_states(signup.lifecycle_id) == ["cancelled"]
    assert await harness.tenant_key_versions(signup.tenant_id) == []
    assert await harness.lifecycle_key_state(signup.lifecycle_id) == "pending_key"


async def test_a_deletion_committed_between_the_two_calls_still_refuses_the_key(
    harness: RealVaultHarness,
) -> None:
    """Holding the lifecycle row's lock does not entitle a caller to a stale view of the tenant.

    A107 is called twice in one transaction: once with a NULL key, which locks the lifecycle row
    and answers the tenant and the active master key id, and again with the wrapped key. A
    self-deletion inside the grace leaves the lifecycle rows alone, so it is free to commit between
    those two calls — the row lock does not reach ``oaf.tenant_links``. The second call re-validates
    from the top, so it refuses.

    What this does **not** reach is the window inside a single invocation, between that top-of-body
    read of ``oaf.tenant_links`` and the insert a few statements later. The insert re-reads the
    tenant's state for that reason, which narrows the window to one statement but does not close
    it: closing it needs a row lock, and ``FOR SHARE`` on ``oaf.tenant_links`` is refused to this
    owner, which holds ``SELECT`` and not ``UPDATE`` on it (measured). Removing **either** guard
    leaves this test green and removing both reddens it, so neither is pinned alone.
    """
    signup = await harness.sign_up()
    row = uuid.UUID(signup.lifecycle_id)
    call = text(
        "SELECT outcome, target_tenant, active_master_key "
        "FROM m03_vault.create_signup_tenant_key(:r, :w, :mk)"
    )
    async with maintenance_transaction(harness.service) as conn:
        probe = (await conn.execute(call, {"r": row, "w": None, "mk": None})).one()
        assert probe.outcome is None  # the row is still pending_key, and now locked

        # A separate connection deletes the tenant and commits, while this transaction is open.
        await harness.delete_tenant(signup.tenant_id)

        wrapped = harness.master.wrap(
            probe.active_master_key,
            crypto.new_data_key(),
            crypto.tenant_key_aad(str(probe.target_tenant), 1),
        )
        with pytest.raises(DBAPIError, match="vault.tenant_deleted"):
            await conn.execute(call, {"r": row, "w": wrapped, "mk": probe.active_master_key})
    assert await harness.tenant_key_versions(signup.tenant_id) == []
    assert await harness.lifecycle_key_state(signup.lifecycle_id) == "pending_key"
