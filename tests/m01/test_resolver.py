# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The resolver's admission on a real database: the source table, refusals and the cache."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import timedelta

import pytest
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m01_identity import Session
from pydantic import SecretStr

from oaf_api.m01_identity import totp
from oaf_api.m01_identity.resolver import DEFAULT_REFRESH_S, _usable_interval, cache_refresh
from tests.m01.harness import RealM01Harness, sha256


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def test_source_and_actor_for_every_kind_but_delegation(harness: RealM01Harness) -> None:
    """M01's source table, first matching row wins, with exact actor ids; the delegation row is
    asserted by the contract suite and ``test_delegation_actor_is_the_minting_publisher``."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "builder")
    session = await harness.member_context("ana@example.com", "A")
    run_id, assistant_id, job_id = "run_" + "1" * 32, "run_" + "2" * 32, "job_" + "3" * 32
    await harness.record_run_scope(
        session,
        assistant_id,
        RunScope(
            version_ref="agv_" + "4" * 32,
            started_by=ana,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
            on_behalf_of_user_id=ana,
            allowed_operations=frozenset({"listAgents"}),
        ),
    )
    await harness.member("owner@example.com", "A", "owner")
    owner = await harness.member_context("owner@example.com", "A")
    info, key = await harness.create_api_key(owner, "viewer", harness.now() + timedelta(days=1))
    cases = [
        (await harness.bearer("session", "A", subject=ana), True, "mcp", "user", ana),
        (key, True, "mcp", "api_key", info.api_key_id),
        (await harness.bearer("run", "A", subject=assistant_id), False, "assistant", "user", ana),
        (await harness.bearer("job", "A", subject=job_id), False, "system", "job", job_id),
        (await harness.bearer("run", "A", subject=run_id), False, "system", "run", run_id),
        (await harness.bearer("approval_link", "A", subject=ana), False, "ui", "user", ana),
        (await harness.bearer("session", "A", subject=ana), False, "ui", "user", ana),
        (key, False, "api_key", "api_key", info.api_key_id),
    ]
    for value, mcp, source, actor_kind, actor_id in cases:
        ctx = await harness.resolve_bearer(value, mcp=mcp)
        assert (ctx.source, ctx.actor.kind, ctx.actor.id) == (source, actor_kind, actor_id)
        assert ctx.tenant_id == harness.tenant("A")


async def test_pair_with_another_tenant_is_unauthenticated(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "builder")
    harness.tenant("B")
    session = await harness.login("ana@example.com")
    digest = SecretStr(sha256(session.access_token.get_secret_value()))
    resolved = await harness.resolver.resolve_credential(digest, harness.tenant("A"))
    assert resolved.tenant_id == harness.tenant("A")
    refused = harness.resolver.resolve_credential(digest, harness.tenant("B"))
    assert await _code(refused) == "auth.unauthenticated"


async def test_broker_token_and_unknown_value_unauthenticated(harness: RealM01Harness) -> None:
    broker = await harness.bearer("broker", "A")
    unknown = SecretStr(sha256(broker.get_secret_value()))
    refused = harness.resolver.resolve_credential(unknown, harness.tenant("A"))
    assert await _code(refused) == "auth.unauthenticated"


async def test_suspended_admits_owner_session_only_and_deleted_refuses_others(
    harness: RealM01Harness,
) -> None:
    await harness.member("own@example.com", "A", "owner")
    await harness.member("adm@example.com", "A", "admin")
    own, adm = await harness.login("own@example.com"), await harness.login("adm@example.com")
    job = await harness.bearer("job", "A", subject=new_id("job"))
    await harness.set_tenant("A", state="suspended")
    assert (await harness.resolve(own)).tenant_id == harness.tenant("A")
    assert await _code(harness.resolve(adm)) == "tenant.suspended"
    assert await _code(harness.resolve_bearer(job)) == "tenant.suspended"
    await harness.set_tenant("A", state="deleted")
    assert await _code(harness.resolve(adm)) == "tenant.deleted"


async def test_cached_admission_dropped_on_tenant_event(harness: RealM01Harness) -> None:
    harness.resolver._ttl = 60.0  # a long-lived cache: only the event may drop the entry
    await harness.member("adm@example.com", "A", "admin")
    adm = await harness.login("adm@example.com")
    await harness.resolve(adm)
    harness.tenancy.states[harness.tenant("A")] = "suspended"
    await harness.resolve(adm)  # still the cached admission
    harness.resolver.apply_events([("tenancy.tenant.suspended", harness.tenant("A"))])
    assert await _code(harness.resolve(adm)) == "tenant.suspended"


async def test_revoked_credential_refused_at_data_access_even_when_cached(
    harness: RealM01Harness,
) -> None:
    harness.resolver._ttl = 60.0
    await harness.member("adm@example.com", "A", "admin")
    adm = await harness.login("adm@example.com")
    await harness.resolve(adm)
    await harness.logout(adm)
    cached = await harness.resolve(adm)  # admitted from the cache ...
    assert not await harness.is_live(cached)  # ... but the database refuses it
    with pytest.raises(ApiError) as exc:
        await harness.identity.list_teams(cached, PageParams())
    assert exc.value.code == "auth.unauthenticated"


async def _nothing(*_a: object, **_k: object) -> int:
    """Stands in for a poll where only the waiting is under test."""
    return 0


async def _poll_tenancy(harness: RealM01Harness, limit: int = 500) -> int:
    """One read of M2's outbox, driving this resolver's invalidation -- what the process does."""
    return await harness.tenancy_events.poll(harness.resolver.invalidate_all, limit)


async def _admitted_admin(harness: RealM01Harness) -> object:
    """An admin whose admission is in the cache, under a ttl long enough that only an event can
    drop it."""
    harness.resolver._ttl = 60.0
    await harness.member("adm@example.com", "A", "admin")
    session = await harness.login("adm@example.com")
    assert (await harness.resolve(session)).tenant_id == harness.tenant("A")
    return session


async def test_tenancy_poll_drops_the_admission_without_waiting_for_the_ttl(
    harness: RealM01Harness,
) -> None:
    """The poll applies a tenancy event to the cache inside the expiry window.

    This drives the poll directly, so it proves the poll and **not** that anything calls one --
    the lifespan wiring, which was the actual defect of oaf-api#145, is covered by
    ``test_create_app_drives_the_admission_cache_polls`` and its internal-listener twin.
    """
    session = await _admitted_admin(harness)
    harness.suspend_leaving_the_cache_stale("A")
    assert await _poll_tenancy(harness) >= 1
    assert await _code(harness.resolve(session)) == "tenant.suspended"


async def test_without_the_poll_the_suspension_is_not_seen_before_the_expiry(
    harness: RealM01Harness,
) -> None:
    """The negative control the ticket asks for, as a test rather than a one-off check.

    If the test above ever passes with the poll removed, it is measuring the expiry. This one
    fails in that case, because it asserts the stale admission is still served. It asserts one
    lookup rather than the whole window: past the expiry the suspension becomes visible without
    any poll, which is the pre-fix behaviour and is covered elsewhere. This is about the poll being
    the thing that closes the gap inside the window.
    """
    session = await _admitted_admin(harness)
    harness.suspend_leaving_the_cache_stale("A")
    assert await _code(harness.resolve(session)) is None  # the admission the poll has not seen
    # And the control is itself controlled: the same scenario does close once the poll runs.
    assert await _poll_tenancy(harness) >= 1
    assert await _code(harness.resolve(session)) == "tenant.suspended"


async def test_tenancy_poll_ignores_an_event_that_is_not_a_tenant_event(
    harness: RealM01Harness,
) -> None:
    """Reading a row is not reason enough to empty the cache: the type decides."""
    session = await _admitted_admin(harness)
    harness.tenancy.states[harness.tenant("A")] = "suspended"
    harness.su.execute(
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (gen_random_uuid(), %s, 'tenancy.support_grant.requested', 'session', 'o', "
        "'{}'::jsonb)",
        (to_uuid(harness.tenant("A"), "ten"),),
    )
    assert await _poll_tenancy(harness) == 1  # the row was read
    assert await _code(harness.resolve(session)) is None  # and the cache was left alone


async def test_identity_poll_drops_the_admission_on_the_revoked_event_that_exists(
    harness: RealM01Harness,
) -> None:
    """M1's poll reaching ``apply_events``, proven on a real event rather than a planted row.

    The tenant is suspended in M2's stub only, with no outbox row and no direct invalidation, so
    the one thing that can change the answer is M1's poll dropping the admission and forcing a
    fresh lookup.
    """
    session = await _admitted_admin(harness)
    invitation = await harness.invite("new@example.com", "viewer")
    inviter = await harness.member_context("inviter-a@example.com", "A")
    # Revoked first: the operation itself refuses a tenant that is not active, so the suspension
    # has to come after the event it is being used to observe.
    await harness.identity.revoke_invitation(inviter, invitation.invitation_id)
    harness.tenancy.states[harness.tenant("A")] = "suspended"
    assert await _code(harness.resolve(session)) is None  # still the cached admission
    assert await harness.resolver.poll_identity_outbox() >= 1
    assert await _code(harness.resolve(session)) == "tenant.suspended"


async def _logs_out(harness: RealM01Harness) -> None:
    await harness.logout(await harness.login("bo@example.com"))


async def _logs_out_everywhere(harness: RealM01Harness) -> None:
    await harness.logout_everywhere(await harness.login("bo@example.com"))


async def _is_removed(harness: RealM01Harness) -> None:
    ctx = await harness.member_context("adm@example.com", "A")
    await harness.remove_member(ctx, harness.membership("bo@example.com", "A"))


@pytest.mark.parametrize("revoke", [_logs_out, _logs_out_everywhere, _is_removed])
async def test_every_way_a_credential_ends_drops_the_tenants_admissions(
    harness: RealM01Harness, revoke: Callable[[RealM01Harness], Awaitable[None]]
) -> None:
    """oaf-api#20: the real operation, its own event and the real poll. Another tenant's admission
    stays cached, so the drop is the one tenant's and not the whole cache's."""
    session = await _admitted_admin(harness)
    await harness.member("bo@example.com", "A", "builder")
    await harness.member("cy@example.com", "B", "admin")
    elsewhere = await harness.login("cy@example.com")
    await harness.resolve(elsewhere)
    await harness.resolver.poll_identity_outbox()  # everything before the revocation
    await harness.resolve(session)
    await harness.resolve(elsewhere)

    await revoke(harness)
    harness.tenancy.states[harness.tenant("A")] = "suspended"
    harness.tenancy.states[harness.tenant("B")] = "suspended"
    assert await _code(harness.resolve(session)) is None  # still the cached admission
    assert await harness.resolver.poll_identity_outbox() >= 1
    assert await _code(harness.resolve(session)) == "tenant.suspended"
    assert await _code(harness.resolve(elsewhere)) is None


async def test_a_key_rotation_drops_the_tenants_admissions(harness: RealM01Harness) -> None:
    """Rotation ends the presenting key under a type that does not end in ``.revoked``."""
    session = await _admitted_admin(harness)
    harness.tenancy.states[harness.tenant("A")] = "suspended"
    harness.resolver.apply_events([("identity.api_key.created", harness.tenant("A"))])
    assert await _code(harness.resolve(session)) is None  # ends nothing, drops nothing
    harness.resolver.apply_events([("identity.api_key.rotated", harness.tenant("A"))])
    assert await _code(harness.resolve(session)) == "tenant.suspended"


async def test_catch_up_reaches_the_head_rather_than_walking_it_a_round_at_a_time(
    harness: RealM01Harness,
) -> None:
    """A process starting at cursor zero reads the oldest rows first.

    With a backlog and a limit of one, a single round would leave the newest event unread, so a
    live suspension would wait behind the history. ``catch_up`` is what makes the steady cadence
    start at the present.
    """
    await harness.member("adm@example.com", "A", "admin")
    tenant = to_uuid(harness.tenant("A"), "ten")
    for _ in range(3):
        harness.su.execute(
            "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (gen_random_uuid(), %s, 'tenancy.tenant.created', 'session', 'o', '{}'::jsonb)",
            (tenant,),
        )
    one_round = await _poll_tenancy(harness, limit=1)
    assert one_round == 1  # a single round with this limit is still three events behind
    assert await harness.resolver.catch_up(limit=1) > 0
    assert await _poll_tenancy(harness, limit=1) == 0  # nothing left unread


class _CountingResolver:
    """Stands in for the resolver where only the driving is under test."""

    def __init__(self, events_engine: object | None = None) -> None:
        self.rounds = 0
        self.started = asyncio.Event()
        self.cancelled = False
        # The cache's own login (oaf-api#460): a resolver without one is not polled at all.
        self.events_engine = object() if events_engine is None else events_engine
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True

    async def refresh_forever(self, interval: float) -> None:
        self.interval = interval
        try:
            while True:
                self.rounds += 1
                self.started.set()
                await asyncio.sleep(0)
        except asyncio.CancelledError:
            self.cancelled = True
            raise


async def test_cache_refresh_drives_the_poll_and_stops_it_on_the_way_out() -> None:
    counting = _CountingResolver()
    async with cache_refresh(counting, interval=0.01):  # type: ignore[arg-type]
        await asyncio.wait_for(counting.started.wait(), timeout=5)
    assert counting.rounds > 0
    assert counting.cancelled  # the task does not outlive the process it was started for
    assert counting.interval == 0.01
    assert counting.closed  # the events engine it owns is disposed with it


async def test_cache_refresh_without_the_admission_login_polls_nothing_and_says_so(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No ``OAF_ADMISSION_PASSWORD_FILE``: the outbox readers refuse the API login, so polling
    would fail every round. Nothing is started, and one error names the setting (oaf-api#460)."""
    counting = _CountingResolver()
    counting.events_engine = None  # type: ignore[assignment]
    with caplog.at_level(logging.ERROR):
        async with cache_refresh(counting, interval=0.01):  # type: ignore[arg-type]
            await asyncio.sleep(0.05)
    assert counting.rounds == 0
    assert any("OAF_ADMISSION_PASSWORD_FILE" in r.getMessage() for r in caplog.records)


async def test_cache_refresh_of_nothing_runs_nothing() -> None:
    """An app over a fake identity has no cache to refresh, and saying so must not start a task.

    Creation is spied on rather than the live task set compared: ``asyncio.all_tasks()`` omits
    finished tasks, so a no-op task that completed before the yield would satisfy that comparison
    while the named behaviour was gone.
    """
    loop = asyncio.get_running_loop()
    created: list[object] = []
    previous = loop.get_task_factory()

    def spy(loop: object, coro: object, **kwargs: object) -> object:
        created.append(coro)
        return asyncio.Task(coro, loop=loop, **kwargs)  # type: ignore[arg-type]

    loop.set_task_factory(spy)  # type: ignore[arg-type]
    try:
        async with cache_refresh(None):
            assert created == []
    finally:
        loop.set_task_factory(previous)
    assert created == []


async def test_a_failed_apply_leaves_the_batch_to_be_read_again(harness: RealM01Harness) -> None:
    """Invariant: a poll that fails part-way retries its batch rather than skipping it.

    The cursor is advanced only after the batch has been applied. Asserted by making the apply
    fail once: the events must still be there on the next poll. Without the ordering, the cursor
    would already be past them and this process would never see that suspension again.
    """
    session = await _admitted_admin(harness)
    harness.suspend_leaving_the_cache_stale("A")
    boom = RuntimeError("the apply failed")

    def fail_once() -> None:
        harness.resolver.invalidate_all = original  # type: ignore[method-assign]
        raise boom

    original = harness.resolver.invalidate_all
    harness.resolver.invalidate_all = fail_once  # type: ignore[method-assign,assignment]
    with pytest.raises(RuntimeError):
        await _poll_tenancy(harness)
    assert await _code(harness.resolve(session)) is None  # nothing was applied ...
    assert await _poll_tenancy(harness) >= 1  # ... and the batch is still unread
    assert await _code(harness.resolve(session)) == "tenant.suspended"


async def test_the_refresh_loop_survives_a_failing_round(harness: RealM01Harness) -> None:
    """Invariant: a failed poll must not end the loop.

    The one thing that must never happen is a process that stops invalidating for the rest of its
    life, because nothing downstream looks wrong when it does. The first round here raises; the
    loop must still be running to apply the event that arrives after it.
    """
    session = await _admitted_admin(harness)
    calls: list[int] = []
    failed = asyncio.Event()
    real = harness.resolver.refresh_once

    async def fail_then_work() -> int:
        calls.append(1)
        if len(calls) == 1:
            failed.set()
            raise RuntimeError("the first round failed")
        return await real()

    harness.resolver.refresh_once = fail_then_work  # type: ignore[method-assign]
    async with cache_refresh(harness.resolver, interval=0.01):
        # Planted only after the failure, so the refusal cannot have come from the catch-up that
        # runs before the first round: the event does not exist yet when that reads.
        await asyncio.wait_for(failed.wait(), timeout=15)
        harness.suspend_leaving_the_cache_stale("A")
        deadline = time.monotonic() + 15
        while True:
            try:
                await harness.resolver.resolve_value(session.access_token)
            except ApiError as exc:
                assert exc.code == "tenant.suspended"
                break
            assert time.monotonic() < deadline, f"the loop stopped after {len(calls)} rounds"
            await asyncio.sleep(0.05)
    assert len(calls) > 1  # it did fail once, and it did keep going


def test_an_unusable_interval_is_replaced_rather_than_raised_on() -> None:
    """Every value a wait cannot accept resolves to the default instead.

    Tested directly rather than by running the loop with a bad interval. That integration form
    cannot be bounded: with the check removed the loop never reaches a suspension point, so it
    starves the event loop, and a deadline inside the same loop is never scheduled to fire. The
    test hangs rather than failing -- measured, it wedged a run for fourteen minutes.
    """
    assert _usable_interval(0.25) == 0.25
    for unusable in ["every so often", None, 0, -1.0, float("nan"), float("inf"), 10**400]:
        assert _usable_interval(unusable) == DEFAULT_REFRESH_S, unusable  # type: ignore[arg-type]
    # A wait does accept True -- asyncio.sleep(True) sleeps a second. It is refused because an
    # interval of True is a type confusion at the call site, which is a different reason.
    assert _usable_interval(True) == DEFAULT_REFRESH_S  # type: ignore[arg-type]


async def test_an_event_during_a_lookup_is_not_undone_by_that_lookup(
    harness: RealM01Harness,
) -> None:
    """The race the invalidation generation exists for.

    A lookup reads the tenant's state, then awaits. If the suspension lands in that gap, the poll
    reads it, clears the cache and **moves its cursor past it**. The lookup then resumes holding an
    answer computed from the older state, and writing it into the cache reinstates exactly what the
    event dropped -- with no later event to correct it, so the suspension stands admitted until the
    entry expires. The in-flight request keeps its answer; it must not keep the cache.

    Forced rather than raced: M2's read is held open until the event has been applied.
    """
    harness.resolver._ttl = 600.0
    await harness.member("adm@example.com", "A", "admin")
    adm = await harness.login("adm@example.com")
    reading = asyncio.Event()
    release = asyncio.Event()
    real_state = harness.tenancy.get_tenant_state

    async def held(ctx: object) -> object:
        answer = await real_state(ctx)  # type: ignore[arg-type]
        reading.set()
        await release.wait()
        return answer

    harness.tenancy.get_tenant_state = held  # type: ignore[assignment,method-assign]
    lookup = asyncio.create_task(harness.resolver.resolve_value(adm.access_token))
    await asyncio.wait_for(reading.wait(), timeout=15)
    # The event lands, is applied, and its cursor moves on -- all while the lookup is suspended.
    harness.suspend_leaving_the_cache_stale("A")
    assert await _poll_tenancy(harness) >= 1
    release.set()
    harness.tenancy.get_tenant_state = real_state  # type: ignore[method-assign]
    await lookup  # the in-flight request is still answered
    assert await _code(harness.resolve(adm)) == "tenant.suspended"  # and nothing stale was kept


async def test_a_tenant_scoped_event_during_a_lookup_is_not_undone_either(
    harness: RealM01Harness,
) -> None:
    """The same race, via ``invalidate_tenant`` rather than ``invalidate_all``.

    M1's own events route to the tenant-scoped invalidation, so the generation has to move for
    that path too. Without it the whole-cache path is guarded and this one silently is not, which
    is worse than neither being guarded: the next reader finds a generation and stops looking.
    """
    harness.resolver._ttl = 600.0
    await harness.member("adm@example.com", "A", "admin")
    adm = await harness.login("adm@example.com")
    invitation = await harness.invite("new@example.com", "viewer")
    inviter = await harness.member_context("inviter-a@example.com", "A")
    reading = asyncio.Event()
    release = asyncio.Event()
    real_state = harness.tenancy.get_tenant_state

    async def held(ctx: object) -> object:
        answer = await real_state(ctx)  # type: ignore[arg-type]
        reading.set()
        await release.wait()
        return answer

    harness.tenancy.get_tenant_state = held  # type: ignore[assignment,method-assign]
    lookup = asyncio.create_task(harness.resolver.resolve_value(adm.access_token))
    await asyncio.wait_for(reading.wait(), timeout=15)
    # revoke_invitation reads the tenant's state too, so the gate has to let it past -- holding
    # every caller deadlocks the test against itself.
    harness.tenancy.get_tenant_state = real_state  # type: ignore[method-assign]
    await harness.identity.revoke_invitation(inviter, invitation.invitation_id)
    harness.tenancy.states[harness.tenant("A")] = "suspended"
    assert await harness.resolver.poll_identity_outbox() >= 1
    release.set()
    await lookup
    assert await _code(harness.resolve(adm)) == "tenant.suspended"


async def test_the_refresh_loop_waits_on_the_resolved_interval_not_the_given_one(
    harness: RealM01Harness,
) -> None:
    """The validator is wired into the loop, not merely present beside it.

    Testing ``_usable_interval`` alone leaves the production call removable with every test still
    green -- the loop would go back to failing on every pass, which is what the validator exists to
    prevent. This asserts what the loop actually waits on.
    """
    waits: list[float] = []
    real_sleep = asyncio.sleep

    async def record(delay: float, *a: object, **k: object) -> None:
        waits.append(delay)
        await real_sleep(0, *a, **k)  # type: ignore[arg-type]

    harness.resolver.catch_up = _nothing  # type: ignore[method-assign]
    harness.resolver.refresh_once = _nothing  # type: ignore[method-assign]
    asyncio.sleep = record  # type: ignore[assignment]
    try:
        task = asyncio.create_task(harness.resolver.refresh_forever("every so often"))  # type: ignore[arg-type]
        for _ in range(200):
            if waits:
                break
            await real_sleep(0.01)
        task.cancel()
    finally:
        asyncio.sleep = real_sleep  # type: ignore[assignment]
    assert waits, "the loop never waited"
    assert waits[0] == DEFAULT_REFRESH_S, waits[0]


# --- the enrolment gate a workspace policy raises (oaf-api#91) ----------------------------------


ENROLMENT_REQUIRED = "auth.two_factor_enrolment_required"


def _away_from_a_step_boundary() -> None:
    """Sleep past the next TOTP step boundary when one is under four seconds away, so the code this
    test computes is still the current one when the service reads it (``test_two_factor.py``)."""
    remaining = totp.STEP_SECONDS - (time.time() % totp.STEP_SECONDS)
    if remaining < 4:
        time.sleep(remaining + 0.2)


async def _enrol(harness: RealM01Harness, session: Session) -> None:
    """Enrol through the real two-factor service, the way the gate expects to be lifted."""
    enrollment = await harness.start_two_factor(session)
    await harness.confirm_two_factor(session, enrollment, harness.totp("ana@example.com"))


async def test_a_workspace_requiring_two_factor_holds_an_unenrolled_member_to_enrolment(
    harness: RealM01Harness,
) -> None:
    """oaf-api#91. Setting ``require_two_factor`` used to lock out every member who had not already
    enrolled: their login asked for no code, and entering the workspace answered
    ``auth.step_up_required``, which nobody without a seed can answer. Such a member is now held to
    **enrolment** -- the same gate, the same ``ADMITTED_BEFORE_ENROLMENT`` list and the same code as
    the first-admin exception (``tests/m17/test_first_admin.py`` covers which operations that list
    lifts) -- and reaches the workspace once enrolled.

    ``listMembers`` stands for "any operation that is not enrolment": a viewer may call it, so a
    200 here is the gate lifted and not another refusal wearing its clothes.
    """
    await harness.member("ana@example.com", "A", "viewer")
    await harness.set_tenant("A", require_two_factor=True)
    session = await harness.login("ana@example.com", tenant="A")

    held = await harness.http("listMembers", session=session)

    assert (held.status, held.error_code) == (403, ENROLMENT_REQUIRED), held.body
    assert await harness.resolver.enrolment_only(await harness.resolve(session))
    # The credential itself is still admitted: the gate is at the request door, not the admission.
    assert (await harness.resolve(session)).tenant_id == harness.tenant("A")

    _away_from_a_step_boundary()
    await _enrol(harness, session)

    assert (await harness.http("listMembers", session=session)).status == 200
    assert not await harness.resolver.enrolment_only(await harness.resolve(session))


async def test_turning_the_setting_on_does_not_cut_off_the_sessions_already_signed_in(
    harness: RealM01Harness,
) -> None:
    """The third bullet of oaf-api#91: an admin who turns the setting on mid-afternoon does not
    strand everybody who is signed in; each of them is held at their **next** login. The policy
    records when it was last turned on and the gate holds only a session whose login is at or after
    that, so the two sessions here -- the same user, the same workspace -- differ in nothing but
    which side of the change they were signed in on."""
    await harness.member("ana@example.com", "A", "viewer")
    before = await harness.login("ana@example.com", tenant="A")
    assert (await harness.http("listMembers", session=before)).status == 200

    await harness.set_tenant("A", require_two_factor=True)
    after = await harness.login("ana@example.com", tenant="A")

    assert (await harness.http("listMembers", session=before)).status == 200
    later = await harness.http("listMembers", session=after)
    assert (later.status, later.error_code) == (403, ENROLMENT_REQUIRED), later.body


async def test_the_gate_leaves_an_enrolled_member_and_an_ordinary_workspace_alone(
    harness: RealM01Harness,
) -> None:
    """The two negative controls. An enrolled member of a workspace that requires two-factor is not
    held -- she is asked for a code at login, as before. A member who has not enrolled is not held
    in a workspace that does not require it, which is every workspace by default, and may still
    set a factor up and remove it there."""
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.set_tenant("A", require_two_factor=True)
    enrolled = await harness.login("ana@example.com", tenant="A")
    assert (await harness.http("listMembers", session=enrolled)).status == 200

    await harness.member("bo@example.com", "B", "viewer")
    unenrolled = await harness.login("bo@example.com", tenant="B")
    assert (await harness.http("listMembers", session=unenrolled)).status == 200
    assert not await harness.resolver.enrolment_only(await harness.resolve(unenrolled))


async def test_turning_the_setting_off_lifts_the_gate_at_the_next_request(
    harness: RealM01Harness,
) -> None:
    """A held session is re-read from the database on every refused request (the resolver's
    "cached in the safe direction only"), so a policy an admin switches off stops holding anybody
    at once rather than when a cache entry expires."""
    await harness.member("ana@example.com", "A", "viewer")
    await harness.set_tenant("A", require_two_factor=True)
    session = await harness.login("ana@example.com", tenant="A")
    assert (await harness.http("listMembers", session=session)).error_code == ENROLMENT_REQUIRED

    await harness.set_tenant("A", require_two_factor=False)

    assert (await harness.http("listMembers", session=session)).status == 200


async def test_saving_the_setting_again_never_lets_a_held_session_through(
    harness: RealM01Harness,
) -> None:
    """Through the real ``updateTenantAuthPolicy``. Saving an already-on policy keeps its start,
    whatever it is -- NULL is "since always" and stays so -- because a start moved to now would
    make every session the gate holds older than the policy and let it in with no factor. A start
    left behind on a policy that is **off** is the other way round: turning it on begins a new
    grace, so nobody signed in is cut off."""
    await harness.member("owner@example.com", "A", "owner")
    owner = await harness.resolve(await harness.login("owner@example.com", tenant="A"))
    await harness.member("ana@example.com", "A", "viewer")
    tenant = to_uuid(harness.tenant("A"), "ten")

    await harness.identity.update_auth_policy(owner, True)
    session = await harness.login("ana@example.com", tenant="A")
    assert (await harness.http("listMembers", session=session)).error_code == ENROLMENT_REQUIRED
    await harness.identity.update_auth_policy(owner, True)
    assert (await harness.http("listMembers", session=session)).error_code == ENROLMENT_REQUIRED

    plant = (
        "UPDATE m01_identity.tenant_auth_policy SET require_two_factor = %s, "
        "require_two_factor_since = CASE WHEN %s THEN now() - interval '1 day' END "
        "WHERE tenant_id = %s"
    )
    harness.su.execute(plant, (True, False, tenant))  # on, start unknown
    await harness.identity.update_auth_policy(owner, True)
    assert (await harness.http("listMembers", session=session)).error_code == ENROLMENT_REQUIRED

    harness.su.execute(plant, (False, True, tenant))  # off, an old start left behind
    await harness.identity.update_auth_policy(owner, True)
    assert (await harness.http("listMembers", session=session)).status == 200
