# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``record_run_scope`` under a ``job`` credential (oaf-api#420).

A triggered start records its run's scope under the firing's bound ``job``, as every start records
it under its caller's credential, and the claim mints the run credential from that scope. M01's
row admits a ``job`` for exactly that: a credential bound to a webhook firing, live, recording in
its own tenant, for a run of the trigger it is bound to (the start names it in ``trigger_id``).
Every other ``job`` stays refused, and no other credential may name a trigger.

Each refusal test first records a scope with a firing's job in the same tenant, so it cannot pass
merely because every ``job`` is refused (which is what ``main`` did before this change).
"""

from datetime import timedelta

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, Target, TargetRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m01_identity import ACTIONS, JOB_ACTIONS

from tests.m01.harness import RealM01Harness


def _scope(started_by: str) -> RunScope:
    return RunScope(
        version_ref="dgv_triggered",
        started_by=started_by,
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        child_refs=frozenset(),
    )


def _scopes_of(harness: RealM01Harness, run_id: str) -> list[str]:
    """The tenants that hold a scope for ``run_id``, read past the wall."""
    rows = harness.su.execute(
        "SELECT CAST(tenant_id AS text) FROM m01_identity.run_scopes WHERE run_id = %s",
        (to_uuid(run_id, "run"),),
    ).fetchall()
    return sorted(row[0] for row in rows)


def _tenant_uuid(harness: RealM01Harness, label: str) -> str:
    return str(to_uuid(harness.tenant(label), "ten"))


async def _firing(
    harness: RealM01Harness, tenant: str = "A", trigger: str | None = None
) -> tuple[TenantContext, str]:
    """A webhook firing's bound credential and the trigger it is bound to."""
    trigger = trigger or new_id("trg")
    return await harness.bound_job(tenant, "webhook_firing", {"trigger_id": trigger}), trigger


async def _record(
    harness: RealM01Harness, ctx: TenantContext, run_id: str, trigger: str | None
) -> None:
    await harness.record_run_scope(ctx, run_id, _scope(ctx.actor.id), trigger_id=trigger)


async def _refused(
    harness: RealM01Harness, ctx: TenantContext, run_id: str, trigger: str | None
) -> str:
    with pytest.raises(ApiError) as refused:
        await _record(harness, ctx, run_id, trigger)
    return refused.value.code


async def test_a_webhook_firings_job_records_its_runs_scope(harness: RealM01Harness) -> None:
    firing, trigger = await _firing(harness)
    run_id = new_id("run")
    await _record(harness, firing, run_id, trigger)
    assert _scopes_of(harness, run_id) == [_tenant_uuid(harness, "A")]
    # Once per run, as for every other caller.
    assert await _refused(harness, firing, run_id, trigger) == "auth.run_scope_exists"


async def test_a_firing_records_only_its_own_triggers_run(harness: RealM01Harness) -> None:
    """A firing of trigger A naming trigger B, or naming none, is refused and writes nothing;
    B's own firing then records that run."""
    firing_a, trigger_a = await _firing(harness)
    await _record(harness, firing_a, new_id("run"), trigger_a)  # control
    firing_b, trigger_b = await _firing(harness)
    run_b = new_id("run")
    assert await _refused(harness, firing_a, run_b, trigger_b) == "auth.forbidden"
    assert await _refused(harness, firing_a, run_b, None) == "auth.forbidden"
    assert _scopes_of(harness, run_b) == []
    await _record(harness, firing_b, run_b, trigger_b)
    assert _scopes_of(harness, run_b) == [_tenant_uuid(harness, "A")]


async def test_only_a_firing_names_a_trigger(harness: RealM01Harness) -> None:
    firing, trigger = await _firing(harness)
    await _record(harness, firing, new_id("run"), trigger)  # control
    session = await harness.context("A", "session", "admin")
    run_id = new_id("run")
    assert await _refused(harness, session, run_id, trigger) == "auth.forbidden"
    assert _scopes_of(harness, run_id) == []
    await _record(harness, session, run_id, None)  # an ordinary start still records
    assert _scopes_of(harness, run_id) == [_tenant_uuid(harness, "A")]


async def test_a_job_not_bound_to_a_firing_is_refused(harness: RealM01Harness) -> None:
    firing, trigger = await _firing(harness)
    await _record(harness, firing, new_id("run"), trigger)  # control

    plain = await harness.resolve_bearer(await harness.bearer("job", "A", subject=new_id("job")))
    oauth = await harness.bound_job(
        "A",
        "oauth_flow",
        {"client_secret_id": new_id("sec"), "connection_secret_id": new_id("sec")},
    )
    for name, ctx in (("plain job", plain), ("oauth_flow job", oauth)):
        assert ctx.credential == "job", name
        for named in (trigger, None):
            run_id = new_id("run")
            assert await _refused(harness, ctx, run_id, named) == (
                "auth.credential_kind_not_accepted"
            ), name
            assert _scopes_of(harness, run_id) == [], name


async def test_a_dead_firing_job_is_refused(harness: RealM01Harness) -> None:
    """Revoked or expired, it is refused before anything is written."""
    firing, trigger = await _firing(harness)
    await _record(harness, firing, new_id("run"), trigger)  # control
    harness.su.execute(
        "UPDATE oaf.credentials SET revoked = true WHERE hash = %s",
        (firing.credential_hash.get_secret_value(),),
    )
    run_id = new_id("run")
    with pytest.raises(ApiError):
        await _record(harness, firing, run_id, trigger)
    assert _scopes_of(harness, run_id) == []

    lapsed, lapsed_trigger = await _firing(harness)
    harness.su.execute(
        "UPDATE oaf.credentials SET expires_at = now() - %s WHERE hash = %s",
        (timedelta(seconds=1), lapsed.credential_hash.get_secret_value()),
    )
    with pytest.raises(ApiError):
        await _record(harness, lapsed, run_id, lapsed_trigger)
    assert _scopes_of(harness, run_id) == []


async def test_a_firing_job_records_in_its_own_tenant_only(harness: RealM01Harness) -> None:
    """Tenant A's firing presented for tenant B is refused and writes nothing anywhere; B's own
    firing records in B, never in A."""
    firing_a, trigger_a = await _firing(harness, "A")
    firing_b, trigger_b = await _firing(harness, "B")
    own = new_id("run")
    await _record(harness, firing_a, own, trigger_a)
    assert _scopes_of(harness, own) == [_tenant_uuid(harness, "A")]

    crossed = firing_a.model_copy(update={"tenant_id": firing_b.tenant_id})
    run_id = new_id("run")
    with pytest.raises(ApiError):
        await _record(harness, crossed, run_id, trigger_a)
    assert _scopes_of(harness, run_id) == []

    await _record(harness, firing_b, run_id, trigger_b)
    assert _scopes_of(harness, run_id) == [_tenant_uuid(harness, "B")]


# --- schedule, watcher, email and test-button firings (oaf-api#421) -------------------------------

#: Each firing kind A169 writes, with the key its binding names (a watcher poll's names none).
FIRINGS = (
    ("schedule_firing", "schedule:2026-11-17T12:00:00Z"),
    ("email_firing", "email:message-1"),
    ("test_firing", "test:t1"),
    ("watcher_poll", None),
)


async def _job_firing(
    harness: RealM01Harness, kind: str, key: str | None, tenant: str = "A"
) -> tuple[TenantContext, str]:
    trigger = new_id("trg")
    return await harness.firing_job(tenant, kind, trigger, key), trigger


@pytest.mark.parametrize(("kind", "key"), FIRINGS, ids=[k for k, _ in FIRINGS])
async def test_every_firings_bound_job_records_its_runs_scope(
    harness: RealM01Harness, kind: str, key: str | None
) -> None:
    """A run started by a schedule (or a watcher, an email, the test button) records its scope
    under the firing's own credential, which ``oaf.dequeue_firing_job`` bound to the job row."""
    firing, trigger = await _job_firing(harness, kind, key)
    assert firing.credential == "job"
    run_id = new_id("run")
    await _record(harness, firing, run_id, trigger)
    assert _scopes_of(harness, run_id) == [_tenant_uuid(harness, "A")]


@pytest.mark.parametrize(("kind", "key"), FIRINGS, ids=[k for k, _ in FIRINGS])
async def test_a_firing_credential_used_against_another_trigger_is_refused(
    harness: RealM01Harness, kind: str, key: str | None
) -> None:
    """Trigger A's firing credential naming trigger B, or naming none, writes nothing."""
    firing, trigger = await _job_firing(harness, kind, key)
    await _record(harness, firing, new_id("run"), trigger)  # control
    run_id = new_id("run")
    assert await _refused(harness, firing, run_id, new_id("trg")) == "auth.forbidden"
    assert await _refused(harness, firing, run_id, None) == "auth.forbidden"
    assert _scopes_of(harness, run_id) == []


async def test_a_schedule_firings_job_records_in_its_own_tenant_only(
    harness: RealM01Harness,
) -> None:
    """Cross-tenant: tenant A's schedule credential presented for tenant B writes nothing."""
    firing, trigger = await _job_firing(harness, "schedule_firing", FIRINGS[0][1], "A")
    other, _ = await _job_firing(harness, "schedule_firing", FIRINGS[0][1], "B")
    crossed = firing.model_copy(update={"tenant_id": other.tenant_id})
    run_id = new_id("run")
    with pytest.raises(ApiError):
        await _record(harness, crossed, run_id, trigger)
    assert _scopes_of(harness, run_id) == []
    await _record(harness, firing, run_id, trigger)
    assert _scopes_of(harness, run_id) == [_tenant_uuid(harness, "A")]


async def test_a_finished_schedule_job_starts_nothing_more(harness: RealM01Harness) -> None:
    """The finish revokes the job's credential in the same transaction: after it, a start under
    that credential is refused."""
    firing, trigger = await _job_firing(harness, "schedule_firing", FIRINGS[0][1])
    harness.su.execute(
        "UPDATE oaf.credentials SET revoked = true WHERE hash = %s",
        (firing.credential_hash.get_secret_value(),),
    )
    run_id = new_id("run")
    with pytest.raises(ApiError):
        await _record(harness, firing, run_id, trigger)
    assert _scopes_of(harness, run_id) == []


async def test_bound_firing_jobs_reach_their_trigger_and_a_watcher_its_one_secret(
    harness: RealM01Harness,
) -> None:
    """``authorize`` step 1 (amendment item 5): a schedule, email or test-button firing reaches
    what a webhook firing reaches, its own trigger's firing actions and nothing else; a watcher
    poll reaches those and ``secret.use`` on the one secret its scope names."""
    await harness.declare_actions(ACTIONS + JOB_ACTIONS)
    secret, other_secret = new_id("sec"), new_id("sec")
    other_trigger = TargetRef(kind="trigger", id=new_id("trg"))
    for kind, key in FIRINGS[:3]:
        firing, trigger = await _job_firing(harness, kind, key)
        own = TargetRef(kind="trigger", id=trigger)
        assert await harness.can(firing, "trigger.fire", Target(ref=own)), kind
        assert not await harness.can(firing, "trigger.fire", Target(ref=other_trigger)), kind
        assert not await harness.can(
            firing, "secret.use", Target(ref=TargetRef(kind="secret", id=secret))
        ), kind
    watcher_trigger = new_id("trg")
    watcher = await harness.firing_job("A", "watcher_poll", watcher_trigger, None, secret)
    assert await harness.can(
        watcher, "trigger.fire", Target(ref=TargetRef(kind="trigger", id=watcher_trigger))
    )
    assert not await harness.can(watcher, "trigger.fire", Target(ref=other_trigger))
    assert await harness.can(watcher, "secret.use", Target(ref=TargetRef(kind="secret", id=secret)))
    for action, ref in (
        ("secret.use", TargetRef(kind="secret", id=other_secret)),
        ("secret.replace", TargetRef(kind="secret", id=secret)),
    ):
        assert not await harness.can(watcher, action, Target(ref=ref)), action
    # A watcher with no connection names no secret, and reaches none.
    bare = await harness.firing_job("A", "watcher_poll", new_id("trg"))
    assert not await harness.can(
        bare, "secret.use", Target(ref=TargetRef(kind="secret", id=secret))
    )
