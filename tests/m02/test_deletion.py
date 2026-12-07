# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The deletion transaction and restore, beyond what the contract suite asserts (oaf-api#125).

The suite drives the self-deletion's atomicity and the restore's happy paths. What it does not
reach, and this does:

* **the order of the steps as they really committed**, read from the database by the harness's
  probes -- including the one place it differs from the suite's ``DELETION_STEPS``;
* **the audit entry rolls back with a failed deletion**, at every step: the suite's atomicity test
  checks the state, the key, the tombstone and the events, not the audit log, and an entry that
  outlived a deletion that never happened would be a false record;
* **the publisher's deletion of its buyer** at every step, which the suite exercises only on its
  happy path;
* the refusals a caller can reach: a session that is not an owner's, a credential kind the
  operation does not admit, a tenant in the wrong state, a suspended tenant deleting itself;
* restore's two key paths (T16) and a suspension that survives a delete-and-restore.
"""

from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m02_tenancy import DELETION_STEPS

from tests.m02.harness import RealM02Harness, value_hash


async def _owned(harness: RealM02Harness, name: str) -> tuple[str, str, Any]:
    tenant = await harness.seed_tenant(name)
    user = await harness.user()
    return tenant, user, await harness.member(tenant, "owner", user=user)


async def _refused(call: Any) -> tuple[str, int]:
    with pytest.raises(ApiError) as refused:
        await call
    return refused.value.code, refused.value.status


def _state(harness: RealM02Harness, tenant: str) -> str:
    row = harness.su.execute(
        "SELECT state FROM m02_tenancy.tenants WHERE id = %s", (to_uuid(tenant, "ten"),)
    ).fetchone()
    assert row is not None, tenant
    return str(row[0])


async def _audit_actions(harness: RealM02Harness, tenant: str) -> list[str]:
    return [a.action for a in await harness.audit() if a.tenant_id == tenant]


# --- the self-deletion ---------------------------------------------------------------------------


async def test_the_steps_commit_in_this_order_and_credentials_go_last(
    harness: RealM02Harness,
) -> None:
    """Measured, not reported: each step's own write, in the order the database saw them.

    The contract's ordering exists for one reason it states: every RLS policy re-derives the
    tenant from a live credential row, so the audit entry, the event and the tombstone must be
    written **before** the credentials go. Those are asserted as such. The rest of the order is
    asserted exactly too, because it is what ships, and it differs from the suite's
    ``DELETION_STEPS`` in one place: A62 writes the tombstone itself --
    ``oaf.enqueue_tenant_purge()`` is executable by A62's owner only -- so it precedes the audit
    entry and the key destruction.
    """
    tenant, _, owner = await _owned(harness, "Home")
    await harness.tenancy.delete_current_tenant(owner, "Home")
    steps = await harness.deletion_steps(tenant)
    assert steps == [
        "state",
        "event",
        "enqueue_tenant_purge",
        "audit",
        "destroy_tenant_keys",
        "revoke_tenant_credentials",
    ]
    assert sorted(steps) == sorted(DELETION_STEPS), "a step of the contract did not run"
    assert steps[-1] == "revoke_tenant_credentials"
    assert steps[0] == "state"

    # The entry is the tenant's own, and the event says the owner did it.
    assert "tenant.deleted" in await _audit_actions(harness, tenant)
    deleted = [e for e in await harness.events() if e.type == "tenancy.tenant.deleted"]
    assert [(e.tenant_id, e.payload["by"]) for e in deleted] == [(tenant, "owner")]


async def test_a_failure_at_any_step_leaves_no_audit_entry_either(harness: RealM02Harness) -> None:
    """The audit entry is written on the deletion's own connection, so it rolls back with it.

    Asserted at every step, including the ones before the audit is written -- for those, the
    point is that the forced failure really stopped the transaction there.
    """
    for step in DELETION_STEPS:
        tenant, _, owner = await _owned(harness, "Home")
        await harness.fail_step(step)
        code, status = await _refused(harness.tenancy.delete_current_tenant(owner, "Home"))
        assert (code, status) == ("platform.internal", 500), step
        assert await _audit_actions(harness, tenant) == [], step
        assert await harness.deletion_steps(tenant) == [], step
        assert _state(harness, tenant) == "active", step
        assert await harness.key_versions(tenant) == [1], step
        assert await harness.live_credentials(tenant) >= 1, step
    # The control: the same harness, told nothing, records a whole deletion -- so an empty list
    # above means "rolled back" and not "the probes saw nothing".
    tenant, _, owner = await _owned(harness, "Home")
    await harness.tenancy.delete_current_tenant(owner, "Home")
    assert len(await harness.deletion_steps(tenant)) == len(DELETION_STEPS)
    assert await _audit_actions(harness, tenant) == ["tenant.deleted"]


async def test_only_an_owners_session_deletes_or_restores(harness: RealM02Harness) -> None:
    tenant, _, owner = await _owned(harness, "Home")
    admin = await harness.member(tenant, "admin")
    assert await _refused(harness.tenancy.delete_current_tenant(admin, "Home")) == (
        "auth.forbidden",
        403,
    )
    key = await harness.context(tenant, "api_key", "owner")
    assert await _refused(harness.tenancy.delete_current_tenant(key, "Home")) == (
        "auth.credential_kind_not_accepted",
        403,
    )
    assert await _refused(harness.tenancy.restore_current_tenant(key)) == (
        "auth.credential_kind_not_accepted",
        403,
    )
    assert _state(harness, tenant) == "active"
    # A live tenant has nothing to restore.
    assert await _refused(harness.tenancy.restore_current_tenant(owner)) == (
        "tenant.invalid_state",
        409,
    )
    await harness.tenancy.delete_current_tenant(owner, "Home")
    # A deleted tenant has nothing more to delete.
    restore = await harness.restore_session(owner.actor.id, tenant)
    assert await _refused(harness.tenancy.delete_current_tenant(restore, "Home")) == (
        "tenant.invalid_state",
        409,
    )
    # And the admin, with a live session of its own, cannot restore it. Built rather than
    # admitted -- M1 admits no session but an owner's into a deleted tenant -- so this reaches A63's
    # own owner check, which is the backstop being tested.
    value = harness.m01._seed("session", tenant, to_uuid(admin.actor.id, "usr"))  # noqa: SLF001
    live_admin = TenantContext(
        tenant_id=tenant,
        actor=admin.actor,
        credential="session",
        credential_hash=value_hash(value),
        source="ui",
        request_id=new_id("req"),
    )
    assert await _refused(harness.tenancy.restore_current_tenant(live_admin)) == (
        "auth.forbidden",
        403,
    )
    assert _state(harness, tenant) == "deleted"


async def test_a_suspended_tenant_cannot_delete_itself(harness: RealM02Harness) -> None:
    """Deletion is not among section 3's exceptions to "every state-changing call in a suspended
    tenant is refused": reads, the owner's export, restore and reactivation."""
    tenant, _, owner = await _owned(harness, "Home")
    await harness.suspend(tenant, "operator")
    assert await _refused(harness.tenancy.delete_current_tenant(owner, "Home")) == (
        "tenant.suspended",
        403,
    )
    assert _state(harness, tenant) == "suspended"
    assert await harness.deletion_steps(tenant) == []


# --- the publisher deleting its buyer ------------------------------------------------------------

BUYER_STEPS = (
    "state",
    "event",
    "destroy_tenant_keys",
    "enqueue_tenant_purge",
    "revoke_tenant_credentials",
)


async def test_a_buyer_deletion_is_atomic_at_every_step_and_audited_in_the_publishers_log(
    harness: RealM02Harness,
) -> None:
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    for step in BUYER_STEPS:
        buyer = (await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")).tenant.id
        await harness.fail_step(step)
        code, _ = await _refused(harness.tenancy.delete_buyer_tenant(publisher, buyer))
        assert code == "platform.internal", step
        assert _state(harness, buyer) == "active", step
        assert await harness.key_versions(buyer) == [1], step
        assert not await harness.tombstoned(buyer), step
        assert await harness.deletion_steps(buyer) == [], step
        assert "tenant.buyer_deleted" not in await _audit_actions(harness, publisher.tenant_id), (
            step
        )

    buyer = (await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")).tenant.id
    out = await harness.tenancy.delete_buyer_tenant(publisher, buyer)
    assert (out.id, out.state) == (buyer, "deleted")
    assert await harness.deletion_steps(buyer) == list(BUYER_STEPS)
    entries = [
        a
        for a in await harness.audit()
        if a.scope == "tenant" and a.action == "tenant.buyer_deleted"
    ]
    assert [(a.tenant_id, a.target_id) for a in entries] == [(publisher.tenant_id, buyer)]
    # Minor m10: the buyer's own log gets no entry.
    assert await _audit_actions(harness, buyer) == []
    # And the publisher is untouched: still active, its key, its own deletion steps empty.
    assert _state(harness, publisher.tenant_id) == "active"
    assert await harness.key_versions(publisher.tenant_id) == [1]
    assert await harness.deletion_steps(publisher.tenant_id) == []


async def test_a_buyer_deletion_tells_a_publisher_nothing_about_other_workspaces(
    harness: RealM02Harness,
) -> None:
    """Its own id, a stranger's, a malformed one and an unused one all answer the same."""
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    stranger = await harness.seed_tenant("Other")
    for target in (
        publisher.tenant_id,
        stranger,
        "ten_0192f0aa4c3b7d6e8f9a0b1c2d3e4f50",
        "not-a-tenant",
    ):
        assert await _refused(harness.tenancy.delete_buyer_tenant(publisher, target)) == (
            "tenant.not_found",
            404,
        ), target
    assert _state(harness, stranger) == "active"
    assert _state(harness, publisher.tenant_id) == "active"


# --- restore -------------------------------------------------------------------------------------


async def test_restore_of_a_signup_whose_key_never_existed_queues_the_key_job(
    harness: RealM02Harness,
) -> None:
    """T16: the restore enqueues a fresh ``create_tenant_key`` job instead of creating a key, and
    the key worker then creates version 1 -- it is not created twice."""
    user = await harness.user()
    tenant = (await harness.tenancy.create_personal_tenant("Ana", "en", user)).id
    owner = await harness.session(user, tenant)
    await harness.tenancy.delete_current_tenant(owner, "Ana")
    assert await harness.run_key_worker() == 0  # the deletion cancelled the sign-up's job
    out = await harness.tenancy.restore_current_tenant(await harness.restore_session(user, tenant))
    assert out.state == "active"
    assert await harness.key_versions(tenant) == []  # not created by the restore itself
    assert await harness.run_key_worker() == 1
    assert await harness.key_versions(tenant) == [1]


async def test_a_suspended_buyer_deleted_and_restored_comes_back_suspended(
    harness: RealM02Harness,
) -> None:
    """Ruled on oaf-api#124: a delete-and-restore cannot undo a suspension. It still gets a key."""
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    buyer = (await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")).tenant.id
    user = await harness.user()
    await harness.member(buyer, "owner", user=user)
    await harness.tenancy.suspend_buyer(publisher, buyer, "unpaid")
    await harness.tenancy.delete_buyer_tenant(publisher, buyer)
    out = await harness.tenancy.restore_current_tenant(await harness.restore_session(user, buyer))
    assert out.state == "suspended"
    assert _state(harness, buyer) == "suspended"
    assert await harness.key_versions(buyer) == [1]
    assert "tenant.restored" in await _audit_actions(harness, buyer)


async def test_a_buyer_restore_under_a_deleted_publisher_names_the_reason(
    harness: RealM02Harness,
) -> None:
    """oaf-api#219 (coordinator ruling 2026-11-05, option A), through the real service.

    The publisher deletes its buyer and then itself -- A62's ``tenant.has_buyers`` check passes,
    because the buyer is ``deleted`` -- and the buyer's owner then restores inside the buyer's own
    grace. The answer is ``tenant.invalid_state`` with 409, the code A63 already gives a target
    whose state does not allow the call, and ``details.reason`` says **which** state refused it:
    the generic message alone cannot be told from "this workspace is not deleted". The buyer stays
    deleted, so nothing restores its key and its data goes at its own grace end.
    """
    pub_user = await harness.user()
    publisher = await harness.member(
        await harness.seed_tenant("Pub", is_publisher=True), "owner", user=pub_user
    )
    buyer = (await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")).tenant.id
    user = await harness.user()
    await harness.member(buyer, "owner", user=user)

    await harness.tenancy.delete_buyer_tenant(publisher, buyer)
    await harness.tenancy.delete_current_tenant(publisher, "Pub")
    restore = await harness.restore_session(user, buyer)

    with pytest.raises(ApiError) as refused:
        await harness.tenancy.restore_current_tenant(restore)
    assert (refused.value.code, refused.value.status) == ("tenant.invalid_state", 409)
    assert refused.value.details == {"reason": "publisher_deleted"}
    assert _state(harness, buyer) == "deleted"
    assert "tenant.restored" not in await _audit_actions(harness, buyer)
