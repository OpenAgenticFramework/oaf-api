# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every operation that changes what a live bearer may do must tell M1's admission cache.

M1 holds an admission for a few seconds. One operation that changes a tenant's lifecycle without
announcing it re-opens, under another name, exactly the window the suspension fix closed -- and it
would be invisible: the operation returns 200, the state is right in the database, and only a
bearer presented within the TTL behaves wrongly.

So this does not test the five known mutators by name. It **enumerates** the module's own surface
and requires each operation to be one of two things: one that announced a change, or one that
refused to do anything. A sixth mutator added later with no announcement fails here on the day it
is added, which is the only moment it is cheap to fix.
"""

from collections.abc import Awaitable, Callable

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams

from oaf_api.m02_tenancy.service import PostgresTenancy
from tests.m02.harness import RealM02Harness

# Every public operation of the service, with how to call it. Reads are listed too: the point of
# the list is that it is the WHOLE surface, so a method missing from it is caught below rather
# than quietly untested.
#
# The expectation is not "this one announces" but "this one announces or does nothing at all",
# because the operations this task does not build answer 503 and must not be mistaken for
# operations that change a tenant silently.
MUTATORS = (
    "create_buyer_tenant",
    "suspend_buyer",
    "reactivate_buyer",
    "suspend_as_operator",
    "reactivate_as_operator",
    "set_publisher_status_as_operator",
    "delete_current_tenant",
    "delete_buyer_tenant",
    "restore_current_tenant",
)
# Not operations: the three setters that attach a collaborator after construction, needed because
# M13's audit log, M1's authorizer and this service form a cycle that has to be broken somewhere.
# ``joined`` lends M1's sign-up transaction to ``create_personal_tenant`` (oaf-api#128).
# ``use_exports`` attaches the export's sources (oaf-api#31) and ``drain_exports`` waits for the
# exports this process started; neither is an operation.
WIRING = frozenset(
    {
        "notify_changes_to",
        "use_audit",
        "use_vault",
        "use_authorizer",
        "use_exports",
        "drain_exports",
        "joined",
    }
)
READS = (
    "get_tenant_state",
    "get_buyer_tenant",
    "list_buyer_tenants",
    "list_workspaces_for_operator",
    # A141 (oaf-api#131): the caller's own memberships, for M1's listMyMemberships; writes nothing.
    "list_my_workspaces",
    "start_export",
    "get_export",
    "create_personal_tenant",
    # A178: a new workspace of the caller's own. Like create_personal_tenant it makes a tenant no
    # live bearer holds yet, so no admission changes and there is nothing to announce.
    "create_my_workspace",
    "delegation_actions",
)
# PublisherAccess and SupportGrants (oaf-api#138, mixed in from ``access.py``). None changes a
# tenant's lifecycle, which is all the admission cache holds: a grant's state and a delegation's
# revocation are read live, by A109 and by ``scope_transaction``, at every data access.
ACCESS = (
    "may_publisher",
    "issue_delegation_token",
    "issue_install_delegation",
    "record_installation_access",
    "end_installation_access",
    "request",
    "decide",
    "revoke",
    "list_for_buyer",
    "list_for_publisher",
)


def test_the_list_above_is_the_whole_public_surface() -> None:
    """A method the module gains must land in one of the two lists, not in neither.

    Without this the enumeration below is a list of the operations somebody remembered, which is
    the failure mode it exists to prevent.
    """
    # Every class it is built from, not only its own body: a method a mixin brings is as public.
    public = {
        name
        for cls in PostgresTenancy.__mro__
        if cls is not object
        for name in vars(cls)
        if not name.startswith("_") and callable(getattr(PostgresTenancy, name))
    }
    assert public - WIRING == set(MUTATORS) | set(READS) | set(ACCESS)


@pytest.fixture
def announced(harness: RealM02Harness) -> list[str]:
    """Every tenant id the service announced a change for, in order."""
    seen: list[str] = []
    harness.service.notify_changes_to(seen.append)
    return seen


async def test_every_mutator_announces_its_change_or_refuses_to_act(
    harness: RealM02Harness, announced: list[str]
) -> None:
    """Each mutator, driven to a change that really commits, must have announced -- and named the
    tenant whose admissions changed, which is the one whose bearer must stop being admitted.

    The three deletion operations used to answer 503 here and so passed as "refused". They work
    now (oaf-api#125), so they are driven to success like the others; a refusal is still accepted
    only as ``platform.unavailable``, which is a module that is not wired and changed nothing.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    buyer = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    gone = await harness.tenancy.create_buyer_tenant(publisher, "Gone", "en")
    workspace = await harness.seed_tenant("Work")
    operator = await harness.operator()
    home = await harness.seed_tenant("Home")
    home_owner = await harness.user()
    owner = await harness.member(home, "owner", user=home_owner)

    async def restore() -> object:
        # The restore session exists only once the deletion above has committed.
        return await harness.tenancy.restore_current_tenant(
            await harness.restore_session(home_owner, home)
        )

    # Built lazily and run in this order: the restore needs the deletion before it.
    calls: dict[str, tuple[Callable[[], Awaitable[object]], str | None]] = {
        # create_buyer_tenant has no prior admission to invalidate -- the tenant did not exist a
        # moment ago -- so it is the one mutator that legitimately announces nothing. Called here
        # anyway, because "it did not need to" is a claim worth re-checking if it ever changes.
        "create_buyer_tenant": (
            lambda: harness.tenancy.create_buyer_tenant(publisher, "Second", "en"),
            None,
        ),
        "suspend_buyer": (
            lambda: harness.tenancy.suspend_buyer(publisher, buyer.tenant.id, None),
            buyer.tenant.id,
        ),
        "reactivate_buyer": (
            lambda: harness.tenancy.reactivate_buyer(publisher, buyer.tenant.id),
            buyer.tenant.id,
        ),
        "suspend_as_operator": (
            lambda: harness.tenancy.suspend_as_operator(operator, workspace, None),
            workspace,
        ),
        "reactivate_as_operator": (
            lambda: harness.tenancy.reactivate_as_operator(operator, workspace),
            workspace,
        ),
        "set_publisher_status_as_operator": (
            lambda: harness.tenancy.set_publisher_status_as_operator(operator, workspace, True),
            workspace,
        ),
        "delete_buyer_tenant": (
            lambda: harness.tenancy.delete_buyer_tenant(publisher, gone.tenant.id),
            gone.tenant.id,
        ),
        "delete_current_tenant": (
            lambda: harness.tenancy.delete_current_tenant(owner, "Home"),
            home,
        ),
        "restore_current_tenant": (restore, home),
    }
    assert set(calls) == set(MUTATORS)

    silent_changes: list[str] = []
    wrong_tenant: dict[str, list[str]] = {}
    for name, (call, expected) in calls.items():
        before = len(announced)
        try:
            await call()
        except ApiError as exc:
            # Refused: it changed nothing, so it owes no announcement. Only "not wired" counts;
            # any other refusal means the setup above is wrong and this test proved nothing.
            if exc.code != "platform.unavailable":
                raise
            continue
        named = announced[before:]
        if expected is None:
            continue
        if not named:
            silent_changes.append(name)
        elif named != [expected]:
            wrong_tenant[name] = named
    assert silent_changes == [], silent_changes
    assert wrong_tenant == {}, wrong_tenant


async def test_an_announcement_names_the_tenant_whose_admission_must_be_dropped(
    harness: RealM02Harness, announced: list[str]
) -> None:
    """The buyer, not the publisher that acted.

    An announcement naming the caller would drop the wrong cache entries and leave the suspended
    tenant's bearer admitted -- the original defect, with an invalidation call in front of it.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    buyer = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    announced.clear()
    await harness.tenancy.suspend_buyer(publisher, buyer.tenant.id, None)
    assert announced == [buyer.tenant.id]
    assert publisher.tenant_id not in announced


async def test_a_failing_observer_does_not_fail_a_change_that_committed(
    harness: RealM02Harness,
) -> None:
    """And the change really did commit, which is the half that makes swallowing defensible."""

    def explode(_: str) -> None:
        raise RuntimeError("the cache hint failed")

    harness.service.notify_changes_to(explode)
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    buyer = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    state = await harness.tenancy.suspend_buyer(publisher, buyer.tenant.id, None)
    assert state.state == "suspended"
    page = await harness.tenancy.list_buyer_tenants(publisher, PageParams(), "suspended")
    assert [item.id for item in page.items] == [buyer.tenant.id]


async def test_a_suspended_tenant_cannot_change_anything(harness: RealM02Harness) -> None:
    """Invariant 4's other half: reads work, changes do not.

    The two suite names that cover this are deselected because they issue a delegation
    (oaf-api#138), which left ``DEFINER_CODES["tenant.suspended"]`` unreached by any running test
    in this change -- a code in the translation table that nothing proved a definer ever raises.
    None of this needs a delegation.
    """
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    buyer = await harness.tenancy.create_buyer_tenant(publisher, "Acme", "en")
    await harness.suspend(publisher.tenant_id, "operator")

    for call in (
        harness.tenancy.create_buyer_tenant(publisher, "Another", "en"),
        harness.tenancy.suspend_buyer(publisher, buyer.tenant.id, None),
    ):
        with pytest.raises(ApiError) as refused:
            await call
        assert (refused.value.code, refused.value.status) == ("tenant.suspended", 403)

    # Reads still work, which is the half that makes the refusals above mean "suspended" rather
    # than "broken": 6.2 says an owner can still sign in, read and export.
    assert (await harness.tenancy.get_tenant_state(publisher)).state == "suspended"
    page = await harness.tenancy.list_buyer_tenants(publisher, PageParams())
    assert [item.id for item in page.items] == [buyer.tenant.id]

    # And the publisher can change things again once an operator reactivates it.
    await harness.tenancy.reactivate_as_operator(await harness.operator(), publisher.tenant_id)
    assert (await harness.tenancy.suspend_buyer(publisher, buyer.tenant.id, None)).state == (
        "suspended"
    )
