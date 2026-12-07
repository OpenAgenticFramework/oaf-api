# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Invitations (A2), teams, sharing and the member routes on a real database."""

from collections.abc import Awaitable
from datetime import datetime, timedelta, tzinfo
from typing import Any

import pytest
from oaf_kernel.contracts.m01_identity import ActionSpec, Target, TargetRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m01_identity import ACTIONS
from pydantic import SecretStr

from oaf_api.m01_identity import service as service_module
from oaf_api.m01_identity.service import ShareView
from tests.m01.harness import RealM01Harness

INVITATION_DAYS = 7  # A2's window, written out rather than read from the code under test


async def _code(step: Awaitable[Any]) -> str | None:
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


async def _admin_of(harness: RealM01Harness, tenant: str = "A") -> Any:
    email = f"admin-{tenant.lower()}@example.com"
    await harness.member(email, tenant, "admin")
    return await harness.member_context(email, tenant)


def _events(harness: RealM01Harness, tenant: str) -> list[tuple[str, dict[str, Any]]]:
    rows = harness.su.execute(
        "SELECT type, payload FROM m01_identity.outbox WHERE tenant_id = %s ORDER BY id",
        (to_uuid(harness.tenant(tenant), "ten"),),
    ).fetchall()
    return [(r[0], r[1]) for r in rows]


# --- accepting an invitation (A2) ---------------------------------------------------------------


async def test_accept_joins_the_inviting_tenant_with_its_role_and_teams(
    harness: RealM01Harness,
) -> None:
    adm = await _admin_of(harness)
    team = await harness.identity.create_team(adm, "planted-team")
    view = await harness.identity.create_invitation(
        adm, "new@example.com", "builder", [team.team_id]
    )
    assert view.link is not None and view.state == "pending"
    token = view.link.partition("#token=")[2]
    await harness.member("new@example.com", "HOME", "owner")  # the invitee's own workspace
    session = await harness.login("new@example.com", "HOME")
    invitee = await harness.resolve(session)
    assert invitee.tenant_id == harness.tenant("HOME")

    membership = await harness.identity.accept_invitation(invitee, _secret(token))

    members = await harness.identity.list_members(adm, PageParams())
    joined = [m for m in members.items if m.membership_id == membership]
    assert [(m.email, m.role) for m in joined] == [("new@example.com", "builder")]
    in_team = await harness.identity.list_members(adm, PageParams(), team_id=team.team_id)
    assert [m.membership_id for m in in_team.items] == [membership]
    assert _events(harness, "HOME") == []  # nothing lands in the invitee's own tenant
    # The inviting tenant's two events, written in the acceptance's transaction (A110).
    user = invitee.actor.id
    assert _events(harness, "A")[-2:] == [
        (
            "identity.invitation.accepted",
            {"invitation_id": view.invitation_id, "membership_id": membership},
        ),
        (
            "identity.member.added",
            {"membership_id": membership, "user_id": user, "role": "builder", "via": "invitation"},
        ),
    ]
    again = harness.identity.accept_invitation(invitee, _secret(token))
    assert await _code(again) == "auth.invitation_invalid"
    assert len(_events(harness, "A")) == 4  # created, the team, accepted, added: nothing more


async def test_accept_refused_into_a_tenant_that_is_not_active(harness: RealM01Harness) -> None:
    adm = await _admin_of(harness)
    view = await harness.identity.create_invitation(adm, "new@example.com", "viewer")
    token = _secret(view.link.partition("#token=")[2])  # type: ignore[union-attr]
    await harness.member("new@example.com", "HOME", "owner")
    invitee = await harness.resolve(await harness.login("new@example.com", "HOME"))
    before = _events(harness, "A")
    for state in ("suspended", "deleted"):
        await harness.set_tenant("A", state=state)
        refused = harness.identity.accept_invitation(invitee, token)
        assert await _code(refused) == "auth.invitation_invalid", state
    assert _events(harness, "A") == before
    await harness.set_tenant("A", state="active")
    assert await harness.identity.accept_invitation(invitee, token)  # the control


async def test_accept_refusals(harness: RealM01Harness) -> None:
    adm = await _admin_of(harness)
    await harness.member("other@example.com", "HOME", "owner")
    other = await harness.resolve(await harness.login("other@example.com", "HOME"))

    mismatch = await harness.identity.create_invitation(adm, "someone@example.com", "viewer")
    token = _secret(mismatch.link.partition("#token=")[2])  # type: ignore[union-attr]
    assert await _code(harness.identity.accept_invitation(other, token)) == (
        "auth.invitation_email_mismatch"
    )

    expiring = await harness.identity.create_invitation(adm, "other@example.com", "viewer")
    await harness.advance(timedelta(days=7, seconds=1))
    other = await harness.resolve(await harness.login("other@example.com", "HOME"))
    token = _secret(expiring.link.partition("#token=")[2])  # type: ignore[union-attr]
    assert await _code(harness.identity.accept_invitation(other, token)) == (
        "auth.invitation_expired"
    )

    adm = await harness.member_context("admin-a@example.com", "A")
    revoked = await harness.identity.create_invitation(adm, "other@example.com", "viewer")
    await harness.identity.revoke_invitation(adm, revoked.invitation_id)
    token = _secret(revoked.link.partition("#token=")[2])  # type: ignore[union-attr]
    assert await _code(harness.identity.accept_invitation(other, token)) == (
        "auth.invitation_invalid"
    )
    unknown = _secret("not-a-token")
    assert await _code(harness.identity.accept_invitation(other, unknown)) == (
        "auth.invitation_invalid"
    )


async def test_accept_refused_for_existing_member_and_for_non_session(
    harness: RealM01Harness,
) -> None:
    adm = await _admin_of(harness)
    view = await harness.identity.create_invitation(adm, "late@example.com", "viewer")
    token = _secret(view.link.partition("#token=")[2])  # type: ignore[union-attr]
    await harness.member("late@example.com", "A", "viewer")  # joined some other way since
    late = await harness.resolve(await harness.login("late@example.com", "A"))
    assert await _code(harness.identity.accept_invitation(late, token)) == "auth.already_member"
    job = await harness.context("A", "job")
    assert await _code(harness.identity.accept_invitation(job, token)) == (
        "auth.credential_kind_not_accepted"
    )


async def test_deleted_team_leaves_the_invitation_before_acceptance(
    harness: RealM01Harness,
) -> None:
    adm = await _admin_of(harness)
    keep = await harness.identity.create_team(adm, "keep")
    gone = await harness.identity.create_team(adm, "gone")
    view = await harness.identity.create_invitation(
        adm, "new@example.com", "viewer", [keep.team_id, gone.team_id]
    )
    await harness.identity.delete_team(adm, gone.team_id)
    await harness.member("new@example.com", "HOME", "owner")
    invitee = await harness.resolve(await harness.login("new@example.com", "HOME"))
    token = _secret(view.link.partition("#token=")[2])  # type: ignore[union-attr]
    membership = await harness.identity.accept_invitation(invitee, token)
    in_team = await harness.identity.list_members(adm, PageParams(), team_id=keep.team_id)
    assert [m.membership_id for m in in_team.items] == [membership]


# --- invitations, roles and members -------------------------------------------------------------


async def test_invitation_refusals(harness: RealM01Harness) -> None:
    adm = await _admin_of(harness)
    await harness.member("there@example.com", "A", "viewer")
    assert await _code(harness.identity.create_invitation(adm, "there@example.com", "viewer")) == (
        "auth.already_member"
    )
    other_team = await harness.identity.create_team(await _admin_of(harness, "B"), "theirs")
    step = harness.identity.create_invitation(adm, "x@example.com", "viewer", [other_team.team_id])
    assert await _code(step) == "auth.team_not_found"  # another tenant's team is not found
    builder = await harness.context("A", "session", "builder")
    assert await _code(harness.identity.create_invitation(builder, "y@example.com", "viewer")) == (
        "auth.forbidden"
    )


async def test_admin_cannot_change_or_remove_an_owner(harness: RealM01Harness) -> None:
    adm = await _admin_of(harness)
    owner = await harness.member("own@example.com", "A", "owner")
    await harness.member("own2@example.com", "A", "owner")
    assert await _code(harness.identity.update_member_role(adm, owner, "viewer")) == (
        "auth.role_too_high"
    )
    assert await _code(harness.identity.remove_member(adm, owner)) == "auth.role_too_high"


async def test_removed_member_loses_its_teams_shares_and_sessions(
    harness: RealM01Harness,
) -> None:
    await harness.declare_actions(ACTIONS)
    adm = await _admin_of(harness)
    team = await harness.identity.create_team(adm, "t")
    gone = await harness.member("gone@example.com", "A", "builder")
    await harness.identity.add_team_member(adm, team.team_id, gone)
    gone_ctx = await harness.member_context("gone@example.com", "A")
    await harness.identity.remove_member(adm, gone)
    assert not await harness.is_live(gone_ctx)
    in_team = await harness.identity.list_members(adm, PageParams(), team_id=team.team_id)
    assert in_team.items == []
    assert await _code(harness.identity.remove_member(adm, gone)) == "auth.membership_not_found"


async def test_member_of_another_tenant_is_not_found(harness: RealM01Harness) -> None:
    adm = await _admin_of(harness)
    theirs = await harness.member("b@example.com", "B", "viewer")
    assert await _code(harness.identity.update_member_role(adm, theirs, "builder")) == (
        "auth.membership_not_found"
    )
    assert await _code(harness.identity.remove_member(adm, theirs)) == "auth.membership_not_found"
    team = await harness.identity.create_team(adm, "t")
    assert await _code(harness.identity.add_team_member(adm, team.team_id, theirs)) == (
        "auth.membership_not_found"
    )


async def test_team_names_unique_per_tenant(harness: RealM01Harness) -> None:
    adm = await _admin_of(harness)
    await harness.identity.create_team(adm, "same")
    assert await _code(harness.identity.create_team(adm, "same")) == "auth.team_name_taken"
    await harness.identity.create_team(await _admin_of(harness, "B"), "same")


# --- sharing ------------------------------------------------------------------------------------


async def test_set_access_shares_within_the_tenant_only(harness: RealM01Harness) -> None:
    await harness.declare_actions(ACTIONS)
    maker = await harness.context("A", "session", "builder")
    reader_id = await harness.user("reader@example.com")
    await harness.member("reader@example.com", "A", "viewer")
    outsider = await harness.user("out@example.com")
    await harness.member("out@example.com", "B", "owner")
    agent = TargetRef(kind="agent", id="age_" + "a" * 32)
    await harness.register(maker, agent)

    share = ShareView(user_id=reader_id, actions=["agent.read"])
    access = await harness.identity.set_resource_access(maker, "agent", agent.id, [share])
    assert [(s.user_id, s.actions) for s in access.shares] == [(reader_id, ["agent.read"])]
    reader = await harness.member_context("reader@example.com", "A")
    assert await harness.can(reader, "agent.read", Target(ref=agent))

    other = ShareView(user_id=outsider, actions=["agent.read"])
    step = harness.identity.set_resource_access(maker, "agent", agent.id, [other])
    assert await _code(step) == "auth.membership_not_found"
    for action in ("connection.use", "run.start", "agent.unknown"):
        bad = ShareView(user_id=reader_id, actions=[action])
        step = harness.identity.set_resource_access(maker, "agent", agent.id, [bad])
        assert await _code(step) == "auth.action_not_shareable", action
    stranger = await harness.context("A", "session", "builder")
    step = harness.identity.set_resource_access(stranger, "agent", agent.id, [])
    assert await _code(step) == "auth.resource_not_found"
    b_admin = await _admin_of(harness, "B")
    assert await _code(harness.identity.get_resource_access(b_admin, "agent", agent.id)) == (
        "auth.resource_not_found"
    )


async def test_unregistered_action_is_refused(harness: RealM01Harness) -> None:
    await harness.declare_actions([ActionSpec(name="agent.read", min_role="viewer")])
    owner = await harness.context("A", "session", "owner")
    assert await harness.can(owner, "agent.read")
    assert not await harness.can(owner, "agent.never_declared")


# --- HTTP ---------------------------------------------------------------------------------------


async def test_list_members_over_http(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    await harness.member("b@example.com", "B", "viewer")
    reply = await harness.http("listMembers", session=await harness.login("ana@example.com"))
    assert reply.status == 200, reply.body
    assert [m["email"] for m in reply.body["items"]] == ["ana@example.com"]
    job = await harness.bearer("job", "A", subject="job_" + "9" * 32)
    refused = await harness.http(
        "listMembers", headers={"Authorization": f"Bearer {job.get_secret_value()}"}
    )
    assert (refused.status, refused.error_code) == (403, "auth.credential_kind_not_accepted")
    nobody = await harness.http("listMembers", headers={"Authorization": "Bearer nope"})
    assert (nobody.status, nobody.error_code) == (401, "auth.unauthenticated")


def _secret(value: str) -> SecretStr:
    return SecretStr(value)


@pytest.mark.parametrize(
    "skew",
    [timedelta(days=INVITATION_DAYS + 1), -timedelta(days=INVITATION_DAYS + 1)],
    ids=["process-clock-ahead", "process-clock-behind"],
)
async def test_the_invitation_state_shown_is_the_databases_reading(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch, skew: timedelta
) -> None:
    """``listInvitations``' state comes from ``now()`` in the reading transaction (oaf-api#223).

    It is a label, not a gate -- ``oaf.add_membership`` compares ``expires_at <= now()`` itself and
    raises OA002 -- but a label from this process's clock beside a refusal from the database's is
    two answers to one question, and what a caller sees is a "pending" invitation answered 410.
    It is also the filter behind ``?state=pending``, so a skewed replica hid live invitations from
    a list and offered dead ones.

    The process clock is skewed past the whole window in both directions: ahead, a fresh
    invitation would read ``expired``; behind, one the database has already expired would read
    ``pending``. Both rows are present in each run, so neither direction can pass by answering
    the same label for everything.
    """
    adm = await _admin_of(harness)
    await harness.identity.create_invitation(adm, "live@example.com", "viewer")
    dead = await harness.identity.create_invitation(adm, "dead@example.com", "viewer")
    # Past the window as the *database* measures it, by moving the row rather than a clock.
    harness.su.execute(
        "UPDATE m01_identity.invitations SET expires_at = now() - interval '1 second' "
        "WHERE id = %s",
        (to_uuid(dead.invitation_id, "inv"),),
    )
    monkeypatch.setattr(service_module, "datetime", _skewed_datetime(skew))

    page = await harness.identity.list_invitations(adm, PageParams(limit=50))
    states = {i.email: i.state for i in page.items}
    assert states == {"live@example.com": "pending", "dead@example.com": "expired"}, states

    only_pending = await harness.identity.list_invitations(adm, PageParams(limit=50), "pending")
    assert [i.email for i in only_pending.items] == ["live@example.com"]
    only_expired = await harness.identity.list_invitations(adm, PageParams(limit=50), "expired")
    assert [i.email for i in only_expired.items] == ["dead@example.com"]


def _skewed_datetime(offset: timedelta) -> type[datetime]:
    """``service.py``'s ``datetime``, with ``now`` ``offset`` out. Nothing there decides an
    invitation's state any more, and a test that skews it and still passes says so."""

    class _Skewed(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return datetime.now(tz) + offset

    return _Skewed
