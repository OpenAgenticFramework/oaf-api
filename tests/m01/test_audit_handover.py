# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every M1 change writes a real audit row (oaf-api#9, the Task 21 handover).

Until this task M1 wrote to the kernel's ``FakeObservability``, so "M1 audits its changes" was
asserted against a recorder that cannot be wrong. Here M1 runs with this repository's
``PostgresAuditLog`` in that seam and the rows are read back out of
``m13_observability.audit_entries`` — the stream a tenant's admin will read.

What each case holds M1 to: **one** row per change, in the caller's tenant, carrying the
credential's own ``source`` and ``actor`` (ruling R5).

Each case is two phases, and the split is load-bearing. ``prepare`` does everything the change
needs and returns the credential plus the one call under test; the row count is taken between the
two. Written as a single function it would have counted its own setup: ``revoke_invitation`` needs
an invitation, creating one is itself an audited change, and "exactly one row" then quietly means
two.
"""

from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m01_identity import ACTIONS

from oaf_api.m01_identity.service import (
    RESET_AUDIT_ACTION,
    RESET_REFUSED_AUDIT_ACTION,
    ShareView,
)
from tests.dbsupport import Install
from tests.m13.harness import RealObservabilityHarness

# What the change under test needs, and the change itself.
Change = Callable[[], Awaitable[object]]
Prepare = Callable[[RealObservabilityHarness], Awaitable[tuple[TenantContext, Change]]]

AGENT = TargetRef(kind="agent", id="age_" + "a" * 32)


@pytest.fixture
async def observability(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _owner(h: RealObservabilityHarness) -> TenantContext:
    """An owner session of tenant ``a``. Minting it is setup, so its own rows go to the fake."""
    return await h.context("a", "session", "owner")


async def _member(h: RealObservabilityHarness, label: str) -> str:
    """A membership planted behind the wall: no change happened, so there is nothing to audit."""
    return await h.m01.member(f"{label}@example.test", "a", "viewer")


# --- the operations, one per audited change in M1's service --------------------------------------


async def _role_changed(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx, membership = await _owner(h), await _member(h, "role")
    return ctx, lambda: h.m01.identity.update_member_role(ctx, membership, "admin")


async def _member_removed(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx, membership = await _owner(h), await _member(h, "gone")
    return ctx, lambda: h.m01.identity.remove_member(ctx, membership)


async def _invitation_created(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx = await _owner(h)
    return ctx, lambda: h.m01.identity.create_invitation(ctx, "invited@example.test", "viewer")


async def _invitation_revoked(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx = await _owner(h)
    # Creating it is an audited change of its own, which is why it happens in prepare.
    view = await h.m01.identity.create_invitation(ctx, "revoked@example.test", "viewer")
    return ctx, lambda: h.m01.identity.revoke_invitation(ctx, view.invitation_id)


async def _team_created(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx = await _owner(h)
    return ctx, lambda: h.m01.identity.create_team(ctx, "made")


async def _team_updated(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx, team = await _owner(h), await h.m01.team("a", "before", [])
    return ctx, lambda: h.m01.identity.update_team(ctx, team, "after")


async def _team_deleted(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx, team = await _owner(h), await h.m01.team("a", "doomed", [])
    return ctx, lambda: h.m01.identity.delete_team(ctx, team)


async def _team_member_added(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx = await _owner(h)
    membership = await _member(h, "joiner")
    team = await h.m01.team("a", "crew", [])
    return ctx, lambda: h.m01.identity.add_team_member(ctx, team, membership)


async def _team_member_removed(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx = await _owner(h)
    email = "leaver@example.test"
    await h.m01.member(email, "a", "viewer")
    # Planted into the team behind the wall, so joining is not a change this case has to count.
    team = await h.m01.team("a", "crew", [email])
    membership = h.m01.membership(email, "a")
    return ctx, lambda: h.m01.identity.remove_team_member(ctx, team, membership)


async def _share_changed(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx = await _owner(h)
    await h.m01.declare_actions(ACTIONS)
    reader = await h.m01.user("reader@example.test")
    await h.m01.member("reader@example.test", "a", "viewer")
    await h.m01.register(ctx, AGENT)
    shares = [ShareView(user_id=reader, actions=["agent.read"])]
    return ctx, lambda: h.m01.identity.set_resource_access(ctx, "agent", AGENT.id, shares)


async def _api_key_created(h: RealObservabilityHarness) -> tuple[TenantContext, Change]:
    ctx = await _owner(h)
    expires = datetime.now(UTC) + timedelta(days=1)
    return ctx, lambda: h.m01.identity.create_api_key(ctx, "minted", "viewer", expires)


async def _password_reset_link_created(
    h: RealObservabilityHarness,
) -> tuple[TenantContext, Change]:
    # Not an event (M01 section 4 declares none), but audited all the same (oaf-api#268), and
    # written on the token's own connection -- so this is also the case that proves M13 joins it.
    ctx, membership = await _owner(h), await _member(h, "reset")
    return ctx, lambda: h.m01.identity.create_password_reset_link(ctx, membership)


CASES: tuple[tuple[str, Prepare], ...] = (
    ("identity.member.role_changed", _role_changed),
    ("identity.member.removed", _member_removed),
    ("identity.invitation.created", _invitation_created),
    ("identity.invitation.revoked", _invitation_revoked),
    ("identity.team.created", _team_created),
    ("identity.team.updated", _team_updated),
    ("identity.team.deleted", _team_deleted),
    ("identity.team.updated", _team_member_added),
    ("identity.team.updated", _team_member_removed),
    ("identity.share.changed", _share_changed),
    ("identity.api_key.created", _api_key_created),
    ("identity.member.password_reset_link_created", _password_reset_link_created),
)
IDS = [p.__name__[1:] for _, p in CASES]


@pytest.mark.parametrize(("action", "prepare"), CASES, ids=IDS)
async def test_an_m1_change_writes_one_real_audit_row(
    observability: RealObservabilityHarness, action: str, prepare: Prepare
) -> None:
    h = observability
    ctx, change = await prepare(h)
    before = len(h.entries("a"))
    await change()
    rows = h.entries("a")
    assert len(rows) == before + 1, [r.action for r in rows]
    row = rows[-1]
    assert row.action == action
    assert row.scope == "tenant"
    assert row.tenant_id == ctx.tenant_id
    # The credential's own source and actor, not anything the caller handed in (R5). Compared
    # against the context rather than a literal, which is the claim the ruling actually makes.
    assert row.source == ctx.source
    assert (row.actor.kind, row.actor.id) == (ctx.actor.kind, ctx.actor.id)
    assert row.request_id == ctx.request_id


@pytest.mark.parametrize(("action", "prepare"), CASES, ids=IDS)
async def test_an_m1_change_writes_nothing_into_another_tenant(
    observability: RealObservabilityHarness, action: str, prepare: Prepare
) -> None:
    """The wall's half of the same claim: tenant ``b`` gains no row from a change in ``a``.

    Tenant ``b`` holding nothing is also what a change that silently did nothing looks like, so
    this counts both streams: ``a`` gains exactly one row and ``b`` gains none.
    """
    h = observability
    await h.context("b", "session", "owner")  # tenant b exists and has a credential of its own
    ctx, change = await prepare(h)
    assert ctx.tenant_id != h.m01.tenant("b")
    mine, theirs = len(h.entries("a")), len(h.entries("b"))
    await change()
    assert len(h.entries("a")) == mine + 1  # the change really happened
    assert len(h.entries("b")) == theirs  # and none of it landed next door


# --- createPasswordResetLink: the join, and a refusal's own row (oaf-api#268) ---------------------

# A trigger that fails the reset-link entry **only when the inserting transaction can see the
# member's uncommitted reset token** -- which is true on the token's own connection and on no
# other. So it fails the joined write and lets an unjoined one through: a service that wrote the
# entry on a connection of its own would commit both rows and answer 200.
_PLANT_JOIN_TRIGGER = """
CREATE FUNCTION public.planted_refuse_joined_reset_entry() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
  IF NEW.action = '{action}' AND EXISTS (
       SELECT 1 FROM m01_identity.email_tokens
        WHERE user_id = '{user}'::uuid AND purpose = 'password_reset') THEN
    RAISE EXCEPTION 'planted: the entry sees the uncommitted token';
  END IF;
  RETURN NEW;
END
$fn$;
CREATE TRIGGER planted_refuse_joined_reset_entry
  BEFORE INSERT ON m13_observability.audit_entries
  FOR EACH ROW EXECUTE FUNCTION public.planted_refuse_joined_reset_entry();
"""
_DROP_JOIN_TRIGGER = """
DROP TRIGGER planted_refuse_joined_reset_entry ON m13_observability.audit_entries;
DROP FUNCTION public.planted_refuse_joined_reset_entry();
"""


def _reset_tokens(h: RealObservabilityHarness, user: object) -> int:
    [(count,)] = h.su.execute(
        "SELECT count(*) FROM m01_identity.email_tokens "
        "WHERE user_id = %s AND purpose = 'password_reset'",
        (user,),
    ).fetchall()
    return int(count)


async def test_a_failed_real_reset_entry_rolls_the_token_back(
    observability: RealObservabilityHarness,
) -> None:
    """``PostgresAuditLog`` writes the reset-link entry on the token's own connection, so a real
    failure of that INSERT takes the token with it: 503, no token row, no entry.

    The failure is planted where only the joined write meets it (``_PLANT_JOIN_TRIGGER``), so this
    is not "some failure rolled back": an entry written on any other connection would not see the
    token, would not fail, and the call would commit a token. Then, with the plant removed, the
    same call on the same member commits one token and one entry -- the plant was the only thing
    in the way.
    """
    h = observability
    ctx, membership = await _owner(h), await _member(h, "joined")
    [(user,)] = h.su.execute(
        "SELECT user_id FROM oaf.memberships WHERE id = %s", (to_uuid(membership, "mbr"),)
    ).fetchall()
    assert _reset_tokens(h, user) == 0
    before = len(h.entries("a"))
    h.su.execute(_PLANT_JOIN_TRIGGER.format(action=RESET_AUDIT_ACTION, user=user))
    try:
        with pytest.raises(ApiError) as refused:
            await h.m01.identity.create_password_reset_link(ctx, membership)
    finally:
        h.su.execute(_DROP_JOIN_TRIGGER)

    assert (refused.value.code, refused.value.status) == ("platform.unavailable", 503)
    assert _reset_tokens(h, user) == 0
    assert len(h.entries("a")) == before

    await h.m01.identity.create_password_reset_link(ctx, membership)
    assert _reset_tokens(h, user) == 1
    assert [e.action for e in h.entries("a")[before:]] == [RESET_AUDIT_ACTION]


async def test_a_definer_refusal_writes_one_real_refusal_row(
    observability: RealObservabilityHarness,
) -> None:
    """The refusal's entry is written after the token's transaction has rolled back, so it needs a
    transaction of its own -- against the real log it is one committed row, in the caller's
    stream, with the code and the membership id as given and no token row beside it."""
    h = observability
    ctx = await h.context("a", "session", "admin")
    owner = await h.m01.member("upward@example.test", "a", "owner")
    before = len(h.entries("a"))

    with pytest.raises(ApiError) as refused:
        await h.m01.identity.create_password_reset_link(ctx, owner)

    assert refused.value.code == "auth.role_too_high"
    rows = h.entries("a")[before:]
    assert len(rows) == 1, [r.action for r in rows]
    [row] = rows
    assert (row.action, row.target_kind, row.target_id) == (
        RESET_REFUSED_AUDIT_ACTION,
        "membership",
        owner,
    )
    assert row.after == {"code": "auth.role_too_high"}
    assert row.source == ctx.source
    assert (row.actor.kind, row.actor.id) == (ctx.actor.kind, ctx.actor.id)
    [(tokens,)] = h.su.execute("SELECT count(*) FROM m01_identity.email_tokens").fetchall()
    assert tokens == 0
