# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Approval-link credentials (oaf-api#62; ruling R16, P4S-37) against the real M1.

The kernel suite's three ``test_approval_link_*`` names run in ``tests/contract/test_m01_real.py``.
These are the rest of the task's invariants:

* ``test_approval_link_refused_by_every_other_operation`` -- generated over ``openapi/v1.json``:
  every operation in the public document but the two answer operations refuses the link, and those
  two refuse it for every other action and for any other pending action. It ends with the one
  admitted answer, so none of the refusals before it came from a dead link.
* Only M13's in-process handle mints one; the public contract method and every other module are
  refused, and so is a notifying credential that is not a session, an API key or a run.
* The expiry cap is the installation's lifetime and never more than 24 h; a recipient outside the
  notifying tenant gets no link.
* The mint is bound to the pending action through M9's binding (review round 1): only for a
  recipient who may answer it (an answering role, not its creator), and only while it is pending,
  live and in the caller's tenant. Without M9's binding nothing is minted or admitted.
* Nothing is spent at the check (review round 1 ruling): an answer that fails in M9 leaves the
  link usable; once M9 records an answer the link answers nothing more, and still resolves.
* A run mints only for the action it holds (oaf-kernel#231, 0046): another run of the same tenant,
  and any run for an action that holds none, is refused at the definer, whatever M13 checks first.
* A23 is created once, by ``0045_approval_link``, and by no earlier revision; 0046 replaces it.
* Neither the value nor its hash reaches a log.
"""

import json
import logging
from datetime import timedelta
from pathlib import Path

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, Target, TargetRef, serving_operation
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m01_identity import ACTIONS

from oaf_api.m01_identity.approval_links import (
    APPROVAL_LINK_ACTION,
    APPROVAL_LINK_OPERATIONS,
    APPROVAL_LINK_READ_OPERATIONS,
    approval_link_issuer,
)
from oaf_api.m01_identity.bearer import bearer_hash
from tests.m01.harness import RealM01Harness

ROOT = Path(__file__).resolve().parents[2]
DOCUMENT = ROOT / "openapi" / "v1.json"
MIGRATIONS = ROOT / "src" / "oaf_api"
# The action M9's answer checks, as the kernel suite declares it (min role builder).
ANSWER = ActionSpec(name=APPROVAL_LINK_ACTION, min_role="builder")
MINE = TargetRef(kind="pending_action", id=f"pact_{1:032x}")
OTHER = TargetRef(kind="pending_action", id=f"pact_{2:032x}")


def _operations() -> set[str]:
    document = json.loads(DOCUMENT.read_text())
    return {
        op["operationId"]
        for item in document["paths"].values()
        for op in item.values()
        if isinstance(op, dict) and "operationId" in op
    }


async def _world(harness: RealM01Harness) -> tuple[TenantContext, str, str]:
    """An owner whose context notifies, and a builder ``ana`` who may answer."""
    await harness.declare_actions(ACTIONS + (ANSWER,))
    await harness.member("owner@example.com", "A", "owner")
    membership = await harness.member("ana@example.com", "A", "builder")
    owner = await harness.member_context("owner@example.com", "A")
    ana = (await harness.member_context("ana@example.com", "A")).actor.id
    return owner, ana, membership


def _links(harness: RealM01Harness) -> int:
    row = harness.su.execute(
        "SELECT count(*) FROM oaf.credentials WHERE kind = 'approval_link'"
    ).fetchone()
    assert row is not None
    return int(row[0])


async def test_approval_link_refused_by_every_other_operation(harness: RealM01Harness) -> None:
    owner, ana, _ = await _world(harness)
    operations = _operations()
    assert APPROVAL_LINK_OPERATIONS <= operations, "the answer operations left the document"
    link = await harness.resolve_bearer(
        await harness.issue_approval_link(owner, MINE.id, ana, harness.now() + timedelta(hours=1))
    )
    admitted = APPROVAL_LINK_OPERATIONS | APPROVAL_LINK_READ_OPERATIONS
    for operation in sorted(operations - admitted):
        assert not await harness.can(link, ANSWER.name, Target(ref=MINE), operation=operation), (
            operation
        )
        for spec in ACTIONS:
            assert not await harness.can(link, spec.name, Target(ref=MINE), operation=operation), (
                operation,
                spec.name,
            )
    # The read (oaf-kernel#220): its own action only, and only the answer action.
    for operation in sorted(APPROVAL_LINK_READ_OPERATIONS):
        assert await harness.can(link, ANSWER.name, Target(ref=MINE), operation=operation)
    for operation in sorted(admitted):
        assert not await harness.can(link, ANSWER.name, Target(ref=OTHER), operation=operation)
        assert not await harness.can(link, ANSWER.name, None, operation=operation)
        for spec in ACTIONS:
            assert not await harness.can(link, spec.name, Target(ref=MINE), operation=operation), (
                operation,
                spec.name,
            )
    # Never in process, serving no operation.
    assert not await harness.can(link, ANSWER.name, Target(ref=MINE))
    # The control: the link was live and unspent through every refusal above.
    assert await harness.can(link, ANSWER.name, Target(ref=MINE), operation="rejectPendingAction")


@pytest.mark.parametrize("kind", ["session", "api_key", "run"])
async def test_public_issue_approval_link_refused_to_every_caller(
    harness: RealM01Harness, kind: str
) -> None:
    """A member cannot mint an admin's link, nor their own (P4S-37)."""
    owner, ana, _ = await _world(harness)
    caller = owner if kind == "session" else await harness.context("A", kind)  # type: ignore[arg-type]
    before = _links(harness)
    for recipient in (ana, owner.actor.id):
        with pytest.raises(ApiError) as refused:
            await harness.identity.issue_approval_link(
                caller, MINE.id, recipient, harness.now() + timedelta(hours=1)
            )
        assert refused.value.code == "auth.forbidden"
    assert _links(harness) == before


async def test_only_m13_is_given_the_issuer(harness: RealM01Harness) -> None:
    for module in ("M9", "M12", "M15", "m13", ""):
        with pytest.raises(ApiError) as refused:
            approval_link_issuer(module, harness.engine)
        assert refused.value.code == "auth.forbidden"


async def test_issuer_refuses_a_notifying_credential_of_another_kind(
    harness: RealM01Harness,
) -> None:
    """A job, and a link itself, mint nothing: the kind check is the definer's as well."""
    owner, ana, _ = await _world(harness)
    soon = harness.now() + timedelta(hours=1)
    link = await harness.resolve_bearer(
        await harness.issue_approval_link(owner, MINE.id, ana, soon)
    )
    job = await harness.context("A", "job")
    before = _links(harness)
    for caller in (job, link):
        with pytest.raises(ApiError) as refused:
            await harness.issue_approval_link(caller, MINE.id, ana, soon)
        assert refused.value.code == "auth.forbidden", caller.credential
    # The definer refuses on its own, whatever the Python check says.
    issuer = approval_link_issuer("M13", harness.engine)
    disguised = link.model_copy(update={"credential": "session"})
    with pytest.raises(ApiError) as refused:
        await issuer.issue_approval_link(disguised, MINE.id, ana, soon)
    assert refused.value.code == "auth.forbidden"
    assert _links(harness) == before


async def test_recipient_outside_the_notifying_tenant_and_past_expiry_refused(
    harness: RealM01Harness,
) -> None:
    owner, ana, _ = await _world(harness)
    await harness.member("stranger@example.com", "B", "owner")
    stranger = (await harness.member_context("stranger@example.com", "B")).actor.id
    for recipient, expires in (
        (stranger, harness.now() + timedelta(hours=1)),
        (ana, harness.now() - timedelta(seconds=1)),
        ("usr_not-a-boundary-id", harness.now() + timedelta(hours=1)),
    ):
        with pytest.raises(ApiError) as refused:
            await harness.issue_approval_link(owner, MINE.id, recipient, expires)
        assert refused.value.code == "auth.forbidden", recipient


@pytest.mark.parametrize(
    ("setting", "cap"),
    [("48 hours", timedelta(hours=24)), ("1 hour", timedelta(hours=1))],
    ids=["setting-above-24h", "setting-below-24h"],
)
async def test_expiry_capped_at_the_setting_and_never_beyond_24h(
    harness: RealM01Harness, setting: str, cap: timedelta
) -> None:
    owner, ana, _ = await _world(harness)
    harness.su.execute(
        "UPDATE m01_identity.installation_auth_settings SET approval_link_lifetime = %s::interval",
        (setting,),
    )
    value = await harness.issue_approval_link(
        owner, MINE.id, ana, harness.now() + timedelta(hours=72)
    )
    row = harness.su.execute(
        "SELECT expires_at - created_at FROM oaf.credentials WHERE hash = %s",
        (bearer_hash(value.get_secret_value()),),
    ).fetchone()
    assert row is not None
    assert cap - timedelta(seconds=5) <= row[0] <= cap


async def test_answered_link_still_resolves_and_answers_nothing_more(
    harness: RealM01Harness,
) -> None:
    """Never revoked: M9 serves the answer under the same credential after the check, and once
    it has recorded one (the harness's ``can`` does what M9 does), the link answers nothing more."""
    owner, ana, _ = await _world(harness)
    value = await harness.issue_approval_link(
        owner, MINE.id, ana, harness.now() + timedelta(hours=1)
    )
    link = await harness.resolve_bearer(value)
    assert await harness.can(link, ANSWER.name, Target(ref=MINE), operation="approvePendingAction")
    again = await harness.resolve_bearer(value)
    assert again.actor.id == ana
    for operation in sorted(APPROVAL_LINK_OPERATIONS):
        assert not await harness.can(again, ANSWER.name, Target(ref=MINE), operation=operation)


async def test_a_refused_answer_does_not_spend_the_link(harness: RealM01Harness) -> None:
    owner, ana, membership = await _world(harness)
    link = await harness.resolve_bearer(
        await harness.issue_approval_link(owner, MINE.id, ana, harness.now() + timedelta(hours=1))
    )
    await harness.update_role(owner, membership, "viewer")
    assert not await harness.can(
        link, ANSWER.name, Target(ref=MINE), operation="approvePendingAction"
    )
    await harness.update_role(owner, membership, "builder")
    assert await harness.can(link, ANSWER.name, Target(ref=MINE), operation="approvePendingAction")


async def _admitted(harness: RealM01Harness, link: TenantContext, operation: str) -> bool:
    """``authorize`` alone, as M9 asks it before answering: nothing else is recorded."""
    try:
        with serving_operation(operation):
            await harness.authorizer.authorize(link, ANSWER.name, Target(ref=MINE))
    except ApiError as exc:
        assert exc.code == "auth.forbidden", exc.code
        return False
    return True


async def test_a_failed_answer_leaves_the_link_usable_and_a_recorded_answer_kills_it(
    harness: RealM01Harness,
) -> None:
    owner, ana, _ = await _world(harness)
    link = await harness.resolve_bearer(
        await harness.issue_approval_link(owner, MINE.id, ana, harness.now() + timedelta(hours=1))
    )
    # M1 admits, then M9's answer fails (nothing recorded): the link still answers, either way.
    assert await _admitted(harness, link, "approvePendingAction")
    assert await _admitted(harness, link, "rejectPendingAction")
    assert harness.pending_action_status(MINE.id) == "open"
    # M9 records the answer: the link is dead for both operations, and still resolves.
    harness.record_answer(MINE.id, "approved")
    for operation in sorted(APPROVAL_LINK_OPERATIONS):
        assert not await _admitted(harness, link, operation), operation


async def test_minting_for_a_non_approver_member_is_refused(harness: RealM01Harness) -> None:
    """Whoever calls A23 gets a link only for someone who could answer that action anyway."""
    owner, ana, _ = await _world(harness)
    await harness.member("vic@example.com", "A", "viewer")
    await harness.member("oz@example.com", "A", "operator")
    await harness.member("cre@example.com", "A", "builder")
    vic = (await harness.member_context("vic@example.com", "A")).actor.id
    oz = (await harness.member_context("oz@example.com", "A")).actor.id
    creator = (await harness.member_context("cre@example.com", "A")).actor.id
    harness.plant_pending_action(owner.tenant_id, MINE.id, created_by=creator)
    soon = harness.now() + timedelta(hours=1)
    before = _links(harness)
    for recipient in (vic, oz, creator):
        with pytest.raises(ApiError) as refused:
            await harness.issue_approval_link(owner, MINE.id, recipient, soon)
        assert refused.value.code == "auth.forbidden", recipient
    assert _links(harness) == before
    # The control: an answering member who did not create it gets one.
    await harness.issue_approval_link(owner, MINE.id, ana, soon)
    assert _links(harness) == before + 1


async def test_minting_refused_unless_the_action_is_pending_live_and_in_this_tenant(
    harness: RealM01Harness,
) -> None:
    owner, ana, _ = await _world(harness)
    await harness.member("stranger@example.com", "B", "owner")
    stranger = await harness.member_context("stranger@example.com", "B")
    issuer = approval_link_issuer("M13", harness.engine)
    soon = harness.now() + timedelta(hours=1)
    cases = {
        "answered": dict(tenant=owner.tenant_id, status="approved", deadline=None),
        "expired": dict(tenant=owner.tenant_id, status="open", deadline=harness.now()),
        "other tenant": dict(tenant=stranger.tenant_id, status="open", deadline=None),
    }
    for label, case in cases.items():
        harness.plant_pending_action(
            str(case["tenant"]), MINE.id, status=str(case["status"]), deadline=case["deadline"]
        )
        with pytest.raises(ApiError) as refused:
            await issuer.issue_approval_link(owner, MINE.id, ana, soon)
        assert refused.value.code == "auth.forbidden", label
    # An action M9 does not hold at all.
    with pytest.raises(ApiError) as unknown:
        await issuer.issue_approval_link(owner, OTHER.id, ana, soon)
    assert unknown.value.code == "auth.forbidden"
    # The control: the same action, pending and live in this tenant.
    harness.plant_pending_action(owner.tenant_id, MINE.id)
    await issuer.issue_approval_link(owner, MINE.id, ana, soon)


async def test_a_run_mints_only_for_the_action_it_holds(harness: RealM01Harness) -> None:
    """0046 (oaf-kernel#231): the definer compares the notifying run with the binding's
    ``run_id``. Called on the issuer directly, so the refusal is the database's own and not
    M13's; the control is the holding run, on the same action and recipient."""
    _, ana, _ = await _world(harness)
    soon = harness.now() + timedelta(hours=1)
    holder = await harness.context("A", "run")  # type: ignore[arg-type]
    other = await harness.context("A", "run")  # type: ignore[arg-type]
    issuer = approval_link_issuer("M13", harness.engine)
    harness.plant_pending_action(holder.tenant_id, MINE.id, run_id=holder.actor.id)
    harness.plant_pending_action(holder.tenant_id, OTHER.id)  # holds no run
    before = _links(harness)
    for caller, action in ((other, MINE.id), (holder, OTHER.id), (other, OTHER.id)):
        with pytest.raises(ApiError) as refused:
            await issuer.issue_approval_link(caller, action, ana, soon)
        assert refused.value.code == "auth.forbidden"
    assert _links(harness) == before
    await issuer.issue_approval_link(holder, MINE.id, ana, soon)
    assert _links(harness) == before + 1


async def test_without_m9s_binding_nothing_is_minted_or_admitted(harness: RealM01Harness) -> None:
    owner, ana, _ = await _world(harness)
    link = await harness.resolve_bearer(
        await harness.issue_approval_link(owner, MINE.id, ana, harness.now() + timedelta(hours=1))
    )
    assert await _admitted(harness, link, "approvePendingAction")  # the control
    harness.su.execute("DROP FUNCTION oaf.pending_action_binding(uuid)")
    assert not await _admitted(harness, link, "approvePendingAction")
    with pytest.raises(ApiError) as refused:
        await approval_link_issuer("M13", harness.engine).issue_approval_link(
            owner, MINE.id, ana, harness.now() + timedelta(hours=1)
        )
    assert refused.value.code == "auth.forbidden"


async def test_mint_approval_link_is_created_once(harness: RealM01Harness) -> None:
    """Review round 1 asked whether 0045 duplicates an earlier A23: no revision before it creates
    the function (the guard's earlier entry was a phase 4 placeholder pin), so a plain ``CREATE``
    is right, and the migrated database holds exactly one, owned by the minting role. 0046
    (oaf-api#63) replaces it in place, and is the only other revision that names it."""
    creators = sorted(
        str(path.relative_to(MIGRATIONS))
        for path in MIGRATIONS.rglob("migrations/**/*.py")
        if "FUNCTION oaf.mint_approval_link(" in path.read_text()
    )
    assert creators == [
        "m01_identity/migrations/versions/0045_approval_link.py",
        "m01_identity/migrations/versions/0046_approval_link_owner.py",
    ], creators
    assert "CREATE FUNCTION oaf.mint_approval_link(" in (MIGRATIONS / creators[0]).read_text()
    assert (
        "CREATE OR REPLACE FUNCTION oaf.mint_approval_link("
        in (MIGRATIONS / creators[1]).read_text()
    )
    rows = harness.su.execute(
        "SELECT pg_get_function_identity_arguments(p.oid), pg_get_userbyid(p.proowner) "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "WHERE n.nspname = 'oaf' AND p.proname = 'mint_approval_link'"
    ).fetchall()
    assert [tuple(r) for r in rows] == [
        (
            "p_pending_action uuid, p_recipient uuid, p_expires_at timestamp with time zone",
            "oaf_minting",
        )
    ]


async def test_link_value_and_hash_never_logged(
    harness: RealM01Harness, caplog: pytest.LogCaptureFixture
) -> None:
    owner, ana, _ = await _world(harness)
    with caplog.at_level(logging.DEBUG):
        value = await harness.issue_approval_link(
            owner, MINE.id, ana, harness.now() + timedelta(hours=1)
        )
        link = await harness.resolve_bearer(value)
        await harness.can(link, ANSWER.name, Target(ref=MINE), operation="approvePendingAction")
    secret = value.get_secret_value()
    assert secret not in caplog.text
    assert bearer_hash(secret) not in caplog.text
    assert secret not in repr(value)
