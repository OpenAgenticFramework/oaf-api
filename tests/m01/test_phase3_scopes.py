# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Phase 3 Task 3b (oaf-api#46): the assistant's run, the thread and knowledge run scopes and the
undo context, against the real M1.

The kernel's ``M01IdentitySuite`` runs its three phase 3 names against this module too
(``tests/contract/test_m01_real.py``). These add the refusals the suite does not reach: each
refusal test first shows the same call admitted with only the one fact changed, so it cannot pass
merely because everything is refused.

Operations are served as M12's gateway serves them (``serving_operation``, through the harness's
``can(..., operation=)``); the route table is declared on the registry as the app declares it.
"""

import asyncio
from datetime import timedelta

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import (
    ActionSpec,
    RunScope,
    Target,
    TargetRef,
    serving_operation,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m01_identity import error_code
from pydantic import SecretStr

from oaf_api.m01_identity.authorize import PostgresAuthorizer
from oaf_api.m01_identity.credentials import PostgresCredentials
from oaf_api.m01_identity.undo_context import UndoContexts
from tests.m01.harness import RealM01Harness

SPECS = (
    ActionSpec(name="agent.read", min_role="viewer", shareable=True, reads_only=True),
    ActionSpec(name="agent.edit", min_role="builder", shareable=True),
    ActionSpec(name="connection.create", min_role="builder"),
    ActionSpec(
        name="thread.read_memory", min_role="viewer", reads_only=True, run_scope="own_thread"
    ),
    ActionSpec(
        name="knowledge.search", min_role="viewer", reads_only=True, run_scope="own_agent_knowledge"
    ),
)
OPERATIONS = {
    "getAgent": "agent.read",
    "updateAgentDraft": "agent.edit",
    "deleteAgent": "agent.edit",
    "createConnection": "connection.create",
    "getThreadMemory": "thread.read_memory",
    "searchKnowledge": "knowledge.search",
}
ASSISTANT_OPERATIONS = frozenset({"getAgent", "updateAgentDraft", "getThreadMemory"})


def _ref(kind: str, n: int) -> TargetRef:
    return TargetRef(kind=kind, id=f"{kind[:3]}_{n:032x}")


def _scope(
    started_by: str,
    *,
    on_behalf_of: str | None = None,
    allowed: frozenset[str] | None = None,
    thread_id: str | None = None,
    agent_id: str | None = None,
    knowledge_set_id: str | None = None,
) -> RunScope:
    return RunScope(
        version_ref="asv_planted",
        started_by=started_by,
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        child_refs=frozenset(),
        thread_id=thread_id,
        agent_id=agent_id,
        knowledge_set_id=knowledge_set_id,
        on_behalf_of_user_id=on_behalf_of,
        allowed_operations=allowed,
    )


async def _ready(harness: RealM01Harness) -> None:
    await harness.declare_actions(SPECS)
    await harness.declare_operations(OPERATIONS)


async def _person(
    harness: RealM01Harness, name: str, role: str, tenant: str = "A"
) -> TenantContext:
    await harness.member(f"{name}@example.com", tenant, role)  # type: ignore[arg-type]
    return await harness.member_context(f"{name}@example.com", tenant)


async def _assistant(
    harness: RealM01Harness,
    user: TenantContext,
    allowed: frozenset[str] | None = ASSISTANT_OPERATIONS,
    *,
    thread_id: str | None = None,
    tenant: str = "A",
) -> tuple[str, TenantContext]:
    run_id = new_id("run")
    scope = _scope(user.actor.id, on_behalf_of=user.actor.id, allowed=allowed, thread_id=thread_id)
    await harness.record_run_scope(user, run_id, scope)
    return run_id, (await harness.claim_run(tenant, run_id)).ctx


# --- the assistant's run (R12) --------------------------------------------------------------------


async def test_assistant_run_limited_to_allowed_operations_with_user_ceiling(
    harness: RealM01Harness,
) -> None:
    """The issue's named case: a viewer's assistant run is refused ``updateAgentDraft`` though the
    operation is in its list, a builder's is admitted, and ``createConnection`` (not in the list)
    is refused for both. With the ceiling removed the viewer's would be admitted."""
    await _ready(harness)
    viewer = await _person(harness, "vi", "viewer")
    builder = await _person(harness, "bu", "builder")
    admin = await _person(harness, "ad", "admin")
    agent = _ref("agent", 1)
    await harness.register(admin, agent)
    await harness.share(agent, viewer.actor.id, ["agent.edit", "agent.read"])
    await harness.share(agent, builder.actor.id, ["agent.edit", "agent.read"])
    _, viewers = await _assistant(harness, viewer)
    _, builders = await _assistant(harness, builder)
    target = Target(ref=agent)
    assert (viewers.source, viewers.actor.id) == ("assistant", viewer.actor.id)
    assert await harness.can(builders, "agent.edit", target, operation="updateAgentDraft")
    assert not await harness.can(viewers, "agent.edit", target, operation="updateAgentDraft")
    # The viewer may read it, and so may the viewer's assistant: the refusal above is the role.
    assert await harness.can(viewers, "agent.read", target, operation="getAgent")
    for run in (viewers, builders):
        assert not await harness.can(run, "connection.create", operation="createConnection")
    # The builder may create a connection; the builder's assistant may not.
    assert await harness.can(builder, "connection.create", operation="createConnection")


async def test_assistant_run_ceiling_includes_the_users_shares(harness: RealM01Harness) -> None:
    """Step 4 is evaluated for the user: another builder's agent is out of reach until it is
    shared with the user, and then the assistant reaches it too."""
    await _ready(harness)
    ana = await _person(harness, "ana", "builder")
    bo = await _person(harness, "bo", "builder")
    his = _ref("agent", 2)
    await harness.register(bo, his)
    _, run = await _assistant(harness, ana)
    assert not await harness.can(run, "agent.edit", Target(ref=his), operation="updateAgentDraft")
    await harness.share(his, ana.actor.id, ["agent.edit"])
    assert await harness.can(run, "agent.edit", Target(ref=his), operation="updateAgentDraft")


async def test_assistant_run_refused_serving_no_operation_or_an_undeclared_one(
    harness: RealM01Harness,
) -> None:
    await _ready(harness)
    ana = await _person(harness, "ana", "builder")
    hers = _ref("agent", 3)
    await harness.register(ana, hers)
    _, run = await _assistant(harness, ana, frozenset({"updateAgentDraft", "renameAgent"}))
    target = Target(ref=hers)
    assert await harness.can(run, "agent.edit", target, operation="updateAgentDraft")
    # In process, serving nothing.
    assert not await harness.can(run, "agent.edit", target)
    # In the run's list, but the route table names no action for it.
    assert not await harness.can(run, "agent.edit", target, operation="renameAgent")
    # Another operation checking the same action, not in the list.
    assert not await harness.can(run, "agent.edit", target, operation="deleteAgent")


async def test_assistant_run_refused_once_its_user_leaves_the_tenant(
    harness: RealM01Harness,
) -> None:
    await _ready(harness)
    owner = await _person(harness, "ow", "owner")
    membership = await harness.member("ana@example.com", "A", "builder")
    ana = await harness.member_context("ana@example.com", "A")
    hers = _ref("agent", 4)
    await harness.register(ana, hers)
    _, run = await _assistant(harness, ana)
    assert await harness.can(run, "agent.edit", Target(ref=hers), operation="updateAgentDraft")
    await harness.update_role(owner, membership, "viewer")
    assert not await harness.can(run, "agent.edit", Target(ref=hers), operation="updateAgentDraft")
    await harness.remove_member(owner, membership)
    assert not await harness.can(run, "agent.read", Target(ref=hers), operation="getAgent")


async def test_assistant_run_writes_refused_in_a_suspended_tenant(harness: RealM01Harness) -> None:
    """Step 3 for the user: a suspended tenant admits only an owner's reads."""
    await _ready(harness)
    owner = await _person(harness, "ow", "owner")
    mine = _ref("agent", 5)
    await harness.register(owner, mine)
    _, run = await _assistant(harness, owner)
    assert await harness.can(run, "agent.edit", Target(ref=mine), operation="updateAgentDraft")
    harness.tenancy.states[owner.tenant_id] = "suspended"
    assert not await harness.can(run, "agent.edit", Target(ref=mine), operation="updateAgentDraft")
    assert await harness.can(run, "agent.read", Target(ref=mine), operation="getAgent")


async def test_assistant_run_with_a_malformed_user_reaches_nothing(
    harness: RealM01Harness,
) -> None:
    """A scope whose on-behalf-of value names no user (planted past the wall) is no ceiling."""
    await _ready(harness)
    ana = await _person(harness, "ana", "builder")
    hers = _ref("agent", 6)
    await harness.register(ana, hers)
    run_id, run = await _assistant(harness, ana)
    assert await harness.can(run, "agent.edit", Target(ref=hers), operation="updateAgentDraft")
    harness.su.execute(
        "UPDATE m01_identity.run_scopes SET on_behalf_of_user_id = 'usr_nothex' WHERE run_id = %s",
        (to_uuid(run_id, "run"),),
    )
    assert not await harness.can(run, "agent.edit", Target(ref=hers), operation="updateAgentDraft")


async def test_assistant_run_scoped_action_needs_both_the_list_and_the_scope(
    harness: RealM01Harness,
) -> None:
    await _ready(harness)
    ana = await _person(harness, "ana", "builder")
    thread, other = _ref("thread", 7), _ref("thread", 8)
    _, listed = await _assistant(harness, ana, thread_id=thread.id)
    assert await harness.can(
        listed, "thread.read_memory", Target(ref=thread), operation="getThreadMemory"
    )
    # The list does not widen the scope: not another thread.
    assert not await harness.can(
        listed, "thread.read_memory", Target(ref=other), operation="getThreadMemory"
    )
    # The scope does not stand in for the list: its own thread, with the operation not listed.
    _, unlisted = await _assistant(harness, ana, frozenset({"getAgent"}), thread_id=thread.id)
    assert not await harness.can(
        unlisted, "thread.read_memory", Target(ref=thread), operation="getThreadMemory"
    )


# --- recording an on-behalf-of scope -----------------------------------------------------------


async def test_on_behalf_of_scope_recorded_only_under_that_users_own_session(
    harness: RealM01Harness,
) -> None:
    await _ready(harness)
    ana = await _person(harness, "ana", "builder")
    admin = await _person(harness, "ad", "admin")
    await harness.record_run_scope(
        ana, new_id("run"), _scope(ana.actor.id, on_behalf_of=ana.actor.id)
    )
    # Another person's session, an admin's included: not Ana's ceiling to borrow.
    refused = harness.record_run_scope(
        admin, new_id("run"), _scope(admin.actor.id, on_behalf_of=ana.actor.id)
    )
    assert await error_code(refused) == "auth.forbidden"
    # The admin's own API key (whose subject is the admin) is not the admin's session, though
    # the admin's session may.
    await harness.record_run_scope(
        admin, new_id("run"), _scope(admin.actor.id, on_behalf_of=admin.actor.id)
    )
    _, key = await harness.create_api_key(admin, "admin", harness.now() + timedelta(days=30))
    keyed = await harness.resolve_bearer(key)
    refused = harness.record_run_scope(
        keyed, new_id("run"), _scope(admin.actor.id, on_behalf_of=admin.actor.id)
    )
    assert await error_code(refused) == "auth.forbidden"
    # Nor is a run of Ana's.
    _, run = await _assistant(harness, ana)
    refused = harness.record_run_scope(
        run, new_id("run"), _scope(ana.actor.id, on_behalf_of=ana.actor.id)
    )
    assert await error_code(refused) == "auth.forbidden"
    # A value that names no user.
    refused = harness.record_run_scope(
        ana, new_id("run"), _scope(ana.actor.id, on_behalf_of="usr_nothex")
    )
    assert await error_code(refused) == "auth.forbidden"
    # The same credentials record a scope that names nobody.
    await harness.record_run_scope(admin, new_id("run"), _scope(admin.actor.id))
    await harness.record_run_scope(keyed, new_id("run"), _scope(admin.actor.id))


# --- agent runs: thread and knowledge (R13) ----------------------------------------------------


async def test_run_token_reaches_own_thread_and_agent_knowledge_only(
    harness: RealM01Harness,
) -> None:
    await _ready(harness)
    ana = await _person(harness, "ana", "builder")
    thread, agent, kset = _ref("thread", 1), _ref("agent", 2), _ref("knowledge_set", 3)
    run_id = new_id("run")
    await harness.record_run_scope(
        ana,
        run_id,
        _scope(ana.actor.id, thread_id=thread.id, agent_id=agent.id, knowledge_set_id=kset.id),
    )
    run = (await harness.claim_run("A", run_id)).ctx
    assert await harness.can(run, "thread.read_memory", Target(ref=thread))
    assert not await harness.can(run, "thread.read_memory", Target(ref=_ref("thread", 9)))
    assert await harness.can(run, "knowledge.search", Target(ref=agent))
    assert await harness.can(run, "knowledge.search", Target(ref=kset))
    for other in (_ref("agent", 9), _ref("knowledge_set", 9), thread):
        assert not await harness.can(run, "knowledge.search", Target(ref=other)), other
    # Not without a target, and not an action of no run scope, though its starter may.
    assert not await harness.can(run, "thread.read_memory")
    assert not await harness.can(run, "agent.read", Target(ref=agent))


# --- the undo context (R32) ----------------------------------------------------------------------


async def _undo_setup(
    harness: RealM01Harness,
) -> tuple[TenantContext, str, TargetRef, str]:
    """Ana (a builder), her assistant's run, an agent she made, and her membership."""
    await _ready(harness)
    membership = await harness.member("ana@example.com", "A", "builder")
    ana = await harness.member_context("ana@example.com", "A")
    made = _ref("agent", 1)
    await harness.register(ana, made)
    run_id, _ = await _assistant(harness, ana, frozenset({"updateAgentDraft"}))
    return ana, run_id, made, membership


async def test_undo_context_allows_only_its_one_operation_and_target(
    harness: RealM01Harness,
) -> None:
    ana, run_id, made, _ = await _undo_setup(harness)
    other = _ref("agent", 2)
    await harness.register(ana, other)
    undo = await harness.credentials.on_behalf_of_undo_context(ana, run_id, "deleteAgent", made)
    assert (undo.source, undo.actor.id, undo.credential) == ("assistant", ana.actor.id, "session")
    assert undo.credential_hash == ana.credential_hash and undo.request_id != ana.request_id
    assert not await harness.can(undo, "agent.edit", Target(ref=other), operation="deleteAgent")
    assert not await harness.can(undo, "agent.edit", Target(ref=made), operation="updateAgentDraft")
    assert not await harness.can(undo, "agent.read", Target(ref=made), operation="getAgent")
    assert not await harness.can(undo, "agent.edit", Target(ref=made))  # serving nothing
    assert await harness.can(undo, "agent.edit", Target(ref=made), operation="deleteAgent")
    # Once: and a spent context never falls back to the session's own authority.
    assert not await harness.can(undo, "agent.edit", Target(ref=made), operation="deleteAgent")
    assert not await harness.can(undo, "agent.read", Target(ref=made), operation="getAgent")
    # Ana's own session is untouched.
    assert await harness.can(ana, "agent.edit", Target(ref=made), operation="deleteAgent")


async def test_undo_context_refused_to_anyone_but_the_runs_user(harness: RealM01Harness) -> None:
    ana, run_id, made, _ = await _undo_setup(harness)
    admin = await _person(harness, "ad", "admin")
    undo = harness.credentials.on_behalf_of_undo_context
    assert await error_code(undo(admin, run_id, "deleteAgent", made)) == "auth.forbidden"
    # The admin's own key, for the admin's own assistant run: not a session.
    admins_run, _ = await _assistant(harness, admin)
    _, key = await harness.create_api_key(admin, "admin", harness.now() + timedelta(days=30))
    keyed = await harness.resolve_bearer(key)
    assert await error_code(undo(keyed, admins_run, "deleteAgent", made)) == "auth.forbidden"
    await undo(admin, admins_run, "deleteAgent", made)
    _, run = await _assistant(harness, ana)
    assert await error_code(undo(run, run_id, "deleteAgent", made)) == "auth.forbidden"
    # A run that acts for nobody, an id that names no run, and one that is not an id.
    plain = new_id("run")
    await harness.record_run_scope(ana, plain, _scope(ana.actor.id))
    for run_ref in (plain, new_id("run"), "run_nothex"):
        assert await error_code(undo(ana, run_ref, "deleteAgent", made)) == "auth.forbidden"
    # The same session in another tenant cannot reach tenant A's run.
    await harness.member("ana@example.com", "B", "owner")
    elsewhere = await harness.member_context("ana@example.com", "B")
    assert await error_code(undo(elsewhere, run_id, "deleteAgent", made)) == "auth.forbidden"
    # Ana herself, in A, is given it.
    await undo(ana, run_id, "deleteAgent", made)


async def test_undo_context_ceiling_is_the_users_permission_now(harness: RealM01Harness) -> None:
    ana, run_id, made, membership = await _undo_setup(harness)
    admin = await _person(harness, "ad", "admin")
    undo = await harness.credentials.on_behalf_of_undo_context(ana, run_id, "deleteAgent", made)
    await harness.update_role(admin, membership, "viewer")
    assert not await harness.can(undo, "agent.edit", Target(ref=made), operation="deleteAgent")
    # A refused attempt does not spend it: restored, the same context is admitted once.
    await harness.update_role(admin, membership, "builder")
    assert await harness.can(undo, "agent.edit", Target(ref=made), operation="deleteAgent")


async def test_undo_context_refused_when_the_operation_names_no_route(
    harness: RealM01Harness,
) -> None:
    ana, run_id, made, _ = await _undo_setup(harness)
    undo = await harness.credentials.on_behalf_of_undo_context(ana, run_id, "purgeAgent", made)
    assert not await harness.can(undo, "agent.edit", Target(ref=made), operation="purgeAgent")
    harness.registry.declare_operations({"purgeAgent": "agent.edit"})
    assert await harness.can(undo, "agent.edit", Target(ref=made), operation="purgeAgent")


async def test_forged_or_expired_undo_contexts_never_fall_back_to_the_session(
    harness: RealM01Harness,
) -> None:
    """A session context with the source ``assistant`` is decided only as an undo context: one
    this process did not mint, one whose entry expired, and one presented with another session's
    hash under a minted request id are all refused."""
    ana, run_id, made, _ = await _undo_setup(harness)
    target = Target(ref=made)
    now = [0.0]
    contexts = UndoContexts(ttl=60.0, clock=lambda: now[0])
    authorizer = PostgresAuthorizer(
        harness.engine, harness.registry, harness.tenancy, undo_contexts=contexts
    )
    credentials = PostgresCredentials(harness.engine, undo_contexts=contexts)

    async def can(ctx: TenantContext) -> bool:
        with serving_operation("deleteAgent"):
            try:
                await authorizer.authorize(ctx, "agent.edit", target)
            except ApiError as exc:
                assert exc.code == "auth.forbidden"
                return False
        return True

    assert await can(ana)  # the session itself may
    forged = ana.model_copy(update={"source": "assistant", "request_id": new_id("req")})
    assert not await can(forged)
    expired = await credentials.on_behalf_of_undo_context(ana, run_id, "deleteAgent", made)
    now[0] = 60.0
    assert not await can(expired)
    fresh = await credentials.on_behalf_of_undo_context(ana, run_id, "deleteAgent", made)
    bo = await _person(harness, "bo", "admin")
    borrowed = bo.model_copy(update={"source": "assistant", "request_id": fresh.request_id})
    assert not await can(borrowed)
    another_tenant = fresh.model_copy(update={"tenant_id": harness.tenant("B")})
    assert not await can(another_tenant)
    assert await can(fresh)


async def test_concurrent_uses_of_one_undo_context_admit_exactly_one(
    harness: RealM01Harness,
) -> None:
    ana, run_id, made, _ = await _undo_setup(harness)
    undo = await harness.credentials.on_behalf_of_undo_context(ana, run_id, "deleteAgent", made)
    answers = await asyncio.gather(
        *(
            harness.can(undo, "agent.edit", Target(ref=made), operation="deleteAgent")
            for _ in range(5)
        )
    )
    assert sorted(answers) == [False, False, False, False, True]


def test_undo_registry_forgets_expired_entries() -> None:
    """Pruning only forgets; ``governs`` still claims a forgotten assistant-sourced session."""
    contexts = UndoContexts(ttl=0.0, clock=lambda: 1.0)
    ctx = TenantContext(
        tenant_id="ten_" + "0" * 32,
        actor=Actor(kind="user", id="usr_" + "1" * 32),
        credential="session",
        credential_hash=SecretStr("h" * 64),
        source="assistant",
        request_id=new_id("req"),
    )
    contexts.issue(ctx, new_id("run"), "deleteAgent", _ref("agent", 1))
    contexts.issue(ctx.model_copy(update={"request_id": new_id("req")}), "r", "o", _ref("agent", 2))
    assert ctx.request_id not in contexts._entries
    assert contexts.governs(ctx) and contexts.reserve(ctx) is None
