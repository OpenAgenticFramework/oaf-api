# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The assistant's run publishes and tests with the connections **its user** may use (oaf-api#686).

M8, M6, M5, M3 and M1 are the real ones over one migrated database: the stubs this replaced are
what hid the fault. Every expected answer is written out. M9's approvals are the harness's stub, as
in every other M8 test, and the tools and models M6 is asked about are M6's harness stubs.
"""

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, Target, TargetRef, serving_operation
from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall
from oaf_kernel.ids import new_id, to_uuid

from oaf_api.m01_identity.authorize import ActionRegistry
from oaf_api.m05_tools.catalogue import PostgresToolCatalogue
from oaf_api.m05_tools.service import ACTIONS as M05_ACTIONS
from oaf_api.m05_tools.types import UpdateConnectionRequest
from oaf_api.m06_agents.service import OPERATION_ACTIONS as M06_OPERATIONS
from oaf_api.m06_agents.service import USER_CHECKS as M06_USER_CHECKS
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from oaf_api.m08_workflows.service import OPERATION_ACTIONS as M08_OPERATIONS
from oaf_api.m08_workflows.service import USER_CHECKS as M08_USER_CHECKS
from oaf_api.m08_workflows.service import _as_person
from oaf_api.m08_workflows.tests_runner import PostgresWorkflowTests, request_digest
from oaf_api.m08_workflows.types import StartWorkflowTestRunRequest
from tests.m05.harness import imap_request
from tests.m06.harness import (
    MINIMAL_GIT,
    PLATFORM_NAMES,
    STUB_PROVIDER,
    STUB_TOOLS_MODEL,
    StubEngines,
    StubModels,
    StubPins,
)
from tests.m08.test_connection_fits import (
    GITHUB,
    Real,
    _answer,
    _call,
    _create,
    _frozen_rows,
    real_modules,
)

OK = "fits"
FORBIDDEN = "connection.use_forbidden"
FOUR = frozenset({"publishWorkflow", "startWorkflowTestRun", "publishAgent", "startAgentTestRun"})
ACTIONS = {"connection.use", "connection.read"}


class Assist(Real):
    """``Real`` with M6 beside M8, wired as ``app.py`` wires the API process's M1 tables."""

    agents: PostgresAgents
    models: StubModels

    def wire(self) -> None:
        registry = self.m05.m01.registry
        registry.declare_operations(M06_OPERATIONS)
        registry.declare_user_checks(M06_USER_CHECKS)
        self.models = StubModels()
        self.agents = PostgresAgents(
            self.m05.engine,
            self.m08.audit,
            self.m05.m01.authorizer,
            self.models,
            StubEngines((MINIMAL_GIT,)),
            tools=PostgresToolCatalogue(self.m05.engine),
            connections=self.m05.connections,
            pins=StubPins(self.models),
            platform_names=PLATFORM_NAMES,
            clock=self.m08.now,
        )
        self.agents.use_approvals(self.m08.orchestrator)

    async def run(
        self, user: TenantContext, allowed: frozenset[str] = FOUR, **scope: Any
    ) -> TenantContext:
        """The assistant's run for ``user``; ``on_behalf_of_user_id=None`` makes it an ordinary
        run that user started."""
        run_id = new_id("run")
        recorded: dict[str, Any] = {
            "version_ref": "assistant:assistant:1",
            "started_by": user.actor.id,
            "bound_connection_ids": frozenset(),
            "providers": frozenset(),
            "child_refs": frozenset(),
            "on_behalf_of_user_id": user.actor.id,
            "allowed_operations": allowed,
        }
        await self.m05.m01.record_run_scope(user, run_id, RunScope(**(recorded | scope)))
        tenant = {self.m05.m01.tenant(t): t for t in ("t1", "t2")}[user.tenant_id]
        return (await self.m05.m01.claim_run(tenant, run_id)).ctx

    async def workflow(self, owner: TenantContext, *conns: str, labels: Any = None) -> str:
        nodes = [_call(GITHUB, c, id=f"call{n}" if n else "call") for n, c in enumerate(conns)]
        return await _create(self.m08, owner, *nodes, labels=labels)

    async def agent(self, owner: TenantContext, git: str, *own: str, labels: Any = None) -> Any:
        agent = await self.agents.create_agent(owner, "Helper", None)
        change: dict[str, Any] = {
            "prompt": "Answer briefly.",
            "model": AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL),
            "engine": EngineChoice(engine_id="minimal", version="0.2.0"),
            "engine_settings": AgentEngineSettings(git={"connection_id": git, "base_ref": "main"}),
        }
        if own:
            change["connections"] = list(own)
        if labels is not None:
            change["runner_labels"] = labels
        return await self.agents.update_agent_draft(
            owner, agent.id, agent.revision, AgentDraftChange(**change)
        )

    async def four(
        self,
        ctx: TenantContext,
        user: TenantContext,
        *conns: str,
        approve: bool = True,
        answered: bool = True,
        labels: Any = None,
    ) -> dict[str, str]:
        """Each operation's answer for ``ctx`` on drafts of ``user``'s naming ``conns``. For the
        run an approval is created first (``approve``), and one is used exactly when the call
        succeeds and uses it; nothing is frozen by a refusal."""
        m8, orchestrator = self.m08, self.m08.orchestrator
        wf = await self.workflow(user, *conns, labels=labels)
        agent = await self.agent(user, *conns, labels=labels)
        wf_hash = (await m8.service.approval_view(user, wf, m8.revision(wf))).content_hash
        agent_hash = (await self.agents.approval_view(user, agent.id, agent.revision)).content_hash
        body = StartWorkflowTestRunRequest(input={"q": 1})
        tests = PostgresWorkflowTests(m8.engine, m8.service, runs=m8.m9, clock=m8.now)

        def approval(op: str) -> str | None:
            if ctx.credential != "run" or not approve:
                return None
            on_agent = op.endswith(("Agent", "AgentTestRun"))
            call = ConfirmedCall(
                operation_id=op,  # type: ignore[arg-type]
                target_kind="agent" if on_agent else "workflow",
                target_id=agent.id if on_agent else wf,
                revision=agent.revision if on_agent else m8.revision(wf),
                request_digest=request_digest(body) if op == "startWorkflowTestRun" else None,
            )
            return orchestrator.approve(
                ctx, call, agent_hash if on_agent else wf_hash, answered=answered
            )

        calls: dict[str, Callable[[str | None], Awaitable[Any]]] = {
            "startWorkflowTestRun": lambda a: tests.start_test_run(
                ctx, wf, body.model_copy(update={"approved_action_id": a})
            ),
            "publishWorkflow": lambda a: m8.service.publish_workflow(
                ctx, wf, m8.revision(wf), approved_action_id=a
            ),
            "startAgentTestRun": lambda a: self.agents.freeze_draft_for_test(
                ctx, agent.id, approved_action_id=a
            ),
            "publishAgent": lambda a: self.agents.publish_agent(
                ctx, agent.id, agent.revision, approved_action_id=a
            ),
        }
        answers: dict[str, str] = {}
        for op, call in calls.items():
            action = approval(op)
            before = self.rows()
            with serving_operation(op):
                answers[op] = (await _answer(call(action)))[0]
            if answers[op] != OK:
                assert self.rows() == before, f"{op}: a refusal freezes nothing"
            else:
                assert self.rows() != before, f"{op}: an admitted call froze nothing"
            if action is not None:
                assert bool(orchestrator.actions[action]["used"]) == (answers[op] == OK), op
        return answers

    def rows(self) -> tuple[int, ...]:
        row = self.m08.su.execute(
            "SELECT (SELECT count(*) FROM m06_agents.agent_versions), "
            "(SELECT count(*) FROM m06_agents.agent_test_snapshots)"
        ).fetchone()
        assert row is not None
        return (*_frozen_rows(self.m08), int(row[0]), int(row[1]))

    async def asks(
        self, ctx: TenantContext, conn: str, serving: str | None = "publishWorkflow"
    ) -> tuple[str, str]:
        """M5's own answers, for the context M8 sends it: (``check_usable``,
        ``get_connection``)."""
        person = _as_person(ctx)
        use = self.m05.connections.check_usable(person, [conn], None)
        if serving is None:
            return (await _answer(use))[0], (
                await _answer(self.m05.connections.get_connection(person, conn))
            )[0]
        with serving_operation(serving):
            return (await _answer(use))[0], (
                await _answer(self.m05.connections.get_connection(person, conn))
            )[0]

    def email(self, user: TenantContext) -> str:
        row = self.m08.su.execute(
            "SELECT email FROM m01_identity.users WHERE id = %s", (to_uuid(user.actor.id, "usr"),)
        ).fetchone()
        assert row is not None
        return str(row[0])


def every(answer: str) -> dict[str, str]:
    return {op: answer for op in FOUR}


@pytest.fixture
async def real(install: Any, fresh_db: str, tmp_path: Any) -> AsyncIterator[Assist]:
    async with real_modules(install, fresh_db, tmp_path, Assist) as built:
        built.wire()
        yield built


# --- what is newly allowed -----------------------------------------------------------------------


async def test_the_assistant_tests_and_publishes_with_its_users_own_connection(
    real: Assist,
) -> None:
    """The fault itself: all four were ``connection.use_forbidden`` for the user's own
    connection. The person, asked the same, was always admitted."""
    ana = await real.context("t1")
    conn = await real.connection(ana, "github_token")
    run = await real.run(ana)
    assert run.credential == "run" and run.actor.id == ana.actor.id
    assert await real.four(run, ana, conn) == every(OK)
    assert await real.four(ana, ana, conn) == every(OK)
    # What was frozen names that connection, for a run M9 will start on it.
    for table in ("m08_workflows.workflow_versions", "m06_agents.agent_versions"):
        frozen = real.m08.su.execute(f"SELECT to_jsonb(v)::text FROM {table} v").fetchall()
        assert [conn in str(row[0]) for row in frozen] == [True, True], table
    assert len(real.m08.m9.started) == 2


async def test_without_the_persons_card_nothing_is_admitted(real: Assist) -> None:
    """The approval still decides first or last: none named, or one nobody answered."""
    ana = await real.context("t1")
    conn = await real.connection(ana, "github_token")
    run = await real.run(ana)
    unasked = {
        "startWorkflowTestRun": "workflow.confirmation_required",
        "publishWorkflow": "workflow.confirmation_required",
        "startAgentTestRun": "agent.confirmation_required",
        "publishAgent": "agent.confirmation_required",
    }
    unanswered = unasked | {
        "startWorkflowTestRun": "pending_action.not_approved",
        "publishWorkflow": "pending_action.not_approved",
    }
    assert await real.four(run, ana, conn, approve=False) == unasked
    assert await real.four(run, ana, conn, answered=False) == unanswered
    assert await real.four(run, ana, conn) == every(OK)


# --- never more than the person ------------------------------------------------------------------


async def test_the_run_is_answered_as_its_user_at_every_step_of_sharing(real: Assist) -> None:
    """Another person's connection: not shared, read only, use only, both, taken away. The agent's
    kind read is ``connection.read``, which M6 asks of the person too, so a use-only share
    publishes a workflow and no agent, for the run exactly as for her."""
    ana, bob = await real.context("t1"), await real.context("t1")
    conn = await real.connection(bob, "github_token")
    own = await real.connection(ana, "github_token")
    run = await real.run(ana)
    use_only = {
        "startWorkflowTestRun": OK,
        "publishWorkflow": OK,
        "startAgentTestRun": "auth.forbidden",
        "publishAgent": "auth.forbidden",
    }

    async def both(answer: dict[str, str]) -> None:
        assert await real.four(run, ana, conn) == answer
        assert await real.four(ana, ana, conn) == answer

    async def unshare() -> None:
        await real.m05.m01.unshare(TargetRef(kind="connection", id=conn), ana.actor.id)

    await both(every(FORBIDDEN))
    # One she may use beside one she may not is refused whole.
    assert await real.four(run, ana, own, conn) == every(FORBIDDEN)
    await real.share(conn, ana, "connection.read")
    await both(every(FORBIDDEN))
    await unshare()
    await real.share(conn, ana, "connection.use")
    await both(use_only)
    await real.share(conn, ana, "connection.read")
    await both(every(OK))
    await unshare()
    await both(every(FORBIDDEN))
    # Bob, whose it is, is another user: his own run is admitted, hers still is not.
    assert await real.four(await real.run(bob), bob, conn) == every(OK)
    assert await real.four(run, ana, conn) == every(FORBIDDEN)


async def test_another_tenants_connection_stays_not_found(real: Assist) -> None:
    ana, eve = await real.context("t1"), await real.context("t2")
    conn = await real.connection(ana, "github_token")
    admin = await real.m05.context("t2", "session", "admin")
    for user in (eve, admin):
        run = await real.run(user)
        assert await real.four(run, user, conn) == every("connection.not_found")
        assert await real.asks(run, conn) == ("connection.not_found", "connection.not_found")
    own = await real.connection(eve, "github_token")
    assert await real.four(await real.run(eve), eve, own) == every(OK)


async def test_the_user_is_the_recorded_scopes_and_never_the_contexts_actor(real: Assist) -> None:
    ana, bob = await real.context("t1"), await real.context("t1")
    hers, his = (
        await real.connection(ana, "github_token"),
        await real.connection(bob, "github_token"),
    )
    run = await real.run(ana)
    forged = run.model_copy(update={"actor": bob.actor})
    for ctx in (run, forged):
        assert await real.asks(ctx, hers) == (OK, OK)
        assert await real.asks(ctx, his) == (FORBIDDEN, "auth.forbidden")
    # Nor who the run says started it.
    real.m08.su.execute(
        "UPDATE m01_identity.run_scopes SET started_by = %s WHERE on_behalf_of_user_id = %s",
        (bob.actor.id, ana.actor.id),
    )
    assert await real.asks(run, hers) == (OK, OK)
    assert await real.asks(run, his) == (FORBIDDEN, "auth.forbidden")


async def test_a_lowered_removed_or_suspended_person_fails_at_once(real: Assist) -> None:
    """Asked of M5 itself, because M1 refuses the publish before it reaches a connection."""
    m01 = real.m05.m01
    ana = await real.context("t1")
    owner = await real.m05.context("t1", "session", "owner")
    conn = await real.connection(ana, "github_token")
    run = await real.run(ana)
    admitted, refused = (OK, OK), (FORBIDDEN, "auth.forbidden")
    membership = m01.membership(real.email(ana), "t1")
    assert await real.asks(run, conn) == admitted
    # A viewer does not hold ``connection.use``, though she made the connection.
    await m01.update_role(owner, membership, "viewer")
    assert await real.asks(run, conn) == refused
    await m01.update_role(owner, membership, "builder")
    assert await real.asks(run, conn) == admitted
    # A suspended workspace admits no use, not even to an owner's own run.
    theirs = await real.connection(owner, "github_token")
    owners = await real.run(owner)
    assert await real.asks(owners, theirs) == admitted
    await m01.set_tenant("t1", state="suspended")
    assert (await real.asks(run, conn))[0] == FORBIDDEN
    assert (await real.asks(owners, theirs))[0] == FORBIDDEN
    await m01.set_tenant("t1", state="active")
    assert await real.asks(run, conn) == admitted
    # The connection's own share is irrelevant once the person is out of the workspace.
    await m01.remove_member(owner, membership)
    assert await real.asks(run, conn) == refused
    assert await real.asks(owners, theirs) == admitted


async def test_a_revoked_run_is_admitted_nothing(real: Assist) -> None:
    ana = await real.context("t1")
    conn = await real.connection(ana, "github_token")
    run = await real.run(ana)
    target = _target(conn)
    with serving_operation("publishWorkflow"):
        assert await real.m05.m01.authorizer.run_user_may(run, "connection.use", target)
    await real.m05.m01.revoke_run_credential(run)
    with serving_operation("publishWorkflow"):
        assert not await real.m05.m01.authorizer.run_user_may(run, "connection.use", target)


# --- only that run, only those operations, only those checks -------------------------------------


def _target(conn: str) -> Any:
    return Target(ref=TargetRef(kind="connection", id=conn))


async def test_an_ordinary_run_gains_nothing(real: Assist) -> None:
    """An agent's run its user started, with every operation in its scope and one connection bound.
    Served any of the four, its user's other connection is refused, and the bound one is admitted
    to ``connection.use`` as before by its own scope and by nothing else."""
    ana = await real.context("t1")
    owner = await real.m05.context("t1", "session", "owner")
    bound, other = (
        await real.connection(ana, "github_token"),
        await real.connection(ana, "github_token"),
    )
    authorizer = real.m05.m01.authorizer
    for starter in (ana, owner):
        plain = await real.run(
            starter, on_behalf_of_user_id=None, bound_connection_ids=frozenset({bound})
        )
        # A context that claims the user and the session kind, as ``_as_person`` would make it.
        for ctx in (plain, plain.model_copy(update={"actor": ana.actor, "credential": "session"})):
            for op in sorted(FOUR):
                with serving_operation(op):
                    for conn in (bound, other):
                        for action in ACTIONS:
                            assert not await authorizer.run_user_may(ctx, action, _target(conn))
        claimed = plain.model_copy(update={"actor": ana.actor, "credential": "session"})
        assert await real.asks(claimed, other) == (FORBIDDEN, "auth.forbidden")
        assert await real.asks(claimed, bound) == (OK, "auth.forbidden")
        assert await real.four(plain, ana, bound) == every("auth.forbidden") | {
            "startAgentTestRun": "agent.not_found"
        }


async def test_only_an_operation_the_run_holds_and_is_serving(real: Assist) -> None:
    ana = await real.context("t1")
    conn = await real.connection(ana, "github_token")
    refused = (FORBIDDEN, "auth.forbidden")
    run = await real.run(ana, FOUR | {"updateWorkflowDraft", "runWorkflowTests", "listConnections"})
    for op in sorted(FOUR):
        assert await real.asks(run, conn, op) == (OK, OK), op
    assert await real.asks(run, conn, None) == refused
    for op in ("updateWorkflowDraft", "runWorkflowTests", "deleteWorkflow", "nothing"):
        assert await real.asks(run, conn, op) == refused, op
    for held in sorted(FOUR):
        narrow = await real.run(ana, frozenset({held}))
        for op in sorted(FOUR):
            assert await real.asks(narrow, conn, op) == ((OK, OK) if op == held else refused)


async def test_m1_admits_the_run_to_nothing_more(real: Assist) -> None:
    """``run_user_may`` is a question: ``authorize`` refuses the run, and so does every M5 door the
    run reaches on its own credential, while it serves the very operation."""
    ana = await real.context("t1")
    conn = await real.connection(ana, "github_token")
    run = await real.run(ana)
    m05 = real.m05.connections
    authorizer = real.m05.m01.authorizer
    for op in sorted(FOUR):
        with serving_operation(op):
            for action in (*ACTIONS, "connection.manage", "connection.hosts", "secret.use"):
                assert (await _answer(authorizer.authorize(run, action, _target(conn))))[
                    0
                ] == "auth.forbidden"
            assert await authorizer.run_user_may(run, "connection.use", _target(conn))
            assert await authorizer.run_user_may(run, "connection.read", _target(conn))
            for action in ("connection.manage", "connection.hosts", "connection.enters_box"):
                assert not await authorizer.run_user_may(run, action, _target(conn))
            # The doors that lead to the secret, on the run's own credential.
            for call in (
                m05.get_connection(run, conn),
                m05.route_specs(run, [conn]),
                m05.mint_spec(run, conn),
            ):
                assert (await _answer(call))[0] == "auth.forbidden"
            for call in (
                m05.check_usable(run, [conn], None),
                m05.usable_kinds(run, [conn]),
                m05.check_bindable_on_runner(run, [conn], True),
            ):
                assert (await _answer(call))[0] == "auth.credential_kind_not_accepted"


async def test_every_other_credential_is_decided_as_before(real: Assist) -> None:
    """A session, an API key, a delegation and a job are never answered by ``run_user_may``, and
    M5 answers each as it did: the key by what the key made, the delegation refused."""
    ana = await real.context("t1")
    key = await real.context("t1", "api_key")
    admin = await real.m05.context("t1", "session", "admin")
    hers, keys = (
        await real.connection(ana, "github_token"),
        await real.connection(key, "github_token"),
    )
    delegation = await real.m05.context("t1", "delegation")
    job = await real.m05.context("t1", "job")
    authorizer = real.m05.m01.authorizer
    # A scope row under the session's own subject, which no product path writes: the credential's
    # kind refuses it, not the absence of a row.
    real.m08.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "on_behalf_of_user_id, allowed_operations) VALUES (%s, %s, 'assistant:assistant:1', %s, "
        "%s, %s)",
        (
            to_uuid(ana.tenant_id, "ten"),
            to_uuid(ana.actor.id, "usr"),
            ana.actor.id,
            ana.actor.id,
            sorted(FOUR),
        ),
    )
    for ctx in (ana, key, admin, delegation, job):
        for op in sorted(FOUR):
            with serving_operation(op):
                for conn in (hers, keys):
                    for action in ACTIONS:
                        assert not await authorizer.run_user_may(ctx, action, _target(conn))
    refused = (FORBIDDEN, "auth.forbidden")
    for ctx, conn, answer in (
        (ana, hers, (OK, OK)),
        (ana, keys, refused),
        (key, keys, (OK, OK)),
        (key, hers, refused),
        (admin, hers, (OK, OK)),
        (admin, keys, (OK, OK)),
        (delegation, hers, refused),
        (delegation, keys, refused),
    ):
        assert await real.asks(ctx, conn) == answer
    # A job's ``get_connection`` is a watcher poll's, ``connection.use`` for its tenant, as before.
    assert await real.asks(job, hers) == ("auth.credential_kind_not_accepted", OK)


async def test_runner_labels_are_checked_for_the_person(real: Assist) -> None:
    """With runner labels M5 also asks ``connection.read`` (``check_bindable_on_runner``). The
    mailbox kind used to enter the box and was refused on a remote runner; its routes are brokered
    now (OpenAgenticFramework#668), so it cannot be marked and a remote runner takes it."""
    ana = await real.context("t1")
    admin = await real.m05.context("t1", "session", "admin")
    conn = await real.connection(ana, "github_token")
    run = await real.run(ana)
    assert await real.four(run, ana, conn, labels=["eu-west"]) == every(OK)
    boxed = (await real.m05.connections.create(ana, imap_request("m@example.test", "pw-686"))).id
    marked = await _answer(
        real.m05.connections.update(admin, boxed, UpdateConnectionRequest(enters_box=True))
    )
    assert marked[0] == "connection.kind_cannot_enter_box"
    remote = "connection.enters_box_on_remote_runner"
    # Asked directly: the mailbox is bindable on a remote runner, for the run as for her.
    for ctx in (run, ana):
        with serving_operation("publishWorkflow"):
            assert (
                await _answer(
                    real.m05.connections.check_bindable_on_runner(_as_person(ctx), [boxed], True)
                )
            )[0] == OK
    # Another person's is refused by the same check, whatever its kind.
    bob = await real.context("t1")
    his = await real.connection(bob, "github_token")
    for ctx in (run, ana):
        with serving_operation("publishWorkflow"):
            bindable = real.m05.connections.check_bindable_on_runner(_as_person(ctx), [his], True)
            assert (await _answer(bindable))[0] == "auth.forbidden"
    wf = await real.workflow(ana, boxed, labels=["eu-west"])
    with serving_operation("startWorkflowTestRun"):
        assert (await _answer(real.m08.service.freeze_draft_for_test(run, wf)))[0] != remote


async def test_an_agents_own_connections_are_checked_too(real: Assist) -> None:
    """The draft's ``connections`` beside ``git``: one that is another person's refuses it."""
    ana, bob = await real.context("t1"), await real.context("t1")
    git, extra = (
        await real.connection(ana, "github_token"),
        await real.connection(ana, "http_api_key"),
    )
    his = await real.connection(bob, "http_api_key")
    run = await real.run(ana)
    for own, answer in ((extra, OK), (his, FORBIDDEN)):
        agent = await real.agent(ana, git, own)
        # Release 2 (OpenAgenticFramework#671 slice 1c) creates an ``http_api_key`` restricted:
        # assigned to the agent, as its creator would on the secret's page, so use alone decides.
        real.m08.su.execute(
            "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
            "target_id, assigned_by) VALUES (%s, %s, 'agent', %s, 'usr_planted')",
            (to_uuid(ana.tenant_id, "ten"), to_uuid(own, "conn"), agent.id),
        )
        view = await real.agents.approval_view(ana, agent.id, agent.revision)
        action = real.m08.orchestrator.approve(
            run,
            ConfirmedCall(
                operation_id="publishAgent",
                target_kind="agent",
                target_id=agent.id,
                revision=agent.revision,
            ),
            view.content_hash,
        )
        with serving_operation("publishAgent"):
            published = real.agents.publish_agent(
                run, agent.id, agent.revision, approved_action_id=action
            )
            assert (await _answer(published))[0] == answer


# --- the tables ----------------------------------------------------------------------------------


def test_the_table_is_exactly_four_operations_and_two_actions() -> None:
    use_and_read = frozenset({"connection.use", "connection.read"})
    assert M06_USER_CHECKS == {"publishAgent": use_and_read, "startAgentTestRun": use_and_read}
    assert M08_USER_CHECKS == {
        "publishWorkflow": use_and_read,
        "startWorkflowTestRun": use_and_read,
    }


def test_the_registry_refuses_an_undeclared_row_and_a_second_different_one() -> None:
    registry = ActionRegistry(M05_ACTIONS)
    registry.declare_operations(M08_OPERATIONS)
    for wrong in (
        {"publishAgent": frozenset({"connection.use"})},  # no such operation here
        {"publishWorkflow": frozenset({"connection.nothing"})},
    ):
        with pytest.raises(ValueError):
            registry.declare_user_checks(wrong)
    assert registry.user_checks("publishWorkflow") == frozenset()
    registry.declare_user_checks(M08_USER_CHECKS)
    registry.declare_user_checks(M08_USER_CHECKS)
    with pytest.raises(ValueError):
        registry.declare_user_checks({"publishWorkflow": frozenset({"connection.use"})})
    assert registry.user_checks("publishWorkflow") == ACTIONS
    assert registry.user_checks("updateWorkflowDraft") == frozenset()


async def test_the_api_process_declares_the_table_and_no_internal_listener_does(
    real: Assist, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wiring: without it every install would still answer ``connection.use_forbidden``. The
    internal listeners serve none of the four operations, so none of them declares a row."""
    from oaf_api import app as app_module
    from oaf_api.app import create_internal_app

    built: list[ActionRegistry] = []
    init = ActionRegistry.__init__

    def recording(self: ActionRegistry, *args: Any, **kwargs: Any) -> None:
        init(self, *args, **kwargs)
        built.append(self)

    monkeypatch.setattr(ActionRegistry, "__init__", recording)
    app_module.build_identity(real.m05.engine, real.m05.m01.tenancy, real.m05.m01.origins)
    [api] = built
    assert {op: api.user_checks(op) for op in M08_OPERATIONS | M06_OPERATIONS} == {
        op: frozenset(ACTIONS) if op in FOUR else frozenset()
        for op in M08_OPERATIONS | M06_OPERATIONS
    }
    built.clear()
    create_internal_app()
    assert len(built) >= 2
    assert {r.user_checks(op) for r in built for op in FOUR} == {frozenset()}
