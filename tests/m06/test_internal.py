# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's internal listener: the two reads ``oaf-orchestrator`` resolves a run through.

``/internal/m06/v1/{get_frozen,current_published}`` (ADR 0020). As in M03 and M13: no probe
contract and no local Protocol -- these tests import the declaration, and
``test_every_declared_operation_is_mounted`` walks ``declared_operations`` rather than listing
paths, so an operation added to the contract and not the implementation fails here. The production
``mount`` is what is exercised.

**What the caller table makes testable, and what it does not.** ``get_frozen`` admits
``orchestrator`` alone; ``current_published`` admits ``orchestrator`` and ``triggers``. That
asymmetry is asserted directly, because a test that only tries a wholly foreign identity cannot
tell a per-operation caller set from a per-contract one. ``kinds`` admits ``run`` on both and
``job`` on both, which is ruling R6: a trigger firing is a job, admitted on ``get_frozen`` only
for the version its own trigger pins (oaf-kernel#218).
"""

import hashlib
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m06_agents import AgentsInternalV1, AgentVersionRef, HostGrantCreate
from oaf_kernel.ids import new_id
from oaf_kernel.internal.contract import contract_id, declared_operations
from oaf_kernel.internal.identity import AUTHORIZATION, IDEMPOTENCY_KEY, ON_BEHALF_OF, SOURCE

from oaf_api.app import served_operation_reads
from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m06_agents import internal as m06_internal
from oaf_api.m06_agents.service import OPERATION_ACTIONS, USER_READS
from oaf_api.m06_agents.threads import PostgresThreads
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from oaf_api.settings import Settings
from tests.m06.harness import (
    MINIMAL,
    STUB_MODEL,
    STUB_PROVIDER,
    RealAgentsHarness,
    RealThreadsHarness,
)

IDENTITY = contract_id(AgentsInternalV1)
BASE = f"/internal/{IDENTITY.module}/v{IDENTITY.major}"

# Bare service identities (ADR 0020 point 3), as ``oaf.service_identities`` stores them.
# get_frozen admits {orchestrator}; current_published admits {orchestrator, triggers} -- so
# triggers is the asymmetry and runner is foreign to both.
TOKENS = {
    "orchestrator": "probe-orch-service-token-0123456789",
    "triggers": "probe-trig-service-token-0123456789",
    "runner": "probe-runner-service-token-0123456789",
}

# Per operation, a registered service the contract's caller table does **not** admit. Typed out
# from that table rather than derived from the declaration under test.
OUTSIDE_THE_CALLER_SET = {
    "get_frozen": "triggers",
    "get_test_snapshot": "triggers",
    "current_published": "runner",
    "approval_view": "triggers",
}
# The three thread operations (S30-1) admit ``orchestrator`` alone: M9 reads and writes a thread on
# the engine's behalf, and a trigger never does.
THREAD_OPERATIONS = ("open_thread", "load_conversation", "append_turns")
MUTATING = frozenset({"open_thread", "append_turns", "add_host_grant"})


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Listener:
    """The real internal app with M6 mounted by the production ``mount``."""

    def __init__(self, harness: RealAgentsHarness) -> None:
        self.harness = harness
        self.app = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=harness.engine,
            context_resolver=m01_context_resolver(harness.m01.http_resolver),
            # These tests drive the listener's routing; the resolver's polls are not under test
            # and a background reader would only add noise to the harness's database.
            cache_refresh_for=None,
        )
        m06_internal.mount(
            self.app.state.internal,
            agents=harness.service,
            threads=PostgresThreads(harness.engine, harness.m01.authorizer),
        )

    async def post(
        self,
        operation: str,
        body: dict[str, Any],
        *,
        service: str = "orchestrator",
        behalf: TenantContext | None = None,
    ) -> httpx.Response:
        headers = {AUTHORIZATION: f"Service {TOKENS[service]}"}
        if operation in MUTATING:
            # A mutating operation needs a key on the wire even when it is not deduplicated.
            headers[IDEMPOTENCY_KEY] = uuid.uuid4().hex
        if behalf is not None:
            hashed = behalf.credential_hash.get_secret_value()
            headers[ON_BEHALF_OF] = f"{hashed};{behalf.tenant_id}"
            headers[SOURCE] = behalf.source
        else:
            headers[SOURCE] = "system"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://internal.test"
        ) as client:
            return await client.post(f"{BASE}/{operation}", json=body, headers=headers)


def _code(response: httpx.Response) -> str:
    body = response.json()
    return str(body.get("error", {}).get("code", body))


@pytest.fixture
async def listener(harness: RealAgentsHarness) -> AsyncIterator[Listener]:
    for service, token in TOKENS.items():
        harness.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, _sha256(token)),
        )
    yield Listener(harness)


async def _published(harness: RealAgentsHarness, tenant: str = "t1") -> tuple[str, int]:
    """One published agent of ``tenant``, through the real service, and its live version."""
    ctx = await harness.context(tenant, "session", "owner")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    published = await harness.service.publish_agent(ctx, agent.id, agent.revision)
    return agent.id, published.version


async def test_every_declared_operation_is_mounted(listener: Listener) -> None:
    """Walk the contract rather than listing the paths.

    Two mechanisms protect this and the stronger one is not the assertion below: removing an
    operation from the implementation fails during ``mount``, before any request, because the
    kernel checks the implementation against the Protocol as it mounts it. The 404 assertion
    catches the other direction -- an operation mounted under a path the declaration does not
    reach.
    """
    for operation in declared_operations(AgentsInternalV1):
        response = await listener.post(operation.name, {})
        assert response.status_code != 404, f"{operation.name} is declared and not mounted"


async def test_get_frozen_over_the_listener_answers_the_published_definition(
    listener: Listener,
) -> None:
    """``oaf-orchestrator`` under the run's forwarded credential reads the frozen definition it
    builds an ``EngineRunSpec`` from."""
    agent_id, version = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")
    answer = await listener.post(
        "get_frozen",
        {"ref": {"agent_id": agent_id, "version": version}},
        behalf=ctx,
    )
    assert answer.status_code == 200, answer.text
    frozen = answer.json()["frozen"]
    assert frozen["configuration"]["prompt"] == "Answer briefly."
    assert frozen["engine_id"] == MINIMAL.engine_id
    assert frozen["model"]["model"]["model_name"] == STUB_MODEL


async def test_current_published_over_the_listener_answers_the_live_ref(
    listener: Listener,
) -> None:
    agent_id, version = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")
    answer = await listener.post("current_published", {"agent_id": agent_id}, behalf=ctx)
    assert answer.status_code == 200, answer.text
    assert answer.json()["ref"] == {"agent_id": agent_id, "version": version}


async def test_neither_read_returns_a_secret(listener: Listener) -> None:
    """A frozen definition carries a provider **id** and never a credential, which is what makes
    it safe to hand to a box through M9: the key reaches the box only through the broker."""
    agent_id, version = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")
    answer = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=ctx
    )
    body = answer.text
    assert STUB_PROVIDER in body, "the control: the provider id is there to be found"
    for forbidden in ("api_key", "secret", "sk-", "credential_hash", "run_token", "broker_token"):
        assert forbidden not in body, forbidden


async def test_the_caller_set_is_per_operation_not_per_contract(listener: Listener) -> None:
    """``triggers`` may ``current_published`` and may **not** ``get_frozen``.

    Both halves, because a test that only tried a foreign identity could not tell a per-operation
    caller set from a per-contract one.
    """
    agent_id, version = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")

    refused = await listener.post(
        "get_frozen",
        {"ref": {"agent_id": agent_id, "version": version}},
        service="triggers",
        behalf=ctx,
    )
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden")

    # ``current_published`` admits a job, which is what a trigger firing is (ruling R6). The kind
    # gate admits it; ``agent.read``'s ``job_ok`` is what then decides, and this asserts whichever
    # answer the declaration and the spec together give rather than assuming one.
    job = await listener.harness.context("t1", "job")
    allowed = await listener.post(
        "current_published", {"agent_id": agent_id}, service="triggers", behalf=job
    )
    assert allowed.status_code in (200, 403), allowed.text
    assert _code(allowed) != "auth.credential_kind_not_accepted", (
        "current_published declares job among its kinds, so the kind gate must admit it"
    )


async def test_a_service_outside_an_operations_caller_set_is_refused(
    listener: Listener,
) -> None:
    agent_id, version = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")
    snapshot = await listener.harness.service.freeze_draft_for_test(ctx, agent_id)
    bodies: dict[str, dict[str, Any]] = {
        "get_frozen": {"ref": {"agent_id": agent_id, "version": version}},
        "get_test_snapshot": {"snapshot_id": snapshot},
        "current_published": {"agent_id": agent_id},
        "approval_view": {"agent_id": agent_id, "revision": 1},
    }
    for operation, service in OUTSIDE_THE_CALLER_SET.items():
        refused = await listener.post(operation, bodies[operation], service=service, behalf=ctx)
        assert (operation, refused.status_code, _code(refused)) == (
            operation,
            403,
            "auth.forbidden",
        ), refused.text


async def test_a_plain_job_is_refused_on_get_frozen(listener: Listener) -> None:
    """``get_frozen`` declares ``job`` for a trigger firing's own credential (oaf-kernel#218) and
    admits it only through the firing's pin: a job bound to no firing reads no version."""
    agent_id, version = await _published(listener.harness)
    job = await listener.harness.context("t1", "job")
    refused = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=job
    )
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), refused.text


async def test_a_firing_job_reads_the_agent_its_trigger_pins(listener: Listener) -> None:
    """The triggered start's two reads under the firing's bound ``job`` (R6, oaf-kernel#218):
    ``current_published`` of the pinned agent and ``get_frozen`` of the pinned version. On
    ``main`` before oaf-api#513 both were refused."""
    h = listener.harness
    agent_id, version = await _published(h)
    firing = await h.m01.pinned_firing_job("t1", ("agent", agent_id, version))
    live = await listener.post("current_published", {"agent_id": agent_id}, behalf=firing)
    assert live.status_code == 200, live.text
    assert live.json()["ref"] == {"agent_id": agent_id, "version": version}
    ref = {"agent_id": agent_id, "version": version}
    frozen = await listener.post("get_frozen", {"ref": ref}, behalf=firing)
    assert frozen.status_code == 200, frozen.text


async def test_a_firing_job_reads_no_agent_its_trigger_does_not_pin(listener: Listener) -> None:
    """A firing pinning agent B reaches none of agent A, nor another version of B, and a firing
    of another tenant naming this tenant's agent by id reads nothing; each beside the admitted
    twin, so none passes merely because every job is refused."""
    h = listener.harness
    agent_a, _ = await _published(h)
    agent_b, version = await _published(h)
    of_b = await h.m01.pinned_firing_job("t1", ("agent", agent_b, version))
    ok = await listener.post("current_published", {"agent_id": agent_b}, behalf=of_b)
    assert ok.status_code == 200, ok.text

    other = await listener.post("current_published", {"agent_id": agent_a}, behalf=of_b)
    assert other.status_code in (403, 404), other.text
    for ref in ({"agent_id": agent_a, "version": 1}, {"agent_id": agent_b, "version": version + 1}):
        refused = await listener.post("get_frozen", {"ref": ref}, behalf=of_b)
        assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), (ref, refused.text)

    stranger = await h.m01.pinned_firing_job("t2", ("agent", agent_b, version))
    live = await listener.post("current_published", {"agent_id": agent_b}, behalf=stranger)
    assert (live.status_code, _code(live)) == (404, "agent.not_found"), live.text
    frozen = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_b, "version": version}}, behalf=stranger
    )
    assert (frozen.status_code, _code(frozen)) == (404, "agent.not_found"), frozen.text


async def test_a_run_credential_reaches_a_pinned_child_and_nothing_else(
    listener: Listener,
) -> None:
    """``agent.read`` carries ``run_scope="pinned_child"``, so a ``run`` credential reaches the
    children its recorded scope names and no other agent.

    Both directions, and the admitted one is the half that matters: the scope row is planted
    because the slice defers writing ``pinned_child`` scopes (S2), and without planting it only
    the refusal would be reachable -- a check that can only ever refuse cannot be told from one
    that is broken.

    This is also why the service passes a ``Target`` to ``authorize``. Without one,
    ``_run_allows`` refuses every run credential whatever its scope says, and the kind the kernel
    declares would be dead letter.
    """
    agent_id, version = await _published(listener.harness)
    other_id, other_version = await _published(listener.harness, "t1")
    assert agent_id != other_id
    run = await listener.harness.context("t1", "run")

    # Before the scope names it, the run reaches nothing.
    blind = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=run
    )
    assert (blind.status_code, _code(blind)) == (403, "auth.forbidden")

    listener.harness.pin_as_child(run, agent_id)

    allowed = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=run
    )
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["frozen"]["engine_id"] == MINIMAL.engine_id

    # The agent the scope does not name stays out of reach, so the pin bounds the run rather
    # than opening it.
    refused = await listener.post(
        "get_frozen", {"ref": {"agent_id": other_id, "version": other_version}}, behalf=run
    )
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden")


async def test_a_run_reads_the_agent_it_is_running_and_no_other(listener: Listener) -> None:
    """M9's worker reads the frozen definition with the run's own credential before it starts the
    box. The scope M9 records names the running agent in ``version_ref`` and no children, so
    ``agent.read`` admits that agent and still refuses every other one."""
    agent_id, version = await _published(listener.harness)
    other_id, other_version = await _published(listener.harness, "t1")
    run = await listener.harness.context("t1", "run")
    listener.harness.plant_running(run, agent_id, version)

    own = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=run
    )
    assert own.status_code == 200, own.text
    other = await listener.post(
        "get_frozen", {"ref": {"agent_id": other_id, "version": other_version}}, behalf=run
    )
    assert (other.status_code, _code(other)) == (403, "auth.forbidden")


async def test_a_call_with_no_forwarded_credential_is_refused(listener: Listener) -> None:
    """Both operations declare credential kinds, so the adapter refuses a call that forwards
    none: there is no tenant to derive and nothing to scope the read to."""
    agent_id, version = await _published(listener.harness)
    refused = await listener.post("get_frozen", {"ref": {"agent_id": agent_id, "version": version}})
    assert refused.status_code in (400, 401, 403), refused.text


async def test_another_tenants_version_is_not_found_over_the_listener(
    listener: Listener,
) -> None:
    """The wall holds on the internal path exactly as it does on the public one: the tenant comes
    from the forwarded credential, never from the request (ADR 0020 point 4)."""
    mine, my_version = await _published(listener.harness, "t1")
    theirs, their_version = await _published(listener.harness, "t2")
    assert mine != theirs
    ctx = await listener.harness.context("t1", "session", "owner")

    refused = await listener.post(
        "get_frozen", {"ref": {"agent_id": theirs, "version": their_version}}, behalf=ctx
    )
    assert (refused.status_code, _code(refused)) == (404, "agent.not_found")

    missing = await listener.post("current_published", {"agent_id": theirs}, behalf=ctx)
    assert (missing.status_code, _code(missing)) == (404, "agent.not_found")

    # The control: this tenant's own version is answered through the same call.
    own = await listener.post(
        "get_frozen", {"ref": {"agent_id": mine, "version": my_version}}, behalf=ctx
    )
    assert own.status_code == 200, own.text


async def test_neither_operation_is_deduplicated(listener: Listener) -> None:
    """Both are reads, so neither is ``mutating`` and neither takes an idempotency key: the same
    call twice does the work twice and answers the same thing, rather than replaying a stored
    response."""
    agent_id, version = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")
    body = {"ref": {"agent_id": agent_id, "version": version}}
    first = await listener.post("get_frozen", body, behalf=ctx)
    second = await listener.post("get_frozen", body, behalf=ctx)
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    stored = listener.harness.su.execute(
        "SELECT count(*) FROM oaf.oaf_internal_idempotency WHERE operation LIKE %s",
        ("%frozen%",),
    ).fetchone()
    assert stored is not None and stored[0] == 0


def test_the_declaration_names_this_repository_as_the_server() -> None:
    """``contract_id`` decides the served path space, so the module and major are read from the
    declaration rather than written out in ``mount``. Asserted here so a contract that moved
    would fail a test rather than silently serve a second path space."""
    assert (IDENTITY.module, IDENTITY.major) == ("m06", 1)
    assert {o.name for o in declared_operations(AgentsInternalV1)} == {
        "get_frozen",
        "get_test_snapshot",
        "current_published",
        "approval_view",
        "classify_change",
        "open_thread",
        "load_conversation",
        "append_turns",
        "add_host_grant",
    }


async def test_get_test_snapshot_serves_a_test_runs_own_snapshot(listener: Listener) -> None:
    """Served (oaf-api#47; declared by oaf-kernel#173): M9 reads a test run's frozen draft with
    the test run's own ``run`` credential, and with the starter's session. A snapshot the run's
    scope does not name, and one that does not exist, answer the operation's one declared error,
    ``agent.version_not_found``."""
    agent_id, _ = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")
    snapshot = await listener.harness.service.freeze_draft_for_test(ctx, agent_id)
    other = await listener.harness.service.freeze_draft_for_test(ctx, agent_id)
    run = await listener.harness.test_run_context("t1", agent_id, snapshot)
    for behalf in (run, ctx):
        answer = await listener.post("get_test_snapshot", {"snapshot_id": snapshot}, behalf=behalf)
        assert answer.status_code == 200, answer.text
        assert answer.json()["frozen"]["configuration"]["prompt"] == "Answer briefly."
    for missing in (other, new_id("snap")):
        refused = await listener.post("get_test_snapshot", {"snapshot_id": missing}, behalf=run)
        assert (refused.status_code, _code(refused)) == (404, "agent.version_not_found")


# ---------------------------------------------------------------- the three thread operations


@pytest.fixture
async def thread_listener(threads_harness: RealThreadsHarness) -> AsyncIterator[Listener]:
    for service, token in TOKENS.items():
        threads_harness.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, _sha256(token)),
        )
    yield Listener(threads_harness)


def _turns(n: int) -> list[dict[str, str]]:
    return [
        {"role": "user", "text": f"question {n}"},
        {"role": "assistant", "text": f"answer {n}"},
    ]


async def test_a_thread_round_trips_over_the_listener_under_the_starters_credential(
    thread_listener: Listener,
) -> None:
    """``oaf-orchestrator`` opens the starter's thread, appends a run's turns and loads them back,
    each under the starter's forwarded session, exactly as ``startRun`` and the worker do."""
    h = thread_listener.harness
    assert isinstance(h, RealThreadsHarness)
    user = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    opened = await thread_listener.post(
        "open_thread", {"agent_id": agent, "thread_key": "chat-1"}, behalf=user
    )
    assert opened.status_code == 200, opened.text
    thread = opened.json()["thread_id"]
    run = new_id("run")
    appended = await thread_listener.post(
        "append_turns", {"thread_id": thread, "run_id": run, "turns": _turns(1)}, behalf=user
    )
    assert appended.status_code == 200, appended.text
    again = await thread_listener.post(
        "append_turns", {"thread_id": thread, "run_id": run, "turns": _turns(2)}, behalf=user
    )
    assert again.status_code == 200, again.text  # idempotent per run: nothing added
    loaded = await thread_listener.post("load_conversation", {"thread_id": thread}, behalf=user)
    assert loaded.status_code == 200, loaded.text
    assert loaded.json() == {"turns": _turns(1)}
    # The same key opens the same thread.
    reopened = await thread_listener.post(
        "open_thread", {"agent_id": agent, "thread_key": "chat-1"}, behalf=user
    )
    assert reopened.json() == {"thread_id": thread}


async def test_another_users_thread_is_not_found_over_the_listener(
    thread_listener: Listener,
) -> None:
    """Ownership is the forwarded credential's: another user's session, an admin's included,
    neither loads nor appends to the thread, and nothing in the request can name the owner."""
    h = thread_listener.harness
    assert isinstance(h, RealThreadsHarness)
    owner = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    thread = await h.threads.open_thread(owner, agent, "mine")
    for other in (
        await h.context("t1", "session", "operator"),
        await h.context("t1", "session", "admin"),
    ):
        loaded = await thread_listener.post(
            "load_conversation", {"thread_id": thread}, behalf=other
        )
        assert (loaded.status_code, _code(loaded)) == (404, "thread.not_found")
        appended = await thread_listener.post(
            "append_turns",
            {"thread_id": thread, "run_id": new_id("run"), "turns": _turns(1)},
            behalf=other,
        )
        assert (appended.status_code, _code(appended)) == (404, "thread.not_found")
    assert await h.threads.load_conversation(owner, thread) == []


async def test_a_bad_thread_key_is_the_contracts_refusal_not_a_validation_error(
    thread_listener: Listener,
) -> None:
    """``OpenThreadRequest`` does not pattern-check the key, so the callee answers
    ``thread.key_invalid`` (400) as the contract says, rather than the listener a 422."""
    h = thread_listener.harness
    assert isinstance(h, RealThreadsHarness)
    user = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    for bad in ("", "a b", "x" * 121, "a/b"):
        refused = await thread_listener.post(
            "open_thread", {"agent_id": agent, "thread_key": bad}, behalf=user
        )
        assert (refused.status_code, _code(refused)) == (400, "thread.key_invalid"), bad


async def test_only_the_orchestrator_calls_the_thread_operations(
    thread_listener: Listener,
) -> None:
    h = thread_listener.harness
    assert isinstance(h, RealThreadsHarness)
    user = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    thread = await h.threads.open_thread(user, agent, "callers")
    bodies: dict[str, dict[str, Any]] = {
        "open_thread": {"agent_id": agent, "thread_key": "callers"},
        "load_conversation": {"thread_id": thread},
        "append_turns": {"thread_id": thread, "run_id": new_id("run"), "turns": _turns(1)},
    }
    for operation in THREAD_OPERATIONS:
        for service in ("triggers", "runner"):
            refused = await thread_listener.post(
                operation, bodies[operation], service=service, behalf=user
            )
            assert (operation, service, refused.status_code, _code(refused)) == (
                operation,
                service,
                403,
                "auth.forbidden",
            )
    assert await h.threads.load_conversation(user, thread) == []


async def test_a_run_credential_appends_to_its_own_thread_and_reads_none(
    thread_listener: Listener,
) -> None:
    """A run's credential is admitted on ``append_turns`` alone, for the thread its scope names
    and its own run id; it opens and loads nothing (the listener refuses the kind)."""
    h = thread_listener.harness
    assert isinstance(h, RealThreadsHarness)
    owner = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    thread = await h.threads.open_thread(owner, agent, "run-bound")
    run = await h.run_context("t1", thread)
    own = await thread_listener.post(
        "append_turns",
        {"thread_id": thread, "run_id": run.actor.id, "turns": _turns(1)},
        behalf=run,
    )
    assert own.status_code == 200, own.text
    for operation, body in (
        ("open_thread", {"agent_id": agent, "thread_key": "x"}),
        ("load_conversation", {"thread_id": thread}),
    ):
        refused = await thread_listener.post(operation, body, behalf=run)
        assert (refused.status_code, _code(refused)) == (
            403,
            "auth.credential_kind_not_accepted",
        ), operation
    assert [t.text for t in await h.threads.load_conversation(owner, thread)] == [
        "question 1",
        "answer 1",
    ]


async def test_the_thread_writes_are_not_deduplicated(thread_listener: Listener) -> None:
    """``open_thread`` and ``append_turns`` are mutating and **not** deduplicated: each is
    idempotent by its own effect, so the listener stores no answer to replay."""
    h = thread_listener.harness
    assert isinstance(h, RealThreadsHarness)
    user = await h.context("t1", "session", "operator")
    agent = await h.memory_agent("t1")
    opened = await thread_listener.post(
        "open_thread", {"agent_id": agent, "thread_key": "dedup"}, behalf=user
    )
    thread = opened.json()["thread_id"]
    await thread_listener.post(
        "append_turns",
        {"thread_id": thread, "run_id": new_id("run"), "turns": _turns(1)},
        behalf=user,
    )
    stored = h.su.execute(
        "SELECT count(*) FROM oaf.oaf_internal_idempotency "
        "WHERE operation LIKE %s OR operation LIKE %s",
        ("%open_thread%", "%append_turns%"),
    ).fetchone()
    assert stored is not None and stored[0] == 0


async def _assistant_run(
    harness: RealAgentsHarness, user: TenantContext, operations: set[str]
) -> TenantContext:
    """A run of the meta assistant on behalf of ``user``, holding ``operations`` (R12)."""
    run_id = new_id("run")
    scope = RunScope(
        version_ref="assistant:assistant:1",
        started_by=user.actor.id,
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        child_refs=frozenset(),
        on_behalf_of_user_id=user.actor.id,
        allowed_operations=frozenset(operations),
    )
    await harness.m01.record_run_scope(user, run_id, scope)
    return (await harness.m01.claim_run("t1", run_id)).ctx


async def test_approval_view_admits_the_assistants_run_on_its_confirmed_target_only(
    listener: Listener,
) -> None:
    """oaf-api#533 (oaf-kernel#228): ``approval_view`` is now on M6's listener, for M9's
    ``createPendingAction`` on an agent. M9 sends the operation it serves and the confirmed
    target, and the handler sets both for M1 around the read: the assistant's run is admitted its
    user's draft only with both, and only on that agent. Another agent the user can see, a
    confirmation of a workflow, a missing half or an operation the run does not hold are refused;
    a stale revision is still ``agent.stale_draft``; the user's session is decided as before."""
    h = listener.harness
    h.m01.registry.declare_operation_reads(served_operation_reads())
    ana = await h.context("t1", "session", "builder")
    mine = await h.service.create_agent(ana, "Mine", None)
    other = await h.service.create_agent(ana, "Other", None)
    run = await _assistant_run(h, ana, {"createPendingAction"})

    def body(agent: Any, **extra: Any) -> dict[str, Any]:
        return {"agent_id": agent.id, "revision": agent.revision, **extra}

    def confirming(agent_id: str, kind: str = "agent") -> dict[str, Any]:
        return {
            "operation_id": "createPendingAction",
            "confirmed_target": {"kind": kind, "id": agent_id},
        }

    admitted = await listener.post("approval_view", body(mine, **confirming(mine.id)), behalf=run)
    assert admitted.status_code == 200, admitted.text
    control = await listener.post("approval_view", body(mine), behalf=ana)
    assert control.status_code == 200, control.text
    assert admitted.json()["view"] == control.json()["view"]

    stale = await listener.post(
        "approval_view",
        {**body(mine, **confirming(mine.id)), "revision": mine.revision + 1},
        behalf=run,
    )
    assert (stale.status_code, _code(stale)) == (412, "agent.stale_draft"), stale.text
    elsewhere = await listener.post("approval_view", body(other, **confirming(mine.id)), behalf=run)
    assert (elsewhere.status_code, _code(elsewhere)) == (403, "auth.forbidden")
    workflow = await listener.post(
        "approval_view", body(mine, **confirming(mine.id, "workflow")), behalf=run
    )
    assert (workflow.status_code, _code(workflow)) == (403, "auth.forbidden")
    for half in (
        {"operation_id": "createPendingAction"},
        {"confirmed_target": {"kind": "agent", "id": mine.id}},
        {},
    ):
        refused = await listener.post("approval_view", body(mine, **half), behalf=run)
        assert refused.status_code in (403, 404), (half, refused.text)
        assert _code(refused) in ("auth.forbidden", "agent.not_found"), (half, refused.text)
    narrow = await _assistant_run(h, ana, {"getAgent"})
    not_held = await listener.post(
        "approval_view", body(mine, **confirming(mine.id)), behalf=narrow
    )
    assert not_held.status_code in (403, 404), not_held.text


async def test_classify_change_answers_for_an_agent_the_assistants_user_can_read(
    listener: Listener,
) -> None:
    """OpenAgenticFramework#642: M9's gate asks ``classify_change`` here under the assistant's
    run, whose ``child_refs`` are empty in every mode. M6 reads the agent as the assistant's
    ``getAgent`` does, which M1 decides by the user's own read access only when this listener's
    registry declares M6's user reads; without them it fell back to ``agent.read``'s
    ``pinned_child`` scope and every published agent was ``agent.not_found`` (503 at the gate),
    from a workflow build and from the agent's own change conversation alike."""
    h = listener.harness
    # The operation table, as this listener's registry always had it.
    h.m01.registry.declare_operations(OPERATION_ACTIONS)
    agent_id, _version = await _published(h)
    owner = await h.context("t1", "session", "owner")
    draft = await h.service.create_agent(owner, "Never published", None)
    run = await _assistant_run(h, owner, {"getAgent", "updateAgentDraft"})

    def body(target: str) -> dict[str, Any]:
        return {
            "agent_id": target,
            "operation_id": "agents.update_draft",
            "body": {"agent_id": target, "changes": {"allowed_hosts": ["api.example.com"]}},
        }

    # User reads undeclared, as this listener was built: refused although the user owns it.
    unbound = await listener.post("classify_change", body(agent_id), behalf=run)
    assert (unbound.status_code, _code(unbound)) == (404, "agent.not_found"), unbound.text

    h.m01.registry.declare_user_reads(USER_READS)
    published = await listener.post("classify_change", body(agent_id), behalf=run)
    assert published.status_code == 200, published.text
    change = published.json()["change"]
    assert change["ever_published"] is True and change["card"] is True
    assert "allowed_hosts" in [e["element"] for e in change["elements"]]

    first = await listener.post("classify_change", body(draft.id), behalf=run)
    assert first.status_code == 200, first.text
    assert first.json()["change"]["ever_published"] is False

    # Still the user's ceiling and the run's operation list: a missing agent, another tenant's
    # agent and a run that does not hold ``getAgent`` are all ``agent.not_found``.
    missing = await listener.post("classify_change", body(new_id("agt")), behalf=run)
    assert (missing.status_code, _code(missing)) == (404, "agent.not_found"), missing.text
    elsewhere_id, _ = await _published(h, "t2")
    elsewhere = await listener.post("classify_change", body(elsewhere_id), behalf=run)
    assert (elsewhere.status_code, _code(elsewhere)) == (404, "agent.not_found"), elsewhere.text
    narrow = await _assistant_run(h, owner, {"updateAgentDraft"})
    not_held = await listener.post("classify_change", body(agent_id), behalf=narrow)
    assert (not_held.status_code, _code(not_held)) == (404, "agent.not_found"), not_held.text


# --- host grants (OpenAgenticFramework#55) ---------------------------------------------------


async def test_add_host_grant_over_the_listener_under_the_answering_session(
    listener: Listener,
) -> None:
    """M9's **Always for this agent**: the orchestrator's token, the answering person's
    forwarded session. The grant names that person."""
    agent_id, _ = await _published(listener.harness)
    ctx = await listener.harness.context("t1", "session", "owner")
    answer = await listener.post(
        "add_host_grant",
        {"agent_id": agent_id, "host": "mistral.ai", "from_run_id": "run_1"},
        behalf=ctx,
    )
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert (body["agent_id"], body["host"], body["from_run_id"]) == (
        agent_id,
        "mistral.ai",
        "run_1",
    )
    assert body["granted_by"] == {"kind": "user", "id": ctx.actor.id}


async def test_add_host_grant_refuses_an_api_key_and_any_caller_but_the_orchestrator(
    listener: Listener,
) -> None:
    agent_id, _ = await _published(listener.harness)
    owner = await listener.harness.context("t1", "session", "owner")
    key = await listener.harness.context("t1", "api_key", "owner")
    body = {"agent_id": agent_id, "host": "mistral.ai", "from_run_id": "run_1"}
    refused = await listener.post("add_host_grant", body, behalf=key)
    assert refused.status_code == 403, refused.text
    refused = await listener.post("add_host_grant", body, service="triggers", behalf=owner)
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), refused.text
    assert listener.harness.su.execute(
        "SELECT count(*) FROM m06_agents.host_grants"
    ).fetchone() == (0,)


async def _published_with_hosts(
    harness: RealAgentsHarness, hosts: list[str], tenant: str = "t1"
) -> tuple[str, int]:
    """``_published`` with ``allowed_hosts`` set before the publish."""
    ctx = await harness.context(tenant, "session", "owner")
    agent = await harness.service.create_agent(ctx, "Feed", None)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
            allowed_hosts=hosts,
        ),
    )
    published = await harness.service.publish_agent(ctx, agent.id, agent.revision)
    return agent.id, published.version


async def _grant(harness: RealAgentsHarness, agent_id: str, host: str = "mistral.ai") -> None:
    owner = await harness.context("t1", "session", "owner")
    await harness.service.add_host_grant(
        owner, HostGrantCreate(agent_id=agent_id, host=host, from_run_id="run_1")
    )


async def test_get_frozen_over_the_listener_adds_the_agents_grants(listener: Listener) -> None:
    """M06 amendment point 1: the listed hosts M9 builds the box's routes from are the frozen list
    and then the agent's grants. The stored version and the in-process read are unchanged."""
    h = listener.harness
    agent_id, version = await _published_with_hosts(h, ["api.example.com"])
    await _grant(h, agent_id)
    ctx = await h.context("t1", "session", "owner")
    ref = {"agent_id": agent_id, "version": version}
    answer = await listener.post("get_frozen", {"ref": ref}, behalf=ctx)
    assert answer.status_code == 200, answer.text
    assert answer.json()["frozen"]["allowed_hosts"] == ["api.example.com", "mistral.ai"]
    assert h.stored_definition(h.row_id(agent_id), version)["allowed_hosts"] == ["api.example.com"]
    in_process = await h.service.get_frozen(
        ctx, AgentVersionRef(agent_id=agent_id, version=version)
    )
    assert in_process.allowed_hosts == ("api.example.com",)


async def test_a_revoked_grant_is_gone_at_the_next_read(listener: Listener) -> None:
    h = listener.harness
    agent_id, version = await _published_with_hosts(h, ["api.example.com"])
    await _grant(h, agent_id)
    ctx = await h.context("t1", "session", "owner")
    await h.service.revoke_host_grant(ctx, agent_id, "mistral.ai")
    answer = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=ctx
    )
    assert answer.status_code == 200, answer.text
    assert answer.json()["frozen"]["allowed_hosts"] == ["api.example.com"]


async def test_a_firing_job_reads_the_grants_of_the_agent_its_trigger_pins(
    listener: Listener,
) -> None:
    """Review focus 1: a scheduled run's ``job`` gets the granted host. Were the grants refused to
    a job, the wall would answer no rows and the run would ask again, with nothing in any log."""
    h = listener.harness
    agent_id, version = await _published(h)
    await _grant(h, agent_id)
    firing = await h.m01.pinned_firing_job("t1", ("agent", agent_id, version))
    frozen = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=firing
    )
    assert frozen.status_code == 200, frozen.text
    assert frozen.json()["frozen"]["allowed_hosts"] == ["mistral.ai"]


async def test_a_pinned_child_run_reads_its_childs_grants(listener: Listener) -> None:
    h = listener.harness
    agent_id, version = await _published(h)
    await _grant(h, agent_id)
    run = await h.context("t1", "run")
    h.pin_as_child(run, agent_id)
    frozen = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=run
    )
    assert frozen.status_code == 200, frozen.text
    assert frozen.json()["frozen"]["allowed_hosts"] == ["mistral.ai"]


async def test_get_test_snapshot_over_the_listener_adds_the_agents_grants(
    listener: Listener,
) -> None:
    h = listener.harness
    agent_id, _ = await _published_with_hosts(h, ["api.example.com"])
    await _grant(h, agent_id)
    ctx = await h.context("t1", "session", "owner")
    snapshot = await h.service.freeze_draft_for_test(ctx, agent_id)
    run = await h.test_run_context("t1", agent_id, snapshot)
    for behalf in (run, ctx):
        answer = await listener.post("get_test_snapshot", {"snapshot_id": snapshot}, behalf=behalf)
        assert answer.status_code == 200, answer.text
        assert answer.json()["frozen"]["allowed_hosts"] == ["api.example.com", "mistral.ai"]
    in_process = await h.service.get_test_snapshot(ctx, snapshot)
    assert in_process.allowed_hosts == ("api.example.com",)


async def test_a_stored_grant_for_the_installations_own_name_is_not_listed(
    listener: Listener,
) -> None:
    """A grant row naming a platform name (planted, as one stored before the name was the
    installation's would be) never reaches the box's routes."""
    h = listener.harness
    agent_id, version = await _published_with_hosts(h, ["api.example.com"])
    await _grant(h, agent_id)
    h.su.execute(
        "INSERT INTO m06_agents.host_grants (tenant_id, agent_id, host, granted_by, from_run_id) "
        "SELECT tenant_id, agent_id, 'platform.example.net', granted_by, 'run_2' "
        "FROM m06_agents.host_grants"
    )
    ctx = await h.context("t1", "session", "owner")
    answer = await listener.post(
        "get_frozen", {"ref": {"agent_id": agent_id, "version": version}}, behalf=ctx
    )
    assert answer.status_code == 200, answer.text
    assert answer.json()["frozen"]["allowed_hosts"] == ["api.example.com", "mistral.ai"]
