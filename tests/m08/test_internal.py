# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's internal listener (oaf-api#510): the five section 2 reads, and publish reaching M11.

``/internal/m08/v1/...`` (ADR 0020), mounted by the production ``mount`` on the real internal app,
over the real M8 and M1 on a real database. As in M6's: the declaration is imported, not restated,
and ``test_every_declared_operation_is_mounted`` walks ``declared_operations``.

**The caller table, per operation.** ``get_frozen``, ``get_test_snapshot`` and ``approval_view``
admit ``orchestrator`` alone; ``current_published`` and ``trigger_nodes`` admit ``orchestrator``
and ``triggers``. Each operation is called by every service in its caller set and by one
registered service outside it, both typed out here rather than derived from the declaration under
test, because a check that only tried a foreign identity could not tell a per-operation caller set
from a per-contract one.

**Publish to M11, end to end in one process.** The E2E failure this ticket fixes was two missing
links: the API never told M11 (``app.py`` bound no triggers client for M8), and M11's read back
of the trigger nodes found no M8 listener (404). The last test runs the chain the way the
services do: publish calls ``set_triggers_enabled_for`` through the real ``TriggersClient`` over
the kernel's client; a stand-in for ``oaf-triggers`` reads the version's trigger nodes back from
this listener as the ``triggers`` service under the forwarded publisher's credential, and creates
one trigger per node.
"""

import asyncio
import contextvars
import hashlib
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, RunScope
from oaf_kernel.contracts.m08_workflows import (
    TriggerNodesRequest,
    WorkflowsInternalV1,
    WorkflowVersionRef,
)
from oaf_kernel.contracts.m11_triggers import TriggersInternalV1
from oaf_kernel.db import bind_credential
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.internal.contract import contract_id, declared_operations
from oaf_kernel.internal.http import internal_client
from oaf_kernel.internal.identity import AUTHORIZATION, ON_BEHALF_OF, SOURCE, parse_on_behalf_of
from oaf_kernel.testing.m08_workflows import graph
from pydantic import SecretStr

from oaf_api.app import create_app, served_operation_reads
from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m06_agents.triggers import TriggersClient
from oaf_api.m08_workflows import internal as m08_internal
from oaf_api.m08_workflows.types import WorkflowDraftChange
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

IDENTITY = contract_id(WorkflowsInternalV1)
# The declarations as the kernel's client takes them (a Protocol is not a concrete class to mypy).
M08_CONTRACT: Any = WorkflowsInternalV1
M11_CONTRACT: Any = TriggersInternalV1
BASE = f"/internal/{IDENTITY.module}/v{IDENTITY.major}"

TOKENS = {
    "orchestrator": "probe-orch-service-token-0123456789",
    "triggers": "probe-trig-service-token-0123456789",
    "runner": "probe-runner-service-token-0123456789",
    "api": "probe-api-service-token-0123456789",
}

# The contract's caller table, typed out: who may call each operation, and one registered
# service it does not admit.
CALLERS = {
    "get_frozen": ({"orchestrator"}, "triggers"),
    "get_test_snapshot": ({"orchestrator"}, "triggers"),
    "approval_view": ({"orchestrator"}, "triggers"),
    "current_published": ({"orchestrator", "triggers"}, "runner"),
    "trigger_nodes": ({"orchestrator", "triggers"}, "runner"),
    # OpenAgenticFramework#597: M9's gate, under the assistant's own run.
    "classify_change": ({"orchestrator"}, "triggers"),
}


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _code(response: httpx.Response) -> str:
    body = response.json()
    return str(body.get("error", {}).get("code", body))


class Callee(httpx.AsyncBaseTransport):
    """An ASGI app in a context of its own, as in another process: nothing the caller bound
    leaks into the handler."""

    def __init__(self, app: Any) -> None:
        self.inner = httpx.ASGITransport(app=app, raise_app_exceptions=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        call = self.inner.handle_async_request(request)
        return await asyncio.create_task(call, context=contextvars.Context())


class Listener:
    """The real internal app with M8 mounted by the production ``mount``."""

    def __init__(self, harness: RealWorkflowsHarness) -> None:
        self.harness = harness
        self.app = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=harness.engine,
            context_resolver=m01_context_resolver(harness.m01.http_resolver),
            cache_refresh_for=None,
        )
        service = harness.build()
        m08_internal.mount(self.app.state.internal, workflows=service, snapshots=service)

    async def post(
        self,
        operation: str,
        body: dict[str, Any],
        *,
        service: str = "orchestrator",
        behalf: TenantContext | None = None,
    ) -> httpx.Response:
        headers = {AUTHORIZATION: f"Service {TOKENS[service]}"}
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


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    for service, token in TOKENS.items():
        h.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, _sha256(token)),
        )
    try:
        yield h
    finally:
        await h.close()


@pytest.fixture
def listener(harness: RealWorkflowsHarness) -> Listener:
    return Listener(harness)


def _hooked() -> Any:
    return graph(["trigger.webhook:hook"], [])


async def _published(h: RealWorkflowsHarness, ctx: TenantContext, service: Any = None) -> str:
    """A workflow with a webhook trigger node, published at version 1 through the real M8."""
    wf = (await h.service.create_workflow(ctx, "wf", graph=_hooked())).id
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        await (service or h.service).publish_workflow(ctx, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)
    return wf


def _bodies(wf: str, revision: int) -> dict[str, dict[str, Any]]:
    ref = {"workflow_id": wf, "version": 1}
    return {
        "get_frozen": {"ref": ref},
        "get_test_snapshot": {"snapshot_id": "wsn_nothing"},
        "approval_view": {"workflow_id": wf, "revision": revision},
        "current_published": {"workflow_id": wf},
        "trigger_nodes": {"ref": ref},
        "classify_change": {
            "workflow_id": wf,
            "operation_id": "workflows.remove_node",
            "body": {"workflow_id": wf, "node_id": "hook"},
        },
    }


def test_the_caller_table_here_is_the_declarations() -> None:
    """The table above is typed out; this is where it is held against the kernel, so a contract
    change fails here rather than leaving the tests below checking an old table."""
    declared = {o.name: set(o.spec.callers) for o in declared_operations(WorkflowsInternalV1)}
    assert declared == {name: callers for name, (callers, _) in CALLERS.items()}
    for name, (callers, outsider) in CALLERS.items():
        assert outsider not in callers, name
    assert (IDENTITY.module, IDENTITY.major) == ("m08", 1)


async def test_every_declared_operation_is_mounted(listener: Listener) -> None:
    """The 404 the E2E saw: every declared operation answers something other than not found."""
    for operation in declared_operations(WorkflowsInternalV1):
        response = await listener.post(operation.name, {})
        assert response.status_code != 404, f"{operation.name} is declared and not mounted"


async def test_each_operation_admits_its_callers_and_refuses_the_rest(
    listener: Listener,
) -> None:
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    bodies = _bodies(wf, h.revision(wf))
    for operation, (callers, outsider) in CALLERS.items():
        for service in sorted(callers):
            answer = await listener.post(operation, bodies[operation], service=service, behalf=ana)
            if operation == "get_test_snapshot":
                # Admitted, and answered with the operation's own refusal: the body names no
                # snapshot (``wsn_nothing`` is not a ``wfs_`` id), so none is found.
                assert (answer.status_code, _code(answer)) == (
                    404,
                    "workflow.snapshot_not_found",
                ), answer.text
            elif operation == "classify_change":
                # Admitted as a caller, then refused by its kind: only the assistant's run asks.
                assert (answer.status_code, _code(answer)) == (
                    403,
                    "auth.credential_kind_not_accepted",
                ), answer.text
            else:
                assert answer.status_code == 200, (operation, service, answer.text)
        refused = await listener.post(operation, bodies[operation], service=outsider, behalf=ana)
        assert (operation, refused.status_code, _code(refused)) == (
            operation,
            403,
            "auth.forbidden",
        ), refused.text


async def test_the_reads_answer_the_published_version(listener: Listener) -> None:
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    bodies = _bodies(wf, h.revision(wf))

    live = await listener.post("current_published", bodies["current_published"], behalf=ana)
    assert live.json()["ref"] == {"workflow_id": wf, "version": 1}
    frozen = await listener.post("get_frozen", bodies["get_frozen"], behalf=ana)
    assert frozen.json()["frozen"]["workflow_id"] == wf
    assert [n["id"] for n in frozen.json()["frozen"]["nodes"]] == ["hook"]
    nodes = await listener.post(
        "trigger_nodes", bodies["trigger_nodes"], service="triggers", behalf=ana
    )
    assert [(n["node_id"], n["kind"]) for n in nodes.json()["nodes"]] == [("hook", "webhook")]
    view = await listener.post("approval_view", bodies["approval_view"], behalf=ana)
    assert len(view.json()["view"]["content_hash"]) == 64
    stale = await listener.post(
        "approval_view", {"workflow_id": wf, "revision": h.revision(wf) + 1}, behalf=ana
    )
    assert (stale.status_code, _code(stale)) == (409, "pending_action.changed_since_approval")


async def test_a_stopped_workflow_is_not_published_over_the_listener(listener: Listener) -> None:
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    await h.service.stop_workflow(ana, wf)
    answer = await listener.post(
        "current_published", {"workflow_id": wf}, service="triggers", behalf=ana
    )
    assert (answer.status_code, _code(answer)) == (409, "workflow.not_published")


async def test_the_credential_kinds_are_per_operation(listener: Listener) -> None:
    """A trigger firing is a job (R6): all three declare it. ``get_frozen`` admits a job only
    through its firing's pin (oaf-kernel#218), so a plain job is refused there by the binding
    rule, not by the kind gate."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    job = await h.context("t1", "job")
    bodies = _bodies(wf, h.revision(wf))
    refused = await listener.post("get_frozen", bodies["get_frozen"], behalf=job)
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden")
    for operation in ("current_published", "trigger_nodes"):
        admitted = await listener.post(operation, bodies[operation], service="triggers", behalf=job)
        assert _code(admitted) != "auth.credential_kind_not_accepted", admitted.text


# ------------------------------------------------------- a trigger firing's own job (oaf-api#513)


async def test_a_firing_job_reads_the_workflow_its_trigger_pins(listener: Listener) -> None:
    """The triggered start's two reads, under the firing's bound ``job`` (R6, oaf-kernel#218):
    ``current_published`` of the pinned workflow and ``get_frozen`` of the pinned version. On
    ``main`` before oaf-api#513 the first was ``404 workflow.not_found`` (M1 admits a firing on its
    own trigger only) and the second refused the kind, so every webhook firing answered 503."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    firing = await h.m01.pinned_firing_job("t1", ("workflow", wf, 1))
    live = await listener.post("current_published", {"workflow_id": wf}, behalf=firing)
    assert live.status_code == 200, live.text
    assert live.json()["ref"] == {"workflow_id": wf, "version": 1}
    frozen = await listener.post(
        "get_frozen", {"ref": {"workflow_id": wf, "version": 1}}, behalf=firing
    )
    assert frozen.status_code == 200, frozen.text
    assert frozen.json()["frozen"]["workflow_id"] == wf


async def test_a_firing_job_reads_nothing_its_trigger_does_not_pin(listener: Listener) -> None:
    """A firing of a trigger pinning workflow B reaches none of workflow A, nor another version
    of B; a plain job reaches no frozen version; a firing of another tenant whose trigger names
    this tenant's workflow by id reads what an unknown id reads. Each case beside its admitted
    twin, so none passes merely because every job is refused."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf_a = await _published(h, ana)
    wf_b = await _published(h, ana)
    of_b = await h.m01.pinned_firing_job("t1", ("workflow", wf_b, 1))
    # The admitted twin.
    ok = await listener.post("current_published", {"workflow_id": wf_b}, behalf=of_b)
    assert ok.status_code == 200, ok.text

    other = await listener.post("current_published", {"workflow_id": wf_a}, behalf=of_b)
    assert (other.status_code, _code(other)) == (404, "workflow.not_found"), other.text
    for ref in ({"workflow_id": wf_a, "version": 1}, {"workflow_id": wf_b, "version": 2}):
        refused = await listener.post("get_frozen", {"ref": ref}, behalf=of_b)
        assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), (ref, refused.text)

    # A trigger pinning an agent or the diagnostic definition reads no workflow.
    for pin in (("agent", new_id("agt"), 1), ("diagnostic", "diagnostic", 1)):
        elsewhere = await h.m01.pinned_firing_job("t1", pin)
        for operation, body, expected in (
            ("current_published", {"workflow_id": wf_b}, (404, "workflow.not_found")),
            ("get_frozen", {"ref": {"workflow_id": wf_b, "version": 1}}, (403, "auth.forbidden")),
        ):
            refused = await listener.post(operation, body, behalf=elsewhere)
            assert (refused.status_code, _code(refused)) == expected, (pin, operation)

    plain = await h.m01.pinned_firing_job("t1", None)
    refused = await listener.post(
        "get_frozen", {"ref": {"workflow_id": wf_b, "version": 1}}, behalf=plain
    )
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden")

    stranger = await h.m01.pinned_firing_job("t2", ("workflow", wf_b, 1))
    for operation, body, expected in (
        ("current_published", {"workflow_id": wf_b}, (404, "workflow.not_found")),
        (
            "get_frozen",
            {"ref": {"workflow_id": wf_b, "version": 1}},
            (404, "workflow.version_not_found"),
        ),
    ):
        refused = await listener.post(operation, body, behalf=stranger)
        assert (refused.status_code, _code(refused)) == expected, (operation, refused.text)


async def test_a_lapsed_firing_job_reads_nothing(listener: Listener) -> None:
    """The pin answers for a live binding only: once the firing's credential lapses, the same
    credential reads neither its pinned workflow nor its version."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    firing = await h.m01.pinned_firing_job("t1", ("workflow", wf, 1))
    h.su.execute(
        "UPDATE oaf.credentials SET expires_at = now() - interval '1 second' WHERE hash = %s",
        (firing.credential_hash.get_secret_value(),),
    )
    for operation, body in (
        ("current_published", {"workflow_id": wf}),
        ("get_frozen", {"ref": {"workflow_id": wf, "version": 1}}),
    ):
        refused = await listener.post(operation, body, behalf=firing)
        assert refused.status_code in (401, 403, 404), (operation, refused.text)


# ------------------------------------------------- an alert rule's bound job (glue#372, oaf-api#64)


async def test_an_alert_rule_job_reads_only_its_workflows_live_version(listener: Listener) -> None:
    """M9's start for M13's delivery reads ``current_published`` of the rule's workflow and
    ``get_frozen`` of the version live now, under the rule's bound ``job`` (M08 *Amendments
    (2026-11-20, glue#372)*). Another workflow and another version are ``auth.forbidden``,
    decided before the row; another tenant's rule naming this workflow's id reads nothing. Each
    refusal beside its admitted twin."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf, other = await _published(h, ana), await _published(h, ana)
    job = await h.m01.alert_rule_job("t1", wf)

    live = await listener.post("current_published", {"workflow_id": wf}, behalf=job)
    assert live.status_code == 200, live.text
    assert live.json()["ref"] == {"workflow_id": wf, "version": 1}
    frozen = await listener.post(
        "get_frozen", {"ref": {"workflow_id": wf, "version": 1}}, behalf=job
    )
    assert frozen.status_code == 200, frozen.text
    assert frozen.json()["frozen"]["workflow_id"] == wf

    refused = await listener.post("current_published", {"workflow_id": other}, behalf=job)
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), refused.text
    for ref in ({"workflow_id": other, "version": 1}, {"workflow_id": wf, "version": 2}):
        refused = await listener.post("get_frozen", {"ref": ref}, behalf=job)
        assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), (ref, refused.text)

    stranger = await h.m01.alert_rule_job("t2", wf)
    refused = await listener.post("current_published", {"workflow_id": wf}, behalf=stranger)
    assert (refused.status_code, _code(refused)) == (404, "workflow.not_found"), refused.text
    refused = await listener.post(
        "get_frozen", {"ref": {"workflow_id": wf, "version": 1}}, behalf=stranger
    )
    assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), refused.text


# ------------------------------------------------------- a workflow run reads its own version


def _plant_running(h: RealWorkflowsHarness, run: TenantContext, wf: str, version: int) -> None:
    """The scope M9 records at a workflow run's start: ``version_ref = workflow:<id>:<version>``
    (oaf-orchestrator's ``workflow_children.workflow_scope``) and no children."""
    h.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "child_refs) VALUES (%s, %s, %s, 'usr_planted', %s)",
        (
            to_uuid(run.tenant_id, "ten"),
            to_uuid(run.actor.id, "run"),
            f"workflow:{wf}:{version}",
            [],
        ),
    )


async def _republished(h: RealWorkflowsHarness, ctx: TenantContext, wf: str) -> None:
    """Publish ``wf`` again, as version 2, with one more node."""
    await h.service.stop_workflow(ctx, wf)
    token = CURRENT_OPERATION.set("acquireWorkflowLock")
    try:
        await h.service.acquire_lock(ctx, wf)
    finally:
        CURRENT_OPERATION.reset(token)
    token = CURRENT_OPERATION.set("updateWorkflowDraft")
    try:
        await h.service.update_workflow_draft(
            ctx,
            wf,
            h.revision(wf),
            WorkflowDraftChange(
                graph=graph(["trigger.webhook:hook", "data.code:keep"], [("hook", "keep")])
            ),
        )
    finally:
        CURRENT_OPERATION.reset(token)
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        await h.service.publish_workflow(ctx, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)


async def test_a_workflow_run_reads_the_version_it_is_running(listener: Listener) -> None:
    """M9's worker reads the frozen graph with the run's own credential before it interprets it.
    The scope M9 records names that version in ``version_ref`` and no children; on ``main``
    before this change ``workflow.read``'s ``pinned_child`` looked at ``child_refs`` only, so the
    read was ``404 workflow.version_not_found`` and no workflow run could start."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    run = await h.context("t1", "run")
    _plant_running(h, run, wf, 1)
    own = await listener.post("get_frozen", {"ref": {"workflow_id": wf, "version": 1}}, behalf=run)
    assert own.status_code == 200, own.text
    assert own.json()["frozen"]["workflow_id"] == wf


async def test_a_workflow_run_reads_no_other_version_or_workflow(listener: Listener) -> None:
    """Exactly the version it runs: another version of its own workflow, another workflow of its
    tenant, and (from another tenant) a run whose scope names this workflow read nothing. Each
    beside the admitted twin, so none passes merely because every run is refused."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    await _republished(h, ana, wf)
    other = await _published(h, ana)
    run = await h.context("t1", "run")
    _plant_running(h, run, wf, 2)
    own = await listener.post("get_frozen", {"ref": {"workflow_id": wf, "version": 2}}, behalf=run)
    assert own.status_code == 200, own.text
    for ref in ({"workflow_id": wf, "version": 1}, {"workflow_id": other, "version": 1}):
        refused = await listener.post("get_frozen", {"ref": ref}, behalf=run)
        assert (refused.status_code, _code(refused)) == (404, "workflow.version_not_found"), ref
    # The self-read is get_frozen's only: the live-version read is still ``pinned_child``'s.
    live = await listener.post("current_published", {"workflow_id": wf}, behalf=run)
    assert (live.status_code, _code(live)) == (404, "workflow.not_found"), live.text

    stranger = await h.context("t2", "run")
    _plant_running(h, stranger, wf, 2)
    refused = await listener.post(
        "get_frozen", {"ref": {"workflow_id": wf, "version": 2}}, behalf=stranger
    )
    assert (refused.status_code, _code(refused)) == (404, "workflow.version_not_found")


async def test_another_tenants_workflow_is_not_found_over_the_listener(
    listener: Listener,
) -> None:
    """The tenant is the forwarded credential's, never the request's (ADR 0020 point 4)."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    bo = await h.context("t2", "session", "owner")
    wf = await _published(h, ana)
    bodies = _bodies(wf, h.revision(wf))
    expected = {
        "get_frozen": "workflow.version_not_found",
        "approval_view": "workflow.not_found",
        "current_published": "workflow.not_found",
        "trigger_nodes": "workflow.version_not_found",
    }
    for operation, code in expected.items():
        answer = await listener.post(operation, bodies[operation], behalf=bo)
        assert (operation, answer.status_code, _code(answer)) == (operation, 404, code)
        own = await listener.post(operation, bodies[operation], behalf=ana)
        assert own.status_code == 200, (operation, own.text)


async def test_a_call_with_no_forwarded_credential_is_refused(listener: Listener) -> None:
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    for operation, body in _bodies(wf, h.revision(wf)).items():
        refused = await listener.post(operation, body)
        assert refused.status_code in (400, 401, 403), (operation, refused.text)


# ------------------------------------------------------------------- publish and stop reach M11


class StandInTriggers(httpx.AsyncBaseTransport):
    """``oaf-triggers``' ``set_triggers_enabled_for`` as far as this repository can see it.

    It checks the call came from ``api`` with a fresh idempotency key, then, on a publish, reads
    the version's trigger nodes back from M8's listener as the ``triggers`` service under the
    forwarded publisher's credential (the only credential it has), and keeps one trigger per
    node. On a stop it turns that version's triggers off. Runs in a context of its own, as another
    process would.
    """

    def __init__(self, listener: Listener, contexts: dict[str, TenantContext]) -> None:
        self.contexts = contexts
        self.m08 = internal_client(
            M08_CONTRACT,
            "http://api-internal:9000",
            SecretStr(TOKENS["triggers"]),
            transport=Callee(listener.app),
        )
        self.calls: list[tuple[str, str, int, bool]] = []
        self.triggers: dict[tuple[str, str], dict[str, Any]] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await asyncio.create_task(self._handle(request), context=contextvars.Context())

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/internal/m11/v1/set_triggers_enabled_for"
        assert request.headers[AUTHORIZATION] == f"Service {TOKENS['api']}"
        assert request.headers.get("Idempotency-Key")
        body = json.loads(await request.aread())
        target, enabled = body["target"], body["enabled"]
        hashed, _tenant = parse_on_behalf_of(request.headers[ON_BEHALF_OF])
        ctx = self.contexts[hashed]
        self.calls.append((target["kind"], target["id"], target["version"], enabled))
        ref = WorkflowVersionRef(workflow_id=target["id"], version=target["version"])
        if enabled:
            with bind_credential(ctx):
                nodes = (await self.m08.trigger_nodes(TriggerNodesRequest(ref=ref))).nodes
            for spec in nodes:
                self.triggers[(target["id"], spec.node_id)] = {
                    "kind": spec.kind,
                    "version": target["version"],
                    "enabled": True,
                }
        else:
            for (wf, _), trigger in self.triggers.items():
                if wf == target["id"] and trigger["version"] == target["version"]:
                    trigger["enabled"] = False
        on = sum(1 for (wf, _), t in self.triggers.items() if wf == target["id"] and t["enabled"])
        return httpx.Response(200, json={"on": on})


async def test_publishing_a_webhook_workflow_creates_its_trigger_through_m11(
    listener: Listener,
) -> None:
    """The E2E's two missing links, together: publish tells M11 through the kernel's client, and
    M11's read back of the trigger nodes is answered by this listener. Stop turns the version's
    trigger off."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    m11 = StandInTriggers(listener, {ana.credential_hash.get_secret_value(): ana})
    client = TriggersClient(
        internal_client(
            M11_CONTRACT,
            "http://triggers:9000",
            SecretStr(TOKENS["api"]),
            transport=m11,
        )
    )
    service = h.build(triggers=client)
    try:
        wf = await _published(h, ana, service)
        assert m11.calls == [("workflow", wf, 1, True)]
        assert m11.triggers == {(wf, "hook"): {"kind": "webhook", "version": 1, "enabled": True}}

        await service.stop_workflow(ana, wf)
        assert m11.calls[-1] == ("workflow", wf, 1, False)
        assert m11.triggers[(wf, "hook")]["enabled"] is False
    finally:
        await client.aclose()
        await m11.m08.aclose()


def test_the_api_process_binds_m11_for_workflows(tmp_path: Path) -> None:
    """The other missing link, at the process: ``create_app`` gives M8 the same triggers client
    as M6 when a service token is configured, and none without one (both then log it)."""
    token = tmp_path / "service-token"
    token.write_text(TOKENS["api"])
    offline = SecretStr("postgresql://nobody@127.0.0.1:1/none")
    app: Any = create_app(Settings(database_url=offline, service_token_file=token))
    assert isinstance(app.state.workflows._triggers, TriggersClient)
    assert app.state.workflows._triggers is app.state.agents._triggers
    bare: Any = create_app(Settings(database_url=offline, service_token_file=None))
    assert bare.state.workflows._triggers is None


async def test_the_orchestrator_reads_a_test_runs_snapshot_internally(listener: Listener) -> None:
    """oaf-api#60: ``get_test_snapshot`` over the listener, as oaf-orchestrator builds a test run.
    Under the test run's own ``run`` credential it answers the snapshot that run's recorded scope
    names, and another snapshot of the same workflow as one that does not exist; a person who may
    read the workflow reads it too, and another tenant's person does not."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = (await h.service.create_workflow(ana, "wf", graph=_hooked())).id
    mine = await h.service.freeze_draft_for_test(ana, wf)
    other = await h.service.freeze_draft_for_test(ana, wf)
    run = await h.test_run_context("t1", wf, mine)
    answer = await listener.post("get_test_snapshot", {"snapshot_id": mine}, behalf=run)
    assert answer.status_code == 200, answer.text
    frozen = answer.json()["frozen"]
    assert frozen["test_snapshot_id"] == mine and frozen["version"] is None
    assert frozen["workflow_id"] == wf and [n["id"] for n in frozen["nodes"]] == ["hook"]
    refused = await listener.post("get_test_snapshot", {"snapshot_id": other}, behalf=run)
    assert (refused.status_code, _code(refused)) == (404, "workflow.snapshot_not_found")
    person = await listener.post("get_test_snapshot", {"snapshot_id": other}, behalf=ana)
    assert person.status_code == 200, person.text
    stranger = await h.context("t2", "session", "builder")
    hidden = await listener.post("get_test_snapshot", {"snapshot_id": mine}, behalf=stranger)
    assert (hidden.status_code, _code(hidden)) == (404, "workflow.snapshot_not_found")


async def _assistant_run(
    h: RealWorkflowsHarness, user: TenantContext, operations: set[str]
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
    await h.m01.record_run_scope(user, run_id, scope)
    return (await h.m01.claim_run("t1", run_id)).ctx


async def test_approval_view_refuses_the_assistants_run_over_the_listener(
    listener: Listener,
) -> None:
    """oaf-api#525, fail closed: M1 admits the assistant run's ``approval_view`` read only as the
    one ``createPendingAction`` names, bound to the target an ``assistant_change`` confirms. A
    request that carries neither the operation nor the confirmed target (a caller on an earlier
    kernel, oaf-kernel#228) is refused even its own user's draft: the ``workflow_id`` it names is no
    evidence of what is confirmed. The user's own session, the control, reads the same view."""
    h = listener.harness
    h.m01.registry.declare_operation_reads(served_operation_reads())
    ana = await h.context("t1", "session", "builder")
    mine = (await h.service.create_workflow(ana, "mine", graph=_hooked())).id
    run = await _assistant_run(h, ana, {"createPendingAction", "getWorkflow"})
    body = {"workflow_id": mine, "revision": h.revision(mine)}

    refused = await listener.post("approval_view", body, behalf=run)
    assert (refused.status_code, _code(refused)) == (404, "workflow.not_found"), refused.text
    control = await listener.post("approval_view", body, behalf=ana)
    assert control.status_code == 200, control.text


async def test_approval_view_admits_the_assistants_run_on_its_confirmed_target_only(
    listener: Listener,
) -> None:
    """oaf-api#533 (oaf-kernel#228): M9 sends the operation it serves and the target the
    ``assistant_change`` confirms, and the handler sets both for M1 around the read. The run is
    admitted its user's draft only with both, only for ``createPendingAction``, and only on the
    target confirmed: another workflow its user can see, a confirmation of an agent, the wrong
    operation, or a missing half are each refused. The user's session is decided as before."""
    h = listener.harness
    h.m01.registry.declare_operation_reads(served_operation_reads())
    ana = await h.context("t1", "session", "builder")
    mine = (await h.service.create_workflow(ana, "mine", graph=_hooked())).id
    other = (await h.service.create_workflow(ana, "other", graph=_hooked())).id
    run = await _assistant_run(h, ana, {"createPendingAction", "getWorkflow"})

    def body(workflow: str, **extra: Any) -> dict[str, Any]:
        return {"workflow_id": workflow, "revision": h.revision(workflow), **extra}

    confirmed = {"kind": "workflow", "id": mine}
    full = {"operation_id": "createPendingAction", "confirmed_target": confirmed}
    admitted = await listener.post("approval_view", body(mine, **full), behalf=run)
    assert admitted.status_code == 200, admitted.text
    control = await listener.post("approval_view", body(mine), behalf=ana)
    assert admitted.json()["view"] == control.json()["view"]

    # The confirmed target is the draft named, or nothing: naming another workflow the user can
    # see is refused before any read, and so is a confirmation of an agent.
    elsewhere = await listener.post("approval_view", body(other, **full), behalf=run)
    assert (elsewhere.status_code, _code(elsewhere)) == (403, "auth.forbidden"), elsewhere.text
    agent = {
        "operation_id": "createPendingAction",
        "confirmed_target": {"kind": "agent", "id": mine},
    }
    wrong_kind = await listener.post("approval_view", body(mine, **agent), behalf=run)
    assert (wrong_kind.status_code, _code(wrong_kind)) == (403, "auth.forbidden")
    # Confirming the other workflow reads that one, and its own view.
    other_full = {
        "operation_id": "createPendingAction",
        "confirmed_target": {"kind": "workflow", "id": other},
    }
    crossed = await listener.post("approval_view", body(other, **other_full), behalf=run)
    assert crossed.status_code == 200, crossed.text
    assert crossed.json()["view"] != admitted.json()["view"]

    # Each half alone leaves M1 nothing to admit a run on.
    no_target = await listener.post(
        "approval_view", body(mine, operation_id="createPendingAction"), behalf=run
    )
    assert (no_target.status_code, _code(no_target)) == (404, "workflow.not_found")
    no_operation = await listener.post(
        "approval_view", body(mine, confirmed_target=confirmed), behalf=run
    )
    assert (no_operation.status_code, _code(no_operation)) == (404, "workflow.not_found")
    # An operation that names no confirmed_target binding (``getWorkflow`` is ``run_workflows``).
    wrong_operation = await listener.post(
        "approval_view",
        body(mine, operation_id="getWorkflow", confirmed_target=confirmed),
        behalf=run,
    )
    assert (wrong_operation.status_code, _code(wrong_operation)) == (404, "workflow.not_found")
    # An operation the run does not hold admits none of its reads.
    narrow = await _assistant_run(h, ana, {"getWorkflow"})
    not_held = await listener.post("approval_view", body(mine, **full), behalf=narrow)
    assert (not_held.status_code, _code(not_held)) == (404, "workflow.not_found")
    # A person's session sending the same fields is unchanged.
    person = await listener.post("approval_view", body(mine, **full), behalf=ana)
    assert person.status_code == 200, person.text


async def test_a_publish_follow_reads_the_live_version_as_the_publish(listener: Listener) -> None:
    """OpenAgenticFramework#562 (M08 amendment 2026-11-27): M11 arms a just-published workflow's
    triggers under the publisher's forwarded credential, from ``oaf-triggers``. For the
    assistant's run the read is admitted only when M11 names the publish it serves, and is then
    decided as ``workflow.publish`` on that workflow, live version only. Without it the run is
    refused, which left every workflow the assistant published with no trigger."""
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    run = await _assistant_run(h, ana, {"publishWorkflow", "getWorkflow"})
    follow = {"operation_id": "publishWorkflow"}
    live = {"workflow_id": wf, "version": 1}

    admitted = await listener.post(
        "current_published", {"workflow_id": wf, **follow}, service="triggers", behalf=run
    )
    assert admitted.status_code == 200, admitted.text
    assert admitted.json()["ref"] == live
    nodes = await listener.post(
        "trigger_nodes", {"ref": live, **follow}, service="triggers", behalf=run
    )
    assert nodes.status_code == 200, nodes.text
    assert [(n["node_id"], n["kind"]) for n in nodes.json()["nodes"]] == [("hook", "webhook")]

    # The start and stop of its triggers (OpenAgenticFramework#657), each decided as itself: this
    # run holds neither, another holds one of them.
    for operation in ("startWorkflowTriggers", "stopWorkflowTriggers"):
        named = {"workflow_id": wf, "operation_id": operation}
        held = await _assistant_run(h, ana, {operation})
        for behalf, status in ((run, 404), (held, 200)):
            answer = await listener.post(
                "current_published", named, service="triggers", behalf=behalf
            )
            assert answer.status_code == status, (operation, answer.text)
    started = await _assistant_run(h, ana, {"startWorkflowTriggers"})
    named_nodes = await listener.post(
        "trigger_nodes",
        {"ref": live, "operation_id": "startWorkflowTriggers"},
        service="triggers",
        behalf=started,
    )
    assert named_nodes.status_code == 200, named_nodes.text

    # The same reads with no operation: refused, as before this amendment.
    bare = await listener.post(
        "current_published", {"workflow_id": wf}, service="triggers", behalf=run
    )
    assert (bare.status_code, _code(bare)) == (404, "workflow.not_found"), bare.text
    bare_nodes = await listener.post("trigger_nodes", {"ref": live}, service="triggers", behalf=run)
    assert (bare_nodes.status_code, _code(bare_nodes)) == (404, "workflow.version_not_found")
    # A person's session is decided as before, with or without the field.
    person = await listener.post(
        "current_published", {"workflow_id": wf, **follow}, service="triggers", behalf=ana
    )
    assert person.json()["ref"] == live


async def test_a_follow_read_refused_without_the_publish_or_off_the_live_version(
    listener: Listener,
) -> None:
    h = listener.harness
    ana = await h.context("t1", "session", "builder")
    wf = await _published(h, ana)
    run = await _assistant_run(h, ana, {"publishWorkflow", "getWorkflow"})
    follow = {"operation_id": "publishWorkflow"}

    async def code(op: str, body: dict[str, Any], behalf: TenantContext) -> tuple[int, str]:
        answer = await listener.post(op, body, service="triggers", behalf=behalf)
        return answer.status_code, _code(answer) if answer.status_code != 200 else ""

    # Another operation decides nothing here, even one the run holds.
    assert await code(
        "current_published", {"workflow_id": wf, "operation_id": "getWorkflow"}, run
    ) == (403, "auth.forbidden")
    # A run that does not hold the publish is admitted nothing by naming it.
    narrow = await _assistant_run(h, ana, {"getWorkflow"})
    assert await code("current_published", {"workflow_id": wf, **follow}, narrow) == (
        404,
        "workflow.not_found",
    )
    # A workflow its user may not publish: Bo's, which Ana cannot see.
    bo = await h.context("t1", "session", "builder")
    hers = await _published(h, bo)
    assert await code("current_published", {"workflow_id": hers, **follow}, run) == (
        404,
        "workflow.not_found",
    )
    # The publish decides, not the read: Cy, a viewer Bo shared his workflow with, reads it in her
    # own session, and her assistant's run is refused it under the publish.
    cy = await h.context("t1", "session", "viewer")
    h.share(bo, hers, cy)
    assert await code("current_published", {"workflow_id": hers}, cy) == (200, "")
    cy_run = await _assistant_run(h, cy, {"publishWorkflow", "getWorkflow"})
    assert await code("current_published", {"workflow_id": hers, **follow}, cy_run) == (
        404,
        "workflow.not_found",
    )
    # Only the live version: after a stop and a second publish, version 1 -- which Ana may still
    # read -- reads nothing under the publish, and version 2 does.
    await h.service.stop_workflow(ana, wf)
    token = CURRENT_OPERATION.set("publishWorkflow")
    try:
        await h.service.publish_workflow(ana, wf, h.revision(wf))
    finally:
        CURRENT_OPERATION.reset(token)
    assert await code(
        "trigger_nodes", {"ref": {"workflow_id": wf, "version": 1}, **follow}, run
    ) == (404, "workflow.version_not_found")
    assert await code("trigger_nodes", {"ref": {"workflow_id": wf, "version": 1}}, ana) == (200, "")
    # The control: the same run, the publish, its own user's live version.
    assert await code(
        "trigger_nodes", {"ref": {"workflow_id": wf, "version": 2}, **follow}, run
    ) == (200, "")
