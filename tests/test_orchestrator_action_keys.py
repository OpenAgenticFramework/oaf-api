# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8 and M6's two mutating calls into M9 go out with an idempotency key (OpenAgenticFramework#76).

``consume_approved_action`` and ``cancel_runs_of`` are ``mutating=True`` in M9's contract, and the
kernel's internal client refuses a mutating call with no key bound. The adapter bound none, so on a
live install every approved assistant test run and publish answered 500 at the moment the approval
was used (``TypeError: consume_approved_action is mutating``), measured on glue 89c42bb. These tests
drive the adapter with the kernel's **real** internal client over a mock transport, so the refusal
under test is the production one, not a copy of it.
"""

from typing import Any

import httpx
import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall, ListPendingActionsRequest
from oaf_kernel.internal.idempotency import bound_idempotency_key
from pydantic import SecretStr

from oaf_api.app import OrchestratorAssistantRuns, _OrchestratorActions

pytestmark = pytest.mark.anyio


def _ctx(request_id: str = "req-1") -> TenantContext:
    return TenantContext(
        tenant_id="00000000-0000-0000-0000-000000000001",
        actor=Actor(kind="run", id="run_0190c0de000070008000000000000001"),
        credential="run",
        credential_hash=SecretStr("not-a-real-hash"),
        source="assistant",
        request_id=request_id,
    )


CALL = ConfirmedCall(
    operation_id="startAgentTestRun", target_kind="agent", target_id="agt_1", revision=4
)


class _Recorder:
    """A client that records the key bound when each call is made, and answers like M9."""

    def __init__(self) -> None:
        self.keys: list[str | None] = []

    async def consume_approved_action(self, request: Any) -> Any:
        self.keys.append(bound_idempotency_key())
        return None

    async def cancel_runs_of(self, request: Any) -> Any:
        self.keys.append(bound_idempotency_key())

        class _Done:
            count = 2

        return _Done()


async def test_consuming_an_approval_binds_a_key_per_request() -> None:
    client = _Recorder()
    actions = _OrchestratorActions(client)
    await actions.consume_approved_action(_ctx("req-1"), "pact_1", CALL, "h" * 64)
    await actions.consume_approved_action(_ctx("req-1"), "pact_1", CALL, "h" * 64)
    await actions.consume_approved_action(_ctx("req-2"), "pact_1", CALL, "h" * 64)
    assert None not in client.keys, client.keys
    # A retry of one request is the same call; another request is a new one for M9 to decide.
    assert client.keys[0] == client.keys[1]
    assert client.keys[2] != client.keys[0]


async def test_cancelling_runs_binds_a_key() -> None:
    client = _Recorder()
    assert await _OrchestratorActions(client).cancel_runs_of(_ctx(), "agent", "agt_1") == 2
    assert client.keys and client.keys[0] is not None


async def test_the_real_internal_client_accepts_the_consume() -> None:
    """**The production refusal.** The kernel's own client for M9, over a mock transport: with no
    key bound it raises ``TypeError`` before sending, which is the 500 measured live."""
    from oaf_kernel.contracts.m09_orchestrator import OrchestratorInternalV1
    from oaf_kernel.internal.http import internal_client

    sent: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={})

    contract: Any = OrchestratorInternalV1
    client: Any = internal_client(
        contract, "http://orchestrator", SecretStr("t"), transport=httpx.MockTransport(handle)
    )
    try:
        await _OrchestratorActions(client).consume_approved_action(_ctx(), "pact_1", CALL, "h" * 64)
    finally:
        await client.aclose()
    assert len(sent) == 1
    # The key travels as the header the callee deduplicates on.
    assert any(h.lower() == "idempotency-key" for h in sent[0].headers), dict(sent[0].headers)


async def test_the_waiting_runs_are_read_page_by_page() -> None:
    """``OrchestratorAssistantRuns.waiting_on_a_person`` follows M9's cursor and leaves out an
    action of no run."""

    class _Action:
        def __init__(self, run_id: str | None) -> None:
            self.run_id = run_id

    class _Page:
        def __init__(self, items: list[_Action], next_cursor: str | None) -> None:
            self.items, self.next_cursor = items, next_cursor

    asked: list[ListPendingActionsRequest] = []

    class _Client:
        async def list_pending_actions(self, request: ListPendingActionsRequest) -> _Page:
            asked.append(request)
            if request.cursor is None:
                return _Page([_Action("run_a"), _Action(None)], "next")
            return _Page([_Action("run_b")], None)

    found = await OrchestratorAssistantRuns(_Client()).waiting_on_a_person(_ctx())
    assert found == {"run_a", "run_b"}
    assert [(r.filters.status, r.cursor) for r in asked] == [("open", None), ("open", "next")]
