# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's reads of M9 carry the operation being served (oaf-kernel#241).

``CURRENT_OPERATION`` is set by the gateway in this process and does not cross into
oaf-orchestrator, which admits the assistant's run on ``get_step_items`` only while
``previewExpression`` is served. So the request names it, and names none when nothing is served.
"""

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import serving_operation
from oaf_kernel.contracts.m09_orchestrator import GetStepItemsRequest, GetStepItemsResponse
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_api.app import _OrchestratorRunData


def _run_ctx() -> TenantContext:
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="run", id=new_id("run")),
        credential="run",
        credential_hash=SecretStr("0" * 64),
        source="system",
        request_id=new_id("req"),
    )


class _Client:
    def __init__(self) -> None:
        self.requests: list[GetStepItemsRequest] = []

    async def get_step_items(self, request: GetStepItemsRequest) -> GetStepItemsResponse:
        self.requests.append(request)
        return GetStepItemsResponse(items=[{"n": 1}])


async def test_get_step_items_names_the_operation_being_served() -> None:
    client = _Client()
    runs = _OrchestratorRunData(client)
    ctx = _run_ctx()
    with serving_operation("previewExpression"):
        assert await runs.get_step_items(ctx, "run_x", "hook", 0) == [{"n": 1}]
    await runs.get_step_items(ctx, "run_x", "hook", None)
    assert [r.operation_id for r in client.requests] == ["previewExpression", None]
