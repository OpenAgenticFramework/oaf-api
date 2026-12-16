# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's test routes (contract M06 section 3 *Tests*; oaf-api#51): ``listAgentTests``,
``createAgentTest``, ``createAgentTestFromRun``, ``updateAgentTest``, ``deleteAgentTest``,
``runAgentTests``, ``listAgentTestResults`` and ``startAgentTestRun``.

Each acts in the tenant the credential names; ``{agent_id}`` and ``{test_id}`` name objects inside
it. ``addAgentExampleFromRun`` waits for the draft's examples field (the rest of oaf-api#47), so it
is not in the public document yet.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m06_agents.tests import PostgresAgentTests
from oaf_api.m06_agents.types import (
    AgentTest,
    AgentTestPage,
    AgentTestResultPage,
    CreateAgentTestFromRunRequest,
    CreateAgentTestRequest,
    RunAgentTestsRequest,
    StartAgentTestRunRequest,
    StartAgentTestRunResponse,
    TestRun,
    UpdateAgentTestRequest,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["agent_tests_router", "install_agent_tests"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
AgentIdPath = Annotated[str, Field(max_length=80)]
TestIdPath = Annotated[str, Field(max_length=80)]


def agent_tests_router(tests: PostgresAgentTests) -> APIRouter:
    router = APIRouter(tags=["agents"])

    @router.get(
        "/agents/{agent_id}/tests", operation_id="listAgentTests", response_model=AgentTestPage
    )
    async def list_agent_tests(ctx: Ctx, agent_id: AgentIdPath, params: Params) -> AgentTestPage:
        page = await tests.list_tests(ctx, agent_id, params)
        return AgentTestPage(items=page.items, next_cursor=page.next_cursor)

    @router.post(
        "/agents/{agent_id}/tests",
        operation_id="createAgentTest",
        status_code=201,
        response_model=AgentTest,
    )
    async def create_agent_test(
        ctx: Ctx, agent_id: AgentIdPath, body: CreateAgentTestRequest
    ) -> AgentTest:
        """A draft write: the agent's lock is the caller's."""
        return await tests.create_test(ctx, agent_id, body)

    @router.post(
        "/agents/{agent_id}/tests/from-run",
        operation_id="createAgentTestFromRun",
        status_code=201,
        response_model=AgentTest,
    )
    async def create_agent_test_from_run(
        ctx: Ctx, agent_id: AgentIdPath, body: CreateAgentTestFromRunRequest
    ) -> AgentTest:
        """``agent.run_data_not_kept`` for a run that kept only its summary."""
        return await tests.create_test_from_run(ctx, agent_id, body)

    @router.post(
        "/agents/{agent_id}/tests/run", operation_id="runAgentTests", response_model=TestRun
    )
    async def run_agent_tests(
        ctx: Ctx, agent_id: AgentIdPath, body: RunAgentTestsRequest
    ) -> TestRun:
        """One test snapshot, one test run per test, through M9."""
        return await tests.run_tests(ctx, agent_id, body)

    @router.get(
        "/agents/{agent_id}/tests/results",
        operation_id="listAgentTestResults",
        response_model=AgentTestResultPage,
    )
    async def list_agent_test_results(
        ctx: Ctx,
        agent_id: AgentIdPath,
        params: Params,
        snapshot_id: Annotated[str | None, Query(min_length=1, max_length=80)] = None,
    ) -> AgentTestResultPage:
        """The agent's test outcomes, newest first; ``snapshot_id`` keeps one test snapshot's
        (a ``runAgentTests`` answer's, or a migration candidate's: oaf-ui#138)."""
        page = await tests.list_results(ctx, agent_id, params, snapshot_id=snapshot_id)
        return AgentTestResultPage(items=page.items, next_cursor=page.next_cursor)

    @router.patch(
        "/agents/{agent_id}/tests/{test_id}",
        operation_id="updateAgentTest",
        response_model=AgentTest,
    )
    async def update_agent_test(
        ctx: Ctx, agent_id: AgentIdPath, test_id: TestIdPath, body: UpdateAgentTestRequest
    ) -> AgentTest:
        return await tests.update_test(ctx, agent_id, test_id, body)

    @router.delete(
        "/agents/{agent_id}/tests/{test_id}",
        operation_id="deleteAgentTest",
        status_code=204,
        response_class=Response,
    )
    async def delete_agent_test(ctx: Ctx, agent_id: AgentIdPath, test_id: TestIdPath) -> Response:
        await tests.delete_test(ctx, agent_id, test_id)
        return Response(status_code=204)

    @router.post(
        "/agents/{agent_id}/test-runs",
        operation_id="startAgentTestRun",
        response_model=StartAgentTestRunResponse,
    )
    async def start_agent_test_run(
        ctx: Ctx, agent_id: AgentIdPath, body: StartAgentTestRunRequest
    ) -> StartAgentTestRunResponse:
        """A test run on a snapshot of the draft frozen now."""
        return StartAgentTestRunResponse(run_id=await tests.start_test_run(ctx, agent_id, body))

    return router


def install_agent_tests(gateway: ApiGateway, tests: PostgresAgentTests) -> None:
    gateway.mount("m06_agents", agent_tests_router(tests))
