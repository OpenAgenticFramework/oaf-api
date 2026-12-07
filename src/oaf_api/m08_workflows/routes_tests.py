# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's test routes (contract M08 section 3 *Pinned samples, tests and test runs*; oaf-api#60):
``listWorkflowTests``, ``createWorkflowTest``, ``updateWorkflowTest``, ``deleteWorkflowTest``,
``runWorkflowTests``, ``listWorkflowTestResults``, ``startWorkflowTestRun`` and
``createWorkflowTestFromSample`` (oaf-api#520). Paths, methods and operationIds are that table's.

Each acts in the tenant the credential names; ``{workflow_id}``, ``{test_id}`` and
``{sample_id}`` name objects inside it.
"""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, Query, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m08_workflows.tests_runner import PostgresWorkflowTests
from oaf_api.m08_workflows.types import (
    StartWorkflowTestRunRequest,
    WorkflowTest,
    WorkflowTestCreate,
    WorkflowTestFromSample,
    WorkflowTestPage,
    WorkflowTestResultPage,
    WorkflowTestRunStarted,
    WorkflowTestsStarted,
    WorkflowTestUpdate,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_workflow_tests", "workflow_tests_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
WorkflowIdPath = Annotated[str, Field(max_length=80)]
TestIdPath = Annotated[str, Field(max_length=80)]
SampleIdPath = Annotated[str, Field(max_length=80)]


def workflow_tests_router(tests: PostgresWorkflowTests) -> APIRouter:
    router = APIRouter(tags=["workflows"])

    @router.get(
        "/workflows/{workflow_id}/tests",
        operation_id="listWorkflowTests",
        response_model=WorkflowTestPage,
    )
    async def list_workflow_tests(
        ctx: Ctx, workflow_id: WorkflowIdPath, params: Params
    ) -> WorkflowTestPage:
        return await tests.list_tests(ctx, workflow_id, params)

    @router.post(
        "/workflows/{workflow_id}/tests",
        operation_id="createWorkflowTest",
        status_code=201,
        response_model=WorkflowTest,
    )
    async def create_workflow_test(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: WorkflowTestCreate
    ) -> WorkflowTest:
        """A draft write: the workflow's lock is the caller's, and the draft revision moves."""
        return await tests.create_test(ctx, workflow_id, body)

    @router.post(
        "/workflows/{workflow_id}/samples/{sample_id}/to-test",
        operation_id="createWorkflowTestFromSample",
        status_code=201,
        response_model=WorkflowTest,
    )
    async def create_workflow_test_from_sample(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        sample_id: SampleIdPath,
        body: Annotated[WorkflowTestFromSample | None, Body()] = None,
    ) -> WorkflowTest:
        """A pinned sample made a test in one call: its source run's input is the input and its
        items exact-fields assertions on its node. A draft write, as ``createWorkflowTest``."""
        return await tests.create_test_from_sample(ctx, workflow_id, sample_id, body)

    @router.post(
        "/workflows/{workflow_id}/tests/run",
        operation_id="runWorkflowTests",
        status_code=202,
        response_model=WorkflowTestsStarted,
    )
    async def run_workflow_tests(ctx: Ctx, workflow_id: WorkflowIdPath) -> WorkflowTestsStarted:
        """One test snapshot, one test run per test, through M9. Each outcome is recorded when
        its run ends."""
        return await tests.run_tests(ctx, workflow_id)

    @router.get(
        "/workflows/{workflow_id}/tests/results",
        operation_id="listWorkflowTestResults",
        response_model=WorkflowTestResultPage,
    )
    async def list_workflow_test_results(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        params: Params,
        test_id: Annotated[str | None, Query(max_length=80)] = None,
    ) -> WorkflowTestResultPage:
        """Recorded outcomes, newest first."""
        return await tests.list_results(ctx, workflow_id, test_id, params)

    @router.patch(
        "/workflows/{workflow_id}/tests/{test_id}",
        operation_id="updateWorkflowTest",
        response_model=WorkflowTest,
    )
    async def update_workflow_test(
        ctx: Ctx, workflow_id: WorkflowIdPath, test_id: TestIdPath, body: WorkflowTestUpdate
    ) -> WorkflowTest:
        return await tests.update_test(ctx, workflow_id, test_id, body)

    @router.delete(
        "/workflows/{workflow_id}/tests/{test_id}",
        operation_id="deleteWorkflowTest",
        status_code=204,
        response_class=Response,
    )
    async def delete_workflow_test(
        ctx: Ctx, workflow_id: WorkflowIdPath, test_id: TestIdPath
    ) -> Response:
        await tests.delete_test(ctx, workflow_id, test_id)
        return Response(status_code=204)

    @router.post(
        "/workflows/{workflow_id}/test-runs",
        operation_id="startWorkflowTestRun",
        status_code=202,
        response_model=WorkflowTestRunStarted,
    )
    async def start_workflow_test_run(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: StartWorkflowTestRunRequest
    ) -> WorkflowTestRunStarted:
        """One test run on a snapshot of the draft frozen now; from the meta assistant only with
        an approved action, used once and only for the input that action approved."""
        return await tests.start_test_run(ctx, workflow_id, body)

    return router


def install_workflow_tests(gateway: ApiGateway, tests: PostgresWorkflowTests) -> None:
    gateway.mount("m08_workflows", workflow_tests_router(tests))
