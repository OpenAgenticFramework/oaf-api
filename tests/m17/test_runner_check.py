# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Step 6's call to M10 on the wire: ``RunnerCheckOverM10`` over the real internal client.

``oaf-runner`` serves ``runner_check`` at ``/internal/m10/v1/runner_check`` with no credential and
caller ``api`` only (oaf-runner#50). These tests hold this repository's copy of that declaration to
the request the runner accepts -- path, method, the service token, **no** forwarded credential, an
empty body -- and hold every way the call can fail to one answer: 503 ``platform.unavailable``,
never a report, so a check that was not made can never read as a pass or record step 6.

No database: the client is the kernel's, over an ``httpx.MockTransport`` standing in for the
runner's listener.
"""

import json
import logging

import httpx
import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import RunnerCheck, RunnerProblem
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import internal_client
from oaf_kernel.internal.contract import declared_operations, operation_path
from oaf_kernel.runner_problems import RUNNER_PROBLEM_CODES
from pydantic import SecretStr

from oaf_api.m17_setup.runner_check import (
    NoRunnerCheck,
    RunnerCheckOverM10,
    RunnerHealthInternalV1,
    report_of,
)

TOKEN = SecretStr("planted-service-token-1")
BASE = "http://runner:9000"


def _checks(handler: httpx.MockTransport) -> RunnerCheckOverM10:
    client = internal_client(RunnerHealthInternalV1, BASE, TOKEN, transport=handler)
    return RunnerCheckOverM10(client)


def _answer(check: RunnerCheck) -> httpx.Response:
    return httpx.Response(200, json=check.model_dump(mode="json"))


def test_the_declaration_is_the_runners_three_operations_at_its_paths() -> None:
    """The paths the runner mounts, computed the way the kernel computes them on both sides."""
    ops = {op.name: op for op in declared_operations(RunnerHealthInternalV1)}
    assert sorted(ops) == ["capacity", "runner_check", "running_images"]
    assert {name: operation_path("m10", 1, name) for name in ops} == {
        "capacity": "/internal/m10/v1/capacity",
        "runner_check": "/internal/m10/v1/runner_check",
        "running_images": "/internal/m10/v1/running_images",
    }
    for op in ops.values():
        spec = (op.spec.callers, op.spec.kinds, op.spec.mutating)
        assert spec == (frozenset({"api"}), None, False)


async def test_the_call_carries_the_service_token_and_no_credential() -> None:
    """A no-tenant operation: the runner refuses a forwarded credential rather than ignoring it,
    so even with an operator's context bound the call must carry none."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _answer(RunnerCheck.of([]))

    operator = TenantContext(
        tenant_id="ten_" + "0" * 32,
        actor=Actor(kind="user", id="usr_" + "1" * 32),
        credential="session",
        credential_hash=SecretStr("planted-credential-hash"),
        source="ui",
        request_id="req-1",
    )
    with bind_credential(operator):
        report = await _checks(httpx.MockTransport(handler)).run()
    assert (report.ok, report.problems) == (True, [])
    [request] = seen
    assert (request.method, request.url.path) == ("POST", "/internal/m10/v1/runner_check")
    assert request.headers["authorization"] == f"Service {TOKEN.get_secret_value()}"
    assert "oaf-on-behalf-of" not in request.headers
    assert json.loads(request.content) == {}
    # The runner is told when to stop: the same bound the client waits for.
    assert float(request.headers["oaf-deadline"]) > 0


async def test_every_problem_is_served_as_its_key_in_the_runners_order() -> None:
    """All ten codes, reversed so an implementation that sorted them would fail, each served as
    ``runner.problem.<code>`` and never as the resolved text M10 sent."""
    codes = list(reversed(RUNNER_PROBLEM_CODES))
    check = RunnerCheck.of([RunnerProblem.of(code, "es") for code in codes])
    report = await _checks(httpx.MockTransport(lambda r: _answer(check))).run()
    assert report.ok is False
    assert [(p.code, p.message_key) for p in report.problems] == [
        (code, f"runner.problem.{code}") for code in codes
    ]
    assert report == report_of(check)


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(500, json={"error": {"code": "platform.internal"}}),
        # The runner mounts the route only with a local backend: no route is no check.
        httpx.Response(404),
        httpx.Response(401, json={"error": {"code": "auth.unauthenticated"}}),
        httpx.Response(504, json={"error": {"code": "platform.deadline_exceeded"}}),
        # An answer that is not a valid ``RunnerCheck``: ok with a problem, an unknown code.
        httpx.Response(200, json={"ok": True, "problems": [{"code": "docker_unreachable"}]}),
        httpx.Response(200, json={"ok": False, "problems": [{"code": "x", "message": "x"}]}),
        httpx.Response(200, content=b"not json"),
    ],
    ids=["500", "404", "401", "504", "ok-with-problem", "unknown-code", "not-json"],
)
async def test_a_check_that_could_not_be_made_is_unavailable_never_a_report(
    answer: httpx.Response, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR)
    with pytest.raises(ApiError) as raised:
        await _checks(httpx.MockTransport(lambda r: answer)).run()
    assert (raised.value.code, raised.value.status) == ("platform.unavailable", 503)
    # Nothing chained: the failed call's request, token header included, cannot ride along.
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert TOKEN.get_secret_value() not in caplog.text


async def test_an_unreachable_runner_is_unavailable() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    with pytest.raises(ApiError) as raised:
        await _checks(httpx.MockTransport(refuse)).run()
    assert (raised.value.code, raised.value.status) == ("platform.unavailable", 503)


async def test_no_service_token_is_unavailable() -> None:
    with pytest.raises(ApiError) as raised:
        await NoRunnerCheck().run()
    assert (raised.value.code, raised.value.status) == ("platform.unavailable", 503)
