# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A connection form is approved only when the connection exists (OpenAgenticFramework#667; M09
*Amendments (2026-11-28, OpenAgenticFramework#667)* item 2). The real gateway over a stub
``oaf-orchestrator``; M05 and M15 are fakes that record what they were asked. Their own halves are
in ``tests/m05/test_connections.py`` and ``tests/m15/test_assistant.py``."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from oaf_kernel.contracts.m09_orchestrator import PendingAction
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m12_gateway import FakeRateLimiter
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m12_outside_doors.rate_limit import AddressRateLimiter
from oaf_api.settings import Settings
from tests.m12.harness import RecordedOrigins

RUN = new_id("run")
ACTION = new_id("pact")
USER = new_id("usr")


def _form(**changes: Any) -> dict[str, Any]:
    return {
        "id": ACTION,
        "kind": "form",
        "status": "open",
        "created_by_run": RUN,
        "form_schema": {"type": "object", "x-oaf-connection-kind": "gmail"},
        **changes,
    }


async def _streamed(body: bytes) -> AsyncIterator[bytes]:
    """A body that arrives as a stream, as a real upstream's does."""
    yield body


class Orchestrator:
    """The stub upstream: the action on a read, 200 on an answer; every request recorded."""

    def __init__(self) -> None:
        self.action: Any = _form()
        self.read_status = 200
        self.down = False
        self.seen: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if request.method == "GET":
            if self.down:
                raise httpx.ConnectError("down")
            body = self.action if isinstance(self.action, str) else json.dumps(self.action)
            return httpx.Response(self.read_status, content=body)
        return httpx.Response(200, content=_streamed(b'{"status": "approved"}'))

    @property
    def answered(self) -> list[str]:
        return [r.url.path for r in self.seen if r.method == "POST"]


class Assistant:
    def __init__(self) -> None:
        self.user: str | None = USER
        self.asked: list[tuple[str, str]] = []

    async def run_user(self, ctx: Any, run_id: str) -> str | None:
        self.asked.append((ctx.tenant_id, run_id))
        return self.user


class Connections:
    def __init__(self) -> None:
        self.connected = False
        self.asked: list[tuple[str, str, str]] = []

    async def user_connected(self, ctx: Any, user_id: str, kind: str) -> bool:
        self.asked.append((ctx.tenant_id, user_id, kind))
        return self.connected


class World:
    def __init__(self) -> None:
        clock = FakeClock()
        self.identity = FakeIdentity(clock=clock.now)
        self.upstream = Orchestrator()
        gateway = ApiGateway(
            identity=self.identity,
            setup=RecordedOrigins(["https://ui.example.com"]),
            rate_limiter=FakeRateLimiter(clock),
            address_limiter=AddressRateLimiter(clock.now),
            clock=clock.now,
            release="test",
            http=httpx.AsyncClient(transport=httpx.MockTransport(self.upstream)),
            service_token=SecretStr("planted-service-token-0123456789"),
        )
        self.app = create_app(
            Settings(
                auth_url="http://auth.internal",
                runner_url="http://runner.internal",
                orchestrator_url="http://orchestrator.internal",
            ),
            gateway=gateway,
        )
        self.assistant = Assistant()
        self.connections = Connections()
        self.app.state.assistant = self.assistant
        self.app.state.connections = self.connections
        self.client = TestClient(self.app)

    def bearer(self, kind: str = "session") -> tuple[dict[str, str], Any]:
        user = self.identity.add_user(f"{new_id('usr')}@example.com", "Ana")
        value, ctx = self.identity.issue(kind, new_id("ten"), user, timedelta(hours=1))  # type: ignore[arg-type]
        return {"Authorization": f"Bearer {value.get_secret_value()}"}, ctx

    def answer(self, verb: str, headers: dict[str, str] | None = None) -> httpx.Response:
        headers = self.bearer()[0] if headers is None else headers
        body = {"values": {}} if verb == "submit" else {}
        return self.client.post(f"/v1/pending-actions/{ACTION}/{verb}", headers=headers, json=body)


@pytest.fixture
def w() -> World:
    return World()


@pytest.mark.parametrize("verb", ["approve", "submit"])
def test_an_answer_without_the_connection_is_refused_and_with_it_goes_through(
    w: World, verb: str
) -> None:
    bearer, ctx = w.bearer()
    refused = w.answer(verb, bearer)
    assert refused.status_code == 422, refused.text
    error = refused.json()["error"]
    assert error["code"] == "pending_action.form_invalid"
    assert error["details"] == {"reason": "not_connected", "connection_kind": "gmail"}
    assert w.upstream.answered == []
    # Asked for the run's own user, in the answering person's tenant.
    assert w.assistant.asked == [(ctx.tenant_id, RUN)]
    assert w.connections.asked == [(ctx.tenant_id, USER, "gmail")]
    # The read was the caller's: the service token with the caller's credential, never its bearer.
    read = w.upstream.seen[0]
    assert read.url.path == f"/v1/pending-actions/{ACTION}"
    assert read.headers["oaf-on-behalf-of"] == (
        f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"
    )
    assert bearer["Authorization"] not in str(read.headers)

    w.connections.connected = True
    assert w.answer(verb, bearer).status_code == 200
    assert w.upstream.answered == [f"/v1/pending-actions/{ACTION}/{verb}"]


def test_a_rejection_is_never_checked(w: World) -> None:
    assert w.answer("reject").status_code == 200
    assert [r.method for r in w.upstream.seen] == ["POST"]
    assert w.connections.asked == []


def _real(**fields: Any) -> dict[str, Any]:
    """An action exactly as oaf-orchestrator writes one: the kernel's own model, serialised."""
    values: dict[str, Any] = {
        "id": ACTION,
        "kind": "form",
        "run_id": RUN,
        "step_id": None,
        "created_by_kind": "run",
        "created_by_subject": None,
        "created_by_run": RUN,
        "ledger_key": None,
        "confirms": None,
        "content_hash": None,
        "used_at": None,
        "change_diff": None,
        "subject": "s",
        "description": "d",
        "form_schema": {"type": "object"},
        "deadline": None,
        "deadline_outcome": None,
        "status": "open",
        "answered_by": None,
        "answered_by_kind": None,
        "comment": None,
        "form_values": None,
        "answered_at": None,
        **fields,
    }
    return PendingAction.model_validate(values).model_dump(mode="json")


PERSONS = {"created_by_kind": "session", "created_by_subject": USER, "created_by_run": None}


@pytest.mark.parametrize(
    "action",
    [
        _real(kind="tool_approval", form_schema=None),
        _real(kind="workflow_approval", form_schema=None, **PERSONS),
        _real(),
        _real(form_schema=None),
        # A person's own form is nobody's assistant's, whatever its schema names.
        _real(form_schema={"x-oaf-connection-kind": "gmail"}, **PERSONS),
        _real(kind="workflow_approval", form_schema={"x-oaf-connection-kind": "gmail"}),
    ],
)
def test_any_other_action_is_answered_as_before(w: World, action: dict[str, Any]) -> None:
    w.upstream.action = action
    assert w.answer("approve").status_code == 200
    assert w.connections.asked == []


def test_the_real_shape_of_an_assistants_form_is_checked(w: World) -> None:
    w.upstream.action = _real(form_schema={"type": "object", "x-oaf-connection-kind": "gmail"})
    assert w.answer("approve").status_code == 422
    assert w.upstream.answered == []


def test_the_fields_that_classify_an_action_are_always_in_the_kernels_answer() -> None:
    """What makes "absent" a fault: they are required in the kernel's model, null or not."""
    for name in ("kind", "form_schema", "created_by_run"):
        assert PendingAction.model_fields[name].is_required(), name
        assert name in _real(created_by_run=None, form_schema=None)


def test_a_run_no_conversation_names_is_not_connected(w: World) -> None:
    """Its start has not recorded it yet, or failed: whose connection it would be is unknown."""
    w.assistant.user = None
    w.connections.connected = True
    assert w.answer("approve").status_code == 422
    assert w.assistant.asked and w.connections.asked == []
    assert w.upstream.answered == []


@pytest.mark.parametrize("kind", [None, 1, ["gmail"]])
def test_a_kind_that_is_not_a_name_is_never_connected(w: World, kind: Any) -> None:
    w.connections.connected = True
    w.upstream.action = _form(form_schema={"x-oaf-connection-kind": kind})
    assert w.answer("approve").status_code == 422
    assert w.upstream.answered == []


@pytest.mark.parametrize("fault", ["down", "500", "not json", "a list", "no M05"])
def test_a_read_that_cannot_be_made_is_not_an_answer_let_through(w: World, fault: str) -> None:
    w.connections.connected = True
    if fault == "down":
        w.upstream.down = True
    elif fault == "500":
        w.upstream.read_status = 500
    elif fault == "not json":
        w.upstream.action = "<html>"
    elif fault == "a list":
        w.upstream.action = [_form()]
    else:
        w.app.state.connections = None
    refused = w.answer("approve")
    assert (refused.status_code, refused.json()["error"]["code"]) == (503, "platform.unavailable")
    assert w.upstream.answered == []


@pytest.mark.parametrize(
    "action",
    [
        {},
        {"kind": None},
        {"kind": "form"},
        {"kind": "form", "form_schema": {"x-oaf-connection-kind": "gmail"}},
        {"kind": "form", "created_by_run": RUN},
        {"kind": "tool_approval"},
        {"kind": "tool_approval", "form_schema": None},
        {"kind": "tool_approval", "created_by_run": None},
        _form(form_schema="{}"),
        _form(created_by_run=1),
    ],
)
def test_an_answer_that_is_not_an_action_is_unavailable(w: World, action: dict[str, Any]) -> None:
    w.connections.connected = True
    w.upstream.action = action
    refused = w.answer("approve")
    assert (refused.status_code, refused.json()["error"]["code"]) == (503, "platform.unavailable")
    assert w.upstream.answered == []


@pytest.mark.parametrize(
    ("status", "code"), [(403, "auth.forbidden"), (404, "pending_action.not_found")]
)
def test_a_read_the_upstream_refuses_ends_the_answer_with_that_refusal(
    w: World, status: int, code: str
) -> None:
    """Reading and answering are separate permissions: a read that is refused is never an answer
    let through unchecked."""
    w.connections.connected = True
    w.upstream.read_status = status
    w.upstream.action = {"error": {"code": code, "message": "no", "details": {}}}
    refused = w.answer("approve")
    assert (refused.status_code, refused.json()["error"]["code"]) == (status, code)
    assert w.upstream.answered == []


@pytest.mark.parametrize("body", ["<html>", [], {"error": "no"}, {"error": {"code": 1}}])
def test_a_refusal_that_is_not_the_platforms_is_unavailable(w: World, body: Any) -> None:
    w.upstream.read_status = 400
    w.upstream.action = body
    refused = w.answer("approve")
    assert (refused.status_code, refused.json()["error"]["code"]) == (503, "platform.unavailable")
    assert w.upstream.answered == []


def test_a_delegation_approves_no_connection_form(w: World) -> None:
    """Nor an approval link: only a person's own credential sees the conversation it is for."""
    w.connections.connected = True
    assert w.answer("approve", w.bearer("delegation")[0]).status_code == 422
    assert w.upstream.answered == []


@pytest.mark.parametrize("path", ["approve/", "%61pprove", "submit/"])
def test_no_spelling_of_the_path_skips_the_check(w: World, path: str) -> None:
    w.client.post(f"/v1/pending-actions/{ACTION}/{path}", headers=w.bearer()[0], json={})
    assert w.upstream.answered == []
    assert w.connections.asked
