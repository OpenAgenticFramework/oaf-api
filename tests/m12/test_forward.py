# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The gateway's forwards (Ruling I3, Ruling N2): ``/v1/auth/`` to ``oaf-auth`` after CORS, the
auth-origin check and the rate limits; ``/v1/operator/egress-allowlist`` to ``oaf-runner`` only for
the operator with a recent second factor. The upstreams are stubs behind an in-memory transport."""

import asyncio
import json
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import timedelta
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m12_gateway import FakeRateLimiter
from oaf_kernel.ids import new_id
from pydantic import SecretStr
from starlette.types import Message

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m12_outside_doors.rate_limit import AddressRateLimiter
from oaf_api.settings import Settings
from tests.m12.harness import RecordedOrigins

UI = "https://ui.example.com"
TOKEN = "planted-service-token-0123456789"
SERVICE_TOKEN = SecretStr(TOKEN)
#: A reverse proxy's own address, and the network an operator would name for it. A real peer is
#: needed: the test client's default peer is the literal ``testclient``, which parses as no
#: address, so every range check against it is vacuously false and a test would pass for the
#: wrong reason.
PROXY = ("10.0.0.9", 50000)
TRUSTED = (ip_network("10.0.0.0/8"),)
CALLER = "198.51.100.4"
OTHER = "198.51.100.5"
SIGN_IN = "/v1/auth/sign-in-options"


async def _streamed(text: str) -> AsyncIterator[bytes]:
    """A body that arrives in pieces, as a real upstream's does."""
    for piece in (text[: len(text) // 2], text[len(text) // 2 :]):
        yield piece.encode()


class Upstreams:
    """``oaf-auth`` and ``oaf-runner`` stubs: record each request, answer with two cookies."""

    def __init__(self) -> None:
        self.seen: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return httpx.Response(
            200,
            headers=[
                ("set-cookie", "oaf_refresh=r1; HttpOnly; Secure; Path=/v1/auth"),
                ("set-cookie", "oaf_csrf=c1; Secure; Path=/"),
                ("access-control-allow-origin", "*"),  # an upstream never speaks CORS
                ("content-type", "application/json"),
            ],
            # The last three: what the gateway reads of a pending action before its answer.
            content=_streamed(
                json.dumps(
                    {
                        "host": request.url.host,
                        "path": request.url.path,
                        "kind": "tool_approval",
                        "form_schema": None,
                        "created_by_run": None,
                    }
                )
            ),
        )


class Setup:
    def __init__(
        self,
        service_token: SecretStr | None = SERVICE_TOKEN,
        *,
        trusted_proxies: Sequence[IPv4Network | IPv6Network] = (),
        peer: tuple[str, int] = ("testclient", 50000),
    ) -> None:
        self.clock = FakeClock()
        self.identity = FakeIdentity(clock=self.clock.now)
        self.upstreams = Upstreams()
        self.gateway = ApiGateway(
            identity=self.identity,
            setup=RecordedOrigins([UI]),
            rate_limiter=FakeRateLimiter(self.clock),
            address_limiter=AddressRateLimiter(self.clock.now),
            clock=self.clock.now,
            release="test",
            http=httpx.AsyncClient(transport=httpx.MockTransport(self.upstreams)),
            service_token=service_token,
            trusted_proxies=trusted_proxies,
        )
        settings = Settings(
            auth_url="http://auth.internal",
            runner_url="http://runner.internal",
            orchestrator_url="http://orchestrator.internal",
        )
        self.client = TestClient(create_app(settings, gateway=self.gateway), client=peer)

    def session(self, *, operator: bool = False, second_factor: bool = False) -> tuple[str, Any]:
        user = self.identity.add_user(
            f"{new_id('usr')}@example.com", "Ana", operator=operator, two_factor=operator
        )
        value, ctx = self.identity.issue("session", new_id("ten"), user, timedelta(hours=1))
        if second_factor:
            row = self.identity._credentials[ctx.credential_hash.get_secret_value()]
            self.identity._families[row.family_id].second_factor_at = self.clock.now()
        return value.get_secret_value(), ctx


@pytest.fixture
def s() -> Iterator[Setup]:
    yield Setup()


def _guarded(origin: str | None = UI, x_oaf_auth: str | None = "1") -> dict[str, str]:
    headers = {}
    if origin is not None:
        headers["Origin"] = origin
    if x_oaf_auth is not None:
        headers["X-OAF-Auth"] = x_oaf_auth
    return headers


def test_auth_paths_forwarded_after_origin_check(s: Setup) -> None:
    r = s.client.post("/v1/auth/login/password?next=1", headers=_guarded(), json={"e": 1})
    assert r.status_code == 200, r.text
    sent = s.upstreams.seen[-1]
    assert (sent.url.host, sent.url.path, sent.url.query) == (
        "auth.internal",
        "/v1/auth/login/password",
        b"next=1",
    )
    assert json.loads(sent.content) == {"e": 1}
    assert sent.headers["x-request-id"] == r.headers["x-request-id"]
    # Status, body and both cookies come back unchanged; CORS is the gateway's own.
    assert r.headers.get_list("set-cookie") == [
        "oaf_refresh=r1; HttpOnly; Secure; Path=/v1/auth",
        "oaf_csrf=c1; Secure; Path=/",
    ]
    assert r.headers["access-control-allow-origin"] == UI
    assert r.headers["access-control-allow-credentials"] == "true"
    # Refused in front: the upstream never sees these.
    count = len(s.upstreams.seen)
    for headers, code in (
        (_guarded(origin="https://evil.example"), "auth.origin_refused"),
        (_guarded(origin=None), "auth.origin_refused"),
        (_guarded(x_oaf_auth=None), "auth.auth_header_required"),
        (_guarded(x_oaf_auth="true"), "auth.auth_header_required"),
    ):
        for path in ("/v1/auth/login/password", "/v1/auth/refresh", "/v1/auth/refresh/"):
            refused = s.client.post(path, headers=headers)
            assert (path, refused.status_code, refused.json()["error"]["code"]) == (
                path,
                403,
                code,
            )
    assert len(s.upstreams.seen) == count
    # A dot segment would be removed on the way upstream, after the check named no operation.
    # (The test client removes literal ones itself; the encoded ones reach the server as "..".)
    for sneaky in ("/v1/auth/x/%2e%2e/refresh", "/v1/auth/%2E/refresh", "/v1/auth/x/../refresh"):
        dotted = s.client.post(sneaky, headers=_guarded(origin="https://evil.example"))
        assert (sneaky, dotted.status_code) in ((sneaky, 403), (sneaky, 404))
    encoded = s.client.post("/v1/auth/x/%2e%2e/refresh", headers=_guarded())
    assert encoded.status_code == 404  # refused even with the right headers: never forwarded
    assert len(s.upstreams.seen) == count
    # An origin sent twice is not one recorded origin.
    twice = s.client.post(
        "/v1/auth/refresh", headers=[("Origin", UI), ("Origin", UI), ("X-OAF-Auth", "1")]
    )
    assert twice.json()["error"]["code"] == "auth.origin_refused"
    # An operation M01 does not mark is forwarded without the check.
    assert s.client.get("/v1/auth/sign-in-options").status_code == 200
    assert "access-control-allow-origin" not in s.client.get("/v1/auth/sign-in-options").headers


def test_two_factor_enrolment_paths_forwarded_to_oaf_auth(s: Setup) -> None:
    """oaf-api#228: ``/v1/me/two-factor``, its ``/confirmation`` and its ``/enrollment`` are
    oaf-auth's (the table is granted to ``oaf_auth`` alone), forwarded as exact paths -- the rest
    of ``/v1/me`` stays the API's own."""
    value, _ = s.session()
    bearer = {"Authorization": f"Bearer {value}"}
    for method, path in (
        ("GET", "/v1/me/two-factor"),
        ("POST", "/v1/me/two-factor"),
        ("DELETE", "/v1/me/two-factor/enrollment"),
        ("POST", "/v1/me/two-factor/confirmation"),
        ("DELETE", "/v1/me/two-factor"),
    ):
        reply = s.client.request(method, path, headers=bearer, json={"code": "123456"})
        assert (path, reply.status_code) == (path, 200), reply.text
        sent = s.upstreams.seen[-1]
        assert (sent.method, sent.url.host, sent.url.path) == (method, "auth.internal", path)
    count = len(s.upstreams.seen)
    s.client.get("/v1/me", headers=bearer)
    s.client.post("/v1/me/two-factor/other", headers=bearer)
    assert len(s.upstreams.seen) == count, "only the exact paths go to oaf-auth"


def test_forward_strips_internal_headers_and_sets_the_client_address(s: Setup) -> None:
    s.client.post(
        "/v1/auth/login/password",
        headers={
            **_guarded(),
            "OAF-On-Behalf-Of": "f" * 64 + ";ten_1",
            "OAF-Source": "system",
            "X-Forwarded-For": "10.9.9.9",
        },
    )
    sent = s.upstreams.seen[-1]
    assert "oaf-on-behalf-of" not in sent.headers and "oaf-source" not in sent.headers
    assert sent.headers.get_list("x-forwarded-for") == ["testclient"]


def test_forwarded_unauthenticated_requests_are_limited_per_address(s: Setup) -> None:
    for n in range(60):
        assert (n, s.client.get("/v1/auth/sign-in-options").status_code) == (n, 200)
    count = len(s.upstreams.seen)
    r = s.client.get("/v1/auth/sign-in-options")
    assert (r.status_code, r.json()["error"]["code"]) == (429, "api.rate_limited")
    assert r.json()["error"]["details"]["scope"] == "address"
    assert 1 <= int(r.headers["retry-after"]) <= 60
    assert len(s.upstreams.seen) == count
    s.clock.advance(timedelta(seconds=60))
    assert s.client.get("/v1/auth/sign-in-options").status_code == 200


def test_egress_allowlist_forwarded_only_for_operator_with_recent_second_factor(s: Setup) -> None:
    path = "/v1/operator/egress-allowlist"
    assert s.client.get(path).json()["error"]["code"] == "auth.unauthenticated"
    member, _ = s.session()
    stale, _ = s.session(operator=True)
    operator, ctx = s.session(operator=True, second_factor=True)
    for bearer, code in ((member, "auth.operator_required"), (stale, "auth.step_up_required")):
        r = s.client.put(path, headers={"Authorization": f"Bearer {bearer}"}, json={})
        assert (r.status_code in (401, 403), r.json()["error"]["code"]) == (True, code)
    assert s.upstreams.seen == []
    r = s.client.put(path, headers={"Authorization": f"Bearer {operator}"}, json={"entries": []})
    assert r.status_code == 200
    sent = s.upstreams.seen[-1]
    assert (sent.url.host, sent.url.path, sent.method) == ("runner.internal", path, "PUT")
    assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]  # never the bearer
    assert sent.headers["oaf-on-behalf-of"] == (
        f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"
    )
    assert sent.headers["oaf-source"] == "ui"
    # Fifteen minutes later the second factor is no longer recent; the session itself still is.
    s.clock.advance(timedelta(minutes=15, seconds=1))
    late = s.client.get(path, headers={"Authorization": f"Bearer {operator}"})
    assert late.json()["error"]["code"] == "auth.step_up_required"
    # Only that exact path is forwarded.
    assert s.client.get(f"{path}/x").status_code == 404


def test_egress_allowlist_without_a_service_token_is_unavailable() -> None:
    s = Setup(service_token=None)
    operator, _ = s.session(operator=True, second_factor=True)
    r = s.client.get(
        "/v1/operator/egress-allowlist", headers={"Authorization": f"Bearer {operator}"}
    )
    assert (r.status_code, r.json()["error"]["code"]) == (503, "platform.unavailable")
    assert s.upstreams.seen == []


def test_unreachable_upstream_is_unavailable_in_the_error_shape() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    s = Setup()
    s.gateway._http = httpx.AsyncClient(transport=httpx.MockTransport(down))
    r = s.client.get("/v1/auth/sign-in-options")
    assert (r.status_code, r.json()["error"]["code"]) == (503, "platform.unavailable")
    assert r.headers["x-request-id"] == r.json()["error"]["request_id"]


def test_an_upstream_with_a_path_prefix_is_forwarded_under_it() -> None:
    s = Setup()
    s.gateway.forward("/v2/auth/", "http://auth.internal/base", operations=None)
    assert s.client.get("/v2/auth/sign-in-options").status_code == 200
    assert s.upstreams.seen[-1].url.path == "/base/v2/auth/sign-in-options"


def test_runs_paths_forwarded_to_orchestrator(s: Setup) -> None:
    """Every phase 2 run, pending-action and run-settings operation reaches ``oaf-orchestrator``
    at the path M09 section 3 gives each, forwarded the way the internal calls are (ruling R11):
    ``oaf-api``'s service token and the caller's credential hash, never the caller's bearer,
    because oaf-orchestrator's door admits the gateway's service identity alone.

    ``POST /v1/runs`` is checked as well as the paths below it, because the gateway reads a
    trailing slash as "and below" and the collection itself is not below ``/v1/runs/``: forwarding
    only the prefix would leave starting a run 404 while every other run path worked.
    """
    assert s.client.get("/v1/runs").json()["error"]["code"] == "auth.unauthenticated"
    assert s.upstreams.seen == []  # nobody signed in: nothing is forwarded
    value, ctx = s.session()
    bearer = {"Authorization": f"Bearer {value}"}
    run = new_id("run")
    action = new_id("pa")
    for method, path, body in (
        ("POST", "/v1/runs", {"definition": {"kind": "agent", "id": "agt_1", "version": 1}}),
        ("GET", "/v1/runs", None),
        ("GET", f"/v1/runs/{run}", None),
        ("POST", f"/v1/runs/{run}/cancel", {"reason": "no longer needed"}),
        ("GET", f"/v1/runs/{run}/steps", None),
        ("POST", f"/v1/runs/{run}/inputs", {"payload": {"n": 1}}),
        ("GET", f"/v1/runs/{run}/inputs", None),
        ("GET", f"/v1/runs/{run}/events", None),
        ("GET", f"/v1/runs/{run}/events/stream", None),
        ("POST", f"/v1/runs/{run}/events", {"fencing": 1, "events": []}),
        ("POST", f"/v1/runs/{run}/operations", {"fencing": 1}),
        ("PUT", f"/v1/runs/{run}/operations/k1", {"fencing": 1}),
        ("GET", f"/v1/runs/{run}/operations", None),
        ("GET", f"/v1/runs/{run}/operations/k1", None),
        ("POST", "/v1/pending-actions", {"kind": "form"}),
        ("GET", "/v1/pending-actions", None),
        ("GET", f"/v1/pending-actions/{action}", None),
        ("POST", f"/v1/pending-actions/{action}/approve", {"comment": "ok"}),
        ("POST", f"/v1/pending-actions/{action}/reject", {}),
        ("POST", f"/v1/pending-actions/{action}/submit", {"values": {"name": "Ada"}}),
        ("GET", "/v1/settings/runs", None),
        ("PUT", "/v1/settings/runs", {"retention_days": 30}),
        # OpenAgenticFramework#55: the workspace's web access setting, M9's.
        ("GET", "/v1/settings/web-access", None),
        ("PUT", "/v1/settings/web-access", {"mode": "ask"}),
    ):
        reply = s.client.request(method, path, headers=bearer, json=body)
        assert (path, reply.status_code) == (path, 200), reply.text
        sent = s.upstreams.seen[-1]
        assert (sent.method, sent.url.host, sent.url.path) == (
            method,
            "orchestrator.internal",
            path,
        )
        assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]  # never the bearer
        assert sent.headers["oaf-on-behalf-of"] == (
            f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"
        )
        assert value not in str(sent.headers)
        assert sent.headers["x-request-id"] == reply.headers["x-request-id"]

    # The query string travels unchanged, so listRuns' filters reach the orchestrator.
    s.client.get("/v1/runs?status=running&limit=10", headers=bearer)
    assert s.upstreams.seen[-1].url.query == b"status=running&limit=10"

    # Every collection refuses an unauthenticated caller in front, as /v1/runs does.
    count = len(s.upstreams.seen)
    for path in (
        "/v1/pending-actions",
        f"/v1/pending-actions/{action}",
        "/v1/settings/runs",
        "/v1/settings/web-access",
    ):
        refused = s.client.get(path)
        assert (path, refused.status_code, refused.json()["error"]["code"]) == (
            path,
            401,
            "auth.unauthenticated",
        )
    assert len(s.upstreams.seen) == count

    # Nothing outside those paths is forwarded there: /v1/settings/runs is one exact path.
    for path in (
        "/v1/run",
        "/v1/runsettings",
        "/v1/pending-action",
        "/v1/pending-actionsx",
        "/v1/settings",
        "/v1/settings/runs/x",
        "/v1/settings/runsx",
        "/v1/settings/web-accessx",
        "/v1/settings/web-access/x",
    ):
        s.client.get(path, headers=bearer)
    assert len(s.upstreams.seen) == count


def test_start_run_forwards_awaited_only_when_the_caller_sent_it(s: Setup) -> None:
    """A top-level ``startRun`` reaches ``oaf-orchestrator`` with no ``awaited`` key at all, and a
    child run reaches it with the one the caller sent.

    ``oaf-orchestrator``'s ``parent_link`` validator refuses ``awaited`` whenever
    ``parent_run_id`` is absent (400 ``request.validation``, field ``awaited``), so a top-level
    body that carries ``awaited: false`` is refused however harmless the value looks. The gateway
    forwards the body as bytes, which is what keeps the two cases apart: nothing here may fill the
    field in from the document's model. Read on the bytes the upstream received, not on the
    request the client built.
    """
    value, _ = s.session()
    bearer = {"Authorization": f"Bearer {value}"}
    definition = {"kind": "agent", "id": "agt_1", "version": 1}

    top_level = s.client.post(
        "/v1/runs",
        headers=bearer,
        json={"definition": definition, "input": {"message": "hello"}},
    )
    assert top_level.status_code == 200, top_level.text
    sent = json.loads(s.upstreams.seen[-1].content)
    assert "awaited" not in sent, sent
    assert sent == {"definition": definition, "input": {"message": "hello"}}

    child = s.client.post(
        "/v1/runs",
        headers=bearer,
        json={"definition": definition, "parent_run_id": "run_parent", "awaited": True},
    )
    assert child.status_code == 200, child.text
    assert json.loads(s.upstreams.seen[-1].content) == {
        "definition": definition,
        "parent_run_id": "run_parent",
        "awaited": True,
    }


def test_a_run_path_is_rate_limited_and_resolved_before_it_is_forwarded(s: Setup) -> None:
    """The gateway's checks run in front of a run forward as they do for every other one: an
    unauthenticated call is counted against its address (and refused, never forwarded), and a dot
    segment never reaches the upstream under a path the operation check did not see."""
    for n in range(60):
        assert (n, s.client.get("/v1/runs").status_code) == (n, 401)
    assert s.upstreams.seen == []
    count = len(s.upstreams.seen)
    refused = s.client.get("/v1/runs")
    assert (refused.status_code, refused.json()["error"]["code"]) == (429, "api.rate_limited")
    assert len(s.upstreams.seen) == count

    s.clock.advance(timedelta(seconds=60))
    value, _ = s.session()
    count = len(s.upstreams.seen)
    # The encoded form, because the test client removes a literal ``..`` itself and the server
    # would never see it (the same reading the auth forward's own dot-segment check records).
    dotted = s.client.get("/v1/runs/x/%2e%2e/events", headers={"Authorization": f"Bearer {value}"})
    assert (dotted.status_code, dotted.json()["error"]["code"]) == (404, "request.not_found")
    assert len(s.upstreams.seen) == count


def test_operator_run_cap_forwarded_only_for_operator_with_recent_second_factor(s: Setup) -> None:
    """``setDefaultRunCap`` and ``setWorkspaceRunCap`` reach ``oaf-orchestrator`` only behind
    ``require_operator(ctx, recent_second_factor=True)`` (M09 section 3 kinds: session, operator),
    with the service token and the operator's credential hash, never the bearer. The workspace
    path is forwarded as that one templated path: M2's own ``/v1/operator/workspaces/…`` routes
    are not below it and stay the API's."""
    workspace = new_id("ten")
    paths = ("/v1/operator/run-cap", f"/v1/operator/workspaces/{workspace}/run-cap")
    for path in paths:
        assert s.client.put(path, json={"cap": 5}).json()["error"]["code"] == (
            "auth.unauthenticated"
        )
    member, _ = s.session()
    stale, _ = s.session(operator=True)
    operator, ctx = s.session(operator=True, second_factor=True)
    for path in paths:
        for bearer, code in ((member, "auth.operator_required"), (stale, "auth.step_up_required")):
            r = s.client.put(path, headers={"Authorization": f"Bearer {bearer}"}, json={"cap": 5})
            assert (path, r.status_code in (401, 403), r.json()["error"]["code"]) == (
                path,
                True,
                code,
            )
    assert s.upstreams.seen == []
    for path in paths:
        r = s.client.put(path, headers={"Authorization": f"Bearer {operator}"}, json={"cap": 5})
        assert (path, r.status_code) == (path, 200), r.text
        sent = s.upstreams.seen[-1]
        assert (sent.url.host, sent.url.path, sent.method) == ("orchestrator.internal", path, "PUT")
        assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]
        assert sent.headers["oaf-on-behalf-of"] == (
            f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"
        )
        assert operator not in str(sent.headers)
    # Only those exact paths, checked while the operator's second factor is still recent (so a
    # refusal below is the routing's, not the step-up's); a dot segment in the workspace position
    # is refused, not forwarded.
    count = len(s.upstreams.seen)
    for path in (
        "/v1/operator/run-cap/x",
        f"/v1/operator/workspaces/{workspace}/run-cap/x",
        f"/v1/operator/workspaces/{workspace}/suspension",
        "/v1/operator/workspaces/%2e%2e/run-cap",
    ):
        s.client.put(path, headers={"Authorization": f"Bearer {operator}"}, json={"cap": 5})
    assert len(s.upstreams.seen) == count
    # PUT is each path's one operation; no other method reaches an operator path upstream.
    for path in paths:
        for method in ("GET", "POST", "PATCH", "DELETE"):
            other = s.client.request(method, path, headers={"Authorization": f"Bearer {operator}"})
            assert (path, method, other.status_code) == (path, method, 405)
    assert len(s.upstreams.seen) == count
    # Fifteen minutes later the second factor is no longer recent.
    s.clock.advance(timedelta(minutes=15, seconds=1))
    for path in paths:
        late = s.client.put(path, headers={"Authorization": f"Bearer {operator}"}, json={"cap": 5})
        assert late.json()["error"]["code"] == "auth.step_up_required"
    assert len(s.upstreams.seen) == count


async def test_event_stream_forwarded_without_buffering() -> None:
    """``streamRunEvents`` reaches the client frame by frame (ADR 0015; M12 section 2a point 7):
    the first frame arrives within 100 ms of the upstream sending it, while the upstream is still
    holding the second -- a gateway that buffered the response would never deliver it, and the
    wait below would time out. ``Last-Event-ID``, ``?after=`` and the upstream's
    ``X-Accel-Buffering: no`` pass through unchanged.

    Driven over ASGI directly: the test client and httpx's ASGI transport both read the whole
    response before returning, so neither could tell a streamed answer from a buffered one."""
    loop = asyncio.get_running_loop()
    release = asyncio.Event()
    upstream_first: list[float] = []
    seen: list[httpx.Request] = []

    async def orchestrator(request: httpx.Request) -> httpx.Response:
        seen.append(request)

        async def frames() -> AsyncIterator[bytes]:
            upstream_first.append(loop.time())
            yield b"retry: 1000\nid: 7.4\ndata: {}\n\n"
            await release.wait()
            yield b"id: 7.5\ndata: {}\n\n"

        return httpx.Response(
            200,
            headers={
                "content-type": "text/event-stream",
                "cache-control": "no-cache",
                "x-accel-buffering": "no",
            },
            content=frames(),
        )

    s = Setup()
    s.gateway._http = httpx.AsyncClient(transport=httpx.MockTransport(orchestrator))
    value, _ = s.session()
    run = new_id("run")
    path = f"/v1/runs/{run}/events/stream"
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"after=7.3",
        "headers": [
            (b"host", b"testserver"),
            (b"authorization", f"Bearer {value}".encode()),
            (b"last-event-id", b"7.3"),
            (b"accept", b"text/event-stream"),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }
    disconnected = asyncio.Event()
    sent_request = False
    started: list[Message] = []
    chunks: asyncio.Queue[tuple[float, bytes, bool]] = asyncio.Queue()

    async def receive() -> Message:
        nonlocal sent_request
        if not sent_request:
            sent_request = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await disconnected.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        if message["type"] == "http.response.start":
            started.append(message)
        elif message["type"] == "http.response.body":
            await chunks.put(
                (loop.time(), message.get("body", b""), message.get("more_body", False))
            )

    async def next_frame() -> tuple[float, bytes, bool]:
        while True:
            at, body, more = await asyncio.wait_for(chunks.get(), timeout=2)
            if body or not more:
                return at, body, more

    task = asyncio.create_task(s.client.app(scope, receive, send))
    try:
        at, body, more = await next_frame()
        assert body == b"retry: 1000\nid: 7.4\ndata: {}\n\n" and more
        assert at - upstream_first[0] < 0.1, at - upstream_first[0]
        assert not release.is_set()  # the second frame is still held upstream
        headers = {k.decode().lower(): v.decode() for k, v in started[0]["headers"]}
        assert started[0]["status"] == 200
        assert headers["content-type"] == "text/event-stream"
        assert headers["x-accel-buffering"] == "no"
        release.set()
        _, body, _ = await next_frame()
        assert body == b"id: 7.5\ndata: {}\n\n"
        await asyncio.wait_for(task, timeout=2)
    finally:
        disconnected.set()
        if not task.done():
            task.cancel()
    sent = seen[-1]
    assert (sent.url.host, sent.url.path, sent.url.query) == (
        "orchestrator.internal",
        path,
        b"after=7.3",
    )
    assert sent.headers["last-event-id"] == "7.3"
    assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]


# The seventeen phase 2 operations oaf-api#32 adds and phase 4's form answer, written out rather
# than read from the declaration: (method, path template under /v1, operator-only).
# ``{run}``, ``{action}`` and ``{workspace}`` are filled with ids that belong to tenant A.
_P2_OPERATIONS: tuple[tuple[str, str, bool], ...] = (
    ("POST", "/runs/{run}/cancel", False),
    ("GET", "/runs/{run}/steps", False),
    ("POST", "/runs/{run}/inputs", False),
    ("GET", "/runs/{run}/inputs?fencing=1", False),
    ("GET", "/runs/{run}/events/stream", False),
    ("POST", "/runs/{run}/operations", False),
    ("PUT", "/runs/{run}/operations/k1", False),
    ("GET", "/runs/{run}/operations/k1", False),
    ("POST", "/pending-actions", False),
    ("GET", "/pending-actions?run_id={run}", False),
    ("GET", "/pending-actions/{action}", False),
    ("POST", "/pending-actions/{action}/approve", False),
    ("POST", "/pending-actions/{action}/reject", False),
    ("POST", "/pending-actions/{action}/submit", False),
    ("GET", "/settings/runs", False),
    ("PUT", "/settings/runs", False),
    ("PUT", "/operator/workspaces/{workspace}/run-cap", True),
    ("PUT", "/operator/run-cap", True),
)


@pytest.mark.parametrize(("method", "template", "operator"), _P2_OPERATIONS)
def test_forwarded_run_operation_carries_only_the_callers_identity(
    s: Setup, method: str, template: str, operator: bool
) -> None:
    """The isolation suites leave the tenant scoping of a forwarded run or pending-action id to
    M09 (oaf-orchestrator#1, #3). That is sound only if what reaches oaf-orchestrator is the
    **caller's** identity and nothing broader. Tenant B calls each route naming tenant A's run,
    action or workspace. The forwarded request must carry tenant B's credential hash and tenant,
    and only those. Tenant A's credential and B's bearer must be absent. The one ``Authorization``
    must be the gateway's service token (ADR 0020: oaf-orchestrator admits that identity alone),
    always paired with the caller's ``OAF-On-Behalf-Of``, never a bare service call that would
    act with the service's own reach."""
    user_a = s.identity.add_user(f"{new_id('usr')}@example.com", "Ana")
    tenant_a = new_id("ten")
    bearer_a, ctx_a = s.identity.issue("session", tenant_a, user_a, timedelta(hours=1))
    bearer_b, ctx_b = s.session(operator=operator, second_factor=operator)
    assert ctx_b.tenant_id != tenant_a
    path = "/v1" + template.format(run=new_id("run"), action=new_id("pa"), workspace=tenant_a)
    body = None if method == "GET" else {"cap": 3}
    reply = s.client.request(
        method, path, headers={"Authorization": f"Bearer {bearer_b}"}, json=body
    )
    assert reply.status_code == 200, reply.text
    sent = s.upstreams.seen[-1]
    assert (sent.method, sent.url.host) == (method, "orchestrator.internal")
    assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]
    assert sent.headers.get_list("oaf-on-behalf-of") == [
        f"{ctx_b.credential_hash.get_secret_value()};{ctx_b.tenant_id}"
    ]
    headers = str(sent.headers)
    assert bearer_b not in headers
    assert bearer_a.get_secret_value() not in headers
    assert ctx_a.credential_hash.get_secret_value() not in headers
    if "{workspace}" not in template:
        assert tenant_a not in str(sent.url) and tenant_a not in headers


def test_a_forward_keeps_no_cookie_for_the_next_caller() -> None:
    """oaf-api#610: a cookie the upstream set is not sent on a later forward that carried none.

    The stub's cookies are not ``Secure`` here, as on a plain-HTTP install, so a jar would send
    them back over the ``http://`` forward."""
    seen: list[httpx.Request] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            headers=[("set-cookie", "oaf_refresh=r1; HttpOnly; Path=/v1/auth")],
            content=_streamed("{}"),  # streamed, as a real upstream's body is
        )

    s = Setup()
    s.gateway._http = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    first = s.client.post("/v1/auth/login/password", headers=_guarded(), json={})
    assert first.headers.get_list("set-cookie") == ["oaf_refresh=r1; HttpOnly; Path=/v1/auth"]
    # The test client keeps a jar of its own; it is emptied before each call, so a cookie that
    # arrives upstream can only have come from the gateway's.
    for path in ("/v1/auth/refresh", "/v1/auth/logout"):
        s.client.cookies.clear()
        s.client.post(path, headers=_guarded())
    s.client.cookies.clear()
    assert [r.headers.get_list("cookie") for r in seen[1:]] == [[], []]
    # A cookie the caller sends is still forwarded, and only that one.
    s.client.post("/v1/auth/refresh", headers={**_guarded(), "Cookie": "oaf_refresh=mine"})
    assert seen[-1].headers.get_list("cookie") == ["oaf_refresh=mine"]


def test_the_client_a_gateway_makes_for_itself_keeps_no_cookie() -> None:
    from oaf_api.cookieless import cookieless_client

    client = cookieless_client()
    client.cookies.set("oaf_refresh", "r1", domain="auth", path="/v1/auth")
    response = httpx.Response(
        200,
        headers=[("set-cookie", "oaf_refresh=r2; Path=/v1/auth")],
        request=httpx.Request("POST", "http://auth:8001/v1/auth/refresh"),
    )
    client.cookies.extract_cookies(response)
    assert list(client.cookies.jar) == []
    built = client.build_request("POST", "http://auth:8001/v1/auth/refresh")
    assert built.headers.get_list("cookie") == []


@pytest.mark.parametrize("path", ["/v1/auth/refresh", "/v1/auth/logout", "/v1/auth/logout-all"])
def test_a_cookie_authenticated_call_with_an_expired_bearer_is_forwarded(
    s: Setup, path: str
) -> None:
    """oaf-api#610: the refresh after an access token expires carries the expired bearer. It is
    authenticated by the refresh cookie alone, so the bearer must never decide it here."""
    value, _ctx = s.session()
    s.clock.advance(timedelta(hours=2))  # the access token has expired
    before = len(s.upstreams.seen)
    r = s.client.post(
        path, headers={**_guarded(), "Authorization": f"Bearer {value}", "Cookie": "oaf_refresh=r0"}
    )
    assert r.status_code == 200, r.text
    assert len(s.upstreams.seen) == before + 1
    assert s.upstreams.seen[-1].headers.get("cookie") == "oaf_refresh=r0"


@pytest.mark.parametrize("path", ["/v1/auth/refresh", "/v1/auth/logout", "/v1/auth/logout-all"])
def test_a_cookie_authenticated_call_never_has_its_bearer_resolved(s: Setup, path: str) -> None:
    """oaf-api#610: the gateway does not authenticate the bearer of refreshSession, logout or
    logoutEverywhere at all. Whatever resolving it would answer, a refusal or an error, the call
    goes to oaf-auth, which authenticates it by the cookie; the bearer still goes up for logout."""
    value, _ctx = s.session()

    async def refuse(request: Any) -> Any:
        raise AssertionError("the bearer of a cookie-authenticated call was resolved")

    s.identity.resolve = refuse  # type: ignore[method-assign]
    r = s.client.post(
        path, headers={**_guarded(), "Authorization": f"Bearer {value}", "Cookie": "oaf_refresh=r0"}
    )
    assert r.status_code == 200, r.text
    assert s.upstreams.seen[-1].url.path == path
    assert s.upstreams.seen[-1].headers.get("authorization") == f"Bearer {value}"


def test_any_other_auth_call_still_has_its_bearer_resolved(s: Setup) -> None:
    """The exemption is those three operations, not ``/v1/auth/``: switch still resolves."""
    value, _ctx = s.session()
    calls: list[str] = []
    resolve = s.identity.resolve

    async def counted(request: Any) -> Any:
        calls.append(request.url.path)
        return await resolve(request)

    s.identity.resolve = counted  # type: ignore[method-assign]
    s.client.post(
        "/v1/auth/switch", headers={**_guarded(), "Authorization": f"Bearer {value}"}, json={}
    )
    assert calls == ["/v1/auth/switch"]


# --- the trusted-proxy address (the two address-keyed limits) --------------------------------


def _sign_in(s: Setup, forwarded: str | None = None) -> Any:
    headers = {} if forwarded is None else {"X-Forwarded-For": forwarded}
    return s.client.get(SIGN_IN, headers=headers)


def test_behind_a_trusted_proxy_each_forwarded_caller_gets_its_own_sixty() -> None:
    """The fault this setting exists for: with every request arriving from the proxy, the 60 a
    minute is the whole install's allowance, so one caller spends the sign-in page's budget for
    everybody. With the proxy's network named, each forwarded caller is counted on its own."""
    s = Setup(trusted_proxies=TRUSTED, peer=PROXY)
    for n in range(60):
        assert (n, _sign_in(s, CALLER).status_code) == (n, 200)
    refused = _sign_in(s, CALLER)
    assert (refused.status_code, refused.json()["error"]["details"]["scope"]) == (429, "address")
    # The second caller is not refused by the first's spend, and still has its own whole 60.
    for n in range(60):
        assert (n, _sign_in(s, OTHER).status_code) == (n, 200)
    assert _sign_in(s, OTHER).status_code == 429


def test_with_the_setting_unset_two_forwarded_callers_share_one_bucket() -> None:
    """The same two callers on the same proxy with no ``trusted_proxies``: one allowance between
    them, counted under the proxy's own address. This is today's behaviour, pinned."""
    s = Setup(peer=PROXY)
    for n in range(60):
        assert (n, _sign_in(s, CALLER).status_code) == (n, 200)
    assert _sign_in(s, CALLER).status_code == 429
    assert _sign_in(s, OTHER).status_code == 429


def test_a_peer_outside_the_trusted_networks_is_counted_on_its_own_address() -> None:
    """A caller reaching the API directly cannot name its own bucket: the header is not read, so
    two forged values are one allowance. The forged values are inside the trusted network on
    purpose -- values outside it would be refused by the chain walk as well, and the test would
    then pass whether or not the peer was checked at all."""
    s = Setup(trusted_proxies=TRUSTED, peer=("203.0.113.7", 50000))
    for n in range(60):
        assert (n, _sign_in(s, "10.5.5.5").status_code) == (n, 200)
    assert _sign_in(s, "10.5.5.5").status_code == 429
    assert _sign_in(s, "10.6.6.6").status_code == 429


def test_the_forward_carries_the_resolved_address_when_the_proxy_is_trusted() -> None:
    """The gateway gives one answer to one question: what it counts a request under is what it
    tells a downstream service the caller is."""
    s = Setup(trusted_proxies=TRUSTED, peer=PROXY)
    assert _sign_in(s, f"{CALLER}, 10.1.1.1").status_code == 200
    assert s.upstreams.seen[-1].headers.get_list("x-forwarded-for") == [CALLER]
    # Junk in the chain is never forwarded either: the peer is sent instead.
    assert _sign_in(s, "__proto__").status_code == 200
    assert s.upstreams.seen[-1].headers.get_list("x-forwarded-for") == [PROXY[0]]
