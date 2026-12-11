# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The gateway's forwards to ``oaf-triggers`` (oaf-api#32; M11 section 3, P2-G5, P2-G6).

``/v1/triggers…`` goes there as the run paths go to ``oaf-orchestrator``: any signed-in caller,
called with ``oaf-api``'s service token and the caller's credential hash. ``/v1/hooks/…`` goes there
with **no** credential, limited per client address at 1,200 a minute instead of the unauthenticated
60, with its body and signature headers passed on unchanged and never logged, and a body cap equal
to ``oaf-triggers``' own.
"""

import logging
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import timedelta
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Any

import httpx
import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from oaf_kernel.contracts.m11_triggers import WEBHOOK_BODY_MAX_BYTES
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m12_gateway import FakeRateLimiter
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.forwarded_triggers import TRIGGER_OPERATIONS
from oaf_api.m12_outside_doors.gateway import FORWARD_BODY_LIMIT, ApiGateway, _read_capped
from oaf_api.m12_outside_doors.rate_limit import AddressRateLimiter
from oaf_api.settings import Settings
from tests.m12.harness import RecordedOrigins

UI = "https://ui.example.com"
TOKEN = "planted-service-token-0123456789"
HOOK_TOKEN = "hk_" + "A" * 43  # the shape oaf-triggers accepts; the gateway does not judge it
SIGNATURE = "v1=" + "5e" * 32
TIMESTAMP = "1763400000"
HEADER_KEY = "planted-webhook-header-key-7c1d"
SERVICE_TOKEN = SecretStr(TOKEN)
#: A reverse proxy's own address and the network naming it. A real peer is needed: the test
#: client's default peer is the literal ``testclient``, which parses as no address, so a range
#: check against it is vacuously false and the test would pass for the wrong reason.
PROXY = ("10.0.0.9", 50000)
TRUSTED = (ip_network("10.0.0.0/8"),)
CALLER = "198.51.100.4"
OTHER = "198.51.100.5"


ACCEPTED = b'{"run_id": "run_1", "status_url": "/v1/runs/run_1"}'


async def _streamed(body: bytes) -> AsyncIterator[bytes]:
    """A body that arrives in pieces, as a real upstream's does."""
    yield body[:10]
    yield body[10:]


class Triggers:
    """An ``oaf-triggers`` stub: records each request, answers 202 as ``receiveWebhook`` does."""

    def __init__(self) -> None:
        self.seen: list[httpx.Request] = []
        self.down = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("refused", request=request)
        self.seen.append(request)
        return httpx.Response(
            202, headers={"content-type": "application/json"}, content=_streamed(ACCEPTED)
        )


class CountingIdentity(FakeIdentity):
    """The fake resolver, counting how often the gateway asks it who a request is."""

    resolved = 0

    async def resolve(self, request: Any) -> Any:
        self.resolved += 1
        return await super().resolve(request)


class Setup:
    def __init__(
        self,
        service_token: SecretStr | None = SERVICE_TOKEN,
        *,
        trusted_proxies: Sequence[IPv4Network | IPv6Network] = (),
        peer: tuple[str, int] = ("testclient", 50000),
    ) -> None:
        self.clock = FakeClock()
        self.identity = CountingIdentity(clock=self.clock.now)
        self.triggers = Triggers()
        # No ``hook_limiter``: the gateway's own default is what is under test.
        self.gateway = ApiGateway(
            identity=self.identity,
            setup=RecordedOrigins([UI]),
            rate_limiter=FakeRateLimiter(self.clock),
            address_limiter=AddressRateLimiter(self.clock.now),
            clock=self.clock.now,
            release="test",
            http=httpx.AsyncClient(transport=httpx.MockTransport(self.triggers)),
            service_token=service_token,
            trusted_proxies=trusted_proxies,
        )
        settings = Settings(
            auth_url="http://auth.internal",
            runner_url="http://runner.internal",
            orchestrator_url="http://orchestrator.internal",
            triggers_url="http://triggers.internal",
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

    def hook(self, body: bytes = b'{"event":"push"}', **headers: str) -> Any:
        sent = {
            "Content-Type": "application/json",
            "OAF-Webhook-Timestamp": TIMESTAMP,
            "OAF-Webhook-Signature": SIGNATURE,
            "Idempotency-Key": "delivery-1",
            **headers,
        }
        return self.client.post(f"/v1/hooks/{HOOK_TOKEN}", content=body, headers=sent)


@pytest.fixture
def s() -> Iterator[Setup]:
    yield Setup()


def test_trigger_paths_forwarded_to_oaf_triggers(s: Setup) -> None:
    """Every M11 section 3 trigger operation reaches ``oaf-triggers`` at its own path, with the
    gateway's service token and the caller's credential hash, never the caller's bearer: the door
    there (``gateway_context``) admits the gateway's service identity alone."""
    assert s.client.get("/v1/triggers").json()["error"]["code"] == "auth.unauthenticated"
    assert s.triggers.seen == []  # nobody signed in: nothing is forwarded
    value, ctx = s.session()
    bearer = {"Authorization": f"Bearer {value}"}
    trigger = "trg_" + "0" * 32
    for method, path, body in (
        ("POST", "/v1/triggers", {"kind": "webhook"}),
        ("GET", "/v1/triggers", None),
        ("GET", f"/v1/triggers/{trigger}", None),
        ("PATCH", f"/v1/triggers/{trigger}", {"max_running": 2}),
        ("DELETE", f"/v1/triggers/{trigger}", None),
        ("POST", f"/v1/triggers/{trigger}/enable", None),
        ("POST", f"/v1/triggers/{trigger}/disable", None),
        ("POST", f"/v1/triggers/{trigger}/rotate-secret", None),
        ("POST", f"/v1/triggers/{trigger}/test", {"input": {"n": 1}}),
        ("GET", f"/v1/triggers/{trigger}/firings", None),
    ):
        reply = s.client.request(method, path, headers=bearer, json=body)
        assert (path, reply.status_code) == (path, 202), reply.text
        sent = s.triggers.seen[-1]
        assert (sent.method, sent.url.host, sent.url.path) == (method, "triggers.internal", path)
        assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]
        assert sent.headers["oaf-on-behalf-of"] == (
            f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"
        )
        assert value not in str(sent.headers)

    s.client.get("/v1/triggers?kind=webhook&limit=5", headers=bearer)
    assert s.triggers.seen[-1].url.query == b"kind=webhook&limit=5"

    count = len(s.triggers.seen)
    for path in ("/v1/trigger", "/v1/triggersx", "/v1/trigger/x"):
        s.client.get(path, headers=bearer)
    assert len(s.triggers.seen) == count


_SIGNED_IN = [(m, p, op) for m, p, op in TRIGGER_OPERATIONS if op != "receiveWebhook"]


@pytest.mark.parametrize(("method", "template", "operation_id"), _SIGNED_IN)
def test_forwarded_trigger_operation_carries_only_the_callers_identity(
    s: Setup, method: str, template: str, operation_id: str
) -> None:
    """oaf-triggers scopes every trigger operation to the credential hash and tenant in
    ``OAF-On-Behalf-Of`` and to nothing else (``gateway_context``), so the isolation its suite
    proves holds only if that header is the **caller's**, whatever the caller sends. Tenant B
    calls each operation naming tenant A's trigger, with A's credential hash and tenant forged into
    ``OAF-On-Behalf-Of`` and ``OAF-Source: system``. The forwarded request carries B's hash and
    tenant once, B's source, the gateway's service token once, and nothing of A's or B's bearer.
    Without a bearer the same forged headers reach nothing."""
    user_a = s.identity.add_user(f"{new_id('usr')}@example.com", "Ana")
    tenant_a = new_id("ten")
    bearer_a, ctx_a = s.identity.issue("session", tenant_a, user_a, timedelta(hours=1))
    bearer_b, ctx_b = s.session()
    assert ctx_b.tenant_id != tenant_a
    hash_a = ctx_a.credential_hash.get_secret_value()
    forged = {"OAF-On-Behalf-Of": f"{hash_a};{tenant_a}", "OAF-Source": "system"}
    path = "/v1" + template.format(trigger_id="trg_" + "a" * 32)
    body = {"input": {}} if method in ("POST", "PATCH") else None

    nobody = s.client.request(
        method, path, headers={**forged, "Authorization": f"Service {TOKEN}"}, json=body
    )
    assert nobody.json()["error"]["code"] == "auth.unauthenticated", operation_id
    assert s.triggers.seen == []

    reply = s.client.request(
        method, path, headers={**forged, "Authorization": f"Bearer {bearer_b}"}, json=body
    )
    assert reply.status_code == 202, reply.text
    sent = s.triggers.seen[-1]
    assert (sent.method, sent.url.host, sent.url.path) == (method, "triggers.internal", path)
    assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]
    assert sent.headers.get_list("oaf-on-behalf-of") == [
        f"{ctx_b.credential_hash.get_secret_value()};{ctx_b.tenant_id}"
    ]
    assert sent.headers.get_list("oaf-source") == [ctx_b.source]
    headers = str(sent.headers)
    for absent in (hash_a, tenant_a, bearer_a.get_secret_value(), bearer_b):
        assert absent not in headers


def test_hooks_forwarded_without_credential_and_exempt_from_unauthenticated_limit(
    s: Setup,
) -> None:
    """A webhook call reaches ``oaf-triggers`` with no credential: the gateway resolves nobody,
    passes the body and the ``OAF-Webhook-*`` headers on byte for byte, withholds any platform
    credential the sender attached, and answers with the upstream's status and body. It is not
    counted against the unauthenticated 60 a minute, in either direction."""
    body = b'{"event": "push",  "n": [1, 2]}'  # spacing kept: a signature covers the raw bytes
    reply = s.hook(
        body,
        **{
            "OAF-Webhook-Key": HEADER_KEY,
            "Authorization": "Bearer planted-platform-bearer",
            "Cookie": "oaf_session=planted-cookie",
            "OAF-On-Behalf-Of": "f" * 64 + ";ten_1",
            "OAF-Source": "system",
        },
    )
    assert reply.status_code == 202, reply.text
    assert reply.json() == {"run_id": "run_1", "status_url": "/v1/runs/run_1"}
    sent = s.triggers.seen[-1]
    assert (sent.method, sent.url.host, sent.url.path) == (
        "POST",
        "triggers.internal",
        f"/v1/hooks/{HOOK_TOKEN}",
    )
    assert sent.content == body
    assert sent.headers["oaf-webhook-signature"] == SIGNATURE
    assert sent.headers["oaf-webhook-timestamp"] == TIMESTAMP
    assert sent.headers["oaf-webhook-key"] == HEADER_KEY
    assert sent.headers["idempotency-key"] == "delivery-1"
    assert sent.headers["content-type"] == "application/json"
    for withheld in ("authorization", "cookie", "oaf-on-behalf-of", "oaf-source"):
        assert withheld not in sent.headers, withheld
    assert sent.headers.get_list("x-forwarded-for") == ["testclient"]
    assert s.identity.resolved == 0  # no credential was read

    # Past the unauthenticated limit, and the unauthenticated budget is still whole afterwards.
    for n in range(100):
        assert (n, s.hook().status_code) == (n, 202)
    for n in range(60):
        assert (n, s.client.get("/v1/auth/sign-in-options").status_code) == (n, 202)
    assert s.client.get("/v1/auth/sign-in-options").status_code == 429
    assert s.hook().status_code == 202  # and the reverse: 60 spent there is nothing here


def test_hooks_limited_per_client_address_at_1200_a_minute(s: Setup) -> None:
    """P2-G6: 1,200 webhook calls per minute per client address, then 429 ``api.rate_limited``
    with ``Retry-After``, never forwarded; the next window starts afresh."""
    assert Settings().rate_limit_per_hook_address == 1200
    for n in range(1200):
        assert (n, s.hook().status_code) == (n, 202)
    count = len(s.triggers.seen)
    refused = s.hook()
    assert (refused.status_code, refused.json()["error"]["code"]) == (429, "api.rate_limited")
    assert refused.json()["error"]["details"]["scope"] == "address"
    assert 1 <= int(refused.headers["retry-after"]) <= 60
    assert len(s.triggers.seen) == count
    s.clock.advance(timedelta(seconds=60))
    assert s.hook().status_code == 202


def test_hook_body_capped_at_oaf_triggers_limit(s: Setup) -> None:
    """A body up to 1 MiB (``oaf-triggers``' ``WEBHOOK_BODY_MAX_BYTES``) is forwarded whole; one
    byte more is 413 ``webhook.payload_too_large`` and never forwarded, whether the size is
    declared or only found while reading."""
    assert FORWARD_BODY_LIMIT == WEBHOOK_BODY_MAX_BYTES == 1024 * 1024
    exact = b"a" * WEBHOOK_BODY_MAX_BYTES
    assert s.hook(exact).status_code == 202
    assert s.triggers.seen[-1].content == exact
    count = len(s.triggers.seen)

    over = exact + b"a"
    declared = s.hook(over)
    assert (declared.status_code, declared.json()["error"]["code"]) == (
        413,
        "webhook.payload_too_large",
    )

    def chunks() -> Iterator[bytes]:
        for start in range(0, len(over), 65536):
            yield over[start : start + 65536]

    streamed = s.client.post(f"/v1/hooks/{HOOK_TOKEN}", content=chunks())
    assert (streamed.status_code, streamed.json()["error"]["code"]) == (
        413,
        "webhook.payload_too_large",
    )
    assert len(s.triggers.seen) == count


def test_webhook_body_and_signature_headers_never_logged(
    s: Setup, caplog: pytest.LogCaptureFixture
) -> None:
    """Nothing the sender wrote reaches a log record at any level, on a forwarded call, a refused
    one or one whose upstream is down."""
    caplog.set_level(logging.DEBUG)
    marker = "planted-webhook-body-3f9a"
    body = f'{{"secret_field": "{marker}"}}'.encode()
    assert s.hook(body, **{"OAF-Webhook-Key": HEADER_KEY}).status_code == 202
    assert s.triggers.seen[-1].content == body  # it was forwarded, not dropped
    assert s.hook(body + b" " * WEBHOOK_BODY_MAX_BYTES).status_code == 413
    s.triggers.down = True
    down = s.hook(body, **{"OAF-Webhook-Key": HEADER_KEY})
    assert (down.status_code, down.json()["error"]["code"]) == (503, "platform.unavailable")
    logged = caplog.text + "".join(
        f"{r.getMessage()} {r.args!r} {r.__dict__!r}" for r in caplog.records
    )
    for planted in (marker, SIGNATURE, HEADER_KEY):
        assert planted not in logged, planted


def test_hooks_answer_post_alone_and_refuse_dot_segments(s: Setup) -> None:
    """``receiveWebhook`` is ``POST``; any other method is 405 here, and a dot segment never
    reaches the upstream under a path nobody checked."""
    for method in ("GET", "PUT", "DELETE", "PATCH"):
        reply = s.client.request(method, f"/v1/hooks/{HOOK_TOKEN}")
        assert (method, reply.status_code) == (method, 405)
    dotted = s.client.post("/v1/hooks/x/%2e%2e/triggers")
    assert (dotted.status_code, dotted.json()["error"]["code"]) == (404, "request.not_found")
    assert s.triggers.seen == []


def test_operator_inbound_email_forwarded_to_oaf_triggers_for_the_operator_alone(s: Setup) -> None:
    """``GET`` and ``PUT /v1/operator/inbound-email`` (M11 section 3, session (operator)) reach
    ``oaf-triggers`` only for the installation operator with a recent second factor, the check the
    egress allowlist's forward makes (Ruling N2): nobody signed in, a member and an operator whose
    second factor is stale are refused here and the upstream never sees them. The forward carries
    the gateway's service token and the operator's credential hash, never the bearer."""
    path = "/v1/operator/inbound-email"
    assert s.client.get(path).json()["error"]["code"] == "auth.unauthenticated"
    member, _ = s.session()
    stale, _ = s.session(operator=True)
    for bearer, code in ((member, "auth.operator_required"), (stale, "auth.step_up_required")):
        for method in ("GET", "PUT"):
            reply = s.client.request(
                method, path, headers={"Authorization": f"Bearer {bearer}"}, json={}
            )
            refused = (reply.status_code in (401, 403), reply.json()["error"]["code"])
            assert (method, refused) == (method, (True, code))
    assert s.triggers.seen == []
    operator, ctx = s.session(operator=True, second_factor=True)
    bearer = {"Authorization": f"Bearer {operator}"}
    for method, body in (("GET", None), ("PUT", {"mail_domain": "mail.example.com"})):
        reply = s.client.request(method, path, headers=bearer, json=body)
        assert (method, reply.status_code) == (method, 202), reply.text
        sent = s.triggers.seen[-1]
        assert (sent.method, sent.url.host, sent.url.path) == (method, "triggers.internal", path)
        assert sent.headers.get_list("authorization") == [f"Service {TOKEN}"]
        assert sent.headers["oaf-on-behalf-of"] == (
            f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"
        )
        if body is not None:
            assert sent.content == b'{"mail_domain":"mail.example.com"}'
    # Only the two methods M11 declares, and only that exact path.
    forwarded = len(s.triggers.seen)
    assert s.client.delete(path, headers=bearer).status_code == 405
    assert s.client.get(f"{path}/x", headers=bearer).status_code == 404
    assert len(s.triggers.seen) == forwarded


def test_operator_inbound_email_without_a_service_token_is_unavailable() -> None:
    s = Setup(service_token=None)
    operator, _ = s.session(operator=True, second_factor=True)
    reply = s.client.get(
        "/v1/operator/inbound-email", headers={"Authorization": f"Bearer {operator}"}
    )
    assert (reply.status_code, reply.json()["error"]["code"]) == (503, "platform.unavailable")
    assert s.triggers.seen == []


class _Body:
    """A request whose body arrives as ``chunks``; records how much of it was read and how many
    bytes the reader had been handed when it stopped."""

    def __init__(self, chunks: list[bytes], content_length: int | None = None) -> None:
        self.chunks = chunks
        self.read = 0
        headers = [] if content_length is None else [(b"content-length", b"%d" % content_length)]
        self.request = Request({"type": "http", "method": "POST", "headers": headers}, self.receive)

    async def receive(self) -> dict[str, Any]:
        chunk = self.chunks[self.read] if self.read < len(self.chunks) else b""
        self.read += 1
        return {"type": "http.request", "body": chunk, "more_body": self.read < len(self.chunks)}


async def test_capped_read_refuses_a_declared_oversize_body_without_reading_it() -> None:
    body = _Body([b"a"], content_length=WEBHOOK_BODY_MAX_BYTES + 1)
    with pytest.raises(ApiError) as refused:
        await _read_capped(body.request, WEBHOOK_BODY_MAX_BYTES, "webhook.payload_too_large")
    assert (refused.value.code, refused.value.status) == ("webhook.payload_too_large", 413)
    assert body.read == 0  # refused from the header alone


async def test_capped_read_refuses_a_chunk_before_keeping_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One oversize chunk, and a chunk that would carry the buffer past the cap, are refused
    before they are appended: the buffer never grows past the cap."""
    grown: list[int] = []
    real_extend = bytearray.extend

    class Watched(bytearray):
        def extend(self, data: Any) -> None:
            real_extend(self, data)
            grown.append(len(self))

    import oaf_api.m12_outside_doors.gateway as gateway_module

    monkeypatch.setattr(gateway_module, "bytearray", Watched, raising=False)
    cap = 1024
    for chunks in ([b"a" * (cap + 1)], [b"a" * 1000, b"a" * 25], [b"a" * cap, b"a"]):
        body = _Body(chunks)
        with pytest.raises(ApiError) as refused:
            await _read_capped(body.request, cap, "webhook.payload_too_large")
        assert refused.value.status == 413
        assert all(size <= cap for size in grown), (chunks, grown)
    assert await _read_capped(_Body([b"a" * 1000, b"a" * 24]).request, cap) == b"a" * cap


def test_hook_callers_behind_a_trusted_proxy_are_counted_separately() -> None:
    """P2-G6 behind a reverse proxy: the 1,200 is per forwarded caller once the proxy's network is
    named, so one sender cannot spend the webhook allowance of every other install tenant."""
    s = Setup(trusted_proxies=TRUSTED, peer=PROXY)
    for n in range(1200):
        assert (n, s.hook(**{"X-Forwarded-For": CALLER}).status_code) == (n, 202)
    refused = s.hook(**{"X-Forwarded-For": CALLER})
    assert (refused.status_code, refused.json()["error"]["details"]["scope"]) == (429, "address")
    assert s.hook(**{"X-Forwarded-For": OTHER}).status_code == 202


def test_with_the_setting_unset_hook_callers_on_one_proxy_share_the_1200() -> None:
    """Today's behaviour, pinned: the header is not read, so both are counted under the proxy."""
    s = Setup(peer=PROXY)
    for n in range(1200):
        assert (n, s.hook(**{"X-Forwarded-For": CALLER}).status_code) == (n, 202)
    assert s.hook(**{"X-Forwarded-For": CALLER}).status_code == 429
    assert s.hook(**{"X-Forwarded-For": OTHER}).status_code == 429
