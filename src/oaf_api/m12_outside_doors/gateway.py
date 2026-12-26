# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``ApiGateway``: M12 section 2a, the public ``/v1`` gateway of ``oaf-api``.

What it puts in front of every mounted module router and every forwarded path:

1. **One error shape** (``install_error_handler``): ``X-Request-ID`` on every response, every error
   as ``{"error": {code, message, message_key, details, request_id}}`` in the caller's language.
2. **The tenant context** comes only from M1's resolver, kept on the request (``request.state``),
   never in module or global state; ``current_context`` reads it from there.
3. **CORS** for exactly the recorded UI origins (``M17.get_public_origins``);
   ``Access-Control-Allow-Credentials: true`` only on ``/<version>/auth/*``; the allowed request
   headers are the contract's (the kernel's ``CORS_ALLOWED_HEADERS``). Any CORS header an upstream
   sends is dropped.
4. **The auth-origin check** on M01's cookie-guarded operations (M01's own list, never a copy):
   exactly one ``Origin`` equal to a recorded UI origin (``auth.origin_refused``) and exactly one
   ``X-OAF-Auth: 1`` (``auth.auth_header_required``), before anything else runs.
5. **Rate limits**: a credential's requests count toward its API key and tenant limits in Postgres;
   a request with no credential counts toward its client address's limit. 429 ``api.rate_limited``
   with ``Retry-After`` and ``details`` ``{scope, retry_after_seconds}``. The address is the
   transport peer unless ``trusted_proxies`` names the network a reverse proxy sits on
   (``client_address``); unset, ``X-Forwarded-For`` is never read.
6. **Version headers**: ``Deprecation`` and ``Sunset`` on every response of a deprecated version.

``forward`` serves a path prefix from another process (Ruling I3): ``/v1/auth/`` to ``oaf-auth`` and
``/v1/operator/egress-allowlist`` to ``oaf-runner``, with the same checks first, streaming the
response back with its status and ``Set-Cookie`` unchanged. ``forward_webhooks`` serves the webhook
ingress (``/v1/hooks/`` to ``oaf-triggers``, P2-G5) with no credential and its own per-address
limit (P2-G6).
"""

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping, Sequence
from datetime import datetime
from ipaddress import IPv4Network, IPv6Network
from typing import Any, Protocol, cast
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.routing import APIRoute
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import COOKIE_GUARDED_OPERATIONS, serving_operation
from oaf_kernel.contracts.m12_gateway import (
    CORS_ALLOWED_HEADERS,
    CORS_EXPOSED_HEADERS,
    RateDecision,
)
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.errors import (
    REQUEST_ID_HEADER,
    ApiError,
    error_body,
    install_error_handler,
    preferred_language,
    request_id_of,
)
from oaf_kernel.ids import new_id
from oaf_kernel.internal.http import CLIENT_LIMITS
from oaf_kernel.internal.identity import AUTHORIZATION, ON_BEHALF_OF, SOURCE
from pydantic import SecretStr
from starlette.background import BackgroundTask
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.base import RequestResponseEndpoint
from starlette.requests import ClientDisconnect
from starlette.routing import compile_path
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from oaf_api.cookieless import cookieless, cookieless_client
from oaf_api.m12_outside_doors.client_address import client_address
from oaf_api.m12_outside_doors.rate_limit import (
    DEFAULT_RATE_LIMIT_PER_HOOK_ADDRESS,
    AddressRateLimiter,
    RateLimitedError,
)
from oaf_api.m12_outside_doors.stream_guard import TokenStreamGuard
from oaf_api.m12_outside_doors.versions import StaticApiVersions

logger = logging.getLogger(__name__)

ALLOWED_METHODS = "GET, POST, PUT, PATCH, DELETE"
# Response headers the UI may read across origins (M12 section 2a point 4); ETag among them, which
# the UI sends back as If-Match on its next write.
EXPOSED_HEADERS = ", ".join(CORS_EXPOSED_HEADERS)
PREFLIGHT_MAX_AGE = "600"
FORWARD_BODY_LIMIT = 1024 * 1024  # bytes; a forwarded request body is read whole, up to this
FORWARD_TIMEOUT = httpx.Timeout(30.0, connect=5.0)
_FORWARD_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

# Never passed on, either way (RFC 9110 section 7.6.1), plus what the gateway sets itself.
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_NOT_FORWARDED = _HOP_BY_HOP | {
    "host",
    "content-length",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    REQUEST_ID_HEADER.lower(),
}

# What a webhook forward drops on top of ``_NOT_FORWARDED``: the platform's own credential carriers.
# ``receiveWebhook`` takes no platform credential (M11 section 3), so a bearer or a session cookie
# sent to a webhook address goes no further than the gateway.
_NOT_FORWARDED_TO_HOOKS = frozenset({"authorization", "cookie"})
# The ``oaf-`` headers a webhook forward passes on unchanged: the sender's signature, timestamp and
# header key (``oaf-triggers``' ``oaf`` signature profile). Every other ``oaf-`` header is the
# platform's own and is dropped, as on every forward.
_WEBHOOK_HEADER_PREFIX = "oaf-webhook-"


# Where a forward records the upstream operation a request reaches (oaf-api#281). A forwarded route
# is one catch-all route with no operationId of its own, so without this M01's first-admin gate
# reads ``None`` for every forwarded request and cannot tell enrolment from anything else.
FORWARDED_OPERATION = "oaf.forwarded_operation"
# The first-admin gate's refusal (M01 section 2). The one resolution error a forward does not pass
# through to the upstream; see ``ApiGateway.forward``.
_ENROLMENT_REQUIRED = "auth.two_factor_enrolment_required"


def operation_of(request: Request) -> str | None:
    """The operationId a request reaches: its route's own, or on a forward the upstream's."""
    own: str | None = getattr(request.scope.get("route"), "operation_id", None)
    if own is not None:
        return own
    forwarded = request.scope.get(FORWARDED_OPERATION)
    return forwarded if isinstance(forwarded, str) else None


class Identity(Protocol):
    """What the gateway uses of M01: the resolver, the liveness re-check and the operator check."""

    async def resolve(self, request: Request) -> TenantContext | None: ...

    async def is_credential_live(self, ctx: TenantContext) -> bool: ...

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class OriginSource(Protocol):
    """What the gateway uses of M17."""

    async def get_public_origins(self) -> PublicOrigins: ...


class TenantRateLimiter(Protocol):
    async def check(self, ctx: TenantContext) -> RateDecision: ...


# Extra headers a forward's ``before`` step sets on the forwarded request (replacing the caller's).
Before = Callable[[Request, TenantContext | None], Awaitable[Mapping[str, str] | None]]


def _single(headers: Headers, name: str) -> str | None:
    """The header's value when it is sent exactly once, else None."""
    values = headers.getlist(name)
    return values[0] if len(values) == 1 else None


# oaf-auth's operations authenticated by the refresh cookie alone (routes_auth: refreshSession,
# logout, logoutEverywhere), which the forward does not resolve a bearer for (oaf-api#610).
_COOKIE_AUTHENTICATED = frozenset({"refreshSession", "logout", "logoutEverywhere"})


class _Edge:
    """Pure ASGI middleware, outermost: CORS for the recorded UI origins and the version's
    deprecation headers on every response, errors and 404s included; preflights answered here."""

    def __init__(self, app: ASGIApp, gateway: "ApiGateway") -> None:
        self.app = app
        self.gateway = gateway

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        gateway = self.gateway
        request_headers = Headers(scope=scope)
        path: str = scope["path"]
        version = path.split("/")[1] if path.startswith("/") else ""
        extra = dict(gateway.versions.response_headers(version))
        origin = _single(request_headers, "origin")
        allowed = origin is not None and origin in await gateway.ui_origins()
        if allowed:
            assert origin is not None
            extra["Access-Control-Allow-Origin"] = origin
            if path.startswith(f"/{version}/auth/"):
                extra["Access-Control-Allow-Credentials"] = "true"
            if scope["method"] == "OPTIONS" and "access-control-request-method" in request_headers:
                extra["Access-Control-Allow-Methods"] = ALLOWED_METHODS
                extra["Access-Control-Allow-Headers"] = ", ".join(CORS_ALLOWED_HEADERS)
                extra["Access-Control-Max-Age"] = PREFLIGHT_MAX_AGE
                extra["Vary"] = "Origin"
                incoming = request_headers.get(REQUEST_ID_HEADER, "")
                extra[REQUEST_ID_HEADER] = incoming if _safe_request_id(incoming) else new_id("req")
                await Response(status_code=204, headers=extra)(scope, receive, send)
                return
            extra["Access-Control-Expose-Headers"] = EXPOSED_HEADERS
        # A preflight from any other origin goes on to the app, which answers it in the one error
        # shape (405 on a route without OPTIONS, 404 on an unknown path) with no CORS header.

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name in [k for k in headers if k.lower().startswith("access-control-")]:
                    del headers[name]  # only the gateway speaks CORS
                for name, value in extra.items():
                    headers[name] = value
                if allowed:
                    headers.add_vary_header("Origin")
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _safe_request_id(value: str) -> bool:
    return 0 < len(value) <= 64 and all(c.isalnum() or c in "._-" for c in value)


class ApiGateway:
    """``Gateway`` (M12 section 2a) for ``oaf-api``."""

    def __init__(
        self,
        *,
        identity: Identity,
        setup: OriginSource,
        rate_limiter: TenantRateLimiter,
        address_limiter: AddressRateLimiter,
        clock: Callable[[], datetime],
        release: str,
        versions: StaticApiVersions | None = None,
        health_check: Callable[[], Awaitable[None]] | None = None,
        http: httpx.AsyncClient | None = None,
        service_token: SecretStr | None = None,
        hook_limiter: AddressRateLimiter | None = None,
        trusted_proxies: Sequence[IPv4Network | IPv6Network] = (),
    ) -> None:
        from oaf_api.m12_outside_doors.versions import first_release

        self.identity = identity
        self.setup = setup
        self.rate_limiter = rate_limiter
        self.address_limiter = address_limiter
        # P2-G6: /v1/hooks/* is exempt from the unauthenticated limit and counted here instead.
        self.hook_limiter = hook_limiter or AddressRateLimiter(
            clock, per_address=DEFAULT_RATE_LIMIT_PER_HOOK_ADDRESS
        )
        # The networks ``X-Forwarded-For`` is believed from (``settings.trusted_proxies``).
        # **Empty here on purpose**: with no proxy configured the header is never read, so an
        # install that is reached directly behaves as it did before the setting existed.
        self.trusted_proxies = tuple(trusted_proxies)
        self.clock = clock
        self.release = release
        self.versions = versions or first_release()
        self.stream_guard = TokenStreamGuard(identity, clock)
        # M12 section 2a point 5: the list is M01's, never a copy.
        self.guarded_operations: frozenset[str] = COOKIE_GUARDED_OPERATIONS
        self._health_check = health_check
        self._http = http
        self._service_token = service_token
        self._app: FastAPI | None = None

    @property
    def _http(self) -> httpx.AsyncClient | None:
        return self._forward_client

    @_http.setter
    def _http(self, client: httpx.AsyncClient | None) -> None:
        # One client forwards for every caller, so it never keeps a cookie jar (oaf-api#610): a jar
        # here sent the last refresh cookie oaf-auth set on any later forward that carried none,
        # signing that caller in as somebody else and closing the other person's sign-in. Every
        # client assigned here is held to it, the one made in ``_proxy`` and an injected one alike.
        self._forward_client = cookieless(client) if client is not None else None

    # --- Gateway -----------------------------------------------------------------------------

    def install(self, app: FastAPI) -> None:
        # Middleware added later wraps the earlier ones. An unhandled exception is normally
        # answered by Starlette's outermost layer, outside CORS and the request id; answering it
        # here, innermost, keeps the 500 in the one error shape with both.
        @app.middleware("http")
        async def answer_unhandled(
            request: Request, call_next: RequestResponseEndpoint
        ) -> Response:
            try:
                return await call_next(request)
            except ClientDisconnect:
                raise  # the client went away; not a server error
            except Exception as exc:
                logger.error("unhandled error", exc_info=exc)
                handler = cast(
                    Callable[[Request, Exception], Awaitable[Response]],
                    app.exception_handlers[Exception],
                )
                return await handler(request, exc)

        install_error_handler(app)  # the request-id middleware and the error envelope
        app.add_exception_handler(RateLimitedError, _render_rate_limited)
        app.dependency_overrides[current_context] = self._current_context
        app.add_middleware(_Edge, gateway=self)  # added last, so outermost
        self._app = app
        own = APIRouter()
        own.add_api_route("/health", self._health, methods=["GET"], operation_id="getHealth")
        self.mount("m12_outside_doors", own)

    def mount(self, module: str, router: APIRouter, version: str = "v1") -> None:
        app = self._require_app()
        app.include_router(router, prefix=f"/{version}", dependencies=[Depends(self._gate)])
        app.openapi_schema = None  # regenerate the document with the new routes

    def forward(
        self,
        prefix: str,
        upstream: str,
        *,
        before: Before | None = None,
        operations: APIRouter | None = None,
        methods: Sequence[str] | None = None,
    ) -> None:
        """Serve ``prefix`` (a path, or everything under it when it ends in ``/``) from
        ``upstream``. ``operations`` declares the upstream's operations (paths under the version,
        as in ``mount``), so the auth-origin check knows which operation a request reaches.
        ``methods`` narrows an exact path to the methods its operations have (the rest answer
        405 here); by default every method is forwarded.

        The same operation is recorded on the request (``FORWARDED_OPERATION``, read through
        ``operation_of``) before the caller is resolved, so M01's first-admin gate applies to the
        forwarded operations as it does to the mounted ones (oaf-api#281): a request whose bearer
        is a session held to enrolment reaches ``startTwoFactorEnrollment``,
        ``confirmTwoFactorEnrollment``, ``logout``, ``refreshSession`` and ``logoutEverywhere`` on
        ``oaf-auth`` and is refused ``auth.two_factor_enrolment_required`` on every other forwarded
        route, and on any path the declaration does not name. A request with **no** bearer resolves
        to no caller and is forwarded; ``oaf-auth`` gates the refresh family on its own
        cookie-authenticated operations.

        That refusal is raised here rather than kept on the request. Every other resolution error
        still is kept and the request still forwarded, as before: the upstream checks the
        credential itself, and a forward that refused, say, a suspended tenant's ``logout`` would be
        a behaviour change nobody asked this to make. The gate is different because ``oaf-auth``
        does not apply it to a bearer -- for a session it is the API's, decided in the database
        through A46 and A139 -- so a refusal swallowed here is a refusal nobody makes.
        """
        app = self._require_app()
        version = prefix.split("/")[1]
        declared = [
            _Declared(f"/{version}{route.path}", route.methods or (), route.operation_id)
            for route in (operations.routes if operations is not None else [])
            if isinstance(route, APIRoute)
        ]

        async def endpoint(request: Request) -> Response:
            _refuse_dot_segments(request.scope["path"])
            operation = _operation_of(declared, request.scope)
            await self._check_origin(request, operation)
            request.scope[FORWARDED_OPERATION] = operation
            # oaf-api#610: the cookie-authenticated operations are never decided by a bearer here.
            # The refresh after an access token expires carries that expired token; it, and the
            # logouts, are authenticated by oaf-auth from the cookie (the bearer still goes
            # upstream, where logout revokes it). They are limited per address, like a call with no
            # bearer.
            if operation in _COOKIE_AUTHENTICATED:
                request.state.oaf_context = None
                request.state.oaf_resolved = True
                ctx = None
            else:
                ctx = await self._resolve(request)
            refused: ApiError | None = getattr(request.state, "oaf_auth_error", None)
            if refused is not None and refused.code == _ENROLMENT_REQUIRED:
                raise refused
            await self._limit(request, ctx)
            extra = (await before(request, ctx)) if before is not None else None
            return await self._proxy(request, upstream, extra or {})

        paths = [f"{prefix}{{forwarded_path:path}}"] if prefix.endswith("/") else [prefix]
        for path in paths:
            app.add_api_route(
                path,
                endpoint,
                methods=list(methods) if methods is not None else _FORWARD_METHODS,
                include_in_schema=False,
            )

    def forward_webhooks(
        self, prefix: str, upstream: str, *, operations: APIRouter | None = None
    ) -> None:
        """Serve the webhook ingress under ``prefix`` (ending in ``/``) from ``upstream``
        (M11 ``receiveWebhook``, P2-G5), ``POST`` only.

        Unlike ``forward``, **no caller is resolved**: the call carries no platform credential and
        is authenticated by the trigger's signature or header key in the upstream, so nothing here
        reads an ``Authorization`` header or a cookie, and neither is passed on. The request counts
        toward its client address's webhook limit (``hook_limiter``, 1,200 a minute, P2-G6), never
        the unauthenticated 60. The body and the ``OAF-Webhook-*`` headers are passed on unchanged
        and never read or logged; a body over ``FORWARD_BODY_LIMIT`` (1 MiB, the same as
        ``oaf-triggers``' ``WEBHOOK_BODY_MAX_BYTES``) is ``webhook.payload_too_large`` here.
        """
        app = self._require_app()
        if not prefix.endswith("/"):
            raise ValueError("a webhook forward serves everything under a prefix ending in '/'")
        version = prefix.split("/")[1]
        declared = [
            _Declared(f"/{version}{route.path}", route.methods or (), route.operation_id)
            for route in (operations.routes if operations is not None else [])
            if isinstance(route, APIRoute)
        ]

        async def endpoint(request: Request) -> Response:
            _refuse_dot_segments(request.scope["path"])
            request.scope[FORWARDED_OPERATION] = _operation_of(declared, request.scope)
            await self.hook_limiter.check(self.client_address(request))
            return await self._proxy(
                request,
                upstream,
                {},
                dropped=_NOT_FORWARDED_TO_HOOKS,
                passed_prefix=_WEBHOOK_HEADER_PREFIX,
                too_large="webhook.payload_too_large",
            )

        app.add_api_route(
            f"{prefix}{{forwarded_path:path}}", endpoint, methods=["POST"], include_in_schema=False
        )

    def operator_forward(self) -> Before:
        """``before`` for the operator routes forwarded to ``oaf-runner`` (Ruling N2): the gateway
        checks the operator with a recent second factor, then calls with ``oaf-api``'s service
        token and the operator's credential hash (ADR 0020)."""

        async def before(request: Request, ctx: TenantContext | None) -> Mapping[str, str]:
            if ctx is None:
                raise self._unauthenticated(request)
            await self.identity.require_operator(ctx, recent_second_factor=True)
            if self._service_token is None:
                raise ApiError("platform.unavailable", status=503)
            return {
                AUTHORIZATION: f"Service {self._service_token.get_secret_value()}",
                ON_BEHALF_OF: f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}",
                SOURCE: ctx.source,
            }

        return before

    def signed_in_forward(self) -> Before:
        """``before`` for public paths forwarded to another service that takes ADR 0020 calls (the
        run paths to ``oaf-orchestrator``, M09 section 3): any signed-in caller, called with
        ``oaf-api``'s service token and the caller's credential hash. The caller's own bearer is
        replaced, never passed on: the upstream admits the gateway's service identity alone, and
        decides from the forwarded credential what the caller may do."""

        async def before(request: Request, ctx: TenantContext | None) -> Mapping[str, str]:
            if ctx is None:
                raise self._unauthenticated(request)
            if self._service_token is None:
                raise ApiError("platform.unavailable", status=503)
            return {
                AUTHORIZATION: f"Service {self._service_token.get_secret_value()}",
                ON_BEHALF_OF: f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}",
                SOURCE: ctx.source,
            }

        return before

    # --- the checks --------------------------------------------------------------------------

    async def ui_origins(self) -> list[str]:
        try:
            origins = (await self.setup.get_public_origins()).ui_origins
        except Exception as exc:  # no recorded origins is no cross-origin access
            logger.error("could not read the recorded UI origins", exc_info=exc)
            return []
        return [o for o in origins if o and o != "*"]

    async def _check_origin(self, request: Request, operation: str | None) -> None:
        if operation not in self.guarded_operations:
            return
        origin = _single(request.headers, "origin")
        if origin is None or origin not in await self.ui_origins():
            raise ApiError("auth.origin_refused", status=403)
        if _single(request.headers, "x-oaf-auth") != "1":
            raise ApiError("auth.auth_header_required", status=403)

    async def _resolve(self, request: Request) -> TenantContext | None:
        """The caller's context, kept on this request; ``None`` when there is no credential."""
        try:
            ctx = await self.identity.resolve(request)
        except ApiError as exc:
            request.state.oaf_auth_error = exc
            ctx = None
        if ctx is not None:
            ctx = ctx.model_copy(update={"request_id": request_id_of(request)})
        request.state.oaf_context = ctx
        request.state.oaf_resolved = True
        return ctx

    def client_address(self, request: Request) -> str:
        """The address this request is counted under (M12 section 2a point 5): the transport peer,
        or what a trusted proxy says when ``trusted_proxies`` names the network it is on. The one
        read of the caller's address in the gateway, so the two address-keyed limits and the
        forwarded header cannot drift apart."""
        return client_address(request, self.trusted_proxies)

    async def _limit(self, request: Request, ctx: TenantContext | None) -> None:
        if ctx is not None:
            await self.rate_limiter.check(ctx)
            return
        await self.address_limiter.check(self.client_address(request))

    async def _gate(self, request: Request) -> AsyncIterator[None]:
        """In front of every mounted route: the auth-origin check on M01's guarded operations,
        then the caller's context and its rate limits, and then the operation the request is
        serving bound as ``CURRENT_OPERATION`` for the handler (``serving_operation``; M01's
        phase 3 amendment, R12, R32). M1 reads it for the two credentials confined to operations
        -- the meta assistant's run and an undo context -- and refuses them while it is unset, so
        without it neither could be admitted to any route."""
        operation = getattr(request.scope.get("route"), "operation_id", None)
        await self._check_origin(request, operation)
        ctx = await self._resolve(request)
        await self._limit(request, ctx)
        if operation is None:
            yield
            return
        with serving_operation(operation):
            yield

    def _unauthenticated(self, request: Request) -> ApiError:
        error: ApiError | None = getattr(request.state, "oaf_auth_error", None)
        return error or ApiError("auth.unauthenticated", status=401)

    async def _current_context(self, request: Request) -> TenantContext:
        if not getattr(request.state, "oaf_resolved", False):
            await self._resolve(request)
        ctx: TenantContext | None = request.state.oaf_context
        if ctx is None:
            raise self._unauthenticated(request)
        return ctx

    # --- M12's own operation -----------------------------------------------------------------

    async def _health(self) -> dict[str, str]:
        if self._health_check is not None:
            await self._health_check()
        return {"status": "ok", "version": self.release}

    # --- forwarding --------------------------------------------------------------------------

    async def _proxy(
        self,
        request: Request,
        upstream: str,
        extra: Mapping[str, str],
        *,
        dropped: frozenset[str] = frozenset(),
        passed_prefix: str | None = None,
        too_large: str = "request.too_large",
    ) -> Response:
        """Forward ``request`` to ``upstream``. ``dropped`` names request headers withheld on top
        of ``_NOT_FORWARDED``; ``passed_prefix`` names the one family of ``oaf-`` headers passed on
        (every other ``oaf-`` header is the platform's own and never is); ``too_large`` is the code
        a body over ``FORWARD_BODY_LIMIT`` is refused with."""
        http = self._client()
        body = await _read_capped(request, FORWARD_BODY_LIMIT, too_large)
        replaced = {name.lower() for name in extra}
        headers: list[tuple[str, str]] = [
            (name, value)
            for name, value in request.headers.items()
            if name not in _NOT_FORWARDED
            and name not in dropped
            and (
                not name.startswith("oaf-")
                or (passed_prefix is not None and name.startswith(passed_prefix))
            )
            and name not in replaced
            and name not in _listed_in_connection(request.headers)
        ]
        headers.extend(extra.items())
        headers.append((REQUEST_ID_HEADER, request_id_of(request)))
        if request.client is not None:
            # The resolved address, so the gateway never gives two answers to one question: what
            # it counts a request under is what it tells a downstream service the caller is.
            headers.append(("X-Forwarded-For", self.client_address(request)))
        url = upstream.rstrip("/") + quote(request.scope["path"])
        if httpx.URL(url).path != httpx.URL(upstream).path.rstrip("/") + request.scope["path"]:
            # Whatever the client would change, the path checked must be the path forwarded.
            raise ApiError("request.not_found", status=404)
        query = request.scope.get("query_string", b"")
        if query:
            url += "?" + query.decode("latin-1")
        outgoing = http.build_request(request.method, url, headers=headers, content=body)
        try:
            answer = await http.send(outgoing, stream=True)
        except httpx.HTTPError:
            raise ApiError("platform.unavailable", status=503) from None
        response = StreamingResponse(
            _relay(answer), status_code=answer.status_code, background=BackgroundTask(answer.aclose)
        )
        response.raw_headers = [
            (name.lower(), value)
            for name, value in answer.headers.raw
            if name.lower().decode("latin-1") not in _HOP_BY_HOP
            and name.lower() != REQUEST_ID_HEADER.lower().encode()
        ]
        return response

    async def read_upstream(
        self, request: Request, url: str, headers: Mapping[str, str]
    ) -> tuple[int, Any]:
        """One ``GET`` from an upstream for a forward's ``before`` step: its status and its JSON
        body (``None`` when it is not JSON). ``headers`` are the ones the step forwards with, so
        the upstream decides it for the same caller; nothing of the request is passed on but its
        id. An upstream that does not answer is ``platform.unavailable``."""
        try:
            answer = await self._client().get(
                url, headers={**headers, REQUEST_ID_HEADER: request_id_of(request)}
            )
        except httpx.HTTPError:
            raise ApiError("platform.unavailable", status=503) from None
        try:
            return answer.status_code, answer.json()
        except ValueError:
            return answer.status_code, None

    def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            # The kernel's limits: an idle connection is dropped well before the upstream closes it.
            # At httpx's own 5 s, uvicorn's too, a call could go out on a closing connection and be
            # answered 503 with nothing down (oaf-api#124).
            self._http = cookieless_client(
                timeout=FORWARD_TIMEOUT, limits=CLIENT_LIMITS, follow_redirects=False
            )
        return self._http

    def _require_app(self) -> FastAPI:
        if self._app is None:
            raise RuntimeError("install the gateway on an app first")
        return self._app

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()


def _refuse_dot_segments(path: str) -> None:
    """Refuse a forwarded path with a ``.`` or ``..`` segment (decoded ones included).

    The HTTP client removes dot segments when it builds the upstream URL, so
    ``/v1/auth/x/../refresh`` would reach ``/v1/auth/refresh`` without being named as that
    operation by the check here.
    """
    if any(segment in (".", "..") for segment in path.split("/")):
        raise ApiError("request.not_found", status=404)


class _Declared:
    """One declared upstream operation: its full path, methods and operation id."""

    def __init__(self, path: str, methods: Iterable[str], operation_id: str | None) -> None:
        self.regex, _, _ = compile_path(path)
        self.methods = {m.upper() for m in methods}
        self.operation_id = operation_id


def _operation_of(routes: Iterable[_Declared], scope: Scope) -> str | None:
    """The operation id of the declared route a request reaches. A route that matches the path
    but not the method names it too, and so does the path with its trailing slashes removed. Dot
    segments never get this far (``_refuse_dot_segments``), so the path matched here is the path
    the upstream receives."""
    path: str = scope["path"]
    if path.endswith("/") and path.rstrip("/"):
        scope = {**scope, "path": path.rstrip("/")}
    found: str | None = None
    for route in routes:
        if route.regex.match(scope["path"]) is None:
            continue
        if scope["method"].upper() in route.methods:
            return route.operation_id
        if found is None:
            found = route.operation_id
    return found


def _listed_in_connection(headers: Headers) -> set[str]:
    return {
        token.strip().lower()
        for value in headers.getlist("connection")
        for token in value.split(",")
        if token.strip()
    }


async def _read_capped(request: Request, cap: int, code: str = "request.too_large") -> bytes:
    """The body, at most ``cap`` bytes; more is 413 ``code``. A declared ``Content-Length`` over
    the cap is refused before a byte is read, and each chunk is checked before it is kept, so the
    buffer never holds more than ``cap`` bytes."""
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > cap:
        raise ApiError(code, status=413)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > cap:
            raise ApiError(code, status=413)
        body.extend(chunk)
    return bytes(body)


async def _relay(answer: httpx.Response) -> AsyncIterator[bytes]:
    async for chunk in answer.aiter_raw():
        yield chunk


async def _render_rate_limited(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RateLimitedError)
    request_id = request_id_of(request)
    language = preferred_language(request.headers.get("accept-language"))
    body = error_body(exc.code, language=language, request_id=request_id, details=exc.details)
    return JSONResponse(
        body,
        status_code=exc.status,
        headers={"Retry-After": str(exc.retry_after_seconds), REQUEST_ID_HEADER: request_id},
    )
