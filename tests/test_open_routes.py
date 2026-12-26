# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which routes of the API process are served to a caller with no credential (oaf-api#147).

``ApiGateway._gate`` lets a request through whether or not it carries a credential: a route is
private only because its handler asks for the caller's context. One that forgets is public, with no
error anywhere. So this module walks every route mounted on the app ``create_app`` builds, sends
each a request with no credential, and requires ``auth.unauthenticated`` from all of them except
the ones ``OPEN`` names with a reason.

Asking the app rather than reading each route's declared dependencies is what covers a context
taken by a nested dependency, a forward whose ``before`` step refuses, and a mounted sub-app.

**What this cannot see:**

* Behind a forward to another process there is one catch-all route here, so ``/v1/auth/*``,
  ``/v1/hooks/*`` and the ``/v1/me/*`` forwards are one entry per path. What ``oaf-auth`` and
  ``oaf-triggers`` do with an unauthenticated call is theirs to test. The same goes for the internal
  listener, which is a different app.
* Whether a route in ``OPEN`` checks the proof its reason names, or what it answers with.
* Whether a refused route checks a role: this is about having a credential at all.
* A route mounted only under a setting these tests do not set, and an answer given by middleware
  before any route is matched.
* A path earlier routes shadow: the probe reaches whichever route the app would serve.
"""

import re
from collections.abc import Iterable, Iterator
from typing import Annotated

import httpx
import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from oaf_kernel.context import TenantContext, current_context
from pydantic import SecretStr
from starlette.routing import BaseRoute, Mount, Route, WebSocketRoute

from oaf_api.app import create_app
from oaf_api.settings import Settings

Key = tuple[str, str]  # (method, full path)

_FORWARDED = "DELETE GET HEAD OPTIONS PATCH POST PUT"
_TO_AUTH = "forwarded to oaf-auth, which reads the bearer itself and refuses a call without one"

# path -> (the methods open on it, why they may be). Adding an entry is the deliberate act: name
# what stands in for the credential, or why the answer is safe for anybody.
OPEN: dict[str, tuple[str, str]] = {
    "/healthz": ("GET", "liveness probe: the version and commit, no database"),
    "/readyz": ("GET", "readiness probe: whether the database answers, no data"),
    "/v1/health": ("GET", "the public health operation (M12 section 3): status and release"),
    "/v1/openapi.json": ("GET", "the public document, the same bytes for every caller"),
    "/v1/docs": ("GET", "the docs page over the public document"),
    "/v1/auth/{forwarded_path:path}": (
        _FORWARDED,
        "forwarded to oaf-auth: signing in is how a caller gets a credential, and the refresh "
        "family is authenticated by its cookie there",
    ),
    "/v1/me/two-factor": (_FORWARDED, _TO_AUTH),
    "/v1/me/two-factor/confirmation": (_FORWARDED, _TO_AUTH),
    "/v1/me/two-factor/enrollment": (_FORWARDED, _TO_AUTH),
    "/v1/me/password": (_FORWARDED, _TO_AUTH),
    "/v1/hooks/{forwarded_path:path}": (
        "POST",
        "webhook ingress forwarded to oaf-triggers, which checks the trigger's signature or key",
    ),
    "/v1/connections/oauth/callback": (
        "GET",
        "the provider's redirect back: the single-use state names the flow and its tenant",
    ),
    "/v1/files/{file_id}/content": (
        "GET PUT",
        "a signed link stands in for the credential; the tenant is the link row's",
    ),
    "/v1/trust/revocations": (
        "GET",
        "the installation's signed revocation list, public so any verifier can read it",
    ),
    "/v1/setup": ("GET", "the setup screens read it before any credential exists"),
    "/v1/setup/admin": ("POST", "creates the first user: the one-time setup token stands in"),
    "/v1/setup/recovery": ("POST", "operator recovery: the one-time recovery token stands in"),
}


def _open_keys() -> set[Key]:
    return {(method, path) for path, (methods, _) in OPEN.items() for method in methods.split()}


def _app() -> FastAPI:
    """The production app, over a database that refuses connections and upstreams that answer 200
    to anything, so a forward that lets a call through is seen to. The probes all come from one
    address, so the address limits are raised out of the way."""
    app = create_app(
        Settings(
            env="dev",
            database_url=SecretStr("postgresql://oaf_app@127.0.0.1:1/none"),
            rate_limit_per_address=1_000_000,
            rate_limit_per_hook_address=1_000_000,
        )
    )
    app.state.gateway._http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={}))
    )
    return app


def _walk(routes: Iterable[BaseRoute], prefix: str = "") -> Iterator[Key]:
    """Every route under ``routes`` with its full path. A websocket, or a mounted app whose own
    routes cannot be listed, is a key no probe can clear, so it needs an entry in ``OPEN``; a shape
    not known here fails the walk instead of being skipped."""
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:  # include_router leaves a nested router, not a flat list
            context = route.include_context  # type: ignore[attr-defined]
            yield from _walk([*inner.routes, *inner._low_priority_routes], prefix + context.prefix)
        elif isinstance(route, Mount):
            if route.routes:
                yield from _walk(route.routes, prefix + route.path)
            else:
                yield "MOUNT", prefix + route.path
        elif isinstance(route, WebSocketRoute):
            yield "WEBSOCKET", prefix + route.path
        elif isinstance(route, Route):
            for method in sorted(route.methods or {"ANY"}):
                yield method, prefix + route.path
        else:
            raise AssertionError(f"a route of a shape this walk does not know: {route!r}")


def _mounted(app: FastAPI) -> set[Key]:
    return set(_walk([*app.router.routes, *app.router._low_priority_routes]))


def _refused(client: TestClient, method: str, path: str) -> bool:
    """Whether the app refuses this route to a caller with no credential, as unauthenticated and
    for no other reason. Anything else counts as open: a 422 or a 500 means the request got past
    the point where a missing credential is refused."""
    if method in ("WEBSOCKET", "MOUNT", "ANY"):
        return False
    reply = client.request(method, re.sub(r"\{[^}]*\}", "probe", path))
    if reply.status_code != 401:
        return False
    # A HEAD answer has no body to carry the code.
    return method == "HEAD" or reply.json()["error"]["code"] == "auth.unauthenticated"


def _served_without_credential(app: FastAPI) -> set[Key]:
    client = TestClient(app, raise_server_exceptions=False)
    return {(method, path) for method, path in _mounted(app) if not _refused(client, method, path)}


def _problems(app: FastAPI) -> tuple[list[Key], list[Key]]:
    """(open with no entry in ``OPEN``, entries of ``OPEN`` that are not an open route)."""
    found, listed = _served_without_credential(app), _open_keys()
    return sorted(found - listed), sorted(listed - found)


def test_only_the_listed_routes_are_served_without_a_credential() -> None:
    unlisted, stale = _problems(_app())
    assert not unlisted, (
        "served to a caller with no credential. Take the caller's context (`ctx: Ctx`), or if the "
        f"route is meant to be public add it to OPEN with the reason: {unlisted}"
    )
    assert not stale, f"in OPEN, but gone or now refused without a credential: {stale}"


def test_the_walk_reaches_every_operation_of_the_public_document() -> None:
    """A walk that missed a router would pass the test above. The document is built by FastAPI's
    own traversal of the same app."""
    app = _app()
    documented = {
        (method.upper(), path)
        for path, item in app.openapi()["paths"].items()
        for method in item
        if method in ("get", "put", "post", "delete", "patch", "head", "options")
    }
    walked = {(method, re.sub(r":\w+\}", "}", path)) for method, path in _mounted(app)}
    assert len(documented) > 200
    assert documented <= walked


def test_a_new_route_without_a_context_is_found_wherever_it_is_mounted() -> None:
    app = _app()

    async def nested(ctx: Annotated[TenantContext, Depends(current_context)]) -> str:
        return ctx.tenant_id

    router = APIRouter()

    @router.get("/zz-open/{item_id}")
    async def forgot(item_id: str) -> dict[str, str]:
        return {"item": item_id}

    @router.post("/zz-open-with-body")
    async def forgot_with_body(body: dict[str, str], needed: int) -> dict[str, str]:
        return body

    @router.get("/zz-guarded")
    async def guarded(tenant: Annotated[str, Depends(nested)]) -> dict[str, str]:
        return {"tenant": tenant}

    @router.websocket("/zz-socket")
    async def socket() -> None: ...

    outer = APIRouter()
    outer.include_router(router, prefix="/inner")
    app.state.gateway.mount("m12_outside_doors", outer)

    sub = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    sub.add_api_route("/zz-sub", forgot, methods=["GET"])
    app.mount("/sub", sub)

    unlisted, stale = _problems(app)
    assert unlisted == [
        ("GET", "/sub/zz-sub"),
        ("GET", "/v1/inner/zz-open/{item_id}"),
        ("POST", "/v1/inner/zz-open-with-body"),
        ("WEBSOCKET", "/v1/inner/zz-socket"),
    ]
    assert not stale


def test_a_stale_entry_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(OPEN, "/v1/zz-gone", ("GET", "a route that no longer exists"))
    monkeypatch.setitem(OPEN, "/v1/tenant", ("GET", "a route that takes a context"))
    assert _problems(_app()) == ([], [("GET", "/v1/tenant"), ("GET", "/v1/zz-gone")])
