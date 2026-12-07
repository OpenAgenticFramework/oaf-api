# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's OAuth connections: the tenant's own apps, the consent, and the refresh (contract M05
sections 2 and 3; rulings R6, R18, R28, R29; P3S-2; oaf-api#43, phase 3 Task 2a).

**Only the tenant's own OAuth app** in phase 3 (P3S-2, C77): ``startConnectionOAuth`` takes
``oauth_app = "tenant"``; ``platform`` -- and anything else -- answers ``oauth_app.not_found``,
because no table or setting holds a platform app's client secret.

**The consent, in four steps, and the order is the point.**

1. ``startConnectionOAuth`` (``connection.manage``) records an ``oauth_flows`` row found later by
   the **sha256 of its state**, never the state, for at most 10 minutes; creates the connection's
   empty ``oauth_token_set`` secret when it has none, so the callback only ever replaces it; and
   answers the provider's authorize URL with a PKCE challenge (S256).
2. ``completeConnectionOAuth`` arrives with **no credential**. ``m05_tools.consume_oauth_flow``
   (A39) finds the flow by the state's hash, refuses an unknown, expired or consumed one with one
   error, marks it consumed (**single use**) and answers a ``job`` credential **bound to that flow**
   (A95), which M1 admits only for ``secret.use`` of the app's client secret and ``secret.replace``
   of the connection's token set.
3. The code is exchanged through M10's egress proxy in mode ``oauth_exchange``, with **no tenant
   credential**, POST only, to the token endpoint the flow recorded (R18, R28).
4. The tokens are stored through ``M03.replace_secret_value`` under the bound credential, which M1
   revokes in that store's own transaction; if anything ends the callback first, it is revoked
   then. A replayed callback URL finds a consumed flow and changes nothing.

**The PKCE verifier** is ``HMAC-SHA256(pkce_secret, "oaf-pkce-v2" || state)``, where
``pkce_secret`` is 32 random bytes the start writes into the flow row and A39 answers to the
callback alone. It is never derived from the client secret, so an attacker who knows the client
secret and intercepts the provider's redirect (code and state) still cannot compute it, and one who
reads the flow row lacks the state. ``oauth_flows.pkce_verifier_id`` names no M3 secret: it is the
flow's own id.

**The latest flow wins.** Each start records its flow on the connection
(``pending_oauth_flow_id``) under the connection's row lock; the callback stores the tokens, and
which app they came from, in one transaction under that lock, and only for that flow. An earlier
flow is refused and changes nothing.

**The refresh** (R6) is a job keyed on the connection: ``oaf.enqueue_oauth_refresh`` (one) or
``oaf.enqueue_due_oauth_refreshes`` (every connection expiring within 10 minutes), taken by the
refresh worker (``refresh_worker.py``) under a ``job`` credential bound to that one connection. The
token request goes through ``M10.proxy_fetch`` (R18). A refusal by the provider marks the
connection ``needs_attention`` (``refresh_failed``) and is not retried; an unreachable provider is
retried by the job, and its last attempt marks the connection too.

**No secret leaves this file** except into M3 or into the one token request: the client secret,
the code, the verifier and the tokens are ``SecretStr`` from the moment they are read, and no log,
audit entry, event or error carries one.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import uuid
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import urlencode, urlsplit

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m10_runner import (
    EGRESS_UNREACHABLE,
    OAuthExchangeRequest,
    OutboundRequest,
    OutboundResponse,
)
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db import bind_credential, no_tenant_transaction, scoped_transaction
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams, encode_cursor
from pydantic import BaseModel, SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.kinds import KINDS as CATALOGUE
from oaf_api.m05_tools.kinds import KindDefinition
from oaf_api.m05_tools.service import (
    MANAGE,
    SCHEMA,
    USE,
    ConnectionAudit,
    ConnectionAuthorizer,
    ConnectionSecretUse,
    PostgresConnections,
    _keyset,
    _row_uuid,
    _target,
    _ten,
)
from oaf_api.m05_tools.types import (
    CreateOAuthAppRequest,
    OAuthApp,
    SetupNeeded,
    StartConnectionOAuthRequest,
)

__all__ = [
    "CALLBACK_PATH",
    "KIND_OAUTH",
    "OAUTH_APP_MANAGE",
    "PROVIDERS",
    "OAuthCompletion",
    "OAuthService",
    "OAuthTokenEndpoint",
    "RefreshUnavailable",
    "RunnerTokenEndpoint",
    "TokenRunner",
    "pkce_verifier",
]

logger = logging.getLogger(__name__)

OAUTH_APP_MANAGE = "oauth_app.manage"
#: Where the provider sends the browser back: ``completeConnectionOAuth``, under the API's own
#: public origin (M17 ``get_public_origins``).
CALLBACK_PATH = "/v1/connections/oauth/callback"
#: The audit reasons M3 records each out-of-run secret use under (6.3; contract M03 section 2).
EXCHANGE_REASON = "oauth_exchange"
REFRESH_REASON = "oauth_refresh"
#: A flow lives 10 minutes at most (R28); the database's ``CHECK`` holds the same bound.
FLOW_TTL = timedelta(minutes=10)
#: An access token whose answer names no lifetime is refreshed as if it lived an hour.
DEFAULT_TOKEN_LIFETIME = timedelta(hours=1)
#: The most a provider's answer may claim, so a nonsense ``expires_in`` cannot park a refresh.
MAX_TOKEN_LIFETIME = timedelta(days=366)

_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_PKCE_LABEL = b"oaf-pkce-v2\x00"
#: Server-held entropy per flow (review round 1): 256 bits, never the client secret.
PKCE_SECRET_BYTES = 32


@dataclass(frozen=True)
class Provider:
    """One OAuth provider's two endpoints, and the authorize parameters it needs beyond the
    standard ones (Google issues a refresh token only for ``access_type=offline``, and again only
    on ``prompt=consent``)."""

    authorize_url: str
    token_url: str
    extra: Mapping[str, str]


#: The providers of the shipped OAuth kinds (P3S-2: each through the tenant's own app).
PROVIDERS: Mapping[str, Provider] = {
    "google": Provider(
        authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
        token_url="https://oauth2.googleapis.com/token",
        extra={"access_type": "offline", "prompt": "consent"},
    ),
    "github": Provider(
        authorize_url="https://github.com/login/oauth/authorize",
        token_url="https://github.com/login/oauth/access_token",
        extra={},
    ),
}
#: Each OAuth kind's provider and the scopes its consent asks for.
KIND_OAUTH: Mapping[str, tuple[str, tuple[str, ...]]] = {
    "gmail": ("google", ("https://www.googleapis.com/auth/gmail.modify",)),
    "google_calendar": ("google", ("https://www.googleapis.com/auth/calendar",)),
    "github_oauth": ("github", ("repo", "read:user")),
}


#: The providers that take only an ``https`` redirect on a public host name, or ``localhost``.
#: GitHub takes any address the app was registered with.
HTTPS_REDIRECT_PROVIDERS = frozenset({"google"})
#: Special-use and private top-level names: never on the public suffix list Google checks.
_PRIVATE_TLDS = frozenset(
    {
        "arpa",
        "corp",
        "example",
        "home",
        "internal",
        "intranet",
        "invalid",
        "lan",
        "local",
        "localdomain",
        "onion",
        "private",
        "test",
    }
)


def redirect_accepted(origin: str) -> bool:
    """Whether a provider of ``HTTPS_REDIRECT_PROVIDERS`` takes a redirect under ``origin``:
    ``localhost`` or a loopback address on any scheme, else ``https`` on a public host name (no
    raw IP address, no single label, no private top-level name)."""
    parts = urlsplit(origin)
    host = (parts.hostname or "").rstrip(".").lower()
    if parts.scheme not in ("http", "https") or not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    labels = host.split(".")
    return (
        parts.scheme == "https"
        and len(labels) > 1
        and all(labels)
        and labels[-1] not in _PRIVATE_TLDS
    )


class RefreshUnavailable(ApiError):
    """The provider could not be reached, or answered 5xx: the job retries, nothing is marked."""

    def __init__(self) -> None:
        super().__init__("platform.unavailable", status=503)


class OAuthTokenEndpoint(Protocol):
    """The two token requests M10 carries for M5 (R18, R28).

    ``exchange`` is ``proxy_fetch`` mode ``oauth_exchange``: installation scope, **no credential**,
    one POST to the token endpoint the consumed flow recorded, no redirect followed, audited with
    the flow id. ``refresh`` is ``proxy_fetch`` under the refresh job's credential. ``form`` holds
    the code or refresh token and the client secret, so every value is a ``SecretStr``."""

    async def exchange(
        self, flow_id: str, token_url: str, form: Mapping[str, SecretStr]
    ) -> OutboundResponse: ...

    async def refresh(
        self, ctx: TenantContext, token_url: str, form: Mapping[str, SecretStr]
    ) -> OutboundResponse: ...


class TokenRunner(Protocol):
    """``RunnerInternalV1``'s two operations a token request uses (oaf-kernel#186, #188)."""

    async def oauth_exchange(self, request: OAuthExchangeRequest) -> OutboundResponse: ...

    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse: ...


#: The token endpoint's form: what every provider here takes, and JSON back (GitHub answers a
#: form unless asked otherwise).
_FORM_HEADERS = {
    "content-type": "application/x-www-form-urlencoded",
    "accept": "application/json",
}


def _form_body(form: Mapping[str, SecretStr]) -> bytes:
    """The urlencoded form, as the base64 text the models' ``Base64Bytes`` body takes."""
    raw = urlencode({k: v.get_secret_value() for k, v in form.items()}).encode()
    return base64.b64encode(raw)


class RunnerTokenEndpoint:
    """The two token requests through ``oaf-runner``'s egress proxy (R18, R28).

    * **The code exchange** is ``RunnerInternalV1.oauth_exchange`` (oaf-kernel#186): installation
      scope, **no credential bound** (the adapter refuses a call forwarding one), one POST to the
      token endpoint the consumed flow recorded, no redirect, audited with the flow id.
    * **The refresh** is ``proxy_fetch`` with route kind ``oauth`` (oaf-kernel#188), under the
      refresh job's credential, the one ``FETCH_ROUTE_OWNERS`` admits for it; POST only, no
      redirect.

    The client secret, the code, the verifier and the refresh token travel in the form body, never
    in a header. With no runner client (no service token), each answers ``platform.unavailable``.
    """

    def __init__(self, client: TokenRunner | None) -> None:
        self._client = client

    def _runner(self) -> TokenRunner:
        if self._client is None:
            raise ApiError("platform.unavailable", status=503)
        return self._client

    async def exchange(
        self, flow_id: str, token_url: str, form: Mapping[str, SecretStr]
    ) -> OutboundResponse:
        runner = self._runner()
        request = OAuthExchangeRequest(
            flow_id=flow_id, token_url=token_url, headers=_FORM_HEADERS, body=_form_body(form)
        )
        if current_tenant_context.get() is not None:  # never forward one: the mode has none
            raise ApiError("platform.internal", status=500)
        return await runner.oauth_exchange(request)

    async def refresh(
        self, ctx: TenantContext, token_url: str, form: Mapping[str, SecretStr]
    ) -> OutboundResponse:
        runner = self._runner()
        request = OutboundRequest(
            method="POST",
            url=token_url,
            route_kind="oauth",
            headers=_FORM_HEADERS,
            body=_form_body(form),
        )
        with bind_credential(ctx):
            return await runner.proxy_fetch(request)


class OAuthSecrets(Protocol):
    """M3's ``Secrets``, the calls OAuth makes, and its ``joined`` transaction."""

    async def create_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> Any: ...

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None: ...

    async def replace_secret_value(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> Any: ...

    def joined(self, conn: AsyncConnection) -> AbstractAsyncContextManager[None]:
        """Run the next M3 call inside ``conn``'s transaction (M3 checks it is ``ctx``'s tenant)."""
        ...


class PublicOriginsSource(Protocol):
    async def get_public_origins(self) -> PublicOrigins: ...


@dataclass(frozen=True)
class OAuthCompletion:
    """``completeConnectionOAuth``'s outcome: where to send the browser, and the bound credential
    the callback ran under (in process only, so a test can probe what it still reaches)."""

    redirect_to: str
    credential: TenantContext


def pkce_verifier(pkce_secret: bytes, state: str) -> str:
    """The flow's PKCE verifier (RFC 7636: 43 characters of base64url), derived from the flow's own
    32 random bytes and its state (the module docstring says why)."""
    if len(pkce_secret) != PKCE_SECRET_BYTES:
        raise ValueError("a flow's PKCE secret is 32 bytes")
    digest = hmac.new(pkce_secret, _PKCE_LABEL + state.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


def _state_invalid() -> ApiError:
    return ApiError("connection.oauth_state_invalid", status=400)


def _denied() -> ApiError:
    return ApiError("connection.oauth_denied", status=400)


def _app_not_found() -> ApiError:
    return ApiError("oauth_app.not_found", status=404)


def _app_uuid(app_id: str) -> uuid.UUID:
    try:
        return to_uuid(app_id, "oapp")
    except ApiError:
        raise _app_not_found() from None


def _tokens(answer: OutboundResponse, now: datetime) -> tuple[dict[str, SecretStr], datetime]:
    """The token set and the access token's expiry from a provider's 2xx answer; ``ValueError``
    for anything that is not one. Only ``access_token``, ``refresh_token`` and ``expires_in`` are
    read: nothing else of the answer is kept."""
    if not 200 <= answer.status < 300:
        raise ValueError("not a 2xx")
    data = json.loads(answer.body)
    if not isinstance(data, dict):
        raise ValueError("not an object")
    access = data.get("access_token")
    if not isinstance(access, str) or not access.strip() or len(access) > 16_384:
        raise ValueError("no access token")
    fields = {"access_token": SecretStr(access.strip())}
    refresh = data.get("refresh_token")
    if isinstance(refresh, str) and refresh.strip() and len(refresh) <= 16_384:
        fields["refresh_token"] = SecretStr(refresh.strip())
    lifetime = DEFAULT_TOKEN_LIFETIME
    expires_in = data.get("expires_in")
    if isinstance(expires_in, int) and not isinstance(expires_in, bool) and expires_in > 0:
        lifetime = min(timedelta(seconds=expires_in), MAX_TOKEN_LIFETIME)
    return fields, now + lifetime


def _token_set(fields: Mapping[str, SecretStr]) -> SecretValue:
    return SecretValue.model_validate({"kind": "oauth_token_set", "fields": dict(fields)})


def _tenant_of(bearer: str) -> str:
    """The tenant named by a bound job credential's value (C73: ``oafj_ten_<tenant hex>_<secret>``),
    its non-secret part: A39 answers no tenant id, and the value is what the database bound."""
    parts = bearer.split("_")
    if len(parts) != 4 or parts[0] != "oafj" or parts[1] != "ten" or len(parts[2]) != 32:
        raise ApiError("platform.internal", status=500)
    return from_uuid(uuid.UUID(hex=parts[2]), "ten")


@dataclass(frozen=True)
class _AppRow:
    row_id: uuid.UUID
    provider: str
    client_id: str
    client_secret_id: uuid.UUID
    created_by: str
    created_at: datetime

    @property
    def secret_handle(self) -> str:
        return from_uuid(self.client_secret_id, "sec")

    def view(self) -> OAuthApp:
        return OAuthApp(
            id=from_uuid(self.row_id, "oapp"),
            provider=self.provider,
            client_id=self.client_id,
            created_by=self.created_by,
            created_at=self.created_at,
        )


_APP_COLUMNS = "id, provider, client_id, client_secret_id, created_by, created_at"


def _app(record: Any) -> _AppRow:
    return _AppRow(
        row_id=record.id,
        provider=record.provider,
        client_id=record.client_id,
        client_secret_id=record.client_secret_id,
        created_by=record.created_by,
        created_at=record.created_at,
    )


class OAuthService:
    """``listOAuthApps``, ``createOAuthApp``, ``deleteOAuthApp``, ``startConnectionOAuth``,
    ``completeConnectionOAuth`` and ``Connections.refresh_access_token``."""

    def __init__(
        self,
        engine: AsyncEngine,
        connections: PostgresConnections,
        secrets_: OAuthSecrets,
        secret_use: ConnectionSecretUse,
        audit: ConnectionAudit,
        authorizer: ConnectionAuthorizer,
        *,
        tokens: OAuthTokenEndpoint,
        origins: PublicOriginsSource | None,
        spend: Callable[[AsyncConnection], Awaitable[object]],
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """``spend`` is M1's revocation of the bound credential in scope (``spend_bound_job``),
        for a callback that ends before the token store spent it."""
        self._engine = engine
        self._connections = connections
        self._secrets = secrets_
        self._secret_use = secret_use
        self._audit = audit
        self._authorizer = authorizer
        self._tokens = tokens
        self._origins = origins
        self._spend = spend
        self._clock = clock or (lambda: datetime.now(UTC))

    def now(self) -> datetime:
        return self._clock()

    @staticmethod
    def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
        if ctx.credential not in kinds:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def _record(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        target_kind: str,
        target_id: str,
        before: BaseModel | Mapping[str, Any] | None,
        after: BaseModel | Mapping[str, Any] | None,
    ) -> None:
        """The audit entry on the change's own connection, as ``PostgresConnections._record``."""

        def shape(value: BaseModel | Mapping[str, Any] | None) -> dict[str, Any] | None:
            if value is None:
                return None
            if isinstance(value, BaseModel):
                return value.model_dump(mode="json")
            return dict(value)

        published = current_connection.set(conn)
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=action,
                    target_kind=target_kind,
                    target_id=target_id,
                    before=shape(before),
                    after=shape(after),
                    at=self.now(),
                    request_id=ctx.request_id,
                ),
            )
        finally:
            current_connection.reset(published)

    async def _public_origins(self) -> PublicOrigins:
        if self._origins is None:
            raise ApiError("platform.unavailable", status=503)
        return await self._origins.get_public_origins()

    async def _redirect_uri(self) -> str:
        origin = (await self._public_origins()).api_public_origin.rstrip("/")
        if not origin:
            raise ApiError("platform.unavailable", status=503)
        return origin + CALLBACK_PATH

    async def _check_redirect_after(self, value: str) -> str:
        """``redirect_after`` must be an absolute URL on one of the recorded UI origins, so the
        callback is never an open redirect."""
        parts = urlsplit(value)
        if (
            parts.scheme not in ("https", "http")
            or not parts.netloc
            or "@" in parts.netloc
            or "\\" in value
            or any(c.isspace() or ord(c) < 0x20 for c in value)
        ):
            raise ApiError("request.validation", status=400)
        origin = f"{parts.scheme}://{parts.netloc}".lower()
        allowed = {o.rstrip("/").lower() for o in (await self._public_origins()).ui_origins}
        if origin not in allowed:
            raise ApiError("request.validation", status=400)
        return value

    async def setup_needed(self, ctx: TenantContext) -> dict[str, tuple[SetupNeeded, ...]]:
        """What each OAuth kind still needs here before its consent can finish
        (OpenAgenticFramework#667): the workspace's own app for its provider, and an API origin the
        provider takes as a redirect. Names no app and no address. With no origins source (a
        process that runs no consent) the address half is not judged."""
        origin = (
            None
            if self._origins is None
            else (await self._origins.get_public_origins()).api_public_origin
        )
        async with scoped_transaction(self._engine, ctx) as conn:
            providers = set(
                (
                    await conn.execute(
                        text(
                            f"SELECT DISTINCT provider FROM {SCHEMA}.oauth_apps "
                            "WHERE installation_id IS NULL"
                        )
                    )
                ).scalars()
            )
        found: dict[str, tuple[SetupNeeded, ...]] = {}
        for kind, (provider, _scopes) in KIND_OAUTH.items():
            needed: list[SetupNeeded] = []
            if provider not in providers:
                needed.append("oauth_app")
            if (
                provider in HTTPS_REDIRECT_PROVIDERS
                and origin is not None
                and not redirect_accepted(origin)
            ):
                needed.append("public_https_address")
            found[kind] = tuple(needed)
        return found

    # --- OAuth apps ----------------------------------------------------------------------------

    async def list_apps(self, ctx: TenantContext, params: PageParams) -> Page[OAuthApp]:
        """``listOAuthApps`` (tenant admin): the tenant's apps, never a secret, keyset-paged."""
        self._admit(ctx, _PUBLIC)
        await self._authorizer.authorize(ctx, OAUTH_APP_MANAGE)
        after = _keyset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_APP_COLUMNS} FROM {SCHEMA}.oauth_apps "
                        "WHERE (CAST(:at AS timestamptz) IS NULL "
                        "OR (created_at, id) > (CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY created_at, id LIMIT :limit"
                    ),
                    {"at": after[0], "id": after[1], "limit": params.limit + 1},
                )
            ).all()
        page = [_app(r) for r in rows[: params.limit]]
        cursor = (
            encode_cursor({"at": page[-1].created_at.isoformat(), "id": str(page[-1].row_id)}, ctx)
            if len(rows) > params.limit
            else None
        )
        return Page[OAuthApp](items=[a.view() for a in page], next_cursor=cursor)

    async def create_app(self, ctx: TenantContext, body: CreateOAuthAppRequest) -> OAuthApp:
        """``createOAuthApp`` (tenant admin). The client secret goes to M3 first; if the row or
        its audit entry fails, the secret is removed again."""
        self._admit(ctx, _PUBLIC)
        await self._authorizer.authorize(ctx, OAUTH_APP_MANAGE)
        if body.provider not in PROVIDERS:
            raise ApiError("oauth_app.provider_unknown", status=400)
        if body.installation_id is not None:  # a per-buyer app is phase 5 (6.14)
            raise ApiError("request.validation", status=400)
        client_secret = body.client_secret.get_secret_value().strip()
        client_id = body.client_id.strip()
        if not client_secret or not client_id:
            raise ApiError("request.validation", status=400)
        app_id = new_id("oapp")
        meta = await self._secrets.create_secret(
            ctx,
            f"oauth_app:{app_id}",
            SecretValue.model_validate(
                {"kind": "key_value", "fields": {"client_secret": SecretStr(client_secret)}}
            ),
            description=f"The client secret of OAuth app {app_id} ({body.provider}).",
        )
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                inserted = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.oauth_apps (id, tenant_id, provider, client_id, "
                            "client_secret_id, created_by, created_at) VALUES (:id, :t, :p, :c, "
                            f":s, :by, :at) RETURNING {_APP_COLUMNS}"
                        ),
                        {
                            "id": to_uuid(app_id, "oapp"),
                            "t": _ten(ctx),
                            "p": body.provider,
                            "c": client_id,
                            "s": to_uuid(meta.id, "sec"),
                            "by": ctx.actor.id,
                            "at": self.now(),
                        },
                    )
                ).one()
                app = _app(inserted)
                await self._record(conn, ctx, "oauth_app.create", "oauth_app", app_id, None, None)
        except Exception:
            try:
                await self._secrets.delete_secret(ctx, meta.id)
            except Exception:
                logger.exception("could not remove the secret of an OAuth app that was not made")
            raise
        return app.view()

    async def delete_app(self, ctx: TenantContext, app_id: str) -> None:
        """``deleteOAuthApp`` (tenant admin): the row (its in-flight flows go with it), its audit
        entry, then the client secret. A connection consented through it then fails its next
        refresh and needs attention."""
        self._admit(ctx, _PUBLIC)
        await self._authorizer.authorize(ctx, OAUTH_APP_MANAGE)
        row_id = _app_uuid(app_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            deleted = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.oauth_apps WHERE id = :id RETURNING {_APP_COLUMNS}"
                    ),
                    {"id": row_id},
                )
            ).first()
            if deleted is None:
                raise _app_not_found()
            app = _app(deleted)
            await self._record(conn, ctx, "oauth_app.delete", "oauth_app", app_id, None, None)
        try:
            await self._secrets.delete_secret(ctx, app.secret_handle)
        except Exception:
            logger.exception(
                "OAuth app %s deleted; its secret %s could not be removed and is left orphaned",
                app_id,
                app.secret_handle,
            )

    # --- the consent ---------------------------------------------------------------------------

    def _oauth_kind(self, slug: str) -> tuple[KindDefinition, str, tuple[str, ...]]:
        kind = CATALOGUE.get(slug)
        if kind is None or not kind.is_oauth or slug not in KIND_OAUTH:
            raise ApiError("connection.not_oauth", status=400)
        provider, scopes = KIND_OAUTH[slug]
        return kind, provider, scopes

    async def start(
        self, ctx: TenantContext, connection_id: str, body: StartConnectionOAuthRequest
    ) -> str:
        """``startConnectionOAuth``: the provider's authorize URL for a new single-use flow."""
        self._admit(ctx, _PUBLIC)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await PostgresConnections._load(conn, connection_id)
        await self._authorizer.authorize(ctx, MANAGE, row.target())
        _kind, provider_name, scopes = self._oauth_kind(row.connection.kind)
        if body.oauth_app != "tenant":  # platform, or a per-buyer app (phase 5): P3S-2
            raise _app_not_found()
        redirect_after = await self._check_redirect_after(body.redirect_after)
        redirect_uri = await self._redirect_uri()
        provider = PROVIDERS[provider_name]
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT {_APP_COLUMNS} FROM {SCHEMA}.oauth_apps WHERE provider = :p "
                        "AND installation_id IS NULL ORDER BY created_at DESC, id DESC LIMIT 1"
                    ),
                    {"p": provider_name},
                )
            ).first()
        if found is None:
            raise _app_not_found()
        app = _app(found)
        state = secrets.token_urlsafe(32)
        pkce_secret = secrets.token_bytes(PKCE_SECRET_BYTES)
        verifier = pkce_verifier(pkce_secret, state)
        flow_id = uuid.uuid4()
        created = None
        if row.handle is None:
            # Empty in the sense that it holds no token: one random placeholder field, because M3
            # refuses an empty value. The callback replaces the whole set (minor m3-4).
            created = await self._secrets.create_secret(
                ctx,
                f"connection:{row.public_id}",
                _token_set({"pending": SecretStr(secrets.token_hex(16))}),
                description=f"The OAuth tokens of connection {row.public_id}.",
            )
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                current = await PostgresConnections._load(conn, connection_id, lock=True)
                if current.handle is None:
                    assert created is not None
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.connections SET secret_id = :s, updated_at = :at "
                            "WHERE id = :id"
                        ),
                        {"s": to_uuid(created.id, "sec"), "at": self.now(), "id": current.row_id},
                    )
                elif created is not None:
                    # A concurrent start made it first: this one is not needed.
                    await self._drop(ctx, created.id)
                    created = None
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.oauth_flows (id, tenant_id, state_hash, "
                        "connection_id, oauth_app_id, pkce_verifier_id, pkce_secret, "
                        "token_endpoint, redirect_after, started_by, expires_at) VALUES (:id, :t, "
                        ":h, :c, :a, :id, :k, :e, :r, :by, now() + make_interval(secs => :ttl))"
                    ),
                    {
                        "id": flow_id,
                        "t": _ten(ctx),
                        "h": hashlib.sha256(state.encode()).hexdigest(),
                        "c": current.row_id,
                        "a": app.row_id,
                        "k": pkce_secret,
                        "e": provider.token_url,
                        "r": redirect_after,
                        "by": ctx.actor.id,
                        "ttl": FLOW_TTL.total_seconds(),
                    },
                )
                # The latest flow wins: a callback for any earlier one is refused.
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.connections SET pending_oauth_flow_id = :f, "
                        "updated_at = :at WHERE id = :id"
                    ),
                    {"f": flow_id, "at": self.now(), "id": current.row_id},
                )
                await self._record(
                    conn,
                    ctx,
                    "connection.oauth_start",
                    "connection",
                    current.public_id,
                    None,
                    {"oauth_app": "tenant", "oauth_app_id": app.view().id},
                )
        except Exception:
            if created is not None:
                await self._drop(ctx, created.id)
            raise
        query = {
            "response_type": "code",
            "client_id": app.client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": state,
            "code_challenge": _challenge(verifier),
            "code_challenge_method": "S256",
            **provider.extra,
        }
        return f"{provider.authorize_url}?{urlencode(query)}"

    async def _drop(self, ctx: TenantContext, secret_id: str) -> None:
        try:
            await self._secrets.delete_secret(ctx, secret_id)
        except Exception:
            logger.exception("an unused OAuth token set %s could not be removed", secret_id)

    async def consume(self, state: str | None) -> tuple[Any, TenantContext]:
        """A39 alone: consume the flow ``state`` names (single use) and answer it with the ``job``
        credential bound to it, as the callback holds it before the code exchange. Nothing is
        exchanged or stored here, so the credential is live until the store spends it or the
        callback ends (``complete``)."""
        if not state or len(state) > 512:
            raise _state_invalid()
        try:
            async with no_tenant_transaction(self._engine) as conn:
                flow = (
                    await conn.execute(
                        text(
                            "SELECT flow_id, connection_id, oauth_app_id, pkce_verifier_id, "
                            "token_endpoint, redirect_after, credential, pkce_secret "
                            "FROM m05_tools.consume_oauth_flow(:state)"
                        ),
                        {"state": state},
                    )
                ).one()
        except DBAPIError:
            raise _state_invalid() from None
        bearer: str = flow.credential
        ctx = TenantContext(
            tenant_id=_tenant_of(bearer),
            actor=Actor(kind="job", id=from_uuid(flow.flow_id, "job")),
            credential="job",
            credential_hash=SecretStr(hashlib.sha256(bearer.encode()).hexdigest()),
            source="system",
            request_id=new_id("req"),
        )
        del bearer
        return flow, ctx

    async def complete(
        self, state: str | None, code: str | None, error: str | None
    ) -> OAuthCompletion:
        """``completeConnectionOAuth``, with **no credential** (the module docstring's steps 2-4).
        ``connection.oauth_state_invalid`` for an unknown, expired or consumed state, before
        anything else; ``connection.oauth_denied`` when the provider granted nothing or the
        exchange did not answer a token."""
        flow, ctx = await self.consume(state)
        assert state is not None  # consume refuses a missing one
        stored = False
        try:
            if error is not None or not code:
                raise _denied()
            stored = await self._exchange_and_store(ctx, flow, state, code)
        finally:
            if not stored:
                await self._end(ctx)
        return OAuthCompletion(redirect_to=flow.redirect_after, credential=ctx)

    async def _end(self, ctx: TenantContext) -> None:
        """The callback ended before the store: its credential is revoked now (fix round 3)."""
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                await self._spend(conn)
        except Exception as exc:  # noqa: BLE001 -- it expires within 10 minutes regardless
            logger.warning(
                "an OAuth callback credential could not be revoked (%s)", type(exc).__name__
            )

    async def _exchange_and_store(
        self, ctx: TenantContext, flow: Any, state: str, code: str
    ) -> bool:
        connection_id = from_uuid(flow.connection_id, "conn")
        if flow.pkce_secret is None:  # a flow no start of this release wrote
            raise _state_invalid()
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await PostgresConnections._load(conn, connection_id)
            app_row = (
                await conn.execute(
                    text(f"SELECT {_APP_COLUMNS} FROM {SCHEMA}.oauth_apps WHERE id = :id"),
                    {"id": flow.oauth_app_id},
                )
            ).first()
        if app_row is None or row.handle is None:
            raise _denied()
        app = _app(app_row)
        client_secret = (
            await self._secret_use.use_secret(ctx, app.secret_handle, EXCHANGE_REASON)
        ).fields["client_secret"]
        form = {
            "grant_type": SecretStr("authorization_code"),
            "code": SecretStr(code),
            "redirect_uri": SecretStr(await self._redirect_uri()),
            "client_id": SecretStr(app.client_id),
            "client_secret": client_secret,
            "code_verifier": SecretStr(pkce_verifier(bytes(flow.pkce_secret), state)),
        }
        try:
            answer = await self._tokens.exchange(
                from_uuid(flow.flow_id, "oflow"), flow.token_endpoint, form
            )
            fields, expires_at = _tokens(answer, self.now())
        except ApiError as exc:
            if exc.code == "platform.unavailable":
                raise
            raise _denied() from None
        except (ValueError, UnicodeDecodeError):
            raise _denied() from None
        await self._store_consent(ctx, flow, connection_id, app.row_id, fields, expires_at)
        return True

    async def _store_consent(
        self,
        ctx: TenantContext,
        flow: Any,
        connection_id: str,
        app_id: uuid.UUID,
        fields: Mapping[str, SecretStr],
        expires_at: datetime,
    ) -> None:
        """The token set and the connection's record of it -- which app, its expiry, ``ok`` -- in
        **one transaction**, under the connection's row lock, and only for the flow the connection
        is still waiting on (the latest start). M3 writes the token set on this same connection and
        spends the callback's credential as the transaction's last statement, so the tokens and the
        app recorded beside them always belong to the same consent, or neither is written."""
        async with scoped_transaction(self._engine, ctx) as conn:
            locked = (
                await conn.execute(
                    text(
                        f"SELECT id, secret_id, pending_oauth_flow_id FROM {SCHEMA}.connections "
                        "WHERE id = :id FOR UPDATE"
                    ),
                    {"id": flow.connection_id},
                )
            ).first()
            if (
                locked is None
                or locked.secret_id is None
                or locked.pending_oauth_flow_id != flow.flow_id
            ):
                # Superseded by a later start (or the connection is gone): refused, unchanged.
                raise _state_invalid()
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.connections SET oauth_app = 'tenant', oauth_app_id = :a, "
                    "oauth_token_expires_at = :exp, status = 'ok', last_test_error = NULL, "
                    "pending_oauth_flow_id = NULL, oauth_consent_id = :f, "
                    "oauth_token_version = oauth_token_version + 1, updated_at = :at "
                    "WHERE id = :id"
                ),
                {
                    "a": app_id,
                    "exp": expires_at,
                    "f": flow.flow_id,
                    "at": self.now(),
                    "id": locked.id,
                },
            )
            await self._record(
                conn,
                ctx,
                "connection.oauth_complete",
                "connection",
                connection_id,
                None,
                {"oauth_app": "tenant", "oauth_app_id": from_uuid(app_id, "oapp")},
            )
            await PostgresConnections._emit(
                conn,
                ctx,
                "tools.connection.updated",
                {"connection_id": connection_id, "changed": ["secret"]},
            )
            async with self._secrets.joined(conn):
                await self._secrets.replace_secret_value(
                    ctx, from_uuid(locked.secret_id, "sec"), _token_set(fields)
                )

    # --- the refresh (R6) ----------------------------------------------------------------------

    async def refresh(self, ctx: TenantContext, connection_id: str) -> None:
        """``Connections.refresh_access_token``: a ``job`` credential only, and M1 admits it for
        this connection (a refresh job's credential is bound to its one connection)."""
        self._admit(ctx, frozenset({"job"}))
        await self._authorizer.authorize(ctx, USE, _target(connection_id))
        row_uuid = _row_uuid(connection_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        "SELECT c.kind, c.secret_id, c.status, c.oauth_app_id, c.oauth_consent_id, "
                        "c.oauth_token_version, "
                        "a.client_id, a.client_secret_id "
                        f"FROM {SCHEMA}.connections c LEFT JOIN {SCHEMA}.oauth_apps a "
                        "ON a.tenant_id = c.tenant_id AND a.id = c.oauth_app_id WHERE c.id = :id"
                    ),
                    {"id": row_uuid},
                )
            ).first()
        if found is None:
            raise ApiError("connection.not_found", status=404)
        _kind, provider_name, _scopes = self._oauth_kind(found.kind)
        if found.secret_id is None or found.client_secret_id is None:
            await self._failed(ctx, connection_id)
            return
        handle = from_uuid(found.secret_id, "sec")
        current = await self._secret_use.use_secret(ctx, handle, REFRESH_REASON)
        refresh_token = current.fields.get("refresh_token")
        if refresh_token is None:
            await self._failed(ctx, connection_id)
            return
        client_secret = (
            await self._secret_use.use_secret(
                ctx, from_uuid(found.client_secret_id, "sec"), REFRESH_REASON
            )
        ).fields["client_secret"]
        form = {
            "grant_type": SecretStr("refresh_token"),
            "refresh_token": refresh_token,
            "client_id": SecretStr(found.client_id),
            "client_secret": client_secret,
        }
        try:
            answer = await self._tokens.refresh(ctx, PROVIDERS[provider_name].token_url, form)
        except ApiError as exc:
            if exc.code in (EGRESS_UNREACHABLE, "platform.unavailable"):
                raise RefreshUnavailable() from None
            raise
        if answer.status >= 500:
            raise RefreshUnavailable()
        try:
            fields, expires_at = _tokens(answer, self.now())
        except (ValueError, UnicodeDecodeError):
            # A refusal of a token set a newer consent has since replaced is not this
            # connection's failure: nothing is marked.
            await self._refused(ctx, row_uuid, connection_id, found)
            return
        fields.setdefault("refresh_token", refresh_token)
        # The new set and its expiry in one transaction, under the connection's row lock, so a
        # callback storing a new consent at the same time is never interleaved with it.
        async with scoped_transaction(self._engine, ctx) as conn:
            # Compare-and-set: the token set, the app and the consent this refresh read must still
            # be the connection's. A consent that completed while the provider call was in flight
            # stands, and the refreshed tokens -- from the consent before it -- are discarded.
            if not await self._same_consent(conn, row_uuid, found, lock=True):
                logger.info(
                    "oauth refresh of %s discarded: a newer consent replaced its tokens",
                    connection_id,
                )
                return
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.connections SET oauth_token_expires_at = :exp, "
                    "oauth_token_version = oauth_token_version + 1, updated_at = :at "
                    "WHERE id = :id"
                ),
                {"exp": expires_at, "at": self.now(), "id": row_uuid},
            )
            await self._record(
                conn, ctx, "connection.oauth_refresh", "connection", connection_id, None, None
            )
            await PostgresConnections._emit(
                conn,
                ctx,
                "tools.connection.updated",
                {"connection_id": connection_id, "changed": ["secret"]},
            )
            async with self._secrets.joined(conn):
                await self._secrets.replace_secret_value(ctx, handle, _token_set(fields))

    @staticmethod
    async def _same_consent(
        conn: AsyncConnection, row_uuid: uuid.UUID, seen: Any, *, lock: bool
    ) -> bool:
        """Whether the connection still holds the token set, app and consent ``seen`` read."""
        now = (
            await conn.execute(
                text(
                    "SELECT secret_id, oauth_app_id, oauth_consent_id, oauth_token_version "
                    f"FROM {SCHEMA}.connections WHERE id = :id" + (" FOR UPDATE" if lock else "")
                ),
                {"id": row_uuid},
            )
        ).first()
        # The version moves on every token write (a consent or a refresh), so a set rotated by
        # a concurrent refresh is told apart from the one this refresh read, though its handle,
        # app and consent are the same.
        return now is not None and (
            now.secret_id,
            now.oauth_app_id,
            now.oauth_consent_id,
            now.oauth_token_version,
        ) == (seen.secret_id, seen.oauth_app_id, seen.oauth_consent_id, seen.oauth_token_version)

    async def _refused(
        self, ctx: TenantContext, row_uuid: uuid.UUID, connection_id: str, seen: Any
    ) -> None:
        """The provider refused the token set this refresh read: ``needs_attention``
        (``refresh_failed``), decided and written in **one transaction** under the connection's row
        lock, and only while the connection still holds that set. A consent or refresh that
        replaced it meanwhile waits for this transaction or has already won; either way its
        tokens are not marked."""
        async with scoped_transaction(self._engine, ctx) as conn:
            if not await self._same_consent(conn, row_uuid, seen, lock=True):
                return
            current = await PostgresConnections._load(conn, connection_id, lock=True)
            if await self._connections._mark_needs_attention(conn, ctx, current, "refresh_failed"):
                await self._connections._record(
                    conn,
                    ctx,
                    "connection.needs_attention",
                    connection_id,
                    None,
                    {"reason_code": "refresh_failed"},
                )

    async def _failed(self, ctx: TenantContext, connection_id: str) -> None:
        await self._connections.report_needs_attention(ctx, connection_id, "refresh_failed")
