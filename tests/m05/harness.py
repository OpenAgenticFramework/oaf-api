# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealConnectionsHarness``: the real M5 subset on a real database (slice 2's S12, oaf-api#307).

What is real, and it is all of what S12 builds on:

* **M5** -- ``PostgresConnections`` over ``m05_tools``, its migration, its tenant wall and both of
  its policies, reached as ``oaf_app`` through the kernel's ``scoped_transaction``; and the static
  catalogue.
* **M3** -- the real ``PostgresVault`` with a real master key on a real key volume. A connection's
  token is stored through ``create_secret`` and removed through ``delete_secret``, so "the token
  went to the vault" is read back out of M3 (``vault_value``) rather than off a spy.
* **M1** -- ``RealM01Harness``: credentials, the admission that resolves them, run scopes, and the
  real ``authorize`` over M5's declared actions, so ``connection.use`` under a run credential is
  decided from the run's recorded ``bound_connection_ids``, as in production.
* **M13** -- the real ``PostgresAuditLog``: M5's entries land in the tenant's own stream.

The vault audits its own changes to a separate list (``vault_audit``), as M4's harness does, so a
test counting M5's audit entries counts M5's alone.
"""

import asyncio
import base64
import ipaddress
import json
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, urlsplit

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.contracts.m05_tools import ConnectionInfo
from oaf_kernel.contracts.m10_runner import (
    EGRESS_UNREACHABLE,
    OAuthExchangeRequest,
    OutboundRequest,
    OutboundResponse,
)
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.contracts.m18_files import FileMeta, OwnerRef
from oaf_kernel.db import (
    create_engine,
    maintenance_transaction,
    no_tenant_transaction,
    scope_transaction,
)
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.fakes.m10_runner import FakeOAuthExchange
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal.identity import current_service
from oaf_kernel.packages.verify import (
    CERTIFICATE_PAYLOAD_TYPE,
    certificate_payload,
    envelope_bytes,
    pae,
    root_fingerprint,
)
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m01_identity import DbRefused
from oaf_kernel.testing.m05_packages import (
    NOT_AFTER,
    NOT_BEFORE,
    PUBLISHER,
    TEST_ROOT,
    TestKey,
)
from oaf_kernel.testing.m05_tools import OAuthCallback, OAuthSetup, Outcome, ProxyFetch
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from oaf_api.m01_identity.credentials import PostgresCredentials
from oaf_api.m01_identity.links import spend_bound_job, spend_if_single_use
from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m03_vault.vault import PostgresVault
from oaf_api.m05_tools.catalogue import PostgresToolCatalogue, StaticToolCatalogue
from oaf_api.m05_tools.mcp import McpServers, RegisterMcpServerRequest
from oaf_api.m05_tools.oauth import OAuthService, RunnerTokenEndpoint
from oaf_api.m05_tools.openapi_import import OpenApiImports
from oaf_api.m05_tools.packages import ExtensionPackages
from oaf_api.m05_tools.service import ACTIONS as M05_ACTIONS
from oaf_api.m05_tools.service import PostgresConnections
from oaf_api.m05_tools.trust import PostgresTrustPolicy
from oaf_api.m05_tools.types import (
    ConnectionSecret,
    CreateConnectionRequest,
    CreateOAuthAppRequest,
    NewConnectionSettings,
    StartConnectionOAuthRequest,
    UpdateConnectionRequest,
)
from oaf_api.m13_observability.audit import PostgresAuditLog
from oaf_api.m18_files.installation import PostgresInstallationObjects
from oaf_api.m18_files.store_local import LocalDiskStore
from oaf_api.settings import Settings
from tests.dbsupport import ADMIN_URL, Install, url_for
from tests.m01.harness import RealM01Harness


def _admin_identity() -> tuple[str, str]:
    url = make_url(ADMIN_URL)
    return url.username or "postgres", url.password or ""


def github_request(
    repository: str | None, token: str | None, *, name: str = "Website repo"
) -> CreateConnectionRequest:
    """``createConnection`` of kind ``github_token``, as the API would parse the body."""
    return CreateConnectionRequest(
        name=name,
        kind="github_token",
        secret=None if token is None else ConnectionSecret(token=SecretStr(token)),
        settings=None if repository is None else NewConnectionSettings(repository=repository),
    )


def http_key_request(
    base_url: str, key: str | None, *, header_name: str | None = None, name: str = "Weather API"
) -> CreateConnectionRequest:
    """``createConnection`` of kind ``http_api_key``."""
    return CreateConnectionRequest(
        name=name,
        kind="http_api_key",
        secret=None if key is None else ConnectionSecret(api_key=SecretStr(key)),
        settings=NewConnectionSettings(base_url=base_url, header_name=header_name),
    )


def imap_request(username: str, password: str) -> CreateConnectionRequest:
    """``createConnection`` of kind ``imap_smtp`` (P3S-4): the kind that may enter the box."""
    return CreateConnectionRequest(
        name="Mailbox",
        kind="imap_smtp",
        secret=ConnectionSecret(username=SecretStr(username), password=SecretStr(password)),
        settings=NewConnectionSettings(
            imap_host="imap.example.test", smtp_host="smtp.example.test"
        ),
    )


def send_only_request(
    username: str, password: str, *, sender: str | None = None
) -> CreateConnectionRequest:
    """``createConnection`` of kind ``imap_smtp`` with no IMAP server: it only sends."""
    return CreateConnectionRequest(
        name="Relay",
        kind="imap_smtp",
        secret=ConnectionSecret(username=SecretStr(username), password=SecretStr(password)),
        settings=NewConnectionSettings(smtp_host="smtp.example.test", sender=sender),
    )


class FakeEgress:
    """``M10.proxy_fetch`` as the connection test meets it (R18): one ``egress.unreachable`` for a
    private, loopback, link-local, metadata or internal address **and** for a host that is down,
    exactly as the real proxy answers both. ``requests`` is every request handed to the proxy,
    refused or not, so a test can say where a secret was ever sent; ``rejecting`` hosts answer a
    request carrying a credential with 401.

    A request with **no** credential is answered 401, as a service that needs its key answers it,
    unless its host is in ``public`` (a page anyone may read, OpenAgenticFramework#757)."""

    def __init__(self) -> None:
        self.requests: list[OutboundRequest] = []
        self.down: set[str] = set()
        self.rejecting: set[str] = set()
        #: The status a host answers a request carrying a credential (default 200).
        self.statuses: dict[str, int] = {}
        #: Hosts that answer a request with no credential 200, as a public page does
        #: (OpenAgenticFramework#757); every other host answers it 401.
        self.public: set[str] = set()
        #: Run when a request with no credential arrives (the test's vetting request), so a test
        #: can change the connection while that request is in flight.
        self.on_vet: Callable[[], None] | None = None
        #: Awaited when a request carrying a credential arrives, before it is answered, so a test
        #: can try a change while the credential-bearing request is in flight.
        self.on_send: Callable[[], Awaitable[None]] | None = None
        #: Outside MCP servers (oaf-api#44), by URL: the ``tools/list`` entries each answers. A
        #: JSON-RPC request to any other URL finds nothing listening (``egress.unreachable``).
        self.mcp: dict[str, list[dict[str, Any]]] = {}
        #: A URL whose every JSON-RPC request is answered by this function instead (a hostile or
        #: broken server): ``(message, request) -> response``.
        self.mcp_answer: dict[
            str, Callable[[dict[str, Any], OutboundRequest], OutboundResponse]
        ] = {}
        #: Page ``tools/list`` this many tools at a time (``nextCursor``); ``None`` for one page.
        self.mcp_page: int | None = None
        #: URL -> the injected header value a server requires; without it every call is 401.
        self.mcp_requires: dict[str, str] = {}
        #: OpenAPI documents (oaf-api#66), by URL: the bytes a GET answers, or a function of the
        #: request that answers it (a hostile or echoing server).
        self.documents: dict[str, bytes | Callable[[OutboundRequest], OutboundResponse]] = {}
        #: URL -> the injected header value a document requires; without it a GET is 401.
        self.documents_require: dict[str, str] = {}

    @staticmethod
    def refused(host: str) -> bool:
        if host.endswith(".internal") or host == "localhost":
            return True
        try:
            address = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return False
        return address.is_private or address.is_loopback or address.is_link_local

    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        self.requests.append(request)
        keyed = bool(request.injected_headers or request.injected_query)
        if not keyed and self.on_vet is not None:
            self.on_vet()
        if keyed and self.on_send is not None:
            await self.on_send()
        host = urlsplit(request.url).hostname or ""
        if self.refused(host) or host in self.down:
            raise ApiError(EGRESS_UNREACHABLE, status=502)
        message = _jsonrpc(request)
        if message is not None:
            return self._mcp(message, request)
        if request.method == "GET" and request.url in self.documents:
            return self._document(request)
        if keyed and host in self.rejecting:
            return OutboundResponse(status=401)
        if keyed and host in self.statuses:
            return OutboundResponse(status=self.statuses[host])
        if not keyed and host not in self.public:
            return OutboundResponse(status=401)
        return OutboundResponse(status=200, body=b"{}")

    def _document(self, request: OutboundRequest) -> OutboundResponse:
        """One GET of an OpenAPI document (oaf-api#66)."""
        required = self.documents_require.get(request.url)
        if required is not None and required not in {
            v.get_secret_value() for v in request.injected_headers.values()
        }:
            return OutboundResponse(status=401)
        found = self.documents[request.url]
        if callable(found):
            return found(request)
        return OutboundResponse(
            status=200,
            headers={"content-type": "application/json"},
            body=base64.b64encode(found),  # Base64Bytes takes base64 text
        )

    def _mcp(self, message: dict[str, Any], request: OutboundRequest) -> OutboundResponse:
        """One JSON-RPC request to an outside MCP server, answered as a stateless streamable
        HTTP server would: JSON for a request, 202 for a notification."""
        if request.url in self.mcp_answer:
            return self.mcp_answer[request.url](message, request)
        if request.url not in self.mcp:
            raise ApiError(EGRESS_UNREACHABLE, status=502)  # nothing listening there
        required = self.mcp_requires.get(request.url)
        if required is not None and required not in {
            v.get_secret_value() for v in request.injected_headers.values()
        }:
            return OutboundResponse(status=401)
        if "id" not in message:
            return OutboundResponse(status=202)
        method = message.get("method")
        result: dict[str, Any]
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake", "version": "1"},
            }
        elif method == "tools/list":
            tools = self.mcp[request.url]
            start = int((message.get("params") or {}).get("cursor") or 0)
            size = self.mcp_page or max(len(tools), 1)
            result = {"tools": tools[start : start + size]}
            if start + size < len(tools):
                result["nextCursor"] = str(start + size)
        else:
            result = {}
        return mcp_json({"jsonrpc": "2.0", "id": message["id"], "result": result})

    def carried(self, secret: str) -> list[str]:
        """The URLs of every request that carried ``secret`` in any injected header form."""
        found = []
        for r in self.requests:
            for value in (*r.injected_headers.values(), *r.injected_query.values()):
                if secret in value.get_secret_value() or secret in _b64_decoded(value):
                    found.append(r.url)
        return found


def _jsonrpc(request: OutboundRequest) -> dict[str, Any] | None:
    """The JSON-RPC message a POST carries, or ``None`` for any other request."""
    if request.method != "POST" or request.body is None:
        return None
    try:
        message = json.loads(request.body)
    except ValueError:
        return None
    if isinstance(message, dict) and message.get("jsonrpc") == "2.0":
        return message
    return None


def mcp_json(payload: Any, *, status: int = 200) -> OutboundResponse:
    """An MCP server's JSON answer."""
    return OutboundResponse(
        status=status,
        headers={"content-type": "application/json"},
        body=base64.b64encode(json.dumps(payload).encode()),  # Base64Bytes takes base64 text
    )


#: The planted token answer the fake provider gives: never a credential.
PLANTED_ACCESS = "ya29.planted-access-token-0123456789"
PLANTED_REFRESH = "1//planted-refresh-token-0123456789"
API_ORIGIN = "https://api.example.test"
UI_ORIGIN = "https://app.example.test"


def token_answer(status: int, body: bytes) -> OutboundResponse:
    """A provider's answer as M10 returns it (``body`` travels as base64 in the model)."""
    import base64

    return OutboundResponse(status=status, body=base64.b64encode(body))


class FakeOrigins:
    async def get_public_origins(self) -> PublicOrigins:
        return PublicOrigins(api_public_origin=API_ORIGIN, ui_origins=[UI_ORIGIN], warnings=[])


@dataclass
class TokenRequest:
    """One token request as M10 received it: which mode, whether a tenant credential travelled
    with it, and the form (the code or refresh token and the client secret)."""

    mode: Literal["oauth_exchange", "tenant"]
    url: str
    form: dict[str, str]
    tenant_credential: bool
    flow_id: str | None = None


class _AsApi:
    """``oaf-runner``'s listener as service ``api`` reaches it: the caller identity set for each
    call, as the kernel's adapter sets it; the kernel fake reads the bound credential itself."""

    def __init__(self, runner: FakeOAuthExchange) -> None:
        self.runner = runner

    async def oauth_exchange(self, request: OAuthExchangeRequest) -> OutboundResponse:
        token = current_service.set("api")
        try:
            return await self.runner.oauth_exchange(request)
        finally:
            current_service.reset(token)

    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse:
        token = current_service.set("api")
        try:
            return await self.runner.proxy_fetch(request)
        finally:
            current_service.reset(token)


class FakeTokenEndpoint:
    """M5's production ``RunnerTokenEndpoint`` over the kernel's in-memory ``oaf-runner``
    (``FakeOAuthExchange``), which holds the operations' own rules: the exchange from ``api`` with
    **no** credential, the refresh as route kind ``oauth`` under a ``job`` only, POST, no redirect.

    ``answer`` is what the token endpoint answers next (a 200 with the planted token set by
    default); ``raises`` makes a request raise that error instead, as an unreachable provider
    does. ``requests`` is every request as the token endpoint received it, its form decoded."""

    def __init__(self) -> None:
        self.runner = FakeOAuthExchange()
        self.adapter = RunnerTokenEndpoint(_AsApi(self.runner))
        self.requests: list[TokenRequest] = []
        self.answer = token_answer(
            200,
            json.dumps(
                {
                    "access_token": PLANTED_ACCESS,
                    "refresh_token": PLANTED_REFRESH,
                    "expires_in": 3600,
                }
            ).encode(),
        )
        self.raises: ApiError | None = None

    def _serve(self, url: str) -> None:
        self.runner.serve(url, status=self.answer.status, body=self.answer.body)

    def _record(self, mode: Literal["oauth_exchange", "tenant"], flow_id: str | None) -> None:
        sent = self.runner.sent[-1]
        self.requests.append(
            TokenRequest(
                mode=mode,
                url=sent.url,
                form={k: v[0] for k, v in parse_qs(sent.body.decode()).items()},
                tenant_credential=sent.tenant is not None,
                flow_id=flow_id,
            )
        )

    async def exchange(
        self, flow_id: str, token_url: str, form: Mapping[str, SecretStr]
    ) -> OutboundResponse:
        if self.raises is not None:
            raise self.raises
        self._serve(token_url)
        answer = await self.adapter.exchange(flow_id, token_url, form)
        self._record("oauth_exchange", flow_id)
        return answer

    async def refresh(
        self, ctx: TenantContext, token_url: str, form: Mapping[str, SecretStr]
    ) -> OutboundResponse:
        if self.raises is not None:
            raise self.raises
        self._serve(token_url)
        answer = await self.adapter.refresh(ctx, token_url, form)
        self._record("tenant", None)
        return answer


def _b64_decoded(value: SecretStr) -> str:
    import base64

    raw = value.get_secret_value().split(" ")[-1]
    try:
        return base64.b64decode(raw, validate=True).decode(errors="replace")
    except ValueError:
        return ""


def _outcome(exc: ApiError) -> Outcome:
    return Outcome(error_code=exc.code, status=exc.status, message=load_messages("en")[exc.code])


class FakeDocuments:
    """M18's ``get_file`` and ``open_file`` for OpenAPI documents (oaf-api#66), in memory: each
    file belongs to the tenant that stored it, and another tenant's answers ``file.not_found``
    as M18's wall does. ``opened`` counts the reads, so a test can say a file was never read."""

    def __init__(self) -> None:
        self.files: dict[str, tuple[str, FileMeta, bytes]] = {}
        self.opened: list[str] = []

    def put(
        self,
        ctx: TenantContext,
        body: bytes,
        *,
        owner_kind: str = "openapi_import",
        state: str = "stored",
    ) -> str:
        file_id = new_id("fil")
        meta = FileMeta(
            id=file_id,
            owner=OwnerRef(kind=owner_kind, id=new_id("opi")),  # type: ignore[arg-type]
            name="openapi.json",
            content_type="application/json",
            size=len(body),
            state=state,  # type: ignore[arg-type]
            pinned=False,
            expires_at=None,
            created_at=datetime.now(UTC),
        )
        self.files[file_id] = (ctx.tenant_id, meta, body)
        return file_id

    def _found(self, ctx: TenantContext, file_id: str) -> tuple[str, FileMeta, bytes]:
        found = self.files.get(file_id)
        if found is None or found[0] != ctx.tenant_id:
            raise ApiError("file.not_found", status=404)
        return found

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        return self._found(ctx, file_id)[1]

    async def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]:
        body = self._found(ctx, file_id)[2]
        self.opened.append(file_id)
        for start in range(0, len(body), 65_536):
            yield body[start : start + 65_536]


class RealConnectionsHarness:
    kind: Literal["in_process"] = "in_process"

    def __init__(self, install: Install, database: str, key_dir: Path) -> None:
        self.install = install
        self.database = database
        self.key_dir = key_dir
        self.m01 = RealM01Harness(install, database)
        self.su = self.m01.su
        self.engine = self.m01.engine
        self.vault_audit: list[AuditEntry] = []
        self._offset = timedelta()
        self._keyed: set[str] = set()
        self.vault: PostgresVault
        self.connections: PostgresConnections
        self.tools = StaticToolCatalogue()
        self._secret_ctx: dict[str, TenantContext] = {}
        self._oauth_apps: dict[str, tuple[str, str]] = {}

    def now(self) -> datetime:
        return datetime.now(UTC) + self._offset

    async def start(self) -> None:
        """What M17 does on first run, then M5 over it: a master key, then the service."""
        self.vault_engine = create_engine(self.install.url("oaf_vault_service", self.database))
        self.root = create_engine(url_for(*_admin_identity(), self.database))
        # M3's installation login, through which the installation root (phase 3) is read and made.
        self.notify = create_engine(self.install.url("oaf_notify", self.database))
        master = LocalFileMasterKey(self.key_dir)
        self.vault = PostgresVault(
            app=self.engine,
            notify=self.notify,
            master=master,
            audit=self._record_vault,
            clock=self.now,
        )
        await self.vault.start()  # fails closed: there is no key yet
        lifecycle = MasterKeys(
            app=self.engine,
            service=self.vault_engine,
            master=master,
            backup_dir=self.key_dir,
            kms=False,
            rotation_period=timedelta(days=365),
            retention=timedelta(days=35),
            audit=self._record_lifecycle,
            clock=self.now,
            key_created=self.vault.start,
        )
        await lifecycle.create_initial_master_key(await self._operator())
        self.audit = PostgresAuditLog(self.engine, self.m01.authorizer)
        self.m01.registry.declare(M05_ACTIONS)
        self.egress = FakeEgress()
        self.connections = PostgresConnections(
            self.engine,
            self.vault,
            self.audit,
            self.m01.authorizer,
            secret_use=self.vault.for_module("M5"),
            egress=self.egress,
            clock=self.now,
            # M1's run scopes, as both processes bind them (OpenAgenticFramework#671).
            scopes=PostgresCredentials(self.engine),
        )
        self.mcp = McpServers(
            self.engine,
            self.audit,
            self.m01.authorizer,
            secret_use=self.vault.for_module("M5"),
            egress=self.egress,
            clock=self.now,
        )
        # OpenAPI imports (oaf-api#66): documents from an in-memory M18, or by URL through the
        # same fake proxy.
        self.documents = FakeDocuments()
        self.openapi = OpenApiImports(
            self.engine,
            self.audit,
            self.m01.authorizer,
            files=self.documents,
            secret_use=self.vault.for_module("M5"),
            egress=self.egress,
            clock=self.now,
        )
        # OAuth (oaf-api#43): M1 decides a job credential's secret reach, and spends the
        # callback's credential at the token store, as ``create_app`` wires it.
        self.vault.use_job_secrets(self.m01.authorizer, spend_if_single_use)
        self.tokens = FakeTokenEndpoint()
        self.oauth = OAuthService(
            self.engine,
            self.connections,
            self.vault,
            self.vault.for_module("M5"),
            self.audit,
            self.m01.authorizer,
            tokens=self.tokens,
            origins=FakeOrigins(),
            spend=spend_bound_job,
            clock=self.now,
        )
        self.connections.use_oauth(self.oauth)
        self.connections.use_oauth_setup(self.oauth)

    async def close(self) -> None:
        await self.root.dispose()
        await self.notify.dispose()
        await self.vault_engine.dispose()
        await self.m01.close()

    async def _record_vault(self, _ctx: TenantContext | None, entry: AuditEntry) -> None:
        self.vault_audit.append(entry)

    async def _record_lifecycle(self, entry: AuditEntry) -> None:
        self.vault_audit.append(entry)

    async def _operator(self) -> TenantContext:
        email = f"{new_id('usr')}@operator.test"
        await self.m01.member(email, "operator_tenant", "owner")
        self.su.execute(
            "INSERT INTO m01_identity.operators (user_id) "
            "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)",
            (email,),
        )
        return await self.m01.member_context(email, "operator_tenant")

    async def _tenant_key(self, tenant_id: str) -> None:
        """Version 1 of the tenant's key, through M3's real R21 path (M4's harness's reading)."""
        if tenant_id in self._keyed:
            return
        self._keyed.add(tenant_id)
        row_id = uuid.uuid4()
        async with maintenance_transaction(self.root) as conn:
            await conn.execute(
                text(
                    'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
                    "VALUES (:id, :t, 'create', 'setup')"
                ),
                {"id": row_id, "t": to_uuid(tenant_id, "ten")},
            )
            await conn.execute(text("SET LOCAL ROLE oaf_app"))
            async with PostgresVault.joined(conn):
                await self.vault.create_tenant_key_for(None, str(row_id))

    # --- ContractHarness ---------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        ctx = await self.m01.context(tenant, kind, role)
        await self._tenant_key(ctx.tenant_id)
        return ctx

    async def advance(self, delta: timedelta) -> None:
        self._offset += delta
        self.su.execute(
            "UPDATE oaf.credentials SET expires_at = expires_at + %s WHERE expires_at IS NOT NULL",
            (delta,),
        )
        # An OAuth flow is read against the database's own clock (A39): moved back instead.
        self.su.execute(
            "UPDATE m05_tools.oauth_flows SET created_at = created_at - %s, "
            "expires_at = expires_at - %s",
            (delta, delta),
        )

    # --- OAuth (oaf-api#43) -------------------------------------------------------------------

    async def oauth_app(self, ctx: TenantContext, provider: str = "google") -> tuple[str, str]:
        """The tenant's own OAuth app for ``provider`` (made once, by a new admin): its id and the
        handle of its client secret."""
        key = f"{ctx.tenant_id}:{provider}"
        if key not in self._oauth_apps:
            if ctx.credential not in ("session", "api_key"):
                raise AssertionError("an OAuth app is made by a session or key")
            # ``oauth_app.manage`` is an admin's: a builder's connection uses its tenant's app.
            admin = await self.admin_of(ctx.tenant_id)
            app = await self.oauth.create_app(
                admin,
                CreateOAuthAppRequest(
                    provider=provider,
                    client_id=f"client-{provider}.apps.example",
                    client_secret=SecretStr(f"planted-client-secret-{provider}-0123456789"),
                ),
            )
            row = self.su.execute(
                "SELECT client_secret_id FROM m05_tools.oauth_apps WHERE id = %s",
                (to_uuid(app.id, "oapp"),),
            ).fetchone()
            assert row is not None
            self._oauth_apps[key] = (app.id, from_uuid(row[0], "sec"))
        return self._oauth_apps[key]

    async def admin_of(self, tenant_id: str) -> TenantContext:
        """A new admin session of the harness tenant whose id is ``tenant_id``."""
        for label, known in list(self.m01._tenants.items()):
            if known == tenant_id:
                return await self.context(label, "session", "admin")
        raise AssertionError(f"no harness tenant {tenant_id}")

    async def create_oauth_connection(self, ctx: TenantContext, kind: str = "gmail") -> OAuthSetup:
        provider = "github" if kind == "github_oauth" else "google"
        _app_id, client_secret_id = await self.oauth_app(ctx, provider)
        created = await self.connections.create(
            ctx, CreateConnectionRequest(name=f"Mail {uuid.uuid4().hex[:6]}", kind=kind)
        )
        # Started once and never completed: the connection's empty token set now exists, as the
        # suite reads its handle before its own start.
        await self.oauth_start(ctx, created.id)
        return OAuthSetup(connection_id=created.id, client_secret_id=client_secret_id)

    async def oauth_start(self, ctx: TenantContext, connection_id: str) -> str:
        url = await self.oauth.start(
            ctx,
            connection_id,
            StartConnectionOAuthRequest(oauth_app="tenant", redirect_after=f"{UI_ORIGIN}/done"),
        )
        return parse_qs(urlsplit(url).query)["state"][0]

    async def oauth_callback(self, state: str, code: str = "code-planted") -> OAuthCallback:
        try:
            done = await self.oauth.complete(state, code, None)
        except ApiError as exc:
            return OAuthCallback(error_code=exc.code, credential=None)
        return OAuthCallback(error_code=None, credential=done.credential)

    async def oauth_consume(self, state: str) -> OAuthCallback:
        """A39 alone, as the callback holds the bound credential before the exchange."""
        try:
            _flow, ctx = await self.oauth.consume(state)
        except ApiError as exc:
            return OAuthCallback(error_code=exc.code, credential=None)
        return OAuthCallback(error_code=None, credential=ctx)

    async def secret_access(
        self, ctx: TenantContext, secret_id: str, op: Literal["use", "replace"]
    ) -> str | None:
        try:
            if op == "use":
                await self.vault.for_module("M5").use_secret(ctx, secret_id, "oauth_exchange")
            else:
                from oaf_kernel.contracts.m03_vault import SecretValue

                await self.vault.replace_secret_value(
                    ctx,
                    secret_id,
                    SecretValue.model_validate(
                        {"kind": "oauth_token_set", "fields": {"access_token": "x-planted"}}
                    ),
                )
        except ApiError as exc:
            return exc.code
        except DBAPIError:
            return "db.refused"
        return None

    async def set_token_expiry(self, connection_id: str, expires_in: timedelta) -> None:
        self.su.execute(
            "UPDATE m05_tools.connections SET oauth_token_expires_at = now() + %s, "
            "oauth_app = COALESCE(oauth_app, 'tenant'), "
            "oauth_app_id = COALESCE(oauth_app_id, (SELECT a.id FROM m05_tools.oauth_apps a "
            "WHERE a.tenant_id = connections.tenant_id ORDER BY a.created_at DESC LIMIT 1)) "
            "WHERE id = %s",
            (expires_in, to_uuid(connection_id, "conn")),
        )

    def refresh_jobs(self) -> set[str]:
        return {
            from_uuid(r[0], "conn")
            for r in self.su.execute(
                "SELECT connection_id FROM oaf.jobs WHERE kind = 'oauth_refresh'"
            ).fetchall()
        }

    async def enqueue_due_refreshes(self) -> list[str]:
        """A82 as the refresh loop calls it: the API login, no credential."""
        before = self.refresh_jobs()
        async with no_tenant_transaction(self.engine) as conn:
            await conn.execute(text("SELECT oaf.enqueue_due_oauth_refreshes()"))
        return sorted(self.refresh_jobs() - before)

    async def platform_fetches(self) -> list[ProxyFetch]:
        """Every request handed to the egress proxy, and every OAuth token request handed to M10's
        token endpoint (in memory, ``FakeTokenEndpoint``)."""
        fetches = [
            ProxyFetch(
                url=r.url,
                method=r.method,
                mode="tenant",
                through_proxy=True,
                tenant_credential=bool(r.injected_headers or r.injected_query),
            )
            for r in self.egress.requests
        ]
        fetches += [
            ProxyFetch(
                url=t.url,
                method="POST",
                mode=t.mode,
                through_proxy=True,
                tenant_credential=t.tenant_credential,
            )
            for t in self.tokens.requests
        ]
        return fetches

    async def db(self, role: str, statement: str, params: Mapping[str, Any] | None = None) -> Any:
        """``statement`` under a ``role`` credential of ``t1``, as the API login, which is the
        login every M5 table is reached through (the refresh job's too)."""
        ctx = await self.context("t1", role)  # type: ignore[arg-type]
        try:
            async with scope_transaction(self.engine, ctx.credential_hash, ctx.tenant_id) as (
                conn,
                _kind,
            ):
                result = await conn.execute(text(statement), dict(params or {}))
                return result.fetchall() if result.returns_rows else result.rowcount
        except DBAPIError as exc:
            message = str(exc.orig).splitlines()[0]
            raise DbRefused(message, privilege=message.startswith("permission denied")) from None

    # --- M05ToolsHarness ---------------------------------------------------------------------

    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str:
        created = await self.connections.create(ctx, github_request(repository, token))
        return created.id

    async def deny_use(self, connection_id: str, ctx: TenantContext) -> None:
        """``ctx``'s subject may read the connection but not use it: a session's user is given a
        share of ``connection.read`` alone. An API key cannot hold a share (shares name users and
        teams), so it reads nothing either; its refusal at publish is still the use refusal.

        Asserted rather than assumed: ``ctx`` is not the creator and nothing of ``connection.use``
        is shared on the connection, so a refusal is a test of the use check and not of nothing."""
        target = TargetRef(kind="connection", id=connection_id)
        rows = self.su.execute(
            "SELECT count(*) FROM m01_identity.shares WHERE target_kind = %s AND target_id = %s "
            "AND 'connection.use' = ANY (actions)",
            (target.kind, target.id),
        ).fetchone()
        assert rows is not None and rows[0] == 0, "connection.use is shared; deny_use cannot hold"
        assert ctx.credential in ("session", "api_key")
        if ctx.credential == "session":
            await self.m01.share(target, ctx.actor.id, ["connection.read"])

    async def allow_use(self, connection_id: str, ctx: TenantContext) -> None:
        """Share ``connection.use`` (and nothing else) with ``ctx``'s user."""
        await self.m01.share(
            TargetRef(kind="connection", id=connection_id), ctx.actor.id, ["connection.use"]
        )

    async def job_context(self, tenant: str) -> TenantContext:
        return await self.context(tenant, "job")

    async def create_injectable_connection(self, ctx: TenantContext) -> str:
        created = await self.connections.create(ctx, imap_request("mailer", "planted-password"))
        return created.id

    async def update_connection(
        self,
        ctx: TenantContext,
        connection_id: str,
        *,
        name: str | None = None,
        enters_box: bool | None = None,
        secret_hosts: list[str] | None = None,
    ) -> None:
        await self.connections.update(
            ctx,
            connection_id,
            UpdateConnectionRequest(name=name, enters_box=enters_box, secret_hosts=secret_hosts),
        )

    # --- MCP servers (oaf-api#44) -------------------------------------------------------------

    async def serve_mcp(self, url: str, tools: list[dict[str, Any]]) -> None:
        # Copied as given: a hostile listing may hold entries that are not objects at all.
        self.egress.mcp[url] = [dict(t) if isinstance(t, dict) else t for t in tools]

    async def register_mcp(
        self,
        ctx: TenantContext,
        url: str,
        *,
        connection_id: str | None = None,
        read_tools: tuple[str, ...] = (),
    ) -> Outcome:
        request = RegisterMcpServerRequest(
            name="Outside server", url=url, connection_id=connection_id, read_tools=list(read_tools)
        )
        try:
            return Outcome(id=(await self.mcp.register(ctx, request)).id)
        except ApiError as exc:
            return _outcome(exc)

    async def refresh_mcp(self, ctx: TenantContext, mcp_server_id: str) -> Outcome:
        try:
            return Outcome(id=(await self.mcp.refresh(ctx, mcp_server_id)).id)
        except ApiError as exc:
            return _outcome(exc)

    async def events(self, tenant: str, event_type: str) -> list[dict[str, Any]]:
        """Payloads of ``event_type`` in ``tenant``'s outbox, oldest first, read as the cluster
        admin (the readers are the event worker's)."""
        tenant_id = self.m01.tenant(tenant)
        rows = self.su.execute(
            "SELECT payload FROM m05_tools.outbox WHERE tenant_id = %s AND type = %s ORDER BY seq",
            (to_uuid(tenant_id, "ten"), event_type),
        ).fetchall()
        return [r[0] if isinstance(r[0], dict) else json.loads(r[0]) for r in rows]

    async def run_context(self, tenant: str, connection_ids: list[str]) -> TenantContext:
        """A run credential of ``tenant`` whose recorded scope binds exactly ``connection_ids``:
        the row M9 writes through ``M01.record_run_scope`` at a run's start, planted here."""
        run = await self.context(tenant, "run")
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "bound_connection_ids) VALUES (%s, %s, %s, 'usr_planted', %s)",
            (
                to_uuid(run.tenant_id, "ten"),
                to_uuid(run.actor.id, "run"),
                f"agent:{new_id('agt')}:1",
                list(connection_ids),
            ),
        )
        return run

    def assign_for_run(self, run: TenantContext, connection_id: str) -> None:
        """Assign ``connection_id`` to the agent or workflow ``run``'s recorded scope executes, as a
        person would on the secret's page (OpenAgenticFramework#671 slice 1c). Release 2 creates an
        ``http_api_key`` or ``http_bearer`` connection restricted, so a run uses one only so."""
        row = self.su.execute(
            "SELECT version_ref FROM m01_identity.run_scopes WHERE run_id = %s",
            (to_uuid(run.actor.id, "run"),),
        ).fetchone()
        assert row is not None, run.actor.id
        target_kind, target_id, _ = str(row[0]).split(":", 2)
        self.su.execute(
            "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
            "target_id, assigned_by) VALUES (%s, %s, %s, %s, 'usr_planted') ON CONFLICT DO NOTHING",
            (to_uuid(run.tenant_id, "ten"), to_uuid(connection_id, "conn"), target_kind, target_id),
        )

    # --- the real HTTP app ----------------------------------------------------------------------

    async def session_bearer(self, tenant: str, role: Role) -> SecretStr:
        """A live session bearer of a new ``role`` member of ``tenant``, with the rows the real
        app's admission reads: the tenant's M2 row and its vault key."""
        email = f"{new_id('usr')}@example.com"
        await self.m01.member(email, tenant, role)
        tenant_id = self.m01.tenant(tenant)
        self.su.execute(
            "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
            "VALUES (%s, %s, 'standard', 'en', 'active') ON CONFLICT (id) DO NOTHING",
            (to_uuid(tenant_id, "ten"), f"workspace-{tenant}"),
        )
        await self._tenant_key(tenant_id)
        user = self.su.execute(
            "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)", (email,)
        ).fetchone()
        assert user is not None
        return self.m01._seed("session", tenant_id, user[0])

    def app_settings(self) -> Settings:
        """``create_app``'s settings as a deployment gives them, over this database and this key
        volume, so the app's vault is the real one holding this harness's master key."""
        secrets: Path = self.install.secrets_dir
        return Settings(
            env="dev",
            database_url=SecretStr(self.install.url("oaf_app", self.database)),
            master_key_dir=self.key_dir,
            vault_service_password_file=secrets / "oaf_vault_service.password",
            notify_password_file=secrets / "oaf_notify.password",
        )

    def all_audit_rows(self, tenant_id: str) -> list[tuple[str, str]]:
        """Every entry of this tenant's stream -- M5's and the vault's -- as (action, row text)."""
        return [
            (r[0], r[1])
            for r in self.su.execute(
                "SELECT action, a::text FROM m13_observability.audit_entries a "
                "WHERE tenant_id = %s ORDER BY at, action",
                (to_uuid(tenant_id, "ten"),),
            ).fetchall()
        ]

    # --- reading behind the wall ---------------------------------------------------------------

    def rows(self, tenant_id: str) -> list[tuple[object, ...]]:
        """This tenant's connection rows, every column as text, read as the cluster admin."""
        return [
            tuple(r)
            for r in self.su.execute(
                "SELECT c::text FROM m05_tools.connections c WHERE tenant_id = %s ORDER BY id",
                (to_uuid(tenant_id, "ten"),),
            ).fetchall()
        ]

    def secret_names(self, tenant_id: str) -> list[str]:
        return [
            r[0]
            for r in self.su.execute(
                "SELECT name FROM m03_vault.secrets WHERE tenant_id = %s ORDER BY name",
                (to_uuid(tenant_id, "ten"),),
            ).fetchall()
        ]

    def audit_rows(self, tenant_id: str) -> list[tuple[str, str]]:
        """M5's entries in this tenant's stream (action, every column as text), oldest first."""
        return [
            (r[0], r[1])
            for r in self.su.execute(
                "SELECT action, a::text FROM m13_observability.audit_entries a "
                "WHERE tenant_id = %s AND action LIKE 'connection.%%' ORDER BY at, action",
                (to_uuid(tenant_id, "ten"),),
            ).fetchall()
        ]

    async def vault_value(self, ctx: TenantContext, info: ConnectionInfo) -> str:
        """The token M3 holds under the connection's handle, read back through M5's own module
        door with an out-of-run reason: proof the value went to the vault, under that handle."""
        value = await self.vault.for_module("M5").use_secret(ctx, info.secret_id, "connection_test")
        return value.fields["token"].get_secret_value()


# ---------------------------------------------------------------- phase 3: registry, trust, install


class InstallWatch:
    """Watches installs with ``sys.addaudithook`` (oaf-api#41): while ``watching`` is set, any
    import, exec or compile of code from an extraction directory, and any process spawned at all,
    is recorded. An audit hook cannot be removed, so one is added per process and gated by the
    flag; ``events`` is what the window saw."""

    _installed = False
    watching = False
    events: list[tuple[str, str]] = []  # noqa: RUF012 -- one process-wide record, by design
    MARK = "oaf-install-"

    @classmethod
    def install(cls) -> None:
        if not cls._installed:
            sys.addaudithook(cls._hook)
            cls._installed = True

    @classmethod
    def _hook(cls, event: str, args: tuple[object, ...]) -> None:
        if not cls.watching:
            return
        if event in _SPAWN_EVENTS:
            cls.events.append((event, repr(args[:1])))
        elif event == "import":
            filename = args[1] if len(args) > 1 else None
            path = args[2] if len(args) > 2 else ()
            on_path = isinstance(path, list) and any(cls.MARK in str(p) for p in path)
            if on_path or (filename is not None and cls.MARK in str(filename)):
                cls.events.append((event, str(args[0])))
        elif event in ("exec", "compile"):
            code = args[0]
            where = getattr(code, "co_filename", None) if event == "exec" else args[1]
            if where is not None and cls.MARK in str(where):
                cls.events.append((event, str(where)))


_SPAWN_EVENTS = frozenset(
    {
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "os.fork",
        "os.forkpty",
        "pty.spawn",
    }
)


class RealToolsHarness(RealConnectionsHarness):
    """The real registry, trust policy and extension install over the same database, vault and
    M1 as the connections (oaf-api#41): ``PostgresToolCatalogue``, ``PostgresTrustPolicy`` over M3's
    real installation root, ``ExtensionPackages`` storing through M18's operator path into a real
    installation store on disk, and M13's real installation audit stream."""

    def __init__(self, install: Install, database: str, key_dir: Path, files_dir: Path) -> None:
        super().__init__(install, database, key_dir)
        self.files_dir = files_dir
        self._operator_ctx: TenantContext | None = None
        self._kit_trusted = False
        self.platform_root = TestKey("platform-root").fingerprint
        InstallWatch.install()

    async def start(self) -> None:
        await super().start()
        # The suite names ``audit(tenant)`` a method; the parent keeps M13's log under the same
        # name, which the connections already hold. Moved aside so the method is the one found.
        self.audit_log: PostgresAuditLog = self.__dict__.pop("audit")
        self.tools = PostgresToolCatalogue(self.engine)  # type: ignore[assignment]
        self.trust = PostgresTrustPolicy(
            self.engine, self.vault, self.audit_log, platform_root=self.platform_root
        )
        self.files_dir.mkdir(mode=0o700, parents=True, exist_ok=True)  # the volume, as deployed
        self.objects = PostgresInstallationObjects(
            self.engine,
            store=LocalDiskStore(self.files_dir).installation(),
            pins=_NoPins(),
        )
        self.packages = ExtensionPackages(
            self.engine,
            self.trust,
            self.audit_log,
            objects=self.objects,
            files=None,
            platform_version="99.0.0",
        )

    async def operator_context(self) -> TenantContext:
        """The installation operator's session; on first use it pins the kit's ``TEST_ROOT`` and
        approves ``PUBLISHER`` for it, as the suite's harness contract says an operator has."""
        if self._operator_ctx is None:
            self._operator_ctx = await self._operator()
        if not self._kit_trusted:
            self._kit_trusted = True
            await self.trust.pin_trust_root(self._operator_ctx, TEST_ROOT.fingerprint, "Test root")
            await self.trust.approve_publisher(self._operator_ctx, PUBLISHER, TEST_ROOT.fingerprint)
        return self._operator_ctx

    async def own_root_fingerprint(self) -> str:
        return await self.trust.own_root_fingerprint()

    def own_root_certificate(self, publisher: str, key: TestKey, key_id: str) -> bytes:
        """Signed by M3's real ``sign`` (scope ``installation_root``) as the operator. The suite
        calls this synchronously, so the signing runs on its own loop and engine in a thread."""
        assert self._operator_ctx is not None, "operator_context() first"
        op = self._operator_ctx

        async def sign() -> bytes:
            engine = create_engine(self.install.url("oaf_app", self.database))
            notify = create_engine(self.install.url("oaf_notify", self.database))
            try:
                vault = PostgresVault(
                    app=engine,
                    notify=notify,
                    master=LocalFileMasterKey(self.key_dir),
                    audit=self._record_vault,
                    clock=self.now,
                )
                await vault.start()
                root_key_id, root_public = await vault.installation_root_public_key()
                payload = certificate_payload(
                    publisher=publisher,
                    key_id=key_id,
                    public_key=key.public,
                    not_before=NOT_BEFORE,
                    not_after=NOT_AFTER,
                    root_public_key=root_public,
                )
                signature = await vault.sign(
                    op, "installation_root", root_key_id, pae(CERTIFICATE_PAYLOAD_TYPE, payload)
                )
                return envelope_bytes(
                    CERTIFICATE_PAYLOAD_TYPE,
                    payload,
                    [(root_fingerprint(root_public), signature)],
                )
            finally:
                await engine.dispose()
                await notify.dispose()

        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, sign()).result()

    async def approve_publisher(
        self, ctx: TenantContext, publisher: str, root_fingerprint: str
    ) -> None:
        await self.trust.approve_publisher(ctx, publisher, root_fingerprint)

    async def revoke_key(self, ctx: TenantContext, key_id: str) -> str:
        listed = await self.trust.revoke_key(ctx, key_id, "test")
        assert listed.envelope is not None
        return listed.envelope

    async def install_package(
        self, ctx: TenantContext, archive: Path, signatures: list[bytes], certs: list[bytes]
    ) -> str:
        InstallWatch.watching = True
        try:
            installed = await self.packages.install_archive(ctx, archive, signatures, certs)
        finally:
            InstallWatch.watching = False
        return installed.id

    def installs_ran_package_code(self) -> bool:
        return bool(InstallWatch.events)

    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str:
        """As the parent's, and the handle is remembered with its creator, so the suite's
        ``vault_value(secret_id)`` can read the value back through M5's own vault door."""
        connection_id = await super().create_github_connection(ctx, repository, token)
        info = await self.connections.get_connection(ctx, connection_id)
        self._secret_ctx[info.secret_id] = ctx
        return connection_id

    async def vault_value(self, secret_id: str) -> str | None:  # type: ignore[override]
        ctx = self._secret_ctx.get(secret_id)
        if ctx is None:
            return None
        value = await self.vault.for_module("M5").use_secret(ctx, secret_id, "connection_test")
        return value.fields["token"].get_secret_value()

    async def audit(self, tenant: str | None) -> list[AuditEntry]:  # type: ignore[override]
        if tenant is None:
            rows = self.su.execute(
                "SELECT actor_kind, actor_id, source, action, target_kind, target_id, before, "
                "after, at, request_id FROM m13_observability.installation_audit ORDER BY seq"
            ).fetchall()
            return [_entry(r, None) for r in rows]
        tenant_id = self.m01.tenant(tenant)
        rows = self.su.execute(
            "SELECT actor_kind, actor_id, source, action, target_kind, target_id, before, after, "
            "at, request_id FROM m13_observability.audit_entries WHERE tenant_id = %s ORDER BY seq",
            (to_uuid(tenant_id, "ten"),),
        ).fetchall()
        # Named by the suite's label, as the fake names its tenants: every row was read from that
        # tenant's own stream above, so the label is what each entry belongs to.
        return [_entry(r, tenant) for r in rows]


def _entry(row: Any, tenant_id: str | None) -> AuditEntry:
    kind, actor_id, source, action, target_kind, target_id, before, after, at, request = row
    return AuditEntry(
        scope="tenant" if tenant_id is not None else "installation",
        tenant_id=tenant_id,
        actor=Actor(kind=kind, id=actor_id),
        source=source,
        action=action,
        target_kind=target_kind,
        target_id=target_id,
        before=before,
        after=after,
        at=at,
        request_id=request,
    )


class _NoPins:
    async def pinned_digests(self, ctx: TenantContext, run_id: str) -> frozenset[str]:
        return frozenset()
