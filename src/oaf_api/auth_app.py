# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``create_auth_app()``: the ``oaf-auth`` process (ADR 0009; M01 section 3, *served by oaf-auth*).

A second entry point over the same image, with its **own database login**, ``oaf_auth`` — the only
role that may call ``oaf.mint_session`` (ADR 0014). Run it as:

    OAF_DATABASE_USER=oaf_auth OAF_DATABASE_PASSWORD_FILE=<dir>/oaf_auth.password \\
      uv run uvicorn oaf_api.auth_app:create_auth_app --factory --port 8001

**It is reachable only on the internal network.** The gateway (oaf-api#7, ruling I3) routes
``/v1/auth/*`` here and applies CORS, the ``Origin`` / ``X-OAF-Auth`` check and the rate limits in
front; nothing publishes this port. M1 checks the † endpoints again itself anyway
(``routes_auth._guard``), because a process that trusts a door in front of it is a process
that is wrong the day somebody moves the door.

**It holds no M3 code, no master key and no grant on any M3 function** (R23, contracts C49). Where
it needs the vault it reaches M3 through the internal listener at ``OAF_API_INTERNAL_URL``,
presenting its own service token: sign-up's ``create_tenant_key_for_signup``, and the seal and open
of a TOTP seed (purpose ``totp_seed``, oaf-api#228), and a redirect login's client secret
(``read_installation_secret``, purpose ``sign_in_provider``, oaf-api#130). Its audit and email go to
M13 the same way.

It also serves ``/v1/me/two-factor`` (oaf-api#228, coordinator ruling): the gateway forwards those
paths here because ``m01_identity.two_factor`` is ``oaf_auth``'s table.

M2's ``create_personal_tenant`` runs in this process, as ``oaf_auth``, which is what makes it
enqueue the durable key job rather than create the key.
"""

import asyncio
import base64
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Literal

import httpx
from fastapi import FastAPI
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import (
    InstallationScanVersionQuery,
    OpenInstallationValue,
    ReadInstallationSecret,
    ReportSealedValues,
    SealedValueCount,
    SealInstallationValue,
    SecretValue,
    SignupTenantKey,
    VaultInternalV1,
)
from oaf_kernel.contracts.m13_observability import (
    EmailDeliveryQuery,
    ObservabilityInternalV1,
    RecordAudit,
    RecordInstallationAudit,
    SendResult,
    SendUntenantedEmail,
    TenantedEmailTemplate,
    UntenantedEmailTemplate,
)
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.internal.http import internal_client
from oaf_kernel.internal.idempotency import idempotency_key
from pydantic import SecretBytes, SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.concurrency import run_in_threadpool

from oaf_api import health
from oaf_api.app import _read_service_token, _stop_schedule, check_database_login
from oaf_api.db.login import login_engine
from oaf_api.m01_identity.accounts import AccountService
from oaf_api.m01_identity.oidc import OidcClient, ProviderFetch, RedirectLogins
from oaf_api.m01_identity.routes_auth import install_auth_routes
from oaf_api.m01_identity.routes_oidc import install_oidc_routes
from oaf_api.m01_identity.routes_two_factor import install_two_factor_routes
from oaf_api.m01_identity.sealed_seeds import SeedReport
from oaf_api.m01_identity.sessions import SessionService
from oaf_api.m01_identity.totp import SeedStore
from oaf_api.m01_identity.two_factor import TwoFactorService
from oaf_api.m02_tenancy.service import PostgresTenancy
from oaf_api.m12_outside_doors.client_address import forwarded_client
from oaf_api.m13_observability.telemetry import start_telemetry
from oaf_api.scheduler.jobs import sealed_seed_report_schedule
from oaf_api.scheduler.loop import advisory_lock, run_forever
from oaf_api.settings import Settings, trusted_proxy_networks

logger = logging.getLogger(__name__)

AUTH_ROLE = "oaf_auth"


class _SettingsOrigins:
    """M17's ``get_public_origins`` until M17 lands (oaf-api#18, Task 25).

    The kernel's M17 fake is the right stand-in for a test; a **process** cannot start with a fake,
    so this reads the configured origins instead. ``api_public_origin`` is what ADR 0009 point 11's
    plain-HTTP decision reads, so it is a setting here rather than an empty string: an empty one
    would silently mean "HTTPS" and set a ``Secure`` cookie on a plain-HTTP install, which is the
    one direction that fails closed in appearance and open in fact.

    ``warnings`` carries ``cross_site`` when the operator recorded it, because classifying two
    origins by registrable domain is M17's (C13) and ADR 0009 leaves the public-suffix source
    unsettled.
    """

    def __init__(self, settings: Settings) -> None:
        self._origins = list(settings.allowed_origins)
        self._api_origin = settings.api_public_origin
        self._cross_site = settings.cross_site_ui

    async def get_public_origins(self) -> PublicOrigins:
        return PublicOrigins(
            api_public_origin=self._api_origin,
            ui_origins=list(self._origins),
            warnings=["cross_site"] if self._cross_site else [],
        )


class _InternalObservability:
    """M13's ``AuditLog`` and ``Email`` as ``oaf-auth`` holds them: calls on the internal listener.

    ``record_audit`` forwards the new session's hash and tenant (ADR 0020 point 4), never the bearer
    value; the two no-credential operations forward nothing. Each mutating call carries an
    idempotency key: an audit entry's own request id, or the ``mail:<email_token_id>`` the caller
    bound for a message.
    """

    def __init__(self, client: Any) -> None:
        self._client = client

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        with bind_credential(ctx), idempotency_key(f"audit:{entry.request_id}"):
            await self._client.record_audit(RecordAudit(entry=entry))

    async def record_installation_audit(self, ctx: TenantContext | None, entry: AuditEntry) -> None:
        with idempotency_key(f"audit:{entry.request_id}"):
            await self._client.record_installation_audit(RecordInstallationAudit(entry=entry))

    async def query_audit(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover
        raise ApiError("platform.unavailable", status=503)

    async def email_delivery_configured(self) -> bool:
        state = await self._client.email_delivery_configured(EmailDeliveryQuery())
        return bool(state.configured)

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        # Not a caller of send_email: that is the API's, under a session (M13 section 2).
        raise ApiError("platform.unavailable", status=503)

    async def send_untenanted_email(
        self,
        template: UntenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        result: SendResult = await self._client.send_untenanted_email(
            SendUntenantedEmail(template=template, to=to, language=language, params=params)
        )
        return result


class _InternalSignupKeys:
    """``M03.create_tenant_key_for_signup`` on the internal listener; the caller binds the
    ``signup-key:<lifecycle_id>`` idempotency key."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def create_tenant_key_for_signup(self, lifecycle_id: str) -> str:
        answer = await self._client.create_tenant_key_for_signup(
            SignupTenantKey(lifecycle_id=lifecycle_id)
        )
        return str(answer.outcome)


class _InternalSealing:
    """``M03.seal_installation_value`` and ``open_installation_value`` on the internal listener, in
    the in-process shape ``totp.SealedValues`` names (the adapter its docstring asks for).

    The request models carry the value as base64 text (contract M03, the note above
    ``SealInstallationValue``); this adapter does the encoding both ways so ``SeedStore`` deals in
    bytes alone. M3 answers this process for purpose ``totp_seed`` only (R23).
    """

    def __init__(self, client: Any) -> None:
        self._client = client

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        if purpose != "totp_seed":
            raise ApiError("platform.unavailable", status=503)
        encoded = base64.b64encode(value.get_secret_value()).decode()
        answer = await self._client.seal_installation_value(
            SealInstallationValue(purpose=purpose, context=context, value=SecretStr(encoded))
        )
        return bytes(answer.sealed)

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        if purpose != "totp_seed":
            raise ApiError("platform.unavailable", status=503)
        answer = await self._client.open_installation_value(
            OpenInstallationValue(purpose=purpose, context=context, sealed=base64.b64encode(sealed))
        )
        return SecretBytes(base64.b64decode(answer.value.get_secret_value()))

    async def installation_scan_version(self) -> int:
        """M03 OQ 7: the active installation-key version, for the enrolment barrier and the
        report job (``m01_identity.sealed_seeds``)."""
        answer = await self._client.installation_scan_version(InstallationScanVersionQuery())
        return int(answer.version)

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None:
        """M03 OQ 7: M1's report. The wire carries no owner -- M3 fixes it to ``m01`` -- so an
        owner other than ``m01`` is refused here rather than sent as M1's. Each call is its own
        report, so each binds a fresh idempotency key: a retry of one call replays it, and the next
        run's different counts are never mistaken for a duplicate."""
        if owner != "m01":
            raise ApiError("platform.unavailable", status=503)
        with idempotency_key(f"m01-seed-report:{uuid.uuid4().hex}"):
            await self._client.report_sealed_values(
                ReportSealedValues(
                    counts=[
                        SealedValueCount(version=version, count=count)
                        for version, count in sorted(counts.items())
                    ],
                    scanned_version=scanned_version,
                )
            )


class _InternalSignInSecrets:
    """``M03.read_installation_secret`` on the internal listener, for a redirect login's client
    secret. M3 answers this process only for a secret whose stored purpose is ``sign_in_provider``
    (R4, R23); the value is sent unmasked and never logged on either side (ADR 0020 amendment 7)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def read_installation_secret(self, secret_id: str) -> SecretValue:
        value: SecretValue = await self._client.read_installation_secret(
            ReadInstallationSecret(secret_id=secret_id)
        )
        return value


def build_auth_engine(conninfo: SecretStr) -> AsyncEngine:
    """This process's engine under the ``oaf_auth`` login."""
    return login_engine(conninfo.get_secret_value(), pool_pre_ping=True)


def create_auth_app(
    settings: Settings | None = None,
    *,
    sessions: SessionService | None = None,
    accounts: AccountService | None = None,
    two_factor: TwoFactorService | None = None,
    redirect_logins: RedirectLogins | None = None,
    internal_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """The ``oaf-auth`` process. ``sessions`` (and ``accounts``, ``two_factor``,
    ``redirect_logins``) replace the production services (tests build them over their own engine),
    in which case no engine is opened here. ``internal_transport`` carries the M3 and M13 calls to
    the internal listener in place of the network, so a test can drive this process against a real
    ``create_internal_app`` in the same event loop; the clients, their declarations and the token
    are the production ones."""
    settings = settings or Settings()
    app = FastAPI(
        title="OpenAgenticFramework authentication",
        version=settings.version,
        # This process serves no public document: /v1/openapi.json is the API's, and these routes
        # are already in it. A second document on an internal port would be a second answer.
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    engine: AsyncEngine | None = None
    seed_report: SeedReport | None = None
    clients: list[Any] = []
    database_conninfo: SecretStr | None = None
    database_role: str | None = None
    if sessions is None:
        # Fails fast, naming the setting, when no database login is configured (oaf-api#102).
        database_conninfo = SecretStr(settings.database_conninfo())  # holds the password
        database_role = settings.database_role()
        if database_role != AUTH_ROLE:
            raise ValueError(
                f"oaf-auth must log in as {AUTH_ROLE!r}, not {database_role!r}: set "
                f"OAF_DATABASE_USER={AUTH_ROLE} with that role's own password file. Only "
                f"{AUTH_ROLE} may call oaf.mint_session."
            )
        engine = build_auth_engine(database_conninfo)
        origins = _SettingsOrigins(settings)
        sessions = SessionService(engine, origins)
        token = _read_service_token(settings.service_token_file)
        if token is not None:
            # The Protocols are the declarations the clients are built from; ``Any`` because a
            # Protocol class is abstract to the type checker.
            m13_contract: Any = ObservabilityInternalV1
            m03_contract: Any = VaultInternalV1
            m13 = internal_client(
                m13_contract, settings.api_internal_url, token, transport=internal_transport
            )
            m03 = internal_client(
                m03_contract, settings.api_internal_url, token, transport=internal_transport
            )
            clients.extend([m13, m03])
            observability = _InternalObservability(m13)
            seeds = SeedStore(_InternalSealing(m03))
            two_factor = TwoFactorService(engine, seeds, observability, sessions)
            # M1's sealed-seed report (M03 OQ 7, oaf-api#360), in the process that holds the seeds.
            seed_report = SeedReport(engine, seeds)
            accounts = AccountService(
                engine,
                sessions,
                PostgresTenancy(engine),
                _InternalSignupKeys(m03),
                observability,
                observability,
                origins,
                second_factor=two_factor.check,
            )
            # Google, Microsoft and generic OIDC (oaf-api#130). The client secret comes from M3
            # over the internal listener; the provider fetches go straight out (oidc.ProviderFetch).
            redirect_logins = RedirectLogins(
                engine, origins, _InternalSignInSecrets(m03), OidcClient(ProviderFetch())
            )
            clients.append(redirect_logins)
        else:
            # Without a service token nothing can reach M13 or M3, so the account routes answer
            # platform.unavailable rather than signing anybody up with no audit and no mail.
            logger.error("oaf-auth has no service token: the account routes are unavailable")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # A failure here stops the server before it serves anything. A connection option such as
        # `-c role=…` can make a login act as another role, so the session's current_user is
        # checked rather than the setting that was asked for.
        if database_conninfo is not None and database_role is not None:
            await run_in_threadpool(check_database_login, database_conninfo, database_role)
        # OpenTelemetry export, when the operator turned it on (contract M13, oaf-api#36): read
        # once at start under this process's own login; off by default and off if unreadable.
        if engine is not None:
            await start_telemetry("oaf-auth", engine, service_version=settings.version)
        stop = asyncio.Event()
        scheduled: asyncio.Task[None] | None = None
        if seed_report is not None and engine is not None:
            # Under this process's own login; a second oaf-auth replica skips a run the first holds.
            scheduled = asyncio.create_task(
                run_forever(
                    (sealed_seed_report_schedule(seed_report.run),), advisory_lock(engine), stop
                )
            )
        try:
            yield
        finally:
            stop.set()
            if scheduled is not None:
                await _stop_schedule(scheduled)
            for client in clients:
                await client.aclose()
            if engine is not None:
                await engine.dispose()

    app.router.lifespan_context = lifespan
    app.state.settings = settings
    install_error_handler(app)
    # Every request here comes through the gateway, so the peer is never the client. Only an address
    # the gateway forwarded counts, and only when OAF_TRUSTED_PROXIES names the gateway's network.
    proxies = trusted_proxy_networks(settings)
    install_auth_routes(
        app,
        sessions=sessions,
        client_address=lambda request: forwarded_client(request, proxies),
        accounts=accounts,
        two_factor=two_factor,
    )
    install_two_factor_routes(app, two_factor=two_factor)
    install_oidc_routes(app, redirect_logins=redirect_logins)
    app.include_router(health.router)
    return app
