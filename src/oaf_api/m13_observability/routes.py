# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's public routes (contract M13 section 3). No request names a tenant: every tenant-scoped
handler acts in the tenant the resolver derived.

**The credential kind first, then the role.** Section 3's last column is checked here, before
anything else, and refused with ``auth.credential_kind_not_accepted``: the audit and usage reads
admit a ``session`` or an ``api_key`` and nothing else, and the operator routes a ``session`` only.
A kind the operation does not admit is not a permission question, so it is not left to the role
check to refuse -- a ``run`` or a ``delegation`` would otherwise reach the service, and the answer
it got would depend on what that service happened to do with a credential it was never meant to
see.

**No tenant id in the public document.** The public ``AuditRecord`` is every ``AuditEntry`` field
except ``tenant_id`` (section 3): the tenant is the caller's, and the export already leaves it out.

The handlers are thin on purpose. Authorisation lives where the thing being protected lives: the
two audit reads check ``audit.read`` and ``audit.export`` inside the service, the installation
stream is guarded by ``require_operator`` here and by its definer under it, and ``getUsage``
checks ``usage.read`` here because the usage reader is a function over M4 rather than a service of
this module's own.

**The operator routes are gated by M1's real check** (oaf-api#16, corrected here by oaf-api#225).
This paragraph used to say they refuse everyone, because the process carried a placeholder that
raised ``auth.operator_required`` whoever asked; that placeholder is gone, and leaving the prose
behind would have told the next reader the five routes are unreachable when they are serving. The
check now answers three ways: ``auth.credential_kind_not_accepted`` from the handler for anything
that is not a ``session``, ``auth.operator_required`` for a session that is not the installation
operator, and ``auth.step_up_required`` for the operator without a second factor inside the
step-up window.

**Two places this diverges from the contract table, both recorded rather than smoothed over.**
``configureEmailDelivery`` takes the credential (handed straight to M3, oaf-api#349) **or** the id
of a secret M3 already holds, names the sender ``from_address`` as ``getEmailDelivery`` always has,
and takes no ``mode``: phase 1 builds the SMTP mode only (oaf-api#9, oaf-api#349). And
``getUsage``'s ``limit``/``cursor`` page over M4's own cursor, which is M4's to
define.
"""

from datetime import datetime
from typing import Annotated, Any, Literal, Protocol

from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response
from fastapi.responses import StreamingResponse
from oaf_kernel.context import Actor, AuditSource, TenantContext, current_context
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m13_observability import AuditFilter, HealthReport
from oaf_kernel.contracts.m13_observability import AuditRecord as StoredAuditRecord
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import Page, PageParams, page_params
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr

from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m13_observability.alerts import (
    Alert,
    AlertPage,
    AlertRule,
    AlertRuleCreate,
    AlertRulePage,
    AlertRules,
    AlertRuleUpdate,
)
from oaf_api.m13_observability.audit import PostgresAuditLog, export_body
from oaf_api.m13_observability.email import QueuedEmail
from oaf_api.m13_observability.health import ModuleHealth, OperatorCheck
from oaf_api.m13_observability.smtp import TlsMode
from oaf_api.m13_observability.telemetry import PostgresTelemetry, TelemetrySettings
from oaf_api.m13_observability.usage import (
    USAGE_READ,
    GroupBy,
    UsageReads,
    UsageRow,
    usage_page,
)

# No prefix: the gateway mounts this router under the API version and attaches its own gate
# (authentication, the auth-origin check and the rate limits) to every route on it.
router = APIRouter(tags=["observability"])

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]

# How an export is served. A download is a file, so each format states its own media type rather
# than handing a browser JSON lines labelled as JSON.
EXPORT_MEDIA: dict[str, str] = {"jsonl": "application/x-ndjson", "csv": "text/csv"}

# Section 3's credential-kind column. The audit and usage reads: a person's session or an API key.
# The operator routes: a person's session only -- an operator decision is a person's (ADR 0020).
TENANT_KINDS: frozenset[str] = frozenset({"session", "api_key"})
OPERATOR_KINDS: frozenset[str] = frozenset({"session"})


def _admit(ctx: TenantContext, kinds: frozenset[str]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


class Authorizes(Protocol):
    """The permission check, M1's. Named by module number rather than by its package: the
    database-access lint reads every name in this file and would take the package path for a
    reference to another module's schema (oaf-kernel#56)."""

    async def authorize(self, ctx: TenantContext, action: str) -> None: ...


# The public entry: every field of the kernel's ``AuditEntry`` but ``tenant_id`` (section 3). Named
# as the kernel's is, so the document's schema keeps the contract's name; the kernel's own model
# no longer appears in the document at all. The docstrings below are the document's descriptions.
class AuditEntry(BaseModel):
    """One audit entry: who did what, from where, to which object, and when. The workspace is the
    caller's own and is not repeated."""

    scope: Literal["tenant", "installation"] = "tenant"
    actor: Actor
    source: AuditSource
    action: str
    target_kind: str
    target_id: str
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    at: AwareDatetime
    request_id: str


# The service answers ``StoredAuditRecord``, the kernel's, which carries the tenant; ``_public`` is
# the one place it becomes this.
class AuditRecord(BaseModel):
    """One audit entry with its id and, when known, the display name of whoever made it."""

    id: str
    entry: AuditEntry
    actor_name: str | None


class AuditRecordPage(Page[AuditRecord]):
    """``listAuditEntries`` and ``listInstallationAudit``'s response.

    Named, with a title, for the reason M4's ``ProviderPage`` is: FastAPI names
    ``Page[AuditRecord]`` inline ``Page_AuditRecord_``, which the kernel's schema-name rule
    refuses, and a subclass that adds no field collapses back onto that name without one.
    """

    model_config = ConfigDict(title="AuditRecordPage")


def _public(page: Page[StoredAuditRecord]) -> AuditRecordPage:
    """The service's page with the tenant id taken off every entry. Each entry is rebuilt from its
    dump with ``tenant_id`` excluded, so the public model, not the kernel's, decides what the
    document carries."""
    return AuditRecordPage(
        items=[
            AuditRecord(
                id=r.id,
                entry=AuditEntry(**r.entry.model_dump(exclude={"tenant_id"})),
                actor_name=r.actor_name,
            )
            for r in page.items
        ],
        next_cursor=page.next_cursor,
    )


class UsagePage(Page[UsageRow]):
    """``getUsage``'s response. Named for the same reason as ``AuditRecordPage``."""

    model_config = ConfigDict(title="UsagePage")


class EmailFailure(BaseModel):
    """The newest message given up on: which kind of mail and why, never the address."""

    template: str
    reason: str
    queued_at: datetime


class EmailDeliveryView(BaseModel):
    """What the operator may see. Never the credential, and never the secret's id, which is of no
    use to a reader. ``last_test_ok`` is ``None`` when nobody has tested the setting yet.
    ``failed_last_day`` counts messages given up on after their last attempt in the last 24 hours,
    and ``last_failure`` is the newest of them at any time, so a dropped mail is not silent."""

    configured: bool
    from_address: str | None
    host: str | None = None
    port: int | None = None
    tls: TlsMode | None = None
    last_test_ok: bool | None
    failed_last_day: int = 0
    last_failure: EmailFailure | None = None


class SmtpCredential(BaseModel):
    """The SMTP login. Write-only: handed to M3 and never returned or kept by this module."""

    username: str = Field(min_length=1, max_length=320)
    password: SecretStr = Field(min_length=1, max_length=1000)


class DeliveryChange(BaseModel):
    """The operator's SMTP server and how to log in to it. Exactly one of ``credential`` and
    ``secret_id`` (a secret M3 already holds, purpose ``email_delivery``)."""

    host: str | None = Field(default=None, max_length=253)
    port: int | None = Field(default=None, ge=1, le=65535)
    tls: TlsMode | None = None
    from_address: str | None = Field(default=None, max_length=320)
    credential: SmtpCredential | None = None
    secret_id: str | None = Field(default=None, max_length=80)


class TestTarget(BaseModel):
    to: str = Field(max_length=320)
    language: Literal["en", "es"] = "en"


class TestResult(BaseModel):
    ok: bool


def _audit(request: Request) -> PostgresAuditLog:
    log: PostgresAuditLog = request.app.state.audit
    return log


def _email(request: Request) -> QueuedEmail:
    email: QueuedEmail = request.app.state.email
    return email


def _health(request: Request) -> ModuleHealth:
    health: ModuleHealth = request.app.state.module_health
    return health


def _providers(request: Request) -> UsageReads:
    providers: UsageReads = request.app.state.usage_providers
    return providers


def _telemetry(request: Request) -> PostgresTelemetry:
    telemetry: PostgresTelemetry = request.app.state.telemetry
    return telemetry


def _alert_rules(request: Request) -> AlertRules:
    rules: AlertRules = request.app.state.alert_rules
    return rules


def _authorizer(request: Request) -> Authorizes:
    authorizer: Authorizes = request.app.state.authorizer
    return authorizer


def _operator(request: Request) -> OperatorCheck:
    operator: OperatorCheck = request.app.state.operator_check
    return operator


Audit = Annotated[PostgresAuditLog, Depends(_audit)]
Email = Annotated[QueuedEmail, Depends(_email)]
Health = Annotated[ModuleHealth, Depends(_health)]
Providers = Annotated[UsageReads, Depends(_providers)]
Telemetry = Annotated[PostgresTelemetry, Depends(_telemetry)]
Authorizer = Annotated[Authorizes, Depends(_authorizer)]
Operator = Annotated[OperatorCheck, Depends(_operator)]


def _filter(
    actor_id: str | None,
    source: str | None,
    action: str | None,
    target_kind: str | None,
    target_id: str | None,
    request_id: str | None,
    from_: datetime | None,
    to: datetime | None,
) -> AuditFilter:
    """The query string as the service's filter. The range check is the service's, so the list and
    the export cannot disagree about what a bad range is."""
    return AuditFilter(
        actor_id=actor_id,
        source=source,
        action=action,
        target_kind=target_kind,
        target_id=target_id,
        request_id=request_id,
        from_=from_,
        to=to,
    )


# --- the tenant's audit stream ------------------------------------------------------------------


@router.get("/audit", operation_id="listAuditEntries", response_model=AuditRecordPage)
async def list_audit_entries(
    ctx: Ctx,
    audit: Audit,
    params: Params,
    actor_id: Annotated[str | None, Query(max_length=80)] = None,
    source: Annotated[str | None, Query(max_length=40)] = None,
    action: Annotated[str | None, Query(max_length=80)] = None,
    target_kind: Annotated[str | None, Query(max_length=40)] = None,
    target_id: Annotated[str | None, Query(max_length=80)] = None,
    request_id: Annotated[str | None, Query(max_length=80)] = None,
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: Annotated[datetime | None, Query()] = None,
) -> AuditRecordPage:
    _admit(ctx, TENANT_KINDS)
    flt = _filter(actor_id, source, action, target_kind, target_id, request_id, from_, to)
    return _public(await audit.query_audit(ctx, flt, params))


@router.get("/audit/export", operation_id="exportAuditEntries")
async def export_audit_entries(
    ctx: Ctx,
    audit: Audit,
    format: Annotated[Literal["jsonl", "csv"], Query()] = "jsonl",
    actor_id: Annotated[str | None, Query(max_length=80)] = None,
    source: Annotated[str | None, Query(max_length=40)] = None,
    action: Annotated[str | None, Query(max_length=80)] = None,
    target_kind: Annotated[str | None, Query(max_length=40)] = None,
    target_id: Annotated[str | None, Query(max_length=80)] = None,
    request_id: Annotated[str | None, Query(max_length=80)] = None,
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: Annotated[datetime | None, Query()] = None,
) -> StreamingResponse:
    """The whole selection as a streamed file (section 3), read a page at a time, so the export
    is never held whole in memory. The tenant id is not among the columns: the file is handed to a
    person, who already knows whose tenant it is.

    Every refusal -- the kind, ``audit.export``, a bad range, the size cap -- is decided by
    ``open_export`` before the response starts, so it reaches the caller as a status, never as a
    200 with a short file."""
    _admit(ctx, TENANT_KINDS)
    flt = _filter(actor_id, source, action, target_kind, target_id, request_id, from_, to)
    pages = await audit.open_export(ctx, flt)
    return StreamingResponse(
        export_body(pages, format),
        media_type=EXPORT_MEDIA[format],
        headers={"Content-Disposition": f'attachment; filename="audit.{format}"'},
    )


# --- usage --------------------------------------------------------------------------------------


@router.get("/usage", operation_id="getUsage", response_model=UsagePage)
async def get_usage(
    ctx: Ctx,
    providers: Providers,
    authorizer: Authorizer,
    params: Params,
    group_by: Annotated[GroupBy, Query()] = "provider",
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: Annotated[datetime | None, Query()] = None,
) -> Page[UsageRow]:
    _admit(ctx, TENANT_KINDS)
    await authorizer.authorize(ctx, USAGE_READ)
    return await usage_page(providers, ctx, group_by, params, since=from_, until=to)


# --- the operator's pages -----------------------------------------------------------------------


Rules = Annotated[AlertRules, Depends(_alert_rules)]


# Alert rules and alerts (oaf-api#37): a person's session or an API key, admin and up through M1's
# ``alert.read`` and ``alert_rule.manage`` inside the service.
@router.get("/alert-rules", operation_id="listAlertRules", response_model=AlertRulePage)
async def list_alert_rules(ctx: Ctx, params: Params, rules: Rules) -> Page[AlertRule]:
    _admit(ctx, TENANT_KINDS)
    return await rules.list_rules(ctx, params)


@router.post("/alert-rules", operation_id="createAlertRule", status_code=201)
async def create_alert_rule(ctx: Ctx, body: AlertRuleCreate, rules: Rules) -> AlertRule:
    _admit(ctx, TENANT_KINDS)
    return await rules.create_rule(ctx, body)


@router.patch("/alert-rules/{alert_rule_id}", operation_id="updateAlertRule")
async def update_alert_rule(
    ctx: Ctx, alert_rule_id: str, body: AlertRuleUpdate, rules: Rules
) -> AlertRule:
    _admit(ctx, TENANT_KINDS)
    return await rules.update_rule(ctx, alert_rule_id, body)


@router.delete("/alert-rules/{alert_rule_id}", operation_id="deleteAlertRule", status_code=204)
async def delete_alert_rule(ctx: Ctx, alert_rule_id: str, rules: Rules) -> Response:
    _admit(ctx, TENANT_KINDS)
    await rules.delete_rule(ctx, alert_rule_id)
    return Response(status_code=204)


@router.get("/alerts", operation_id="listAlerts", response_model=AlertPage)
async def list_alerts(
    ctx: Ctx,
    params: Params,
    rules: Rules,
    condition: Annotated[str | None, Query(max_length=40)] = None,
) -> Page[Alert]:
    _admit(ctx, TENANT_KINDS)
    return await rules.list_alerts(ctx, params, condition)


@router.get("/operator/email-delivery", operation_id="getEmailDelivery")
async def get_email_delivery(ctx: Ctx, email: Email, operator: Operator) -> EmailDeliveryView:
    _admit(ctx, OPERATOR_KINDS)
    await operator.require_operator(ctx)
    return EmailDeliveryView(**await email.delivery_settings())


@router.put("/operator/email-delivery", operation_id="configureEmailDelivery")
async def configure_email_delivery(
    ctx: Ctx, email: Email, operator: Operator, body: DeliveryChange
) -> EmailDeliveryView:
    """The operator's SMTP settings. A credential in the body goes straight to M3; this module
    keeps only the secret's id."""
    _admit(ctx, OPERATOR_KINDS)
    await operator.require_operator(ctx)
    credential = (
        None
        if body.credential is None
        else SecretValue(
            kind="username_password",
            fields={
                "username": SecretStr(body.credential.username),
                "password": body.credential.password,
            },
        )
    )
    await email.configure_delivery(
        ctx,
        body.secret_id,
        body.from_address,
        host=body.host,
        port=body.port,
        tls=body.tls,
        credential=credential,
    )
    return EmailDeliveryView(**await email.delivery_settings())


@router.post("/operator/email-delivery/test", operation_id="testEmailDelivery")
async def test_email_delivery(
    ctx: Ctx, email: Email, operator: Operator, body: TestTarget
) -> TestResult:
    _admit(ctx, OPERATOR_KINDS)
    await operator.require_operator(ctx)
    return TestResult(ok=await email.test_delivery(ctx, body.to, body.language))


@router.get("/operator/health", operation_id="getPlatformHealth")
async def get_platform_health(ctx: Ctx, health: Health) -> HealthReport:
    """The operator check is inside ``platform_health``: the report is refused, never trimmed."""
    _admit(ctx, OPERATOR_KINDS)
    return await health.platform_health(ctx)


@router.get("/operator/audit", operation_id="listInstallationAudit", response_model=AuditRecordPage)
async def list_installation_audit(
    ctx: Ctx, audit: Audit, operator: Operator, params: Params
) -> AuditRecordPage:
    """A73. ``require_operator`` first, as every other operator route: it is M1's check and the one
    that demands a recent second factor, which the definer under it cannot see. The definer still
    refuses anyone who is not the installation operator, as a second fence."""
    _admit(ctx, OPERATOR_KINDS)
    await operator.require_operator(ctx)
    return _public(await audit.list_installation_audit(ctx, params))


# ``updateTelemetrySettings`` reads its body itself, so a body that is not exactly the three fields
# -- a ``headers`` map among them -- is the contract's ``telemetry.settings_invalid`` and not the
# gateway's generic ``request.validation``. The document still names the one shape it accepts.
_TELEMETRY_BODY: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {"schema": {"$ref": "#/components/schemas/TelemetrySettings"}}
        },
    }
}


@router.get("/operator/telemetry", operation_id="getTelemetrySettings")
async def get_telemetry_settings(
    ctx: Ctx, telemetry: Telemetry, operator: Operator
) -> TelemetrySettings:
    _admit(ctx, OPERATOR_KINDS)
    await operator.require_operator(ctx)
    return await telemetry.stored()


@router.put(
    "/operator/telemetry", operation_id="updateTelemetrySettings", openapi_extra=_TELEMETRY_BODY
)
async def update_telemetry_settings(
    ctx: Ctx, telemetry: Telemetry, operator: Operator, request: Request
) -> TelemetrySettings:
    """Where every service exports OpenTelemetry, read by each at its next start. No header and no
    credential: a backend that needs one sits behind a Collector the operator runs. Do not put a
    credential in the endpoint URL; one with a user, password, query or fragment is refused."""
    _admit(ctx, OPERATOR_KINDS)
    await operator.require_operator(ctx)
    try:
        body = await request.json()
    except ValueError:
        raise ApiError("telemetry.settings_invalid", status=400) from None
    return await telemetry.update_telemetry_settings(ctx, body)


def install_observability(
    app: FastAPI,
    gateway: ApiGateway,
    *,
    audit: PostgresAuditLog,
    email: QueuedEmail,
    health: ModuleHealth,
    providers: UsageReads,
    authorizer: Authorizes,
    operator: OperatorCheck,
    telemetry: PostgresTelemetry,
    alert_rules: AlertRules,
) -> None:
    """Serve M13's routes on ``app``, through ``gateway``. The caller owns the services and the
    engine under them.

    Mounted rather than included: the gateway supplies the version prefix and the gate, so no
    route here is reachable without a credential, and none of them can drift out of the rate
    limits by being added some other way.

    ``authorizer`` is set only if nothing has set one: M1 puts its own there, and in a process
    that serves both modules the two are the same object.
    """
    app.state.audit = audit
    app.state.email = email
    app.state.module_health = health
    app.state.usage_providers = providers
    app.state.operator_check = operator
    app.state.telemetry = telemetry
    if getattr(app.state, "authorizer", None) is None:
        app.state.authorizer = authorizer
    app.state.alert_rules = alert_rules
    gateway.mount("m13_observability", router)
