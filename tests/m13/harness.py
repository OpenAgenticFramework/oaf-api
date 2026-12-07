# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealObservabilityHarness``: the M13 contract suite over the real module on a real database.

What is real: the audit streams and their wall, the ``list_installation_audit`` definer, the email
queue with its sealed link, platform health, the export, and — through ``RealM01Harness`` with this
module's ``PostgresAuditLog`` swapped in for the kernel fake — M1's invitation sending and the audit
rows M1's own changes write.

What stands in, and why:

* **M3** (Task 18) is the kernel's ``FakeVault``: sealing, opening and the installation-secret read.
  Nothing here reaches into M3's tables to avoid it.
* **M4** (Task 24) is the kernel's ``FakeProviders``, which records usage with a trusted
  ``version_ref`` and groups by it — so ``getUsage`` is exercised over the contract it will keep.
* **M1's operator check** is the database's own ``oaf.current_credential_is_operator()``: the
  identity half of what the real ``PostgresOperatorCheck`` reads, so nothing here passes against a
  weaker rule on that half. Its recency half (A129) is left unanswered on purpose -- this suite
  seeds no second factor, and standing it in would be M13's tests deciding M1's step-up window.
* **The mailbox** collects what was delivered, standing in for the installation's SMTP, which
  phase 1 does not wire.
* **Time**: the database clock cannot be moved, so ``advance`` moves expiries back instead.
"""

import asyncio
import base64
import contextvars
import hashlib
import importlib.util
import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal

import httpx  # the kernel's internal_client is built on httpx, not httpx2
import psycopg
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m04_providers import ProviderCreate, UsageRecordIn
from oaf_kernel.contracts.m09_orchestrator import ANSWER_ACTION, QueueHealth
from oaf_kernel.contracts.m10_runner import OutboundRequest, OutboundResponse, RunnerCapacity
from oaf_kernel.contracts.m13_observability import (
    ACTIONS,
    AuditFilter,
    ChatChannelKind,
    EmailTemplate,
    MattermostAdapterIn,
    NotificationChannel,
    NotifyPendingActionRequest,
    ObservabilityInternalV1,
    SendResult,
    TenantedEmailTemplate,
    UntenantedEmailTemplate,
)
from oaf_kernel.contracts.m18_files import PurgeHealth
from oaf_kernel.db import bind_credential, create_engine, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.fakes.m04_providers import FakeProviders
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection, idempotency_key
from oaf_kernel.internal.http import internal_client
from oaf_kernel.pagination import PageParams
from oaf_kernel.telemetry import build_telemetry
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m01_identity import DbRefused as M01DbRefused
from oaf_kernel.testing.m13_observability import DbRefused
from opentelemetry.sdk._logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_api.auth_app import _InternalObservability
from oaf_api.db.guard.manifest import M18_OWNER
from oaf_api.events.reader import OutboxReader
from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m01_identity.accounts import AccountService
from oaf_api.m01_identity.approval_links import APPROVAL_LINK_ACTION, approval_link_issuer
from oaf_api.m01_identity.directory import PostgresDirectory
from oaf_api.m02_tenancy.service import PostgresTenancy
from oaf_api.m13_observability import audit as audit_module
from oaf_api.m13_observability import internal as m13_internal
from oaf_api.m13_observability.adapters.mattermost import MattermostClient
from oaf_api.m13_observability.alerts import AlertRuleCreate, AlertRules, PostgresAlerts
from oaf_api.m13_observability.audit import PostgresAuditLog
from oaf_api.m13_observability.consumers import (
    PURGE_STALLED,
    EventCursors,
    PurgeStalledRecorder,
)
from oaf_api.m13_observability.email import (
    LINK_PLACEHOLDER,
    QueuedEmail,
    render,
    template_text,
)
from oaf_api.m13_observability.health import ModuleHealth
from oaf_api.m13_observability.notify import Notifications
from oaf_api.m13_observability.smtp import SmtpServer
from oaf_api.m13_observability.telemetry import PostgresTelemetry
from oaf_api.m13_observability.usage import usage_rows
from oaf_api.m18_files.events import FilesEventSource
from oaf_api.m18_files.purge import PurgeHealthReader
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m01.harness import RealM01Harness

# What ``set_health`` starts from: a vault whose backup nobody has confirmed yet warns, which is
# the state a fresh installation is really in.
DEFAULT_HEALTH: dict[str, Any] = {
    "vault": {"backup_confirmed": False},
    "auth": {},
    "provider_error_rates": {},
    "signup_keys_pending": 0,
}

# The SMTP settings a configured installation in this suite carries. Nothing is sent to them: the
# suite's mailbox collects, and ``test_smtp_delivery.py`` runs its own server.
SUITE_SMTP: dict[str, Any] = {"host": "smtp.example.test", "port": 587, "tls": "starttls"}

_IS_OPERATOR = text("SELECT oaf.current_credential_is_operator()")


class PurposeBoundVault(FakeVault):
    """The kernel's ``FakeVault`` with M3's purpose-bound installation-secret read, which the real
    ``PostgresVault`` serves and the kernel fake does not declare publicly yet. The fake's own
    purpose check answers it, the same one it applies to ``oaf-auth``'s reads."""

    async def read_installation_secret_for(self, secret_id: str, purpose: str) -> SecretValue:
        return self._read_installation("oaf-api", secret_id, purpose)

    # M03 OQ 7's barrier before a sealed link is persisted (oaf-api#137). The fake has no rotation
    # racing the write, so the sealed version is always the active one; the real barrier is
    # exercised against the database in tests/m03/test_sealed_values.py.
    async def hold_installation_version(self, conn: Any, sealed: bytes) -> bool:
        return True


class _RolledBack(Exception):
    """Raised to roll a transaction back, and caught by the step that opened it."""


class Delivered:
    """One message as it reached the mailbox, rendered, with its link substituted.

    ``sender`` and ``tenant_id`` are what the contract suite reads to tell M13's two senders apart:
    they render identically and answer identically, so without them a test cannot see which
    operation queued a message (contract section 6, amended 2026-11-02).
    """

    def __init__(
        self,
        template: str,
        to: str,
        language: str,
        body: str,
        sender: str,
        tenant_id: str | None,
    ) -> None:
        self.template = template
        self.to = to
        self.language = language
        self.body = body
        self.sender = sender
        self.tenant_id = tenant_id


class Mailed:
    """One message as it reached the mailbox.

    A delivery pass reads a queue row, and that row records neither which sender queued the message
    nor any tenant — it has no such columns. So this carries only what a mailbox is handed, and it
    is a different event from ``Delivered``, which is the record taken at queue time where both are
    known. One type for both would have to lie about one of them.
    """

    def __init__(self, to: str, language: str, body: str) -> None:
        self.to = to
        self.language = language
        self.body = body


class CollectingMailbox:
    """The test mailbox. Stands in for the installation's SMTP, which phase 1 does not wire."""

    def __init__(self) -> None:
        self.delivered: list[Mailed] = []
        self.fail = False

    async def deliver(
        self,
        *,
        to: str,
        language: str,
        body: str,
        credential: SecretValue,
        server: SmtpServer,
    ) -> None:
        if self.fail:
            raise ApiError("platform.unavailable", status=503)
        self.delivered.append(Mailed(to, language, body))


class RecordingEmail:
    """``QueuedEmail`` with a record of every message it queued, as the recipient will see it.

    ``outbox()`` is the suite's window onto "what was sent", and the ``outgoing_email`` row is
    deliberately not that: it keeps the ``{link}`` placeholder and the sealed blob, and the blob is
    dropped once the message settles. So the full text is captured here, at the moment of queuing,
    from the parameters the caller passed. Nothing in the database holds it.
    """

    def __init__(self, inner: QueuedEmail) -> None:
        self._inner = inner
        self.queued: list[Delivered] = []

    @property
    def inner(self) -> QueuedEmail:
        """The real module, for a test whose subject is the queue itself rather than what a
        recipient sees."""
        return self._inner

    async def email_delivery_configured(self) -> bool:
        return await self._inner.email_delivery_configured()

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        result = await self._inner.send_email(ctx, template, to, language, params)
        self._record(result, "send_email", ctx.tenant_id, template, to, language, params)
        return result

    async def send_untenanted_email(
        self,
        template: UntenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        result = await self._inner.send_untenanted_email(template, to, language, params)
        self._record(result, "send_untenanted_email", None, template, to, language, params)
        return result

    def _record(
        self,
        result: SendResult,
        sender: str,
        tenant_id: str | None,
        template: EmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> None:
        """What the recipient would see, kept only when the message was actually queued.

        ``not_configured`` queues nothing, so it records nothing: an outbox entry for a message
        that was never queued would make the copy-a-link fallback look like a send.
        """
        if result.status != "queued":
            return
        body = render(template, language, params)
        link = params.get("link")
        if link is not None:
            body = body.replace(LINK_PLACEHOLDER, link)
        self.queued.append(Delivered(template, to, language, body, sender, tenant_id))

    async def deliver_queued(self) -> int:
        return await self._inner.deliver_queued()

    async def configure_delivery(
        self, ctx: TenantContext, secret_id: str, from_address: str | None = None
    ) -> None:
        await self._inner.configure_delivery(
            ctx, secret_id, from_address=from_address, **SUITE_SMTP
        )


class _DefinerOperatorCheck:
    """The identity half of M1's operator check, read from the database rather than guessed.

    ``oaf.current_credential_is_operator()`` is the same row ``PostgresOperatorCheck`` reads, so a
    test that passes here is not passing against a weaker rule on identity. ``recent_second_factor``
    is accepted and not answered: the real check refuses a caller with no recent factor, and this
    suite plants none, so answering it here would refuse every test in M13 over a window that is
    M1's to own and M1's tests to measure (``tests/m01/test_operator.py``).
    """

    def __init__(self, harness: "RealObservabilityHarness") -> None:
        self._h = harness

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        async with scoped_transaction(self._h.engine, ctx) as conn:
            is_operator = bool((await conn.execute(_IS_OPERATOR)).scalar())
        if not is_operator:
            raise ApiError("auth.operator_required", status=403)


class _HealthSources:
    """What each module reports about itself.

    ``set_health`` writes here. Nothing in it reads another module's tables.
    """

    def __init__(self, providers: FakeProviders, purges: PurgeHealthReader | None = None) -> None:
        self._providers = providers
        self._purges = purges
        self.parts: dict[str, Any] = {
            k: dict(v) if isinstance(v, dict) else v for k, v in DEFAULT_HEALTH.items()
        }
        # M10 and M9 live in other repositories; a test sets their count-only answers here.
        # ``None`` is "could not be asked", as ``ProcessHealthSources`` reports it.
        self.capacity: RunnerCapacity | None = None
        self.queue: QueueHealth | None = None

    async def vault_health(self) -> dict[str, Any]:
        return dict(self.parts["vault"])

    async def auth_health(self) -> dict[str, Any]:
        return dict(self.parts["auth"])

    async def provider_error_rates(self) -> dict[str, float]:
        configured = self.parts.get("provider_error_rates")
        if configured:
            return dict(configured)
        return await self._providers.provider_error_rates()

    async def signup_keys_pending(self) -> int:
        return int(self.parts["signup_keys_pending"])

    async def runner_capacity(self) -> RunnerCapacity | None:
        return self.capacity

    async def queue_health(self) -> QueueHealth | None:
        return self.queue

    async def purge_health(self) -> PurgeHealth | None:
        """M18's own definer, read under this harness's API login: the real part."""
        return None if self._purges is None else await self._purges.purge_health()


# Every M01 path this suite drives is now the real module. ``createPasswordResetLink`` was the last
# one on the fake -- it waited on a definer the contract did not name, which oaf-api#232 named and
# built -- so the tripwire that refused to keep using the fake once the real service grew the method
# has fired its last and is gone with it. What remains is the guard below.
#
# The module the sign-up and self-service-reset steps drive. The guard asserts it is still there, so
# those steps cannot silently stop measuring anything.
M01_ACCOUNTS_MODULE = "oaf_api.m01_identity.accounts"


def _accounts_are_real() -> None:
    """The sign-up and self-service reset steps drive the real module; refuse if it is gone."""
    if importlib.util.find_spec(M01_ACCOUNTS_MODULE) is None:
        raise AssertionError(
            f"{M01_ACCOUNTS_MODULE} is missing: the sign-up and reset steps have nothing real to "
            "drive (oaf-api#128)"
        )


@dataclass(frozen=True)
class _LinkScope:
    """A redeemed ``file_link`` credential, its file and its issuer's actor (``LinkScope``)."""

    ctx: TenantContext
    file_id: str
    issuer: Actor


class _AlertMail:
    """``AlertMail`` over this harness's ``RecordingEmail``: what the worker sends through the
    listener's ``send_email``, here in process. The key is the listener's to keep; the queue under
    it is the same."""

    def __init__(self, email: RecordingEmail) -> None:
        self._email = email

    async def send_alert(
        self,
        ctx: TenantContext,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
        key: str,
    ) -> SendResult:
        del key
        return await self._email.send_email(ctx, "alert", to, language, params)


class StubMattermost:
    """``M10.proxy_fetch`` with a Mattermost server behind it, for every ``server_url`` at once.

    It answers the four calls the adapter makes and records what M13 sent through the proxy: each
    request's origin with the bearer it carried (``requests``), the direct messages per username
    (``messages``), and nothing else. A token in ``rejected`` is refused (401) on every call. The
    request's ``route_kind`` is recorded too, so a test can assert every call went this way.
    """

    BOT_ID = "b" * 26

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []
        self.route_kinds: list[str] = []
        self.messages: dict[str, list[str]] = {}
        self.rejected: set[str] = set()
        self._channels: dict[str, str] = {}
        # Mattermost user id -> username: a user id is 26 lower-case letters and digits.
        self._users: dict[str, str] = {}

    def user_id(self, username: str) -> str:
        found = hashlib.sha256(username.encode()).hexdigest()[:26]
        self._users[found] = username
        return found

    def rename(self, username: str, to: str) -> None:
        """The account behind ``username`` now answers as ``to``, and ``username`` names a new
        account: what an administrator's rename and re-use of a name does."""
        old = self.user_id(username)
        self._users[old] = to
        fresh = hashlib.sha256(f"new:{username}".encode()).hexdigest()[:26]
        self._users[fresh] = username

    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        del ctx
        self.route_kinds.append(request.route_kind)
        bearer = request.injected_headers.get("authorization")
        assert "authorization" not in {k.lower() for k in request.headers}
        token = "" if bearer is None else bearer.get_secret_value().removeprefix("Bearer ")
        origin, _, path = request.url.partition("/api/v4/")
        self.requests.append((origin, token))
        if not token or token in self.rejected:
            return OutboundResponse(status=401)

        def answer(body: Any) -> OutboundResponse:
            return OutboundResponse(status=200, body=base64.b64encode(json.dumps(body).encode()))

        if request.method == "GET" and path == "users/me":
            return answer({"id": self.BOT_ID})
        if request.method == "GET" and path.startswith("users/username/"):
            name = path.removeprefix("users/username/")
            ids = [i for i, n in self._users.items() if n == name]
            return answer({"id": ids[-1] if ids else self.user_id(name)})
        if request.method == "POST" and path == "channels/direct":
            ids = json.loads(request.body or b"[]")
            assert ids[0] == self.BOT_ID, ids
            channel = f"dm-{len(self._channels)}"
            self._channels[channel] = self._users[ids[1]]
            return answer({"id": channel})
        if request.method == "POST" and path == "posts":
            post = json.loads(request.body or b"{}")
            username = self._channels[post["channel_id"]]
            self.messages.setdefault(username, []).append(post["message"])
            return answer({"id": "post"})
        return OutboundResponse(status=404)


class _FakeM13Door:
    """The fake vault's door for M13, with the run's chat-token read the real vault adds
    (``use_chat_adapter_secret``, oaf-kernel#231): a run only, the ``chat_adapter`` purpose only.
    ``tests/m03/test_chat_adapter_door.py`` holds the real vault to the same rule."""

    def __init__(self, vault: FakeVault) -> None:
        self._vault = vault
        self._door = vault.for_module("M13")
        self.reads = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._door, name)

    async def use_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> SecretValue:
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        row = self._vault._secret(ctx.tenant_id, secret_id)  # noqa: SLF001
        if row.purpose != "chat_adapter":
            raise ApiError("vault.secret_not_found", status=404)
        self.reads += 1
        return self._vault._read_value(row)  # noqa: SLF001


#: The summary every ``notify`` plants, and the UI origin the links are built on.
PLANTED_SUMMARY_KEY = "pending_action.notify.workflow_approval"
PLANTED_SUBJECT = "planted subject"
UI_ORIGIN = "https://ui.example.test"
_LINK = re.compile(r"/approve/(?P<action>[a-z]+_[0-9a-f]{32})#(?P<credential>\S+)")


class _LogTap(logging.Handler):
    """Everything a logger under ``oaf_api.m13_observability`` wrote, formatted."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


class _PublishedWorkflows:
    """M8's ``current_published`` over a dict of live versions."""

    def __init__(self, live: dict[str, int]) -> None:
        self._live = live

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> object:
        if workflow_id not in self._live:
            raise ApiError("workflow.not_published", status=409)
        return self._live[workflow_id]


class RealObservabilityHarness:
    kind: Literal["in_process"] = "in_process"

    def __init__(self, install: Install, database: str) -> None:
        self.install = install
        self.database = database
        self.vault = PurposeBoundVault()
        self.providers = FakeProviders(vault=self.vault)
        self.mailbox = CollectingMailbox()
        # M1's harness, with this module's real audit and email in place of the kernel fake. This
        # is the seam the Task 21 handover named: M1's own changes now write real audit rows.
        self.m01 = RealM01Harness(install, database)
        self.engine = self.m01.engine
        self.su = self.m01.su
        self.authorizer = self.m01.authorizer
        self.audit = PostgresAuditLog(self.engine, self.authorizer)
        self.email = RecordingEmail(QueuedEmail(self.engine, self.vault, self.audit, self.mailbox))
        self.m01.audit_log = self.audit
        self.m01.email = self.email
        self.m01.rewire_identity()
        self.sources = _HealthSources(self.providers, PurgeHealthReader(self.engine))
        self.health = ModuleHealth(_DefinerOperatorCheck(self), self.sources)
        self.telemetry = PostgresTelemetry(self.engine, self.audit)
        self.m01.registry.declare(ACTIONS)
        # M9's answer action, which a link is checked against at answer time (as the API
        # process's registry holds it for M9's routes).
        self.m01.registry.declare((ANSWER_ACTION,))
        self._versions: dict[tuple[str, str], str] = {}
        # tenant id -> the label the suite knows it by, so a step handed a ctx can mint
        # another credential in the same tenant.
        self._labels: dict[str, str] = {}
        self._providers_by_tenant: dict[str, str] = {}
        self._operator: TenantContext | None = None
        # Alerts (oaf-api#37): the admin's routes over the API's login; raising over the worker's
        # own login, under a job credential, as ``oaf-worker`` runs it.
        # M8's ``current_published`` stands in as the ids in ``published_workflows`` (oaf-api#64):
        # any other id answers ``workflow.not_published``, as a draft or stopped workflow does.
        self.published_workflows: dict[str, int] = {}
        self.alert_rules = AlertRules(
            self.engine, self.authorizer, _PublishedWorkflows(self.published_workflows)
        )
        self.worker_engine = create_engine(install.url("oaf_worker", database))
        self.alerts = PostgresAlerts(
            self.worker_engine, PostgresDirectory(self.engine), _AlertMail(self.email)
        )
        # Phase 4 (oaf-api#63): channels and the Mattermost adapter over the API's login, M3's
        # chat door on the fake vault, and a Mattermost server behind a stand-in proxy.
        self.chat = StubMattermost()
        self.m13_door = _FakeM13Door(self.vault)
        self.notifications = Notifications(
            self.engine,
            self.authorizer,
            self.m13_door,  # type: ignore[arg-type]
            MattermostClient(self.chat),
            issuer=approval_link_issuer("M13", self.engine),
            directory=PostgresDirectory(self.engine),
            mail=self.email,
            ui_origin=UI_ORIGIN,
        )
        self._email_ready = False
        self._log = _LogTap()

    async def start(self) -> None:
        """What M17 and M2 do before any module runs: the installation has a master key.

        The fake vault refuses to seal without one, and M4's fake is documented as expecting a
        vault whose keys already exist, so this is setup and not a stand-in for behaviour.
        """
        await self.vault.create_initial_master_key()
        logging.getLogger("oaf_api.m13_observability").addHandler(self._log)
        logging.getLogger("oaf_api.m13_observability").setLevel(logging.DEBUG)

    async def close(self) -> None:
        logging.getLogger("oaf_api.m13_observability").removeHandler(self._log)
        try:
            await self.worker_engine.dispose()
        finally:
            await self.m01.close()

    # --- alerts (oaf-api#37) ------------------------------------------------------------------

    async def member(
        self, tenant: str, role: Role, email: str, language: Literal["en", "es"] = "en"
    ) -> TenantContext:
        await self.m01.member(email, tenant, role)
        self.su.execute(
            "UPDATE m01_identity.users SET language = %s WHERE lower(email) = lower(%s)",
            (language, email),
        )
        ctx = await self.m01.member_context(email, tenant)
        self._labels[ctx.tenant_id] = tenant
        return ctx

    async def create_alert_rule(
        self, ctx: TenantContext, condition: str, channel: str, target: Sequence[str]
    ) -> str:
        body = AlertRuleCreate.model_validate(
            {"condition": condition, "channel": channel, "target": list(target)}
        )
        return (await self.alert_rules.create_rule(ctx, body)).id

    async def raise_alert(
        self, tenant: str, condition: str, subject_kind: str, subject_id: str
    ) -> None:
        """What the worker's consumer does with the condition's source event: ``raise_alert``
        under a ``job`` credential of ``tenant``, over the worker's login. M9's and M11's readers
        are their repositories' and not in this database; ``tests/events`` drives the consumer
        from a planted event through the worker itself."""
        job = await self.context(tenant, "job")
        await self.alerts.raise_alert(job, condition, subject_kind, subject_id, {})  # type: ignore[arg-type]

    async def list_alerts(self, ctx: TenantContext) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            page = await self.alert_rules.list_alerts(ctx, PageParams(limit=200, cursor=cursor))
            out += [
                a.model_dump(include={"id", "rule_id", "condition", "subject_kind", "subject_id"})
                for a in page.items
            ]
            if page.next_cursor is None:
                return out
            cursor = page.next_cursor

    async def purge_stalled(self, attempts: int, last_error: str) -> None:
        """A tombstone M18 has failed to purge past grace plus a day; M18's ``purge_health``
        writes ``file.tenant_purge.stalled`` for it, and the worker's M18 subscription consumes
        it on the worker's login. ``last_error`` is M18's own fixed text whatever the step names:
        M18 stores no storage error (``m18_files/0004``), so none can reach M13."""
        del last_error
        self.su.execute(
            "INSERT INTO m18_files.tenant_tombstones "
            "(tenant_id, deleted_at, first_claimed_at, attempts, last_error) "
            "VALUES (gen_random_uuid(), now() - interval '3 days', now() - interval '2 days', "
            "%s, 'purge not completed')",
            (attempts,),
        )
        await PurgeHealthReader(self.engine).purge_health()
        reader = OutboxReader(
            self.worker_engine, {FilesEventSource.name: FilesEventSource()}, EventCursors()
        )
        while await reader.poll(
            FilesEventSource.name, "m13", frozenset(), {PURGE_STALLED: PurgeStalledRecorder()}
        ):
            pass

    # --- ContractHarness ------------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        """A credential of that kind and role.

        Minting one is **setup**, not a change under test, and M1 audits ``createApiKey`` — which
        with the real audit log wired in would put a ``key.created`` row into the very stream the
        suite is about to make assertions over. So M1 writes those setup rows to the kernel fake
        and the stream under test holds only what each test puts there. The handover assertion
        that M1's changes really do write real rows is its own test
        (``tests/m01/test_audit_handover.py``), where that is the thing being measured.
        """
        self.m01.audit_log = self.m01.observability
        self.m01.rewire_identity()
        try:
            ctx = await self.m01.context(tenant, kind, role)
            self._labels[ctx.tenant_id] = tenant
            return ctx
        finally:
            self.m01.audit_log = self.audit
            self.m01.rewire_identity()

    async def advance(self, delta: timedelta) -> None:
        await self.m01.advance(delta)
        # A member's session stays live across the move, as one the UI keeps refreshing does: the
        # suite's ``member`` is "a live session of theirs", and the hourly limit is measured an
        # hour later under the same one (oaf-api#63). Every other credential ages as M1 moved it.
        self.su.execute(
            "UPDATE oaf.credentials SET expires_at = expires_at + %s "
            "WHERE kind = 'session' AND expires_at IS NOT NULL",
            (delta,),
        )
        # M13's own clocks (oaf-api#63), moved back as M1's are: a code's expiry and the sends
        # the hourly limits count.
        for table, column in (
            ("m13_observability.notification_channels", "verification_expires_at"),
            ("m13_observability.verification_sends", "sent_at"),
        ):
            self.su.execute(
                f"UPDATE {table} SET {column} = {column} - %s WHERE {column} IS NOT NULL",  # noqa: S608
                (delta,),
            )

    # --- phase 4: channels and the Mattermost adapter (oaf-api#63) ----------------------------

    async def configure_mattermost(
        self, ctx: TenantContext, server_url: str, bot_token: str | None
    ) -> dict[str, Any]:
        # The tenant's key, as M2 makes it when the workspace is created: setup, so M3's fake can
        # store the token. Nothing M13 does depends on when it was made.
        if ctx.tenant_id not in self.vault._tenant_current and ctx.credential == "session":  # noqa: SLF001
            await self.vault.create_tenant_key(ctx)
        body = MattermostAdapterIn(
            server_url=server_url, bot_token=None if bot_token is None else SecretStr(bot_token)
        )
        return (await self.notifications.configure_mattermost_adapter(ctx, body)).model_dump()

    async def get_mattermost(self, ctx: TenantContext) -> dict[str, Any]:
        return (await self.notifications.get_mattermost_adapter(ctx)).model_dump()

    async def configure_telegram(self, ctx: TenantContext, bot_token: str) -> dict[str, Any]:
        raise NotImplementedError("the Telegram adapter is the next slice of oaf-api#63")

    async def get_telegram(self, ctx: TenantContext) -> dict[str, Any]:
        raise NotImplementedError("the Telegram adapter is the next slice of oaf-api#63")

    async def reject_chat_token(self, token: str) -> None:
        self.chat.rejected.add(token)

    async def add_channel(
        self, ctx: TenantContext, kind: ChatChannelKind, address: str
    ) -> NotificationChannel:
        return await self.notifications.add_my_notification_channel(ctx, kind, address)

    async def verify_channel(
        self, ctx: TenantContext, channel_id: str, code: str
    ) -> NotificationChannel:
        return await self.notifications.verify_my_notification_channel(ctx, channel_id, code)

    def chat_messages(self, address: str) -> list[str]:
        return list(self.chat.messages.get(address, []))

    def chat_requests(self) -> list[tuple[str, str]]:
        return list(self.chat.requests)

    def m13_log(self) -> str:
        return "\n".join(self._log.lines)

    def chat_secret_ids(self) -> list[str]:
        """The ``chat_adapter`` secrets M3's fake holds, read from its storage."""
        return sorted(
            s.id
            for s in self.vault._secrets.values()  # noqa: SLF001
            if s.purpose == "chat_adapter"
        )

    # --- phase 4: notify_pending_action and its links (oaf-api#63, oaf-kernel#231) -----------

    async def owned_pending_action(self, tenant: str) -> tuple[TenantContext, str]:
        """A run of ``tenant`` and an open action it holds, planted in M9's stand-in binding
        (``tests/m01/harness.py``), which M1's mint reads as oaf-orchestrator's 0003x does."""
        run = await self.context(tenant, "run")
        action = new_id("pact")
        self.m01.plant_pending_action(run.tenant_id, action, run_id=run.actor.id)
        return run, action

    async def _email_configured(self) -> None:
        """Email delivery configured, once per test: the contract sends the email "if delivery
        is configured", and the suite reads it. Setup, not a change under test."""
        if not self._email_ready:
            await self.configure_email(True)
            self._email_ready = True

    async def notify(
        self, ctx: TenantContext, pending_action_id: str, user_ids: Sequence[str]
    ) -> None:
        await self._email_configured()
        await self.notifications.notify_pending_action(
            ctx,
            pending_action_id,
            list(user_ids),
            PLANTED_SUMMARY_KEY,
            {"subject": PLANTED_SUBJECT},
        )

    def _address(self, user_id: str) -> str:
        row = self.su.execute(
            "SELECT email FROM m01_identity.users WHERE id = %s", (to_uuid(user_id, "usr"),)
        ).fetchone()
        assert row is not None, user_id
        return str(row[0])

    def emails_to(self, user_id: str) -> list[str]:
        address = self._address(user_id).lower()
        return [
            m.body
            for m in self.email.queued
            if m.template == "pending_action" and m.to.lower() == address
        ]

    def link_for(self, pending_action_id: str, user_id: str) -> SecretStr:
        """The credential in the newest message that user was sent for that action: their email
        (the message the suite always gets), read as delivered."""
        for body in reversed(self.emails_to(user_id)):
            for found in _LINK.finditer(body):
                if found.group("action") == pending_action_id:
                    return SecretStr(found.group("credential"))
        raise AssertionError(f"no link for {pending_action_id} was sent to {user_id}")

    async def link_context(self, link: SecretStr) -> TenantContext:
        return await self.m01.resolve_bearer(link)

    async def answer_with_link(
        self, link: SecretStr, pending_action_id: str, operation: str = "approvePendingAction"
    ) -> bool:
        """M9's answer through the link: M1's ``authorize`` serving ``operation`` for the answer
        action on that action, then M9 records the answer (the stand-in leaves ``open``). A link
        that no longer resolves (expired) answers nothing."""
        try:
            ctx = await self.m01.resolve_bearer(link)
        except ApiError:
            return False
        target = Target(ref=TargetRef(kind="pending_action", id=pending_action_id))
        return await self.m01.can(ctx, APPROVAL_LINK_ACTION, target, operation=operation)

    async def set_role(self, tenant: str, member: TenantContext, role: Role | None) -> None:
        params = (self.m01.tenant(tenant), member.actor.id)
        tenant_uuid, user = to_uuid(params[0], "ten"), to_uuid(params[1], "usr")
        if role is None:
            self.su.execute(
                "DELETE FROM oaf.memberships WHERE tenant_id = %s AND user_id = %s",
                (tenant_uuid, user),
            )
        else:
            self.su.execute(
                "UPDATE oaf.memberships SET role = %s WHERE tenant_id = %s AND user_id = %s",
                (role, tenant_uuid, user),
            )

    def stored_rows(self) -> str:
        """Every phase 4 row M13 holds, every column, as text (read as the superuser), and every
        queued email row: the queue keeps the ``{link}`` placeholder and the sealed blob."""
        out: list[str] = []
        for table in (
            "notification_channels",
            "verification_sends",
            "mattermost_settings",
            "notification_deliveries",
            "outgoing_email",
        ):
            for row in self.su.execute(
                f"SELECT * FROM m13_observability.{table}"  # noqa: S608
            ).fetchall():
                out.append(f"{table}={row!r}")
        # A delivery's action and recipient as the ids the suite knows them by, beside the raw row.
        for action, user, channel in self.su.execute(
            "SELECT pending_action_id, user_id, channel "
            "FROM m13_observability.notification_deliveries"
        ).fetchall():
            out.append(f"delivery={from_uuid(action, 'pact')} {from_uuid(user, 'usr')} {channel}")
        return "\n".join(out)

    # --- the link audit (A104, oaf-api#29) --------------------------------------------------------

    async def db(
        self,
        role: str,
        statement: str,
        params: dict[str, Any] | None = None,
        *,
        ctx: TenantContext | None = None,
    ) -> list[tuple[Any, ...]]:
        """One statement as ``role``, scoped to ``ctx``'s credential when given, committed; any
        refusal -- a missing privilege or the definer's own check -- is ``DbRefused``."""
        try:
            return self.m01._transaction(role, [(statement, params or {})], ctx=ctx)[0]
        except M01DbRefused as exc:
            raise DbRefused(str(exc)) from None

    async def file_link(self, tenant: str) -> _LinkScope:
        """A ``PUT`` link's ``file_link`` credential for a file of ``tenant``, minted by M1's A93
        as M18's redeem definer mints it (as its owner, with the link row's values), issued by an
        admin's session. A104 reads only the credential, never M18's rows, so the file needs no row
        here; M18's own suite drives the whole path through ``oaf.complete_link_upload``."""
        issuer = await self.m01.context(tenant, "session", "admin")
        file_id = new_id("fil")
        ctx = await self.m01.file_link_credential(issuer, file_id, "PUT")
        return _LinkScope(ctx=ctx, file_id=file_id, issuer=issuer.actor)

    async def m18_link_owner(self) -> str:
        """The owner of ``oaf.complete_link_upload`` (A102), A104's one grantee."""
        return M18_OWNER

    def remember(self, ctx: TenantContext, label: str) -> None:
        """Record which label a context's tenant is known by.

        ``context`` does this itself. A test that mints a credential some other way -- over HTTP,
        say -- needs it too, because seeding usage has to raise a ``run`` credential in the same
        tenant and the label is how it finds one.
        """
        self._labels[ctx.tenant_id] = label

    # --- contexts -------------------------------------------------------------------------------

    async def operator_context(self) -> TenantContext:
        """A session of the installation operator, in tenant ``"a"``.

        The operator is a real user with a row in M1's ``operators`` table, so the database's own
        check answers true for this credential and false for every other.
        """
        if self._operator is not None:
            return self._operator
        email = f"{new_id('usr')}@example.test"
        await self.m01.member(email, "a", "owner")
        self.su.execute(
            "INSERT INTO m01_identity.operators (user_id) "
            "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)",
            (email,),
        )
        self._operator = await self.m01.member_context(email, "a")
        return self._operator

    # --- the audit streams, read from storage ---------------------------------------------------

    def entries(self, tenant: str = "a") -> list[AuditEntry]:
        """Every entry stored for the tenant, oldest first, read as the superuser so the wall
        hides nothing from the reader checking what the wall let through."""
        tenant_id = self.m01.tenant(tenant)
        rows = self.su.execute(
            "SELECT actor_kind, actor_id, source, action, target_kind, target_id, before, after, "
            "at, request_id FROM m13_observability.audit_entries "
            "WHERE tenant_id = %s ORDER BY seq",
            (to_uuid(tenant_id, "ten"),),
        ).fetchall()
        return [self._entry(r, tenant_id=tenant_id) for r in rows]

    def installation_entries(self) -> list[AuditEntry]:
        rows = self.su.execute(
            "SELECT actor_kind, actor_id, source, action, target_kind, target_id, before, after, "
            "at, request_id FROM m13_observability.installation_audit ORDER BY seq"
        ).fetchall()
        return [self._entry(r, tenant_id=None) for r in rows]

    @staticmethod
    def _entry(row: Any, *, tenant_id: str | None) -> AuditEntry:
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

    async def audit_secret_change(self, secret_id: str, before: dict[str, Any]) -> None:
        """Record "secret X changed" the way the vault does, handing M13 ``before`` exactly as
        given: what is stored is M13's doing, and ``AuditEntry`` redacts it on the way in."""
        ctx = await self.context("a", "session", "admin")
        await self.audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action="secret.changed",
                target_kind="secret",
                target_id=secret_id,
                before=before,
                after=None,
                at=self.m01.now(),
                request_id=ctx.request_id,
            ),
        )

    async def record_then_roll_back(self, ctx: TenantContext, entry: AuditEntry) -> None:
        """Record in process inside the caller's transaction, then roll it back.

        The connection is published the way the internal adapter publishes it -- the credential
        bound *first*, then the connection -- so the entry is written on this transaction and goes
        with it. That is the whole point of the step: an audit row must not outlive the change it
        records.

        **The row is counted before the rollback.** Without that, a ``record_audit`` that silently
        wrote nothing would leave exactly the state this step is looking for, and the step would
        pass having measured an inert write rather than a rolled-back one. The assertion belongs
        here because this is the half that can still see the row.
        """
        try:
            async with scoped_transaction(self.engine, ctx) as conn:
                before = await self._audit_count(conn)
                with bind_credential(ctx):
                    token = current_connection.set(conn)
                    try:
                        await self.audit.record_audit(ctx, entry)
                    finally:
                        current_connection.reset(token)
                after = await self._audit_count(conn)
                assert after == before + 1, (
                    "record_audit wrote nothing on the joined transaction, so rolling it back "
                    f"proves nothing (before={before}, after={after})"
                )
                raise _RolledBack
        except _RolledBack:
            return

    @staticmethod
    async def _audit_count(conn: AsyncConnection) -> int:
        """Rows this transaction can see. Read on the joined connection, under its own scope."""
        return int(
            (
                await conn.execute(text("SELECT count(*) FROM m13_observability.audit_entries"))
            ).scalar_one()
        )

    # --- the database itself (REAL_ONLY steps) --------------------------------------------------

    async def sql_as_application_role(
        self, ctx: TenantContext | None, statement: str
    ) -> str | None:
        """Run ``statement`` as ``oaf_app`` under ``ctx``: the SQLSTATE if refused, else None."""
        conn = psycopg.connect(self.install.url("oaf_app", self.database))
        try:
            with conn.transaction():
                if ctx is not None:
                    # The UUID form, exactly as the kernel's scoped_transaction binds it:
                    # oaf.current_tenant() casts this setting to uuid, so the prefixed id fails
                    # with 22P02 — which looks like a refusal and is not one.
                    conn.execute(
                        "SELECT set_config('app.credential_hash', %s, true), "
                        "       set_config('app.tenant_id', %s, true)",
                        (
                            ctx.credential_hash.get_secret_value(),
                            str(to_uuid(ctx.tenant_id, "ten")),
                        ),
                    )
                try:
                    conn.execute(statement)  # type: ignore[arg-type]
                except psycopg.Error as refused:
                    return str(refused.sqlstate)
            return None
        finally:
            conn.close()

    async def queued_email_rows(self) -> list[dict[str, Any]]:
        rows = self.su.execute(
            "SELECT id, template, to_address, language, body, sealed_link, state, attempts, "
            "last_error, created_at, sent_at, claimed_at FROM m13_observability.outgoing_email "
            "ORDER BY created_at, id"
        ).fetchall()
        names = [
            "id",
            "template",
            "to_address",
            "language",
            "body",
            "sealed_link",
            "state",
            "attempts",
            "last_error",
            "created_at",
            "sent_at",
            "claimed_at",
        ]
        return [dict(zip(names, r, strict=True)) for r in rows]

    async def deliver_queued_email(self) -> None:
        """Send every queued message to the test mailbox.

        It used to copy each row's template onto the mailbox's record afterwards, because a mailbox
        is handed none. Nothing read it — the suite's window on what was sent is ``outbox()``, taken
        at queue time, and the only assertion on the mailbox is how many messages reached it — so
        the back-fill went when ``Mailed`` stopped pretending to carry a template it never had.
        """
        await self.email.deliver_queued()

    async def configure_email_delivery(self, ctx: TenantContext, credential: SecretStr) -> None:
        """``configureEmailDelivery`` as the operator: the credential goes to M3 and M13 keeps
        only its id, so no code path here can store or log the value."""
        secret_id = await self.vault.store_installation_secret(
            None,
            "smtp",
            "email_delivery",
            SecretValue(kind="api_key", fields={"api_key": credential}),
        )
        await self.email.configure_delivery(ctx, str(secret_id), from_address="oaf@example.test")

    # --- email -----------------------------------------------------------------------------------

    def template(self, name: EmailTemplate, language: Literal["en", "es"]) -> str | None:
        return template_text(name, language)

    async def configure_email(self, configured: bool) -> None:
        if not configured:
            self.su.execute(
                "UPDATE m13_observability.email_delivery "
                "SET configured = false, secret_id = NULL WHERE only_row"
            )
            return
        secret_id = await self.vault.store_installation_secret(
            None,
            "smtp",
            "email_delivery",
            SecretValue(kind="api_key", fields={"api_key": SecretStr("smtp-configured")}),
        )
        self.su.execute(
            "UPDATE m13_observability.email_delivery "
            "SET configured = true, secret_id = %s, from_address = 'oaf@example.test', "
            "host = 'smtp.example.test', port = 587, tls = 'starttls' WHERE only_row",
            (str(secret_id),),
        )

    def outbox(self) -> Sequence[Delivered]:
        """Messages queued so far, oldest first, as the recipient will see them."""
        return list(self.email.queued)

    async def invite(self, ctx: TenantContext, email: str) -> str | None:
        """M1's ``createInvitation`` as ``ctx``, with M1 sending through this M13."""
        view = await self.m01.identity.create_invitation(ctx, email, "viewer")
        if view.link is None:
            return None
        return view.link

    async def sign_up(self, email: str) -> None:
        """M1's ``signUp``, the real one: a verification mail on a path that forwards no credential.

        The installation's sign-up mode is the self-hosted default, ``invite_only``; admission is
        not what this step measures, so it is opened for the one call and put back.
        """
        _accounts_are_real()
        before = self.su.execute(
            "SELECT signup_mode FROM m01_identity.installation_auth_settings"
        ).fetchone()
        assert before is not None
        self.su.execute("UPDATE m01_identity.installation_auth_settings SET signup_mode = 'open'")
        try:
            await self._accounts().sign_up(
                email, SecretStr("planted-password-0001"), "member", "en"
            )
        finally:
            self.su.execute(
                "UPDATE m01_identity.installation_auth_settings SET signup_mode = %s", (before[0],)
            )

    async def request_password_reset(self, email: str) -> None:
        """M1's ``requestPasswordReset``, the real one: the self-service path, no credential."""
        _accounts_are_real()
        if self.m01._user_uuid(email) is None:  # the address must exist to be mailed
            await self.m01.user(email)
        await self._accounts().request_password_reset(email)

    def _accounts(self) -> AccountService:
        """The ``AccountService`` the sign-up and self-service reset steps drive.

        In process, M1's own, mailing through this M13 directly. ``ListenerObservabilityHarness``
        replaces it with one whose mail crosses the internal listener, the way ``oaf-auth`` sends.
        """
        return self.m01.accounts

    async def reset_link(self, ctx: TenantContext, email: str) -> str | None:
        """M1's ``createPasswordResetLink`` as ``ctx`` (an admin): the tenanted reset path.

        The real service since oaf-api#232. ``ctx`` is a real credential of this installation and
        the mail goes out through the real M13, so nothing here substitutes a context: what this
        step measures is which of M13's two senders M1 reached for, and the answer now comes from
        the code that will reach for it in production.

        The target is planted as a ``viewer`` of ``ctx``'s own tenant, which is what the operation
        needs: strictly below the ``admin`` the suite calls as, a member of no other tenant, not the
        operator and with no second factor. Planting the member is setup, so it goes in as the
        cluster administrator the way every other seeding step does.
        """
        membership = await self.m01.member(email, self._labels[ctx.tenant_id], "viewer")
        return (await self.m01.identity.create_password_reset_link(ctx, membership)).link

    # --- health -----------------------------------------------------------------------------------

    async def set_health(self, **parts: Any) -> None:
        self.sources.parts.update(parts)

    # --- telemetry (oaf-api#36) -------------------------------------------------------------------

    async def telemetry_settings(self) -> dict[str, Any]:
        """What a service reads at start: the row, with no credential, and the allow-list."""
        return await self.telemetry.telemetry_settings()

    async def update_telemetry(self, ctx: TenantContext, body: dict[str, Any]) -> dict[str, Any]:
        """``updateTelemetrySettings`` as the route runs it: M1's operator check (its identity
        half, as everywhere in this harness), then the module, with the body exactly as given.
        The route's own reading of the body is ``tests/m13/test_telemetry.py``'s."""
        await _DefinerOperatorCheck(self).require_operator(ctx)
        return (await self.telemetry.update_telemetry_settings(ctx, body)).model_dump()

    async def telemetry_from(
        self, ctx: TenantContext, attributes: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """One call served under ``ctx`` through the pipeline ``start_telemetry`` installs
        (the kernel's ``build_telemetry``, with its default masking filter) and in-memory
        exporters in place of OTLP. The span, its event and a log record each carry what a
        careless instrumentation would set; what is returned is what the exporters received."""
        spans, logs = InMemorySpanExporter(), InMemoryLogRecordExporter()
        providers = build_telemetry(
            "oaf-api",
            span_exporter=spans,
            metric_reader=InMemoryMetricReader(),
            log_exporter=logs,
            batch=False,
        )
        tracer = providers.tracer_provider.get_tracer("oaf_api.m13.harness")
        log = logging.getLogger("oaf_api.m13.harness.telemetry")
        log.setLevel(logging.INFO)
        log.propagate = False
        log.addHandler(providers.log_handler)
        try:
            with bind_credential(ctx):
                with tracer.start_as_current_span("served", attributes=attributes) as span:
                    span.add_event("step", attributes=attributes)
                    log.info("served", extra=attributes)
        finally:
            log.removeHandler(providers.log_handler)
            providers.shutdown()
        exported: list[dict[str, Any]] = []
        for finished in spans.get_finished_spans():
            exported.append(dict(finished.attributes or {}))
            exported.extend(dict(e.attributes or {}) for e in finished.events)
        exported.extend(dict(r.log_record.attributes or {}) for r in logs.get_finished_logs())
        return exported

    # --- the export and usage ---------------------------------------------------------------------

    async def export_audit(
        self, ctx: TenantContext, flt: AuditFilter, format: Literal["jsonl", "csv"]
    ) -> str:
        """The streamed export, read to the end: the same body the route sends."""
        pages = await self.audit.open_export(ctx, flt)
        return "".join([chunk async for chunk in audit_module.export_body(pages, format)])

    async def seed_usage(
        self,
        ctx: TenantContext,
        *,
        version: str,
        label_agent_version: str,
        input_tokens: int,
        kind: Literal["workflow", "agent"] = "workflow",
    ) -> str:
        """One usage record in M4, whose trusted ``version_ref`` is the version the label maps to.

        Two calls with the same ``version`` label get the same ``version_ref``, and the box's own
        ``label_agent_version`` is deliberately the same for all of them: the grouping must follow
        the trusted reference and never the label. An agent's ref is the shape M9 records for an
        agent run, ``agent:<agt_ id>:<version>`` (oaf-api#54); a workflow's stays the opaque
        ``wfv_`` id it was in phase 2, which is not an agent's and so belongs to the by-workflow
        page.
        """
        minted = f"agent:{new_id('agt')}:1" if kind == "agent" else new_id("wfv")
        ref = self._versions.setdefault((kind, version), minted)
        provider_id = await self._provider(ctx)
        # Usage is recorded by the box under its own run credential, never by an admin session:
        # M4 accepts `record_usage` from a `run` and nothing else. The reader below is the admin.
        await self.providers.record_usage(
            await self._run_context(ctx),
            UsageRecordIn(
                call_id=new_id("call"),
                run_id=new_id("run"),
                version_ref=ref,
                provider_id=provider_id,
                requested_model="m",
                answered_model="m",
                input_tokens=input_tokens,
                output_tokens=0,
                cached_tokens=0,
                latency_ms=1,
                status="ok",
                label_agent_version=label_agent_version,
            ),
        )
        return ref

    #: The probe provider's address. Allowlisted below rather than changed to a public-looking
    #: host, so what this harness asks of M4's fake stays visible in one place.
    _PROBE_BASE_URL = "http://ollama.test"

    async def _provider(self, ctx: TenantContext) -> str:
        """One provider per tenant in M4's fake, which refuses usage naming a provider it has
        never heard of. ``ollama`` needs no key, so no secret is invented for a usage test.

        The address is put on the fake's egress allowlist first. Since the M4 contract's egress
        ruling, ``create_provider`` refuses a host it cannot reach, and a name with no DNS answer is
        unreachable — which ``ollama.test`` is, by design. These are usage tests: the provider is a
        row they need to exist, not the subject, so the allowlist entry is exactly the operator
        action the contract provides for reaching a private or unresolvable host on purpose.
        """
        existing = self._providers_by_tenant.get(ctx.tenant_id)
        if existing is not None:
            return existing
        self.providers.allow_egress(self._PROBE_BASE_URL)
        created = await self.providers.create_provider(
            ctx, ProviderCreate(kind="ollama", name="probe", base_url=self._PROBE_BASE_URL)
        )
        self._providers_by_tenant[ctx.tenant_id] = created.id
        return created.id

    async def _run_context(self, ctx: TenantContext) -> TenantContext:
        """A ``run`` credential in the same tenant as ``ctx``.

        It carries a subject: M1 resolves a ``run`` to an actor from the run it names, and a
        credential with no subject is refused before any data is read.
        """
        label = self._labels[ctx.tenant_id]
        value = await self.m01.bearer("run", label, subject=new_id("run"))
        return await self.m01.resolve_bearer(value)

    async def get_usage(
        self, ctx: TenantContext, group_by: Literal["provider", "agent", "workflow", "day"]
    ) -> list[dict[str, Any]]:
        """``getUsage``, every page, through the same function the route uses — so the harness and
        the route cannot disagree about what a grouping means."""
        return await usage_rows(self.providers, ctx, group_by)


class _AnotherProcess:
    """The internal listener as a separate process would serve it: each request runs in an empty
    ``contextvars.Context``, so nothing the calling side has bound -- a connection, a credential --
    can reach the handler except through the request itself. Each request's path is noted."""

    def __init__(self, app: Any, seen: list[str]) -> None:
        self._app = app
        self._seen = seen

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            self._seen.append(f"{scope['method']} {scope['path']}")
        await asyncio.create_task(self._app(scope, receive, send), context=contextvars.Context())


class ListenerObservabilityHarness(RealObservabilityHarness):
    """The same real M13, with sign-up and self-service reset mail sent **over the internal
    listener** as service ``auth`` -- the path it takes in production, where ``AccountService``
    runs in ``oaf-auth`` and reaches M13 only through ``ObservabilityInternalV1``.

    The client is the production one: ``internal_client`` built from the declaration, wrapped in
    ``oaf-auth``'s own ``_InternalObservability``. The listener is the production
    ``build_internal_app`` with M13 mounted by its production ``mount``, over this harness's
    ``RecordingEmail``, so the outbox the suite reads is filled on the **callee's** side of the
    wire. Invitations and the admin-triggered reset link stay in process: ``Identity`` runs in the
    API process, alongside M13, in production too.

    ``reached`` lists every request that crossed the listener, so a test can tell a message that
    went over the wire from one that was handed to M13 directly -- the outbox alone cannot.
    """

    _SERVICE = "auth"
    _TOKEN = "m13-suite-auth-service-token-0123456789"
    # ``notify_pending_action`` crosses the listener as the orchestrator sends it (oaf-kernel#231).
    _ORCHESTRATOR = "orchestrator"
    _ORCHESTRATOR_TOKEN = "m13-suite-orchestrator-service-token-0123456789"
    _BASE_URL = "http://api-internal.test"

    def __init__(self, install: Install, database: str) -> None:
        super().__init__(install, database)
        self.reached: list[str] = []
        self._client: Any = None
        self._orchestrator: Any = None
        self._mail: _InternalObservability | None = None

    async def start(self) -> None:
        await super().start()
        for service, token in (
            (self._SERVICE, self._TOKEN),
            (self._ORCHESTRATOR, self._ORCHESTRATOR_TOKEN),
        ):
            self.su.execute(
                "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
                (service, hashlib.sha256(token.encode()).hexdigest()),
            )
        listener = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=self.engine,
            context_resolver=m01_context_resolver(self.m01.http_resolver),
            # No background reader: the resolver's polls are not under test.
            cache_refresh_for=None,
        )
        m13_internal.mount(
            listener.state.internal,
            audit=self.audit,
            email=self.email,
            telemetry=self.telemetry,
            notifications=self.notifications,
        )
        contract: Any = ObservabilityInternalV1  # a Protocol class is abstract to the type checker
        self._client = internal_client(
            contract,
            self._BASE_URL,
            SecretStr(self._TOKEN),
            transport=httpx.ASGITransport(app=_AnotherProcess(listener, self.reached)),
        )
        self._orchestrator = internal_client(
            contract,
            self._BASE_URL,
            SecretStr(self._ORCHESTRATOR_TOKEN),
            transport=httpx.ASGITransport(app=_AnotherProcess(listener, self.reached)),
        )
        self._mail = _InternalObservability(self._client)

    async def notify(
        self, ctx: TenantContext, pending_action_id: str, user_ids: Sequence[str]
    ) -> None:
        """Over the listener as service ``orchestrator``, under ``ctx`` and the action's own
        idempotency key, as oaf-orchestrator's ``NotificationsClient`` sends it."""
        await self._email_configured()
        request = NotifyPendingActionRequest(
            pending_action_id=pending_action_id,
            recipients=list(user_ids),
            summary_key=PLANTED_SUMMARY_KEY,
            summary_params={"subject": PLANTED_SUBJECT},
        )
        with bind_credential(ctx), idempotency_key(f"{pending_action_id}:notify_pending_action"):
            await self._orchestrator.notify_pending_action(request)

    async def close(self) -> None:
        try:
            for client in (self._client, self._orchestrator):
                if client is not None:
                    await client.aclose()
        finally:
            await super().close()

    def _accounts(self) -> AccountService:
        """M1's ``AccountService`` wired as ``oaf-auth`` wires it for mail: the listener client.

        Built per call rather than once, because ``context`` rebuilds M1's own services around every
        credential it mints; the audit stream is M1's current one either way.
        """
        assert self._mail is not None, "start() builds the listener client"
        m01 = self.m01
        return AccountService(
            m01.auth_engine,
            m01.sessions,
            PostgresTenancy(m01.auth_engine),
            None,
            m01.ordered_audit,
            self._mail,
            m01.origins,
            second_factor=m01.two_factor.check,
        )
