# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from contextlib import AbstractAsyncContextManager, asynccontextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol, TypedDict, cast

import httpx
import psycopg
from fastapi import APIRouter, FastAPI, Request
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, Response
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, ActionSpec, OperationReads
from oaf_kernel.contracts.m02_tenancy import ACTIONS as M02_ACTIONS
from oaf_kernel.contracts.m03_vault import ACTIONS as M03_ACTIONS
from oaf_kernel.contracts.m03_vault import (
    MasterKeyInfo,
    MintedCredential,
    ModuleVault,
    RotationProgress,
    SecretMeta,
    SecretValue,
    VaultHealth,
)
from oaf_kernel.contracts.m04_providers import ACTIONS as M04_ACTIONS
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m06_agents import ACTIONS as M06_ACTIONS
from oaf_kernel.contracts.m06_agents import OPERATION_READS as M06_OPERATION_READS
from oaf_kernel.contracts.m08_workflows import ACTIONS as M08_ACTIONS
from oaf_kernel.contracts.m08_workflows import OPERATION_READS as M08_OPERATION_READS
from oaf_kernel.contracts.m09_orchestrator import OPERATION_READS as M09_OPERATION_READS
from oaf_kernel.contracts.m09_orchestrator import (
    CancelRunRequest,
    CancelRunsOfRequest,
    ConfirmedCall,
    ConsumeApprovedActionRequest,
    GetOperationRequest,
    GetPendingActionRequest,
    GetRunRequest,
    GetRunSettingsRequest,
    GetStepItemsRequest,
    Item,
    LedgerEntry,
    ListPendingActionsRequest,
    OrchestratorInternalV1,
    PendingAction,
    PendingActionFilter,
    QueueHealth,
    QueueHealthRequest,
    Run,
    RunSettings,
    SendInputRequest,
    StartRunRequest,
)
from oaf_kernel.contracts.m10_runner import (
    EgressFetch,
    OutboundRequest,
    OutboundResponse,
    RunnerCapacity,
    RunnerInternalV1,
)
from oaf_kernel.contracts.m11_triggers import TriggersInternalV1
from oaf_kernel.contracts.m13_observability import ACTIONS as M13_ACTIONS
from oaf_kernel.contracts.m15_assistant import ACTIONS as M15_ACTIONS
from oaf_kernel.contracts.m15_assistant import OPERATION_READS as M15_OPERATION_READS
from oaf_kernel.contracts.m15_assistant import ReversingCall
from oaf_kernel.contracts.m18_files import PurgeHealth
from oaf_kernel.db.scope import bind_credential, no_tenant_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import call_deadline
from oaf_kernel.internal.http import internal_client, internal_masking_filter
from oaf_kernel.internal.idempotency import idempotency_key
from oaf_kernel.pagination import MAX_LIMIT, PageParams
from oaf_kernel.providers.types import ModelInfo, ProviderProtocol
from pydantic import SecretStr, ValidationError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from starlette.concurrency import run_in_threadpool

from oaf_api import health
from oaf_api.assignment_targets import AgentWorkflowTargets
from oaf_api.cookieless import cookieless_client
from oaf_api.db.login import login_engine
from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m01_identity import internal as m01_internal
from oaf_api.m01_identity.approval_links import approval_link_issuer
from oaf_api.m01_identity.authorize import ActionRegistry, PostgresAuthorizer, TenancyReads
from oaf_api.m01_identity.credentials import PostgresCredentials
from oaf_api.m01_identity.directory import PostgresDirectory
from oaf_api.m01_identity.first_admin import PostgresSetupHooks
from oaf_api.m01_identity.links import spend_bound_job, spend_if_single_use
from oaf_api.m01_identity.operator import PostgresOperatorCheck
from oaf_api.m01_identity.orchestrator_actions import ORCHESTRATOR_ACTIONS
from oaf_api.m01_identity.resolver import PostgresContextResolver, cache_refresh
from oaf_api.m01_identity.routes_api_keys import install_api_key_routes
from oaf_api.m01_identity.routes_me import Me, install_me
from oaf_api.m01_identity.routes_members import install_identity
from oaf_api.m01_identity.routes_operator import Operator, install_operator_routes
from oaf_api.m01_identity.service import Identity
from oaf_api.m01_identity.trigger_actions import TRIGGER_ACTIONS
from oaf_api.m01_identity.user_directory import PostgresUserDirectory
from oaf_api.m02_tenancy.directory import PostgresWorkspaceDirectory
from oaf_api.m02_tenancy.export import ExportSources, OrchestratorExportRuns
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from oaf_api.m02_tenancy.routes import Authorizes, install_tenancy
from oaf_api.m02_tenancy.service import PostgresTenancy
from oaf_api.m03_vault import internal as m03_internal
from oaf_api.m03_vault import masking
from oaf_api.m03_vault.errors import vault_error
from oaf_api.m03_vault.key_worker import KeyWorker, SignupKeys
from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m03_vault.rotation import Rotations
from oaf_api.m03_vault.routes import (
    OperatorRotations,
    OperatorVault,
    operator_vault_router,
    run_credentials_router,
)
from oaf_api.m03_vault.vault import PostgresVault, VaultAuditSink
from oaf_api.m04_providers import internal as m04_internal
from oaf_api.m04_providers.egress import KeyTests, ProxiedKeyTest, RunnerEgress
from oaf_api.m04_providers.routes import install_providers
from oaf_api.m04_providers.service import OPERATION_ACTIONS as M04_OPERATIONS
from oaf_api.m04_providers.service import PostgresProviders
from oaf_api.m05_tools import internal as m05_internal
from oaf_api.m05_tools.api_catalogue import CATALOGUE_OPERATIONS, PostgresApiCatalogue
from oaf_api.m05_tools.catalogue import PostgresToolCatalogue
from oaf_api.m05_tools.import_routes import ImportRoutes
from oaf_api.m05_tools.mcp import McpServers
from oaf_api.m05_tools.mcp_routes import (
    McpServerRoutes,
    OrchestratorRunTools,
    RunToolsUnavailable,
)
from oaf_api.m05_tools.oauth import OAuthService, RunnerTokenEndpoint
from oaf_api.m05_tools.openapi_import import OpenApiImports
from oaf_api.m05_tools.packages import ExtensionPackages
from oaf_api.m05_tools.refresh_worker import OAuthRefreshWorker, scheduled_oauth_refresh
from oaf_api.m05_tools.release_generations import PostgresReleaseGenerations
from oaf_api.m05_tools.routes import install_tools
from oaf_api.m05_tools.routes_catalogue import install_api_catalogue_routes
from oaf_api.m05_tools.routes_mcp import install_mcp_routes
from oaf_api.m05_tools.routes_oauth import install_oauth_routes
from oaf_api.m05_tools.routes_openapi import install_openapi_import_routes
from oaf_api.m05_tools.routes_packages import install_package_routes
from oaf_api.m05_tools.routes_trust import install_trust_routes
from oaf_api.m05_tools.run_packages import OrchestratorRunPins, RunPackageMounts, RunPinsUnavailable
from oaf_api.m05_tools.service import ACTIONS as M05_ACTIONS
from oaf_api.m05_tools.service import OPERATION_ACTIONS as M05_OPERATIONS
from oaf_api.m05_tools.service import PostgresConnections
from oaf_api.m05_tools.trust import PostgresTrustPolicy
from oaf_api.m06_agents import internal as m06_internal
from oaf_api.m06_agents.engines import FileEngines, load_descriptors
from oaf_api.m06_agents.knowledge import OrchestratorIngestion, PostgresKnowledge
from oaf_api.m06_agents.memory import PostgresMemory
from oaf_api.m06_agents.migrate import AgentMigrations
from oaf_api.m06_agents.routes import install_agents
from oaf_api.m06_agents.routes_knowledge import install_knowledge
from oaf_api.m06_agents.routes_tests import install_agent_tests
from oaf_api.m06_agents.service import MODEL_REFUSAL_PROVIDERS, PostgresAgents
from oaf_api.m06_agents.service import OPERATION_ACTIONS as M06_OPERATIONS
from oaf_api.m06_agents.service import USER_CHECKS as M06_USER_CHECKS
from oaf_api.m06_agents.service import USER_READS as M06_USER_READS
from oaf_api.m06_agents.tests import PostgresAgentTests
from oaf_api.m06_agents.threads import PostgresThreads
from oaf_api.m06_agents.triggers import TriggersClient
from oaf_api.m06_agents.types import AgentDraftChange
from oaf_api.m08_workflows import internal as m08_internal
from oaf_api.m08_workflows.migrate import WorkflowMigrations
from oaf_api.m08_workflows.preview import ExpressionPreviews
from oaf_api.m08_workflows.routes import install_workflows
from oaf_api.m08_workflows.routes_tests import install_workflow_tests
from oaf_api.m08_workflows.samples import BoundStepItems, WorkflowSamples
from oaf_api.m08_workflows.service import OPERATION_ACTIONS as M08_OPERATIONS
from oaf_api.m08_workflows.service import USER_CHECKS as M08_USER_CHECKS
from oaf_api.m08_workflows.service import PostgresWorkflows, default_library
from oaf_api.m08_workflows.tests_runner import PostgresWorkflowTests
from oaf_api.m08_workflows.types import WorkflowDraftChange
from oaf_api.m12_outside_doors.connection_forms import ConnectionFormCheck
from oaf_api.m12_outside_doors.forwarded_auth import (
    auth_operations_router,
    two_factor_operations_router,
)
from oaf_api.m12_outside_doors.forwarded_orchestrator import (
    ORCHESTRATOR_FORWARDS,
    orchestrator_operations_router,
)
from oaf_api.m12_outside_doors.forwarded_triggers import (
    HOOKS_PREFIX,
    INBOUND_EMAIL_METHODS,
    INBOUND_EMAIL_PATH,
    TRIGGER_FORWARDS,
    triggers_operations_router,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway, OriginSource
from oaf_api.m12_outside_doors.openapi_document import checked_in_text, versions_text
from oaf_api.m12_outside_doors.rate_limit import (
    AddressRateLimiter,
    PostgresRateLimiter,
    PreviewRateLimiter,
)
from oaf_api.m12_outside_doors.versions import FileApiVersions
from oaf_api.m13_observability import internal as m13_internal
from oaf_api.m13_observability.adapters.mattermost import MattermostClient
from oaf_api.m13_observability.alerts import AlertRules
from oaf_api.m13_observability.audit import PostgresAuditLog
from oaf_api.m13_observability.email import QueuedEmail, SmtpMailbox, UnwiredSealing
from oaf_api.m13_observability.health import ModuleHealth
from oaf_api.m13_observability.notify import Notifications
from oaf_api.m13_observability.routes import install_observability
from oaf_api.m13_observability.routes_channels import install_notifications
from oaf_api.m13_observability.telemetry import PostgresTelemetry, start_telemetry
from oaf_api.m15_assistant import internal as m15_internal
from oaf_api.m15_assistant.definition import definition_ref
from oaf_api.m15_assistant.routes import install_assistant
from oaf_api.m15_assistant.service import OPERATIONS as M15_OPERATIONS
from oaf_api.m15_assistant.service import (
    AssistantRunPackagePins,
    PostgresAssistant,
    RunWorkflowsReader,
)
from oaf_api.m15_assistant.types import BuildDraft
from oaf_api.m17_setup.routes import (
    MasterKeys as SetupMasterKeys,
)
from oaf_api.m17_setup.routes import (
    NoReleaseFeed,
    ReleaseFeed,
    setup_router,
)
from oaf_api.m17_setup.runner_check import (
    HealthQuery,
    NoRunnerCheck,
    RunnerCheckOverM10,
    RunnerChecks,
    RunnerHealthInternalV1,
)
from oaf_api.m17_setup.service import Deployment, PostgresSetup
from oaf_api.m17_setup.sources import HttpReleaseFeed, ProviderTestsOverPages
from oaf_api.m18_files import internal as m18_internal
from oaf_api.m18_files.installation import PostgresInstallationObjects
from oaf_api.m18_files.links import SealedSigningKey
from oaf_api.m18_files.purge import PurgeHealthReader
from oaf_api.m18_files.routes import files_router
from oaf_api.m18_files.service import ACTIONS as M18_ACTIONS
from oaf_api.m18_files.service import PostgresFiles, RunView
from oaf_api.m18_files.store_local import LocalDiskStore
from oaf_api.operator_directory import OperatorDirectory, install_operator_directory
from oaf_api.process_logging import install_masking_on_process
from oaf_api.scheduler.jobs import (
    email_delivery_schedule,
    key_worker_schedule,
    master_rotation_schedule,
    retired_installation_key_schedule,
    sealed_link_report_schedule,
)
from oaf_api.scheduler.loop import Schedule, advisory_lock, run_forever
from oaf_api.settings import (
    ADMISSION_ENV,
    MASTER_KEY_DIR_ENV,
    NOTIFY_ENV,
    PLATFORM_ROOT_ENV,
    VAULT_SERVICE_ENV,
    DatabaseSettingError,
    PlatformRootSettingError,
    Settings,
    platform_service_names,
    trusted_proxy_networks,
)
from oaf_api.starters.routes import install_starters
from oaf_api.starters.service import Starters
from oaf_api.transfer.routes import install_transfer
from oaf_api.transfer.service import Transfers

logger = logging.getLogger(__name__)


def check_database_login(conninfo: SecretStr, role: str) -> None:
    """Refuse to start when the session's ``current_user`` is not the configured role.

    A connection option such as ``-c role=…`` can make a login act as another role. A database
    that cannot be reached is not refused here: ``/readyz`` reports it until it can be.
    """
    try:
        with psycopg.connect(conninfo.get_secret_value(), connect_timeout=5) as conn:
            row = conn.execute("SELECT current_user").fetchone()
    except (psycopg.Error, OSError) as exc:
        logger.warning(
            "database unreachable at startup (%s); /readyz reports it", type(exc).__name__
        )
        return
    current = row[0] if row else None
    if current != role:
        raise DatabaseSettingError(
            f"the database session acts as {current!r}, not the configured role {role!r}; "
            "this process must log in as its own role"
        )


def build_tenancy(engine: AsyncEngine) -> PostgresTenancy:
    """M2 as this process holds it (oaf-api#123), for M1's admission and M2's own routes.

    This is what M1 asks for every tenant's state, so it is the real module and not a stand-in:
    the kernel's M02 fake reports every tenant active, which would admit a suspended tenant's
    live bearer.

    **M3 is attached afterwards, by ``create_app``** (oaf-api#209), with ``use_vault``: the vault's
    audit entries go to M13, whose log is built over an authorizer that reads this service, so the
    vault cannot exist before it. ``build_vault`` builds it when the master-key volume and M3's
    service login are configured; without them this service has no vault and every operation
    that needs one -- the self-deletion, a restore that creates a key, ``createBuyerTenant`` --
    answers 503. Everything M1's admission needs -- the tenant's state -- needs no vault at all.
    """
    # M1's real operator check (oaf-api#16), which replaced the placeholder that refused every
    # caller. It is stateless over the engine, so the two constructions in this module -- here and
    # in ``build_gateway`` -- are the same check over the same database,
    # which is the property the placeholder's "one class" comment existed to protect. What that
    # comment was guarding against was a *stub* replaced in one place and not the others; there is
    # no stub now, and there is no second implementation to diverge from.
    service = PostgresTenancy(
        engine,
        credentials=PostgresCredentials(engine),
        operator_check=PostgresOperatorCheck(engine),
    )
    # The installation audit stream, attached after construction because the cycle has to be
    # broken somewhere: M13's audit log is built over M1's authorizer, and that authorizer reads
    # this service. Without it every operator change in this process would commit with no entry in
    # the stream that exists to record operator actions -- reachable since oaf-api#16, so the
    # entry is written rather than merely provided for.
    authorizer = PostgresAuthorizer(engine, ActionRegistry(M02_ACTIONS), service)
    service.use_audit(PostgresAuditLog(engine, authorizer))
    # The support-grant and delegation operations check the caller's role with M1's authorize
    # inside the service, after the suspension check (oaf-api#138), over the same object.
    service.use_authorizer(authorizer)
    return service


class _OperatorAndSetupVault(OperatorVault, SetupMasterKeys, Protocol):
    """``vault``: one object serving two mounts -- M3's operator routes and M17's setup step 3.

    Python has no intersection type, so the two Protocols are joined here. Both the real
    ``MasterKeys`` and :class:`VaultNotConfigured` satisfy it, which is what makes the second mount
    safe on a process with no vault configured.
    """


class VaultNotConfigured:
    """The operator vault routes when this process has no master-key volume or no
    ``oaf_vault_service`` login configured: every call is 503 ``vault.unavailable``, which is the
    truth (ADR 0016 point 10: the vault fails closed and never creates a key on its own)."""

    async def vault_health(self) -> VaultHealth:
        raise vault_error("vault.unavailable")

    async def create_initial_master_key(
        self, ctx: TenantContext | None = None, *, setup_token_hash: SecretStr | None = None
    ) -> MasterKeyInfo:
        # M17's setup step 3 calls this on the same object (oaf-api#18). Without a vault the step
        # cannot be completed and says so: a 503 naming the vault, never a key created by a
        # process that has nowhere to keep it.
        raise vault_error("vault.unavailable")

    async def master_key_infos(self, ctx: TenantContext) -> list[MasterKeyInfo]:
        raise vault_error("vault.unavailable")

    async def export_sealed_backup(
        self, ctx: TenantContext, key_id: str, passphrase: SecretStr
    ) -> bytes:
        raise vault_error("vault.unavailable")

    async def confirm_backup(
        self, ctx: TenantContext, sealed: bytes, passphrase: SecretStr
    ) -> MasterKeyInfo:
        raise vault_error("vault.unavailable")

    async def destroy_retired_master_key(self, ctx: TenantContext, key_id: str) -> MasterKeyInfo:
        raise vault_error("vault.unavailable")

    # The rotation routes (oaf-api#119) on the same condition: no key volume or no service login,
    # so no key can be made and no row re-wrapped.
    async def begin_master_rotation(self, ctx: TenantContext) -> RotationProgress:
        raise vault_error("vault.unavailable")

    async def rotate_installation_key(self, ctx: TenantContext | None) -> RotationProgress:
        raise vault_error("vault.unavailable")

    async def rotation_progress(
        self,
        ctx: TenantContext | None = None,
        *,
        kind: Literal["master", "installation"] | None = None,
    ) -> RotationProgress | None:
        raise vault_error("vault.unavailable")


class ProviderErrorRates(Protocol):
    """What platform health reads of M4 (README A31)."""

    async def provider_error_rates(self) -> dict[str, float]: ...


# How long platform health waits for each remote part. A health page that hangs on a stopped
# runner is worse than one that says the runner did not answer.
HEALTH_PART_DEADLINE_S = 5.0


class RunnerCapacityReads(Protocol):
    """``M10.capacity`` on ``oaf-runner``'s internal listener (``RunnerHealthInternalV1``)."""

    async def capacity(self, request: HealthQuery) -> RunnerCapacity: ...


class QueueHealthReads(Protocol):
    """``M09.queue_health`` on ``oaf-orchestrator``'s internal listener."""

    async def queue_health(self, request: QueueHealthRequest) -> QueueHealth: ...


class PurgeHealthReads(Protocol):
    """``M18.purge_health``, in this process (``PurgeHealthReader``)."""

    async def purge_health(self) -> PurgeHealth: ...


async def _asked[T](part: str, ask: Callable[[], Awaitable[T]]) -> T | None:
    """One module's part, or ``None`` when it could not be asked: no answer in time, a refusal, a
    transport failure or an answer that does not validate. Logged by part and type only."""
    token = call_deadline.set(time.time() + HEALTH_PART_DEADLINE_S)
    failure: str | None = None
    try:
        return await asyncio.wait_for(ask(), timeout=HEALTH_PART_DEADLINE_S)
    except ApiError as exc:
        failure = f"answered {exc.status} {exc.code}"
    except (httpx.HTTPError, ValidationError, TimeoutError, SQLAlchemyError) as exc:
        failure = f"failed with {type(exc).__name__}"
    finally:
        call_deadline.reset(token)
    logger.warning("platform health: %s not reported (%s)", part, failure)
    return None


class ProcessHealthSources:
    """M13's ``HealthSources`` as this process holds them (oaf-api#196): each part is the owning
    module's own answer, and a part nobody here can answer is not invented.

    **M3's part and the pending sign-up count are one ``vault_health`` read**, under M3's service
    login, through the same object the operator vault routes use. With no vault configured that is
    ``VaultNotConfigured``, which answers 503 ``vault.unavailable``, so the health page does too:
    reporting zero sign-up keys pending would be a number the operator acts on, read from nothing.

    **M1's part is empty.** This process has no ``auth_health`` yet; an empty part says nobody
    reported, where a filled-in one (``plain_http: false``) would claim checks that never ran.

    **M10's, M9's and M18's parts** (oaf-api#36) are ``None`` when the process has no way to ask
    (no service token, so no internal client) and when the asking fails: a stopped runner is
    "not reported", never zero boxes and zero failures.
    """

    def __init__(
        self,
        vault: OperatorVault,
        providers: ProviderErrorRates,
        *,
        runner: RunnerCapacityReads | None = None,
        orchestrator: QueueHealthReads | None = None,
        purges: PurgeHealthReads | None = None,
    ) -> None:
        self._vault = vault
        self._providers = providers
        self._runner = runner
        self._orchestrator = orchestrator
        self._purges = purges

    async def vault_health(self) -> dict[str, Any]:
        return (await self._vault.vault_health()).model_dump(mode="json")

    async def auth_health(self) -> dict[str, Any]:
        return {}

    async def provider_error_rates(self) -> dict[str, float]:
        return await self._providers.provider_error_rates()

    async def signup_keys_pending(self) -> int:
        return (await self._vault.vault_health()).pending_signup_keys_over_5_min

    async def runner_capacity(self) -> RunnerCapacity | None:
        runner = self._runner
        if runner is None:
            return None
        return await _asked("runner capacity", lambda: runner.capacity(HealthQuery()))

    async def queue_health(self) -> QueueHealth | None:
        orchestrator = self._orchestrator
        if orchestrator is None:
            return None
        return await _asked("queue depth", lambda: orchestrator.queue_health(QueueHealthRequest()))

    async def purge_health(self) -> PurgeHealth | None:
        purges = self._purges
        if purges is None:
            return None
        return await _asked("overdue purges", purges.purge_health)


def vault_audit(audit: PostgresAuditLog) -> VaultAuditSink:
    """M3's audit entries into M13's two streams (contract M03, *Depends on*).

    An installation entry goes to ``record_installation_audit`` with the context it was made under
    (``None`` for the system). A tenant entry goes to ``record_audit`` under **its own tenant's**
    context; when the vault publishes M2's connection for the call (oaf-api#209), M13 writes it on
    that connection, so it commits or rolls back with the change.

    **Which stream is M3's decision, not this adapter's.** The entry's own ``scope`` says it: for
    another tenant's first key M3 follows the ``create`` row's ``by`` (contract M03 section 2,
    *Where another tenant's key change is audited*; oaf-api#212), filing a buyer's key in the
    publisher's own log under the publisher's context and the first admin's in the installation
    stream. This adapter only delivers it.

    **A tenant entry with no context for that tenant is still refused, 503**, and the transaction
    it was made in rolls back. M3 no longer makes one, so this is a fence, not a path: if it ever
    does, the record is neither dropped nor re-filed in a stream nobody chose. Raised on
    oaf-api#209.
    """

    async def record(ctx: TenantContext | None, entry: AuditEntry) -> None:
        if entry.scope == "installation":
            await audit.record_installation_audit(ctx, entry)
            return
        if ctx is None or ctx.tenant_id != entry.tenant_id:
            logger.error(
                "M3's %s names a tenant the call has no credential in; refused, not recorded",
                entry.action,
            )
            raise ApiError("platform.unavailable", status=503)
        await audit.record_audit(ctx, entry)

    return record


def signup_key_audit(audit: PostgresAuditLog) -> Callable[[AuditEntry], Awaitable[None]]:
    """The sink M3's key worker records into, in this process.

    The worker runs under M3's service login with no credential, so the only stream it can be
    filed in here is the **installation** one, which is exactly where a first workspace's key
    belongs (contract M03 section 2, oaf-api#212) and where ``SignupKeys`` files it. A
    **sign-up** key's entry is a tenant entry, whose stream is not ruled yet (the same section) and
    which M13 writes only under a credential of that tenant: refused, logged by action and never
    re-filed somewhere nobody chose -- the fence ``vault_audit`` keeps for the same case. The key
    itself has already committed by then; only its entry is missing, and the log says so.
    """

    async def record(entry: AuditEntry) -> None:
        if entry.scope == "installation":
            await audit.record_installation_audit(None, entry)
            return
        logger.error(
            "M3's %s for a signed-up tenant has no stream this process can write; not recorded",
            entry.action,
        )
        raise ApiError("platform.unavailable", status=503)

    return record


def run_key_jobs(worker: KeyWorker) -> Callable[[], Awaitable[None]]:
    """One pass of M3's key worker, best effort: it never raises.

    The first workspace's tenant key is deferred to this worker (coordinator ruling on
    oaf-api#277), and the master key now exists before the first admin does (ruling of 2026-11-05
    on oaf-api#242), so ``createFirstAdmin`` runs a pass right after it commits and the workspace is
    keyed at once. The admin is already committed when this runs, so an exception here would answer
    an error for an admin that exists. A job this pass does not finish stays queued, and a later
    pass retakes it once its lease lapses (T13: a delay, never a loss) -- but **no later pass is
    scheduled in this process yet**: the worker's schedule is oaf-api#24's, and the warning below
    is what says a job is waiting for it. Nothing of a failure is logged but its type: a database
    error carries its statement's parameters.
    """

    async def run() -> None:
        try:
            created = await worker.run_once()
        except Exception as exc:  # noqa: BLE001 -- see the docstring: the admin is committed
            logger.warning(
                "the tenant key jobs did not run (%s); they stay queued", type(exc).__name__
            )
            return
        logger.info("tenant keys created by the key worker: %d", created)

    return run


def after_first_master_key(
    start: Callable[[], Awaitable[None]], key_jobs: Callable[[], Awaitable[None]]
) -> Callable[[], Awaitable[None]]:
    """What runs once the installation's first master key has committed, and again whenever M17's
    restore command brings back the **active** key's file (``MasterKeys.restore_from_backup``,
    oaf-api#118).

    The vault's own boot check, so a process that started locked opens without a restart; then one
    pass of the key worker (``run_key_jobs``), for any tenant whose key was waiting on a master
    key. ``createFirstAdmin`` makes the first key before it writes the first admin, so on a normal
    first boot this pass finds nothing and the pass after the admin commits does the work. After a
    restore the pass wraps whatever queued while the vault was locked -- under the restored key,
    which restore has proved against the key check recorded when it was created.
    """

    async def run() -> None:
        await start()
        await key_jobs()

    return run


def vault_schedules(parts: "VaultParts") -> tuple[Schedule, ...]:
    """The schedules this process runs because it holds the vault; none without one (oaf-api#24).

    M3's sign-up key worker every 60 s and the master-key rotation check every 24 h. Both need M3's
    service login and the master key, which is why they run here and not in ``oaf-sweeper``
    (``oaf_api.scheduler.jobs.key_worker_schedule`` and ``master_rotation_schedule`` say more).
    """
    if parts.service is None:
        return ()
    schedules: list[Schedule] = []
    if parts.key_worker is not None:
        schedules.append(key_worker_schedule(parts.key_worker))
    if isinstance(parts.rotations, Rotations):
        schedules.append(master_rotation_schedule(parts.rotations))
        if isinstance(parts.operator, MasterKeys):
            schedules.append(retired_installation_key_schedule(parts.rotations, parts.operator))
    return tuple(schedules)


def scheduled_vault_jobs(
    parts: "VaultParts",
) -> Callable[[asyncio.Event], Coroutine[Any, Any, None]] | None:
    """:func:`vault_schedules` for the API process's lifespan, one task each; ``None`` without a
    vault.

    Each run's advisory lock is taken on M3's service login, the jobs' own: a second API replica
    finds it held and skips that run rather than doing it twice.
    """
    schedules = vault_schedules(parts)
    if not schedules or parts.service is None:
        return None
    lock = advisory_lock(parts.service)

    async def run(stop: asyncio.Event) -> None:
        await run_forever(schedules, lock, stop)

    return run


def scheduled_email_delivery(
    email: QueuedEmail, engine: AsyncEngine
) -> Callable[[asyncio.Event], Coroutine[Any, Any, None]]:
    """M13's delivery pass on its schedule, for the API process's lifespan (oaf-api#349;
    ``oaf_api.scheduler.jobs.email_delivery_schedule`` says why it runs here). The advisory lock is
    taken on this process's own login, so a second replica skips a pass rather than racing it --
    and the queue's claim lease keeps the two apart even if it did not."""
    schedules = (
        email_delivery_schedule(email.deliver_queued),
        # M13's sealed-value report (M03 OQ 7, oaf-api#137), beside the queue it counts.
        sealed_link_report_schedule(email.report_sealed_links),
    )
    lock = advisory_lock(engine)

    async def run(stop: asyncio.Event) -> None:
        await run_forever(schedules, lock, stop)

    return run


async def _stop_schedule(task: "asyncio.Task[None]", grace_s: float = 10.0) -> None:
    """Let a stopped schedule finish its current run, then cancel it if it has not within
    ``grace_s``. Never raises: shutdown goes on to dispose the engines either way."""
    try:
        await asyncio.wait_for(asyncio.shield(task), timeout=grace_s)
    except TimeoutError:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    except Exception as exc:  # noqa: BLE001 -- shutdown continues; the type is the record
        logger.warning("a schedule ended with %s", type(exc).__name__)


@dataclass(frozen=True)
class VaultParts:
    """What ``build_vault`` builds: the operator routes' vault, M3's service engine to dispose,
    and the ``PostgresVault`` M2 drives its tenant keys through (``None`` when not configured)."""

    operator: _OperatorAndSetupVault
    service: AsyncEngine | None
    tenant_keys: PostgresVault | None
    # One best-effort pass of M3's key worker (``run_key_jobs``); None without a vault.
    key_jobs: Callable[[], Awaitable[None]] | None = None
    # ``oaf_notify``'s engine, to dispose; None when its password file is not configured.
    notify: AsyncEngine | None = None
    # The sign-up key path, for M3's internal listener (``m03_vault.internal.mount``).
    signup: SignupKeys | None = None
    # M3's key worker, for its 60 s schedule in the API process's lifespan (oaf-api#24).
    key_worker: KeyWorker | None = None
    # The master- and installation-key rotations (oaf-api#119): the operator routes' and the daily
    # ``run_scheduled_master_rotation`` this process schedules (oaf-api#24, ``vault_schedules``).
    rotations: OperatorRotations = field(default_factory=VaultNotConfigured)

    async def dispose(self) -> None:
        """Dispose the engines this built: M3's service login and ``oaf_notify``'s."""
        for owned in (self.service, self.notify):
            if owned is not None:
                await owned.dispose()


def build_vault(settings: Settings, engine: AsyncEngine, tenancy: TenancyReads) -> VaultParts:
    """M3's ``MasterKeys`` over the master-key volume and M3's service login, the service engine
    to dispose, and the one ``PostgresVault`` of this process; ``VaultNotConfigured`` and no vault
    when either setting is missing. Master-key changes go to M13's installation audit stream.

    **One master-key store and one audit log for both.** The vault reads the same key files
    ``MasterKeys`` writes, and it re-runs its fail-closed boot check when ``MasterKeys`` creates the
    first key, so a vault that started locked opens without a restart. Its own entries go through
    ``vault_audit``. ``start`` is the lifespan's to call.

    **The ``oaf_notify`` login** (oaf-api#281). Installation keys and installation secrets are read
    only through ``oaf.read_installation_key`` and ``oaf.read_installation_secret``, which only
    ``oaf_notify`` may execute, so the vault takes that login from ``OAF_NOTIFY_PASSWORD_FILE``.
    Without it the vault is still built -- M2's tenant keys never use that login -- and its
    installation-secret reads and sealed values answer ``vault.unavailable``, which a log line at
    build time names the setting for. Every missing setting is named the same way: a vault that
    answers ``vault.unavailable`` with nothing in the log is an install nobody can repair.

    ``tenancy`` is required rather than defaulted, because the stand-in it used to fall back to is
    gone: oaf-api#123 removed it when this process started building the real M2, and there is no
    honest default left. It is handed the module the process already holds rather than a second
    one.

    **Nothing on this path reads it today**, and the first version of this note claimed otherwise.
    The authorizer is only reached by M13's audit *reads*; ``record_installation_audit``, which is
    all this uses, never calls it, and the vault routes do their operator check elsewhere. So this
    is a required argument with no current reader -- correct, and not load-bearing.
    """
    service_conninfo = settings.vault_service_conninfo()
    if settings.master_key_dir is None or service_conninfo is None:
        # Every missing setting in one line, the notify login's too, so an operator who fixes the
        # named ones does not restart into a second, until-then unnamed gap. Only whether it is set
        # is asked here; reading the file is left to the path that uses it.
        missing = [
            env
            for env, value in (
                (MASTER_KEY_DIR_ENV, settings.master_key_dir),
                (VAULT_SERVICE_ENV, service_conninfo),
                (NOTIFY_ENV, settings.notify_password_file),
            )
            if value is None
        ]
        logger.warning(
            "no vault in this process: %s not set; every vault operation answers vault.unavailable",
            " and ".join(missing),
        )
        return VaultParts(VaultNotConfigured(), None, None)
    notify_conninfo = settings.notify_conninfo()
    notify: AsyncEngine | None = None
    if notify_conninfo is None:
        logger.warning(
            "the vault has no oaf_notify login: %s not set; sealing and opening a value and "
            "reading an installation secret answer vault.unavailable",
            NOTIFY_ENV,
        )
    else:
        notify = login_engine(notify_conninfo)
    # Through ``login_engine``: the conninfo is libpq's key=value form, which is not a SQLAlchemy
    # URL, so handing it to ``create_engine`` as one failed the moment both settings were
    # configured (oaf-api#209).
    service = login_engine(service_conninfo)
    audit = PostgresAuditLog(
        engine,
        PostgresAuthorizer(engine, ActionRegistry(M13_ACTIONS), tenancy),
    )

    async def record(entry: AuditEntry) -> None:
        await audit.record_installation_audit(None, entry)

    master = LocalFileMasterKey(settings.master_key_dir)
    tenant_keys = PostgresVault(
        app=engine, notify=notify, master=master, audit=vault_audit(audit), clock=_now
    )
    # One attempt per job, because the pass runs inside a request (``createFirstAdmin``, or the
    # one that makes the first master key): a retry with back-off would hold that answer for
    # seconds, and a job left over is retaken by the worker's next pass anyway.
    signup = SignupKeys(service=service, master=master, audit=signup_key_audit(audit), clock=_now)
    worker = KeyWorker(keys=signup, service=service, backoff_s=())
    key_jobs = run_key_jobs(worker)
    keys = MasterKeys(
        app=engine,
        service=service,
        master=master,
        backup_dir=settings.master_key_dir,
        kms=False,
        rotation_period=timedelta(days=settings.master_key_rotation_days),
        retention=timedelta(days=settings.master_key_retention_days),
        grace=timedelta(hours=settings.master_key_grace_hours),
        audit=record,
        clock=_now,
        key_created=after_first_master_key(tenant_keys.start, key_jobs),
    )
    rotations = Rotations(
        app=engine,
        service=service,
        master=master,
        rotation_period=timedelta(days=settings.master_key_rotation_days),
        kms=False,
        clock=_now,
    )
    return VaultParts(
        keys,
        service,
        tenant_keys,
        key_jobs,
        notify=notify,
        signup=signup,
        key_worker=worker,
        rotations=rotations,
    )


class M01GatewayIdentity:
    """What the gateway uses of M01: the real resolver (M01 section 2), the credential liveness
    re-check, and M1's operator check (oaf-api#16)."""

    def __init__(
        self,
        resolver: PostgresContextResolver,
        credentials: PostgresCredentials,
        operator: PostgresOperatorCheck,
    ) -> None:
        self.resolver = resolver
        self._credentials = credentials
        self._operator = operator

    async def resolve(self, request: Request) -> TenantContext | None:
        return await self.resolver.resolve(request)

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        return await self._credentials.is_credential_live(ctx)

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        await self._operator.require_operator(ctx, recent_second_factor=recent_second_factor)


def _deployment(settings: Settings) -> Deployment:
    """What M17 answers with before anything has been recorded (contract M17 open question 6).

    The three settings beside ``version``: the API's public origin, the UI origins this process was
    deployed with, and the operator's own cross-site classification. Once setup or the operator
    records origins, the database answers **the origins**; ``cross_site`` is still read, because
    ADR 0009 point 3 makes that classification the operator's to record and leaves the
    public-suffix source unsettled, so it can only add the warning the recorded pair implies
    (``m17_setup/origins.py``).
    """
    return Deployment(
        api_public_origin=settings.api_public_origin,
        ui_origins=tuple(settings.allowed_origins),
        cross_site=settings.cross_site_ui,
        version=settings.version,
        release_pieces=settings.release_pieces,
        build_commit=settings.build_commit,
    )


def _triggers_client(settings: Settings) -> TriggersClient | None:
    """M11's ``TriggersInternalV1`` for M6 and M8, with this process's own service token. Without
    a token neither reaches the triggers on publish and stop, and says so here: a stopped agent's
    or workflow's triggers are then stopped only by ``current_published`` refusing it at each
    firing, and a published workflow's trigger nodes never become triggers."""
    token = _read_service_token(settings.service_token_file)
    if token is None:
        logger.error(
            "no service token: agent and workflow publish and stop cannot reach their triggers "
            "(set OAF_SERVICE_TOKEN_FILE)"
        )
        return None
    m11_contract: Any = TriggersInternalV1
    return TriggersClient(internal_client(m11_contract, settings.triggers_internal_url, token))


def _read_service_token(path: Path | None) -> SecretStr | None:
    if path is None:
        return None
    try:
        value = path.read_text().strip()
    except (OSError, UnicodeDecodeError):
        raise DatabaseSettingError(f"OAF_SERVICE_TOKEN_FILE: cannot read {path}") from None
    if not value:
        raise DatabaseSettingError(f"OAF_SERVICE_TOKEN_FILE: {path} is empty")
    return SecretStr(value)


def _database_ping(engine: AsyncEngine) -> Callable[[], Awaitable[None]]:
    async def ping() -> None:
        try:
            async with no_tenant_transaction(engine) as conn:
                await conn.execute(text("SELECT 1"))
        except Exception:
            raise ApiError("api.database_unreachable", status=503) from None

    return ping


async def _start_vault(vault: PostgresVault) -> None:
    """The vault's fail-closed boot check (ADR 0016 point 10), as the process starts.

    Until it has run, and while the active master key is missing, every vault call answers
    ``vault.unavailable``. A database that cannot be reached leaves it in that state rather than
    stopping the process, the same tolerance ``check_database_login`` has: ``/readyz`` reports the
    database, and the vault stays closed until a boot check succeeds -- it never opens on a check
    that did not run. In the API process that is a restart (or ``MasterKeys`` making the first
    key); the internal listener also re-runs the check on its next call to one of M3's three
    installation-value operations (seal, open, read an installation secret), because a vault that
    never completed one has not seen a key (``PostgresVault.recheck_while_keyless``). The fourth,
    ``create_tenant_key_for_signup``, does not re-run it: it does not depend on the vault's boot
    state.
    """
    try:
        await vault.start()
    except (DBAPIError, OSError) as exc:
        logger.error(  # noqa: TRY400 -- the report, without the connection details a trace carries
            "the vault's boot check could not reach the database (%s); it stays closed until a "
            "check succeeds: a restart, or in the internal listener its next installation-value "
            "call",
            type(exc).__name__,
        )


async def _complete_pending_destructions(keys: object) -> None:
    """A master-key destruction whose removal failed after its commit, finished as the process
    starts (oaf-api#118). Never stops the start: what cannot be finished now is logged by
    ``MasterKeys`` and tried again at the next ``vault_health`` pass."""
    if not isinstance(keys, MasterKeys):
        return
    try:
        await keys.complete_pending_destructions()
    except Exception as exc:  # noqa: BLE001 -- the start goes on; the pending key stays logged
        logger.error(  # noqa: TRY400 -- the report, without the connection details a trace carries
            "finishing pending master-key destructions at start failed (%s); the next health "
            "pass tries again",
            type(exc).__name__,
        )


def _now() -> datetime:
    return datetime.now(UTC)


def build_engine_and_resolver(
    conninfo: SecretStr,
    *,
    admission_conninfo: str | None,
    tenancy: TenancyReads | None = None,
    document_only: bool = False,
) -> tuple[AsyncEngine, PostgresContextResolver, TenancyReads]:
    """This process's engine under its own login, and M01's admission over it.

    Shared by the public gateway and the internal listener, so one process holds one pool and one
    admission cache whichever doors it opens. ``tenancy`` replaces the real M2 built here, which
    is the seam the tests use; without it, admission reads the real ``get_tenant_state``.

    **The cache's polls run under their own login** (oaf-api#460): M1's and M2's outbox readers
    cross every tenant, so the API login no longer executes them, and ``oaf_admission``
    (``OAF_ADMISSION_PASSWORD_FILE``) does. Its small pool is used for those two reads and nothing
    else, and the resolver disposes it. Without the setting this raises ``DatabaseSettingError``
    naming it, so the process does not start: a cache nothing invalidates would admit a revoked
    credential for its whole expiry.

    ``document_only`` builds the cache with no events login and no poller, for an app that is
    generated from and never served: the public document's export (``public_surfaces``), which runs
    with no database. Such an app refuses to start serving (``create_app``'s lifespan).
    """
    if document_only:
        engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
        reads = tenancy or build_tenancy(engine)
        resolver = PostgresContextResolver(
            engine, reads, tenancy_events=TenancyOutbox(engine), events_engine=None
        )
        return engine, resolver, reads
    if admission_conninfo is None:
        # Fail closed (oaf-api#460): an unpolled cache keeps admitting a revoked or suspended
        # credential for its whole expiry, past the revocation freshness bound, while the process
        # looks healthy. Raised before any engine is built, so nothing is left to dispose.
        raise DatabaseSettingError(
            f"no admission cache login configured: set {ADMISSION_ENV} (the password file "
            "bootstrap wrote for oaf_admission); without it this process cannot learn of a "
            "revocation or suspension made by another process"
        )
    engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
    reads = tenancy or build_tenancy(engine)
    events = login_engine(admission_conninfo, pool_pre_ping=True, pool_size=1, max_overflow=1)
    # M2's outbox reader is built here rather than inside the resolver: a module may not import
    # another's code, so the process is what joins the cache to the events (oaf-api#145).
    resolver = PostgresContextResolver(
        engine,
        reads,
        tenancy_events=TenancyOutbox(events),
        events_engine=events,
        owns_events_engine=True,
    )
    # A suspension is useless if the admission that precedes it is still cached. M1 holds an
    # admission for DEFAULT_TTL seconds, so without this a suspended tenant's live bearer keeps
    # being admitted for a few seconds after the route that suspended it returned 200 -- and the
    # refusal the caller then gets comes from a later check, with a different code. The real M2
    # knows the instant it changes a tenant, so it says so.
    #
    # Only this process's cache, and immediately. Another API process learns from M2's outbox
    # through the polls ``cache_refresh`` drives (oaf-api#145); this is not a substitute for that
    # and does not pretend to be.
    if isinstance(reads, PostgresTenancy):
        reads.notify_changes_to(resolver.invalidate_tenant)
    return engine, resolver, reads


def build_gateway(
    settings: Settings,
    conninfo: SecretStr,
    *,
    tenancy: TenancyReads | None = None,
    document_only: bool = False,
) -> tuple[ApiGateway, AsyncEngine, PostgresContextResolver, TenancyReads]:
    """The production gateway: M01's resolver and rate limits in Postgres under this process's
    own login. ``tenancy`` replaces the real M2 this builds, which is the seam the tests use.

    The resolver is returned as well as installed, because its admission cache is invalidated by
    polls this process has to drive itself (oaf-api#145); see ``cache_refresh``. The M2 it reads is
    returned so the process mounts M2's routes on that same object (oaf-api#123)."""
    engine, resolver, reads = build_engine_and_resolver(
        conninfo,
        admission_conninfo=None if document_only else settings.admission_conninfo(),
        tenancy=tenancy,
        document_only=document_only,
    )
    gateway = ApiGateway(
        identity=M01GatewayIdentity(
            resolver, PostgresCredentials(engine), PostgresOperatorCheck(engine)
        ),
        setup=PostgresSetup(engine, _deployment(settings)),
        rate_limiter=PostgresRateLimiter(
            engine,
            per_api_key=settings.rate_limit_per_api_key,
            per_tenant=settings.rate_limit_per_tenant,
        ),
        address_limiter=AddressRateLimiter(_now, per_address=settings.rate_limit_per_address),
        hook_limiter=AddressRateLimiter(_now, per_address=settings.rate_limit_per_hook_address),
        clock=_now,
        release=settings.version,
        versions=FileApiVersions(versions_text(), "openapi/versions.json"),
        health_check=_database_ping(engine),
        service_token=_read_service_token(settings.service_token_file),
        trusted_proxies=trusted_proxy_networks(settings),
    )
    return gateway, engine, resolver, reads


class _VaultUnavailable:
    """M3's provider-key door for a process with no vault configured.

    ``build_vault`` answers ``VaultNotConfigured`` for the operator routes on the same condition;
    this is the same answer for M4's four calls into M3. It exists because the public document is
    generated from ``create_app`` with no master-key volume, and M4's fourteen operations have to
    be in that document whether or not the installation running it has a vault. A route that
    reaches M3 then answers 503 ``vault.unavailable``, which is true, instead of 404, which would
    say the API does not have the operation.
    """

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        raise vault_error("vault.unavailable")

    async def create_provider_key_secret(
        self, ctx: TenantContext, provider_id: str, value: SecretValue
    ) -> SecretMeta:
        raise vault_error("vault.unavailable")

    async def replace_provider_key_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        raise vault_error("vault.unavailable")

    async def delete_provider_key_secret(self, ctx: TenantContext, secret_id: str) -> None:
        raise vault_error("vault.unavailable")

    async def create_chat_adapter_secret(
        self, ctx: TenantContext, adapter: Literal["mattermost"], value: SecretValue
    ) -> SecretMeta:
        raise vault_error("vault.unavailable")

    async def replace_chat_adapter_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        raise vault_error("vault.unavailable")

    async def delete_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> None:
        raise vault_error("vault.unavailable")


class _SecretsUnavailable:
    """M3's ``Secrets`` for a process with no vault configured: the calls M5 makes.

    The same answer ``_VaultUnavailable`` gives M4, for the same reason: M5's connection routes are
    in the public document whether or not the installation running it has a vault, so a route that
    reaches M3 answers 503 ``vault.unavailable`` rather than 404.
    """

    async def create_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None = None,
        purpose: Literal["general", "webhook_signing"] = "general",
        bound_ref: str | None = None,
    ) -> SecretMeta:
        raise vault_error("vault.unavailable")

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None:
        raise vault_error("vault.unavailable")

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        raise vault_error("vault.unavailable")

    async def replace_secret_value(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        raise vault_error("vault.unavailable")

    @staticmethod
    def joined(conn: AsyncConnection) -> AbstractAsyncContextManager[None]:
        return nullcontext()


class _RootUnavailable:
    """M3's ``Signing`` for a process with no vault configured: the trust policy's own root and
    every signature answer 503 ``vault.unavailable`` (oaf-api#41), as M5's connection routes do."""

    async def installation_root_public_key(self) -> tuple[str, bytes]:
        raise vault_error("vault.unavailable")

    async def sign(
        self,
        ctx: TenantContext,
        scope: Literal["publisher", "installation_root"],
        key_id: str,
        digest: bytes,
    ) -> bytes:
        raise vault_error("vault.unavailable")


class _NoRunPins:
    """The API process serves no installation object to a run (``oaf-runner`` fetches its mounts
    through the internal listener), so the extension install's M18 writer is given no pin source:
    a read through it is refused."""

    async def pinned_digests(self, ctx: TenantContext, run_id: str) -> frozenset[str]:
        return frozenset()


class _MintUnavailable:
    """``mintRunCredential``'s vault for a process with no vault configured (``_SecretsUnavailable``
    gives M5 the same answer for the same reason)."""

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential:
        raise vault_error("vault.unavailable")


class _NoEgress:
    """``EgressFetch`` for a process with no service token: every fetch is unavailable.

    Not a refusal and not a pass. Without the token this process cannot authenticate to
    ``oaf-runner``'s internal listener at all, so a key test has not been refused by the egress
    rules -- it could not be attempted. 503 says that; ``provider.unreachable`` would blame the
    tenant's address for a missing installation setting.
    """

    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        raise ApiError("platform.unavailable", status=503)


@dataclass(frozen=True)
class ProviderParts:
    """What ``build_providers`` builds: M4's service, the egress proxy M5's connection test shares
    with it, and the internal client to close."""

    providers: PostgresProviders
    egress: EgressFetch
    # ``Any`` because the client is built from a Protocol, which is abstract to the type checker
    # (the same reason ``oaf-auth`` types its two clients that way), and because ``aclose`` is the
    # kernel client's own method rather than part of the contract.
    client: Any | None


def build_providers(
    settings: Settings,
    engine: AsyncEngine,
    vault: PostgresVault | None,
    audit: PostgresAuditLog,
    authorizer: PostgresAuthorizer,
) -> ProviderParts:
    """M4's service: its own schema, M3's door for this module, M13's audit and M1's authorize.

    The egress proxy is ``oaf-runner``'s internal listener (ADR 0020 point 3, caller ``api``),
    reached with this process's own service token; without one, :class:`_NoEgress`. M4 never
    opens a socket to a tenant-supplied address itself (R18), so this client is the only way out.

    ``vault.for_module("M4")`` is M3's provider-key door, and the only way a key is stored,
    replaced, deleted or read (contract M03 section 2). ``vault`` ``None`` -- no master-key volume
    configured -- gives :class:`_VaultUnavailable`, so the routes exist and answer 503.
    """
    token = _read_service_token(settings.service_token_file)
    # The Protocol is the declaration the client is built from; ``Any`` because a Protocol class
    # is abstract to the type checker.
    m10_contract: Any = RunnerInternalV1
    client = (
        None
        if token is None
        else internal_client(m10_contract, settings.runner_internal_url, token)
    )
    if client is None:
        # Said out loud, as ``oaf-auth`` does for the same setting: without it the provider key
        # tests answer 503, and an operator reading "the provider could not be reached" would
        # otherwise look at the provider's address rather than at this installation's token.
        logger.error(
            "no service token: M4's key tests cannot reach the egress proxy and answer "
            "platform.unavailable (set OAF_SERVICE_TOKEN_FILE)"
        )
    egress = _NoEgress() if client is None else RunnerEgress(client)
    door: ModuleVault = _VaultUnavailable() if vault is None else vault.for_module("M4")
    return ProviderParts(
        providers=PostgresProviders(
            engine,
            door,
            audit,
            authorizer,
            KeyTests(ProxiedKeyTest(egress)),
        ),
        egress=egress,
        client=client,
    )


class ProviderModels:
    """M6's ``ModelLookup`` over M4's service (contract M06 *Depends on*).

    The adapter lives here, in the file that wires the modules together, and not under either
    module: the database-access lint infers a file's own schema from its path, so a file under one
    module's directory may not name the other's package at all. That is the rule, and this is the
    place it leaves for a call from one module to another.

    Two reads, because publish asks two different questions. ``get_model`` decides whether the
    model exists in this tenant's catalogue at all -- M4 answers ``model.not_found`` when it does
    not -- and ``get_provider_protocol`` says which wire protocol its provider speaks, which is
    what M7 checks the engine against (``engine.provider_unsupported``). Neither reaches into M4's
    tables; both are its contract's own operations.
    """

    def __init__(self, providers: PostgresProviders) -> None:
        self._providers = providers

    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> ModelInfo:
        return await self._providers.get_model(ctx, provider_id, model_name)

    async def get_provider_protocol(self, ctx: TenantContext, provider_id: str) -> ProviderProtocol:
        return (await self._providers.get_provider(ctx, provider_id)).protocol

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        """A new agent's model and the tenant's fallback order (oaf-api#47)."""
        return await self._providers.get_defaults(ctx)

    async def list_provider_names(self, ctx: TenantContext) -> list[tuple[str, str]]:
        """The tenant's providers, ``(id, name)``, for a refused draft ``model``
        (OpenAgenticFramework#573): M4's in-process ``provider_names``, **not** ``listProviders``.
        That public read asks M1 for ``provider.read``, which the assistant's
        ``run (on-behalf-of)`` serving ``updateAgentDraft`` is never granted, so the caller this
        exists for would always get an empty list. The write has already passed ``agent.edit``."""
        return await self._providers.provider_names(ctx, MODEL_REFUSAL_PROVIDERS)


def _document_router() -> APIRouter:
    """``getOpenApiDocument`` and ``getApiDocs`` (M12 section 3): the checked-in document, and the
    interactive docs over it (the docs page is not in the document itself)."""
    router = APIRouter()

    @router.get("/openapi.json", operation_id="getOpenApiDocument")
    async def get_openapi_document() -> Response:
        return Response(checked_in_text("v1"), media_type="application/json")

    @router.get("/docs", operation_id="getApiDocs", include_in_schema=False)
    async def get_api_docs() -> HTMLResponse:
        return get_swagger_ui_html(openapi_url="/v1/openapi.json", title="OpenAgenticFramework API")

    return router


def create_app(
    settings: Settings | None = None,
    *,
    gateway: ApiGateway | None = None,
    forwards: bool = True,
    tenancy: TenancyReads | None = None,
    document_only: bool = False,
) -> FastAPI:
    """The API process. ``gateway`` replaces the production one (tests build it over fakes);
    ``forwards`` off leaves out the routes served by ``oaf-auth`` and ``oaf-runner``; ``tenancy``
    is the seam for M2's reads (oaf-api#123), refused with 503 until it is given.

    ``document_only`` builds the app for its routes alone, to generate the public document from
    (``openapi_document.public_surfaces``): no admission cache login is required and none is
    polled (oaf-api#460), and its lifespan refuses to start, so such an app can never serve. A
    serving process is built without it and refuses to start without
    ``OAF_ADMISSION_PASSWORD_FILE`` or ``OAF_PLATFORM_ROOT_FINGERPRINT``."""
    # First, before anything here can log: every record this process makes is masked against the
    # values the vault remembers, whichever handler writes it, uvicorn's included (oaf-api#205).
    install_masking_on_process(masking.MASK)
    settings = settings or Settings()
    # Fails fast, naming the setting, when the platform root is not configured (oaf-api#466): its
    # fingerprint ships in the signed release and is pinned by default (M05 R15), so a process
    # serving without it has a trust policy that silently differs from the release's. A
    # document-only build never serves (its lifespan refuses), so it is exempt, as for the
    # admission login (oaf-api#460).
    if not document_only and settings.platform_root_fingerprint is None:
        raise PlatformRootSettingError(
            f"no platform root configured: set {PLATFORM_ROOT_ENV} (the release's "
            "platform_root_fingerprint, in release.yaml); without it the built-in package and the "
            "platform publisher are trusted by no root"
        )
    # Fails fast, naming the setting, when no database login is configured (oaf-api#102): a
    # misconfigured process never starts serving.
    database_conninfo = SecretStr(settings.database_conninfo())  # holds the password
    database_role = settings.database_role()
    engine: AsyncEngine | None = None
    reads: TenancyReads | None = tenancy
    # None when the caller supplied its own gateway: a fake identity holds no admission cache.
    admissions: PostgresContextResolver | None = None
    if gateway is None:
        gateway, engine, admissions, reads = build_gateway(
            settings, database_conninfo, tenancy=tenancy, document_only=document_only
        )
    if admissions is None and isinstance(gateway.identity, M01GatewayIdentity):
        # A caller-supplied gateway may still own a real cache. Deriving it here rather than
        # trusting the caller to say so: a process serving from an unpolled cache looks entirely
        # healthy, which is the same reason build_internal_app takes its resolver without a default.
        admissions = gateway.identity.resolver
    built = gateway
    vault: _OperatorAndSetupVault = VaultNotConfigured()
    rotations: OperatorRotations = VaultNotConfigured()
    vault_parts: VaultParts | None = None
    tenant_keys: PostgresVault | None = None
    key_jobs: Callable[[], Awaitable[None]] | None = None
    key_schedule: Callable[[asyncio.Event], Coroutine[Any, Any, None]] | None = None
    if engine is not None and reads is not None:
        # ``reads`` rather than ``tenancy``: this is the M2 the process built, and there is one per
        # process (oaf-api#123). ``engine`` and ``reads`` are assigned together above, so the
        # second half of this condition is narrowing for the type checker rather than a new case.
        vault_parts = build_vault(settings, engine, reads)
        vault = vault_parts.operator
        rotations = vault_parts.rotations
        tenant_keys = vault_parts.tenant_keys
        key_jobs = vault_parts.key_jobs
        key_schedule = scheduled_vault_jobs(vault_parts)
        # M2's self-deletion, restore and buyer creation drive their tenant keys through this
        # vault (oaf-api#209). Only an M2 this process built gets it: a caller that injected its
        # own ``tenancy`` brought its own vault, or none, and this one is not attached behind it.
        if tenant_keys is not None and tenancy is None and isinstance(reads, PostgresTenancy):
            reads.use_vault(tenant_keys)

    # Clients this process opens after ``lifespan`` is defined and has to close on shutdown:
    # M4's internal client for the egress proxy is built further down, where the authorizer and
    # the audit log it needs exist. A list rather than a second lifespan, so there is one place
    # that shuts this process down.
    closers: list[Callable[[], Awaitable[None]]] = []
    # Schedules wired further down, started and stopped by ``lifespan`` beside the key worker's.
    background: list[Callable[[asyncio.Event], Coroutine[Any, Any, None]]] = []

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if document_only:
            # Built without the admission cache's login (oaf-api#460): never served.
            raise RuntimeError(
                "this app was built for the public document only and cannot serve; build it "
                f"without document_only, with {ADMISSION_ENV} set"
            )
        # A failure here stops the server before it serves anything.
        await run_in_threadpool(check_database_login, database_conninfo, database_role)
        # OpenTelemetry export, when the operator turned it on (contract M13, oaf-api#36): read
        # once at start with no credential; off by default and off if the row cannot be read.
        if engine is not None:
            await start_telemetry("oaf-api", engine, service_version=settings.version)
        if tenant_keys is not None:
            await _start_vault(tenant_keys)
            await _complete_pending_destructions(vault)
        # M3's sign-up key worker every 60 s and the master-key rotation check every 24 h
        # (oaf-api#24, ``vault_schedules``), with nobody at the keyboard. The first run of each is
        # now, so a rotation pass a stopped process left unfinished resumes at this start.
        # Stopped before anything they use is disposed.
        stop = asyncio.Event()
        scheduled: asyncio.Task[None] | None = None
        if key_schedule is not None:
            scheduled = asyncio.create_task(key_schedule(stop))
        others = [asyncio.create_task(run(stop)) for run in background]
        try:
            # The polls that invalidate this process's admission cache (oaf-api#145). Started here
            # rather than in a worker or the sweeper of #24 because the cache is per process. The
            # first walk to the head is not awaited, so requests are served while it runs; see
            # PostgresContextResolver.catch_up. The cursors are commit-safe (oaf-api#185): an
            # event committed out of allocation order is deferred, not skipped.
            async with cache_refresh(admissions):
                yield
        finally:
            stop.set()
            if scheduled is not None:
                await _stop_schedule(scheduled)
            for task in others:
                await _stop_schedule(task)
            for close in closers:
                await close()
            await built.aclose()
            if vault_parts is not None:
                await vault_parts.dispose()
            if engine is not None:
                await engine.dispose()

    # The public document is the checked-in one (M12 section 3), served by the routes below, not
    # FastAPI's own /openapi.json and /docs.
    app = FastAPI(
        title="OpenAgenticFramework API",
        version=settings.version,
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.database_conninfo = database_conninfo
    app.state.database_role = database_role
    app.state.gateway = gateway

    # The error shape, request id, context, CORS, auth-origin check, rate limits and version
    # headers for every route below (M12 section 2a).
    gateway.install(app)
    gateway.mount("m12_outside_doors", _document_router())
    # M3's operator vault routes (oaf-api#118): status, the sealed backup and its confirmation.
    # Gated by M01's real check through ``gateway.identity``: the installation operator with a
    # second factor inside the step-up window, and nobody else.
    gateway.mount("m03_vault", operator_vault_router(vault, gateway.identity, rotations))
    # ``mintRunCredential`` (oaf-api#40): a run's short-lived token, over this process's one
    # vault. In the public document whether or not a vault is configured; without one it answers
    # 503 ``vault.unavailable``, as M4's and M5's routes that reach M3 do.
    gateway.mount(
        "m03_vault",
        run_credentials_router(_MintUnavailable() if tenant_keys is None else tenant_keys),
    )
    if forwards:
        gateway.forward("/v1/auth/", settings.auth_url, operations=auth_operations_router())
        # The signed-in user's two-factor enrolment is oaf-auth's too (oaf-api#228): the table is
        # granted to oaf_auth alone, and so is the password column changePassword writes. Exact
        # paths, never a prefix: /v1/me/* stays the API's.
        for path in (
            "/v1/me/two-factor",
            "/v1/me/two-factor/confirmation",
            "/v1/me/two-factor/enrollment",
            "/v1/me/password",
        ):
            gateway.forward(path, settings.auth_url, operations=two_factor_operations_router())
        gateway.forward(
            "/v1/operator/egress-allowlist", settings.runner_url, before=gateway.operator_forward()
        )
        # The public run, pending-action and run-settings paths, and the operator run caps, go to
        # oaf-orchestrator (M09 section 3, ruling R11). The declaration is every phase 2 row, so
        # the auth-origin check names those and the document lists those; a path under /v1/runs/
        # that nothing declares is still forwarded, and oaf-orchestrator answers it.
        # oaf-orchestrator admits the gateway's service identity alone (its ``gateway_call``),
        # with the caller's credential forwarded; the run caps only after the operator check.
        befores = {
            "signed_in": gateway.signed_in_forward(),
            "operator": gateway.operator_forward(),
        }
        orchestrator_operations = orchestrator_operations_router()
        # An assistant's connection form is approved only when the connection exists
        # (OpenAgenticFramework#667): M05 and M15 are read when a request comes, being built below.
        form_check = ConnectionFormCheck(
            befores["signed_in"],
            gateway.read_upstream,
            settings.orchestrator_url,
            assistant=lambda: getattr(app.state, "assistant", None),
            connections=lambda: getattr(app.state, "connections", None),
        )
        for orchestrator_path, check, methods in ORCHESTRATOR_FORWARDS:
            gateway.forward(
                orchestrator_path,
                settings.orchestrator_url,
                operations=orchestrator_operations,
                before=form_check
                if orchestrator_path.startswith("/v1/pending-actions")
                else befores[check],
                methods=methods,
            )
        # The trigger administration and the webhook ingress go to oaf-triggers (M11 section 3,
        # P2-G5): the first for any signed-in caller, as the run paths go to oaf-orchestrator; the
        # second with no credential at all, limited per client address at 1,200 a minute (P2-G6)
        # and passed through with its body and signature headers unchanged.
        triggers_operations = triggers_operations_router()
        for triggers_path in TRIGGER_FORWARDS:
            gateway.forward(
                triggers_path,
                settings.triggers_url,
                operations=triggers_operations,
                before=befores["signed_in"],
            )
        gateway.forward_webhooks(
            HOOKS_PREFIX, settings.triggers_url, operations=triggers_operations
        )
        # The installation's inbound mail domain (M11 section 3, oaf-api#544): oaf-triggers serves
        # it, for the operator with a recent second factor, checked here as the egress allowlist is.
        gateway.forward(
            INBOUND_EMAIL_PATH,
            settings.triggers_url,
            operations=triggers_operations,
            before=befores["operator"],
            methods=INBOUND_EMAIL_METHODS,
        )
    # M2's routes (oaf-api#123). Mounted from the same object M1's admission reads, so a
    # suspension a route performs is the state the next admission sees.
    #
    # ``reads`` is typed as the two reads M1 needs, because that is the narrowest thing a caller
    # may inject; the routes need the whole service. A caller that injects less gets an attribute
    # error from the route that wanted more, which is loud.
    #
    # ``reads`` is None only when a caller passed its own ``gateway`` and no ``tenancy`` -- the
    # shape tests/m12 uses to build a gateway over fakes, where no engine exists and there is
    # nothing to serve these routes with. Such an app answers 404 on /v1/tenant, and that is the
    # honest answer for a process that was handed no tenancy: the alternative is routes backed by
    # nothing. A production app never reaches it, because create_app builds the service itself.
    if reads is not None:
        service = cast(PostgresTenancy, reads)
        install_tenancy(
            gateway, service, _tenancy_authorizer(engine, service), PostgresOperatorCheck(engine)
        )
    # M1's member, invitation, role, team, sharing and auth-policy routes (oaf-api#181). On this
    # process and not on ``oaf-auth``: M01 section 3 marks only the *Authentication* table as served
    # by ``oaf-auth``, the gateway forwards only ``/v1/auth/`` there, and these handlers write under
    # this process's login. Mounted through the gateway like M2's, over the same M2 object.
    #
    # Only when this process built its own engine: ``Identity`` reads and writes through it, and a
    # caller-supplied gateway hands over none. Such an app answers 404 on these paths, which is the
    # honest answer for a process that has nothing to serve them with.
    #
    # The signed-in user's own routes (oaf-api#131) beside them, on the same condition and the same
    # audit log: getCurrentUser, updateCurrentUser and listMyMemberships, whose memberships read is
    # M2's A141 through the same M2 object.
    if engine is not None and reads is not None:
        parts = build_identity(engine, reads, gateway.setup, tenant_keys)
        # M13's delivery pass (oaf-api#349): only with a vault, which holds the credential and
        # opens each message's sealed link.
        if tenant_keys is not None:
            background.append(scheduled_email_delivery(parts["email"], engine))
        install_identity(app, gateway, identity=parts["identity"], authorizer=parts["authorizer"])
        install_me(
            app,
            gateway,
            me=Me(engine, parts["audit"], cast(PostgresTenancy, reads), key_jobs=key_jobs),
        )
        # M1's API-key and operator routes (oaf-api#16), on the same conditions and the same
        # ``Identity`` as the member routes. Wired here rather than merely exposed: oaf-api#197
        # makes a route installer that no process calls a **failure**, because an uncalled
        # installer reads as a route that works -- the handlers exist, their tests pass against a
        # hand-built app, and the production process answers 404.
        install_api_key_routes(app, gateway, identity=parts["identity"])
        # ``tenant_keys`` is this process's one ``PostgresVault``, narrowed by the route module to
        # the single ``store_installation_secret`` call ``configureSignInProvider`` makes
        # (oaf-api#226). ``None`` when no master-key volume or no vault service login is
        # configured, which is ``build_vault``'s own condition: that operation then answers 503
        # ``vault.unavailable`` and the other four are unaffected, none of them touching a secret.
        # The audit log is M13's, for that operation's installation audit entry.
        install_operator_routes(
            app,
            gateway,
            operator=Operator(
                engine, PostgresOperatorCheck(engine), tenant_keys, audit=parts["audit"]
            ),
        )
        # The operator's directory: every workspace and every user, read only, each module's
        # definer behind the same operator check as the routes above.
        install_operator_directory(
            app,
            gateway,
            directory=OperatorDirectory(
                PostgresOperatorCheck(engine),
                PostgresUserDirectory(engine),
                PostgresWorkspaceDirectory(engine),
            ),
        )
        # M4's provider, model, defaults and spend-limit routes (oaf-api#17), on the same
        # condition and over the same authorizer and audit log: the service reads and writes
        # through this process's engine, and a caller-supplied gateway hands over none.
        m04 = build_providers(settings, engine, tenant_keys, parts["audit"], parts["authorizer"])
        install_providers(gateway, m04.providers, parts["authorizer"])
        # M5's connection and tool routes (slice 2's S12, oaf-api#307), over the same authorizer
        # and audit log. A connection's token goes to this process's one vault through M3's
        # public ``create_secret``; with no vault configured those two routes answer 503 and the
        # reads are unaffected.
        # The connection test (oaf-api#42) reads the secret through M3's door for M5 and fetches
        # through the egress proxy M4's key tests use (R18).
        connections = PostgresConnections(
            engine,
            _SecretsUnavailable() if tenant_keys is None else tenant_keys,
            parts["audit"],
            parts["authorizer"],
            secret_use=_SecretsUnavailable()
            if tenant_keys is None
            else tenant_keys.for_module("M5"),
            egress=m04.egress,
            # M1's run scopes: a run meeting a restricted connection (OpenAgenticFramework#671).
            scopes=PostgresCredentials(engine),
        )
        app.state.connections = connections
        # OAuth connections and their refresh (oaf-api#43). A job credential's secret reach is
        # M1's decision, and the callback's single-use credential is spent at the token store.
        # The two token requests go through oaf-runner's egress proxy on the same internal client
        # M4's key tests use: the code exchange as ``oauth_exchange`` with no credential, the
        # refresh as ``proxy_fetch`` route kind ``oauth`` under the job (oaf-kernel#186, #188).
        # With no service token there is no client and each answers 503.
        if tenant_keys is not None:
            tenant_keys.use_job_secrets(parts["authorizer"], spend_if_single_use)
        oauth = OAuthService(
            engine,
            connections,
            _SecretsUnavailable() if tenant_keys is None else tenant_keys,
            _SecretsUnavailable() if tenant_keys is None else tenant_keys.for_module("M5"),
            parts["audit"],
            parts["authorizer"],
            tokens=RunnerTokenEndpoint(m04.client),
            origins=gateway.setup,
            spend=spend_bound_job,
        )
        connections.use_oauth(oauth)
        connections.use_oauth_setup(oauth)
        app.state.oauth = oauth
        install_oauth_routes(gateway, oauth)
        # The refresh loop every 60 s, beside the vault whose master key it needs.
        if tenant_keys is not None:
            background.append(scheduled_oauth_refresh(OAuthRefreshWorker(engine, connections)))
        # The registry (oaf-api#41): the shipped built-ins and every installation package's
        # tool versions, read from ``m05_tools``.
        catalogue = PostgresToolCatalogue(engine)
        install_tools(gateway, connections, catalogue)
        # Outside MCP servers (oaf-api#44): ``tools/list`` through the same egress proxy (R18),
        # a named connection's secret through M3's door for M5 (reason ``mcp_import``, R29).
        install_mcp_routes(
            gateway,
            McpServers(
                engine,
                parts["audit"],
                parts["authorizer"],
                secret_use=_SecretsUnavailable()
                if tenant_keys is None
                else tenant_keys.for_module("M5"),
                egress=m04.egress,
            ),
        )
        # The trust policy (R15, oaf-api#41) over this process's one vault, which holds the
        # installation root. With no vault configured, signing and the own root answer 503.
        trust = PostgresTrustPolicy(
            engine,
            _RootUnavailable() if tenant_keys is None else tenant_keys,
            parts["audit"],
            platform_root=settings.platform_root_fingerprint,
        )
        install_trust_routes(gateway, trust, PostgresOperatorCheck(engine))
        # M6's agent routes (the thin slice's S3, oaf-api#291), over the same authorizer and audit
        # log. The engine descriptors are read once here rather than per publish: they are part of
        # the release and cannot change under a running process. Publish pins tools from M5's
        # built-in catalogue and checks the ``git`` setting's connection with M5 (slice 2, S10-6).
        models = ProviderModels(m04.providers)
        engines = FileEngines(load_descriptors(settings.engines_descriptor))
        triggers_client = _triggers_client(settings)
        if triggers_client is not None:
            closers.append(triggers_client.aclose)
        agents = PostgresAgents(
            engine,
            parts["audit"],
            parts["authorizer"],
            models,
            engines,
            tools=catalogue,
            connections=connections,
            # Publish holds M4's defaults row lock in its own write transaction (oaf-api#47).
            pins=m04.providers,
            # A test run's own run credential reads only its own snapshot (oaf-api#47).
            # An allowed host never names one of the installation's own services.
            platform_names=platform_service_names(settings),
            scopes=PostgresCredentials(engine),
            # Publish, stop and delete reach the agent's triggers, after their commit
            # (oaf-triggers#30).
            triggers=triggers_client,
            # A declared input, once every reader is on the kernel that has it (#593).
            input_schemas=settings.agent_input_schema,
            # The current release generation at publish and at a test snapshot (#34).
            generations=PostgresReleaseGenerations(engine),
        )
        app.state.agents = agents
        # First of all closers: a repair in flight uses the triggers client and the engine.
        closers.insert(0, agents.pending_moves.aclose)
        # M4's ``deleteProvider`` counts the published agent versions that use a provider through
        # M6 (phase 3, oaf-api#48). Bound here because M6 is built over M4; until bound, the
        # delete refuses rather than skipping the check.
        m04.providers.use_agents(agents)
        # M6's memory routes (oaf-api#50), over the same authorizer: it decides ``agent.read``
        # and ``note.delete`` on the agent named and answers who the caller is as a thread owner.
        # ``migrateAgentGeneration`` (OpenAgenticFramework#35): a published version moved to a
        # newer release generation by a person; its tests run through M9, bound below.
        agent_migrations = AgentMigrations(agents, PostgresReleaseGenerations(engine))
        install_agents(
            gateway, agents, PostgresMemory(engine, parts["authorizer"]), agent_migrations
        )
        # M6's agent tests (oaf-api#51): test runs through M9, bound below once oaf-orchestrator's
        # internal client exists; until then the routes that start or read a run answer 503.
        agent_tests = PostgresAgentTests(engine, agents)
        app.state.agent_tests = agent_tests
        install_agent_tests(gateway, agent_tests)
        # M18's files and links (oaf-api#29, part): over the same authorizer and audit log, this
        # process's one vault for the file keys, M1's resolver for a redeemed link's credential,
        # and oaf-orchestrator's get_run for who may see a run's files.
        files, runs_client = build_files(
            settings,
            engine,
            tenant_keys,
            parts["authorizer"],
            parts["audit"],
            gateway.identity.resolver if isinstance(gateway.identity, M01GatewayIdentity) else None,
        )
        if runs_client is not None:
            closers.append(runs_client.aclose)
            agent_tests.use_runs(_OrchestratorTestRuns(runs_client))
            agent_migrations.use_runs(_OrchestratorTestRuns(runs_client))
        # M6's avatar (oaf-api#487): the file is read through M18 under the caller's own
        # credential, the same check a knowledge file source gets. Bound here because M6 is built
        # before M18; until bound, a draft write naming an avatar refuses rather than storing a
        # file id nobody checked the caller could read.
        agents.use_files(files)
        # M8 (oaf-api#57, #58), over the same authorizer and audit log. Draft saves and publish
        # parse every expression with the kernel library: a broken one is a warning on a save
        # and a refusal at publish. Publish pins through M6, M5, M4 and the release's engines;
        # the assistant's approved action and stop's cancel go to oaf-orchestrator when the
        # service token is configured (without it both refuse, 503). Publish and stop reach the
        # workflow's triggers through M11 after their commit, on the same client M6 uses
        # (oaf-triggers#32, oaf-api#510): oaf-triggers reads the version's trigger nodes back from
        # M8's internal listener. Without a service token there is no client and no trigger call.
        orchestrator = None if runs_client is None else _OrchestratorActions(runs_client)
        # The meta assistant's publish and test run of an agent use up its approved action through
        # the same client (M06 section 3); without the service token they refuse (503).
        if orchestrator is not None:
            agents.use_approvals(orchestrator)
        workflows = PostgresWorkflows(
            engine,
            parts["audit"],
            parts["authorizer"],
            library=default_library(),
            agents=agents,
            tools=catalogue,
            connections=connections,
            models=models,
            engines=engines,
            approvals=orchestrator,
            runs=orchestrator,
            triggers=triggers_client,
            scopes=PostgresCredentials(engine),
            workflow_image_version=settings.workflow_image_version,
            generations=PostgresReleaseGenerations(engine),
        )
        # ``listTargetConnections`` reads its target through M6 and M8 (OpenAgenticFramework#671).
        # Release 2's writes add the edit, M1's (slice 1c).
        connections.use_targets(AgentWorkflowTargets(agents, workflows, parts["authorizer"]))
        app.state.workflows = workflows
        closers.insert(0, workflows.pending_moves.aclose)
        # M8's pinned samples and expression preview and check (oaf-api#59): a run's node items
        # from oaf-orchestrator under the caller's credential (without the service token, pinning
        # and previewing by run answer 503), a large sample stored through M18 as a file of the
        # workflow, the kernel library the drafts parse with, and M12's preview limiter.
        samples = WorkflowSamples(
            engine,
            parts["audit"],
            parts["authorizer"],
            runs=None
            if runs_client is None
            # An on-behalf-of run's step-item reads held to glue#370 here as well as in M9.
            else BoundStepItems(_OrchestratorRunData(runs_client), parts["authorizer"]),
            files=files,
        )
        previews = ExpressionPreviews(
            samples,
            library=workflows.library,
            limiter=PreviewRateLimiter(engine),
            # The assistant's expression reads are bound to ``run_workflows`` as ``getWorkflow``
            # is (OpenAgenticFramework#370); M15 resolves the set once it is bound below.
            run_workflows=workflows.workflows_of_run,
        )
        # ``migrateWorkflowGeneration`` (OpenAgenticFramework#35), with M06's: its tests run
        # through M9 under the caller's credential.
        workflow_migrations = WorkflowMigrations(
            workflows,
            PostgresReleaseGenerations(engine),
            runs=None if runs_client is None else _OrchestratorTestRuns(runs_client),
        )
        install_workflows(gateway, workflows, samples, previews, workflow_migrations)
        # The ready-made agents and workflows (oaf-api#92), created through M6 and M8.
        install_starters(gateway, Starters(agents, workflows, connections, models))
        # Moving agents and workflows between workspaces as one file (oaf-api#98), read and
        # created through M6 and M8 under the caller's own credential. The step-kind catalogue is
        # M8's own instance's, so the import and ``validate`` cannot disagree about what is
        # installed.
        install_transfer(
            gateway,
            Transfers(
                agents,
                workflows,
                connections,
                m04.providers,
                catalogue,
                parts["authorizer"],
                workflows.node_kinds,
            ),
        )
        # M8's tests (oaf-api#60): test runs through M9 under the caller's credential, over the
        # same client as M6's; without the service token the routes that start a run answer 503.
        workflow_tests = PostgresWorkflowTests(
            engine,
            workflows,
            runs=None if runs_client is None else _OrchestratorTestRuns(runs_client),
            samples=samples,
            triggers=triggers_client,
        )
        app.state.workflow_tests = workflow_tests
        install_workflow_tests(gateway, workflow_tests)
        app.state.files = files
        # M15 (oaf-api#52): status from M4, conversation runs through oaf-orchestrator's internal
        # listener under the user's session (C21), targets read through M6 and M9, and the run's
        # forward calls read back through M13 under its own credential (R19). The operation table
        # confines the assistant's run to M15's operations it names (R12). The workflow modes
        # (oaf-api#67) start only with ``assistant_workflow_modes`` on, which it is by default
        # (oaf-api#533).
        parts["authorizer"].registry.declare_operations(M15_OPERATIONS)
        assistant = PostgresAssistant(
            engine,
            parts["audit"],
            parts["authorizer"],
            AssistantProviders(m04.providers),
            _RunsUnavailableForAssistant()
            if runs_client is None
            else OrchestratorAssistantRuns(runs_client),
            AssistantTargets(
                agents,
                None if runs_client is None else _OrchestratorRuns(runs_client),
                workflows,
            ),
            workflow_modes=settings.assistant_workflow_modes,
            # M1's in-process undo contexts (R32); the registry is the process's one.
            undo_contexts=PostgresCredentials(engine),
            # M1's directory: whether the act-without-asking setting's changer is still admin+.
            roles=PostgresDirectory(engine),
        )
        app.state.assistant = assistant
        # The workflows ``getWorkflow`` reaches for the assistant's run are M15's to resolve
        # (``run_workflows``, oaf-api#525); M8 is built first, so it is bound here.
        workflows.use_run_workflows(assistant)
        install_assistant(gateway, assistant)
        gateway.mount("m18_files", files_router(files))
        # M6's knowledge (oaf-api#49, ADR 0005): the tenant's embedding model from M4's defaults,
        # and ingestion started as a system run through oaf-orchestrator's start_run under the
        # editor's credential. Without the service token no run can be started, and a source
        # change that needs a new set answers 503 rather than leaving a set nothing will build.
        ingestion_token = _read_service_token(settings.service_token_file)
        ingestion_contract: Any = OrchestratorInternalV1
        ingestion_client: Any = (
            None
            if ingestion_token is None
            else internal_client(
                ingestion_contract, settings.orchestrator_internal_url, ingestion_token
            )
        )
        if ingestion_client is not None:
            closers.append(ingestion_client.aclose)
        knowledge = PostgresKnowledge(
            engine,
            parts["audit"],
            parts["authorizer"],
            m04.providers,
            None if ingestion_client is None else OrchestratorIngestion(ingestion_client),
            # A file source is admitted only if the editor can read the file (M18).
            files=files,
        )
        files.use_knowledge(knowledge)
        install_knowledge(gateway, knowledge)
        # OpenAPI imports (oaf-api#66): an uploaded document read through M18 under the caller's
        # credential, a document named by URL through the egress proxy (R18), a named connection's
        # secret through M3's door for M5 (reason ``openapi_import``, R29).
        openapi_imports = OpenApiImports(
            engine,
            parts["audit"],
            parts["authorizer"],
            files=files,
            secret_use=_SecretsUnavailable()
            if tenant_keys is None
            else tenant_keys.for_module("M5"),
            egress=m04.egress,
        )
        install_openapi_import_routes(gateway, openapi_imports)
        # The API catalogue (OpenAgenticFramework#598, part B): shipped entries pinned by digest,
        # imported through the same snapshots as a document import. The assistant's import uses
        # up its approved action through oaf-orchestrator; without the client it refuses (503).
        install_api_catalogue_routes(
            gateway,
            PostgresApiCatalogue(
                engine,
                parts["audit"],
                parts["authorizer"],
                openapi_imports,
                approvals=orchestrator,
            ),
            openapi_imports,
        )
        # The extension install (oaf-api#41): the operator's uploaded files read through M18,
        # verified against the trust policy, stored as installation objects through M18's
        # operator path, registered through M5's definer. Runs no package code.
        install_package_routes(
            gateway,
            ExtensionPackages(
                engine,
                trust,
                parts["audit"],
                objects=PostgresInstallationObjects(
                    engine,
                    store=LocalDiskStore(settings.files_dir).installation(),
                    pins=_NoRunPins(),
                ),
                files=files,
                platform_version=settings.version,
            ),
            PostgresOperatorCheck(engine),
        )
        # M2's owner export (oaf-api#31): run history from oaf-orchestrator under the owner's own
        # credential, members from M1's directory, workflows from M8 (oaf-api#61) and agents from M6
        # (oaf-api#55), the archive stored through M18. Without the service token there is no run
        # history to read, and an export without it would be an incomplete archive presented as a
        # whole one, so exports stay unavailable (503).
        if runs_client is not None and isinstance(reads, PostgresTenancy):
            reads.use_exports(
                ExportSources(
                    runs=OrchestratorExportRuns(runs_client),
                    files=files,
                    directory=PostgresDirectory(engine),
                    workflows=workflows,
                    agents=agents,
                )
            )
        # The broker's provider key (ruling R22, oaf-api#290) and connection secret (S10-3,
        # oaf-api#308): M3 reads the run's scope from M1, the provider's secret handle from M4 and
        # the connection's from M5, each by contract. Bound here and not in
        # ``build_vault`` because M4's service is built over ``vault.for_module("M4")`` and so
        # cannot exist before the vault does -- the same knot ``use_authorizer`` is late for. One
        # call rather than three constructor arguments so a process that forgets it is a 503 on one
        # operation and not an ``AttributeError`` on the first broker request.
        if tenant_keys is not None:
            tenant_keys.use_run_credentials(
                identity=PostgresCredentials(engine),
                providers=m04.providers,
                connections=connections,
            )
        if m04.client is not None:
            closers.append(m04.client.aclose)
        # Step 6's runner check (oaf-api#33) and platform health's runner capacity (oaf-api#36):
        # ``oaf-runner``'s internal listener, the same base URL and service token as M4's egress
        # client, under its no-credential ``RunnerHealth`` declaration. Without a token the route
        # answers 503, said once here as M4 says it, and health reports no runner part.
        runner_token = _read_service_token(settings.service_token_file)
        runner_checks: RunnerChecks = NoRunnerCheck()
        runner_client: Any = None
        if runner_token is None:
            logger.error(
                "no service token: setup step 6 cannot reach the runner check and answers "
                "platform.unavailable (set OAF_SERVICE_TOKEN_FILE)"
            )
        else:
            m10_health: Any = RunnerHealthInternalV1
            runner_client = internal_client(m10_health, settings.runner_internal_url, runner_token)
            closers.append(runner_client.aclose)
            runner_checks = RunnerCheckOverM10(runner_client)
        # M13's audit, usage, email-delivery and platform-health routes (oaf-api#196), on the
        # same condition and over the same audit log, email queue and authorizer as M1's. Usage is
        # M4's ``query_usage`` on the service built just above; health is read from M3's vault
        # (the operator routes' object), M4's error rates and nothing invented for M1. The five
        # operator routes are authorised by M1's real check (oaf-api#16), the same one the gateway,
        # M2's service and M2's routes use -- oaf-api#196 wired them against the placeholder, whose
        # whole purpose was to be replaced there. M13's own routes check the credential kind
        # themselves, as M2's and M1's do, so a session that is not the operator gets
        # auth.operator_required, one without a recent second factor auth.step_up_required, and
        # every other kind auth.credential_kind_not_accepted.
        install_observability(
            app,
            gateway,
            audit=parts["audit"],
            email=parts["email"],
            health=ModuleHealth(
                PostgresOperatorCheck(engine),
                ProcessHealthSources(
                    vault,
                    m04.providers,
                    runner=runner_client,
                    orchestrator=runs_client,
                    purges=PurgeHealthReader(engine),
                ),
            ),
            providers=m04.providers,
            authorizer=parts["authorizer"],
            operator=PostgresOperatorCheck(engine),
            telemetry=PostgresTelemetry(engine, parts["audit"]),
            alert_rules=AlertRules(engine, parts["authorizer"], workflows),
        )
        # M13's notification channels and the Mattermost adapter (oaf-api#63): the token through
        # M3's ``ChatAdapterSecrets`` door for M13, every chat request through the egress proxy
        # M4's key tests use (R18). Without a vault the routes answer 503 on a token, and a
        # channel kind stays unavailable.
        install_notifications(
            app,
            gateway,
            Notifications(
                engine,
                parts["authorizer"],
                None if tenant_keys is None else tenant_keys.for_module("M13"),
                MattermostClient(m04.egress),
            ),
        )
        # M17's first-run and operator routes (oaf-api#18), over the same ``PostgresSetup`` the
        # gateway reads its origins from -- one per process, so an origin recorded by
        # ``createFirstAdmin`` is the one the next CORS check sees, with nothing cached between
        # them.
        #
        # **The first-run pair is real** (oaf-api#242). It writes rows through M1's A131 and A132,
        # wired below over this process's own engine, the same M2 the rest of the process reads
        # (so the first workspace and its owner membership are the real ones) and the same
        # ``PostgresSetup`` (so the ``ui_origin`` A131's transaction records is the one the next
        # CORS check sees). ``createFirstAdmin`` makes the master key and the first installation
        # key under the setup link before it writes the admin (ruling of 2026-11-05 on oaf-api#242),
        # because enrolment seals with the installation key; the first workspace's tenant key is
        # deferred as a sign-up's is and made by the key-worker pass the route runs right after the
        # admin commits (``run_key_jobs``; coordinator ruling on oaf-api#277). The eight operator
        # operations are authorised by
        # ``gateway.identity``, M01's real check since oaf-api#16: each answers its own path for the
        # installation operator with a recent second factor, ``auth.operator_required`` for any
        # other session, ``auth.two_factor_enrolment_required`` for an operator who has not
        # enrolled yet and ``auth.step_up_required`` for an enrolled one without a recent factor.
        feed: ReleaseFeed = NoReleaseFeed()
        if settings.release_feed_url:
            feed_client = cookieless_client()  # process-wide: no cookie jar (oaf-api#610)
            feed = HttpReleaseFeed(settings.release_feed_url, feed_client)
            closers.append(feed_client.aclose)
        gateway.mount(
            "m17_setup",
            setup_router(
                cast(PostgresSetup, gateway.setup),
                gateway.identity,
                PostgresSetupHooks(
                    engine, cast(PostgresTenancy, reads), cast(PostgresSetup, gateway.setup)
                ),
                vault,
                ProviderTestsOverPages(m04.providers),
                feed,
                parts["audit"],
                key_jobs,
                runner_checks,
                # Step 7 hands to the onboarding wizard (M15, phase 3; oaf-api#55).
                onboarding=assistant,
                # The version page asks the runner what runs (oaf-api#83); None without a token.
                running=runner_client,
            ),
        )
    app.include_router(health.router)
    return app


class _IdentityParts(TypedDict):
    identity: Identity
    authorizer: PostgresAuthorizer
    audit: PostgresAuditLog
    email: QueuedEmail


class _FileKeysUnavailable:
    """No vault configured: every operation that needs a file key answers 503."""

    async def create_file_key(self, ctx: TenantContext, file_id: str) -> Any:
        raise ApiError("file.storage_unavailable", status=503)

    async def unwrap_file_key(self, ctx: TenantContext, file_id: str) -> Any:
        raise ApiError("file.storage_unavailable", status=503)

    async def delete_file_key(self, ctx: TenantContext, file_id: str) -> None:
        raise ApiError("file.storage_unavailable", status=503)

    async def list_file_keys(self, ctx: TenantContext, created_before: Any, params: Any) -> Any:
        raise ApiError("file.storage_unavailable", status=503)


class _NoLinkResolver:
    async def resolve_value(self, value: SecretStr) -> TenantContext:
        raise ApiError("file.link_invalid", status=403)


class _NoSigningKey:
    """No vault configured: there is no installation key to seal the link-signing key under, so
    every link operation answers 503 ``file.storage_unavailable``."""

    async def signing_key(self) -> bytes | None:
        return None


class _OrchestratorRuns:
    """``M09.get_run`` over oaf-orchestrator's internal listener, under the caller's credential."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def get_run(self, ctx: TenantContext, run_id: str) -> RunView:
        with bind_credential(ctx):
            run = await self._client.get_run(GetRunRequest(run_id=run_id))
        parents = tuple(p for p in (run.parent_run_id,) if p)
        return RunView(
            id=run.id,
            started_by=run.started_by.id,
            parents=parents,
            parent_run_id=run.parent_run_id,
            awaited=run.awaited,
        )


class _OrchestratorRunData:
    """M8's reads of M9 for pinned samples and preview (contract M08 *Depends on*:
    ``M09.get_run``, ``M09.get_step_items``, and the tenant's item-reference threshold) over
    oaf-orchestrator's internal listener, under the caller's credential."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        with bind_credential(ctx):
            run: Run = await self._client.get_run(GetRunRequest(run_id=run_id))
        return run

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Item]:
        # The operation being served (oaf-kernel#241): ``CURRENT_OPERATION`` does not cross into
        # oaf-orchestrator, and M9 admits the assistant's run only while ``previewExpression`` is.
        request = GetStepItemsRequest(
            run_id=run_id,
            node_id=node_id,
            item_index=item_index,
            operation_id=CURRENT_OPERATION.get(),
        )
        with bind_credential(ctx):
            found = await self._client.get_step_items(request)
        return list(found.items)

    async def get_run_settings(self, ctx: TenantContext) -> RunSettings:
        with bind_credential(ctx):
            settings: RunSettings = await self._client.get_run_settings(GetRunSettingsRequest())
        return settings


class _OrchestratorActions:
    """M8's two calls into M9 (contract M08 *Depends on*) over oaf-orchestrator's internal
    listener, under the caller's credential: the assistant's approved action, used once inside
    publish's write transaction, and stop's ``cancel_runs_of``. M6 uses the first for the
    assistant's agent publish and test run (contract M06 section 3)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    # Both calls are **mutating** in M9's contract, and the internal client refuses a mutating
    # call with no key bound (``TypeError``), which the route answers as a 500. Without a key here
    # the assistant's approved test run and publish failed every time, at the one step that uses
    # the approval (OpenAgenticFramework#76): the box read the 500 as an unknown outcome and the run
    # waited on a person to decide it. The key is per request, so a retry of the same request is
    # the same call and a new request is M9's to decide -- never a stored "done" for an approval
    # that a later request is trying to use again.

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        with (
            bind_credential(ctx),
            idempotency_key(f"consume-approved:{action_id}:{ctx.request_id}"),
        ):
            await self._client.consume_approved_action(
                ConsumeApprovedActionRequest(
                    action_id=action_id, call=call, content_hash=content_hash
                )
            )

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction:
        """The action under the caller's credential: a run reads only its own run's (M6's check
        before the assistant's test run starts, OpenAgenticFramework#76). A read, so no key."""
        with bind_credential(ctx):
            found: PendingAction = await self._client.get_pending_action(
                GetPendingActionRequest(action_id=action_id)
            )
        return found

    async def get_operation(self, ctx: TenantContext, key: str) -> LedgerEntry:
        """A ledger entry of the caller's own run, for M6's and M8's write boundary
        (OpenAgenticFramework#597): M9 answers a run only its own entries. A read, so no key."""
        with bind_credential(ctx):
            found: LedgerEntry = await self._client.get_operation(GetOperationRequest(key=key))
        return found

    async def cancel_runs_of(
        self, ctx: TenantContext, kind: Literal["agent", "workflow"], id: str
    ) -> int:
        with bind_credential(ctx), idempotency_key(f"cancel-runs-of:{kind}:{id}:{ctx.request_id}"):
            done = await self._client.cancel_runs_of(CancelRunsOfRequest(kind=kind, id=id))
        return int(done.count)


class _OrchestratorTestRuns:
    """``M09.start_run`` and ``M09.get_run`` for M6's tests, over oaf-orchestrator's internal
    listener under the caller's credential (oaf-api#51)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Run:
        with bind_credential(ctx), idempotency_key(request.idempotency_key):
            started: Run = await self._client.start_run(request)
        return started

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        with bind_credential(ctx):
            run: Run = await self._client.get_run(GetRunRequest(run_id=run_id))
        return run


class _RunsUnavailable:
    async def get_run(self, ctx: TenantContext, run_id: str) -> RunView:
        raise ApiError("run.not_found", status=404)


class AssistantProviders:
    """M15's three questions of M4 (contract M15 *Depends on*): whether the tenant has a provider
    (``listProviders``, one row is enough), its defaults, and the default model's entry."""

    def __init__(self, providers: Any) -> None:
        self._providers = providers

    async def has_provider(self, ctx: TenantContext) -> bool:
        page = await self._providers.list_providers(ctx, PageParams(limit=1))
        return bool(page.items)

    async def get_defaults(self, ctx: TenantContext) -> Any:
        return await self._providers.get_defaults(ctx)

    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> Any:
        return await self._providers.get_model(ctx, provider_id, model_name)


class OrchestratorAssistantRuns:
    """``M09.start_run`` and ``M09.sendRunInput`` for M15, over oaf-orchestrator's internal
    listener under the caller's own session (C21; ADR 0020 point 4). The start is keyed by the
    conversation id, so a retried start is the same run; an input by the request id, so a retried
    request is the same input."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def start(
        self,
        ctx: TenantContext,
        conversation_id: str,
        mode: str,
        target_id: str | None,
        model: ModelRef,
    ) -> str:
        # ``model`` is the status's assistant model at this start: M9 records its provider in the
        # run's scope (R22) and M15 answers the same pair as the run's ``provider_ref``.
        request = StartRunRequest(
            definition=definition_ref(),
            input={"mode": mode, "target_id": target_id, "model": model.model_dump(mode="json")},
            conversation_id=conversation_id,
            idempotency_key=conversation_id,
        )
        with bind_credential(ctx), idempotency_key(f"assistant-start:{conversation_id}"):
            run = await self._client.start_run(request)
        return str(run.id)

    async def send_input(self, ctx: TenantContext, run_id: str, payload: dict[str, Any]) -> int:
        with bind_credential(ctx), idempotency_key(f"assistant-input:{ctx.request_id}"):
            ack = await self._client.send_input(SendInputRequest(run_id=run_id, payload=payload))
        return int(ack.seq)

    async def cancel(self, ctx: TenantContext, run_id: str) -> None:
        with bind_credential(ctx), idempotency_key(f"assistant-discard:{run_id}:{ctx.request_id}"):
            await self._client.cancel_run(
                CancelRunRequest(run_id=run_id, reason="conversation_discarded")
            )

    async def waiting_on_a_person(self, ctx: TenantContext) -> frozenset[str]:
        runs: set[str] = set()
        cursor: str | None = None
        while True:
            with bind_credential(ctx):
                page = await self._client.list_pending_actions(
                    ListPendingActionsRequest(
                        filters=PendingActionFilter(status="open"), limit=MAX_LIMIT, cursor=cursor
                    )
                )
            runs.update(a.run_id for a in page.items if a.run_id is not None)
            cursor = page.next_cursor
            if cursor is None:
                return frozenset(runs)


class _RunsUnavailableForAssistant:
    """No service token for oaf-orchestrator: the assistant cannot start or feed a run."""

    async def start(
        self,
        ctx: TenantContext,
        conversation_id: str,
        mode: str,
        target_id: str | None,
        model: ModelRef,
    ) -> str:
        raise ApiError("platform.unavailable", status=503)

    async def send_input(self, ctx: TenantContext, run_id: str, payload: dict[str, Any]) -> int:
        raise ApiError("platform.unavailable", status=503)

    async def cancel(self, ctx: TenantContext, run_id: str) -> None:
        raise ApiError("platform.unavailable", status=503)

    async def waiting_on_a_person(self, ctx: TenantContext) -> frozenset[str]:
        raise ApiError("platform.unavailable", status=503)


class AssistantTargets:
    """What a targeted mode acts on, read under the caller's own credential: an agent through
    M6's ``getAgent`` and a workflow through M8's ``getWorkflow`` (and each one's draft revision
    for a change's ``undoable``), a run through M9's ``get_run``. Not found, or not visible to the
    caller, is "does not exist" to the assistant."""

    def __init__(self, agents: Any, runs: Any | None, workflows: Any | None = None) -> None:
        self._agents = agents
        self._runs = runs
        self._workflows = workflows

    async def exists(self, ctx: TenantContext, target_id: str) -> bool:
        try:
            if target_id.startswith("agt_"):
                await self._agents.get_agent(ctx, target_id)
                return True
            if target_id.startswith("wf_") and self._workflows is not None:
                await self._workflows.get_workflow(ctx, target_id)
                return True
            if target_id.startswith("run_") and self._runs is not None:
                await self._runs.get_run(ctx, target_id)
                return True
        except ApiError as exc:
            if exc.status in (400, 403, 404):
                return False
            raise
        return False

    async def revision(self, ctx: TenantContext, target_kind: str, target_id: str) -> int | None:
        if ctx.credential == "run":
            # The assistant's own run, answered its recorded change: the run is refused the reads
            # below (``pinned_child``), so the owning module answers the one number in process.
            if target_kind == "agent":
                return cast(int | None, await self._agents.draft_revision_of(ctx, target_id))
            if target_kind == "workflow" and self._workflows is not None:
                return cast(int | None, await self._workflows.draft_revision_of(ctx, target_id))
            return None
        try:
            if target_kind == "agent":
                # The revision only, for whoever may read the agent: ``getAgent`` answers an
                # agent never published as not found to a reader who may not see its draft.
                return int(await self._agents.readable_revision(ctx, target_id))
            if target_kind == "workflow" and self._workflows is not None:
                return int((await self._workflows.get_workflow(ctx, target_id)).revision)
        except ApiError as exc:
            if exc.status in (400, 403, 404):
                return None
            raise
        return None

    async def robot(self, ctx: TenantContext, target_kind: str, target_id: str) -> str | None:
        """An agent's robot (``avatar_seed``) now, answered by M6 in process as ``revision`` is
        (``robot_of``): a robot change alone moves no revision, so the undo compares it too.
        ``None`` for a workflow, and for an agent that is gone or cannot be read."""
        if target_kind != "agent":
            return None
        try:
            return cast(str | None, await self._agents.robot_of(ctx, target_id))
        except ApiError as exc:
            if exc.status in (400, 403, 404):
                return None
            raise

    # --- the assistant's undo (oaf-api#53): each owning module's own public operation --------

    def _owner(self, target_kind: str) -> Any:
        if target_kind == "agent":
            return self._agents
        if target_kind == "workflow" and self._workflows is not None:
            return self._workflows
        raise ApiError("assistant.change_not_undoable", status=409)

    async def ever_published(
        self, ctx: TenantContext, target_kind: str, target_id: str
    ) -> bool | None:
        """Whether the target has ever been published, under the assistant's own run
        (OpenAgenticFramework#591): the run is refused the version listings, so the owning module
        answers the one fact in process, as ``revision`` does. ``None`` when it cannot answer."""
        if target_kind == "agent":
            return cast(bool | None, await self._agents.ever_published_of(ctx, target_id))
        if target_kind == "workflow" and self._workflows is not None:
            return cast(bool | None, await self._workflows.ever_published_of(ctx, target_id))
        return None

    async def unpublished_draft(
        self, ctx: TenantContext, target_kind: str, target_id: str
    ) -> BuildDraft | None:
        """The target while it has never been published (OpenAgenticFramework#664), under the
        caller's session: ``getAgent`` / ``getWorkflow`` as they see it."""
        found: Any
        try:
            if target_kind == "agent":
                found = await self._agents.get_agent(ctx, target_id)
            elif target_kind == "workflow" and self._workflows is not None:
                found = await self._workflows.get_workflow(ctx, target_id)
            else:
                return None
        except ApiError as exc:
            if exc.status in (400, 403, 404):
                return None
            raise
        if found.first_published_at is not None:
            return None
        return BuildDraft(
            kind="agent" if target_kind == "agent" else "workflow",
            id=found.id,
            name=found.name,
            updated_at=found.updated_at,
        )

    async def published(self, ctx: TenantContext, target_kind: str, target_id: str) -> bool:
        """Whether any version was ever published (``listAgentVersions`` /
        ``listWorkflowVersions``): a stopped agent still has its published versions."""
        page = await self._owner(target_kind).list_versions(ctx, target_id, PageParams(limit=1))
        return bool(page.items)

    async def draft_edit(
        self, ctx: TenantContext, workflow_id: str, revision_after: int
    ) -> tuple[int, tuple[str, ...], dict[str, Any]] | None:
        if self._workflows is None:
            return None
        edit = await self._workflows.draft_edit(ctx, workflow_id, revision_after)
        return None if edit is None else (edit.revision_before, edit.changed, edit.before)

    async def take_lock(self, ctx: TenantContext, target_kind: str, target_id: str) -> None:
        await self._owner(target_kind).acquire_lock(ctx, target_id)

    async def reverse(self, ctx: TenantContext, call: ReversingCall, body: dict[str, Any]) -> None:
        owner = self._owner(call.target_kind)
        match call.operation_id:
            case "deleteAgent" if call.target_kind == "agent":
                await owner.delete_agent(ctx, call.target_id, if_match=call.if_match)
            case "deleteWorkflow" if call.target_kind == "workflow":
                await owner.delete_workflow(ctx, call.target_id, if_match=call.if_match)
            case "updateAgentDraft" if call.target_kind == "agent":
                change = AgentDraftChange.model_validate(body)
                await owner.update_agent_draft(ctx, call.target_id, call.if_match, change)
            case "updateWorkflowDraft" if call.target_kind == "workflow":
                draft = WorkflowDraftChange.model_validate(body)
                await owner.update_workflow_draft(ctx, call.target_id, call.if_match, draft)
            case _:
                raise ApiError("assistant.change_not_undoable", status=409)


def build_files(
    settings: Settings,
    engine: AsyncEngine,
    vault: PostgresVault | None,
    authorizer: Any,
    audit: Any,
    resolver: PostgresContextResolver | None,
) -> tuple[PostgresFiles, Any]:
    """M18 for this process. The run lookup is an internal client to oaf-orchestrator when a
    service token is configured; without one, run-owned files are reachable by their own run's
    credential only (which needs no lookup) and are "not found" to everybody else."""
    token = _read_service_token(settings.service_token_file)
    m09_contract: Any = OrchestratorInternalV1
    client = (
        None
        if token is None
        else internal_client(m09_contract, settings.orchestrator_internal_url, token)
    )
    files = PostgresFiles(
        engine,
        store=LocalDiskStore(settings.files_dir),
        keys=_FileKeysUnavailable() if vault is None else vault,
        authorizer=authorizer,
        runs=_RunsUnavailable() if client is None else _OrchestratorRuns(client),
        signing=_NoSigningKey() if vault is None else SealedSigningKey(engine, vault),
        links=_NoLinkResolver() if resolver is None else resolver,
        audit=audit,
        api_origin=lambda: settings.api_public_origin,
        remember=masking.remember,
    )
    return files, client


def served_actions() -> list[ActionSpec]:
    """Every action a module this image serves declares (each contract's section 3).

    One list for both processes: the API's ``Identity`` reports and shares from it, and the
    internal listener's ``authorize`` decides from it, so an action the one admits the other knows.
    """
    return [
        *M02_ACTIONS,
        *M03_ACTIONS,
        *M04_ACTIONS,
        *M05_ACTIONS,
        *M06_ACTIONS,
        *M08_ACTIONS,
        *M13_ACTIONS,
        *M15_ACTIONS,
        *M18_ACTIONS,
        # Served by oaf-orchestrator, decided here (``orchestrator_actions``).
        *ORCHESTRATOR_ACTIONS,
        # Served by oaf-triggers, decided here (``trigger_actions``).
        *TRIGGER_ACTIONS,
    ]


def served_operation_reads() -> list[OperationReads]:
    """Every module's *Secondary reads for an on-behalf-of run* (section 3, oaf-kernel#227): the
    reads M1 admits the assistant's run while it serves the operation that names them, each bound
    to the targets the owning module resolves (oaf-api#525). M9's row is decided here because M9
    asks this process's ``authorize``, as its actions are (``ORCHESTRATOR_ACTIONS``)."""
    return [
        *M06_OPERATION_READS,
        *M08_OPERATION_READS,
        *M09_OPERATION_READS,
        *M15_OPERATION_READS,
    ]


def build_identity(
    engine: AsyncEngine,
    tenancy: TenancyReads,
    origins: OriginSource,
    vault: PostgresVault | None = None,
) -> _IdentityParts:
    """M1's ``Identity`` as this process holds it, and the permission check beside it.

    The action registry is every action a module served by this process declares, because
    ``listRoles`` reports them and ``setResourceAccess`` refuses an action the registry does not
    know as unshareable: a registry narrower than the process would quietly shrink both.

    Its audit is M13's ``PostgresAuditLog`` and its email M13's queue, built as the internal
    listener builds them: sealed by ``vault``, this process's one ``PostgresVault``, and sent by
    ``SmtpMailbox`` (oaf-api#349). With no vault the sealing dependency refuses (503) at the send of
    a link-carrying message (see ``UnwiredSealing``); an invitation sent while delivery is not
    configured carries its link in the response instead, which is M01 section 3's rule and needs no
    seal.

    ``origins`` is the gateway's own M17 read -- the recorded UI origins its CORS check admits --
    so a reset link is built under the origin this installation actually serves its UI from.
    """
    registry = ActionRegistry(served_actions())
    # The route table M1 confines the assistant's run with (oaf-kernel#168 ruling 1): M8's
    # operations and the action each checks (oaf-api#57), and M6's draft side (oaf-api#53).
    registry.declare_operations(M08_OPERATIONS)
    registry.declare_operations(M06_OPERATIONS)
    registry.declare_operations(M04_OPERATIONS)
    # The assistant's catalogue import (OpenAgenticFramework#598).
    registry.declare_operations(CATALOGUE_OPERATIONS)
    # The assistant's ``connections.list`` (OpenAgenticFramework#667).
    registry.declare_operations(M05_OPERATIONS)
    registry.declare_user_reads(M06_USER_READS)
    # What M5 may ask about the assistant's user while its run publishes or starts a test
    # (oaf-api#686). The API process serves those operations; no internal listener declares them.
    registry.declare_user_checks(M06_USER_CHECKS)
    registry.declare_user_checks(M08_USER_CHECKS)
    registry.declare_operation_reads(served_operation_reads())
    authorizer = PostgresAuthorizer(engine, registry, tenancy)
    audit = PostgresAuditLog(engine, authorizer)
    email = QueuedEmail(
        engine,
        UnwiredSealing() if vault is None else vault,
        audit,
        SmtpMailbox(),
        secrets=vault,
    )
    return {
        "identity": Identity(engine, tenancy, registry, audit, email, origins),
        "authorizer": authorizer,
        "audit": audit,
        "email": email,
    }


def _tenancy_authorizer(engine: AsyncEngine | None, reads: TenancyReads) -> Authorizes:
    """M1's ``authorize`` over M2's declared actions, or a refusal when there is no engine.

    A test that supplies its own gateway supplies no engine, so there is nothing to check a role
    against. It refuses rather than allowing: an authorizer that said yes with nothing behind it
    would make every role test in this process pass.

    ``reads`` is the M2 this process already built, not a second one. The authorizer only reads
    through it, so a duplicate would lose nothing today -- and would be an instance whose changes
    no cache observer is watching, sitting one edit away from being used for a change.
    """
    if engine is None:
        return _NoAuthorizer()
    return PostgresAuthorizer(engine, ActionRegistry(M02_ACTIONS), reads)


class _NoAuthorizer:
    """No engine, so no roles to read: every action is refused (see ``_tenancy_authorizer``)."""

    async def authorize(self, ctx: TenantContext, action: str) -> None:
        raise ApiError("platform.unavailable", status=503)


def create_internal_app(
    settings: Settings | None = None, *, tenancy: TenancyReads | None = None
) -> FastAPI:
    """The internal listener process (ADR 0020 point 1).

    A second process over the same image and the same database login:
    ``uvicorn oaf_api.app:create_internal_app --factory --port 9000``. The port is the
    server's to choose, so ``settings.internal_port`` declares which one it must be rather
    than binding it; keep the two in step. It serves
    ``/internal/<module>/v1/…`` plus its own ``/healthz`` and ``/readyz`` probes, and no public
    API route at all; no route of ``create_app`` answers an ``/internal/`` path,
    and no route here answers a public one. A module's operations are mounted on
    ``app.state.internal``, which binds the idempotency schema for them.

    **M13's two audit operations are mounted here** (oaf-api#148): `record_audit` and
    `record_installation_audit`, served to the service identities each one declares. They need only
    this process's engine and an authorizer, both of which it already has, so there is nothing to
    wait on.

    **M3's ``VaultInternalV1`` is mounted here** (oaf-api#281), over a vault this process builds
    with ``build_vault`` from the same settings the API process reads: the master-key volume
    (``OAF_MASTER_KEY_DIR``), M3's service login (``OAF_VAULT_SERVICE_PASSWORD_FILE``) and
    ``oaf_notify``'s (``OAF_NOTIFY_PASSWORD_FILE``). This is how ``oaf-auth`` seals and opens a TOTP
    seed (R23), so without it two-factor enrolment cannot finish on a deployed install. A missing
    setting is logged by name and the operations it needs answer ``vault.unavailable`` --
    ``VaultInternalUnavailable`` for all four when there is no vault at all. The vault's boot check
    runs in this app's lifespan, as it does in the API's; the first master key is made in the API
    process, and ``m03_vault.internal`` re-runs the check while this vault has never seen one.
    """
    # The vault's values, and the kernel's filter that holds every bearer value an internal call
    # carries for as long as the call runs (``mount_internal``'s default), on every record
    # (oaf-api#205).
    install_masking_on_process(masking.MASK, internal_masking_filter)
    settings = settings or Settings()
    database_conninfo = SecretStr(settings.database_conninfo())  # holds the password
    engine, resolver, reads = build_engine_and_resolver(
        database_conninfo, admission_conninfo=settings.admission_conninfo(), tenancy=tenancy
    )
    vault_parts = build_vault(settings, engine, reads)
    tenant_keys = vault_parts.tenant_keys
    startup: list[Callable[[], Awaitable[None]]] = []
    shutdown: list[Callable[[], Awaitable[None]]] = [vault_parts.dispose]
    # oaf-orchestrator's ``get_run_pins`` (caller ``api``), under the run's own credential: the one
    # authority for which packages a run's box may mount (oaf-kernel#185; M5's ``package_mounts``
    # and M18's package objects both ask it). Without the service token no run's pins can be read,
    # and both answer 503 rather than "not pinned" (``m05_tools.run_packages``).
    pins_token = _read_service_token(settings.service_token_file)
    m09_pins: Any = OrchestratorInternalV1
    m10_runner_contract: Any = RunnerInternalV1
    pins_client = (
        None
        if pins_token is None
        else internal_client(m09_pins, settings.orchestrator_internal_url, pins_token)
    )
    if pins_client is not None:
        shutdown.append(pins_client.aclose)

    async def start_export() -> None:
        # The internal listener is a process of its own: its server spans are the callee half of
        # every cross-service trace (``traceparent``), so it exports when the API does.
        await start_telemetry("oaf-api-internal", engine, service_version=settings.version)

    startup.append(start_export)
    if tenant_keys is not None:

        async def start_vault() -> None:
            await _start_vault(tenant_keys)

        startup.append(start_vault)
    app = build_internal_app(
        settings,
        engine=engine,
        context_resolver=m01_context_resolver(resolver),
        cache_refresh_for=resolver,
        database_conninfo=database_conninfo,
        dispose_engine=True,
        startup=startup,
        shutdown=shutdown,
    )
    # M13's two audit operations. The authorizer is a real one rather than a stand-in, built from
    # what is already in scope: it guards M13's audit *reads*, which this listener does not mount,
    # so nothing here can reach it — but a placeholder that raised would be a trap for whichever
    # task mounts those reads, and one that returned a neutral value would be worse.
    audit = PostgresAuditLog(
        engine,
        PostgresAuthorizer(engine, ActionRegistry(M13_ACTIONS), reads),
    )
    # M13's three email operations, which the listener must serve for the process to start at all:
    # ``mount_internal`` resolves every operation of the declaration and refuses an implementation
    # missing one. Two of the three seal their link through M3: this listener's own vault when
    # ``build_vault`` built one (oaf-api#349 -- sign-up's verification mail is sealed here, on
    # ``oaf-auth``'s behalf), and otherwise a sealing dependency that refuses, 503, at the send of
    # a link-carrying message rather than leaving the contract unmounted. Delivery itself is the
    # API process's schedule, not this listener's.
    email = QueuedEmail(
        engine,
        UnwiredSealing() if tenant_keys is None else tenant_keys,
        audit,
        SmtpMailbox(),
    )
    # ``telemetry_settings`` for the services that cannot read the row in process (oaf-kernel#152):
    # the same read ``start_export`` above makes for this listener, with no audit log since it
    # writes nothing.
    # ``notify_pending_action`` (oaf-kernel#231), for the orchestrator under the run that owns
    # the action: each recipient's link from M1's issuer (the only one, M13's), their address and
    # language from M1's directory, the email through the queue above, and the chat message
    # through ``oaf-runner``'s egress proxy under route kind ``chat_delivery`` with the token read
    # through M3's door for M13. Without a service token there is no egress, and a chat message is
    # logged as not sent; without a vault no token is read; the email still goes.
    runner_client = (
        None
        if pins_token is None
        else internal_client(m10_runner_contract, settings.runner_internal_url, pins_token)
    )
    if runner_client is not None:
        shutdown.append(runner_client.aclose)
    notifier = Notifications(
        engine,
        PostgresAuthorizer(engine, ActionRegistry(M13_ACTIONS), reads),
        None if tenant_keys is None else tenant_keys.for_module("M13"),
        MattermostClient(_NoEgress() if runner_client is None else RunnerEgress(runner_client)),
        issuer=approval_link_issuer("M13", engine),
        directory=PostgresDirectory(engine),
        mail=email,
        ui_origin=settings.allowed_origins[0] if settings.allowed_origins else None,
    )
    m13_internal.mount(
        app.state.internal,
        audit=audit,
        email=email,
        telemetry=PostgresTelemetry(engine),
        notifications=notifier,
    )
    # One permission check over every action a module served by this process declares, as the API
    # process builds it (``served_actions``): M1's ``authorize`` is asked about any of them --
    # ``agent.run`` at a run's start -- and a narrower registry would refuse what the API admits.
    internal_registry = ActionRegistry(served_actions())
    # The route table that confines the assistant's run, as the API process declares it: M1 admits
    # that run for its user only while it serves one of its ``allowed_operations`` and only for the
    # action that operation checks. M9 asks ``agent.test`` here while ``startAgentTestRun`` is
    # served, to start the assistant's test run of a draft (oaf-orchestrator#140); with no table,
    # every such start is ``auth.forbidden`` in a deployed install (OpenAgenticFramework#76).
    internal_registry.declare_operations(M08_OPERATIONS)
    internal_registry.declare_operations(M06_OPERATIONS)
    # The secondary reads M1 admits the assistant's run (``served_operation_reads``), as the API
    # process declares them: M9 re-asks M15's ``previewExpression`` row here before it hands that
    # run a run's step items (oaf-kernel#241). Each stays bound to a target set this listener must
    # resolve (``m01_internal.mount``'s ``bound_targets``); a binding with no resolver admits
    # nothing.
    internal_registry.declare_operation_reads(served_operation_reads())
    # M6's user reads, as the API process declares them: the assistant's ``getAgent`` is decided
    # by its user's own read access, not by ``agent.read``'s ``pinned_child`` run scope.
    internal_registry.declare_user_reads(M06_USER_READS)
    authorizer = PostgresAuthorizer(engine, internal_registry, reads)
    # M4's service, for its internal read (``get_provider_route``) and for M3's broker key, which
    # reads the provider's secret handle from M4 by contract. No egress client: nothing on this
    # listener tests a key, so a fetch would be a defect and answers 503 rather than reaching out.
    providers = PostgresProviders(
        engine,
        _VaultUnavailable() if tenant_keys is None else tenant_keys.for_module("M4"),
        audit,
        authorizer,
        KeyTests(ProxiedKeyTest(_NoEgress())),
    )
    # M5's connections, for its two run-side reads below and for M3's broker connection secret
    # (S10-3), which reads the connection's vault handle from M5 by contract under the run's own
    # credential -- so ``connection.use`` on this listener's authorizer, whose registry holds M5's
    # actions, is what admits a bound connection and nothing else.
    # M1's run scopes, read by M5 when a run meets a restricted connection
    # (OpenAgenticFramework#671), and by M3 for the broker's reads below.
    credentials = PostgresCredentials(engine)
    connections = PostgresConnections(
        engine,
        _SecretsUnavailable() if tenant_keys is None else tenant_keys,
        audit,
        authorizer,
        scopes=credentials,
    )
    # The broker's provider key (ruling R22) and connection secret (S10-3): M3 reads the run's
    # scope from M1, the provider's secret handle from M4 and the connection's from M5. Bound late
    # for the reason ``create_app`` binds it late -- M4's and M5's services are built over the
    # vault -- and before the contract is mounted, so the first broker request finds it.
    if tenant_keys is not None:
        tenant_keys.use_run_credentials(
            identity=credentials, providers=providers, connections=connections
        )
        # The broker's on-use OAuth refresh (oaf-api#554, M05 amendment of 2026-11-20): M5's
        # ``request_token_refresh`` queues the connection's refresh job and runs it here, under
        # that job's bound credential, exactly as the API process's refresh loop does -- this
        # process has the vault and the API login the dequeue requires. The token request goes
        # through oaf-runner's ``proxy_fetch`` route kind ``oauth``; with no service token there is
        # no client and the refresh answers ``failed``. No consent runs here, so no origins.
        tenant_keys.use_job_secrets(authorizer, spend_if_single_use)
        on_use_oauth = OAuthService(
            engine,
            connections,
            tenant_keys,
            tenant_keys.for_module("M5"),
            audit,
            authorizer,
            tokens=RunnerTokenEndpoint(runner_client),
            origins=None,
            spend=spend_bound_job,
        )
        connections.use_oauth(on_use_oauth)
        connections.use_refresh_queue(OAuthRefreshWorker(engine, connections))
    m03_internal.mount(app.state.internal, vault=tenant_keys, signup=vault_parts.signup)
    # M1's internal operations (the thin slice, OpenAgenticFramework#246): a run's start, its
    # broker token and its end, and the event worker's member lookup.
    # And M15's ``run_workflows``, read for the calling run from M15's own rows, for the bound
    # ``workflow.read`` M9 re-asks while the assistant previews an expression by run.
    m01_internal.mount(
        app.state.internal,
        credentials=credentials,
        directory=PostgresDirectory(engine),
        authorizer=authorizer,
        bound_targets={"run_workflows": RunWorkflowsReader(engine, authorizer).run_workflows},
    )
    m04_internal.mount(app.state.internal, providers=providers)
    # M5's two run-side reads (slice 2's S12): the broker's route specs and the orchestrator's
    # connection lookup. Over this listener's authorizer, whose registry holds M5's actions, because
    # ``connection.use`` under a ``run`` credential is what admits a bound connection and nothing
    # else. Neither read touches the vault, so no vault is needed for them.
    #
    # The runner's box start (oaf-kernel#185): ``package_mounts`` over the run's own pins and
    # M5's catalogue, and ``get_trust_policy`` with no credential. The trust policy's own root is
    # the vault's installation root key; with no vault it answers 503 ``vault.unavailable``, as the
    # API process's trust routes do.
    # An assistant run's credential acts for its user, so its pins are M15's frozen ``tool_pins``
    # of its own run (oaf-api#559), read under the same authorizer M15's listener uses.
    run_packages = RunPackageMounts(
        RunPinsUnavailable() if pins_client is None else OrchestratorRunPins(pins_client),
        PostgresToolCatalogue(engine),
        AssistantRunPackagePins(engine, authorizer),
    )
    trust = PostgresTrustPolicy(
        engine,
        _RootUnavailable() if tenant_keys is None else tenant_keys,
        audit,
        platform_root=settings.platform_root_fingerprint,
    )
    # The broker's route to a pinned MCP server (oaf-kernel#192): the run's tool pins are its
    # version's (M9's ``get_run_pins``, then M6's frozen agent, both under the run's credential),
    # and M3 asks the same reader before it reads the server's connection's secret.
    m06_registry = ActionRegistry(M06_ACTIONS)
    # ``get_test_snapshot`` under the assistant's run asks ``agent.test`` while serving
    # ``startAgentTestRun`` (oaf-api#582), which M1 matches against this table.
    m06_registry.declare_operations(M06_OPERATIONS)
    # M9's ``approval_view`` of an agent draft under the assistant's run is the confirmed read of
    # ``createPendingAction`` (``serving_confirmed_read``), admitted only through the row naming it.
    m06_registry.declare_operation_reads(served_operation_reads())
    # ``classify_change`` (OpenAgenticFramework#597) reads the agent as the assistant's
    # ``agents.get`` does: ``getAgent``, decided by its user's own read access (``USER_READS``).
    # Undeclared here, M1 fell back to ``agent.read``'s ``pinned_child`` scope, which an assistant
    # run's empty ``child_refs`` never meets, so every assistant change of an agent its user can
    # edit was ``agent.not_found`` and M9's gate answered 503, in a workflow build and in the
    # agent's own change conversation alike (OpenAgenticFramework#642).
    m06_registry.declare_user_reads(M06_USER_READS)
    m06_authorizer = PostgresAuthorizer(engine, m06_registry, reads)
    m06_agents = PostgresAgents(
        engine,
        audit,
        m06_authorizer,
        ProviderModels(providers),
        FileEngines(load_descriptors(settings.engines_descriptor)),
        tools=PostgresToolCatalogue(engine),
        connections=connections,
        pins=providers,
        # M9 reads a test run's snapshot with that run's own credential: M1 says which
        # snapshot the run's recorded scope names (oaf-api#47).
        scopes=credentials,
        # An allowed host never names one of the installation's own services.
        platform_names=platform_service_names(settings),
        input_schemas=settings.agent_input_schema,
        # get_frozen serves the recorded generation, and refuses a row without one (#34).
        generations=PostgresReleaseGenerations(engine),
    )
    run_tools = (
        RunToolsUnavailable()
        if pins_client is None
        else OrchestratorRunTools(pins_client, m06_agents)
    )
    mcp_routes = McpServerRoutes(engine, run_tools, assignments=connections)
    # An imported API's broker route is built from the run's pinned versions (#598, B5).
    connections.use_import_routes(ImportRoutes(engine, run_tools))
    if tenant_keys is not None:
        tenant_keys.use_mcp_secrets(mcp_routes)
    m05_internal.mount(
        app.state.internal,
        connections=connections,
        packages=run_packages,
        trust=trust,
        mcp=mcp_routes,
        # M9's approval gate reads a pinned tool's descriptor (oaf-engines#30).
        tools=PostgresToolCatalogue(engine),
        # M9 at a run's claims and M10 at box start read release generations (#33, #34).
        generations=PostgresReleaseGenerations(engine),
        # M9's createPendingAction of an assistant's catalogue import reads its card here
        # (oaf-kernel#296). Only the view is served: the imports it is built over have no egress,
        # files or secrets on this listener, and nothing here imports.
        catalogue=PostgresApiCatalogue(
            engine, audit, authorizer, OpenApiImports(engine, audit, authorizer)
        ),
    )
    # M6's two reads (the thin slice's S3): oaf-orchestrator resolves what a run is of and builds
    # its engine spec through these. The authorizer is this listener's own, registered with M6's
    # actions, because ``agent.read`` under a ``run`` credential is what admits a pinned child.
    # And its three thread operations (slices 3 and 4, S32), which M9 calls on the engine's
    # behalf: the same authorizer answers who the forwarded credential is as a thread owner.
    m06_internal.mount(
        app.state.internal,
        agents=m06_agents,
        threads=PostgresThreads(engine, m06_authorizer),
    )
    # M8's five section 2 reads (oaf-api#510): oaf-orchestrator's ``get_frozen``,
    # ``get_test_snapshot``, ``current_published`` and ``approval_view``, and oaf-triggers'
    # ``current_published`` at each firing and ``trigger_nodes`` inside
    # ``set_triggers_enabled_for``. Over this listener's authorizer, whose registry holds M8's
    # actions: ``workflow.read`` under a ``run`` credential admits a pinned child and under a
    # ``job`` what ``job_ok`` allows. Reads only, so the service is given no module to publish
    # through. The same service is the test-snapshot store (oaf-api#60): ``get_test_snapshot``
    # under a test run's ``run`` credential reads only the snapshot its recorded scope names, so it
    # is given M1's run scopes.
    m08_workflows = PostgresWorkflows(
        engine,
        audit,
        authorizer,
        library=default_library(),
        scopes=credentials,
        generations=PostgresReleaseGenerations(engine),
    )
    # ``classify_change`` (OpenAgenticFramework#597) reads the workflow as the assistant's
    # ``workflows.get`` does, bound to its conversation's workflows. Unbound, that set was empty in
    # this process, so M1 refused every assistant change and M9's gate answered 503
    # (OpenAgenticFramework#627). The same reader M1's bound read uses above.
    m08_workflows.use_run_workflows(RunWorkflowsReader(engine, authorizer))
    m08_internal.mount(app.state.internal, workflows=m08_workflows, snapshots=m08_workflows)
    # Kept on the app so a test can see what the runner's frozen reads are built with (#34).
    app.state.agents = m06_agents
    app.state.workflows = m08_workflows
    # M15's definition read (glue#377, oaf-orchestrator#6): M9 asks for an assistant run's
    # definition at every claim, under that run's own credential. M1's answer about who the
    # credential is comes from this listener's authorizer; nothing else of M15 is needed.
    m15_internal.mount(
        app.state.internal,
        engine=engine,
        authorizer=authorizer,
        roles=PostgresDirectory(engine),
        # M6 and M8 answer whether a build's target was ever published (OpenAgenticFramework#591),
        # in process and behind the tenant wall, for ``build_waiver.unpublished``.
        targets=AssistantTargets(m06_agents, None, m08_workflows),
    )
    # M18's three runner operations (oaf-kernel#181): a paused run's workspace snapshot, stored and
    # read back through links. Every caller is a run credential reaching its own run's files, which
    # needs no run lookup, so this M18 holds no orchestrator client whatever the settings say. The
    # links point at ``api_public_origin``, the API process's content routes; nothing here stores
    # or serves bytes. Each link secret goes to this process's log masking as it is minted.
    m18_files, _no_runs_client = build_files(
        settings.model_copy(update={"service_token_file": None}),
        engine,
        tenant_keys,
        authorizer,
        audit,
        None,
    )
    # And the objects of the packages a run pins (oaf-kernel#185), read from the installation
    # scope of the same files volume the API process writes them to at install. The pin and the
    # package's ownership of the object are decided first, by the same ``run_packages`` M5 uses;
    # this reader is never asked about an object the run may not have, so it is given no pins.
    m18_internal.mount(
        app.state.internal,
        files=m18_files,
        packages=run_packages,
        objects=PostgresInstallationObjects(
            engine,
            store=LocalDiskStore(settings.files_dir).installation(),
            pins=_NoRunPins(),
        ),
    )
    return app
