# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's internal listener: the reads a run reaches M5 through (``ToolsInternalV1``).

``/internal/m05/v1/...`` (ADR 0020). ``oaf-runner``'s broker resolves a connection route through
``route_specs`` (ruling R3), and ``oaf-orchestrator`` reads the bound connection's repository
through ``get_connection`` to build the checkout's remote. Both run under the run's own forwarded
credential, and M1 admits that credential only for a connection in the run's
``bound_connection_ids``. In-process callers in ``oaf-api`` -- M3 for the broker's secret, M6 at
publish -- call the service directly and never cross this listener.

Implemented against the kernel's **declared** ``ToolsInternalV1``, so ``InternalListener.mount``
resolves each operation's request and response models, caller set and credential kinds from the
declaration. The reads are not deduplicated; the two writes below are.

**The runner's box start** (oaf-kernel#185) adds two more. ``package_mounts`` answers the mounts of
packages the caller's own run pins, digest included, and nothing for a package it does not:
``RunPackageMounts`` (``run_packages.py``) reads M9's pins under the forwarded credential before
M5's catalogue is asked, and every other case is the one ``package.not_found``. ``get_trust_policy``
takes no credential (``kinds=None``): the adapter refuses a call that forwards one, and the handler
runs on no tenant, answering ``PostgresTrustPolicy.get_trust_policy`` -- installation data the
runner writes read-only into the box.

**None returns a secret.** A ``ConnectionInfo`` and a ``RouteSpec`` carry the M3 **handle** of
the connection's secret, never its value; the broker asks M3 for the value per request, through
``credential_for_broker``, which re-checks the run's scope.

**M9's approval gate** (oaf-engines#30) reads a pinned tool's descriptor through
``describe_tool``, as service ``orchestrator`` under the run's credential: ``ToolCatalogue.
describe_tool`` exactly as the public read answers it (withdrawn versions included, since a
published pin still runs). M9 checks the answer against the run's own pin before it decides
anything, so this read widens nothing a run can call; a descriptor carries no secret.

``describe_tools`` is the same read for a run's whole pin set in one call, which the gate makes at
every tool call: each ref answered as ``describe_tool`` answers it, in order, from one read of the
catalogue (``PostgresToolCatalogue.describe_tools``), each ref's refusal in its own entry with the
catalogue's own code. A failure that is not a refusal fails the call, and M9 then
reads every pin as unknown. Nothing is cached, so a tool setting changed between two calls reaches
the second.

**The broker's two writes after a 401 on an ``oauth`` route** (amended 2026-11-20,
oaf-runner#5): ``report_connection_needs_attention`` marks a connection the run uses
``needs_attention`` (``revoked``, idempotent on the status) and ``request_token_refresh`` asks for
one refresh of it, at most one provider call per connection per run (``last_refresh_run``). Both
are mutating, so the listener deduplicates them on the idempotency key; both answer
``connection.not_found`` for a connection the run is not bound to, another tenant's and an unknown
one alike; neither returns a token (``PostgresConnections.request_token_refresh``).
"""

from collections.abc import Sequence
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import (
    CATALOGUE_TARGET_KIND,
    CatalogueApprovalViewRequest,
    CatalogueImportIn,
    CatalogueImportView,
    ConnectionInfo,
    CurrentReleaseGenerationQuery,
    DescribedTool,
    DescribedTools,
    DescribeToolsRequest,
    GetConnection,
    GetReleaseGeneration,
    McpServerRoute,
    McpServerRouteRequest,
    NeedsAttentionReported,
    PackageMounts,
    PackageMountsRequest,
    ReleaseGeneration,
    ReportNeedsAttention,
    RequestTokenRefresh,
    RouteSpecs,
    RouteSpecsRequest,
    TokenRefreshOutcome,
    ToolDescriptor,
    ToolRef,
    ToolsInternalV1,
    TrustPolicyQuery,
    TrustRoot,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id

from oaf_api.internal_app import InternalListener
from oaf_api.m05_tools.mcp_routes import McpServerRoutes
from oaf_api.m05_tools.run_packages import RunPackageMounts
from oaf_api.m05_tools.service import PostgresConnections

__all__ = ["CatalogueViews", "ToolDescriber", "ToolsInternal", "TrustSource", "mount"]


class TrustSource(Protocol):
    """``TrustPolicy.get_trust_policy``: ``PostgresTrustPolicy`` in the process."""

    async def get_trust_policy(self) -> TrustRoot: ...


class ToolDescriber(Protocol):
    """``ToolCatalogue.describe_tool``: ``PostgresToolCatalogue`` in the process."""

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor: ...

    async def describe_tools(
        self, ctx: TenantContext, refs: Sequence[ToolRef]
    ) -> list[ToolDescriptor | ApiError]: ...


class CatalogueViews(Protocol):
    """``ApiCatalogue.approval_view``: ``PostgresApiCatalogue`` in the process."""

    async def approval_view(
        self, ctx: TenantContext, slug: str, revision: int, body: CatalogueImportIn
    ) -> CatalogueImportView: ...


#: The one public operation whose creation of a pending action reads a catalogue approval view.
_CREATE_PENDING_ACTION = "createPendingAction"


class GenerationReads(Protocol):
    """``ReleaseGenerations``' two reads (OpenAgenticFramework#33)."""

    async def get_release_generation(
        self, ctx: TenantContext, generation: str
    ) -> ReleaseGeneration: ...

    async def current_release_generation(self, ctx: TenantContext) -> ReleaseGeneration: ...


class ToolsInternal:
    """``ToolsInternalV1`` over the connections service this process already holds: one call
    each, so the listener and the in-process callers cannot drift apart."""

    def __init__(
        self,
        connections: PostgresConnections,
        packages: RunPackageMounts,
        trust: TrustSource,
        mcp: McpServerRoutes,
        tools: ToolDescriber,
        generations: GenerationReads,
        catalogue: CatalogueViews | None = None,
    ) -> None:
        self._connections = connections
        self._packages = packages
        self._trust = trust
        self._mcp = mcp
        self._tools = tools
        self._generations = generations
        self._catalogue = catalogue

    async def get_connection(self, request: GetConnection) -> ConnectionInfo:
        return await self._connections.get_connection(_calling_context(), request.connection_id)

    async def route_specs(self, request: RouteSpecsRequest) -> RouteSpecs:
        return RouteSpecs(
            routes=await self._connections.route_specs(_calling_context(), request.connection_ids)
        )

    async def package_mounts(self, request: PackageMountsRequest) -> PackageMounts:
        """The mounts of the asked packages, each one of the caller's own run's pins (module
        docstring); one that is not refuses the whole answer with ``package.not_found``."""
        mounts = await self._packages.mounts(_calling_context(), request.packages)
        return PackageMounts(mounts=mounts)

    async def get_trust_policy(self, request: TrustPolicyQuery) -> TrustRoot:
        """No credential and no tenant: pinned roots, approved publishers and each pinned root's
        current revocation list, exactly what M5 reads in process."""
        return await self._trust.get_trust_policy()

    async def get_watcher_connection(self, request: GetConnection) -> ConnectionInfo:
        """oaf-kernel#224's watcher-poll read of its own connection (caller ``triggers``, a poll's
        bound ``job``; oaf-api#566). The binding decides which connection, not the request: see
        ``Connections.get_watcher_connection``."""
        return await self._connections.get_watcher_connection(
            _calling_context(), request.connection_id
        )

    async def mcp_server_route(self, request: McpServerRouteRequest) -> McpServerRoute:
        """oaf-kernel#192: a pinned MCP server's broker route (``mcp_routes``)."""
        return await self._mcp.route(_calling_context(), request.server_id)

    async def describe_tool(self, request: ToolRef) -> ToolDescriptor:
        """oaf-engines#30: one tool version's descriptor for M9's approval gate (module
        docstring), the catalogue's own answer and codes."""
        return await self._tools.describe_tool(_calling_context(), request)

    async def describe_tools(self, request: DescribeToolsRequest) -> DescribedTools:
        """``describe_tool`` for each ref, in the order asked, in one call (module docstring):
        each entry is the catalogue's own answer for its ref, and a ref it refuses carries that
        refusal's code without refusing the others. Read afresh on every call, never cached."""
        answers = await self._tools.describe_tools(_calling_context(), request.refs)
        return DescribedTools(
            results=[
                DescribedTool(error=a.code)
                if isinstance(a, ApiError)
                else DescribedTool(descriptor=a)
                for a in answers
            ]
        )

    async def catalogue_approval_view(
        self, request: CatalogueApprovalViewRequest
    ) -> CatalogueImportView:
        """oaf-kernel#296 (OpenAgenticFramework#598, M09 item 1): the card and content hash of an
        assistant's catalogue import, read by M9 inside ``createPendingAction`` under the creating
        run's credential. Served for that operation on the one entry the confirmation names:
        another operation, or a confirmed target of another kind or slug, is ``auth.forbidden``
        before anything is read. The view itself admits a ``run`` only and refuses a stale
        revision (``PostgresApiCatalogue.approval_view``)."""
        ctx = _calling_context()
        target = request.confirmed_target
        if request.operation_id != _CREATE_PENDING_ACTION or (target.kind, target.id) != (
            CATALOGUE_TARGET_KIND,
            request.slug,
        ):
            raise ApiError("auth.forbidden", status=403)
        if self._catalogue is None:
            raise ApiError("platform.unavailable", status=503)
        return await self._catalogue.approval_view(
            ctx, request.slug, request.revision, request.body()
        )

    async def report_connection_needs_attention(
        self, request: ReportNeedsAttention
    ) -> NeedsAttentionReported:
        """oaf-runner#5: the broker marks a revoked OAuth connection of its run (module
        docstring). ``reason_code`` is ``revoked`` by the model's own type."""
        await self._connections.report_run_needs_attention(
            _calling_context(), request.connection_id
        )
        return NeedsAttentionReported()

    async def request_token_refresh(self, request: RequestTokenRefresh) -> TokenRefreshOutcome:
        """oaf-runner#5: one refresh of a connection of the run, once per run (module
        docstring); an outcome, never a token."""
        return await self._connections.request_token_refresh(
            _calling_context(), request.connection_id
        )

    async def get_release_generation(self, request: GetReleaseGeneration) -> ReleaseGeneration:
        """OpenAgenticFramework#33 and #34: a stored generation, for M9 at a claim and M10 at
        ``start_box``; ``platform.internal`` when it is not stored."""
        return await self._generations.get_release_generation(
            _calling_context(), request.generation
        )

    async def current_release_generation(
        self, request: CurrentReleaseGenerationQuery
    ) -> ReleaseGeneration:
        """OpenAgenticFramework#33 and #34: the current generation, for M9 at a run's first
        claim; ``platform.unavailable`` when none is recorded."""
        return await self._generations.current_release_generation(_calling_context())


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call; unset only outside the listener, where
    there is no credential to derive a tenant from, so it fails closed (M6's reading)."""
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(
    listener: InternalListener,
    *,
    connections: PostgresConnections,
    packages: RunPackageMounts,
    trust: TrustSource,
    mcp: McpServerRoutes,
    tools: ToolDescriber,
    generations: GenerationReads,
    catalogue: CatalogueViews | None = None,
) -> None:
    """Serve ``ToolsInternalV1`` on an internal app's listener. Without ``catalogue``,
    ``catalogue_approval_view`` answers ``platform.unavailable``."""
    identity = contract_id(ToolsInternalV1)
    listener.mount(
        identity.module,
        identity.major,
        ToolsInternal(connections, packages, trust, mcp, tools, generations, catalogue),
        ToolsInternalV1,
    )
