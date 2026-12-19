# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's internal listener: the reads a run reaches M6 through, the three thread operations, and
the host grant M9 stores.

``/internal/m06/v1/...`` (ADR 0020). ``oaf-orchestrator`` calls ``get_frozen`` to build an
``EngineRunSpec``, and ``get_frozen`` or ``current_published`` to resolve what a run is of. An
in-process caller in ``oaf-api`` -- M8 and M14, when they exist -- calls the service directly and
never crosses this listener, which is why the kernel's declaration names only ``orchestrator`` and
``triggers`` as callers.

**``approval_view``** (oaf-kernel#228) is M9's read inside ``createPendingAction`` for an
``assistant_change`` on an agent; it carries the served operation and the confirmed target, which
the handler sets for M1 around the read.

Implemented against the kernel's **declared** ``AgentsInternalV1``, so ``InternalListener.mount``
resolves each operation's request model, response model, caller set, ``mutating`` flag and
credential kinds from the declaration. The two agent operations are reads, so neither is
deduplicated and neither needs an idempotency key.

**The three thread operations** (slices 3 and 4, S30-1) are M9's alone: ``open_thread`` and
``load_conversation`` under the starter's forwarded ``session`` or ``api_key``, and
``append_turns`` under that or the run's own ``run`` credential. Ownership is decided from the
forwarded credential in ``PostgresThreads``, never from a field of the request. ``open_thread``
and ``append_turns`` are mutating and **not** deduplicated, as the declaration says: each is
idempotent by its own effect, and a stored answer replayed for a later call would be wrong.

**The listed hosts M9 reads** (OpenAgenticFramework#55): ``get_frozen`` and
``get_test_snapshot`` answer ``allowed_hosts`` as the frozen list followed by the agent's host
grants, cut at the broker's route cap (M06 amendment of 2026-12-19, point 1). M9 builds the box's
routes from that field, so a grant reaches the box with no republish. In-process reads are
unchanged.

**``add_host_grant``** (OpenAgenticFramework#55) is M9's write when a person answers **Always for
this agent** on a ``host_access`` card, under that person's forwarded session.

**None returns a secret** (a thread holds text only), which is what makes a frozen definition
safe to hand to a box through M9: it carries bound connection **ids** and a provider id, never a
credential. The key
reaches the box only through the broker, which adds it (M3 ``credential_for_broker_provider``,
S2).
"""

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import serving_confirmed_read
from oaf_kernel.contracts.m06_agents import (
    AgentsInternalV1,
    AppendTurnsRequest,
    AppendTurnsResponse,
    ApprovalViewRequest,
    ApprovalViewResponse,
    ClassifyChangeRequest,
    ClassifyChangeResponse,
    CurrentPublishedRequest,
    CurrentPublishedResponse,
    GetFrozenRequest,
    GetFrozenResponse,
    GetTestSnapshotRequest,
    GetTestSnapshotResponse,
    HostGrant,
    HostGrantCreate,
    LoadConversationRequest,
    LoadConversationResponse,
    OpenThreadRequest,
    OpenThreadResponse,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id

from oaf_api.internal_app import InternalListener
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.threads import PostgresThreads

__all__ = ["AgentsInternal", "mount"]


class AgentsInternal:
    """``AgentsInternalV1`` over the agents service this process already holds.

    A thin adapter by intent: each operation is one call into ``PostgresAgents``, with the
    credential kinds and the caller set decided by the declaration rather than by anything here.
    One implementation serves the in-process callers and this listener alike, which is the only
    way the two paths cannot drift apart -- the same reading M13's adapter takes.
    """

    def __init__(self, agents: PostgresAgents, threads: PostgresThreads) -> None:
        self._agents = agents
        self._threads = threads

    async def get_frozen(self, request: GetFrozenRequest) -> GetFrozenResponse:
        """The frozen definition of one agent version, its ``allowed_hosts`` followed by the
        agent's host grants (M06 amendment of 2026-12-19, point 1).

        Under a ``run`` credential this reaches a pinned child only (``agent.read``,
        ``run_scope="pinned_child"``), which M1's ``authorize`` decides from the run's recorded
        scope: the check is the service's one call into M1 and is not restated here.
        """
        try:
            frozen = await self._agents.get_frozen_for_run(_calling_context(), request.ref)
        except ApiError as exc:
            # In process a missing version is ``agent.version_not_found`` (M06AgentsSuite); this
            # operation declares ``agent.not_found`` alone, so a missing version answers that here.
            if exc.code == "agent.version_not_found":
                raise ApiError("agent.not_found", status=404) from None
            raise
        return GetFrozenResponse(frozen=frozen)

    async def get_test_snapshot(self, request: GetTestSnapshotRequest) -> GetTestSnapshotResponse:
        """The frozen draft a test run executes (oaf-kernel#170, #173), read by M9 at every claim.

        Under a ``run`` credential, that test run's own snapshot only; a person's credential needs
        read access to the snapshot's agent. Both are the service's decision, not restated here.
        Its one declared error, ``agent.version_not_found``, is the service's only refusal of a
        snapshot that is unknown or not the caller's to read.
        """
        frozen = await self._agents.get_test_snapshot_for_run(
            _calling_context(), request.snapshot_id
        )
        return GetTestSnapshotResponse(frozen=frozen)

    async def current_published(self, request: CurrentPublishedRequest) -> CurrentPublishedResponse:
        """The live version for entry points; ``agent.not_published`` when draft or stopped."""
        return CurrentPublishedResponse(
            ref=await self._agents.current_published(_calling_context(), request.agent_id)
        )

    async def approval_view(self, request: ApprovalViewRequest) -> ApprovalViewResponse:
        """R26: the content hash and diff of the agent's draft at ``revision``, read by M9 inside
        ``createPendingAction`` (oaf-kernel#228, oaf-api#533); ``agent.stale_draft`` unless it is
        the current draft revision.

        Served inside ``serving_confirmed_read(request.operation_id, request.confirmed_target)``,
        as M8's is: M1 admits the assistant's ``run`` this ``agent.read`` only as the read
        ``createPendingAction`` names, on the one target the ``assistant_change`` confirms; a call
        that sends neither value is refused for a run and unchanged for a person. A confirmed
        target that is not an agent, or not the agent named, is ``auth.forbidden`` here."""
        ctx = _calling_context()
        confirmed = request.confirmed_target
        if confirmed is not None and (
            confirmed.kind != "agent" or confirmed.id != request.agent_id
        ):
            raise ApiError("auth.forbidden", status=403)
        with serving_confirmed_read(request.operation_id, confirmed):
            view = await self._agents.approval_view(ctx, request.agent_id, request.revision)
        return ApprovalViewResponse(view=view)

    async def classify_change(self, request: ClassifyChangeRequest) -> ClassifyChangeResponse:
        """M9's gate (OpenAgenticFramework#597): the proposed write's changed elements against
        the current draft, classified by M09's ``CHANGE_RISK``, and whether the agent has ever
        been published. Writes nothing."""
        change = await self._agents.classify_change(
            _calling_context(), request.agent_id, request.operation_id, request.body
        )
        return ClassifyChangeResponse(change=change)

    async def add_host_grant(self, request: HostGrantCreate) -> HostGrant:
        """M9's **Always for this agent** (OpenAgenticFramework#55), under the answering
        person's forwarded session: their edit rights on the agent decide. One grant per agent
        and host; a repeat returns the first."""
        return await self._agents.add_host_grant(_calling_context(), request)

    async def open_thread(self, request: OpenThreadRequest) -> OpenThreadResponse:
        """The starter's own thread of this agent with this key, created if absent."""
        return OpenThreadResponse(
            thread_id=await self._threads.open_thread(
                _calling_context(), request.agent_id, request.thread_key
            )
        )

    async def load_conversation(self, request: LoadConversationRequest) -> LoadConversationResponse:
        """The latest 50 turns of the caller's own thread, oldest first."""
        return LoadConversationResponse(
            turns=await self._threads.load_conversation(_calling_context(), request.thread_id)
        )

    async def append_turns(self, request: AppendTurnsRequest) -> AppendTurnsResponse:
        """One succeeded run's two turns, once per run."""
        await self._threads.append_turns(
            _calling_context(), request.thread_id, request.run_id, request.turns
        )
        return AppendTurnsResponse()


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call.

    Every operation declares credential kinds, so the adapter binds a context before the handler
    runs and this is always set in service. Unset means the module was reached outside the
    listener, where there is no credential to derive a tenant from -- so it fails closed rather
    than reading a version with no tenant scope at all.
    """
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(listener: InternalListener, *, agents: PostgresAgents, threads: PostgresThreads) -> None:
    """Serve ``AgentsInternalV1`` on an internal app's listener.

    The module and major come from ``contract_id`` rather than naming ``"m06"`` and ``1`` again,
    which keeps the served path space following the declaration.
    """
    identity = contract_id(AgentsInternalV1)
    listener.mount(
        identity.module, identity.major, AgentsInternal(agents, threads), AgentsInternalV1
    )
