# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's knowledge routes (contract M06 section 3 *Knowledge*; ADR 0005). The paths, methods and
operationIds are that table's.

No request names a tenant: ``{agent_id}``, ``{source_id}`` and ``{knowledge_set_id}`` name objects
inside the tenant the resolver derived from the credential, so these add nothing to the
tenant-naming allowlist. ``searchKnowledge``, ``writeKnowledgeChunks`` and ``completeKnowledgeSet``
are called from boxes with the run's own credential (ADR 0005 rules 7 and 8).
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m06_agents import SearchResult
from pydantic import Field

from oaf_api.m06_agents.knowledge import (
    AddKnowledgeSourceRequest,
    AgentKnowledge,
    CompleteKnowledgeSetRequest,
    KnowledgeSet,
    KnowledgeSource,
    PostgresKnowledge,
    SearchKnowledgeRequest,
    WriteKnowledgeChunksRequest,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["install_knowledge", "knowledge_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
IdPath = Annotated[str, Field(max_length=80)]


def knowledge_router(knowledge: PostgresKnowledge) -> APIRouter:
    router = APIRouter(tags=["agents"])

    @router.get(
        "/agents/{agent_id}/knowledge",
        operation_id="getAgentKnowledge",
        response_model=AgentKnowledge,
    )
    async def get_agent_knowledge(ctx: Ctx, agent_id: IdPath) -> AgentKnowledge:
        """The draft's sources and the set they build: its status, mode, token count and
        embedding model."""
        return await knowledge.get_agent_knowledge(ctx, agent_id)

    @router.post(
        "/agents/{agent_id}/knowledge/sources",
        operation_id="addKnowledgeSource",
        response_model=KnowledgeSource,
        status_code=201,
    )
    async def add_knowledge_source(
        ctx: Ctx, agent_id: IdPath, body: AddKnowledgeSourceRequest
    ) -> KnowledgeSource:
        """Add typed text, an uploaded file or a URL to the draft (the caller holds its edit
        lock). A new set is built from the draft's sources by an ingestion system run, unless a
        set of exactly these sources already exists."""
        return await knowledge.add_knowledge_source(ctx, agent_id, body)

    @router.delete(
        "/agents/{agent_id}/knowledge/sources/{source_id}",
        operation_id="removeKnowledgeSource",
        status_code=204,
    )
    async def remove_knowledge_source(ctx: Ctx, agent_id: IdPath, source_id: IdPath) -> Response:
        """Remove a source from the draft; the draft's knowledge is rebuilt from the rest."""
        await knowledge.remove_knowledge_source(ctx, agent_id, source_id)
        return Response(status_code=204)

    @router.post(
        "/knowledge-sets/{knowledge_set_id}/search",
        operation_id="searchKnowledge",
        response_model=SearchResult,
    )
    async def search_knowledge(
        ctx: Ctx, knowledge_set_id: IdPath, body: SearchKnowledgeRequest
    ) -> SearchResult:
        """Full-text search always, plus vector similarity when the set is embedded and a query
        vector of its model is given, fused by reciprocal rank and cut to ``top_k`` and
        ``token_budget``. ``text_only`` says when vectors were not used, and why."""
        return await knowledge.search(
            ctx,
            knowledge_set_id,
            body.query,
            body.query_vector,
            body.top_k,
            body.token_budget,
        )

    @router.post(
        "/knowledge-sets/{knowledge_set_id}/chunks",
        operation_id="writeKnowledgeChunks",
        status_code=204,
    )
    async def write_knowledge_chunks(
        ctx: Ctx, knowledge_set_id: IdPath, body: WriteKnowledgeChunksRequest
    ) -> Response:
        """The set's ingestion run writes its chunks while the set is building."""
        await knowledge.write_chunks(ctx, knowledge_set_id, body.chunks)
        return Response(status_code=204)

    @router.post(
        "/knowledge-sets/{knowledge_set_id}/complete",
        operation_id="completeKnowledgeSet",
        response_model=KnowledgeSet,
    )
    async def complete_knowledge_set(
        ctx: Ctx, knowledge_set_id: IdPath, body: CompleteKnowledgeSetRequest
    ) -> KnowledgeSet:
        """The set's ingestion run finishes it, once: ready, or failed with a reason."""
        return await knowledge.complete_set(ctx, knowledge_set_id, body)

    return router


def install_knowledge(gateway: ApiGateway, knowledge: PostgresKnowledge) -> None:
    """Serve the knowledge routes through ``gateway`` (version prefix, gate and rate limits)."""
    gateway.mount("m06_agents", knowledge_router(knowledge))
