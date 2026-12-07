# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``KnowledgeKit``: M6's knowledge over the real M6, M1 and M13 (``RealAgentsHarness``).

Real: ``PostgresKnowledge`` on a migrated database, reached as ``oaf_app`` through the kernel's
``scoped_transaction`` (so the tenant wall, the grants and ``0011_knowledge``'s triggers all
answer), M1's real ``authorize`` deciding ``knowledge.search`` and ``knowledge.write`` from a real
run credential's recorded scope, and M13's audit log.

Stood in, and why:

* **M4's defaults** are ``StubDefaults``: M6 asks one question (the tenant's embedding model), whose
  answer is ``tests/m04``'s subject.
* **M9's ``start_run``** is ``RecordingIngestion``. What M9 does for a ``knowledge_ingestion``
  system run is what this kit plants: it mints a real run credential of the tenant and records the
  scope M9 writes before a run is claimable (``m01_identity.run_scopes``: the agent and the set
  being built), then answers that run's id. ``fail`` makes the start fail; ``answer`` makes it
  answer some other run's id.
"""

import uuid
from collections.abc import Awaitable, Callable, Sequence
from types import SimpleNamespace
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid

from oaf_api.m06_agents.knowledge import (
    AddKnowledgeSourceRequest,
    CompleteKnowledgeSetRequest,
    IngestionInput,
    KnowledgeChunkIn,
    PostgresKnowledge,
)
from tests.m06.harness import RealAgentsHarness, StubFiles

EMBEDDER = ModelRef(provider_id="prv_" + "e" * 32, model_name="embed-3")


class StubDefaults:
    def __init__(self) -> None:
        self.embedding_model: ModelRef | None = None

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        return ModelDefaults(embedding_model=self.embedding_model)


class RecordingIngestion:
    def __init__(self, kit: "KnowledgeKit") -> None:
        self._kit = kit
        self.started: list[IngestionInput] = []
        self.runs: dict[str, TenantContext] = {}
        self.fail = False
        self.answer: str | None = None
        #: Runs after the run is scoped and before start_run answers: the window in which the
        #: run could already have been claimed.
        self.before_answer: Callable[[IngestionInput], Awaitable[None]] | None = None

    async def start_ingestion(self, ctx: TenantContext, payload: IngestionInput) -> str:
        self.started.append(payload)
        if self.fail:
            raise ApiError("platform.unavailable", status=503)
        run = await self._kit.run_for(
            ctx.tenant_id, agent_id=payload.agent_id, knowledge_set_id=payload.knowledge_set_id
        )
        self.runs[payload.knowledge_set_id] = run
        if self.before_answer is not None:
            await self.before_answer(payload)
        return self.answer or run.actor.id


class KnowledgeKit:
    def __init__(self, harness: RealAgentsHarness) -> None:
        self.h = harness
        self.defaults = StubDefaults()
        self.ingestion = RecordingIngestion(self)
        self.files = StubFiles()
        self.knowledge = PostgresKnowledge(
            harness.engine,
            harness.audit,
            harness.m01.authorizer,
            self.defaults,
            self.ingestion,
            files=self.files,
            clock=harness.now,
        )

    def label(self, tenant_id: str) -> str:
        for label, known in self.h.m01._tenants.items():
            if known == tenant_id:
                return label
        raise AssertionError(f"not a tenant of this harness: {tenant_id}")

    async def run_for(
        self,
        tenant_id: str,
        *,
        agent_id: str | None = None,
        knowledge_set_id: str | None = None,
        version_ref: str | None = None,
    ) -> TenantContext:
        """A real run credential of ``tenant_id`` whose recorded scope names ``agent_id`` and
        ``knowledge_set_id`` -- the row M9 writes before a run is claimable."""
        run = await self.h.context(self.label(tenant_id), "run")
        self.h.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "agent_id, knowledge_set_id) VALUES (%s, %s, %s, 'usr_planted', %s, %s)",
            (
                to_uuid(run.tenant_id, "ten"),
                to_uuid(run.actor.id, "run"),
                version_ref or f"system:knowledge_ingestion:{knowledge_set_id}",
                agent_id,
                knowledge_set_id,
            ),
        )
        return run

    async def owner(self, tenant: str = "t1") -> TenantContext:
        return await self.h.context(tenant, "session", "owner")

    async def agent(self, ctx: TenantContext, name: str = "Helper") -> str:
        """A new draft whose edit lock ``ctx`` holds (the creator does)."""
        return (await self.h.service.create_agent(ctx, name, None)).id

    async def add_text(
        self, ctx: TenantContext, agent_id: str, body: str, *, language: str = "simple"
    ) -> str:
        source = await self.knowledge.add_knowledge_source(
            ctx,
            agent_id,
            AddKnowledgeSourceRequest(text=body, language=language),  # type: ignore[arg-type]
        )
        return source.id

    def set_of(self, agent_id: str) -> str | None:
        row = self.h.su.execute(
            "SELECT knowledge_set_id FROM m06_agents.agents WHERE id = %s",
            (to_uuid(agent_id, "agt"),),
        ).fetchone()
        assert row is not None
        return None if row[0] is None else "kset_" + uuid.UUID(str(row[0])).hex

    def set_row(self, knowledge_set_id: str) -> Any:
        row = self.h.su.execute(
            "SELECT status, mode, token_count, embedding_model, embedding_dimension, reason_code, "
            "ingestion_run_id FROM m06_agents.knowledge_sets WHERE id = %s",
            (to_uuid(knowledge_set_id, "kset"),),
        ).fetchone()
        assert row is not None, knowledge_set_id
        names = (
            "status mode token_count embedding_model embedding_dimension reason_code "
            "ingestion_run_id"
        ).split()
        return SimpleNamespace(**dict(zip(names, row, strict=True)))

    async def ingest(
        self,
        knowledge_set_id: str,
        chunks: Sequence[tuple[str, str, int] | tuple[str, str, int, Sequence[float]]],
        *,
        model: str | None = None,
    ) -> None:
        """What the ingestion run does: write ``chunks`` (source, text, tokens[, vector]) with the
        run credential ``start_run`` was answered for, then complete the set."""
        run = self.ingestion.runs[knowledge_set_id]
        dimension = None
        written = []
        for n, chunk in enumerate(chunks):
            vector = list(chunk[3]) if len(chunk) == 4 else None  # type: ignore[misc]
            dimension = len(vector) if vector is not None else dimension
            written.append(
                KnowledgeChunkIn(
                    source_id=chunk[0],
                    chunk_no=n,
                    text=chunk[1],
                    tokens=chunk[2],
                    embedding=vector,
                    embedding_model=model if vector is not None else None,
                )
            )
        await self.knowledge.write_chunks(run, knowledge_set_id, written)
        await self.knowledge.complete_set(
            run,
            knowledge_set_id,
            CompleteKnowledgeSetRequest(
                ok=True,
                token_count=sum(c.tokens for c in written),
                embedding_model=model if dimension is not None else None,
                embedding_dimension=dimension,
            ),
        )

    async def ready_set(
        self,
        ctx: TenantContext,
        texts: Sequence[str | tuple[str, str] | tuple[str, str, Sequence[float]]],
        *,
        model: str | None = None,
        tokens: int = 10,
    ) -> tuple[str, str, list[str]]:
        """A new agent with one text source per entry of ``texts`` (``text``, or ``(text,
        language)``, or ``(text, language, vector)``), each one chunk, ingested to ``ready``.
        Answers the agent, its set and the source ids."""
        agent = await self.agent(ctx)
        sources: list[str] = []
        for entry in texts:
            body, language = (entry, "simple") if isinstance(entry, str) else entry[:2]
            sources.append(await self.add_text(ctx, agent, body, language=language))
        kset = self.set_of(agent)
        assert kset is not None
        chunks: list[Any] = []
        for source, entry in zip(sources, texts, strict=True):
            body = entry if isinstance(entry, str) else entry[0]
            if not isinstance(entry, str) and len(entry) == 3:
                chunks.append((source, body, tokens, entry[2]))
            else:
                chunks.append((source, body, tokens))
        await self.ingest(kset, chunks, model=model)
        return agent, kset, sources


def missing_set() -> str:
    return new_id("kset")
