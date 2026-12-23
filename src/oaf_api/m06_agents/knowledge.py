# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's knowledge: a draft's sources, immutable sets, ingestion's writes and search (ADR 0005;
contract M06 section 3 *Knowledge*; oaf-api#49).

**Sources belong to the draft; sets are immutable.** ``addKnowledgeSource`` and
``removeKnowledgeSource`` are draft writes (a published agent has a draft too,
OpenAgenticFramework#597): the caller must hold its live edit lock, and each bumps the draft
revision. Each then points the draft at the set built from exactly its sources now: the digest
of the source ids and the tenant's embedding model names it, so
**unchanged knowledge reuses its set** -- a ready one, or one still building -- and a changed source
list builds a new one (rule 2). A failed set is never reused: the same sources build again. A set
is written ``building`` with the sources it is built from recorded beside it (name and language
included, because a draft's source may go while a pinned set keeps its chunks), and only its
ingestion run writes to it. Once ``ready`` or ``failed`` it never changes, here
(``knowledge.set_immutable``) and in the database (``0011_knowledge``'s triggers).

**Ingestion is a system run in a box** (rule 7; oaf-box#5 is the in-box task). A new set starts
``M09.start_run`` with ``DefinitionRef(kind="system", system_task="knowledge_ingestion")`` under
the editor's own credential, after the draft write commits; the run's input is ``IngestionInput``
(the set, the sources, the tenant's embedding model). The run then calls
``writeKnowledgeChunks`` and ``completeKnowledgeSet`` with its run credential. Neither this process
nor M6 parses a file or fetches a URL. A process with no way to start a run refuses a write that
would need one (``platform.unavailable``, nothing written); a start that fails after the commit
marks the set failed (``ingestion_not_started``) and the error reaches the caller.

**A run credential reaches only its own set** (ruling R13; C16). On the chunk endpoints M1 admits
it only when its recorded scope names the set (``knowledge.write``, ``own_agent_knowledge``), and
then the set itself must name that run. ``start_run`` is called holding the set row, and the run
it names is recorded before that row is released, so the run that was started is the only one
that can ever write the set; a set that names no run takes no write. On ``searchKnowledge`` M1
admits a run only for the set its scope pins; a session needs read access to the set's agent
(the profile's test panel). Every read goes through ``scoped_transaction``, so a set of another
tenant is not found.
"""

import hashlib
import json
import logging
import re
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m06_agents import KnowledgeMode, SearchResult
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, StartRunRequest
from oaf_kernel.db import bind_credential, scoped_transaction
from oaf_kernel.editlock import is_expired
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.internal.idempotency import idempotency_key
from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic.types import AwareDatetime
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m06_agents.draft_access import draft_readers
from oaf_api.m06_agents.locks import load_lock
from oaf_api.m06_agents.search import search_set, vector_literal

__all__ = [
    "AddKnowledgeSourceRequest",
    "AgentKnowledge",
    "CompleteKnowledgeSetRequest",
    "IngestionInput",
    "IngestionRuns",
    "IngestionSource",
    "KnowledgeChunkIn",
    "KnowledgeSet",
    "KnowledgeSource",
    "OrchestratorIngestion",
    "PostgresKnowledge",
    "SearchKnowledgeRequest",
    "WriteKnowledgeChunksRequest",
]

logger = logging.getLogger(__name__)

SCHEMA = "m06_agents"
READ = "agent.read"
EDIT = "agent.edit"
SEARCH = "knowledge.search"
WRITE = "knowledge.write"

#: ADR 0005 rule 1's cap. Publish decides the mode against the pinned models' smallest window
#: (oaf-api#47); a set's own ``mode`` is the hint the builder sees before that, against the cap.
PROMPT_CAP = 20_000
#: Retrieval defaults (plan Gaps 2).
DEFAULT_TOP_K = 8
DEFAULT_TOKEN_BUDGET = 4_000
#: ADR 0005 rule 5: an index on ``halfvec`` takes at most 4,000 dimensions; a larger embedding is
#: refused rather than stored in a form no index could ever serve.
MAX_DIMENSION = 4_000
#: Bounds a request body cannot exceed. The contract sets none; each exists so one call cannot
#: make a transaction of unbounded size.
MAX_CHUNKS_PER_CALL = 500
MAX_CHUNK_CHARS = 32_000
MAX_TEXT_SOURCE_CHARS = 1_000_000
MAX_QUERY_CHARS = 4_000
#: Why a set failed, as the ingestion run reports it: a short machine code.
REASON_CODE = re.compile(r"^[a-z][a-z0-9_.]{0,119}$")
#: The reason a set fails when its ingestion run could not be started.
NOT_STARTED = "ingestion_not_started"

EVENT_READY = "agents.knowledge_set.ready"
EVENT_FAILED = "agents.knowledge_set.failed"

_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
KINDS: dict[str, frozenset[CredentialKind]] = {
    "get_agent_knowledge": _PUBLIC,
    "add_knowledge_source": _PUBLIC,
    "remove_knowledge_source": _PUBLIC,
    # The contract's Kinds column: a run for its pinned set, a session from the test panel.
    "search": frozenset({"run", "session"}),
    "write_chunks": frozenset({"run"}),
    "complete_set": frozenset({"run"}),
}

Language = Literal["english", "spanish", "simple"]
SourceKind = Literal["text", "file", "url"]
SetStatus = Literal["building", "ready", "failed"]
Finite = Annotated[float, Field(allow_inf_nan=False)]


# --------------------------------------------------------------------------------- the shapes


class AddKnowledgeSourceRequest(BaseModel):
    """``addKnowledgeSource``: exactly one of ``text``, ``file_id`` (an M18 file, ``fil_``) or
    ``url``. ``language`` is the full-text configuration its chunks are indexed and searched with
    (ADR 0005 rule 3): ``english``, ``spanish``, or ``simple`` (the default) for anything else."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    text: str | None = Field(default=None, min_length=1, max_length=MAX_TEXT_SOURCE_CHARS)
    file_id: str | None = Field(default=None, min_length=1, max_length=80)
    url: str | None = Field(
        default=None, min_length=1, max_length=2048, pattern=r"^https?://[^\s/$.?#][^\s]*$"
    )
    language: Language = "simple"

    @model_validator(mode="after")
    def _exactly_one(self) -> "AddKnowledgeSourceRequest":
        if sum(v is not None for v in (self.text, self.file_id, self.url)) != 1:
            raise ValueError("exactly one of text, file_id or url")
        return self


class KnowledgeSource(BaseModel):
    """One source of a draft (``ksrc_``). A text source's body is not echoed back."""

    id: str
    kind: SourceKind
    name: str
    language: Language
    file_id: str | None = None
    url: str | None = None
    token_count: int | None = None
    status: Literal["pending", "ready", "failed"]
    #: A PDF source's pages that gave no text when its current set was built, by 1-based page
    #: number (oaf-box#32): the set holds the other pages only.
    pages_without_text: list[int] = Field(default_factory=list)
    created_at: AwareDatetime


class KnowledgeSet(BaseModel):
    """One immutable set (``kset_``). ``mode`` is the cap's hint (ADR 0005 rule 1 against 20,000
    tokens); publish decides against the pinned models' context windows."""

    id: str
    agent_id: str
    status: SetStatus
    mode: KnowledgeMode
    token_count: int
    embedding_model: str | None = None
    embedding_dimension: int | None = None
    reason_code: str | None = None
    created_at: AwareDatetime
    finished_at: AwareDatetime | None = None


class AgentKnowledge(BaseModel):
    """``getAgentKnowledge``: the draft's sources and the set they build. ``status`` is ``none``
    when the draft has no knowledge."""

    agent_id: str
    sources: list[KnowledgeSource]
    knowledge_set: KnowledgeSet | None
    mode: KnowledgeMode | None
    token_count: int
    embedding_model: str | None
    status: Literal["none", "building", "ready", "failed"]


class SearchKnowledgeRequest(BaseModel):
    """``searchKnowledge``. ``query_vector`` is the query embedded with the set's embedding model
    by the caller (the engine, through the broker); omitted, the search is text only."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=MAX_QUERY_CHARS)
    query_vector: list[Finite] | None = Field(default=None, min_length=1, max_length=MAX_DIMENSION)
    top_k: int = Field(default=DEFAULT_TOP_K, ge=1, le=100)
    token_budget: int = Field(default=DEFAULT_TOKEN_BUDGET, ge=1, le=200_000)


class KnowledgeChunkIn(BaseModel):
    """One chunk an ingestion run writes (the kernel's ``ChunkIn`` as a request body)."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=80)
    chunk_no: int = Field(ge=0, le=1_000_000)
    text: str = Field(max_length=MAX_CHUNK_CHARS)
    tokens: int = Field(ge=0, le=1_000_000)
    embedding: list[Finite] | None = Field(default=None, min_length=1, max_length=MAX_DIMENSION)
    embedding_model: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def _embedding_names_its_model(self) -> "KnowledgeChunkIn":
        if (self.embedding is None) != (self.embedding_model is None):
            raise ValueError("an embedding names its model, and a model names an embedding")
        return self


class WriteKnowledgeChunksRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chunks: list[KnowledgeChunkIn] = Field(min_length=1, max_length=MAX_CHUNKS_PER_CALL)


#: The largest page number a source may name: far past any PDF, and inside a Postgres integer.
MAX_PAGE_NUMBER = 1_000_000


class SourcePagesWithoutText(BaseModel):
    """One source's PDF pages that gave no text: 1-based, each once, in order."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1, max_length=80)
    pages: list[Annotated[int, Field(ge=1, le=MAX_PAGE_NUMBER)]] = Field(
        min_length=1, max_length=100_000
    )

    @model_validator(mode="after")
    def _pages_are_page_numbers(self) -> "SourcePagesWithoutText":
        if any(page < 1 for page in self.pages) or self.pages != sorted(set(self.pages)):
            raise ValueError("pages are 1-based page numbers, each once, in order")
        return self


class CompleteKnowledgeSetRequest(BaseModel):
    """``completeKnowledgeSet``: the kernel's ``IngestionOutcome`` as a request body."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    token_count: int = Field(default=0, ge=0)
    embedding_model: str | None = Field(default=None, min_length=1, max_length=200)
    embedding_dimension: int | None = Field(default=None, ge=1, le=MAX_DIMENSION)
    reason_code: str | None = Field(default=None, pattern=REASON_CODE.pattern)
    #: The kernel's ``SourcePagesWithoutText`` (oaf-box#32): per source, the PDF pages that gave
    #: no text. Additive: an ingestion that sends none sends what it sent before.
    pages_without_text: list[SourcePagesWithoutText] = Field(default_factory=list, max_length=1000)

    @model_validator(mode="after")
    def _consistent(self) -> "CompleteKnowledgeSetRequest":
        if self.ok == (self.reason_code is not None):
            raise ValueError("a failed ingestion names its reason code, and only a failed one")
        if not self.ok and self.pages_without_text:
            raise ValueError("a failed ingestion names no pages: the set was not built")
        sources = [entry.source_id for entry in self.pages_without_text]
        if len(sources) != len(set(sources)):
            raise ValueError("each source is named once")
        if (self.embedding_model is None) != (self.embedding_dimension is None):
            raise ValueError("an embedding model names its dimension")
        return self


class IngestionSource(BaseModel):
    """One source as the ingestion run reads it: exactly one of ``text``, ``file_id``, ``url``."""

    source_id: str
    kind: SourceKind
    name: str
    language: Language
    text: str | None = None
    file_id: str | None = None
    url: str | None = None


class IngestionInput(BaseModel):
    """The input of a ``knowledge_ingestion`` system run (oaf-box#5 reads it): the set to build,
    the sources to build it from, and the tenant's embedding model, or ``None`` for text only."""

    knowledge_set_id: str
    agent_id: str
    embedding_model: ModelRef | None
    sources: list[IngestionSource]


# ------------------------------------------------------------------------------ dependencies


class Authorizes(Protocol):
    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]: ...


class KnowledgeAudit(Protocol):
    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


class EmbeddingDefaults(Protocol):
    """M4's ``get_defaults`` (``ModelDefaults.embedding_model``, oaf-api#48; plan Gaps 2)."""

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults: ...


class FileReads(Protocol):
    """M18's ``get_file`` under the caller's own credential (contract M06 *Depends on*): it
    decides ``file.read`` on the file and its owner, and answers ``file.not_found`` alike for a
    file that does not exist and one the caller may not read."""

    async def get_file(self, ctx: TenantContext, file_id: str) -> Any: ...


class IngestionRuns(Protocol):
    """Starts the ``knowledge_ingestion`` system run for one set and answers its run id
    (``run_``). Implemented over M9's ``start_run`` in ``app.py``."""

    async def start_ingestion(self, ctx: TenantContext, payload: IngestionInput) -> str: ...


# --------------------------------------------------------------------------------- helpers


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _id(value: str, prefix: str, missing: str) -> uuid.UUID:
    """The UUID inside a prefixed id, or ``missing``: a malformed id names nothing this tenant
    has, which is the same answer as an id that names nothing (M6's ``_names_nothing``)."""
    try:
        return to_uuid(value, prefix)
    except ApiError:
        raise ApiError(missing, status=404) from None


def _agent_target(agent_id: str) -> Target:
    return Target(ref=TargetRef(kind="agent", id=agent_id))


def _set_target(knowledge_set_id: str) -> Target:
    return Target(ref=TargetRef(kind="knowledge_set", id=knowledge_set_id))


def _mode_hint(token_count: int) -> KnowledgeMode:
    return "prompt" if token_count <= PROMPT_CAP else "indexed"


def _model_key(model: ModelRef | None) -> str:
    return "-" if model is None else f"{model.provider_id}/{model.model_name}"


def _digest(source_ids: Sequence[uuid.UUID], model: ModelRef | None) -> str:
    """What names a set's content: its sources (by id: a source never changes once added) and
    the embedding model it is embedded with (rule 9: a new model builds a new set)."""
    joined = ",".join(sorted(s.hex for s in source_ids))
    return "v1:" + hashlib.sha256(f"{_model_key(model)}|{joined}".encode()).hexdigest()


def _source(row: Any) -> KnowledgeSource:
    return KnowledgeSource(
        id=from_uuid(row.id, "ksrc"),
        kind=row.kind,
        name=row.name,
        language=row.language,
        file_id=None if row.file_id is None else from_uuid(row.file_id, "fil"),
        url=row.url,
        token_count=row.token_count,
        status=row.status,
        pages_without_text=list(row.pages_without_text or ()),
        created_at=row.created_at,
    )


def _set(row: Any) -> KnowledgeSet:
    return KnowledgeSet(
        id=from_uuid(row.id, "kset"),
        agent_id=from_uuid(row.agent_id, "agt"),
        status=row.status,
        mode=row.mode,
        token_count=row.token_count,
        embedding_model=row.embedding_model,
        embedding_dimension=row.embedding_dimension,
        reason_code=row.reason_code,
        created_at=row.created_at,
        finished_at=row.finished_at,
    )


_SOURCE_COLUMNS = (
    "id, kind, name, language, body, file_id, url, token_count, status, pages_without_text, "
    "created_at"
)
_SET_COLUMNS = (
    "id, agent_id, status, mode, token_count, embedding_model, embedding_dimension, "
    "reason_code, ingestion_run_id, created_at, finished_at"
)


class PostgresKnowledge:
    """M6's ``Knowledge`` and the section 3 knowledge routes, over ``m06_agents``."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: KnowledgeAudit,
        authorizer: Authorizes,
        defaults: EmbeddingDefaults,
        ingestion: IngestionRuns | None,
        *,
        files: FileReads,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """``ingestion`` is ``None`` in a process that cannot start a run (no service token for
        M9): a source change that needs a new set is then refused, never written half-way."""
        self._engine = engine
        self._audit = audit
        self._authorizer = authorizer
        self._defaults = defaults
        self._ingestion = ingestion
        self._files = files
        self._clock = clock or (lambda: datetime.now(UTC))

    @staticmethod
    def _admit(operation: str, ctx: TenantContext) -> None:
        if ctx.credential not in KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    # --- the draft's agent row and its lock -------------------------------------------------

    @staticmethod
    async def _agent(conn: AsyncConnection, agent_id: str, *, for_update: bool) -> Any:
        found = (
            await conn.execute(
                text(
                    f"SELECT id, state, knowledge_set_id FROM {SCHEMA}.agents "
                    "WHERE id = :id AND state <> 'deleted'" + (" FOR UPDATE" if for_update else "")
                ),
                {"id": _id(agent_id, "agt", "agent.not_found")},
            )
        ).first()
        if found is None:
            raise ApiError("agent.not_found", status=404)
        return found

    async def _draft_for_write(
        self, conn: AsyncConnection, ctx: TenantContext, agent_id: str
    ) -> Any:
        """The agent row, held to the commit, for a draft write (a published agent's draft too,
        OpenAgenticFramework#597) whose live edit lock the caller holds. The lock row is read
        ``FOR UPDATE`` after the agent row and the clock read after both, the order every M6
        draft write keeps."""
        row = await self._agent(conn, agent_id, for_update=True)
        state = await load_lock(conn, row.id, for_update=True)
        if state is None or is_expired(state, self._clock()):
            raise ApiError("agent.lock_not_held", status=409)
        if state.holder_user_id != ctx.actor.id:
            raise ApiError("agent.locked", status=409, details={"holder": state.holder_user_id})
        return row

    # --- building a set ---------------------------------------------------------------------

    async def _point_draft(
        self, conn: AsyncConnection, ctx: TenantContext, row: Any, model: ModelRef | None
    ) -> IngestionInput | None:
        """Point the draft at the set its sources build now, creating it if no reusable one
        exists, and bump the draft revision. Answers the ingestion input when a new set needs
        building, else ``None``."""
        sources = (
            await conn.execute(
                text(
                    f"SELECT {_SOURCE_COLUMNS} FROM {SCHEMA}.knowledge_sources "
                    "WHERE agent_id = :a ORDER BY created_at, id"
                ),
                {"a": row.id},
            )
        ).all()
        payload: IngestionInput | None = None
        set_id: uuid.UUID | None = None
        mode: KnowledgeMode | None = None
        if sources:
            digest = _digest([s.id for s in sources], model)
            reusable = (
                await conn.execute(
                    text(
                        f"SELECT id, mode FROM {SCHEMA}.knowledge_sets "
                        "WHERE agent_id = :a AND source_digest = :d AND status <> 'failed' "
                        "ORDER BY created_at DESC LIMIT 1"
                    ),
                    {"a": row.id, "d": digest},
                )
            ).first()
            if reusable is not None:
                set_id, mode = reusable.id, reusable.mode
            else:
                if self._ingestion is None:
                    raise ApiError("platform.unavailable", status=503)
                set_id = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.knowledge_sets "
                            "(tenant_id, agent_id, source_digest, mode) "
                            "VALUES (:t, :a, :d, 'prompt') RETURNING id"
                        ),
                        {"t": _ten(ctx), "a": row.id, "d": digest},
                    )
                ).scalar_one()
                mode = "prompt"
                for s in sources:
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.knowledge_set_sources "
                            "(tenant_id, knowledge_set_id, source_id, source_name, language) "
                            "VALUES (:t, :k, :s, :n, :l)"
                        ),
                        {"t": _ten(ctx), "k": set_id, "s": s.id, "n": s.name, "l": s.language},
                    )
                payload = IngestionInput(
                    knowledge_set_id=from_uuid(set_id, "kset"),
                    agent_id=from_uuid(row.id, "agt"),
                    embedding_model=model,
                    sources=[
                        IngestionSource(
                            source_id=from_uuid(s.id, "ksrc"),
                            kind=s.kind,
                            name=s.name,
                            language=s.language,
                            text=s.body,
                            file_id=None if s.file_id is None else from_uuid(s.file_id, "fil"),
                            url=s.url,
                        )
                        for s in sources
                    ],
                )
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.agents SET knowledge_set_id = :k, knowledge_mode = :m, "
                "draft_revision = draft_revision + 1, updated_at = now() WHERE id = :id"
            ),
            {"k": set_id, "m": mode, "id": row.id},
        )
        return payload

    async def _start(self, ctx: TenantContext, payload: IngestionInput | None) -> None:
        """Start the ingestion run of a new set, after the draft write committed, and record it.

        **Only the run ``start_run`` names may ever write the set.** The set row is held ``FOR
        UPDATE`` while ``start_run`` is called and until the run it names is recorded, in one
        transaction. The run cannot exist before ``start_run`` creates it, and every ingestion
        write takes the same row lock first, so a write by that run (claimed quickly) waits and
        then finds itself recorded, and a write by any other run finds another run recorded and is
        refused. Nothing is ever claimed by whoever writes first.

        A start that fails marks the set failed (``ingestion_not_started``) in that same
        transaction: it can never be built, and a later change of sources builds another. The
        error then reaches the caller -- the source was added, its knowledge was not."""
        if payload is None:
            return
        assert self._ingestion is not None  # _point_draft refused the write otherwise
        set_id = to_uuid(payload.knowledge_set_id, "kset")
        failure: Exception | None = None
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT status, ingestion_run_id FROM {SCHEMA}.knowledge_sets "
                        "WHERE id = :k FOR UPDATE"
                    ),
                    {"k": set_id},
                )
            ).first()
            if found is None or found.status != "building" or found.ingestion_run_id is not None:
                return
            try:
                run_id = await self._ingestion.start_ingestion(ctx, payload)
            except Exception as exc:
                logger.warning("knowledge ingestion could not be started", exc_info=True)
                await self._fail(conn, ctx, set_id, NOT_STARTED)
                failure = exc
            else:
                await conn.execute(
                    text(f"UPDATE {SCHEMA}.knowledge_sets SET ingestion_run_id = :r WHERE id = :k"),
                    {"r": run_id, "k": set_id},
                )
        if failure is not None:
            raise failure

    async def _abandon(self, ctx: TenantContext, payload: IngestionInput | None) -> None:
        """The request failed after its draft write committed and before ingestion started (the
        audit write, for one): the new set would stay building with no run to build it, so it is
        failed now (``ingestion_not_started``), as a failed start fails it."""
        if payload is None:
            return
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._fail(
                conn,
                ctx,
                to_uuid(payload.knowledge_set_id, "kset"),
                NOT_STARTED,
                only_unclaimed=True,
            )

    async def _fail(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        set_id: uuid.UUID,
        reason: str,
        *,
        only_unclaimed: bool = False,
    ) -> None:
        """Finish a building set as failed, with its sources and its event, in ``conn``.
        ``only_unclaimed`` leaves a set whose run is already recorded alone."""
        failed = (
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.knowledge_sets SET status = 'failed', reason_code = :r, "
                    "finished_at = now() WHERE id = :k AND status = 'building'"
                    + (" AND ingestion_run_id IS NULL" if only_unclaimed else "")
                    + " RETURNING agent_id"
                ),
                {"r": reason, "k": set_id},
            )
        ).first()
        if failed is None:
            return
        await self._mark_sources(conn, set_id, "failed")
        await self._emit(
            conn,
            ctx,
            EVENT_FAILED,
            {
                "agent_id": from_uuid(failed.agent_id, "agt"),
                "knowledge_set_id": from_uuid(set_id, "kset"),
                "reason_code": reason,
            },
        )

    @staticmethod
    async def _pages_by_source(
        conn: AsyncConnection, set_id: uuid.UUID, named: list[SourcePagesWithoutText]
    ) -> dict[str, list[int]]:
        """The pages each named source could not read, keyed by the source's uuid. A source the
        set was not built from is refused: ingestion reports only on what it read."""
        if not named:
            return {}
        pages: dict[str, list[int]] = {}
        for entry in named:
            try:
                key = str(to_uuid(entry.source_id, "ksrc"))
            except ApiError:
                raise ApiError(
                    "request.validation", status=400, details={"field": "pages_without_text"}
                ) from None
            pages[key] = list(entry.pages)
        built = (
            await conn.execute(
                text(
                    f"SELECT count(*) FROM {SCHEMA}.knowledge_set_sources "
                    "WHERE knowledge_set_id = :k AND source_id = ANY(CAST(:s AS uuid[]))"
                ),
                {"k": set_id, "s": list(pages)},
            )
        ).scalar_one()
        if built != len(pages):
            raise ApiError(
                "request.validation", status=400, details={"field": "pages_without_text"}
            )
        return pages

    @staticmethod
    async def _mark_sources(
        conn: AsyncConnection,
        set_id: uuid.UUID,
        status: str,
        pages: dict[str, list[int]] | None = None,
    ) -> None:
        """The draft's sources a set was built from take its outcome, each ready one its own
        token count and the pages it could not read (none unless named) -- only while the set is
        the draft's current set. A source removed since is gone and is not brought back."""
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.knowledge_sources s SET status = :st, token_count = CASE "
                "WHEN :st = 'ready' THEN (SELECT COALESCE(sum(c.tokens), 0) "
                f"FROM {SCHEMA}.knowledge_chunks c "
                "WHERE c.knowledge_set_id = :k AND c.source_id = s.id) ELSE s.token_count END, "
                "pages_without_text = CASE WHEN :st = 'ready' THEN COALESCE(ARRAY("
                "SELECT p.page::int FROM jsonb_array_elements_text("
                "CAST(:pages AS jsonb) -> s.id::text) WITH ORDINALITY AS p(page, n) ORDER BY p.n"
                "), '{}') ELSE s.pages_without_text END "
                f"WHERE s.id IN (SELECT ss.source_id FROM {SCHEMA}.knowledge_set_sources ss "
                "WHERE ss.knowledge_set_id = :k) "
                # Only while this set is the draft's current one: an older set finishing says
                # nothing about sources a newer set now covers.
                f"AND EXISTS (SELECT 1 FROM {SCHEMA}.agents a "
                "WHERE a.id = s.agent_id AND a.knowledge_set_id = :k)"
            ),
            {"st": status, "k": set_id, "pages": json.dumps(pages or {})},
        )

    @staticmethod
    async def _emit(
        conn: AsyncConnection, ctx: TenantContext, event_type: str, payload: dict[str, Any]
    ) -> None:
        """One section 4 event, in the transaction of the change (R10)."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
            ),
            {
                "t": _ten(ctx),
                "type": event_type,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": json.dumps(payload),
            },
        )

    async def _record(self, ctx: TenantContext, action: str, agent_id: str, source: str) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="agent",
                target_id=agent_id,
                before=None,
                after={"source": source},
                at=self._clock(),
                request_id=ctx.request_id,
            ),
        )

    async def _embedding_model(self, ctx: TenantContext) -> ModelRef | None:
        return (await self._defaults.get_defaults(ctx)).embedding_model

    # --- section 3: the draft's knowledge -----------------------------------------------------

    async def get_agent_knowledge(self, ctx: TenantContext, agent_id: str) -> AgentKnowledge:
        self._admit("get_agent_knowledge", ctx)
        await self._authorizer.authorize(ctx, READ, _agent_target(agent_id))
        # The draft's knowledge: for a person who may edit or test the agent (``draft_access``).
        if not await draft_readers(self._authorizer, ctx, [agent_id]):
            raise ApiError("auth.forbidden", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._agent(conn, agent_id, for_update=False)
            sources = (
                await conn.execute(
                    text(
                        f"SELECT {_SOURCE_COLUMNS} FROM {SCHEMA}.knowledge_sources "
                        "WHERE agent_id = :a ORDER BY created_at, id"
                    ),
                    {"a": row.id},
                )
            ).all()
            current = None
            if row.knowledge_set_id is not None:
                found = (
                    await conn.execute(
                        text(f"SELECT {_SET_COLUMNS} FROM {SCHEMA}.knowledge_sets WHERE id = :k"),
                        {"k": row.knowledge_set_id},
                    )
                ).first()
                current = None if found is None else _set(found)
        listed = [_source(s) for s in sources]
        if current is not None and current.status == "failed":
            # The draft's current set is built from exactly its sources now. A set the run-end
            # job failed (its ingestion run ended without completing it) could not mark them --
            # that job writes ``knowledge_sets`` alone (C5) -- so a source still pending is
            # answered by its set's outcome.
            listed = [
                s.model_copy(update={"status": "failed"}) if s.status == "pending" else s
                for s in listed
            ]
        return AgentKnowledge(
            agent_id=from_uuid(row.id, "agt"),
            sources=listed,
            knowledge_set=current,
            mode=None if current is None else current.mode,
            token_count=0 if current is None else current.token_count,
            embedding_model=None if current is None else current.embedding_model,
            status="none" if current is None else current.status,
        )

    async def add_knowledge_source(
        self, ctx: TenantContext, agent_id: str, body: AddKnowledgeSourceRequest
    ) -> KnowledgeSource:
        """A new source on the draft, and the set its sources now build (a new one, ingested)."""
        self._admit("add_knowledge_source", ctx)
        await self._authorizer.authorize(ctx, EDIT, _agent_target(agent_id))
        file_id = None
        file_name = None
        if body.file_id is not None:
            # The ingestion run reads the file; the caller must be able to read it first, or a
            # file id is a way to have a system run read what its builder cannot. Asked of M18
            # under the caller's own credential, before anything is written; a malformed id, a
            # missing file and an unreadable one (another tenant's included) are one answer.
            try:
                file_id = to_uuid(body.file_id, "fil")
                file_name = (await self._files.get_file(ctx, body.file_id)).name[:200]
            except ApiError as exc:
                if exc.code not in ("request.bad_id", "file.not_found", "auth.forbidden"):
                    raise
                raise ApiError("file.not_found", status=404) from None
        model = await self._embedding_model(ctx)
        kind: SourceKind = "text" if body.text is not None else "file" if file_id else "url"
        name = body.name or (body.url or file_name or (body.text or "")[:60]).strip() or kind
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_for_write(conn, ctx, agent_id)
            added = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.knowledge_sources (tenant_id, agent_id, kind, "
                        "name, body, file_id, url, language, created_by) "
                        "VALUES (:t, :a, :kind, :name, :body, :file, :url, :lang, :by) "
                        f"RETURNING {_SOURCE_COLUMNS}"
                    ),
                    {
                        "t": _ten(ctx),
                        "a": row.id,
                        "kind": kind,
                        "name": name[:200],
                        "body": body.text,
                        "file": file_id,
                        "url": body.url,
                        "lang": body.language,
                        "by": ctx.actor.id,
                    },
                )
            ).one()
            payload = await self._point_draft(conn, ctx, row, model)
        source = _source(added)
        try:
            await self._record(ctx, "agents.knowledge_source.added", agent_id, source.id)
        except Exception:
            await self._abandon(ctx, payload)
            raise
        await self._start(ctx, payload)
        return source

    async def remove_knowledge_source(
        self, ctx: TenantContext, agent_id: str, source_id: str
    ) -> None:
        """The source leaves the draft; a set already built from it is untouched (a version may
        pin it), and the draft points at the set its remaining sources build."""
        self._admit("remove_knowledge_source", ctx)
        await self._authorizer.authorize(ctx, EDIT, _agent_target(agent_id))
        model = await self._embedding_model(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_for_write(conn, ctx, agent_id)
            # Read after the draft's own refusals, so a malformed id answers exactly as a missing
            # one does, at the same step.
            source = _id(source_id, "ksrc", "knowledge.source_not_found")
            gone = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.knowledge_sources WHERE id = :s AND agent_id = :a "
                        "RETURNING id"
                    ),
                    {"s": source, "a": row.id},
                )
            ).first()
            if gone is None:
                raise ApiError("knowledge.source_not_found", status=404)
            payload = await self._point_draft(conn, ctx, row, model)
        try:
            await self._record(ctx, "agents.knowledge_source.removed", agent_id, source_id)
        except Exception:
            await self._abandon(ctx, payload)
            raise
        await self._start(ctx, payload)

    # --- section 2: Knowledge ---------------------------------------------------------------

    async def search(
        self,
        ctx: TenantContext,
        knowledge_set_id: str,
        query: str,
        query_vector: list[float] | None,
        top_k: int,
        token_budget: int,
    ) -> SearchResult:
        """ADR 0005 rules 3-6 over one ready set (``search.search_set``)."""
        self._admit("search", ctx)
        set_id = _id(knowledge_set_id, "kset", "knowledge.set_not_found")
        if top_k < 1 or token_budget < 1 or not query or len(query) > MAX_QUERY_CHARS:
            raise ApiError("request.validation", status=400)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        "SELECT agent_id, status, embedding_dimension "
                        f"FROM {SCHEMA}.knowledge_sets WHERE id = :k"
                    ),
                    {"k": set_id},
                )
            ).first()
        if found is None or found.status != "ready":
            raise ApiError("knowledge.set_not_found", status=404)
        if ctx.credential == "run":
            # M1 admits a run only for the set its recorded scope pins (R13).
            await self._authorizer.authorize(ctx, SEARCH, _set_target(knowledge_set_id))
        else:
            await self._authorizer.authorize(ctx, SEARCH)
            owner = from_uuid(found.agent_id, "agt")
            await self._authorizer.authorize(ctx, READ, _agent_target(owner))
            # A person searches from the test panel, over the draft's sets: edit or test rights
            # on the agent (``draft_access``), not ``agent.read`` alone.
            if not await draft_readers(self._authorizer, ctx, [owner]):
                raise ApiError("auth.forbidden", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            return await search_set(
                conn,
                tenant=_ten(ctx),
                knowledge_set=set_id,
                embedding_dimension=found.embedding_dimension,
                query=query,
                query_vector=query_vector,
                top_k=top_k,
                token_budget=token_budget,
                whole_if_small=ctx.credential == "run",
            )

    async def _ingesting(
        self, conn: AsyncConnection, ctx: TenantContext, knowledge_set_id: str
    ) -> Any:
        """The set an ingestion write names, held ``FOR UPDATE`` to the commit, once the caller
        is shown to be its ingestion run. In order: not found (another tenant's included), not
        this run's (``auth.forbidden``), finished (``knowledge.set_immutable``)."""
        set_id = _id(knowledge_set_id, "kset", "knowledge.set_not_found")
        found = (
            await conn.execute(
                text(
                    f"SELECT {_SET_COLUMNS} FROM {SCHEMA}.knowledge_sets WHERE id = :k FOR UPDATE"
                ),
                {"k": set_id},
            )
        ).first()
        if found is None:
            raise ApiError("knowledge.set_not_found", status=404)
        await self._authorizer.authorize(ctx, WRITE, _set_target(knowledge_set_id))
        # Only the run start_run named, recorded under this same row lock (``_start``).
        if found.ingestion_run_id is None or found.ingestion_run_id != ctx.actor.id:
            raise ApiError("auth.forbidden", status=403)
        if found.status != "building":
            raise ApiError("knowledge.set_immutable", status=409)
        return found

    async def ingestion_reads(self, ctx: TenantContext, run_id: str, file_id: str) -> bool:
        """Whether ``run_id`` is building a set now that has ``file_id`` among its sources. Asked
        by M18 before it gives a run a file its run does not own.

        The set is locked ``FOR SHARE``, so a run claimed before ``_start`` has recorded it waits
        for that record, as ``_ingesting`` does."""
        async with scoped_transaction(self._engine, ctx) as conn:
            building = (
                await conn.execute(
                    text(
                        f"SELECT k.ingestion_run_id FROM {SCHEMA}.knowledge_sets k "
                        "WHERE k.status = 'building' AND EXISTS (SELECT 1 "
                        f"FROM {SCHEMA}.knowledge_set_sources ks JOIN {SCHEMA}.knowledge_sources s "
                        "ON s.tenant_id = ks.tenant_id AND s.id = ks.source_id "
                        "WHERE ks.tenant_id = k.tenant_id AND ks.knowledge_set_id = k.id "
                        "AND s.agent_id = k.agent_id AND s.file_id = :f) FOR SHARE OF k"
                    ),
                    {"f": to_uuid(file_id, "fil")},
                )
            ).all()
        return any(r.ingestion_run_id == run_id for r in building)

    async def write_chunks(
        self, ctx: TenantContext, knowledge_set_id: str, chunks: Sequence[KnowledgeChunkIn]
    ) -> None:
        """Ingestion writes chunks (rule 2); ``knowledge.set_immutable`` once the set is finished.
        A chunk names one of the set's recorded sources; its ``tsv`` is built here with that
        source's language. Writing the same chunk again while building replaces it (a retry)."""
        self._admit("write_chunks", ctx)
        if not chunks or len(chunks) > MAX_CHUNKS_PER_CALL:
            raise ApiError("request.validation", status=400, details={"field": "chunks"})
        async with scoped_transaction(self._engine, ctx) as conn:
            found = await self._ingesting(conn, ctx, knowledge_set_id)
            languages = {
                r.source_id: r.language
                for r in (
                    await conn.execute(
                        text(
                            f"SELECT source_id, language FROM {SCHEMA}.knowledge_set_sources "
                            "WHERE knowledge_set_id = :k"
                        ),
                        {"k": found.id},
                    )
                ).all()
            }
            for n, chunk in enumerate(chunks):
                try:
                    source = to_uuid(chunk.source_id, "ksrc")
                except ApiError:
                    source = None
                if source is None or source not in languages:
                    raise ApiError(
                        "request.validation",
                        status=400,
                        details={"field": f"chunks[{n}].source_id"},
                    )
                embedding = None if chunk.embedding is None else vector_literal(chunk.embedding)
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.knowledge_chunks (tenant_id, knowledge_set_id, "
                        "source_id, chunk_no, text, tokens, tsv, embedding, embedding_model) "
                        "VALUES (:t, :k, :s, :n, :text, :tokens, "
                        "to_tsvector(CAST(:lang AS regconfig), :text), CAST(:e AS halfvec), :m) "
                        "ON CONFLICT (tenant_id, knowledge_set_id, source_id, chunk_no) DO UPDATE "
                        "SET text = EXCLUDED.text, tokens = EXCLUDED.tokens, tsv = EXCLUDED.tsv, "
                        "embedding = EXCLUDED.embedding, embedding_model = EXCLUDED.embedding_model"
                    ),
                    {
                        "t": _ten(ctx),
                        "k": found.id,
                        "s": source,
                        "n": chunk.chunk_no,
                        "text": chunk.text,
                        "tokens": chunk.tokens,
                        "lang": languages[source],
                        "e": embedding,
                        "m": chunk.embedding_model,
                    },
                )

    async def complete_set(
        self, ctx: TenantContext, knowledge_set_id: str, outcome: CompleteKnowledgeSetRequest
    ) -> KnowledgeSet:
        """Ingestion finishes the set, once: ready with its token count and embedding model, or
        failed with a reason. A ready set's chunks must agree with what it reports: every chunk
        embedded with the named model at the named dimension, or none embedded at all."""
        self._admit("complete_set", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = await self._ingesting(conn, ctx, knowledge_set_id)
            if not outcome.ok:
                assert outcome.reason_code is not None
                await self._fail(conn, ctx, found.id, outcome.reason_code)
            else:
                facts = (
                    await conn.execute(
                        text(
                            "SELECT count(*) AS total, count(embedding) AS embedded, "
                            "COALESCE(sum(tokens), 0) AS tokens, "
                            "count(*) FILTER (WHERE embedding IS NOT NULL AND "
                            "(embedding_model IS DISTINCT FROM :m "
                            "OR vector_dims(embedding) IS DISTINCT FROM :d)) AS strays "
                            f"FROM {SCHEMA}.knowledge_chunks WHERE knowledge_set_id = :k"
                        ),
                        {
                            "k": found.id,
                            "m": outcome.embedding_model,
                            "d": outcome.embedding_dimension,
                        },
                    )
                ).one()
                agrees = (
                    facts.embedded == 0
                    if outcome.embedding_model is None
                    else facts.embedded == facts.total and facts.strays == 0 and facts.total > 0
                )
                if not agrees:
                    raise ApiError(
                        "request.validation", status=400, details={"field": "embedding_model"}
                    )
                # The larger of the two counts: a set reported smaller than its chunks would put
                # more text in the prompt than the mode decision was made for.
                tokens = max(int(outcome.token_count), int(facts.tokens))
                mode = _mode_hint(tokens)
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.knowledge_sets SET status = 'ready', token_count = :n, "
                        "mode = :mode, embedding_model = :m, embedding_dimension = :d, "
                        "finished_at = now() WHERE id = :k"
                    ),
                    {
                        "n": tokens,
                        "mode": mode,
                        "m": outcome.embedding_model,
                        "d": outcome.embedding_dimension,
                        "k": found.id,
                    },
                )
                pages = await self._pages_by_source(conn, found.id, outcome.pages_without_text)
                await self._mark_sources(conn, found.id, "ready", pages)
                await self._emit(
                    conn,
                    ctx,
                    EVENT_READY,
                    {
                        "agent_id": from_uuid(found.agent_id, "agt"),
                        "knowledge_set_id": from_uuid(found.id, "kset"),
                        "mode": mode,
                        "embedded": outcome.embedding_model is not None,
                    },
                )
            done = (
                await conn.execute(
                    text(f"SELECT {_SET_COLUMNS} FROM {SCHEMA}.knowledge_sets WHERE id = :k"),
                    {"k": found.id},
                )
            ).one()
        return _set(done)


class OrchestratorIngestion:
    """``IngestionRuns`` over M9's ``start_run`` on oaf-orchestrator's internal listener, under the
    editor's own credential (M9 section 2 admits ``api`` with a session or an API key).

    The definition is ``DefinitionRef(kind="system", id=<the agent>, version=1,
    system_task="knowledge_ingestion")``: a system task has no published versions, and the kernel's
    ``DefinitionRef`` requires one for every kind but ``agent``, so the version is 1 and means
    nothing. The idempotency key is the set's, so a retried start never builds it twice.
    """

    def __init__(self, client: Any) -> None:
        self._client = client

    async def start_ingestion(self, ctx: TenantContext, payload: IngestionInput) -> str:
        key = f"knowledge_ingestion:{payload.knowledge_set_id}"
        request = StartRunRequest(
            definition=DefinitionRef(
                kind="system",
                id=payload.agent_id,
                version=1,
                system_task="knowledge_ingestion",
            ),
            input=payload.model_dump(mode="json"),
            idempotency_key=key,
        )
        with bind_credential(ctx), idempotency_key(key):
            run = await self._client.start_run(request)
        return str(run.id)
