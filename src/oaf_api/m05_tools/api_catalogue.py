# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's API catalogue: curated, shipped APIs a workspace turns into tools (contract M05 section 3
*API catalogue* and *Amendments (2026-11-27, OpenAgenticFramework#598)*, part B).

**What is stored, and how it is pinned** (B2). The entries are rows of the installation table
``m05_tools.api_catalogue``, written only by migrations (``0021_api_catalogue`` writes GitHub's).
Each names the ``sha256:`` digest of the exact bytes of its document, which ships inside this
package (``shipped_apis/<slug>.openapi.json``); nothing is fetched at run time. **The document is
hashed again before any use** (``ShippedDocuments``), and an entry whose document does not hash to
its row's digest is not listed, not described and not importable: a catalogue that cannot prove
what it ships ships nothing. Which entries failed is logged once per process.

**Per workspace** (``api_catalogue_settings``): whether an entry is on, and a revision that starts
at 1 with no row (M09's ``ConfirmedCall.revision`` is at least 1) and grows by one on every change
of ``enabled``. An entry turned off is listed only to a tenant admin, refuses import
(``api_catalogue.entry_disabled``), and ``approval_view`` reports it not eligible for the first
build's waiver.

**One import per entry and connection** (B3). The workspace holds at most one live import per
(slug, connection or none), held by a unique index; a second import of the pair adds the chosen
operations to it (a new snapshot of the union). Imports of one entry are serialised per workspace
with a transaction-scoped advisory lock (class ``IMPORT_LOCK_CLASS``). The document parsed is the
shipped copy, through the same ``parse_document`` and bounds as a document import, and every
descriptor carries its HTTP call, the document digest, the slug and the entry's keywords.
**After the shipped digest changed, an extension is refused** (``openapi_import.document_changed``)
unless the request names every operation the import still holds: a full re-import, whose approval
lists every operation, so a changed descriptor is never registered for an operation nobody
approved.

**From the assistant** (B3). ``run (on-behalf-of)`` must name an ``approved_action_id``, used up
through ``M09.consume_approved_action``. M09 is another process, so the consume and the import are
made idempotent on the action id through a claim row (``catalogue_import_claims``):

1. **Claim**, in one transaction with the row locked: written if absent; refused when it carries
   another content hash (``pending_action.changed_since_approval``) or another run
   (``pending_action.already_used``); deleted (unless done) and refused when the entry's settings
   revision or shipped digest moved since, or the entry was turned off; a ``done`` row answers its
   import, with no second consume.
2. **Consume.** Any refusal but ``already_used`` deletes a row this call wrote and is answered.
   ``already_used`` alone proves nothing about this request, so the action is read back under the
   same run credential and the call goes on only when this run created it for this exact call at
   the claim's revision with this content hash: an earlier attempt used it and failed before step 3.
3. **Import**, in one transaction that locks the claim row ``FOR UPDATE`` and rechecks it is still
   ``claimed`` (and the entry unchanged): the import and the claim set ``done`` commit together, so
   two concurrent calls with one action end with exactly one import.
"""

import hashlib
import json
import logging
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from typing import Any, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m05_tools import (
    CATALOGUE_TARGET_KIND,
    IMPORT_OPERATION_ID,
    ApiCatalogueEntry,
    ApiCatalogueEntryDetail,
    ApiCatalogueImportRef,
    ApiCatalogueSettingsIn,
    CatalogueImportIn,
    CatalogueImportView,
    CatalogueOperation,
    catalogue_import_hash,
    first_build_eligible,
    query_words,
    search_score,
)
from oaf_kernel.contracts.m05_tools import ERROR_CODES as M05_CODES
from oaf_kernel.contracts.m09_orchestrator import ERROR_CODES as M09_CODES
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall, PendingAction
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.openapi_import import (
    IMPORT_MANAGE,
    USE,
    OpenApiImports,
    _Invalid,
    _Unknown,
    load_document,
    parse_document,
    with_call,
)
from oaf_api.m05_tools.service import ConnectionAudit, ConnectionAuthorizer

__all__ = [
    "CATALOGUE_MANAGE",
    "CATALOGUE_OPERATIONS",
    "CatalogueApprovals",
    "CatalogueDocuments",
    "PostgresApiCatalogue",
    "ShippedDocuments",
]

logger = logging.getLogger(__name__)

SCHEMA = "m05_tools"
#: ``updateApiCatalogueEntrySettings``: a tenant admin's session only (M05 B3).
CATALOGUE_MANAGE = "api_catalogue.manage"
#: ``pg_advisory_xact_lock(IMPORT_LOCK_CLASS, hashtext(tenant:slug))``: one catalogue import of an
#: entry at a time per workspace. Classes 1 to 5 and 9 are M1's, M3's and the trust policy's.
IMPORT_LOCK_CLASS = 11
#: The operation M1 confines the assistant's run to for each M05 action it may take (R20; the
#: registry's operation table): its catalogue import, through ``allowed_operations``.
CATALOGUE_OPERATIONS = {"importApiFromCatalogue": IMPORT_MANAGE}

_READ_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
_IMPORT_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})


def _error(code: str, **details: Any) -> ApiError:
    status = M05_CODES.get(code) or M09_CODES.get(code) or 400
    return ApiError(code, status=status, details=details or None)


class CatalogueDocuments(Protocol):
    """The shipped document of an entry: its bytes when they hash to ``digest``, else ``None``."""

    def document(self, slug: str, digest: str) -> bytes | None: ...


class ShippedDocuments:
    """``shipped_apis/<slug>.openapi.json`` from this package, hashed on every read (the files are
    small and read rarely); a mismatch is logged once per slug and digest."""

    def __init__(self) -> None:
        self._warned: set[tuple[str, str]] = set()

    def document(self, slug: str, digest: str) -> bytes | None:
        try:
            body = (
                resources.files(__package__)
                .joinpath("shipped_apis", f"{slug}.openapi.json")
                .read_bytes()
            )
        except (FileNotFoundError, OSError):
            body = None
        if body is not None and "sha256:" + hashlib.sha256(body).hexdigest() == digest:
            return body
        if (slug, digest) not in self._warned:
            self._warned.add((slug, digest))
            logger.error(
                "API catalogue entry %s is not listed: its shipped document does not hash to %s",
                slug,
                digest,
            )
        return None


class CatalogueApprovals(Protocol):
    """``M09.consume_approved_action`` and ``M09.get_pending_action`` under the caller's run."""

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None: ...

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction: ...


@dataclass(frozen=True)
class _Entry:
    detail: ApiCatalogueEntryDetail  # per-workspace fields not yet filled
    document: bytes
    default_enabled: bool

    @property
    def slug(self) -> str:
        return self.detail.slug

    @property
    def digest(self) -> str:
        return self.detail.document_digest


@dataclass(frozen=True)
class _ImportRow:
    row_id: uuid.UUID
    connection_id: uuid.UUID | None
    catalogue_connection: uuid.UUID | None
    operations: tuple[str, ...]
    document_digest: str | None


@dataclass(frozen=True)
class _Claim:
    content_hash: str
    created_by_run: str
    settings_revision: int
    document_digest: str
    state: str
    openapi_import_id: uuid.UUID | None


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _loaded(value: Any) -> Any:
    return json.loads(value) if isinstance(value, str) else value


def _connection_target(connection_id: str) -> Target:
    return Target(ref=TargetRef(kind="connection", id=connection_id))


class PostgresApiCatalogue:
    """``ApiCatalogue`` (M05 section 2) over ``m05_tools`` (the module docstring is the design)."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: ConnectionAudit,
        authorizer: ConnectionAuthorizer,
        imports: OpenApiImports,
        *,
        documents: CatalogueDocuments | None = None,
        approvals: CatalogueApprovals | None = None,
    ) -> None:
        """``approvals`` is M9; without it an assistant's import answers ``platform.unavailable``
        and nothing else changes."""
        self._engine = engine
        self._audit = audit
        self._authorizer = authorizer
        self._imports = imports
        self._documents: CatalogueDocuments = documents or ShippedDocuments()
        self._approvals = approvals

    def use_approvals(self, approvals: CatalogueApprovals) -> None:
        self._approvals = approvals

    # --- reading the catalogue -------------------------------------------------------------------

    def _entry_of(self, row: Any) -> _Entry | None:
        """A row as an entry, or ``None`` when its shipped document does not prove its digest."""
        document = self._documents.document(row.slug, row.document_digest)
        if document is None:
            return None
        detail = ApiCatalogueEntryDetail(
            slug=row.slug,
            title=row.title,
            description=row.description,
            server_host=row.server_host,
            keywords=tuple(row.keywords or ()),
            enabled=bool(row.default_enabled),
            settings_revision=1,
            document_digest=row.document_digest,
            operations=tuple(CatalogueOperation.model_validate(o) for o in _loaded(row.operations)),
            connection_kinds=tuple(row.connection_kinds or ()),
        )
        return _Entry(detail, document, bool(row.default_enabled))

    _ENTRY_COLUMNS = (
        "slug, title, description, keywords, server_host, document_digest, operations, "
        "connection_kinds, default_enabled"
    )

    async def _entries(self, conn: AsyncConnection) -> list[_Entry]:
        rows = (
            await conn.execute(
                text(f"SELECT {self._ENTRY_COLUMNS} FROM {SCHEMA}.api_catalogue ORDER BY slug")
            )
        ).all()
        return [e for e in (self._entry_of(r) for r in rows) if e is not None]

    async def _entry(self, conn: AsyncConnection, slug: str) -> _Entry:
        row = (
            await conn.execute(
                text(f"SELECT {self._ENTRY_COLUMNS} FROM {SCHEMA}.api_catalogue WHERE slug = :s"),
                {"s": slug},
            )
        ).first()
        entry = None if row is None else self._entry_of(row)
        if entry is None:
            raise _error("api_catalogue.not_found")
        return entry

    @staticmethod
    async def _lock_entry(conn: AsyncConnection, ctx: TenantContext, slug: str) -> None:
        """One change of an entry's setting or imports at a time per workspace (re-entrant within
        a transaction): a first setting has no row to lock, and an import must see the setting
        that holds when it commits."""
        await conn.execute(
            text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"),
            {"c": IMPORT_LOCK_CLASS, "k": f"{ctx.tenant_id}:{slug}"},
        )

    @staticmethod
    async def _settings(
        conn: AsyncConnection, entry: _Entry, *, lock: bool = False
    ) -> tuple[bool, int]:
        row = (
            await conn.execute(
                text(
                    f"SELECT enabled, revision FROM {SCHEMA}.api_catalogue_settings "
                    "WHERE slug = :s" + (" FOR UPDATE" if lock else "")
                ),
                {"s": entry.slug},
            )
        ).first()
        if row is None:
            return entry.default_enabled, 1
        return bool(row.enabled), int(row.revision)

    @staticmethod
    async def _import_rows(conn: AsyncConnection, slug: str) -> list[_ImportRow]:
        rows = (
            await conn.execute(
                text(
                    "SELECT id, connection_id, catalogue_connection, operations, document_digest "
                    f"FROM {SCHEMA}.openapi_imports WHERE catalogue_entry = :s "
                    "AND deleted_at IS NULL ORDER BY id"
                ),
                {"s": slug},
            )
        ).all()
        return [
            _ImportRow(
                r.id,
                r.connection_id,
                r.catalogue_connection,
                tuple(r.operations or ()),
                r.document_digest,
            )
            for r in rows
        ]

    async def _is_admin(self, ctx: TenantContext) -> bool:
        if ctx.credential not in ("session", "api_key"):
            return False
        try:
            await self._authorizer.authorize(ctx, CATALOGUE_MANAGE)
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                return False
            raise
        return True

    async def _may_use(self, ctx: TenantContext, connection_ids: Sequence[str]) -> set[str]:
        if not connection_ids:
            return set()
        allowed = await self._authorizer.filter_authorized(
            ctx, USE, [_connection_target(c) for c in connection_ids]
        )
        return {t.ref.id for t in allowed}

    async def _view(
        self, ctx: TenantContext, conn: AsyncConnection, entry: _Entry
    ) -> ApiCatalogueEntryDetail:
        """The entry as the caller sees it: the workspace's setting, imports and addable keys."""
        enabled, revision = await self._settings(conn, entry)
        rows = [
            r
            for r in await self._import_rows(conn, entry.slug)
            # A connection-backed import whose connection was deleted reaches nothing.
            if r.catalogue_connection is None or r.connection_id is not None
        ]
        named = [from_uuid(r.connection_id, "conn") for r in rows if r.connection_id is not None]
        usable = await self._may_use(ctx, named)
        known = {op.key for op in entry.detail.operations}
        refs: list[ApiCatalogueImportRef] = []
        for r in rows:
            conn_id = None if r.connection_id is None else from_uuid(r.connection_id, "conn")
            refs.append(
                ApiCatalogueImportRef(
                    openapi_import_id=from_uuid(r.row_id, "opi"),
                    connection_id=conn_id,
                    usable=conn_id is None or conn_id in usable,
                    operations=tuple(sorted(set(r.operations) & known)),
                )
            )
        public = next((ref for ref in refs if ref.connection_id is None), None)
        in_public = set(public.operations) if public is not None else set()
        in_usable: set[str] = set()
        for ref in refs:
            if ref.connection_id is not None and ref.usable:
                in_usable |= set(ref.operations)
        ops = entry.detail.operations
        return entry.detail.model_copy(
            update={
                "enabled": enabled,
                "settings_revision": revision,
                "imports": tuple(refs),
                "addable_public": tuple(
                    op.key for op in ops if not op.needs_connection and op.key not in in_public
                ),
                "addable_with_connection": tuple(op.key for op in ops if op.key not in in_usable),
            }
        )

    @staticmethod
    def _summary(view: ApiCatalogueEntryDetail) -> ApiCatalogueEntry:
        return ApiCatalogueEntry.model_validate(
            view.model_dump(exclude={"operations", "connection_kinds"})
        )

    @staticmethod
    def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
        if ctx.credential not in kinds:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def list_entries(
        self, ctx: TenantContext, q: str | None, params: PageParams
    ) -> Page[ApiCatalogueEntry]:
        """``listApiCatalogue``: entries in slug order, matched by the word rule of ``find_tools``
        when ``q`` is given; an entry the workspace turned off is listed to a tenant admin only."""
        self._admit(ctx, _READ_KINDS)
        offset = 0
        if params.cursor is not None:
            found = decode_cursor(params.cursor, ctx).get("o")
            if not isinstance(found, int) or isinstance(found, bool) or found < 0:
                raise ApiError("request.bad_cursor", status=400)
            offset = found
        words = query_words(q)
        admin = await self._is_admin(ctx)
        rows: list[ApiCatalogueEntry] = []
        async with scoped_transaction(self._engine, ctx) as conn:
            for entry in await self._entries(conn):
                view = await self._view(ctx, conn, entry)
                if not view.enabled and not admin:
                    continue
                texts = (view.slug, view.title, view.description)
                if words and search_score(words, texts, view.keywords) == 0:
                    continue
                rows.append(self._summary(view))
        more = offset + params.limit < len(rows)
        cursor = encode_cursor({"o": offset + params.limit}, ctx) if more else None
        return Page[ApiCatalogueEntry](
            items=rows[offset : offset + params.limit], next_cursor=cursor
        )

    async def get_entry(self, ctx: TenantContext, slug: str) -> ApiCatalogueEntryDetail:
        """``getApiCatalogueEntry``; a turned-off entry is ``api_catalogue.not_found`` to anyone
        but a tenant admin's session or key."""
        self._admit(ctx, _READ_KINDS)
        admin = await self._is_admin(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            view = await self._view(ctx, conn, await self._entry(conn, slug))
        if not view.enabled and not admin:
            raise _error("api_catalogue.not_found")
        return view

    # --- the workspace's setting -----------------------------------------------------------------

    async def update_settings(
        self, ctx: TenantContext, slug: str, body: ApiCatalogueSettingsIn
    ) -> ApiCatalogueEntry:
        """``updateApiCatalogueEntrySettings``: a tenant admin's session only. A change adds one to
        the revision and is audited (``before``/``after`` ``{enabled}``) with its event, in one
        transaction; a write of the same value changes nothing and records nothing."""
        self._admit(ctx, frozenset({"session"}))
        await self._authorizer.authorize(ctx, CATALOGUE_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._lock_entry(conn, ctx, slug)
            entry = await self._entry(conn, slug)
            enabled, revision = await self._settings(conn, entry, lock=True)
            if enabled != body.enabled:
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.api_catalogue_settings (tenant_id, slug, enabled, "
                        "revision, changed_by) VALUES (:t, :s, :e, :r, :by) "
                        "ON CONFLICT (tenant_id, slug) DO UPDATE SET enabled = :e, revision = :r, "
                        "changed_by = :by, changed_at = now()"
                    ),
                    {
                        "t": _ten(ctx),
                        "s": slug,
                        "e": body.enabled,
                        "r": revision + 1,
                        "by": ctx.actor.id,
                    },
                )
                await self._record(
                    conn,
                    ctx,
                    "tools.api_catalogue.entry_updated",
                    "api_catalogue_entry",
                    slug,
                    {"enabled": enabled},
                    {"enabled": body.enabled},
                )
                await self._imports._emit(
                    conn,
                    ctx,
                    "tools.api_catalogue.entry_updated",
                    {"slug": slug, "enabled": body.enabled},
                )
            view = await self._view(ctx, conn, entry)
        return self._summary(view)

    async def _record(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        target_kind: str,
        target_id: str,
        before: Mapping[str, Any] | None,
        after: Mapping[str, Any] | None,
    ) -> None:
        published = current_connection.set(conn)
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=action,
                    target_kind=target_kind,
                    target_id=target_id,
                    before=None if before is None else dict(before),
                    after=None if after is None else dict(after),
                    at=datetime.now(UTC),
                    request_id=ctx.request_id,
                ),
            )
        finally:
            current_connection.reset(published)

    # --- the approval M9 stores ------------------------------------------------------------------

    async def approval_view(
        self, ctx: TenantContext, slug: str, revision: int, body: CatalogueImportIn
    ) -> CatalogueImportView:
        """For M09's ``assistant_change`` on target kind ``api_catalogue_entry`` (R26), under the
        creating run's credential: the content hash the confirmed call must recompute, the card's
        text, and whether the first build's waiver may answer it. A stale ``revision`` is
        ``pending_action.changed_since_approval``, never rendered."""
        self._admit(ctx, frozenset({"run"}))
        async with scoped_transaction(self._engine, ctx) as conn:
            entry = await self._entry(conn, slug)
            enabled, current = await self._settings(conn, entry)
            connection_name = None
            if body.connection_id is not None:
                found = None
                try:
                    found = (
                        await conn.execute(
                            text(f"SELECT name FROM {SCHEMA}.connections WHERE id = :id"),
                            {"id": to_uuid(body.connection_id, "conn")},
                        )
                    ).first()
                except ApiError:
                    found = None
                connection_name = body.connection_id if found is None else found.name
        if revision != current:
            raise _error("pending_action.changed_since_approval")
        detail = entry.detail
        lines = [f"Add {detail.title} ({detail.server_host}) as tools:"]
        by_key = {op.key: op for op in detail.operations}
        for key in sorted(set(body.operations)):
            op = by_key.get(key)
            lines.append(f"- {op.method} {op.path}: {op.summary}" if op else f"- {key}")
        lines.append(
            "No connection: public data only."
            if body.connection_id is None
            else f"Connection: {connection_name}"
        )
        return CatalogueImportView(
            content_hash=self._hash(entry, body),
            diff="\n".join(lines),
            first_build_eligible=first_build_eligible(
                detail.model_copy(update={"enabled": enabled}),
                body.operations,
                body.connection_id,
            ),
        )

    @staticmethod
    def _hash(entry: _Entry, body: CatalogueImportIn) -> str:
        return catalogue_import_hash(
            slug=entry.slug,
            document_digest=entry.digest,
            operations=body.operations,
            connection_id=body.connection_id,
            for_target_id=body.for_target_id,
        )

    # --- importing -------------------------------------------------------------------------------

    async def _check(
        self, ctx: TenantContext, entry: _Entry, body: CatalogueImportIn
    ) -> tuple[uuid.UUID | None, str | None]:
        """The request against the entry and the named connection, before anything changes:
        the connection's row id and kind, or ``(None, None)`` for a public import."""
        by_key = {op.key: op for op in entry.detail.operations}
        if any(key not in by_key for key in body.operations):
            raise _error("openapi_import.unknown_operation")
        if body.connection_id is None:
            if any(by_key[k].needs_connection for k in body.operations):
                raise _error(
                    "api_catalogue.connection_required",
                    connection_kinds=list(entry.detail.connection_kinds),
                )
            return None, None
        try:
            row_id = to_uuid(body.connection_id, "conn")
        except ApiError:
            raise _error("connection.not_found") from None
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT kind, secret_hosts, allows_imported_operations "
                        f"FROM {SCHEMA}.connections WHERE id = :id"
                    ),
                    {"id": row_id},
                )
            ).first()
        if row is None:
            raise _error("connection.not_found")
        try:
            await self._authorizer.authorize(ctx, USE, _connection_target(body.connection_id))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise _error("connection.use_forbidden") from None
            raise
        if row.kind not in entry.detail.connection_kinds:
            raise _error(
                "api_catalogue.connection_required",
                connection_kinds=list(entry.detail.connection_kinds),
            )
        if entry.detail.server_host not in (row.secret_hosts or ()):
            raise _error("connection.host_not_allowed")
        if not row.allows_imported_operations:
            raise _error("connection.imports_not_allowed")
        return row_id, str(row.kind)

    async def import_entry(self, ctx: TenantContext, slug: str, body: CatalogueImportIn) -> str:
        """``importApiFromCatalogue``: the workspace's one import of this entry for this
        connection (or none), created or extended; its ``opi_`` id."""
        self._admit(ctx, _IMPORT_KINDS)
        await self._authorizer.authorize(ctx, IMPORT_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            entry = await self._entry(conn, slug)
            enabled, revision = await self._settings(conn, entry)
        if not enabled:
            raise _error("api_catalogue.entry_disabled")
        connection_row, kind = await self._check(ctx, entry, body)
        if ctx.credential != "run":
            async with scoped_transaction(self._engine, ctx) as conn:
                found = await self._import(conn, ctx, entry, body, connection_row, kind)
            return from_uuid(found, "opi")
        return await self._approved_import(ctx, entry, revision, body, connection_row, kind)

    async def _approved_import(
        self,
        ctx: TenantContext,
        entry: _Entry,
        revision: int,
        body: CatalogueImportIn,
        connection_row: uuid.UUID | None,
        kind: str | None,
    ) -> str:
        action_id = body.approved_action_id
        if action_id is None:
            raise _error("pending_action.not_approved")
        if self._approvals is None:
            raise ApiError("platform.unavailable", status=503)
        content_hash = self._hash(entry, body)
        # 1. Claim.
        refusal: str | None = None
        async with scoped_transaction(self._engine, ctx) as conn:
            wrote = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.catalogue_import_claims (tenant_id, "
                        "approved_action_id, slug, content_hash, created_by_run, "
                        "settings_revision, document_digest, state) "
                        "VALUES (:t, :a, :s, :h, :run, :rev, :d, 'claimed') "
                        "ON CONFLICT (tenant_id, approved_action_id) DO NOTHING "
                        "RETURNING approved_action_id"
                    ),
                    {
                        "t": _ten(ctx),
                        "a": action_id,
                        "s": entry.slug,
                        "h": content_hash,
                        "run": ctx.actor.id,
                        "rev": revision,
                        "d": entry.digest,
                    },
                )
            ).first() is not None
            claim = await self._claim(conn, action_id)
            assert claim is not None
            if claim.content_hash != content_hash:
                refusal = "pending_action.changed_since_approval"
            elif claim.created_by_run != ctx.actor.id:
                refusal = "pending_action.already_used"
            else:
                refusal = await self._moved(conn, entry.slug, claim)
                if refusal is not None and claim.state != "done":
                    await self._drop_claim(conn, action_id)
                elif refusal is None and claim.state == "done":
                    assert claim.openapi_import_id is not None
                    return from_uuid(claim.openapi_import_id, "opi")
        if refusal is not None:
            raise _error(refusal)
        # 2. Consume.
        call = ConfirmedCall(
            operation_id=IMPORT_OPERATION_ID,
            target_kind=CATALOGUE_TARGET_KIND,
            target_id=entry.slug,
            revision=claim.settings_revision,
        )
        try:
            await self._approvals.consume_approved_action(ctx, action_id, call, content_hash)
        except ApiError as exc:
            used_for_this = exc.code == "pending_action.already_used" and await self._used_for(
                ctx, action_id, call, content_hash
            )
            if not used_for_this:
                # Only M9's refusal releases the claim. Any other failure (M9 away, a timeout)
                # says nothing about the action, and a concurrent call may already have used it
                # and be about to import; the claim stays for the retry to finish.
                if wrote and exc.code.startswith("pending_action."):
                    async with scoped_transaction(self._engine, ctx) as conn:
                        await self._drop_claim(conn, action_id, only_claimed=True)
                if exc.code == "pending_action.not_found":
                    raise _error("pending_action.not_approved") from None
                raise
        await self._after_consume()
        # 3. Import, under the claim row's lock.
        async with scoped_transaction(self._engine, ctx) as conn:
            current = await self._claim(conn, action_id, lock=True)
            await self._lock_entry(conn, ctx, entry.slug)
            if current is None or not self._same_claim(current, claim):
                # Gone, or deleted and written again since step 1 (a settings change in between
                # drops it, and a later call may write a new one): the row locked is not the
                # approval this call consumed, so it imports nothing.
                refusal = "pending_action.changed_since_approval"
            elif current.state == "done":
                assert current.openapi_import_id is not None
                return from_uuid(current.openapi_import_id, "opi")
            else:
                refusal = await self._moved(conn, entry.slug, current)
                if refusal is None:
                    fresh = await self._entry(conn, entry.slug)
                    found = await self._import(conn, ctx, fresh, body, connection_row, kind)
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.catalogue_import_claims SET state = 'done', "
                            "openapi_import_id = :i WHERE approved_action_id = :a"
                        ),
                        {"i": found, "a": action_id},
                    )
                    return from_uuid(found, "opi")
                await self._drop_claim(conn, action_id)
        raise _error(refusal)

    @staticmethod
    def _same_claim(current: _Claim, consumed: _Claim) -> bool:
        """Whether the claim row locked in step 3 is the one step 2 consumed against: the same
        content hash, creating run, settings revision and document digest, and still ``claimed``
        (or ``done``, by a concurrent call with that same claim)."""
        return current.state in ("claimed", "done") and (
            current.content_hash,
            current.created_by_run,
            current.settings_revision,
            current.document_digest,
        ) == (
            consumed.content_hash,
            consumed.created_by_run,
            consumed.settings_revision,
            consumed.document_digest,
        )

    async def _after_consume(self) -> None:
        """Between the consume and the import: nothing here; a test overrides it to lose the
        answer at exactly that point."""

    @staticmethod
    async def _claim(conn: AsyncConnection, action_id: str, *, lock: bool = False) -> _Claim | None:
        row = (
            await conn.execute(
                text(
                    "SELECT content_hash, created_by_run, settings_revision, document_digest, "
                    f"state, openapi_import_id FROM {SCHEMA}.catalogue_import_claims "
                    "WHERE approved_action_id = :a" + (" FOR UPDATE" if lock else "")
                ),
                {"a": action_id},
            )
        ).first()
        if row is None:
            return None
        return _Claim(
            row.content_hash,
            row.created_by_run,
            int(row.settings_revision),
            row.document_digest,
            row.state,
            row.openapi_import_id,
        )

    @staticmethod
    async def _drop_claim(
        conn: AsyncConnection, action_id: str, *, only_claimed: bool = False
    ) -> None:
        await conn.execute(
            text(
                f"DELETE FROM {SCHEMA}.catalogue_import_claims WHERE approved_action_id = :a "
                "AND state = 'claimed'"
                if only_claimed
                else f"DELETE FROM {SCHEMA}.catalogue_import_claims "
                "WHERE approved_action_id = :a AND state <> 'done'"
            ),
            {"a": action_id},
        )

    async def _moved(self, conn: AsyncConnection, slug: str, claim: _Claim) -> str | None:
        """Why the entry no longer matches what the approval confirmed, or ``None``."""
        try:
            entry = await self._entry(conn, slug)
        except ApiError:
            return "pending_action.changed_since_approval"
        enabled, revision = await self._settings(conn, entry)
        if not enabled:
            return "api_catalogue.entry_disabled"
        if (revision, entry.digest) != (claim.settings_revision, claim.document_digest):
            return "pending_action.changed_since_approval"
        return None

    async def _used_for(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> bool:
        """Whether a used action was used for exactly this request by this run (step 2)."""
        assert self._approvals is not None
        try:
            action = await self._approvals.get_pending_action(ctx, action_id)
        except ApiError:
            return False
        confirms = action.confirms
        return (
            action.kind == "assistant_change"
            and action.created_by_kind == "run"
            and action.created_by_run == ctx.actor.id
            and action.status == "approved"
            and confirms is not None
            and (confirms.operation_id, confirms.target_kind, confirms.target_id, confirms.revision)
            == (call.operation_id, call.target_kind, call.target_id, call.revision)
            and action.content_hash == content_hash
        )

    async def _import(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        entry: _Entry,
        body: CatalogueImportIn,
        connection_row: uuid.UUID | None,
        kind: str | None,
    ) -> uuid.UUID:
        """The import of B3 inside ``conn``: created, or extended to the union of operations.
        Refuses an extension after the shipped digest changed unless it names every held
        operation the entry still ships."""
        await self._lock_entry(conn, ctx, entry.slug)
        enabled, _ = await self._settings(conn, entry)
        if not enabled:  # turned off since the request was checked
            raise _error("api_catalogue.entry_disabled")
        if connection_row is not None:
            # Checked again under a share lock, so a host taken out of ``secret_hosts`` or
            # imported operations turned off since the request was checked stops the import.
            row = (
                await conn.execute(
                    text(
                        "SELECT secret_hosts, allows_imported_operations "
                        f"FROM {SCHEMA}.connections WHERE id = :id FOR SHARE"
                    ),
                    {"id": connection_row},
                )
            ).first()
            if row is None:
                raise _error("connection.not_found")
            if entry.detail.server_host not in (row.secret_hosts or ()):
                raise _error("connection.host_not_allowed")
            if not row.allows_imported_operations:
                raise _error("connection.imports_not_allowed")
        existing = (
            await conn.execute(
                text(
                    f"SELECT id, operations, document_digest FROM {SCHEMA}.openapi_imports "
                    "WHERE catalogue_entry = :s "
                    "AND catalogue_connection IS NOT DISTINCT FROM CAST(:c AS uuid) "
                    "AND deleted_at IS NULL FOR UPDATE"
                ),
                {"s": entry.slug, "c": connection_row},
            )
        ).first()
        known = {op.key for op in entry.detail.operations}
        wanted = set(body.operations)
        held = set() if existing is None else set(existing.operations or ()) & known
        if existing is not None and existing.document_digest != entry.digest:
            if not held <= wanted:
                raise _error("openapi_import.document_changed")
        operations = sorted(held | wanted)
        public_id = from_uuid(existing.id, "opi") if existing is not None else new_id("opi")
        import_row: uuid.UUID = to_uuid(public_id, "opi")
        try:
            parsed = parse_document(
                load_document(entry.document),
                operations,
                import_id=public_id,
                document_url=None,
                connection_kind=kind,
            )
            parsed = with_call(
                parsed, entry.digest, catalogue_entry=entry.slug, keywords=entry.detail.keywords
            )
        except (_Invalid, _Unknown):
            # The shipped document is the release's; one that fails its own import is a defect.
            logger.error("API catalogue entry %s: its shipped document does not import", entry.slug)
            raise ApiError("platform.unavailable", status=503) from None
        await self._imports._refuse_installation_ids(conn, parsed.tools)
        if existing is None:
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.openapi_imports (id, tenant_id, name, connection_id, "
                    "operations, created_by, catalogue_entry, catalogue_connection, "
                    "document_digest) VALUES (:id, :t, :name, :c, :ops, :by, :s, :c, :d)"
                ),
                {
                    "id": import_row,
                    "t": _ten(ctx),
                    "name": entry.detail.title,
                    "c": connection_row,
                    "ops": operations,
                    "by": ctx.actor.id,
                    "s": entry.slug,
                    "d": entry.digest,
                },
            )
        snapshot, held_tools, fresh = await self._imports._store_snapshot(
            conn, ctx, import_row, parsed, entry.digest
        )
        await self._imports._point(conn, import_row, snapshot, operations, entry.digest)
        snapshot_id = from_uuid(snapshot, "snap")
        await self._record(
            conn,
            ctx,
            "openapi_import.catalogue_import",
            "openapi_import",
            public_id,
            None,
            {
                "catalogue_entry": entry.slug,
                "connection_id": None
                if connection_row is None
                else from_uuid(connection_row, "conn"),
                "for_target_id": body.for_target_id,
                "operations": operations,
                "document_digest": entry.digest,
                "snapshot_id": snapshot_id,
                "tool_count": len(held_tools),
                "new_versions": [r.model_dump() for r in fresh],
            },
        )
        await self._imports._emit(
            conn,
            ctx,
            "tools.openapi_import.imported",
            {
                "openapi_import_id": public_id,
                "snapshot_id": snapshot_id,
                "tool_count": len(held_tools),
                "catalogue_entry": entry.slug,
            },
        )
        return import_row
