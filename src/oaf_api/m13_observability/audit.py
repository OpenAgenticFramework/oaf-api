# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two audit streams (contract M13 sections 1 and 2; ruling R5).

``PostgresAuditLog`` writes the tenant stream behind the wall and the operator stream beside it,
and reads the tenant stream back for owners and admins.

**An entry is written in the caller's transaction when there is one.** An in-process caller that is
already inside ``scoped_transaction`` — an internal call, whose adapter publishes its connection —
has its entry written on that same connection, so the change and its record commit or roll back
together. A caller with no open transaction, such as M1 auditing what it has already committed,
gets a transaction of its own. Nothing here opens a second transaction inside somebody else's.

**What the caller may not decide.** The entry names its tenant, its source and its actor, and all
three must be the ones the call context carries: an entry for another tenant is
``audit.tenant_mismatch`` and an entry relabelled to another source or actor is
``audit.context_mismatch``. The tenant is checked first, so an entry that is wrong in both ways is
reported as the tenant it tried to reach.

**The entry's own ``scope`` must match the operation (oaf-api#156).** The two streams are chosen by
the operation and the table behind it, and neither table reads ``scope``, so an entry that says
otherwise would be stored in the wrong stream: a tenant entry in the operator stream has lost its
tenant, and the tenant's own log has lost the entry. A scope that disagrees with the operation is
``audit.scope_mismatch`` in both directions, and it is checked **before anything else and before any
write**, so a refusal leaves both streams as they were. This is the invariant; the internal
listener's own check is a second, earlier fence in front of it.

**A secret in an entry is a caller bug, not a user error.** ``AuditEntry`` redacts ``before`` and
``after`` when it is built, but a field assigned afterwards never meets that validator. Such an
entry is refused with ``platform.internal`` and nothing is stored: redacting it here instead would
teach callers that M13 cleans up after them, and the next secret would travel somewhere M13 is not.
"""

import csv
import io
import json
import re
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import datetime
from typing import Any, Literal, cast

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, AuditSource, TenantContext
from oaf_kernel.contracts.m01_identity import Authorizer
from oaf_kernel.contracts.m13_observability import AuditFilter, AuditRecord
from oaf_kernel.db import current_tenant_context, no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import SecretBytes, SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

# The only actor kind an entry with no credential behind it can carry.
SYSTEM_ACTOR_KIND = "system"
AUDIT_READ = "audit.read"
AUDIT_EXPORT = "audit.export"
# The one code the operator-stream definer raises. A definer that serves a public route raises
# P0001 carrying the code, and only a code in this set becomes an ApiError -- so no other database
# text can reach a caller, and a genuine privilege fault stays a 500 instead of being reported as
# "you are not the operator".
DEFINER_CODES: dict[str, int] = {"auth.operator_required": 403}

# A cursor the operator-stream definer can cast to bigint: ASCII digits only, and no wider than
# the type. ``\d`` would match a Unicode digit, which passes ``str.isdigit()`` and fails the cast.
_CURSOR = re.compile(r"(?:0|[1-9][0-9]{0,17})")

# An export reads in bulk; the public list route uses the caller's own page size.
_EXPORT_PAGE = 200

# The most rows one export may carry. The contract states no cap; this is a worker ruling
# (oaf-api#196) so that one request cannot hold a database connection and a response open for an
# unbounded stream. Over it the export is refused with ``request.validation`` before anything is
# sent, and the caller narrows the period or the filters.
EXPORT_MAX_ROWS = 100_000

# The run whose credential is in scope, as its boundary id, or NULL for any other kind: read by
# the database from the credential, never passed by a caller (oaf-api#485).
_CURRENT_RUN = (
    "(SELECT CASE WHEN oaf.current_credential_kind() = 'run' "
    "THEN 'run_' || replace(oaf.current_subject()::text, '-', '') END)"
)

# ``run_id`` is the run whose credential wrote the entry (``m13_observability/0014``): the meta
# assistant's run acts for its user, so its entries' actor is that user and only this column says
# which run wrote them.
_INSERT_TENANT = text(
    "INSERT INTO m13_observability.audit_entries "
    "(tenant_id, actor_kind, actor_id, source, action, target_kind, target_id, before, after, "
    " at, request_id, run_id) "
    "VALUES (:tenant_id, :actor_kind, :actor_id, :source, :action, :target_kind, :target_id, "
    f"        CAST(:before AS jsonb), CAST(:after AS jsonb), :at, :request_id, {_CURRENT_RUN})"
)

_INSERT_INSTALLATION = text(
    "INSERT INTO m13_observability.installation_audit "
    "(actor_kind, actor_id, source, action, target_kind, target_id, before, after, at, "
    " request_id) "
    "VALUES (:actor_kind, :actor_id, :source, :action, :target_kind, :target_id, "
    "        CAST(:before AS jsonb), CAST(:after AS jsonb), :at, :request_id)"
)

_SELECT_COLUMNS = (
    "e.id, e.seq, e.tenant_id, e.actor_kind, e.actor_id, e.source, e.action, e.target_kind, "
    "e.target_id, e.before, e.after, e.at, e.request_id"
)

# The operator stream, through its definer: the table itself is unreadable by this login.
_INSTALLATION_PAGE = text(
    "SELECT * FROM m13_observability.list_installation_audit(:limit, :cursor)"
)


def _require_scope(entry: AuditEntry, expected: Literal["tenant", "installation"]) -> None:
    """Refuse an entry whose own ``scope`` is not the one the operation writes (oaf-api#156).

    Status 400 as section 5 of the M13 contract declares it. Called first in both writers, ahead of
    every other check and every write.
    """
    if entry.scope != expected:
        raise ApiError("audit.scope_mismatch", status=400)


def _json(value: Mapping[str, Any] | None) -> str | None:
    return None if value is None else json.dumps(value)


def _holds_secret(value: Any) -> bool:
    """Whether a snapshot holds a secret anywhere inside it, at any depth."""
    if isinstance(value, SecretStr | SecretBytes):
        return True
    if isinstance(value, Mapping):
        return any(_holds_secret(v) for v in value.values())
    if isinstance(value, str | bytes):
        return False
    if isinstance(value, Sequence):
        return any(_holds_secret(v) for v in value)
    return False


def _refuse_secret(entry: AuditEntry) -> None:
    if _holds_secret(entry.before) or _holds_secret(entry.after):
        # Deliberately not a 4xx: the caller is broken, not the request. The value is never
        # named in the error either, which is the whole point of refusing.
        raise ApiError("platform.internal", status=500)


def _parameters(entry: AuditEntry) -> dict[str, Any]:
    return {
        "actor_kind": entry.actor.kind,
        "actor_id": entry.actor.id,
        "source": entry.source,
        "action": entry.action,
        "target_kind": entry.target_kind,
        "target_id": entry.target_id,
        "before": _json(entry.before),
        "after": _json(entry.after),
        "at": entry.at,
        "request_id": entry.request_id,
    }


def _entry_of(row: Any, *, tenant_id: str | None) -> AuditEntry:
    return AuditEntry(
        scope="tenant" if tenant_id is not None else "installation",
        tenant_id=tenant_id,
        actor=Actor(kind=row.actor_kind, id=row.actor_id),
        source=cast(AuditSource, row.source),
        action=row.action,
        target_kind=row.target_kind,
        target_id=row.target_id,
        before=row.before,
        after=row.after,
        at=row.at,
        request_id=row.request_id,
    )


def _filters(flt: AuditFilter) -> tuple[list[str], dict[str, Any]]:
    """The ``WHERE`` fragments and parameters for a filter.

    The tenant is never one of them: row-level security supplies it.
    """
    where: list[str] = []
    params: dict[str, Any] = {}
    for column, value in (
        ("actor_id", flt.actor_id),
        ("source", flt.source),
        ("action", flt.action),
        ("target_kind", flt.target_kind),
        ("target_id", flt.target_id),
        ("request_id", flt.request_id),
    ):
        if value is not None:
            where.append(f"e.{column} = :{column}")
            params[column] = value
    if flt.from_ is not None and flt.to is not None and flt.to < flt.from_:
        raise ApiError("audit.bad_range", status=400)
    if flt.from_ is not None:
        where.append("e.at >= :from_at")
        params["from_at"] = flt.from_
    if flt.to is not None:
        where.append("e.at < :to_at")
        params["to_at"] = flt.to
    return where, params


def _joined_for(ctx: TenantContext | None) -> AsyncConnection | None:
    """The caller's open connection, but only if it belongs to ``ctx``.

    Joining the caller's transaction is what keeps an audit row from outliving the change it
    records. It also means this module writes and reads on a connection whose row-level security
    scope was set by somebody else, so the scope and the context handed in have to be the same
    tenant's. If they are not, the read would be answered under the bound tenant's scope while the
    caller believes it asked about another -- a cross-tenant read, and the page's cursor would then
    be encoded for the tenant that did not supply the rows.

    No caller can reach that today: the internal adapter opens the scope for the tenant it parsed
    and refuses a resolver that returns a context for any other, and the gateway binds the context
    it resolved. Both of those live outside this module, so this is checked here rather than
    assumed here.

    **Both fields of the context are checked, not only the tenant.** The same scope means the same
    tenant *and* the same credential: the credential hash is what ``scoped_transaction`` sets and
    what the database derives the tenant from, so two contexts agreeing on the tenant while naming
    different credentials describe two different scopes. That was reachable on this module's email
    sibling and was fixed there (oaf-api#166); here it is **latent** — measured on `main` for
    oaf-api#168, the only publisher of this connection is the internal adapter, this process mounts
    only M13 on it, and that handler passes the context the adapter bound, so no caller can hand in
    a different one. The clause is kept for the reason this docstring opens with: the guarantee
    lives outside this module, so it is re-checked here rather than assumed.

    **An absent binding is a refusal, not a pass.** The adapter publishes a connection on two
    paths, and only one of them binds a credential: an untenanted internal call runs in a
    ``no_tenant_transaction`` and binds nothing. Joining that connection for a tenant read is not
    a cross-tenant read -- ``oaf.current_tenant()`` is NULL there, so the fail-closed policy
    matches no row -- it is worse placed than that: the caller is handed an empty page as though
    the tenant had no entries, and a cursor encoded against nothing. So the bound context must be
    present *and* agree.
    """
    joined = current_connection.get()
    if joined is None or ctx is None:
        # ``ctx is None`` is the maintenance write to the operator stream: it names no tenant, so
        # there is no scope to disagree with.
        return joined
    bound = current_tenant_context.get()
    if bound is None or bound.tenant_id != ctx.tenant_id:
        raise ApiError("audit.tenant_mismatch", status=400)
    if bound.credential_hash.get_secret_value() != ctx.credential_hash.get_secret_value():
        # Compared as values, so a masked ``repr`` cannot make two different hashes look equal, and
        # never logged either way.
        #
        # ``platform.internal`` rather than the ``audit.tenant_mismatch`` above, because the tenant
        # genuinely does match and naming the wrong field would send a reader after a bug that is
        # not there. The code is the **class** — a caller handing in one credential while another's
        # scope is open is a programming error — and the contract declares **no credential-specific
        # domain code** to name it with, which is why the field goes in ``details`` instead. The
        # code above does name its own field; this one has none to name. The field name only;
        # never the hash.
        raise ApiError("platform.internal", status=500, details={"field": "credential"})
    return joined


def _definer_error(exc: DBAPIError) -> ApiError | None:
    """The refusal a definer raised, or ``None`` for any other database error."""
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    code = getattr(getattr(orig, "diag", None), "message_primary", None)
    if not isinstance(code, str):
        return None
    status = DEFINER_CODES.get(code)
    return None if status is None else ApiError(code, status=status)


async def record_maintenance_entry(conn: AsyncConnection, entry: AuditEntry) -> None:
    """``record_installation_audit(None, entry)`` on a connection the caller already holds.

    The event worker's consumer of an installation-stream event (oaf-api#37) writes its entry in
    the transaction that advances its cursor, so the entry and the cursor commit together and a
    re-read writes nothing twice. The rules are the no-credential branch's: an installation entry
    only, no secret in a snapshot, and the row attributed to the system whatever the entry names.
    """
    _require_scope(entry, "installation")
    _refuse_secret(entry)
    parameters = _parameters(entry)
    parameters["source"] = "system"
    parameters["actor_kind"] = SYSTEM_ACTOR_KIND
    await conn.execute(_INSERT_INSTALLATION, parameters)


# A tenant entry written by a maintenance command: no credential, so no run either (``run_id`` is
# left null rather than read through ``_CURRENT_RUN``).
_INSERT_MAINTENANCE_TENANT = text(
    "INSERT INTO m13_observability.audit_entries "
    "(tenant_id, actor_kind, actor_id, source, action, target_kind, target_id, before, after, "
    " at, request_id) "
    "VALUES (:tenant_id, :actor_kind, :actor_id, :source, :action, :target_kind, :target_id, "
    "        CAST(:before AS jsonb), CAST(:after AS jsonb), :at, :request_id)"
)


async def record_maintenance_tenant_entries(
    conn: AsyncConnection, entries: Sequence[AuditEntry]
) -> None:
    """Tenant entries, each in its own workspace's log, written by a maintenance command under
    the migrate login on a connection it already holds, so they commit with its change or not at
    all (``oaf-agent-robots --apply``).

    That login owns ``audit_entries`` but holds no credential, and the table forces the tenant
    wall on its owner too (``0001``), so no entry could pass the wall. The wall is lifted for
    these inserts alone and forced again before this returns, in the caller's transaction, as
    M6's frozen backfill does for its own table; nothing is read while it is down.
    The rules are the no-credential branch's: a tenant entry only, no secret in a snapshot, and
    the row attributed to the system whatever the entry names.
    """
    if not entries:
        return
    for entry in entries:
        _require_scope(entry, "tenant")
        _refuse_secret(entry)
    table = "m13_observability.audit_entries"
    await conn.execute(text(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"))
    for entry in entries:
        parameters = _parameters(entry)
        parameters["tenant_id"] = to_uuid(str(entry.tenant_id), "ten")
        parameters["source"] = "system"
        parameters["actor_kind"] = SYSTEM_ACTOR_KIND
        await conn.execute(_INSERT_MAINTENANCE_TENANT, parameters)
    await conn.execute(text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY"))


class PostgresAuditLog:
    """M13's ``AuditLog`` over Postgres. One instance per process."""

    def __init__(self, engine: AsyncEngine, authorizer: Authorizer) -> None:
        self._engine = engine
        self._authorizer = authorizer

    # --- writing ------------------------------------------------------------------------------

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        _require_scope(entry, "tenant")
        if entry.tenant_id != ctx.tenant_id:
            raise ApiError("audit.tenant_mismatch", status=400)
        if entry.source != ctx.source or entry.actor != ctx.actor:
            raise ApiError("audit.context_mismatch", status=400)
        _refuse_secret(entry)
        parameters = {**_parameters(entry), "tenant_id": to_uuid(ctx.tenant_id, "ten")}
        joined = _joined_for(ctx)
        if joined is not None:
            await joined.execute(_INSERT_TENANT, parameters)
            return
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(_INSERT_TENANT, parameters)

    async def record_installation_audit(self, ctx: TenantContext | None, entry: AuditEntry) -> None:
        """The operator stream. With no credential the row is attributed to the system rather
        than to whoever the entry names: maintenance (a purge, a sweeper, a scheduled rotation)
        has no actor to borrow, so it may not present one.

        Both halves of that are overridden, not just the source. Overriding the source alone left
        the caller-supplied actor in place, so a maintenance caller could file a row attributed to
        ``Actor(kind="user", id=<anybody>)`` — the one thing this branch exists to prevent. The
        actor's id is kept, because it names which maintenance job wrote the row; its kind is not,
        because that is the part that would be a false attribution to a person.
        """
        _require_scope(entry, "installation")
        _refuse_secret(entry)
        parameters = _parameters(entry)
        if ctx is None:
            parameters["source"] = "system"
            parameters["actor_kind"] = SYSTEM_ACTOR_KIND
        elif entry.source != ctx.source or entry.actor != ctx.actor:
            raise ApiError("audit.context_mismatch", status=400)
        joined = _joined_for(ctx)
        if joined is not None:
            await joined.execute(_INSERT_INSTALLATION, parameters)
            return
        if ctx is None:
            async with no_tenant_transaction(self._engine) as conn:
                await conn.execute(_INSERT_INSTALLATION, parameters)
            return
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(_INSERT_INSTALLATION, parameters)

    # --- reading ------------------------------------------------------------------------------

    async def query_audit(
        self, ctx: TenantContext, flt: AuditFilter, params: PageParams
    ) -> Page[AuditRecord]:
        """Owners and admins, newest first. The tenant never appears in the query: row-level
        security supplies it, so a cursor carried in from elsewhere still reads only this tenant.

        **A ``run`` credential** (contract M13 section 2, ruling R19; M15's undo, oaf-api#54) reads
        only the entries written under that same run's credential -- the ``run_id`` the insert
        recorded from the credential (oaf-api#485), which covers the meta assistant's run whose
        entries carry its user as actor, or, for entries from before that column, actor kind
        ``run`` and the run's own id; neither is a value the caller can name -- and only by
        ``request_id``: without one it is ``audit.request_id_required``. Any other filter
        narrows the page and widens nothing, because the run condition is added beside it. It is
        not M1's ``audit.read``, an admin's action that a run's scope never holds: the credential
        kind is the admission and the actor is the bound."""
        if ctx.credential == "run":
            if flt.request_id is None:
                raise ApiError("audit.request_id_required", status=400)
            return await self._page(ctx, flt, params, own_run=True)
        await self._authorizer.authorize(ctx, AUDIT_READ)
        return await self._page(ctx, flt, params)

    async def _page(
        self, ctx: TenantContext, flt: AuditFilter, params: PageParams, *, own_run: bool = False
    ) -> Page[AuditRecord]:
        where, parameters = _filters(flt)
        if own_run:
            # Written under this run's credential: recorded as such since oaf-api#485 (an
            # on-behalf-of run's entries carry its user as actor), or, for an entry from before
            # that, an entry whose actor is the run itself.
            where.append(
                f"(e.run_id = {_CURRENT_RUN} OR "
                "(e.run_id IS NULL AND e.actor_kind = 'run' AND e.actor_id = :own_actor_id))"
            )
            parameters["own_actor_id"] = ctx.actor.id
        if params.cursor is not None:
            position = decode_cursor(params.cursor, ctx)
            at, seq = position.get("at"), position.get("seq")
            if not isinstance(at, str) or not isinstance(seq, int):
                raise ApiError("request.bad_cursor", status=400)
            # Keyset, not an offset: the pair (at, seq) is unique and ordered, so a row inserted
            # between pages can neither be skipped nor repeated.
            where.append("(e.at, e.seq) < (CAST(:cursor_at AS timestamptz), :cursor_seq)")
            parameters |= {"cursor_at": at, "cursor_seq": seq}
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        parameters["limit"] = params.limit + 1  # one past the page, to learn there is a next
        rows = await self._read(
            ctx,
            text(
                f"SELECT {_SELECT_COLUMNS} FROM m13_observability.audit_entries e{clause} "
                "ORDER BY e.at DESC, e.seq DESC LIMIT :limit"
            ),
            parameters,
        )
        more = len(rows) > params.limit
        rows = rows[: params.limit]
        items = [
            AuditRecord(
                id=from_uuid(r.id, "aud"),
                entry=_entry_of(r, tenant_id=from_uuid(r.tenant_id, "ten")),
                actor_name=None,  # M1's describe_users fills this in from Task 21
            )
            for r in rows
        ]
        next_cursor = None
        if more and rows:
            last = rows[-1]
            next_cursor = encode_cursor(
                {"at": cast(datetime, last.at).isoformat(), "seq": int(last.seq)}, ctx
            )
        return Page(items=items, next_cursor=next_cursor)

    async def _read(
        self, ctx: TenantContext, statement: Any, parameters: dict[str, Any]
    ) -> list[Any]:
        joined = _joined_for(ctx)
        if joined is not None:
            return list((await joined.execute(statement, parameters)).all())
        async with scoped_transaction(self._engine, ctx) as conn:
            return list((await conn.execute(statement, parameters)).all())

    async def list_installation_audit(
        self, ctx: TenantContext, params: PageParams
    ) -> Page[AuditRecord]:
        """A73, through the definer, which refuses anyone but the installation operator. No action
        is declared for it: the operator check is the authorisation (contract M13 section 3)."""
        # The definer casts the cursor to bigint. Checked here rather than left to the cast, which
        # raises a database error a caller would receive as a 500 for what is a bad request.
        # ``str.isdigit()`` is not that check: it accepts an overflowing decimal and a non-ASCII
        # digit, and the cast refuses both. The range is the cast's own, so nothing reaches it that
        # it cannot take.
        if params.cursor is not None and not _CURSOR.fullmatch(params.cursor):
            raise ApiError("request.bad_cursor", status=400)
        try:
            rows = await self._read(
                ctx,
                _INSTALLATION_PAGE,
                {"limit": params.limit + 1, "cursor": params.cursor},
            )
        except DBAPIError as exc:
            raise _definer_error(exc) or exc from exc
        more = len(rows) > params.limit
        rows = rows[: params.limit]
        return Page(
            items=[
                AuditRecord(
                    id=from_uuid(r.entry_id, "aud"),
                    entry=_entry_of(r, tenant_id=None),
                    actor_name=None,
                )
                for r in rows
            ],
            next_cursor=str(rows[-1].seq) if more and rows else None,
        )

    async def open_export(
        self, ctx: TenantContext, flt: AuditFilter
    ) -> AsyncIterator[list[AuditRecord]]:
        """The pages of ``exportAuditEntries``, read one at a time as the caller consumes them.

        Everything that can refuse the export happens here, **before** the iterator is handed
        back: the permission (``audit.export``, a separate action from ``audit.read``), a bad range
        and the size cap. A streamed response has already sent its 200 by the time its body is
        read, so a refusal left to the iterator would reach the caller as a truncated file.

        The pages come from the same reader ``query_audit`` uses rather than a query of their own,
        so an export and the list route cannot disagree about what a filter means or the order.
        """
        await self._authorizer.authorize(ctx, AUDIT_EXPORT)
        cap = EXPORT_MAX_ROWS
        if await self._count(ctx, flt, cap + 1) > cap:
            raise ApiError(
                "request.validation", status=400, details={"field": "export", "max_rows": cap}
            )
        return self._export_pages(ctx, flt, cap)

    async def _export_pages(
        self, ctx: TenantContext, flt: AuditFilter, cap: int
    ) -> AsyncIterator[list[AuditRecord]]:
        cursor: str | None = None
        sent = 0
        while True:
            page = await self._page(ctx, flt, PageParams(limit=_EXPORT_PAGE, cursor=cursor))
            sent += len(page.items)
            if sent > cap:
                # Rows arrived between the count and this page. Ending the file here would hand
                # over a truncated export that reads as a complete one; failing the stream makes
                # the download fail, which the caller can see.
                raise ExportOverCap(cap)
            yield page.items
            cursor = page.next_cursor
            if cursor is None:
                return

    async def _count(self, ctx: TenantContext, flt: AuditFilter, at_most: int) -> int:
        """How many rows ``flt`` selects, counting no further than ``at_most``."""
        where, parameters = _filters(flt)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        parameters["at_most"] = at_most
        rows = await self._read(
            ctx,
            text(
                "SELECT count(*) AS n FROM (SELECT 1 FROM m13_observability.audit_entries e"
                f"{clause} LIMIT :at_most) AS selected"
            ),
            parameters,
        )
        return int(rows[0].n)


class ExportOverCap(RuntimeError):
    """The selection grew past the cap while it was being streamed."""

    def __init__(self, cap: int) -> None:
        super().__init__(f"audit export passed {cap} rows while streaming")


# --- export (``exportAuditEntries``) ----------------------------------------------------------

# The public shape of an entry, in this order. The tenant id is **not** in it: the file is handed
# to a person, and naming the tenant adds nothing they do not already know while putting an
# internal id into a download. The suite holds this both ways round.
EXPORT_COLUMNS = (
    "id",
    "at",
    "action",
    "actor_kind",
    "actor_id",
    "source",
    "target_kind",
    "target_id",
    "request_id",
)


def _exported(record: AuditRecord) -> dict[str, str]:
    entry = record.entry
    return {
        "id": record.id,
        "at": entry.at.isoformat(),
        "action": entry.action,
        "actor_kind": entry.actor.kind,
        "actor_id": entry.actor.id,
        "source": entry.source,
        "target_kind": entry.target_kind,
        "target_id": entry.target_id,
        "request_id": entry.request_id,
    }


def to_jsonl(records: Sequence[AuditRecord]) -> str:
    """One JSON object per line, in the order ``query_audit`` returned them."""
    return "".join(json.dumps(_exported(r), separators=(",", ":")) + "\n" for r in records)


def _csv_writer(out: io.StringIO) -> csv.DictWriter[str]:
    return csv.DictWriter(out, fieldnames=list(EXPORT_COLUMNS), lineterminator="\n")


def csv_header() -> str:
    """The CSV file's first line."""
    out = io.StringIO()
    _csv_writer(out).writeheader()
    return out.getvalue()


def csv_rows(records: Sequence[AuditRecord]) -> str:
    """The same fields and the same order as ``to_jsonl``, one CSV line each, no header."""
    out = io.StringIO()
    writer = _csv_writer(out)
    for record in records:
        writer.writerow(_exported(record))
    return out.getvalue()


def to_csv(records: Sequence[AuditRecord]) -> str:
    """A whole CSV file: the header row, then ``csv_rows``."""
    return csv_header() + csv_rows(records)


async def export_body(
    pages: AsyncIterator[list[AuditRecord]], format: Literal["jsonl", "csv"]
) -> AsyncIterator[str]:
    """The file, one chunk per page: no more than one page is held at a time."""
    if format == "csv":
        yield csv_header()
    async for page in pages:
        yield to_jsonl(page) if format == "jsonl" else csv_rows(page)
