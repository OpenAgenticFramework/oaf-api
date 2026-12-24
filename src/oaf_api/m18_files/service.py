# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresFiles``: M18's files, encryption and links over its own schema (contract M18 2, 3).

**oaf-api#29** (factory-first split) built storage, encryption, and the link path -- create,
store, read, list, both link kinds, redeem, download, upload, pin, unpin and delete. **oaf-api#30**
adds retention (``set_owner_expiry``, ``delete_owner_files``), the tenant sweep (``sweep_tenant``,
in ``sweep.py``) and the admin fallback for a pinned file whose run is gone (P2-G14). The tenant
byte purge and the installation sweep are ``purge.py``; installation objects are
``installation.py``. Backups, the S3-compatible adapter and summary-only runs are not served here.

**Rule 1, the metadata row is the gate.** Every read, link and delete loads the file's row in the
request's own ``scoped_transaction`` first, so another tenant's file and a wrong id are both
``file.not_found`` before anything touches storage. No operation takes an object key from its
caller: the key is ``tenants/<tenant>/<file>`` built from the row and the database-derived tenant.

**Rule 4, two tenant sources.** The adapter is bound per call to what ``oaf.current_tenant()``
answered in the request's transaction, and is handed the API-resolved tenant as its argument; it
refuses unless they agree.

**Integrity.** Both ways of reading a file's bytes -- ``open_file`` in this process and a signed
``GET`` link's download -- stream through one ``_decrypted``, so they cannot be checked differently.
The cipher authenticates every segment on its own. A read that carries the whole file is also
hashed as it streams and compared with the ``digest`` recorded when the file was written, with the
last piece held back until the hash matches (``digest_checked``); a partial range cannot be hashed
against that digest and is left to the cipher.

**Links.** A link is a ``file_links`` row: a random id, a 256-bit secret stored only as its sha256,
the issuing credential's id (a column default the API cannot write), and fifteen minutes. The URL
carries the link id, the secret and the kernel's signature over the row's fields and nothing else,
and points at this API, never at a bucket. Redemption is ``oaf.redeem_file_link`` (A84), which
checks the secret inside the definer and asks M1 for a ``file_link`` credential reaching one file
and one method; the signature is checked against the row's own fields the definer returns, and
everything after runs under that credential with row-level security. Every refusal on the way --
malformed, unknown, wrong secret, wrong signature, expired, dead issuer, second ``PUT``, another
file, the wrong method -- is the one ``file.link_invalid``.

**Owners and permissions.** A run-owned file is visible to whoever may see the run, which is M9's
to answer (``get_run`` under the caller's credential); "not found" there is "not found" here. A run
credential reaches its own run's files, and may read (never write, pin or delete) the files of a
child run its run awaited, which M9 answers (OpenAgenticFramework#37). The other eight owner kinds
are recorded as metadata and checked by role through M1 (``file.*`` actions below); the owning
module's own check for each arrives with that module's use of files (remaining on the issue). A
``job`` stores only as M11's email-intake job, for the one trigger its firing is bound to
(oaf-api#65, ruling R6).
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import re
import uuid
import weakref
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, cast, get_args
from urllib.parse import urlencode

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, Target, TargetRef
from oaf_kernel.contracts.m18_files import (
    ERROR_CODES,
    LINK_MAX_LIFETIME,
    FileMeta,
    Link,
    LinkMethod,
    ObjectStore,
    OwnerKind,
    OwnerRef,
    SweepReport,
    link_secret_hash,
    link_signature_matches,
    new_link_secret,
    sign_link,
)
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m18_files import crypto, fence
from oaf_api.m18_files.paths import object_path
from oaf_api.m18_files.sweep import TenantSweep

__all__ = [
    "ACTIONS",
    "KINDS",
    "AuditSink",
    "Authorizes",
    "FileKeySource",
    "LinkResolver",
    "LinkSigningKey",
    "PostgresFiles",
    "Redeemed",
    "RunView",
    "RunVisibility",
    "StoreFactory",
    "digest_checked",
    "object_path",
    "whole_file",
]

logger = logging.getLogger(__name__)

READ = "file.read"
WRITE = "file.write"
PIN = "file.pin"
DELETE = "file.delete"
# P2-G14: a pinned file whose owner run no longer exists is reachable by admins and owners only.
READ_UNOWNED = "file.read_unowned"
READ_CONTENT = "file.read_content"
WRITE_CONTENT = "file.write_content"

# The issue's declared actions. A ``file_link`` reaches only the last two, for its one file and its
# one method, which M1 decides from the credential (``file_link_allows``).
ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec(name=READ, min_role="viewer", reads_only=True),
    ActionSpec(name=WRITE, min_role="builder"),
    ActionSpec(name=PIN, min_role="builder"),
    ActionSpec(name=DELETE, min_role="builder"),
    ActionSpec(name=READ_UNOWNED, min_role="admin", reads_only=True),
    ActionSpec(name=READ_CONTENT, min_role="viewer", reads_only=True),
    ActionSpec(name=WRITE_CONTENT, min_role="builder"),
)

# Section 3's Kinds column (section 2's for ``store_file``). ``job`` on ``store_file`` is M11's
# email-intake job (ruling R6, phase 4; oaf-api#65): a job bound to one email firing, storing for
# that firing's own trigger and nothing else (``_job_owner``).
_FULL: frozenset[CredentialKind] = frozenset({"session", "api_key", "run", "delegation"})
KINDS: dict[str, frozenset[CredentialKind]] = {
    "create_file": _FULL,
    "store_file": frozenset({"session", "api_key", "run", "job"}),
    "get_file": _FULL,
    "list_files": _FULL,
    "open_file": frozenset({"session", "api_key", "run"}),
    "issue_download_link": _FULL,
    "issue_upload_link": _FULL,
    "pin_file": frozenset({"session", "api_key", "delegation"}),
    "unpin_file": frozenset({"session", "api_key", "delegation"}),
    "delete_file": _FULL,
    # Section 2's Kinds columns (oaf-api#30). The sweep is a job and nothing else (rule 9).
    "delete_owner_files": frozenset({"session", "api_key", "run"}),
    "set_owner_expiry": frozenset({"session", "api_key", "run"}),
    "sweep_tenant": frozenset({"job"}),
}

_COLUMNS = (
    "id, owner_kind, owner_id, name, content_type, max_size, size, state, pinned, expires_at, "
    "created_at, object_salt, upload_link_id, digest"
)
#: The action each owner kind's own module authorizes reads with (contract M18 section 2,
#: ``Target``): a file of an owner is reachable only by who may read that owner. An action no
#: module of this process has declared is refused by M1's registry, so an owner kind whose module
#: is not built yet fails closed rather than falling back to the file's own role check.
OWNER_READ_ACTIONS: dict[str, str] = {
    "agent": "agent.read",
    "workflow": "workflow.read",
    "trigger": "trigger.read",
    "installation": "installation.read",
    "template": "template.read",
    "tenant_export": "tenancy.export",
    "extension_package": "tool.read",
    "openapi_import": "tool.read",
}
_OWNER_KINDS = frozenset(get_args(OwnerKind))
#: The largest file M18 takes in one write: the most ``createFile`` reserves (``routes``) and
#: ``store_file`` takes from any caller, which reads no further past it (ADR 0006's 1 GiB). It is
#: **not** what a write holds in memory: a write streams (oaf-api#683), so it holds about one
#: segment of plaintext and one sealed segment at a time, whatever the file's size (``_Metered``).
MAX_FILE_BYTES = 1024 * 1024 * 1024
#: How many writes -- ``store_file`` and a ``PUT`` link's ``upload`` together -- move bytes at once
#: in one process. A write past the bound waits for a slot before it reads a byte of its body, so
#: what all writes hold together is bounded by this times one write's window, not by how many
#: callers arrive (oaf-api#683).
MAX_CONCURRENT_WRITES = 8
#: How many of those slots one tenant may hold at once, so one tenant's slow uploads cannot take
#: every slot and starve the other tenants' writes (exports, samples, email attachments).
MAX_TENANT_WRITES = 2
#: How long a write waits for a slot before it is refused ``platform.unavailable`` (503): a write
#: never queues without end behind slots that are not freeing.
WRITE_SLOT_WAIT_SECONDS = 30.0
#: How long a write's body may send nothing before the write is abandoned (``platform.unavailable``)
#: and its slot freed: a stalled client does not hold a slot for as long as it keeps the
#: connection open. The contract has no request-timeout code; 503 is the retryable one it has.
BODY_IDLE_SECONDS = 60.0
#: ``store_file`` under the email-intake job (oaf-api#65): an attachment is part of one inbound
#: message, and a message is refused past 25 MiB (Phase 4 global constraints, *Inbound email*), so
#: no attachment is larger.
INTAKE_MAX_BYTES = 25 * 1024 * 1024
#: The binding of the ``job`` credential in scope (M1's self-scoped definer). Under any other
#: kind it answers no row.
_JOB_BINDING = text("SELECT source_kind, scope, live FROM oaf.current_job_binding()")
_TRIGGER_ID = re.compile(r"trg_([0-9a-f]{32})")
#: Contract M18 *Amendments (2026-11-28, OpenAgenticFramework#655)*: 1 to 200 characters.
WRITE_KEY_MAX = 200
_RESERVE_TRIES = 3
_LINK_PREFIX = "lnk"
_FILE_PREFIX = "fil"


def _error(code: str, **details: Any) -> ApiError:
    return ApiError(code, status=ERROR_CODES.get(code, 400), details=details or None)


def _link_invalid() -> ApiError:
    return _error("file.link_invalid")


class Authorizes(Protocol):
    """M1's permission check. Named by module number: the database-access lint reads every name
    in this file and would take another module's package path for a schema."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def thread_principal(self, ctx: TenantContext) -> "CredentialRun":
        """The credential in scope as M1 resolves it from the database; only ``run_id`` is read
        here: the run a ``run`` credential belongs to, whoever it acts for."""
        ...


class CredentialRun(Protocol):
    @property
    def run_id(self) -> str | None: ...


@dataclass(frozen=True)
class RunView:
    """What M18 needs of a run M9 let the caller see."""

    id: str
    started_by: str
    parents: tuple[str, ...] = ()
    # The run that started it and whether that run waits for it (M09 ``Run``): a run reads the
    # files of a child it awaited (OpenAgenticFramework#37).
    parent_run_id: str | None = None
    awaited: bool = False


class RunVisibility(Protocol):
    """M09.get_run under the caller's credential; raises when the caller may not see the run."""

    async def get_run(self, ctx: TenantContext, run_id: str) -> RunView: ...


class KnowledgeFiles(Protocol):
    """M6's answer to one question: is this file a source of the set this run is building now?"""

    async def ingestion_reads(self, ctx: TenantContext, run_id: str, file_id: str) -> bool: ...


class FileKeySource(Protocol):
    """M3's ``FileKeys``: the four calls of ADR 0006 rule 5, none with a tenant parameter."""

    async def create_file_key(self, ctx: TenantContext, file_id: str) -> Any: ...

    async def unwrap_file_key(self, ctx: TenantContext, file_id: str) -> Any: ...

    async def delete_file_key(self, ctx: TenantContext, file_id: str) -> None: ...

    async def list_file_keys(
        self, ctx: TenantContext, created_before: datetime, params: PageParams
    ) -> Page[Any]: ...


class StoreFactory(Protocol):
    """An object store bound, per call, to the database-derived tenant (rule 4)."""

    def bound(self, database_tenant: str | None) -> ObjectStore: ...


class LinkSigningKey(Protocol):
    """The installation's link-signing key (P2-G13); ``None`` until it exists."""

    async def signing_key(self) -> bytes | None: ...


class LinkResolver(Protocol):
    """M1's resolver for a presented bearer value: the redeemed ``file_link`` credential."""

    async def resolve_value(self, value: SecretStr) -> TenantContext: ...


class AuditSink(Protocol):
    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


@dataclass(frozen=True)
class Redeemed:
    """A redeemed link: the ``file_link`` credential's context, and what the row bound it to."""

    ctx: TenantContext
    link_id: uuid.UUID
    file_id: str
    method: LinkMethod
    max_size: int | None


def _parse_id(value: str, prefix: str) -> uuid.UUID | None:
    try:
        return to_uuid(value, prefix)
    except ApiError:
        return None


def _meta(row: Any) -> FileMeta:
    return FileMeta(
        id=from_uuid(row.id, _FILE_PREFIX),
        owner=OwnerRef.model_construct(kind=row.owner_kind, id=row.owner_id),
        name=row.name,
        content_type=row.content_type,
        size=row.size if row.size is not None else row.max_size,
        state=row.state,
        pinned=row.pinned,
        expires_at=row.expires_at,
        created_at=row.created_at,
    )


async def _aclose(*iterators: AsyncIterator[bytes]) -> None:
    """Close each of ``iterators`` that can be closed, innermost first.

    ``contextlib.aclosing`` cannot be used here, and the reason is a real property of the
    contract rather than a typing inconvenience: a store read is typed ``AsyncIterator[bytes]``
    (``oaf-kernel``'s ``ObjectStore.get``), which promises iteration and **not** ``aclose``. The
    local adapter's read is an async generator and has one; another adapter's need not. So this
    asks each one instead of assuming.

    Closing matters for a read that stops early (oaf-api#682): the sealed bytes are pulled
    through ``open_stream``, so abandoning the pair without closing them leaves the object's
    remaining segments being fetched until the garbage collector gets to them.
    """
    for iterator in iterators:
        close = getattr(iterator, "aclose", None)
        if close is not None:
            await close()


@dataclass
class _Share:
    """One tenant's share of the write slots, and how many writes are holding or awaiting it."""

    slots: asyncio.Semaphore
    users: int = 0


class _WriteLimits:
    """The process's write bound (``MAX_CONCURRENT_WRITES``) and each tenant's share of it
    (``MAX_TENANT_WRITES``), kept only while a write holds or awaits it.

    **Process-wide, not per ``PostgresFiles``.** ``build_files`` makes one instance per app, and a
    process may build more than one app (tests do; an operator command may); every instance in
    the process draws on these same slots, so the bound is what the constants say however many
    instances exist. The one key is the running event loop (``_write_limits``), because an
    asyncio semaphore belongs to the loop it is first used on: a served process runs one loop and
    so has exactly one of these."""

    def __init__(self, slots: int, share: int) -> None:
        self.slots = asyncio.Semaphore(slots)
        self.share = min(share, slots)
        self.tenants: dict[str, _Share] = {}

    @contextlib.asynccontextmanager
    async def slot(self, tenant: str) -> AsyncIterator[None]:
        """One write slot: the tenant's share first, then the process's, both within
        ``WRITE_SLOT_WAIT_SECONDS`` or ``platform.unavailable``; given back however the write ends.
        Taken before the body is read, so a write that waits holds none of its bytes."""
        share = self.tenants.get(tenant)
        if share is None:
            share = self.tenants[tenant] = _Share(asyncio.Semaphore(self.share))
        share.users += 1
        held_share = held_slot = False
        try:
            try:
                async with asyncio.timeout(WRITE_SLOT_WAIT_SECONDS):
                    await share.slots.acquire()
                    held_share = True
                    await self.slots.acquire()
                    held_slot = True
            except TimeoutError:
                logger.warning("a write found no free slot within %ss", WRITE_SLOT_WAIT_SECONDS)
                raise ApiError("platform.unavailable", status=503) from None
            yield
        finally:
            if held_slot:
                self.slots.release()
            if held_share:
                share.slots.release()
            share.users -= 1
            if share.users == 0:
                del self.tenants[tenant]


#: The process's ``_WriteLimits``, one per event loop (in a served process, one).
_LIMITS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _WriteLimits]" = (
    weakref.WeakKeyDictionary()
)


def _write_limits() -> _WriteLimits:
    """This process's write limits, made on first use from the module's constants."""
    loop = asyncio.get_running_loop()
    limits = _LIMITS.get(loop)
    if limits is None:
        limits = _LIMITS[loop] = _WriteLimits(MAX_CONCURRENT_WRITES, MAX_TENANT_WRITES)
    return limits


class _Metered:
    """A write's body passed through as it arrives, counted and hashed on the way (oaf-api#683).

    Nothing is kept: each piece is handed on as it came, so a write holds what the cipher and the
    store hold (about one segment each), never the file. ``file.too_large`` is raised on the piece
    that takes the total past ``cap``, before that piece is handed on and without reading another;
    ``file.size_mismatch`` when the body ends at any size other than ``exact``, before its last
    segment can be sealed. ``size`` and ``digest`` are the whole body's once it has been read to
    the end -- the same sha256 of the plaintext the row records, computed without holding it."""

    def __init__(
        self, data: AsyncIterator[bytes], cap: int | None, *, exact: int | None = None
    ) -> None:
        self._data = data
        self._cap = cap
        self._exact = exact
        self._hash = hashlib.sha256()
        self.size = 0
        self.complete = False

    @property
    def digest(self) -> str:
        if not self.complete:
            raise RuntimeError("the body has not been read to its end")
        return self._hash.hexdigest()

    async def stream(self) -> AsyncIterator[bytes]:
        pieces = aiter(self._data)
        while True:
            try:
                async with asyncio.timeout(BODY_IDLE_SECONDS):
                    chunk = await anext(pieces)
            except StopAsyncIteration:
                break
            except TimeoutError:
                logger.warning(
                    "a write's body sent nothing for %ss; it is abandoned", BODY_IDLE_SECONDS
                )
                raise ApiError("platform.unavailable", status=503) from None
            self.size += len(chunk)
            if self._cap is not None and self.size > self._cap:
                raise _error("file.too_large")
            self._hash.update(chunk)
            yield chunk
        if self._exact is not None and self.size != self._exact:
            raise _error("file.size_mismatch")
        self.complete = True


def whole_file(size: int, byte_range: tuple[int, int] | None) -> bool:
    """Whether a read carries every byte of the file: no range at all, or one that starts at byte
    0 and reaches the last byte. Only such a read can be hashed against the row's digest."""
    return byte_range is None or (byte_range[0] == 0 and byte_range[1] >= size - 1)


async def digest_checked(pieces: AsyncIterator[bytes], digest: str | None) -> AsyncIterator[bytes]:
    """``pieces`` hashed as they stream and compared with ``digest``, the sha256 of the plaintext
    recorded when the file was written.

    The cipher authenticates every segment on its own, which catches a segment altered, moved,
    reordered or taken from another file; it cannot catch a whole object replaced by one sealed
    under the same key, which this comparison does. The last piece is held back until the hash
    matches, so no caller that reads to the end is handed a complete body that failed, and a row
    carrying no digest is refused rather than served unchecked. Who reads whole files: M9 reads a
    large workflow output back by reference (oaf-api#65), and every signed ``GET`` link without a
    range."""
    if digest is None:
        raise _error("file.integrity_failed")
    running = hashlib.sha256()
    held: bytes | None = None
    async for piece in pieces:
        running.update(piece)
        if held is not None:
            yield held
        held = piece
    if running.hexdigest() != digest:
        logger.error("a stored object did not match the digest recorded when it was written")
        raise _error("file.integrity_failed")
    if held is not None:
        yield held


class PostgresFiles:
    """M18 over ``m18_files`` (this part's operations; module docstring)."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        store: StoreFactory,
        keys: FileKeySource,
        authorizer: Authorizes,
        runs: RunVisibility,
        signing: LinkSigningKey,
        links: LinkResolver,
        audit: AuditSink,
        api_origin: Callable[[], str],
        remember: Callable[[str], None] = lambda _value: None,
    ) -> None:
        self._engine = engine
        self._store = store
        self._keys = keys
        self._authorizer = authorizer
        self._runs = runs
        self._signing = signing
        self._links = links
        self._audit = audit
        self._origin = api_origin
        # The process's log masking (ADR 0016 point 9): every link secret and redeemed bearer is
        # remembered, so the access log line that carries a link's query string is masked too.
        self._remember = remember
        self._knowledge: KnowledgeFiles | None = None

    def use_knowledge(self, knowledge: KnowledgeFiles) -> None:
        """M6 is built after M18 (it reads files through it), so it is bound here."""
        self._knowledge = knowledge

    # --- the checks every operation starts with ------------------------------------------------

    async def credential_run(self, ctx: TenantContext) -> str | None:
        """The run a ``run`` credential belongs to, from M1's record of the credential, never from
        the request (oaf-orchestrator#152). An assistant run's credential acts for its user
        (``ctx.actor`` is that user), so the actor cannot say which run it is; the database's
        subject of the credential can. ``None`` for any other credential kind, or a credential
        the database no longer admits."""
        if ctx.credential != "run":
            return None
        return (await self._authorizer.thread_principal(ctx)).run_id

    @staticmethod
    def _admit(ctx: TenantContext, operation: str) -> None:
        if ctx.credential not in KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def _awaited_child(self, ctx: TenantContext, own: str, run_id: str) -> bool:
        """Whether ``run_id`` is a child run that the caller's run ``own`` started and waits for,
        as M9 answers under the caller's credential (it lets a run read its own awaited children
        and no other run). Any refusal from M9 is "no"."""
        try:
            run = await self._runs.get_run(ctx, run_id)
        except ApiError:
            return False
        return run.id == run_id and run.parent_run_id == own and run.awaited

    async def _owner_target(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        *,
        missing: str,
        pinned: bool = False,
        reading: bool = False,
    ) -> Target | None:
        """The ``Target`` M1 checks for an owner, or ``missing`` when the caller cannot see it.

        A run credential reaches its own run, and when ``reading``, an awaited child of its own
        run (OpenAgenticFramework#37), and nothing else; anyone else reaches a run M9 lets them
        see. Any other owner is checked here against the owning module's read action on that
        owner, through M1, and is then ``None`` for the file's own action, which is a role
        check."""
        if owner.kind not in _OWNER_KINDS:
            raise _error("file.owner_kind_invalid")
        if owner.kind != "run":
            if ctx.credential == "run":
                raise _error(missing)
            try:
                await self._authorizer.authorize(
                    ctx,
                    OWNER_READ_ACTIONS[owner.kind],
                    Target(ref=TargetRef(kind=owner.kind, id=owner.id)),
                )
            except ApiError as exc:
                if exc.code != "auth.forbidden":
                    raise
                raise _error(missing) from None
            return None
        if ctx.credential == "run":
            own = await self.credential_run(ctx)
            if own == owner.id:
                return Target(ref=TargetRef(kind="run", id=owner.id))
            if reading and own is not None and await self._awaited_child(ctx, own, owner.id):
                return Target(
                    ref=TargetRef(kind="run", id=owner.id),
                    parents=(TargetRef(kind="run", id=own),),
                )
            raise _error(missing)
        try:
            run = await self._runs.get_run(ctx, owner.id)
        except ApiError:
            if pinned:
                # P2-G14: a pinned file outlives its run, and once the run is gone nobody can be
                # asked who may see it, so the check falls to admins and owners. M9 answers "not
                # found" alike for a run that is gone and one the caller may not see; an admin may
                # see every run of the tenant, so admitting an admin here shows nothing more.
                try:
                    await self._authorizer.authorize(
                        ctx, READ_UNOWNED, Target(ref=TargetRef(kind="run", id=owner.id))
                    )
                except ApiError as exc:
                    if exc.code != "auth.forbidden":
                        raise
                    raise _error(missing) from None
                return Target(ref=TargetRef(kind="run", id=owner.id))
            raise _error(missing) from None
        return Target(
            ref=TargetRef(kind="run", id=run.id),
            started_by=run.started_by,
            parents=tuple(TargetRef(kind="run", id=p) for p in run.parents),
        )

    async def _authorize(
        self,
        ctx: TenantContext,
        action: str,
        owner: OwnerRef,
        *,
        missing: str,
        pinned: bool = False,
    ) -> None:
        target = await self._owner_target(
            ctx, owner, missing=missing, pinned=pinned, reading=action == READ
        )
        if ctx.credential == "run":
            # Its own run, or for a read its own awaited child, checked above; M1 admits a run
            # only through run_scope actions.
            return
        await self._authorizer.authorize(ctx, action, target)

    @staticmethod
    async def _database_tenant(conn: AsyncConnection) -> str | None:
        found = (await conn.execute(text("SELECT oaf.current_tenant()"))).scalar()
        return None if found is None else from_uuid(found, "ten")

    async def _row(self, conn: AsyncConnection, file: uuid.UUID, *, lock: bool = False) -> Any:
        row = (
            await conn.execute(
                text(
                    f"SELECT {_COLUMNS} FROM m18_files.files WHERE id = :f"
                    + (" FOR UPDATE" if lock else "")
                ),
                {"f": file},
            )
        ).first()
        if row is None:
            raise _error("file.not_found")
        return row

    async def _visible_row(
        self, ctx: TenantContext, conn: AsyncConnection, file_id: str, action: str
    ) -> Any:
        """The row, if the caller may ``action`` it; ``file.not_found`` for every way it may not
        see it -- another tenant, a wrong id, a run it cannot see -- before storage is touched."""
        file = _parse_id(file_id, _FILE_PREFIX)
        if file is None:
            raise _error("file.not_found")
        row = await self._row(conn, file)
        owner = OwnerRef.model_construct(kind=row.owner_kind, id=row.owner_id)
        await self._authorize(ctx, action, owner, missing="file.not_found", pinned=row.pinned)
        return row

    # --- files ---------------------------------------------------------------------------------

    async def create_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        max_size: int,
        write_key: str | None = None,
    ) -> tuple[FileMeta, Link]:
        """Reserve a file and issue its upload link; with a ``write_key`` a repeat reserves the
        same file (contract M18 *Amendments (2026-11-28, OpenAgenticFramework#655)*)."""
        self._admit(ctx, "create_file")
        await self._authorize(ctx, WRITE, owner, missing="file.owner_not_found")
        if write_key is not None and (
            ctx.credential != "run"
            or not 1 <= len(write_key) <= WRITE_KEY_MAX
            or "\x00" in write_key  # Postgres text holds no NUL: a refusal, not a 500
        ):
            raise ApiError("request.validation", status=400, details={"field": "write_key"})
        file = to_uuid(new_id(_FILE_PREFIX), _FILE_PREFIX)
        async with scoped_transaction(self._engine, ctx) as conn:
            if write_key is None:
                row = await self._insert(conn, ctx, file, owner, name, content_type, max_size)
                return _meta(row), await self._issue(conn, ctx, row, "PUT")
            row = await self._reserve_keyed(
                conn, ctx, file, owner, name, content_type, max_size, write_key
            )
            link_id, link = await self._issue_row(conn, ctx, row, "PUT")
            # The reservation is the newest link's, from before any byte: no earlier link can
            # claim the file, and an upload under way has lost its salt and cannot complete.
            await conn.execute(
                text(
                    "UPDATE m18_files.files SET upload_link_id = :l, object_salt = NULL "
                    "WHERE id = :f"
                ),
                {"l": link_id, "f": row.id},
            )
        return _meta(row), link

    async def _reserve_keyed(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        file: uuid.UUID,
        owner: OwnerRef,
        name: str,
        content_type: str,
        max_size: int,
        write_key: str,
    ) -> Any:
        """The pending row of this owner's key, locked: a new one, or the one already there.

        ``file.already_uploaded`` with the file's id when the key's file is stored, and
        ``request.validation`` when its row says another name, type or size. A row tombstoned
        between the insert and the read leaves the key free, so the insert is tried again."""
        for _ in range(_RESERVE_TRIES):
            made = await self._insert(
                conn, ctx, file, owner, name, content_type, max_size, write_key
            )
            if made is not None:
                return made
            row = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM m18_files.files WHERE owner_kind = :k "
                        "AND owner_id = :o AND write_key = :w AND state <> 'tombstoned' FOR UPDATE"
                    ),
                    {"k": owner.kind, "o": owner.id, "w": write_key},
                )
            ).first()
            if row is None:
                continue
            if (row.name, row.content_type, row.max_size) != (name, content_type, max_size):
                raise ApiError("request.validation", status=400, details={"field": "write_key"})
            if row.state == "stored":
                raise _error("file.already_uploaded", file_id=from_uuid(row.id, _FILE_PREFIX))
            return row
        raise ApiError("platform.unavailable", status=503)

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta:
        """Write order (rule 3): the file key, then the encrypted bytes, then the row.

        The bytes stream from ``data`` through the cipher into the store (``_Metered``); the size
        and digest the row records are taken on the way. A write refused part way -- past its cap,
        or by the store -- removes its partial object and its key, best effort: no row ever names
        them, and what is left is the sweep's (an orphan object and key, as after a crash)."""
        self._admit(ctx, "store_file")
        if ctx.credential == "job":
            await self._job_owner(ctx, owner)
            cap = INTAKE_MAX_BYTES
        else:
            await self._authorize(ctx, WRITE, owner, missing="file.owner_not_found")
            cap = MAX_FILE_BYTES
        file_id = new_id(_FILE_PREFIX)
        file = to_uuid(file_id, _FILE_PREFIX)
        async with scoped_transaction(self._engine, ctx) as conn:
            database_tenant = await self._database_tenant(conn)
        if database_tenant is None:
            raise _error("file.storage_refused")
        body = _Metered(data, cap)
        salt = crypto.new_salt()
        async with _write_limits().slot(ctx.tenant_id):
            key = await self._keys.create_file_key(ctx, file_id)
            try:
                await self._put(
                    ctx, database_tenant, file_id, key.key.get_secret_value(), salt, body.stream()
                )
            except BaseException:
                await self._discard_write(ctx, database_tenant, file_id, salt)
                raise
        return await self._commit_stored(
            ctx, database_tenant, file, owner, name, content_type, body, salt
        )

    async def _discard_write(
        self, ctx: TenantContext, database_tenant: str, file_id: str, salt: bytes
    ) -> None:
        """Best effort, after a ``store_file`` write that did not finish: its object (the local
        store leaves none, another adapter may) and its key, which nothing else will ever use.
        Nothing here may mask the failure being reported, so its own errors are logged only."""
        try:
            store = self._store.bound(database_tenant)
            await store.delete(ctx.tenant_id, object_path(database_tenant, file_id, salt))
        except Exception:  # noqa: BLE001 - an unreferenced object is the sweep's to remove
            logger.warning("a refused write's object could not be removed")
        try:
            await self._keys.delete_file_key(ctx, file_id)
        except Exception:  # noqa: BLE001 - an orphan key is the sweep's to remove
            logger.warning("a refused write's file key could not be removed")

    async def _job_owner(self, ctx: TenantContext, owner: OwnerRef) -> None:
        """A ``job`` stores only as the email-intake job, for its own trigger (ruling R6).

        The job is the one ``oaf.dequeue_firing_job`` minted for one ``email_firing`` row, and its
        binding names that firing's trigger. Anything else -- a plain job (the sweep), a job bound
        to another kind of source, a dead credential, another owner kind, another trigger -- is
        ``file.owner_not_found``, as a run credential naming another run is. The files wall
        (``m18_files/0009_phase4``) refuses the same row at the database whatever is decided
        here."""
        if owner.kind not in _OWNER_KINDS:
            raise _error("file.owner_kind_invalid")
        wanted = _TRIGGER_ID.fullmatch(owner.id) if owner.kind == "trigger" else None
        if wanted is None:
            raise _error("file.owner_not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_JOB_BINDING)).first()
        scope: Mapping[str, Any] = (row.scope or {}) if row is not None else {}
        bound = scope.get("trigger_id")
        if (
            row is None
            or not row.live
            or row.source_kind != "email_firing"
            or not isinstance(bound, str)
            or bound.replace("-", "") != wanted.group(1)
        ):
            raise _error("file.owner_not_found")

    async def _commit_stored(
        self,
        ctx: TenantContext,
        database_tenant: str | None,
        file: uuid.UUID,
        owner: OwnerRef,
        name: str,
        content_type: str,
        body: _Metered,
        salt: bytes,
    ) -> FileMeta:
        """The row of a ``store_file`` write, behind the fence (``fence.py``): only while its
        object and its key are still there, so a sweep that deleted either first wins and no
        row is written pointing at nothing."""
        file_id = from_uuid(file, _FILE_PREFIX)
        async with scoped_transaction(self._engine, ctx) as conn:
            await fence.hold(conn, fence.FILE, file)
            await self._still_written(ctx, database_tenant, file_id, salt)
            row = await self._insert(conn, ctx, file, owner, name, content_type, body.size)
            await conn.execute(
                text(
                    "UPDATE m18_files.files SET state = 'stored', size = :s, digest = :d, "
                    "object_salt = :salt, stored_at = now() WHERE id = :f"
                ),
                {"s": body.size, "d": body.digest, "salt": salt, "f": file},
            )
            await self._event(conn, ctx, file, "file.file.stored", owner, row, size=body.size)
            row = await self._row(conn, file)
        await self._audit_change(ctx, "file.stored", file_id)
        return _meta(row)

    async def _still_written(
        self, ctx: TenantContext, database_tenant: str | None, file_id: str, salt: bytes
    ) -> None:
        """Under the fence: the write's object and the file's key both still exist."""
        if database_tenant is None:
            raise _error("file.storage_refused")
        store = self._store.bound(database_tenant)
        try:
            await store.head(ctx.tenant_id, object_path(database_tenant, file_id, salt))
            await self._keys.unwrap_file_key(ctx, file_id)
        except ApiError as exc:
            if exc.code in {"file.not_found", "vault.file_key_not_found"}:
                logger.warning("a write lost its object or key before its row; it is refused")
                raise _error("file.storage_unavailable") from None
            raise

    async def _insert(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        file: uuid.UUID,
        owner: OwnerRef,
        name: str,
        content_type: str,
        max_size: int,
        write_key: str | None = None,
    ) -> Any:
        """The inserted row, or ``None`` when a live row of the owner already holds the key."""
        try:
            made = await conn.execute(
                text(
                    "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, "
                    "content_type, max_size, write_key) VALUES (:f, :t, :k, :o, :n, :c, :m, :w) "
                    "ON CONFLICT (tenant_id, owner_kind, owner_id, write_key) "
                    "WHERE write_key IS NOT NULL AND state <> 'tombstoned' DO NOTHING "
                    "RETURNING id"
                ),
                {
                    "f": file,
                    "t": to_uuid(ctx.tenant_id, "ten"),
                    "k": owner.kind,
                    "o": owner.id,
                    "n": name,
                    "c": content_type,
                    "m": max_size,
                    "w": write_key,
                },
            )
            if made.first() is None:
                return None
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) == "23514":  # a CHECK the route did not catch
                raise ApiError("request.validation", status=400) from None
            raise
        return await self._row(conn, file)

    async def _event(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        file: uuid.UUID,
        event_type: str,
        owner: OwnerRef | None,
        row: Any,
        **extra: Any,
    ) -> None:
        """One outbox row in the change's own transaction (R10). No key, link or content."""
        payload: dict[str, Any] = {"file_id": from_uuid(file, _FILE_PREFIX)}
        if event_type in {"file.file.stored", "file.file.deleted"}:
            assert owner is not None, "a stored or deleted event names its owner"
            payload["owner"] = {"kind": owner.kind, "id": owner.id}
        if event_type == "file.file.stored":
            payload["content_type"] = row.content_type
        payload.update(extra)
        await conn.execute(
            text(
                "INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload) "
                "VALUES (:t, :f, :y, CAST(:p AS jsonb))"
            ),
            {
                "t": to_uuid(ctx.tenant_id, "ten"),
                "f": file,
                "y": event_type,
                "p": json.dumps(payload),
            },
        )

    async def _audit_change(self, ctx: TenantContext, action: str, file_id: str) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="file",
                target_id=file_id,
                before=None,
                after=None,
                at=datetime.now(UTC),
                request_id=ctx.request_id,
            ),
        )

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        self._admit(ctx, "get_file")
        handed = await self._handed_to_run(ctx, file_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            if handed:
                return _meta(await self._row(conn, to_uuid(file_id, _FILE_PREFIX)))
            return _meta(await self._visible_row(ctx, conn, file_id, READ))

    async def grant_run_files(
        self, ctx: TenantContext, run_id: str, file_ids: tuple[str, ...]
    ) -> None:
        """Run ``run_id`` may read these files as its own: all or none, only files the caller may
        read now and that are ``stored``. The caller is the person who starts the run (oaf-box#16)
        or the parent run that starts it as a child (oaf-orchestrator#40), which ``get_file``
        limits to its own files, those of a child it awaits and those handed to it."""
        if ctx.credential not in ("session", "api_key", "run"):
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        run = _parse_id(run_id, "run")
        if run is None:
            raise ApiError("request.validation", status=400, details={"field": "run_id"})
        files: list[uuid.UUID] = []
        for file_id in file_ids:
            try:
                meta = await self.get_file(ctx, file_id)
            except ApiError as exc:
                if exc.code in ("file.not_found", "auth.forbidden"):
                    raise _error("file.not_found") from None
                raise
            if meta.state == "tombstoned":
                raise _error("file.not_found")
            if meta.state != "stored":
                raise _error("file.not_uploaded")
            files.append(to_uuid(meta.id, _FILE_PREFIX))
        async with scoped_transaction(self._engine, ctx) as conn:
            for file in files:
                await conn.execute(
                    text(
                        "INSERT INTO m18_files.run_file_grants (tenant_id, run_id, file_id) "
                        "VALUES (:t, :r, :f) ON CONFLICT DO NOTHING"
                    ),
                    {"t": to_uuid(ctx.tenant_id, "ten"), "r": run, "f": file},
                )

    async def run_may_read(self, ctx: TenantContext, run_id: str, file_id: str) -> bool:
        """Whether a start handed ``file_id`` to run ``run_id`` (``grant_run_files``)."""
        run, file = _parse_id(run_id, "run"), _parse_id(file_id, _FILE_PREFIX)
        if run is None or file is None:
            return False
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT 1 FROM m18_files.run_file_grants WHERE run_id = :r AND file_id = :f"
                    ),
                    {"r": run, "f": file},
                )
            ).first()
        return row is not None

    async def list_files(
        self, ctx: TenantContext, owner: OwnerRef, page: PageParams
    ) -> Page[FileMeta]:
        self._admit(ctx, "list_files")
        await self._authorize(ctx, READ, owner, missing="file.owner_not_found")
        after = None
        if page.cursor is not None:
            position = decode_cursor(page.cursor, ctx)
            after = _parse_id(str(position.get("id", "")), _FILE_PREFIX)
            if after is None:
                raise ApiError("request.bad_cursor", status=400)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM m18_files.files "
                        "WHERE owner_kind = :k AND owner_id = :o AND state <> 'tombstoned' "
                        "AND (CAST(:a AS uuid) IS NULL OR id > CAST(:a AS uuid)) "
                        "ORDER BY id LIMIT :n"
                    ),
                    {"k": owner.kind, "o": owner.id, "a": after, "n": page.limit + 1},
                )
            ).all()
        items = [_meta(r) for r in rows[: page.limit]]
        more = len(rows) > page.limit
        cursor = encode_cursor({"id": items[-1].id}, ctx) if more and items else None
        return Page[FileMeta](items=items, next_cursor=cursor)

    def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]:
        return self._open_file(ctx, file_id, byte_range)

    async def _open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]:
        self._admit(ctx, "open_file")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._visible_row(ctx, conn, file_id, READ)
            database_tenant = await self._database_tenant(conn)
        if row.state != "stored":
            raise _error("file.not_uploaded" if row.state == "pending" else "file.not_found")
        async for chunk in self._decrypted(
            ctx, database_tenant, file_id, row.size, row.object_salt, byte_range, row.digest
        ):
            yield chunk

    # --- storage -------------------------------------------------------------------------------

    async def _put(
        self,
        ctx: TenantContext,
        database_tenant: str | None,
        file_id: str,
        key: bytes,
        salt: bytes,
        plain: AsyncIterator[bytes],
    ) -> None:
        """Seal ``plain`` as it streams and hand the sealed segments to the store as they are made:
        nothing here holds more than the segment being sealed."""
        if database_tenant is None:
            raise _error("file.storage_refused")
        store = self._store.bound(database_tenant)
        write_key = crypto.object_key(key, salt, database_tenant, file_id)
        sealed = crypto.seal_stream(write_key, database_tenant, file_id, plain)
        try:
            await store.put(ctx.tenant_id, object_path(database_tenant, file_id, salt), sealed)
        finally:
            await _aclose(sealed, plain)

    async def _decrypted(
        self,
        ctx: TenantContext,
        database_tenant: str | None,
        file_id: str,
        size: int,
        salt: bytes | None,
        byte_range: tuple[int, int] | None,
        digest: str | None,
    ) -> AsyncIterator[bytes]:
        """The plaintext of one stored object: the single read path behind ``open_file`` and
        behind a signed ``GET`` link's download, so neither can be checked less than the other.

        A read that carries the whole file is also compared with the digest recorded at write
        time (``digest_checked``); a partial range cannot be, and is left to the cipher."""
        if byte_range is not None:
            start, end = byte_range
            if start < 0 or end < start or start >= max(size, 1):
                raise _error("file.range_invalid")
        if database_tenant is None:
            raise _error("file.storage_refused")
        if salt is None:
            raise _error("file.integrity_failed")
        data_key = (await self._keys.unwrap_file_key(ctx, file_id)).key.get_secret_value()
        try:
            key = crypto.object_key(data_key, bytes(salt), database_tenant, file_id)
        except crypto.IntegrityFailed:
            raise _error("file.integrity_failed") from None
        plain = self._plain(ctx, database_tenant, file_id, key, bytes(salt), byte_range)
        pieces = digest_checked(plain, digest) if whole_file(size, byte_range) else plain
        async for piece in pieces:
            yield piece

    async def _plain(
        self,
        ctx: TenantContext,
        database_tenant: str,
        file_id: str,
        key: bytes,
        salt: bytes,
        byte_range: tuple[int, int] | None,
    ) -> AsyncIterator[bytes]:
        """The object's segments opened under ``key``, cut down to ``byte_range``.

        A ranged read stops as soon as the range is satisfied, so it costs the range rather than
        the object (oaf-api#682). Both iterators are closed on the way out, which is what stops
        the store reading on: the sealed bytes are pulled through ``open_stream``, so abandoning
        it without closing it would leave the object's remaining segments being fetched.

        The sealed stream itself is **not** truncated, and must not be: ``open_stream`` opens the
        last segment it is given with ``final=True`` in the associated data, so a sealed stream cut
        short would fail its own integrity check. Stopping on the plaintext side asks nothing of
        the crypto layer. A ranged read therefore authenticates every segment it returns bytes
        from, and no longer authenticates the segments after them -- which it has no bytes from.
        The store takes a ``byte_range`` of its own that this still passes as ``None``; using it
        needs ``open_stream`` to accept a starting segment index, which is a change to the sealed
        format's reader rather than to this method.
        """
        store = self._store.bound(database_tenant)
        sealed = store.get(ctx.tenant_id, object_path(database_tenant, file_id, salt), None)
        segments = crypto.open_stream(key, database_tenant, file_id, sealed)
        position = 0
        try:
            try:
                async for chunk in segments:
                    if byte_range is None:
                        yield chunk
                        position += len(chunk)
                        continue
                    start, end = byte_range
                    lo, hi = max(start - position, 0), min(end + 1 - position, len(chunk))
                    if lo < hi:
                        yield chunk[lo:hi]
                    position += len(chunk)
                    if position > end:
                        return  # every later segment starts past ``end``
            finally:
                await _aclose(segments, sealed)
        except crypto.IntegrityFailed:
            logger.error("a stored object failed to decrypt")
            raise _error("file.integrity_failed") from None

    # --- links ---------------------------------------------------------------------------------

    async def _key(self) -> bytes:
        key = await self._signing.signing_key()
        if key is None:
            raise _error("file.storage_unavailable")
        return key

    async def _issue(
        self, conn: AsyncConnection, ctx: TenantContext, row: Any, method: LinkMethod
    ) -> Link:
        return (await self._issue_row(conn, ctx, row, method))[1]

    async def _issue_row(
        self, conn: AsyncConnection, ctx: TenantContext, row: Any, method: LinkMethod
    ) -> tuple[uuid.UUID, Link]:
        signing = await self._key()
        secret = new_link_secret()
        self._remember(secret)
        max_size = row.max_size if method == "PUT" else None
        link = (
            await conn.execute(
                text(
                    "INSERT INTO m18_files.file_links (tenant_id, file_id, method, max_size, "
                    "secret_hash) VALUES (:t, :f, :m, :x, :h) "
                    "RETURNING id, created_at, expires_at"
                ),
                {
                    "t": to_uuid(ctx.tenant_id, "ten"),
                    "f": row.id,
                    "m": method,
                    "x": max_size,
                    "h": link_secret_hash(secret),
                },
            )
        ).one()
        link_id = from_uuid(link.id, _LINK_PREFIX)
        file_id = from_uuid(row.id, _FILE_PREFIX)
        signature = sign_link(
            signing,
            link_id=link_id,
            file_id=file_id,
            tenant_id=ctx.tenant_id,
            method=method,
            expires_at=link.created_at + LINK_MAX_LIFETIME,
            max_size=max_size,
        )
        query = urlencode({"link": link_id, "secret": secret, "sig": signature})
        return link.id, Link(
            url=f"{self._origin().rstrip('/')}/v1/files/{file_id}/content?{query}",
            method=method,
            expires_at=link.expires_at,
        )

    async def _is_ingestion_source(self, ctx: TenantContext, file_id: str) -> bool:
        """A knowledge file belongs to its agent, not to the run that reads it, so the own-run
        check would refuse every one. M6 says which files the run may read."""
        if self._knowledge is None or _parse_id(file_id, _FILE_PREFIX) is None:
            return False
        run_id = await self.credential_run(ctx)
        return run_id is not None and await self._knowledge.ingestion_reads(ctx, run_id, file_id)

    async def _handed_to_run(self, ctx: TenantContext, file_id: str) -> bool:
        """A file the start of the caller's run handed to it (``grant_run_files``,
        oaf-box#16): it keeps its owner, so the owner check would refuse it, as it would a
        knowledge file."""
        if ctx.credential != "run" or _parse_id(file_id, _FILE_PREFIX) is None:
            return False
        run_id = await self.credential_run(ctx)
        return run_id is not None and await self.run_may_read(ctx, run_id, file_id)

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link:
        self._admit(ctx, "issue_download_link")
        source = await self._is_ingestion_source(ctx, file_id) or await self._handed_to_run(
            ctx, file_id
        )
        async with scoped_transaction(self._engine, ctx) as conn:
            if source:
                row = await self._row(conn, to_uuid(file_id, _FILE_PREFIX))
            else:
                row = await self._visible_row(ctx, conn, file_id, READ)
            if row.state == "pending":
                raise _error("file.not_uploaded")
            if row.state != "stored":
                raise _error("file.not_found")
            return await self._issue(conn, ctx, row, "GET")

    async def issue_upload_link(self, ctx: TenantContext, file_id: str) -> Link:
        self._admit(ctx, "issue_upload_link")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._visible_row(ctx, conn, file_id, WRITE)
            if row.state == "stored":
                raise _error("file.already_uploaded")
            if row.state != "pending":
                raise _error("file.not_found")
            # An upload claimed by a link that has since expired holds the file no longer: its
            # credential is dead with it, so a fresh link may claim the file again.
            await conn.execute(
                text(
                    "UPDATE m18_files.files f SET upload_link_id = NULL "
                    "WHERE f.id = :f AND f.state = 'pending' AND f.upload_link_id IS NOT NULL "
                    "AND NOT EXISTS (SELECT 1 FROM m18_files.file_links l "
                    "WHERE l.id = f.upload_link_id AND l.expires_at > now())"
                ),
                {"f": row.id},
            )
            return await self._issue(conn, ctx, row, "PUT")

    async def redeem(
        self, link_id: str, secret: str, signature: str, file_id: str, method: LinkMethod
    ) -> Redeemed:
        """The signed link presented with no bearer credential (section 3, *Redeeming*)."""
        self._remember(secret)
        link = _parse_id(link_id, _LINK_PREFIX)
        path_file = _parse_id(file_id, _FILE_PREFIX)
        if link is None or path_file is None or not secret or not signature:
            raise _link_invalid()
        signing = await self._key()
        try:
            # One transaction: the definer mints, then the row's own fields are checked against
            # the URL -- signature, file and method -- and a request that fails any of them rolls
            # the mint back, so a malformed request never spends a single-use PUT link.
            async with no_tenant_transaction(self._engine) as conn:
                row = (
                    await conn.execute(
                        text(
                            "SELECT credential, file_id, method, max_size, created_at "
                            "FROM oaf.redeem_file_link(:l, :s)"
                        ),
                        {"l": link, "s": secret},
                    )
                ).one()
                self._remember(row.credential)
                tenant = _bearer_tenant(row.credential)
                if (
                    tenant is None
                    or row.file_id != path_file
                    or row.method != method
                    or not link_signature_matches(
                        signing,
                        signature,
                        link_id=from_uuid(link, _LINK_PREFIX),
                        file_id=from_uuid(row.file_id, _FILE_PREFIX),
                        tenant_id=tenant,
                        method=row.method,
                        expires_at=row.created_at + LINK_MAX_LIFETIME,
                        max_size=row.max_size,
                    )
                ):
                    raise _link_invalid()
        except DBAPIError:
            raise _link_invalid() from None
        try:
            ctx = await self._links.resolve_value(SecretStr(row.credential))
        except ApiError:
            raise _link_invalid() from None
        if ctx.credential != "file_link" or ctx.tenant_id != tenant:
            raise _link_invalid()
        return Redeemed(
            ctx=ctx,
            link_id=link,
            file_id=from_uuid(row.file_id, _FILE_PREFIX),
            method=cast(LinkMethod, row.method),
            max_size=row.max_size,
        )

    async def _link_row(self, redeemed: Redeemed, file_id: str, method: LinkMethod) -> Any:
        """Under the link's own credential: its one file's row, or ``file.link_invalid``."""
        file = _parse_id(file_id, _FILE_PREFIX)
        if redeemed.method != method or file is None or file_id != redeemed.file_id:
            raise _link_invalid()
        action = READ_CONTENT if method == "GET" else WRITE_CONTENT
        try:
            await self._authorizer.authorize(
                redeemed.ctx, action, Target(ref=TargetRef(kind="file", id=file_id))
            )
        except ApiError:
            raise _link_invalid() from None
        return file

    async def serve(
        self, redeemed: Redeemed, file_id: str, byte_range: tuple[int, int] | None = None
    ) -> tuple[FileMeta, AsyncIterator[bytes]]:
        """A ``GET`` link's download: the row and the decrypted bytes, under its credential.

        The same read as ``open_file``, through the same ``_decrypted``: a whole download is
        compared with the write-time digest, a partial range by the cipher alone."""
        file = await self._link_row(redeemed, file_id, "GET")
        try:
            async with scoped_transaction(self._engine, redeemed.ctx) as conn:
                row = await self._row(conn, file)
                database_tenant = await self._database_tenant(conn)
        except ApiError as exc:
            if exc.code in {"file.not_found", "auth.unauthenticated"}:
                raise _link_invalid() from None
            raise
        if row.state != "stored":
            raise _link_invalid()
        stream = self._decrypted(
            redeemed.ctx,
            database_tenant,
            file_id,
            row.size,
            row.object_salt,
            byte_range,
            row.digest,
        )
        return _meta(row), stream

    async def upload(
        self, redeemed: Redeemed, file_id: str, data: AsyncIterator[bytes]
    ) -> FileMeta:
        """A ``PUT`` link's upload: key, bytes, then ``oaf.complete_link_upload`` (A102), each in
        its own transaction under the link's credential."""
        file = await self._link_row(redeemed, file_id, "PUT")
        ctx = redeemed.ctx
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                row = await self._row(conn, file)
                database_tenant = await self._database_tenant(conn)
        except ApiError as exc:
            if exc.code in {"file.not_found", "auth.unauthenticated"}:
                raise _link_invalid() from None
            raise
        if row.state != "pending":
            raise _error("file.already_uploaded")
        # The body streams (oaf-api#683): past ``max_size`` it is ``file.too_large`` at the piece
        # that crosses it, and short of it ``file.size_mismatch`` before its last segment is
        # sealed. Either way the claim is released and this write's partial object removed.
        body = _Metered(data, row.max_size, exact=row.max_size)
        async with _write_limits().slot(ctx.tenant_id):
            salt = await self._claim(ctx, file)
            completed = False
            wrote = False
            try:
                try:
                    key = await self._keys.create_file_key(ctx, file_id)
                except ApiError as exc:
                    if exc.code != "vault.file_key_exists":
                        raise _link_invalid() from None
                    key = await self._keys.unwrap_file_key(ctx, file_id)  # a retry under one link
                wrote = True
                await self._put(
                    ctx, database_tenant, file_id, key.key.get_secret_value(), salt, body.stream()
                )
                await self._complete(redeemed, file, salt, body, database_tenant)
                completed = True
            finally:
                if not completed:
                    await self._release(ctx, file, salt, database_tenant, file_id, wrote=wrote)
        async with scoped_transaction(self._engine, ctx) as conn:
            return _meta(await self._row(conn, file))

    async def _complete(
        self,
        redeemed: Redeemed,
        file: uuid.UUID,
        salt: bytes,
        body: _Metered,
        database_tenant: str | None,
    ) -> None:
        """Point the file at this write, only while this write's claim is still the current one.

        The row is locked and its salt compared with this write's in the same transaction as
        A102, so no newer claim can slip in between: a write whose claim was released or
        superseded (its link expired and another link claimed) is refused, and its object -- at
        its own path, see ``object_path`` -- is referenced by nothing."""
        try:
            async with scoped_transaction(self._engine, redeemed.ctx) as conn:
                current = (
                    await conn.execute(
                        text(
                            "SELECT f.id FROM m18_files.files f "
                            "WHERE f.id = :f AND f.object_salt = :salt FOR UPDATE"
                        ),
                        {"f": file, "salt": salt},
                    )
                ).first()
                if current is None:
                    raise _link_invalid()
                # The fence (``fence.py``): the object and key this completion is about to make
                # the row's are still there, and no sweep can delete them until it commits.
                await fence.hold(conn, fence.FILE, file)
                await self._still_written(
                    redeemed.ctx, database_tenant, from_uuid(file, _FILE_PREFIX), salt
                )
                await conn.execute(
                    text("SELECT oaf.complete_link_upload(:l, :s, :d)"),
                    {
                        "l": redeemed.link_id,
                        "s": body.size,
                        "d": body.digest,
                    },
                )
        except DBAPIError as exc:
            raise _completion_error(exc) from None
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                raise _link_invalid() from None
            raise

    async def _release(
        self,
        ctx: TenantContext,
        file: uuid.UUID,
        salt: bytes,
        database_tenant: str | None,
        file_id: str,
        *,
        wrote: bool,
    ) -> None:
        """Best effort, after an upload that did not complete: give the claim back, so another
        link may upload at once rather than when this one expires, and remove this write's own
        object. Only this write's claim is released (its link and its salt), never a newer one.
        A keyed file stays its newest reservation's: freeing it would let a superseded link claim
        it, and the writer reserves it again under its key.
        Nothing here may mask the failure being reported, so its own errors are logged only."""
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    text(
                        "UPDATE m18_files.files f SET object_salt = NULL, upload_link_id = "
                        "CASE WHEN f.write_key IS NULL THEN NULL ELSE f.upload_link_id END "
                        "FROM oaf.current_file_link() l "
                        "WHERE f.id = :f AND f.state = 'pending' AND f.object_salt = :salt "
                        "AND f.upload_link_id = l.link_id"
                    ),
                    {"f": file, "salt": salt},
                )
        except Exception:  # noqa: BLE001 - best effort; the original failure is what is raised
            logger.warning("an upload's claim could not be released; it lapses with its link")
        if not wrote or database_tenant is None:
            return
        try:
            store = self._store.bound(database_tenant)
            await store.delete(ctx.tenant_id, object_path(database_tenant, file_id, salt))
        except Exception:  # noqa: BLE001 - an unreferenced object is the sweep's to remove
            logger.warning("an incomplete upload's object could not be removed")

    async def _claim(self, ctx: TenantContext, file: uuid.UUID) -> bytes:
        """One live upload per file: before any byte is written, this link takes the pending row
        (``upload_link_id``) with a fresh salt for this write, under a row lock, or is refused.

        Another link's claim is refused ``file.already_uploaded``; the same link may claim again
        (a retry), and gets a new salt, so a second write is never sealed under the first one's
        key and nonces. The link id is the credential's own, read from ``oaf.current_file_link()``
        in the statement, never the caller's."""
        salt = crypto.new_salt()
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                claimed = (
                    await conn.execute(
                        text(
                            "UPDATE m18_files.files f SET upload_link_id = l.link_id, "
                            "object_salt = :salt FROM oaf.current_file_link() l "
                            "WHERE f.id = :f AND f.id = l.file_id AND l.method = 'PUT' "
                            "AND f.state = 'pending' "
                            "AND (f.upload_link_id IS NULL OR f.upload_link_id = l.link_id) "
                            "RETURNING f.id"
                        ),
                        {"f": file, "salt": salt},
                    )
                ).first()
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                raise _link_invalid() from None
            raise
        if claimed is None:
            raise _error("file.already_uploaded")
        return salt

    # --- pin, unpin, delete --------------------------------------------------------------------

    async def _change(
        self, ctx: TenantContext, file_id: str, action: str, operation: str
    ) -> tuple[Any, OwnerRef]:
        self._admit(ctx, operation)
        file = _parse_id(file_id, _FILE_PREFIX)
        if file is None:
            raise _error("file.not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._row(conn, file)
        if row.state == "tombstoned":
            raise _error("file.not_found")
        owner = OwnerRef.model_construct(kind=row.owner_kind, id=row.owner_id)
        await self._authorize(ctx, action, owner, missing="file.not_found", pinned=row.pinned)
        return row, owner

    async def pin_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        return await self._set_pin(ctx, file_id, pinned=True)

    async def unpin_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        return await self._set_pin(ctx, file_id, pinned=False)

    async def _set_pin(self, ctx: TenantContext, file_id: str, *, pinned: bool) -> FileMeta:
        row, owner = await self._change(ctx, file_id, PIN, "pin_file" if pinned else "unpin_file")
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    "UPDATE m18_files.files SET pinned = :p, pinned_by = :b "
                    "WHERE id = :f AND state <> 'tombstoned'"
                ),
                {"p": pinned, "b": ctx.actor.id if pinned else None, "f": row.id},
            )
            event = "file.file.pinned" if pinned else "file.file.unpinned"
            await self._event(conn, ctx, row.id, event, owner, row, by=ctx.actor.id)
            fresh = await self._row(conn, row.id)
        await self._audit_change(ctx, event.removeprefix("file."), file_id)
        return _meta(fresh)

    async def delete_file(self, ctx: TenantContext, file_id: str) -> None:
        """Tombstone now (rule 3); bytes and key go after the grace, with the sweep (Task 1c)."""
        row, owner = await self._change(ctx, file_id, DELETE, "delete_file")
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    "UPDATE m18_files.files SET state = 'tombstoned', deleted_at = now() "
                    "WHERE id = :f AND state <> 'tombstoned'"
                ),
                {"f": row.id},
            )
            await self._event(
                conn, ctx, row.id, "file.file.deleted", owner, row, reason="requested"
            )
        await self._audit_change(ctx, "file.deleted", file_id)

    # --- retention and the sweep (oaf-api#30; rules 5 and 9) -----------------------------------

    async def _owner_change(self, ctx: TenantContext, owner: OwnerRef, operation: str) -> None:
        """Who may change an owner's files: its own run, or whoever may delete files of an owner
        it can see (``file.delete``, builder and above). An owner it cannot see is
        ``file.owner_not_found``, before any row is touched."""
        self._admit(ctx, operation)
        await self._authorize(ctx, DELETE, owner, missing="file.owner_not_found")

    async def delete_owner_files(self, ctx: TenantContext, owner: OwnerRef) -> int:
        """Tombstone every file of an owner being deleted, pinned ones too; how many.

        Each file gets its ``file.file.deleted`` (reason ``owner_deleted``) in the same
        transaction; its bytes and key go with the sweep after the grace, as for any tombstone."""
        await self._owner_change(ctx, owner, "delete_owner_files")
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "UPDATE m18_files.files SET state = 'tombstoned', deleted_at = now() "
                        "WHERE owner_kind = :k AND owner_id = :o AND state <> 'tombstoned' "
                        "RETURNING id, content_type"
                    ),
                    {"k": owner.kind, "o": owner.id},
                )
            ).all()
            for row in rows:
                await self._event(
                    conn, ctx, row.id, "file.file.deleted", owner, row, reason="owner_deleted"
                )
        if rows:
            await self._audit_owner(ctx, "file.owner_files.deleted", owner, len(rows))
        return len(rows)

    async def set_owner_expiry(
        self, ctx: TenantContext, owner: OwnerRef, expires_at: datetime | None
    ) -> int:
        """The owner's retention, on its files (M9 at run end, and on a retention change).

        Written on every file of the owner that is not a tombstone, pinned ones included, so a
        file unpinned later follows its owner's retention again without another call; the sweep
        never tombstones a pinned file whatever its expiry says. Returns how many **unpinned**
        files now carry it, which is the contract's count (ruling in the pull request)."""
        await self._owner_change(ctx, owner, "set_owner_expiry")
        if expires_at is not None and expires_at.tzinfo is None:
            raise ApiError("request.validation", status=400)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "UPDATE m18_files.files SET expires_at = :e "
                        "WHERE owner_kind = :k AND owner_id = :o AND state <> 'tombstoned' "
                        "RETURNING pinned"
                    ),
                    {"e": expires_at, "k": owner.kind, "o": owner.id},
                )
            ).all()
        return sum(1 for row in rows if not row.pinned)

    async def sweep_tenant(self, ctx: TenantContext) -> SweepReport:
        """One tenant's sweep, under the job credential that ``oaf.dequeue_job()`` minted for a
        ``file_sweep`` job (ADR 0006 rule 9, A2); ``sweep.py`` has the steps."""
        if ctx.credential not in KINDS["sweep_tenant"]:
            # The contract's own refusal for this one (section 7): the sweep is a job's.
            raise ApiError("auth.forbidden", status=403)
        return await TenantSweep(self, ctx).run()

    async def _audit_owner(
        self, ctx: TenantContext, action: str, owner: OwnerRef, count: int
    ) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind=owner.kind,
                target_id=owner.id,
                before=None,
                after={"files": count},
                at=datetime.now(UTC),
                request_id=ctx.request_id,
            ),
        )


# A bearer value's tenant part, as M1 formats every credential (``<kind>_ten_<32 hex>_<secret>``);
# the redeemed one is a ``file_link``'s. Read only to check the link's signature before the mint
# commits; the credential is then admitted by M1's resolver like any other.
_LINK_BEARER = re.compile(r"oafl_(ten_[0-9a-f]{32})_[0-9a-f]{64}")


def _bearer_tenant(value: str) -> str | None:
    found = _LINK_BEARER.fullmatch(value)
    return None if found is None else found.group(1)


def _completion_error(exc: DBAPIError) -> ApiError:
    """A102's refusal: its section 5 code (raised as ``P0001``), else ``file.link_invalid``."""
    orig: Any = exc.orig
    diag = getattr(orig, "diag", None)
    message = getattr(diag, "message_primary", None)
    if getattr(orig, "sqlstate", None) == "P0001" and message in ERROR_CODES:
        return _error(message)
    return _link_invalid()


def headers_for(meta: FileMeta) -> Mapping[str, str]:
    """Rule 6: every download is an attachment and is never sniffed."""
    safe = "".join(c for c in meta.name if c.isascii() and (c.isalnum() or c in "._- "))
    return {
        "Content-Disposition": f'attachment; filename="{safe or "file"}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Type": "application/octet-stream",
    }
