# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Installation objects (contract M18 section 2 ``InstallationObjects``; ADR 0006 rule 8).

Signed code stored by identity digest -- extension archives and signatures, built-in packages --
in the installation scope: an ``installation_objects`` row with no ``tenant_id``, and an object at
``installation/<kind>/<row id>``. Three walls:

* **No tenant credential can write here.** ``put_installation_object`` runs on the maintenance
  login (the operator paths: M5's extension install on an operator's request, M17's upgrades). The
  API's own login holds ``SELECT`` on the table and nothing else, so no request a tenant can make
  writes a row, and the API process has no write path to the installation prefix.
* **The key is never the caller's.** It is built from the row's random id. The identity digest
  is checked against a fixed shape and stored as data; it never becomes a path.
* **A run is served only what it pins.** ``get_installation_object_for_run`` answers a ``run``
  credential for its own run, and only if M9's pins for that run name the digest
  (``M09.get_run_pins``). The bytes are checked against the digest recorded at write time before
  any of them is returned; the box executor checks the identity digest and the signature again
  (ADR 0002), since these objects are signed code rather than tenant data.

Order of refusals: an unknown digest is ``installation_object.not_found`` before the pins are
asked, so a run learns only that a platform package exists, which is not tenant data.
"""

import hashlib
import logging
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, get_args

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m18_files import (
    ERROR_CODES,
    InstallationObject,
    InstallationObjectKind,
)
from oaf_kernel.db import maintenance_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m18_files import fence
from oaf_api.m18_files.paths import installation_path

__all__ = [
    "InstallationStore",
    "PostgresInstallationObjects",
    "RunPinSource",
    "valid_identity_digest",
]

logger = logging.getLogger(__name__)

_KINDS = frozenset(get_args(InstallationObjectKind))
# The same shape the table's CHECK enforces: an algorithm label and a digest, nothing a path could
# be made of. Never a key in any case (module docstring).
_DIGEST = re.compile(r"[a-z0-9]{1,16}:[A-Za-z0-9._-]{1,128}")


class InstallationStore(Protocol):
    """The adapter's installation scope: ``installation/<kind>/<uuid>`` keys only."""

    async def put(self, key: str, data: AsyncIterator[bytes]) -> None: ...

    def get(self, key: str) -> AsyncIterator[bytes]: ...

    async def delete(self, key: str) -> None: ...

    async def age(self, key: str) -> timedelta: ...

    def list(self) -> AsyncIterator[str]: ...


class RunPinSource(Protocol):
    """``M09.get_run_pins`` under the run's own credential: the identity digests it pins."""

    async def pinned_digests(self, ctx: TenantContext, run_id: str) -> frozenset[str]: ...


InstallationAudit = Callable[[AuditEntry], Awaitable[None]]


def _error(code: str) -> ApiError:
    return ApiError(code, status=ERROR_CODES.get(code, 400))


def _raised(exc: DBAPIError) -> str | None:
    """The code a definer raised (SQLSTATE ``P0001``, the code as its message), or ``None``."""
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    return getattr(getattr(orig, "diag", None), "message_primary", None)


def valid_identity_digest(kind: str, identity_digest: str) -> None:
    if kind not in _KINDS or not _DIGEST.fullmatch(identity_digest):
        raise ApiError("request.validation", status=400)


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


class PostgresInstallationObjects:
    def __init__(
        self,
        engine: AsyncEngine,
        *,
        store: InstallationStore,
        pins: RunPinSource,
        maintenance: AsyncEngine | None = None,
        audit: InstallationAudit | None = None,
    ) -> None:
        self._engine = engine
        self._maint = maintenance
        self._store = store
        self._pins = pins
        self._audit = audit

    async def put_installation_object(
        self, kind: InstallationObjectKind, identity_digest: str, data: AsyncIterator[bytes]
    ) -> InstallationObject:
        """Store signed code by identity digest, on the maintenance login only.

        Write order as for files (rule 3): the object at a fresh row id's path, then the row. A
        digest already stored answers the existing row; the new object is removed (it is
        referenced by nothing, and ``sweep_installation`` would remove it after the grace)."""
        valid_identity_digest(kind, identity_digest)
        if self._maint is None:
            raise ApiError("auth.forbidden", status=403)
        body = b"".join([chunk async for chunk in data])
        object_id = uuid.uuid4()
        key = installation_path(kind, object_id)
        await self._store.put(key, _one(body))
        return await self._record_row(object_id, kind, identity_digest, body)

    async def _record_row(
        self,
        object_id: uuid.UUID,
        kind: InstallationObjectKind,
        identity_digest: str,
        body: bytes,
    ) -> InstallationObject:
        """The row naming a written object, behind the fence (``fence.py``): only while the
        object is still there, so an installation sweep that deleted it first wins."""
        assert self._maint is not None
        key = installation_path(kind, object_id)
        async with maintenance_transaction(self._maint) as conn:
            await fence.hold(conn, fence.INSTALLATION, object_id)
            try:
                await self._store.age(key)
            except (ApiError, KeyError, FileNotFoundError):
                logger.warning("an installation write lost its object before its row; refused")
                raise _error("file.storage_unavailable") from None
            inserted = (
                await conn.execute(
                    text(
                        "INSERT INTO m18_files.installation_objects "
                        "(id, kind, identity_digest, size, content_digest) "
                        "VALUES (:i, :k, :d, :s, :c) "
                        "ON CONFLICT (kind, identity_digest) DO NOTHING RETURNING id"
                    ),
                    {
                        "i": object_id,
                        "k": kind,
                        "d": identity_digest,
                        "s": len(body),
                        "c": hashlib.sha256(body).hexdigest(),
                    },
                )
            ).first()
            row = (
                await conn.execute(
                    text(
                        "SELECT kind, identity_digest, size FROM m18_files.installation_objects "
                        "WHERE kind = :k AND identity_digest = :d"
                    ),
                    {"k": kind, "d": identity_digest},
                )
            ).one()
        if inserted is None:
            await self._store.delete(key)
        else:
            await self._record("installation_object.stored", str(object_id), len(body))
        return InstallationObject(kind=row.kind, identity_digest=row.identity_digest, size=row.size)

    async def put_installation_object_as_operator(
        self,
        ctx: TenantContext,
        kind: InstallationObjectKind,
        identity_digest: str,
        data: AsyncIterator[bytes],
    ) -> InstallationObject:
        """``put_installation_object`` on an **operator's** request served by the API (oaf-api#41:
        M5's extension install). The object is written first at a fresh row id's path, as on the
        maintenance path; the row is then recorded by ``m18_files.record_installation_object``
        under the caller's own credential, which refuses anyone but the installation operator
        (``auth.forbidden``), so no tenant credential can make a row here. A digest already
        stored answers the existing row and the new object is removed."""
        valid_identity_digest(kind, identity_digest)
        body = b"".join([chunk async for chunk in data])
        object_id = uuid.uuid4()
        key = installation_path(kind, object_id)
        await self._store.put(key, _one(body))
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                await fence.hold(conn, fence.INSTALLATION, object_id)
                row = (
                    await conn.execute(
                        text(
                            "SELECT object_id, inserted, size "
                            "FROM m18_files.record_installation_object(:i, :k, :d, :s, :c)"
                        ),
                        {
                            "i": object_id,
                            "k": kind,
                            "d": identity_digest,
                            "s": len(body),
                            "c": hashlib.sha256(body).hexdigest(),
                        },
                    )
                ).one()
        except DBAPIError as exc:
            await self._store.delete(key)
            if _raised(exc) == "auth.forbidden":
                raise ApiError("auth.forbidden", status=403) from None
            raise
        except BaseException:
            await self._store.delete(key)
            raise
        if not row.inserted:
            await self._store.delete(key)
        return InstallationObject(kind=kind, identity_digest=identity_digest, size=row.size)

    def get_installation_object_for_run(
        self, ctx: TenantContext, kind: InstallationObjectKind, identity_digest: str
    ) -> AsyncIterator[bytes]:
        return self._serve(ctx, kind, identity_digest)

    async def _serve(
        self, ctx: TenantContext, kind: InstallationObjectKind, identity_digest: str
    ) -> AsyncIterator[bytes]:
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        valid_identity_digest(kind, identity_digest)
        row = await self._row(ctx, kind, identity_digest)
        # A run asks for its own pins only: the run id is the credential's, never an argument.
        if identity_digest not in await self._pins.pinned_digests(ctx, ctx.actor.id):
            raise _error("installation_object.not_pinned")
        body, _ = await self._verified(kind, identity_digest, row)
        yield body

    async def read_verified_for_run(
        self, ctx: TenantContext, kind: InstallationObjectKind, identity_digest: str
    ) -> tuple[bytes, str]:
        """The whole object and the content digest recorded when it was written, for a caller that
        has **already** decided this run may have it (M18's listener, after the run's pin and the
        package's own objects; ``FilesInternal.get_installation_object_for_run``). No pin is asked
        here, so nothing else may call it.

        ``installation_object.not_found`` for no row or no stored object;
        ``file.integrity_failed`` when the bytes no longer hash to the recorded digest, so no
        byte of a damaged object is returned, in any chunk."""
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        valid_identity_digest(kind, identity_digest)
        row = await self._row(ctx, kind, identity_digest)
        return await self._verified(kind, identity_digest, row)

    async def _row(
        self, ctx: TenantContext, kind: InstallationObjectKind, identity_digest: str
    ) -> Any:
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT id, content_digest FROM m18_files.installation_objects "
                        "WHERE kind = :k AND identity_digest = :d"
                    ),
                    {"k": kind, "d": identity_digest},
                )
            ).first()
        if row is None:
            raise _error("installation_object.not_found")
        return row

    async def _verified(
        self, kind: InstallationObjectKind, identity_digest: str, row: Any
    ) -> tuple[bytes, str]:
        """The bytes, checked against the digest recorded at write time; never recomputed from
        what was read."""
        try:
            body = b"".join([c async for c in self._store.get(installation_path(kind, row.id))])
        except ApiError as exc:
            if exc.code == "file.not_found":
                raise _error("installation_object.not_found") from None
            raise
        if hashlib.sha256(body).hexdigest() != row.content_digest:
            logger.error("an installation object did not match its recorded digest")
            raise _error("file.integrity_failed")
        return body, str(row.content_digest)

    async def _record(self, action: str, target: str, size: int) -> None:
        if self._audit is None:
            return
        await self._audit(
            AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=Actor(kind="system", id="oaf-files-maintenance"),
                source="system",
                action=action,
                target_kind="installation_object",
                target_id=target,
                before=None,
                after={"size": size},
                at=datetime.now(UTC),
                request_id=new_id("req"),
            )
        )
