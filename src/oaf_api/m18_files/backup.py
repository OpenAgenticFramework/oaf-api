# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The object half of a backup set (contract M18 section 2 ``FilesMaintenance``; 6.15; oaf-api#34).

M17's ``backup``, ``restore`` and ``restore-drill`` drive these; nothing here decides when.

**What goes into a set: the objects the database snapshot references, still sealed.** Which
objects those are is read from M18's own rows -- every ``stored`` file (its tenant, id and the salt
of the write it points at) and every installation object -- in the **same snapshot ``pg_dump``
took** when the caller hands one over (``snapshot``: an id from ``pg_export_snapshot()``, imported
with ``SET TRANSACTION SNAPSHOT``). So the set carries exactly the objects the dump's rows name,
not whatever happens to be in the store when the copy runs: a file stored after the snapshot is
not in the dump and is not copied; a file deleted after it is still in the dump, and its bytes are
still in the store because deleted bytes are kept for the grace (``PURGE_GRACE``). That second
half is why M17 refuses a backup whose window exceeds the grace.

**Every path is built from a row, never read out of the set** (ADR 0006 rule 2). A set's
``index.json`` lists the objects it carries, each by the key the row gave it; on the way back in,
each restored row's key is built again from the row, and only an object the index lists **at that
exact key** is written, to that key, behind the adapter's wall bound to the row's own tenant. An
entry under one tenant's prefix can therefore only ever land under that tenant's prefix, at a path
a row of that tenant names; anything else in the set is left where it is and counted.

**Nothing in a set opens without the master key's sealed backup** (ADR 0016). Tenant objects are
copied as the store holds them -- AES-256-GCM segments under a per-write key derived from the
file's data key -- and the data keys stay in M3's rows, wrapped under tenant keys wrapped under a
master key. The index holds keys, sizes and digests **of the sealed bytes**: no plaintext, no
plaintext digest (that is in the dump, in the row), and no key. Installation objects are signed
platform code (contract M18 ``InstallationObjects``), stored unencrypted by design, and copied as
they are.

**Checked three ways on the way back.** An object is restored only when its bytes match the
index's size and digest **and** the row: a tenant object must be exactly ``sealed_size`` of the
row's plaintext size, an installation object must hash to the row's ``content_digest``. A row whose
object fails any of these, or is not in the set, is ``missing``. Decrypting each tenant object
needs its data key, which is ``verify_objects``' job and the drill's (M17), not the restore's.

**A database whose M18 tables have not landed yet holds no object** (oaf-api#408). A phase 1
install records M18 at its tombstone revisions: ``files`` lands at ``0003_files`` (the module's
phase 2 landing) and ``installation_objects`` at ``0004_retention_and_purge``. Which tables to read
is decided from the module's own version table, read in the same snapshot, never from a table
being missing: at a revision that creates a table, its absence is still an error.

Nothing here logs a tenant id, a path or a key; counts only.
"""

import errno
import hashlib
import json
import logging
import os
import re
import stat
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from oaf_kernel.contracts.m18_files import ObjectBackupReport, ObjectRestoreReport
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.guard.migration_text import ancestors, module_scripts
from oaf_api.m18_files import crypto
from oaf_api.m18_files.paths import (
    installation_path,
    object_path,
    parse_installation_path,
    parse_object_path,
)
from oaf_api.m18_files.store_local import ObjectExists

__all__ = [
    "INDEX_NAME",
    "BackupObjectsInvalid",
    "ObjectsMissing",
    "RestoredObjects",
    "StoredObject",
    "VerifyReport",
    "backup_objects",
    "read_index",
    "referenced_objects",
    "restore_objects",
    "store_holds_objects",
    "verify_objects",
]

logger = logging.getLogger(__name__)

#: The set's list of the objects it carries: ``[{"key", "size", "sha256"}, ...]``, sorted by key.
INDEX_NAME = "index.json"

#: ``pg_export_snapshot()``'s answer: hex groups and a counter. It is inlined into ``SET
#: TRANSACTION SNAPSHOT``, which takes no bind parameter, so nothing else is accepted.
_SNAPSHOT = re.compile(r"[0-9A-F]+-[0-9A-F]+(-[0-9]+)?")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CHUNK = 256 * 1024

_FILES = text(
    "SELECT tenant_id, id, object_salt, size, digest FROM m18_files.files "
    "WHERE state = 'stored' ORDER BY tenant_id, id"
)
_INSTALLATION = text(
    "SELECT id, kind, size, content_digest FROM m18_files.installation_objects ORDER BY id"
)
#: The revisions M18 records. No ``to_regclass`` guard: every release's M18 has a version table
#: (``0001_tombstones`` is phase 1), so its absence is an error and is left to fail as one.
_HEADS = text("SELECT version_num FROM m18_files.alembic_version")
#: The revision that creates each table ``referenced_objects`` reads.
FILES_FROM = "0003_files"
INSTALLATION_FROM = "0004_retention_and_purge"


class BackupObjectsInvalid(Exception):
    """The set's object half is not one this build wrote: refused, never guessed at."""


class ObjectsMissing(Exception):
    """Rows of the snapshot whose object could not be copied whole. Counts only."""

    def __init__(self, missing: int, total: int) -> None:
        self.missing = missing
        self.total = total
        super().__init__(
            f"{missing} of {total} object(s) the database snapshot references could not be "
            f"copied whole from the object store"
        )


@dataclass(frozen=True)
class StoredObject:
    """One object a row references, and what the row says it must be."""

    key: str
    tenant_id: str | None  # None for an installation object
    file_id: str | None
    salt: bytes | None
    size: int  # a file's plaintext size; an installation object's stored size
    digest: str  # a file's plaintext sha256; an installation object's content sha256

    def sealed_matches(self, body: bytes) -> bool:
        """Whether ``body`` is the shape the row says: a tenant object exactly ``sealed_size`` of
        the plaintext, an installation object hashing to its recorded digest."""
        if self.tenant_id is None:
            return len(body) == self.size and hashlib.sha256(body).hexdigest() == self.digest
        return len(body) == crypto.sealed_size(self.size)


class _Stores(Protocol):
    def bound(self, database_tenant: str | None) -> Any: ...

    def installation(self) -> Any: ...


def _reached(heads: list[str], revision: str) -> bool:
    """Whether M18, recording ``heads``, is at or past ``revision``.

    A head this build does not ship is a later release's, so every table this build knows of is
    there: answered ``True``, and a missing table then fails as the error it is."""
    scripts = module_scripts("m18_files")
    if scripts is None:
        raise BackupObjectsInvalid("this build ships no m18_files migrations")
    below = ancestors(scripts, heads)
    return below is None or revision in below


async def referenced_objects(
    engine: AsyncEngine, snapshot: str | None = None
) -> list[StoredObject]:
    """Every object a row references, read on the maintenance login -- in ``snapshot`` when given.

    ``snapshot`` is the id ``pg_export_snapshot()`` answered in the transaction ``pg_dump`` took
    its dump in; importing it here makes this list the dump's own view of the rows."""
    if snapshot is not None and not _SNAPSHOT.fullmatch(snapshot):
        raise BackupObjectsInvalid("the snapshot id is not one pg_export_snapshot() answers")
    async with maintenance_transaction(engine) as conn:
        # One snapshot for the version read and the table reads, so the heads decide what is read.
        await conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
        if snapshot is not None:
            await conn.execute(text(f"SET TRANSACTION SNAPSHOT '{snapshot}'"))
        heads = [str(r[0]) for r in (await conn.execute(_HEADS)).all()]
        if not heads:
            raise BackupObjectsInvalid("m18_files records no revision")
        files = (await conn.execute(_FILES)).all() if _reached(heads, FILES_FROM) else []
        installed = (
            (await conn.execute(_INSTALLATION)).all() if _reached(heads, INSTALLATION_FROM) else []
        )
    out: list[StoredObject] = []
    for row in files:
        tenant, file_id = from_uuid(row.tenant_id, "ten"), from_uuid(row.id, "fil")
        salt = bytes(row.object_salt)
        out.append(
            StoredObject(
                key=object_path(tenant, file_id, salt),
                tenant_id=tenant,
                file_id=file_id,
                salt=salt,
                size=int(row.size),
                digest=str(row.digest),
            )
        )
    for row in installed:
        out.append(
            StoredObject(
                key=installation_path(row.kind, row.id),
                tenant_id=None,
                file_id=None,
                salt=None,
                size=int(row.size),
                digest=str(row.content_digest),
            )
        )
    return out


async def _read(stores: _Stores, ref: StoredObject) -> bytes:
    """The object ``ref`` names, through the adapter's wall bound to the row's own tenant."""
    if ref.tenant_id is None:
        chunks = stores.installation().get(ref.key)
    else:
        chunks = stores.bound(ref.tenant_id).get(ref.tenant_id, ref.key, None)
    return b"".join([chunk async for chunk in chunks])


async def _one(body: bytes) -> AsyncIterator[bytes]:
    yield body


async def _create(stores: _Stores, ref: StoredObject, body: bytes) -> tuple[int, int, int]:
    """Write a restored object **only where nothing is**: ``ObjectExists`` otherwise, with the
    object found there untouched. Returns the created file's identity, for ``undo``."""
    if ref.tenant_id is None:
        made: tuple[int, int, int] = await stores.installation().put_new(ref.key, _one(body))
    else:
        made = await stores.bound(ref.tenant_id).put_new(ref.tenant_id, ref.key, _one(body))
    return made


def _write_new(base: Path, key: str, body: bytes) -> None:
    """``base/<key>``, a file this run creates (``0600``) in directories it creates (``0700``),
    never through a symbolic link. ``key`` is a row's key or ``INDEX_NAME``, never the set's."""
    current = base
    parts = key.split("/")
    for part in parts[:-1]:
        current = current / part
        try:
            os.mkdir(current, 0o700)
        except FileExistsError:
            if not stat.S_ISDIR(os.lstat(current).st_mode):
                raise BackupObjectsInvalid("a directory of the set is not a directory") from None
    fd = os.open(current / parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(body)
        out.flush()
        os.fsync(out.fileno())


async def backup_objects(
    engine: AsyncEngine, stores: _Stores, destination: Path, *, snapshot: str | None = None
) -> ObjectBackupReport:
    """Copy every object the snapshot's rows reference, still sealed, into ``destination``.

    ``destination`` must not exist yet (M17 creates the set's directory and nothing in it). Every
    referenced object must come out whole -- present, and the shape its row says -- or the copy
    is refused with ``ObjectsMissing``: a set that silently lacks an object is not discovered
    until somebody needs that file back."""
    refs = await referenced_objects(engine, snapshot)
    destination.mkdir(mode=0o700)
    entries: list[dict[str, object]] = []
    total = 0
    missing = 0
    for ref in refs:
        try:
            body = await _read(stores, ref)
        except ApiError:
            missing += 1
            continue
        if not ref.sealed_matches(body):
            missing += 1
            continue
        _write_new(destination, ref.key, body)
        entries.append(
            {"key": ref.key, "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        )
        total += len(body)
    if missing:
        logger.error("backup: %d referenced object(s) could not be copied whole", missing)
        raise ObjectsMissing(missing, len(refs))
    entries.sort(key=lambda e: str(e["key"]))
    _write_new(destination, INDEX_NAME, (json.dumps(entries, indent=1) + "\n").encode())
    return ObjectBackupReport(objects=len(entries), bytes=total)


@dataclass(frozen=True)
class IndexEntry:
    key: str
    size: int
    sha256: str


def read_index(source: Path) -> dict[str, IndexEntry]:
    """The set's ``index.json``, validated: every key one of the two shapes a row builds, each at
    most once, each with a size and a sha256. Anything else refuses the whole set."""
    path = source / INDEX_NAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise BackupObjectsInvalid(f"the set's objects hold no {INDEX_NAME}") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BackupObjectsInvalid(f"{INDEX_NAME} is a symbolic link") from None
        raise
    with os.fdopen(fd, "rb") as handle:
        try:
            raw = json.loads(handle.read())
        except ValueError:
            raise BackupObjectsInvalid(f"{INDEX_NAME} is not readable JSON") from None
    if not isinstance(raw, list):
        raise BackupObjectsInvalid(f"{INDEX_NAME} is not a list")
    out: dict[str, IndexEntry] = {}
    for item in raw:
        if not isinstance(item, dict):
            raise BackupObjectsInvalid(f"an entry of {INDEX_NAME} is not an object")
        key, size, digest = item.get("key"), item.get("size"), item.get("sha256")
        if not isinstance(key, str) or (
            parse_object_path(key) is None and parse_installation_path(key) is None
        ):
            raise BackupObjectsInvalid(f"an entry of {INDEX_NAME} names no object key")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise BackupObjectsInvalid(f"an entry of {INDEX_NAME} has no size")
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise BackupObjectsInvalid(f"an entry of {INDEX_NAME} has no sha256")
        if key in out:
            raise BackupObjectsInvalid(f"{INDEX_NAME} lists one key twice")
        out[key] = IndexEntry(key=key, size=size, sha256=digest)
    return out


def store_holds_objects(root: Path) -> int:
    """How many objects are under the store's ``tenants/`` and ``installation/`` (a missing root
    holds none). A restore goes into an empty store, as it goes into a database-only install."""
    count = 0
    for top in ("tenants", "installation"):
        base = root / top
        if base.is_symlink():
            count += 1
            continue
        if not base.is_dir():
            continue
        count += sum(1 for p in base.rglob("*") if p.is_symlink() or p.is_file())
    return count


@dataclass
class RestoredObjects:
    """What ``restore_objects`` created, so a restore that fails later can take exactly that back
    out -- and nothing else."""

    report: ObjectRestoreReport = field(default_factory=ObjectRestoreReport)
    unreferenced: int = 0
    #: Rows whose key already held an object this restore did not write; it was left alone.
    occupied: int = 0
    #: Each object this restore created, with the identity of the file it created.
    written: list[tuple[StoredObject, tuple[int, int, int]]] = field(default_factory=list)

    async def undo(self, stores: _Stores) -> int:
        """Delete each object this restore created, **only while it is still the file it
        created**: one replaced since (another writer's) is left alone. How many of its own
        could not be removed."""
        left = 0
        for ref, identity in self.written:
            try:
                if ref.tenant_id is None:
                    await stores.installation().remove_if(ref.key, identity)
                else:
                    await stores.bound(ref.tenant_id).remove_if(ref.tenant_id, ref.key, identity)
            except (ApiError, OSError):
                left += 1
        return left


async def restore_objects(
    engine: AsyncEngine,
    stores: _Stores,
    source_stores: _Stores,
    source: Path,
    restored: RestoredObjects,
) -> ObjectRestoreReport:
    """Bring back every object a restored row references, at the key that row builds.

    ``source_stores`` reads the set's object directory through the same adapter (so its walls --
    the key's shape, no symbolic link on the way down -- apply to a set too). ``restored``
    collects what was written, for ``undo``; the report is also left on it."""
    index = read_index(source)
    refs = await referenced_objects(engine)
    wanted = {ref.key for ref in refs}
    count = 0
    total = 0
    missing = 0
    for ref in refs:
        entry = index.get(ref.key)
        if entry is None:
            missing += 1
            continue
        try:
            body = await _read(source_stores, ref)
        except ApiError:
            missing += 1
            continue
        if (
            len(body) != entry.size
            or hashlib.sha256(body).hexdigest() != entry.sha256
            or not ref.sealed_matches(body)
        ):
            missing += 1
            continue
        try:
            identity = await _create(stores, ref, body)
        except ObjectExists:
            restored.occupied += 1
            missing += 1
            continue
        restored.written.append((ref, identity))
        count += 1
        total += len(body)
    restored.unreferenced = sum(1 for key in index if key not in wanted)
    if missing or restored.unreferenced:
        logger.warning(
            "restore: %d row(s) without their object (%d already occupied by another writer), "
            "%d object(s) in the set no row names",
            missing,
            restored.occupied,
            restored.unreferenced,
        )
    restored.report = ObjectRestoreReport(objects=count, bytes=total, missing=missing)
    return restored.report


#: ``(tenant id, file id) -> the file's data key``: M3's, never derived here.
OpenFileKey = Callable[[str, str], Awaitable[bytes]]


@dataclass(frozen=True)
class VerifyReport:
    files: int = 0
    installation: int = 0
    failures: tuple[str, ...] = ()


async def verify_objects(
    engine: AsyncEngine, stores: _Stores, open_key: OpenFileKey
) -> VerifyReport:
    """Every referenced object read back from ``stores`` and checked against its row: a tenant
    file **decrypts** under its data key and hashes to the row's plaintext digest and size; an
    installation object hashes to its recorded digest. Each failure names the row's id (a file
    id or an installation object id -- never a tenant id, a path or any bytes)."""
    refs = await referenced_objects(engine)
    failures: list[str] = []
    files = installed = 0
    for ref in refs:
        if ref.tenant_id is None:
            installed += 1
            name = f"installation object {ref.key.rsplit('/', 1)[-1]}"
            try:
                body = await _read(stores, ref)
            except ApiError:
                failures.append(f"{name}: not in the restored store")
                continue
            if not ref.sealed_matches(body):
                failures.append(f"{name}: does not match its recorded digest")
            continue
        files += 1
        assert ref.file_id is not None and ref.salt is not None
        name = f"file {ref.file_id}"
        try:
            data_key = await open_key(ref.tenant_id, ref.file_id)
        except Exception:  # noqa: BLE001 - named, never forwarded: M3's error can quote rows
            failures.append(f"{name}: its data key could not be opened")
            continue
        try:
            key = crypto.object_key(data_key, ref.salt, ref.tenant_id, ref.file_id)
            plain = hashlib.sha256()
            size = 0
            sealed = stores.bound(ref.tenant_id).get(ref.tenant_id, ref.key, None)
            async for chunk in crypto.open_stream(key, ref.tenant_id, ref.file_id, sealed):
                plain.update(chunk)
                size += len(chunk)
        except ApiError:
            failures.append(f"{name}: not in the restored store")
            continue
        except crypto.IntegrityFailed:
            failures.append(f"{name}: does not decrypt")
            continue
        if size != ref.size or plain.hexdigest() != ref.digest:
            failures.append(f"{name}: decrypts to bytes that do not match its row")
    return VerifyReport(files=files, installation=installed, failures=tuple(failures))
