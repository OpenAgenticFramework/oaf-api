# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``LocalDiskStore``: the default object store, a directory on a named volume (ADR 0006 4, 11).

**The wall (rule 4), in front of every call.** The adapter holds two tenant sources and refuses
unless they agree:

* ``database_tenant`` -- what ``oaf.current_tenant()`` said in the request's own transaction, bound
  once per call by ``bound()``; an unbound store has none and refuses everything;
* ``resolved_tenant`` -- the argument, the tenant the API resolved for the request.

Then the key must start with ``tenants/<that tenant>/``, and the rest of it must be a plain
relative path: no empty, ``.`` or ``..`` segment, no encoded dot or slash, no backslash, no NUL.
On disk, no component of the path may be a symbolic link -- each one is checked with ``lstat`` and
the file itself is opened with ``O_NOFOLLOW`` -- so a link planted anywhere under the root cannot
lead out of the tenant's directory. Every refusal is ``file.storage_refused`` and is logged as a
defect with the key's shape only (never its bytes, never a tenant's data).

``purge_prefix`` is the one call with no second source: it is reachable only from the maintenance
purge, whose tenant id comes from ``oaf.claim_tenant_purge()`` and never from a caller. It still
refuses anything that is not exactly a tenant id (``ten_`` and 32 hex digits), so whatever it is
handed it can only ever name one directory directly under ``tenants/`` -- never ``installation/``,
never the root, never a path.

``installation()`` is the installation scope's own view (ADR 0006 rule 8): it serves only keys of
exactly the shape ``installation/<kind>/<uuid>``, which ``paths.installation_path`` builds from a
row, and nothing under ``tenants/``.

Writes go to a temporary name in the same directory and are renamed into place, so a reader never
sees half an object and a failed write leaves nothing behind under the real key. ``put`` writes each
piece as it arrives (oaf-api#683): it holds one piece at a time, never the object.
"""

import asyncio
import errno
import logging
import os
import re
import stat
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import BinaryIO

from oaf_kernel.contracts.m18_files import ObjectHead
from oaf_kernel.errors import ApiError

from oaf_api.m18_files.paths import TENANT_ID, parse_installation_path

__all__ = ["LocalDiskStore", "ObjectExists", "check_key"]

logger = logging.getLogger(__name__)

_READ_CHUNK = 256 * 1024
_ENCODED = re.compile(r"%2e|%2f|%5c|%00", re.IGNORECASE)


class ObjectExists(Exception):
    """``put_new`` found something already at the key; it was left exactly as it was."""


#: What identifies the one file a ``put_new`` created: ``(st_dev, st_ino, st_ctime_ns)``.
Identity = tuple[int, int, int]


def _err(code: str) -> ApiError:
    status = {"file.storage_refused": 500, "file.storage_unavailable": 503}.get(code, 404)
    return ApiError(code, status=status)


def check_key(database_tenant: str | None, resolved_tenant: str, key: str, *, exact: bool) -> str:
    """Rule 4 for one key; returns the part after the tenant prefix, or raises
    ``file.storage_refused``. ``exact`` is False for a listing prefix, which names no object."""
    if database_tenant is None or database_tenant != resolved_tenant:
        raise _refused("tenants disagree")
    prefix = f"tenants/{resolved_tenant}/"
    if not key.startswith(prefix):
        raise _refused("outside the tenant prefix")
    rest = key[len(prefix) :]
    if _ENCODED.search(rest) or "\\" in rest or "\x00" in rest:
        raise _refused("encoded or escaped path")
    segments = rest.rstrip("/").split("/") if not exact else rest.split("/")
    if exact and not rest:
        raise _refused("no object named")
    for segment in segments:
        if segment in {".", ".."} or (exact and segment == ""):
            raise _refused("path escape")
    return rest


def _refused(why: str) -> ApiError:
    # A defect, alerted on: something asked the adapter for a key the row did not give it.
    logger.error("object store refused a key: %s", why)
    return _err("file.storage_refused")


async def _finished[T](step: Awaitable[T], undo: Callable[[T], None] | None = None) -> T:
    """``step``'s result; if the task awaiting it is cancelled, ``step`` (a thread) is first
    allowed to finish -- however many further cancellations arrive -- and only then is the
    cancellation raised. ``undo`` is called with the result of a step that finished after the
    cancellation, so something it made (an open temporary file) is not left behind."""
    task = asyncio.ensure_future(step)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        while not task.done():
            try:
                await asyncio.wait({task})
            except asyncio.CancelledError:
                continue
        if task.cancelled():
            raise
        if task.exception() is None and undo is not None:
            undo(task.result())
        raise


class LocalDiskStore:
    """The local-disk adapter. ``bound(tenant)`` gives the per-call view that holds the
    database-derived tenant; the object itself never holds one."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def bound(self, database_tenant: str | None) -> "_BoundLocalStore":
        return _BoundLocalStore(self, database_tenant)

    # --- the filesystem, after the wall -------------------------------------------------------

    def _path(self, key: str) -> Path:
        """The path for a checked key, refusing any symbolic link on the way down."""
        root = self.root
        try:
            root_stat = os.lstat(root)
        except FileNotFoundError:
            raise _err("file.storage_unavailable") from None
        if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
            raise _err("file.storage_unavailable")
        current = root
        for part in key.split("/"):
            current = current / part
            try:
                if stat.S_ISLNK(os.lstat(current).st_mode):
                    raise _refused("symbolic link")
            except FileNotFoundError:
                pass
        return current

    def _ensure_dirs(self, path: Path) -> None:
        current = self.root
        for part in path.relative_to(self.root).parts[:-1]:
            current = current / part
            try:
                os.mkdir(current, 0o700)
            except FileExistsError:
                if stat.S_ISLNK(os.lstat(current).st_mode):
                    raise _refused("symbolic link") from None

    def _open_temp(self, path: Path) -> tuple[Path, BinaryIO]:
        """A new temporary file beside ``path``, opened for writing; its name and handle."""
        self._ensure_dirs(path)
        temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        return temp, os.fdopen(fd, "wb")

    @staticmethod
    def _commit(temp: Path, out: BinaryIO, path: Path) -> None:
        with out:
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)

    @staticmethod
    def _abandon(temp: Path, out: BinaryIO) -> None:
        out.close()
        temp.unlink(missing_ok=True)

    async def _write(self, path: Path, data: AsyncIterator[bytes]) -> None:
        """``data`` to ``path``, each piece written as it arrives, renamed into place at the end.

        A body that fails part way -- refused by its producer, by the disk, or the write cancelled
        -- leaves nothing under the temporary name, and ``path`` either untouched or holding the
        whole object, never part of one.

        **Cancellation waits for the disk.** A thread started by ``asyncio.to_thread`` runs to the
        end whatever happens to the task awaiting it, so each step is awaited through
        ``_finished``: a cancelled write first lets the step in flight finish, then cleans up,
        then re-raises. So the handle is never closed, nor the temporary file removed, under a
        write still running in a thread, and the commit and the abandon never overlap -- the
        abandon starts only once the commit's thread has returned. A commit that completed before
        the cancellation arrived leaves the whole object in place; the caller, which sees the
        cancellation, removes it as it removes any write that did not finish (M18's own paths are
        unique per write, so that removes nothing else)."""
        temp, out = await _finished(
            asyncio.to_thread(self._open_temp, path), lambda opened: self._abandon(*opened)
        )
        try:
            async for chunk in data:
                await _finished(asyncio.to_thread(out.write, chunk))
            await _finished(asyncio.to_thread(self._commit, temp, out, path))
        except BaseException:
            # Synchronous on purpose: a close and an unlink are quick, and an ``await`` here could
            # itself be cancelled half way, which is the race this method exists to remove.
            self._abandon(temp, out)
            raise

    def _create(self, path: Path, chunks: list[bytes]) -> Identity:
        """Write ``path`` only if nothing is there, ever replacing nothing (a restore's write).

        The bytes go to a temporary name and are then hard-linked to ``path``: ``link`` fails when
        the name exists, so an object somebody else put there first -- another install sharing
        this directory, for one -- is never overwritten. Returns the new file's identity, which
        ``_remove_if`` checks before it deletes anything: device, inode **and** the inode's change
        time in nanoseconds, read through this call's own descriptor after the link and the
        temporary name's removal (both change it). An inode number alone is reused as soon as a
        file is deleted, so a file written later at the same name could carry it (measured: the
        test that replaces an object found exactly that)."""
        self._ensure_dirs(path)
        temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as out:
                for chunk in chunks:
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
                try:
                    os.link(temp, path, follow_symlinks=False)
                except FileExistsError:
                    raise ObjectExists from None
                finally:
                    temp.unlink(missing_ok=True)
                made = os.fstat(out.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
        return made.st_dev, made.st_ino, made.st_ctime_ns

    def _remove_if(self, path: Path, identity: Identity) -> bool:
        """Delete ``path`` only if it is still the very file ``_create`` made; True when it is
        gone. Anything else at that name -- replaced since, a link, a directory -- is left alone
        and answered False."""
        try:
            found = os.lstat(path)
        except FileNotFoundError:
            return True
        here = (found.st_dev, found.st_ino, found.st_ctime_ns)
        if not stat.S_ISREG(found.st_mode) or here != identity:
            return False
        os.unlink(path)
        return True

    def _open(self, path: Path) -> int:
        try:
            return os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            raise _err("file.not_found") from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _refused("symbolic link") from None
            raise _err("file.storage_unavailable") from None

    def _read(self, path: Path, byte_range: tuple[int, int] | None) -> Iterator[bytes]:
        fd = self._open(path)
        with os.fdopen(fd, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            start, end = 0, size - 1
            if byte_range is not None:
                start, end = byte_range
                if start < 0 or end < start or start >= size:
                    raise ApiError("file.range_invalid", status=416)
                end = min(end, size - 1)
            handle.seek(start)
            remaining = end - start + 1
            while remaining > 0:
                chunk = handle.read(min(_READ_CHUNK, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    def _age(self, path: Path) -> timedelta:
        fd = self._open(path)
        try:
            modified = os.fstat(fd).st_mtime
        finally:
            os.close(fd)
        return timedelta(seconds=max(time.time() - modified, 0.0))

    def installation(self) -> "LocalInstallationStore":
        return LocalInstallationStore(self)

    def count_tenant_directory(self, tenant_id: str) -> int:
        if not TENANT_ID.fullmatch(tenant_id):
            raise _refused("count of something that is not a tenant id")
        directory = self._path(f"tenants/{tenant_id}")
        if not directory.exists():
            return 0
        return sum(1 for p in directory.rglob("*") if p.is_symlink() or p.is_file())

    def purge_tenant_directory(self, tenant_id: str) -> int:
        """Delete everything under ``tenants/<tenant_id>/``; returns how many objects went."""
        if not TENANT_ID.fullmatch(tenant_id):
            raise _refused("purge of something that is not a tenant id")
        directory = self._path(f"tenants/{tenant_id}")
        count = 0
        if not directory.exists():
            return 0
        for path in sorted(directory.rglob("*"), reverse=True):
            if path.is_symlink() or path.is_file():
                path.unlink()
                count += 1
            elif path.is_dir():
                path.rmdir()
        directory.rmdir()
        return count


class _BoundLocalStore:
    """``ObjectStore`` for one call, with the database-derived tenant it was bound to."""

    def __init__(self, store: LocalDiskStore, database_tenant: str | None) -> None:
        self._store = store
        self._tenant = database_tenant

    async def put(self, resolved_tenant: str, key: str, data: AsyncIterator[bytes]) -> None:
        check_key(self._tenant, resolved_tenant, key, exact=True)
        await self._store._write(self._store._path(key), data)

    async def put_new(self, resolved_tenant: str, key: str, data: AsyncIterator[bytes]) -> Identity:
        """``put`` that never replaces an existing object (``ObjectExists``); its identity."""
        check_key(self._tenant, resolved_tenant, key, exact=True)
        path = self._store._path(key)
        chunks = [chunk async for chunk in data]
        return await asyncio.to_thread(self._store._create, path, chunks)

    async def remove_if(self, resolved_tenant: str, key: str, identity: Identity) -> bool:
        """Delete the object only if it is still the file ``put_new`` created."""
        check_key(self._tenant, resolved_tenant, key, exact=True)
        return await asyncio.to_thread(self._store._remove_if, self._store._path(key), identity)

    async def get(
        self, resolved_tenant: str, key: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]:
        check_key(self._tenant, resolved_tenant, key, exact=True)
        path = self._store._path(key)
        reader = self._store._read(path, byte_range)
        while True:
            chunk = await asyncio.to_thread(next, reader, None)
            if chunk is None:
                return
            yield chunk

    async def head(self, resolved_tenant: str, key: str) -> ObjectHead:
        check_key(self._tenant, resolved_tenant, key, exact=True)
        fd = self._store._open(self._store._path(key))
        try:
            return ObjectHead(key=key, size=os.fstat(fd).st_size)
        finally:
            os.close(fd)

    async def delete(self, resolved_tenant: str, key: str) -> None:
        check_key(self._tenant, resolved_tenant, key, exact=True)
        path = self._store._path(key)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    async def list(self, resolved_tenant: str, prefix: str) -> AsyncIterator[str]:
        check_key(self._tenant, resolved_tenant, prefix, exact=False)
        base = self._store._path(prefix.rstrip("/"))
        if not base.is_dir():
            return
        for path in sorted(base.rglob("*")):
            if path.is_file() and not path.is_symlink() and not path.name.startswith("."):
                yield path.relative_to(self._store.root).as_posix()

    async def age(self, resolved_tenant: str, key: str) -> timedelta:
        """How long ago the object was written, behind the same wall as every other call."""
        check_key(self._tenant, resolved_tenant, key, exact=True)
        return self._store._age(self._store._path(key))

    async def purge_prefix(self, tenant_id: str) -> int:
        return await asyncio.to_thread(self._store.purge_tenant_directory, tenant_id)

    async def count_prefix(self, tenant_id: str) -> int:
        """How many objects remain under ``tenants/<tenant_id>/``: the purge's own check that it
        is finished, under the same one-argument rule as ``purge_prefix``."""
        return await asyncio.to_thread(self._store.count_tenant_directory, tenant_id)


def _installation_key(key: str) -> str:
    if parse_installation_path(key) is None:
        raise _refused("not an installation object key")
    return key


class LocalInstallationStore:
    """The installation scope on local disk: ``installation/<kind>/<uuid>`` keys and no other."""

    def __init__(self, store: LocalDiskStore) -> None:
        self._store = store

    async def put(self, key: str, data: AsyncIterator[bytes]) -> None:
        await self._store._write(self._store._path(_installation_key(key)), data)

    async def put_new(self, key: str, data: AsyncIterator[bytes]) -> Identity:
        path = self._store._path(_installation_key(key))
        chunks = [chunk async for chunk in data]
        return await asyncio.to_thread(self._store._create, path, chunks)

    async def remove_if(self, key: str, identity: Identity) -> bool:
        path = self._store._path(_installation_key(key))
        return await asyncio.to_thread(self._store._remove_if, path, identity)

    async def get(self, key: str) -> AsyncIterator[bytes]:
        path = self._store._path(_installation_key(key))
        reader = self._store._read(path, None)
        while True:
            chunk = await asyncio.to_thread(next, reader, None)
            if chunk is None:
                return
            yield chunk

    async def delete(self, key: str) -> None:
        path = self._store._path(_installation_key(key))
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    async def age(self, key: str) -> timedelta:
        return self._store._age(self._store._path(_installation_key(key)))

    async def list(self) -> AsyncIterator[str]:
        base = self._store._path("installation")
        if not base.is_dir():
            return
        for path in sorted(base.rglob("*")):
            if path.is_file() and not path.is_symlink() and not path.name.startswith("."):
                key = path.relative_to(self._store.root).as_posix()
                if parse_installation_path(key) is not None:
                    yield key
