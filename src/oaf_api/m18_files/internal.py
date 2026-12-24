# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's internal listener: the runner's store and read-back of its own run's files, the
objects of the packages its run pins, and the email-intake job's attachments (``store_file``,
oaf-kernel#213: ``triggers`` and ``job`` only, a file of the job's own firing's trigger).

``/internal/m18/v1/{create_run_file,get_file,issue_download_link,get_installation_object_for_run}``
(ADR 0020; oaf-kernel#181 and #185,
contract M18 section 2 *Internal operations*). ``oaf-runner`` pauses a long-lived run by storing a
workspace snapshot as a file of that run, and restores it into a fresh box by reading it back (M10
section 2 *Workspace*). It calls under the run's own forwarded credential, and the declaration's
``callers={"runner"}`` and ``kinds={"run"}`` are enforced by the kernel's adapter before this module
is reached: any other service is ``auth.forbidden``, any other credential kind
``auth.credential_kind_not_accepted``.

**A file's bytes never cross this listener.** The adapter carries one JSON body each way, so
``create_run_file`` reserves a ``pending`` file and answers a single-use ``PUT`` link for exactly
the declared size, and ``issue_download_link`` answers a ``GET`` link. Both point at M18's content
routes on the API process (``/v1/files/<id>/content``), which stream, encrypt and bound the bytes;
a ``PUT`` link is redeemed once and a ``GET`` link may be redeemed again within its fifteen minutes
(T9). Both links are bound to the run credential that issued them and die with it at run end.

**The owner is the credential's run, never the request's.** ``CreateRunFile`` has no owner field;
the file is ``OwnerRef(kind="run", id=<the caller's run>)``. ``get_file`` and
``issue_download_link`` answer ``file.not_found`` for every file that is not the caller's own
run's: another tenant's, another run's, a non-run owner's, or no file at all, so the four cannot be
told apart. ``PostgresFiles`` already refuses all of these under a run credential; the check is
restated here because the in-process rule is meant to widen (rule 7: a run may read the files of
owners its version pins) and this listener's must not. ``issue_download_link`` checks before it
issues, so a refused call mints no link row.

**Links are secrets.** Both link operations are ``returns_secret`` in the declaration, so the
adapter neither masks the answer nor keeps an idempotency row of it, and none is mutating, so no
key is asked for. ``PostgresFiles`` remembers each link secret in the process's log masking as it
mints it; nothing here logs a link.

**Package objects** (oaf-kernel#185): ``get_installation_object_for_run`` serves one chunk of an
object of a package the caller's own run pins, for the runner's box start. The authority is the
pinned **package**, not the object, because a signature's or a certificate's digest is never a pin.
So, in this order, and before any object is looked up:

1. ``package_digest`` must be the identity digest of one of the caller's run's pins, read from M9
   under the forwarded credential, and installed so (``RunPackageMounts.pinned_mount``, the same
   check M5's ``package_mounts`` makes);
2. the object must be **that** package's as M5 recorded it at install: its archive
   (``extension_archive`` under the package's identity digest) or one of its signatures or
   certificates (``extension_signature`` under a handle the mount names).

Anything else is ``installation_object.not_pinned``, one answer whether the package is another
run's, another tenant's, not installed, or the object is another package's, so a refusal says
nothing about what exists. Only then is the object read: ``installation_object.not_found`` when it
is gone, and ``file.integrity_failed`` when its bytes no longer match the content digest recorded
when it was written (never recomputed from what was read). The answer's ``content_sha256`` is that
recorded digest. The adapter carries JSON, so the bytes travel base64 in chunks of at most 4 MiB.

**Expiry** is the run's: a run-owned file carries no expiry while the run is live, and takes the
run's ``retain_until`` through ``set_owner_expiry`` (oaf-kernel#178). Nothing here sets one.
"""

import base64
from collections.abc import AsyncIterator
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import CertifiedPackageMount
from oaf_kernel.contracts.m18_files import (
    INTAKE_FILE_MAX_BYTES,
    CreateRunFile,
    FileMeta,
    FilesInternalV1,
    GetFile,
    GetInstallationObjectForRun,
    GrantRunFiles,
    InstallationObjectChunk,
    InstallationObjectKind,
    IssueDownloadLink,
    Link,
    OwnerRef,
    RunFileCreated,
    RunFilesGranted,
    StoreIntakeFile,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id

from oaf_api.internal_app import InternalListener
from oaf_api.m18_files.service import MAX_FILE_BYTES, PostgresFiles

__all__ = ["FilesInternal", "PackageObjects", "PinnedPackages", "mount"]


class PinnedPackages(Protocol):
    """``RunPackageMounts.pinned_mount``: the mount of a package the caller's run pins, or
    ``None``."""

    async def pinned_mount(
        self, ctx: TenantContext, package_digest: str
    ) -> CertifiedPackageMount | None: ...


class PackageObjects(Protocol):
    """``PostgresInstallationObjects.read_verified_for_run``: the bytes and their recorded
    digest, read only once this module has decided the run may have them."""

    async def read_verified_for_run(
        self, ctx: TenantContext, kind: InstallationObjectKind, identity_digest: str
    ) -> tuple[bytes, str]: ...


def _not_pinned() -> ApiError:
    return ApiError("installation_object.not_pinned", status=403)


def _owns(mount: CertifiedPackageMount, kind: InstallationObjectKind, handle: str) -> bool:
    """Whether ``handle`` names one of this package's own objects as M5 recorded them."""
    if kind == "extension_archive":
        return handle == mount.archive_object == mount.identity_digest
    if kind == "extension_signature":
        return handle in (*mount.signature_objects, *mount.certificate_objects)
    return False  # a built-in package is no extension package's object


class FilesInternal:
    """``FilesInternalV1`` over the files service this process holds: each operation is the
    in-process call for the caller's own run, narrowed to that run."""

    def __init__(
        self, files: PostgresFiles, packages: PinnedPackages, objects: PackageObjects
    ) -> None:
        self._files = files
        self._packages = packages
        self._objects = objects

    async def create_run_file(self, request: CreateRunFile) -> RunFileCreated:
        """A ``pending`` file of the caller's run and its single-use ``PUT`` link for exactly
        ``size`` bytes; ``file.too_large`` past the bound ``createFile`` applies."""
        ctx = _calling_context()
        if request.size > MAX_FILE_BYTES:
            raise ApiError("file.too_large", status=413)
        meta, link = await self._files.create_file(
            ctx, await self._own_run(ctx), request.name, request.content_type, request.size
        )
        return RunFileCreated(file=meta, upload=link)

    async def get_file(self, request: GetFile) -> FileMeta:
        """One file of the caller's own run; ``file.not_found`` for any other."""
        return await self._own_file(_calling_context(), request.file_id)

    async def issue_download_link(self, request: IssueDownloadLink) -> Link:
        """A ``GET`` link to a stored file of the caller's own run; ``file.not_found`` for any
        other file, ``file.not_uploaded`` for a pending one."""
        ctx = _calling_context()
        await self._own_file(ctx, request.file_id)
        return await self._files.issue_download_link(ctx, request.file_id)

    async def get_installation_object_for_run(
        self, request: GetInstallationObjectForRun
    ) -> InstallationObjectChunk:
        """One chunk of an object of a package the caller's own run pins (module docstring):
        the pin and the package's ownership of the object are decided before anything is read."""
        ctx = _calling_context()
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        # Whose run it is -- a run acting as itself, or an assistant run acting for its user
        # (oaf-api#559) -- is ``pinned_mount``'s to decide, from the credential, never here.
        mount = await self._packages.pinned_mount(ctx, request.package_digest)
        if mount is None or not _owns(mount, request.kind, request.identity_digest):
            raise _not_pinned()
        body, recorded = await self._objects.read_verified_for_run(
            ctx, request.kind, request.identity_digest
        )
        chunk = body[request.offset : request.offset + request.length]
        # ``Base64Bytes`` validates its input by decoding it, so it is handed the encoded form.
        return InstallationObjectChunk(
            size=len(body),
            offset=request.offset,
            content_sha256=recorded,
            data=base64.b64encode(chunk),
        )

    async def store_file(self, request: StoreIntakeFile) -> FileMeta:
        """One attachment of an inbound email, stored as a file of the firing's own trigger
        (oaf-kernel#213, ruling R6). ``PostgresFiles.store_file`` decides the binding: a job bound
        to a live ``email_firing`` of this very trigger. Its in-process refusals
        (``file.owner_not_found``, ``file.owner_kind_invalid``) are ``auth.forbidden`` here, the
        one refusal the declaration names, so the answer says nothing about which check failed."""
        ctx = _calling_context()
        if len(request.data) > INTAKE_FILE_MAX_BYTES:
            raise ApiError("file.too_large", status=413)

        async def body() -> AsyncIterator[bytes]:
            yield bytes(request.data)

        try:
            return await self._files.store_file(
                ctx,
                OwnerRef(kind="trigger", id=request.trigger_id),
                request.name,
                request.content_type,
                body(),
            )
        except ApiError as exc:
            if exc.code in ("file.owner_not_found", "file.owner_kind_invalid"):
                raise ApiError("auth.forbidden", status=403) from None
            raise

    async def grant_run_files(self, request: GrantRunFiles) -> RunFilesGranted:
        """M9's start of a run hands the files of its input to it, under the credential of the
        person (oaf-box#16) or the parent run (oaf-orchestrator#40) that starts it: all or none,
        readable by the caller now, ``stored``."""
        ctx = _calling_context()
        await self._files.grant_run_files(ctx, request.run_id, request.file_ids)
        return RunFilesGranted(run_id=request.run_id, file_ids=request.file_ids)

    async def _own_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        """A file of the caller's own run, or one its start handed to it
        (``grant_run_files``); ``file.not_found`` for any other."""
        owner = await self._own_run(ctx)
        meta = await self._files.get_file(ctx, file_id)
        if meta.owner != owner and not await self._files.run_may_read(ctx, owner.id, file_id):
            raise ApiError("file.not_found", status=404)
        return meta

    async def _own_run(self, ctx: TenantContext) -> OwnerRef:
        """The caller's run as an owner: the run M1 records for the forwarded ``run`` credential
        (``PostgresFiles.credential_run``), never anything the request names. An assistant run's
        credential acts for its user, so its ``ctx.actor`` is that user and cannot name the run;
        reading the actor refused every assistant run's workspace snapshot, and the run was never
        paused (oaf-orchestrator#152)."""
        run = await self._files.credential_run(ctx)
        if run is None:
            # The declaration admits ``run`` alone and the adapter refuses anything else first; a
            # run credential the database no longer admits names no run either.
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        return OwnerRef(kind="run", id=run)


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call; unset only outside the listener, where
    there is no credential to derive a run from, so it fails closed."""
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(
    listener: InternalListener,
    *,
    files: PostgresFiles,
    packages: PinnedPackages,
    objects: PackageObjects,
) -> None:
    """Serve ``FilesInternalV1`` on an internal app's listener; the module and major come from
    the declaration's ``contract_id``. ``store_file`` is the one mutating operation, deduplicated by
    the listener against its idempotency schema."""
    identity = contract_id(FilesInternalV1)
    listener.mount(
        identity.module,
        identity.major,
        FilesInternal(files, packages, objects),
        FilesInternalV1,
    )
