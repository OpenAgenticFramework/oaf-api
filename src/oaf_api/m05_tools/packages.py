# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Extension packages, installation scope (contract M05 section 3 *Extension packages*; ADR 0002
rule 4; ADR 0018; oaf-api#41, phase 3 Task 1).

**Install runs no package code.** ADR 0002 rule 4, in this order, and nothing else:

1. **Who.** The installation operator only (P3S-3): A46 under the caller's credential, before any
   byte is read. A ``scope="tenant"`` request answers ``auth.forbidden`` in phase 3 (Gaps 8, M05
   OQ 1); the table and the action exist so it can open later without a schema change.
2. **Extract** the archive with the kernel's ``safe_extract`` into a fresh private directory, under
   its ``ExtractLimits`` (``package.entry_refused`` for a symlink, hard link, device, ``..``, an
   absolute path, special bits, or an archive past a limit).
3. **Verify** with the one verifier, ``verify_package``, against ``get_trust_policy()`` -- the
   identity digest of the extracted tree, the manifest, and **every** supplied signature, each
   chained through its certificate to a pinned root, not revoked on that root's list, for an
   approved publisher (oaf-kernel#167 ruling 4). An unverifiable list distrusts its whole root.
4. **Read** the manifest only: the platform version (``package.platform_too_old``), and the tools
   it declares become ``ToolDescriptor``s through the kernel's ``tool_descriptors``. A tool id a
   built-in holds is ``package.manifest_invalid``; the publisher namespace (``<publisher>.…``,
   ``oaf`` exempt) is the manifest's own rule, refused by the kernel's parser.
5. **Store** the archive, the signatures and the certificates as M18 installation objects by
   digest -- the archive by the package's identity digest, each envelope by the SHA-256 of its bytes
   (``sha256:<hex>``) -- through M18's operator path.
6. **Register**, in one transaction: take the trust policy's lock, read the policy under it,
   **verify again** against that policy, then ``m05_tools.install_package`` (operator-only,
   serialised): the version conflict, the collision and immutability rules, the package row and its
   tool versions. Revocations, approval removals and unpins take the same lock, so none can commit
   between the verification the registration rests on and the registration (oaf-api#466 review).
7. **Audit** ``tools.package.installed`` in the installation stream (ruling R5).

Nothing in the tree is imported, executed or spawned: the only reads are the kernel's hashing and
its manifest parse, and ``tests/m05/test_install.py`` watches an install with ``sys.addaudithook``
to hold that.

**Events** (ruling 5 in the pull request). Section 4's ``tools.package.installed`` and
``tools.tool_version.registered`` are not written for an installation-scope install: M5's outbox
is a tenant table (``tenant_id NOT NULL``, one wall per tenant) and an installation package belongs
to no tenant. No consumer reads them yet; the installation audit entry records the install.
"""

import hashlib
import json
import tempfile
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import BUILTIN_TOOL_IDS, ToolDescriptor
from oaf_kernel.contracts.m18_files import InstallationObject, InstallationObjectKind
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.packages import safe_extract, verify_package
from oaf_kernel.packages.extract import DEFAULT_LIMITS, ExtractLimits
from oaf_kernel.packages.manifest import check_platform_version, tool_descriptors
from oaf_kernel.packages.verify import ENVELOPE_MAX_BYTES
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.errors import definer_error
from oaf_api.m05_tools.trust import InstallationAudit, PostgresTrustPolicy, lock_policy

__all__ = [
    "ARCHIVE_MAX_BYTES",
    "ExtensionPackage",
    "ExtensionPackagePage",
    "ExtensionPackages",
    "InstallExtensionPackageRequest",
    "PackageSigner",
    "stored_descriptor",
]

#: The largest uploaded archive install reads (compressed); the extraction limits bound the rest.
ARCHIVE_MAX_BYTES = 256 * 1024 * 1024
#: At most this many signatures, and as many certificates, per install.
MAX_ENVELOPES = 16
#: The descriptor fields a package row supplies rather than the tool version row: an unchanged
#: tool in a newer package version keeps its first registration (oaf-kernel#167 ruling 8).
PACKAGE_FIELDS = frozenset({"package", "package_version", "identity_digest"})

_FILE_ID = Field(min_length=1, max_length=80)


class FileReader(Protocol):
    """M18's ``open_file`` under the caller's credential: an uploaded file's bytes."""

    def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]: ...


class ObjectWriter(Protocol):
    """M18's operator path to an installation object (M18 section 2 ``InstallationObjects``)."""

    async def put_installation_object_as_operator(
        self,
        ctx: TenantContext,
        kind: InstallationObjectKind,
        identity_digest: str,
        data: AsyncIterator[bytes],
    ) -> InstallationObject: ...


class InstallExtensionPackageRequest(BaseModel):
    """``installExtensionPackage``'s body: M18 file ids of the archive, its signatures and the
    publisher key certificates (M05 *Amendments (2026-11-18)* item 4), and the scope."""

    model_config = ConfigDict(extra="forbid", title="InstallExtensionPackageRequest")

    archive_file_id: str = _FILE_ID
    signature_file_ids: list[str] = Field(min_length=1, max_length=MAX_ENVELOPES)
    certificate_file_ids: list[str] = Field(min_length=1, max_length=MAX_ENVELOPES)
    scope: Literal["installation", "tenant"] = "installation"


class PackageSigner(BaseModel):
    """Who vouched for the identity: the certified key, its publisher and its root."""

    publisher: str
    key_id: str
    root_fingerprint: str


class ExtensionPackage(BaseModel):
    """One installed package (section 3): manifest, tools, digest and signer."""

    model_config = ConfigDict(title="ExtensionPackage")

    id: str
    package: str
    publisher: str
    version: str
    identity_digest: str
    scope: Literal["installation", "tenant"]
    manifest: dict[str, Any]
    tools: list[str]
    signer: PackageSigner
    installed_by: str
    installed_at: AwareDatetime


class ExtensionPackagePage(Page[ExtensionPackage]):
    model_config = ConfigDict(title="ExtensionPackagePage")


def stored_descriptor(descriptor: ToolDescriptor) -> dict[str, Any]:
    """A tool version's ``descriptor`` column: every field but the package's own."""
    return descriptor.model_dump(mode="json", exclude=set(PACKAGE_FIELDS))


def _envelope_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def _read(chunks: AsyncIterator[bytes], limit: int, field: str) -> bytes:
    body = bytearray()
    async for chunk in chunks:
        body += chunk
        if len(body) > limit:
            raise ApiError("request.too_large", status=413, details={"field": field})
    return bytes(body)


class ExtensionPackages:
    """``installExtensionPackage``, ``listExtensionPackages`` and ``getExtensionPackage``."""

    def __init__(
        self,
        engine: AsyncEngine,
        trust: PostgresTrustPolicy,
        audit: InstallationAudit,
        *,
        objects: ObjectWriter | None,
        files: FileReader | None,
        platform_version: str,
        limits: ExtractLimits = DEFAULT_LIMITS,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._engine = engine
        self._trust = trust
        self._audit = audit
        self._objects = objects
        self._files = files
        self._platform_version = platform_version
        self._limits = limits
        self._clock = clock

    async def require_operator(self, ctx: TenantContext) -> None:
        """``auth.forbidden`` unless ``ctx`` is the installation operator's (M1's A46)."""
        await self._require_operator(ctx)

    async def _require_operator(self, ctx: TenantContext) -> None:
        async with scoped_transaction(self._engine, ctx) as conn:
            answer = (
                await conn.execute(text("SELECT oaf.current_credential_is_operator()"))
            ).scalar_one_or_none()
        if answer is not True:
            raise ApiError("auth.forbidden", status=403)

    # --- install ----------------------------------------------------------------------------------

    async def install(
        self, ctx: TenantContext, body: InstallExtensionPackageRequest
    ) -> ExtensionPackage:
        """The public operation: reads the uploaded files through M18, then ``install_archive``."""
        if body.scope != "installation":
            raise ApiError("auth.forbidden", status=403)  # P3S-3: tenant scope is closed
        await self._require_operator(ctx)
        if self._files is None:
            raise ApiError("platform.unavailable", status=503)
        files = self._files
        signatures = [
            await _read(files.open_file(ctx, f, None), ENVELOPE_MAX_BYTES, "signature_file_ids")
            for f in body.signature_file_ids
        ]
        certificates = [
            await _read(files.open_file(ctx, f, None), ENVELOPE_MAX_BYTES, "certificate_file_ids")
            for f in body.certificate_file_ids
        ]
        archive = await _read(
            files.open_file(ctx, body.archive_file_id, None), ARCHIVE_MAX_BYTES, "archive_file_id"
        )
        with tempfile.TemporaryDirectory(prefix="oaf-install-") as scratch:
            path = Path(scratch) / "package.oafx"
            path.write_bytes(archive)
            return await self.install_archive(ctx, path, signatures, certificates)

    async def install_archive(
        self,
        ctx: TenantContext,
        archive: Path,
        signatures: list[bytes],
        certificates: list[bytes],
        *,
        scope: Literal["installation", "tenant"] = "installation",
    ) -> ExtensionPackage:
        """ADR 0002 rule 4 over an archive on disk (the module docstring's steps)."""
        if scope != "installation":
            raise ApiError("auth.forbidden", status=403)
        await self._require_operator(ctx)
        if not signatures or not certificates:
            raise ApiError("package.signature_invalid", status=400)
        if len(signatures) > MAX_ENVELOPES or len(certificates) > MAX_ENVELOPES:
            raise ApiError("request.validation", status=400, details={"field": "signatures"})
        with tempfile.TemporaryDirectory(prefix="oaf-install-") as scratch:
            tree = safe_extract(archive, Path(scratch) / "tree", limits=self._limits)
            return await self._install_tree(ctx, archive, tree, signatures, certificates)

    async def _install_tree(
        self,
        ctx: TenantContext,
        archive: Path,
        tree: Path,
        signatures: list[bytes],
        certificates: list[bytes],
    ) -> ExtensionPackage:
        """Verify, store, then -- in one transaction holding the trust policy's lock -- verify
        again against the policy read under that lock and register (oaf-api#466 review). The
        first verification refuses early and keeps a refused package out of the store; the second
        is the one the registration rests on, so a revocation, approval removal or unpin that
        commits after the first is never missed: it either commits before the locked read and
        refuses the install, or waits for the install's transaction to end."""
        own = await self._trust.own_root_fingerprint()
        policy = await self._trust.get_trust_policy()
        verified = verify_package(tree, signatures, certificates, policy, now=self._clock())
        manifest = verified.manifest
        check_platform_version(manifest, self._platform_version)
        descriptors = tool_descriptors(manifest, verified.identity)
        if any(d.tool_id in BUILTIN_TOOL_IDS for d in descriptors):
            raise ApiError("package.manifest_invalid", status=400)  # never shadow a built-in
        publisher, name = manifest.name.split("/", 1)
        await self._precheck(ctx, publisher, name, manifest.version, verified.identity)
        archive_object, signature_objects, certificate_objects = await self._store(
            ctx, archive, verified.identity, signatures, certificates
        )
        signer = PackageSigner(
            publisher=verified.signer.publisher,
            key_id=verified.signer.key_id,
            root_fingerprint=verified.signer.root_fingerprint,
        )
        tools = [
            {
                "tool_id": d.tool_id,
                "schema_version": d.schema_version,
                "descriptor": stored_descriptor(d),
            }
            for d in descriptors
        ]
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                await lock_policy(conn)
                locked = await self._trust.read_policy(conn, own)
                again = verify_package(tree, signatures, certificates, locked, now=self._clock())
                if again.identity != verified.identity:  # the same tree: never expected
                    raise ApiError("package.digest_mismatch", status=400)
                row = (
                    await conn.execute(
                        text(
                            "SELECT package_id, created FROM m05_tools.install_package("
                            ":pub, :name, :ver, :ident, CAST(:manifest AS jsonb), :archive, "
                            ":sigs, :certs, CAST(:signer AS jsonb), CAST(:tools AS jsonb), :by)"
                        ),
                        {
                            "pub": publisher,
                            "name": name,
                            "ver": manifest.version,
                            "ident": verified.identity,
                            "manifest": manifest.model_dump_json(),
                            "archive": archive_object,
                            "sigs": signature_objects,
                            "certs": certificate_objects,
                            "signer": signer.model_dump_json(),
                            "tools": json.dumps(tools),
                            "by": ctx.actor.id[:80],
                        },
                    )
                ).one()
                package_id = from_uuid(row.package_id, "pkg")
                if row.created:
                    await self._record(
                        conn,
                        ctx,
                        package_id,
                        {
                            "package": manifest.name,
                            "version": manifest.version,
                            "identity_digest": verified.identity,
                            "scope": "installation",
                            "signer_key_id": signer.key_id,
                        },
                    )
        except DBAPIError as exc:
            mapped = definer_error(exc)
            if mapped is None:
                raise
            raise mapped from None
        return await self._get(ctx, package_id)

    async def _precheck(
        self, ctx: TenantContext, publisher: str, name: str, version: str, identity: str
    ) -> None:
        """The version conflict, read before anything is stored, so a refused install leaves no
        object behind; the definer decides again, serialised, before it writes."""
        async with scoped_transaction(self._engine, ctx) as conn:
            held = (
                await conn.execute(
                    text(
                        "SELECT identity_digest FROM m05_tools.installation_packages "
                        "WHERE publisher = :p AND name = :n AND version = :v"
                    ),
                    {"p": publisher, "n": name, "v": version},
                )
            ).scalar_one_or_none()
        if held is not None and held != identity:
            raise ApiError("package.version_conflict", status=409)

    async def _store(
        self,
        ctx: TenantContext,
        archive: Path,
        identity: str,
        signatures: list[bytes],
        certificates: list[bytes],
    ) -> tuple[str, list[str], list[str]]:
        """The archive by its identity digest, each envelope by its own SHA-256 (ruling 6: a
        certificate is signing material and is stored under ``extension_signature``, the kernel
        naming no kind of its own for it)."""
        if self._objects is None:
            raise ApiError("platform.unavailable", status=503)
        stored = await self._objects.put_installation_object_as_operator(
            ctx, "extension_archive", identity, _one(archive.read_bytes())
        )
        signature_objects = []
        for raw in [*signatures, *certificates]:
            put = await self._objects.put_installation_object_as_operator(
                ctx, "extension_signature", _envelope_digest(raw), _one(raw)
            )
            signature_objects.append(put.identity_digest)
        return (
            stored.identity_digest,
            signature_objects[: len(signatures)],
            signature_objects[len(signatures) :],
        )

    async def _record(
        self, conn: AsyncConnection, ctx: TenantContext, package_id: str, after: dict[str, Any]
    ) -> None:
        published = current_connection.set(conn)
        try:
            await self._audit.record_installation_audit(
                ctx,
                AuditEntry(
                    scope="installation",
                    tenant_id=None,
                    actor=ctx.actor,
                    source=ctx.source,
                    action="tools.package.installed",
                    target_kind="extension_package",
                    target_id=package_id,
                    before=None,
                    after=after,
                    at=self._clock(),
                    request_id=ctx.request_id,
                ),
            )
        finally:
            current_connection.reset(published)

    # --- reads ------------------------------------------------------------------------------------

    _SELECT = (
        "SELECT p.id, p.publisher, p.name, p.version, p.identity_digest, p.manifest, p.signer, "
        "p.installed_by, p.installed_at, "
        "ARRAY(SELECT v.tool_id FROM m05_tools.installation_tool_versions v "
        "WHERE v.package_id = p.id ORDER BY v.tool_id, v.schema_version) AS tools "
        "FROM m05_tools.installation_packages p"
    )

    @staticmethod
    def _view(row: Any) -> ExtensionPackage:
        manifest = row.manifest if isinstance(row.manifest, dict) else json.loads(row.manifest)
        signer = row.signer if isinstance(row.signer, dict) else json.loads(row.signer)
        declared = [t["name"] for t in manifest.get("tools", [])]
        return ExtensionPackage(
            id=from_uuid(row.id, "pkg"),
            package=f"{row.publisher}/{row.name}",
            publisher=row.publisher,
            version=row.version,
            identity_digest=row.identity_digest,
            scope="installation",
            manifest=manifest,
            tools=declared,
            signer=PackageSigner.model_validate(signer),
            installed_by=row.installed_by,
            installed_at=row.installed_at,
        )

    async def _get(self, ctx: TenantContext, package_id: str) -> ExtensionPackage:
        try:
            key = to_uuid(package_id, "pkg")
        except (ValueError, ApiError):
            raise ApiError("package.not_found", status=404) from None
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(text(self._SELECT + " WHERE p.id = :i"), {"i": key})).first()
        if row is None:
            raise ApiError("package.not_found", status=404)
        return self._view(row)

    async def get_package(self, ctx: TenantContext, package_id: str) -> ExtensionPackage:
        _admit_reader(ctx)
        return await self._get(ctx, package_id)

    async def list_packages(self, ctx: TenantContext, params: PageParams) -> ExtensionPackagePage:
        _admit_reader(ctx)
        after = None
        if params.cursor is not None:
            position = decode_cursor(params.cursor, ctx).get("id")
            try:
                after = to_uuid(str(position), "pkg")
            except (ValueError, ApiError):
                raise ApiError("request.bad_cursor", status=400) from None
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        self._SELECT
                        + " WHERE (CAST(:a AS uuid) IS NULL OR p.id > CAST(:a AS uuid))"
                        " ORDER BY p.id LIMIT :n"
                    ),
                    {"a": after, "n": params.limit + 1},
                )
            ).all()
        items = [self._view(r) for r in rows[: params.limit]]
        more = len(rows) > params.limit
        cursor = encode_cursor({"id": items[-1].id}, ctx) if more and items else None
        return ExtensionPackagePage(items=items, next_cursor=cursor)


def _admit_reader(ctx: TenantContext) -> None:
    """``listExtensionPackages`` and ``getExtensionPackage``: session and api_key (section 3)."""
    if ctx.credential not in ("session", "api_key"):
        raise ApiError("auth.credential_kind_not_accepted", status=403)
