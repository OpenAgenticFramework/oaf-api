# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The platform packages the api image carries, installed by the migrate step (oaf-api#556; M05
amendment of 2026-11-20; M15 section 3, *The ``oaf/assistant`` package*).

**Where it runs.** ``oaf-platform-install``, after the migrations, in the migrate one-shot, as the
migrate login (``oaf_owner``) and nothing else: the only DB identity that can register an ``oaf/*``
row is that login, during that step. The long-running API login gains no privilege for it
(``m05_tools/0020_platform_install``: the route is executable by its owner only). The API process
never installs anything here and never fetches anything over the network.

**What it installs.** Every signed mount under ``OAF_PLATFORM_PACKAGES_DIR`` -- a directory holding
``package.oafx``, ``*.sig`` and ``*.cert``, as oaf-box's ``release.yml`` writes them for
``oaf/builtin`` and ``oaf/assistant`` -- in this order, and nothing else:

1. **Extract** with the kernel's ``safe_extract`` into a fresh private directory.
2. **Verify** with ``verify_package`` against a trust policy holding the **pinned platform root
   alone**, the publisher ``oaf`` approved for it, and that root's stored revocation list. A
   signature chaining to any other root -- the installation's own, an operator's -- is refused.
3. **Refuse a manifest name** other than ``oaf/builtin`` or ``oaf/assistant``, a platform version
   newer than this release, and a tool id a built-in holds.
4. **Skip** a copy already stored (same name, version and identity). The same name and version
   with another identity is ``package.version_conflict``.
5. **Store** the archive and the envelopes as M18 installation objects by digest (the archive
   under ``extension_archive``, signatures and certificates under ``extension_signature``), on
   the migrate login.
6. **Register**, in one transaction holding the trust policy's lock: re-read the platform root's
   list, verify again, and call ``m05_tools.install_platform_package``.

Every refusal happens before step 5, so a refused package leaves no row and no object behind.

**No platform root, no install.** A release that names no platform root (all zeros until the glue
release pins one, glue#77) installs nothing, so ``oaf/assistant`` stays unstored and an assistant
run's definition is ``platform.unavailable``, as the contract says.

**One refusal fails the step.** A mount in the image that does not verify is a tampered or
mis-built image; the step exits non-zero and names the package's directory and the code, never a
key or a connection string.
"""

import argparse
import asyncio
import hashlib
import json
import logging
import sys
import tempfile
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from oaf_kernel.contracts.m05_tools import (
    BUILTIN_TOOL_IDS,
    PLATFORM_PUBLISHER,
    ApprovedPublisher,
    TrustRoot,
)
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.packages import safe_extract, verify_package
from oaf_kernel.packages.extract import DEFAULT_LIMITS, ExtractLimits
from oaf_kernel.packages.manifest import check_platform_version, semver_key, tool_descriptors
from oaf_kernel.packages.verify import ENVELOPE_MAX_BYTES
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.errors import definer_error
from oaf_api.m05_tools.packages import MAX_ENVELOPES, PackageSigner, stored_descriptor
from oaf_api.m05_tools.trust import lock_policy

__all__ = [
    "MIGRATE_ROLE",
    "PLATFORM_PACKAGES",
    "InstalledPlatformPackage",
    "InstallationObjects",
    "StoredPlatformPackage",
    "install_platform_packages",
    "main",
    "newest_platform_package",
    "platform_mounts",
]

logger = logging.getLogger(__name__)

#: The only login that runs this step: the migrate login.
MIGRATE_ROLE = "oaf_owner"
#: The manifest names a platform package may carry.
PLATFORM_PACKAGES = frozenset({"oaf/builtin", "oaf/assistant"})
#: A release whose platform root is all zeros has none (glue#77).
UNSET_ROOT = "sha256:" + "0" * 64
#: Recorded as ``installed_by``: the step, not a person.
INSTALLED_BY = "oaf-migrate"


class InstallationObjects(Protocol):
    """What this step needs of M18: ``put_installation_object`` on the migrate login."""

    async def put_installation_object(
        self, kind: Any, identity_digest: str, data: AsyncIterator[bytes]
    ) -> Any: ...


@dataclass(frozen=True)
class InstalledPlatformPackage:
    """One mount's outcome: ``created`` false when that copy was already stored."""

    package: str
    version: str
    identity_digest: str
    created: bool


@dataclass(frozen=True)
class StoredPlatformPackage:
    """A stored copy of a platform package: its version, identity digest, and the schema version
    of each tool its manifest declares."""

    version: str
    identity_digest: str
    tools: dict[str, int]


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


def platform_mounts(directory: Path) -> list[Path]:
    """Every directory under ``directory`` holding a ``package.oafx``, in a fixed order. A
    directory that does not exist holds none; a symlinked archive is never followed."""
    if not directory.is_dir():
        return []
    mounts = []
    for archive in sorted(directory.rglob("package.oafx")):
        if archive.is_symlink() or not archive.is_file():
            raise ApiError("package.entry_refused", status=400)
        mounts.append(archive.parent)
    return mounts


def _envelopes(mount: Path, pattern: str) -> list[bytes]:
    found = sorted(p for p in mount.glob(pattern) if p.is_file() and not p.is_symlink())
    if not found or len(found) > MAX_ENVELOPES:
        raise ApiError("package.signature_invalid", status=400)
    out = []
    for path in found:
        raw = path.read_bytes()
        if len(raw) > ENVELOPE_MAX_BYTES:
            raise ApiError("package.signature_invalid", status=400)
        out.append(raw)
    return out


async def _platform_policy(conn: AsyncConnection, root: str) -> TrustRoot:
    """The platform root alone, ``oaf`` approved for it, and that root's stored list."""
    envelope = (
        await conn.execute(
            text("SELECT envelope FROM m05_tools.revocation_lists WHERE root_fingerprint = :f"),
            {"f": root},
        )
    ).scalar_one_or_none()
    return TrustRoot(
        pinned_roots=frozenset({root}),
        approved_publishers=frozenset(
            {ApprovedPublisher(publisher=PLATFORM_PUBLISHER, root_fingerprint=root)}
        ),
        revocation_lists={root: envelope} if envelope is not None else {},
    )


async def install_platform_packages(
    engine: AsyncEngine,
    objects: InstallationObjects,
    directory: Path,
    platform_root: str | None,
    *,
    platform_version: str,
    limits: ExtractLimits = DEFAULT_LIMITS,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> list[InstalledPlatformPackage]:
    """Install every mount under ``directory`` (the module docstring's steps), on ``engine``,
    which is logged in as the migrate login. Nothing at all without a platform root."""
    if platform_root is None or platform_root == UNSET_ROOT:
        logger.info("platform install: the release names no platform root; nothing installed")
        return []
    done = []
    for mount in platform_mounts(directory):
        done.append(
            await _install_mount(
                engine,
                objects,
                mount,
                platform_root,
                platform_version=platform_version,
                limits=limits,
                clock=clock,
            )
        )
    return done


async def _install_mount(
    engine: AsyncEngine,
    objects: InstallationObjects,
    mount: Path,
    root: str,
    *,
    platform_version: str,
    limits: ExtractLimits,
    clock: Callable[[], datetime],
) -> InstalledPlatformPackage:
    signatures = _envelopes(mount, "*.sig")
    certificates = _envelopes(mount, "*.cert")
    archive = mount / "package.oafx"
    with tempfile.TemporaryDirectory(prefix="oaf-platform-") as scratch:
        tree = safe_extract(archive, Path(scratch) / "tree", limits=limits)
        async with maintenance_transaction(engine) as conn:
            policy = await _platform_policy(conn, root)
        verified = verify_package(tree, signatures, certificates, policy, now=clock())
        manifest = verified.manifest
        if manifest.name not in PLATFORM_PACKAGES or verified.signer.root_fingerprint != root:
            raise ApiError("package.manifest_invalid", status=400)
        check_platform_version(manifest, platform_version)
        descriptors = tool_descriptors(manifest, verified.identity)
        if any(d.tool_id in BUILTIN_TOOL_IDS for d in descriptors):
            raise ApiError("package.manifest_invalid", status=400)
        publisher, name = manifest.name.split("/", 1)
        async with maintenance_transaction(engine) as conn:
            held = (
                await conn.execute(
                    text(
                        "SELECT identity_digest FROM m05_tools.installation_packages "
                        "WHERE publisher = :p AND name = :n AND version = :v"
                    ),
                    {"p": publisher, "n": name, "v": manifest.version},
                )
            ).scalar_one_or_none()
        if held is not None:
            if held != verified.identity:
                raise ApiError("package.version_conflict", status=409)
            return InstalledPlatformPackage(manifest.name, manifest.version, held, False)
        stored = await objects.put_installation_object(
            "extension_archive", verified.identity, _one(archive.read_bytes())
        )
        envelope_objects = []
        for raw in [*signatures, *certificates]:
            put = await objects.put_installation_object(
                "extension_signature", _digest(raw), _one(raw)
            )
            envelope_objects.append(put.identity_digest)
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
            async with maintenance_transaction(engine) as conn:
                await lock_policy(conn)
                locked = await _platform_policy(conn, root)
                again = verify_package(tree, signatures, certificates, locked, now=clock())
                if again.identity != verified.identity:
                    raise ApiError("package.digest_mismatch", status=400)
                row = (
                    await conn.execute(
                        text(
                            "SELECT package_id, created FROM m05_tools.install_platform_package("
                            ":pub, :name, :ver, :ident, CAST(:manifest AS jsonb), :archive, "
                            ":sigs, :certs, CAST(:signer AS jsonb), CAST(:tools AS jsonb), :by)"
                        ),
                        {
                            "pub": publisher,
                            "name": name,
                            "ver": manifest.version,
                            "ident": verified.identity,
                            "manifest": manifest.model_dump_json(),
                            "archive": stored.identity_digest,
                            "sigs": envelope_objects[: len(signatures)],
                            "certs": envelope_objects[len(signatures) :],
                            "signer": signer.model_dump_json(),
                            "tools": json.dumps(tools),
                            "by": INSTALLED_BY,
                        },
                    )
                ).one()
        except DBAPIError as exc:
            mapped = definer_error(exc)
            if mapped is None:
                raise
            raise mapped from None
    return InstalledPlatformPackage(
        manifest.name, manifest.version, verified.identity, bool(row.created)
    )


# --- the read M15 pins from ---------------------------------------------------------------------


async def newest_platform_package(
    conn: AsyncConnection, package: str
) -> StoredPlatformPackage | None:
    """The newest stored copy of the platform package ``package`` (by semantic version), read on
    the caller's transaction, or ``None`` when none is stored."""
    publisher, _, name = package.partition("/")
    rows = (
        await conn.execute(
            text(
                "SELECT version, identity_digest, manifest FROM m05_tools.installation_packages "
                "WHERE publisher = :p AND name = :n"
            ),
            {"p": publisher, "n": name},
        )
    ).all()
    if not rows:
        return None
    newest = max(rows, key=lambda r: semver_key(r.version))
    manifest = newest.manifest if isinstance(newest.manifest, dict) else json.loads(newest.manifest)
    tools = {
        str(t["name"]): int(t["schema_version"])
        for t in manifest.get("tools", [])
        if isinstance(t, dict) and "name" in t and "schema_version" in t
    }
    return StoredPlatformPackage(
        version=newest.version, identity_digest=newest.identity_digest, tools=tools
    )


# --- the command ----------------------------------------------------------------------------------


async def run_once(settings: Any) -> list[InstalledPlatformPackage]:
    """Log in as the migrate login (refusing any other), then install."""
    from oaf_api.app import check_database_login
    from oaf_api.db.login import login_engine
    from oaf_api.m18_files.installation import PostgresInstallationObjects
    from oaf_api.m18_files.store_local import LocalDiskStore

    if settings.database_role() != MIGRATE_ROLE:
        raise SystemExit(
            f"oaf-platform-install must log in as {MIGRATE_ROLE!r}, not "
            f"{settings.database_role()!r}: it runs in the migrate step, as the migrate login"
        )
    conninfo = SecretStr(settings.database_conninfo())  # holds the password
    await asyncio.to_thread(check_database_login, conninfo, MIGRATE_ROLE)
    engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
    try:
        objects = PostgresInstallationObjects(
            engine,
            store=LocalDiskStore(settings.files_dir).installation(),
            pins=_NoPins(),
            maintenance=engine,
        )
        return await install_platform_packages(
            engine,
            objects,
            settings.platform_packages_dir,
            settings.platform_root_fingerprint,
            platform_version=settings.version,
        )
    finally:
        await engine.dispose()


class _NoPins:
    """This step serves no run: nothing is pinned."""

    async def pinned_digests(self, ctx: Any, run_id: str) -> frozenset[str]:
        return frozenset()


def main(argv: Sequence[str] | None = None) -> int:
    from oaf_api.settings import Settings

    parser = argparse.ArgumentParser(
        prog="oaf-platform-install",
        description="Install the platform packages this image carries (the migrate step).",
    )
    parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        done = asyncio.run(run_once(Settings()))
    except ApiError as exc:
        print(f"oaf-platform-install: refused: {exc.code}", file=sys.stderr)
        return 1
    for item in done:
        logger.info(
            "platform install: %s %s %s (%s)",
            item.package,
            item.version,
            item.identity_digest,
            "stored" if item.created else "already stored",
        )
    return 0
