# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Release generations: one record naming a release's engine descriptors and its ``oaf`` package
digests together (contract M05 *Amendments (2026-12-09, OpenAgenticFramework#33)*, rulings U6-7 to
U6-9).

A run's box image came from the descriptor file in one process image and its ``oaf`` package
digests from this module's store, two sources moved by two steps. A generation stores both halves
under one id, so a run (and, from OpenAgenticFramework#34, a frozen version) can name a release
whose file no running process has.

**``oaf-release-record``** is the last step of ``migrate-api``: the schema migrations, then
``oaf-platform-install``, then this. As the migrate login only, it reads the release's
``engines.json`` from ``OAF_ENGINES_DESCRIPTOR`` and the platform packages the image carries (the
same mounts ``oaf-platform-install`` installs, refused on the same checks), checks every one is
stored with that digest, and in one transaction inserts the generation when it is absent and makes
it the current one. It prints ``release generation: <generation> (recorded|already recorded)``. A
package that is not stored, or a descriptor file that does not parse, exits non-zero, so
``migrate-api`` fails and no service starts. A release that names no platform root carries no
platform package, so its generation lists none.

**The id is a content digest**: ``sha256`` over the RFC 8785 canonical JSON of
``{"engines": <the engines.json content>, "platform_packages": [...]}``, the packages sorted by
publisher, name, version. Two releases with the same engines and packages are one generation.

**No migration reads the table** (point 3): it is created empty and filled only here, after every
migration, because on an existing install the generation does not exist until then.
"""

import argparse
import asyncio
import hashlib
import json
import logging
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import BUILTIN_TOOL_IDS, PlatformPackage, ReleaseGeneration
from oaf_kernel.contracts.m06_agents import FrozenAgent
from oaf_kernel.contracts.m07_engines import EngineDescriptorFile
from oaf_kernel.contracts.m08_workflows import FrozenWorkflow
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.db.scope import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.packages import safe_extract, verify_package
from oaf_kernel.packages.extract import DEFAULT_LIMITS, ExtractLimits
from oaf_kernel.packages.manifest import check_platform_version, tool_descriptors
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.platform_install import (
    MIGRATE_ROLE,
    PLATFORM_PACKAGES,
    UNSET_ROOT,
    _envelopes,
    _platform_policy,
    platform_mounts,
)

__all__ = [
    "CurrentGeneration",
    "recorded",
    "hold_generation",
    "backfill_main",
    "backfill_frozen_generations",
    "CURRENT_KINDS",
    "READ_KINDS",
    "RELEASE_LOCK",
    "PostgresReleaseGenerations",
    "RecordedGeneration",
    "ReleaseRecordError",
    "canonical_json",
    "generation_id",
    "main",
    "read_platform_packages",
    "record_release_generation",
]

logger = logging.getLogger(__name__)

#: The installation lock the release step takes to change the current generation, and that
#: OpenAgenticFramework#35's collection takes to mark candidates (M05, 2026-12-10, point 1).
RELEASE_LOCK = (5, 2)
#: Who may read a generation (M05 point 5): a run, and the operator's session or API key.
READ_KINDS = frozenset({"run", "session", "api_key"})
#: Who may read the current one: those, and ``start_run``'s other kinds, since M9 reads it there
#: (oaf-kernel 8f3d201): a trigger starts a run as ``job``, a delegated start is ``delegation``.
CURRENT_KINDS = READ_KINDS | {"delegation", "job"}


class CurrentGeneration(Protocol):
    """What M06 and M08 read at publish and at a test snapshot (OpenAgenticFramework#34)."""

    async def current_release_generation(self, ctx: TenantContext) -> ReleaseGeneration: ...


def recorded[F: (FrozenAgent, FrozenWorkflow)](frozen: F, column: str | None) -> F:
    """A stored frozen object with the generation its row records (OpenAgenticFramework#34).

    The column is the record: the backfill writes it and never the document, so a version
    published before generations existed has a document without one. Every read that serves a
    stored frozen object to a caller goes through this, so a version reads the same everywhere;
    the approval diffs, the upgrade checks and the draft badge read fields it does not change."""
    if column is None:
        return frozen
    return frozen.model_copy(update={"release_generation": column})


async def current_generation_or_none(
    generations: CurrentGeneration | None, ctx: TenantContext
) -> str | None:
    """The current generation's id for a versions list (oaf-ui#358), or None when no
    generations are bound or none is current yet. Any other error still raises."""
    if generations is None:
        return None
    try:
        return (await generations.current_release_generation(ctx)).generation
    except ApiError as exc:
        if exc.code == "release.no_current_generation":
            return None
        raise


async def hold_generation(conn: AsyncConnection, generation: str | None) -> None:
    """The shared side of ``RELEASE_LOCK``, taken by every write that stores a generation, in
    that write's transaction: a collection (OpenAgenticFramework#35), which takes the lock
    exclusively, cannot run between choosing the generation and storing it. Nothing when no
    generation is being stored.

    **And the generation is checked under the lock** (OpenAgenticFramework#35). A write reads the
    current generation before its transaction; a release can make another one current and a
    collection can mark the old one ``collecting`` in between. Storing it then would name a
    generation the collection may already have decided nothing uses. So a generation that is
    marked, or no longer stored, refuses the write with ``platform.unavailable``: the caller
    tries again and reads the new current generation."""
    if generation is None:
        return
    await conn.execute(
        text("SELECT pg_advisory_xact_lock_shared(:a, :b)"),
        {"a": RELEASE_LOCK[0], "b": RELEASE_LOCK[1]},
    )
    marked = (
        await conn.execute(
            text(
                "SELECT collecting FROM m05_tools.installation_release_generations "
                "WHERE generation = :g"
            ),
            {"g": generation},
        )
    ).scalar_one_or_none()
    if marked is None or marked:
        logger.warning("a write was refused: generation %s is being collected or gone", generation)
        raise ApiError("platform.unavailable", status=503)


class ReleaseRecordError(Exception):
    """The release cannot be recorded; ``migrate-api`` must fail."""


@dataclass(frozen=True)
class RecordedGeneration:
    generation: str
    recorded: bool  # false when that generation was already stored


# --- the id ---------------------------------------------------------------------------------------


def _jcs(value: Any, out: list[str]) -> None:
    if value is None or isinstance(value, bool):
        out.append(json.dumps(value))
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, float):
        # No descriptor or package field is a number with a fraction; RFC 8785's number form is
        # not reproduced here, so one is refused rather than hashed in a form another reader
        # would not reproduce.
        raise ReleaseRecordError("a release generation holds a non-integer number")
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, Mapping):
        out.append("{")
        for i, key in enumerate(sorted(value, key=lambda k: str(k).encode("utf-16-be"))):
            if not isinstance(key, str):
                raise ReleaseRecordError("a release generation key is not a string")
            if i:
                out.append(",")
            out.append(json.dumps(key, ensure_ascii=False))
            out.append(":")
            _jcs(value[key], out)
        out.append("}")
    elif isinstance(value, list | tuple):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _jcs(item, out)
        out.append("]")
    else:
        raise ReleaseRecordError(f"a release generation holds a {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """RFC 8785 canonical JSON for the values a generation holds: objects with keys sorted by
    UTF-16 code units, no whitespace, strings as JSON escapes them minimally. A non-integer
    number is refused."""
    out: list[str] = []
    _jcs(value, out)
    return "".join(out).encode("utf-8")


def _package_key(p: PlatformPackage) -> tuple[str, str, str]:
    return (p.publisher, p.name, p.version)


def generation_id(engines: Any, packages: Sequence[PlatformPackage]) -> str:
    """Point 1's content digest over the engines.json content and the sorted package list."""
    listed = [
        {
            "publisher": p.publisher,
            "name": p.name,
            "version": p.version,
            "identity_digest": p.identity_digest,
        }
        for p in sorted(packages, key=_package_key)
    ]
    body = {"engines": engines, "platform_packages": listed}
    return "sha256:" + hashlib.sha256(canonical_json(body)).hexdigest()


# --- the reads ------------------------------------------------------------------------------------


def _row_to_generation(row: Any) -> ReleaseGeneration:
    engines = row.engine_descriptors
    if isinstance(engines, str):
        engines = json.loads(engines)
    packages = row.platform_packages
    if isinstance(packages, str):
        packages = json.loads(packages)
    return ReleaseGeneration(
        generation=row.generation,
        engine_descriptors=EngineDescriptorFile.model_validate(engines).engines,
        platform_packages=tuple(PlatformPackage.model_validate(p) for p in packages),
        recorded_at=row.recorded_at,
    )


_SELECT = (
    "SELECT generation, engine_descriptors, platform_packages, recorded_at "
    "FROM m05_tools.installation_release_generations"
)


def _admit(ctx: TenantContext, kinds: frozenset[str] = READ_KINDS) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.forbidden", status=403)


class PostgresReleaseGenerations:
    """``ReleaseGenerations``' two reads, on the API login (which holds SELECT and nothing else
    on the table). ``collect_release_generations`` is OpenAgenticFramework#35's and not here."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def get_release_generation(
        self, ctx: TenantContext, generation: str
    ) -> ReleaseGeneration:
        """One stored generation; ``platform.internal`` when it is not stored: a caller names a
        generation something recorded, so a missing one is a bug, not a state."""
        _admit(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(text(f"{_SELECT} WHERE generation = :g"), {"g": generation})
            ).one_or_none()
        if row is None:
            raise ApiError("platform.internal", status=500)
        return _row_to_generation(row)

    async def current_release_generation(self, ctx: TenantContext) -> ReleaseGeneration:
        """The current generation; ``release.no_current_generation`` (404) when none is recorded.
        A state, not an outage: ``platform.unavailable`` would tell the caller to try again, and M9
        could not tell this from a real one (oaf-kernel#31)."""
        _admit(ctx, CURRENT_KINDS)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(text(f"{_SELECT} WHERE is_current"))).one_or_none()
        if row is None:
            raise ApiError("release.no_current_generation", status=404)
        return _row_to_generation(row)

    async def package_tools(
        self, ctx: TenantContext, package: PlatformPackage
    ) -> frozenset[tuple[str, int]]:
        """The ``(tool_id, schema_version)`` pairs one stored platform package copy declares, from
        its stored manifest (OpenAgenticFramework#35: a migration checks each re-pinned tool
        against the target generation's copy). Empty when that copy, with that digest, is not
        stored."""
        return frozenset(await self.package_tool_schemas(ctx, package))

    async def package_tool_schemas(
        self, ctx: TenantContext, package: PlatformPackage
    ) -> dict[tuple[str, int], dict[str, Any]]:
        """Each tool one stored platform package copy declares, keyed by ``(tool_id,
        schema_version)``, with its manifest entry (``input_schema`` and ``output_schema`` among
        it): what a migration compares when the target has moved a tool on (oaf-api#205). Empty
        when that copy, with that digest, is not stored."""
        _admit(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT manifest FROM m05_tools.installation_packages "
                        "WHERE publisher = :p AND name = :n AND version = :v "
                        "AND identity_digest = :d"
                    ),
                    {
                        "p": package.publisher,
                        "n": package.name,
                        "v": package.version,
                        "d": package.identity_digest,
                    },
                )
            ).one_or_none()
        if row is None:
            return {}
        manifest = row.manifest if isinstance(row.manifest, dict) else json.loads(row.manifest)
        return {
            (str(t["name"]), int(t["schema_version"])): t
            for t in manifest.get("tools", [])
            if isinstance(t, dict) and "name" in t and "schema_version" in t
        }


# --- the step -------------------------------------------------------------------------------------


async def read_platform_packages(
    engine: AsyncEngine,
    directory: Path,
    platform_root: str | None,
    *,
    platform_version: str,
    limits: ExtractLimits = DEFAULT_LIMITS,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> list[PlatformPackage]:
    """The platform packages the image carries: each mount under ``directory``, extracted,
    verified against the platform root and refused on the same checks ``oaf-platform-install``
    makes (name, root, platform version, built-in tool ids), as ``(publisher, name, version,
    identity digest)``, each copy once. An empty list without a platform root. Two mounts of one
    name and version with different digests are refused: install would refuse the second."""
    if platform_root is None or platform_root == UNSET_ROOT:
        return []
    async with maintenance_transaction(engine) as conn:
        policy = await _platform_policy(conn, platform_root)
    found: dict[tuple[str, str, str], PlatformPackage] = {}
    for mount in platform_mounts(directory):
        with tempfile.TemporaryDirectory(prefix="oaf-release-") as scratch:
            tree = safe_extract(mount / "package.oafx", Path(scratch) / "tree", limits=limits)
            verified = verify_package(
                tree, _envelopes(mount, "*.sig"), _envelopes(mount, "*.cert"), policy, now=clock()
            )
        manifest = verified.manifest
        if manifest.name not in PLATFORM_PACKAGES or verified.signer.root_fingerprint != (
            platform_root
        ):
            raise ApiError("package.manifest_invalid", status=400)
        check_platform_version(manifest, platform_version)
        if any(
            d.tool_id in BUILTIN_TOOL_IDS for d in tool_descriptors(manifest, verified.identity)
        ):
            raise ApiError("package.manifest_invalid", status=400)
        publisher, name = manifest.name.split("/", 1)
        package = PlatformPackage(
            publisher=publisher,
            name=name,
            version=manifest.version,
            identity_digest=verified.identity,
        )
        held = found.get(_package_key(package))
        if held is not None and held != package:
            raise ApiError("package.version_conflict", status=409)
        found[_package_key(package)] = package
    return list(found.values())


async def _check_stored(conn: AsyncConnection, packages: Sequence[PlatformPackage]) -> None:
    for p in packages:
        held = (
            await conn.execute(
                text(
                    "SELECT identity_digest FROM m05_tools.installation_packages "
                    "WHERE publisher = :p AND name = :n AND version = :v"
                ),
                {"p": p.publisher, "n": p.name, "v": p.version},
            )
        ).scalar_one_or_none()
        if held != p.identity_digest:
            raise ReleaseRecordError(
                f"platform package {p.publisher}/{p.name} {p.version} {p.identity_digest} "
                "is not stored"
            )


async def record_release_generation(
    engine: AsyncEngine,
    engines: Any,
    packages: Sequence[PlatformPackage],
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> RecordedGeneration:
    """Point 2's step in one transaction, on the migrate login: check every package is stored,
    insert the generation when it is absent, make it the current one."""
    EngineDescriptorFile.model_validate(engines)
    generation = generation_id(engines, packages)
    listed = [p.model_dump(mode="json") for p in sorted(packages, key=_package_key)]
    async with maintenance_transaction(engine) as conn:
        await conn.execute(
            text("SELECT pg_advisory_xact_lock(:a, :b)"),
            {"a": RELEASE_LOCK[0], "b": RELEASE_LOCK[1]},
        )
        await _check_stored(conn, packages)
        inserted = (
            await conn.execute(
                text(
                    "INSERT INTO m05_tools.installation_release_generations "
                    "(generation, engine_descriptors, platform_packages, recorded_at, is_current) "
                    "VALUES (:g, CAST(:e AS jsonb), CAST(:p AS jsonb), :at, false) "
                    "ON CONFLICT (generation) DO NOTHING RETURNING generation"
                ),
                {
                    "g": generation,
                    "e": json.dumps(engines),
                    "p": json.dumps(listed),
                    "at": clock(),
                },
            )
        ).scalar_one_or_none()
        # A generation an operator's collection has marked can never become current
        # (OpenAgenticFramework#35, M05 2026-12-10 point 1): refused, and the step can be run
        # again once the collection has finished.
        if (
            await conn.execute(
                text(
                    "SELECT collecting FROM m05_tools.installation_release_generations "
                    "WHERE generation = :g"
                ),
                {"g": generation},
            )
        ).scalar_one():
            raise ReleaseRecordError(
                f"release generation {generation} is being collected by "
                "oaf-admin collect-generations; run this step again when it has finished"
            )
        await conn.execute(
            text(
                "UPDATE m05_tools.installation_release_generations SET is_current = false "
                "WHERE is_current AND generation <> :g"
            ),
            {"g": generation},
        )
        await conn.execute(
            text(
                "UPDATE m05_tools.installation_release_generations SET is_current = true "
                "WHERE generation = :g AND NOT is_current"
            ),
            {"g": generation},
        )
    return RecordedGeneration(generation=generation, recorded=inserted is not None)


def _read_engines(path: Path | None) -> Any:
    if path is None:
        raise ReleaseRecordError("OAF_ENGINES_DESCRIPTOR names no engine descriptor file")
    try:
        content = json.loads(Path(path).read_text("utf-8"))
        EngineDescriptorFile.model_validate(content)
    except (OSError, ValueError) as exc:
        raise ReleaseRecordError(
            f"the engine descriptor file does not parse ({type(exc).__name__})"
        ) from None
    return content


async def run_once(settings: Any) -> RecordedGeneration:
    """Log in as the migrate login (refusing any other), then record the release."""
    from oaf_api.app import check_database_login
    from oaf_api.db.login import login_engine

    if settings.database_role() != MIGRATE_ROLE:
        raise SystemExit(
            f"oaf-release-record must log in as {MIGRATE_ROLE!r}, not "
            f"{settings.database_role()!r}: it runs in the migrate step, as the migrate login"
        )
    engines = _read_engines(settings.engines_descriptor)
    conninfo = SecretStr(settings.database_conninfo())  # holds the password
    await asyncio.to_thread(check_database_login, conninfo, MIGRATE_ROLE)
    engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
    try:
        packages = await read_platform_packages(
            engine,
            settings.platform_packages_dir,
            settings.platform_root_fingerprint,
            platform_version=settings.version,
        )
        return await record_release_generation(engine, engines, packages)
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    from oaf_api.settings import Settings

    parser = argparse.ArgumentParser(
        prog="oaf-release-record",
        description="Record this release's generation (the last step of migrate-api).",
    )
    parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        done = asyncio.run(run_once(Settings()))
    except ReleaseRecordError as exc:
        print(f"oaf-release-record: refused: {exc}", file=sys.stderr)
        return 1
    except ApiError as exc:
        print(f"oaf-release-record: refused: {exc.code}", file=sys.stderr)
        return 1
    outcome = "recorded" if done.recorded else "already recorded"
    print(f"release generation: {done.generation} ({outcome})")
    return 0


# --- the frozen generation backfill (OpenAgenticFramework#34) ------------------------------------


async def backfill_frozen_generations(engine: AsyncEngine) -> tuple[int, str]:
    """M06 point 2, in one transaction on the migrate login: the current generation on every
    frozen row that has none, in the column only (the definition document is never rewritten;
    ``get_frozen`` serves the column's value). ``(rows, generation)``; a
    second run finds nothing. No current generation raises ``ReleaseRecordError``.

    Those versions were published before any generation was stored, and every run of them has
    used whichever release was running, so the release they are upgraded into is the best value
    that exists. From then on they stay on it."""
    async with maintenance_transaction(engine) as conn:
        await conn.execute(
            text("SELECT pg_advisory_xact_lock(:a, :b)"),
            {"a": RELEASE_LOCK[0], "b": RELEASE_LOCK[1]},
        )
        generation = (
            await conn.execute(
                text(
                    "SELECT generation FROM m05_tools.installation_release_generations "
                    "WHERE is_current"
                )
            )
        ).scalar_one_or_none()
        if generation is None:
            raise ReleaseRecordError("no release generation is current: run oaf-release-record")
        # Each module writes its own tables (the schema boundary): M6's, then M8's.
        from oaf_api.m06_agents.frozen_backfill import backfill_content_hash
        from oaf_api.m06_agents.frozen_backfill import backfill_generation as agents
        from oaf_api.m08_workflows.frozen_backfill import backfill_generation as workflows

        rows = await agents(conn, generation) + await workflows(conn, generation)
        await backfill_content_hash(conn)
    return rows, generation


async def backfill_once(settings: Any) -> tuple[int, str]:
    from oaf_api.app import check_database_login
    from oaf_api.db.login import login_engine

    if settings.database_role() != MIGRATE_ROLE:
        raise SystemExit(
            f"oaf-frozen-generation-backfill must log in as {MIGRATE_ROLE!r}, not "
            f"{settings.database_role()!r}: it runs in the migrate step, as the migrate login"
        )
    conninfo = SecretStr(settings.database_conninfo())
    await asyncio.to_thread(check_database_login, conninfo, MIGRATE_ROLE)
    engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
    try:
        return await backfill_frozen_generations(engine)
    finally:
        await engine.dispose()


def backfill_main(argv: Sequence[str] | None = None) -> int:
    from oaf_api.settings import Settings

    parser = argparse.ArgumentParser(
        prog="oaf-frozen-generation-backfill",
        description="Write the current release generation on every frozen version without one.",
    )
    parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        rows, generation = asyncio.run(backfill_once(Settings()))
    except ReleaseRecordError as exc:
        print(f"oaf-frozen-generation-backfill: refused: {exc}", file=sys.stderr)
        return 1
    print(f"frozen generation backfill: {rows} rows -> {generation}")
    return 0
