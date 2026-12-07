# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The migrate step's platform package install (oaf-api#556; M05 amendment of 2026-11-20).

On a migrated database, on the migrate login: a signed ``oaf/assistant`` installs as an ordinary
installation package with its objects in M18's installation scope and is skipped once stored; a
package certified by any root but the pinned platform root, and a manifest name other than the two
platform packages, are refused with **nothing stored**; a release with no platform root installs
nothing; and the maintenance-only route refuses the API login at the database.
"""

import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import psycopg
import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m05_packages import TestKey, sample_manifest

from oaf_api.m05_tools.platform_install import UNSET_ROOT, platform_mounts
from tests.dbsupport import Install, admin
from tests.m05.platform_packages import (
    PLATFORM_ROOT,
    PlatformInstaller,
    assistant_manifest,
    signed_mount,
)

pytestmark = pytest.mark.asyncio

_CALL = (
    "SELECT * FROM m05_tools.install_platform_package(%s, %s, %s, %s, '{}'::jsonb, %s, "
    "ARRAY[%s], ARRAY[%s], '{}'::jsonb, %s::jsonb, %s)"
)
_ARGS = (
    "oaf",
    "assistant",
    "9.9.9",
    "sha256:" + "a" * 64,
    "sha256:" + "a" * 64,
    "sha256:" + "b" * 64,
    "sha256:" + "c" * 64,
    '[{"tool_id": "agents.list", "schema_version": 1, "descriptor": {}}]',
    "planted",
)


@pytest.fixture
async def installer(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[PlatformInstaller]:
    made = PlatformInstaller(install.url("oaf_owner", fresh_db), tmp_path)
    try:
        yield made
    finally:
        await made.close()


def _stored(fresh_db: str, installer: PlatformInstaller) -> tuple[int, int, int]:
    """Package rows, installation object rows, and object files on disk."""
    with admin(fresh_db) as su:
        packages = su.execute("SELECT count(*) FROM m05_tools.installation_packages").fetchone()
        objects = su.execute("SELECT count(*) FROM m18_files.installation_objects").fetchone()
    files = [p for p in installer.files_dir.rglob("*") if p.is_file()]
    assert packages is not None and objects is not None
    return packages[0], objects[0], len(files)


async def test_a_signed_assistant_installs_once_and_is_skipped_after(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    digest = signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    first = await installer.run()
    assert [(d.package, d.version, d.identity_digest, d.created) for d in first] == [
        ("oaf/assistant", "1.0.0", digest, True)
    ]
    assert _stored(fresh_db, installer) == (1, 3, 3)  # the archive, one signature, one cert
    with admin(fresh_db) as su:
        row = su.execute(
            "SELECT publisher, name, archive_object, installed_by, signer ->> 'root_fingerprint' "
            "FROM m05_tools.installation_packages"
        ).fetchone()
        kinds = su.execute(
            "SELECT kind, count(*) FROM m18_files.installation_objects GROUP BY kind ORDER BY kind"
        ).fetchall()
    assert row == ("oaf", "assistant", digest, "oaf-migrate", PLATFORM_ROOT.fingerprint)
    assert kinds == [("extension_archive", 1), ("extension_signature", 2)]
    # The next migrate run finds it stored and writes nothing.
    again = await installer.run()
    assert [(d.identity_digest, d.created) for d in again] == [(digest, False)]
    assert _stored(fresh_db, installer) == (1, 3, 3)


async def test_a_wrong_root_package_is_refused_and_nothing_is_stored(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    """Planted: ``oaf/assistant`` certified by a root other than the pinned platform root."""
    signed_mount(installer.mounts, assistant_manifest("1.0.0"), root=TestKey("other-root"))
    with pytest.raises(ApiError) as refused:
        await installer.run()
    assert refused.value.code.startswith("package.")
    assert _stored(fresh_db, installer) == (0, 0, 0)


async def test_the_installations_own_root_is_not_the_platform_root(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    """The step trusts the platform root alone: a root an operator pinned for extensions is
    not enough for a platform package."""
    operator_root = TestKey("operator-root")
    with admin(fresh_db) as su:
        su.execute(
            "INSERT INTO m05_tools.trust_roots (fingerprint, name, own, pinned_by) "
            "VALUES (%s, 'Partner', false, 'planted')",
            (operator_root.fingerprint,),
        )
        su.execute(
            "INSERT INTO m05_tools.approved_publishers (publisher, root_fingerprint, approved_by) "
            "VALUES ('oaf', %s, 'planted')",
            (operator_root.fingerprint,),
        )
    signed_mount(installer.mounts, assistant_manifest("1.0.0"), root=operator_root)
    with pytest.raises(ApiError):
        await installer.run()
    assert _stored(fresh_db, installer) == (0, 0, 0)


async def test_a_name_other_than_the_platform_packages_is_refused(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    tool = dict(sample_manifest()["tools"][0], name="platform.ping")
    signed_mount(installer.mounts, sample_manifest(name="oaf/extra", tools=[tool]))
    with pytest.raises(ApiError) as refused:
        await installer.run()
    assert refused.value.code == "package.manifest_invalid"
    assert _stored(fresh_db, installer) == (0, 0, 0)


async def test_no_platform_root_installs_nothing(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    assert await installer.run(None) == []
    assert await installer.run(UNSET_ROOT) == []
    assert _stored(fresh_db, installer) == (0, 0, 0)
    # The control: with the root, the same mount installs.
    assert [d.created for d in await installer.run()] == [True]


async def test_a_symlinked_archive_is_refused(tmp_path: Path) -> None:
    mount = tmp_path / "m"
    mount.mkdir()
    (tmp_path / "real.oafx").write_bytes(b"x")
    (mount / "package.oafx").symlink_to(tmp_path / "real.oafx")
    with pytest.raises(ApiError):
        platform_mounts(tmp_path)


async def test_the_api_login_is_refused_on_the_maintenance_route(
    install: Install, fresh_db: str
) -> None:
    """Planted: the API login calls the route. ``EXECUTE`` is the migrate login's alone, so the
    database refuses it; and were it ever granted, the body still refuses any login but the
    migrate login, writing nothing."""
    app_url = install.url("oaf_app", fresh_db)
    with psycopg.connect(app_url) as app:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute(_CALL, _ARGS)
    with admin(fresh_db) as su:
        su.execute(
            "GRANT EXECUTE ON FUNCTION m05_tools.install_platform_package(text, text, text, "
            "text, jsonb, text, text[], text[], jsonb, jsonb, text) TO oaf_app"
        )
    with psycopg.connect(app_url) as app:
        with pytest.raises(psycopg.errors.RaiseException, match="auth.forbidden"):
            app.execute(_CALL, _ARGS)
    with admin(fresh_db) as su:
        count = su.execute("SELECT count(*) FROM m05_tools.installation_packages").fetchone()
    assert count == (0,)


async def test_the_route_admits_only_the_platform_packages(install: Install, fresh_db: str) -> None:
    """Even the migrate login cannot register a package outside ``oaf/builtin`` and
    ``oaf/assistant`` through it; the control registers ``oaf/assistant``."""
    owner_url = install.url("oaf_owner", fresh_db)
    with psycopg.connect(owner_url) as owner:
        for publisher, name in (("acme", "assistant"), ("oaf", "extra")):
            with pytest.raises(psycopg.errors.RaiseException, match="package.manifest_invalid"):
                owner.execute(_CALL, (publisher, name, *_ARGS[2:]))
            owner.rollback()
        row = owner.execute(_CALL, _ARGS).fetchone()
    assert row is not None and isinstance(row[0], uuid.UUID) and row[1] is True
