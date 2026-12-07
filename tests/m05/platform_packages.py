# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Signed platform package mounts, as oaf-box's release writes them (oaf-api#556), and the migrate
step's install over them on the migrate login.

A mount is ``<dir>/<identity hex>/package.oafx`` with ``<key id>.sig`` and ``<key id>.cert`` beside
it. ``PLATFORM_ROOT`` is the root the platform install trusts in these tests; ``signed_mount`` signs
with it unless told otherwise, so a test can plant a package certified by another root.
"""

import shutil
import tempfile
from pathlib import Path
from typing import Any

from oaf_kernel.contracts.m05_tools import PLATFORM_PUBLISHER
from oaf_kernel.db import create_engine
from oaf_kernel.testing.m05_packages import TestKey, sample_manifest, signed_package

from oaf_api.m05_tools.platform_install import InstalledPlatformPackage, install_platform_packages
from oaf_api.m15_assistant.definition import package_tools
from oaf_api.m18_files.installation import PostgresInstallationObjects
from oaf_api.m18_files.store_local import LocalDiskStore

__all__ = [
    "PLATFORM_ROOT",
    "PlatformInstaller",
    "assistant_manifest",
    "signed_mount",
]

PLATFORM_ROOT = TestKey("platform-root")
KEY_ID = "oaf-release-1"

_TOOL: dict[str, Any] = {
    "description": "A platform tool.",
    "schema_version": 1,
    "input_schema": {"type": "object"},
    "output_schema": {"type": "object"},
    "effect": "read",
}


def assistant_manifest(version: str, *, leave_out: str | None = None) -> dict[str, Any]:
    """``oaf/assistant`` at ``version`` declaring every package tool of the definition (all at
    schema version 1), less ``leave_out``."""
    tools = [dict(_TOOL, name=t) for t in sorted(package_tools()) if t != leave_out]
    return sample_manifest(name="oaf/assistant", version=version, tools=tools)


def signed_mount(
    directory: Path,
    manifest: dict[str, Any],
    *,
    root: TestKey = PLATFORM_ROOT,
    publisher: str = PLATFORM_PUBLISHER,
) -> str:
    """Sign ``manifest`` and write it as a mount under ``directory``; the identity digest."""
    work = Path(tempfile.mkdtemp(prefix="oaf-sign-"))
    try:
        signed = signed_package(work, manifest, root=root, publisher=publisher, key_id=KEY_ID)
        mount = directory / signed.identity.removeprefix("sha256:")
        mount.mkdir(parents=True)
        shutil.copyfile(signed.archive, mount / "package.oafx")
        (mount / f"{KEY_ID}.sig").write_bytes(signed.signature)
        (mount / f"{KEY_ID}.cert").write_bytes(signed.certificate)
        return signed.identity
    finally:
        shutil.rmtree(work, ignore_errors=True)


class PlatformInstaller:
    """``oaf-platform-install`` on the migrate login (``oaf_owner``), over a files directory and
    a mounts directory of its own."""

    def __init__(self, owner_url: str, root: Path) -> None:
        self.files_dir = root / "files"
        self.mounts = root / "platform-packages"
        self.files_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.mounts.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(owner_url)
        self.objects = PostgresInstallationObjects(
            self.engine,
            store=LocalDiskStore(self.files_dir).installation(),
            pins=_NoPins(),
            maintenance=self.engine,
        )

    async def run(
        self, root: str | None = PLATFORM_ROOT.fingerprint
    ) -> list[InstalledPlatformPackage]:
        return await install_platform_packages(
            self.engine, self.objects, self.mounts, root, platform_version="99.0.0"
        )

    async def close(self) -> None:
        await self.engine.dispose()


class _NoPins:
    async def pinned_digests(self, ctx: Any, run_id: str) -> frozenset[str]:
        return frozenset()
