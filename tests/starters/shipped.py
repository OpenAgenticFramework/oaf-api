# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tools of the ``oaf/builtin`` package this release ships, read from the package itself."""

import tarfile
from pathlib import Path

from oaf_kernel.contracts.m05_tools import ToolDescriptor
from oaf_kernel.packages.manifest import MANIFEST_FILE, ExtensionManifest, tool_descriptors

PACKAGES = Path(__file__).resolve().parents[2] / "platform-packages"


def shipped_tools() -> tuple[ToolDescriptor, ...]:
    (archive,) = PACKAGES.glob("oaf-builtin-*/*/package.oafx")
    with tarfile.open(archive) as tar:
        manifest = tar.extractfile(MANIFEST_FILE)
        assert manifest is not None
        parsed = ExtensionManifest.model_validate_json(manifest.read())
    return tuple(tool_descriptors(parsed, f"sha256:{archive.parent.name}"))
