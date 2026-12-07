# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M18PackageObjectsSuite`` against the real M18 over the real internal listener
(oaf-kernel#185).

``tests/m05/runner_harness.py``'s ``PackageObjectsHarness`` calls
``FilesInternalV1.get_installation_object_for_run`` as service ``runner`` under a real ``run``
credential, with M18 mounted by the production ``mount`` over the same ``RunPackageMounts`` as M5's
``package_mounts``, the real installation-object rows and the real local-disk installation store.
Every name runs; none is deselected or skipped.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.testing.m18_files import M18PackageObjectsSuite

from tests.dbsupport import Install
from tests.m05.runner_harness import PackageObjectsHarness


class TestM18PackageObjects(M18PackageObjectsSuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str, tmp_path: Path
    ) -> AsyncIterator[PackageObjectsHarness]:
        h = PackageObjectsHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
        await h.start()
        try:
            yield h
        finally:
            await h.close()
