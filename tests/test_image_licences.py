# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The image carries the project's LICENSE and NOTICE in /usr/share/licenses/oaf-api/.

Read as text: the Dockerfile's runtime stage must copy both files there, and both must be in the
build context.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEST = "/usr/share/licenses/oaf-api/"
FILES = ["LICENSE", "NOTICE"]


def _copied_to(dest: str) -> list[str]:
    runtime = re.split(r"^FROM\s", (ROOT / "Dockerfile").read_text(), flags=re.M)[-1]
    sources: list[str] = []
    for line in runtime.splitlines():
        words = line.split()
        if words and words[0] == "COPY" and words[-1] == dest:
            sources += [w for w in words[1:-1] if not w.startswith("--")]
    return sources


def test_runtime_stage_copies_licence_and_notice() -> None:
    assert sorted(_copied_to(DEST)) == sorted(FILES)


def test_files_are_in_the_build_context() -> None:
    for name in FILES:
        assert (ROOT / name).is_file(), name
    ignore = ROOT / ".dockerignore"
    if ignore.exists():
        patterns = [line.strip() for line in ignore.read_text().splitlines()]
        for name in FILES:
            assert name not in patterns, name
