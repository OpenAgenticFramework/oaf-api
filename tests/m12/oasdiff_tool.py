# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""When the ``oasdiff`` tests may skip: only when the tool is absent **and** the pinned installer
has no build for this platform. A missing platform tool is not a contract violation, so those tests
skip with the installer's own sentence naming the platform. On a platform the installer supports,
an absent tool is not "unavailable", it is "not installed": the tests run and fail, so a CI job that
lost its install step cannot turn the gate into a skip. ``CI`` plays no part in this."""

import shutil
import subprocess
from pathlib import Path

import pytest

INSTALLER = Path(__file__).resolve().parents[2] / "scripts" / "install_oasdiff.sh"


def unsupported_platform() -> str | None:
    """The installer's sentence when it has no build for this platform, else ``None``."""
    run = subprocess.run(
        ["bash", str(INSTALLER), "--platform"], capture_output=True, text=True, check=False
    )
    if run.returncode == 0:
        return None
    if run.returncode == 3:
        return run.stderr.strip()
    raise RuntimeError(f"install_oasdiff.sh --platform exited {run.returncode}: {run.stderr}")


def skip_unless_oasdiff_available(oasdiff: str = "oasdiff") -> None:
    """Skip the calling test only when ``oasdiff`` is absent on a platform with no pinned build."""
    if shutil.which(oasdiff) is not None:
        return
    reason = unsupported_platform()
    if reason is not None:
        pytest.skip(reason)
