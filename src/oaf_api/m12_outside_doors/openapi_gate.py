# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The breaking-change and version-drop gates (ADR 0011 point 5), as pure functions over what the CI
step fetched. Both fail closed: "could not compare" is never "no breaking change".

``oasdiff_gate`` runs ``oasdiff breaking <released> <head> --fail-on WARN`` for one released
version. With no released version at all (the first-release bootstrap: the forge answered and
listed zero releases) it passes and says it skipped; with released versions but no base document
(it could not be fetched or parsed) it fails. ``version_drop_gate`` lets a version leave the code
only once its successor has been released for at least twelve months.
"""

import json
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from oaf_kernel.contracts.m12_gateway import ApiVersionInfo

from oaf_api.m12_outside_doors.versions import one_year_after

OASDIFF_TIMEOUT = 120  # seconds


@dataclass(frozen=True)
class GateResult:
    passed: bool
    reason: str


def oasdiff_gate(
    released: Sequence[str],
    base: dict[str, Any] | None,
    head: dict[str, Any],
    *,
    version: str = "v1",
    ignore_file: Path | None = None,
    oasdiff: str = "oasdiff",
) -> GateResult:
    """Compare the head document with the released one of ``version``."""
    if not released:
        return GateResult(True, "no released API versions; breaking-change check skipped")
    if version not in released:
        return GateResult(True, f"{version}: unreleased, not compared")
    if not isinstance(base, dict) or not base.get("paths"):
        return GateResult(False, f"{version}: the released document could not be read")
    binary = shutil.which(oasdiff)
    if binary is None:
        return GateResult(False, f"{oasdiff}: not installed, so nothing was compared")
    with tempfile.TemporaryDirectory() as work:
        base_file, head_file = Path(work) / "base.json", Path(work) / "head.json"
        base_file.write_text(json.dumps(base))
        head_file.write_text(json.dumps(head))
        command = [binary, "breaking", str(base_file), str(head_file), "--fail-on", "WARN"]
        if ignore_file is not None:
            command += ["--warn-ignore", str(ignore_file)]
        try:
            run = subprocess.run(
                command, capture_output=True, text=True, timeout=OASDIFF_TIMEOUT, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return GateResult(False, f"{oasdiff} could not run ({type(exc).__name__})")
    output = (run.stdout + run.stderr).strip()
    if run.returncode == 0:
        return GateResult(True, f"{version}: no breaking change")
    return GateResult(
        False, f"{version}: breaking change (oasdiff exit {run.returncode})\n{output}"
    )


def version_drop_gate(versions: Sequence[ApiVersionInfo], drop: str, today: date) -> GateResult:
    """Whether the code may stop serving released version ``drop`` on ``today``."""
    info = next((v for v in versions if v.version == drop), None)
    if info is None:
        return GateResult(True, f"{drop}: never released")
    if info.successor_released_on is None:
        return GateResult(False, f"{drop}: no successor released; it must stay served")
    until = one_year_after(info.successor_released_on)
    if today < until:
        return GateResult(
            False, f"{drop}: served until {until.isoformat()} (successor + 12 months)"
        )
    return GateResult(True, f"{drop}: its successor was released 12 months ago or more")
