# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The R21 gate, re-proved on every run: ``measurements/r21_tenancy.py`` clean and per control.

The script builds its own install (roles are cluster-wide), so the shared one is torn down first;
the next test that needs it builds it again.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from .conftest import ADMIN_URL, Install

SCRIPT = Path(__file__).resolve().parents[2] / "measurements" / "r21_tenancy.py"
CLAUSES = 8
# Each control, the one clause it must fail and the detail that failure must carry (written out
# here, not imported from the script); every other clause must still pass.
CONTROLS: dict[str | None, tuple[int, str] | None] = {
    None: None,
    "no-kind-check": (2, r"admitted delegation,run,job,approval_link"),
    "target-from-arg": (3, r"target = caller: accepted"),
    "grant-clause-true": (
        6,
        r"grant (revoked|expired): the delegation still saw [1-9]\d* definitions",
    ),
}
LINE = re.compile(r"(PASS|FAIL) ([1-8]) [a-z0-9-]+(?: (.+))?")


def run_script(
    control: str | None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    args = [sys.executable, str(SCRIPT), "--admin-url", ADMIN_URL]
    if control is not None:
        args += ["--control", control]
    return subprocess.run(
        args, capture_output=True, text=True, timeout=600, env={**os.environ, **(env or {})}
    )


def parse(stdout: str) -> list[tuple[str, str | None]]:
    lines = stdout.splitlines()
    assert len(lines) == CLAUSES, stdout
    out = []
    for expected_n, line in enumerate(lines, start=1):
        m = LINE.fullmatch(line)
        assert m is not None, line
        assert int(m.group(2)) == expected_n, line
        out.append((m.group(1), m.group(3)))
    return out


@pytest.mark.parametrize("control", list(CONTROLS), ids=lambda c: c or "clean")
def test_r21_measurement(install: Install, control: str | None) -> None:
    install.teardown()
    done = run_script(control)
    assert done.returncode == 0, f"exit {done.returncode}\n{done.stdout}\n{done.stderr}"
    results = parse(done.stdout)
    want = CONTROLS[control]
    for n, (verdict, detail) in enumerate(results, start=1):
        if want is not None and n == want[0]:
            assert verdict == "FAIL" and detail is not None, results
            assert re.fullmatch(want[1], detail), detail
        else:
            assert (verdict, detail) == ("PASS", None), (n, verdict, detail)
    # Never a hash or a bearer: no 32+ hex run anywhere in what it prints.
    assert not re.search(r"[0-9a-f]{32,}", done.stdout + done.stderr)


def test_an_error_in_the_controlled_clause_does_not_satisfy_the_control(install: Install) -> None:
    """Clause 2 raises under no-kind-check: it FAILs, but with an error, so the control exits 1."""
    install.teardown()
    done = run_script("no-kind-check", {"R21_FORCE_ERROR_IN_CLAUSE": "2"})
    assert done.returncode == 1, f"exit {done.returncode}\n{done.stdout}\n{done.stderr}"
    results = parse(done.stdout)
    verdict, detail = results[1]
    assert verdict == "FAIL" and detail is not None and detail.startswith("error: RuntimeError")
    assert all(r == ("PASS", None) for i, r in enumerate(results) if i != 1), results
