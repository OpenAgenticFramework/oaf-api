# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Write the kernel contract run's job summary and decide whether the run passed.

    python scripts/kernel_contract_report.py --requested <sha|nightly> --expected <sha> \
        --collected <collect-only output> --junit <junit xml> [--summary <file>]

The summary's first line is ``kernel sha: <sha>``, the commit the installed ``oaf-kernel`` was
built from, read from its ``direct_url.json`` (not from what was asked for): the kernel tag gate
compares that line with the commit being tagged (oaf-kernel ``docs/RELEASING.md``). The run passes
only when that sha is the expected one, at least one test was collected, every collected test ran,
and none failed, errored or was skipped. A skip is reported and fails the run: a contract run has no
test that may skip (a ``REAL_ONLY`` test skips only against a fake, and this repository runs the
real modules).
"""

import argparse
import importlib.metadata
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{40}")


@dataclass
class Counts:
    tests: int = 0
    failures: int = 0
    errors: int = 0
    skipped: int = 0

    @property
    def passed(self) -> int:
        return self.tests - self.failures - self.errors - self.skipped


def installed_kernel_sha() -> str | None:
    """The commit ``oaf-kernel`` was installed from, or None if it is not a git install."""
    try:
        dist = importlib.metadata.distribution("oaf-kernel")
    except importlib.metadata.PackageNotFoundError:
        return None
    raw = dist.read_text("direct_url.json")
    if raw is None:
        return None
    commit = json.loads(raw).get("vcs_info", {}).get("commit_id")
    return commit if isinstance(commit, str) and SHA.fullmatch(commit) else None


def collected_count(path: Path) -> int | None:
    """Test ids in ``pytest --collect-only -q`` output; None when the file is missing."""
    if not path.is_file():
        return None
    lines = path.read_text().splitlines()
    return sum(1 for line in lines if line.startswith("tests/contract/") and "::" in line)


def junit_counts(path: Path) -> Counts | None:
    if not path.is_file():
        return None
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return None
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    counts = Counts()
    try:
        for s in suites:
            counts.tests += int(s.get("tests", 0))
            counts.failures += int(s.get("failures", 0))
            counts.errors += int(s.get("errors", 0))
            counts.skipped += int(s.get("skipped", 0))
    except ValueError:
        return None
    return counts


def evaluate(
    requested: str,
    expected: str,
    installed: str | None,
    collected: int | None,
    counts: Counts | None,
    real_runners: list[str],
    tests_outcome: str = "success",
) -> tuple[list[str], list[str]]:
    """Return (summary lines, problems). The run passes only when ``problems`` is empty."""
    problems: list[str] = []
    if tests_outcome != "success":
        problems.append(f"the contract tests step ended {tests_outcome}")
    lines = [f"kernel sha: {installed or 'unknown'}", "", f"- requested: `{requested}`"]
    if installed is None:
        problems.append("the installed oaf-kernel records no commit")
    elif installed != expected:
        problems.append(f"installed kernel {installed} is not the expected {expected}")
    if collected is None:
        problems.append("no collection output: collection did not run")
    elif collected == 0:
        problems.append("no contract test was collected")
    if counts is None:
        problems.append("no test results: the tests did not run to completion")
    else:
        lines.append(
            f"- `pytest tests/contract -q` — {counts.passed} passed / {counts.skipped} skipped"
            f" / {counts.failures} failed / {counts.errors} errors (of {counts.tests})"
        )
        if collected is not None and counts.tests != collected:
            problems.append(f"{collected} collected but {counts.tests} reported")
        if counts.failures or counts.errors:
            problems.append(f"{counts.failures} failed, {counts.errors} errors")
        if counts.skipped:
            problems.append(f"{counts.skipped} skipped: a contract run may skip nothing")
    lines.append(f"- collected: {collected if collected is not None else 'none'}")
    lines.append(
        "- real-module runners: " + (", ".join(real_runners) if real_runners else "none yet")
    )
    lines.append("")
    lines.append("**Result: " + ("FAIL**" if problems else "PASS**"))
    lines.extend(f"- {p}" for p in problems)
    return lines, problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--requested", required=True)
    parser.add_argument("--expected", required=True)
    parser.add_argument("--collected", type=Path, required=True)
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--tests-outcome", required=True)
    parser.add_argument("--contract-dir", type=Path, default=Path("tests/contract"))
    args = parser.parse_args(argv)
    real = sorted(p.name for p in args.contract_dir.glob("test_*_real.py"))
    lines, problems = evaluate(
        args.requested,
        args.expected,
        installed_kernel_sha(),
        collected_count(args.collected),
        junit_counts(args.junit),
        real,
        args.tests_outcome,
    )
    text = "\n".join(lines) + "\n"
    if args.summary is not None:
        with args.summary.open("a") as f:
            f.write(text)
    sys.stdout.write(text)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
