# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The kernel contract run's verdict and job summary (scripts/kernel_contract_report.py)."""

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHA = "3e2162661a4173a8b446dd78276dd8bd511d560d"
OTHER = "0" * 40


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "kernel_contract_report", ROOT / "scripts" / "kernel_contract_report.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolves the module by name
    spec.loader.exec_module(module)
    return module


report = _load()


def _run_pytest(tmp_path: Path, body: str, other: str | None = None) -> tuple[Path, Path]:
    """Real ``--collect-only -q`` output and a real junit file, run as the workflow runs them."""
    suite = tmp_path / "tests" / "contract"
    suite.mkdir(parents=True)
    (suite / "test_sample.py").write_text(body)
    if other is not None:
        (suite / "test_other.py").write_text(other)
    collect = tmp_path / "collect.txt"
    junit = tmp_path / "junit.xml"
    args = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "tests/contract"]
    with collect.open("w") as out:
        subprocess.run([*args, "--collect-only"], stdout=out, cwd=tmp_path, check=False)
    subprocess.run([*args, f"--junitxml={junit}"], capture_output=True, cwd=tmp_path, check=False)
    return collect, junit


def _verdict(
    tmp_path: Path, body: str, installed: str | None = SHA, other: str | None = None
) -> tuple[list[str], list[str]]:
    collect, junit = _run_pytest(tmp_path, body, other)
    return report.evaluate(
        SHA,
        SHA,
        installed,
        report.collected_count(collect),
        report.junit_counts(junit),
        [],
    )


def test_all_passing_passes_and_names_the_installed_sha(tmp_path: Path) -> None:
    lines, problems = _verdict(tmp_path, "def test_a(): pass\ndef test_b(): pass\n")
    assert problems == []
    assert lines[0] == f"kernel sha: {SHA}"
    assert any("2 passed / 0 skipped / 0 failed / 0 errors (of 2)" in line for line in lines)
    assert lines[-1] == "**Result: PASS**"


def test_a_failure_fails(tmp_path: Path) -> None:
    _, problems = _verdict(tmp_path, "def test_a(): assert False\n")
    assert problems == ["1 failed, 0 errors"]


def test_a_skip_is_counted_and_fails(tmp_path: Path) -> None:
    lines, problems = _verdict(
        tmp_path, "import pytest\ndef test_a(): pytest.skip('real_only')\ndef test_b(): pass\n"
    )
    assert any("1 passed / 1 skipped" in line for line in lines)
    assert problems == ["1 skipped: a contract run may skip nothing"]


def test_nothing_collected_fails(tmp_path: Path) -> None:
    _, problems = _verdict(tmp_path, "X = 1\n")
    assert "no contract test was collected" in problems


def test_a_collection_error_fails(tmp_path: Path) -> None:
    _, problems = _verdict(
        tmp_path, "def test_a(): pass\n", other="import oaf_kernel.contracts.no_such_module\n"
    )
    assert "0 failed, 1 errors" in problems  # the module that collects does not hide the other


def test_another_installed_kernel_fails(tmp_path: Path) -> None:
    lines, problems = _verdict(tmp_path, "def test_a(): pass\n", installed=OTHER)
    assert lines[0] == f"kernel sha: {OTHER}"  # the summary names what was installed
    assert problems == [f"installed kernel {OTHER} is not the expected {SHA}"]


def test_no_recorded_commit_fails(tmp_path: Path) -> None:
    lines, problems = _verdict(tmp_path, "def test_a(): pass\n", installed=None)
    assert lines[0] == "kernel sha: unknown"
    assert "the installed oaf-kernel records no commit" in problems


def test_missing_results_fail() -> None:
    _, problems = report.evaluate(SHA, SHA, SHA, None, None, [])
    assert "no collection output: collection did not run" in problems
    assert "no test results: the tests did not run to completion" in problems


def test_a_failed_tests_step_fails_even_with_clean_results() -> None:
    _, problems = report.evaluate(SHA, SHA, SHA, 1, report.Counts(tests=1), [], "failure")
    assert problems == ["the contract tests step ended failure"]


def test_unreadable_junit_counts_are_no_results(tmp_path: Path) -> None:
    junit = tmp_path / "junit.xml"
    junit.write_text('<testsuites><testsuite tests="x"/></testsuites>')
    assert report.junit_counts(junit) is None


def test_fewer_reported_than_collected_fails() -> None:
    counts = report.Counts(tests=3)
    _, problems = report.evaluate(SHA, SHA, SHA, 4, counts, [])
    assert problems == ["4 collected but 3 reported"]


def test_main_writes_the_summary_and_returns_the_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    collect, junit = _run_pytest(tmp_path, "def test_a(): pass\n")
    summary = tmp_path / "summary.md"
    monkeypatch.setattr(report, "installed_kernel_sha", lambda: SHA)
    argv = ["--requested", "nightly", "--expected", SHA, "--tests-outcome", "success"]
    argv += ["--collected", str(collect)]
    argv += [
        "--junit",
        str(junit),
        "--summary",
        str(summary),
        "--contract-dir",
        str(tmp_path / "tests" / "contract"),
    ]
    assert report.main(argv) == 0
    assert summary.read_text().splitlines()[0] == f"kernel sha: {SHA}"
    monkeypatch.setattr(report, "installed_kernel_sha", lambda: OTHER)
    assert report.main(argv) == 1


def test_installed_kernel_sha_reads_the_installed_distribution() -> None:
    sha = report.installed_kernel_sha()
    assert sha is not None and len(sha) == 40  # this environment installs the kernel from git
