# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The CI memory high-water mark step (scripts/ci_memory_peak.py) and its wiring in test.yml."""

import importlib.util
import re
import sys
import time
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
TEST_YML = ROOT / ".github" / "workflows" / "test.yml"
JOB = "/system.slice/actions.runner.oaf.service"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "ci_memory_peak", ROOT / "scripts" / "ci_memory_peak.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


peak = _load()


@pytest.mark.parametrize("raw", [None, "", "unavailable", "abc", "max", "-1", "1.5", "١٢"])
def test_a_figure_that_is_not_a_byte_count_is_unavailable_not_zero(raw: str | None) -> None:
    assert peak.gib(raw) == "unavailable"


def test_a_byte_count_is_gib() -> None:
    assert peak.gib("1073741824\n") == "1.00 GiB"
    assert peak.gib("0") == "0.00 GiB"  # a real zero is still a number


def _host(tmp_path: Path, job_peak: str | None = "5368709120") -> tuple[Path, Path]:
    cg, proc = tmp_path / "cg", tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "cgroup").write_text(f"0::{JOB}\n")
    (proc / "meminfo").write_text("MemTotal:       32768000 kB\nMemAvailable:   1048576 kB\n")
    (cg / JOB.lstrip("/")).mkdir(parents=True)
    if job_peak is not None:
        (cg / JOB.lstrip("/") / "memory.peak").write_text(job_peak + "\n")
    return cg, proc


def _lines(capsys: pytest.CaptureFixture[str]) -> dict[str, str]:
    out = capsys.readouterr().out
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def test_a_refused_reset_labels_the_figure_as_not_this_job(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cg, proc = _host(tmp_path)
    (cg / JOB.lstrip("/") / "memory.peak").chmod(0o444)
    assert peak.main(["start", "--state-dir", str(tmp_path / "s"), "--cgroup-root", str(cg),
                      "--proc", str(proc)]) == 0  # fmt: skip
    assert _lines(capsys)["peak_reset"].startswith("no")
    peak.main(["report", "--state-dir", str(tmp_path / "s"), "--cgroup-root", str(cg),
               "--proc", str(proc)])  # fmt: skip
    out = _lines(capsys)
    assert out["peak_attribution"].startswith("SINCE THE CGROUP WAS CREATED, not this job")
    assert "reset was refused" in out["peak_attribution"]
    assert out["job_memory_peak"] == "5.00 GiB"
    assert out["host_mem_total"] == "31.25 GiB"
    assert out["host_mem_available_now"] == "1.00 GiB"


def test_the_reading_comes_through_the_descriptor_that_was_reset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], request: pytest.FixtureRequest
) -> None:
    cg, proc = _host(tmp_path, job_peak="")
    state = tmp_path / "s"
    request.addfinalizer(lambda: state.joinpath("stop").touch())  # never leave a holder behind
    state.mkdir()
    for stale in ("stop", "job_peak"):  # a previous job's files in a reused runner temp dir
        (state / stale).write_text("1")
    peak.main(["start", "--state-dir", str(state), "--cgroup-root", str(cg), "--proc", str(proc)])
    assert _lines(capsys)["peak_reset"] == "yes"
    assert (state / "holder").read_text().isdigit()
    # The holder wrote its reset through its fd. Change what that same file now says: the
    # report must give the holder's reading, not a fresh open of a path.
    f = cg / JOB.lstrip("/") / "memory.peak"
    assert f.read_text().strip() == "reset"
    with f.open("r+") as same_inode:
        same_inode.write("2147483648\n")
    peak.main(["report", "--state-dir", str(state), "--cgroup-root", str(cg), "--proc", str(proc)])
    out = _lines(capsys)
    assert out["peak_attribution"] == "this job (high-water mark reset at job start)"
    assert out["job_memory_peak"] == "2.00 GiB"


def test_a_holder_that_gives_no_reading_is_not_reported_as_this_job(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cg, proc = _host(tmp_path)
    state = tmp_path / "s"
    state.mkdir()
    (state / "holder").write_text("999999")  # started, then gone
    monkeypatch.setattr(peak, "REPORT_WAIT_SECONDS", 0.2)
    started = time.monotonic()
    peak.main(["report", "--state-dir", str(state), "--cgroup-root", str(cg), "--proc", str(proc)])
    assert time.monotonic() - started < 5  # bounded wait
    out = _lines(capsys)
    assert out["peak_attribution"].startswith("SINCE THE CGROUP WAS CREATED, not this job")
    assert "holder gave no reading" in out["peak_attribution"]


def test_nothing_readable_prints_unavailable_everywhere_and_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("RUNNER_NAME", raising=False)  # set on a real runner, so CI would print it
    empty = tmp_path / "empty"
    empty.mkdir()
    assert peak.main(["start", "--state-dir", str(tmp_path / "s"), "--cgroup-root", str(empty),
                      "--proc", str(empty)]) == 0  # fmt: skip
    assert peak.main(["report", "--state-dir", str(tmp_path / "s"), "--cgroup-root", str(empty),
                      "--proc", str(empty)]) == 0  # fmt: skip
    out = _lines(capsys)
    for key in ("job_memory_peak", "postgres_memory_peak", "host_mem_total", "runner"):
        assert out[key] == "unavailable", key
    assert "no postgres service container named" in out["postgres_cgroup"]


def test_the_postgres_peak_is_read_from_the_named_containers_cgroup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cg, proc = _host(tmp_path)
    pg = "/system.slice/docker-abc.scope"
    (proc / "4242").mkdir()
    (proc / "4242" / "cgroup").write_text(f"0::{pg}\n")
    (cg / pg.lstrip("/")).mkdir(parents=True)
    (cg / pg.lstrip("/") / "memory.peak").write_text("3221225472\n")
    seen: list[list[str]] = []

    class Done:
        stdout = "4242\n"

    def fake_run(cmd: list[str], **_: object) -> Done:
        seen.append(cmd)
        return Done()

    monkeypatch.setattr(peak.subprocess, "run", fake_run)
    peak.main(["report", "--state-dir", str(tmp_path / "s"), "--postgres-container", "abc",
               "--cgroup-root", str(cg), "--proc", str(proc)])  # fmt: skip
    out = _lines(capsys)
    assert seen == [["docker", "inspect", "-f", "{{.State.Pid}}", "abc"]]
    assert out["postgres_cgroup"] == pg
    assert out["postgres_memory_peak"] == "3.00 GiB"


def _job_steps(job: str) -> str:
    text = TEST_YML.read_text()
    m = re.search(rf"^  {job}:\n(.*?)(?=^  \S|\Z)", text, re.M | re.S)
    assert m, job
    return m[1]


@pytest.mark.parametrize("job", ["db-shard", "guard"])
def test_the_heavy_jobs_start_after_checkout_and_report_last_always(job: str) -> None:
    body = _job_steps(job)
    steps = re.findall(r"^      - ", body, re.M)
    assert len(steps) >= 5
    start = body.index("scripts/ci_memory_peak.py start")
    assert body.index("actions/checkout@") < start < body.index("uv sync --frozen")
    last = body[body.rindex("\n      - ") :]
    assert "scripts/ci_memory_peak.py report" in last
    assert "if: always()" in last
    # The containers of THIS job's services, never the first postgres a shared host lists. A job
    # with one cluster per test worker (db-shard: pg0..pg3) reports every one of them.
    # The image is Postgres with pgvector since oaf-api#45 (``pgvector/pgvector:...-pg16``).
    services = re.findall(
        r"^      (\w+):\n        image: (?:postgres|pgvector/pgvector):", body, re.M
    )
    assert services, job
    for name in services:
        assert f"${{{{ job.services.{name}.id }}}}" in last, name
    assert "--postgres-container" in last
    assert "docker ps" not in body
