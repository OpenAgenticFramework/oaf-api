# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Record a CI job's peak memory, and its postgres service container's, under real load.

Instrumentation, not a gate: every path exits 0, and a figure that cannot be read prints
``unavailable``, never ``0.00 GiB`` - a missing number rendered as zero is indistinguishable
from a real low peak, and this output exists to be believed by whoever sizes concurrency later.

    ci_memory_peak.py start  --state-dir DIR
    ci_memory_peak.py report --state-dir DIR [--postgres-container ID]

Why ``start`` leaves a process behind. cgroup v2 keeps a high-water mark in ``memory.peak``, but
a write that resets it (Linux 6.12+) resets it only for reads through the SAME open file
descriptor. A step that writes the file and a later step that opens it again would read the
cgroup's lifetime peak while believing it read this job's. So ``start`` resets through a
descriptor it keeps open in a detached holder process, and ``report`` asks that holder for the
reading. If the reset is refused, or the holder is gone, the report says its figure is since the
cgroup was created, not this job.

The postgres service container is in a cgroup of its own, so the job cgroup does not include it
and has to be read separately. It is created for this job, so its lifetime peak is this job's.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

GIB = 1024**3
HOLD_SECONDS = 6 * 3600  # the holder never outlives a job, even one whose report never ran
POLL_SECONDS = 0.5
REPORT_WAIT_SECONDS = 10.0


def gib(raw: str | None) -> str:
    """``1.00 GiB`` for a byte count; ``unavailable`` for anything else, ``max`` included."""
    value = (raw or "").strip()
    if not value.isascii() or not value.isdigit():
        return "unavailable"
    return f"{int(value) / GIB:.2f} GiB"


def cgroup_of(proc_cgroup: Path) -> str | None:
    """The cgroup v2 path (``0::<path>``) in a ``/proc/<pid>/cgroup`` file."""
    try:
        lines = proc_cgroup.read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        if line.startswith("0::"):
            return line[3:] or None
    return None


def read_peak(root: Path, rel: str | None) -> str | None:
    if not rel:
        return None
    try:
        return (root / rel.lstrip("/") / "memory.peak").read_text().strip()
    except OSError:
        return None


def _hold(fd: int, state: Path) -> None:
    """In the detached holder: wait for ``stop``, then read the peak through the reset fd."""
    deadline = time.monotonic() + HOLD_SECONDS
    while time.monotonic() < deadline and not (state / "stop").exists():
        time.sleep(POLL_SECONDS)
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        value = os.read(fd, 64).decode("ascii", "replace").strip()
    except OSError:
        value = ""
    tmp = state / "job_peak.tmp"
    tmp.write_text(value)
    tmp.rename(state / "job_peak")


def start(state: Path, root: Path, proc_self: Path) -> None:
    state.mkdir(parents=True, exist_ok=True)
    for stale in ("holder", "stop", "job_peak", "job_peak.tmp"):  # a reused runner temp dir
        state.joinpath(stale).unlink(missing_ok=True)
    rel = cgroup_of(proc_self)
    print(f"job_cgroup={rel or 'unavailable'}")
    if rel is None:
        print("peak_reset=no (no cgroup v2 path)")
        return
    try:
        fd = os.open(root / rel.lstrip("/") / "memory.peak", os.O_RDWR)
        os.write(fd, b"reset\n")
    except OSError as exc:
        print(f"peak_reset=no ({exc.strerror or exc})")
        return
    pid = os.fork()
    if pid:
        os.close(fd)
        (state / "holder").write_text(str(pid))
        print("peak_reset=yes")
        return
    # The holder: its own session, and no handle on the step's output, so the step can end.
    try:
        os.setsid()
        null = os.open(os.devnull, os.O_RDWR)
        for std in (0, 1, 2):
            os.dup2(null, std)
        # Any other inherited descriptor may be the step's output pipe; holding it open would
        # keep the step from ending.
        os.closerange(3, fd)
        os.closerange(fd + 1, os.sysconf("SC_OPEN_MAX"))
        _hold(fd, state)
    finally:
        os._exit(0)


def _container_peak(container: str, root: Path, proc: Path) -> tuple[str, str | None]:
    if not container:
        return "unavailable (no postgres service container named)", None
    try:
        pid = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Pid}}", container],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pid = ""
    if not pid.isdigit() or pid == "0":
        return f"unavailable (container {container} has no readable pid)", None
    rel = cgroup_of(proc / pid / "cgroup")
    return rel or "unavailable", read_peak(root, rel)


def report(state: Path, container: str, root: Path, proc: Path) -> None:
    rel = cgroup_of(proc / "self" / "cgroup")
    held = state / "job_peak"
    if (state / "holder").exists():
        state.joinpath("stop").touch()
        deadline = time.monotonic() + REPORT_WAIT_SECONDS
        while not held.exists() and time.monotonic() < deadline:
            time.sleep(POLL_SECONDS / 5)
    if held.exists():
        print("peak_attribution=this job (high-water mark reset at job start)")
        job: str | None = held.read_text()
    else:
        why = "holder gave no reading" if (state / "holder").exists() else "reset was refused"
        print(f"peak_attribution=SINCE THE CGROUP WAS CREATED, not this job ({why})")
        job = read_peak(root, rel)
    print(f"job_cgroup={rel or 'unavailable'}")
    print(f"job_memory_peak={gib(job)}")

    pg_rel, pg = _container_peak(container, root, proc)
    print(f"postgres_cgroup={pg_rel}")
    print(f"postgres_memory_peak={gib(pg)}")

    meminfo: dict[str, str] = {}
    try:
        for line in (proc / "meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            kib = rest.split()[0] if rest.split() else ""
            meminfo[key] = str(int(kib) * 1024) if kib.isdigit() else ""
    except OSError:
        pass
    print(f"host_mem_total={gib(meminfo.get('MemTotal'))}")
    print(f"host_mem_available_now={gib(meminfo.get('MemAvailable'))}")
    print(f"runner={os.environ.get('RUNNER_NAME') or 'unavailable'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["start", "report"])
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--postgres-container", default="")
    parser.add_argument("--cgroup-root", type=Path, default=Path("/sys/fs/cgroup"))
    parser.add_argument("--proc", type=Path, default=Path("/proc"))
    args = parser.parse_args(argv)
    try:
        if args.command == "start":
            start(args.state_dir, args.cgroup_root, args.proc / "self" / "cgroup")
        else:
            report(args.state_dir, args.postgres_container, args.cgroup_root, args.proc)
    except Exception as exc:  # instrumentation never fails a job
        print(f"memory_peak_error={type(exc).__name__}: {exc}")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
