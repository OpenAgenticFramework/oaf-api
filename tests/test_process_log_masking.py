# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every record the process logs is masked, whichever handler writes it (ADR 0016 9, oaf-api#205).

The first two tests start the real process the way the image does (``uvicorn <factory> --factory``,
``tests/log_masking_probe.py``) and read what its handlers wrote to the real stdout and stderr: no
capture handler is involved. uvicorn's own handlers sit on loggers that do not propagate, the app's
loggers have no handler and reach the last-resort one, and one handler is added after start, so a
filter attached to the root logger's handlers would have covered none of them.

The control runs the same process with the standard record factory put back after start: the same
lines then carry the value, which proves the probe would see a leak.
"""

import logging
import os
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from oaf_kernel.logmask import MaskingFilter
from oaf_kernel.redaction import REDACTED
from uvicorn.config import LOGGING_CONFIG
from uvicorn.logging import AccessFormatter

from oaf_api import process_logging
from oaf_api.process_logging import install_masking_on_process
from tests.log_masking_probe import SECRETS

ROOT = Path(__file__).resolve().parents[1]
LINES = (
    "APP-LINE",
    "ROOT-LINE",
    "UVICORN-LINE",
    "RuntimeError: TRACE-VALUE",
    "GET /healthz?probe=",
    "LATE-LINE",
)

PROCESSES = {
    # The image's CMD, and the internal listener's documented command (ADR 0020).
    "api": ("oaf_api.app:create_app", ["vault"]),
    "internal": ("oaf_api.app:create_internal_app", ["vault", "kernel"]),
}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_probe(factory: str, mode: str, filters: list[str]) -> str:
    env = {
        **os.environ,
        "OAF_ENV": "dev",
        "OAF_DATABASE_URL": "postgresql://oaf_app@127.0.0.1:1/none",
        "PYTHONUNBUFFERED": "1",
    }
    done = subprocess.run(
        [sys.executable, "-m", "tests.log_masking_probe", factory, str(_free_port()), mode]
        + [",".join(filters)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    out = done.stdout + done.stderr
    assert "PROBE-DONE" in done.stdout, out
    return out


@pytest.mark.parametrize("process", sorted(PROCESSES))
def test_every_handler_of_the_running_process_masks_a_remembered_value(process: str) -> None:
    factory, filters = PROCESSES[process]
    out = _run_probe(factory, "masked", filters)
    assert "--- Logging error ---" not in out, out  # no formatter broke on a masked record
    assert "Traceback (most recent call last)" in out, out  # the traceback is still written
    for name in filters:
        assert SECRETS[name] not in out, out
    for marker in LINES:
        found = [line for line in out.splitlines() if marker in line]
        assert len(found) >= len(filters), f"{marker} was not written:\n{out}"
        assert all(REDACTED in line for line in found), f"{marker} unmasked:\n{out}"
    access = [line for line in out.splitlines() if "GET /healthz?probe=" in line]
    assert all('" 200' in line for line in access), out  # the access formatter still formats
    assert any(line.startswith("LATE LATE-LINE") for line in out.splitlines()), out


@pytest.mark.parametrize("process", sorted(PROCESSES))
def test_control_without_the_install_the_same_lines_carry_the_value(process: str) -> None:
    factory, filters = PROCESSES[process]
    out = _run_probe(factory, "control", filters)
    for name in filters:
        for marker in LINES:
            found = [line for line in out.splitlines() if marker in line]
            assert any(SECRETS[name] in line for line in found), f"{marker} {name}:\n{out}"


# The record rewriting itself, in this process. ``tests/conftest.py`` restores the record factory
# after every test, so an install here does not outlive the test.


@pytest.fixture
def mask() -> Iterator[MaskingFilter]:
    f = MaskingFilter()
    install_masking_on_process(f)
    yield f


def _record(msg: object, *args: object, exc: bool = False) -> logging.LogRecord:
    exc_info = None
    if exc:
        try:
            raise RuntimeError(f"inside {args[0] if args else msg}")
        except RuntimeError:
            exc_info = sys.exc_info()
    return logging.getLogger("oaf_api.probe").makeRecord(
        "oaf_api.probe", logging.INFO, __file__, 1, msg, args, exc_info
    )


def test_a_clean_record_is_left_as_it_was(mask: MaskingFilter) -> None:
    mask.remember("unrelated-value-1234")
    r = _record("user %s did %d things", "ana", 3)
    assert r.msg == "user %s did %d things" and r.args == ("ana", 3)


def test_a_value_in_a_string_argument_is_masked_and_the_arguments_kept(
    mask: MaskingFilter,
) -> None:
    mask.remember("sk-live-0123456789")
    r = _record("key %s, count %d", "sk-live-0123456789", 3)
    assert r.args == (REDACTED, 3)
    assert r.getMessage() == f"key {REDACTED}, count 3"


def test_uvicorns_access_formatter_still_formats_a_masked_access_record(
    mask: MaskingFilter,
) -> None:
    mask.remember("sk-live-0123456789")
    r = logging.getLogger("uvicorn.access").makeRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", "/healthz?k=sk-live-0123456789", "1.1", 200),
        None,
    )
    fmt = LOGGING_CONFIG["formatters"]["access"]["fmt"]
    line = AccessFormatter(fmt, use_colors=False).format(r)
    assert "sk-live-0123456789" not in line
    assert f"GET /healthz?k={REDACTED} HTTP/1.1" in line and "200 OK" in line


@pytest.mark.parametrize(
    ("build", "marked"),
    [
        (lambda v: _record(f"in the format {v} %s", "x"), True),  # in the format string itself
        (lambda v: _record("%(a)s", {"a": "x", v: 1}), False),  # a key the format never reads
        (lambda v: _record("%s", v.encode()), True),  # a non-string argument whose text carries it
        (lambda v: _record("%s %s", v), True),  # a format the arguments do not fit
        (lambda v: _record(f"no arguments {v}"), True),
    ],
)
def test_a_value_anywhere_else_collapses_the_record_to_its_masked_message(
    mask: MaskingFilter, build: Callable[[str], logging.LogRecord], marked: bool
) -> None:
    value = "sk-live-0123456789"
    mask.remember(value)
    r = build(value)
    assert r.args is None or r.args == ()
    assert value not in str(r.msg)
    assert (REDACTED in str(r.msg)) is marked


def test_a_value_in_a_mapping_value_is_masked_in_place(mask: MaskingFilter) -> None:
    mask.remember("sk-live-0123456789")
    r = _record("%(a)s", {"a": "sk-live-0123456789", "n": 2})
    assert r.args == {"a": REDACTED, "n": 2} and r.getMessage() == REDACTED


def test_a_traceback_is_formatted_masked_and_the_original_dropped(mask: MaskingFilter) -> None:
    mask.remember("sk-live-0123456789")
    r = _record("failed %s", "sk-live-0123456789", exc=True)
    assert r.exc_info is None
    assert r.exc_text and "Traceback" in r.exc_text and "sk-live-0123456789" not in r.exc_text
    assert "sk-live-0123456789" not in logging.Formatter().format(r)


def test_every_installed_filter_masks(mask: MaskingFilter) -> None:
    second = MaskingFilter()
    install_masking_on_process(second)
    install_masking_on_process(mask, second)  # idempotent: no filter applied twice
    mask.remember("first-secret-value")
    second.remember("second-secret-value")
    r = _record("%s and %s", "first-secret-value", "second-secret-value")
    assert r.getMessage() == f"{REDACTED} and {REDACTED}"
    factory = logging.getLogRecordFactory()
    assert isinstance(factory, process_logging.MaskingRecordFactory)
    assert factory.filters == (mask, second)


def test_a_failure_while_masking_fails_closed(mask: MaskingFilter) -> None:
    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError("no text")

    mask.remember("sk-live-0123456789")
    r = _record("%s", Unprintable())
    assert r.msg == REDACTED and r.args is None
