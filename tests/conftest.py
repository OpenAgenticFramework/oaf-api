# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import logging
from collections.abc import Iterator

import pytest
from oaf_kernel.expressions import worker as expression_worker
from oaf_kernel.testing.m05_packages import TestKey

from tests.admission_file import ADMISSION_PASSWORD_FILE, write_admission_password

pytest_plugins = ("tests.dbsupport", "tests.conftest_seed")


@pytest.fixture(autouse=True)
def _database_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """A login that names no password and reaches nothing: enough for an app that never queries.

    Tests of the database settings themselves clear it (``tests/test_settings.py``).
    """
    monkeypatch.setenv("OAF_ENV", "dev")  # a URL with no password file is a dev-only setting
    monkeypatch.setenv("OAF_DATABASE_URL", "postgresql://oaf_app@127.0.0.1:1/none")
    # The admission cache's login, which the processes refuse to start without (oaf-api#460): a
    # placeholder, or the real password once a test's ``Install`` has bootstrapped the cluster.
    if not ADMISSION_PASSWORD_FILE.exists():
        write_admission_password("placeholder-not-a-password")
    monkeypatch.setenv("OAF_ADMISSION_PASSWORD_FILE", str(ADMISSION_PASSWORD_FILE))
    # The platform root, which the API refuses to start without (oaf-api#466): the test kit's
    # platform key, the same one ``tests/m05/harness.py`` pins, never a release's.
    monkeypatch.setenv("OAF_PLATFORM_ROOT_FINGERPRINT", TestKey("platform-root").fingerprint)


@pytest.fixture(autouse=True)
def _expression_parent_grace(monkeypatch: pytest.MonkeyPatch) -> None:
    """The time an evaluation's caller waits past the 100 ms wall-clock bound, raised as the
    kernel's own bound tests raise it (``PARENT_GRACE_S``, "tests raise it").

    With no grace the parent's deadline starts once the worker has loaded the scope and covers the
    reply's trip back, so on a loaded runner a one-operator expression such as ``item.a * 2``
    answered ``expression.limit_exceeded`` (two CI runs of oaf-api#535, in
    ``test_preview_uses_same_library_and_bounds_as_m09`` and the M15 preview suite name; neither
    reproduced on an idle host). The worker keeps its own 100 ms timer inside the evaluation, so
    an expression that really runs too long is still refused.
    """
    monkeypatch.setattr(expression_worker, "PARENT_GRACE_S", 5.0)


@pytest.fixture(autouse=True)
def _capture_handler_left_clean(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """Fail a test that leaves a filter on pytest's capture handler.

    ``caplog.handler`` is one handler shared by every test in the session, so a filter added to
    it outlives the test that added it. M3's masking filter moves ``exc_info`` into a masked
    ``exc_text``, and once left behind it made a later test see ``exc_info is None`` (oaf-api#150).
    Use ``masked_caplog`` (``tests/m03/fixtures.py``) to mask a test's capture.
    """
    yield
    left = list(caplog.handler.filters)
    for f in left:
        caplog.handler.removeFilter(f)  # the next test starts clean either way
    assert not left, f"test left filters on the shared caplog handler: {left!r}"


@pytest.fixture(autouse=True)
def _record_factory_restored() -> Iterator[None]:
    """Put back the log record factory a test started with.

    Every process factory installs the masking record factory for the whole process (oaf-api#205),
    and a test that builds an app would otherwise leave it on for every later test: a control that
    relies on an unmasked handler would then see masked lines and pass for the wrong reason.
    """
    before = logging.getLogRecordFactory()
    yield
    logging.setLogRecordFactory(before)
