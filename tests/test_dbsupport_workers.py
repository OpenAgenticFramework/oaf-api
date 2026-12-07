# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Each pytest worker gets a Postgres cluster of its own (tests/dbsupport.py, ``_admin_url``).

Roles are cluster-wide and the database fixtures drop and rebuild the roster, so two workers on one
cluster tear each other's world down. These pin the rule that a parallel run never shares one.
"""

from pathlib import Path

import pytest

from tests import dbsupport
from tests.dbsupport import _admin_url

A = "postgresql://postgres:postgres@localhost:5001/postgres"
B = "postgresql://postgres:postgres@localhost:5002/postgres"


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name in (
        "OAF_TEST_DATABASE_URL",
        "OAF_TEST_DATABASE_URLS",
        "PYTEST_XDIST_WORKER",
        "PYTEST_XDIST_WORKER_COUNT",
    ):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def test_without_the_list_a_single_process_uses_the_single_url(env: pytest.MonkeyPatch) -> None:
    env.setenv("OAF_TEST_DATABASE_URL", A)
    assert _admin_url() == A
    env.setenv("PYTEST_XDIST_WORKER", "gw0")  # -n 1: one worker, nobody to share with
    env.setenv("PYTEST_XDIST_WORKER_COUNT", "1")
    assert _admin_url() == A


def test_several_workers_on_the_single_url_refuse_rather_than_share(
    env: pytest.MonkeyPatch,
) -> None:
    env.setenv("OAF_TEST_DATABASE_URL", A)
    env.setenv("PYTEST_XDIST_WORKER", "gw0")
    env.setenv("PYTEST_XDIST_WORKER_COUNT", "4")
    with pytest.raises(RuntimeError, match="would share a cluster"):
        _admin_url()


def test_two_workers_reaching_one_cluster_by_different_urls_are_refused(
    env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    run = tmp_path / "run"
    (run / "popen-gw0").mkdir(parents=True)
    (run / "popen-gw1").mkdir()

    class OneCluster:  # both "URLs" answer with the same system_identifier
        def __enter__(self) -> "OneCluster":
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def execute(self, _q: str) -> "OneCluster":
            return self

        def fetchone(self) -> tuple[int]:
            return (7311234567890123456,)

    env.setattr(dbsupport, "admin", lambda *a, **k: OneCluster())
    env.setenv("PYTEST_XDIST_WORKER", "gw0")
    dbsupport.claim_cluster(run / "popen-gw0")
    env.setenv("PYTEST_XDIST_WORKER", "gw1")
    with pytest.raises(RuntimeError, match="already held by gw0"):
        dbsupport.claim_cluster(run / "popen-gw1")


def test_nothing_set_is_empty_so_the_tests_skip_or_fail_as_before(env: pytest.MonkeyPatch) -> None:
    assert _admin_url() == ""


def test_each_worker_takes_the_cluster_at_its_own_index(env: pytest.MonkeyPatch) -> None:
    env.setenv("OAF_TEST_DATABASE_URLS", f"{A}, {B}")
    env.setenv("PYTEST_XDIST_WORKER", "gw0")
    assert _admin_url() == A
    env.setenv("PYTEST_XDIST_WORKER", "gw1")
    assert _admin_url() == B


def test_the_list_wins_over_the_single_url(env: pytest.MonkeyPatch) -> None:
    env.setenv("OAF_TEST_DATABASE_URL", A)
    env.setenv("OAF_TEST_DATABASE_URLS", B)
    assert _admin_url() == B


def test_a_serial_run_takes_the_first_cluster(env: pytest.MonkeyPatch) -> None:
    env.setenv("OAF_TEST_DATABASE_URLS", f"{A},{B}")
    assert _admin_url() == A


def test_a_worker_beyond_the_list_refuses_rather_than_sharing(env: pytest.MonkeyPatch) -> None:
    env.setenv("OAF_TEST_DATABASE_URLS", f"{A},{B}")
    env.setenv("PYTEST_XDIST_WORKER", "gw2")
    with pytest.raises(RuntimeError, match="no cluster of its own"):
        _admin_url()


def test_one_cluster_named_twice_is_refused(env: pytest.MonkeyPatch) -> None:
    env.setenv("OAF_TEST_DATABASE_URLS", f"{A},{A}")
    env.setenv("PYTEST_XDIST_WORKER", "gw1")
    with pytest.raises(RuntimeError, match="names one cluster twice"):
        _admin_url()
