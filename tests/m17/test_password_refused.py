# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A refused database password ends an ``oaf-admin`` command with one plain line naming the login
and where its password comes from, never a traceback and never the password."""

from __future__ import annotations

from pathlib import Path

import psycopg
import pytest
from sqlalchemy.exc import OperationalError

from oaf_api.db.guard.manifest import MAINT
from oaf_api.m17_setup.commands import oaf_admin
from oaf_api.m17_setup.commands.login_refused import password_refused
from tests.dbsupport import Install, url_for

WRONG = "not-the-password-x1y2"


def test_the_refused_login_is_found_through_what_wraps_it() -> None:
    raw = psycopg.OperationalError(
        'connection failed: connection to server at "10.0.0.1", port 5432 failed: '
        'FATAL:  password authentication failed for user "oaf_maint"'
    )
    wrapped = OperationalError("SELECT 1", {}, raw)
    try:
        try:
            raise wrapped from raw
        except OperationalError as inner:
            raise RuntimeError("collection failed") from inner
    except RuntimeError as outer:
        assert password_refused(outer) == "oaf_maint"
    assert password_refused(RuntimeError("connection refused")) is None


def test_the_line_names_the_login_and_where_its_password_comes_from(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    line = oaf_admin.password_refused_text("backup", MAINT)
    assert line.startswith(f"oaf-admin backup: password refused for the {MAINT} login (")
    assert oaf_admin.MAINT_URL_ENV in line and "\n" not in line
    monkeypatch.setenv("OAF_DATABASE_PASSWORD_FILE", "/run/oaf/secrets/oaf_owner.password")
    assert "it is read from /run/oaf/secrets/oaf_owner.password" in (
        oaf_admin.password_refused_text("restore", "oaf_owner")
    )
    monkeypatch.delenv("OAF_DATABASE_PASSWORD_FILE")
    assert "oaf_owner.password in the install's secrets volume" in (
        oaf_admin.password_refused_text("restore", "oaf_owner")
    )


@pytest.mark.parametrize(
    "argv",
    [
        ["collect-generations", "--no-prompt"],
        ["setup-link", "--no-prompt"],
        ["set-origins", "--no-prompt", "--api", "http://a.test", "--ui", "http://b.test"],
        ["backup", "--no-prompt", "--out", "{out}"],
    ],
    ids=["collect-generations", "setup-link", "set-origins", "backup"],
)
def test_a_wrong_maintenance_password_ends_the_command_with_one_plain_line(
    argv: list[str],
    install: Install,
    fresh_db: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url_for(MAINT, WRONG, fresh_db))
    monkeypatch.setenv("OAF_UI_ORIGIN", "http://localhost:8080")
    # backup checks the vault settings before it connects; any values get it as far as the login.
    (tmp_path / "keys").mkdir()
    (tmp_path / "vault.password").write_text("x\n")
    monkeypatch.setenv("OAF_MASTER_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("OAF_VAULT_SERVICE_PASSWORD_FILE", str(tmp_path / "vault.password"))
    argv = [a.replace("{out}", str(tmp_path / "backup")) for a in argv]
    code = oaf_admin.main(argv)
    err = capsys.readouterr().err
    assert code == 1, err
    assert err.splitlines() == [oaf_admin.password_refused_text(argv[0], MAINT)], err
    assert WRONG not in err


def test_another_connection_failure_is_not_reported_as_a_refused_password(
    install: Install,
    fresh_db: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Only a refused password gets the line; a database that is not there keeps its own error."""
    url = url_for(MAINT, WRONG, fresh_db)
    host_port = url.split("@", 1)[1].split("/", 1)[0]
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url.replace(host_port, "127.0.0.1:9"))
    with pytest.raises(Exception) as failed:
        oaf_admin.main(["collect-generations", "--no-prompt"])
    assert password_refused(failed.value) is None
    assert "password refused" not in capsys.readouterr().err
