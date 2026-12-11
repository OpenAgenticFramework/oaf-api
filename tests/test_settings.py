# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The database login: no built-in password; a password file, or a URL (password only in dev).

oaf-api#102. Each process logs in as its own role from the password file bootstrap wrote for it.
"""

import os
import subprocess
import sys
from ipaddress import ip_network
from pathlib import Path

import pytest
from psycopg.conninfo import conninfo_to_dict
from pydantic import ValidationError

from oaf_api.app import create_app
from oaf_api.settings import DatabaseSettingError, Settings, trusted_proxy_networks

_DB_ENV = (
    "OAF_ENV",
    "OAF_DATABASE_URL",
    "OAF_DATABASE_HOST",
    "OAF_DATABASE_PORT",
    "OAF_DATABASE_NAME",
    "OAF_DATABASE_USER",
    "OAF_DATABASE_PASSWORD_FILE",
)


@pytest.fixture(autouse=True)
def _no_database_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _DB_ENV:
        monkeypatch.delenv(name, raising=False)


def _password_file(tmp_path: Path, value: str = "s3cret-from-file") -> Path:
    path = tmp_path / "oaf_app.password"
    path.write_text(value)
    path.chmod(0o400)
    return path


def test_no_database_setting_is_refused_and_the_message_names_the_settings() -> None:
    with pytest.raises(DatabaseSettingError) as err:
        Settings().database_conninfo()
    assert "OAF_DATABASE_PASSWORD_FILE" in str(err.value)
    assert "OAF_DATABASE_URL" in str(err.value)


def test_create_app_fails_fast_without_a_database_setting() -> None:
    with pytest.raises(DatabaseSettingError, match="OAF_DATABASE_PASSWORD_FILE"):
        create_app(Settings())


def test_the_api_process_exits_non_zero_without_a_database_setting() -> None:
    """The real entry point: uvicorn's factory, so /readyz is never served."""
    env = {k: v for k, v in os.environ.items() if k not in _DB_ENV}
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "oaf_api.app:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert result.returncode != 0
    assert "OAF_DATABASE_PASSWORD_FILE" in result.stderr


def test_there_is_no_built_in_password() -> None:
    settings = Settings()
    assert settings.database_url is None
    assert settings.database_password_file is None
    assert "oaf:oaf" not in repr(settings)


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://oaf_app:typed-in@db.example:5432/oaf",
        "postgresql://db.example/oaf?user=oaf_app&password=typed-in",
        "host=db.example dbname=oaf user=oaf_app password=typed-in",
    ],
)
def test_a_url_with_a_password_is_refused_outside_dev(url: str) -> None:
    with pytest.raises(DatabaseSettingError, match="OAF_ENV=dev") as err:
        Settings(database_url=url).database_conninfo()
    assert "typed-in" not in str(err.value)


def test_a_url_with_a_password_is_accepted_in_dev() -> None:
    url = "postgresql://oaf_app:typed-in@db.example:5432/oaf"
    conninfo = Settings(env="dev", database_url=url).database_conninfo()
    assert "typed-in" in conninfo


def test_password_file_builds_the_login(tmp_path: Path) -> None:
    settings = Settings(
        database_host="db.example",
        database_port=6543,
        database_name="oafdb",
        database_password_file=_password_file(tmp_path),
    )
    conninfo = settings.database_conninfo()
    from psycopg.conninfo import conninfo_to_dict

    assert conninfo_to_dict(conninfo) == {
        "host": "db.example",
        "port": "6543",
        "dbname": "oafdb",
        "user": "oaf_app",
        "password": "s3cret-from-file",
    }
    # The password is never in the settings' repr.
    assert "s3cret-from-file" not in repr(settings)


def test_password_file_completes_a_url_without_a_password(tmp_path: Path) -> None:
    settings = Settings(
        database_url="postgresql://oaf_auth@db.example/oaf?sslmode=require",
        database_password_file=_password_file(tmp_path),
    )
    from psycopg.conninfo import conninfo_to_dict

    parts = conninfo_to_dict(settings.database_conninfo())
    assert parts["user"] == "oaf_auth"
    assert parts["sslmode"] == "require"
    assert parts["password"] == "s3cret-from-file"


def test_a_trailing_newline_in_the_file_is_not_part_of_the_password(tmp_path: Path) -> None:
    settings = Settings(database_password_file=_password_file(tmp_path, "pw-with-newline\n"))
    from psycopg.conninfo import conninfo_to_dict

    assert conninfo_to_dict(settings.database_conninfo())["password"] == "pw-with-newline"


@pytest.mark.parametrize("problem", ["missing", "empty", "directory"])
def test_an_unusable_password_file_is_refused_and_named(tmp_path: Path, problem: str) -> None:
    path = tmp_path / "oaf_app.password"
    if problem == "empty":
        path.write_text("")
    elif problem == "directory":
        path.mkdir()
    with pytest.raises(DatabaseSettingError) as err:
        Settings(database_password_file=path).database_conninfo()
    assert "OAF_DATABASE_PASSWORD_FILE" in str(err.value)
    assert str(path) in str(err.value)


def test_settings_read_the_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OAF_DATABASE_PASSWORD_FILE", str(_password_file(tmp_path)))
    monkeypatch.setenv("OAF_DATABASE_HOST", "pg.internal")
    from psycopg.conninfo import conninfo_to_dict

    parts = conninfo_to_dict(Settings().database_conninfo())
    assert parts["host"] == "pg.internal" and parts["user"] == "oaf_app"


def test_a_url_must_name_its_user() -> None:
    with pytest.raises(DatabaseSettingError, match="names no user"):
        Settings(database_url="postgresql://db.example/oaf").database_conninfo()


def test_a_password_file_that_is_not_text_is_refused_and_named(tmp_path: Path) -> None:
    path = tmp_path / "oaf_app.password"
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(DatabaseSettingError, match="OAF_DATABASE_PASSWORD_FILE"):
        Settings(database_password_file=path).database_conninfo()


def test_the_app_keeps_the_login_out_of_its_repr(tmp_path: Path) -> None:
    app = create_app(Settings(database_url=None, database_password_file=_password_file(tmp_path)))
    assert "s3cret-from-file" not in repr(app.state.database_conninfo)
    assert "s3cret-from-file" in app.state.database_conninfo.get_secret_value()


def test_a_url_without_a_password_file_is_refused_outside_dev() -> None:
    with pytest.raises(DatabaseSettingError, match="OAF_ENV=dev"):
        Settings(database_url="postgresql://oaf_app@db.example/oaf").database_conninfo()


def test_a_url_without_a_password_file_is_accepted_in_dev() -> None:
    url = "postgresql://oaf_app@db.example/oaf"
    assert Settings(env="dev", database_url=url).database_conninfo() == url


def test_the_configured_role_is_the_url_user_or_the_setting(tmp_path: Path) -> None:
    assert Settings(env="dev", database_url="postgresql://oaf_auth@h/oaf").database_role() == (
        "oaf_auth"
    )
    assert Settings(database_password_file=_password_file(tmp_path)).database_role() == "oaf_app"


def test_an_unreachable_database_at_startup_does_not_stop_the_process() -> None:
    """Only a wrong role stops startup; an unreachable database is what /readyz reports."""
    from fastapi.testclient import TestClient

    app = create_app(Settings(env="dev", database_url="postgresql://oaf_app@127.0.0.1:1/none"))
    with TestClient(app) as client:  # runs the startup check
        assert client.get("/readyz").status_code == 503


def test_the_notify_login_reads_its_file_and_keeps_the_process_s_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-api#281: ``OAF_NOTIFY_PASSWORD_FILE`` gives the vault ``oaf_notify``'s login, on this
    process's own host, port and database; unset, there is no login (and the vault says so)."""
    notify = tmp_path / "oaf_notify.password"
    notify.write_text("notify-pw\n")
    monkeypatch.setenv("OAF_NOTIFY_PASSWORD_FILE", str(notify))
    settings = Settings(database_host="db.internal", database_port=6543, database_name="oafx")
    parts = conninfo_to_dict(settings.notify_conninfo() or "")
    assert parts == {
        "host": "db.internal",
        "port": "6543",
        "dbname": "oafx",
        "user": "oaf_notify",
        "password": "notify-pw",
    }
    monkeypatch.delenv("OAF_NOTIFY_PASSWORD_FILE")
    assert Settings().notify_conninfo() is None


def test_an_unreadable_notify_password_file_is_refused_and_named(tmp_path: Path) -> None:
    settings = Settings(notify_password_file=tmp_path / "absent.password")
    with pytest.raises(DatabaseSettingError, match="OAF_NOTIFY_PASSWORD_FILE"):
        settings.notify_conninfo()


def test_trusted_proxies_is_unset_by_default() -> None:
    """The opt-in trusted-proxy setting: empty unless an operator names a network, and empty is
    what keeps ``X-Forwarded-For`` unread on an install reached directly."""
    assert Settings().trusted_proxies == ""
    assert trusted_proxy_networks(Settings()) == ()


def test_trusted_proxies_reads_a_comma_string_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A comma-separated string, not ``list[str]``: pydantic-settings reads a list from the
    environment as JSON, so the plain CIDR an operator writes would refuse the start."""
    monkeypatch.setenv("OAF_TRUSTED_PROXIES", "10.0.0.0/8, fd00::/8 ,172.18.0.7")
    assert trusted_proxy_networks(Settings()) == (
        ip_network("10.0.0.0/8"),
        ip_network("fd00::/8"),
        ip_network("172.18.0.7/32"),
    )


def test_a_trusted_proxy_entry_whose_host_bits_are_set_is_accepted() -> None:
    assert trusted_proxy_networks(Settings(trusted_proxies="10.1.2.3/8")) == (
        ip_network("10.0.0.0/8"),
    )


def test_an_unparseable_trusted_proxy_entry_is_refused_and_named() -> None:
    """Refused at startup rather than dropped: a typo'd CIDR that parses to nothing would leave
    the operator believing the feature is on."""
    with pytest.raises(ValidationError, match="10.0.0/8"):
        Settings(trusted_proxies="10.0.0.0/8,10.0.0/8")
    with pytest.raises(ValidationError, match="not an IP network"):
        Settings(trusted_proxies="the-proxy.internal")
