# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The API logs in as its own role with the password file bootstrap wrote (oaf-api#102)."""

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import make_conninfo
from sqlalchemy.engine import make_url

from oaf_api.app import create_app
from oaf_api.settings import DatabaseSettingError, Settings

from .conftest import ADMIN_URL, Install


def test_api_connects_as_oaf_app_from_its_password_file(install: Install, fresh_db: str) -> None:
    admin = make_url(ADMIN_URL)
    settings = Settings(
        env="production",
        database_url=None,  # the test session sets one; this login is the file alone
        database_host=admin.host or "localhost",
        database_port=admin.port or 5432,
        database_name=fresh_db,
        database_password_file=install.secrets_dir / "oaf_app.password",
    )
    app = create_app(settings)
    with psycopg.connect(app.state.database_conninfo.get_secret_value()) as conn:
        assert conn.execute("SELECT current_user").fetchone() == ("oaf_app",)
    with TestClient(app) as client:  # the startup check passes: the session acts as oaf_app
        assert client.get("/readyz").status_code == 200


def test_startup_refuses_a_session_acting_as_another_role(install: Install, fresh_db: str) -> None:
    """A login whose connection options switch it to another role never starts serving."""
    install.ensure()
    # A superuser login whose options switch the session to oaf_app.
    url = make_conninfo(ADMIN_URL, dbname=fresh_db, options="-c role=oaf_app")
    app = create_app(Settings(env="dev", database_url=url))
    with pytest.raises(DatabaseSettingError, match="not the configured role 'postgres'"):
        with TestClient(app):
            pass


def test_readyz_refuses_a_session_acting_as_another_role(
    install: Install, fresh_db: str, caplog: pytest.LogCaptureFixture
) -> None:
    """The startup check can be skipped by an unreachable database; every probe checks again."""
    install.ensure()
    # A superuser login whose options switch the session to oaf_app.
    url = make_conninfo(ADMIN_URL, dbname=fresh_db, options="-c role=oaf_app")
    app = create_app(Settings(env="dev", database_url=url))
    r = TestClient(app).get("/readyz")  # no lifespan: as if startup found no database
    assert r.status_code == 503
    assert r.json()["error"]["code"] == "platform.database_unreachable"
    # It connected and refused the role; not a connection failure.
    assert "acts as 'oaf_app', not the configured role 'postgres'" in caplog.text
