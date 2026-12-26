# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The vault login an operator's command opens on the host, and what it prints when the database
refuses it (oaf-api#144)."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from psycopg.conninfo import conninfo_to_dict

from oaf_api.m17_setup.commands import maintenance_cli, oaf_admin
from oaf_api.settings import Settings

SERVICE_PASSWORD = "planted-service-password"
MAINT_PASSWORD = "planted-maint-password"


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The hosted maintenance session: every variable it sets, and no ``OAF_DATABASE_HOST``."""
    for name in ("URL", "HOST", "PORT", "NAME"):
        monkeypatch.delenv(f"OAF_DATABASE_{name}", raising=False)
    password = tmp_path / "vault-service.password"
    password.write_text(SERVICE_PASSWORD + "\n")
    for name in ("keys", "files"):
        (tmp_path / name).mkdir(mode=0o700)
    monkeypatch.setenv("OAF_VAULT_SERVICE_PASSWORD_FILE", str(password))
    monkeypatch.setenv("OAF_MASTER_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("OAF_FILES_DIR", str(tmp_path / "files"))


@pytest.fixture
def closed_port() -> Iterator[int]:
    """A port that refuses connections: bound here, so nobody else has it, and never listening."""
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        yield held.getsockname()[1]


@pytest.mark.usefixtures("session")
def test_the_vault_login_goes_to_the_operators_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """The key states are read where the dump is taken, not at the settings' default host."""
    opened: list[dict[str, Any]] = []
    real = oaf_admin.login_engine

    def recording(conninfo: str) -> Any:
        opened.append(conninfo_to_dict(conninfo))
        return real(conninfo)

    monkeypatch.setattr(oaf_admin, "login_engine", recording)
    maint = f"postgresql://oaf_maint:{MAINT_PASSWORD}@127.0.0.1:55432/oaf_live?sslmode=disable"
    oaf_admin._operator_vault(Settings(), maint)
    operator, service = opened
    assert service == {**operator, "user": "oaf_vault_service", "password": SERVICE_PASSWORD}
    assert (service["host"], service["port"], service["dbname"]) == (
        "127.0.0.1",
        "55432",
        "oaf_live",
    )


@pytest.mark.usefixtures("session")
def test_the_drills_vault_login_goes_there_too(monkeypatch: pytest.MonkeyPatch) -> None:
    class Stop(Exception):
        pass

    given: list[dict[str, Any]] = []

    def opener(conninfo: str, **_kw: Any) -> Any:
        given.append(conninfo_to_dict(conninfo))
        raise Stop

    monkeypatch.setattr(maintenance_cli, "m3_keys_opener", opener)
    monkeypatch.setenv(
        oaf_admin.MAINT_URL_ENV, f"postgresql://oaf_maint:{MAINT_PASSWORD}@127.0.0.1:55432/oaf"
    )
    monkeypatch.setenv(oaf_admin.PASSPHRASE_ENV, "x")
    with pytest.raises(Stop):
        oaf_admin.main(["restore-drill", "--out", "unused", "--no-prompt"])
    assert (given[0]["host"], given[0]["port"], given[0]["user"]) == (
        "127.0.0.1",
        "55432",
        "oaf_vault_service",
    )


@pytest.mark.usefixtures("session")
def test_a_database_failure_is_printed_by_class_and_sqlstate_only(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    closed_port: int,
) -> None:
    """A real driver error from the vault's key read, through the command's own handler."""

    async def only_the_key_read(*, vault: Any, **_kw: Any) -> Any:
        await vault.sealed_backups_for_backup_command()

    monkeypatch.setattr(oaf_admin, "backup", only_the_key_read)
    monkeypatch.setenv(
        oaf_admin.MAINT_URL_ENV,
        f"postgresql://oaf_maint:{MAINT_PASSWORD}@127.0.0.1:{closed_port}/oaf",
    )
    assert oaf_admin.main(["backup", "--out", str(tmp_path / "out"), "--no-prompt"]) == 1
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].startswith("oaf-admin backup: platform.internal: ")
    # The whole of the second line: no message, host, URL or password beside the two facts.
    assert lines[1:] == ["oaf-admin backup: database error OperationalError, SQLSTATE none"]
