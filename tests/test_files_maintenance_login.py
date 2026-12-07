# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-files-maintenance`` logs in as its own login and refuses any other (oaf-api#402)."""

import asyncio
from pathlib import Path

import pytest

from oaf_api.db.guard.manifest import FILES_MAINTENANCE
from oaf_api.m18_files import maintenance
from oaf_api.settings import Settings


def test_the_service_names_its_own_login_not_the_operators() -> None:
    assert maintenance.MAINT_ROLE == FILES_MAINTENANCE == "oaf_files_maintenance"


@pytest.mark.parametrize("user", ["oaf_maint", "oaf_app", "oaf_worker"])
def test_any_other_login_is_refused_before_connecting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, user: str
) -> None:
    secret = tmp_path / "pw"
    secret.write_text("not-a-real-password")
    monkeypatch.setenv("OAF_DATABASE_USER", user)
    monkeypatch.setenv("OAF_DATABASE_PASSWORD_FILE", str(secret))
    monkeypatch.setenv("OAF_DATABASE_HOST", "127.0.0.1")
    monkeypatch.setenv("OAF_FILES_DIR", str(tmp_path))
    with pytest.raises(SystemExit, match=FILES_MAINTENANCE) as refused:
        asyncio.run(maintenance.run_once(Settings()))
    assert "not-a-real-password" not in str(refused.value)
