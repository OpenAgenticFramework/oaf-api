# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The API and internal processes refuse to start without the admission cache's login (oaf-api#460).

The admission cache polls M1's and M2's outboxes as ``oaf_admission``, the only login besides the
event worker that may read them. A process without it would build a cache nothing invalidates,
which keeps admitting a revoked or suspended credential for its whole expiry -- past the revocation
freshness bound -- while it looks entirely healthy. So both factories fail closed, naming the
setting, and the control is that the same call with the setting starts.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from oaf_api.app import create_app, create_internal_app
from oaf_api.m12_outside_doors.openapi_document import export_openapi, public_surfaces
from oaf_api.settings import DatabaseSettingError, Settings

FACTORIES: dict[str, Callable[..., Any]] = {
    "api": create_app,
    "internal": create_internal_app,
}


@pytest.mark.parametrize("process", sorted(FACTORIES))
def test_a_process_without_the_admission_login_refuses_to_start(
    monkeypatch: pytest.MonkeyPatch, process: str
) -> None:
    monkeypatch.delenv("OAF_ADMISSION_PASSWORD_FILE", raising=False)
    settings = Settings()
    assert settings.admission_password_file is None
    with pytest.raises(DatabaseSettingError) as refused:
        FACTORIES[process](settings)
    assert "OAF_ADMISSION_PASSWORD_FILE" in str(refused.value)
    assert "oaf_admission" in str(refused.value)


@pytest.mark.parametrize("process", sorted(FACTORIES))
def test_the_same_process_with_the_admission_login_starts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, process: str
) -> None:
    """The control: only the missing setting was refused. Nothing connects to build the app."""
    password_file = tmp_path / "oaf_admission.password"
    password_file.write_text("not-a-real-password")
    monkeypatch.setenv("OAF_ADMISSION_PASSWORD_FILE", str(password_file))
    app = FACTORIES[process](Settings())
    assert app is not None


def test_an_unreadable_admission_password_file_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A path that names no file is a setting nobody can use, refused as such, not as no setting."""
    monkeypatch.setenv("OAF_ADMISSION_PASSWORD_FILE", str(tmp_path / "missing.password"))
    with pytest.raises(DatabaseSettingError) as refused:
        create_app(Settings())
    assert "OAF_ADMISSION_PASSWORD_FILE" in str(refused.value)


def test_the_public_document_exports_without_the_admission_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The document's export builds the API app with no database and no admission login (the
    ``openapi`` job, ``scripts/export_openapi.py --check``): it is built ``document_only``, so the
    refusal above does not reach it, while a serving build of the same settings is refused."""
    monkeypatch.delenv("OAF_ADMISSION_PASSWORD_FILE", raising=False)
    document = export_openapi(*public_surfaces(), version="v1")
    assert document["paths"], "the export produced no operations"
    assert "/v1/openapi.json" in document["paths"]
    with pytest.raises(DatabaseSettingError) as refused:
        create_app(Settings())
    assert "OAF_ADMISSION_PASSWORD_FILE" in str(refused.value)


async def test_an_app_built_for_the_document_refuses_to_serve(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``document_only`` is not a way to serve without the admission login: its lifespan, which a
    server runs before it serves anything, refuses."""
    monkeypatch.delenv("OAF_ADMISSION_PASSWORD_FILE", raising=False)
    app = create_app(Settings(), document_only=True)
    with pytest.raises(RuntimeError, match="public document only"):
        async with app.router.lifespan_context(app):
            pass
