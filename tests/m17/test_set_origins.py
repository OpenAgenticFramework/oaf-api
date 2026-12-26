# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin set-origins``: move an install to a new address (OpenAgenticFramework#108).

A backup is a whole-database dump, so a restored install answers for the address its backup was
taken at, and the environment does not change that: which origins an install trusts is decided once
and never by a restart. This command is how the operator decides it again. The restored state is
planted here, as the rows the dump brings back: the old origins recorded and setup finished.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence

import httpx
import pytest

from oaf_api.app import _deployment
from oaf_api.db.guard.manifest import APP, MAINT
from oaf_api.m17_setup.commands import oaf_admin
from oaf_api.m17_setup.origins import MAX_UI_ORIGINS
from oaf_api.m17_setup.service import PostgresSetup
from oaf_api.settings import Settings
from tests.dbsupport import url_for
from tests.m17.harness import World

OLD_API, OLD_UI = "http://localhost:8000", "http://localhost:8080"
NEW_API, NEW_UI = "http://127.0.0.1:9000", "http://127.0.0.1:9090"


@pytest.fixture
async def restored(world: World, monkeypatch: pytest.MonkeyPatch) -> World:
    """What a restore leaves, with the operator's credential in the environment of the command."""
    await world.setup.write_origins(OLD_API, [OLD_UI], ctx=world.operator())
    world.su.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    world.su.execute("DELETE FROM m13_observability.installation_audit")
    world.su.commit()
    _as_maint(world, monkeypatch)
    return world


def _as_maint(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    world.install.ensure()
    password = [li for li in world.install.operator_output.splitlines() if li.strip()][-1].strip()
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url_for(MAINT, password, world.database))


def _start_with(world: World, api: str, uis: Sequence[str]) -> None:
    """The api process started with these origins in its environment."""
    settings = Settings(env="dev", api_public_origin=api, allowed_origins=list(uis))
    world.setup = PostgresSetup(world.engine, _deployment(settings))


async def _served(world: World) -> tuple[str, list[str]]:
    """What ``GET /v1/setup`` answers, held against what CORS and the cookies are decided from."""
    transport = httpx.ASGITransport(app=world.app())
    async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
        body = (await client.get("/v1/setup")).json()["origins"]
    effective = await world.setup.get_public_origins()
    served = (body["api_public_origin"], body["ui_origins"])
    assert served == (effective.api_public_origin, effective.ui_origins)
    return served


def _audit(world: World) -> list[tuple[object, ...]]:
    return world.su.execute(
        "SELECT action, source, actor_kind, actor_id, before, after "
        "FROM m13_observability.installation_audit"
    ).fetchall()


async def _command(*argv: str) -> int:
    """The entry point as the operator runs it; off this thread, as it starts its own loop."""
    return await asyncio.to_thread(oaf_admin.main, ["set-origins", "--no-prompt", *argv])


async def test_a_restored_install_answers_for_the_new_address_once_the_operator_says_so(
    restored: World, capsys: pytest.CaptureFixture[str]
) -> None:
    """The ticket's experiment: the new address in the environment is not enough, the command is."""
    _start_with(restored, NEW_API, [NEW_UI])
    assert await _served(restored) == (OLD_API, [OLD_UI])

    assert await _command("--api", NEW_API, "--ui", NEW_UI) == 0
    assert await _served(restored) == (NEW_API, [NEW_UI])

    # And a later start with the old address still in its environment changes nothing.
    _start_with(restored, OLD_API, [OLD_UI])
    assert await _served(restored) == (NEW_API, [NEW_UI])

    # Links in files and messages read the environment, so the output says what to put there.
    out = capsys.readouterr().out
    assert f"OAF_API_PUBLIC_ORIGIN={NEW_API}" in out
    assert f'OAF_ALLOWED_ORIGINS=["{NEW_UI}"]' in out


async def test_the_change_is_in_the_installation_audit_with_both_addresses(
    restored: World,
) -> None:
    assert await _command("--api", NEW_API, "--ui", NEW_UI, "--ui", OLD_UI) == 0
    assert _audit(restored) == [
        (
            "setup.origins_recorded",
            "system",
            "system",
            "oaf-admin",
            {"api_public_origin": OLD_API, "ui_origins": [OLD_UI]},
            {"api_public_origin": NEW_API, "ui_origins": [NEW_UI, OLD_UI]},
        )
    ]


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (["--api", NEW_API, "--ui", f"{NEW_UI}/"], "setup.origin_invalid"),
        (["--api", NEW_API, "--ui", "*"], "setup.origin_invalid"),
        (["--api", "api.example.com", "--ui", NEW_UI], "setup.origin_invalid"),
        (["--api", NEW_API, *["--ui", NEW_UI] * (MAX_UI_ORIGINS + 1)], "request.validation"),
    ],
    ids=["trailing-slash", "wildcard", "no-scheme", "too-many"],
)
async def test_what_setup_refuses_is_refused_here_and_nothing_changes(
    restored: World, argv: list[str], code: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await _command(*argv) == 2
    assert capsys.readouterr().err.startswith(f"{code}: ")
    assert restored.recorded_origins() == (OLD_API, [OLD_UI])
    assert _audit(restored) == []


async def test_before_setup_has_recorded_an_address_there_is_nothing_to_move(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Until then the environment answers, and a row written here would end that early."""
    _as_maint(world, monkeypatch)
    assert await _command("--api", NEW_API, "--ui", NEW_UI) == 1
    assert "has not recorded" in capsys.readouterr().err
    assert world.recorded_origins() == (None, None)


async def test_a_service_login_cannot_run_it(
    restored: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, restored.install.url(APP, restored.database))
    assert await _command("--api", NEW_API, "--ui", NEW_UI) == 1
    assert "must log in as oaf_maint" in capsys.readouterr().err
    assert restored.recorded_origins() == (OLD_API, [OLD_UI])
