# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An upgrade to a release that adds a service-token caller (oaf-api#439), against a real database.

The sequence is the one an operator runs: an install finished on the previous release, then
``oaf-admin upgrade`` to a release that mounts one more token volume (``triggers``). What is real:
first boot as ``oaf_firstboot`` writing the token files, the definers, ``upgrade`` as ``oaf_maint``
with its ``maintenance_records`` row, and the admission check the internal listener runs
(``oaf.verify_service_token`` as ``oaf_app``). What stands in: ``docker compose`` (a recorder), the
backup (an empty set; the backup is not what this is about), and the token volumes (a temporary
directory, read through ``token_hashes`` exactly as the ``docker compose run`` inside the first-boot
service reads them, with the mount requirement lifted as in ``test_commands.py``).
"""

from __future__ import annotations

import io
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from pydantic import SecretStr

from oaf_api.db.guard.manifest import FIRSTBOOT, MAINT
from oaf_api.m01_identity.service_identity import service_token_hash
from oaf_api.m17_setup.commands import first_boot as fb
from oaf_api.m17_setup.commands.backup import BackupResult
from oaf_api.m17_setup.commands.maintenance import MaintenanceError
from oaf_api.m17_setup.commands.upgrade_run import upgrade
from oaf_api.settings import Settings
from tests.dbsupport import Install, admin, url_for

DIGEST = "sha256:" + "c" * 64
TO = "next-with-triggers"


def _maint_password(install: Install) -> str:
    install.ensure()
    return [line for line in install.operator_output.splitlines() if line.strip()][-1].strip()


@pytest.fixture(autouse=True)
def _no_inherited_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (fb.UI_ORIGIN_ENV, "OAF_BOOTSTRAP_ADMIN_URL"):
        monkeypatch.delenv(name, raising=False)


async def _boot(install: Install, db: str, root: Path) -> fb.FirstBootReport:
    settings = Settings(
        env="dev", database_url=SecretStr(install.url(FIRSTBOOT, db)), database_name=db
    )
    return await fb.first_boot(settings, tokens_root=root, require_mounts=False, out=io.StringIO())


class Release:
    """``docker compose`` for the new release: recorded, and its token volumes read as the
    ``oaf-admin token-hashes`` run inside the first-boot service reads them."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.calls: list[str] = []

    async def stop(self, files: Sequence[Path]) -> list[str]:
        self.calls.append("stop")
        return ["api"]

    async def start(self, files: Sequence[Path]) -> None:
        self.calls.append("start")

    async def wait_ready(self, files: Sequence[Path]) -> None:
        self.calls.append("ready")

    async def database_services(self, files: Sequence[Path]) -> list[str]:
        return ["postgres"]

    async def images(self, files: Sequence[Path]) -> dict[str, str]:
        return {"api": f"ghcr.io/x/oaf-api@sha256:{'e' * 64}", "postgres": "postgres:16"}

    async def image_id(self, ref: str) -> str | None:
        return DIGEST if "oaf-api@" in ref else None

    async def expected_tokens(self, files: Sequence[Path]) -> set[str]:
        return {p.name for p in self.root.iterdir() if p.is_dir()}

    async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]:
        self.calls.append("token_hashes")
        answer = fb.token_hashes(self.root, require_mounts=False)
        assert answer["missing"] == []
        return dict(answer["hashes"])


async def _take(out: Path) -> BackupResult:
    out.mkdir(parents=True)
    now = datetime.now(UTC)
    return BackupResult(
        out=out, record_id=uuid.uuid4(), sealed_key_count=0, started_at=now, finished_at=now
    )


def _passing_check(db: str) -> None:
    finished = datetime.now(UTC) - timedelta(minutes=5)
    with admin(db) as c:
        c.execute(
            "INSERT INTO m17_setup.maintenance_records"
            " (id, kind, to_version, started_at, finished_at, result, report)"
            " VALUES (%s, 'upgrade_check', %s, %s, %s, 'ok', %s::jsonb)",
            (uuid.uuid4(), TO, finished - timedelta(minutes=5), finished,
             '{"image": {"id": "' + DIGEST + '"}}'),
        )  # fmt: skip


async def _upgrade(install: Install, db: str, tmp_path: Path, release: Release, n: int) -> None:
    current, nxt = tmp_path / "current.yaml", tmp_path / "next.yaml"
    for f in (current, nxt):
        f.write_text("# compose\n")
    await upgrade(
        to_version=TO,
        out=tmp_path / f"upgrade-{n}",
        conninfo=url_for(MAINT, _maint_password(install), db),
        compose_files=[current],
        to_compose_files=[nxt],
        services=release,
        take_backup=_take,
        from_version="previous",
    )


def _identities(su: psycopg.Connection) -> list[tuple[Any, ...]]:
    """Every row, with the columns a rotation or a re-registration would move."""
    return su.execute(
        "SELECT service, token_hash, created_at, expires_at FROM oaf.service_identities"
        " ORDER BY service, created_at"
    ).fetchall()


def _admitted(install: Install, db: str, token: str) -> str | None:
    """What the internal listener's admission check (A10, as ``oaf_app``) resolves a token to."""
    with psycopg.connect(install.url("oaf_app", db), autocommit=True) as conn:
        row = conn.execute("SELECT oaf.verify_service_token(%s)", (token,)).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def _upgrade_reports(db: str) -> list[dict[str, Any]]:
    with admin(db) as c:
        rows = c.execute(
            "SELECT result, report FROM m17_setup.maintenance_records WHERE kind = 'upgrade'"
            " ORDER BY started_at"
        ).fetchall()
    return [{"result": r[0], **r[1]} for r in rows]


async def test_an_upgrade_registers_the_token_the_new_release_adds_and_nothing_else(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    root = tmp_path / "tokens"
    for service in ("api", "auth"):
        (root / service).mkdir(parents=True)
    # The previous release: first boot registered its tokens while setup was open, then setup
    # finished.
    assert (await _boot(install, fresh_db, root)).tokens_registered == ("api", "auth")
    superuser.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    superuser.commit()
    before = _identities(superuser)
    assert [row[0] for row in before] == ["api", "auth"]

    # The new release mounts one more token volume. Its first boot writes the token, registers
    # nothing (setup is finished), and does NOT fail: the install starts.
    (root / "triggers").mkdir()
    booted = await _boot(install, fresh_db, root)
    assert booted.tokens_pending_upgrade == ("triggers",)
    assert booted.tokens_written == ("triggers",)
    assert booted.tokens_already_registered == ("api", "auth")
    token = (root / "triggers" / fb.TOKEN_FILE).read_text()
    assert _identities(superuser) == before
    # The control for the admission below: before the upgrade the new token is refused.
    assert _admitted(install, fresh_db, token) is None

    _passing_check(fresh_db)
    release = Release(root)
    await _upgrade(install, fresh_db, tmp_path, release, 1)
    assert release.calls == ["stop", "start", "token_hashes", "ready"]

    after = _identities(superuser)
    # The existing identities are untouched: same hashes, same stamps, no overlap started.
    assert [row for row in after if row[0] != "triggers"] == before
    [triggers] = [row for row in after if row[0] == "triggers"]
    assert triggers[1] == service_token_hash(SecretStr(token)) and triggers[3] is None
    # A call with the new token is admitted, as triggers.
    assert _admitted(install, fresh_db, token) == "triggers"
    [report] = _upgrade_reports(fresh_db)
    assert report["result"] == "ok"
    assert report["service_tokens"] == {
        "registered": ["triggers"], "already_registered": ["api", "auth"], "kept": [],
    }  # fmt: skip
    assert report["steps"] == [
        "stopped", "backed_up", "started_target", "tokens_registered", "target_ready",
    ]  # fmt: skip

    # Running it again is a no-op for the identities.
    _passing_check(fresh_db)
    await _upgrade(install, fresh_db, tmp_path, release, 2)
    assert _identities(superuser) == after
    second = _upgrade_reports(fresh_db)[-1]
    assert second["service_tokens"] == {
        "registered": [], "already_registered": ["api", "auth", "triggers"], "kept": [],
    }  # fmt: skip
    # And the next first boot finds every service settled.
    assert (await _boot(install, fresh_db, root)).tokens_already_registered == (
        "api", "auth", "triggers",
    )  # fmt: skip


async def test_an_upgrade_never_replaces_an_identity_a_service_already_holds(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """A token file whose service holds ANOTHER hash is left alone, and the upgrade fails naming
    it. M1's writer would have rotated it, which is exactly what this step must never do."""
    root = tmp_path / "tokens"
    (root / "api").mkdir(parents=True)
    await _boot(install, fresh_db, root)
    superuser.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    superuser.commit()
    before = _identities(superuser)
    # Another token in the file than the one registered (first boot would have refused to start;
    # this is the upgrade's own guard, reached directly).
    path = root / "api" / fb.TOKEN_FILE
    path.chmod(0o600)
    path.write_text("B" * 43)

    _passing_check(fresh_db)
    with pytest.raises(MaintenanceError, match=r"never replaced.*\['api'\]"):
        await _upgrade(install, fresh_db, tmp_path, Release(root), 1)
    assert _identities(superuser) == before
    [report] = _upgrade_reports(fresh_db)
    assert report["result"] == "failed"
    assert report["service_tokens"]["kept"] == ["api"]
