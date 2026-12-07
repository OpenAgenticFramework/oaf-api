# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A restored install starts with its own service tokens registered (oaf-api#593), real database.

The defect: a backup set carries the old install's ``oaf.service_identities`` (hashes of token files
on the old host) and no token file. On the new install first boot writes fresh tokens and, setup
being finished, may register none, so every service refused to start. The ruling: ``restore``
forgets the restored identities, first boot answers ``pending_upgrade``, and ``upgrade``'s own
``oaf_maint`` step registers the new install's tokens.

What is real here: the restored state (an install whose first boot registered its tokens while setup
was open, then finished), ``restore``'s forget step and its registration step as ``oaf_maint``,
first boot as ``oaf_firstboot``, and the admission check the internal listener runs
(``oaf.verify_service_token`` as ``oaf_app``). What stands in: ``docker compose`` (first boot is
called in-process on a temporary token directory, as the ``compose run`` of the first-boot service
would run it).
"""

from __future__ import annotations

import io
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import psycopg
import pytest
from pydantic import SecretStr

from oaf_api.db.guard.manifest import FIRSTBOOT, MAINT
from oaf_api.m17_setup.commands import first_boot as fb
from oaf_api.m17_setup.commands.restore import (
    RestoreError,
    _forget_service_identities,
    _register_this_installs_tokens,
)
from oaf_api.settings import Settings
from tests.dbsupport import Install, url_for

SERVICES = ("api", "auth", "orchestrator")


@pytest.fixture(autouse=True)
def _no_inherited_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (fb.UI_ORIGIN_ENV, "OAF_BOOTSTRAP_ADMIN_URL"):
        monkeypatch.delenv(name, raising=False)


def _maint(install: Install, db: str) -> str:
    install.ensure()
    password = [line for line in install.operator_output.splitlines() if line.strip()][-1].strip()
    return url_for(MAINT, password, db)


async def _boot(install: Install, db: str, root: Path) -> fb.FirstBootReport:
    settings = Settings(
        env="dev", database_url=SecretStr(install.url(FIRSTBOOT, db)), database_name=db
    )
    return await fb.first_boot(settings, tokens_root=root, require_mounts=False, out=io.StringIO())


class NewInstall:
    """The new install's compose project: first boot over its own token volumes."""

    def __init__(self, install: Install, db: str, root: Path) -> None:
        self.install, self.db, self.root = install, db, root
        self.calls: list[str] = []
        self.booted: fb.FirstBootReport | None = None

    async def run_first_boot(self, files: Sequence[Path]) -> None:
        self.calls.append("first_boot")
        self.booted = await _boot(self.install, self.db, self.root)

    async def expected_tokens(self, files: Sequence[Path]) -> set[str]:
        return {p.name for p in self.root.iterdir() if p.is_dir()}

    async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]:
        self.calls.append("token_hashes")
        answer = fb.token_hashes(self.root, require_mounts=False)
        return dict(answer["hashes"])


async def _restored_state(install: Install, db: str, su: psycopg.Connection, tmp: Path) -> Path:
    """The old install's identities in a finished install, as the dump brings them back."""
    old = tmp / "old-host-tokens"
    for service in SERVICES:
        (old / service).mkdir(parents=True)
    assert (await _boot(install, db, old)).tokens_registered == SERVICES
    su.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    su.commit()
    return old


def _new_host(tmp: Path) -> Path:
    root = tmp / "new-host-tokens"
    for service in SERVICES:
        (root / service).mkdir(parents=True)
    return root


def _identities(su: psycopg.Connection) -> list[tuple[Any, ...]]:
    return su.execute(
        "SELECT service, token_hash FROM oaf.service_identities ORDER BY service"
    ).fetchall()


def _admitted(install: Install, db: str, token: str) -> str | None:
    with psycopg.connect(install.url("oaf_app", db), autocommit=True) as conn:
        row = conn.execute("SELECT oaf.verify_service_token(%s)", (token,)).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def _token(root: Path, service: str) -> str:
    return (root / service / fb.TOKEN_FILE).read_text()


async def test_without_the_forget_step_the_new_install_cannot_start(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """The defect, reproduced: the restored identities make first boot refuse every new token."""
    await _restored_state(install, fresh_db, superuser, tmp_path)
    with pytest.raises(fb.FirstBootError, match="does not match the identity"):
        await _boot(install, fresh_db, _new_host(tmp_path))


async def test_a_restore_forgets_the_old_identities_and_registers_the_new_installs_tokens(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    old = await _restored_state(install, fresh_db, superuser, tmp_path)
    assert [row[0] for row in _identities(superuser)] == list(SERVICES)
    old_token = _token(old, "api")
    assert _admitted(install, fresh_db, old_token) == "api"
    maint = _maint(install, fresh_db)

    # The forget step, as oaf_maint: every restored row gone, nothing inserted.
    assert _forget_service_identities(maint) == len(SERVICES)
    assert _identities(superuser) == []
    assert _admitted(install, fresh_db, old_token) is None

    # First boot on the new install: it writes the tokens, answers pending_upgrade for each and
    # registers none -- oaf_firstboot gains nothing after setup.
    root = _new_host(tmp_path)
    booted = await _boot(install, fresh_db, root)
    assert booted.tokens_pending_upgrade == SERVICES
    assert booted.tokens_registered == ()
    assert _identities(superuser) == []
    assert all(_admitted(install, fresh_db, _token(root, s)) is None for s in SERVICES)

    # The registration step, through the compose project: first boot again (a no-op on the
    # files), then upgrade's oaf_maint step registers each.
    new = NewInstall(install, fresh_db, root)
    registered = await _register_this_installs_tokens(maint, new, [Path("compose.yaml")])
    assert registered == SERVICES
    assert new.calls == ["first_boot", "token_hashes"]
    for service in SERVICES:
        assert _admitted(install, fresh_db, _token(root, service)) == service
    assert _admitted(install, fresh_db, old_token) is None
    # The next ordinary start finds every service settled.
    assert (await _boot(install, fresh_db, root)).tokens_already_registered == SERVICES


async def test_the_registration_step_never_replaces_an_identity_a_service_holds(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """Run on a finished install whose identities were NOT forgotten, the step registers nothing
    and refuses: it cannot be used to re-register a token outside the restore."""
    await _restored_state(install, fresh_db, superuser, tmp_path)
    before = _identities(superuser)
    root = _new_host(tmp_path)
    for service in SERVICES:
        path = root / service / fb.TOKEN_FILE
        path.write_text("C" * 43)
    new = NewInstall(install, fresh_db, root)
    new.run_first_boot = _no_boot  # type: ignore[method-assign]
    with pytest.raises(RestoreError, match=r"already held another identity"):
        await _register_this_installs_tokens(_maint(install, fresh_db), new, [Path("c.yaml")])
    assert _identities(superuser) == before


async def _no_boot(files: Sequence[Path]) -> None:
    return None


async def test_a_token_first_boot_did_not_write_refuses_the_registration(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    await _restored_state(install, fresh_db, superuser, tmp_path)
    maint = _maint(install, fresh_db)
    _forget_service_identities(maint)
    root = _new_host(tmp_path)

    class Short(NewInstall):
        async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]:
            hashes = await super().token_hashes(files)
            hashes.pop("auth")
            return hashes

    with pytest.raises(RestoreError, match=r"\['auth'\]"):
        await _register_this_installs_tokens(maint, Short(install, fresh_db, root), [Path("c")])
    assert _identities(superuser) == []
