# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin first-boot`` and ``setup-link`` against a real database (oaf-api#133).

What is real: the logins of the install, the two definers behind the link and the registration,
and the files the command writes. What stands in: the token directories, which are a temporary
directory here rather than the install's mounts -- the compose volumes themselves are the
``-m install`` tests of ``tests/commands``, deselected until oaf-api#247 builds the job that can
run them.

**That substitution is the reason ``require_mounts`` exists**, and it is worth being explicit about
what it costs. The command refuses to write a token into a directory that is not a mount point,
because a token written into a container's own filesystem vanishes on restart while the reader --
which mounts a volume -- sees nothing, and that is an install which looks finished and is not. A
temporary directory is never a mount point, so every test here passes ``require_mounts=False`` and
**the production default is therefore exercised only by the install tests and by the one test below
that asserts the skip**. A parameter a test sets to make the code under test agree with it is worth
one of those, which is why the skip has its own test rather than a comment.

The end-to-end assertion that matters is the **printed link against the stored hash**: the command
prints a token and keeps only its sha256, so hashing what it printed and finding it in the row is
the only way to know the operator was given a link that works.
"""

import asyncio
import hashlib
import io
import os
import secrets
import stat
import sys
from pathlib import Path
from typing import TextIO

import psycopg
import pytest
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from oaf_api.db.bootstrap import BootstrapResult, roster
from oaf_api.db.guard.manifest import FIRSTBOOT, MAINT
from oaf_api.m17_setup.commands import first_boot as fb
from oaf_api.m17_setup.commands import oaf_admin
from oaf_api.settings import Settings
from tests.commands.conftest import EXPECTED_PASSWORD_FILES
from tests.dbsupport import ADMIN_URL, Install, url_for

UI = "https://ui.example.com"


def _settings(install: Install, db: str, role: str = FIRSTBOOT) -> Settings:
    """A process configured exactly as the install configures it, for ``role``."""
    return Settings(env="dev", database_url=SecretStr(install.url(role, db)), database_name=db)


def _maint_password(install: Install) -> str:
    install.ensure()
    return [line for line in install.operator_output.splitlines() if line.strip()][-1].strip()


def _row(su: psycopg.Connection) -> tuple[object, ...]:
    out = su.execute(
        "SELECT setup_token_hash, token_purpose, completed_at FROM m17_setup.setup_state "
        "WHERE id = 1"
    ).fetchone()
    assert out is not None
    return out


def _mount(root: Path, *services: str) -> Path:
    for service in services:
        (root / service).mkdir(parents=True)
    return root


async def _boot(
    install: Install,
    db: str,
    root: Path,
    *,
    role: str = FIRSTBOOT,
    out: TextIO | None = None,
) -> fb.FirstBootReport:
    """First boot with the mount requirement lifted -- see this module's docstring for the cost."""
    return await fb.first_boot(
        _settings(install, db, role=role),
        tokens_root=root,
        require_mounts=False,
        out=out if out is not None else io.StringIO(),
    )


def _printed_link_token(printed: str) -> str:
    """The token out of the one line the operator reads, which is the only place it exists.

    The message names the count and never the output: a failure here means the output held more
    than one link, and printing it would put a live setup link into the test log.
    """
    lines = [line for line in printed.splitlines() if line.startswith(fb.LINK_PREFIX)]
    assert len(lines) == 1, f"the output holds {len(lines)} setup links, expected 1"
    return lines[0].rsplit("#", 1)[1]


@pytest.fixture(autouse=True)
def _no_inherited_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """The command reads the install's environment, so a value left in this process's would make
    these tests describe the box rather than the command."""
    for name in (fb.UI_ORIGIN_ENV, oaf_admin.MAINT_URL_ENV, "OAF_BOOTSTRAP_ADMIN_URL"):
        monkeypatch.delenv(name, raising=False)


# --------------------------------------------------------------------------------- the tokens


async def test_a_token_is_written_for_every_mounted_directory(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """A release emits only the volumes its services need, so the mounted set is the instruction.
    Writing into a directory that is not there would end this command non-zero -- and ``api``
    waits on it, so nothing would start at all."""
    root = _mount(tmp_path / "tokens", "api", "auth")
    report = await _boot(install, fresh_db, root)
    assert report.tokens_written == ("api", "auth")
    assert report.tokens_registered == ("api", "auth")
    assert report.skipped_not_mounted == ()
    assert sorted(p.name for p in root.iterdir()) == ["api", "auth"]
    # Registered under the service the directory is named for, and nothing else was invented.
    assert sorted(superuser.execute("SELECT service FROM oaf.service_identities").fetchall()) == [
        ("api",),
        ("auth",),
    ]


async def test_a_directory_that_is_not_a_mount_is_skipped_and_reported(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """The production default, exercised: ``require_mounts`` left alone.

    ``is_dir()`` is not a mount, and the difference is the whole guard. A token written into the
    container's own filesystem is gone on the next restart, while the reader -- which mounts a
    volume by subpath -- sees nothing at all; the install then looks finished and every internal
    call answers 401. So the unmounted directory is skipped, named in the report, and said out
    loud, rather than written into and silently lost.
    """
    root = _mount(tmp_path / "tokens", "api")
    assert not os.path.ismount(root / "api")  # the premise of this test, stated
    out = io.StringIO()
    report = await fb.first_boot(_settings(install, fresh_db), tokens_root=root, out=out)
    assert report.skipped_not_mounted == ("api",)
    assert report.tokens_written == () and report.tokens_registered == ()
    assert not (root / "api" / fb.TOKEN_FILE).exists()
    assert "is not a mounted volume" in out.getvalue()
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]
    # And it is not a failure: the link is still minted, so an install whose release emits no
    # token volumes still finishes first boot.
    assert report.link == "minted"


async def test_each_token_is_the_file_the_reader_will_mount(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """One file per service, named as the readers mount it, 0400, and 256 bits of randomness --
    and the hash in the database is the hash **of that file's contents, byte for byte**."""
    root = _mount(tmp_path / "tokens", "api")
    await _boot(install, fresh_db, root)
    path = root / "api" / fb.TOKEN_FILE
    token = path.read_text()
    assert len(token) == 43 and token.strip() == token  # secrets.token_urlsafe(32)
    assert stat.S_IMODE(path.stat().st_mode) == 0o400
    # No strip, no decode fallback: the registered hash is of exactly what a reader will read, so
    # a trailing newline either side of this would be an authentication failure nobody could see.
    assert superuser.execute(
        "SELECT token_hash FROM oaf.service_identities WHERE service = 'api'"
    ).fetchall() == [(hashlib.sha256(path.read_bytes()).hexdigest(),)]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == (
        hashlib.sha256(token.encode()).hexdigest()
    )


async def test_two_runs_at_once_publish_one_token_and_the_loser_reads_it(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """The publication is a temporary file plus ``os.link``, and this is what that buys.

    ``O_EXCL`` on the final path alone would create the name a reader mounts **before** writing
    into it, so a concurrent run -- or a reader whose container started at that moment -- could
    read an empty file, and a crash mid-write would leave one permanently. Linking publishes a
    name that is already complete, and refuses to replace, so the loser reads a whole token.
    """
    root = _mount(tmp_path / "t", "api")
    first, second = await asyncio.gather(
        _boot(install, fresh_db, root), _boot(install, fresh_db, root)
    )
    held = (root / "api" / fb.TOKEN_FILE).read_text()
    assert len(held) == 43
    # Exactly one of them owned the write; both registered the hash of the published file.
    assert sorted([first.tokens_written, second.tokens_written]) == [(), ("api",)]
    assert first.tokens_registered == ("api",) and second.tokens_registered == ("api",)
    assert superuser.execute(
        "SELECT service, token_hash FROM oaf.service_identities"
    ).fetchall() == [("api", hashlib.sha256(held.encode()).hexdigest())]
    # No temporary file is left behind for a reader or a later run to find.
    assert sorted(p.name for p in (root / "api").iterdir()) == [fb.TOKEN_FILE]


def test_publishing_refuses_to_replace_even_when_the_existence_check_is_bypassed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The publish step on its own, with the fast path taken out of the way.

    ``_read_or_write_token`` checks ``path.exists()`` first, so in ordinary use it never reaches
    the publish with a file already there -- which means that check, not the publish, is what the
    "never rewritten" test above measures. **The race is the case where the check is useless**: two
    runs both see no file, both write a temporary one, and both try to publish. ``os.link`` refuses
    to replace and the loser reads the winner's token; ``os.replace`` would silently move the
    registered hash away from the value a running reader holds.

    There is no way to interleave two processes inside that window from outside, so the check is
    disabled instead and the publish is driven directly. Measured: with ``os.replace`` here the
    sweep's mutation of this line survives every other test in the suite.
    """
    directory = tmp_path / "api"
    directory.mkdir()
    planted = secrets.token_urlsafe(32)
    (directory / fb.TOKEN_FILE).write_text(planted)
    # What a race does, deterministically: the file appears after the check and before the publish.
    monkeypatch.setattr(fb.Path, "exists", lambda self: False)

    token, fresh = fb._read_or_write_token(directory)

    assert fresh is False
    assert token.get_secret_value() == planted  # the winner's value, not the one just generated
    assert (directory / fb.TOKEN_FILE).read_text() == planted
    # And the temporary file it wrote on the way is gone, so nothing is left for a later run.
    assert sorted(p.name for p in directory.iterdir()) == [fb.TOKEN_FILE]


async def test_a_token_file_that_exists_is_never_rewritten(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """A regenerated token moves the registered hash while a running reader still holds the old
    value, and a second ``up`` does not recreate a service whose configuration has not changed --
    so every internal call would answer 401 until somebody restarted it by hand."""
    root = _mount(tmp_path / "tokens", "api")
    await _boot(install, fresh_db, root)
    first = (root / "api" / fb.TOKEN_FILE).read_text()
    again = await _boot(install, fresh_db, root)
    assert again.tokens_written == ()  # nothing written
    assert again.tokens_registered == ("api",)  # and the hash re-registered anyway
    assert (root / "api" / fb.TOKEN_FILE).read_text() == first
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(1,)]


async def test_the_file_is_the_source_of_truth_for_a_run_that_died_before_registering(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """The failure this rule is for: a run wrote a token and died before the registration, so the
    file holds a token whose hash is nowhere. "Never rewrite" plus "do nothing when the install
    looks complete" would leave that token unverifiable for good."""
    root = _mount(tmp_path / "tokens", "api")
    planted = secrets.token_urlsafe(32)
    (root / "api" / fb.TOKEN_FILE).write_text(planted)
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]
    report = await _boot(install, fresh_db, root)
    assert report.tokens_written == () and report.tokens_registered == ("api",)
    assert superuser.execute(
        "SELECT token_hash FROM oaf.service_identities WHERE service = 'api'"
    ).fetchall() == [(hashlib.sha256(planted.encode()).hexdigest(),)]


@pytest.mark.parametrize(
    ("held", "what"),
    [
        ("", "empty"),
        ("   \n", "whitespace"),
        (secrets.token_urlsafe(32)[:20], "truncated mid-write"),
        (f"{secrets.token_urlsafe(32)}\n", "a token with a trailing newline"),
        ("export OAF_TOKEN=something", "something else entirely"),
    ],
    # Named by `what` alone: two of the values are random, and a test ID that differs between two
    # collections fails a parallel run (each worker must collect the same IDs).
    ids=[
        "empty",
        "whitespace",
        "truncated mid-write",
        "a token with a trailing newline",
        "something else entirely",
    ],
)
async def test_a_file_that_is_not_a_token_fails_and_is_neither_rewritten_nor_registered(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    tmp_path: Path,
    held: str,
    what: str,
) -> None:
    """The third state, and the one with no safe automatic answer.

    Rewriting it could break a reader that is already holding a value; registering it would admit
    a "token" that is not one -- and the newline case is the one that would otherwise look fine,
    because a hash of the stripped text authenticates nothing a reader sends. So this fails,
    names the path, and leaves both the file and the database alone for a person to look at.
    """
    root = _mount(tmp_path / "tokens", "api")
    path = root / "api" / fb.TOKEN_FILE
    path.write_text(held)
    with pytest.raises(fb.FirstBootError) as failed:
        await _boot(install, fresh_db, root)
    assert str(path) in str(failed.value), what
    assert path.read_text() == held, what  # untouched
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]
    assert _row(superuser)[0] is None  # and no link was minted either


async def test_no_token_directory_mounted_is_not_a_failure(
    install: Install, fresh_db: str, tmp_path: Path
) -> None:
    out = io.StringIO()
    report = await _boot(install, fresh_db, tmp_path / "absent", out=out)
    assert report.tokens_written == () and report.tokens_registered == ()
    assert "no token volume is mounted" in out.getvalue()
    assert report.link == "minted"


# ----------------------------------------------------------------------------------- the link


async def test_the_link_is_printed_once_in_the_contract_s_words(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Contract M17 section 2b prints exactly this line, and the token in it is a link that
    works: its sha256 is the hash the row holds, which is the only way to check a value the
    install keeps only as a digest."""
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, UI)
    out = io.StringIO()
    report = await _boot(install, fresh_db, _mount(tmp_path / "t", "api"), out=out)
    assert report.link == "minted"
    token = _printed_link_token(out.getvalue())
    assert f"{fb.LINK_PREFIX}{UI}/setup#{token}" in out.getvalue().splitlines()
    stored, purpose, completed = _row(superuser)
    assert stored == hashlib.sha256(token.encode()).hexdigest()
    assert purpose == "first_run" and completed is None


async def test_the_report_keeps_no_link_and_no_token(
    install: Install, fresh_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The report is for a log, and a bearer value in a log is the secret in a log.

    The operator reads the link from the command's output, once; nothing else keeps it. So the
    report holds the same lines with that one redacted, and this checks the actual secrets rather
    than the shape of the redaction: the link token and every token file's contents.
    """
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, UI)
    root = _mount(tmp_path / "t", "api")
    out = io.StringIO()
    report = await _boot(install, fresh_db, root, out=out)
    printed = out.getvalue()
    link_token = _printed_link_token(printed)
    service_token = (root / "api" / fb.TOKEN_FILE).read_text()

    logged = "\n".join(report.lines)
    assert link_token not in logged
    assert service_token not in logged
    assert fb.REDACTED_LINK in report.lines
    assert not any(line.startswith(f"{fb.LINK_PREFIX}{UI}") for line in report.lines)
    # Every other line is kept verbatim, so the redaction is one line and not a silent summary.
    assert len(report.lines) == len(printed.splitlines())
    assert service_token not in repr(report)


async def test_a_second_run_leaves_one_link_and_says_where_a_fresh_one_comes_from(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """The issue's own done-when: running first-boot twice leaves **one** setup token. The second
    run cannot reprint the first link -- only its hash is stored -- so it names the command that
    mints a new one rather than quietly minting one itself."""
    root = _mount(tmp_path / "t", "api")
    first = await _boot(install, fresh_db, root)
    stored_after_first = _row(superuser)[0]
    out = io.StringIO()
    again = await _boot(install, fresh_db, root, out=out)
    assert first.link == "minted" and again.link == "link_live"
    assert "oaf-admin setup-link" in out.getvalue()
    assert fb.LINK_PREFIX not in out.getvalue()
    assert _row(superuser)[0] == stored_after_first


async def test_a_finished_install_is_told_apart_from_a_live_link(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """Two different facts, and the operator needs the right one.

    "A usable link already exists" sends somebody looking for a link they can still use. On a
    finished install there is none and there will never be another first-run link -- ``setup-link``
    there mints a **recovery** link, which needs the operator's own credential, so saying the wrong
    one of these sends them to a command that will refuse them. The definer answers which case it
    is, because only it can see the row.
    """
    # The ordinary restart of a working installation: first boot ran while setup was open, so
    # every token file is there **and its hash is registered**, and there is nothing to mint.
    # Planting the file instead would be the other case entirely -- a token nothing registered --
    # and the command is required to fail on that one.
    root = _mount(tmp_path / "t", "api")
    assert (await _boot(install, fresh_db, root)).tokens_registered == ("api",)
    superuser.execute(
        "UPDATE m17_setup.setup_state SET completed_at = now(), setup_token_hash = NULL "
        "WHERE id = 1"
    )
    superuser.commit()
    out = io.StringIO()
    report = await _boot(install, fresh_db, root, out=out)
    assert report.link == "setup_finished"
    printed = out.getvalue()
    assert "setup is already finished" in printed
    assert "a usable one already exists" not in printed
    assert "recovery link" in printed
    assert fb.LINK_PREFIX not in printed
    assert _row(superuser)[0] is None
    assert report.tokens_written == () and report.tokens_registered == ()
    assert report.tokens_already_registered == ("api",)


async def test_a_restart_of_a_finished_install_succeeds_and_registers_nothing(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """The path the whole installation's start-up depends on, and the one a refusal would break.

    The compose install runs ``first-boot`` as a one-shot that every service waits on
    (``service_completed_successfully``), so **every** ``docker compose up`` of a finished
    installation runs it again -- with the token files in place and setup closed. If this login's
    registration refused in that state, the one-shot would end non-zero and nothing in the install
    would start. So it is told, it says so, and it exits having changed nothing.
    """
    root = _mount(tmp_path / "t", "api", "auth")
    held = {service: secrets.token_urlsafe(32) for service in ("api", "auth")}
    for service, token in held.items():
        (root / service / fb.TOKEN_FILE).write_text(token)
    before = await _boot(install, fresh_db, root)  # registered while setup was open
    assert before.tokens_registered == ("api", "auth")
    rows = superuser.execute("SELECT service, token_hash FROM oaf.service_identities").fetchall()
    superuser.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    superuser.commit()

    report = await _boot(install, fresh_db, root)
    assert report.tokens_already_registered == ("api", "auth")
    assert report.tokens_written == () and report.tokens_registered == ()
    for service, token in held.items():
        assert (root / service / fb.TOKEN_FILE).read_text() == token
    assert (
        superuser.execute("SELECT service, token_hash FROM oaf.service_identities").fetchall()
        == rows
    )


async def test_a_service_added_to_a_finished_install_waits_for_the_upgrade_and_does_not_fail(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """A token volume with no file in it, on a finished install, is a service the new release
    added (oaf-api#439). First boot writes the file and registers nothing -- this login gains no
    power after setup -- and it **succeeds**, because failing here stopped every service of the
    install from starting. ``oaf-admin upgrade`` registers the hash as ``oaf_maint`` afterwards
    (``test_upgrade_registers_tokens.py``).
    """
    root = _mount(tmp_path / "t", "api")
    (root / "api" / fb.TOKEN_FILE).write_text(secrets.token_urlsafe(32))
    await _boot(install, fresh_db, root)
    superuser.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    superuser.commit()

    (root / "reports").mkdir()  # a service the release did not have before
    out = io.StringIO()
    report = await _boot(install, fresh_db, root, out=out)
    assert report.tokens_pending_upgrade == ("reports",)
    assert report.tokens_written == ("reports",) and report.tokens_registered == ()
    assert report.tokens_already_registered == ("api",)
    written = (root / "reports" / fb.TOKEN_FILE).read_text()
    assert len(written) == 43
    # Nothing was registered: the login still writes nothing after the finish.
    assert superuser.execute(
        "SELECT count(*) FROM oaf.service_identities WHERE service = 'reports'"
    ).fetchall() == [(0,)]
    assert "reports: written, pending registration by `oaf-admin upgrade`" in out.getvalue()

    # A second run before the upgrade: the file is kept and the answer is the same.
    again = io.StringIO()
    retried = await _boot(install, fresh_db, root, out=again)
    assert retried.tokens_pending_upgrade == ("reports",) and retried.tokens_written == ()
    assert (root / "reports" / fb.TOKEN_FILE).read_text() == written
    assert "reports: already there, pending registration" in again.getvalue()


async def test_a_token_that_is_not_the_identity_its_service_holds_still_fails(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """The one case where "nothing to register" is still not good enough to pass over quietly:
    the service already holds an identity and the file holds another token. ``upgrade`` never
    replaces an existing identity, so the service would authenticate against nothing; the command
    fails, names the service, and names the credential that can rotate it."""
    root = _mount(tmp_path / "t", "api", "auth")
    await _boot(install, fresh_db, root)
    superuser.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    superuser.commit()
    planted = root / "auth" / fb.TOKEN_FILE
    planted.chmod(0o600)
    planted.write_text(secrets.token_urlsafe(32))

    out = io.StringIO()
    with pytest.raises(fb.FirstBootError) as failed:
        await _boot(install, fresh_db, root, out=out)
    assert "auth" in str(failed.value) and "api" not in str(failed.value)
    assert MAINT in str(failed.value)
    assert "NOT registered" in out.getvalue()
    assert "api: already registered" in out.getvalue()
    # The retry fails the same way: the definer answers, so the file cannot make it look settled.
    with pytest.raises(fb.FirstBootError):
        await _boot(install, fresh_db, root, out=io.StringIO())


async def test_first_boot_never_creates_a_master_key(
    install: Install, fresh_db: str, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """Step 3 of the setup screens creates it, after the operator has signed in, because the
    screen has to say in plain words that a lost key and a lost backup mean every stored secret is
    gone. A command that created one silently would make that screen a lie."""
    await _boot(install, fresh_db, _mount(tmp_path / "t", "api"))
    for table in ("master_keys", "installation_keys", "vault_state", "installation_secrets"):
        assert superuser.execute(
            f"SELECT count(*) FROM m03_vault.{table}"  # noqa: S608 - a fixed table list
        ).fetchall() == [(0,)], table


async def test_the_ui_origin_must_be_an_origin_and_is_checked_before_anything_is_written(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The link is an address an operator will paste into a browser, so it is checked by the same
    grammar the install records (``m17_setup/origins.py``) rather than interpolated blindly.

    **Before** the mint, because the order decides what a bad value costs: a link written and then
    not printed cannot be replaced by this command -- it mints only when there is no live link --
    so the install would hold a live link nobody has until it expired 24 hours later.
    """
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, "ui.example.com/setup")
    root = _mount(tmp_path / "t", "api")
    with pytest.raises(fb.FirstBootError) as refused:
        await _boot(install, fresh_db, root)
    assert fb.UI_ORIGIN_ENV in str(refused.value)
    assert _row(superuser)[0] is None
    assert not (root / "api" / fb.TOKEN_FILE).exists()
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]


async def test_the_default_ui_origin_is_the_documented_local_layout(
    install: Install, fresh_db: str, tmp_path: Path
) -> None:
    """A one-file ``docker compose up`` sets nothing, and the link still has to work: ADR 0009
    point 11's local layout is what it serves."""
    out = io.StringIO()
    await _boot(install, fresh_db, _mount(tmp_path / "t", "api"), out=out)
    assert f"{fb.LINK_PREFIX}{fb.DEFAULT_UI_ORIGIN}/setup#" in out.getvalue()


# ------------------------------------------------------------------------------ the bootstrap


async def test_the_operator_password_bootstrap_prints_never_reaches_the_caller_s_stream(
    install: Install,
    fresh_db: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bootstrap prints ``oaf_maint``'s password once, for the operator, and writes it nowhere.

    So the stream it is handed matters: this command takes an ``out`` for its own lines, and a
    caller that captured that stream -- these tests do, and so does anything that logs the
    command's output -- would be capturing that password. It goes to this process's stdout, which
    is the operator's terminal and the container's log, and that is the only place it appears.
    """
    sentinel = f"oaf_maint password: {secrets.token_urlsafe(8)}"  # noqa: S105 - not a credential
    seen: dict[str, object] = {}

    def fake_bootstrap(
        admin_url: str, secrets_dir: Path, *, database: str, operator_out: TextIO
    ) -> BootstrapResult:
        seen["stream"] = operator_out
        print(sentinel, file=operator_out)
        return BootstrapResult(database=database, created=True)

    monkeypatch.setattr(fb, "bootstrap", fake_bootstrap)
    monkeypatch.setenv("OAF_BOOTSTRAP_ADMIN_URL", "postgresql://unused/ignored")
    out = io.StringIO()
    report = await _boot(install, fresh_db, _mount(tmp_path / "t", "api"), out=out)

    assert seen["stream"] is sys.stdout
    assert sentinel not in out.getvalue()
    assert sentinel not in "\n".join(report.lines)
    assert sentinel in capsys.readouterr().out
    assert report.bootstrapped is True


# ---------------------------------------------------------------------------- the wrong login


async def test_first_boot_refuses_a_login_that_is_not_the_writer(
    install: Install, fresh_db: str, tmp_path: Path
) -> None:
    """The one login that can do first boot is ``oaf_firstboot``; the refusal names it rather than
    letting the database answer "permission denied" for one of the two writes and leaving the
    operator to work out which."""
    with pytest.raises(fb.FirstBootError) as refused:
        await _boot(install, fresh_db, _mount(tmp_path / "t", "api"), role="oaf_app")
    assert FIRSTBOOT in str(refused.value) and "oaf_app" in str(refused.value)


# ------------------------------------------------------------------------------- setup-link


async def test_setup_link_refuses_without_the_operator_s_credential(
    install: Install, fresh_db: str
) -> None:
    """ADR 0010 point 7a: ``oaf_maint``'s password is never on the secrets volume, so this command
    has nowhere to read it from and must say so in the contract's own words rather than failing to
    connect."""
    with pytest.raises(oaf_admin.CommandRefused) as refused:
        await oaf_admin.setup_link(_settings(install, fresh_db), prompt=False)
    assert refused.value.code == oaf_admin.CREDENTIAL_REQUIRED
    assert oaf_admin.MAINT_URL_ENV in refused.value.detail
    # And the message a command prints is the key plus the text behind it (contract section 5).
    message = refused.value.message()
    assert message.startswith(f"{oaf_admin.CREDENTIAL_REQUIRED}:")
    assert "maintenance credential" in message


async def test_setup_link_checks_the_origin_before_it_replaces_the_link(
    install: Install, fresh_db: str, superuser: psycopg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same order, same reason, and here the cost is higher: this command **replaces** whatever
    link was there. Writing one and then failing to print it would destroy a link the operator was
    still holding and give them nothing back."""
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, "not an origin")
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url_for(MAINT, _maint_password(install), fresh_db))
    before = _row(superuser)
    with pytest.raises(fb.FirstBootError):
        await oaf_admin.setup_link(_settings(install, fresh_db), prompt=False)
    assert _row(superuser) == before


async def test_setup_link_replaces_the_link_and_takes_its_purpose_from_the_install(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Contract M17 section 1: ``first_run`` before the finish, ``recovery`` after it. Derived in
    the statement that writes the link, so the two cannot disagree -- and it is the operator's
    credential that does it, which is the whole point of the recovery path."""
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, UI)
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url_for(MAINT, _maint_password(install), fresh_db))
    settings = _settings(install, fresh_db)
    await _boot(install, fresh_db, _mount(tmp_path / "t", "api"))
    from_first_boot = _row(superuser)[0]

    out = io.StringIO()
    assert await oaf_admin.setup_link(settings, prompt=False, out=out) == "first_run"
    replaced, purpose, _ = _row(superuser)
    assert replaced != from_first_boot and purpose == "first_run"
    token = _printed_link_token(out.getvalue())
    assert replaced == hashlib.sha256(token.encode()).hexdigest()

    superuser.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
    superuser.commit()
    after = io.StringIO()
    assert await oaf_admin.setup_link(settings, prompt=False, out=after) == "recovery"
    assert _row(superuser)[1] == "recovery"
    assert "recovery link" in after.getvalue()
    recovery = _printed_link_token(after.getvalue())
    assert _row(superuser)[0] == hashlib.sha256(recovery.encode()).hexdigest()


def test_the_entry_point_returns_two_for_a_refusal_and_names_the_key(
    install: Install,
    fresh_db: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``oaf-admin`` is what the install runs, so its exit code is what an operator and a compose
    one-shot see: 2 for a refusal the operator can act on."""
    # Any configured login will do: the refusal happens before anything connects, which is the
    # point -- the command has nowhere to read oaf_maint's password from and says so first.
    monkeypatch.setenv("OAF_DATABASE_URL", install.url(FIRSTBOOT, fresh_db))
    monkeypatch.setenv("OAF_ENV", "dev")
    monkeypatch.setenv("OAF_DATABASE_NAME", fresh_db)
    assert oaf_admin.main(["setup-link", "--no-prompt"]) == 2
    assert oaf_admin.CREDENTIAL_REQUIRED in capsys.readouterr().err


def test_the_expected_password_files_match_the_roster() -> None:
    """The install tests' written-out secrets-volume listing, held against the roster here.

    Those tests are deselected until oaf-api#247, so a literal only they use could drift for weeks
    without a failure. This runs in the ordinary suite and needs no install, so adding or removing
    a login fails here -- and the install tests keep comparing against a literal rather than
    against the code they are testing.
    """
    assert EXPECTED_PASSWORD_FILES == {
        f"{pin.name}.password" for pin in roster() if pin.password_file
    }
    assert "oaf_maint.password" not in EXPECTED_PASSWORD_FILES  # ADR 0010 point 7a


def test_the_entry_point_offers_exactly_the_commands_this_release_has(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The six later commands of contract section 2b are oaf-api#19's. A parser that accepted one
    of their names and did nothing would read as a command that silently succeeded."""
    with pytest.raises(SystemExit):
        oaf_admin.main(["--help"])
    helped = capsys.readouterr().out
    assert "first-boot" in helped and "setup-link" in helped
    for later in ("backup", "restore", "upgrade", "rollback", "restore-drill"):
        with pytest.raises(SystemExit) as exited:
            oaf_admin.main([later])
        assert exited.value.code == 2, later


# ------------------------------------------------------- the login as the install configures it
#
# Every test above hands the commands an ``OAF_DATABASE_URL`` (``_settings``) or an
# ``OAF_MAINT_URL``, and a URL is the one shape the kernel's ``create_engine`` can parse. The
# install gives neither: first-boot logs in from ``OAF_DATABASE_PASSWORD_FILE`` plus host, port,
# name and user, and setup-link from a typed password -- both of which arrive as libpq's
# ``key=value`` conninfo, which is not a SQLAlchemy URL. So both commands crashed at their first
# connection in the shipped image while every test here passed. These two drive the entry point
# from that environment and nothing else.


def _install_environment(monkeypatch: pytest.MonkeyPatch, db: str, **extra: str) -> None:
    """The database environment the install's compose file gives ``oaf-admin``: no URL at all."""
    admin = make_url(ADMIN_URL)
    monkeypatch.delenv("OAF_DATABASE_URL", raising=False)  # the test session sets one
    monkeypatch.setenv("OAF_ENV", "production")
    monkeypatch.setenv("OAF_DATABASE_HOST", admin.host or "localhost")
    monkeypatch.setenv("OAF_DATABASE_PORT", str(admin.port or 5432))
    monkeypatch.setenv("OAF_DATABASE_NAME", db)
    for name, value in extra.items():
        monkeypatch.setenv(name, value)


def test_first_boot_logs_in_from_the_password_file_as_the_install_runs_it(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``oaf-admin first-boot`` exactly as the compose one-shot runs it (the v0.3.0 image crashed
    here with "Could not parse SQLAlchemy URL")."""
    install.ensure()
    _install_environment(
        monkeypatch,
        fresh_db,
        OAF_DATABASE_USER=FIRSTBOOT,
        OAF_DATABASE_PASSWORD_FILE=str(install.secrets_dir / f"{FIRSTBOOT}.password"),
    )
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, UI)
    tokens = tmp_path / "tokens"
    tokens.mkdir()
    assert oaf_admin.main(["first-boot", "--tokens-root", str(tokens)]) == 0
    printed = capsys.readouterr().out
    token = _printed_link_token(printed)
    stored, purpose, _ = _row(superuser)
    assert stored == hashlib.sha256(token.encode()).hexdigest() and purpose == "first_run"


def test_setup_link_logs_in_with_a_typed_password(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``oaf-admin setup-link`` at a terminal, with no ``OAF_MAINT_URL``: the operator types
    ``oaf_maint``'s password, which the command assembles into a conninfo with the install's host,
    port and name."""
    password = _maint_password(install)
    _install_environment(monkeypatch, fresh_db)
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, UI)
    monkeypatch.setattr(oaf_admin.getpass, "getpass", lambda prompt="": password)
    monkeypatch.setattr(oaf_admin.sys.stdin, "isatty", lambda: True)
    assert oaf_admin.main(["setup-link"]) == 0
    token = _printed_link_token(capsys.readouterr().out)
    stored, purpose, _ = _row(superuser)
    assert stored == hashlib.sha256(token.encode()).hexdigest() and purpose == "first_run"


# ----------------------------------------------------------------------- OAF_MAINT_URL's shape

_LEAKED = "s3cret-maint-pw"


@pytest.mark.parametrize(
    "url",
    [
        # One slash: not a URI, so libpq reads it as key=value and quotes it back whole.
        f"postgresql:/oaf_maint:{_LEAKED}@db/oaf",
        f"postgresql://oaf_maint:{_LEAKED}@db/oaf?bogus=1",
    ],
)
def test_a_maint_url_that_does_not_parse_is_refused_without_its_password(
    url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The driver's parse error quotes the string it was given, password included, and this
    command's stderr is the install's log."""
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url)
    with pytest.raises(oaf_admin.DatabaseSettingError) as refused:
        oaf_admin._maint_conninfo(Settings(env="dev"), prompt=False)
    assert _LEAKED not in str(refused.value)
    assert refused.value.__suppress_context__ and refused.value.__cause__ is None
    assert oaf_admin.main(["setup-link", "--no-prompt"]) == 1
    err = capsys.readouterr().err
    assert oaf_admin.MAINT_URL_ENV in err and _LEAKED not in err


@pytest.mark.parametrize(
    ("url", "named"),
    [("postgresql://db/oaf", "names no user"), ("postgresql://oaf_app:pw@db/oaf", "'oaf_app'")],
)
def test_a_maint_url_must_log_in_as_oaf_maint(
    url: str, named: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a user libpq logs in as the operating-system user: a role nobody chose."""
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url)
    with pytest.raises(oaf_admin.DatabaseSettingError, match=named):
        oaf_admin._maint_conninfo(Settings(env="dev"), prompt=False)


async def test_setup_link_takes_a_maint_url_in_sqlalchemy_s_spelling(
    install: Install, fresh_db: str, superuser: psycopg.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``postgresql+psycopg://`` is the form the rest of the stack writes; libpq does not read it,
    so the command drops the suffix rather than refusing a URL an operator copied from there."""
    url = url_for(MAINT, _maint_password(install), fresh_db).replace(
        "postgresql://", "postgresql+psycopg://", 1
    )
    assert url.startswith("postgresql+psycopg://")
    monkeypatch.setenv(oaf_admin.MAINT_URL_ENV, url)
    monkeypatch.setenv(fb.UI_ORIGIN_ENV, UI)
    out = io.StringIO()
    assert await oaf_admin.setup_link(_settings(install, fresh_db), prompt=False, out=out) == (
        "first_run"
    )
    token = _printed_link_token(out.getvalue())
    assert _row(superuser)[0] == hashlib.sha256(token.encode()).hexdigest()
