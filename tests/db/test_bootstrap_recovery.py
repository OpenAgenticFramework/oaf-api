# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Bootstrap that fails half-way: the next plain run refuses, ``--resume`` finishes it.

A fault is injected after each step of a first boot (``oaf_api.db.bootstrap._checkpoint``). Then:

* the next plain ``oaf-migrate bootstrap`` exits non-zero and names what is missing; it never
  reports "already bootstrapped" on a broken install;
* ``oaf-migrate bootstrap --resume`` ends in the state a clean bootstrap leaves (same roles,
  attributes, memberships, database grants and password files), and the migrate step's guard
  passes on it;
* no password reaches the output except the ``oaf_maint`` display.

Each case runs under the cluster superuser and under a managed provider's non-superuser admin
(the DigitalOcean ``doadmin`` shape), whose self-granted memberships are part of the state.
"""

import io
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.db.migrate import upgrade
from psycopg import sql

from oaf_api.db import bootstrap as bootstrap_mod
from oaf_api.db.bootstrap import ADMIN_URL_ENV, BootstrapError, bootstrap, main, roster, verify
from oaf_api.db.guard.check import check, migrate_hook
from oaf_api.db.guard.manifest import CURRENT_PHASE, MAINT, MANIFEST
from tests.dbsupport import offer_vector_to_managed_admin

from .conftest import ADMIN_URL, Install, admin, drop_everything, sa_engine, url_for

DATABASE = "t5_recover"
DOADMIN = "t5_doadmin"
DOADMIN_PW = "t5-doadmin-pw"
LOGINS = [p.name for p in roster() if p.password_file]

# Every point a first boot can stop at, in the order bootstrap reaches them.
FAULTS = [
    f"file:{LOGINS[1]}",  # some password files written (disk full, permissions)
    "files",  # every file written and the oaf_maint password shown; no role yet
    f"role:{MAINT}",  # one role created
    "role:oaf_app",  # some roles created
    "memberships",  # every role, no database
    "database",  # the database, no grants, admin self-grants still held
    "public revoked",  # logins granted CONNECT, PUBLIC's taken, schema public not yet
    "grants",  # grants applied, admin self-grants still held
]


class Injected(Exception):
    """The fault a test plants; never raised by the code under test."""


@pytest.fixture
def bare_cluster(install: Install) -> Iterator[None]:
    install.teardown()
    yield
    drop_everything()


@pytest.fixture(params=["superuser", "doadmin"])
def admin_url(request: pytest.FixtureRequest, bare_cluster: None) -> str:
    if request.param == "superuser":
        return ADMIN_URL
    with admin() as c:
        c.execute(
            f"CREATE ROLE {DOADMIN} LOGIN PASSWORD '{DOADMIN_PW}' NOSUPERUSER CREATEROLE "
            "CREATEDB REPLICATION BYPASSRLS"
        )
    offer_vector_to_managed_admin()
    return url_for(DOADMIN, DOADMIN_PW, "postgres")


def _fail_at(monkeypatch: pytest.MonkeyPatch, point: str) -> None:
    def checkpoint(name: str) -> None:
        if name == point:
            raise Injected(point)

    monkeypatch.setattr(bootstrap_mod, "_checkpoint", checkpoint)


def _snapshot(admin_url: str, secrets_dir: Path) -> dict[str, Any]:
    """Everything bootstrap is responsible for, with nothing that differs between two runs."""
    with admin() as c:
        roles = c.execute(
            "SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, "
            "rolreplication, rolinherit, rolpassword IS NOT NULL FROM pg_authid "
            "WHERE rolname ~ '^(oaf_|m[0-9]{2}_)' ORDER BY 1"
        ).fetchall()
        members = c.execute(
            "SELECT m.rolname, g.rolname, bool_or(a.admin_option), bool_or(a.inherit_option), "
            "bool_or(a.set_option) FROM pg_auth_members a "
            "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid "
            "WHERE g.rolname ~ '^(oaf_|m[0-9]{2}_)' GROUP BY 1, 2 ORDER BY 1, 2"
        ).fetchall()
        database = c.execute(
            "SELECT pg_get_userbyid(datdba), "
            "(SELECT array_agg(coalesce(pg_get_userbyid(nullif(x.grantee, 0)), 'PUBLIC') || ':' "
            "|| x.privilege_type ORDER BY 1) FROM aclexplode(datacl) x) "
            "FROM pg_database WHERE datname = %s",
            (DATABASE,),
        ).fetchone()
        # The ACL in name order, not grant order: an upgrade appends the grant it makes, so a
        # login granted CONNECT later sits at the end of the list while a fresh run lists it in
        # roster order. Which grants exist is what bootstrap answers for.
        if database is not None and database[1] is not None:
            database = (database[0], sorted(database[1]))
    with admin(DATABASE) as c:
        public = c.execute(
            "SELECT has_schema_privilege('public', 'public', 'USAGE'), "
            "has_schema_privilege('public', 'public', 'CREATE')"
        ).fetchone()
    files = {f.name: stat.S_IMODE(f.lstat().st_mode) for f in sorted(secrets_dir.iterdir())}
    return {
        "roles": roles,
        "members": members,
        "database": database,
        "public": public,
        "dir": stat.S_IMODE(secrets_dir.stat().st_mode),
        "files": files,
    }


def _clean_snapshot(admin_url: str, tmp_path: Path) -> dict[str, Any]:
    secrets_dir = tmp_path / "clean"
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    snap = _snapshot(admin_url, secrets_dir)
    drop_everything_but(admin_url)
    return snap


def drop_everything_but(admin_url: str) -> None:
    """Drop the roster and the database, keeping the admin role the case runs under."""
    with admin() as c:
        c.execute(f"DROP DATABASE IF EXISTS {DATABASE} WITH (FORCE)")
        for p in reversed(roster()):
            c.execute(f"DROP ROLE IF EXISTS {p.name}")


def _maint_password(output: str) -> str:
    """The line after the ``oaf_maint password`` header."""
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    at = [i for i, ln in enumerate(lines) if ln.startswith("oaf_maint password")]
    assert len(at) == 1, output
    return lines[at[0] + 1]


def _run_cli(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    admin_url: str,
    *args: str,
) -> tuple[int, str, str]:
    monkeypatch.setenv(ADMIN_URL_ENV, admin_url)
    code = main([*args, "--database", DATABASE])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


# ------------------------------------------------------------------------------- the main case


def test_fault_after_create_database_is_never_reported_as_bootstrapped(
    admin_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    secrets_dir = tmp_path / "s"
    _fail_at(monkeypatch, "database")
    with pytest.raises(Injected):
        bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    monkeypatch.undo()
    code, out, err = _run_cli(monkeypatch, capsys, admin_url, "--secrets-dir", str(secrets_dir))
    assert code != 0
    assert "already bootstrapped" not in out + err
    assert "--resume" in err
    # It names the grants that are missing.
    assert f"database {DATABASE}: oaf_app lacks CONNECT" in err
    assert f"database {DATABASE}: PUBLIC holds CONNECT" in err
    if admin_url != ADMIN_URL:
        assert f"unexpected administrator {DOADMIN}" in err


def test_missing_password_files_are_named(
    admin_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A complete install looked at with the wrong (or a lost) secrets volume is not healthy."""
    bootstrap(admin_url, tmp_path / "s", database=DATABASE, operator_out=io.StringIO())
    (tmp_path / "s" / "oaf_app.password").chmod(0o600)
    (tmp_path / "s" / "oaf_app.password").unlink()
    (tmp_path / "s" / "oaf_auth.password").chmod(0o644)
    code, _, err = _run_cli(monkeypatch, capsys, admin_url, "--secrets-dir", str(tmp_path / "s"))
    assert code == 1
    assert f"{tmp_path / 's' / 'oaf_app.password'}: missing" in err
    assert f"{tmp_path / 's' / 'oaf_auth.password'}: mode 0644 (want 0400)" in err
    code, _, err = _run_cli(
        monkeypatch, capsys, admin_url, "--secrets-dir", str(tmp_path / "elsewhere")
    )
    assert code == 1
    assert f"{tmp_path / 'elsewhere'}: missing" in err
    assert not (tmp_path / "elsewhere").exists()


def test_healthy_install_reports_already_bootstrapped(
    admin_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bootstrap(admin_url, tmp_path / "s", database=DATABASE, operator_out=io.StringIO())
    before = _snapshot(admin_url, tmp_path / "s")
    assert verify(admin_url, tmp_path / "s", database=DATABASE) == []
    code, out, _ = _run_cli(monkeypatch, capsys, admin_url, "--secrets-dir", str(tmp_path / "s"))
    assert code == 0 and "already bootstrapped" in out
    # --resume on a healthy install changes nothing either (no password is reset).
    passwords = {f.name: f.read_text() for f in (tmp_path / "s").iterdir()}
    code, out, _ = _run_cli(
        monkeypatch, capsys, admin_url, "--secrets-dir", str(tmp_path / "s"), "--resume"
    )
    assert code == 0 and "already bootstrapped" in out and "oaf_maint password" not in out
    assert {f.name: f.read_text() for f in (tmp_path / "s").iterdir()} == passwords
    assert _snapshot(admin_url, tmp_path / "s") == before


# ----------------------------------------------------------------------- every fault point


@pytest.mark.parametrize("point", FAULTS)
def test_every_fault_point_refuses_then_resumes_to_a_clean_install(
    point: str,
    admin_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    clean = _clean_snapshot(admin_url, tmp_path)
    secrets_dir = tmp_path / "s"
    first = io.StringIO()
    _fail_at(monkeypatch, point)
    with pytest.raises(Injected):
        bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=first)
    monkeypatch.undo()
    # Files are whole or absent: no temporary file and no empty password file is left.
    if secrets_dir.exists():
        for f in secrets_dir.iterdir():
            assert f.name.endswith(".password") and f.stat().st_size > 0, f.name

    # (a) The next plain run never exits 0 on a broken install. A superuser holds no
    # self-grants, so for it the last step was already done when "grants" was reached.
    code, out, err = _run_cli(monkeypatch, capsys, admin_url, "--secrets-dir", str(secrets_dir))
    if point == "grants" and admin_url == ADMIN_URL:
        assert code == 0 and "already bootstrapped" in out, (out, err)
    else:
        assert code == 1, (point, out, err)
        assert "partial install" in err and "--resume" in err
        assert "already bootstrapped" not in out + err

    # (b) --resume ends in the state a clean bootstrap leaves.
    code, out, err = _run_cli(
        monkeypatch, capsys, admin_url, "--secrets-dir", str(secrets_dir), "--resume"
    )
    assert code == 0, (point, out, err)
    assert verify(admin_url, secrets_dir, database=DATABASE) == []
    assert _snapshot(admin_url, secrets_dir) == clean

    # Every file logs in as its role; the last oaf_maint password shown logs in as oaf_maint.
    for name in LOGINS:
        password = (secrets_dir / f"{name}.password").read_text()
        with psycopg.connect(url_for(name, password, DATABASE)) as c:
            assert c.execute("SELECT current_user").fetchone() == (name,)
    shown = [o for o in (first.getvalue(), out) if "oaf_maint password" in o]
    assert shown, "the oaf_maint password was never shown"
    with psycopg.connect(url_for(MAINT, _maint_password(shown[-1]), DATABASE)) as c:
        assert c.execute("SELECT current_user").fetchone() == (MAINT,)

    # No password file's value was printed by any run, and the guard passes after migrating.
    for name in LOGINS:
        password = (secrets_dir / f"{name}.password").read_text()
        assert password not in first.getvalue() + out + err, name
    owner_url = url_for("oaf_owner", (secrets_dir / "oaf_owner.password").read_text(), DATABASE)
    upgrade("oaf", "oaf_api.db.migrations.oaf", owner_url, "30s", guard=migrate_hook)
    engine = sa_engine(owner_url)
    with engine.connect() as conn:
        assert check(conn, MANIFEST, phase=CURRENT_PHASE) == []
        conn.rollback()
    engine.dispose()
    assert verify(admin_url, secrets_dir, database=DATABASE) == []


def test_resume_refuses_a_database_it_does_not_own(bare_cluster: None, tmp_path: Path) -> None:
    """Resume never takes over a database someone else created under the same name."""
    with admin() as c:
        c.execute(f"CREATE DATABASE {DATABASE}")
    with pytest.raises(BootstrapError, match="owned by postgres"):
        bootstrap(ADMIN_URL, tmp_path / "s", database=DATABASE, resume=True)
    assert not (tmp_path / "s").exists()


def test_resume_reuses_existing_password_files(
    bare_cluster: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets_dir = tmp_path / "s"
    _fail_at(monkeypatch, "role:oaf_app")
    with pytest.raises(Injected):
        bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    monkeypatch.undo()
    before = {f.name: (f.read_text(), f.stat().st_ino) for f in secrets_dir.iterdir()}
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, resume=True, operator_out=io.StringIO())
    after = {f.name: (f.read_text(), f.stat().st_ino) for f in secrets_dir.iterdir()}
    assert after == before
    assert set(os.listdir(secrets_dir)) == {f"{n}.password" for n in LOGINS}


def _plant_pre_sweeper_login(secrets_dir: Path) -> None:
    """The install oaf-api#103 left: ``oaf_sweeper`` NOLOGIN, no password, no file, no CONNECT."""
    (secrets_dir / "oaf_sweeper.password").unlink()
    with admin() as c:
        c.execute("ALTER ROLE oaf_sweeper NOLOGIN PASSWORD NULL")
        c.execute(f"REVOKE CONNECT ON DATABASE {DATABASE} FROM oaf_sweeper")


def _sweeper_logs_in(secrets_dir: Path) -> bool:
    password = (secrets_dir / "oaf_sweeper.password").read_text()
    with psycopg.connect(url_for("oaf_sweeper", password, DATABASE)) as c:
        return c.execute("SELECT current_user").fetchone() == ("oaf_sweeper",)


@pytest.mark.parametrize("written", [False, True], ids=["before", "file-written"])
def test_plain_bootstrap_upgrades_an_install_whose_sweeper_had_no_login(
    admin_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    written: bool,
) -> None:
    """oaf-api#24: every start runs a plain ``oaf-migrate bootstrap`` (no ``--resume``), so the
    first boot of an upgrade meets ``oaf_sweeper`` as oaf-api#103 left it. That run finishes it on
    its own: the file written 0400, the role a login with that password, ``CONNECT`` granted, the
    install complete, and no other login's file touched. ``file-written`` is the same upgrade
    stopped after its first step (the file is written before the role is altered)."""
    secrets_dir = tmp_path / "s"
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    clean = _snapshot(admin_url, secrets_dir)
    _plant_pre_sweeper_login(secrets_dir)
    if written:
        bootstrap_mod._write_secret(secrets_dir / "oaf_sweeper.password", "an-earlier-run")
    others = {
        f.name: f.read_text() for f in secrets_dir.iterdir() if f.name != "oaf_sweeper.password"
    }

    code, out, err = _run_cli(monkeypatch, capsys, admin_url, "--secrets-dir", str(secrets_dir))

    assert code == 0, err
    assert "resumed; the install is complete" in out and "oaf_maint password" not in out
    sweeper_file = secrets_dir / "oaf_sweeper.password"
    assert stat.S_IMODE(sweeper_file.stat().st_mode) == 0o400
    if written:
        assert sweeper_file.read_text() == "an-earlier-run"
    others_after = {
        f.name: f.read_text() for f in secrets_dir.iterdir() if f.name != "oaf_sweeper.password"
    }
    assert others_after == others
    assert _sweeper_logs_in(secrets_dir)
    assert verify(admin_url, secrets_dir, database=DATABASE) == []
    assert _snapshot(admin_url, secrets_dir) == clean


def test_plain_bootstrap_still_refuses_the_sweeper_state_alongside_other_drift(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The upgrade is that one state and nothing else: the same state with one more thing wrong
    (another login's file gone) is refused, names both, and changes nothing."""
    secrets_dir = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    _plant_pre_sweeper_login(secrets_dir)
    (secrets_dir / "oaf_app.password").unlink()
    before = _snapshot(ADMIN_URL, secrets_dir)

    with pytest.raises(BootstrapError) as refused:
        bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert f"{secrets_dir / 'oaf_app.password'}: missing" in str(refused.value)
    assert f"{secrets_dir / 'oaf_sweeper.password'}: missing" in str(refused.value)
    assert "--resume" in str(refused.value)
    assert _snapshot(ADMIN_URL, secrets_dir) == before


def test_plain_bootstrap_refuses_a_sweeper_login_whose_file_is_gone(
    bare_cluster: None, tmp_path: Path
) -> None:
    """A sweeper that already logs in while its file is missing is not the upgrade (no run leaves
    it): its password is held by nobody here, so a plain run refuses rather than reset it."""
    secrets_dir = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    (secrets_dir / "oaf_sweeper.password").unlink()
    before = _snapshot(ADMIN_URL, secrets_dir)

    with pytest.raises(BootstrapError) as refused:
        bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert f"{secrets_dir / 'oaf_sweeper.password'}: missing" in str(refused.value)
    assert _snapshot(ADMIN_URL, secrets_dir) == before


def test_resume_turns_an_installs_nologin_sweeper_into_its_login(
    bare_cluster: None, tmp_path: Path
) -> None:
    """``--resume`` does the same upgrade, and touches no other login's password file."""
    secrets_dir = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    _plant_pre_sweeper_login(secrets_dir)
    others = {f.name: f.read_text() for f in secrets_dir.iterdir()}

    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, resume=True, operator_out=io.StringIO())
    sweeper_file = secrets_dir / "oaf_sweeper.password"
    assert stat.S_IMODE(sweeper_file.stat().st_mode) == 0o400
    assert {f.name: f.read_text() for f in secrets_dir.iterdir() if f != sweeper_file} == others
    assert _sweeper_logs_in(secrets_dir)
    assert verify(ADMIN_URL, secrets_dir, database=DATABASE) == []


@pytest.mark.parametrize(
    ("drift", "finding"),
    [
        ("REVOKE CONNECT ON DATABASE {db} FROM oaf_sweeper", "oaf_sweeper lacks CONNECT"),
        ("ALTER ROLE oaf_sweeper NOLOGIN", "role oaf_sweeper: login=False (pinned True)"),
    ],
    ids=["connect-only", "nologin-only"],
)
def test_plain_bootstrap_refuses_one_sweeper_finding_alone(
    bare_cluster: None, tmp_path: Path, drift: str, finding: str
) -> None:
    """One of the upgrade's findings on its own, on a sweeper that is already a login with its
    file, is drift and not the upgrade (the upgrade never stops there: see the next test): a plain
    run refuses it, names it, and grants nothing back."""
    secrets_dir = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    with admin() as c:
        c.execute(drift.format(db=DATABASE))
    before = _snapshot(ADMIN_URL, secrets_dir)

    with pytest.raises(BootstrapError) as refused:
        bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert finding in str(refused.value)
    assert "--resume" in str(refused.value)
    assert _snapshot(ADMIN_URL, secrets_dir) == before


def test_an_upgrade_stopped_inside_its_transaction_leaves_a_state_plain_bootstrap_accepts(
    admin_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The upgrade makes the sweeper a login and grants ``CONNECT`` in one transaction. Stopped
    between the two, nothing in the database changed: the install is in the file-written state,
    never the CONNECT-only one, and the next plain run finishes it to a clean install."""
    secrets_dir = tmp_path / "s"
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    clean = _snapshot(admin_url, secrets_dir)
    _plant_pre_sweeper_login(secrets_dir)
    _fail_at(monkeypatch, "sweeper:login")

    with pytest.raises(Injected):
        bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert set(verify(admin_url, secrets_dir, database=DATABASE)) == {
        "role oaf_sweeper: login=False (pinned True)",
        f"database {DATABASE}: oaf_sweeper lacks CONNECT",
    }

    monkeypatch.setattr(bootstrap_mod, "_checkpoint", lambda name: None)
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert verify(admin_url, secrets_dir, database=DATABASE) == []
    assert _snapshot(admin_url, secrets_dir) == clean


#: The trigger service's two logins (oaf-triggers#24), in the order the upgrade creates them.
_TRIGGERS_LOGINS = ("oaf_triggers_maintenance", "oaf_triggers_worker")
#: An install from the release before the trigger logins lacks the later admission login too
#: (oaf-api#460), which the same upgrade adds first.
_DROPPED = ("oaf_admission", *_TRIGGERS_LOGINS)


@pytest.mark.parametrize(
    "point",
    [
        "logins:role:oaf_triggers_maintenance",
        "logins:role:oaf_triggers_worker",
        "logins:file:oaf_triggers_worker",
    ],
    ids=["after-the-first-login", "after-the-second-login", "after-the-files"],
)
def test_a_trigger_login_upgrade_interrupted_part_way_resumes_to_a_clean_install(
    admin_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, point: str
) -> None:
    """oaf-triggers#24, an upgrade stopped part way through adding the two logins. The files are
    written first and the roles with their ``CONNECT`` in one transaction, so a stop after the
    first ``CREATE ROLE`` leaves **neither** role: never one login of the pair without the other,
    which the next run would rightly refuse as drift. The next plain run finishes it, and each
    login has the password its kept file holds."""
    secrets_dir = tmp_path / "s"
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    clean = _snapshot(admin_url, secrets_dir)
    with admin() as c:
        for name in _DROPPED:
            c.execute(
                sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(
                    sql.Identifier(DATABASE), sql.Identifier(name)
                )
            )
            c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))
    for name in _DROPPED:
        (secrets_dir / f"{name}.password").unlink()
    _fail_at(monkeypatch, point)

    with pytest.raises(Injected):
        bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    with admin() as c:
        left = c.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (list(_DROPPED),)
        ).fetchall()
    assert left == []
    kept = {
        n: (secrets_dir / f"{n}.password").read_text()
        for n in _DROPPED
        if (secrets_dir / f"{n}.password").exists()
    }
    assert kept, "the stop came before any file was written"

    monkeypatch.setattr(bootstrap_mod, "_checkpoint", lambda name: None)
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert verify(admin_url, secrets_dir, database=DATABASE) == []
    assert _snapshot(admin_url, secrets_dir) == clean
    for name, password in kept.items():
        assert (secrets_dir / f"{name}.password").read_text() == password
        with psycopg.connect(url_for(name, password, DATABASE)) as conn:
            assert conn.execute("SELECT current_user").fetchone() == (name,)


# ----------------------------------------- oaf_maint a member of every owner role (oaf-api#134)

#: What ADR 0010 point 7a listed before the definer-owner roles existed, and what every install
#: bootstrapped before oaf-api#134 still has.
_ORIGINAL_MAINT_MEMBERSHIPS = {"oaf_owner", "oaf_fleet", "oaf_minting"}


def _plant_pre_134_maint() -> list[str]:
    """The install oaf-api#134 upgrades: ``oaf_maint`` a member of the original three only.

    Revoked by each grant's own grantor, so a doadmin-made grant goes as well as a superuser's.
    Returns the roles taken away, which is the set the upgrade must give back.
    """
    with admin() as c:
        rows = c.execute(
            "SELECT g.rolname, pg_get_userbyid(a.grantor) FROM pg_auth_members a "
            "JOIN pg_roles g ON g.oid = a.roleid "
            "WHERE a.member = (SELECT oid FROM pg_roles WHERE rolname = %s) "
            "AND NOT g.rolname = ANY(%s) ORDER BY 1",
            (MAINT, sorted(_ORIGINAL_MAINT_MEMBERSHIPS)),
        ).fetchall()
        for role, grantor in rows:
            c.execute(
                sql.SQL("REVOKE {} FROM {} GRANTED BY {}").format(
                    sql.Identifier(role), sql.Identifier(MAINT), sql.Identifier(grantor)
                )
            )
    return sorted(r[0] for r in rows)


def _maint_can_use(role: str) -> bool:
    with admin() as c:
        row = c.execute(
            "SELECT pg_has_role(%s, %s, 'SET') AND pg_has_role(%s, %s, 'USAGE')",
            (MAINT, role, MAINT, role),
        ).fetchone()
    return bool(row and row[0])


def test_bootstrap_makes_oaf_maint_a_member_of_every_owner_role(
    bare_cluster: None, tmp_path: Path
) -> None:
    """ADR 0010 point 7a, ruled on oaf-api#134: every role that owns objects, SET and INHERIT.

    Read from the cluster against a set computed here from the roster's own shape -- every
    NOLOGIN role and the migrate login -- rather than from ``OBJECT_OWNER_ROLES``, so a change to
    that derivation is a disagreement and not a silent agreement."""
    bootstrap(ADMIN_URL, tmp_path / "s", database=DATABASE, operator_out=io.StringIO())
    owners = {p.name for p in roster() if not p.login} | {"oaf_owner"}
    assert len(owners) > len(_ORIGINAL_MAINT_MEMBERSHIPS) + 20
    assert [r for r in sorted(owners) if not _maint_can_use(r)] == []
    # And it is a member of nothing else: no login role, no application role.
    with admin() as c:
        held = {
            r[0]
            for r in c.execute(
                "SELECT g.rolname FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid "
                "WHERE a.member = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                (MAINT,),
            ).fetchall()
        }
    assert held == owners


def test_plain_bootstrap_gives_an_existing_install_the_wider_maint_membership(
    admin_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Every start runs a plain ``oaf-migrate bootstrap``. On an install made before oaf-api#134
    that run grants ``oaf_maint`` the owner roles it lacks and leaves the install exactly as a
    fresh bootstrap would, with no password file touched and no ``oaf_maint`` password shown."""
    secrets_dir = tmp_path / "s"
    bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    clean = _snapshot(admin_url, secrets_dir)
    taken = _plant_pre_134_maint()
    assert taken, "the plant removed nothing, so this would pass without the upgrade"
    assert not any(_maint_can_use(r) for r in taken)
    files = {f.name: f.read_text() for f in secrets_dir.iterdir()}

    code, out, err = _run_cli(monkeypatch, capsys, admin_url, "--secrets-dir", str(secrets_dir))

    assert code == 0, err
    assert "oaf_maint password" not in out
    assert all(_maint_can_use(r) for r in taken)
    assert {f.name: f.read_text() for f in secrets_dir.iterdir()} == files
    assert verify(admin_url, secrets_dir, database=DATABASE) == []
    assert _snapshot(admin_url, secrets_dir) == clean


def test_plain_bootstrap_finishes_the_maint_and_sweeper_upgrades_together(
    bare_cluster: None, tmp_path: Path
) -> None:
    """An install older than both oaf-api#24 and oaf-api#134 meets both on one start."""
    secrets_dir = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    clean = _snapshot(ADMIN_URL, secrets_dir)
    taken = _plant_pre_134_maint()
    _plant_pre_sweeper_login(secrets_dir)

    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())

    assert all(_maint_can_use(r) for r in taken)
    assert _sweeper_logs_in(secrets_dir)
    assert _snapshot(ADMIN_URL, secrets_dir) == clean


def test_plain_bootstrap_refuses_the_maint_state_alongside_other_drift(
    bare_cluster: None, tmp_path: Path
) -> None:
    """The upgrade is that one finding: with another login's file gone as well, the run refuses,
    names both, and grants nothing."""
    secrets_dir = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    _plant_pre_134_maint()
    (secrets_dir / "oaf_app.password").unlink()
    before = _snapshot(ADMIN_URL, secrets_dir)

    with pytest.raises(BootstrapError) as refused:
        bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert f"role {MAINT}: member of" in str(refused.value)
    assert f"{secrets_dir / 'oaf_app.password'}: missing" in str(refused.value)
    assert _snapshot(ADMIN_URL, secrets_dir) == before


@pytest.mark.parametrize("plant", ["unpinned-member", "set-without-inherit"])
def test_plain_bootstrap_refuses_a_maint_membership_that_is_wrong_rather_than_short(
    bare_cluster: None, tmp_path: Path, plant: str
) -> None:
    """Only a *short* membership set is the prior state. ``oaf_maint`` holding a role nobody pinned
    for it, or a pinned one without INHERIT, is drift, and a plain run refuses it unchanged."""
    secrets_dir = tmp_path / "s"
    bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    taken = _plant_pre_134_maint()
    with admin() as c:
        if plant == "unpinned-member":
            c.execute(f"GRANT oaf_app TO {MAINT}")
        else:
            c.execute(f"GRANT {taken[0]} TO {MAINT} WITH INHERIT FALSE, SET TRUE")
    before = _snapshot(ADMIN_URL, secrets_dir)

    with pytest.raises(BootstrapError, match="--resume"):
        bootstrap(ADMIN_URL, secrets_dir, database=DATABASE, operator_out=io.StringIO())
    assert _snapshot(ADMIN_URL, secrets_dir) == before
