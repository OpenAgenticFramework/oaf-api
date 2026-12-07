# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_firstboot`` and its two definers: a login that can do nothing once setup is finished.

The ruling on oaf-api#133 adopted this login because the test to apply to any credential on the
secrets volume is *what can it do if the volume leaks on a running installation*, and for this one
the answer has to be **no data and no authority**. Not "nothing at all": the last test in this
file measures the two things it can still do, because an overstated claim is the one somebody
later reasons from. That is a claim about a roster row and two grants, so it is measured here
rather than described:

* the **gate is in SQL, on both functions** -- each refuses after ``completed_at`` is set, whatever
  any command does or does not check (condition 1). Registration is reached through M17's own
  ``oaf.first_boot_register_service``, **not** through M1's ``oaf.register_service_identity``: that
  one has no time gate at all, so a direct grant of it would let a leaked password re-register the
  hash of a token the attacker chose for ``api`` on a running installation, and the rotation
  overlap of ADR 0020 point 3 would keep the real service working while the forged token was
  honoured as well. The gate is the whole reason this login was allowed to exist, so the thing
  being tested here is that it has no ungated path;
* the **negative has a positive control** -- before the finish the same login mints and registers,
  so a refusal afterwards cannot be the login being broken (condition 2);
* the role holds **exactly** two EXECUTEs, one schema USAGE, and nothing else anywhere, by
  effective privilege and not only by explicit grant (condition 3);
* it is ``NOBYPASSRLS``, a member of nothing, and owns nothing (condition 4).
"""

import hashlib
import uuid
from datetime import datetime

import psycopg
import pytest
from oaf_kernel.contracts.m17_setup import SETUP_LINK_LIFETIME_HOURS

from oaf_api.db.guard.manifest import FIRSTBOOT, MAINT
from tests.dbsupport import admin, url_for

from .conftest import Install

MINT = "SELECT oaf.create_first_run_setup_token(%s)"
REGISTER = "SELECT oaf.first_boot_register_service(%s, %s)"
M1_REGISTER = "SELECT oaf.register_service_identity(%s, %s)"
LINK = "a1" * 32
OTHER = "b2" * 32
OPERATOR_USER = str(uuid.UUID(int=0x133A))
OPERATOR_SESSION = "e1" * 32
OPERATOR_WS = str(uuid.UUID(int=0x133B))


def _maint_password(install: Install) -> str:
    """Bootstrap prints the maintenance password once, as its last line, and writes it nowhere.

    ADR 0010 point 7a: this is the one login with no password file, so it cannot be read from the
    secrets volume -- which is the distinction the whole of this file is about.
    """
    install.ensure()
    lines = [line for line in install.operator_output.splitlines() if line.strip()]
    return lines[-1].strip()


def _connect(install: Install, db: str, role: str) -> psycopg.Connection:
    if role == "admin":
        conn = admin(db)
        conn.autocommit = False
        return conn
    if role == MAINT:
        return psycopg.connect(url_for(MAINT, _maint_password(install), db))
    return psycopg.connect(install.url(role, db))


def _call(install: Install, db: str, role: str, sql: str, args: tuple[object, ...] = ()) -> object:
    with _connect(install, db, role) as conn:
        cursor = conn.execute(sql, args)  # type: ignore[arg-type]
        rows = cursor.fetchall() if cursor.description is not None else []
        conn.commit()
        return rows


def _refused(
    install: Install, db: str, role: str, sql: str, args: tuple[object, ...] = ()
) -> psycopg.Error:
    with pytest.raises(psycopg.Error) as caught:
        _call(install, db, role, sql, args)
    return caught.value


def _finish_setup(su: psycopg.Connection) -> None:
    """Setup finished, as recording step 7 leaves it (A34 stamps ``completed_at``)."""
    su.execute(
        "UPDATE m17_setup.setup_state SET completed_at = now(), setup_token_hash = NULL "
        "WHERE id = 1"
    )
    su.commit()


def _live_hash(su: psycopg.Connection) -> str | None:
    row = su.execute("SELECT setup_token_hash FROM m17_setup.setup_state WHERE id = 1").fetchone()
    assert row is not None
    return row[0]


# ------------------------------------------------------------------- the gate, and its control


def test_the_writer_mints_while_setup_is_open_and_never_after_it(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Conditions 1 and 2 together, in one test so the control cannot drift from the negative.

    The positive is what makes the negative mean something: a refusal after the finish could just
    as well be a login that never worked, and the only way to tell is to watch the same login
    succeed before it.
    """
    db = fresh_db
    # Positive control: setup is open and the login mints.
    assert _call(install, db, FIRSTBOOT, MINT, (LINK,)) == [("minted",)]
    assert _live_hash(superuser) == LINK
    row = superuser.execute(
        "SELECT token_purpose, token_expires_at - token_created_at, token_consumed_at "
        "FROM m17_setup.setup_state WHERE id = 1"
    ).fetchone()
    assert row is not None
    # Always first_run, and always 24 hours: neither is an argument this login can choose.
    assert row[0] == "first_run"
    # Exact, not a window: the definer stamps one ``clock_timestamp()`` into both columns, so the
    # difference is the lifetime itself -- and it is compared against the contract's own constant
    # rather than a repeated 24, so changing one and not the other fails here.
    assert row[1].total_seconds() == SETUP_LINK_LIFETIME_HOURS * 60 * 60
    assert row[2] is None

    # A second mint while a live link exists changes nothing and says which of the two reasons it
    # was, because the command's message to the operator differs: a live link cannot be reprinted
    # (only its hash is stored), while a finished install has no first-run link to make at all.
    assert _call(install, db, FIRSTBOOT, MINT, (OTHER,)) == [("link_live",)]
    assert _live_hash(superuser) == LINK

    # The negative: once setup is finished this login can mint nothing, whatever it passes.
    _finish_setup(superuser)
    for presented in (LINK, OTHER):
        assert _call(install, db, FIRSTBOOT, MINT, (presented,)) == [("setup_finished",)], presented
    assert _live_hash(superuser) is None


def test_an_expired_link_lets_the_writer_mint_again_while_setup_is_open(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The link's 24 hours are what make a stalled install recoverable without the operator: once
    it has expired, first boot can mint again. Still only while setup is open."""
    db = fresh_db
    assert _call(install, db, FIRSTBOOT, MINT, (LINK,)) == [("minted",)]
    superuser.execute(
        "UPDATE m17_setup.setup_state SET token_created_at = now() - interval '25 hours', "
        "token_expires_at = now() - interval '1 hour' WHERE id = 1"
    )
    superuser.commit()
    assert _call(install, db, FIRSTBOOT, MINT, (OTHER,)) == [("minted",)]
    assert _live_hash(superuser) == OTHER


def test_the_writer_cannot_mint_a_recovery_link_at_all(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The purpose is written by the definer and is not an argument, so this login has no way to
    ask for ``recovery`` -- which is the link that resets the operator's password. After the
    finish, when a recovery link is the only kind there is, it mints nothing."""
    db = fresh_db
    _finish_setup(superuser)
    assert _call(install, db, FIRSTBOOT, MINT, (LINK,)) == [("setup_finished",)]
    assert superuser.execute(
        "SELECT token_purpose FROM m17_setup.setup_state WHERE id = 1"
    ).fetchall() == [(None,)]


def test_a_malformed_hash_is_a_bad_request_and_writes_nothing(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    for presented in (None, "", "not-a-hash", "A1" * 32, "a1" * 31):
        refused = _refused(install, fresh_db, FIRSTBOOT, MINT, (presented,))
        assert refused.diag.message_primary == "request.validation", presented
    assert _live_hash(superuser) is None


def test_no_other_login_may_mint(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The EXECUTE grant is the wall for every application login, and the body's own
    ``session_user`` check refuses the two that hold the function by owning it -- ``oaf_owner``
    and, through it, ``oaf_maint``. So exactly one login in the install can call this."""
    db = fresh_db
    for role in sorted(install.passwords):
        if role == FIRSTBOOT:
            continue
        for sql, args in ((MINT, (LINK,)), (REGISTER, ("api", LINK))):
            refused = _refused(install, db, role, sql, args)
            assert refused.sqlstate == "42501", (role, sql)
    for sql, args in ((MINT, (LINK,)), (REGISTER, ("api", LINK))):
        assert _refused(install, db, "admin", sql, args).sqlstate == "42501", sql
    assert _live_hash(superuser) is None
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]


# ------------------------------------------------------------- step 1, recorded by the mint itself


def _steps(su: psycopg.Connection) -> dict[str, dict[str, object]]:
    row = su.execute("SELECT steps FROM m17_setup.setup_state WHERE id = 1").fetchone()
    su.commit()
    assert row is not None
    return dict(row[0])


def _token_created_at(su: psycopg.Connection) -> datetime:
    row = su.execute("SELECT token_created_at FROM m17_setup.setup_state WHERE id = 1").fetchone()
    su.commit()
    assert row is not None and row[0] is not None
    return row[0]


def test_the_mint_records_step_1_done_in_the_same_statement(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Contract M17 section 3: step 1 ("the services are up") is the server's, recorded by first
    boot before anybody opens the setup page. Nothing else records it -- no route takes it under
    the link, and A34's order rule refuses step 2 and every later step while it is pending -- so a
    mint that left it pending was an install whose setup could never finish.

    The stamp is the link's own ``token_created_at``: one ``clock_timestamp()`` for both, so the
    step cannot claim a time the mint did not happen at. Every other step is left exactly as it
    was."""
    db = fresh_db
    before = _steps(superuser)
    # The premise, stated: a fresh install has all seven pending, step 1 included.
    assert before == {str(n): {"state": "pending", "at": None} for n in range(1, 8)}

    assert _call(install, db, FIRSTBOOT, MINT, (LINK,)) == [("minted",)]
    after = _steps(superuser)
    assert after["1"]["state"] == "done"
    assert isinstance(after["1"]["at"], str)
    assert datetime.fromisoformat(after["1"]["at"]) == _token_created_at(superuser)
    assert {k: v for k, v in after.items() if k != "1"} == {
        k: v for k, v in before.items() if k != "1"
    }


def test_step_1_keeps_its_first_stamp_across_every_later_run_of_first_boot(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """First boot runs on every ``docker compose up``. Step 1 records when the services first came
    up, so a later run -- a live link, an expired link re-minted, a finished install -- leaves the
    step done **and does not move its time**."""
    db = fresh_db
    assert _call(install, db, FIRSTBOOT, MINT, (LINK,)) == [("minted",)]
    first = _steps(superuser)
    assert first["1"]["state"] == "done"

    assert _call(install, db, FIRSTBOOT, MINT, (OTHER,)) == [("link_live",)]
    assert _steps(superuser) == first

    superuser.execute(
        "UPDATE m17_setup.setup_state SET token_created_at = now() - interval '25 hours', "
        "token_expires_at = now() - interval '1 hour' WHERE id = 1"
    )
    superuser.commit()
    assert _call(install, db, FIRSTBOOT, MINT, (OTHER,)) == [("minted",)]
    assert _live_hash(superuser) == OTHER
    assert _steps(superuser) == first

    _finish_setup(superuser)
    assert _call(install, db, FIRSTBOOT, MINT, (LINK,)) == [("setup_finished",)]
    assert _steps(superuser) == first


def test_a_live_link_left_by_an_earlier_release_still_gets_step_1_recorded(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """An install first booted on v0.3.1 holds a live first-run link and a pending step 1, and the
    next first boot answers ``link_live``. Step 1 is recorded on that answer too, so upgrading and
    restarting is enough to unstick it -- the recording is not tied to the mint succeeding."""
    db = fresh_db
    superuser.execute(
        "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
        "token_expires_at = now() + interval '24 hours', token_purpose = 'first_run' WHERE id = 1",
        (LINK,),
    )
    superuser.commit()
    assert _steps(superuser)["1"] == {"state": "pending", "at": None}
    assert _call(install, db, FIRSTBOOT, MINT, (OTHER,)) == [("link_live",)]
    assert _live_hash(superuser) == LINK
    assert _steps(superuser)["1"]["state"] == "done"


def test_a_finished_install_gets_no_step_written_by_the_mint(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """After the finish this login writes nothing at all, and that includes the steps: A34 refuses
    every step once ``completed_at`` is set, and the mint holds to the same line."""
    db = fresh_db
    _finish_setup(superuser)
    before = _steps(superuser)
    assert _call(install, db, FIRSTBOOT, MINT, (LINK,)) == [("setup_finished",)]
    assert _steps(superuser) == before


def test_a_refused_mint_records_no_step(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """A malformed hash and an unadmitted caller raise before anything is written, step 1
    included: the step is recorded by first boot's own login and by nothing that fails."""
    db = fresh_db
    _refused(install, db, FIRSTBOOT, MINT, ("not-a-hash",))
    _refused(install, db, "oaf_app", MINT, (LINK,))
    assert _steps(superuser)["1"] == {"state": "pending", "at": None}


# ------------------------------------------------------------------ exactly what the role holds


def test_the_writer_holds_exactly_two_executes_and_nothing_else(
    superuser: psycopg.Connection, fresh_db: str
) -> None:
    """Condition 3. "Narrow" is a claim about a roster row, so every kind of privilege this role
    could hold anywhere is read from the catalogue and compared to a written-out set."""
    su = superuser
    executes = {
        row[0]
        for row in su.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p, aclexplode(p.proacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s) "
            "AND a.privilege_type = 'EXECUTE'",
            (FIRSTBOOT,),
        ).fetchall()
    }
    assert executes == {
        "oaf.create_first_run_setup_token(text)",
        "oaf.first_boot_register_service(text,text)",
    }
    # Named, because it is the one grant that would defeat the gate: M1's writer has no time
    # condition, so holding it directly would let this password register a chosen token's hash for
    # an admitted service on a running installation. The wrapper above is the only way in.
    assert "oaf.register_service_identity(text,text)" not in executes
    assert su.execute(
        "SELECT has_function_privilege(%s, 'oaf.register_service_identity(text,text)', 'EXECUTE')",
        (FIRSTBOOT,),
    ).fetchall() == [(False,)]

    # Not one relation, column, type or foreign-data wrapper anywhere in the database -- by ACL,
    # which is what a grant writes...
    for catalog, acl, kind in (
        ("pg_class", "relacl", "relations"),
        ("pg_attribute t JOIN pg_class c ON c.oid = t.attrelid", "t.attacl", "columns"),
        ("pg_type", "typacl", "types"),
        ("pg_foreign_data_wrapper", "fdwacl", "wrappers"),
    ):
        held = su.execute(
            f"SELECT count(*) FROM {catalog}, aclexplode({acl}) a "  # noqa: S608 - fixed catalogs
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (FIRSTBOOT,),
        ).fetchone()
        assert held == (0,), kind
    # ...and the same question asked of FUNCTIONS by effective privilege, which is what the ACL
    # sweep above cannot answer: a definer granted to ``PUBLIC`` is executable by this role and
    # appears in nobody's ACL. Bounded to this product's own schemas, because `pg_catalog` and the
    # extensions are PUBLIC-executable by design and say nothing about this login.
    callable_here = {
        row[0]
        for row in su.execute(
            "SELECT p.oid::regprocedure::text "
            "  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            " WHERE (n.nspname = 'oaf' OR n.nspname ~ '^m[0-9]{2}_') "
            "   AND has_function_privilege(%s, p.oid, 'EXECUTE')",
            (FIRSTBOOT,),
        ).fetchall()
    }
    assert callable_here == executes
    # ...and of COLUMNS and SEQUENCES by effective privilege, for the same reason.
    for sql, kind in (
        (
            "SELECT count(*) FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
            "  JOIN pg_namespace n ON n.oid = c.relnamespace "
            " WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f') "
            "   AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "   AND (has_column_privilege(%s, c.oid, a.attnum, 'SELECT') "
            "        OR has_column_privilege(%s, c.oid, a.attnum, 'INSERT') "
            "        OR has_column_privilege(%s, c.oid, a.attnum, 'UPDATE') "
            "        OR has_column_privilege(%s, c.oid, a.attnum, 'REFERENCES'))",
            "columns",
        ),
        (
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            " WHERE c.relkind = 'S' AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "   AND (has_sequence_privilege(%s, c.oid, 'USAGE') "
            "        OR has_sequence_privilege(%s, c.oid, 'SELECT') "
            "        OR has_sequence_privilege(%s, c.oid, 'UPDATE') "
            "        OR has_sequence_privilege(%s, c.oid, 'USAGE'))",
            "sequences",
        ),
    ):
        reached = su.execute(sql, (FIRSTBOOT,) * 4).fetchone()
        assert reached == (0,), kind
    # ...and of TABLES, which is the question actually being asked. An ACL sweep misses everything
    # reached another way: a grant to PUBLIC, a grant to a group this role is in, or ownership.
    # Reading the catalogue proves what was written down; ``has_*_privilege`` proves what the role
    # can do.
    reachable = su.execute(
        "SELECT c.oid::regclass::text, p.privilege "
        "  FROM pg_class c "
        "  JOIN pg_namespace n ON n.oid = c.relnamespace, "
        "       unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'"
        "       ]) AS p(privilege) "
        " WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') "
        "   AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
        "   AND has_table_privilege(%s, c.oid, p.privilege)",
        (FIRSTBOOT,),
    ).fetchall()
    assert reachable == []
    # And nothing is waiting to be granted by a default ACL: a privilege that attaches itself to
    # objects a later migration creates would not appear in either sweep above, because the object
    # does not exist yet when this runs.
    defaults = su.execute(
        "SELECT d.defaclobjtype, a.privilege_type "
        "  FROM pg_default_acl d, aclexplode(d.defaclacl) a "
        " WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)",
        (FIRSTBOOT,),
    ).fetchall()
    assert defaults == []
    # One schema, USAGE only: what Postgres requires to reach the two functions.
    schemas = {
        (row[0], row[1])
        for row in su.execute(
            "SELECT n.nspname, a.privilege_type FROM pg_namespace n, aclexplode(n.nspacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (FIRSTBOOT,),
        ).fetchall()
    }
    assert schemas == {("oaf", "USAGE")}
    for privilege in ("CREATE", "TEMP"):
        assert su.execute(
            "SELECT has_database_privilege(%s, current_database(), %s)", (FIRSTBOOT, privilege)
        ).fetchall() == [(False,)], privilege


def test_the_writer_owns_nothing_and_is_a_member_of_nothing(
    superuser: psycopg.Connection, fresh_db: str
) -> None:
    """Condition 4. Owning something would give it privileges no grant list shows -- the way
    ``oaf_maint`` can delete from this schema's tables because it inherits their owner."""
    su = superuser
    for catalog, column, kind in (
        ("pg_class", "relowner", "relations"),
        ("pg_namespace", "nspowner", "schemas"),
        ("pg_proc", "proowner", "functions"),
        ("pg_type", "typowner", "types"),
    ):
        owned = su.execute(
            f"SELECT count(*) FROM {catalog} WHERE {column} = "  # noqa: S608 - fixed catalogs
            "(SELECT oid FROM pg_roles WHERE rolname = %s)",
            (FIRSTBOOT,),
        ).fetchone()
        assert owned == (0,), kind
    assert (
        su.execute(
            "SELECT g.rolname FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member "
            "JOIN pg_roles g ON g.oid = a.roleid WHERE m.rolname = %s",
            (FIRSTBOOT,),
        ).fetchall()
        == []
    )
    assert su.execute(
        "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication "
        "FROM pg_roles WHERE rolname = %s",
        (FIRSTBOOT,),
    ).fetchall() == [(True, False, False, False, False, False)]


def test_the_writer_cannot_read_or_write_any_installation_table(
    install: Install, fresh_db: str
) -> None:
    """The other half of "two EXECUTEs": the tables behind them stay closed, so a leaked password
    cannot read the hash it once wrote, or anything else."""
    for table in ("setup_state", "install_settings", "maintenance_records"):
        for sql in (
            f"SELECT * FROM m17_setup.{table}",
            f"UPDATE m17_setup.{table} SET id = id",
        ):
            assert _refused(install, fresh_db, FIRSTBOOT, sql).sqlstate == "42501", sql
    for sql in (
        "SELECT * FROM oaf.service_identities",
        "SELECT * FROM oaf.credentials",
    ):
        assert _refused(install, fresh_db, FIRSTBOOT, sql).sqlstate == "42501", sql


def test_the_writer_registers_a_service_identity_and_nothing_more(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Its other EXECUTE, driven: the hash goes in, and the login still cannot read the table it
    went into. A hash another service holds is refused by M1's writer (ADR 0020 point 3), which
    this wrapper reaches through unchanged."""
    db = fresh_db
    token_hash = hashlib.sha256(b"planted-service-token").hexdigest()
    assert _call(install, db, FIRSTBOOT, REGISTER, ("api", token_hash)) == [("registered",)]
    assert superuser.execute(
        "SELECT service, token_hash FROM oaf.service_identities"
    ).fetchall() == [("api", token_hash)]
    # Idempotent, which is what lets first boot register on every run without reading the table.
    assert _call(install, db, FIRSTBOOT, REGISTER, ("api", token_hash)) == [("registered",)]
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(1,)]
    # The same hash for another service is refused: one secret, one owner.
    refused = _refused(install, db, FIRSTBOOT, REGISTER, ("auth", token_hash))
    assert refused.sqlstate is not None
    # It still cannot read what it wrote, so a leaked password cannot learn which hashes are live.
    assert _refused(install, db, FIRSTBOOT, "SELECT * FROM oaf.service_identities").sqlstate == (
        "42501"
    )


def test_the_writer_cannot_register_anything_once_setup_is_finished(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The property the ruling turns on, measured on the path an attacker would take.

    Minting is gated by the row's own state, so it was gated whatever happened. Registration was
    **not**: M1's ``register_service_identity`` has no time condition, it is the write that hands
    out a service's authentication secret, and ADR 0020 point 3 honours two hashes at once during a
    rotation -- so a forged token registered for ``api`` would be accepted alongside the real one
    and the real service would keep working, which is what makes it hard to notice. The wrapper
    exists for this test, and the control above it is the same login doing the same call before
    the finish and succeeding.
    """
    db = fresh_db
    live = hashlib.sha256(b"the-real-api-token").hexdigest()
    forged = hashlib.sha256(b"a-token-the-attacker-chose").hexdigest()
    # The control: the same login, the same call, before the finish.
    assert _call(install, db, FIRSTBOOT, REGISTER, ("api", live)) == [("registered",)]

    _finish_setup(superuser)
    # It answers rather than raising -- the install's own restart path calls this on every ``up``
    # with nothing to do, and a refusal there would stop the installation starting. What matters
    # is that it writes nothing, which the row below is the measurement of. A service that holds
    # an identity answers ``setup_finished``; one with none answers ``pending_upgrade``
    # (oaf-api#439), and is registered by nothing this login can reach.
    assert _call(install, db, FIRSTBOOT, REGISTER, ("api", forged)) == [("setup_finished",)]
    assert _call(install, db, FIRSTBOOT, REGISTER, ("a-service-nobody-admitted", forged)) == [
        ("pending_upgrade",)
    ]
    # And the hash that IS registered answers differently, which is what lets the command tell a
    # settled install from a service whose token was never registered.
    assert _call(install, db, FIRSTBOOT, REGISTER, ("api", live)) == [("already_registered",)]
    # Nothing moved: ``api`` still holds only the hash it was given while setup was open.
    assert superuser.execute(
        "SELECT service, token_hash FROM oaf.service_identities"
    ).fetchall() == [("api", live)]
    # And the ungated writer underneath is still unreachable, which is the only reason the gate
    # above is the wall rather than a speed bump.
    assert _refused(install, db, FIRSTBOOT, M1_REGISTER, ("api", forged)).sqlstate == "42501"


UPGRADE_REGISTER = "SELECT oaf.upgrade_register_service(%s, %s)"


def test_after_setup_first_boot_still_cannot_register_a_new_service_and_upgrade_can(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """oaf-api#439: the registration a new release needs is ``oaf_maint``'s, never this login's.

    The writer answers ``pending_upgrade`` for a service with no identity and writes nothing; it
    cannot reach the upgrade's registrar at all; and the registrar, as ``oaf_maint``, registers
    only a service with no identity -- an existing one is ``kept``, never rotated -- so a second
    run changes nothing.
    """
    db = fresh_db
    live = hashlib.sha256(b"the-real-api-token").hexdigest()
    new = hashlib.sha256(b"the-new-triggers-token").hexdigest()
    other = hashlib.sha256(b"another-api-token").hexdigest()
    assert _call(install, db, FIRSTBOOT, REGISTER, ("api", live)) == [("registered",)]
    _finish_setup(superuser)
    before = superuser.execute(
        "SELECT service, token_hash, created_at, expires_at FROM oaf.service_identities"
    ).fetchall()

    # The first-boot login: an answer, no row, and no path to the registrar.
    assert _call(install, db, FIRSTBOOT, REGISTER, ("triggers", new)) == [("pending_upgrade",)]
    assert _refused(install, db, FIRSTBOOT, UPGRADE_REGISTER, ("triggers", new)).sqlstate == (
        "42501"
    )
    assert _refused(install, db, "oaf_app", UPGRADE_REGISTER, ("triggers", new)).sqlstate == (
        "42501"
    )
    assert superuser.execute(
        "SELECT count(*) FROM oaf.service_identities WHERE service = 'triggers'"
    ).fetchall() == [(0,)]

    # The operator's login: the new service is registered, the existing one is kept as it was.
    assert _call(install, db, MAINT, UPGRADE_REGISTER, ("api", other)) == [("kept",)]
    assert _call(install, db, MAINT, UPGRADE_REGISTER, ("api", live)) == [("already_registered",)]
    assert _call(install, db, MAINT, UPGRADE_REGISTER, ("triggers", new)) == [("registered",)]
    assert _call(install, db, MAINT, UPGRADE_REGISTER, ("triggers", new)) == [
        ("already_registered",)
    ]
    after = superuser.execute(
        "SELECT service, token_hash, created_at, expires_at FROM oaf.service_identities"
    ).fetchall()
    assert [row for row in after if row[0] == "api"] == before
    assert [(row[0], row[1], row[3]) for row in after if row[0] == "triggers"] == [
        ("triggers", new, None)
    ]
    # A hash another service holds is still refused, by M1's writer underneath.
    assert _refused(install, db, MAINT, UPGRADE_REGISTER, ("reports", live)).sqlstate == "42501"
    # Malformed arguments raise rather than answer.
    assert _refused(install, db, MAINT, UPGRADE_REGISTER, ("Bad Name", new)).sqlstate == "P0001"
    # The writer now finds the service settled.
    assert _call(install, db, FIRSTBOOT, REGISTER, ("triggers", new)) == [("already_registered",)]


def test_a_snapshot_taken_before_the_finish_cannot_register_after_it(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The same hole as the direct grant, reopened by isolation level instead of by a privilege.

    A ``SELECT completed_at`` with no row lock is answered from the caller's snapshot. So a
    transaction that began while setup was open reads ``completed_at IS NULL`` for as long as it
    lives, and could register after the install finished -- with the gate's own code unchanged and
    its own tests green, because every other test here uses a connection opened after the finish.
    ``FOR UPDATE`` is what makes the two writes order.

    **The SQLSTATE is asserted exactly, and that is the whole point of this test.** ``FOR UPDATE``
    on a row that a committed transaction has moved since the snapshot raises **40001**. M1's
    writer independently refuses anything that is not READ COMMITTED (**25000**), which is a
    second wall standing behind this one -- so a version of this test that accepted *either* code
    passes with the lock **removed**, because the call then reaches M1 and is refused there. That
    is not a hypothetical: this test was written that way, the mutation sweep removed ``FOR
    UPDATE``, and all fourteen tests in this file stayed green. Naming 40001 is what makes it
    measure this gate rather than the one behind it.
    """
    db = fresh_db
    forged = hashlib.sha256(b"registered-from-a-stale-snapshot").hexdigest()
    with psycopg.connect(install.url(FIRSTBOOT, db)) as early:
        early.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        # The snapshot is taken here, while setup is still open.
        assert early.execute("SELECT 1").fetchone() == (1,)
        _finish_setup(superuser)
        with pytest.raises(psycopg.errors.SerializationFailure) as refused:
            early.execute(REGISTER, ("api", forged))
        assert refused.value.sqlstate == "40001"
        early.rollback()
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]


def test_the_gate_waits_for_whoever_holds_the_setup_row(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The READ COMMITTED half of the same property, where M1's isolation check cannot help.

    Every connection here is READ COMMITTED, so each statement takes a fresh snapshot and a
    stale read is not the risk. The risk is the **interleaving**: the gate reads "setup is open",
    the transaction finishing setup commits, and the registration then goes in behind it. The
    window is as wide as whatever the gate does between its read and its write.

    Driven deterministically rather than raced: a transaction takes the row lock, stamps
    ``completed_at`` and **does not commit**. With ``FOR UPDATE`` the gate blocks behind it and
    the caller's ``statement_timeout`` cancels it, so nothing is registered. Without it, the gate
    reads the last committed version -- setup still open -- and registers, which is what this
    test asserts cannot happen.
    """
    db = fresh_db
    forged = hashlib.sha256(b"registered-in-the-window").hexdigest()
    # Its own connection, with autocommit off: the ``superuser`` fixture is autocommit, so it
    # cannot hold a lock from one statement to the next -- which is why an earlier version of this
    # test saw no block at all and reported the gate working for no reason.
    holder = _connect(install, db, "admin")
    try:
        holder.execute("SELECT 1 FROM m17_setup.setup_state WHERE id = 1 FOR UPDATE")
        holder.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")
        with psycopg.connect(install.url(FIRSTBOOT, db)) as caller:
            caller.execute("SET statement_timeout = '400ms'")
            with pytest.raises(psycopg.errors.QueryCanceled) as blocked:
                caller.execute(REGISTER, ("api", forged))
            assert blocked.value.sqlstate == "57014"
    finally:
        holder.rollback()
        holder.close()
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]


def test_an_install_with_no_setup_state_row_is_a_failure_and_not_an_answer(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """There is no fourth state to report. An install whose migrations did not finish has no row,
    and reading "no row" as "setup is open" or as "a usable link exists" are both worse than
    failing: the first would register against a half-built install, and the second would send the
    operator looking for a link that cannot exist."""
    db = fresh_db
    superuser.execute("DELETE FROM m17_setup.setup_state WHERE id = 1")
    superuser.commit()
    for sql, args in ((MINT, (LINK,)), (REGISTER, ("api", "c3" * 32))):
        refused = _refused(install, db, FIRSTBOOT, sql, args)
        assert refused.diag.message_primary is not None
        assert "no m17_setup.setup_state row" in refused.diag.message_primary, sql
    assert superuser.execute("SELECT count(*) FROM oaf.service_identities").fetchall() == [(0,)]


def test_what_the_login_can_still_do_if_the_secrets_volume_leaks(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The honest end of the claim, measured so it cannot be overstated by accident.

    Everything above says what this login cannot reach. These two it can, and neither is a path to
    anybody's data -- but "it can do nothing at all" is the kind of sentence a later change leans
    on, so the exceptions are written down as tests rather than left to be rediscovered:

    * **it can change its own password.** Postgres lets an ordinary role do that and there is no
      way to revoke it. What it costs is first boot's own access -- an install whose password file
      no longer matches cannot finish -- and what it gains is nothing: the two functions are gated
      on the install's state, not on who is asking.
    * **it can read ``pg_catalog``**, which is granted to ``PUBLIC``. So it can see role,
      database, schema and table **names**. Not a row in any of them, which is what the privilege
      sweep above establishes.
    """
    db = fresh_db
    # Names, yes: this is what PUBLIC gets and no grant of ours is involved.
    tables = _call(
        install,
        db,
        FIRSTBOOT,
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'm17_setup' AND c.relkind = 'r' ORDER BY c.relname",
    )
    assert tables == [
        ("alembic_version",),
        ("install_settings",),
        ("maintenance_records",),
        ("setup_state",),
    ]
    # Its own password, yes -- and rolled back, because the install fixture holds the one that
    # works and every later test in the session would fail to connect.
    with _connect(install, db, FIRSTBOOT) as conn:
        conn.execute("ALTER ROLE oaf_firstboot PASSWORD 'changed-by-the-role-itself'")
        conn.rollback()
    # Nobody else's, which is the line that matters: the two it would want are refused.
    for other in ("oaf_app", "oaf_maint"):
        refused = _refused(install, db, FIRSTBOOT, f"ALTER ROLE {other} PASSWORD 'not-mine-to-set'")
        assert refused.sqlstate == "42501", other
    # And it still cannot connect as anything else, so changing its own password is a lock-out
    # rather than a step towards one.
    assert superuser.execute(
        "SELECT rolcreaterole, rolcreatedb, rolsuper FROM pg_roles WHERE rolname = %s",
        (FIRSTBOOT,),
    ).fetchall() == [(False, False, False)]


def test_m1s_own_writer_is_still_the_operators_and_is_not_gated(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The other side of the same change: nothing was taken away from M1.

    ``oaf_maint`` keeps ``register_service_identity`` and keeps it **ungated**, because rotating a
    service token on a running installation is exactly what an operator has to be able to do. The
    distinction the ruling rests on is not "registration is dangerous" -- it is *which credential*
    may do it: one the operator holds, not one sitting on a container's volume.
    """
    db = fresh_db
    _finish_setup(superuser)
    rotated = hashlib.sha256(b"rotated-by-the-operator").hexdigest()
    _call(install, db, MAINT, M1_REGISTER, ("api", rotated))
    assert superuser.execute(
        "SELECT service, token_hash FROM oaf.service_identities"
    ).fetchall() == [("api", rotated)]
