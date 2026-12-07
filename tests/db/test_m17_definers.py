# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17's installation tables and its nine definers (contract M17 sections 1 and 2c, oaf-api#18).

The three tables are the installation's own state: no ``tenant_id``, no row-level security, and
**no privilege for any application role**. So the wall here is not a policy -- it is that the only
way in is a definer, and the definers are driven in both directions: the caller each one admits
gets the documented effect, and every other caller is refused ``42501`` with nothing written. A
suite that asserted only the refusals could not tell a definer that refuses the right callers from
one that refuses everybody.

Callers are the real logins of the install. The operator is a live ``session`` credential whose
user has M1's ``operators`` row, which is what ``oaf.current_credential_is_operator()`` (A46)
reads -- the same row Task 22's ``require_operator`` will read, so nothing here passes against a
weaker rule than the one that will be in front of these definers.

Setup links are planted as their sha256, which is the only form of a link this installation
stores. Nothing in this file writes a link in clear, and ``_no_token_in`` checks that no refusal
carries one back.
"""

import uuid
from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from oaf_api.db.guard.manifest import APPLICATION_ROLES as APPLICATION_ROLES_PIN
from oaf_api.m17_setup.origins import ORIGIN_PATTERN
from tests.dbsupport import admin, url_for

from .conftest import Install

OPERATOR_USER = str(uuid.UUID(int=0x170A))
PLAIN_USER = str(uuid.UUID(int=0x170B))
OPERATOR_WS = str(uuid.UUID(int=0x170C))
PLAIN_WS = str(uuid.UUID(int=0x170D))

OPERATOR_SESSION = "a7" * 32
OPERATOR_API_KEY = "b7" * 32
PLAIN_SESSION = "c7" * 32

LINK = "11" * 32
OTHER_LINK = "22" * 32
API_ORIGIN = "https://api.example.com"
UI_ORIGIN = "https://ui.example.com"

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
CONSUME = "SELECT oaf.consume_setup_token(%s, %s)"
CHECK = "SELECT oaf.check_setup_token(%s)"
STEP = "SELECT oaf.record_setup_step(%s, %s, %s)"
RUNNER = "SELECT oaf.record_runner_check(%s, %s)"
WRITE = "SELECT oaf.write_install_settings(%s, %s, %s)"
ORIGINS = "SELECT * FROM oaf.read_public_origins()"
STATUS = "SELECT oaf.read_setup_status()"
CHECKS = "SELECT oaf.read_install_checks()"
LIST = "SELECT oaf.list_maintenance_records(%s, %s, %s)"
GET = "SELECT oaf.get_maintenance_record(%s)"

TABLES = ("setup_state", "install_settings", "maintenance_records")
# Every application role of the manifest, read from it rather than written out here: a role added
# to that set and not to this one would leave the table it can reach untested.
APPLICATION_ROLES = tuple(sorted(APPLICATION_ROLES_PIN))
TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)

_TENANT_OF = {
    OPERATOR_SESSION: OPERATOR_WS,
    OPERATOR_API_KEY: OPERATOR_WS,
    PLAIN_SESSION: PLAIN_WS,
}


# ------------------------------------------------------------------------------------ helpers


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """An operator and a plain user, each with a live session, and an api_key for the operator,
    which A46 does not count as an operator credential."""
    superuser.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, 'op@example.test', 'P'), "
        "(%s, 'plain@example.test', 'Q')",
        (OPERATOR_USER, PLAIN_USER),
    )
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (OPERATOR_USER,))
    for cred, tenant, kind, subject in (
        (OPERATOR_SESSION, OPERATOR_WS, "session", OPERATOR_USER),
        (OPERATOR_API_KEY, OPERATOR_WS, "api_key", OPERATOR_USER),
        (PLAIN_SESSION, PLAIN_WS, "session", PLAIN_USER),
    ):
        superuser.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
            "expires_at) VALUES (%s, %s, %s, %s, 'password', now() + interval '1 hour')",
            (cred, tenant, kind, subject),
        )
    return superuser


def _maint_password(install: Install) -> str:
    """The commands' credential, from what bootstrap printed to the operator.

    It is deliberately **not** on the secrets volume (ADR 0010 point 7a), so there is no password
    file to read it from: the operator keeps it, and ``first-boot`` prints it once. This is the
    same read ``test_maint_password_not_on_secrets_volume`` makes.
    """
    install.ensure()
    return [line for line in install.operator_output.splitlines() if line.strip()][-1].strip()


def _connect(install: Install, db: str, role: str, cred: str | None = None) -> psycopg.Connection:
    if role == "admin":
        conn = admin(db)
        conn.autocommit = False
    elif role == "oaf_maint":
        conn = psycopg.connect(url_for("oaf_maint", _maint_password(install), db))
    else:
        conn = psycopg.connect(install.url(role, db))
    if cred is not None:
        conn.execute(SCOPE, (cred, _TENANT_OF[cred]))
    return conn


def _call(
    install: Install, db: str, role: str, cred: str | None, sql: str, args: tuple[object, ...] = ()
) -> list[tuple[object, ...]]:
    with _connect(install, db, role, cred) as conn:
        cursor = conn.execute(sql, args)  # type: ignore[arg-type]
        # A write returns no rows; a definer call returns one. Both go through here so a refusal
        # is read the same way whichever kind of statement was refused.
        rows = cursor.fetchall() if cursor.description is not None else []
        conn.commit()
        return rows


def _refused(
    install: Install, db: str, role: str, cred: str | None, sql: str, args: tuple[object, ...] = ()
) -> psycopg.Error:
    with pytest.raises(psycopg.Error) as caught:
        _call(install, db, role, cred, sql, args)
    return caught.value


def _no_token_in(exc: psycopg.Error, *tokens: str) -> None:
    text = " ".join(
        part or ""
        for part in (exc.diag.message_primary, exc.diag.message_detail, exc.diag.message_hint)
    )
    for token in tokens:
        assert token not in text, text


def _issue(su: psycopg.Connection, token_hash: str, purpose: str = "first_run") -> None:
    """A setup link as ``first-boot`` or ``setup-link`` writes it, as the commands' own role."""
    su.execute(
        "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
        "token_expires_at = now() + interval '24 hours', token_purpose = %s WHERE id = 1",
        (token_hash, purpose),
    )


def _expire(su: psycopg.Connection) -> None:
    su.execute(
        "UPDATE m17_setup.setup_state SET token_created_at = now() - interval '25 hours', "
        "token_expires_at = now() - interval '1 hour' WHERE id = 1"
    )


def _steps(su: psycopg.Connection) -> dict[str, str]:
    row = su.execute("SELECT steps FROM m17_setup.setup_state WHERE id = 1").fetchone()
    assert row is not None
    return {k: v["state"] for k, v in row[0].items()}


def _plant_record(
    su: psycopg.Connection, kind: str = "backup", result: str = "ok", minutes_ago: int = 0
) -> str:
    record = str(uuid.uuid4())
    su.execute(
        "INSERT INTO m17_setup.maintenance_records (id, kind, started_at, finished_at, result, "
        "report) VALUES (%s, %s, now() - make_interval(mins => %s), "
        "now() - make_interval(mins => %s), %s, '{\"lines\": 1}')",
        (record, kind, minutes_ago, minutes_ago, result),
    )
    return record


def _advance_steps(install: Install, db: str, su: psycopg.Connection, last: int) -> None:
    """Steps 1 to ``last`` recorded the way the screens record them, as the operator -- step 6 by
    a passing runner check, its only writer."""
    for step in range(1, last + 1):
        if step == 6:
            _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(0)))
        else:
            _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, step, "done"))


def _at(seconds: int) -> datetime:
    """A check's start time, ``seconds`` after a fixed instant: the order is all that matters."""
    return datetime(2026, 11, 15, 12, 0, tzinfo=UTC) + timedelta(seconds=seconds)


# ------------------------------------------------------------------------- the tables themselves


def test_the_installation_tables_are_unreachable_by_every_application_role(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The whole point of the nine definers: no application role can read or write these rows.

    Every verb, not only ``SELECT`` -- a table nobody can read but anybody can insert into is the
    same fault one step along.
    """
    _plant_record(seeded)
    # The catalogue first, which is the direct form of the invariant: **no privilege at all**, of
    # any kind, on any of the three. A statement-level refusal alone would also be satisfied by a
    # role that holds a table grant and cannot enter the schema, which is one revoke away from
    # being a hole nobody notices.
    for role in APPLICATION_ROLES:
        for table in TABLES:
            held = [
                privilege
                for privilege in TABLE_PRIVILEGES
                if seeded.execute(
                    "SELECT has_table_privilege(%s, %s, %s)",
                    (role, f"m17_setup.{table}", privilege),
                ).fetchone()[0]
            ]
            assert held == [], (role, table, held)
        assert seeded.execute(
            "SELECT has_schema_privilege(%s, 'm17_setup', 'USAGE')", (role,)
        ).fetchall() == [(False,)], role
    # And the statements themselves, because a privilege matrix is a claim about the catalogue and
    # this is the thing a caller would actually run.
    for role in APPLICATION_ROLES:
        for table in TABLES:
            for sql in (
                f"SELECT * FROM m17_setup.{table}",
                f"DELETE FROM m17_setup.{table}",
                f"UPDATE m17_setup.{table} SET id = id",
                f"INSERT INTO m17_setup.{table} (id) VALUES (2)",
            ):
                exc = _refused(install, fresh_db, role, None, sql)
                assert exc.sqlstate == "42501", (role, sql)
    # And the control: the rows are there to be read, by the one role the contract names.
    assert _call(
        install, fresh_db, "oaf_maint", None, "SELECT count(*) FROM m17_setup.setup_state"
    )[0] == (1,)


def test_the_commands_role_writes_these_tables(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """``oaf_maint`` is the commands' own credential (ADR 0010 point 7a): it writes the setup link
    that ``first-boot`` prints and one row per command run.

    **And what its grants do not do.** Measured here rather than assumed: ``oaf_maint``
    **inherits** ``oaf_owner``, which owns these tables, so it can do anything in this schema --
    the migration's ``SELECT, INSERT, UPDATE`` to it states the interface the commands use and is
    **not a bound**. The bound that matters is the one on the application roles, in the test above.
    A reader who took the absent ``DELETE`` for a restriction would be wrong, so this asserts the
    privilege as the catalogue reports it.
    """
    _call(
        install,
        fresh_db,
        "oaf_maint",
        None,
        "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
        "token_expires_at = now() + interval '24 hours', token_purpose = 'first_run' WHERE id = 1",
        (LINK,),
    )
    assert _call(install, fresh_db, "oaf_app", None, CHECK, (LINK,)) == [(True,)]
    _call(
        install,
        fresh_db,
        "oaf_maint",
        None,
        "INSERT INTO m17_setup.maintenance_records (id, kind, started_at, finished_at, result) "
        "VALUES (gen_random_uuid(), 'backup', now(), now(), 'ok')",
    )
    assert seeded.execute(
        "SELECT g.rolname, a.inherit_option FROM pg_auth_members a "
        "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid "
        "WHERE m.rolname = 'oaf_maint' AND g.rolname = 'oaf_owner'"
    ).fetchall() == [("oaf_owner", True)]
    assert seeded.execute(
        "SELECT has_table_privilege('oaf_maint', 'm17_setup.maintenance_records', 'DELETE')"
    ).fetchall() == [(True,)]


def test_the_singleton_rows_cannot_be_doubled_and_the_steps_keep_their_shape(
    superuser: psycopg.Connection, fresh_db: str
) -> None:
    """The constraints behind the definers, checked where a definer is not the only writer:
    ``oaf_maint`` writes these tables too, so the table has to refuse a second row and a steps
    object that is not seven known steps."""
    for sql, args in (
        ("INSERT INTO m17_setup.setup_state (id, steps) VALUES (2, '{}')", ()),
        ("UPDATE m17_setup.setup_state SET steps = '{}'::jsonb WHERE id = 1", ()),
        (
            "UPDATE m17_setup.setup_state SET steps = jsonb_set(steps, ARRAY['1'], "
            '\'{"state": "maybe"}\') WHERE id = 1',
            (),
        ),
        (
            "UPDATE m17_setup.setup_state SET setup_token_hash = %s WHERE id = 1",
            ("not-a-hash",),
        ),
        # A hash with no expiry could never expire.
        ("UPDATE m17_setup.setup_state SET setup_token_hash = %s WHERE id = 1", ("1a" * 32,)),
    ):
        with pytest.raises((psycopg.errors.CheckViolation, psycopg.errors.UniqueViolation)):
            superuser.execute(sql, args)  # type: ignore[arg-type]
        superuser.rollback()


# ------------------------------------------------------------------------------- the setup link


def test_consume_setup_token_uses_a_link_once_for_the_purpose_it_was_printed_for(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    _issue(seeded, LINK)
    # The wrong purpose does not use it up, which is what lets the same link keep working for its
    # own purpose afterwards (contract section 7, the two cross-purpose cases).
    assert _call(install, db, "oaf_app", None, CONSUME, (LINK, "recovery")) == [(False,)]
    assert _call(install, db, "oaf_app", None, CHECK, (LINK,)) == [(True,)]
    # A link that was never issued, and a hash that is not one: false, and no effect.
    for presented in (OTHER_LINK, "not-a-hash", "F" * 64):
        assert _call(install, db, "oaf_app", None, CONSUME, (presented, "first_run")) == [(False,)]
    assert _call(install, db, "oaf_app", None, CHECK, (LINK,)) == [(True,)]
    # Its own purpose: once.
    assert _call(install, db, "oaf_app", None, CONSUME, (LINK, "first_run")) == [(True,)]
    assert _call(install, db, "oaf_app", None, CONSUME, (LINK, "first_run")) == [(False,)]
    assert _call(install, db, "oaf_app", None, CHECK, (LINK,)) == [(False,)]
    assert seeded.execute(
        "SELECT setup_token_hash, token_consumed_at IS NOT NULL FROM m17_setup.setup_state"
    ).fetchall() == [(None, True)]


def test_an_expired_link_is_neither_usable_nor_checkable(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """24 hours, contract section 1. The expiry is read from the row, so a link that was valid a
    moment ago is refused the moment it passes -- not when something notices."""
    _issue(seeded, LINK)
    assert _call(install, fresh_db, "oaf_app", None, CHECK, (LINK,)) == [(True,)]
    _expire(seeded)
    assert _call(install, fresh_db, "oaf_app", None, CHECK, (LINK,)) == [(False,)]
    assert _call(install, fresh_db, "oaf_app", None, CONSUME, (LINK, "first_run")) == [(False,)]


def test_the_setup_link_definers_admit_only_the_api_login(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A32 checks its caller; A33's wall is its EXECUTE grant, because two of its three grantees
    are definer owners that call it from inside their own bodies, where ``session_user`` is
    whatever logged in."""
    _issue(seeded, LINK)
    for role in [*(r for r in APPLICATION_ROLES if r != "oaf_app"), "oaf_maint", "admin"]:
        exc = _refused(install, fresh_db, role, None, CONSUME, (LINK, "first_run"))
        assert exc.sqlstate == "42501", role
        _no_token_in(exc, LINK)
    # The link is untouched by every refusal above.
    assert _call(install, fresh_db, "oaf_app", None, CHECK, (LINK,)) == [(True,)]


def test_check_setup_token_is_granted_to_the_two_definer_owners_that_call_it(
    superuser: psycopg.Connection, fresh_db: str
) -> None:
    """A33's grantees, read from the catalogue: ``oaf_tenancy`` (M2's tenant creation under a
    link) and ``oaf_vault_installation`` (M3's first master key). Both are ``NOLOGIN`` owner
    roles, so the grant is the only thing that can be observed about them from here, and it is
    what makes their late-bound calls work at all."""
    grantees = {
        row[0]
        for row in superuser.execute(
            "SELECT g.rolname FROM pg_proc p, aclexplode(p.proacl) a "
            "JOIN pg_roles g ON g.oid = a.grantee "
            "WHERE p.oid = 'oaf.check_setup_token(text)'::regprocedure "
            "AND a.privilege_type = 'EXECUTE'"
        ).fetchall()
    }
    assert grantees == {"oaf_owner", "oaf_app", "oaf_tenancy", "oaf_vault_installation"}
    assert superuser.execute(
        "SELECT has_function_privilege('oaf_worker', 'oaf.check_setup_token(text)', 'EXECUTE')"
    ).fetchall() == [(False,)]


# ------------------------------------------------------------------------------------- the steps


def test_record_setup_step_admits_the_link_for_the_first_two_steps_only(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """Contract section 2c: steps 1-2 under the setup link, later steps under an operator session.
    The first admin does not exist when steps 1 and 2 run, so there is no session to hold."""
    db = fresh_db
    _issue(seeded, LINK)
    for step in (1, 2):
        _call(install, db, "oaf_app", None, STEP, (LINK, step, "done"))
    assert _steps(seeded)["2"] == "done"
    # Step 3 under the link, with no operator credential: refused, and nothing recorded.
    exc = _refused(install, db, "oaf_app", None, STEP, (LINK, 3, "done"))
    assert exc.sqlstate == "42501"
    _no_token_in(exc, LINK)
    assert _steps(seeded)["3"] == "pending"
    # A plain user's session and the operator's api_key are not the operator either.
    for cred in (PLAIN_SESSION, OPERATOR_API_KEY):
        assert _refused(install, db, "oaf_app", cred, STEP, (None, 3, "done")).sqlstate == "42501"
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 3, "done"))
    assert _steps(seeded)["3"] == "done"


def test_the_steps_are_recorded_in_order_and_only_the_sign_in_step_is_skippable(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    out_of_order = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 3, "done"))
    assert (out_of_order.sqlstate, out_of_order.diag.message_primary) == (
        "P0001",
        "setup.step_out_of_order",
    )
    for step in (2, 3, 4, 6, 7):
        refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, step, "skipped"))
        assert (step, refused.diag.message_primary) == (step, "setup.step_not_skippable")
    _advance_steps(install, db, seeded, 4)
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 5, "skipped"))
    assert _steps(seeded)["5"] == "skipped"
    # A skipped step 5 is not pending, so step 6 is in turn; then the finish.
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(0)))
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    assert [_steps(seeded)[s] for s in "567"] == ["skipped", "done", "done"]


def test_a_step_that_is_not_a_step_is_refused_as_a_bad_request(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    for step, state in ((0, "done"), (8, "done"), (None, "done"), (1, "finished"), (1, None)):
        refused = _refused(
            install, fresh_db, "oaf_app", OPERATOR_SESSION, STEP, (None, step, state)
        )
        assert (step, state, refused.diag.message_primary) == (step, state, "request.validation")


def test_recording_step_seven_finishes_setup_and_invalidates_an_unused_link(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The finish is a single statement: ``completed_at`` stamped and the link cleared. A link
    printed before the finish and never used is refused afterwards, which is what stops a stale
    link reaching M1 and being answered there."""
    db = fresh_db
    _advance_steps(install, db, seeded, 6)
    _issue(seeded, LINK)
    before = _call(install, db, "oaf_app", None, CHECK, (LINK,))
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    assert (before, _call(install, db, "oaf_app", None, CHECK, (LINK,))) == ([(True,)], [(False,)])
    row = seeded.execute(
        "SELECT completed_at IS NOT NULL, setup_token_hash, token_consumed_at IS NOT NULL "
        "FROM m17_setup.setup_state"
    ).fetchall()
    assert row == [(True, None, True)]
    # Nothing is recorded after the finish, by anybody.
    after = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 5, "done"))
    assert after.diag.message_primary == "setup.already_completed"


def test_the_finish_needs_the_steps_before_it(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """Step 7 asked for too early is ``setup.step_incomplete`` and not ``step_out_of_order``:
    that is the code contract section 3 gives ``finishSetup``, and the route answers the same."""
    db = fresh_db
    _advance_steps(install, db, seeded, 4)
    refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    assert refused.diag.message_primary == "setup.step_incomplete"
    assert _steps(seeded)["7"] == "pending"


# ----------------------------------------------------------------------------------- the origins


def test_write_install_settings_admits_the_operator_or_a_valid_link(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    _issue(seeded, LINK)
    # No authority at all, and a link that is not valid: refused, nothing written.
    for args in ((API_ORIGIN, [UI_ORIGIN], None), (API_ORIGIN, [UI_ORIGIN], OTHER_LINK)):
        assert _refused(install, db, "oaf_app", None, WRITE, args).sqlstate == "42501"
    assert _call(install, db, "oaf_app", None, ORIGINS) == [("", [])]
    # Under the link: the first admin's own path.
    _call(install, db, "oaf_app", None, WRITE, (API_ORIGIN, [UI_ORIGIN], LINK))
    assert _call(install, db, "oaf_app", None, ORIGINS) == [(API_ORIGIN, [UI_ORIGIN])]
    # Under the operator's session: the settings screen's.
    _call(
        install,
        db,
        "oaf_app",
        OPERATOR_SESSION,
        WRITE,
        ("https://api.example.org", ["https://ui.example.org"], None),
    )
    assert _call(install, db, "oaf_app", None, ORIGINS) == [
        ("https://api.example.org", ["https://ui.example.org"])
    ]
    # A link does not survive the write to be reused as authority for a second one... it does:
    # A35 only checks it (A32 is what uses one up), which is why the route that creates the first
    # admin consumes it in the same transaction as the rows.
    assert _call(install, db, "oaf_app", None, CHECK, (LINK,)) == [(True,)]


def test_write_install_settings_refuses_an_address_that_is_not_an_origin(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The wall, over the four shapes contract section 7 names and three more. The same table is
    run through the Python grammar in ``tests/m17/test_origins.py``; the two must agree."""
    db = fresh_db
    _call(install, db, "oaf_app", OPERATOR_SESSION, WRITE, (API_ORIGIN, [UI_ORIGIN], None))
    for bad in (
        f"{UI_ORIGIN}/setup",
        "ui.example.com",
        "*",
        f"{UI_ORIGIN}/",
        "HTTPS://UI.EXAMPLE.COM",
        "https://ui.example.com:99999",
        "ftp://ui.example.com",
        "https://user:pw@ui.example.com",
    ):
        for args in ((API_ORIGIN, [bad], None), (bad, [UI_ORIGIN], None)):
            refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, WRITE, args)
            assert (bad, refused.diag.message_primary) == (bad, "setup.origin_invalid")
    # Nothing above changed what was recorded.
    assert _call(install, db, "oaf_app", None, ORIGINS) == [(API_ORIGIN, [UI_ORIGIN])]
    # A NULL element and too many origins are a bad request rather than a bad address.
    for args in (
        (API_ORIGIN, [None], None),
        (API_ORIGIN, [UI_ORIGIN] * 33, None),
        (None, [UI_ORIGIN], None),
    ):
        refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, WRITE, args)
        assert refused.diag.message_primary == "request.validation"


def test_read_public_origins_answers_one_row_before_anything_is_recorded(
    install: Install, fresh_db: str
) -> None:
    """M12's CORS and M1's cookie rules read this on a fresh install, so it must answer a row.
    An empty origin is what "nothing recorded" looks like; no row at all would be an exception on
    the request path."""
    assert _call(install, fresh_db, "oaf_app", None, ORIGINS) == [("", [])]
    assert _call(install, fresh_db, "oaf_auth", None, ORIGINS) == [("", [])]
    # The grant is the wall: every application login that is not named is refused. ``oaf_maint``
    # and the cluster administrator are not on the list and still reach it -- the first inherits
    # ``oaf_owner``, which owns the function, and the second is a superuser. Neither is a hole
    # this migration opened, and asserting a refusal for them would have been asserting something
    # false about the roster.
    for role in ("oaf_worker", "oaf_notify", "oaf_files", "oaf_vault_service"):
        assert _refused(install, fresh_db, role, None, ORIGINS).sqlstate == "42501", role
    assert _call(install, fresh_db, "oaf_maint", None, ORIGINS) == [("", [])]


# --------------------------------------------------------------------------- status and warnings


def test_read_setup_status_names_no_user_tenant_or_token(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    _issue(seeded, LINK)
    _call(install, db, "oaf_app", None, WRITE, (API_ORIGIN, [UI_ORIGIN], LINK))
    status = _call(install, db, "oaf_app", None, STATUS)[0][0]
    assert set(status) == {"open", "steps", "origins", "completed_at"}
    assert status["open"] is True and status["completed_at"] is None
    assert [row["step"] for row in status["steps"]] == [1, 2, 3, 4, 5, 6, 7]
    assert {row["state"] for row in status["steps"]} == {"pending"}
    text = str(status)
    for planted in (LINK, OPERATOR_USER, OPERATOR_WS, OPERATOR_SESSION, "op@example.test"):
        assert planted not in text, planted


def test_read_install_checks_reports_setup_unfinished_and_a_backup_that_failed(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The two warnings this schema can answer. The origin warnings are the service's, computed
    once from the recorded pair (``tests/m17/test_origins.py``)."""
    db = fresh_db
    codes = [c["code"] for c in _call(install, db, "oaf_app", None, CHECKS)[0][0]]
    assert codes == ["setup_unfinished"]
    # The newest backup decides, and anything that is not ``ok`` is a failure -- so a result
    # nobody expected warns rather than passing quietly.
    _plant_record(seeded, "backup", "failed", minutes_ago=10)
    assert [c["code"] for c in _call(install, db, "oaf_app", None, CHECKS)[0][0]] == [
        "last_backup_failed",
        "setup_unfinished",
    ]
    _plant_record(seeded, "backup", "ok", minutes_ago=1)
    assert [c["code"] for c in _call(install, db, "oaf_app", None, CHECKS)[0][0]] == [
        "setup_unfinished"
    ]
    # A failed run of another kind is not a failed backup.
    _plant_record(seeded, "upgrade_check", "failed")
    assert [c["code"] for c in _call(install, db, "oaf_app", None, CHECKS)[0][0]] == [
        "setup_unfinished"
    ]
    _advance_steps(install, db, seeded, 6)
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    assert _call(install, db, "oaf_app", None, CHECKS)[0][0] == []
    # Every message key is the code it belongs to, which is what the UI looks up.
    _plant_record(seeded, "backup", "failed", minutes_ago=0)
    assert _call(install, db, "oaf_app", None, CHECKS)[0][0] == [
        {"code": "last_backup_failed", "message_key": "install_check.last_backup_failed"}
    ]


# ----------------------------------------------------------------------- the maintenance records


def test_the_maintenance_reads_are_refused_to_everyone_but_the_operator(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    record = _plant_record(seeded)
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY):
        assert _refused(install, db, "oaf_app", cred, LIST, (None, 50, None)).sqlstate == "42501"
        assert _refused(install, db, "oaf_app", cred, GET, (record,)).sqlstate == "42501"
    for role in [*(r for r in APPLICATION_ROLES if r != "oaf_app"), "oaf_maint", "admin"]:
        assert _refused(install, db, role, None, LIST, (None, 50, None)).sqlstate == "42501", role
    rows = _call(install, db, "oaf_app", OPERATOR_SESSION, LIST, (None, 50, None))[0][0]
    assert [r["kind"] for r in rows] == ["backup"]
    one = _call(install, db, "oaf_app", OPERATOR_SESSION, GET, (record,))[0][0]
    assert one["id"] == record and one["report"] == {"lines": 1}
    # A record that is not there is NULL, which the route answers as maintenance.not_found.
    assert _call(install, db, "oaf_app", OPERATOR_SESSION, GET, (str(uuid.UUID(int=0)),)) == [
        (None,)
    ]


def test_the_records_page_newest_first_and_a_cursor_that_cannot_be_placed_is_refused(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    oldest = _plant_record(seeded, "backup", "ok", minutes_ago=30)
    middle = _plant_record(seeded, "restore", "ok", minutes_ago=20)
    newest = _plant_record(seeded, "backup", "failed", minutes_ago=10)
    page = _call(install, db, "oaf_app", OPERATOR_SESSION, LIST, (None, 2, None))[0][0]
    assert [r["id"] for r in page] == [newest, middle]
    rest = _call(install, db, "oaf_app", OPERATOR_SESSION, LIST, (None, 2, uuid.UUID(middle).hex))[
        0
    ][0]
    assert [r["id"] for r in rest] == [oldest]
    # The kind filter, and the vocabulary it accepts.
    only_backups = _call(install, db, "oaf_app", OPERATOR_SESSION, LIST, ("backup", 50, None))[0][0]
    assert [r["id"] for r in only_backups] == [newest, oldest]
    for kind, lim, cursor, code in (
        ("not_a_kind", 50, None, "request.validation"),
        (None, 0, None, "request.validation"),
        (None, 202, None, "request.validation"),
        (None, 50, "nonsense", "request.bad_cursor"),
        (None, 50, uuid.UUID(int=0).hex, "request.bad_cursor"),
    ):
        refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, LIST, (kind, lim, cursor))
        assert (kind, lim, cursor, refused.diag.message_primary) == (kind, lim, cursor, code)


def test_the_origin_grammar_in_the_definer_is_the_one_in_the_module(
    superuser: psycopg.Connection,
) -> None:
    """A35's pattern and ``origins.ORIGIN_PATTERN`` are the same text, read from the live function
    body rather than from the migration file: the wall and the early refusal must not drift, and
    the thing that matters is what the database is actually running."""
    body = superuser.execute(
        "SELECT prosrc FROM pg_proc WHERE oid = "
        "'oaf.write_install_settings(text, text[], text)'::regprocedure"
    ).fetchone()
    assert body is not None
    assert f"'^{ORIGIN_PATTERN}$'" in body[0]


# --------------------------------------------------------- what a link may and may not authorise


def test_a_recovery_link_cannot_record_a_step_or_rewrite_the_origins(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A33 ignores the purpose by design -- M2 and M3 ask it during first run -- so A34 and A35
    check the purpose themselves against the row they lock.

    A recovery link is printed **after** setup is finished, for one operation: resetting the
    operator's password. Admitting it here would let its holder rewrite the origins the whole
    installation trusts, with no operator credential, which is the one thing the operator routes
    exist to prevent.
    """
    db = fresh_db
    _issue(seeded, LINK, purpose="recovery")
    # A33 says yes, because that is what A33 is for.
    assert _call(install, db, "oaf_app", None, CHECK, (LINK,)) == [(True,)]
    for sql, args in (
        (STEP, (LINK, 1, "done")),
        (WRITE, (API_ORIGIN, [UI_ORIGIN], LINK)),
    ):
        exc = _refused(install, db, "oaf_app", None, sql, args)
        assert exc.sqlstate == "42501", sql
        _no_token_in(exc, LINK)
    assert _steps(seeded)["1"] == "pending"
    assert _call(install, db, "oaf_app", None, ORIGINS) == [("", [])]
    # The same link, for the purpose it was printed for, is still usable afterwards.
    assert _call(install, db, "oaf_app", None, CONSUME, (LINK, "recovery")) == [(True,)]


def test_a_first_run_link_authorises_nothing_once_setup_is_finished(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A link printed before the finish and never used: the finish clears the one in the row, and
    a link planted afterwards is refused by the purpose and completion checks rather than being
    taken for a first-run authority on a finished install."""
    db = fresh_db
    _advance_steps(install, db, seeded, 6)
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    _issue(seeded, LINK)  # as if a command printed one after the finish
    for sql, args in ((STEP, (LINK, 1, "done")), (WRITE, (API_ORIGIN, [UI_ORIGIN], LINK))):
        exc = _refused(install, db, "oaf_app", None, sql, args)
        assert exc.sqlstate == "42501", sql
    assert _call(install, db, "oaf_app", None, ORIGINS) == [("", [])]


def test_the_finish_needs_the_runner_check_step(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """Phase 2 (oaf-api#33, m17 ``0005``): step 6 joins the finish's requirement, so with steps
    1-5 recorded and step 6 pending the finish is ``setup.step_incomplete`` and nothing moves.

    The positive half is what makes the refusal mean something: the same call succeeds the moment
    a passing check is recorded, so the refusal is about step 6 and not about the caller or the row.
    """
    db = fresh_db
    _advance_steps(install, db, seeded, 5)
    refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    assert refused.diag.message_primary == "setup.step_incomplete"
    assert (_steps(seeded)["6"], _steps(seeded)["7"]) == ("pending", "pending")
    assert seeded.execute("SELECT completed_at FROM m17_setup.setup_state").fetchall() == [(None,)]
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(0)))
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    assert (_steps(seeded)["6"], _steps(seeded)["7"]) == ("done", "done")


def test_step_six_is_written_by_the_runner_check_alone(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A34 refuses step 6 in every state, so nothing but the runner check's writer -- which orders
    results by when their check started -- can say what step 6 is."""
    db = fresh_db
    _advance_steps(install, db, seeded, 5)
    refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 6, "done"))
    assert refused.diag.message_primary == "setup.step_incomplete"
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(0)))
    again = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 6, "done"))
    assert again.diag.message_primary == "setup.step_incomplete"


def test_the_latest_check_decides_step_six_until_the_finish(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A pass, then a failure: step 6 goes back to pending and the finish is refused -- the finish
    cannot rest on a pass the runner has since contradicted. A pass again re-opens it."""
    db = fresh_db
    _advance_steps(install, db, seeded, 5)
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(0)))
    assert _steps(seeded)["6"] == "done"
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (False, _at(10)))
    assert _steps(seeded)["6"] == "pending"
    refused = _refused(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    assert refused.diag.message_primary == "setup.step_incomplete"
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(20)))
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 7, "done"))
    # After the finish nothing is recorded, a failing check included.
    after = _refused(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (False, _at(30)))
    assert after.diag.message_primary == "setup.already_completed"
    assert (_steps(seeded)["6"], _steps(seeded)["7"]) == ("done", "done")


def test_of_two_overlapping_checks_the_later_started_one_decides(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """Results arrive in completion order, which is not start order. An older-started result
    arriving last is ignored, whichever way it points; one started at the same instant as the
    recorded one is older too (not newer), so a replay cannot flip the step."""
    db = fresh_db
    _advance_steps(install, db, seeded, 5)
    # The later-started check fails and lands first; the earlier one's pass lands after it.
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (False, _at(10)))
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(5)))
    assert _steps(seeded)["6"] == "pending"
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(10)))
    assert _steps(seeded)["6"] == "pending"
    # And the other way round: a newer pass, then an older failure.
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(30)))
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (False, _at(20)))
    assert _steps(seeded)["6"] == "done"


def test_the_runner_check_writer_admits_only_the_operator_in_its_turn(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    for cred in (PLAIN_SESSION, OPERATOR_API_KEY, None):
        refused = _refused(install, db, "oaf_app", cred, RUNNER, (True, _at(0)))
        assert (cred, refused.sqlstate) == (cred, "42501")
    _advance_steps(install, db, seeded, 4)
    early = _refused(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(0)))
    assert early.diag.message_primary == "setup.step_out_of_order"
    assert _steps(seeded)["6"] == "pending"
    _call(install, db, "oaf_app", OPERATOR_SESSION, STEP, (None, 5, "done"))
    _call(install, db, "oaf_app", OPERATOR_SESSION, RUNNER, (True, _at(0)))
    assert _steps(seeded)["6"] == "done"


def test_an_expired_link_is_refused_by_the_clock_and_not_by_the_transaction_s_start(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """``now()`` is the transaction's start time, so a transaction that opened before a link
    expired would admit it however long it then waited. The expiry is compared against
    ``clock_timestamp()`` instead -- the same fault and the same fix as M1's session deadlines
    (oaf-api#170).

    Driven by holding one transaction open across the expiry, which is what a lock wait is.
    """
    db = fresh_db
    seeded.execute(
        "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
        "token_expires_at = now() + interval '1 second', token_purpose = 'first_run' WHERE id = 1",
        (LINK,),
    )
    seeded.commit()
    with _connect(install, db, "oaf_app") as conn:
        # Fixes this transaction's now() before the link expires, then waits past it.
        started = conn.execute("SELECT now(), clock_timestamp()").fetchone()
        assert started is not None
        conn.execute("SELECT pg_sleep(2)")
        same_now = conn.execute("SELECT now()").fetchone()
        assert same_now is not None and same_now[0] == started[0]  # control: now() did not move
        assert conn.execute(CHECK, (LINK,)).fetchall() == [(False,)]
        assert conn.execute(CONSUME, (LINK, "first_run")).fetchall() == [(False,)]
        conn.rollback()
    # And the refusal did not clear the link -- read as the one role that can read the table.
    assert seeded.execute(
        "SELECT setup_token_hash IS NOT NULL FROM m17_setup.setup_state WHERE id = 1"
    ).fetchall() == [(True,)]


# ------------------------------------------------------------------- the bounds, and their edges


def test_the_most_origins_this_install_records_are_recorded(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """32 origins of the full 300 characters: accepted, because the column's bound on the joined
    string counts the separators.

    Without that, the longest permitted set would pass A35's per-origin check and then violate a
    table constraint -- an unexpected database error in place of a declared refusal, with the
    origins in the database's own detail line.
    """
    db = fresh_db

    def origin_of_300(label: str) -> str:
        host = f"{label}." + "a" * (300 - len("https://") - len(f"{label}.") - len(".example.com"))
        return f"https://{host}.example.com"

    longest = origin_of_300("x")
    many = [origin_of_300(f"n{n}") for n in range(32)]
    assert len(longest) == 300
    assert {len(o) for o in many} == {300} and len(many) == 32
    # The case this is for: the column bounds the **joined** string, and 32 origins of 300
    # characters join with 31 spaces into 9,631 -- so a bound of 32 x 300 would refuse the
    # longest set both validators admit. Asserted here, because a shorter set does not reach it.
    assert len(" ".join(many)) == 32 * 300 + 31 == 9631
    _call(install, db, "oaf_app", OPERATOR_SESSION, WRITE, (longest, many, None))
    recorded = _call(install, db, "oaf_app", None, ORIGINS)
    assert recorded == [(longest, many)]
    # One more than the most is a declared refusal, not a constraint violation.
    refused = _refused(
        install, db, "oaf_app", OPERATOR_SESSION, WRITE, (longest, [*many, many[0]], None)
    )
    assert refused.diag.message_primary == "request.validation"


def test_a_maintenance_report_that_is_not_an_object_is_refused_at_the_write(
    superuser: psycopg.Connection, fresh_db: str
) -> None:
    """The route serves ``report`` as an object, so the column holds one.

    A command that stored an array or a string instead would make a row the read cannot
    serialise, and the validation error would carry the row's own contents -- which is how an
    address inside a report reaches a log. Refused where it is written.
    """
    for report in ('["user@example.test"]', '"a string"', "42", "true"):
        with pytest.raises(psycopg.errors.CheckViolation):
            superuser.execute(
                "INSERT INTO m17_setup.maintenance_records (id, kind, started_at, finished_at, "
                "result, report) VALUES (gen_random_uuid(), 'backup', now(), now(), 'ok', %s)",
                (report,),
            )
        superuser.rollback()
    superuser.execute(
        "INSERT INTO m17_setup.maintenance_records (id, kind, started_at, finished_at, result, "
        "report) VALUES (gen_random_uuid(), 'backup', now(), now(), 'ok', %s)",
        ('{"lines": 1}',),
    )
    superuser.commit()
