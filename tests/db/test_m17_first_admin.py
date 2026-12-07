# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A131, A132 and A135: the first admin's rows, operator recovery, and the purpose check.

Contract M17 sections 2c and 3; M01 section 2, ``SetupHooks`` (oaf-api#242). The three functions
are driven **in both directions**: the caller each one admits gets the documented effect, and
every other caller and every other input is refused with nothing written. A suite that asserted
only the refusals could not tell a definer that refuses the right callers from one that refuses
everybody.

**A131 is driven the way the route composes it** -- M2's ``create_personal_tenant`` and then A131,
on one ``oaf_app`` connection in one transaction -- because that composition is the thing under
test: A131 answers the membership M2's A3 wrote, and refuses unless the tenant it reads was created
by **this** transaction for **this** user. The tenant key is not created here; that is M2's Python
service, and nothing A131 does depends on it.

**The negative control for each body's own ``session_user`` check is the cluster administrator**,
which bypasses ``EXECUTE`` entirely: every other login is stopped by the grants first (``permission
denied``), so a superuser call is the only way to reach the check inside and show it refuses. Both
directions matter -- the grants alone would admit any future grantee, and the body alone would
admit any role somebody granted ``EXECUTE`` to.

Setup links are planted as their sha256, the only form of a link this installation stores, and
``_no_secret_in`` checks that no refusal carries a link, a password hash or a handoff hash back.
"""

import uuid

import psycopg
import pytest

from oaf_api.db.guard.manifest import SETUP_WRITER
from tests.dbsupport import admin

from .conftest import Install

FIRST_ADMIN = str(uuid.UUID(int=0x2420))
PLAIN_USER = str(uuid.UUID(int=0x2421))
PLAIN_WS = str(uuid.UUID(int=0x2422))
PLAIN_SESSION = "e4" * 32

# Hex with a letter in it, so ``LINK.upper()`` is a different string: the case-folding row of the
# malformed-argument table proves nothing against an all-digit value, which is its own uppercase.
LINK = "1a" * 32
OTHER_LINK = "2b" * 32
# Planted test values, never a real hash: the two 64-hex arguments A131 and A132 validate, and a
# password hash whose only property under test is that it is non-empty text.
VERIFIER = "ab" * 32
HANDOFF = "cd" * 32
OTHER_HANDOFF = "ef" * 32
PASSWORD_HASH = "$argon2id$v=19$m=65536,t=3,p=4$planted$planted-not-a-real-hash"
NEW_PASSWORD_HASH = PASSWORD_HASH + "-2"

CHECK_FOR = "SELECT oaf.check_setup_token(%s, %s)"
CONSUME = "SELECT oaf.consume_setup_token(%s, %s)"
CREATE_TENANT = (
    "SELECT tenant_id, lifecycle_id FROM m02_tenancy.create_personal_tenant(%s, %s, %s, %s)"
)
CREATE_FIRST_ADMIN = (
    "SELECT user_id, membership_id FROM oaf.create_first_admin_rows(%s, %s, %s, %s, %s, %s, %s, %s)"
)
RESET_OPERATOR = "SELECT oaf.reset_operator_rows(%s, %s, %s, %s, %s)"

SECRETS = (LINK, OTHER_LINK, VERIFIER, HANDOFF, PASSWORD_HASH, NEW_PASSWORD_HASH)


# ------------------------------------------------------------------------------------ helpers


def _issue(
    su: psycopg.Connection,
    token_hash: str = LINK,
    purpose: str = "first_run",
    *,
    finished: bool | None = None,
) -> None:
    """A setup link as ``first-boot`` or ``setup-link`` writes it: the hash, its times, its
    purpose. Nothing here writes a link in clear, because the install never stores one.

    ``setup-link`` prints a ``recovery`` link only once setup is finished, and A135 now holds a
    recovery link to that (contract M17 section 1), so a recovery link is issued on a finished
    install unless ``finished=False`` asks for the state the command never writes.
    """
    done = purpose == "recovery" if finished is None else finished
    su.execute(
        "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
        "token_expires_at = now() + interval '24 hours', token_purpose = %s, "
        "token_consumed_at = NULL, "
        "completed_at = CASE WHEN %s THEN COALESCE(completed_at, now()) END WHERE id = 1",
        (token_hash, purpose, done),
    )


def _expire(su: psycopg.Connection) -> None:
    """The database clock cannot be moved, so the link's own times move back instead."""
    su.execute(
        "UPDATE m17_setup.setup_state SET token_created_at = now() - interval '25 hours', "
        "token_expires_at = now() - interval '1 hour' WHERE id = 1"
    )


def _finish(su: psycopg.Connection) -> None:
    su.execute("UPDATE m17_setup.setup_state SET completed_at = now() WHERE id = 1")


def _app(install: Install, db: str) -> psycopg.Connection:
    """The API's own login, with no credential in scope -- the first-run path carries none."""
    conn = psycopg.connect(install.url("oaf_app", db))
    conn.autocommit = False
    return conn


def _as(install: Install, db: str, role: str) -> psycopg.Connection:
    if role == "admin":
        conn = admin(db)
        conn.autocommit = False
        return conn
    conn = psycopg.connect(install.url(role, db))
    conn.autocommit = False
    return conn


def _first_admin(
    conn: psycopg.Connection,
    *,
    user: str = FIRST_ADMIN,
    email: str = "op@example.test",
    name: str = "Operator",
    language: str = "en",
    password_hash: str = PASSWORD_HASH,
    verifier: str = VERIFIER,
    handoff: str = HANDOFF,
    token: str | None = LINK,
) -> tuple[object, object]:
    row = conn.execute(
        CREATE_FIRST_ADMIN,
        (user, email, name, language, password_hash, verifier, handoff, token),
    ).fetchone()
    assert row is not None
    return row[0], row[1]


def _with_workspace(
    conn: psycopg.Connection, *, user: str = FIRST_ADMIN, token: str | None = LINK
) -> None:
    """M2's half of ``createFirstAdmin``'s transaction (A56, the ``setup`` path)."""
    conn.execute(CREATE_TENANT, ("Operator", "en", user, token))


def _no_secret_in(exc: psycopg.Error, *secrets: str) -> None:
    message = " ".join(
        part or ""
        for part in (exc.diag.message_primary, exc.diag.message_detail, exc.diag.message_hint)
    )
    for secret in secrets or SECRETS:
        assert secret not in message, message


def _code(exc: psycopg.Error) -> tuple[str | None, str | None]:
    """The SQLSTATE and the message, which is the contract's error code for a ``P0001``."""
    return exc.sqlstate, exc.diag.message_primary


def _plant_plain_user(su: psycopg.Connection) -> None:
    su.execute(
        "INSERT INTO m01_identity.users (id, email, name, email_verified_at) "
        "VALUES (%s, 'plain@example.test', 'Q', now())",
        (PLAIN_USER,),
    )


def _plant_operator(su: psycopg.Connection) -> None:
    """An operator with a live session, a refresh family, a second step and two-factor on.

    Everything a recovery is required to take away, planted as the cluster administrator: A132's
    job is to remove them, so a test that planted none could not tell it apart from a no-op.
    """
    su.execute(
        "INSERT INTO m01_identity.users (id, email, name, password_hash, email_verified_at) "
        "VALUES (%s, 'op@example.test', 'P', %s, now())",
        (FIRST_ADMIN, PASSWORD_HASH),
    )
    su.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (FIRST_ADMIN,))
    su.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, expires_at) "
        "VALUES (%s, %s, 'session', %s, 'password', now() + interval '1 hour')",
        ("a2" * 32, PLAIN_WS, FIRST_ADMIN),
    )
    su.execute(
        "INSERT INTO m01_identity.refresh_tokens (hash, user_id, family_id, idle_expires_at, "
        "absolute_expires_at, auth_time, auth_method) VALUES (%s, %s, gen_random_uuid(), "
        "now() + interval '1 day', now() + interval '7 days', now(), 'password')",
        ("b2" * 32, FIRST_ADMIN),
    )
    su.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, installation_key_version, "
        "enrolled_at) VALUES (%s, %s, 1, now())",
        (FIRST_ADMIN, b"planted-sealed-seed"),
    )
    su.execute(
        "INSERT INTO m01_identity.second_factor_attempts (user_id, attempt_hash, auth_method) "
        "VALUES (%s, %s, 'password')",
        (FIRST_ADMIN, "c2" * 32),
    )


def _operator_state(su: psycopg.Connection) -> tuple[object, int, int, int, int]:
    """What a recovery changes, read back as five facts rather than one."""
    row = su.execute(
        "SELECT (SELECT password_hash FROM m01_identity.users WHERE id = %(u)s), "
        "(SELECT count(*) FROM oaf.credentials "
        "  WHERE kind = 'session' AND subject_id = %(u)s AND NOT revoked), "
        "(SELECT count(*) FROM m01_identity.refresh_tokens "
        "  WHERE user_id = %(u)s AND NOT revoked), "
        "(SELECT count(*) FROM m01_identity.two_factor WHERE user_id = %(u)s), "
        "(SELECT count(*) FROM m01_identity.second_factor_attempts "
        "  WHERE user_id = %(u)s AND consumed_at IS NULL)",
        {"u": FIRST_ADMIN},
    ).fetchone()
    assert row is not None
    return row[0], int(row[1]), int(row[2]), int(row[3]), int(row[4])


def _handoffs(su: psycopg.Connection) -> list[tuple[object, ...]]:
    row = su.execute(
        "SELECT handoff_code_hash, verifier_hash, provider, user_id, state, "
        "handoff_issued_at IS NOT NULL, handoff_used_at IS NULL "
        "FROM m01_identity.login_attempts ORDER BY handoff_issued_at, handoff_code_hash"
    ).fetchall()
    return list(row)


def _link_live(su: psycopg.Connection) -> bool:
    row = su.execute(
        "SELECT setup_token_hash IS NOT NULL FROM m17_setup.setup_state WHERE id = 1"
    ).fetchone()
    assert row is not None
    return bool(row[0])


# --------------------------------------------------------------------- A135, the purpose check


@pytest.mark.parametrize(
    ("purpose", "asked", "expected"),
    [
        ("first_run", "first_run", True),
        ("first_run", "recovery", False),
        ("recovery", "recovery", True),
        ("recovery", "first_run", False),
    ],
)
def test_check_setup_token_answers_only_for_the_purpose_the_link_was_printed_for(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    purpose: str,
    asked: str,
    expected: bool,
) -> None:
    """The whole reason A135 exists beside A33: A33 ignores the purpose, and the two first-run
    routes cannot (contract M17 section 2c)."""
    _issue(superuser, LINK, purpose)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        row = conn.execute(CHECK_FOR, (LINK, asked)).fetchone()
    assert row is not None
    assert row[0] is expected


@pytest.mark.parametrize(
    ("token", "purpose"),
    [
        (None, "first_run"),
        (LINK, None),
        ("not-a-hash", "first_run"),
        (LINK[:63], "first_run"),
        (LINK.upper(), "first_run"),
        (LINK, "someone_elses_purpose"),
    ],
)
def test_check_setup_token_answers_false_for_a_malformed_argument_and_never_raises(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    token: str | None,
    purpose: str | None,
) -> None:
    """As A32 and A33 do: a value that is not a token is not a token, and raising instead would
    hand whoever is guessing links a way to tell a malformed guess from a wrong one."""
    _issue(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        row = conn.execute(CHECK_FOR, (token, purpose)).fetchone()
    assert row is not None
    assert row[0] is False


def test_check_setup_token_answers_false_for_a_wrong_an_expired_and_a_consumed_link(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    _issue(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        wrong = conn.execute(CHECK_FOR, (OTHER_LINK, "first_run")).fetchone()
        assert wrong is not None and wrong[0] is False
        used = conn.execute(CONSUME, (LINK, "first_run")).fetchone()
        assert used is not None and used[0] is True
        after = conn.execute(CHECK_FOR, (LINK, "first_run")).fetchone()
        assert after is not None and after[0] is False
        conn.commit()
    _issue(superuser)
    _expire(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        stale = conn.execute(CHECK_FOR, (LINK, "first_run")).fetchone()
    assert stale is not None and stale[0] is False


def test_check_setup_token_answers_a_recovery_link_only_after_the_finish(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """A135 for ``recovery`` requires ``completed_at`` (contract M17 section 1: a recovery link
    exists after ``finishSetup``). The same link on an open install -- a row ``setup-link`` never
    writes -- answers ``false``; once the install is finished it answers ``true``."""
    _issue(superuser, LINK, "recovery", finished=False)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        row = conn.execute(CHECK_FOR, (LINK, "recovery")).fetchone()
    assert row is not None and row[0] is False
    _finish(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        row = conn.execute(CHECK_FOR, (LINK, "recovery")).fetchone()
    assert row is not None and row[0] is True


@pytest.mark.parametrize("role", ["oaf_worker", "oaf_auth", "oaf_vault_service"])
def test_check_setup_token_is_refused_to_every_login_but_the_api(
    install: Install, fresh_db: str, superuser: psycopg.Connection, role: str
) -> None:
    """A135 checks no caller and its ``EXECUTE`` grants are the wall, as A33's are: ``oaf_app``
    asks it directly and ``oaf_setup_writer`` asks it from inside A131, where ``session_user`` is
    still whatever logged in."""
    _issue(superuser)
    superuser.commit()
    with _as(install, fresh_db, role) as conn, pytest.raises(psycopg.Error) as caught:
        conn.execute(CHECK_FOR, (LINK, "first_run"))
    assert caught.value.sqlstate == "42501"
    assert (caught.value.diag.message_primary or "").startswith("permission denied")


# ------------------------------------------------------------------------- A131, the first admin


def test_create_first_admin_rows_writes_the_user_the_operator_and_the_handoff(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    _issue(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        _with_workspace(conn)
        user_id, membership_id = _first_admin(conn)
        conn.commit()
    assert str(user_id) == FIRST_ADMIN
    # The membership A3 wrote inside M2's call, answered by A131 -- the one field of
    # ``FirstAdmin`` that cannot come from A131's own writes.
    owner = superuser.execute(
        "SELECT id, role FROM oaf.memberships WHERE user_id = %s", (FIRST_ADMIN,)
    ).fetchone()
    assert owner is not None
    assert (str(membership_id), owner[1]) == (str(owner[0]), "owner")
    row = superuser.execute(
        "SELECT email, name, language, password_hash, email_verified_at IS NOT NULL, "
        "disabled_at IS NULL FROM m01_identity.users WHERE id = %s",
        (FIRST_ADMIN,),
    ).fetchone()
    # No email verification: holding the setup link is proof of control of the server
    # (contract M17 section 3, ``test_first_admin_needs_no_email_verification``).
    assert row == ("op@example.test", "Operator", "en", PASSWORD_HASH, True, True)
    operators = superuser.execute("SELECT user_id FROM m01_identity.operators").fetchall()
    assert operators == [(uuid.UUID(FIRST_ADMIN),)]
    methods = superuser.execute(
        "SELECT user_id, provider, subject FROM m01_identity.login_methods"
    ).fetchall()
    assert methods == [(uuid.UUID(FIRST_ADMIN), "password", "op@example.test")]
    attempts = _handoffs(superuser)
    assert len(attempts) == 1
    stored_code, stored_verifier, provider, attempt_user, state, issued, unused = attempts[0]
    assert (stored_code, stored_verifier, provider) == (HANDOFF, VERIFIER, "password")
    assert (str(attempt_user), issued, unused) == (FIRST_ADMIN, True, True)
    # The OAuth ``state`` column is NOT NULL and there is no redirect here, so A131 writes a value
    # of its own rather than reusing a secret: it is not the handoff code and not the verifier.
    assert state not in {HANDOFF, VERIFIER, PASSWORD_HASH}


def test_create_first_admin_rows_leaves_the_link_for_its_caller_to_spend(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """A131 **does not** consume the link, and that is deliberate (unlike A132, which does).

    M2's tenant creation and A35 each validate the presented link against the row they read, so a
    link consumed before them would refuse the very transaction that consumed it. The route spends
    it last, through A32. Measured here: after A131 the link is still live, and A32 then spends it
    exactly once.
    """
    _issue(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        _with_workspace(conn)
        _first_admin(conn)
        still = conn.execute(CHECK_FOR, (LINK, "first_run")).fetchone()
        assert still is not None and still[0] is True
        spent = conn.execute(CONSUME, (LINK, "first_run")).fetchone()
        assert spent is not None and spent[0] is True
        again = conn.execute(CONSUME, (LINK, "first_run")).fetchone()
        assert again is not None and again[0] is False
        conn.commit()
    assert _link_live(superuser) is False


def test_create_first_admin_rows_refused_once_any_user_exists(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Any user, not only an operator (ruled 2026-10-31): a sign-up that reached the install
    before the first admin is enough."""
    _issue(superuser)
    _plant_plain_user(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        _with_workspace(conn)
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        conn.rollback()
    assert _code(caught.value) == ("P0001", "auth.setup_already_done")
    _no_secret_in(caught.value)
    # The refusal rolled the whole transaction back, M2's workspace included, and left the link.
    assert superuser.execute("SELECT count(*) FROM m02_tenancy.tenants").fetchone() == (0,)
    assert superuser.execute("SELECT count(*) FROM oaf.memberships").fetchone() == (0,)
    assert _link_live(superuser) is True


@pytest.mark.parametrize("purpose", ["recovery"])
def test_create_first_admin_rows_refuses_a_link_of_another_purpose(
    install: Install, fresh_db: str, superuser: psycopg.Connection, purpose: str
) -> None:
    """A recovery link cannot create a first admin (contract M17 section 7). A131 asks A135 and
    not A33, which would admit it."""
    _issue(superuser, LINK, purpose)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        conn.rollback()
    assert _code(caught.value) == ("P0001", "setup.token_invalid")
    _no_secret_in(caught.value)
    assert _link_live(superuser) is True


def test_create_first_admin_rows_refuses_a_wrong_an_absent_and_an_expired_link(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    _issue(superuser)
    superuser.commit()
    for token in (OTHER_LINK, None, "not-a-hash"):
        with _app(install, fresh_db) as conn:
            with pytest.raises(psycopg.Error) as caught:
                _first_admin(conn, token=token)
            conn.rollback()
        assert _code(caught.value) == ("P0001", "setup.token_invalid")
        _no_secret_in(caught.value)
    _expire(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        conn.rollback()
    assert _code(caught.value) == ("P0001", "setup.token_invalid")


@pytest.mark.parametrize(
    "bad",
    [
        {"user": None},
        {"email": ""},
        {"name": ""},
        {"language": "fr"},
        {"language": None},
        {"password_hash": ""},
        {"verifier": "not-a-hash"},
        {"verifier": VERIFIER.upper()},
        {"handoff": VERIFIER[:63]},
    ],
)
def test_create_first_admin_rows_refuses_a_malformed_argument(
    install: Install, fresh_db: str, superuser: psycopg.Connection, bad: dict[str, object]
) -> None:
    _issue(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn, **bad)  # type: ignore[arg-type]
        conn.rollback()
    assert _code(caught.value) == ("P0001", "request.validation")
    _no_secret_in(caught.value)


def test_create_first_admin_rows_refuses_a_user_with_no_workspace_of_this_transaction(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The bound that makes taking the user id as an argument safe: the membership A131 answers
    must belong to a tenant this transaction created, by ``setup``, for this same user."""
    _issue(superuser)
    superuser.commit()
    # No workspace at all.
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        conn.rollback()
    assert caught.value.sqlstate == "42501"
    assert "no first workspace in this transaction" in (caught.value.diag.message_primary or "")
    _no_secret_in(caught.value)
    # A workspace created for somebody else in this transaction is not this user's either.
    with _app(install, fresh_db) as conn:
        _with_workspace(conn, user=PLAIN_USER)
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        conn.rollback()
    assert caught.value.sqlstate == "42501"
    # And one created in an **earlier** transaction is refused too: A3's own txid check wrote it,
    # and A131 reads the same column, so a workspace that has already committed cannot be adopted.
    with _app(install, fresh_db) as conn:
        _with_workspace(conn)
        conn.commit()
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        conn.rollback()
    assert caught.value.sqlstate == "42501"
    assert superuser.execute("SELECT count(*) FROM m01_identity.users").fetchone() == (0,)


def test_create_first_admin_rows_refuses_a_caller_that_is_not_the_api(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Two walls, measured separately. The grants stop every login but ``oaf_app``; the body's own
    ``session_user`` check stops anything that gets past them, which only a superuser can."""
    _issue(superuser)
    superuser.commit()
    for role in ("oaf_worker", "oaf_auth"):
        with _as(install, fresh_db, role) as conn, pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        assert caught.value.sqlstate == "42501"
        assert (caught.value.diag.message_primary or "").startswith("permission denied")
    with _as(install, fresh_db, "admin") as conn:
        with pytest.raises(psycopg.Error) as caught:
            _first_admin(conn)
        conn.rollback()
    assert caught.value.sqlstate == "42501"
    assert "create_first_admin_rows: caller not admitted" == caught.value.diag.message_primary
    assert superuser.execute("SELECT count(*) FROM m01_identity.users").fetchone() == (0,)


# --------------------------------------------------------------------------- A132, the recovery


def test_reset_operator_rows_resets_the_password_and_clears_every_session_and_factor(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    _plant_operator(superuser)
    _issue(superuser, LINK, "recovery")
    superuser.commit()
    before = _operator_state(superuser)
    assert before == (PASSWORD_HASH, 1, 1, 1, 1)
    with _app(install, fresh_db) as conn:
        row = conn.execute(
            RESET_OPERATOR,
            ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK),
        ).fetchone()
        conn.commit()
    assert row is not None and str(row[0]) == FIRST_ADMIN
    assert _operator_state(superuser) == (NEW_PASSWORD_HASH, 0, 0, 0, 0)
    # The link is spent by A132 itself (ruled 2026-11-03), so the route does not and a replay
    # finds nothing.
    assert _link_live(superuser) is False
    attempts = _handoffs(superuser)
    assert len(attempts) == 1
    assert (attempts[0][0], attempts[0][1], str(attempts[0][3])) == (HANDOFF, VERIFIER, FIRST_ADMIN)
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            conn.execute(
                RESET_OPERATOR,
                ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, OTHER_HANDOFF, LINK),
            )
        conn.rollback()
    assert _code(caught.value) == ("P0001", "setup.token_invalid")


def test_reset_operator_rows_spends_the_link_on_an_address_that_is_not_the_operator(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Ruled on oaf-api#277: A132 consumes before it looks the address up, and an address that is
    not the operator's is answered with ``NULL`` -- not a refusal, which would roll the consume
    back -- so the caller's commit spends the link and writes nothing else.

    The earlier draft of this body claimed the same property while raising ``auth.user_not_found``
    after the consume; that refusal rolled the consume back, and the test that showed it asserted
    ``_link_live(...) is True``. The fix is the ``NULL``, and what is asserted now is the property.
    """
    _plant_operator(superuser)
    _plant_plain_user(superuser)
    _issue(superuser, LINK, "recovery")
    superuser.commit()
    with _app(install, fresh_db) as conn:
        row = conn.execute(
            RESET_OPERATOR,
            ("plain@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK),
        ).fetchone()
        conn.commit()
    assert row is not None and row[0] is None
    assert _link_live(superuser) is False
    assert _operator_state(superuser) == (PASSWORD_HASH, 1, 1, 1, 1)
    assert _handoffs(superuser) == []
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            conn.execute(
                RESET_OPERATOR,
                ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK),
            )
        conn.rollback()
    assert _code(caught.value) == ("P0001", "setup.token_invalid")


def test_reset_operator_rows_refuses_a_recovery_link_while_setup_is_open(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """A135 for ``recovery`` requires ``completed_at``, and A132 asks it before the consume, so a
    recovery-purpose link on an open install is refused and not spent."""
    _plant_operator(superuser)
    _issue(superuser, LINK, "recovery", finished=False)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            conn.execute(
                RESET_OPERATOR, ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK)
            )
        conn.rollback()
    assert _code(caught.value) == ("P0001", "setup.token_invalid")
    assert _link_live(superuser) is True
    assert _operator_state(superuser) == (PASSWORD_HASH, 1, 1, 1, 1)


def test_reset_operator_rows_burns_every_unused_handoff_of_the_operator(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """A handoff minted before the reset must not still mint a session after it.

    ``completeLogin`` accepts an unused handoff for 60 seconds and mints a session for its user; a
    recovery that left one usable would hand a session to whoever held it -- and, because the
    recovery has just deleted the two-factor enrolment, a session with no second factor. So every
    unused handoff of this user is marked used before the new one is written. Planted here, so the
    assertion is about a row that existed: an empty table would pass whatever the body did.
    """
    _plant_operator(superuser)
    superuser.execute(
        "INSERT INTO m01_identity.login_attempts (verifier_hash, provider, state, user_id, "
        "handoff_code_hash, handoff_issued_at) VALUES (%s, 'password', 'planted', %s, %s, now())",
        (VERIFIER, FIRST_ADMIN, OTHER_HANDOFF),
    )
    _issue(superuser, LINK, "recovery")
    superuser.commit()
    before = _handoffs(superuser)
    assert [row[0] for row in before] == [OTHER_HANDOFF]
    assert before[0][6] is True  # unused
    with _app(install, fresh_db) as conn:
        conn.execute(
            RESET_OPERATOR, ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK)
        )
        conn.commit()
    after = {row[0]: row[6] for row in _handoffs(superuser)}
    # The planted one is used up; the recovery's own is the only one left usable.
    assert after == {OTHER_HANDOFF: False, HANDOFF: True}


def test_reset_operator_rows_refuses_a_first_run_link_an_expired_one_and_a_wrong_one(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    _plant_operator(superuser)
    _issue(superuser, LINK, "first_run")
    superuser.commit()
    for token in (LINK, OTHER_LINK, None):
        with _app(install, fresh_db) as conn:
            with pytest.raises(psycopg.Error) as caught:
                conn.execute(
                    RESET_OPERATOR,
                    ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, token),
                )
            conn.rollback()
        assert _code(caught.value) == ("P0001", "setup.token_invalid")
        _no_secret_in(caught.value)
    _issue(superuser, LINK, "recovery")
    _expire(superuser)
    superuser.commit()
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            conn.execute(
                RESET_OPERATOR,
                ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK),
            )
        conn.rollback()
    assert _code(caught.value) == ("P0001", "setup.token_invalid")
    assert _operator_state(superuser) == (PASSWORD_HASH, 1, 1, 1, 1)


@pytest.mark.parametrize(
    "args",
    [
        (None, NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK),
        ("", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK),
        ("op@example.test", "", VERIFIER, HANDOFF, LINK),
        ("op@example.test", NEW_PASSWORD_HASH, "not-a-hash", HANDOFF, LINK),
        ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, "not-a-hash", LINK),
    ],
)
def test_reset_operator_rows_refuses_a_malformed_argument_before_it_spends_the_link(
    install: Install,
    fresh_db: str,
    superuser: psycopg.Connection,
    args: tuple[object, ...],
) -> None:
    """The argument check is before the consume: a malformed call is a caller's mistake and must
    not cost the operator their link."""
    _plant_operator(superuser)
    _issue(superuser, LINK, "recovery")
    superuser.commit()
    with _app(install, fresh_db) as conn:
        with pytest.raises(psycopg.Error) as caught:
            conn.execute(RESET_OPERATOR, args)
        conn.rollback()
    assert _code(caught.value) == ("P0001", "request.validation")
    _no_secret_in(caught.value)
    assert _link_live(superuser) is True


def test_reset_operator_rows_refuses_a_caller_that_is_not_the_api(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    _plant_operator(superuser)
    _issue(superuser, LINK, "recovery")
    superuser.commit()
    for role in ("oaf_worker", "oaf_auth"):
        with _as(install, fresh_db, role) as conn, pytest.raises(psycopg.Error) as caught:
            conn.execute(
                RESET_OPERATOR, ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK)
            )
        assert caught.value.sqlstate == "42501"
        assert (caught.value.diag.message_primary or "").startswith("permission denied")
    with _as(install, fresh_db, "admin") as conn:
        with pytest.raises(psycopg.Error) as caught:
            conn.execute(
                RESET_OPERATOR, ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK)
            )
        conn.rollback()
    assert "reset_operator_rows: caller not admitted" == caught.value.diag.message_primary
    assert _link_live(superuser) is True
    assert _operator_state(superuser) == (PASSWORD_HASH, 1, 1, 1, 1)


def test_reset_operator_rows_refuses_a_disabled_operator(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """A disabled account is not an account to recover: the answer is the same ``NULL`` an
    unknown address gets (``auth.user_not_found`` at the route), so the two are not told apart."""
    _plant_operator(superuser)
    superuser.execute(
        "UPDATE m01_identity.users SET disabled_at = now() WHERE id = %s", (FIRST_ADMIN,)
    )
    _issue(superuser, LINK, "recovery")
    superuser.commit()
    with _app(install, fresh_db) as conn:
        row = conn.execute(
            RESET_OPERATOR, ("op@example.test", NEW_PASSWORD_HASH, VERIFIER, HANDOFF, LINK)
        ).fetchone()
        conn.commit()
    assert row is not None and row[0] is None
    assert _operator_state(superuser)[0] == PASSWORD_HASH


# ---------------------------------------------------------------------------- the owner's reach


def test_setup_writer_holds_no_login_and_cannot_read_a_password_hash(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """What ``oaf_setup_writer`` is, measured in the catalogue rather than read off the migration.

    It cannot connect, it cannot bypass row-level security, and it writes the password column
    without being able to read it back -- which is the point of granting ``INSERT`` and ``UPDATE``
    on a column and not ``SELECT``.
    """
    role = superuser.execute(
        "SELECT rolcanlogin, rolbypassrls, rolsuper, rolcreaterole, rolcreatedb "
        "FROM pg_roles WHERE rolname = %s",
        (SETUP_WRITER,),
    ).fetchone()
    assert role == (False, False, False, False, False)
    reads = superuser.execute(
        "SELECT has_column_privilege(%s, 'm01_identity.users', 'password_hash', 'SELECT'), "
        "has_column_privilege(%s, 'm01_identity.users', 'password_hash', 'UPDATE'), "
        "has_column_privilege(%s, 'm01_identity.users', 'email', 'SELECT'), "
        "has_table_privilege(%s, 'oaf.credentials', 'SELECT'), "
        "has_table_privilege(%s, 'oaf.memberships', 'INSERT')",
        (SETUP_WRITER,) * 5,
    ).fetchone()
    assert reads == (False, True, True, False, False)
