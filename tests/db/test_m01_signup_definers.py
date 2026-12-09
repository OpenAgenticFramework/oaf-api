# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A136-A138 and the narrowed ``oaf_invitation_accept`` on a real Postgres 16 (oaf-api#128).

The definers' own guarantees, below ``AccountService``: who may execute them, that the ``BYPASSRLS``
bodies refuse every login but ``oaf_auth`` even with a grant added, that an acceptance writes only
into the invitation's own tenant, and exactly which privileges the owner holds.

**The owner's privilege set is pinned as a whole**, A2's part included. ``oaf_invitation_accept``
already owned A2 when M01 section 1 called it new, so "holds only section 1's list" cannot be true
of it until A2 moves to an owner of its own (a follow-up). What is asserted instead is exact:
section 1's columns, plus A2's named residue, and nothing else -- a grant added to either half
fails here.
"""

import hashlib
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from argon2 import PasswordHasher
from psycopg import errors

from .conftest import Install

T_A = uuid.UUID(int=0xA128)
T_B = uuid.UUID(int=0xB128)
ACCEPT = "oaf_invitation_accept"
A136 = "oaf.login_memberships(uuid)"
A137 = "oaf.check_signup_invitation(text,text)"
A138 = "oaf.accept_invitation_at_signup(uuid,text)"
A110 = "m01_identity.write_membership_events(uuid)"
# oaf-ui#28: the invitation code's guess counter, A138's owner, oaf_auth only.
TAKE_GUESS = "oaf.take_invitation_code_guess(uuid,text)"

# The narrowed list of the 2026-11-03 security check (issue #128 comment), written out.
NARROWED = {
    ("m01_identity", "invitations", "SELECT"): {
        "id",
        "tenant_id",
        "email",
        "role",
        "team_ids",
        "token_hash",
        "expires_at",
        "accepted_at",
        "revoked_at",
    },
    ("oaf", "memberships", "INSERT"): {"user_id", "tenant_id", "role"},
    ("oaf", "memberships", "SELECT"): {"id"},
    ("m01_identity", "team_members", "INSERT"): {"tenant_id", "team_id", "membership_id"},
    ("oaf", "tenant_links", "SELECT"): {"tenant_id", "state"},
}
# What A138's own body needs beyond that list, and which M01 section 1's role paragraph names
# (ruled on #128): the one column its acceptance writes, and the user columns its re-check reads.
A138_NEEDS = {
    ("m01_identity", "invitations", "UPDATE"): {"accepted_at"},
    ("m01_identity", "users", "SELECT"): {"id", "email", "email_verified_at"},
}
# What ``oaf.take_invitation_code_guess`` needs beyond that (oaf-ui#28): the code's hash and its
# guess count, and the one column it writes. Its user read uses columns already listed above.
CODE_NEEDS = {
    ("m01_identity", "invitations", "SELECT"): {"code_hash", "code_guesses"},
    ("m01_identity", "invitations", "UPDATE"): {"code_guesses"},
}
# What A2 (``oaf.add_membership``, 0003 and 0004) still needs on the same role.
A2_RESIDUE = {
    ("oaf", "credentials", "SELECT"): {
        "hash",
        "tenant_id",
        "kind",
        "subject_id",
        "revoked",
        "expires_at",
    },
    ("m01_identity", "users", "SELECT"): {"disabled_at"},
    ("oaf", "memberships", "SELECT"): {"user_id", "tenant_id"},
    ("oaf", "memberships", "INSERT"): {"id"},
    ("oaf", "tenant_links", "UPDATE"): {"tenant_id"},
}


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@pytest.fixture(autouse=True)
def two_tenants(superuser: psycopg.Connection) -> None:
    for tenant in (T_A, T_B):
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (tenant,)
        )


@pytest.fixture
def auth_conn(install: Install, fresh_db: str) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(install.url("oaf_auth", fresh_db), autocommit=True)
    yield conn
    conn.close()


def _user(su: psycopg.Connection, email: str, verified: bool = True) -> uuid.UUID:
    row = su.execute(
        "INSERT INTO m01_identity.users (email, name, email_verified_at) "
        "VALUES (%s, 'x', CASE WHEN %s THEN now() END) RETURNING id",
        (email, verified),
    ).fetchone()
    assert row is not None
    return row[0]


def _team(su: psycopg.Connection, tenant: uuid.UUID, name: str) -> uuid.UUID:
    row = su.execute(
        "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, %s) RETURNING id",
        (tenant, name),
    ).fetchone()
    assert row is not None
    return row[0]


def _invite(
    su: psycopg.Connection,
    tenant: uuid.UUID,
    email: str,
    teams: list[uuid.UUID] | None = None,
    role: str = "builder",
) -> str:
    token = uuid.uuid4().hex
    su.execute(
        "INSERT INTO m01_identity.invitations (tenant_id, email, role, team_ids, token_hash, "
        "invited_by) VALUES (%s, %s, %s, %s, %s, 'usr_x')",
        (tenant, email, role, teams or [], _sha(token)),
    )
    return _sha(token)


def _snapshot(su: psycopg.Connection, tenant: uuid.UUID) -> tuple[object, ...]:
    return (
        su.execute(
            "SELECT id, accepted_at FROM m01_identity.invitations WHERE tenant_id = %s ORDER BY id",
            (tenant,),
        ).fetchall(),
        su.execute(
            "SELECT id, user_id, role FROM oaf.memberships WHERE tenant_id = %s ORDER BY id",
            (tenant,),
        ).fetchall(),
        su.execute(
            "SELECT team_id, membership_id FROM m01_identity.team_members WHERE tenant_id = %s "
            "ORDER BY team_id, membership_id",
            (tenant,),
        ).fetchall(),
    )


# --- who may call them ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("signature", "owner"),
    [(A136, "oaf_minting"), (A137, ACCEPT), (A138, ACCEPT), (TAKE_GUESS, ACCEPT)],
)
def test_signup_definers_executable_by_oaf_auth_only(
    superuser: psycopg.Connection, signature: str, owner: str
) -> None:
    for role in ("oaf_app", "oaf_worker", "oaf_auth", "oaf_vault_service", "oaf_tenancy"):
        held = superuser.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, signature)
        ).fetchone()
        assert held == (role == "oaf_auth",), (signature, role)
    found = superuser.execute(
        "SELECT pg_get_userbyid(proowner), prosecdef FROM pg_proc WHERE oid = %s::regprocedure",
        (signature,),
    ).fetchone()
    assert found == (owner, True)


def test_invitation_accept_definers_executable_only_by_oaf_auth_and_owner_has_only_its_grants(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """Refused by grant for oaf_app; and, with a test-only grant added, by the body's own
    ``session_user`` check, so the BYPASSRLS body never runs for another login."""
    user = _user(superuser, "ana@example.com")
    token = _invite(superuser, T_A, "ana@example.com")
    with psycopg.connect(install.url("oaf_app", fresh_db), autocommit=True) as app:
        for statement, args in (
            ("SELECT oaf.check_signup_invitation(%s, %s)", (token, "ana@example.com")),
            ("SELECT oaf.accept_invitation_at_signup(%s, %s)", (user, token)),
            ("SELECT * FROM oaf.login_memberships(%s)", (user,)),
            ("SELECT oaf.take_invitation_code_guess(%s, %s)", (user, token)),
        ):
            with pytest.raises(errors.InsufficientPrivilege):
                app.execute(statement, args)
        for signature in (A136, A137, A138, TAKE_GUESS):
            superuser.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO oaf_app")
        try:
            for statement, args in (
                ("SELECT oaf.check_signup_invitation(%s, %s)", (token, "ana@example.com")),
                ("SELECT oaf.accept_invitation_at_signup(%s, %s)", (user, token)),
                ("SELECT * FROM oaf.login_memberships(%s)", (user,)),
                ("SELECT oaf.take_invitation_code_guess(%s, %s)", (user, token)),
            ):
                with pytest.raises(errors.InsufficientPrivilege) as refused:
                    app.execute(statement, args)
                assert "not the authentication service" in str(refused.value)
        finally:
            for signature in (A136, A137, A138, TAKE_GUESS):
                superuser.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM oaf_app")
    # The control: oaf_auth itself is admitted by both the grant and the body's check.
    with psycopg.connect(install.url("oaf_auth", fresh_db), autocommit=True) as auth:
        auth.execute("SELECT oaf.check_signup_invitation(%s, %s)", (token, "ana@example.com"))
        assert auth.execute("SELECT * FROM oaf.login_memberships(%s)", (user,)).fetchall() == []
    assert _snapshot(superuser, T_A)[1] == []


def _column_privileges(su: psycopg.Connection, role: str) -> dict[tuple[str, str, str], set[str]]:
    rows = su.execute(
        """
        SELECT n.nspname, c.relname, p.privilege_type, a.attname
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
          CROSS JOIN LATERAL (VALUES ('SELECT'), ('INSERT'), ('UPDATE')) AS p(privilege_type)
         WHERE n.nspname IN ('oaf', 'm01_identity', 'm02_tenancy', 'm03_vault',
                             'm13_observability')
           AND c.relkind IN ('r', 'p', 'v')
           AND has_column_privilege(%s, c.oid, a.attnum, p.privilege_type)
        """,
        (role,),
    ).fetchall()
    out: dict[tuple[str, str, str], set[str]] = {}
    for schema, table, privilege, column in rows:
        out.setdefault((schema, table, privilege), set()).add(column)
    return out


def test_invitation_accept_owner_holds_only_column_grants(superuser: psycopg.Connection) -> None:
    """Exactly the narrowed list, A138's two named needs and A2's named residue; no table-wide
    grant, no DELETE, no
    ``invited_by`` or ``created_at``, no other ``tenant_links`` column."""
    expected: dict[tuple[str, str, str], set[str]] = {}
    for part in (NARROWED, A138_NEEDS, A2_RESIDUE, CODE_NEEDS):
        for key, columns in part.items():
            expected.setdefault(key, set()).update(columns)
    held = _column_privileges(superuser, ACCEPT)
    assert held == expected
    for column in ("invited_by", "created_at"):
        found = superuser.execute(
            "SELECT has_column_privilege(%s, 'm01_identity.invitations', %s, 'SELECT')",
            (ACCEPT, column),
        ).fetchone()
        assert found == (False,), column
    for table in ("m01_identity.invitations", "oaf.memberships", "m01_identity.team_members"):
        for privilege in ("DELETE", "TRUNCATE"):
            found = superuser.execute(
                "SELECT has_table_privilege(%s, %s, %s)", (ACCEPT, table, privilege)
            ).fetchone()
            assert found == (False,), (table, privilege)
    executes = superuser.execute(
        "SELECT p.oid::regprocedure::text FROM pg_proc p "
        "WHERE has_function_privilege(%s, p.oid, 'EXECUTE') "
        "AND p.pronamespace IN ('oaf'::regnamespace, 'm01_identity'::regnamespace) "
        "AND NOT has_function_privilege('public', p.oid, 'EXECUTE')",
        (ACCEPT,),
    ).fetchall()
    # Its own three bodies (owners hold EXECUTE implicitly) and A110, which M01 section 1 grants.
    assert {r[0] for r in executes} == {
        "oaf.add_membership(text)",
        "oaf.check_signup_invitation(text,text)",
        "oaf.accept_invitation_at_signup(uuid,text)",
        "oaf.take_invitation_code_guess(uuid,text)",
        "m01_identity.write_membership_events(uuid)",
    }


# --- A137 and A138's checks -------------------------------------------------------------------


def test_check_signup_invitation_refusals(
    superuser: psycopg.Connection, auth_conn: psycopg.Connection
) -> None:
    good = _invite(superuser, T_A, "Ana@Example.com")
    auth_conn.execute("SELECT oaf.check_signup_invitation(%s, %s)", (good, " ana@example.COM "))
    cases: list[tuple[str, str, str]] = []
    unknown = _sha("nothing")
    cases.append((unknown, "ana@example.com", "OA001"))
    expired = _invite(superuser, T_A, "bo@example.com")
    superuser.execute(
        "UPDATE m01_identity.invitations SET expires_at = now() - interval '1 second' "
        "WHERE token_hash = %s",
        (expired,),
    )
    cases.append((expired, "bo@example.com", "OA002"))
    cases.append((good, "someone-else@example.com", "OA003"))
    revoked = _invite(superuser, T_A, "cy@example.com")
    superuser.execute(
        "UPDATE m01_identity.invitations SET revoked_at = now() WHERE token_hash = %s", (revoked,)
    )
    cases.append((revoked, "cy@example.com", "OA001"))
    suspended = _invite(superuser, T_B, "di@example.com")
    superuser.execute(
        "UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s", (T_B,)
    )
    cases.append((suspended, "di@example.com", "OA001"))
    for token, email, state in cases:
        with pytest.raises(psycopg.Error) as refused:
            auth_conn.execute("SELECT oaf.check_signup_invitation(%s, %s)", (token, email))
        assert refused.value.sqlstate == state, (email, state)
    with pytest.raises(errors.InvalidParameterValue):
        auth_conn.execute("SELECT oaf.check_signup_invitation(%s, %s)", ("not-hex", "a@b.c"))


def test_accept_invitation_at_signup_rechecks_and_reads_the_verified_email(
    superuser: psycopg.Connection, auth_conn: psycopg.Connection
) -> None:
    unverified = _user(superuser, "ana@example.com", verified=False)
    token = _invite(superuser, T_A, "ana@example.com")
    with pytest.raises(psycopg.Error) as refused:
        auth_conn.execute("SELECT oaf.accept_invitation_at_signup(%s, %s)", (unverified, token))
    assert refused.value.sqlstate == "OA003"
    other = _user(superuser, "bo@example.com")
    with pytest.raises(psycopg.Error) as refused:
        auth_conn.execute("SELECT oaf.accept_invitation_at_signup(%s, %s)", (other, token))
    assert refused.value.sqlstate == "OA003"
    superuser.execute(
        "UPDATE m01_identity.users SET email_verified_at = now() WHERE id = %s", (unverified,)
    )
    superuser.execute(
        "UPDATE m01_identity.invitations SET expires_at = now() - interval '1 second' "
        "WHERE token_hash = %s",
        (token,),
    )
    with pytest.raises(psycopg.Error) as refused:
        auth_conn.execute("SELECT oaf.accept_invitation_at_signup(%s, %s)", (unverified, token))
    assert refused.value.sqlstate == "OA002"
    assert _snapshot(superuser, T_A)[1] == []


def test_invitation_accept_leaves_another_tenants_invitation_and_rows_untouched(
    superuser: psycopg.Connection, auth_conn: psycopg.Connection
) -> None:
    """The BYPASSRLS negative control: A's acceptance writes one membership and its team rows in
    A only; B is byte-for-byte unchanged, including when A's invitation names a team of B."""
    a_team = _team(superuser, T_A, "a-team")
    b_team = _team(superuser, T_B, "b-team")
    b_member = _user(superuser, "b-member@example.com")
    row = superuser.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'owner') "
        "RETURNING id",
        (b_member, T_B),
    ).fetchone()
    assert row is not None
    superuser.execute(
        "INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id) "
        "VALUES (%s, %s, %s)",
        (T_B, b_team, row[0]),
    )
    _invite(superuser, T_B, "b-invitee@example.com", [b_team])
    b_before = _snapshot(superuser, T_B)

    ana = _user(superuser, "ana@example.com")
    good = _invite(superuser, T_A, "ana@example.com", [a_team])
    found = auth_conn.execute(
        "SELECT oaf.accept_invitation_at_signup(%s, %s)", (ana, good)
    ).fetchone()
    assert found is not None
    membership = found[0]
    assert superuser.execute(
        "SELECT tenant_id, user_id, role FROM oaf.memberships WHERE id = %s", (membership,)
    ).fetchone() == (T_A, ana, "builder")
    assert superuser.execute(
        "SELECT tenant_id, team_id FROM m01_identity.team_members WHERE membership_id = %s",
        (membership,),
    ).fetchall() == [(T_A, a_team)]
    assert _snapshot(superuser, T_B) == b_before

    # An A invitation naming B's team fails the (tenant_id, team_id) foreign key: nothing written.
    bo = _user(superuser, "bo@example.com")
    crossing = _invite(superuser, T_A, "bo@example.com", [b_team])
    a_before = _snapshot(superuser, T_A)
    with pytest.raises(psycopg.Error) as refused:
        auth_conn.execute("SELECT oaf.accept_invitation_at_signup(%s, %s)", (bo, crossing))
    assert refused.value.sqlstate == "OA001"
    assert _snapshot(superuser, T_A) == a_before
    assert _snapshot(superuser, T_B) == b_before

    # B's token presented by a user who is not B's invitee: refused, B unchanged.
    b_token = superuser.execute(
        "SELECT token_hash FROM m01_identity.invitations WHERE tenant_id = %s", (T_B,)
    ).fetchone()
    assert b_token is not None
    with pytest.raises(psycopg.Error) as refused:
        auth_conn.execute("SELECT oaf.accept_invitation_at_signup(%s, %s)", (ana, b_token[0]))
    assert refused.value.sqlstate == "OA003"
    assert _snapshot(superuser, T_B) == b_before


def test_write_membership_events_still_refuses_a_membership_not_created_in_this_transaction(
    superuser: psycopg.Connection,
) -> None:
    """Called as oaf_invitation_accept (which M01 section 1 grants it to) with an earlier
    transaction's membership: no event is written."""
    user = _user(superuser, "ana@example.com")
    row = superuser.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'viewer') "
        "RETURNING id",
        (user, T_A),
    ).fetchone()
    assert row is not None
    held = superuser.execute(
        "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (ACCEPT, A110)
    ).fetchone()
    assert held == (True,)
    before = superuser.execute("SELECT count(*) FROM m01_identity.outbox").fetchone()
    with pytest.raises(errors.InsufficientPrivilege), superuser.transaction():
        superuser.execute(f"SET LOCAL ROLE {ACCEPT}")
        superuser.execute("SELECT m01_identity.write_membership_events(%s)", (row[0],))
    assert superuser.execute("SELECT count(*) FROM m01_identity.outbox").fetchone() == before


# --- A136 -------------------------------------------------------------------------------------


def test_login_memberships_reports_setting_up_while_the_signup_key_is_pending(
    superuser: psycopg.Connection, auth_conn: psycopg.Connection
) -> None:
    user = _user(superuser, "ana@example.com")
    for tenant in (T_A, T_B):
        superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'owner')",
            (user, tenant),
        )
    superuser.execute(
        'INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id, key_state, '
        "txid) VALUES (%s, 'create', 'signup', %s, 'pending_key', pg_current_xact_id())",
        (T_B, user),
    )
    superuser.execute("UPDATE oaf.tenant_links SET state = 'deleted' WHERE tenant_id = %s", (T_A,))
    rows = auth_conn.execute(
        "SELECT tenant_id, role, state FROM oaf.login_memberships(%s) ORDER BY tenant_id", (user,)
    ).fetchall()
    assert rows == [(T_A, "owner", "deleted"), (T_B, "owner", "setting_up")]
    with pytest.raises(errors.InvalidParameterValue):
        auth_conn.execute("SELECT * FROM oaf.login_memberships(NULL)")


# --- the invitation code's guess counter (oaf-ui#28) -------------------------------------------

CODE_HASH = PasswordHasher().hash("ABCD2345")


def _with_code(su: psycopg.Connection, token_hash: str, code_hash: str | None = CODE_HASH) -> None:
    su.execute(
        "UPDATE m01_identity.invitations SET code_hash = %s WHERE token_hash = %s",
        (code_hash, token_hash),
    )


def _guesses(su: psycopg.Connection, token_hash: str) -> int:
    row = su.execute(
        "SELECT code_guesses FROM m01_identity.invitations WHERE token_hash = %s", (token_hash,)
    ).fetchone()
    assert row is not None
    return int(row[0])


def _take(auth: psycopg.Connection, user: uuid.UUID, token_hash: str) -> str | None:
    row = auth.execute(
        "SELECT oaf.take_invitation_code_guess(%s, %s)", (user, token_hash)
    ).fetchone()
    assert row is not None
    return row[0]


def test_take_invitation_code_guess_answers_the_hash_and_stops_after_five(
    superuser: psycopg.Connection, auth_conn: psycopg.Connection
) -> None:
    """Each call counts one guess before the caller checks it; the sixth answers nothing."""
    ana = _user(superuser, "Ana@Example.com", verified=False)
    token = _invite(superuser, T_A, "ana@example.COM")
    _with_code(superuser, token)
    for taken in range(1, 6):
        assert _take(auth_conn, ana, token) == CODE_HASH
        assert _guesses(superuser, token) == taken
    assert _take(auth_conn, ana, token) is None
    assert _guesses(superuser, token) == 5
    with pytest.raises(errors.InvalidParameterValue):
        auth_conn.execute("SELECT oaf.take_invitation_code_guess(%s, %s)", (ana, "not-hex"))


def test_take_invitation_code_guess_answers_nothing_and_counts_nothing_when_unusable(
    superuser: psycopg.Connection, auth_conn: psycopg.Connection
) -> None:
    """Every refusal is the same NULL and leaves the count alone. Each case has a working twin
    first (``good``), so a definer that answered NULL for everything would fail."""
    ana = _user(superuser, "ana@example.com", verified=False)
    good = _invite(superuser, T_A, "ana@example.com")
    _with_code(superuser, good)
    assert _take(auth_conn, ana, good) == CODE_HASH

    cases: list[tuple[str, uuid.UUID, str]] = []
    no_code = _invite(superuser, T_A, "ana@example.com")
    cases.append(("no code (email configured)", ana, no_code))
    expired = _invite(superuser, T_A, "ana@example.com")
    _with_code(superuser, expired)
    superuser.execute(
        "UPDATE m01_identity.invitations SET expires_at = now() - interval '1 second' "
        "WHERE token_hash = %s",
        (expired,),
    )
    cases.append(("expired", ana, expired))
    revoked = _invite(superuser, T_A, "ana@example.com")
    _with_code(superuser, revoked)
    superuser.execute(
        "UPDATE m01_identity.invitations SET revoked_at = now() WHERE token_hash = %s", (revoked,)
    )
    cases.append(("revoked", ana, revoked))
    accepted = _invite(superuser, T_A, "ana@example.com")
    _with_code(superuser, accepted)
    superuser.execute(
        "UPDATE m01_identity.invitations SET accepted_at = now() WHERE token_hash = %s",
        (accepted,),
    )
    cases.append(("accepted", ana, accepted))
    bo = _user(superuser, "bo@example.com", verified=False)
    cases.append(("another address", bo, good))
    verified = _user(superuser, "cy@example.com", verified=True)
    for_cy = _invite(superuser, T_A, "cy@example.com")
    _with_code(superuser, for_cy)
    cases.append(("already verified", verified, for_cy))
    disabled = _user(superuser, "di@example.com", verified=False)
    superuser.execute(
        "UPDATE m01_identity.users SET disabled_at = now() WHERE id = %s", (disabled,)
    )
    for_di = _invite(superuser, T_A, "di@example.com")
    _with_code(superuser, for_di)
    cases.append(("disabled", disabled, for_di))
    suspended_user = _user(superuser, "ed@example.com", verified=False)
    suspended = _invite(superuser, T_B, "ed@example.com")
    _with_code(superuser, suspended)
    superuser.execute(
        "UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s", (T_B,)
    )
    cases.append(("suspended tenant", suspended_user, suspended))
    cases.append(("unknown invitation", ana, _sha("nothing")))
    cases.append(("unknown user", uuid.uuid4(), good))

    before = {
        token: _guesses(superuser, token) for _, _, token in cases if token != _sha("nothing")
    }
    for label, user, token in cases:
        assert _take(auth_conn, user, token) is None, label
    after = {token: _guesses(superuser, token) for token in before}
    assert after == before


def test_invitation_code_hash_must_be_argon2id(superuser: psycopg.Connection) -> None:
    """The table refuses a plain digest of a code, which anybody reading the row could reverse."""
    token = _invite(superuser, T_A, "ana@example.com")
    _with_code(superuser, token)  # the control: an argon2id string is admitted
    with pytest.raises(errors.CheckViolation):
        _with_code(superuser, token, _sha("ABCD2345"))
