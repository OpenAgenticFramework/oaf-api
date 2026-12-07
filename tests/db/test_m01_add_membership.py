# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A2 ``oaf.add_membership(text)`` on a real Postgres 16 (Task 21; signature ruled 2026-11-01).

The definer's own guarantees, below the service: who may execute it, that it takes the tenant,
role and teams only from the invitation row, and that the caller's subject is the new member. Also
the 2026-11-01 rulings (oaf-api#12 G3): no acceptance into a tenant that is not active, and A110
``m01_identity.write_membership_events``, which writes the acceptance's two events to the inviting
tenant's outbox for a membership created in the current transaction only.
"""

import hashlib
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors

from tests.conftest_seed import SeedCredential, bearer_hash

from .conftest import Install

T_INVITING = uuid.UUID(int=0xA1)
T_HOME = uuid.UUID(int=0xB1)
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
SIG = "oaf.add_membership(text)"


@pytest.fixture(autouse=True)
def inviting_tenant_active(superuser: psycopg.Connection) -> None:
    superuser.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (T_INVITING,)
    )


@pytest.fixture
def app_conn(install: Install, fresh_db: str) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(install.url("oaf_app", fresh_db))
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


def _invite(
    su: psycopg.Connection, email: str, role: str = "builder", teams: list[uuid.UUID] | None = None
) -> str:
    token = uuid.uuid4().hex
    su.execute(
        "INSERT INTO m01_identity.invitations (tenant_id, email, role, team_ids, token_hash, "
        "invited_by) VALUES (%s, %s, %s, %s, %s, 'usr_x')",
        (T_INVITING, email, role, teams or [], hashlib.sha256(token.encode()).hexdigest()),
    )
    return hashlib.sha256(token.encode()).hexdigest()


def test_add_membership_executable_by_oaf_app_only(superuser: psycopg.Connection) -> None:
    for role in (
        "oaf_app",
        "oaf_worker",
        "oaf_auth",
        "oaf_vault_service",
        "oaf_notify",
        "oaf_files",
    ):
        held = superuser.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, SIG)
        ).fetchone()
        assert held == (role == "oaf_app",), role
    owner = superuser.execute(
        "SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = %s::regprocedure", (SIG,)
    ).fetchone()
    assert owner == ("oaf_invitation_accept",)


def test_tenant_role_and_teams_come_from_the_invitation_row(
    superuser: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    user = _user(superuser, "new@example.com")
    team = superuser.execute(
        "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, 't') RETURNING id",
        (T_INVITING,),
    ).fetchone()
    assert team is not None
    token_hash = _invite(superuser, "NEW@example.com", "operator", [team[0]])
    session = seed_credential("session", T_HOME, user)  # the invitee's own tenant
    app_conn.execute(SCOPE, (bearer_hash(session), str(T_HOME)))
    row = app_conn.execute("SELECT oaf.add_membership(%s)", (token_hash,)).fetchone()
    app_conn.commit()
    assert row is not None
    member = superuser.execute(
        "SELECT user_id, tenant_id, role FROM oaf.memberships WHERE id = %s", (row[0],)
    ).fetchone()
    assert member == (user, T_INVITING, "operator")
    in_team = superuser.execute(
        "SELECT tenant_id, team_id FROM m01_identity.team_members WHERE membership_id = %s",
        (row[0],),
    ).fetchall()
    assert in_team == [(T_INVITING, team[0])]
    accepted = superuser.execute(
        "SELECT accepted_at IS NOT NULL FROM m01_identity.invitations WHERE token_hash = %s",
        (token_hash,),
    ).fetchone()
    assert accepted == (True,)


@pytest.mark.parametrize(
    ("case", "sqlstate"),
    [
        ("api_key", "OA005"),
        ("unverified", "OA003"),
        ("other_email", "OA003"),
        ("unknown", "OA001"),
        ("expired", "OA002"),
        ("revoked", "OA001"),
        ("wrong_tenant_pair", "OA005"),
    ],
)
def test_refusals(
    superuser: psycopg.Connection,
    app_conn: psycopg.Connection,
    seed_credential: SeedCredential,
    case: str,
    sqlstate: str,
) -> None:
    user = _user(superuser, "new@example.com", verified=case != "unverified")
    token_hash = _invite(
        superuser, "other@example.com" if case == "other_email" else "new@example.com"
    )
    if case == "unknown":
        token_hash = hashlib.sha256(b"no such token").hexdigest()
    if case == "expired":
        superuser.execute("UPDATE m01_identity.invitations SET expires_at = now() - interval '1 s'")
    if case == "revoked":
        superuser.execute("UPDATE m01_identity.invitations SET revoked_at = now()")
    kind = "api_key" if case == "api_key" else "session"
    value = seed_credential(kind, T_HOME, user)
    tenant = T_INVITING if case == "wrong_tenant_pair" else T_HOME  # a resolver bug
    app_conn.execute(SCOPE, (bearer_hash(value), str(tenant)))
    with pytest.raises(psycopg.Error) as exc:
        app_conn.execute("SELECT oaf.add_membership(%s)", (token_hash,))
    app_conn.rollback()
    assert exc.value.sqlstate == sqlstate
    joined = superuser.execute("SELECT count(*) FROM oaf.memberships").fetchone()
    assert joined == (0,)


def test_app_role_cannot_write_another_tenants_invitation_or_membership(
    superuser: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    user = _user(superuser, "new@example.com")
    token_hash = _invite(superuser, "new@example.com")
    value = seed_credential("session", T_HOME, user)
    app_conn.execute(SCOPE, (bearer_hash(value), str(T_HOME)))
    seen = app_conn.execute(
        "SELECT count(*) FROM m01_identity.invitations WHERE token_hash = %s", (token_hash,)
    ).fetchone()
    assert seen == (0,)  # behind the wall from the invitee's tenant
    with pytest.raises(errors.InsufficientPrivilege):
        app_conn.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'owner')",
            (user, T_INVITING),
        )
    app_conn.rollback()


# ------------------------------------------------------------------ 2026-11-01 (oaf-api#12 G3)

EVENTS_SIG = "m01_identity.write_membership_events(uuid)"


def _accept_as_invitee(
    superuser: psycopg.Connection,
    app_conn: psycopg.Connection,
    seed_credential: SeedCredential,
    email: str = "new@example.com",
) -> tuple[uuid.UUID, uuid.UUID]:
    """Opens a transaction on ``app_conn`` that accepted one invitation; (user, membership)."""
    user = _user(superuser, email)
    token_hash = _invite(superuser, email, "operator")
    session = seed_credential("session", T_HOME, user)
    app_conn.execute(SCOPE, (bearer_hash(session), str(T_HOME)))
    row = app_conn.execute("SELECT oaf.add_membership(%s)", (token_hash,)).fetchone()
    assert row is not None
    return user, row[0]


def _events(superuser: psycopg.Connection) -> list[tuple[object, ...]]:
    return superuser.execute(
        "SELECT tenant_id, type, actor, payload FROM m01_identity.outbox ORDER BY id"
    ).fetchall()


@pytest.mark.parametrize("state", ["suspended", "deleted"])
def test_add_membership_refuses_a_tenant_that_is_not_active(
    superuser: psycopg.Connection,
    app_conn: psycopg.Connection,
    seed_credential: SeedCredential,
    state: str,
) -> None:
    user = _user(superuser, "new@example.com")
    token_hash = _invite(superuser, "new@example.com")
    superuser.execute(
        "UPDATE oaf.tenant_links SET state = %s WHERE tenant_id = %s", (state, T_INVITING)
    )
    value = seed_credential("session", T_HOME, user)
    app_conn.execute(SCOPE, (bearer_hash(value), str(T_HOME)))
    with pytest.raises(psycopg.Error) as exc:
        app_conn.execute("SELECT oaf.add_membership(%s)", (token_hash,))
    app_conn.rollback()
    assert exc.value.sqlstate == "OA001"  # auth.invitation_invalid, as for an unknown token
    assert superuser.execute("SELECT count(*) FROM oaf.memberships").fetchone() == (0,)
    # The same invitation is accepted once the tenant is active again.
    superuser.execute(
        "UPDATE oaf.tenant_links SET state = 'active' WHERE tenant_id = %s", (T_INVITING,)
    )
    app_conn.execute(SCOPE, (bearer_hash(value), str(T_HOME)))
    assert app_conn.execute("SELECT oaf.add_membership(%s)", (token_hash,)).fetchone() is not None
    app_conn.commit()


def test_add_membership_refuses_a_tenant_with_no_authority_link(
    superuser: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    superuser.execute("DELETE FROM oaf.tenant_links WHERE tenant_id = %s", (T_INVITING,))
    user = _user(superuser, "new@example.com")
    token_hash = _invite(superuser, "new@example.com")
    value = seed_credential("session", T_HOME, user)
    app_conn.execute(SCOPE, (bearer_hash(value), str(T_HOME)))
    with pytest.raises(psycopg.Error) as exc:
        app_conn.execute("SELECT oaf.add_membership(%s)", (token_hash,))
    app_conn.rollback()
    assert exc.value.sqlstate == "OA001"


def test_membership_events_written_to_the_inviting_tenants_outbox_in_the_same_transaction(
    superuser: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    user, membership = _accept_as_invitee(superuser, app_conn, seed_credential)
    app_conn.execute("SELECT m01_identity.write_membership_events(%s)", (membership,))
    assert _events(superuser) == []  # not committed yet: nothing outside the transaction sees it
    app_conn.commit()
    invitation = superuser.execute("SELECT id FROM m01_identity.invitations").fetchone()
    assert invitation is not None
    actor = {"kind": "user", "id": f"usr_{user.hex}"}
    assert _events(superuser) == [
        (
            T_INVITING,
            "identity.invitation.accepted",
            actor,
            {"invitation_id": f"inv_{invitation[0].hex}", "membership_id": f"mbr_{membership.hex}"},
        ),
        (
            T_INVITING,
            "identity.member.added",
            actor,
            {
                "membership_id": f"mbr_{membership.hex}",
                "user_id": f"usr_{user.hex}",
                "role": "operator",
                "via": "invitation",
            },
        ),
    ]


def test_membership_events_refused_for_an_earlier_transactions_membership_and_twice(
    superuser: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    user, membership = _accept_as_invitee(superuser, app_conn, seed_credential)
    app_conn.execute("SELECT m01_identity.write_membership_events(%s)", (membership,))
    with pytest.raises(errors.InsufficientPrivilege, match="already written"):
        app_conn.execute("SELECT m01_identity.write_membership_events(%s)", (membership,))
    app_conn.rollback()
    # Accepted and committed without the events; a later transaction may not add them.
    user2, membership2 = _accept_as_invitee(
        superuser, app_conn, seed_credential, "second@example.com"
    )
    app_conn.commit()
    session = seed_credential("session", T_HOME, user2)
    app_conn.execute(SCOPE, (bearer_hash(session), str(T_HOME)))
    with pytest.raises(errors.InsufficientPrivilege, match="not a membership of this transaction"):
        app_conn.execute("SELECT m01_identity.write_membership_events(%s)", (membership2,))
    app_conn.rollback()
    assert _events(superuser) == []


def test_membership_events_refused_for_a_membership_of_another_user_or_not_by_invitation(
    superuser: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    # Another user's membership, created in this very transaction by the cluster administrator:
    # created now, but the caller is not its member.
    other = _user(superuser, "other@example.com")
    user = _user(superuser, "third@example.com")
    session = seed_credential("session", T_HOME, user)
    with superuser.transaction():
        planted = superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'viewer') "
            "RETURNING id",
            (other, T_INVITING),
        ).fetchone()
        own = superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'viewer') "
            "RETURNING id",
            (user, T_INVITING),
        ).fetchone()
        assert planted is not None and own is not None
        superuser.execute(SCOPE, (bearer_hash(session), str(T_HOME)))
        superuser.execute("SET LOCAL ROLE oaf_app")
        for target, reason in (
            (planted[0], "not a membership of this transaction"),  # another user's
            (own[0], "no invitation accepted in this transaction"),  # not by an invitation
        ):
            with pytest.raises(errors.InsufficientPrivilege, match=reason):
                with superuser.transaction():
                    superuser.execute("SELECT m01_identity.write_membership_events(%s)", (target,))
        superuser.execute("RESET ROLE")
    assert _events(superuser) == []


def test_membership_events_executable_by_oaf_app_and_the_invitation_owner_only(
    superuser: psycopg.Connection,
) -> None:
    for role in (
        "oaf_app",
        "oaf_worker",
        "oaf_auth",
        "oaf_vault_service",
        "oaf_notify",
        "oaf_files",
        "oaf_invitation_accept",
        "m01_identity_outbox_reader",
    ):
        held = superuser.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, EVENTS_SIG)
        ).fetchone()
        # oaf_invitation_accept since oaf-api#128 (M01 section 1), which A138 does not yet call.
        assert held == (role in {"oaf_app", "oaf_invitation_accept"},), role
    owner = superuser.execute(
        "SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = %s::regprocedure",
        (EVENTS_SIG,),
    ).fetchone()
    assert owner == ("m01_identity_membership_events",)
    # The owner reaches M1's outbox, the memberships and the invitations, and no other table.
    reach = superuser.execute(
        "SELECT n.nspname || '.' || c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p', 'v') "
        "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
        "AND (has_table_privilege('m01_identity_membership_events', c.oid, "
        "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') "
        "OR has_any_column_privilege('m01_identity_membership_events', c.oid, "
        "'SELECT,INSERT,UPDATE,REFERENCES')) ORDER BY 1"
    ).fetchall()
    assert reach == [
        ("m01_identity.invitations",),
        ("m01_identity.outbox",),
        ("oaf.memberships",),
    ]
    # Never the invitation's email or token hash.
    for column in ("email", "token_hash"):
        assert superuser.execute(
            "SELECT has_column_privilege('m01_identity_membership_events', "
            "'m01_identity.invitations', %s, 'SELECT')",
            (column,),
        ).fetchone() == (False,)


def test_acceptance_holds_the_tenants_state_until_it_commits(
    superuser: psycopg.Connection, app_conn: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    """A suspension racing an acceptance waits for it: the active check is read under a lock."""
    _user_id, _membership = _accept_as_invitee(superuser, app_conn, seed_credential)
    superuser.execute("SET lock_timeout = '300ms'")
    try:
        with pytest.raises(errors.LockNotAvailable):
            superuser.execute(
                "UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s",
                (T_INVITING,),
            )
        app_conn.commit()
        superuser.execute(
            "UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s", (T_INVITING,)
        )
    finally:
        superuser.execute("RESET lock_timeout")
