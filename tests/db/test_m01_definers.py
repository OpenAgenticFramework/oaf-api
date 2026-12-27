# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Task 21a: the ``m01_identity`` tables and M1's authority definers, on a real Postgres 16.

Credentials are seeded with ``seed_credential`` (Ruling I7). Rows a definer only reads (lifecycle
rows, authority links, grants) are planted by the cluster administrator; a "row of the current
transaction" is planted inside the same transaction that then switches to the calling role.
"""

import hashlib
import re
import uuid
from collections.abc import Iterator
from datetime import timedelta

import psycopg
import pytest
from psycopg import errors
from pydantic import SecretStr

from tests.conftest_seed import SeedCredential, bearer_hash
from tests.dbsupport import plant_claimed_purge

from .conftest import Install

T_A = uuid.UUID(int=0xA1)
T_B = uuid.UUID(int=0xB1)
U_OWNER = uuid.UUID(int=0x11)
U_ADMIN = uuid.UUID(int=0x12)
U_OTHER = uuid.UUID(int=0x13)
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
APPLICATION_ROLES = (
    "oaf_app",
    "oaf_worker",
    "oaf_auth",
    "oaf_vault_service",
    "oaf_notify",
    "oaf_files",
)


def _hash(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


@pytest.fixture
def connect(install: Install, fresh_db: str) -> Iterator[object]:
    opened: list[psycopg.Connection] = []

    def open_as(role: str) -> psycopg.Connection:
        conn = psycopg.connect(install.url(role, fresh_db))
        opened.append(conn)
        return conn

    yield open_as
    for conn in opened:
        conn.close()


def _scoped(conn: psycopg.Connection, value: SecretStr, tenant: uuid.UUID) -> psycopg.Connection:
    conn.execute(SCOPE, (bearer_hash(value), str(tenant)))
    return conn


def _member(su: psycopg.Connection, user: uuid.UUID, tenant: uuid.UUID, role: str) -> uuid.UUID:
    row = su.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s) RETURNING id",
        (user, tenant, role),
    ).fetchone()
    assert row is not None
    return row[0]


def _user(su: psycopg.Connection, user: uuid.UUID, email: str, language: str = "en") -> None:
    su.execute(
        "INSERT INTO m01_identity.users (id, email, name, language) VALUES (%s, %s, %s, %s)",
        (user, email, email.split("@")[0], language),
    )


def _lifecycle(
    su: psycopg.Connection, target: uuid.UUID, op: str, by: str, owner: uuid.UUID | None = None
) -> uuid.UUID:
    row = su.execute(
        'INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id) '
        "VALUES (%s, %s, %s, %s) RETURNING id",
        (target, op, by, owner),
    ).fetchone()
    assert row is not None
    return row[0]


def _link(
    su: psycopg.Connection,
    tenant: uuid.UUID,
    state: str = "active",
    parent: uuid.UUID | None = None,
    purge_after: str | None = None,
) -> None:
    su.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, parent_id, state, purge_after) "
        "VALUES (%s, %s, %s, now() + %s::interval)",
        (tenant, parent, state, purge_after),
    )


def _revoked_events(su: psycopg.Connection) -> list[tuple[uuid.UUID, str, dict[str, str], str]]:
    """``(tenant, type, payload, actor id)`` of every ``.revoked`` row, in the order written."""
    return su.execute(
        "SELECT tenant_id, type, payload, actor ->> 'id' FROM m01_identity.outbox "
        "WHERE type LIKE '%.revoked' ORDER BY id"
    ).fetchall()


def _session_ended(tenant: uuid.UUID, user: uuid.UUID, scope: str) -> tuple[object, ...]:
    ref = f"usr_{user.hex}"
    return (tenant, "identity.session.revoked", {"user_id": ref, "scope": scope}, ref)


def _revoked(su: psycopg.Connection, value: SecretStr) -> bool:
    row = su.execute(
        "SELECT revoked FROM oaf.credentials WHERE hash = %s", (bearer_hash(value),)
    ).fetchone()
    assert row is not None
    return bool(row[0])


# ------------------------------------------------------------------------- the issue's five tests


def test_create_owner_membership_executable_only_by_oaf_tenancy(
    superuser: psycopg.Connection, connect: object
) -> None:
    sig = "oaf.create_owner_membership(uuid)"
    for role in APPLICATION_ROLES:
        held = superuser.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, sig)
        ).fetchone()
        assert held == (False,), role
    assert superuser.execute(
        "SELECT has_function_privilege('oaf_tenancy', %s, 'EXECUTE'), "
        "pg_get_userbyid(proowner) FROM pg_proc WHERE oid = %s::regprocedure",
        (sig, sig),
    ).fetchone() == (True, "oaf_minting")

    # An application role holding a create row of its own transaction is still refused.
    app = connect("oaf_app")  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute(f"SELECT {sig.replace('(uuid)', '(gen_random_uuid())')}")
    app.rollback()

    # oaf_tenancy, with the create row of its own transaction: one owner, once.
    with superuser.transaction():
        row = _lifecycle(superuser, T_A, "create", "signup", U_OWNER)
        superuser.execute("SET LOCAL ROLE oaf_tenancy")
        made = superuser.execute("SELECT oaf.create_owner_membership(%s)", (row,)).fetchone()
        assert made is not None and made[0] is not None
        with pytest.raises(errors.InsufficientPrivilege, match="already has an owner"):
            with superuser.transaction():
                superuser.execute("SELECT oaf.create_owner_membership(%s)", (row,))
    assert superuser.execute("SELECT user_id, tenant_id, role FROM oaf.memberships").fetchall() == [
        (U_OWNER, T_A, "owner")
    ]

    # A create row committed earlier, or one by the publisher, is refused.
    earlier = _lifecycle(superuser, T_B, "create", "setup", U_OTHER)
    with superuser.transaction():
        # A publisher create row cannot name an owner user (the table's own check), so the
        # definer's `by` test is a second wall behind it; this probes the pair.
        publisher_row = _lifecycle(superuser, T_B, "create", "publisher")
        superuser.execute("SET LOCAL ROLE oaf_tenancy")
        for refused in (earlier, publisher_row):
            with pytest.raises(errors.InsufficientPrivilege, match="not a create row"):
                with superuser.transaction():
                    superuser.execute("SELECT oaf.create_owner_membership(%s)", (refused,))


def test_oaf_definers_read_no_module_outbox(superuser: psycopg.Connection) -> None:
    bodies = superuser.execute(
        "SELECT p.oid::regprocedure::text, p.prosrc FROM pg_proc p "
        "JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'oaf'"
    ).fetchall()
    assert len(bodies) >= 28  # the baseline's 12 and Task 21a's 16
    outbox = re.compile(r"\bm\d{2}_[a-z0-9_]+\s*\.\s*(outbox|read_outbox|run_events)\b", re.I)
    # One by name, and it reads no event: A26 empties the purged tenant's rows in M2's outbox and
    # writes tenancy.tenant.purged there, because M2's own rows go with it rather than with a
    # purge_tenant_rows of M2's (contracts README, after list A row 122). Its body is pinned.
    purge = "oaf.complete_grace_end_purge(uuid)"
    # And one more by name, which reads no event either: A102 (oaf-api#29) writes the
    # file.file.stored row of the upload it completes into its own module's outbox, under the
    # link's credential and through that outbox's wall. Its body is pinned.
    complete = "oaf.complete_link_upload(uuid,bigint,text)"
    # And A3's purge completion (oaf-api#30), which reads no event either: it writes
    # file.tenant.purged, an installation-stream row with no tenant, into its own module's outbox
    # when it marks the tombstone purged. Its body is pinned.
    tenant_purge = "oaf.complete_tenant_purge(uuid)"
    assert [
        sig
        for sig, body in bodies
        if outbox.search(body) and sig not in (purge, complete, tenant_purge)
    ] == []
    # The reader's owner reads six columns of M1's outbox and holds nothing else in the database:
    # no privilege on a whole relation, and by column only those (oaf-api#145). A column grant does
    # not show in ``has_table_privilege``, so both are asked.
    reader = "m01_identity_outbox_reader"
    whole = superuser.execute(
        "SELECT n.nspname || '.' || c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p', 'v') "
        "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
        "AND has_table_privilege(%s, c.oid, "
        "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')",
        (reader,),
    ).fetchall()
    assert whole == []
    columns = superuser.execute(
        "SELECT n.nspname || '.' || c.relname, p.privilege, a.attname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped "
        "CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS p(privilege) "
        "WHERE c.relkind IN ('r', 'p', 'v') "
        "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
        "AND has_column_privilege(%s, c.oid, a.attnum, p.privilege)",
        (reader,),
    ).fetchall()
    assert set(columns) == {
        ("m01_identity.outbox", "SELECT", c)
        for c in ("id", "event_id", "tenant_id", "type", "payload", "xact")
    }


def test_enqueue_event_job_row_once_per_consumer_and_event(
    superuser: psycopg.Connection, connect: object
) -> None:
    row = superuser.execute(
        "INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) "
        "VALUES (%s, 'identity.member.added', '{}'::jsonb, '{}'::jsonb) RETURNING event_id",
        (T_A,),
    ).fetchone()
    assert row is not None
    event = row[0]
    worker = connect("oaf_worker")  # type: ignore[operator]
    first = worker.execute("SELECT m01_identity.enqueue_event_job(%s, 'm13')", (event,)).fetchone()
    again = worker.execute("SELECT m01_identity.enqueue_event_job(%s, 'm13')", (event,)).fetchone()
    other = worker.execute("SELECT m01_identity.enqueue_event_job(%s, 'm14')", (event,)).fetchone()
    worker.commit()
    assert first == again and first != other
    assert superuser.execute(
        "SELECT tenant_id, kind, consumer, event_id FROM oaf.jobs ORDER BY consumer"
    ).fetchall() == [(T_A, "event", "m13", event), (T_A, "event", "m14", event)]
    with pytest.raises(errors.InvalidParameterValue):
        worker.execute("SELECT m01_identity.enqueue_event_job(%s, 'm99')", (event,))
    worker.rollback()
    with pytest.raises(errors.NoDataFound):
        worker.execute("SELECT m01_identity.enqueue_event_job(gen_random_uuid(), 'm13')")
    worker.rollback()
    # The same consumer and event id offered for another tenant does not return that job.
    with superuser.transaction():
        superuser.execute("SET LOCAL ROLE m01_identity_event_jobs")
        with pytest.raises(errors.InsufficientPrivilege, match="another tenant"):
            superuser.execute("SELECT oaf.enqueue_event_job_row(%s, 'm13', %s)", (T_B, event))
    # Nobody but the event-job owners calls the row writer directly.
    for role in ("oaf_app", "oaf_worker"):
        conn = connect(role)  # type: ignore[operator]
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("SELECT oaf.enqueue_event_job_row(%s, 'm13', gen_random_uuid())", (T_B,))
        conn.rollback()


def test_credential_id_is_not_the_hash(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    value = seed_credential("session", T_A, U_OWNER)
    row = superuser.execute(
        "SELECT credential_id, hash FROM oaf.credentials WHERE hash = %s", (bearer_hash(value),)
    ).fetchone()
    assert row is not None
    credential_id, digest = row
    assert str(credential_id) != digest
    assert credential_id.hex not in digest and credential_id.hex not in value.get_secret_value()
    assert hashlib.sha256(str(credential_id).encode()).hexdigest() != digest
    app = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
    assert app.execute("SELECT oaf.current_credential_id()").fetchone() == (credential_id,)
    app.rollback()
    second = seed_credential("session", T_A, U_OWNER)
    ids = superuser.execute("SELECT count(DISTINCT credential_id) FROM oaf.credentials").fetchone()
    assert ids == (2,) and second.get_secret_value() != value.get_secret_value()


def test_current_credential_is_operator_true_only_for_operator_session(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    _user(superuser, U_OWNER, "operator@example.test")
    _user(superuser, U_OTHER, "someone@example.test")
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (U_OWNER,))
    cases = [
        (seed_credential("session", T_A, U_OWNER), T_A, True),
        (seed_credential("session", T_A, U_OTHER), T_A, False),
        (seed_credential("api_key", T_A, U_OWNER), T_A, False),
        (seed_credential("job", T_A), T_A, False),
        (seed_credential("session", T_A, U_OWNER, auth_method="restore"), T_A, False),
        (seed_credential("session", T_A, U_OWNER, timedelta(seconds=-1)), T_A, False),
    ]
    revoked = seed_credential("session", T_A, U_OWNER)
    superuser.execute(
        "UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (bearer_hash(revoked),)
    )
    cases.append((revoked, T_A, False))
    live = cases[0][0]
    cases.append((live, T_B, False))  # the operator's hash presented for another tenant
    for role in ("oaf_app", "oaf_auth"):
        for value, tenant, expected in cases:
            conn = _scoped(connect(role), value, tenant)  # type: ignore[operator]
            got = conn.execute("SELECT oaf.current_credential_is_operator()").fetchone()
            conn.rollback()
            assert got == (expected,), (role, tenant, expected)
    unscoped = connect("oaf_app")  # type: ignore[operator]
    assert unscoped.execute("SELECT oaf.current_credential_is_operator()").fetchone() == (False,)


# ------------------------------------------------------------------- the tables and the tenant wall


def test_tenant_tables_are_walled(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    a = seed_credential("session", T_A, U_OWNER)
    b = seed_credential("session", T_B, U_OTHER)
    app = _scoped(connect("oaf_app"), a, T_A)  # type: ignore[operator]
    app.execute("INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, 'core')", (T_A,))
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute("INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, 'x')", (T_B,))
    app.rollback()
    app = _scoped(app, a, T_A)
    app.execute("INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, 'core')", (T_A,))
    app.commit()
    other = _scoped(connect("oaf_app"), b, T_B)  # type: ignore[operator]
    assert other.execute("SELECT count(*) FROM m01_identity.teams").fetchone() == (0,)
    other.rollback()
    nobody = connect("oaf_app")  # type: ignore[operator]
    assert nobody.execute("SELECT count(*) FROM m01_identity.teams").fetchone() == (0,)
    with pytest.raises(errors.InsufficientPrivilege):
        nobody.execute("SELECT count(*) FROM m01_identity.users")


# ------------------------------------------------------------------------------ membership definers


def test_set_member_role_own_tenant_and_never_the_last_owner(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    owner = _member(superuser, U_OWNER, T_A, "owner")
    admin = _member(superuser, U_ADMIN, T_A, "admin")
    elsewhere = _member(superuser, U_OTHER, T_B, "viewer")
    a = seed_credential("session", T_A, U_ADMIN)
    app = connect("oaf_app")  # type: ignore[operator]

    _scoped(app, a, T_A)
    assert app.execute("SELECT oaf.set_member_role(%s, 'builder')", (admin,)).fetchone() == (
        "admin",
    )
    app.commit()
    _scoped(app, a, T_A)
    with pytest.raises(errors.NoDataFound):
        app.execute("SELECT oaf.set_member_role(%s, 'admin')", (elsewhere,))
    app.rollback()
    _scoped(app, a, T_A)
    with pytest.raises(errors.ObjectNotInPrerequisiteState):
        app.execute("SELECT oaf.set_member_role(%s, 'admin')", (owner,))
    app.rollback()
    _scoped(app, a, T_A)
    with pytest.raises(errors.InvalidParameterValue):
        app.execute("SELECT oaf.set_member_role(%s, 'root')", (admin,))
    app.rollback()
    for kind in ("job", "delegation", "run"):
        cred = seed_credential(kind, T_A, U_ADMIN)
        _scoped(app, cred, T_A)
        with pytest.raises(errors.InsufficientPrivilege):
            app.execute("SELECT oaf.set_member_role(%s, 'viewer')", (admin,))
        app.rollback()
    assert superuser.execute("SELECT role FROM oaf.memberships ORDER BY role").fetchall() == [
        ("builder",),
        ("owner",),
        ("viewer",),
    ]


def test_remove_membership_ends_the_members_sessions(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    owner = _member(superuser, U_OWNER, T_A, "owner")
    other = _member(superuser, U_OTHER, T_A, "viewer")
    _member(superuser, U_OTHER, T_B, "viewer")
    caller = seed_credential("session", T_A, U_OWNER)
    removed_session = seed_credential("session", T_A, U_OTHER)
    kept_session = seed_credential("session", T_B, U_OTHER)
    app = _scoped(connect("oaf_app"), caller, T_A)  # type: ignore[operator]
    with pytest.raises(errors.ObjectNotInPrerequisiteState):
        app.execute("SELECT oaf.remove_membership(%s)", (owner,))
    app.rollback()
    _scoped(app, caller, T_A)
    assert app.execute("SELECT oaf.remove_membership(%s)", (other,)).fetchone() == (U_OTHER,)
    app.commit()
    assert _revoked(superuser, removed_session) and not _revoked(superuser, kept_session)
    assert not _revoked(superuser, caller)


def test_member_profiles_stay_in_their_scope(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    _user(superuser, U_OWNER, "owner@example.test", "es")
    _user(superuser, U_OTHER, "other@example.test")
    _member(superuser, U_OWNER, T_A, "owner")
    _member(superuser, U_OWNER, T_B, "viewer")
    _member(superuser, U_OTHER, T_B, "owner")
    app = connect("oaf_app")  # type: ignore[operator]
    for kind in ("session", "api_key", "run", "delegation", "job"):
        cred = seed_credential(kind, T_A, U_OWNER)
        rows = (
            _scoped(app, cred, T_A)
            .execute("SELECT user_id, role, email, language FROM oaf.member_profiles()")
            .fetchall()
        )
        app.rollback()
        assert rows == [(U_OWNER, "owner", "owner@example.test", "es")], kind
    for kind in ("approval_link", "file_link"):
        cred = seed_credential(kind, T_A, U_OWNER)
        assert _scoped(app, cred, T_A).execute(
            "SELECT count(*) FROM oaf.member_profiles()"
        ).fetchone() == (0,)
        app.rollback()


def test_my_memberships_is_withdrawn(superuser: psycopg.Connection) -> None:
    """A7 was replaced by A141 (ruled 2026-11-03, oaf-api#131): created by 0002, dropped by 0009,
    so a migrated database has no such function for anything to call."""
    assert superuser.execute("SELECT to_regprocedure('oaf.my_memberships()')").fetchone() == (None,)


# ------------------------------------------------------------------------ credential definers


def test_revoke_tenant_credentials_only_while_deleting_its_own_tenant(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    caller = seed_credential("session", T_A, U_OWNER)
    key = seed_credential("api_key", T_A, U_OWNER)
    elsewhere = seed_credential("session", T_B, U_OTHER)
    outgoing = seed_credential("delegation", T_B, acting_tenant=T_A)  # A's, into B
    superuser.execute(
        "INSERT INTO oaf.jobs (tenant_id, kind) VALUES (%s, 'x'), (%s, 'x')", (T_A, T_B)
    )
    app = connect("oaf_app")  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege, match="not being deleted"):
        _scoped(app, caller, T_A).execute("SELECT oaf.revoke_tenant_credentials()")
    app.rollback()
    _link(superuser, T_A, "deleted", purge_after="30 days")
    with pytest.raises(errors.InsufficientPrivilege):
        _scoped(app, key, T_A).execute("SELECT oaf.revoke_tenant_credentials()")
    app.rollback()
    _scoped(app, caller, T_A).execute("SELECT oaf.revoke_tenant_credentials()")
    app.commit()
    assert _revoked(superuser, caller) and _revoked(superuser, key)
    assert _revoked(superuser, outgoing) and not _revoked(superuser, elsewhere)
    by = f"ten_{T_A.hex}"
    assert _revoked_events(superuser) == [
        (T_A, "identity.tenant_credentials.revoked", {}, by),
        (T_B, "identity.delegation.revoked", {"acting_tenant_id": by}, by),
    ]
    assert superuser.execute("SELECT tenant_id, state FROM oaf.jobs ORDER BY state").fetchall() == [
        (T_A, "cancelled"),
        (T_B, "queued"),
    ]


def test_revoke_all_sessions_is_oaf_auths_and_sessions_only(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    s1 = seed_credential("session", T_A, U_OWNER)
    s2 = seed_credential("session", T_B, U_OWNER)
    key = seed_credential("api_key", T_A, U_OWNER)
    other = seed_credential("session", T_A, U_OTHER)
    app = connect("oaf_app")  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute("SELECT oaf.revoke_all_sessions(%s)", (U_OWNER,))
    auth = connect("oaf_auth")  # type: ignore[operator]
    assert auth.execute("SELECT oaf.revoke_all_sessions(%s)", (U_OWNER,)).fetchone() == (2,)
    auth.commit()
    assert [_revoked(superuser, v) for v in (s1, s2, key, other)] == [True, True, False, False]
    # One row per tenant a session ended in, and none for a call that ends nothing.
    ended = [_session_ended(t, U_OWNER, "everywhere") for t in (T_A, T_B)]
    assert _revoked_events(superuser) == ended
    assert auth.execute("SELECT oaf.revoke_all_sessions(%s)", (U_OWNER,)).fetchone() == (0,)
    auth.commit()
    assert _revoked_events(superuser) == ended


def test_a_rolled_back_revocation_leaves_no_event(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    session = seed_credential("session", T_A, U_OWNER)
    auth = connect("oaf_auth")  # type: ignore[operator]
    assert auth.execute("SELECT oaf.revoke_all_sessions(%s)", (U_OWNER,)).fetchone() == (1,)
    auth.rollback()
    assert not _revoked(superuser, session)
    assert _revoked_events(superuser) == []


def test_a_password_reset_is_named_as_the_scope(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """The scope is read from the reset token this transaction spent, for its own user only."""
    seed_credential("session", T_A, U_OWNER)
    seed_credential("session", T_A, U_OTHER)
    _user(superuser, U_OWNER, "owner@example.com")
    superuser.execute(
        "INSERT INTO m01_identity.email_tokens (hash, user_id, purpose, expires_at) "
        "VALUES (%s, %s, 'password_reset', now() + interval '1 hour')",
        (_hash("reset"), U_OWNER),
    )
    auth = connect("oaf_auth")  # type: ignore[operator]
    auth.execute("UPDATE m01_identity.email_tokens SET used_at = now()")
    for user in (U_OWNER, U_OTHER):
        auth.execute("SELECT oaf.revoke_all_sessions(%s)", (user,))
    auth.commit()
    assert _revoked_events(superuser) == [
        _session_ended(T_A, U_OWNER, "password_reset"),
        _session_ended(T_A, U_OTHER, "everywhere"),
    ]


def test_only_the_revoking_definers_owner_writes_a_revoked_event(
    superuser: psycopg.Connection, connect: object
) -> None:
    """No application role can name a tenant and put a row in its outbox, and the owner itself
    writes no other type."""
    call = "SELECT m01_identity.write_revoked_event(%s, %s, '{}', '{}')"
    for role in APPLICATION_ROLES:
        conn = connect(role)  # type: ignore[operator]
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute(call, (T_A, "identity.session.revoked"))
        conn.rollback()
    superuser.execute("SET ROLE oaf_owner")
    try:
        for tenant, type_ in ((None, "identity.session.revoked"), (T_A, "identity.member.added")):
            with pytest.raises(errors.InvalidParameterValue):
                superuser.execute(call, (tenant, type_))
    finally:
        superuser.execute("RESET ROLE")
    assert superuser.execute("SELECT count(*) FROM m01_identity.outbox").fetchone() == (0,)


def test_revoke_tenant_credentials_for_takes_the_target_from_this_transactions_delete_row(
    superuser: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    publisher = seed_credential("session", T_A, U_OWNER)
    buyer = seed_credential("api_key", T_B)
    t_c = uuid.UUID(int=0xC1)
    outgoing = seed_credential("delegation", t_c, acting_tenant=T_B)  # the buyer's, into C
    earlier = _lifecycle(superuser, T_B, "delete", "publisher")
    with superuser.transaction():
        superuser.execute(SCOPE, (bearer_hash(publisher), str(T_A)))
        own = _lifecycle(superuser, T_A, "delete", "self")
        create = _lifecycle(superuser, T_B, "create", "publisher")
        superuser.execute("SET LOCAL ROLE oaf_tenancy")
        for refused, why in (
            (earlier, "not a delete row"),
            (create, "not a delete row"),
            (own, "own tenant"),
        ):
            with pytest.raises(errors.InsufficientPrivilege, match=why):
                with superuser.transaction():
                    superuser.execute("SELECT oaf.revoke_tenant_credentials_for(%s)", (refused,))
    assert not _revoked(superuser, buyer) and not _revoked(superuser, publisher)
    with superuser.transaction():
        superuser.execute(SCOPE, (bearer_hash(publisher), str(T_A)))
        row = _lifecycle(superuser, T_B, "delete", "publisher")
        superuser.execute("SET LOCAL ROLE oaf_tenancy")
        superuser.execute("SELECT oaf.revoke_tenant_credentials_for(%s)", (row,))
    assert _revoked(superuser, buyer) and _revoked(superuser, outgoing)
    assert not _revoked(superuser, publisher)
    by = f"ten_{T_A.hex}"
    assert _revoked_events(superuser) == [
        (T_B, "identity.tenant_credentials.revoked", {}, by),
        (t_c, "identity.delegation.revoked", {"acting_tenant_id": f"ten_{T_B.hex}"}, by),
    ]


def test_mint_buyer_api_key_only_from_this_transactions_publisher_create_row(
    superuser: psycopg.Connection,
) -> None:
    superuser.execute(
        "UPDATE m01_identity.installation_auth_settings SET buyer_first_key_lifetime = '30 days'"
    )
    earlier = _lifecycle(superuser, T_B, "create", "publisher")
    with superuser.transaction():
        signup = _lifecycle(superuser, T_B, "create", "signup", U_OWNER)
        superuser.execute("SET LOCAL ROLE oaf_app")
        for refused in (earlier, signup):
            with pytest.raises(errors.InsufficientPrivilege, match="not a buyer create row"):
                with superuser.transaction():
                    superuser.execute("SELECT * FROM oaf.mint_buyer_api_key(%s)", (refused,))
    with superuser.transaction():
        row = _lifecycle(superuser, T_B, "create", "publisher")
        superuser.execute("SET LOCAL ROLE oaf_app")
        minted = superuser.execute(
            "SELECT api_key_id, credential, expires_at - now() FROM oaf.mint_buyer_api_key(%s)",
            (row,),
        ).fetchone()
    assert minted is not None
    key_id, value, lifetime = minted
    assert lifetime == timedelta(days=30)
    # Once per buyer: a second publisher create row for the same buyer mints nothing.
    with superuser.transaction():
        again = _lifecycle(superuser, T_B, "create", "publisher")
        superuser.execute("SET LOCAL ROLE oaf_app")
        with pytest.raises(errors.InsufficientPrivilege, match="already has its first key"):
            with superuser.transaction():
                superuser.execute("SELECT * FROM oaf.mint_buyer_api_key(%s)", (again,))
    assert superuser.execute(
        "SELECT c.tenant_id, c.kind, c.credential_id, k.role, k.self_rotating, "
        "k.expires_at = c.expires_at FROM oaf.credentials c "
        "JOIN m01_identity.api_keys k ON k.id = c.credential_id WHERE c.hash = %s",
        (_hash_value(value),),
    ).fetchone() == (T_B, "api_key", key_id, "admin", True, True)


def _hash_value(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _family(su: psycopg.Connection, user: uuid.UUID) -> uuid.UUID:
    """A refresh family of ``user`` (creating the user if needed): one token row, as a login
    leaves it. ``oaf.mint_session`` and A24 refuse a family that is not the user's (oaf-api#158)."""
    su.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, 'planted') "
        "ON CONFLICT (id) DO NOTHING",
        (user, f"{user.hex}@example.com"),
    )
    family = uuid.uuid4()
    su.execute(
        "INSERT INTO m01_identity.refresh_tokens (hash, user_id, family_id, last_tenant_id, "
        "idle_expires_at, absolute_expires_at, auth_time, auth_method) VALUES (%s, %s, %s, NULL, "
        "now() + interval '7 days', now() + interval '30 days', now(), 'password')",
        (_hash(f"refresh-{family}"), user, family),
    )
    return family


def _restore_refusal(
    auth: psycopg.Connection, user: uuid.UUID, membership: uuid.UUID, family: uuid.UUID
) -> str:
    """A24 called as oaf-auth calls it, expected to refuse: the code it names, rolled back."""
    with pytest.raises(errors.RaiseException) as refused:
        auth.execute(
            "SELECT oaf.mint_restore_session(%s, %s, %s, %s)",
            (user, _hash(f"r-{user}-{membership}-{uuid.uuid4()}"), membership, family),
        )
    auth.rollback()
    return refused.value.diag.message_primary or ""


def _restore_sessions(su: psycopg.Connection) -> int:
    row = su.execute("SELECT count(*) FROM oaf.credentials WHERE auth_method = 'restore'")
    found = row.fetchone()
    assert found is not None
    return int(found[0])


def test_mint_restore_session_owner_within_the_grace_only(
    superuser: psycopg.Connection, connect: object
) -> None:
    """Each refusal names its code (oaf-api#210), and none of them mints a row.

    The membership is checked to be the caller's **first**: another user's owner membership of a
    deleted workspace answers exactly as an id that names nothing, so nothing about it -- its role,
    its state, its grace -- is told to a user who is not its member.
    """
    owner = _member(superuser, U_OWNER, T_A, "owner")
    admin = _member(superuser, U_ADMIN, T_A, "admin")
    live_owner = _member(superuser, U_OWNER, T_B, "owner")
    _link(superuser, T_A, "deleted", purge_after="30 days")
    _link(superuser, T_B, "active")
    auth = connect("oaf_auth")  # type: ignore[operator]
    families = {user: _family(superuser, user) for user in (U_OWNER, U_ADMIN, U_OTHER)}
    for user, membership, code in (
        (U_OTHER, owner, "auth.membership_not_found"),  # someone else's owner membership
        (U_OWNER, uuid.uuid4(), "auth.membership_not_found"),  # names nothing
        (U_ADMIN, admin, "auth.restore_not_allowed"),
        (U_OWNER, live_owner, "tenant.invalid_state"),
    ):
        assert _restore_refusal(auth, user, membership, families[user]) == code, (user, membership)
    assert _restore_sessions(superuser) == 0
    auth.execute(
        "SELECT oaf.mint_restore_session(%s, %s, %s, %s)",
        (U_OWNER, _hash("ok"), owner, families[U_OWNER]),
    )
    auth.commit()
    assert superuser.execute(
        "SELECT tenant_id, kind, subject_id, auth_method, expires_at - now() <= interval '15 min', "
        "refresh_family_id FROM oaf.credentials WHERE hash = %s",
        (_hash("ok"),),
    ).fetchone() == (T_A, "session", U_OWNER, "restore", True, families[U_OWNER])
    # Restored (A63 puts the link back to active): none is issued any more.
    superuser.execute("UPDATE oaf.tenant_links SET state = 'active' WHERE tenant_id = %s", (T_A,))
    assert _restore_refusal(auth, U_OWNER, owner, families[U_OWNER]) == "tenant.invalid_state"
    # Deleted again, and the grace over: grace_expired, and nothing minted.
    superuser.execute(
        "UPDATE oaf.tenant_links SET state = 'deleted', purge_after = now() - interval '1 second' "
        "WHERE tenant_id = %s",
        (T_A,),
    )
    assert _restore_refusal(auth, U_OWNER, owner, families[U_OWNER]) == "tenant.grace_expired"
    assert _restore_sessions(superuser) == 1
    with pytest.raises(errors.InvalidParameterValue):
        auth.execute(
            "SELECT oaf.mint_restore_session(%s, %s, %s, %s)",
            (U_OWNER, "nothex", owner, families[U_OWNER]),
        )
    auth.rollback()
    app = connect("oaf_app")  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute(
            "SELECT oaf.mint_restore_session(%s, %s, %s, %s)",
            (U_OWNER, _hash("x"), owner, families[U_OWNER]),
        )


def test_install_and_grant_delegations_and_their_revocation(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    t_c = uuid.UUID(int=0xC1)
    publisher = seed_credential("session", T_A, U_OWNER)
    stranger = seed_credential("session", t_c, U_OTHER)
    _link(superuser, T_B, "active", parent=T_A)
    app = connect("oaf_app")  # type: ignore[operator]

    # Install: only into the caller's own active buyer.
    with pytest.raises(errors.InsufficientPrivilege):
        _scoped(app, stranger, t_c).execute(
            "SELECT oaf.mint_install_delegation(%s, %s)", (_hash("d0"), T_B)
        )
    app.rollback()
    installation = (
        _scoped(app, publisher, T_A)
        .execute("SELECT oaf.mint_install_delegation(%s, %s)", (_hash("d1"), T_B))
        .fetchone()
    )
    app.commit()
    assert installation is not None
    assert superuser.execute(
        "SELECT c.tenant_id, c.acting_tenant_id, g.installation_id, "
        "c.expires_at <= now() + interval '15 minutes' FROM oaf.credentials c "
        "JOIN oaf.credential_grants g ON g.credential_hash = c.hash WHERE c.hash = %s",
        (_hash("d1"),),
    ).fetchone() == (T_B, T_A, installation[0], True)

    # Grant: approved, unexpired, to this publisher; capped at the grant's expiry.
    grant = uuid.uuid4()
    superuser.execute(
        "INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state, expires_at) "
        "VALUES (%s, %s, %s, 'approved', now() + interval '5 minutes')",
        (grant, T_B, T_A),
    )
    with pytest.raises(errors.InsufficientPrivilege):
        _scoped(app, stranger, t_c).execute(
            "SELECT oaf.mint_delegation_for_grant(%s, %s)", (_hash("g0"), grant)
        )
    app.rollback()
    assert _scoped(app, publisher, T_A).execute(
        "SELECT oaf.mint_delegation_for_grant(%s, %s)", (_hash("g1"), grant)
    ).fetchone() == (T_B,)
    app.commit()
    assert superuser.execute(
        "SELECT c.expires_at = s.expires_at FROM oaf.credentials c, oaf.support_grant_links s "
        "WHERE c.hash = %s",
        (_hash("g1"),),
    ).fetchone() == (True,)
    superuser.execute("UPDATE oaf.support_grant_links SET state = 'revoked'")
    with pytest.raises(errors.InsufficientPrivilege):
        _scoped(app, publisher, T_A).execute(
            "SELECT oaf.mint_delegation_for_grant(%s, %s)", (_hash("g2"), grant)
        )
    app.rollback()

    # Revocation: a party only, exactly one of the two.
    with pytest.raises(errors.InsufficientPrivilege):
        _scoped(app, stranger, t_c).execute(
            "SELECT oaf.revoke_delegations(%s, NULL)", (installation[0],)
        )
    app.rollback()
    with pytest.raises(errors.InvalidParameterValue):
        _scoped(app, publisher, T_A).execute(
            "SELECT oaf.revoke_delegations(%s, %s)", (installation[0], grant)
        )
    app.rollback()
    buyer = seed_credential("session", T_B, U_ADMIN)
    assert _scoped(app, buyer, T_B).execute(
        "SELECT oaf.revoke_delegations(%s, NULL)", (installation[0],)
    ).fetchone() == (1,)
    assert _scoped(app, publisher, T_A).execute(
        "SELECT oaf.revoke_delegations(NULL, %s)", (grant,)
    ).fetchone() == (1,)
    app.commit()
    assert superuser.execute(
        "SELECT bool_and(revoked) FROM oaf.credentials WHERE kind = 'delegation'"
    ).fetchone() == (True,)
    # Both rows are the buyer's, where the delegation was admitted, whichever side revoked it.
    payload = {"acting_tenant_id": f"ten_{T_A.hex}"}
    assert _revoked_events(superuser) == [
        (T_B, "identity.delegation.revoked", payload, f"ten_{T_B.hex}"),
        (T_B, "identity.delegation.revoked", payload, f"ten_{T_A.hex}"),
    ]


# ---------------------------------------------------------------------------------- the purges


@pytest.fixture
def purge_claim(superuser: psycopg.Connection) -> uuid.UUID:
    """T_B's grace-end purge, claimed through M2's real state (``oaf.tenant_purge_claimed``)."""
    plant_claimed_purge(superuser, T_B)
    return T_B


def test_purges_refuse_an_unclaimed_tenant_and_remove_a_claimed_ones_rows(
    superuser: psycopg.Connection, connect: object, purge_claim: uuid.UUID
) -> None:
    for tenant in (T_A, T_B):
        superuser.execute(
            "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, 'core')", (tenant,)
        )
        superuser.execute(
            "INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) "
            "VALUES (%s, 'identity.team.created', '{}', '{}')",
            (tenant,),
        )
        _member(superuser, U_OWNER, tenant, "owner")
        _link(superuser, tenant, "deleted", purge_after="-1 day")
    for fn in ("m01_identity.purge_tenant_rows", "oaf.purge_tenant_authority_rows"):
        with superuser.transaction():
            superuser.execute("SET LOCAL ROLE oaf_maint")
            with pytest.raises(errors.InsufficientPrivilege, match="not claimed"):
                with superuser.transaction():
                    superuser.execute(f"SELECT {fn}(%s)", (T_A,))
            superuser.execute(f"SELECT {fn}(%s)", (purge_claim,))
    counts = superuser.execute(
        "SELECT (SELECT array_agg(DISTINCT tenant_id) FROM m01_identity.teams), "
        "(SELECT array_agg(DISTINCT tenant_id) FROM m01_identity.outbox), "
        "(SELECT array_agg(DISTINCT tenant_id) FROM oaf.memberships), "
        "(SELECT array_agg(DISTINCT tenant_id) FROM oaf.tenant_links)"
    ).fetchone()
    assert counts == ([T_A], [T_A], [T_A], [T_A])
    app = connect("oaf_app")  # type: ignore[operator]
    for fn in ("m01_identity.purge_tenant_rows", "oaf.purge_tenant_authority_rows"):
        with pytest.raises(errors.InsufficientPrivilege):
            app.execute(f"SELECT {fn}(%s)", (purge_claim,))
        app.rollback()


def test_read_outbox_returns_ids_and_types_only(
    superuser: psycopg.Connection, connect: object
) -> None:
    superuser.execute(
        "INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) VALUES "
        "(%s, 'identity.invitation.created', '{\"kind\": \"user\"}', "
        '\'{"invitation_id": "inv_1", "role": "admin", "email": "x@example.test"}\')',
        (T_A,),
    )
    worker = connect("oaf_worker")  # type: ignore[operator]
    rows = worker.execute(
        "SELECT tenant_id, type, ids FROM m01_identity.read_outbox(0, 10)"
    ).fetchall()
    assert rows == [(T_A, "identity.invitation.created", {"invitation_id": "inv_1"})]
    with pytest.raises(errors.InvalidParameterValue):
        worker.execute("SELECT * FROM m01_identity.read_outbox(0, 0)")


# ---------------------------------------------------- 2026-11-01 (oaf-api#12 G1 and G2)

_VALUE = re.compile(r"(oaf[skrdjal])_ten_([0-9a-f]{32})_([0-9a-f]{64})")


def _named_row(su: psycopg.Connection, value: str) -> tuple[uuid.UUID, str, str]:
    """The tenant part and kind prefix of a definer-built value, checked against its row."""
    found = _VALUE.fullmatch(value)
    assert found is not None, "not in the bearer value format"
    prefix, tenant_hex, secret = found.groups()
    row = su.execute(
        "SELECT tenant_id, kind FROM oaf.credentials WHERE hash = %s", (_hash_value(value),)
    ).fetchone()
    assert row is not None, "the stored hash is not the sha256 of the whole value"
    # The secret part alone, or the value without its prefix, names no row.
    for part in (secret, value[len(prefix) + 1 :]):
        assert su.execute(
            "SELECT count(*) FROM oaf.credentials WHERE hash = %s", (_hash_value(part),)
        ).fetchone() == (0,)
    assert uuid.UUID(hex=tenant_hex) == row[0]
    return row[0], prefix, row[1]


def test_dequeue_job_value_names_the_jobs_tenant_and_kind(
    superuser: psycopg.Connection, connect: object
) -> None:
    for tenant in (T_A, T_B):
        superuser.execute(
            "INSERT INTO oaf.jobs (tenant_id, kind) VALUES (%s, 'tenant_job')", (tenant,)
        )
    worker = connect("oaf_worker")  # type: ignore[operator]
    seen = []
    for _ in range(2):
        row = worker.execute("SELECT job_tenant_id, credential FROM oaf.dequeue_job()").fetchone()
        worker.commit()
        assert row is not None
        tenant, prefix, kind = _named_row(superuser, row[1])
        assert (tenant, prefix, kind) == (row[0], "oafj", "job")
        seen.append(tenant)
    assert sorted(seen) == sorted([T_A, T_B])


def test_buyer_first_key_value_names_the_buyer(superuser: psycopg.Connection) -> None:
    with superuser.transaction():
        row = _lifecycle(superuser, T_B, "create", "publisher")
        superuser.execute("SET LOCAL ROLE oaf_app")
        minted = superuser.execute(
            "SELECT credential FROM oaf.mint_buyer_api_key(%s)", (row,)
        ).fetchone()
    assert minted is not None
    assert _named_row(superuser, minted[0]) == (T_B, "oafk", "api_key")


def test_every_delegation_mint_records_the_callers_subject(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """G2: whatever the form, the delegation's subject is the minting credential's subject."""
    session = seed_credential("session", T_A, U_OWNER)
    key = seed_credential("api_key", T_A, U_ADMIN)  # a key minted by U_ADMIN's session
    _link(superuser, T_B, "active", parent=T_A)
    installation = uuid.uuid4()
    superuser.execute(
        "INSERT INTO oaf.installations (installation_id, tenant_id, publisher_tenant_id) "
        "VALUES (%s, %s, %s)",
        (installation, T_B, T_A),
    )
    grant = uuid.uuid4()
    superuser.execute(
        "INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state, expires_at) "
        "VALUES (%s, %s, %s, 'approved', now() + interval '5 minutes')",
        (grant, T_B, T_A),
    )
    app = connect("oaf_app")  # type: ignore[operator]
    for caller, subject in ((session, U_OWNER), (key, U_ADMIN)):
        for statement, argument in (
            ("SELECT oaf.mint_delegation(%s, %s)", installation),
            ("SELECT oaf.mint_delegation_for_grant(%s, %s)", grant),
            ("SELECT oaf.mint_install_delegation(%s, %s)", T_B),
        ):
            label = f"{statement}{subject}"
            _scoped(app, caller, T_A).execute(statement, (_hash(label), argument))
            app.commit()
            assert superuser.execute(
                "SELECT tenant_id, acting_tenant_id, subject_id FROM oaf.credentials "
                "WHERE hash = %s",
                (_hash(label),),
            ).fetchone() == (T_B, T_A, subject), statement


# ------------------------------------------------- refresh families (oaf-api#158, A127 and A128)

MINT_SESSION = "SELECT oaf.mint_session(%s, %s, %s, %s, %s, %s)"


def _mint(
    auth: psycopg.Connection,
    user: uuid.UUID,
    label: str,
    tenant: uuid.UUID,
    family: uuid.UUID,
    method: str = "password",
) -> str:
    """One session minted as oaf-auth mints it, committed; returns its hash."""
    digest = _hash(label)
    auth.execute(MINT_SESSION, (user, digest, tenant, family, "2026-11-01T00:00:00Z", method))
    auth.commit()
    return digest


def _revoked_hash(su: psycopg.Connection, digest: str) -> bool:
    row = su.execute("SELECT revoked FROM oaf.credentials WHERE hash = %s", (digest,)).fetchone()
    assert row is not None, digest
    return bool(row[0])


def _sole_executor_is_oaf_auth(su: psycopg.Connection, signature: str, owner: str) -> None:
    for role in APPLICATION_ROLES:
        held = su.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, signature)
        ).fetchone()
        assert held == (role == "oaf_auth",), (signature, role)
    assert su.execute(
        "SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = %s::regprocedure", (signature,)
    ).fetchone() == (owner,), signature


def test_mint_session_refuses_null_family_auth_time_or_method(
    superuser: psycopg.Connection, connect: object
) -> None:
    """M01 section 2: six required arguments, none defaulted; a NULL raises 22023, and so does a
    family that is not the user's; the three-argument form no longer exists. A refused call mints
    nothing, and an accepted one writes the family, auth_time and auth_method it was given."""
    _member(superuser, U_OWNER, T_A, "builder")
    _member(superuser, U_OTHER, T_A, "builder")
    mine, theirs = _family(superuser, U_OWNER), _family(superuser, U_OTHER)
    revoked = _family(superuser, U_OWNER)
    superuser.execute(
        "UPDATE m01_identity.refresh_tokens SET revoked = true WHERE family_id = %s", (revoked,)
    )
    auth = connect("oaf_auth")  # type: ignore[operator]
    at = "2026-11-01T00:00:00Z"
    good = (U_OWNER, _hash("never"), T_A, mine, at, "password")
    for position in range(6):
        args = list(good)
        args[position] = None
        with pytest.raises(errors.InvalidParameterValue, match="invalid argument"):
            auth.execute(MINT_SESSION, args)
        auth.rollback()
    # Another user's family, one that names nothing, and the user's own fully revoked family: a
    # revoked family mints nothing more, so a caller that raced its revocation adds no live token.
    for family in (theirs, uuid.uuid4(), revoked):
        with pytest.raises(errors.InvalidParameterValue, match="refresh family of that user"):
            auth.execute(MINT_SESSION, (U_OWNER, _hash("never"), T_A, family, at, "password"))
        auth.rollback()
    with pytest.raises(errors.UndefinedFunction):
        auth.execute("SELECT oaf.mint_session(%s, %s, %s)", (U_OWNER, _hash("never"), T_A))
    auth.rollback()
    with pytest.raises(errors.UndefinedFunction):
        auth.execute(
            "SELECT oaf.mint_restore_session(%s, %s, %s)", (U_OWNER, _hash("never"), uuid.uuid4())
        )
    auth.rollback()
    for family in (None, theirs, revoked):  # A24 takes the family on the same terms
        with pytest.raises(errors.InvalidParameterValue):
            auth.execute(
                "SELECT oaf.mint_restore_session(%s, %s, %s, %s)",
                (U_OWNER, _hash("never"), uuid.uuid4(), family),
            )
        auth.rollback()
    assert superuser.execute(
        "SELECT count(*) FROM oaf.credentials WHERE hash = %s", (_hash("never"),)
    ).fetchone() == (0,)

    # The negative control: the same call with every argument present mints, and records them.
    digest = _mint(auth, U_OWNER, "ok", T_A, mine)
    assert superuser.execute(
        "SELECT kind, subject_id, refresh_family_id, auth_time = %s::timestamptz, auth_method "
        "FROM oaf.credentials WHERE hash = %s",
        (at, digest),
    ).fetchone() == ("session", U_OWNER, mine, True, "password")
    _sole_executor_is_oaf_auth(
        superuser, "oaf.mint_session(uuid,text,uuid,uuid,timestamptz,text)", "oaf_minting"
    )
    _sole_executor_is_oaf_auth(
        superuser, "oaf.mint_restore_session(uuid,text,uuid,uuid)", "oaf_minting"
    )


def test_revoke_session_family_revokes_only_that_familys_sessions(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """A127: every session of one family, in every tenant, restore sessions of it included, and
    nothing else -- not another family of the same user, not a session with no family, not another
    kind. A NULL family is 22023, and oaf_app cannot call it."""
    _member(superuser, U_OWNER, T_A, "owner")
    _member(superuser, U_OWNER, T_B, "builder")
    stolen, other = _family(superuser, U_OWNER), _family(superuser, U_OWNER)
    auth = connect("oaf_auth")  # type: ignore[operator]
    in_a = _mint(auth, U_OWNER, "stolen-a", T_A, stolen)
    in_b = _mint(auth, U_OWNER, "stolen-b", T_B, stolen)
    restore = _mint(auth, U_OWNER, "stolen-restore", T_A, stolen, method="restore")
    kept = _mint(auth, U_OWNER, "other-a", T_A, other)
    no_family = bearer_hash(seed_credential("session", T_A, U_OWNER))
    key = bearer_hash(seed_credential("api_key", T_A, U_OWNER))

    revoked = auth.execute("SELECT oaf.revoke_session_family(%s)", (stolen,)).fetchone()
    auth.commit()
    assert revoked == (3,)
    for digest in (in_a, in_b, restore):
        assert _revoked_hash(superuser, digest), digest
    for digest in (kept, no_family, key):
        assert not _revoked_hash(superuser, digest), digest
    # Already revoked: counted once, not again, and no second event.
    assert auth.execute("SELECT oaf.revoke_session_family(%s)", (stolen,)).fetchone() == (0,)
    auth.commit()
    assert _revoked_events(superuser) == [
        _session_ended(tenant, U_OWNER, "logout") for tenant in (T_A, T_B)
    ]
    with pytest.raises(errors.InvalidParameterValue):
        auth.execute("SELECT oaf.revoke_session_family(NULL)")
    auth.rollback()
    app = connect("oaf_app")  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute("SELECT oaf.revoke_session_family(%s)", (other,))
    app.rollback()
    assert not _revoked_hash(superuser, kept)
    _sole_executor_is_oaf_auth(superuser, "oaf.revoke_session_family(uuid)", "oaf_owner")


def test_revoke_session_ignores_non_session_kind_and_refuses_malformed_hash(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """A128: the one session row with that hash; a hash of any other kind, or of nothing, is false
    with no error and no change; a malformed hash is 22023. The route-level half -- a missing or
    malformed ``Authorization`` on ``logout`` is a no-op -- is in tests/m01/test_sessions.py."""
    _member(superuser, U_OWNER, T_A, "owner")
    family = _family(superuser, U_OWNER)
    auth = connect("oaf_auth")  # type: ignore[operator]
    target = _mint(auth, U_OWNER, "target", T_A, family)
    sibling = _mint(auth, U_OWNER, "sibling", T_A, family)
    others = {
        kind: bearer_hash(seed_credential(kind, T_A, U_OWNER))
        for kind in ("api_key", "job", "run", "delegation")
    }

    for kind, digest in others.items():
        assert auth.execute("SELECT oaf.revoke_session(%s)", (digest,)).fetchone() == (False,)
        auth.commit()
        assert not _revoked_hash(superuser, digest), kind
    assert auth.execute("SELECT oaf.revoke_session(%s)", (_hash("unknown"),)).fetchone() == (False,)
    auth.commit()
    for malformed in (None, "", "nothex", _hash("x").upper(), _hash("x") + "0"):
        with pytest.raises(errors.InvalidParameterValue):
            auth.execute("SELECT oaf.revoke_session(%s)", (malformed,))
        auth.rollback()
    assert not _revoked_hash(superuser, target), "nothing above touched the session"
    assert _revoked_events(superuser) == []

    # Twice: the second still answers that the session exists, and writes no second event.
    for _ in range(2):
        assert auth.execute("SELECT oaf.revoke_session(%s)", (target,)).fetchone() == (True,)
        auth.commit()
    assert _revoked_events(superuser) == [_session_ended(T_A, U_OWNER, "logout")]
    assert _revoked_hash(superuser, target)
    assert not _revoked_hash(superuser, sibling), "one row, not its family"
    app = connect("oaf_app")  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute("SELECT oaf.revoke_session(%s)", (sibling,))
    app.rollback()
    _sole_executor_is_oaf_auth(superuser, "oaf.revoke_session(text)", "oaf_owner")
