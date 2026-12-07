# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's vault reads A125 and A126 (contract M03 section 2, *Vault reads*; oaf-api#118), against a
migrated database.

Both are asserted in both directions, as the installation-scope definers are: the callers their rows
admit get the documented answer, and every other caller is refused ``42501``. The answers are
checked for shape as well as content, because the invariant is what they can never carry: A125 no
key material, A126 nothing but a count.
"""

import uuid
from datetime import timedelta

import psycopg

from .conftest import Install
from .test_m03_installation_definers import (
    KEY_1,
    KEY_2,
    OPERATOR_API_KEY,
    OPERATOR_SESSION,
    PLAIN_SESSION,
    VALID_TOKEN,
    _call,
    _connect,
    _create,
    _issue_setup_token,
    _other_logins,
    _refused,
    seeded,
)

__all__ = ["seeded"]

STATUS = "SELECT * FROM m03_vault.master_key_status(%s)"
PENDING = "SELECT m03_vault.pending_signup_key_count(%s)"
COLUMNS = ["key_id", "state", "created_at", "backup_confirmed_at", "retired_at"]


def test_master_key_status_returns_no_key_material_and_refuses_unlisted_callers(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    # No key yet: an empty answer, not a refusal, for every admitted caller.
    assert _call(install, db, "oaf_vault_service", None, STATUS, (None,)) == []
    _create(install, db)
    seeded.execute(
        "INSERT INTO m03_vault.master_keys (key_id, state) VALUES (%s, 'pending')", (KEY_2,)
    )

    for role, cred in (("oaf_vault_service", None), ("oaf_app", OPERATOR_SESSION)):
        with _connect(install, db, role, cred) as conn:
            cur = conn.execute(STATUS, (None,))
            assert [d.name for d in cur.description or []] == COLUMNS
            rows = cur.fetchall()
        assert [(r[0], r[1]) for r in rows] == [(KEY_1, "active"), (KEY_2, "pending")], role
        # Five columns, none of them bytes: no wrapped key, no key file, no hash can be in here.
        for row in rows:
            assert len(row) == 5
            assert not any(isinstance(v, bytes | bytearray | memoryview) for v in row)

    # Every other caller, before any read.
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY):
        exc = _refused(install, db, "oaf_app", cred, STATUS, (None,))
        assert exc.sqlstate == "42501", cred
    for role in [*_other_logins(install), "admin"]:
        if role == "oaf_vault_service":
            continue
        exc = _refused(install, db, role, OPERATOR_SESSION, STATUS, (None,))
        assert exc.sqlstate == "42501", role
    # A33 exists now (oaf-api#18), so a presented hash is decided rather than refused for want of
    # the function: this read 42883 until that migration landed. A hash that is not a live link is
    # 42501, and a live one is admitted -- the setup screen's own read while no operator exists.
    exc = _refused(install, db, "oaf_app", None, STATUS, ("f" * 64,))
    assert exc.sqlstate == "42501"
    _issue_setup_token(seeded, VALID_TOKEN)
    admitted = _call(install, db, "oaf_app", None, STATUS, (VALID_TOKEN,))
    assert [(r[0], r[1]) for r in admitted] == [(KEY_1, "active"), (KEY_2, "pending")]
    for row in admitted:
        assert len(row) == 5
        assert not any(isinstance(v, bytes | bytearray | memoryview) for v in row)


def _signup_row(
    su: psycopg.Connection, tenant: str, age: timedelta, *, deleted: bool = False
) -> None:
    su.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, %s)",
        (tenant, "deleted" if deleted else "active"),
    )
    su.execute(
        'INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", key_state, created_at) '
        "VALUES (%s, 'create', 'signup', 'pending_key', now() - %s)",
        (tenant, age),
    )


def test_pending_signup_key_count_returns_a_count_only(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    five = timedelta(minutes=5)
    # Counted: one pending past five minutes. Not counted: one under five minutes, one of a
    # deleted tenant, one already key_created, and a setup row (never a sign-up key).
    _signup_row(seeded, str(uuid.uuid4()), timedelta(minutes=6))
    _signup_row(seeded, str(uuid.uuid4()), timedelta(minutes=4))
    _signup_row(seeded, str(uuid.uuid4()), timedelta(minutes=6), deleted=True)
    created = str(uuid.uuid4())
    _signup_row(seeded, created, timedelta(minutes=6))
    seeded.execute(
        "UPDATE oaf.lifecycle_ops SET key_state = 'key_created' WHERE target_tenant_id = %s",
        (created,),
    )
    seeded.execute(
        'INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", created_at) '
        "VALUES (%s, 'create', 'setup', now() - interval '1 hour')",
        (str(uuid.uuid4()),),
    )

    for role, cred in (("oaf_vault_service", None), ("oaf_app", OPERATOR_SESSION)):
        with _connect(install, db, role, cred) as conn:
            cur = conn.execute(PENDING, (five,))
            assert len(cur.description or []) == 1
            rows = cur.fetchall()
        assert rows == [(1,)], role
        assert type(rows[0][0]) is int
    assert _call(install, db, "oaf_vault_service", None, PENDING, (timedelta(minutes=3),)) == [(2,)]

    # Malformed: an interval not greater than zero.
    for bad in (timedelta(0), timedelta(minutes=-1), None):
        exc = _refused(install, db, "oaf_vault_service", None, PENDING, (bad,))
        assert (exc.sqlstate, exc.diag.message_primary) == ("P0001", "request.validation"), bad

    # Every other caller.
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY):
        exc = _refused(install, db, "oaf_app", cred, PENDING, (five,))
        assert exc.sqlstate == "42501", cred
    for role in [*_other_logins(install), "admin"]:
        if role == "oaf_vault_service":
            continue
        exc = _refused(install, db, role, OPERATOR_SESSION, PENDING, (five,))
        assert exc.sqlstate == "42501", role


def test_vault_read_owners_hold_no_new_table_privilege(superuser: psycopg.Connection) -> None:
    """Neither read added a table grant: A125's owner reads master_keys with the SELECT it already
    held, and A126's owner reads the two oaf tables A108 already let it read."""
    su = superuser
    for role, tables in (
        (
            "oaf_vault_installation",
            {
                "m03_vault.master_keys",
                "m03_vault.vault_state",
                "m03_vault.installation_keys",
                "m03_vault.installation_secrets",
                "m03_vault.tenant_keys",
                "m03_vault.outbox",
                # M03 *OQ 7 writes* (oaf-api#137): A123 writes the sealed-value reports and A124
                # reads them. The contract grants this owner SELECT, INSERT, UPDATE on that table.
                # The vault reads above added nothing.
                "m03_vault.installation_key_holders",
            },
        ),
        (
            "oaf_vault_job_owner",
            {"oaf.jobs", "oaf.lifecycle_ops", "oaf.tenant_links"},
        ),
    ):
        got = {
            r[0]
            for r in su.execute(
                "SELECT DISTINCT c.oid::regclass::text FROM pg_class c, aclexplode(c.relacl) a "
                "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                (role,),
            ).fetchall()
        }
        assert got == tables, role
    executes = {
        r[0]
        for r in su.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p, aclexplode(p.proacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = 'oaf_vault_job_owner') "
            "AND a.grantee <> p.proowner",
        ).fetchall()
    }
    assert executes == {"oaf.current_credential_is_operator()"}
