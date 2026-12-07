# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's tenant-key rotation definers A158-A160 (oaf-api#348), against a migrated database.

Every definer is driven in both directions, as the installation pair's suite drives A118/A119:
the caller it admits (``oaf_app`` under a live tenant credential) gets the documented effect, and
every other caller is refused ``42501`` with nothing written.

What these three add over the installation pair is that **the tenant is never an argument**: each
body reads it from ``oaf.current_tenant()``. So every test plants a second tenant with the same key
versions and a secret of its own, and asserts that nothing of it is returned, changed or deleted.
And because the owner is ``oaf_owner``, which does not bypass row-level security, the wall holds
even when a body's own tenant filter does not:
``test_the_wall_holds_when_a_bodys_own_filter_is_gone`` plants exactly that body and shows the
other tenant's rows still out of reach.
"""

import threading
import time
import uuid

import psycopg
import pytest

from tests.dbsupport import admin

from .conftest import Install

TENANT = str(uuid.UUID(int=0x348A))
OTHER = str(uuid.UUID(int=0x348B))
KEYLESS = str(uuid.UUID(int=0x348C))
SESSION = "d4" * 32
OTHER_SESSION = "e5" * 32
KEYLESS_SESSION = "f6" * 32
_TENANT_OF = {SESSION: TENANT, OTHER_SESSION: OTHER, KEYLESS_SESSION: KEYLESS}

MASTER = "mk-" + "3" * 12
WRAP_V1 = bytes(range(48))
WRAP_V2 = bytes(range(50, 98))

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
BATCH = "SELECT * FROM m03_vault.tenant_reencrypt_batch(%s, %s)"
REENCRYPT = "SELECT m03_vault.reencrypt_tenant_secret(%s, %s, %s, %s, %s, %s)"
DELETE = "SELECT m03_vault.delete_tenant_key_version(%s)"

SIGNATURES = (
    "m03_vault.tenant_reencrypt_batch(uuid,integer)",
    "m03_vault.reencrypt_tenant_secret(uuid,integer,bytea,integer,bytea,bytea)",
    "m03_vault.delete_tenant_key_version(integer)",
)


# ------------------------------------------------------------------------------------ helpers


def _connect(install: Install, db: str, role: str, cred: str | None = None) -> psycopg.Connection:
    if role == "admin":
        conn = admin(db)
        conn.autocommit = False
    else:
        conn = psycopg.connect(install.url(role, db))
    if cred is not None:
        conn.execute(SCOPE, (cred, _TENANT_OF[cred]))
    return conn


def _call(
    install: Install, db: str, role: str, cred: str | None, sql: str, args: tuple[object, ...]
) -> list[tuple[object, ...]]:
    with _connect(install, db, role, cred) as conn:
        rows = conn.execute(sql, args).fetchall()  # type: ignore[arg-type]
        conn.commit()
        return rows


def _refused(
    install: Install, db: str, role: str, cred: str | None, sql: str, args: tuple[object, ...]
) -> psycopg.Error:
    with pytest.raises(psycopg.Error) as caught:
        _call(install, db, role, cred, sql, args)
    return caught.value


def _code(exc: psycopg.Error) -> tuple[str | None, str]:
    return exc.sqlstate, (exc.diag.message_primary or "")


def _no_secret_in(exc: psycopg.Error) -> None:
    text = " ".join(
        part or ""
        for part in (exc.diag.message_primary, exc.diag.message_detail, exc.diag.message_hint)
    )
    for value in ("ciphertext", "\\x", SESSION, OTHER_SESSION):
        assert value not in text


def _plant_secret(su: psycopg.Connection, tenant: str, version: int, nonce: bytes) -> str:
    secret = str(uuid.uuid4())
    su.execute(
        "INSERT INTO m03_vault.secrets (tenant_id, id, name, kind, key_version, nonce, "
        "ciphertext, created_by) VALUES (%s, %s, %s, 'api_key', %s, %s, %s, 'usr_test')",
        (tenant, secret, f"s-{secret}", version, nonce, b"ciphertext-" + nonce),
    )
    return secret


@pytest.fixture
def rotated(superuser: psycopg.Connection) -> dict[str, list[str]]:
    """Two tenants mid-rotation: each has versions 1 and 2, version 2 current, and secrets on both.
    A third tenant has a credential and no key. Returns each tenant's secret ids, those on
    version 1 first and in id order, then the one already on version 2."""
    su = superuser
    for cred, tenant in _TENANT_OF.items():
        su.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
            "expires_at) VALUES (%s, %s, 'session', %s, 'password', now() + interval '1 hour')",
            (cred, tenant, str(uuid.uuid4())),
        )
    out: dict[str, list[str]] = {}
    for tenant, tag in ((TENANT, b"a"), (OTHER, b"o")):
        for version, wrap in ((1, WRAP_V1), (2, WRAP_V2)):
            su.execute(
                "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, "
                "wrapped_dek) VALUES (%s, %s, %s, %s)",
                (tenant, version, MASTER, wrap),
            )
        su.execute(
            "INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) "
            "VALUES (%s, 2)",
            (tenant,),
        )
        old = sorted(_plant_secret(su, tenant, 1, tag * 11 + bytes([i])) for i in range(2))
        out[tenant] = [*old, _plant_secret(su, tenant, 2, tag * 11 + b"z")]
    return out


def _secret(su: psycopg.Connection, sid: str) -> tuple[object, ...]:
    row = su.execute(
        "SELECT tenant_id::text, key_version, nonce, ciphertext FROM m03_vault.secrets "
        "WHERE id = %s",
        (sid,),
    ).fetchone()
    assert row is not None
    return tuple(row)


def _encryptions(su: psycopg.Connection, tenant: str) -> list[tuple[object, ...]]:
    return su.execute(
        "SELECT key_version, encryptions FROM m03_vault.tenant_keys WHERE tenant_id = %s "
        "ORDER BY 1",
        (tenant,),
    ).fetchall()


def _versions(su: psycopg.Connection, tenant: str) -> list[int]:
    return [
        r[0]
        for r in su.execute(
            "SELECT key_version FROM m03_vault.tenant_keys WHERE tenant_id = %s ORDER BY 1",
            (tenant,),
        )
    ]


def _refused_to_all_but_a_tenant_credential_on_oaf_app(
    install: Install, db: str, sql: str, args: tuple[object, ...]
) -> None:
    """``oaf_app`` with no credential is 42501; every other login, and the administrator (who
    bypasses EXECUTE, so the body's own check is what refuses), is 42501 with a live tenant
    credential presented."""
    exc = _refused(install, db, "oaf_app", None, sql, args)
    assert exc.sqlstate == "42501"
    _no_secret_in(exc)
    others = sorted(r for r in install.passwords if r != "oaf_app")
    assert {"oaf_vault_service", "oaf_worker"} <= set(others)
    for role in [*others, "admin"]:
        exc = _refused(install, db, role, SESSION, sql, args)
        assert exc.sqlstate == "42501", role


# ------------------------------------------------------------------------------------- A158


def test_tenant_reencrypt_batch_pages_only_the_callers_secrets_off_the_current_version(
    install: Install, fresh_db: str, superuser: psycopg.Connection, rotated: dict[str, list[str]]
) -> None:
    db, su = fresh_db, superuser
    _refused_to_all_but_a_tenant_credential_on_oaf_app(install, db, BATCH, (None, 10))
    exc = _refused(install, db, "oaf_app", KEYLESS_SESSION, BATCH, (None, 10))
    assert _code(exc) == ("P0001", "vault.tenant_key_pending")

    first, second, _on_current = rotated[TENANT]
    with _connect(install, db, "oaf_app", SESSION) as conn:
        cur = conn.execute(BATCH, (None, 10))
        assert [d.name for d in cur.description or []] == [
            "secret_id",
            "key_version",
            "nonce",
            "ciphertext",
            "row_master_key_id",
            "row_wrapped_dek",
            "current_version",
            "current_master_key_id",
            "current_wrapped_dek",
        ]
        rows = cur.fetchall()
    # The caller's own secrets off the current version, by id, each with its own key's wrap and
    # the current version's. Not the one already on version 2, and nothing of the other tenant,
    # whose secrets are on the same versions.
    expected = []
    for sid in (first, second):
        _tenant, version, nonce, ciphertext = _secret(su, sid)
        expected.append(
            (uuid.UUID(sid), version, nonce, ciphertext, MASTER, WRAP_V1, 2, MASTER, WRAP_V2)
        )
    assert rows == expected
    page = _call(install, db, "oaf_app", SESSION, BATCH, (None, 1))
    assert [r[0] for r in page] == [uuid.UUID(first)]
    page = _call(install, db, "oaf_app", SESSION, BATCH, (first, 1))
    assert [r[0] for r in page] == [uuid.UUID(second)]
    assert _call(install, db, "oaf_app", SESSION, BATCH, (second, 1)) == []
    for limit in (0, 1001, None):
        exc = _refused(install, db, "oaf_app", SESSION, BATCH, (None, limit))
        assert _code(exc) == ("P0001", "request.validation"), limit
    # The other tenant, under its own credential, sees its own two and nothing of the first.
    theirs = _call(install, db, "oaf_app", OTHER_SESSION, BATCH, (None, 10))
    assert [str(r[0]) for r in theirs] == rotated[OTHER][:2]


# ------------------------------------------------------------------------------------- A159


def test_reencrypt_tenant_secret_stores_only_the_callers_row_while_it_is_unchanged(
    install: Install, fresh_db: str, superuser: psycopg.Connection, rotated: dict[str, list[str]]
) -> None:
    db, su = fresh_db, superuser
    first, second, _ = rotated[TENANT]
    nonce = {sid: _secret(su, sid)[2] for sid in (first, second)}
    args = (first, 1, nonce[first], 2, b"n" * 12, b"new-ciphertext")
    _refused_to_all_but_a_tenant_credential_on_oaf_app(install, db, REENCRYPT, args)
    exc = _refused(install, db, "oaf_app", KEYLESS_SESSION, REENCRYPT, args)
    assert _code(exc) == ("P0001", "vault.tenant_key_pending")
    # A target version that is not the tenant's current one.
    exc = _refused(
        install, db, "oaf_app", SESSION, REENCRYPT, (first, 2, nonce[first], 1, b"n" * 12, b"x")
    )
    assert _code(exc) == ("P0001", "vault.rotation_in_progress")
    # Malformed: a short nonce (the column's own check would quote the row, ciphertext and all),
    # an empty ciphertext, a missing argument, the same version on both sides.
    for bad in (
        (first, 1, nonce[first], 2, b"n" * 11, b"new-ciphertext"),
        (first, 1, nonce[first], 2, b"n" * 12, b""),
        (first, None, nonce[first], 2, b"n" * 12, b"new-ciphertext"),
        (first, 2, nonce[first], 2, b"n" * 12, b"new-ciphertext"),
    ):
        exc = _refused(install, db, "oaf_app", SESSION, REENCRYPT, bad)
        assert _code(exc) == ("P0001", "request.validation")
        assert "new-ciphertext" not in str(exc)
    assert _secret(su, first)[1] == 1

    # Another tenant's secret, named by id with its real version and nonce, under the first
    # tenant's credential: false, and its row is untouched.
    theirs = rotated[OTHER][0]
    their_row = _secret(su, theirs)
    assert _call(
        install, db, "oaf_app", SESSION, REENCRYPT, (theirs, 1, their_row[2], 2, b"x" * 12, b"x")
    ) == [(False,)]
    assert _secret(su, theirs) == their_row
    assert _encryptions(su, OTHER) == [(1, 0), (2, 0)]

    # Re-sealed under the current version; the encryption is counted on it.
    assert _call(install, db, "oaf_app", SESSION, REENCRYPT, args) == [(True,)]
    assert _secret(su, first) == (TENANT, 2, b"n" * 12, b"new-ciphertext")
    assert _encryptions(su, TENANT) == [(1, 0), (2, 1)]
    # The same call again: the row has moved, so false and nothing counted.
    assert _call(install, db, "oaf_app", SESSION, REENCRYPT, args) == [(False,)]
    assert _encryptions(su, TENANT) == [(1, 0), (2, 1)]

    # A value written after the batch read (a fresh nonce on the same version) is not
    # overwritten with the stale re-encryption: false, the new value kept, nothing counted.
    su.execute(
        "UPDATE m03_vault.secrets SET nonce = %s, ciphertext = 'fresh' WHERE id = %s",
        (b"f" * 12, second),
    )
    stale = (second, 1, nonce[second], 2, b"s" * 12, b"stale-ciphertext")
    assert _call(install, db, "oaf_app", SESSION, REENCRYPT, stale) == [(False,)]
    assert _secret(su, second) == (TENANT, 1, b"f" * 12, b"fresh")
    assert _encryptions(su, TENANT) == [(1, 0), (2, 1)]

    # It holds tenant_key_state FOR SHARE until it commits: a version move waits for it.
    conn = _connect(install, db, "oaf_app", SESSION)
    try:
        conn.execute(REENCRYPT, (second, 1, b"f" * 12, 2, b"t" * 12, b"third"))
        assert _state_lock_is_held(db, TENANT)
        conn.rollback()
    finally:
        conn.close()


def _state_lock_is_held(db: str, tenant: str) -> bool:
    """Whether another transaction holds a lock on the tenant's ``tenant_key_state`` row that a
    ``FOR UPDATE NOWAIT`` from the administrator conflicts with."""
    with admin(db) as c:
        try:
            c.execute(
                "SELECT 1 FROM m03_vault.tenant_key_state WHERE tenant_id = %s FOR UPDATE NOWAIT",
                (tenant,),
            )
        except psycopg.errors.LockNotAvailable:
            return True
        return False


# ------------------------------------------------------------------------------------- A160


def test_delete_tenant_key_version_refuses_while_referenced_and_only_touches_the_caller(
    install: Install, fresh_db: str, superuser: psycopg.Connection, rotated: dict[str, list[str]]
) -> None:
    db, su = fresh_db, superuser
    _refused_to_all_but_a_tenant_credential_on_oaf_app(install, db, DELETE, (1,))
    exc = _refused(install, db, "oaf_app", KEYLESS_SESSION, DELETE, (1,))
    assert _code(exc) == ("P0001", "vault.tenant_key_pending")
    exc = _refused(install, db, "oaf_app", SESSION, DELETE, (None,))
    assert _code(exc) == ("P0001", "request.validation")
    exc = _refused(install, db, "oaf_app", SESSION, DELETE, (7,))
    assert _code(exc) == ("P0001", "vault.key_not_found")
    # The current version is never deleted.
    exc = _refused(install, db, "oaf_app", SESSION, DELETE, (2,))
    assert _code(exc) == ("P0001", "vault.destroy_condition_not_met")
    assert exc.diag.message_detail == "current"
    # Version 1 still has two secrets on it.
    exc = _refused(install, db, "oaf_app", SESSION, DELETE, (1,))
    assert _code(exc) == ("P0001", "vault.destroy_condition_not_met")
    assert exc.diag.message_detail == "secrets"
    _no_secret_in(exc)
    assert _versions(su, TENANT) == [1, 2]

    # One secret moved, one left: still refused. Both moved: deleted.
    first, second, _ = rotated[TENANT]
    su.execute("UPDATE m03_vault.secrets SET key_version = 2 WHERE id = %s", (first,))
    exc = _refused(install, db, "oaf_app", SESSION, DELETE, (1,))
    assert exc.diag.message_detail == "secrets"
    su.execute("UPDATE m03_vault.secrets SET key_version = 2 WHERE id = %s", (second,))
    _call(install, db, "oaf_app", SESSION, DELETE, (1,))
    assert _versions(su, TENANT) == [2]
    # The other tenant's version 1, same number, still referenced, is untouched.
    assert _versions(su, OTHER) == [1, 2]
    exc = _refused(install, db, "oaf_app", SESSION, DELETE, (1,))
    assert _code(exc) == ("P0001", "vault.key_not_found")


def test_delete_tenant_key_version_waits_for_a_write_holding_the_state_row(
    install: Install, fresh_db: str, superuser: psycopg.Connection, rotated: dict[str, list[str]]
) -> None:
    """A write that encrypts under a tenant key holds ``tenant_key_state`` ``FOR SHARE``
    (contract M03, *Same-tenant writes*). The delete takes it ``FOR UPDATE``, so it waits for that
    write and then counts the secret the write left on the old version."""
    db, su = fresh_db, superuser
    for sid in rotated[TENANT][:2]:
        su.execute("UPDATE m03_vault.secrets SET key_version = 2 WHERE id = %s", (sid,))
    writer = _connect(install, db, "oaf_app", SESSION)
    result: dict[str, object] = {}
    try:
        writer.execute(
            "SELECT 1 FROM m03_vault.tenant_key_state WHERE tenant_id = %s FOR SHARE", (TENANT,)
        )
        # A write that read version 1 as current before the move would land on version 1; plant
        # its row in the writer's open transaction.
        writer.execute(
            "INSERT INTO m03_vault.secrets (tenant_id, id, name, kind, key_version, nonce, "
            "ciphertext, created_by) VALUES (%s, %s, 'late', 'api_key', 1, %s, 'late', 'usr_t')",
            (TENANT, str(uuid.uuid4()), b"l" * 12),
        )

        def delete() -> None:
            try:
                result["rows"] = _call(install, db, "oaf_app", SESSION, DELETE, (1,))
            except psycopg.Error as exc:
                result["error"] = exc

        thread = threading.Thread(target=delete)
        thread.start()
        _wait_until_blocked(db, "delete_tenant_key_version")
        assert "rows" not in result and "error" not in result
        writer.commit()
        thread.join(timeout=20)
        assert not thread.is_alive()
    finally:
        writer.close()
    error = result.get("error")
    assert isinstance(error, psycopg.Error), result
    assert _code(error) == ("P0001", "vault.destroy_condition_not_met")
    assert error.diag.message_detail == "secrets"
    assert _versions(su, TENANT) == [1, 2]


def _wait_until_blocked(db: str, fragment: str, deadline_s: float = 20.0) -> None:
    end = time.monotonic() + deadline_s
    with admin(db) as c:
        while time.monotonic() < end:
            row = c.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = %s "
                "AND wait_event_type = 'Lock' AND query LIKE %s",
                (db, f"%{fragment}%"),
            ).fetchone()
            if row is not None and row[0] >= 1:
                return
            time.sleep(0.05)
    raise AssertionError(f"no backend running {fragment!r} waited on a lock within {deadline_s}s")


# ------------------------------------------------------------------------------- the wall


def test_the_wall_holds_when_a_bodys_own_filter_is_gone(
    install: Install, fresh_db: str, superuser: psycopg.Connection, rotated: dict[str, list[str]]
) -> None:
    """The planted body: A158 with its ``x.tenant_id = tenant`` filter removed. Owned by a role
    that bypassed row-level security, it would hand the caller every tenant's ciphertexts and
    wrapped keys; owned by ``oaf_owner`` under ``FORCE``, the wall still returns only the
    caller's. The guard refuses the planted body as well (``tests/db/test_guard.py``)."""
    db, su = fresh_db, superuser
    su.execute("SET ROLE oaf_owner")
    su.execute(
        """CREATE OR REPLACE FUNCTION m03_vault.tenant_reencrypt_batch(p_cursor uuid,
                                                                 p_limit integer)
RETURNS TABLE (secret_id uuid, key_version integer, nonce bytea, ciphertext bytea,
               row_master_key_id text, row_wrapped_dek bytea, current_version integer,
               current_master_key_id text, current_wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT x.id, x.key_version, x.nonce, x.ciphertext, k.master_key_id, k.wrapped_dek,
           2, k.master_key_id, k.wrapped_dek
      FROM m03_vault.secrets x
      JOIN m03_vault.tenant_keys k ON k.tenant_id = x.tenant_id AND k.key_version = x.key_version
     ORDER BY x.id LIMIT p_limit;
END
$$"""
    )
    su.execute("RESET ROLE")
    rows = _call(install, db, "oaf_app", SESSION, BATCH, (None, 100))
    assert sorted(str(r[0]) for r in rows) == sorted(rotated[TENANT])
    # The control for the control: the administrator, who bypasses the wall, sees both tenants'
    # rows through the same body, so the filter really is gone.
    every = su.execute("SELECT count(*) FROM m03_vault.secrets").fetchone()
    assert every == (6,)


# ------------------------------------------------------------------------------- the owner


def test_the_three_definers_are_owned_walled_and_granted_as_pinned(
    superuser: psycopg.Connection,
) -> None:
    su = superuser
    su.execute("SET search_path TO pg_catalog")
    rows = su.execute(
        "SELECT p.oid::regprocedure::text, r.rolname, r.rolbypassrls, p.prosecdef, "
        "p.provolatile, p.proconfig, l.lanname FROM pg_proc p "
        "JOIN pg_roles r ON r.oid = p.proowner JOIN pg_language l ON l.oid = p.prolang "
        "WHERE p.oid::regprocedure::text = ANY(%s) ORDER BY 1",
        (list(SIGNATURES),),
    ).fetchall()
    assert rows == sorted(
        (sig, "oaf_owner", False, True, vol, ["search_path=pg_catalog"], "plpgsql")
        for sig, vol in zip(SIGNATURES, ("s", "v", "v"), strict=True)
    )
    for sig in SIGNATURES:
        grantees = su.execute(
            "SELECT coalesce(g.rolname, 'PUBLIC') FROM pg_proc p, aclexplode(p.proacl) a "
            "LEFT JOIN pg_roles g ON g.oid = a.grantee "
            "WHERE p.oid = %s::regprocedure AND a.privilege_type = 'EXECUTE' "
            "AND a.grantee <> p.proowner",
            (sig,),
        ).fetchall()
        assert grantees == [("oaf_app",)], sig
