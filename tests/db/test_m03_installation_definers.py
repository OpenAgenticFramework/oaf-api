# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's installation-scope definers A111-A122 (contract M03 section 2, *Installation-scope
writes*; oaf-api#115, and A112-A119 from oaf-api#117), against a migrated database.

Every definer is driven in both directions: the caller its row admits gets the documented effect,
and every other caller is refused ``42501`` with nothing written. A suite that only asserted the
refusals could not tell a definer that refuses the right callers from one that refuses everyone.

Callers are the real logins of the install. The operator is a live ``session`` credential whose
user has M1's ``operators`` row, which is what ``oaf.current_credential_is_operator()`` (A46)
reads. The A120-A122 tests plant a second master key and a retirement by direct SQL, as they did
before A112 and A113 existed; the rotation tests below drive those two definers themselves.

The setup-token half of A111's caller test (class S) belongs to oaf-api#18, which creates
``oaf.check_setup_token`` (A33): until then a presented hash is refused for want of the function,
and this suite asserts only that it is refused and writes nothing.
"""

import threading
import time
import uuid
from collections.abc import Callable
from datetime import timedelta

import psycopg
import pytest

from tests.dbsupport import admin

from .conftest import Install

OPERATOR_USER = str(uuid.UUID(int=0x115A))
PLAIN_USER = str(uuid.UUID(int=0x115B))
OPERATOR_WS = str(uuid.UUID(int=0x115C))
PLAIN_WS = str(uuid.UUID(int=0x115D))
TENANT = str(uuid.UUID(int=0x115E))
OTHER_TENANT = str(uuid.UUID(int=0x115F))

OPERATOR_SESSION = "a1" * 32
# Setup-link hashes, planted as M17 stores them: sha256 is 64 hex characters (oaf-api#18).
VALID_TOKEN = "1a" * 32
USED_TOKEN = "2b" * 32
EXPIRED_TOKEN = "3c" * 32
OPERATOR_API_KEY = "b2" * 32
PLAIN_SESSION = "c3" * 32

KEY_1 = "mk-" + "1" * 12
KEY_2 = "mk-" + "2" * 12
WRAPPED = bytes(range(48))
# A local key's key check (oaf-api#118 round 1): 32 bytes, opaque to the database.
CHECK = bytes(range(32, 64))
MODE_DEFAULT = object()
PERIOD = timedelta(days=90)
OWNER = "oaf_vault_installation"

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
CREATE = "SELECT m03_vault.create_initial_master_key(%s, %s, %s, %s, %s, %s)"
CONFIRM = "SELECT m03_vault.confirm_master_key_backup(%s)"
DESTROY = "SELECT m03_vault.destroy_retired_master_key(%s, %s, %s)"
COUNTS = "SELECT * FROM m03_vault.rotation_counts()"


# ------------------------------------------------------------------------------------ helpers


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """An operator and a plain user, each with a live session; the operator also has an api_key,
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


_TENANT_OF = {
    OPERATOR_SESSION: OPERATOR_WS,
    OPERATOR_API_KEY: OPERATOR_WS,
    PLAIN_SESSION: PLAIN_WS,
}


def _connect(install: Install, db: str, role: str, cred: str | None = None) -> psycopg.Connection:
    """``role`` on ``db`` with ``cred`` presented for the open transaction (not autocommit, so the
    transaction-local scope survives to the call)."""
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
    """One call in its own transaction, committed when it succeeds."""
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


def _create_args(
    hash_: str | None = None,
    key: str = KEY_1,
    wrapped: bytes | None = WRAPPED,
    period: timedelta | None = PERIOD,
    kms: bool | None = False,
    check: object = MODE_DEFAULT,
) -> tuple[object, ...]:
    """A111's six arguments; the key check defaults to what the deployment mode needs (32 bytes
    for a local key, NULL for a KMS key), so a test that passes one is testing it."""
    if check is MODE_DEFAULT:
        check = None if kms else CHECK
    return (hash_, key, wrapped, period, kms, check)


def _create(install: Install, db: str, kms: bool = False) -> None:
    _call(install, db, "oaf_app", OPERATOR_SESSION, CREATE, _create_args(kms=kms))


def _issue_setup_token(
    su: psycopg.Connection, token_hash: str, *, used: bool = False, expired: bool = False
) -> None:
    """Plant a setup link's hash the way ``first-boot`` does, as the commands' own role would.

    ``used`` is a link whose hash has been cleared by A32 and ``expired`` one past its 24 hours;
    both are what A33 must answer false for.
    """
    su.execute(
        "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
        "token_expires_at = now() + interval '24 hours', token_purpose = 'first_run' WHERE id = 1",
        (None if used else token_hash,),
    )
    if expired:
        su.execute(
            "UPDATE m17_setup.setup_state SET token_created_at = now() - interval '25 hours', "
            "token_expires_at = now() - interval '1 hour' WHERE id = 1"
        )


def _count(su: psycopg.Connection, table: str) -> int:
    return su.execute(f"SELECT count(*) FROM m03_vault.{table}").fetchone()[0]  # type: ignore[index]


def _events(su: psycopg.Connection) -> list[tuple[object, ...]]:
    return su.execute(
        "SELECT type, tenant_id, actor_kind, actor_id, payload FROM m03_vault.outbox ORDER BY seq"
    ).fetchall()


def _no_secret_in(exc: psycopg.Error) -> None:
    """No message, detail or hint carries a wrapped key or a token hash."""
    text = " ".join(
        part or ""
        for part in (exc.diag.message_primary, exc.diag.message_detail, exc.diag.message_hint)
    )
    assert WRAPPED.hex() not in text
    assert "\\x" not in text
    for secret in (OPERATOR_SESSION, PLAIN_SESSION, "f" * 64):
        assert secret not in text


def _other_logins(install: Install) -> list[str]:
    """Every login of the install with a password file except ``oaf_app`` (A122's second
    admitted login, ``oaf_vault_service``, is skipped by that test itself)."""
    return sorted(r for r in install.passwords if r != "oaf_app")


def _wait_until_blocked(db: str, fragment: str, deadline_s: float = 20.0) -> None:
    """Until a backend on ``db`` running ``fragment`` waits on a lock; bounded."""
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
            time.sleep(0.1)
    raise AssertionError(f"no backend waited on a lock running {fragment!r}")


def _in_thread(fn: Callable[[], object]) -> tuple[threading.Thread, dict[str, object]]:
    out: dict[str, object] = {}

    def run() -> None:
        try:
            out["result"] = fn()
        except Exception as exc:  # noqa: BLE001 - handed back to the test to assert on
            out["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, out


# --------------------------------------------------------------------------------------- A111


def test_create_initial_master_key_admits_only_operator_or_valid_setup_token(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    # oaf_app without an operator credential and with a NULL hash: no credential, a plain user's
    # session, and the operator's api_key (A46 counts only a session).
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY):
        exc = _refused(install, db, "oaf_app", cred, CREATE, _create_args())
        assert exc.sqlstate == "42501", cred
        _no_secret_in(exc)
    # Every other login, the operator's session presented or not: the EXECUTE grant refuses
    # them, and the administrator (who bypasses EXECUTE) is refused by the body's own check.
    for role in [*_other_logins(install), "admin"]:
        for cred in (None, OPERATOR_SESSION):
            exc = _refused(install, db, role, cred, CREATE, _create_args())
            assert exc.sqlstate == "42501", (role, cred)
    # A33 exists now (oaf-api#18), so a presented hash is **decided** rather than refused for
    # want of the function: this line read 42883 until that migration landed. Three hashes that
    # are not a usable link -- one that was never issued, one already used, and one expired --
    # and each is 42501 with nothing written.
    # One planted link at a time: issuing the used one and then the expired one replaces the
    # singleton, and the second call would leave the "used" case testing a hash that simply does
    # not match the row -- a different refusal wearing the same name.
    for presented, plant in (
        ("f" * 64, None),
        (USED_TOKEN, {"used": True}),
        (EXPIRED_TOKEN, {"expired": True}),
    ):
        if plant is not None:
            _issue_setup_token(seeded, presented, **plant)
        exc = _refused(install, db, "oaf_app", None, CREATE, _create_args(hash_=presented))
        assert exc.sqlstate == "42501", presented
        _no_secret_in(exc)
    for table in ("master_keys", "vault_state", "installation_keys", "outbox"):
        assert _count(seeded, table) == 0, table

    # The operator is admitted, and the call does what row A111 says.
    _create(install, db, kms=True)
    keys = seeded.execute(
        "SELECT key_id, state, activated_at IS NOT NULL, rotation_due_at - activated_at, "
        "backup_confirmed_at, retired_at, destroyed_at FROM m03_vault.master_keys"
    ).fetchall()
    assert keys == [(KEY_1, "active", True, PERIOD, None, None, None)]
    assert seeded.execute(
        "SELECT id, active_key_id, active_installation_key_version, kms FROM m03_vault.vault_state"
    ).fetchall() == [(1, KEY_1, 1, True)]
    assert seeded.execute(
        "SELECT key_version, master_key_id, wrapped_dek, encryptions, state "
        "FROM m03_vault.installation_keys"
    ).fetchall() == [(1, KEY_1, WRAPPED, 0, "active")]
    assert _events(seeded) == [
        ("vault.master_key.activated", None, "system", "operator", {"key_id": KEY_1})
    ]


def test_create_initial_master_key_admits_a_valid_setup_token(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """Class S of A111's caller table: the setup screen's own path, under a valid link.

    A database of its own, and not a case inside the test above: A111 creates the first master
    key of an install, so one database can show one admitted caller. The refusals -- a link never
    issued, used, or expired -- are up there with the rest of the refusals.

    The event names the class the body verified and not a user: ``actor_id`` is ``setup`` where
    the operator's path writes ``operator``, which is how the stream distinguishes a key created
    during first run from one an operator created later.
    """
    _issue_setup_token(seeded, VALID_TOKEN)
    _call(install, fresh_db, "oaf_app", None, CREATE, _create_args(hash_=VALID_TOKEN))
    assert seeded.execute("SELECT key_id, state FROM m03_vault.master_keys").fetchall() == [
        (KEY_1, "active")
    ]
    assert _count(seeded, "installation_keys") == 1
    assert _events(seeded) == [
        ("vault.master_key.activated", None, "system", "setup", {"key_id": KEY_1})
    ]
    # The link is not used up by this call: A111 asks A33, which only reads. Consuming it is
    # A32's, from the route that creates the first admin (contract M17 section 2c).
    assert seeded.execute(
        "SELECT setup_token_hash FROM m17_setup.setup_state WHERE id = 1"
    ).fetchall() == [(VALID_TOKEN,)]


@pytest.mark.parametrize(
    "args",
    [
        _create_args(key="mk-123"),
        _create_args(key="MK-" + "1" * 12),
        _create_args(key=None),  # type: ignore[arg-type]
        _create_args(wrapped=b""),
        _create_args(wrapped=b"x" * 4097),
        _create_args(wrapped=None),
        _create_args(period=timedelta(0)),
        _create_args(period=timedelta(days=-1)),
        _create_args(period=None),
        _create_args(kms=None),
        _create_args(check=None),
        _create_args(check=b"c" * 31),
        _create_args(check=b"c" * 33),
        _create_args(kms=True, check=CHECK),
    ],
    ids=[
        "short-id",
        "upper-id",
        "null-id",
        "empty-wrap",
        "long-wrap",
        "null-wrap",
        "zero-period",
        "negative-period",
        "null-period",
        "null-kms",
        "local-without-check",
        "short-check",
        "long-check",
        "kms-with-check",
    ],
)
def test_create_initial_master_key_refuses_malformed_arguments(
    install: Install, fresh_db: str, seeded: psycopg.Connection, args: tuple[object, ...]
) -> None:
    exc = _refused(install, fresh_db, "oaf_app", OPERATOR_SESSION, CREATE, args)
    assert _code(exc) == ("P0001", "request.validation")
    _no_secret_in(exc)
    assert _count(seeded, "master_keys") == 0


def test_create_initial_master_key_accepts_the_largest_wrapped_key(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The body's 4096-byte bound sits inside what the column accepts, so no constraint error
    (whose detail would quote the row) is reachable with an argument the body lets through."""
    _call(install, fresh_db, "oaf_app", OPERATOR_SESSION, CREATE, _create_args(wrapped=b"w" * 4096))
    assert seeded.execute(
        "SELECT octet_length(wrapped_dek) FROM m03_vault.installation_keys"
    ).fetchall() == [(4096,)]


def _plant_master_key(su: psycopg.Connection) -> None:
    su.execute("INSERT INTO m03_vault.master_keys (key_id, state) VALUES (%s, 'pending')", (KEY_2,))


def _plant_installation_key(su: psycopg.Connection) -> None:
    su.execute(
        "INSERT INTO m03_vault.installation_keys (key_version, master_key_id, wrapped_dek) "
        "VALUES (1, %s, '\\x00')",
        (KEY_2,),
    )


def _plant_installation_secret(su: psycopg.Connection) -> None:
    # A secret alone, with no installation key: the foreign key is skipped for this one insert
    # (replica mode does not fire its trigger), so the secrets arm of the emptiness check is the
    # only one that can refuse.
    su.execute("SET session_replication_role = replica")
    su.execute(
        "INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, nonce, "
        "ciphertext) VALUES (gen_random_uuid(), 's', 'email_delivery', 1, %s, '\\x00')",
        (b"n" * 12,),
    )
    su.execute("SET session_replication_role = DEFAULT")


def _plant_tenant_key(su: psycopg.Connection) -> None:
    su.execute(
        "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek) "
        "VALUES (%s, 1, %s, '\\x00')",
        (TENANT, KEY_2),
    )


def _plant_vault_state(su: psycopg.Connection) -> None:
    # No key row at all, so the emptiness check passes and the ON CONFLICT backstop must refuse.
    su.execute(
        "INSERT INTO m03_vault.vault_state (id, active_key_id, active_installation_key_version, "
        "kms) VALUES (1, %s, 1, false)",
        (KEY_2,),
    )


_PLANTS: tuple[tuple[str, Callable[[psycopg.Connection], None]], ...] = (
    ("master_key", _plant_master_key),
    ("installation_key", _plant_installation_key),
    ("installation_secret", _plant_installation_secret),
    ("tenant_key", _plant_tenant_key),
    ("vault_state", _plant_vault_state),
)


def _empty_the_vault(su: psycopg.Connection) -> None:
    for table in (
        "installation_secrets",
        "installation_keys",
        "tenant_keys",
        "master_keys",
        "vault_state",
        "outbox",
    ):
        su.execute(f"DELETE FROM m03_vault.{table}")


def test_create_initial_master_key_refused_unless_vault_empty_and_concurrent_calls_create_one(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    # Any master key, installation key, installation secret or tenant key present refuses it, and
    # so does a vault_state row with no key at all (the ON CONFLICT backstop), with no effect.
    for name, plant in _PLANTS:
        plant(seeded)
        tables = ("master_keys", "vault_state", "installation_keys")
        before = {t: _count(seeded, t) for t in tables}
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, CREATE, _create_args())
        assert _code(exc) == ("P0001", "vault.master_key_exists"), name
        assert {t: _count(seeded, t) for t in tables} == before, name
        assert seeded.execute(
            "SELECT count(*) FROM m03_vault.master_keys WHERE key_id = %s", (KEY_1,)
        ).fetchone() == (0,), name
        assert _events(seeded) == [], name
        _empty_the_vault(seeded)

    # Two concurrent calls on an empty vault. The first holds the vault_state lock uncommitted;
    # the second is made to wait on it (asserted, not hoped for), and once the first commits it
    # is told vault.master_key_exists rather than a unique-key error.
    first = _connect(install, db, "oaf_app", OPERATOR_SESSION)
    second = _connect(install, db, "oaf_app", OPERATOR_SESSION)
    try:
        first.execute(CREATE, _create_args(key=KEY_1))
        thread, out = _in_thread(lambda: second.execute(CREATE, _create_args(key=KEY_2)).fetchall())
        _wait_until_blocked(db, "create_initial_master_key")
        # It waits on the table lock A111 takes first, not on a row of the first's inserts:
        # without the lock the ON CONFLICT backstop would still refuse it, so the answer alone
        # cannot tell the two apart.
        with admin(db) as c:
            waiting = c.execute(
                "SELECT l.locktype, l.relation::regclass::text, l.mode FROM pg_locks l "
                "JOIN pg_stat_activity a ON a.pid = l.pid WHERE NOT l.granted "
                "AND a.query LIKE %s",
                ("%create_initial_master_key%",),
            ).fetchall()
        assert waiting == [("relation", "m03_vault.vault_state", "ShareRowExclusiveLock")]
        first.commit()
        thread.join(timeout=30)
        assert not thread.is_alive()
        error = out.get("error")
        assert isinstance(error, psycopg.Error), out
        assert _code(error) == ("P0001", "vault.master_key_exists")
        second.rollback()
    finally:
        first.close()
        second.close()
    assert seeded.execute("SELECT key_id FROM m03_vault.master_keys").fetchall() == [(KEY_1,)]
    assert _count(seeded, "vault_state") == 1
    assert _count(seeded, "installation_keys") == 1
    assert [e[0] for e in _events(seeded)] == ["vault.master_key.activated"]


# --------------------------------------------------------------------------------------- A120


def test_confirm_master_key_backup_operator_only_event_written_once(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    # No vault yet: fail closed.
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, CONFIRM, (KEY_1,))
    assert _code(exc) == ("P0001", "vault.key_not_found")
    _create(install, db)
    # Every caller but the operator, before any read.
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY):
        exc = _refused(install, db, "oaf_app", cred, CONFIRM, (KEY_1,))
        assert exc.sqlstate == "42501", cred
    for role in [*_other_logins(install), "admin"]:
        exc = _refused(install, db, role, OPERATOR_SESSION, CONFIRM, (KEY_1,))
        assert exc.sqlstate == "42501", role
    assert seeded.execute("SELECT backup_confirmed_at FROM m03_vault.master_keys").fetchall() == [
        (None,)
    ]
    # Malformed and unknown ids.
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, CONFIRM, ("mk-1",))
    assert _code(exc) == ("P0001", "request.validation")
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, CONFIRM, (KEY_2,))
    assert _code(exc) == ("P0001", "vault.key_not_found")

    # The operator: set once, returned both times, one event.
    [(first,)] = _call(install, db, "oaf_app", OPERATOR_SESSION, CONFIRM, (KEY_1,))
    [(again,)] = _call(install, db, "oaf_app", OPERATOR_SESSION, CONFIRM, (KEY_1,))
    assert first is not None and again == first
    confirmed = [e for e in _events(seeded) if e[0] == "vault.master_key_backup.confirmed"]
    assert confirmed == [
        ("vault.master_key_backup.confirmed", None, "system", "operator", {"key_id": KEY_1})
    ]

    # A pending key may be confirmed; a retired or destroyed one is not found.
    _plant_master_key(seeded)  # KEY_2, pending
    [(pending,)] = _call(install, db, "oaf_app", OPERATOR_SESSION, CONFIRM, (KEY_2,))
    assert pending is not None
    for state in ("retired", "destroyed"):
        seeded.execute(
            "UPDATE m03_vault.master_keys SET state = %s, backup_confirmed_at = NULL "
            "WHERE key_id = %s",
            (state, KEY_2),
        )
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, CONFIRM, (KEY_2,))
        assert _code(exc) == ("P0001", "vault.key_not_found"), state
    assert len([e for e in _events(seeded) if e[0] == "vault.master_key_backup.confirmed"]) == 2


# --------------------------------------------------------------------------------------- A121

RETIRED_AGO = timedelta(days=10)
SHORT = timedelta(days=5)  # elapsed since the retirement
LONG = timedelta(days=20)  # not yet elapsed


def _retire_key_1(su: psycopg.Connection, *, backup: bool = True) -> None:
    """What A112 and A113 will do, by direct SQL as the administrator: KEY_2 active, KEY_1 retired
    ten days ago, the installation key re-wrapped onto KEY_2."""
    su.execute(
        "INSERT INTO m03_vault.master_keys (key_id, state, activated_at, backup_confirmed_at) "
        "VALUES (%s, 'active', now(), CASE WHEN %s THEN now() END)",
        (KEY_2, backup),
    )
    su.execute(
        "UPDATE m03_vault.master_keys SET state = 'retired', retired_at = now() - %s "
        "WHERE key_id = %s",
        (RETIRED_AGO, KEY_1),
    )
    su.execute("UPDATE m03_vault.vault_state SET active_key_id = %s", (KEY_2,))
    su.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_2,))


def _state_of(su: psycopg.Connection, key: str) -> tuple[object, ...] | None:
    return su.execute(
        "SELECT state, destroyed_at IS NOT NULL FROM m03_vault.master_keys WHERE key_id = %s",
        (key,),
    ).fetchone()


def _destroy_refusal(install: Install, db: str, retention: timedelta, grace: timedelta) -> set[str]:
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (KEY_1, retention, grace))
    assert _code(exc) == ("P0001", "vault.destroy_condition_not_met")
    _no_secret_in(exc)
    return set((exc.diag.message_detail or "").split(","))


def test_destroy_retired_master_key_definer_rechecks_every_part_under_lock(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (KEY_1, SHORT, SHORT))
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _create(install, db)  # local file: kms false
    # The active key is not retired.
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (KEY_1, SHORT, SHORT))
    assert _code(exc) == ("P0001", "vault.key_not_found")
    _retire_key_1(seeded, backup=False)

    # Each part failing alone names only that part.
    seeded.execute(
        "UPDATE m03_vault.master_keys SET backup_confirmed_at = now() WHERE key_id = %s", (KEY_2,)
    )
    seeded.execute(
        "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek) "
        "VALUES (%s, 1, %s, '\\x00')",
        (TENANT, KEY_1),
    )
    assert _destroy_refusal(install, db, SHORT, SHORT) == {"rows"}
    seeded.execute("UPDATE m03_vault.tenant_keys SET master_key_id = %s", (KEY_2,))
    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_1,))
    assert _destroy_refusal(install, db, SHORT, SHORT) == {"rows"}  # installation keys count too
    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_2,))
    assert _destroy_refusal(install, db, LONG, SHORT) == {"retention"}
    assert _destroy_refusal(install, db, SHORT, LONG) == {"grace"}
    seeded.execute(
        "UPDATE m03_vault.master_keys SET backup_confirmed_at = NULL WHERE key_id = %s", (KEY_2,)
    )
    assert _destroy_refusal(install, db, SHORT, SHORT) == {"backup"}
    # All four at once, named in order.
    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_1,))
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (KEY_1, LONG, LONG))
    assert exc.diag.message_detail == "rows,retention,grace,backup"
    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_2,))
    assert _state_of(seeded, KEY_1) == ("retired", False)

    # Only vault_state.kms, set at A111, skips backup; it is never an argument.
    seeded.execute("UPDATE m03_vault.vault_state SET kms = true")
    assert _destroy_refusal(install, db, LONG, SHORT) == {"retention"}  # and not backup

    # Malformed arguments, and every caller but the operator.
    for args in ((KEY_1, timedelta(0), SHORT), (KEY_1, SHORT, None), ("mk-x", SHORT, SHORT)):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, args)
        assert _code(exc) == ("P0001", "request.validation"), args
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY):
        exc = _refused(install, db, "oaf_app", cred, DESTROY, (KEY_1, SHORT, SHORT))
        assert exc.sqlstate == "42501", cred
    for role in [*_other_logins(install), "admin"]:
        exc = _refused(install, db, role, OPERATOR_SESSION, DESTROY, (KEY_1, SHORT, SHORT))
        assert exc.sqlstate == "42501", role
    assert _state_of(seeded, KEY_1) == ("retired", False)

    # Under the lock: a transaction holding vault_state FOR SHARE (as every wrap does) makes the
    # destroy wait, and a row it lands on the old key before committing is counted by the waiting
    # destroy, which then refuses on rows.
    holder = admin(db)
    holder.autocommit = False
    caller = _connect(install, db, "oaf_app", OPERATOR_SESSION)
    try:
        holder.execute("SELECT 1 FROM m03_vault.vault_state WHERE id = 1 FOR SHARE")
        thread, out = _in_thread(lambda: caller.execute(DESTROY, (KEY_1, SHORT, SHORT)).fetchall())
        _wait_until_blocked(db, "destroy_retired_master_key")
        holder.execute(
            "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, "
            "wrapped_dek) VALUES (%s, 1, %s, '\\x00')",
            (OTHER_TENANT, KEY_1),
        )
        holder.commit()
        thread.join(timeout=30)
        assert not thread.is_alive()
        error = out.get("error")
        assert isinstance(error, psycopg.Error), out
        assert _code(error) == ("P0001", "vault.destroy_condition_not_met")
        assert error.diag.message_detail == "rows"
        caller.rollback()
    finally:
        holder.close()
        caller.close()
    seeded.execute("DELETE FROM m03_vault.tenant_keys WHERE tenant_id = %s", (OTHER_TENANT,))

    # Every part holds: destroyed, once, with its event.
    seeded.execute("UPDATE m03_vault.vault_state SET kms = false")
    seeded.execute(
        "UPDATE m03_vault.master_keys SET backup_confirmed_at = now() WHERE key_id = %s", (KEY_2,)
    )
    _call(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (KEY_1, SHORT, SHORT))
    assert _state_of(seeded, KEY_1) == ("destroyed", True)
    destroyed = [e for e in _events(seeded) if e[0] == "vault.master_key.destroyed"]
    assert destroyed == [
        ("vault.master_key.destroyed", None, "system", "operator", {"key_id": KEY_1})
    ]
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, DESTROY, (KEY_1, SHORT, SHORT))
    assert _code(exc) == ("P0001", "vault.key_not_found")
    exc = _refused(
        install, db, "oaf_app", OPERATOR_SESSION, DESTROY, ("mk-" + "9" * 12, SHORT, SHORT)
    )
    assert _code(exc) == ("P0001", "vault.key_not_found")


# --------------------------------------------------------------------------------------- A122


def test_rotation_counts_return_counts_only(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    exc = _refused(install, db, "oaf_vault_service", None, COUNTS, ())
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _create(install, db)
    _retire_key_1(seeded)
    # Two tenant keys and the first installation key on the old master key; one of each on the
    # new; one installation secret on the old installation key version, one on the active.
    seeded.execute(
        "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek) "
        "VALUES (%s, 1, %s, '\\x01'), (%s, 1, %s, '\\x02'), (%s, 2, %s, '\\x03')",
        (TENANT, KEY_1, OTHER_TENANT, KEY_1, TENANT, KEY_2),
    )
    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_1,))
    seeded.execute(
        "INSERT INTO m03_vault.installation_keys (key_version, master_key_id, wrapped_dek) "
        "VALUES (2, %s, '\\x04')",
        (KEY_2,),
    )
    seeded.execute("UPDATE m03_vault.vault_state SET active_installation_key_version = 2")
    for version, nonce in ((1, b"a" * 12), (2, b"b" * 12)):
        seeded.execute(
            "INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, nonce, "
            "ciphertext) VALUES (gen_random_uuid(), 's', 'email_delivery', %s, %s, '\\x05')",
            (version, nonce),
        )

    # The last column is the active installation-key version (oaf-api#119, m03_vault/0014): the
    # number the installation rotation binds into its wrap, which the service login cannot read
    # from vault_state.
    expected = [(KEY_2, 2, 1, 1, 2)]
    with _connect(install, db, "oaf_vault_service") as conn:
        cur = conn.execute(COUNTS)
        assert [d.name for d in cur.description or []] == [
            "active_key_id",
            "tenant_keys_off_active",
            "installation_keys_off_active",
            "installation_secrets_off_active",
            "active_installation_key_version",
        ]
        rows = cur.fetchall()
    assert rows == expected
    # Nothing but the active key id and integers: no other key id, no wrapped key.
    assert all(isinstance(v, int) for v in rows[0][1:])
    assert KEY_1 not in rows[0]
    assert _call(install, db, "oaf_app", OPERATOR_SESSION, COUNTS, ()) == expected

    # Every other caller.
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY):
        exc = _refused(install, db, "oaf_app", cred, COUNTS, ())
        assert exc.sqlstate == "42501", cred
    for role in [*_other_logins(install), "admin"]:
        if role == "oaf_vault_service":
            continue
        exc = _refused(install, db, role, OPERATOR_SESSION, COUNTS, ())
        assert exc.sqlstate == "42501", role


# ------------------------------------------------------------------------------ A112-A119

KEY_3 = "mk-" + "3" * 12
KEY_4 = "mk-" + "4" * 12
NEW_WRAP = bytes(range(100, 148))
WRAP_V2 = bytes(range(150, 198))
WRAP_V3 = bytes(range(200, 248))
NIL = str(uuid.UUID(int=0))

REGISTER = "SELECT m03_vault.register_master_key(%s, %s)"
ACTIVATE = "SELECT m03_vault.activate_master_key(%s, %s)"
REWRAP_BATCH = "SELECT * FROM m03_vault.master_rewrap_batch(%s, %s, %s, %s)"
REWRAP_TENANT = "SELECT m03_vault.rewrap_tenant_key(%s, %s, %s, %s, %s)"
REWRAP_INSTALLATION = "SELECT m03_vault.rewrap_installation_key(%s, %s, %s, %s)"
BEGIN_ROTATION = "SELECT m03_vault.begin_installation_key_rotation(%s, %s, %s)"
REENCRYPT_BATCH = "SELECT * FROM m03_vault.installation_reencrypt_batch(%s, %s)"
REENCRYPT = "SELECT m03_vault.reencrypt_installation_secret(%s, %s, %s, %s, %s, %s)"


def _refused_to_all_but(
    install: Install,
    db: str,
    sql: str,
    args: tuple[object, ...],
    *,
    operator: bool,
    vault_service: bool,
) -> None:
    """Every caller the row does not admit is 42501. ``oaf_app`` without an operator credential
    always is; with one, only where the row admits O. Every other login and the administrator
    (who bypasses EXECUTE, so the body's own check is what refuses) are refused with the operator's
    session presented, except ``oaf_vault_service`` where the row admits V."""
    for cred in (None, PLAIN_SESSION, OPERATOR_API_KEY, *(() if operator else (OPERATOR_SESSION,))):
        exc = _refused(install, db, "oaf_app", cred, sql, args)
        assert exc.sqlstate == "42501", cred
        _no_secret_in(exc)
    for role in [*_other_logins(install), "admin"]:
        if vault_service and role == "oaf_vault_service":
            continue
        exc = _refused(install, db, role, OPERATOR_SESSION, sql, args)
        assert exc.sqlstate == "42501", role


def _master_keys(su: psycopg.Connection) -> list[tuple[object, ...]]:
    return su.execute(
        "SELECT key_id, state, destroyed_at IS NOT NULL, retired_at IS NOT NULL "
        "FROM m03_vault.master_keys ORDER BY key_id"
    ).fetchall()


def _active_key(su: psycopg.Connection) -> object:
    return su.execute("SELECT active_key_id FROM m03_vault.vault_state").fetchone()[0]  # type: ignore[index]


def _make_due(su: psycopg.Connection) -> None:
    su.execute(
        "UPDATE m03_vault.master_keys SET rotation_due_at = now() - interval '1 second' "
        "WHERE key_id = (SELECT active_key_id FROM m03_vault.vault_state)"
    )


def _rotated(install: Install, db: str) -> None:
    """KEY_1 created, then KEY_2 registered and activated by the operator: the installation key
    is left on KEY_1, off the active key, for the re-wrap pass."""
    _create(install, db)
    _call(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, CHECK))
    _call(install, db, "oaf_app", OPERATOR_SESSION, ACTIVATE, (KEY_2, PERIOD))


def _plant_tenant_keys(su: psycopg.Connection, *rows: tuple[str, int, str]) -> None:
    for tenant, version, key in rows:
        su.execute(
            "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, "
            "wrapped_dek) VALUES (%s, %s, %s, %s)",
            (tenant, version, key, WRAPPED),
        )


def _plant_secret(su: psycopg.Connection, version: int, nonce: bytes) -> str:
    secret = str(uuid.uuid4())
    su.execute(
        "INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, nonce, "
        "ciphertext) VALUES (%s, 's', 'email_delivery', %s, %s, %s)",
        (secret, version, nonce, b"old-ciphertext"),
    )
    return secret


def _share_lock_is_held(db: str) -> bool:
    """Whether another transaction holds ``vault_state``'s row lock: a ``FOR UPDATE NOWAIT`` from
    the administrator is refused ``55P03`` exactly while one does."""
    with admin(db) as c:
        try:
            c.execute("SELECT 1 FROM m03_vault.vault_state WHERE id = 1 FOR UPDATE NOWAIT")
        except psycopg.errors.LockNotAvailable:
            return True
        return False


def test_register_master_key_refused_mid_rotation_and_for_vault_service_before_due(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, CHECK))
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet: fail closed
    _create(install, db)
    _refused_to_all_but(install, db, REGISTER, (KEY_2, CHECK), operator=True, vault_service=True)
    # The vault service before the active key's rotation_due_at: refused, as a caller.
    exc = _refused(install, db, "oaf_vault_service", None, REGISTER, (KEY_2, CHECK))
    assert exc.sqlstate == "42501"
    for bad in ("mk-2", "MK-" + "2" * 12, None):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (bad, CHECK))
        assert _code(exc) == ("P0001", "request.validation"), bad
    assert _master_keys(seeded) == [(KEY_1, "active", False, False)]

    # The operator registers KEY_2, then KEY_3: the earlier pending key ends destroyed, never
    # deleted, and the new one is pending.
    _call(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, CHECK))
    assert _master_keys(seeded) == [
        (KEY_1, "active", False, False),
        (KEY_2, "pending", False, False),
    ]
    _call(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_3, CHECK))
    assert _master_keys(seeded) == [
        (KEY_1, "active", False, False),
        (KEY_2, "destroyed", True, False),
        (KEY_3, "pending", False, False),
    ]
    # A key id ever used, destroyed or active, is not registered again.
    for used in (KEY_1, KEY_2):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (used, CHECK))
        assert _code(exc) == ("P0001", "vault.master_key_exists"), used

    # Mid-rotation: any tenant key or installation key on a key other than the active one.
    _plant_tenant_keys(seeded, (TENANT, 1, KEY_2))
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_4, CHECK))
    assert _code(exc) == ("P0001", "vault.rotation_in_progress")
    seeded.execute("DELETE FROM m03_vault.tenant_keys")
    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_2,))
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_4, CHECK))
    assert _code(exc) == ("P0001", "vault.rotation_in_progress")
    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_1,))
    assert _master_keys(seeded)[-1] == (KEY_3, "pending", False, False)

    # Once due, the vault service is admitted.
    _make_due(seeded)
    _call(install, db, "oaf_vault_service", None, REGISTER, (KEY_4, CHECK))
    assert [k[:2] for k in _master_keys(seeded)] == [
        (KEY_1, "active"),
        (KEY_2, "destroyed"),
        (KEY_3, "destroyed"),
        (KEY_4, "pending"),
    ]
    assert _active_key(seeded) == KEY_1
    assert _events(seeded) == [
        ("vault.master_key.activated", None, "system", "operator", {"key_id": KEY_1})
    ]


KEY_CHECK_READ = "SELECT m03_vault.master_key_check(%s)"


def test_the_key_check_is_stored_at_creation_and_read_by_the_vault_service_alone(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """oaf-api#118 round 1: A111 and A112 store each local key's check with its row, refuse a local
    key without one and a KMS key with one, and only M3's service login can read it back."""
    db = fresh_db
    _create(install, db)
    assert _call(install, db, "oaf_vault_service", None, KEY_CHECK_READ, (KEY_1,)) == [(CHECK,)]
    # A local install's next key must bring one too, and exactly 32 bytes of it.
    for bad in (None, b"c" * 31, b"c" * 33):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, bad))
        assert _code(exc) == ("P0001", "request.validation"), bad
    other = bytes(range(64, 96))
    _call(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, other))
    assert _call(install, db, "oaf_vault_service", None, KEY_CHECK_READ, (KEY_2,)) == [(other,)]
    # An unknown key reads as NULL; a malformed id is refused before anything is read.
    assert _call(install, db, "oaf_vault_service", None, KEY_CHECK_READ, (KEY_3,)) == [(None,)]
    exc = _refused(install, db, "oaf_vault_service", None, KEY_CHECK_READ, ("mk-1",))
    assert _code(exc) == ("P0001", "request.validation")
    # Nobody else: oaf_app even with the operator's session, every other login, the admin.
    for cred in (None, OPERATOR_SESSION):
        exc = _refused(install, db, "oaf_app", cred, KEY_CHECK_READ, (KEY_1,))
        assert exc.sqlstate == "42501", cred
    for role in [*_other_logins(install), "admin"]:
        if role == "oaf_vault_service":
            continue
        exc = _refused(install, db, role, None, KEY_CHECK_READ, (KEY_1,))
        assert exc.sqlstate == "42501", role
    # The column itself refuses a check of any other length, whoever writes it.
    with pytest.raises(psycopg.errors.CheckViolation):
        seeded.execute(
            "UPDATE m03_vault.master_keys SET key_check = %s WHERE key_id = %s", (b"x", KEY_1)
        )


def test_a_kms_install_registers_its_next_key_without_a_check(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The KMS half: the key never leaves the KMS, so there is nothing to commit to, and a check
    handed in anyway is refused rather than stored beside a key it cannot describe."""
    db = fresh_db
    _create(install, db, kms=True)
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, CHECK))
    assert _code(exc) == ("P0001", "request.validation")
    _call(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, None))
    assert seeded.execute(
        "SELECT key_id, key_check FROM m03_vault.master_keys ORDER BY key_id"
    ).fetchall() == [(KEY_1, None), (KEY_2, None)]


def test_activate_master_key_moves_vault_state_for_update_and_writes_both_events(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, ACTIVATE, (KEY_2, PERIOD))
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _create(install, db)
    _call(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_2, CHECK))
    _refused_to_all_but(install, db, ACTIVATE, (KEY_2, PERIOD), operator=True, vault_service=True)
    exc = _refused(install, db, "oaf_vault_service", None, ACTIVATE, (KEY_2, PERIOD))
    assert exc.sqlstate == "42501"  # not due yet
    for args in (("mk-2", PERIOD), (KEY_2, timedelta(0)), (KEY_2, None)):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, ACTIVATE, args)
        assert _code(exc) == ("P0001", "request.validation"), args
    # Only a pending key: not the active one, not an unknown one.
    for key in (KEY_1, KEY_4):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, ACTIVATE, (key, PERIOD))
        assert _code(exc) == ("P0001", "vault.key_not_found"), key
    _plant_tenant_keys(seeded, (TENANT, 1, KEY_3))
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, ACTIVATE, (KEY_2, PERIOD))
    assert _code(exc) == ("P0001", "vault.rotation_in_progress")
    seeded.execute("DELETE FROM m03_vault.tenant_keys")
    assert _active_key(seeded) == KEY_1

    # A wrap holding vault_state FOR SHARE makes the activation wait; nothing moves until the
    # wrap commits, and then the activation completes.
    holder = admin(db)
    holder.autocommit = False
    caller = _connect(install, db, "oaf_app", OPERATOR_SESSION)
    try:
        holder.execute("SELECT 1 FROM m03_vault.vault_state WHERE id = 1 FOR SHARE")
        thread, out = _in_thread(lambda: caller.execute(ACTIVATE, (KEY_2, PERIOD)).fetchall())
        _wait_until_blocked(db, "activate_master_key")
        assert thread.is_alive()
        assert _active_key(seeded) == KEY_1
        assert [k[:2] for k in _master_keys(seeded)] == [(KEY_1, "active"), (KEY_2, "pending")]
        holder.commit()
        thread.join(timeout=30)
        assert not thread.is_alive()
        assert out.get("result") == [(KEY_1,)], out  # the retired key id
        caller.commit()
    finally:
        holder.close()
        caller.close()
    rows = seeded.execute(
        "SELECT key_id, state, retired_at IS NOT NULL, rotation_due_at - activated_at "
        "FROM m03_vault.master_keys ORDER BY key_id"
    ).fetchall()
    assert rows[0][:3] == (KEY_1, "retired", True)
    assert rows[1] == (KEY_2, "active", False, PERIOD)
    assert _active_key(seeded) == KEY_2
    # Both events, installation-scope (tenant_id NULL), in the transaction of the move.
    assert _events(seeded)[1:] == [
        ("vault.master_key.activated", None, "system", "operator", {"key_id": KEY_2}),
        ("vault.master_key.retired", None, "system", "operator", {"key_id": KEY_1}),
    ]

    # The scheduled path: once the installation key is re-wrapped and KEY_2 is due, the vault
    # service registers and activates KEY_3 itself.
    _call(install, db, "oaf_vault_service", None, REWRAP_INSTALLATION, (1, KEY_1, KEY_2, NEW_WRAP))
    _call(install, db, "oaf_app", OPERATOR_SESSION, REGISTER, (KEY_3, CHECK))
    exc = _refused(install, db, "oaf_vault_service", None, ACTIVATE, (KEY_3, PERIOD))
    assert exc.sqlstate == "42501"  # KEY_2 is not due
    _make_due(seeded)
    assert _call(install, db, "oaf_vault_service", None, ACTIVATE, (KEY_3, PERIOD)) == [(KEY_2,)]
    assert _events(seeded)[3:] == [
        ("vault.master_key.activated", None, "system", "vault_service", {"key_id": KEY_3}),
        ("vault.master_key.retired", None, "system", "vault_service", {"key_id": KEY_2}),
    ]


def test_master_rewrap_batch_only_for_vault_service_and_only_rows_off_the_active_key(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    start = (None, None, None, 10)
    exc = _refused(install, db, "oaf_vault_service", None, REWRAP_BATCH, start)
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _rotated(install, db)  # installation key 1 on KEY_1, KEY_2 active
    # TENANT sorts before OTHER_TENANT; TENANT's version 2 is already on the active key.
    _plant_tenant_keys(seeded, (OTHER_TENANT, 1, KEY_1), (TENANT, 2, KEY_2), (TENANT, 1, KEY_1))
    _refused_to_all_but(install, db, REWRAP_BATCH, start, operator=False, vault_service=True)

    rows = _call(install, db, "oaf_vault_service", None, REWRAP_BATCH, start)
    assert rows == [
        ("installation", None, 1, KEY_1, WRAPPED),
        ("tenant", uuid.UUID(TENANT), 1, KEY_1, WRAPPED),
        ("tenant", uuid.UUID(OTHER_TENANT), 1, KEY_1, WRAPPED),
    ]
    # One at a time, the cursor being the last row's tuple (the installation key's tenant is the
    # nil uuid). TENANT's key is skipped as damaged -- never re-wrapped -- and the next page
    # passes it rather than returning it again.
    page = _call(install, db, "oaf_vault_service", None, REWRAP_BATCH, (None, None, None, 1))
    assert [r[:3] for r in page] == [("installation", None, 1)]
    page = _call(install, db, "oaf_vault_service", None, REWRAP_BATCH, ("installation", NIL, 1, 1))
    assert [r[:3] for r in page] == [("tenant", uuid.UUID(TENANT), 1)]
    page = _call(install, db, "oaf_vault_service", None, REWRAP_BATCH, ("tenant", TENANT, 1, 1))
    assert [r[:3] for r in page] == [("tenant", uuid.UUID(OTHER_TENANT), 1)]
    page = _call(
        install, db, "oaf_vault_service", None, REWRAP_BATCH, ("tenant", OTHER_TENANT, 1, 1)
    )
    assert page == []
    # The damaged row is still off the active key, so the next pass from the start sees it.
    again = _call(install, db, "oaf_vault_service", None, REWRAP_BATCH, start)
    assert ("tenant", uuid.UUID(TENANT), 1, KEY_1, WRAPPED) in again

    for args in (
        (None, None, None, 0),
        (None, None, None, 1001),
        (None, None, None, None),
        ("tenant", None, None, 10),  # a cursor is all three or none
        (None, TENANT, 1, 10),
        ("tenant", TENANT, None, 10),
        ("file", TENANT, 1, 10),
    ):
        exc = _refused(install, db, "oaf_vault_service", None, REWRAP_BATCH, args)
        assert _code(exc) == ("P0001", "request.validation"), args
    assert (
        len(_call(install, db, "oaf_vault_service", None, REWRAP_BATCH, (None, None, None, 1000)))
        == 3
    )


def test_rewrap_tenant_key_crosses_the_wall_only_for_rows_still_on_the_old_key(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    args = (TENANT, 1, KEY_1, KEY_2, NEW_WRAP)
    exc = _refused(install, db, "oaf_vault_service", None, REWRAP_TENANT, args)
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _rotated(install, db)
    _plant_tenant_keys(seeded, (TENANT, 1, KEY_1), (OTHER_TENANT, 1, KEY_1))
    # oaf_app is refused, operator or not: it holds no EXECUTE on A115.
    _refused_to_all_but(install, db, REWRAP_TENANT, args, operator=False, vault_service=True)
    # A target that is not the active key, or no move at all.
    for bad in ((TENANT, 1, KEY_1, KEY_3, NEW_WRAP), (TENANT, 1, KEY_2, KEY_2, NEW_WRAP)):
        exc = _refused(install, db, "oaf_vault_service", None, REWRAP_TENANT, bad)
        assert _code(exc) == ("P0001", "vault.rotation_in_progress"), bad[2:4]
    for bad in (
        (TENANT, 1, KEY_1, KEY_2, b""),
        (TENANT, 1, KEY_1, KEY_2, b"x" * 4097),
        (TENANT, 1, "mk-1", KEY_2, NEW_WRAP),
        (None, 1, KEY_1, KEY_2, NEW_WRAP),
        (TENANT, None, KEY_1, KEY_2, NEW_WRAP),
    ):
        exc = _refused(install, db, "oaf_vault_service", None, REWRAP_TENANT, bad)
        assert _code(exc) == ("P0001", "request.validation")
        _no_secret_in(exc)
    before = seeded.execute(
        "SELECT tenant_id, key_version, master_key_id, wrapped_dek, encryptions, wrap_seq "
        "FROM m03_vault.tenant_keys ORDER BY tenant_id"
    ).fetchall()
    assert [r[2] for r in before] == [KEY_1, KEY_1]

    # The vault service: the row moves, wrap and key id together, and nothing else changes.
    assert _call(install, db, "oaf_vault_service", None, REWRAP_TENANT, args) == [(True,)]
    after = seeded.execute(
        "SELECT tenant_id, key_version, master_key_id, wrapped_dek, encryptions, wrap_seq "
        "FROM m03_vault.tenant_keys ORDER BY tenant_id"
    ).fetchall()
    assert after[0] == (uuid.UUID(TENANT), 1, KEY_2, NEW_WRAP, before[0][4], before[0][5])
    assert after[1] == before[1]  # the other tenant's row is untouched
    # Already moved, never there, or named with an old key it is not on: false, not an error,
    # and no row is created.
    for gone in (
        args,
        (TENANT, 7, KEY_1, KEY_2, NEW_WRAP),
        (str(uuid.uuid4()), 1, KEY_1, KEY_2, NEW_WRAP),
        (OTHER_TENANT, 1, KEY_3, KEY_2, NEW_WRAP),
    ):
        assert _call(install, db, "oaf_vault_service", None, REWRAP_TENANT, gone) == [(False,)]
    assert _count(seeded, "tenant_keys") == 2

    # It holds vault_state FOR SHARE until it commits, which is what an activation waits on.
    conn = _connect(install, db, "oaf_vault_service")
    try:
        conn.execute(REWRAP_TENANT, (OTHER_TENANT, 1, KEY_1, KEY_2, NEW_WRAP))
        assert _share_lock_is_held(db)
        conn.commit()
    finally:
        conn.close()
    assert not _share_lock_is_held(db)


def test_rewrap_installation_key_only_for_rows_still_on_the_old_key(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The definer's half. That M3 checks, before calling, that the new wrap opens to the same
    data key as the old one is the service's code (oaf-api#119); here the definer stores only a
    move from the old key to the active one, onto a row that is still on the old key."""
    db = fresh_db
    args = (1, KEY_1, KEY_2, NEW_WRAP)
    exc = _refused(install, db, "oaf_vault_service", None, REWRAP_INSTALLATION, args)
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _rotated(install, db)
    _refused_to_all_but(install, db, REWRAP_INSTALLATION, args, operator=False, vault_service=True)
    for bad in ((1, KEY_1, KEY_3, NEW_WRAP), (1, KEY_2, KEY_2, NEW_WRAP)):
        exc = _refused(install, db, "oaf_vault_service", None, REWRAP_INSTALLATION, bad)
        assert _code(exc) == ("P0001", "vault.rotation_in_progress"), bad
    for bad in ((1, KEY_1, KEY_2, b""), (None, KEY_1, KEY_2, NEW_WRAP), (1, KEY_1, "x", NEW_WRAP)):
        exc = _refused(install, db, "oaf_vault_service", None, REWRAP_INSTALLATION, bad)
        assert _code(exc) == ("P0001", "request.validation")
    assert seeded.execute(
        "SELECT master_key_id, wrapped_dek FROM m03_vault.installation_keys"
    ).fetchall() == [(KEY_1, WRAPPED)]

    assert _call(install, db, "oaf_vault_service", None, REWRAP_INSTALLATION, args) == [(True,)]
    assert seeded.execute(
        "SELECT key_version, master_key_id, wrapped_dek, encryptions, state "
        "FROM m03_vault.installation_keys"
    ).fetchall() == [(1, KEY_2, NEW_WRAP, 0, "active")]
    # Moved already, or a version that does not exist: false.
    for gone in (args, (9, KEY_1, KEY_2, NEW_WRAP)):
        assert _call(install, db, "oaf_vault_service", None, REWRAP_INSTALLATION, gone) == [
            (False,)
        ]
    assert seeded.execute("SELECT wrapped_dek FROM m03_vault.installation_keys").fetchall() == [
        (NEW_WRAP,)
    ]
    # Nothing is left off the active key, so the next rotation may begin.
    assert _call(install, db, "oaf_vault_service", None, COUNTS, ()) == [(KEY_2, 0, 0, 0, 1)]

    seeded.execute("UPDATE m03_vault.installation_keys SET master_key_id = %s", (KEY_1,))
    conn = _connect(install, db, "oaf_vault_service")
    try:
        conn.execute(REWRAP_INSTALLATION, args)
        assert _share_lock_is_held(db)
        conn.rollback()
    finally:
        conn.close()


def test_begin_installation_key_rotation_refused_while_secrets_remain_on_an_older_version(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    args = (2, WRAP_V2, KEY_1)
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, BEGIN_ROTATION, args)
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    _create(install, db)
    _refused_to_all_but(install, db, BEGIN_ROTATION, args, operator=True, vault_service=True)
    # A version other than the active one + 1, and malformed arguments.
    for bad in (
        (1, WRAP_V2, KEY_1),
        (3, WRAP_V2, KEY_1),
        (None, WRAP_V2, KEY_1),
        (2, b"", KEY_1),
        (2, None, KEY_1),
        (2, WRAP_V2, "mk-1"),
    ):
        exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, BEGIN_ROTATION, bad)
        assert _code(exc) == ("P0001", "request.validation"), bad[0]
        _no_secret_in(exc)
    # Wrapped under a master key that is not the active one.
    exc = _refused(install, db, "oaf_app", OPERATOR_SESSION, BEGIN_ROTATION, (2, WRAP_V2, KEY_2))
    assert _code(exc) == ("P0001", "vault.rotation_in_progress")
    secret = _plant_secret(seeded, 1, b"a" * 12)  # on the active version: no obstacle

    _call(install, db, "oaf_app", OPERATOR_SESSION, BEGIN_ROTATION, args)
    assert seeded.execute(
        "SELECT key_version, master_key_id, wrapped_dek, encryptions, state, "
        "retired_at IS NOT NULL FROM m03_vault.installation_keys ORDER BY key_version"
    ).fetchall() == [
        (1, KEY_1, WRAPPED, 0, "retired", True),
        (2, KEY_1, WRAP_V2, 0, "active", False),
    ]
    assert seeded.execute(
        "SELECT active_installation_key_version FROM m03_vault.vault_state"
    ).fetchall() == [(2,)]
    assert _events(seeded)[1:] == [
        ("vault.installation_key.rotated", None, "system", "operator", {"key_version": 2})
    ]

    # The secret is now on an older version: no further rotation until it is re-encrypted.
    exc = _refused(install, db, "oaf_vault_service", None, BEGIN_ROTATION, (3, WRAP_V3, KEY_1))
    assert _code(exc) == ("P0001", "vault.rotation_in_progress")
    assert _count(seeded, "installation_keys") == 2
    _call(
        install,
        db,
        "oaf_vault_service",
        None,
        REENCRYPT,
        (secret, 1, b"a" * 12, 2, b"b" * 12, b"new-ciphertext"),
    )
    # The vault service, from the master-rotation job, may begin one too.
    _call(install, db, "oaf_vault_service", None, BEGIN_ROTATION, (3, WRAP_V3, KEY_1))
    assert seeded.execute(
        "SELECT key_version, state FROM m03_vault.installation_keys ORDER BY key_version"
    ).fetchall() == [(1, "retired"), (2, "retired"), (3, "active")]
    assert _events(seeded)[-1] == (
        "vault.installation_key.rotated",
        None,
        "system",
        "vault_service",
        {"key_version": 3},
    )


def _installation_rotated(install: Install, db: str, su: psycopg.Connection) -> list[str]:
    """Two secrets on version 1, then version 2 begun, then one secret written on version 2.
    Returns the two old secrets' ids, in id order."""
    _create(install, db)
    old = sorted(_plant_secret(su, 1, nonce) for nonce in (b"a" * 12, b"b" * 12))
    _call(install, db, "oaf_app", OPERATOR_SESSION, BEGIN_ROTATION, (2, WRAP_V2, KEY_1))
    _plant_secret(su, 2, b"c" * 12)
    return old


def test_installation_reencrypt_batch_only_for_vault_service(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    exc = _refused(install, db, "oaf_vault_service", None, REENCRYPT_BATCH, (None, 10))
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    first, second = _installation_rotated(install, db, seeded)
    # oaf_app (operator or not), oaf_notify, oaf_files and every other login are refused.
    assert {"oaf_notify", "oaf_files"} <= set(_other_logins(install))
    _refused_to_all_but(
        install, db, REENCRYPT_BATCH, (None, 10), operator=False, vault_service=True
    )

    nonce_of = {first: None, second: None}
    for sid in nonce_of:
        nonce_of[sid] = seeded.execute(
            "SELECT nonce FROM m03_vault.installation_secrets WHERE id = %s", (sid,)
        ).fetchone()[0]  # type: ignore[index]
    with _connect(install, db, "oaf_vault_service") as conn:
        cur = conn.execute(REENCRYPT_BATCH, (None, 10))
        assert [d.name for d in cur.description or []] == [
            "secret_id",
            "key_version",
            "nonce",
            "ciphertext",
            "row_master_key_id",
            "row_wrapped_dek",
            "active_version",
            "active_master_key_id",
            "active_wrapped_dek",
        ]
        rows = cur.fetchall()
    # Only the secrets off the active version, by id, each with its own key's wrap and the
    # active version's.
    assert rows == [
        (uuid.UUID(sid), 1, nonce_of[sid], b"old-ciphertext", KEY_1, WRAPPED, 2, KEY_1, WRAP_V2)
        for sid in (first, second)
    ]
    page = _call(install, db, "oaf_vault_service", None, REENCRYPT_BATCH, (None, 1))
    assert [r[0] for r in page] == [uuid.UUID(first)]
    page = _call(install, db, "oaf_vault_service", None, REENCRYPT_BATCH, (first, 1))
    assert [r[0] for r in page] == [uuid.UUID(second)]
    assert _call(install, db, "oaf_vault_service", None, REENCRYPT_BATCH, (second, 1)) == []
    for limit in (0, 1001, None):
        exc = _refused(install, db, "oaf_vault_service", None, REENCRYPT_BATCH, (None, limit))
        assert _code(exc) == ("P0001", "request.validation"), limit


def test_reencrypt_installation_secret_refused_unless_new_version_is_active(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    db = fresh_db
    sid = str(uuid.uuid4())
    args = (sid, 1, b"a" * 12, 2, b"n" * 12, b"new-ciphertext")
    exc = _refused(install, db, "oaf_vault_service", None, REENCRYPT, args)
    assert _code(exc) == ("P0001", "vault.key_not_found")  # no vault yet
    first, second = _installation_rotated(install, db, seeded)
    nonce = {
        r[0]: r[1]
        for r in seeded.execute("SELECT id::text, nonce FROM m03_vault.installation_secrets")
    }
    args = (first, 1, nonce[first], 2, b"n" * 12, b"new-ciphertext")
    _refused_to_all_but(install, db, REENCRYPT, args, operator=False, vault_service=True)
    # A target version that is not the active one.
    exc = _refused(
        install,
        db,
        "oaf_vault_service",
        None,
        REENCRYPT,
        (first, 1, nonce[first], 1, b"n" * 12, b"x"),
    )
    assert _code(exc) == ("P0001", "vault.rotation_in_progress")
    # Malformed: a new nonce that is not 12 bytes (the column's own check would quote the row,
    # ciphertext and all, in its detail), an empty ciphertext, a missing argument.
    for bad in (
        (first, 1, nonce[first], 2, b"n" * 11, b"new-ciphertext"),
        (first, 1, nonce[first], 2, b"n" * 12, b""),
        (first, None, nonce[first], 2, b"n" * 12, b"new-ciphertext"),
    ):
        exc = _refused(install, db, "oaf_vault_service", None, REENCRYPT, bad)
        assert _code(exc) == ("P0001", "request.validation")
        assert "new-ciphertext" not in str(exc)
    assert seeded.execute(
        "SELECT key_version FROM m03_vault.installation_secrets WHERE id = %s", (first,)
    ).fetchall() == [(1,)]

    # Re-sealed under the active version; the encryption is counted on it.
    assert _call(install, db, "oaf_vault_service", None, REENCRYPT, args) == [(True,)]
    assert seeded.execute(
        "SELECT key_version, nonce, ciphertext FROM m03_vault.installation_secrets WHERE id = %s",
        (first,),
    ).fetchall() == [(2, b"n" * 12, b"new-ciphertext")]
    encryptions = "SELECT key_version, encryptions FROM m03_vault.installation_keys ORDER BY 1"
    assert seeded.execute(encryptions).fetchall() == [(1, 0), (2, 1)]
    # The same call again: the row has moved, so false and nothing counted.
    assert _call(install, db, "oaf_vault_service", None, REENCRYPT, args) == [(False,)]

    # A value written after the batch read (a fresh nonce on the same version) is not overwritten
    # with the stale re-encryption: false, the new value kept, nothing counted.
    seeded.execute(
        "UPDATE m03_vault.installation_secrets SET nonce = %s, ciphertext = 'fresh' WHERE id = %s",
        (b"f" * 12, second),
    )
    stale = (second, 1, nonce[second], 2, b"s" * 12, b"stale-ciphertext")
    assert _call(install, db, "oaf_vault_service", None, REENCRYPT, stale) == [(False,)]
    assert seeded.execute(
        "SELECT key_version, nonce, ciphertext FROM m03_vault.installation_secrets WHERE id = %s",
        (second,),
    ).fetchall() == [(1, b"f" * 12, b"fresh")]
    assert seeded.execute(encryptions).fetchall() == [(1, 0), (2, 1)]

    # It holds vault_state FOR SHARE until it commits.
    conn = _connect(install, db, "oaf_vault_service")
    try:
        conn.execute(REENCRYPT, (second, 1, b"f" * 12, 2, b"t" * 12, b"third"))
        assert _share_lock_is_held(db)
        conn.rollback()
    finally:
        conn.close()


# ------------------------------------------------------------------------------------- the owner

EXPECTED_TABLE_PRIVILEGES = {
    ("m03_vault.master_keys", "SELECT"),
    ("m03_vault.master_keys", "INSERT"),
    ("m03_vault.master_keys", "UPDATE"),
    ("m03_vault.vault_state", "SELECT"),
    ("m03_vault.vault_state", "INSERT"),
    ("m03_vault.vault_state", "UPDATE"),
    ("m03_vault.installation_keys", "SELECT"),
    ("m03_vault.installation_keys", "INSERT"),
    # A124 deletes a retired version (oaf-api#137, contract M03 *OQ 7 writes*): its only DELETE.
    ("m03_vault.installation_keys", "DELETE"),
    ("m03_vault.installation_secrets", "SELECT"),
    # A123 writes the sealed-value reports; A124 reads them.
    ("m03_vault.installation_key_holders", "SELECT"),
    ("m03_vault.installation_key_holders", "INSERT"),
    ("m03_vault.installation_key_holders", "UPDATE"),
    ("m03_vault.tenant_keys", "SELECT"),
    ("m03_vault.outbox", "INSERT"),
}
EXPECTED_COLUMN_PRIVILEGES = {
    *(
        ("m03_vault.installation_keys", c, "UPDATE")
        for c in ("master_key_id", "wrapped_dek", "encryptions", "state", "retired_at")
    ),
    *(
        ("m03_vault.installation_secrets", c, "UPDATE")
        for c in ("key_version", "nonce", "ciphertext")
    ),
    *(("m03_vault.tenant_keys", c, "UPDATE") for c in ("master_key_id", "wrapped_dek")),
}
OWNED = {
    "m03_vault.create_initial_master_key(text,text,bytea,interval,boolean,bytea)",
    "m03_vault.confirm_master_key_backup(text)",
    "m03_vault.destroy_retired_master_key(text,interval,interval)",
    "m03_vault.rotation_counts()",
    # A125 (oaf-api#118): the vault read of the keys' state, same owner.
    "m03_vault.master_key_status(text)",
    # The key check restore compares (oaf-api#118 round 1): same owner.
    "m03_vault.master_key_check(text)",
    # A112-A119 (oaf-api#117): rotation and the re-wrap and re-encryption passes.
    "m03_vault.register_master_key(text,bytea)",
    "m03_vault.activate_master_key(text,interval)",
    "m03_vault.master_rewrap_batch(text,uuid,integer,integer)",
    "m03_vault.rewrap_tenant_key(uuid,integer,text,text,bytea)",
    "m03_vault.rewrap_installation_key(integer,text,text,bytea)",
    "m03_vault.begin_installation_key_rotation(integer,bytea,text)",
    "m03_vault.installation_reencrypt_batch(uuid,integer)",
    "m03_vault.reencrypt_installation_secret(uuid,integer,bytea,integer,bytea,bytea)",
    # A123, A124 (oaf-api#137): the OQ 7 writes.
    "m03_vault.report_sealed_values(text,jsonb,integer)",
    "m03_vault.destroy_retired_installation_key(integer)",
}


def test_installation_definer_owner_has_only_its_listed_grants(
    superuser: psycopg.Connection,
) -> None:
    su = superuser
    su.execute("SET search_path TO pg_catalog")
    attrs = su.execute(
        "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication "
        "FROM pg_roles WHERE rolname = %s",
        (OWNER,),
    ).fetchone()
    assert attrs == (False, False, False, False, True, False)
    # A member of nothing; only oaf_owner holds it, with ADMIN OPTION alone.
    assert (
        su.execute(
            "SELECT g.rolname FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member "
            "JOIN pg_roles g ON g.oid = a.roleid WHERE m.rolname = %s",
            (OWNER,),
        ).fetchall()
        == []
    )
    assert su.execute(
        "SELECT m.rolname, a.admin_option, a.inherit_option, a.set_option FROM pg_auth_members a "
        "JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid "
        "WHERE g.rolname = %s AND m.rolname <> current_user ORDER BY 1",
        (OWNER,),
    ).fetchall() == [
        # The operator's login, SET and INHERIT, as it is of every owner role (ADR 0010 point 7a,
        # ruled on oaf-api#134); the migrate login, ADMIN OPTION alone.
        ("oaf_maint", False, True, True),
        ("oaf_owner", True, False, False),
    ]

    # Owns the definers of this migration and nothing else: no relation, schema, type or other
    # function.
    owned = {
        r[0]
        for r in su.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p "
            "WHERE p.proowner = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (OWNER,),
        ).fetchall()
    }
    assert owned == OWNED
    for catalog, column in (
        ("pg_class", "relowner"),
        ("pg_namespace", "nspowner"),
        ("pg_type", "typowner"),
    ):
        assert su.execute(
            f"SELECT count(*) FROM {catalog} WHERE {column} = "
            "(SELECT oid FROM pg_roles WHERE rolname = %s)",
            (OWNER,),
        ).fetchone() == (0,), catalog
    # Table-level privileges, on every relation of every schema: exactly the list.
    tables = {
        (r[0], r[1])
        for r in su.execute(
            "SELECT c.oid::regclass::text, a.privilege_type FROM pg_class c, "
            "aclexplode(c.relacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (OWNER,),
        ).fetchall()
    }
    assert tables == EXPECTED_TABLE_PRIVILEGES
    assert {t for t, p in tables if p == "DELETE"} == {"m03_vault.installation_keys"}
    columns = {
        (r[0], r[1], r[2])
        for r in su.execute(
            "SELECT c.oid::regclass::text, t.attname, a.privilege_type "
            "FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid, aclexplode(t.attacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (OWNER,),
        ).fetchall()
    }
    assert columns == EXPECTED_COLUMN_PRIVILEGES
    # USAGE on the two schemas it must reach, CREATE on none.
    schemas = {
        (r[0], r[1])
        for r in su.execute(
            "SELECT n.nspname, a.privilege_type FROM pg_namespace n, aclexplode(n.nspacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (OWNER,),
        ).fetchall()
    }
    assert schemas == {("m03_vault", "USAGE"), ("oaf", "USAGE")}
    # EXECUTE granted to it by name: A46, and A33, which M17's migration grants (oaf-api#18)
    # because that migration is where the function is created -- it runs after this module's.
    executes = {
        r[0]
        for r in su.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p, aclexplode(p.proacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = %s) "
            "AND a.grantee <> p.proowner",
            (OWNER,),
        ).fetchall()
    }
    assert executes == {
        "oaf.current_credential_is_operator()",
        "oaf.check_setup_token(text)",
    }
    # No CREATE or TEMP on the database, whether held directly or through PUBLIC.
    for priv in ("CREATE", "TEMP"):
        assert su.execute(
            "SELECT has_database_privilege(%s, current_database(), %s)", (OWNER, priv)
        ).fetchone() == (False,), priv


def test_installation_definers_are_executable_only_by_their_callers(
    superuser: psycopg.Connection,
) -> None:
    """EXECUTE, the first wall: README list A rows 111-125, and never PUBLIC."""
    su = superuser
    su.execute("SET search_path TO pg_catalog")
    rows = su.execute(
        "SELECT p.oid::regprocedure::text, p.prosecdef, p.proconfig, "
        "ARRAY(SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END "
        "      FROM aclexplode(p.proacl) a WHERE a.privilege_type = 'EXECUTE' "
        "      AND a.grantee <> p.proowner ORDER BY 1) "
        "FROM pg_proc p WHERE p.proowner = (SELECT oid FROM pg_roles WHERE rolname = %s)",
        (OWNER,),
    ).fetchall()
    got = {r[0]: (r[1], r[2], r[3]) for r in rows}
    config = ["search_path=pg_catalog"]
    assert got == {
        "m03_vault.create_initial_master_key(text,text,bytea,interval,boolean,bytea)": (
            True,
            config,
            ["oaf_app"],
        ),
        "m03_vault.confirm_master_key_backup(text)": (True, config, ["oaf_app"]),
        "m03_vault.destroy_retired_master_key(text,interval,interval)": (True, config, ["oaf_app"]),
        "m03_vault.rotation_counts()": (True, config, ["oaf_app", "oaf_vault_service"]),
        "m03_vault.master_key_status(text)": (True, config, ["oaf_app", "oaf_vault_service"]),
        # The key check: restore's alone, under M3's service login.
        "m03_vault.master_key_check(text)": (True, config, ["oaf_vault_service"]),
        "m03_vault.register_master_key(text,bytea)": (
            True,
            config,
            ["oaf_app", "oaf_vault_service"],
        ),
        "m03_vault.activate_master_key(text,interval)": (
            True,
            config,
            ["oaf_app", "oaf_vault_service"],
        ),
        "m03_vault.begin_installation_key_rotation(integer,bytea,text)": (
            True,
            config,
            ["oaf_app", "oaf_vault_service"],
        ),
        # oaf_app never executes these: no request handler reads a wrapped key or a ciphertext.
        "m03_vault.master_rewrap_batch(text,uuid,integer,integer)": (
            True,
            config,
            ["oaf_vault_service"],
        ),
        "m03_vault.rewrap_tenant_key(uuid,integer,text,text,bytea)": (
            True,
            config,
            ["oaf_vault_service"],
        ),
        "m03_vault.rewrap_installation_key(integer,text,text,bytea)": (
            True,
            config,
            ["oaf_vault_service"],
        ),
        "m03_vault.installation_reencrypt_batch(uuid,integer)": (
            True,
            config,
            ["oaf_vault_service"],
        ),
        "m03_vault.reencrypt_installation_secret(uuid,integer,bytea,integer,bytea,bytea)": (
            True,
            config,
            ["oaf_vault_service"],
        ),
        # A123: oaf_app alone (M13's sweep in-process, M1's report through the internal listener).
        "m03_vault.report_sealed_values(text,jsonb,integer)": (True, config, ["oaf_app"]),
        # A124: the operator, or the maintenance job under M3's service login.
        "m03_vault.destroy_retired_installation_key(integer)": (
            True,
            config,
            ["oaf_app", "oaf_vault_service"],
        ),
    }
    volatility = dict(
        su.execute(
            "SELECT p.oid::regprocedure::text, p.provolatile FROM pg_proc p "
            "WHERE p.proowner = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (OWNER,),
        ).fetchall()
    )
    assert volatility["m03_vault.master_rewrap_batch(text,uuid,integer,integer)"] == "s"
    assert volatility["m03_vault.installation_reencrypt_batch(uuid,integer)"] == "s"


def test_vault_service_login_executes_exactly_its_list(superuser: psycopg.Connection) -> None:
    """``oaf_vault_service``'s whole EXECUTE list (contract M03 T15, amended 2026-11-01 and
    2026-11-02): A107, A108, A112-A119, A122, A125 and A126, A124 for the maintenance job's
    destroy (contract M03 *OQ 7 writes*), and nothing else.

    Every function of every schema is read, so a function granted to it that nobody listed is a
    failure here, not a gap. ``oaf.dequeue_job()`` stays refused. The kernel suite's
    ``test_vault_service_login_has_only_its_two_executes`` makes the same claim against the list
    it was written with, which is why it stays deselected in ``tests/contract/conftest.py``.
    """
    su = superuser
    su.execute("SET search_path TO pg_catalog")
    granted = {
        r[0]
        for r in su.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p, aclexplode(p.proacl) a "
            "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = 'oaf_vault_service') "
            "AND a.privilege_type = 'EXECUTE'"
        ).fetchall()
    }
    assert granted == {
        "m03_vault.create_signup_tenant_key(uuid,bytea,text)",  # A107
        "m03_vault.dequeue_tenant_key_job()",  # A108
        "m03_vault.register_master_key(text,bytea)",  # A112
        "m03_vault.activate_master_key(text,interval)",  # A113
        "m03_vault.master_rewrap_batch(text,uuid,integer,integer)",  # A114
        "m03_vault.rewrap_tenant_key(uuid,integer,text,text,bytea)",  # A115
        "m03_vault.rewrap_installation_key(integer,text,text,bytea)",  # A116
        "m03_vault.begin_installation_key_rotation(integer,bytea,text)",  # A117
        "m03_vault.installation_reencrypt_batch(uuid,integer)",  # A118
        "m03_vault.reencrypt_installation_secret(uuid,integer,bytea,integer,bytea,bytea)",  # A119
        "m03_vault.rotation_counts()",  # A122
        "m03_vault.master_key_status(text)",  # A125
        "m03_vault.master_key_check(text)",  # the key check restore compares
        "m03_vault.pending_signup_key_count(interval)",  # A126
        "m03_vault.destroy_retired_installation_key(integer)",  # A124 (oaf-api#137)
    }
    assert su.execute(
        "SELECT has_function_privilege('oaf_vault_service', 'oaf.dequeue_job()', 'EXECUTE')"
    ).fetchone() == (False,)
