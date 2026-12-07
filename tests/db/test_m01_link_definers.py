# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``file_link`` and bound ``job`` credentials at the database (oaf-api#27, phase 2 Task 0g).

The contract suite (``tests/contract/test_m01_real.py``) drives the behaviour the kernel names.
What is here is what it cannot see:

* two **concurrent** redemptions of one upload link, measured with the second one blocked on the
  first, so the single use is shown to be the index's and not a check that read nothing committed;
* the scope-setting function's ``FOR SHARE`` re-reading the row under the lock: a firing credential
  revoked while a scope waited is refused, not admitted from the snapshot taken before the wait;
* exactly who holds ``EXECUTE`` on the seven functions ``m01_identity/0026_link_and_bound_job``
  creates, and the one column the minting role may now write;
* the refusals of A93 and A95 that the suite does not reach (an expired link, a ``file_link``
  issuer, a binding with no scope or with two rows), each a definer's own refusal, not a grant's.
"""

import threading
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import psycopg
import pytest
from psycopg import errors

from oaf_api.db.guard.manifest import (
    LINK_AUDIT,
    LINK_LOOKUP,
    M05_OAUTH,
    M11_DEFINER,
    MAINT,
    ROLES,
)
from tests.m01.harness import STANDIN_SOURCES

from .conftest import Install, admin

TENANT = uuid.UUID(int=0x27A)
OTHER = uuid.UUID(int=0x27B)
USER = uuid.UUID(int=0x27C)
ISSUER_HASH = "a" * 64
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
MINT_LINK = (
    "SELECT credential, credential_id FROM oaf.mint_file_link_credential(%s, %s, %s, %s, %s, "
    "now() + interval '15 minutes')"
)
MINT_BOUND = "SELECT oaf.mint_bound_job_credential(%s, %s)"
INSERT_FIRING = "INSERT INTO t5_sources.firings (id, tenant_id, trigger_id) VALUES (%s, %s, %s)"

# The seven functions the revision creates, and every role that may call each, written out rather
# than read from the pins: the pins are what this checks. An empty set is "nobody but its owner".
GRANTED_TO: dict[str, frozenset[str]] = {
    "oaf.mint_file_link_credential(uuid,uuid,uuid,uuid,text,timestamp with time zone)": frozenset(
        {LINK_LOOKUP}
    ),
    # M5's OAuth owner from m05_tools/0006_tools_definers (oaf-api#39).
    "oaf.mint_bound_job_credential(text,uuid)": frozenset({M11_DEFINER, M05_OAUTH}),
    "oaf.revoke_firing_credentials(uuid)": frozenset({M11_DEFINER}),
    # A99 and A103's owner joins from 0027_vault_link_file_link (oaf-api#28); A102's owner and the
    # worker (which reads M18's job tables, whose walls call it) from 0029 (oaf-api#29).
    "oaf.current_file_link()": frozenset(
        {"oaf_app", LINK_AUDIT, "oaf_vault_link", "m18_files_owner", "oaf_worker"}
    ),
    # M11's definer owner joins from m01_identity/0037 (oaf-triggers#3): the watcher item firing
    # refuses any credential that is not a live watcher_poll binding of its own trigger.
    # M18's table owner and the worker join from m01_identity/0044 (oaf-api#65): M18's files
    # wall reads the binding, and both read files behind it.
    "oaf.current_job_binding()": frozenset(
        {"oaf_app", M11_DEFINER, "m18_files_owner", "oaf_worker"}
    ),
    "oaf.revoke_current_bound_job_credential()": frozenset({"oaf_app"}),
    "oaf.hold_firing_credential()": frozenset(),
}
# A93, A95 and A105 are the minting role's, which gave up its own EXECUTE: nobody else reaches
# them. The other four are the migrate login's, which keeps its owner reach.
OWNED_BY_OWNER = {
    "oaf.current_file_link()",
    "oaf.current_job_binding()",
    "oaf.revoke_current_bound_job_credential()",
    "oaf.hold_firing_credential()",
}


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """Two tenants, a live session of ``TENANT`` that issues links, and the stand-in sources."""
    for tenant in (TENANT, OTHER):
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (tenant,)
        )
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, 'session', %s, now() + interval '15 minutes')",
        (ISSUER_HASH, TENANT, USER),
    )
    for statement in STANDIN_SOURCES:
        superuser.execute(statement)  # type: ignore[arg-type]
    return superuser


def _issuer(conn: psycopg.Connection, hash_: str = ISSUER_HASH) -> uuid.UUID:
    row = conn.execute(
        "SELECT credential_id FROM oaf.credentials WHERE hash = %s", (hash_,)
    ).fetchone()
    assert row is not None
    return row[0]  # type: ignore[no-any-return]


def _as(
    database: str,
    role: str,
    statement: str,
    params: tuple[Any, ...],
    *,
    setup: list[tuple[str, tuple[Any, ...]]] | None = None,
) -> list[tuple[Any, ...]]:
    """One committed transaction: ``setup`` as the administrator, then ``statement`` as ``role``."""
    with admin(database) as conn:
        conn.autocommit = False
        for s, p in setup or []:
            conn.execute(s, p)  # type: ignore[arg-type]
        conn.execute(f'SET LOCAL ROLE "{role}"')  # type: ignore[arg-type]
        rows = conn.execute(statement, params).fetchall()  # type: ignore[arg-type]
        conn.commit()
    return rows


def _waiting(superuser: psycopg.Connection, needle: str) -> bool:
    """A backend of this database blocked on a lock while running ``needle``, within 10 s."""
    for _ in range(200):
        row = superuser.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND wait_event_type = 'Lock' AND query LIKE %s",
            (f"%{needle}%",),
        ).fetchone()
        if row is not None and row[0] > 0:
            return True
        time.sleep(0.05)
    return False


def _in_thread(work: Callable[[], Any]) -> tuple[threading.Thread, dict[str, Any]]:
    outcome: dict[str, Any] = {}

    def run() -> None:
        try:
            outcome["value"] = work()
        except Exception as exc:  # noqa: BLE001 -- the outcome is the assertion
            outcome["error"] = exc

    thread = threading.Thread(target=run)
    thread.start()
    return thread, outcome


# --- single use under concurrency (the issue's first done-when) ---------------------------------


def test_two_concurrent_put_redemptions_mint_once(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """The second redemption of an upload link waits on the first's uncommitted row in
    ``credentials_one_put_per_link`` and fails once it commits: exactly one credential, and the
    second answer is the definer's own refusal (a unique violation re-raised without detail)."""
    link, file_ = uuid.uuid4(), uuid.uuid4()
    issuer = _issuer(seeded)
    first = admin(fresh_db)
    first.autocommit = False
    try:
        first.execute(f"SET LOCAL ROLE {LINK_LOOKUP}")
        first.execute(MINT_LINK, (TENANT, link, issuer, file_, "PUT")).fetchone()
        second, outcome = _in_thread(
            lambda: _as(fresh_db, LINK_LOOKUP, MINT_LINK, (TENANT, link, issuer, file_, "PUT"))
        )
        # Both are inside the definer at once: the second is blocked on the first's index entry,
        # which is the state a check-then-insert would have let through.
        assert _waiting(seeded, "mint_file_link_credential"), "the second never waited"
        assert second.is_alive()
        first.commit()
    finally:
        first.close()
    second.join(timeout=30)
    assert not second.is_alive()
    assert isinstance(outcome.get("error"), errors.UniqueViolation), outcome
    assert "already redeemed" in str(outcome["error"])
    assert link.hex not in str(outcome["error"]).replace("-", "")  # no detail naming the link
    [(count,)] = seeded.execute(
        "SELECT count(*) FROM oaf.credentials WHERE kind = 'file_link' AND bound_source_id = %s",
        (link,),
    ).fetchall()
    assert count == 1


def test_concurrent_get_redemptions_both_mint(seeded: psycopg.Connection, fresh_db: str) -> None:
    """The control: a download link is redeemed as often as it is used, concurrently too, so the
    refusal above is the method's and not the link's."""
    link, file_ = uuid.uuid4(), uuid.uuid4()
    issuer = _issuer(seeded)
    first = admin(fresh_db)
    first.autocommit = False
    try:
        first.execute(f"SET LOCAL ROLE {LINK_LOOKUP}")
        first.execute(MINT_LINK, (TENANT, link, issuer, file_, "GET")).fetchone()
        rows = _as(fresh_db, LINK_LOOKUP, MINT_LINK, (TENANT, link, issuer, file_, "GET"))
        assert len(rows) == 1
        first.commit()
    finally:
        first.close()
    [(count,)] = seeded.execute(
        "SELECT count(*) FROM oaf.credentials WHERE kind = 'file_link' AND bound_source_id = %s",
        (link,),
    ).fetchall()
    assert count == 2


# --- the scope-setting function's FOR SHARE ------------------------------------------------------


def _firing_credential(fresh_db: str) -> tuple[uuid.UUID, str, str]:
    """A firing and its bound credential: ``(firing, bearer value, hash)``."""
    firing = uuid.uuid4()
    [(value,)] = _as(
        fresh_db,
        M11_DEFINER,
        MINT_BOUND,
        ("webhook_firing", firing),
        setup=[(INSERT_FIRING, (firing, TENANT, uuid.uuid4()))],
    )
    with admin(fresh_db) as conn:
        [(hash_,)] = conn.execute(
            "SELECT encode(sha256(convert_to(%s, 'UTF8')), 'hex')", (value,)
        ).fetchall()
    return firing, value, hash_


def test_scope_set_while_a_revocation_holds_the_row_is_refused_after_it(
    seeded: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """A105 holds the row ``FOR UPDATE`` and has revoked it, uncommitted. Setting a scope with
    that credential blocks in ``oaf.current_credential_kind()``; once the revocation commits, the
    kind comes back NULL. The locking read re-checks the row: a body that locked and then read
    from the snapshot taken before the wait would answer ``job`` here."""
    firing, _, hash_ = _firing_credential(fresh_db)
    revoking = admin(fresh_db)
    revoking.autocommit = False
    try:
        revoking.execute(f"SET LOCAL ROLE {M11_DEFINER}")
        revoking.execute("SELECT oaf.revoke_firing_credentials(%s)", (firing,))

        def scope() -> Any:
            with psycopg.connect(install.url("oaf_app", fresh_db)) as conn:
                conn.execute(SCOPE, (hash_, str(TENANT)))
                return conn.execute("SELECT oaf.current_credential_kind()").fetchone()

        scoping, outcome = _in_thread(scope)
        assert _waiting(seeded, "current_credential_kind"), "the scope did not wait"
        revoking.commit()
    finally:
        revoking.close()
    scoping.join(timeout=30)
    assert outcome == {"value": (None,)}, outcome


def test_scope_of_a_live_firing_credential_reads_job_and_holds_the_row(
    seeded: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """The clean direction: with nothing revoking, the same scope reads ``job`` and holds a row
    lock on its own credential row until it ends."""
    _, _, hash_ = _firing_credential(fresh_db)
    with psycopg.connect(install.url("oaf_app", fresh_db)) as conn:
        conn.execute(SCOPE, (hash_, str(TENANT)))
        assert conn.execute("SELECT oaf.current_credential_kind()").fetchone() == ("job",)
        [(locked,)] = seeded.execute(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid "
            "WHERE a.datname = current_database() AND l.locktype = 'relation' "
            "AND l.relation = 'oaf.credentials'::regclass AND l.mode = 'RowShareLock'"
        ).fetchall()
        assert locked == 1
        conn.rollback()


# --- who may call what --------------------------------------------------------------------------


def test_the_seven_definers_are_granted_to_exactly_these_roles(seeded: psycopg.Connection) -> None:
    held = {
        (sig, role)
        for sig, role in seeded.execute(
            "SELECT p.oid::regprocedure::text, r.rolname FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace, pg_roles r "
            "WHERE n.nspname = 'oaf' AND p.proname IN ('mint_file_link_credential', "
            "'mint_bound_job_credential', 'revoke_firing_credentials', 'current_file_link', "
            "'current_job_binding', 'revoke_current_bound_job_credential', "
            "'hold_firing_credential') "
            "AND has_function_privilege(r.rolname, p.oid, 'EXECUTE') AND NOT r.rolsuper"
        ).fetchall()
    }
    due = {(sig, role) for sig, roles in GRANTED_TO.items() for role in roles}
    due |= {(sig, "oaf_owner") for sig in OWNED_BY_OWNER}
    # oaf_maint inherits every owner role (ADR 0010 point 7a): it reaches what they reach.
    maint = next(r for r in ROLES if r.name == MAINT)
    due |= {(sig, MAINT) for sig, role in due if role in maint.member_of | {"oaf_owner"}}
    assert held == due, sorted(held ^ due)


@pytest.mark.parametrize(
    ("statement", "params"),
    [
        (MINT_LINK, (TENANT, uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), "GET")),
        (MINT_BOUND, ("webhook_firing", uuid.uuid4())),
        ("SELECT oaf.revoke_firing_credentials(%s)", (uuid.uuid4(),)),
        ("SELECT oaf.hold_firing_credential()", ()),
    ],
    ids=["A93", "A95", "A105", "hold"],
)
def test_no_login_may_call_the_minting_definers(
    seeded: psycopg.Connection,
    install: Install,
    fresh_db: str,
    statement: str,
    params: tuple[Any, ...],
) -> None:
    """Every login bootstrap wrote a password for, less the migrate login: refused for want of
    ``EXECUTE``, never by the body."""
    logins = sorted(set(install.passwords) - {"oaf_owner"})
    assert "oaf_app" in logins and "oaf_worker" in logins
    for role in logins:
        with psycopg.connect(install.url(role, fresh_db)) as conn:
            with pytest.raises(errors.InsufficientPrivilege) as refused:
                conn.execute(statement, params)  # type: ignore[arg-type]
            assert str(refused.value).startswith("permission denied"), role


def test_minting_role_may_write_the_revoked_column_only(seeded: psycopg.Connection) -> None:
    """A105 is the first definer of the minting role that changes a credential. It may set
    ``revoked`` and nothing else: never a tenant, an expiry, a scope or a hash."""
    columns = [
        (name, writable)
        for name, writable in seeded.execute(
            "SELECT attname, has_column_privilege('oaf_minting', 'oaf.credentials'::regclass, "
            "attname, 'UPDATE') FROM pg_attribute WHERE attrelid = 'oaf.credentials'::regclass "
            "AND attnum > 0 AND NOT attisdropped"
        ).fetchall()
    ]
    assert {name for name, writable in columns if writable} == {"revoked"}, columns
    [(table_wide,)] = seeded.execute(
        "SELECT has_table_privilege('oaf_minting', 'oaf.credentials', 'UPDATE')"
    ).fetchall()
    assert not table_wide


# --- the refusals the suite does not reach --------------------------------------------------------


def _refusal(fresh_db: str, role: str, statement: str, params: tuple[Any, ...]) -> str:
    with pytest.raises(psycopg.Error) as refused:
        _as(fresh_db, role, statement, params)
    message = str(refused.value)
    assert not message.startswith("permission denied"), message  # the body's, not a grant's
    return message


def test_mint_file_link_refuses_dead_links_bad_methods_and_link_issuers(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    issuer = _issuer(seeded)
    link_issuer = "b" * 64
    seeded.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at, file_id, "
        "method, bound_source_kind, bound_source_id) VALUES (%s, %s, 'file_link', %s, "
        "now() + interval '5 minutes', %s, 'GET', 'file_link', %s)",
        (link_issuer, TENANT, USER, uuid.uuid4(), uuid.uuid4()),
    )
    expired = (
        "SELECT * FROM oaf.mint_file_link_credential(%s, %s, %s, %s, 'GET', "
        "now() - interval '1 second')"
    )
    assert "expired" in _refusal(
        fresh_db, LINK_LOOKUP, expired, (TENANT, uuid.uuid4(), issuer, uuid.uuid4())
    )
    assert "invalid argument" in _refusal(
        fresh_db, LINK_LOOKUP, MINT_LINK, (TENANT, uuid.uuid4(), issuer, uuid.uuid4(), "DELETE")
    )
    # A link never issues a link: its credential reaches one file's bytes, nothing else.
    assert "no live issuing credential" in _refusal(
        fresh_db,
        LINK_LOOKUP,
        MINT_LINK,
        (TENANT, uuid.uuid4(), _issuer(seeded, link_issuer), uuid.uuid4(), "GET"),
    )
    # Control: the same call with the session as issuer mints, expiring no later than 15 minutes.
    [(value, credential_id)] = _as(
        fresh_db, LINK_LOOKUP, MINT_LINK, (TENANT, uuid.uuid4(), issuer, uuid.uuid4(), "GET")
    )
    assert value.startswith(f"oafl_ten_{TENANT.hex}_") and len(value) == 106
    [(within,)] = seeded.execute(
        "SELECT expires_at <= now() + interval '15 minutes' FROM oaf.credentials "
        "WHERE credential_id = %s",
        (credential_id,),
    ).fetchall()
    assert within


@pytest.fixture
def broken_binding(seeded: psycopg.Connection) -> Iterator[Callable[[str], None]]:
    """Replace the stand-in firing binding's body for one test (owner and grants kept)."""

    def plant(select: str) -> None:
        seeded.execute(
            "CREATE OR REPLACE FUNCTION oaf.firing_binding(p_firing uuid) RETURNS TABLE "
            "(tenant_id uuid, trigger_id uuid, this_transaction boolean, firing_key text) "
            "LANGUAGE sql STABLE "
            f"SECURITY DEFINER SET search_path = pg_catalog AS $$ {select} $$"
        )

    yield plant


@pytest.mark.parametrize(
    ("select", "refusal"),
    [
        (
            "SELECT f.tenant_id, NULL::uuid, true, 'k' FROM t5_sources.firings f "
            "WHERE f.id = p_firing",
            "has no scope",
        ),
        (
            "SELECT f.tenant_id, f.trigger_id, true, 'k' FROM t5_sources.firings f "
            "UNION ALL SELECT f.tenant_id, f.trigger_id, true, 'k' FROM t5_sources.firings f",
            "no single source row",
        ),
        (
            "SELECT f.tenant_id, f.trigger_id, NULL::boolean, 'k' FROM t5_sources.firings f "
            "WHERE f.id = p_firing",
            "not bound in this transaction",
        ),
        (
            "SELECT f.tenant_id, f.trigger_id, true, NULL::text FROM t5_sources.firings f "
            "WHERE f.id = p_firing",
            "the firing has no key",
        ),
    ],
    ids=["no-scope", "two-rows", "null-flag", "no-key"],
)
def test_mint_bound_job_refuses_what_a_binding_cannot_vouch_for(
    seeded: psycopg.Connection,
    fresh_db: str,
    broken_binding: Callable[[str], None],
    select: str,
    refusal: str,
) -> None:
    """A95 trusts the binding definer for the row's tenant and scope and nothing more: a scope
    with a missing handle, an answer about more than one row, or no word that the row is this
    transaction's, are each refused by M1's own check."""
    firing = uuid.uuid4()
    broken_binding(select)
    with pytest.raises(psycopg.Error) as refused:
        _as(
            fresh_db,
            M11_DEFINER,
            MINT_BOUND,
            ("webhook_firing", firing),
            setup=[(INSERT_FIRING, (firing, TENANT, uuid.uuid4()))],
        )
    assert refusal in str(refused.value)
    assert not str(refused.value).startswith("permission denied")


def test_self_scoped_definers_reach_only_a_bound_job_in_scope(
    seeded: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """``oaf.current_job_binding()`` answers a plain job as unbound and live, a session not at all,
    and a revoked bound job as bound and dead (never as "no binding", review round 1);
    ``oaf.revoke_current_bound_job_credential()`` refuses the first two and leaves them live."""
    plain = "c" * 64
    seeded.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
        "VALUES (%s, %s, 'job', now() + interval '15 minutes')",
        (plain, TENANT),
    )
    _, _, bound = _firing_credential(fresh_db)
    with psycopg.connect(install.url("oaf_app", fresh_db)) as conn:
        for hash_, answer in ((plain, [(None, None, True)]), (ISSUER_HASH, [])):
            conn.execute(SCOPE, (hash_, str(TENANT)))
            assert conn.execute("SELECT * FROM oaf.current_job_binding()").fetchall() == answer
            with pytest.raises(errors.InsufficientPrivilege) as refused:
                conn.execute("SELECT oaf.revoke_current_bound_job_credential()")
            assert "no live bound job credential" in str(refused.value)
            conn.rollback()
        conn.execute(SCOPE, (bound, str(TENANT)))
        [(kind, scope, live)] = conn.execute("SELECT * FROM oaf.current_job_binding()").fetchall()
        assert kind == "webhook_firing" and set(scope) == {"trigger_id", "firing_key"} and live
        conn.execute("SELECT oaf.revoke_current_bound_job_credential()")
        conn.commit()
        # Revoked, it still answers as bound -- and dead.
        conn.execute(SCOPE, (bound, str(TENANT)))
        [(kind, _, live)] = conn.execute("SELECT * FROM oaf.current_job_binding()").fetchall()
        assert (kind, live) == ("webhook_firing", False)
        conn.rollback()
    revoked = dict(
        seeded.execute(
            "SELECT hash, revoked FROM oaf.credentials WHERE hash IN (%s, %s, %s)",
            (plain, ISSUER_HASH, bound),
        ).fetchall()
    )
    assert revoked == {plain: False, ISSUER_HASH: False, bound: True}
