# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's tables behind the tenant wall, and M18's tombstones outside every application role.

Every policy here is asserted **in both directions**, because a policy that hides everything and a
policy that hides nothing both pass a one-sided test:

* the scoped tenant sees its **own** row — so a wall that denies everything fails;
* and sees **none** of the other tenant's — so a wall that is not there fails.

The guard's own negative controls, one per policy, are in ``test_guard.py``; the clean direction of
those is ``test_guard_passes_clean_install``, which runs against this migrated schema.

``m02_tenancy.purge_schedule`` and ``m18_files.tenant_tombstones`` carry no policy on purpose: no
application role holds any privilege on them, which these tests assert directly rather than trust.
"""

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
import pytest
from sqlalchemy.engine import make_url

from oaf_api.db.guard.manifest import APPLICATION_ROLES, MANIFEST
from tests.dbsupport import ADMIN_URL, url_for

from .conftest import Install

A = str(uuid.UUID(int=0x2A))
B = str(uuid.UUID(int=0x2B))
PUBLISHER = str(uuid.UUID(int=0x2C))
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
CRED = {A: "a" * 64, B: "b" * 64}

# Derived from the manifest rather than listed here, so a table pinned later is covered without
# anybody remembering to add it. ``outbox`` is held apart: oaf_app may insert into it and may not
# read it, so its wall is asserted through WITH CHECK instead of through a SELECT.
M02_PINNED = frozenset(n for n in MANIFEST.tables if n.startswith("m02_tenancy."))
READABLE = tuple(sorted(M02_PINNED - {"m02_tenancy.outbox"}))
# The columns each readable table needs beyond its tenant key, to plant one row per tenant.
_PLANT: dict[str, str] = {
    "m02_tenancy.tenants": (
        "INSERT INTO m02_tenancy.tenants (id, name, kind) VALUES (%s, 'w', 'standard')"
    ),
    "m02_tenancy.support_grants": (
        "INSERT INTO m02_tenancy.support_grants (tenant_id, id, publisher_tenant_id, actions, "
        "reason, requested_by, state, duration) VALUES (%s, gen_random_uuid(), "
        f"'{PUBLISHER}', ARRAY['definitions.read'], 'why', 'usr_1', 'requested', interval '1 day')"
    ),
    "m02_tenancy.delegations": (
        "INSERT INTO m02_tenancy.delegations (tenant_id, id, publisher_tenant_id, "
        "installation_id, actions, issued_to, expires_at) VALUES (%s, gen_random_uuid(), "
        f"'{PUBLISHER}', gen_random_uuid(), ARRAY['definitions.read'], 'usr_1', "
        "now() + interval '1 hour')"
    ),
    "m02_tenancy.exports": (
        "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by) "
        "VALUES (%s, gen_random_uuid(), 'usr_1')"
    ),
}


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """A live credential for each of two tenants, and one row of each tenant in every walled table.

    Planted as the cluster administrator, which bypasses row-level security, so the rows exist
    before any policy is asked about them.
    """
    for tenant, cred in CRED.items():
        superuser.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
            "VALUES (%s, %s, 'api_key', now() + interval '1 hour')",
            (cred, tenant),
        )
    for table in READABLE:
        for tenant in (A, B):
            # ``tenants`` is keyed by the tenant itself; the others carry a tenant_id column.
            superuser.execute(_PLANT[table], (tenant,))
    superuser.commit()
    return superuser


def _as(install: Install, role: str, db: str) -> psycopg.Connection:
    return psycopg.connect(install.url(role, db))


@contextmanager
def _in_m2_transaction(db: str, tenant: str) -> Iterator[psycopg.Connection]:
    """One transaction that plants what M2's definer would and then becomes ``oaf_tenancy``.

    Two reasons it is shaped this way rather than connecting as that role. ``oaf_tenancy`` owns M2's
    definers and cannot log in, so ``SET LOCAL ROLE`` is the only way to run as it; and the rows a
    lifecycle call verifies have to be written in the **same transaction** as the call, while
    ``oaf_tenancy``'s own ``INSERT`` on ``oaf.lifecycle_ops`` arrives with the definers of the next
    sub-issue. So the administrator plants the row and the call runs as the role under test.

    ``tests/dbsupport.admin()`` autocommits, and ``set_config(..., true)`` is transaction-local, so
    this opens its own connection with autocommit off or the scope would be gone by the next
    statement.
    """
    conn = psycopg.connect(url_for(*_admin_identity(), db))
    try:
        conn.execute(SCOPE, (CRED[tenant], tenant))
        yield conn
        conn.commit()
    finally:
        conn.close()


def _admin_identity() -> tuple[str, str]:
    url = make_url(ADMIN_URL)
    return url.username or "postgres", url.password or ""


def _tombstone(conn: psycopg.Connection, tenant: str) -> object:
    row = conn.execute(
        "SELECT deleted_at FROM m18_files.tenant_tombstones WHERE tenant_id = %s", (tenant,)
    ).fetchone()
    assert row is not None, f"no tombstone for {tenant}"
    return row[0]


# Every lifecycle step the contract documents, as a sequence of UPDATEs on one row. These are
# written as the administrator because no application role may write these tables at all; what is
# under test is the CHECK constraints, which bind every writer including the definers of the next
# sub-issues.
#
# This exists because the first version of this migration wrote each of these as a biconditional
# -- (state = 'suspended') = (suspended_at IS NOT NULL) -- which refuses any transition that keeps
# the record of an earlier state. A tenant suspended and then deleted was refused, and so was the
# restore the contract documents. A constraint that forbids a documented transition is as much a
# defect as a missing one, and nothing else here would have found it.
# Suspended by the operator; then deleted, keeping the suspension; then restored, keeping the
# deletion record; then that record cleared. Applied in order to one row.
TENANT_LIFECYCLE: tuple[str, ...] = (
    "state='suspended', suspended_at=now(), suspended_by='operator'",
    "state='deleted', deleted_at=now(), purge_after=now()+interval '30 days'",
    "state='active'",
    "deleted_at=NULL, purge_after=NULL",
)
# The documented paths a support grant can take, each from a fresh `requested` row. Separate paths
# rather than one sequence: a revoked grant does not later expire, so walking
# approved -> revoked -> expired would assert a transition the contract does not describe, and
# `rejected` would never be reached at all.
GRANT_PATHS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "approved then revoked",
        (
            "state='approved', approved_by='usr_2', approved_at=now(), "
            "expires_at=now()+interval '1 day'",
            "state='revoked', revoked_by='usr_2', revoked_at=now()",
        ),
    ),
    (
        "approved then expired",
        (
            "state='approved', approved_by='usr_2', approved_at=now(), "
            "expires_at=now()+interval '1 day'",
            "state='expired'",
        ),
    ),
    ("rejected", ("state='rejected'",)),
)


def _walk(conn: psycopg.Connection, statement: str, steps: tuple[str, ...], args: tuple) -> None:
    """Apply each assignment in turn, naming the step that was refused if one is."""
    for step in steps:
        try:
            conn.execute(statement.format(assignment=step), args)  # noqa: S608
        except psycopg.errors.CheckViolation as exc:
            raise AssertionError(f"a documented transition was refused: {step} -- {exc}") from None


def test_every_documented_tenant_lifecycle_transition_is_accepted(
    seeded: psycopg.Connection,
) -> None:
    """A later state keeps the record of an earlier one, so no CHECK may forbid that.

    Written as the administrator because no application role may write this table at all; what is
    under test is the constraints, which bind every writer including the definers to come.
    """
    _walk(
        seeded,
        "UPDATE m02_tenancy.tenants SET {assignment} WHERE id = %s",
        TENANT_LIFECYCLE,
        (A,),
    )
    left = seeded.execute(
        "SELECT state, suspended_at IS NOT NULL, deleted_at IS NOT NULL "
        "FROM m02_tenancy.tenants WHERE id = %s",
        (A,),
    ).fetchone()
    # Restored and its deletion record cleared, with the suspension still on the row.
    assert left is not None and tuple(left) == ("active", True, False)


@pytest.mark.parametrize(("path", "steps"), GRANT_PATHS, ids=[p[0] for p in GRANT_PATHS])
def test_each_documented_support_grant_path_is_accepted(
    seeded: psycopg.Connection, path: str, steps: tuple[str, ...]
) -> None:
    """Each path from its own fresh ``requested`` row, and the approval record survives the end of
    it: a grant that was approved and is now revoked or expired still says who approved it, when,
    and until when."""
    grant = str(uuid.uuid4())
    seeded.execute(
        _PLANT["m02_tenancy.support_grants"].replace("gen_random_uuid()", f"'{grant}'"), (A,)
    )
    _walk(
        seeded,
        "UPDATE m02_tenancy.support_grants SET {assignment} WHERE tenant_id = %s AND id = %s",
        steps,
        (A, grant),
    )
    kept = seeded.execute(
        "SELECT approved_at IS NOT NULL, approved_by IS NOT NULL, expires_at IS NOT NULL "
        "FROM m02_tenancy.support_grants WHERE tenant_id = %s AND id = %s",
        (A, grant),
    ).fetchone()
    was_approved = path.startswith("approved")
    assert kept is not None
    assert tuple(kept) == (was_approved, was_approved, was_approved), path


def test_the_manifest_pins_every_m02_table_an_application_role_can_reach(
    seeded: psycopg.Connection,
) -> None:
    """The pinned set is derived, so this is what makes the derivation trustworthy: a tenancy table
    that some application role can reach and nobody pinned fails here, not silently later."""
    roles = sorted(APPLICATION_ROLES)
    rows = seeded.execute(
        "SELECT 'm02_tenancy.' || c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'm02_tenancy' AND c.relkind = 'r' "
        "  AND EXISTS (SELECT 1 FROM unnest(%s::text[]) r "
        "              WHERE has_table_privilege(r, c.oid, "
        "                    'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'))",
        (roles,),
    ).fetchall()
    assert {r[0] for r in rows} == set(M02_PINNED)
    assert M02_PINNED, "no m02_tenancy table is pinned; the rest of this file would prove nothing"


@pytest.mark.parametrize("table", READABLE)
def test_a_scoped_tenant_reads_its_own_row_and_none_of_the_others(
    install: Install, fresh_db: str, seeded: psycopg.Connection, table: str
) -> None:
    """Both directions on one table: one row visible, and it is the scoped tenant's."""
    key = "id" if table == "m02_tenancy.tenants" else "tenant_id"
    with _as(install, "oaf_app", fresh_db) as c:
        c.execute(SCOPE, (CRED[A], A))
        visible = c.execute(f"SELECT {key}::text FROM {table}").fetchall()  # noqa: S608
    assert [r[0] for r in visible] == [A], table


def test_the_outbox_admits_a_row_of_the_scoped_tenant_and_refuses_another_tenants(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """``oaf_app`` may insert into the outbox and may not read it, so the wall is the WITH CHECK.

    The admitted row is committed and counted first. Without that, a refusal on the second insert
    would pass just as well for an INSERT that was broken for every tenant.
    """
    insert = (
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (gen_random_uuid(), %s, 'tenancy.tenant.created', 'user', 'usr_1', '{}')"
    )
    with _as(install, "oaf_app", fresh_db) as c:
        c.execute(SCOPE, (CRED[A], A))
        c.execute(insert, (A,))
        c.commit()
    landed = seeded.execute("SELECT tenant_id::text FROM m02_tenancy.outbox").fetchall()
    assert [r[0] for r in landed] == [A], "the scoped tenant's own event must be admitted"

    with _as(install, "oaf_app", fresh_db) as c:
        c.execute(SCOPE, (CRED[A], A))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute(insert, (B,))
        c.rollback()
    after = seeded.execute("SELECT tenant_id::text FROM m02_tenancy.outbox").fetchall()
    assert [r[0] for r in after] == [A], "another tenant's event must be refused"


@pytest.mark.parametrize("table", sorted(M02_PINNED))
def test_the_only_direct_write_any_application_role_holds_is_the_outbox_insert(
    install: Install, fresh_db: str, seeded: psycopg.Connection, table: str
) -> None:
    """``oaf_app`` holds ``INSERT`` on ``outbox`` because events are written in the transaction of
    their change (rule 10), so that one path cannot go through a definer of its own. The owner's
    export writes its own job row under the wall (``m02_tenancy/0026``, oaf-api#31), and only on
    named columns: ``tenant_wall`` confines both directions, and a column grant is not a table
    grant, so the table-level answer for ``exports`` stays false. Every other write goes through
    an ``oaf_tenancy`` definer -- the table is parameterised, so a write granted anywhere else
    fails here whichever table gains it."""
    allowed = {("oaf_app", "m02_tenancy.outbox", "INSERT")}
    by_column = {
        ("oaf_app", "m02_tenancy.exports", "INSERT"),
        ("oaf_app", "m02_tenancy.exports", "UPDATE"),
    }
    for role in sorted(APPLICATION_ROLES):
        for privilege in ("INSERT", "UPDATE", "DELETE"):
            held = seeded.execute(
                "SELECT has_table_privilege(%s, %s, %s)", (role, table, privilege)
            ).fetchone()
            assert held is not None
            assert held[0] is ((role, table, privilege) in allowed), (role, table, privilege)
            if privilege == "DELETE":
                continue
            columns = seeded.execute(
                "SELECT has_any_column_privilege(%s, %s, %s)", (role, table, privilege)
            ).fetchone()
            assert columns is not None
            want = (role, table, privilege) in allowed | by_column
            assert columns[0] is want, (role, table, privilege, "by column")


@pytest.mark.parametrize("table", ["m02_tenancy.purge_schedule", "m18_files.tenant_tombstones"])
def test_the_rows_only_definers_touch_are_reachable_by_no_application_role(
    seeded: psycopg.Connection, table: str
) -> None:
    """These two carry no policy, which is only safe because nothing can reach them to need one."""
    for role in sorted(APPLICATION_ROLES):
        held = seeded.execute(
            "SELECT has_table_privilege(%s, %s, "
            "'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')",
            (role, table),
        ).fetchone()
        assert held is not None and held[0] is False, (role, table)


def test_tenant_id_tombstoned_is_true_for_a_tombstoned_id_and_false_for_every_other(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A28: tenant creation asks this so an id is never reused. The live tenant beside it is the
    control, so "false" cannot mean the function always says false."""
    seeded.execute("INSERT INTO m18_files.tenant_tombstones (tenant_id) VALUES (%s)", (B,))
    seeded.commit()
    with _as(install, "oaf_app", fresh_db) as c:
        c.execute(SCOPE, (CRED[A], A))
        answers = {
            name: c.execute("SELECT oaf.tenant_id_tombstoned(%s)", (t,)).fetchone()
            for name, t in (("tombstoned", B), ("live", A), ("never seen", str(uuid.uuid4())))
        }
    assert {k: v[0] for k, v in answers.items() if v is not None} == {
        "tombstoned": True,
        "live": False,
        "never seen": False,
    }


def test_enqueue_tenant_purge_takes_the_tenant_from_the_credential_and_is_idempotent(
    fresh_db: str, seeded: psycopg.Connection
) -> None:
    """ADR 0006 A6: the tenant comes from the deleting credential, never from an argument, so a
    caller scoped to A cannot tombstone B. A repeat keeps the first ``deleted_at``, because a
    retried deletion must not restart the grace."""
    with _in_m2_transaction(fresh_db, A) as c:
        c.execute("SET LOCAL ROLE oaf_tenancy")
        first = c.execute("SELECT oaf.enqueue_tenant_purge()::text").fetchone()
        assert first is not None and first[0] == A
    stamped = _tombstone(seeded, A)

    # The repeat runs in a LATER transaction, which is what makes this discriminating: inside one
    # transaction now() does not move, so a second call that rewrote deleted_at would look
    # identical. The stored value is then compared directly rather than counted.
    with _in_m2_transaction(fresh_db, A) as c:
        c.execute("SET LOCAL ROLE oaf_tenancy")
        again = c.execute("SELECT oaf.enqueue_tenant_purge()::text").fetchone()
        assert again is not None and again[0] == A
    assert _tombstone(seeded, A) == stamped, "a retried deletion must not restart the grace"

    rows = seeded.execute(
        "SELECT tenant_id::text FROM m18_files.tenant_tombstones ORDER BY 1"
    ).fetchall()
    # One row, A's: B was never named, so the tenant came from the scope and not an argument.
    assert [r[0] for r in rows] == [A]


def test_enqueue_tenant_purge_is_refused_to_the_application_roles(
    seeded: psycopg.Connection,
) -> None:
    """The negative direction of the grant above: only M2's definer owner may enqueue a purge."""
    for role in sorted(APPLICATION_ROLES):
        held = seeded.execute(
            "SELECT has_function_privilege(%s, 'oaf.enqueue_tenant_purge()', 'EXECUTE'), "
            "has_function_privilege(%s, 'oaf.enqueue_tenant_purge_for(uuid)', 'EXECUTE')",
            (role, role),
        ).fetchone()
        assert held is not None and tuple(held) == (False, False), role
    # Control: the role that must be able to, can.
    allowed = seeded.execute(
        "SELECT has_function_privilege('oaf_tenancy', 'oaf.enqueue_tenant_purge()', 'EXECUTE'), "
        "has_function_privilege('oaf_tenancy', 'oaf.enqueue_tenant_purge_for(uuid)', 'EXECUTE')"
    ).fetchone()
    assert allowed is not None and tuple(allowed) == (True, True)


def test_enqueue_tenant_purge_for_reads_the_lifecycle_row_of_this_transaction_only(
    fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A43 (ruling R21): a publisher deleting a buyer. The target is the verified lifecycle row's,
    so a row committed by an earlier transaction is refused — and the control is the same call on a
    row written in this transaction, which succeeds and names the row's tenant, not the caller's."""
    earlier = str(uuid.uuid4())
    seeded.execute(
        'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
        "VALUES (%s, %s, 'delete', 'publisher')",
        (earlier, B),
    )
    with _in_m2_transaction(fresh_db, A) as c:
        c.execute("SET LOCAL ROLE oaf_tenancy")
        with pytest.raises(psycopg.errors.RaiseException, match="tenant.lifecycle_row_invalid"):
            c.execute("SELECT oaf.enqueue_tenant_purge_for(%s)", (earlier,))
        c.rollback()
    assert (
        seeded.execute("SELECT count(*) FROM m18_files.tenant_tombstones").fetchone() or (None,)
    )[0] == 0

    current = str(uuid.uuid4())
    with _in_m2_transaction(fresh_db, A) as c:
        c.execute(
            'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
            "VALUES (%s, %s, 'delete', 'publisher')",
            (current, B),
        )
        c.execute("SET LOCAL ROLE oaf_tenancy")
        got = c.execute("SELECT oaf.enqueue_tenant_purge_for(%s)::text", (current,)).fetchone()
        assert got is not None and got[0] == B

    rows = seeded.execute(
        "SELECT tenant_id::text FROM m18_files.tenant_tombstones ORDER BY 1"
    ).fetchall()
    assert [r[0] for r in rows] == [B], "the target is the row's tenant, not the caller's scope"


def test_enqueue_tenant_purge_for_refuses_a_lifecycle_row_that_is_not_a_deletion(
    fresh_db: str, seeded: psycopg.Connection
) -> None:
    """A43 keys a purge on a **delete** row. A ``create`` or ``restore`` row of the current
    transaction is still a verified row, and still must not tombstone the tenant it names — an id
    with a tombstone can never be used again, so enqueueing one on a creation would make the tenant
    being created unusable."""
    for op in ("create", "restore"):
        with _in_m2_transaction(fresh_db, A) as c:
            row = str(uuid.uuid4())
            c.execute(
                'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
                "VALUES (%s, %s, %s, 'publisher')",
                (row, B, op),
            )
            c.execute("SET LOCAL ROLE oaf_tenancy")
            with pytest.raises(psycopg.errors.RaiseException, match="tenant.lifecycle_row_invalid"):
                c.execute("SELECT oaf.enqueue_tenant_purge_for(%s)", (row,))
            c.rollback()
    assert (
        seeded.execute("SELECT count(*) FROM m18_files.tenant_tombstones").fetchone() or (None,)
    )[0] == 0
    # Control: the same row, as a deletion, is accepted — so the refusals above are about the op.
    with _in_m2_transaction(fresh_db, A) as c:
        row = str(uuid.uuid4())
        c.execute(
            'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
            "VALUES (%s, %s, 'delete', 'publisher')",
            (row, B),
        )
        c.execute("SET LOCAL ROLE oaf_tenancy")
        got = c.execute("SELECT oaf.enqueue_tenant_purge_for(%s)::text", (row,)).fetchone()
        assert got is not None and got[0] == B


def test_enqueue_tenant_purge_for_refuses_a_row_naming_the_callers_own_tenant(
    fresh_db: str, seeded: psycopg.Connection
) -> None:
    """Contract M02 *The deletion transaction*: "each ``…_for`` definer also refuses a target
    equal to the caller's derived tenant" (``m18_files/0002_purge_for_refuses_self``). Before it,
    a delete row naming the publisher itself tombstoned the publisher -- unreachable through A61,
    which refuses its own id first, and the property is the definer's own."""
    with _in_m2_transaction(fresh_db, A) as c:
        row = str(uuid.uuid4())
        c.execute(
            'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
            "VALUES (%s, %s, 'delete', 'publisher')",
            (row, A),
        )
        c.execute("SET LOCAL ROLE oaf_tenancy")
        with pytest.raises(psycopg.errors.RaiseException, match="tenant.lifecycle_row_invalid"):
            c.execute("SELECT oaf.enqueue_tenant_purge_for(%s)", (row,))
        c.rollback()
    assert (
        seeded.execute("SELECT count(*) FROM m18_files.tenant_tombstones").fetchone() or (None,)
    )[0] == 0


def test_enqueue_tenant_purge_for_is_idempotent_on_the_same_tenant(
    fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The publisher path has the same duty as the self-deletion one: a retried deletion keeps the
    first ``deleted_at``, because the grace is measured from the deletion and must not restart, and
    a second call must not raise a unique-key error."""
    with _in_m2_transaction(fresh_db, A) as c:
        row = str(uuid.uuid4())
        c.execute(
            'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
            "VALUES (%s, %s, 'delete', 'publisher')",
            (row, B),
        )
        c.execute("SET LOCAL ROLE oaf_tenancy")
        first = c.execute("SELECT oaf.enqueue_tenant_purge_for(%s)::text", (row,)).fetchone()
        assert first is not None and first[0] == B
    stamped = _tombstone(seeded, B)

    # Again from a later transaction, so now() has moved and a rewrite would show.
    with _in_m2_transaction(fresh_db, A) as c:
        row = str(uuid.uuid4())
        c.execute(
            'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
            "VALUES (%s, %s, 'delete', 'publisher')",
            (row, B),
        )
        c.execute("SET LOCAL ROLE oaf_tenancy")
        again = c.execute("SELECT oaf.enqueue_tenant_purge_for(%s)::text", (row,)).fetchone()
        assert again is not None and again[0] == B
    assert _tombstone(seeded, B) == stamped, "a retried deletion must not restart the grace"

    rows = seeded.execute(
        "SELECT tenant_id::text FROM m18_files.tenant_tombstones ORDER BY 1"
    ).fetchall()
    assert [r[0] for r in rows] == [B]


def test_enqueue_tenant_purge_refuses_a_call_with_no_tenant_in_scope(
    fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The tenant comes from the credential, so with no credential in scope there is no tenant and
    nothing to tombstone. Without this the function would insert a NULL and fail on the column
    instead, or worse, be given a tenant by some later caller's argument."""
    conn = psycopg.connect(url_for(*_admin_identity(), fresh_db))
    try:
        conn.execute("SET LOCAL ROLE oaf_tenancy")
        with pytest.raises(psycopg.errors.RaiseException, match="tenant.not_found"):
            conn.execute("SELECT oaf.enqueue_tenant_purge()")
        conn.rollback()
    finally:
        conn.close()
    assert (
        seeded.execute("SELECT count(*) FROM m18_files.tenant_tombstones").fetchone() or (None,)
    )[0] == 0
    # Control: with a credential in scope the same call succeeds, so the refusal is about the scope.
    with _in_m2_transaction(fresh_db, A) as c:
        c.execute("SET LOCAL ROLE oaf_tenancy")
        got = c.execute("SELECT oaf.enqueue_tenant_purge()::text").fetchone()
        assert got is not None and got[0] == A


# A half-written record is wrong in every state, which is what the completeness checks say. The
# state implications beside them are one directional and cannot catch these, so without this the
# corrected constraints would be weaker than the over-tight ones they replaced.
HALF_WRITTEN: tuple[tuple[str, str, str], ...] = (
    ("tenants", "who suspended, without when", "suspended_by='operator'"),
    ("tenants", "when suspended, without who", "suspended_at=now()"),
    ("tenants", "a purge date with no deletion", "purge_after=now()+interval '30 days'"),
    ("tenants", "a deletion with no purge date", "deleted_at=now()"),
    ("support_grants", "approved without an approver", "approved_at=now()"),
    ("support_grants", "an approver with no approval time", "approved_by='usr_2'"),
    ("support_grants", "an expiry with no approval", "expires_at=now()+interval '1 day'"),
    ("support_grants", "revoked without a revoker", "revoked_at=now()"),
    ("support_grants", "a revoker with no revocation time", "revoked_by='usr_2'"),
    ("exports", "a queued export that has finished", "finished_at=now()"),
    ("exports", "a queued export with a file", "file_id='fil_1'"),
    ("exports", "a queued export with an error", "error='boom'"),
)


@pytest.mark.parametrize(
    ("table", "what", "assignment"), HALF_WRITTEN, ids=[f"{t}: {w}" for t, w, _ in HALF_WRITTEN]
)
def test_a_half_written_record_is_refused(
    seeded: psycopg.Connection, table: str, what: str, assignment: str
) -> None:
    """Each of these leaves a row that says one half of something and not the other."""
    key = "id = %s" if table == "tenants" else "tenant_id = %s"
    with pytest.raises(psycopg.errors.CheckViolation):
        seeded.execute(
            f"UPDATE m02_tenancy.{table} SET {assignment} WHERE {key}",  # noqa: S608
            (A,),
        )
    seeded.rollback()


WHOLE: tuple[tuple[str, str], ...] = (
    ("tenants", "state='suspended', suspended_at=now(), suspended_by='operator'"),
    ("tenants", "state='deleted', deleted_at=now(), purge_after=now()+interval '30 days'"),
    (
        "support_grants",
        "state='approved', approved_at=now(), approved_by='usr_2', "
        "expires_at=now()+interval '1 day'",
    ),
    ("support_grants", "state='revoked', revoked_at=now(), revoked_by='usr_2'"),
    ("exports", "state='failed', finished_at=now(), error='boom'"),
    ("exports", "state='done', finished_at=now(), file_id='fil_1'"),
)


@pytest.mark.parametrize(
    ("table", "assignment"), WHOLE, ids=[f"{t}: {a.split(chr(44))[0]}" for t, a in WHOLE]
)
def test_the_complete_form_of_each_half_written_record_is_accepted(
    seeded: psycopg.Connection, table: str, assignment: str
) -> None:
    """The control for the test above: each of those records, written whole, is admitted — so the
    refusals there are about the half and not about the columns.

    One update to a freshly seeded row and then a rollback, per case. Applied in sequence to one
    row instead, this walked an export from ``failed`` to ``done``, which is not a transition an
    export's monotone lifecycle has — and the refusal that produced was about the test, not about
    the constraint.
    """
    key = "id = %s" if table == "tenants" else "tenant_id = %s"
    try:
        seeded.execute(
            f"UPDATE m02_tenancy.{table} SET {assignment} WHERE {key}",  # noqa: S608
            (A,),
        )
    except psycopg.errors.CheckViolation as exc:
        raise AssertionError(f"a whole record was refused: {assignment} -- {exc}") from None
    finally:
        seeded.rollback()


def test_the_publisher_columns_a26_deletes_by_are_indexed(seeded: psycopg.Connection) -> None:
    """oaf-api#219. A26 deletes the support grants and delegations in other tenants that name the
    purged publisher (``0014``), and both tables are keyed ``(tenant_id, id)``, so neither of those
    statements had an index to use. Asserted on the index's **columns**, not its name: a rename is
    not the defect, an index on the wrong column is.
    """
    indexed = seeded.execute(
        "SELECT c.relname FROM pg_index i "
        "JOIN pg_class t ON t.oid = i.indrelid "
        "JOIN pg_class c ON c.oid = i.indexrelid "
        "JOIN pg_namespace n ON n.oid = t.relnamespace "
        "JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = i.indkey[0] "
        "WHERE n.nspname = 'm02_tenancy' AND i.indnatts = 1 "
        "  AND a.attname = 'publisher_tenant_id' AND t.relname = ANY(%s::text[])",
        (["support_grants", "delegations"],),
    ).fetchall()
    assert len(indexed) == 2, indexed
