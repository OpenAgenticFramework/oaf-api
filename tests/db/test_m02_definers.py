# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's cross-tenant definers: the R21 steps, measured in both directions.

Each definer is asserted **twice**: the documented call works, and the call a tenant wall exists to
refuse is refused. A one-sided test cannot tell a definer that refuses the right thing from one
that refuses everything -- and a definer that refuses everything passes every ``pytest.raises``
test anybody writes for it.

The two steps that matter most get their own pair, because they are where a definer stops being a
tenant wall:

* **step 0, the kind check.** A ``delegation``, ``run``, ``job``, ``broker``, ``approval_link`` or
  ``file_link`` credential is refused -- and the ``session`` or ``api_key`` of the same tenant,
  through the same call, is admitted. Without that second half the refusal could be of the tenant
  rather than of the kind.
* **step 2, the target.** A publisher may act on its own buyer, and the identical call naming a
  workspace that is **not** its buyer changes nothing. Without the first half the refusal could be
  a definer that writes to no row at all.

Nothing here reaches a definer through a stub or a copy of its body. Every call is the function the
migration created, under a real credential of the kind under test.
"""

import importlib
import re
import threading
import uuid
from collections.abc import Callable, Iterator

import psycopg
import pytest
from psycopg.rows import namedtuple_row
from sqlalchemy.engine import make_url

from tests.dbsupport import ADMIN_URL, url_for

from .conftest import Install

# Tenants: a publisher, its buyer, an unrelated workspace, and the operator's own workspace.
PUBLISHER = str(uuid.UUID(int=0x3A))
BUYER = str(uuid.UUID(int=0x3B))
OUTSIDER = str(uuid.UUID(int=0x3C))
OPERATOR_WS = str(uuid.UUID(int=0x3D))
OWNER_USER = str(uuid.UUID(int=0x4A))
OPERATOR_USER = str(uuid.UUID(int=0x4B))

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
# One credential per (tenant, kind) the tests present, hashed by hand so a test can name one.
CREDS: dict[tuple[str, str], str] = {
    (PUBLISHER, "session"): "a" * 64,
    (PUBLISHER, "api_key"): "b" * 64,
    (PUBLISHER, "delegation"): "c" * 64,
    (PUBLISHER, "run"): "d" * 64,
    (PUBLISHER, "job"): "e" * 64,
    (PUBLISHER, "approval_link"): "f" * 64,
    (PUBLISHER, "file_link"): "0" * 64,
    (BUYER, "session"): "1" * 64,
    (OUTSIDER, "session"): "2" * 64,
    (OPERATOR_WS, "session"): "3" * 64,
    (OPERATOR_WS, "api_key"): "4" * 64,
}
# C61's refused kinds that oaf.credentials can actually hold. `broker` is in C61's list and is not
# a credential kind in M1's CHECK constraint -- broker tokens are oaf.broker_tokens rows, a
# separate table -- so no row can carry it and the suite says so rather than pretending to plant
# one. The allowlist in each body refuses it either way: the kind is not in the admitted set.
REFUSED_KINDS = ("delegation", "run", "job", "approval_link", "file_link")
C61_KINDS = (*REFUSED_KINDS, "broker")


def _admin_identity() -> tuple[str, str]:
    url = make_url(ADMIN_URL)
    return url.username or "postgres", url.password or ""


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """Four tenants, their authority rows, two users and a credential of every kind under test.

    Planted as the cluster administrator, which bypasses row-level security, so every row exists
    before any definer is asked about it. The publisher is a publisher and the buyer is its child
    in both ``m02_tenancy.tenants`` and ``oaf.tenant_links``, which is the state a migrated
    installation reaches through the definers themselves.
    """
    superuser.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, 'owner@example.test', 'O'), "
        "(%s, 'op@example.test', 'P')",
        (OWNER_USER, OPERATOR_USER),
    )
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (OPERATOR_USER,))
    rows = (
        (PUBLISHER, None, True),
        (BUYER, PUBLISHER, False),
        (OUTSIDER, None, False),
        (OPERATOR_WS, None, False),
    )
    for tenant, parent, publisher in rows:
        superuser.execute(
            "INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id, is_publisher) "
            "VALUES (%s, 'w', %s, %s, %s)",
            (tenant, "buyer" if parent else "standard", parent, publisher),
        )
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, parent_id, state, is_publisher) "
            "VALUES (%s, %s, 'active', %s)",
            (tenant, parent, publisher),
        )
    for (tenant, kind), cred in CREDS.items():
        # The operator's session has to carry its subject and an auth_method that is not 'restore',
        # which is what oaf.current_credential_is_operator() reads.
        subject = OPERATOR_USER if tenant == OPERATOR_WS else OWNER_USER
        superuser.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
            "expires_at) VALUES (%s, %s, %s, %s, 'password', now() + interval '1 hour')",
            (cred, tenant, kind, subject),
        )
    superuser.commit()
    return superuser


def _rescope(conn: psycopg.Connection, tenant: str, kind: str) -> None:
    """Present the credential again after a rollback or a commit.

    ``set_config(..., true)`` is transaction-local, so ending the transaction drops the scope with
    it and the next call sees no credential at all. That reads as *the kind is not admitted*, which
    is the right refusal for the wrong reason -- and it would make a test that expects a refusal
    pass without ever reaching the check it names.
    """
    conn.execute(SCOPE, (CREDS[(tenant, kind)], tenant))


def _caller(db: str, tenant: str, kind: str, role: str = "oaf_app") -> psycopg.Connection:
    """A connection as ``role`` with one credential of ``tenant`` presented for the transaction.

    ``set_config(..., true)`` is transaction-local, so this must not autocommit or the scope would
    be gone by the next statement. The role is the real application login, not the administrator:
    a definer's EXECUTE grant is half of what is under test.
    """
    conn = psycopg.connect(_URLS[role](db))
    conn.execute(SCOPE, (CREDS[(tenant, kind)], tenant))
    return conn


_URLS: dict[str, object] = {}


@pytest.fixture(autouse=True)
def _logins(install: Install) -> Iterator[None]:
    _URLS["oaf_app"] = lambda db: install.url("oaf_app", db)
    _URLS["oaf_auth"] = lambda db: install.url("oaf_auth", db)
    _URLS["oaf_worker"] = lambda db: install.url("oaf_worker", db)
    _URLS["admin"] = lambda db: url_for(*_admin_identity(), db)
    yield
    _URLS.clear()


def _unscoped(db: str, role: str = "oaf_auth") -> psycopg.Connection:
    """``role`` with **no** credential presented: sign-up's own position."""
    return psycopg.connect(_URLS[role](db))


def _message(exc: psycopg.Error) -> str:
    return (exc.diag.message_primary or "") if exc.diag else ""


# --------------------------------------------------------------- step 0: the kind check (C61)


@pytest.mark.parametrize("kind", REFUSED_KINDS)
def test_tenancy_definers_refuse_delegation_run_and_job_at_the_database(
    seeded: psycopg.Connection, fresh_db: str, kind: str
) -> None:
    """R35 / C61, the refusing half. Every mutating and reading definer of this migration is
    driven with each refused kind, so a definer added later without a kind check fails here. The
    deletion and restore definers (oaf-api#124) are driven too: delete and restore of the caller's
    own tenant admit an owner's ``session`` only, and the ``api_key`` half of that is asserted in
    ``test_delete_and_restore_of_ones_own_tenant_admit_an_owners_session_only``."""
    calls = (
        ("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,)),
        ("SELECT * FROM m02_tenancy.delete_current_tenant('w')", ()),
        ("SELECT * FROM m02_tenancy.restore_current_tenant()", ()),
        ("SELECT * FROM m02_tenancy.create_buyer_tenant('b', 'en')", ()),
        ("SELECT * FROM m02_tenancy.list_buyer_tenants(NULL, 10, NULL)", ()),
        ("SELECT * FROM m02_tenancy.get_buyer_tenant(%s)", (BUYER,)),
        ("SELECT * FROM m02_tenancy.set_buyer_suspended(%s, true, NULL)", (BUYER,)),
        ("SELECT * FROM m02_tenancy.set_workspace_suspended_as_operator(%s, true, NULL)", (BUYER,)),
        ("SELECT * FROM m02_tenancy.set_workspace_publisher_status(%s, true)", (BUYER,)),
        ("SELECT * FROM m02_tenancy.list_workspaces_for_operator(NULL, 10, NULL)", ()),
        # The support-grant definers (oaf-api#126).
        (
            "SELECT * FROM m02_tenancy.request_support_grant(%s, ARRAY['definitions.read'], "
            "interval '1 hour', 'r')",
            (BUYER,),
        ),
        ("SELECT * FROM m02_tenancy.list_requested_support_grants(10, NULL)", ()),
        ("SELECT * FROM m02_tenancy.set_support_grant_state(gen_random_uuid(), 'revoked')", ()),
        (
            "SELECT m02_tenancy.record_delegation(gen_random_uuid(), NULL, gen_random_uuid(), "
            "ARRAY['definitions.read'], repeat('f', 64))",
            (),
        ),
        # oaf-api#138's two reads.
        ("SELECT * FROM m02_tenancy.delegation_buyer(NULL, gen_random_uuid())", ()),
        ("SELECT m02_tenancy.parent_workspace_name()", ()),
    )
    for sql, args in calls:
        with _caller(fresh_db, PUBLISHER, kind) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute(sql, args)
            assert "not admitted" in _message(caught.value) or "required" in _message(caught.value)
            conn.rollback()


def _holdable_kinds(conn: psycopg.Connection) -> set[str]:
    """The credential kinds ``oaf.credentials`` will actually store, read from its own CHECK.

    Not a list in this file: an enumeration written here would stay the seven it knew while M1
    gained an eighth, and the completeness assertion below would stay green. The definition's
    shape is asserted before anything is pulled out of it, so a constraint rewritten into a form
    this cannot read fails loudly instead of returning whatever happened to match.
    """
    # Six of this table's CHECKs mention `kind`; the one that enumerates the kinds is the one
    # shaped `kind = ANY (ARRAY[...])`, so the shape selects it rather than a LIKE on the word.
    shape = re.compile(r"CHECK \(\(kind = ANY \(ARRAY\[(.+)\]\)\)\)", re.DOTALL)
    matches = [
        m
        for (text,) in conn.execute(
            "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c "
            "JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace "
            "WHERE n.nspname = 'oaf' AND t.relname = 'credentials' AND c.contype = 'c'"
        ).fetchall()
        for m in [shape.fullmatch(text)]
        if m is not None
    ]
    assert len(matches) == 1, f"expected one kind enumeration, read {len(matches)}"
    items = [item.strip() for item in matches[0].group(1).split(",")]
    text = matches[0].group(0)
    kinds = set()
    for item in items:
        value = re.fullmatch(r"'([a-z_]+)'::text", item)
        assert value is not None, f"cannot read {item!r} in {text!r}"
        kinds.add(value.group(1))
    assert kinds, text
    return kinds


def test_the_kinds_c61_names_are_the_kinds_the_suite_drives(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """``REFUSED_KINDS`` must be every kind a credential row can hold except the two the
    publisher definers admit. Read from the database's own constraint, so a kind added to M1
    later and left out of this file fails here rather than going untested."""
    holdable = _holdable_kinds(seeded)
    assert set(REFUSED_KINDS) == holdable - {"session", "api_key"}
    # C61 also names `broker`, which no credential row can carry: broker tokens are their own
    # table. The allowlist in each body refuses it regardless, since it is not an admitted kind.
    assert set(C61_KINDS) - holdable == {"broker"}
    with pytest.raises(psycopg.errors.CheckViolation):
        seeded.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind) VALUES (%s, %s, 'broker')",
            ("9" * 64, PUBLISHER),
        )
    seeded.execute("ROLLBACK")


@pytest.mark.parametrize("kind", ["session", "api_key"])
def test_the_admitted_kinds_reach_the_same_definers(
    seeded: psycopg.Connection, fresh_db: str, kind: str
) -> None:
    """The other half of the kind check: the calls above are refused for their **kind**, not
    because this publisher, this buyer or this definer refuses everything."""
    with _caller(fresh_db, PUBLISHER, kind) as conn:
        assert conn.execute(
            "SELECT id FROM m02_tenancy.get_buyer_tenant(%s)", (BUYER,)
        ).fetchone() == (uuid.UUID(BUYER),)
        assert [
            r[0]
            for r in conn.execute("SELECT id FROM m02_tenancy.list_buyer_tenants(NULL, 10, NULL)")
        ] == [uuid.UUID(BUYER)]
        conn.rollback()


# ----------------------------------------------------------- step 2: the target, not an argument


def test_lifecycle_definers_refuse_callers_own_tenant_as_target(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """R21 step 2's last clause. A publisher handed its own id, and an operator handed its own
    workspace, must be refused: otherwise a buyer operation is a way to act on yourself with a
    definer's privileges, which is how a publisher would reach its own keys."""
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.set_buyer_suspended(%s, true, NULL)", (PUBLISHER,)
            )
        assert "the target is the caller" in _message(caught.value)
        conn.rollback()
    for sql in (
        "SELECT * FROM m02_tenancy.set_workspace_suspended_as_operator(%s, true, NULL)",
        "SELECT * FROM m02_tenancy.set_workspace_publisher_status(%s, true)",
    ):
        with _caller(fresh_db, OPERATOR_WS, "session") as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute(sql, (OPERATOR_WS,))
            assert "the target is the caller" in _message(caught.value)
            conn.rollback()


def test_a_workspace_that_is_not_the_callers_buyer_is_not_acted_on(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """The target comes from the verified row, so an id that disagrees with it changes nothing.
    Both directions: the publisher's own buyer **is** suspended by the identical call."""
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.set_buyer_suspended(%s, true, NULL)", (OUTSIDER,)
            )
        assert _message(caught.value) == "tenant.not_parent"
        conn.rollback()
    assert _state(seeded, OUTSIDER) == ("active", None)
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.set_buyer_suspended(%s, true, NULL)", (BUYER,))
        conn.commit()
    assert _state(seeded, BUYER) == ("suspended", "publisher")
    assert _link_state(seeded, BUYER) == ("suspended", "publisher")


def test_get_buyer_tenant_answers_not_found_for_every_id_that_is_not_its_child(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Ruled 2026-11-01. The same answer for a workspace that exists and is somebody else's, for
    one that does not exist, and for the caller itself -- distinguishing them would tell a
    publisher that a tenant it cannot see is there."""
    for target in (OUTSIDER, PUBLISHER, str(uuid.uuid4())):
        with _caller(fresh_db, PUBLISHER, "session") as conn:
            with pytest.raises(psycopg.errors.RaiseException) as caught:
                conn.execute("SELECT * FROM m02_tenancy.get_buyer_tenant(%s)", (target,))
            assert _message(caught.value) == "tenant.not_found"
            conn.rollback()


# --------------------------------------------------------------------------- step 1: verifying


def test_create_buyer_tenant_refuses_a_caller_that_is_not_a_publisher(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """And a buyer may not have children, which closes the tree at one level. A row CHECK cannot
    say either of these: both are facts about another row."""
    with _caller(fresh_db, OUTSIDER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.create_buyer_tenant('b', 'en')")
        assert _message(caught.value) == "tenant.not_publisher"
        conn.rollback()
    with _caller(fresh_db, BUYER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.create_buyer_tenant('b', 'en')")
        assert _message(caught.value) == "tenant.buyer_cannot_have_children"
        conn.rollback()
    assert _children(seeded, BUYER) == 0


def test_create_buyer_tenant_writes_the_child_its_link_and_its_lifecycle_row(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """The documented path, and the parent is the **caller's** tenant rather than an argument:
    there is no argument that could name a parent."""
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        child, op = conn.execute(
            "SELECT tenant_id, lifecycle_id FROM m02_tenancy.create_buyer_tenant('b', 'es')"
        ).fetchone()
        conn.commit()
    row = seeded.execute(
        "SELECT kind, parent_id, default_language, state FROM m02_tenancy.tenants WHERE id = %s",
        (child,),
    ).fetchone()
    assert row == ("buyer", uuid.UUID(PUBLISHER), "es", "active")
    assert _link_state(seeded, str(child)) == ("active", None)
    assert seeded.execute(
        "SELECT parent_id FROM oaf.tenant_links WHERE tenant_id = %s", (child,)
    ).fetchone() == (uuid.UUID(PUBLISHER),)
    assert seeded.execute(
        'SELECT target_tenant_id, op, "by", owner_user_id FROM oaf.lifecycle_ops WHERE id = %s',
        (op,),
    ).fetchone() == (child, "create", "publisher", None)
    assert seeded.execute(
        "SELECT tenant_id, type FROM m02_tenancy.outbox WHERE tenant_id = %s", (child,)
    ).fetchone() == (child, "tenancy.tenant.created")


def test_a_rolled_back_create_buyer_tenant_leaves_nothing_behind(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Rule 10: the tenant, its authority copy, its lifecycle row and its event are one
    transaction. A definer that committed any of them on its own would leave a tenant nobody can
    reach, or an event for a tenant that does not exist."""
    before = _counts(seeded)
    conn = _caller(fresh_db, PUBLISHER, "session")
    try:
        child, op = conn.execute(
            "SELECT tenant_id, lifecycle_id FROM m02_tenancy.create_buyer_tenant('b', 'en')"
        ).fetchone()
        conn.rollback()
    finally:
        conn.close()
    assert _counts(seeded) == before
    for table, column in (
        ("m02_tenancy.tenants", "id"),
        ("oaf.tenant_links", "tenant_id"),
        ("m02_tenancy.outbox", "tenant_id"),
    ):
        assert (
            seeded.execute(
                f"SELECT count(*) FROM {table} WHERE {column} = %s",  # noqa: S608
                (child,),
            ).fetchone()[0]
            == 0
        ), table
    assert (
        seeded.execute("SELECT count(*) FROM oaf.lifecycle_ops WHERE id = %s", (op,)).fetchone()[0]
        == 0
    )


# ----------------------------------------------------------------------------- sign-up (A56)


def test_create_personal_tenant_admits_no_credential_at_all(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Step 0 for sign-up is not an allowlist of kinds, it is *none*: a caller holding any live
    credential is refused, because at sign-up no credential for this tenant can exist yet. Both
    directions -- the unscoped call on the next test is the one that works."""
    for kind in ("session", "api_key", *REFUSED_KINDS):
        conn = psycopg.connect(_URLS["oaf_app"](fresh_db))
        try:
            conn.execute(SCOPE, (CREDS[(PUBLISHER, kind)], PUBLISHER))
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute(
                    "SELECT * FROM m02_tenancy.create_personal_tenant('w', 'en', %s, NULL)",
                    (OWNER_USER,),
                )
            assert "a credential is presented" in _message(caught.value)
            conn.rollback()
        finally:
            conn.close()


def test_create_owner_membership_takes_tenant_and_user_from_lifecycle_row(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """R36 / C62 through A56: sign-up creates the tenant, its link, its `create` row **and** the
    owner membership, and the membership's tenant and user are the ones on that row -- neither is
    an argument to ``oaf.create_owner_membership``, which takes only the row's id."""
    conn = _unscoped(fresh_db)
    try:
        tenant, op = conn.execute(
            "SELECT tenant_id, lifecycle_id FROM "
            "m02_tenancy.create_personal_tenant('w', 'en', %s, NULL)",
            (OWNER_USER,),
        ).fetchone()
        conn.commit()
    finally:
        conn.close()
    assert seeded.execute(
        'SELECT target_tenant_id, op, "by", owner_user_id, key_state '
        "FROM oaf.lifecycle_ops WHERE id = %s",
        (op,),
    ).fetchone() == (tenant, "create", "signup", uuid.UUID(OWNER_USER), "pending_key")
    assert seeded.execute(
        "SELECT user_id, tenant_id, role FROM oaf.memberships WHERE tenant_id = %s", (tenant,)
    ).fetchall() == [(uuid.UUID(OWNER_USER), tenant, "owner")]
    assert seeded.execute(
        "SELECT kind, parent_id, state FROM m02_tenancy.tenants WHERE id = %s", (tenant,)
    ).fetchone() == ("standard", None, "active")
    assert _link_state(seeded, str(tenant)) == ("active", None)


def test_lifecycle_row_from_another_transaction_refused(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """``oaf.create_owner_membership`` admits only a `create` row of the **current** transaction,
    read from the row's own ``txid``. A committed row from an earlier transaction is refused, so a
    lifecycle row cannot be collected and replayed later to mint a second owner."""
    conn = _unscoped(fresh_db)
    try:
        tenant, op = conn.execute(
            "SELECT tenant_id, lifecycle_id FROM "
            "m02_tenancy.create_personal_tenant('w', 'en', %s, NULL)",
            (OWNER_USER,),
        ).fetchone()
        conn.commit()
    finally:
        conn.close()
    # The row is now committed, so its txid is not this transaction's. Called as the owner of the
    # membership definer's one grantee, oaf_tenancy, which is how A56 reaches it.
    admin = psycopg.connect(_URLS["admin"](fresh_db))
    try:
        admin.execute("SET LOCAL ROLE oaf_tenancy")
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            admin.execute("SELECT oaf.create_owner_membership(%s)", (op,))
        assert "not a create row of this transaction" in _message(caught.value)
        admin.rollback()
    finally:
        admin.close()
    # And nothing was added: the one owner membership is still the one A56 wrote.
    assert (
        seeded.execute(
            "SELECT count(*) FROM oaf.memberships WHERE tenant_id = %s", (tenant,)
        ).fetchone()[0]
        == 1
    )


def test_create_tenant_refuses_tombstoned_id(seeded: psycopg.Connection, fresh_db: str) -> None:
    """A56 generates the tenant id itself, so no test can hand it a tombstoned one -- which is the
    point of generating it. The branch is reached by making the predicate it consults answer true
    for every id, and it is the definer's own ``IF`` that is under test: delete that ``IF`` and
    this test goes green again, because the replacement predicate has no other effect.
    """
    seeded.execute(
        "CREATE OR REPLACE FUNCTION oaf.tenant_id_tombstoned(p_tenant uuid) RETURNS boolean "
        "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog "
        "AS $$ BEGIN RETURN true; END $$"
    )
    try:
        conn = _unscoped(fresh_db)
        try:
            with pytest.raises(psycopg.errors.RaiseException) as caught:
                conn.execute(
                    "SELECT * FROM m02_tenancy.create_personal_tenant('w', 'en', %s, NULL)",
                    (OWNER_USER,),
                )
            assert _message(caught.value) == "tenant.id_tombstoned"
            conn.rollback()
        finally:
            conn.close()
        # And the refusal is of the creation, not of one table: no half-made tenant is left.
        assert seeded.execute("SELECT count(*) FROM oaf.lifecycle_ops").fetchone()[0] == 0
    finally:
        seeded.execute("DROP FUNCTION oaf.tenant_id_tombstoned(uuid) CASCADE")


def test_the_first_admin_path_needs_a_valid_setup_token(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A56's first-admin branch, now that A33 exists (oaf-api#18).

    This test used to record **which refusal was which**: a caller presenting no token was refused
    by A56's own check and a caller presenting one was refused by Postgres for want of the
    function, and the docstring said the day A33 landed the second of these would change. It has.
    So both refusals are now A56's own, and the branch that could not be reached before -- a valid
    link admits the caller as ``setup`` -- is asserted here, which is the seam between this module
    and M17.
    """
    link = "1f" * 32  # a setup link as M17 stores it: the sha256 of what the command printed
    conn = psycopg.connect(_URLS["oaf_app"](fresh_db))
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.create_personal_tenant('w', 'en', %s, NULL)",
                (OWNER_USER,),
            )
        assert "no setup token" in _message(caught.value)
        conn.rollback()
        # A token that is not a live link reaches A33 and is answered, not raised over.
        for presented in ("tok", link):
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as refused:
                conn.execute(
                    "SELECT * FROM m02_tenancy.create_personal_tenant('w', 'en', %s, %s)",
                    (OWNER_USER, presented),
                )
            assert "the setup token is not valid" in _message(refused.value), presented
            conn.rollback()
        assert seeded.execute("SELECT count(*) FROM oaf.lifecycle_ops").fetchone()[0] == 0
        # And the branch itself: a live link admits the caller, and the lifecycle row records
        # which authority was verified rather than who the caller was.
        seeded.execute(
            "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
            "token_expires_at = now() + interval '24 hours', token_purpose = 'first_run' "
            "WHERE id = 1",
            (link,),
        )
        seeded.commit()
        created = conn.execute(
            "SELECT * FROM m02_tenancy.create_personal_tenant('w', 'en', %s, %s)",
            (OWNER_USER, link),
        ).fetchone()
        conn.commit()
        assert created is not None
        # The first workspace's key is deferred as a sign-up's is (coordinator ruling on
        # oaf-api#277): the row is pending_key, and A56 enqueued the job that keys it, on this row.
        assert seeded.execute(
            'SELECT "by", CAST(owner_user_id AS text), key_state FROM oaf.lifecycle_ops'
        ).fetchall() == [("setup", OWNER_USER, "pending_key")]
        assert seeded.execute(
            "SELECT j.kind, j.state FROM oaf.jobs j "
            "JOIN oaf.lifecycle_ops o ON o.id = j.lifecycle_id"
        ).fetchall() == [("create_tenant_key", "queued")]
        # A33 only reads: the link is still live, and A32 is what uses one up (contract M17 2c).
        assert seeded.execute(
            "SELECT setup_token_hash FROM m17_setup.setup_state WHERE id = 1"
        ).fetchall() == [(link,)]
    finally:
        conn.close()


# ------------------------------------------------------------------- the operator (A64-A66)


def test_operator_cannot_read_workspace_data_through_lifecycle_definers(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """The operator's three definers answer ``id``, ``name``, ``kind``, ``state`` and
    ``created_at`` and nothing else -- not ``is_publisher``, not ``purge_after``, and no column of
    any other table. Asserted against the functions' own declared result shape, so a column added
    to one of them fails here whatever any call happens to select."""
    for name in (
        "set_workspace_suspended_as_operator",
        "set_workspace_publisher_status",
        "list_workspaces_for_operator",
    ):
        columns = [
            r[0]
            for r in seeded.execute(
                "SELECT unnest(p.proargnames[array_length(p.proargtypes, 1) + 1:]) "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'm02_tenancy' AND p.proname = %s",
                (name,),
            )
        ]
        assert columns == ["id", "name", "kind", "state", "created_at"], name
    # And the rows an operator really gets back carry only those five values.
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        rows = conn.execute(
            "SELECT * FROM m02_tenancy.list_workspaces_for_operator(NULL, 100, NULL)"
        ).fetchall()
        assert (
            conn.execute(
                "SELECT * FROM m02_tenancy.list_workspaces_for_operator(NULL, 100, NULL)"
            ).description
            is not None
        )
        assert len(rows) == 4 and all(len(r) == 5 for r in rows)
        conn.rollback()


def test_only_an_operator_session_reaches_the_operator_definers(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Both directions. A session of a workspace whose user is not an operator is refused, an
    operator's ``api_key`` is refused because the kind is not admitted, and the operator's own
    session is admitted through the same call."""
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM m02_tenancy.list_workspaces_for_operator(NULL, 10, NULL)")
        conn.rollback()
    with _caller(fresh_db, OPERATOR_WS, "api_key") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM m02_tenancy.list_workspaces_for_operator(NULL, 10, NULL)")
        conn.rollback()
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        assert (
            len(
                conn.execute(
                    "SELECT * FROM m02_tenancy.list_workspaces_for_operator(NULL, 10, NULL)"
                ).fetchall()
            )
            == 4
        )
        conn.rollback()


def test_an_operator_suspension_cannot_be_undone_by_the_publisher(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A60 reads ``suspended_by`` and A64 writes it, so the two halves cannot drift. The operator
    suspends the buyer; the publisher's reactivation is refused ``tenant.suspended_by_operator``;
    the operator's own reactivation works."""
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        conn.execute(
            "SELECT * FROM m02_tenancy.set_workspace_suspended_as_operator(%s, true, 'why')",
            (BUYER,),
        )
        conn.commit()
    assert _state(seeded, BUYER) == ("suspended", "operator")
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.set_buyer_suspended(%s, false, NULL)", (BUYER,))
        assert _message(caught.value) == "tenant.suspended_by_operator"
        conn.rollback()
    assert _state(seeded, BUYER) == ("suspended", "operator")
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        conn.execute(
            "SELECT * FROM m02_tenancy.set_workspace_suspended_as_operator(%s, false, NULL)",
            (BUYER,),
        )
        conn.commit()
    assert _state(seeded, BUYER) == ("active", None)


def test_publisher_status_is_written_to_both_copies_and_lets_a_buyer_be_created(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A65 is what A57 verifies against, so this is the pair: a workspace that is not a publisher
    cannot create a buyer, the operator makes it one, and then it can."""
    with _caller(fresh_db, OUTSIDER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("SELECT * FROM m02_tenancy.create_buyer_tenant('b', 'en')")
        conn.rollback()
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        conn.execute(
            "SELECT * FROM m02_tenancy.set_workspace_publisher_status(%s, true)", (OUTSIDER,)
        )
        conn.commit()
    assert seeded.execute(
        "SELECT t.is_publisher, l.is_publisher FROM m02_tenancy.tenants t "
        "JOIN oaf.tenant_links l ON l.tenant_id = t.id WHERE t.id = %s",
        (OUTSIDER,),
    ).fetchone() == (True, True)
    with _caller(fresh_db, OUTSIDER, "session") as conn:
        assert (
            conn.execute(
                "SELECT tenant_id FROM m02_tenancy.create_buyer_tenant('b', 'en')"
            ).fetchone()
            is not None
        )
        conn.commit()
    assert _children(seeded, OUTSIDER) == 1


# ------------------------------------------------------------ the outbox reader (A78, A76, A77)


# M02 section 2: A78 answers these four, by short name, and refuses every other type.
_LIFECYCLE_TYPES = {
    "tenancy.tenant.suspended": "suspended",
    "tenancy.tenant.reactivated": "reactivated",
    "tenancy.tenant.deleted": "deleted",
    "tenancy.tenant.restored": "restored",
}
# Every other type this module writes (M02 section 4), each of which A78 must refuse.
_OTHER_TYPES = (
    "tenancy.tenant.created",
    "tenancy.tenant.purged",
    "tenancy.tenant.publisher_status_changed",
    "tenancy.support_grant.requested",
    "tenancy.support_grant.approved",
    "tenancy.support_grant.rejected",
    "tenancy.support_grant.revoked",
    "tenancy.support_grant.expired",
    "tenancy.installation_access.granted",
    "tenancy.installation_access.ended",
    "tenancy.buyer.restored",
)


def _plant_event(seeded: psycopg.Connection, tenant: str, event_type: str) -> uuid.UUID:
    """One outbox row of ``event_type``, written as the cluster administrator: the type is what
    is under test, so every type is planted the same way rather than through its own definer."""
    event = uuid.uuid4()
    seeded.execute(
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (%s, %s, %s, 'maintenance', 'test', '{}'::jsonb)",
        (event, tenant, event_type),
    )
    seeded.commit()
    return event


def _lifecycle_event(fresh_db: str, event: object) -> list[tuple[object, ...]]:
    """A78 as the maintenance role, the caller M02 section 2 grants it to."""
    maint = psycopg.connect(_URLS["admin"](fresh_db))
    try:
        maint.execute("SET LOCAL ROLE oaf_maint")
        return maint.execute(
            "SELECT * FROM m02_tenancy.tenant_lifecycle_event(%s)", (event,)
        ).fetchall()
    finally:
        maint.close()


def test_tenant_lifecycle_event_returns_tenant_and_type_only(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A78 answers two values. Its owner holds SELECT on this module's outbox and nothing else, so
    a maintenance caller learns which tenant an event is about and what happened, and no payload
    leaves the module. Both directions: the two columns are there, and there is no third."""
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.set_buyer_suspended(%s, true, NULL)", (BUYER,))
        conn.commit()
    event = seeded.execute(
        "SELECT id FROM m02_tenancy.outbox WHERE tenant_id = %s "
        "AND type = 'tenancy.tenant.suspended'",
        (BUYER,),
    ).fetchone()[0]
    assert [
        r[0]
        for r in seeded.execute(
            "SELECT unnest(p.proargnames[array_length(p.proargtypes, 1) + 1:]) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'm02_tenancy' AND p.proname = 'tenant_lifecycle_event'"
        )
    ] == ["tenant_id", "event_type"]
    assert _lifecycle_event(fresh_db, event) == [(uuid.UUID(BUYER), "suspended")]
    # Measured while writing this: oaf_maint is a standing member of the owner role, which owns
    # this table, so a missing grant does not confine it and asserting one would have been
    # asserting nothing. The role the outbox is genuinely closed to is the API's: it may write an
    # event in the transaction of its change and may not read one back. That is the boundary A78
    # exists for, and the on_tenant_lifecycle owners that join in phase 5 will be in oaf_app's
    # position rather than in oaf_maint's.
    app = psycopg.connect(_URLS["oaf_app"](fresh_db))
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute("SELECT payload FROM m02_tenancy.outbox")
        app.rollback()
    finally:
        app.close()


@pytest.mark.parametrize(("full", "short"), sorted(_LIFECYCLE_TYPES.items()))
def test_tenant_lifecycle_event_answers_each_lifecycle_type_by_short_name(
    seeded: psycopg.Connection, fresh_db: str, full: str, short: str
) -> None:
    event = _plant_event(seeded, BUYER, full)
    assert _lifecycle_event(fresh_db, event) == [(uuid.UUID(BUYER), short)]


@pytest.mark.parametrize("event_type", _OTHER_TYPES)
def test_tenant_lifecycle_event_refuses_every_other_type(
    seeded: psycopg.Connection, fresh_db: str, event_type: str
) -> None:
    """The tenant of a non-lifecycle event does not leave the module through A78."""
    event = _plant_event(seeded, BUYER, event_type)
    with pytest.raises(psycopg.errors.InvalidParameterValue) as caught:
        _lifecycle_event(fresh_db, event)
    assert caught.value.diag.message_primary == "tenant_lifecycle_event: not a lifecycle event"


def test_tenant_lifecycle_event_refuses_a_missing_row_as_it_refuses_another_type(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """One refusal for both, so the answer does not say whether a non-lifecycle event exists.
    The control: the same call answers once a lifecycle row with that id is there."""
    with pytest.raises(psycopg.errors.InvalidParameterValue) as caught:
        _lifecycle_event(fresh_db, uuid.uuid4())
    assert caught.value.diag.message_primary == "tenant_lifecycle_event: not a lifecycle event"
    event = _plant_event(seeded, BUYER, "tenancy.tenant.deleted")
    assert _lifecycle_event(fresh_db, event) == [(uuid.UUID(BUYER), "deleted")]


def test_read_outbox_and_enqueue_event_job_take_the_tenant_from_the_event_row(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A76 and A77. The reader answers a cursor page of ids and types, never a payload; the
    event-job definer reads the tenant from this module's own event row, so a consumer cannot
    queue work against a tenant it holds no event for. Both serve the event worker with no
    credential; a tenant's session is refused both (oaf-api#460)."""
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        child, _ = conn.execute(
            "SELECT tenant_id, lifecycle_id FROM m02_tenancy.create_buyer_tenant('b', 'en')"
        ).fetchone()
        conn.commit()
    with psycopg.connect(_URLS["oaf_worker"](fresh_db)) as conn:
        rows = conn.execute("SELECT * FROM m02_tenancy.read_outbox(0, 100)").fetchall()
        assert [r[2] for r in rows] == ["tenancy.tenant.created"]
        # seq, event id, type and the transaction cursor (oaf-api#185): still no payload.
        assert all(len(r) == 4 and isinstance(r[3], int) for r in rows)
        event = rows[0][1]
        job = conn.execute("SELECT m02_tenancy.enqueue_event_job(%s, 'm13')", (event,)).fetchone()[
            0
        ]
        conn.commit()
    assert seeded.execute(
        "SELECT tenant_id, kind, consumer FROM oaf.jobs WHERE id = %s", (job,)
    ).fetchone() == (child, "event", "m13")
    with psycopg.connect(_URLS["oaf_worker"](fresh_db)) as conn:
        # ERRCODE P0002 is no_data_found, so psycopg raises NoDataFound rather than the
        # RaiseException that P0001 gives. The code is the one M1's and M3's event-job definers
        # use for the same case, so this names the class that code maps to.
        with pytest.raises(psycopg.errors.NoDataFound) as caught:
            conn.execute("SELECT m02_tenancy.enqueue_event_job(%s, 'm13')", (str(uuid.uuid4()),))
        assert _message(caught.value) == "enqueue_event_job: no such event"
        conn.rollback()
    for statement, args in (
        ("SELECT * FROM m02_tenancy.read_outbox(0, 100)", ()),
        ("SELECT m02_tenancy.enqueue_event_job(%s, 'm13')", (event,)),
    ):
        with _caller(fresh_db, PUBLISHER, "session") as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement, args)
            conn.rollback()


# ------------------------------------------------------------------------------- paging (A58, A66)


def test_a_cursor_that_is_not_an_id_is_refused_rather_than_read_as_the_start(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A cursor read as "the beginning" hands the caller page one again and looks like a working
    list. Both listing definers refuse it; both accept a real cursor."""
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.list_buyer_tenants('not-an-id', 10, NULL)")
        assert _message(caught.value) == "request.bad_cursor"
        conn.rollback()
        _rescope(conn, PUBLISHER, "session")
        assert conn.execute(
            "SELECT id FROM m02_tenancy.list_buyer_tenants(%s, 10, NULL)",
            (str(uuid.UUID(int=0)),),
        ).fetchall() == [(uuid.UUID(BUYER),)]
        conn.rollback()
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute(
                "SELECT * FROM m02_tenancy.list_workspaces_for_operator('not-an-id', 10, NULL)"
            )
        assert _message(caught.value) == "request.bad_cursor"
        conn.rollback()
        _rescope(conn, OPERATOR_WS, "session")
        assert (
            len(
                conn.execute(
                    "SELECT * FROM m02_tenancy.list_workspaces_for_operator(%s, 10, NULL)",
                    (PUBLISHER,),
                ).fetchall()
            )
            == 3
        )
        conn.rollback()


# ------------------------------------------------------------------------------------- helpers


def _state(conn: psycopg.Connection, tenant: str) -> tuple:
    return conn.execute(
        "SELECT state, suspended_by FROM m02_tenancy.tenants WHERE id = %s", (tenant,)
    ).fetchone()


def _link_state(conn: psycopg.Connection, tenant: str) -> tuple:
    return conn.execute(
        "SELECT state, suspended_by FROM oaf.tenant_links WHERE tenant_id = %s", (tenant,)
    ).fetchone()


def _children(conn: psycopg.Connection, tenant: str) -> int:
    return conn.execute(
        "SELECT count(*) FROM oaf.tenant_links WHERE parent_id = %s", (tenant,)
    ).fetchone()[0]


def _counts(conn: psycopg.Connection) -> tuple[int, ...]:
    return tuple(
        conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]  # noqa: S608
        for t in (
            "m02_tenancy.tenants",
            "oaf.tenant_links",
            "oaf.lifecycle_ops",
            "m02_tenancy.outbox",
        )
    )


# ------------------------------------------- regressions from the adversarial review round


@pytest.mark.parametrize(
    ("definer", "call", "caller_tenant"),
    [
        (
            "set_buyer_suspended",
            "SELECT * FROM m02_tenancy.set_buyer_suspended(%s, true, NULL)",
            PUBLISHER,
        ),
        (
            "set_workspace_suspended_as_operator",
            "SELECT * FROM m02_tenancy.set_workspace_suspended_as_operator(%s, true, NULL)",
            OPERATOR_WS,
        ),
        (
            "set_workspace_publisher_status",
            "SELECT * FROM m02_tenancy.set_workspace_publisher_status(%s, true)",
            OPERATOR_WS,
        ),
    ],
)
def test_a_mutator_refuses_an_authority_row_whose_tenant_row_is_gone(
    seeded: psycopg.Connection, fresh_db: str, definer: str, call: str, caller_tenant: str
) -> None:
    """R21 step 4 says the two copies are kept in step, and before the fix all three of these
    left them disagreeing.

    Measured with the authority row present and the ``tenants`` row deleted: the call **succeeded**,
    the ``oaf.tenant_links`` UPDATE and the ``m02_tenancy.outbox`` INSERT committed, and the
    ``m02_tenancy.tenants`` UPDATE affected zero rows -- so an event was published for a workspace
    with no row, and its authority copy said `suspended` with nothing to agree with. In
    ``set_workspace_publisher_status`` it was worse: the missing row made the kind NULL, so
    ``p_is_publisher AND target_kind = 'buyer'`` evaluated to NULL rather than true, the buyer
    guard fell through, and an orphaned authority row became a publisher.

    Each definer now locks the ``tenants`` row and refuses when it is not there.
    """
    seeded.execute("DELETE FROM m02_tenancy.tenants WHERE id = %s", (BUYER,))
    seeded.commit()
    before_link = _link_state(seeded, BUYER)
    with _caller(fresh_db, caller_tenant, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute(call, (BUYER,))
        assert _message(caught.value) == "tenant.not_found", definer
        conn.rollback()
    # Neither copy moved, and no event was published for a workspace that has no row.
    assert _link_state(seeded, BUYER) == before_link
    assert (
        seeded.execute(
            "SELECT count(*) FROM m02_tenancy.outbox WHERE tenant_id = %s", (BUYER,)
        ).fetchone()[0]
        == 0
    )


def test_create_buyer_tenant_serialises_against_a_change_to_its_publishers_own_row(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A57 verifies the caller's authority row **under a lock**.

    Measured without the lock: a second session suspended the publisher and held the change
    uncommitted, this body read the older committed row, and a buyer was created under a publisher
    that was suspended by the time both transactions had committed. Nothing afterwards would have
    said so -- the child is a valid row under a suspended parent.

    The competing lock is taken on ``oaf.tenant_links`` **alone**, and that placement is the whole
    test. The first version of it suspended the publisher through A64, which writes
    ``m02_tenancy.tenants`` as well -- and A57's insert of the child takes a foreign-key lock on
    that same parent row, so the call blocked whether or not A57 locked anything. The mutation
    sweep caught it: with ``FOR UPDATE`` removed the test still passed. Locking only the authority
    row puts the competing write where the two implementations genuinely disagree -- a plain read
    is never blocked, and the foreign key does not touch this table.
    """
    holder = psycopg.connect(_URLS["admin"](fresh_db))
    try:
        holder.execute(
            "SELECT state FROM oaf.tenant_links WHERE tenant_id = %s FOR UPDATE", (PUBLISHER,)
        )
        contender = _caller(fresh_db, PUBLISHER, "session")
        try:
            contender.execute("SET LOCAL lock_timeout = '700ms'")
            with pytest.raises((psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled)):
                contender.execute("SELECT * FROM m02_tenancy.create_buyer_tenant('b', 'en')")
            contender.rollback()
        finally:
            contender.close()
        holder.rollback()
    finally:
        holder.close()
    assert _children(seeded, PUBLISHER) == 1  # the seeded buyer, and no second child
    # The other direction: with nobody holding that row, the identical call creates the buyer.
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        assert (
            conn.execute(
                "SELECT tenant_id FROM m02_tenancy.create_buyer_tenant('b', 'en')"
            ).fetchone()
            is not None
        )
        conn.commit()
    assert _children(seeded, PUBLISHER) == 2


def test_the_tenancy_owner_cannot_rewrite_a_tenants_identity_columns(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """``oaf_tenancy`` bypasses the tenant wall, so what it may write is the whole of its
    confinement. Its UPDATE is granted column by column: the lifecycle columns and the publisher
    flag, never a tenant's name, its parent, its language or its created_at. Both directions --
    the columns it must write are writable, and the ones it must not are refused."""
    conn = psycopg.connect(_URLS["admin"](fresh_db))
    try:
        conn.execute("SET LOCAL ROLE oaf_tenancy")
        # The whole suspension record together: m02_tenancy/0001_tenancy's completeness CHECK
        # refuses a state of 'suspended' with no suspended_at, which is the half-written row that
        # constraint exists to stop -- so the probe writes what the definer writes.
        conn.execute(
            "UPDATE m02_tenancy.tenants SET state = 'suspended', suspended_at = now(), "
            "suspended_by = 'publisher' WHERE id = %s",
            (BUYER,),
        )
        conn.execute(
            "UPDATE oaf.tenant_links SET is_publisher = true WHERE tenant_id = %s", (BUYER,)
        )
        for statement, args in (
            ("UPDATE m02_tenancy.tenants SET name = 'x' WHERE id = %s", (BUYER,)),
            ("UPDATE m02_tenancy.tenants SET parent_id = NULL WHERE id = %s", (BUYER,)),
            ("UPDATE m02_tenancy.tenants SET default_language = 'es' WHERE id = %s", (BUYER,)),
            ("UPDATE oaf.tenant_links SET parent_id = NULL WHERE tenant_id = %s", (BUYER,)),
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement, args)
            conn.rollback()
            conn.execute("SET LOCAL ROLE oaf_tenancy")
        conn.rollback()
    finally:
        conn.close()


def test_neither_outbox_reader_role_can_read_a_payload(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """ "No payload leaves here" is A76's and A78's claim. It rests on a column-level grant rather
    than on what their bodies happen to select, so this asserts the grant: the columns they read
    are readable and ``payload`` is refused to both roles."""
    conn = psycopg.connect(_URLS["admin"](fresh_db))
    try:
        for role, readable in (
            ("m02_tenancy_outbox_reader", "seq, id, tenant_id, type"),
            ("m02_tenancy_event_jobs", "id, tenant_id"),
        ):
            conn.execute(f"SET LOCAL ROLE {role}")  # noqa: S608
            conn.execute(f"SELECT {readable} FROM m02_tenancy.outbox")  # noqa: S608
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute("SELECT payload FROM m02_tenancy.outbox")
            conn.rollback()
    finally:
        conn.close()


# ---------------------------------------------------------------- A141, the caller's memberships


def test_my_workspaces_states_ordering_and_no_tenant_id(
    superuser: psycopg.Connection, fresh_db: str
) -> None:
    """A141 (oaf-api#131): ``setting_up`` while the sign-up key is pending, ``deleted`` rows only
    within ``purge_after``, ordered by membership id with the last id as the cursor, no tenant id in
    any row, and refused for every credential but a session."""
    me, other = uuid.UUID(int=0x51), uuid.UUID(int=0x52)
    superuser.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES "
        "(%s, 'me@example.test', 'Me'), (%s, 'other@example.test', 'Other')",
        (me, other),
    )
    # name -> (state, purge_after offset, a pending sign-up key, my role or None)
    workspaces = {
        "home": ("active", None, False, "owner"),
        "signing": ("active", None, True, "owner"),
        "paused": ("suspended", None, False, "viewer"),
        "in-grace": ("deleted", "29 days", False, "owner"),
        "purged": ("deleted", "-1 minute", False, "owner"),
        "not-mine": ("active", None, False, None),
    }
    tenants: dict[str, uuid.UUID] = {}
    for index, (name, (state, purge, pending, _)) in enumerate(workspaces.items()):
        tenant = uuid.UUID(int=0x600 + index)
        tenants[name] = tenant
        superuser.execute(
            "INSERT INTO m02_tenancy.tenants (id, name, kind, state, suspended_at, suspended_by, "
            "deleted_at, purge_after) VALUES (%s, %s, 'standard', %s, "
            "CASE WHEN %s = 'suspended' THEN now() END, "
            "CASE WHEN %s = 'suspended' THEN 'operator' END, "
            "CASE WHEN %s::text IS NULL THEN NULL ELSE now() END, now() + %s::interval)",
            (tenant, name, state, state, state, purge, purge),
        )
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, %s)", (tenant, state)
        )
        if pending:
            superuser.execute(
                'INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id, '
                "key_state) VALUES (%s, 'create', 'signup', %s, 'pending_key')",
                (tenant, me),
            )
    memberships: dict[str, uuid.UUID] = {}
    for name, (*_, role) in workspaces.items():
        user, held = (me, role) if role is not None else (other, "owner")
        row = superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s) "
            "RETURNING id",
            (user, tenants[name], held),
        ).fetchone()
        assert row is not None
        memberships[name] = row[0]
    # A second membership of the other user in my home tenant: never mine to list.
    superuser.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'viewer')",
        (other, tenants["home"]),
    )
    home = tenants["home"]
    creds = {}
    for kind in ("session", "api_key", "delegation", "run", "job", "approval_link", "file_link"):
        creds[kind] = f"{0x70 + len(creds):02x}" * 32
        superuser.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
            "expires_at) VALUES (%s, %s, %s, %s, 'password', now() + interval '1 hour')",
            (creds[kind], home, kind, me),
        )
    superuser.commit()

    app = psycopg.connect(_URLS["oaf_app"](fresh_db))
    try:

        def page(after: uuid.UUID | None, limit: int | None, kind: str = "session") -> list[tuple]:
            app.execute(SCOPE, (creds[kind], str(home)))
            try:
                return app.execute(
                    "SELECT * FROM m02_tenancy.my_workspaces(%s, %s)", (after, limit)
                ).fetchall()
            finally:
                app.rollback()

        mine = sorted(
            (memberships[n], n, role, state)
            for n, (state, _, _, role) in workspaces.items()
            if role is not None and n != "purged"
        )
        expected_state = {"signing": "setting_up"}
        want = [(m, n, r, expected_state.get(n, s)) for m, n, r, s in mine]
        rows = page(None, None)
        assert rows == want
        # Four columns, none of them a tenant id: no row carries any tenant's uuid at all.
        assert all(len(r) == 4 for r in rows)
        every_tenant = set(tenants.values())
        assert not any(value in every_tenant for r in rows for value in r)
        # Paged by membership id; the cursor is the last membership id.
        first = page(None, 2)
        assert first == want[:2]
        assert page(first[-1][0], 2) == want[2:4]
        assert page(want[-1][0], 2) == []
        # The page size: 1 to 100, NULL means 50, anything else request.validation.
        for bad in (0, 101, -1):
            with pytest.raises(psycopg.errors.RaiseException) as refused:
                page(None, bad)
            assert _message(refused.value) == "request.validation", bad
        assert page(None, 100) == want
        # Every kind but a session is refused, before any row is read.
        for kind in ("api_key", "delegation", "run", "job", "approval_link", "file_link"):
            with pytest.raises(psycopg.errors.RaiseException) as refused:
                page(None, None, kind)
            assert _message(refused.value) == "auth.credential_kind_not_accepted", kind
    finally:
        app.close()


# ------------------------------------------- the deletion transaction and restore (A61-A63)

# A restore session for the buyer: deletion revokes every credential the buyer held, so the
# buyer's owner comes back through one of these (``oaf.mint_restore_session``, auth_method
# ``restore``), which is what the definer table means by "incl. the restore session".
BUYER_RESTORE = "5" * 64


def _owner_of(conn: psycopg.Connection, *tenants: str, role: str = "owner") -> None:
    for tenant in tenants:
        conn.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s) "
            "ON CONFLICT (user_id, tenant_id) DO UPDATE SET role = EXCLUDED.role",
            (OWNER_USER, tenant, role),
        )
    conn.commit()


def _name(conn: psycopg.Connection, tenant: str, name: str) -> None:
    conn.execute("UPDATE m02_tenancy.tenants SET name = %s WHERE id = %s", (name, tenant))
    conn.commit()


def _deletion(conn: psycopg.Connection, tenant: str) -> tuple:
    """The deletion record in both copies and the schedule, as one tuple."""
    return conn.execute(
        "SELECT t.state, l.state, t.deleted_at IS NOT NULL, l.deleted_at IS NOT DISTINCT FROM "
        "t.deleted_at, t.purge_after = t.deleted_at + interval '30 days', "
        "l.purge_after IS NOT DISTINCT FROM t.purge_after, "
        "(SELECT s.purge_after FROM m02_tenancy.purge_schedule s WHERE s.tenant_id = t.id) "
        "IS NOT DISTINCT FROM t.purge_after "
        "FROM m02_tenancy.tenants t JOIN oaf.tenant_links l ON l.tenant_id = t.id WHERE t.id = %s",
        (tenant,),
    ).fetchone()


def _lifecycle(conn: psycopg.Connection, tenant: str) -> list[tuple]:
    return conn.execute(
        'SELECT op, "by" FROM oaf.lifecycle_ops WHERE target_tenant_id = %s ORDER BY created_at',
        (tenant,),
    ).fetchall()


def _events(conn: psycopg.Connection, tenant: str) -> list[tuple]:
    return conn.execute(
        "SELECT type, payload FROM m02_tenancy.outbox WHERE tenant_id = %s ORDER BY seq",
        (tenant,),
    ).fetchall()


def _scalar(conn: psycopg.Connection, sql: str, args: tuple = ()) -> object:
    row = conn.execute(sql, args).fetchone()  # type: ignore[arg-type]
    assert row is not None
    return row[0]


def _plant_keys_and_jobs(conn: psycopg.Connection, *tenants: str) -> None:
    for tenant in tenants:
        conn.execute(
            "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, "
            "wrapped_dek) VALUES (%s, 1, 'mk-000000000001', '\\x00')",
            (tenant,),
        )
        conn.execute("INSERT INTO oaf.jobs (tenant_id, kind) VALUES (%s, 'event')", (tenant,))
    conn.commit()


@pytest.mark.parametrize("kind", ["session", "api_key"])
def test_delete_buyer_tenant_runs_the_whole_deletion_for_the_child_and_none_for_the_caller(
    seeded: psycopg.Connection, fresh_db: str, kind: str
) -> None:
    """A61, the documented path, under both kinds the table admits. Every step of the second
    form lands on the **buyer** -- state, both copies, the schedule, a ``delete`` row by the
    publisher, the event, the tombstone, the keys and, last, the credentials and jobs -- and the
    publisher's own keys, credentials and jobs are untouched. A body that skipped any one of the
    three ``..._for`` calls fails one assertion here by name."""
    _plant_keys_and_jobs(seeded, BUYER, PUBLISHER)
    with _caller(fresh_db, PUBLISHER, kind) as conn:
        row = conn.execute(
            "SELECT id, state, has_parent FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,)
        ).fetchone()
        conn.commit()
    assert row == (uuid.UUID(BUYER), "deleted", True)
    assert _deletion(seeded, BUYER) == ("deleted", "deleted", True, True, True, True, True)
    assert _lifecycle(seeded, BUYER) == [("delete", "publisher")]
    [(event, payload)] = _events(seeded, BUYER)
    assert event == "tenancy.tenant.deleted"
    assert payload["by"] == "publisher" and payload["tenant_id"] == BUYER
    tombstoned = "SELECT count(*) FROM m18_files.tenant_tombstones WHERE tenant_id = %s"
    keys = "SELECT count(*) FROM m03_vault.tenant_keys WHERE tenant_id = %s"
    live = "SELECT count(*) FROM oaf.credentials WHERE tenant_id = %s AND NOT revoked"
    queued = "SELECT count(*) FROM oaf.jobs WHERE tenant_id = %s AND state = 'queued'"
    assert [_scalar(seeded, q, (BUYER,)) for q in (tombstoned, keys, live, queued)] == [1, 0, 0, 0]
    # The caller: nothing of its own was reached through the buyer operation.
    assert [_scalar(seeded, q, (PUBLISHER,)) for q in (tombstoned, keys, queued)] == [0, 1, 1]
    assert _scalar(seeded, live, (PUBLISHER,)) == sum(1 for t, _ in CREDS if t == PUBLISHER)
    assert _deletion(seeded, PUBLISHER)[:2] == ("active", "active")
    # And a second deletion of the same child is refused rather than restarting its grace.
    with _caller(fresh_db, PUBLISHER, kind) as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,))
        assert _message(caught.value) == "tenant.invalid_state"
        conn.rollback()


def test_delete_buyer_tenant_refuses_the_callers_own_tenant_and_any_workspace_not_its_child(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """R21 step 2. A61 handed the caller's own id is refused -- otherwise the buyer operation is
    a way for a publisher to run the deletion steps, keys and credentials included, on itself
    with a definer's privileges. An id that is not the caller's child answers ``tenant.not_found``
    and changes nothing, including a buyer naming its own parent. The identical call on the
    caller's real child is the one that works (the test above)."""
    _plant_keys_and_jobs(seeded, PUBLISHER)
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as refused:
            conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (PUBLISHER,))
        assert "the target is the caller" in _message(refused.value)
        conn.rollback()
        _rescope(conn, PUBLISHER, "session")
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (OUTSIDER,))
        assert _message(caught.value) == "tenant.not_found"
        conn.rollback()
    with _caller(fresh_db, BUYER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (PUBLISHER,))
        assert _message(caught.value) == "tenant.not_found"
        conn.rollback()
    for tenant in (PUBLISHER, OUTSIDER):
        assert _deletion(seeded, tenant)[:2] == ("active", "active"), tenant
        assert _lifecycle(seeded, tenant) == [], tenant
    assert _scalar(seeded, "SELECT count(*) FROM m18_files.tenant_tombstones") == 0
    assert (
        _scalar(
            seeded, "SELECT count(*) FROM m03_vault.tenant_keys WHERE tenant_id = %s", (PUBLISHER,)
        )
        == 1
    )
    assert _scalar(seeded, "SELECT count(*) FROM oaf.credentials WHERE revoked") == 0


def test_delete_and_restore_of_ones_own_tenant_admit_an_owners_session_only(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """C61's last clause, both halves. An ``api_key`` of the tenant is refused for its kind; a
    ``session`` whose user is a member but not an owner is refused; the same session once its
    user is an owner deletes the tenant, and then restores it."""
    for sql in (
        "SELECT * FROM m02_tenancy.delete_current_tenant('w')",
        "SELECT * FROM m02_tenancy.restore_current_tenant()",
    ):
        with _caller(fresh_db, PUBLISHER, "api_key") as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute(sql)
            assert "credential kind not admitted" in _message(caught.value)
            conn.rollback()
    for role in (None, "admin"):
        if role is not None:
            _owner_of(seeded, PUBLISHER, role=role)
        with _caller(fresh_db, PUBLISHER, "session") as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant('w')")
            assert "an owner session is required" in _message(caught.value)
            conn.rollback()
    assert _deletion(seeded, PUBLISHER)[:2] == ("active", "active")
    _owner_of(seeded, PUBLISHER)
    _plant_keys_and_jobs(seeded, BUYER)
    with _caller(fresh_db, PUBLISHER, "session") as conn:  # its buyer first (oaf-api#217)
        conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,))
        conn.commit()
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        assert conn.execute(
            "SELECT state FROM m02_tenancy.delete_current_tenant('w')"
        ).fetchone() == ("deleted",)
        conn.commit()
        _rescope(conn, PUBLISHER, "session")
        assert conn.execute(
            "SELECT state, key_job_enqueued FROM m02_tenancy.restore_current_tenant()"
        ).fetchone() == ("active", False)
        conn.commit()


def test_delete_current_tenant_acts_on_no_tenant_but_the_callers_own(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """R21 for A62, which takes no id at all. A buyer's credential presented with the publisher's
    tenant id derives no tenant, so the call is refused before anything is read; and the buyer's
    own owner session typing the publisher's name is a confirmation mismatch on the buyer, never
    a deletion of the publisher. Neither tenant moves."""
    _owner_of(seeded, PUBLISHER, BUYER)
    _name(seeded, PUBLISHER, "Acme Publishing")
    _name(seeded, BUYER, "Acme")
    conn = psycopg.connect(_URLS["oaf_app"](fresh_db))
    try:
        conn.execute(SCOPE, (CREDS[(BUYER, "session")], PUBLISHER))
        with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
            conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant('Acme Publishing')")
        assert "credential kind not admitted" in _message(caught.value)
        conn.rollback()
    finally:
        conn.close()
    with _caller(fresh_db, BUYER, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant('Acme Publishing')")
        assert _message(caught.value) == "tenant.confirmation_mismatch"
        conn.rollback()
    for tenant in (PUBLISHER, BUYER):
        assert _deletion(seeded, tenant)[:2] == ("active", "active"), tenant
        assert _lifecycle(seeded, tenant) == [], tenant


def test_delete_current_tenant_trims_the_typed_name_and_writes_the_whole_first_step(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Phase 1 Review Focus 5 and M02 *The deletion transaction*, step 1 for a tenant deleting
    itself. Surrounding whitespace is trimmed; case and inner text are not. The accepted call
    writes both copies, the schedule, a ``delete`` row by ``self``, the event by ``owner`` and the
    tombstone, and M1's last step -- revoking the tenant's credentials, which refuses unless the
    authority row already says ``deleted`` -- then runs in the same transaction."""
    _owner_of(seeded, OUTSIDER)
    _name(seeded, OUTSIDER, "Acme")
    for typed in ("acme", "Acme x", "Ac me", ""):
        with _caller(fresh_db, OUTSIDER, "session") as conn:
            with pytest.raises(psycopg.errors.RaiseException) as caught:
                conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant(%s)", (typed,))
            assert _message(caught.value) == "tenant.confirmation_mismatch", typed
            conn.rollback()
    assert _deletion(seeded, OUTSIDER)[:2] == ("active", "active")
    with _caller(fresh_db, OUTSIDER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant(%s)", ("  Acme \t\n",))
        conn.execute("SELECT oaf.revoke_tenant_credentials()")
        conn.commit()
    assert _deletion(seeded, OUTSIDER) == ("deleted", "deleted", True, True, True, True, True)
    assert _lifecycle(seeded, OUTSIDER) == [("delete", "self")]
    [(event, payload)] = _events(seeded, OUTSIDER)
    assert (event, payload["by"], payload["tenant_id"]) == (
        "tenancy.tenant.deleted",
        "owner",
        OUTSIDER,
    )
    assert (
        _scalar(
            seeded,
            "SELECT count(*) FROM m18_files.tenant_tombstones WHERE tenant_id = %s",
            (OUTSIDER,),
        )
        == 1
    )
    assert (
        _scalar(
            seeded,
            "SELECT count(*) FROM oaf.credentials WHERE tenant_id = %s AND NOT revoked",
            (OUTSIDER,),
        )
        == 0
    )
    # Already deleted: refused, and the grace is not restarted.
    seeded.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, expires_at) "
        "VALUES (%s, %s, 'session', %s, 'restore', now() + interval '1 hour')",
        (BUYER_RESTORE, OUTSIDER, OWNER_USER),
    )
    seeded.commit()
    conn = psycopg.connect(_URLS["oaf_app"](fresh_db))
    try:
        conn.execute(SCOPE, (BUYER_RESTORE, OUTSIDER))
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant('Acme')")
        assert _message(caught.value) == "tenant.invalid_state"
        conn.rollback()
    finally:
        conn.close()


def _restore_session(conn: psycopg.Connection, tenant: str) -> None:
    conn.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, expires_at) "
        "VALUES (%s, %s, 'session', %s, 'restore', now() + interval '1 hour') "
        "ON CONFLICT (hash) DO NOTHING",
        (BUYER_RESTORE, tenant, OWNER_USER),
    )
    conn.commit()


def _restore(db: str, tenant: str) -> tuple:
    conn = psycopg.connect(_URLS["oaf_app"](db))
    try:
        conn.execute(SCOPE, (BUYER_RESTORE, tenant))
        row = conn.execute(
            "SELECT state, purge_after, key_job_enqueued FROM m02_tenancy.restore_current_tenant()"
        ).fetchone()
        conn.commit()
        return row  # type: ignore[return-value]
    finally:
        conn.close()


def _restore_refused(db: str, tenant: str) -> str:
    conn = psycopg.connect(_URLS["oaf_app"](db))
    try:
        conn.execute(SCOPE, (BUYER_RESTORE, tenant))
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.restore_current_tenant()")
        conn.rollback()
        return _message(caught.value)
    finally:
        conn.close()


def _delete_self(db: str, tenant: str) -> None:
    with _caller(db, tenant, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant('w')")
        conn.commit()


def test_restore_within_the_grace_undoes_the_deletion_under_the_restore_session(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A63's documented path, through the restore session. Both copies come back with no
    deletion record, the schedule row goes, a ``restore`` row by ``self`` and
    ``tenancy.tenant.restored`` are written, and no publisher is told anything: the deletion it
    undoes was the tenant's own."""
    _owner_of(seeded, OUTSIDER)
    _delete_self(fresh_db, OUTSIDER)
    _restore_session(seeded, OUTSIDER)
    assert _restore(fresh_db, OUTSIDER) == ("active", None, False)
    assert seeded.execute(
        "SELECT t.state, l.state, t.deleted_at, l.deleted_at, l.purge_after "
        "FROM m02_tenancy.tenants t JOIN oaf.tenant_links l ON l.tenant_id = t.id WHERE t.id = %s",
        (OUTSIDER,),
    ).fetchone() == ("active", "active", None, None, None)
    assert (
        _scalar(
            seeded,
            "SELECT count(*) FROM m02_tenancy.purge_schedule WHERE tenant_id = %s",
            (OUTSIDER,),
        )
        == 0
    )
    assert _lifecycle(seeded, OUTSIDER) == [("delete", "self"), ("restore", "self")]
    assert [e for e, _ in _events(seeded, OUTSIDER)] == [
        "tenancy.tenant.deleted",
        "tenancy.tenant.restored",
    ]
    assert (
        _scalar(
            seeded, "SELECT count(*) FROM m02_tenancy.outbox WHERE type = 'tenancy.buyer.restored'"
        )
        == 0
    )
    # Not deleted any more: a second restore is refused.
    assert _restore_refused(fresh_db, OUTSIDER) == "tenant.invalid_state"


def test_restore_keeps_a_suspension_the_deletion_carried(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A suspended tenant deleted and restored comes back suspended by whoever suspended it, so
    deleting and restoring is not a way round an operator's suspension. The operator's own
    reactivation then works as before."""
    _owner_of(seeded, OUTSIDER)
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        conn.execute(
            "SELECT * FROM m02_tenancy.set_workspace_suspended_as_operator(%s, true, 'why')",
            (OUTSIDER,),
        )
        conn.commit()
    _delete_self(fresh_db, OUTSIDER)
    _restore_session(seeded, OUTSIDER)
    assert _restore(fresh_db, OUTSIDER)[0] == "suspended"
    assert _state(seeded, OUTSIDER) == ("suspended", "operator")
    assert _link_state(seeded, OUTSIDER) == ("suspended", "operator")
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        conn.execute(
            "SELECT * FROM m02_tenancy.set_workspace_suspended_as_operator(%s, false, NULL)",
            (OUTSIDER,),
        )
        conn.commit()
    assert _state(seeded, OUTSIDER) == ("active", None)


def test_restore_is_refused_after_the_grace_and_once_the_purge_has_claimed_it(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """``tenant.grace_expired`` in both cases, and the refusal leaves the deletion exactly as it
    was: the schedule row the restore's DELETE took comes back with the rollback."""
    _owner_of(seeded, OUTSIDER)
    _delete_self(fresh_db, OUTSIDER)
    _restore_session(seeded, OUTSIDER)
    seeded.execute(
        "UPDATE m02_tenancy.purge_schedule SET purge_after = now() - interval '1 minute' "
        "WHERE tenant_id = %s",
        (OUTSIDER,),
    )
    seeded.commit()
    assert _restore_refused(fresh_db, OUTSIDER) == "tenant.grace_expired"
    seeded.execute(
        "UPDATE m02_tenancy.purge_schedule SET purge_after = now() + interval '1 day', "
        "claimed_at = now() WHERE tenant_id = %s",
        (OUTSIDER,),
    )
    seeded.commit()
    assert _restore_refused(fresh_db, OUTSIDER) == "tenant.grace_expired"
    assert (
        _scalar(
            seeded,
            "SELECT count(*) FROM m02_tenancy.purge_schedule WHERE tenant_id = %s",
            (OUTSIDER,),
        )
        == 1
    )
    assert _deletion(seeded, OUTSIDER)[:2] == ("deleted", "deleted")
    assert _lifecycle(seeded, OUTSIDER) == [("delete", "self")]
    # The other direction: the same session restores once the claim is gone and the grace runs.
    seeded.execute(
        "UPDATE m02_tenancy.purge_schedule SET claimed_at = NULL WHERE tenant_id = %s",
        (OUTSIDER,),
    )
    seeded.commit()
    assert _restore(fresh_db, OUTSIDER)[0] == "active"


def test_a_buyer_owner_restoring_a_publisher_deletion_notifies_the_publisher(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """R39. The buyer's owner may undo a deletion its publisher made; the restore then also
    writes ``tenancy.buyer.restored`` into the **publisher's** tenant, naming the buyer."""
    _owner_of(seeded, BUYER)
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,))
        conn.commit()
    _restore_session(seeded, BUYER)
    assert _restore(fresh_db, BUYER)[0] == "active"
    [(event, payload)] = [e for e in _events(seeded, PUBLISHER) if e[0] == "tenancy.buyer.restored"]
    assert payload["buyer_id"] == BUYER and "restored_at" in payload
    assert [e for e, _ in _events(seeded, BUYER)] == [
        "tenancy.tenant.deleted",
        "tenancy.tenant.restored",
    ]


def test_restoring_a_tenant_whose_signup_key_never_existed_enqueues_a_fresh_key_job(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """T16. The ``signup`` row still ``pending_key``: the restore enqueues ``create_tenant_key``
    through A106 keyed on that row, and says so, so the service does not create a second key. A
    tenant whose sign-up key exists gets no job (the restore tests above: ``False``)."""
    _owner_of(seeded, OUTSIDER)
    signup = _scalar(
        seeded,
        'INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id, key_state) '
        "VALUES (%s, 'create', 'signup', %s, 'pending_key') RETURNING id",
        (OUTSIDER, OWNER_USER),
    )
    seeded.commit()
    _delete_self(fresh_db, OUTSIDER)
    _restore_session(seeded, OUTSIDER)
    assert _restore(fresh_db, OUTSIDER) == ("active", None, True)
    assert seeded.execute(
        "SELECT tenant_id, kind, state FROM oaf.jobs WHERE lifecycle_id = %s", (signup,)
    ).fetchall() == [(uuid.UUID(OUTSIDER), "create_tenant_key", "queued")]


# ------------------------------------------------------------- the grace-end purge (A25-A27)

M2_TENANT_TABLES = (
    "m02_tenancy.tenants",
    "m02_tenancy.support_grants",
    "m02_tenancy.delegations",
    "m02_tenancy.exports",
    "m02_tenancy.outbox",
    "m02_tenancy.purge_schedule",
)


def _plant_purgeable(conn: psycopg.Connection, tenant: str, *, due: bool) -> None:
    """A deleted tenant with a row in every one of this module's tables."""
    when = "now() - interval '1 day'" if due else "now() + interval '10 days'"
    conn.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, state, deleted_at, purge_after) "
        f"VALUES (%s, 'gone', 'standard', 'deleted', now() - interval '20 days', {when})",
        (tenant,),
    )
    conn.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state, purge_after) "
        f"VALUES (%s, 'deleted', {when})",
        (tenant,),
    )
    conn.execute(
        f"INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after) VALUES (%s, {when})",
        (tenant,),
    )
    conn.execute(
        "INSERT INTO m02_tenancy.support_grants (tenant_id, id, publisher_tenant_id, actions, "
        "reason, requested_by, state, duration) VALUES (%s, gen_random_uuid(), %s, "
        "ARRAY['definitions.read'], 'r', 'u', 'requested', interval '1 hour')",
        (tenant, PUBLISHER),
    )
    conn.execute(
        "INSERT INTO m02_tenancy.delegations (tenant_id, id, publisher_tenant_id, "
        "installation_id, actions, issued_to, expires_at) VALUES (%s, gen_random_uuid(), %s, "
        "gen_random_uuid(), ARRAY['installation.manage'], 'p', now() + interval '1 hour')",
        (tenant, PUBLISHER),
    )
    conn.execute(
        "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by) "
        "VALUES (%s, gen_random_uuid(), 'u')",
        (tenant,),
    )
    conn.execute(
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (gen_random_uuid(), %s, 'tenancy.tenant.deleted', 'session', 'x', '{}')",
        (tenant,),
    )
    conn.commit()


def _m2_counts(conn: psycopg.Connection, tenant: str) -> dict[str, int]:
    """Counted as the cluster administrator, which no row-level security binds. Counting as the
    migration login would see nothing under FORCE: that is the measurement that would let a
    purge which deletes nothing pass."""
    return {
        table: int(
            _scalar(
                conn,
                f"SELECT count(*) FROM {table} WHERE "  # noqa: S608
                f"{'id' if table.endswith('.tenants') else 'tenant_id'} = %s",
                (tenant,),
            )  # type: ignore[arg-type]
        )
        for table in M2_TENANT_TABLES
    }


def _as_maint(db: str) -> psycopg.Connection:
    conn = psycopg.connect(_URLS["admin"](db))
    conn.execute("SET ROLE oaf_maint")
    return conn


def test_grace_end_purge_removes_every_m2_row_of_the_claimed_tenant_and_none_of_another(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A25, A27 and A26, end to end; the test a purge that deletes nothing cannot pass. X and Y
    both have a row in every table of this schema, counted before as non-zero for both; X is due
    and Y is not. A26 is refused before the claim, A25 claims X and not Y, A26 is refused for Y
    and removes X's rows. Afterwards X has none left but the one ``tenancy.tenant.purged`` event
    A26 writes, and Y's counts are the ones it started with."""
    x, y = str(uuid.UUID(int=0x7A)), str(uuid.UUID(int=0x7B))
    _plant_purgeable(seeded, x, due=True)
    _plant_purgeable(seeded, y, due=False)
    before = {t: _m2_counts(seeded, t) for t in (x, y)}
    assert all(n > 0 for counts in before.values() for n in counts.values()), before
    maint = _as_maint(fresh_db)
    try:
        assert maint.execute("SELECT oaf.tenant_purge_claimed(%s)", (x,)).fetchone() == (False,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="not claimed"):
            maint.execute("SELECT oaf.complete_grace_end_purge(%s)", (x,))
        maint.rollback()
        maint.execute("SET ROLE oaf_maint")
        assert maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone() == (uuid.UUID(x),)
        assert maint.execute("SELECT oaf.tenant_purge_claimed(%s)", (x,)).fetchone() == (True,)
        assert maint.execute("SELECT oaf.tenant_purge_claimed(%s)", (y,)).fetchone() == (False,)
        maint.commit()
        maint.execute("SET ROLE oaf_maint")
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="not claimed"):
            maint.execute("SELECT oaf.complete_grace_end_purge(%s)", (y,))
        maint.rollback()
        maint.execute("SET ROLE oaf_maint")
        maint.execute("SELECT oaf.complete_grace_end_purge(%s)", (x,))
        maint.commit()
        maint.execute("SET ROLE oaf_maint")
        # Nothing else is due, and X is no longer claimed: it no longer exists.
        assert maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone() == (None,)
        assert maint.execute("SELECT oaf.tenant_purge_claimed(%s)", (x,)).fetchone() == (False,)
        maint.rollback()
    finally:
        maint.close()
    after = _m2_counts(seeded, x)
    assert after == {**dict.fromkeys(M2_TENANT_TABLES, 0), "m02_tenancy.outbox": 1}, after
    assert [e for e, _ in _events(seeded, x)] == ["tenancy.tenant.purged"]
    assert _m2_counts(seeded, y) == before[y]


def test_the_grace_end_purge_definers_are_the_maintenance_roles_alone(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """The pinned ``executable_by``: the API's login reaches none of the three, whatever its
    credential, and the maintenance role reaches all of them (the test above)."""
    x = str(uuid.UUID(int=0x7A))
    _plant_purgeable(seeded, x, due=True)
    for sql, args in (
        ("SELECT oaf.claim_grace_end_purge()", ()),
        ("SELECT oaf.complete_grace_end_purge(%s)", (x,)),
        ("SELECT oaf.tenant_purge_claimed(%s)", (x,)),
    ):
        with _caller(fresh_db, OPERATOR_WS, "session") as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql, args)
            conn.rollback()
    assert (
        _scalar(
            seeded, "SELECT claimed_at FROM m02_tenancy.purge_schedule WHERE tenant_id = %s", (x,)
        )
        is None
    )


def test_module_purge_definer_refuses_unclaimed_tenant(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """M02 *Grace-end purge* step 2 against modules already on main, through the real A27: M1's
    and M3's ``purge_tenant_rows`` and M1's authority purge refuse a tenant A25 has not claimed
    and remove the claimed one's rows."""
    x, y = str(uuid.UUID(int=0x7A)), str(uuid.UUID(int=0x7B))
    _plant_purgeable(seeded, x, due=True)
    _plant_purgeable(seeded, y, due=True)
    for tenant in (x, y):
        seeded.execute(
            "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, 'core')", (tenant,)
        )
    _plant_keys_and_jobs(seeded, x, y)
    maint = _as_maint(fresh_db)
    try:
        claimed = maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone()
        assert claimed is not None
        maint.commit()
        target = str(claimed[0])
        other = y if target == x else x
        for fn in (
            "m01_identity.purge_tenant_rows",
            "m03_vault.purge_tenant_rows",
            "oaf.purge_tenant_authority_rows",
        ):
            maint.execute("SET ROLE oaf_maint")
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="not claimed"):
                maint.execute(f"SELECT {fn}(%s)", (other,))
            maint.rollback()
            maint.execute("SET ROLE oaf_maint")
            maint.execute(f"SELECT {fn}(%s)", (target,))
            maint.commit()
    finally:
        maint.close()
    for tenant, want in ((target, 0), (other, 1)):
        assert [
            _scalar(seeded, f"SELECT count(*) FROM {t} WHERE tenant_id = %s", (tenant,))  # noqa: S608
            for t in ("m01_identity.teams", "m03_vault.tenant_keys", "oaf.tenant_links")
        ] == [want, want, want], tenant


def test_a_failed_purge_is_offered_again_after_the_unclaimed_ones_and_a_live_tenant_never(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """ "A failure leaves the claim to be retried." A claim whose purge never completed is offered
    again, but only after every unclaimed due tenant, so one tenant that keeps failing cannot
    starve the rest. A schedule row whose tenant is not deleted is never offered at all."""
    stale, fresh, live = (str(uuid.UUID(int=n)) for n in (0x7A, 0x7B, 0x7C))
    _plant_purgeable(seeded, stale, due=True)
    _plant_purgeable(seeded, fresh, due=True)
    seeded.execute(
        "UPDATE m02_tenancy.purge_schedule SET claimed_at = now() - interval '1 hour', "
        "purge_after = now() - interval '5 days' WHERE tenant_id = %s",
        (stale,),
    )
    seeded.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind) VALUES (%s, 'live', 'standard')", (live,)
    )
    seeded.execute(
        "INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after) "
        "VALUES (%s, now() - interval '9 days')",
        (live,),
    )
    seeded.commit()
    maint = _as_maint(fresh_db)
    try:
        order = []
        for _ in range(3):
            order.append(maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone()[0])
            maint.commit()
            maint.execute("SET ROLE oaf_maint")
        assert maint.execute("SELECT oaf.tenant_purge_claimed(%s)", (live,)).fetchone() == (False,)
    finally:
        maint.close()
    # The unclaimed one first, then the stale claim; then the stale one again (oldest claim), and
    # the live tenant on none of the three.
    assert order == [uuid.UUID(fresh), uuid.UUID(stale), uuid.UUID(fresh)]


# ---------------------------------------------- a publisher with buyers (oaf-api#217, A62 A25 A26)


def _delete_self_refused(db: str, tenant: str) -> str:
    with _caller(db, tenant, "session") as conn:
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.delete_current_tenant('w')")
        conn.rollback()
        return _message(caught.value)


def _suspend_in_both_copies(conn: psycopg.Connection, tenant: str) -> None:
    conn.execute(
        "UPDATE m02_tenancy.tenants SET state = 'suspended', suspended_at = now(), "
        "suspended_by = 'publisher' WHERE id = %s",
        (tenant,),
    )
    conn.execute("UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s", (tenant,))
    conn.commit()


def test_a_publisher_with_a_live_buyer_cannot_delete_itself(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """the maintainer, 2026-11-04 (OpenAgenticFramework#194): A62 refuses ``tenant.has_buyers``
    while any
    buyer of the caller is not ``deleted``, a suspended one included, and the refusal writes
    nothing. With the buyer deleted through A61 the identical call deletes the publisher."""
    _owner_of(seeded, PUBLISHER)
    _plant_keys_and_jobs(seeded, BUYER)
    assert _delete_self_refused(fresh_db, PUBLISHER) == "tenant.has_buyers"
    _suspend_in_both_copies(seeded, BUYER)
    assert _delete_self_refused(fresh_db, PUBLISHER) == "tenant.has_buyers"
    assert _deletion(seeded, PUBLISHER)[:2] == ("active", "active")
    assert _lifecycle(seeded, PUBLISHER) == []
    assert _events(seeded, PUBLISHER) == []
    assert (
        _scalar(
            seeded,
            "SELECT count(*) FROM m02_tenancy.purge_schedule WHERE tenant_id = %s",
            (PUBLISHER,),
        )
        == 0
    )
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,))
        conn.commit()
    _delete_self(fresh_db, PUBLISHER)
    assert _deletion(seeded, PUBLISHER)[:2] == ("deleted", "deleted")


def _in_thread(work: Callable[[], object]) -> tuple[threading.Thread, list[object]]:
    out: list[object] = []

    def run() -> None:
        try:
            out.append(work())
        except BaseException as exc:  # noqa: BLE001 -- pytest's Failed too; the test reads it
            out.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, out


def test_a_buyer_created_during_the_publishers_deletion_cannot_slip_past_the_check(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Both orders of A57 ``create_buyer_tenant`` against A62, each held open in its own
    transaction. The two serialise on the publisher's authority row, which each locks before it
    reads anything that decides the outcome.

    * A buyer created first and still uncommitted: the deletion **waits**, and once the buyer
      commits it is refused ``tenant.has_buyers``. A check read before that lock would see no
      live buyer and delete a publisher that has one.
    * A deletion first and still uncommitted: the creation waits, then reads the publisher as
      deleted and is refused, and no child is written.
    """
    _owner_of(seeded, PUBLISHER)
    _plant_keys_and_jobs(seeded, BUYER)
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (BUYER,))
        conn.commit()

    creating = _caller(fresh_db, PUBLISHER, "api_key")
    try:
        creating.execute("SELECT * FROM m02_tenancy.create_buyer_tenant('late', 'en')")
        thread, out = _in_thread(lambda: _delete_self_refused(fresh_db, PUBLISHER))
        thread.join(1.5)
        assert thread.is_alive(), out  # waiting on the authority row, not deciding
        creating.commit()
    finally:
        creating.close()
    thread.join(10)
    assert out == ["tenant.has_buyers"]
    assert _deletion(seeded, PUBLISHER)[:2] == ("active", "active")
    assert _children(seeded, PUBLISHER) == 2

    # The other order, with the late buyer deleted again so the publisher may go.
    late = _scalar(
        seeded,
        "SELECT tenant_id FROM oaf.tenant_links WHERE parent_id = %s AND state <> 'deleted'",
        (PUBLISHER,),
    )
    with _caller(fresh_db, PUBLISHER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (late,))
        conn.commit()

    def create() -> object:
        with _caller(fresh_db, PUBLISHER, "api_key") as conn:
            with pytest.raises(psycopg.errors.RaiseException) as caught:
                conn.execute("SELECT * FROM m02_tenancy.create_buyer_tenant('later', 'en')")
            conn.rollback()
            return _message(caught.value)

    deleting = _caller(fresh_db, PUBLISHER, "session")
    try:
        deleting.execute("SELECT * FROM m02_tenancy.delete_current_tenant('w')")
        thread, out = _in_thread(create)
        thread.join(1.5)
        assert thread.is_alive(), out
        deleting.commit()
    finally:
        deleting.close()
    thread.join(10)
    # A57 reads the publisher as no longer active; it answers that state as tenant.suspended (0002).
    assert out == ["tenant.suspended"]
    assert _deletion(seeded, PUBLISHER)[:2] == ("deleted", "deleted")
    assert _children(seeded, PUBLISHER) == 2  # the two deleted buyers, and no third


def _plant_grants_naming(conn: psycopg.Connection, tenant: str, publisher: str) -> None:
    conn.execute(
        "INSERT INTO m02_tenancy.support_grants (tenant_id, id, publisher_tenant_id, actions, "
        "reason, requested_by, state, duration) VALUES (%s, gen_random_uuid(), %s, "
        "ARRAY['definitions.read'], 'r', 'u', 'requested', interval '1 hour')",
        (tenant, publisher),
    )
    conn.execute(
        "INSERT INTO m02_tenancy.delegations (tenant_id, id, publisher_tenant_id, "
        "installation_id, actions, issued_to, expires_at) VALUES (%s, gen_random_uuid(), %s, "
        "gen_random_uuid(), ARRAY['installation.manage'], 'p', now() + interval '1 hour')",
        (tenant, publisher),
    )
    conn.commit()


def _naming(conn: psycopg.Connection, tenant: str) -> tuple[int, int]:
    """Counted as the cluster administrator: the rows in ``tenant``, by table."""
    return tuple(  # type: ignore[return-value]
        int(_scalar(conn, f"SELECT count(*) FROM {t} WHERE tenant_id = %s", (tenant,)))  # noqa: S608  # type: ignore[arg-type]
        for t in ("m02_tenancy.support_grants", "m02_tenancy.delegations")
    )


def test_the_purge_clears_rows_in_buyers_tenants_that_name_the_publisher_and_no_others(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A26: the purged publisher X's own rows, and the support grants and delegations in tenant B
    that name X, are gone. B has no ``tenants`` row: with A25, a real buyer's rows are gone with
    its own purge before X is offered, so this plants the leftovers M02's rule is about directly.
    B's rows naming another publisher, and every row of tenant Y, keep their counts. Counted as
    the cluster administrator, before as non-zero."""
    x, y = str(uuid.UUID(int=0x7A)), str(uuid.UUID(int=0x7B))
    b = str(uuid.UUID(int=0x7C))
    _plant_purgeable(seeded, x, due=True)
    _plant_purgeable(seeded, y, due=False)
    _plant_grants_naming(seeded, b, x)
    _plant_grants_naming(seeded, b, x)
    _plant_grants_naming(seeded, b, PUBLISHER)
    before_y = _m2_counts(seeded, y)
    assert _naming(seeded, b) == (3, 3)
    maint = _as_maint(fresh_db)
    try:
        assert maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone() == (uuid.UUID(x),)
        maint.execute("SELECT oaf.complete_grace_end_purge(%s)", (x,))
        maint.commit()
    finally:
        maint.close()
    assert _naming(seeded, b) == (1, 1)
    assert (
        _scalar(
            seeded,
            "SELECT count(*) FROM m02_tenancy.support_grants WHERE publisher_tenant_id = %s",
            (x,),
        )
        == 0
    )
    assert _m2_counts(seeded, x) == {
        **dict.fromkeys(M2_TENANT_TABLES, 0),
        "m02_tenancy.outbox": 1,
    }
    assert _m2_counts(seeded, y) == before_y


def test_a_publisher_is_not_offered_for_purge_while_a_buyers_row_still_names_it(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """A25: X is due, and a deleted buyer of X that is not due yet still has its ``tenants`` row,
    so purging X would fail on the foreign key. X is not offered; once the buyer's row is gone
    (its own purge), X is."""
    x, b = str(uuid.UUID(int=0x7A)), str(uuid.UUID(int=0x7D))
    _plant_purgeable(seeded, x, due=True)
    seeded.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id, state, deleted_at, "
        "purge_after) VALUES (%s, 'b', 'buyer', %s, 'deleted', now(), now() + interval '30 days')",
        (b, x),
    )
    seeded.commit()
    maint = _as_maint(fresh_db)
    try:
        assert maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone() == (None,)
        maint.rollback()
        seeded.execute("DELETE FROM m02_tenancy.tenants WHERE id = %s", (b,))
        seeded.commit()
        maint.execute("SET ROLE oaf_maint")
        assert maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone() == (uuid.UUID(x),)
        maint.rollback()
    finally:
        maint.close()


# ------------------------------- a buyer under a deleted publisher (oaf-api#219, A63 and A25)


def _detail(exc: psycopg.Error) -> str:
    return (exc.diag.message_detail or "") if exc.diag else ""


def _live_restore_session(conn: psycopg.Connection, tenant: str) -> None:
    """The buyer's restore session, present and **not** revoked.

    A61 revokes every credential of the buyer it deletes rather than deleting the row, so the
    plain insert of ``_restore_session`` leaves a revoked row behind on a second deletion. A
    revoked credential derives no tenant at all, which A63 refuses as a privilege fault -- the
    right refusal for the wrong reason, and one that would pass a test expecting any refusal.
    """
    conn.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, expires_at) "
        "VALUES (%s, %s, 'session', %s, 'restore', now() + interval '1 hour') "
        "ON CONFLICT (hash) DO UPDATE SET revoked = false, expires_at = EXCLUDED.expires_at",
        (BUYER_RESTORE, tenant, OWNER_USER),
    )
    conn.commit()


def _restore_refusal(db: str, tenant: str) -> tuple[str, str]:
    """A63's refusal as the caller receives it: the code it raised and the reason it named."""
    conn = psycopg.connect(_URLS["oaf_app"](db))
    try:
        conn.execute(SCOPE, (BUYER_RESTORE, tenant))
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            conn.execute("SELECT * FROM m02_tenancy.restore_current_tenant()")
        conn.rollback()
        return _message(caught.value), _detail(caught.value)
    finally:
        conn.close()


def _restore_held(db: str, tenant: str) -> psycopg.Connection:
    """A63, run and **not** committed: the caller keeps the transaction and its row locks."""
    conn = psycopg.connect(_URLS["oaf_app"](db))
    conn.execute(SCOPE, (BUYER_RESTORE, tenant))
    conn.execute("SELECT * FROM m02_tenancy.restore_current_tenant()")
    return conn


def _plant_a63_from(conn: psycopg.Connection, revision: str) -> None:
    """Put back the A63 body of an earlier revision, as the cluster administrator.

    ``CREATE OR REPLACE`` keeps the function's owner and its grants, so the planted body still
    runs as ``oaf_tenancy`` and is still reached through ``oaf_app``'s ``EXECUTE``: the one
    difference from head is the check under test.
    """
    module = importlib.import_module(f"oaf_api.m02_tenancy.migrations.versions.{revision}")
    bodies = getattr(module, "DEFINERS", None) or [
        v for k, v in vars(module).items() if k.isupper() and isinstance(v, str)
    ]
    (body,) = [d for d in bodies if "FUNCTION m02_tenancy.restore_current_tenant(" in d]
    conn.execute(body.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))
    conn.commit()


def _delete_buyer(db: str, buyer: str) -> None:
    with _caller(db, PUBLISHER, "session") as conn:
        conn.execute("SELECT * FROM m02_tenancy.delete_buyer_tenant(%s)", (buyer,))
        conn.commit()


def _publisher_and_deleted_buyer(seeded: psycopg.Connection, fresh_db: str) -> None:
    """The state the path starts from: the publisher has deleted its buyer (A61) and is still
    live itself, so A62's ``tenant.has_buyers`` check will pass."""
    _owner_of(seeded, PUBLISHER, BUYER)
    _plant_keys_and_jobs(seeded, BUYER)
    _delete_buyer(fresh_db, BUYER)
    _live_restore_session(seeded, BUYER)


def _due_now(conn: psycopg.Connection, tenant: str) -> None:
    """Bring a deleted tenant's grace end forward, so A25 would otherwise offer it."""
    conn.execute(
        "UPDATE m02_tenancy.purge_schedule SET purge_after = now() - interval '1 day' "
        "WHERE tenant_id = %s",
        (tenant,),
    )
    conn.commit()


def _claim(db: str) -> object:
    maint = _as_maint(db)
    try:
        offered = maint.execute("SELECT oaf.claim_grace_end_purge()").fetchone()
        maint.rollback()
        assert offered is not None
        return offered[0]
    finally:
        maint.close()


def _held_count(db: str) -> int:
    maint = _as_maint(db)
    try:
        held = maint.execute("SELECT oaf.count_purges_held_by_buyers()").fetchone()
        maint.rollback()
        assert held is not None
        return int(held[0])
    finally:
        maint.close()


def test_a_buyer_is_not_restored_while_its_publisher_is_deleted(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Coordinator ruling 2026-11-05 (oaf-api#219), option A: the sequential path.

    Both halves of the same call on the same buyer. With the publisher live, the buyer's owner
    restores it -- so the refusal below is of the publisher's state and not of every restore.
    Then the buyer is deleted again, the publisher deletes **itself** (A62 passes, because the
    buyer is ``deleted``), and the identical restore inside the buyer's own grace is refused
    ``tenant.invalid_state`` naming ``publisher_deleted``. It writes nothing: the buyer stays
    deleted, keeps its schedule row, and gets no ``restore`` row and no ``restored`` event. Its
    data goes at its own grace end.
    """
    _publisher_and_deleted_buyer(seeded, fresh_db)
    assert _restore(fresh_db, BUYER)[0] == "active"

    _delete_buyer(fresh_db, BUYER)
    _live_restore_session(seeded, BUYER)
    _delete_self(fresh_db, PUBLISHER)
    assert _deletion(seeded, PUBLISHER)[:2] == ("deleted", "deleted")

    assert _restore_refusal(fresh_db, BUYER) == ("tenant.invalid_state", "publisher_deleted")
    assert _deletion(seeded, BUYER)[:2] == ("deleted", "deleted")
    assert [op for op, _ in _lifecycle(seeded, BUYER)] == ["delete", "restore", "delete"]
    assert [e for e, _ in _events(seeded, BUYER)] == [
        "tenancy.tenant.deleted",
        "tenancy.tenant.restored",
        "tenancy.tenant.deleted",
    ]
    assert (
        _scalar(
            seeded,
            "SELECT count(*) FROM m02_tenancy.purge_schedule WHERE tenant_id = %s",
            (BUYER,),
        )
        == 1
    )


def test_control_without_the_parent_check_the_buyer_comes_back_under_a_deleted_publisher(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """The same path against ``0012``'s A63, the body before this change: the residual, measured.

    Without it, "the restore was refused" could mean the check works or that this path was never
    produced. It also measures the second half of the defect: the live buyer's ``tenants`` row
    still names the publisher, so A25 never offers the publisher and its rows outlive its grace
    -- which is what the held count reports.
    """
    _publisher_and_deleted_buyer(seeded, fresh_db)
    _delete_self(fresh_db, PUBLISHER)
    _plant_a63_from(seeded, "0012_deletion_definers")

    assert _restore(fresh_db, BUYER)[0] == "active", "no residual: this proves nothing"
    assert _deletion(seeded, BUYER)[:2] == ("active", "active")
    assert _deletion(seeded, PUBLISHER)[:2] == ("deleted", "deleted")

    _due_now(seeded, PUBLISHER)
    assert _claim(fresh_db) is None
    assert _held_count(fresh_db) == 1


def test_the_held_purge_count_is_the_tenants_a25_passes_over_and_no_others(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """``oaf.count_purges_held_by_buyers()`` against A25's own three conditions.

    A due deleted tenant with no child is offered and not counted; the same tenant with a child
    row is counted and not offered; one whose grace has not ended is neither, and nor is one whose
    ``tenants`` row no longer says ``deleted``. A count that answered every schedule row, or every
    tenant with a child, fails one of these.
    """
    held, free, early = (str(uuid.UUID(int=n)) for n in (0x7A, 0x7B, 0x7C))
    for tenant in (held, free):
        _plant_purgeable(seeded, tenant, due=True)
    _plant_purgeable(seeded, early, due=False)
    assert _held_count(fresh_db) == 0
    for parent in (held, early):
        seeded.execute(
            "INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id) "
            "VALUES (gen_random_uuid(), 'b', 'buyer', %s)",
            (parent,),
        )
    seeded.commit()
    assert _held_count(fresh_db) == 1  # held only: early is not due, free has no child row
    assert _claim(fresh_db) == uuid.UUID(free)

    seeded.execute(
        "UPDATE m02_tenancy.tenants SET state = 'active', deleted_at = NULL, purge_after = NULL "
        "WHERE id = %s",
        (held,),
    )
    seeded.commit()
    assert _held_count(fresh_db) == 0


def test_the_held_purge_count_is_the_maintenance_roles_alone(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Its pinned ``executable_by``: the API's login does not reach it, whatever its credential."""
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT oaf.count_purges_held_by_buyers()")
        conn.rollback()


def test_a_restore_and_its_publishers_deletion_cannot_both_commit(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """Both orders of A63 against A62, each held open in its own transaction on its own
    connection. They serialise on the **publisher's** ``oaf.tenant_links`` row: A62 locks it
    before it looks for live buyers (``0013``, ``0014``) and A63 now locks it before it reads the
    publisher's state.

    * The restore first and still uncommitted: the publisher's deletion **waits**, and once the
      restore commits it is refused ``tenant.has_buyers``.
    * The deletion first and still uncommitted: the restore waits, then reads the publisher as
      deleted and is refused. A63 reading the parent without that lock would see the publisher
      still active and commit a live buyer under a deleted one.
    """
    _publisher_and_deleted_buyer(seeded, fresh_db)

    restoring = _restore_held(fresh_db, BUYER)
    try:
        thread, out = _in_thread(lambda: _delete_self_refused(fresh_db, PUBLISHER))
        thread.join(1.5)
        assert thread.is_alive(), out  # waiting on the publisher's authority row, not deciding
        restoring.commit()
    finally:
        restoring.close()
    thread.join(10)
    assert out == ["tenant.has_buyers"]
    assert _deletion(seeded, PUBLISHER)[:2] == ("active", "active")
    assert _deletion(seeded, BUYER)[:2] == ("active", "active")

    # The other order, with the buyer deleted again so the publisher may go.
    _delete_buyer(fresh_db, BUYER)
    _live_restore_session(seeded, BUYER)
    deleting = _caller(fresh_db, PUBLISHER, "session")
    try:
        deleting.execute("SELECT * FROM m02_tenancy.delete_current_tenant('w')")
        thread, out = _in_thread(lambda: _restore_refusal(fresh_db, BUYER))
        thread.join(1.5)
        assert thread.is_alive(), out
        deleting.commit()
    finally:
        deleting.close()
    thread.join(10)
    assert out == [("tenant.invalid_state", "publisher_deleted")]
    assert _deletion(seeded, PUBLISHER)[:2] == ("deleted", "deleted")
    assert _deletion(seeded, BUYER)[:2] == ("deleted", "deleted")


def test_control_without_the_parent_lock_the_race_commits_both(
    seeded: psycopg.Connection, fresh_db: str
) -> None:
    """The second order above against ``0012``'s A63: it never locks the publisher's row, so it
    does not wait, reads nothing about the publisher's state, and both transactions commit -- a
    live buyer under a deleted publisher. Without this, the test above could be passing on a lock
    taken by one side only, or on no race at all."""
    _publisher_and_deleted_buyer(seeded, fresh_db)
    _plant_a63_from(seeded, "0012_deletion_definers")

    deleting = _caller(fresh_db, PUBLISHER, "session")
    try:
        deleting.execute("SELECT * FROM m02_tenancy.delete_current_tenant('w')")
        thread, out = _in_thread(lambda: _restore(fresh_db, BUYER)[0])
        thread.join(10)
        assert not thread.is_alive(), "the restore waited: this proves nothing"
        assert out == ["active"]
        deleting.commit()
    finally:
        deleting.close()
    assert _deletion(seeded, PUBLISHER)[:2] == ("deleted", "deleted")
    assert _deletion(seeded, BUYER)[:2] == ("active", "active")


# ------------------------------------------------------------- the operator's directory


DIRECTORY_WS = "SELECT * FROM m02_tenancy.operator_workspace_directory(NULL, 50, %s, %s)"
DIRECTORY_USERS = "SELECT * FROM oaf.operator_user_directory(NULL, 50, %s, %s)"


@pytest.fixture
def directory(seeded: psycopg.Connection) -> psycopg.Connection:
    """Memberships across three workspaces, an enrolled factor and one sign-in on record."""
    seeded.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES "
        "(%s, %s, 'owner'), (%s, %s, 'owner'), (%s, %s, 'owner'), (%s, %s, 'viewer')",
        (
            OWNER_USER,
            PUBLISHER,
            OWNER_USER,
            OUTSIDER,
            OPERATOR_USER,
            OPERATOR_WS,
            OPERATOR_USER,
            OUTSIDER,
        ),
    )
    seeded.execute(
        "UPDATE m02_tenancy.tenants SET name = 'Acme Research' WHERE id = %s", (OUTSIDER,)
    )
    seeded.execute(
        "UPDATE m01_identity.users SET email_verified_at = now() WHERE id = %s", (OPERATOR_USER,)
    )
    seeded.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, installation_key_version, "
        "enrolled_at) VALUES (%s, '\\x00', 1, now())",
        (OPERATOR_USER,),
    )
    seeded.execute(
        "INSERT INTO m01_identity.refresh_tokens (hash, user_id, family_id, idle_expires_at, "
        "absolute_expires_at, auth_time, auth_method) VALUES (%s, %s, gen_random_uuid(), "
        "now() + interval '1 day', now() + interval '1 day', "
        "timestamptz '2026-12-01 10:00+00', 'password')",
        ("9" * 64, OPERATOR_USER),
    )
    seeded.commit()
    return seeded


def test_only_an_operator_session_reaches_the_directory(
    directory: psycopg.Connection, fresh_db: str
) -> None:
    """Both directions, for both definers: a workspace owner's session and the operator's own API
    key are refused 42501, and the operator's session reads every workspace and every user."""
    for statement in (DIRECTORY_WS, DIRECTORY_USERS):
        for tenant, kind in ((PUBLISHER, "session"), (OPERATOR_WS, "api_key")):
            with _caller(fresh_db, tenant, kind) as conn:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    conn.execute(statement, (None, None))
                conn.rollback()
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        assert len(conn.execute(DIRECTORY_WS, (None, None)).fetchall()) == 4
        assert len(conn.execute(DIRECTORY_USERS, (None, None)).fetchall()) == 2
        conn.rollback()


def test_the_workspace_directory_counts_members_and_names_owners(
    directory: psycopg.Connection, fresh_db: str
) -> None:
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        rows = {r.id: r for r in _named(conn, DIRECTORY_WS, (None, None))}
        outsider = rows[uuid.UUID(OUTSIDER)]
        assert outsider.name == "Acme Research"
        assert outsider.member_count == 2
        assert outsider.owner_ids == [uuid.UUID(OWNER_USER)]
        assert rows[uuid.UUID(BUYER)].member_count == 0
        assert rows[uuid.UUID(BUYER)].owner_ids == []
        # Search is a case-insensitive substring of the name; ids narrow to those workspaces.
        found = _named(conn, DIRECTORY_WS, ("acme", None))
        assert [r.id for r in found] == [uuid.UUID(OUTSIDER)]
        found = _named(conn, DIRECTORY_WS, (None, [uuid.UUID(BUYER), uuid.UUID(PUBLISHER)]))
        assert sorted(str(r.id) for r in found) == sorted([BUYER, PUBLISHER])
        conn.rollback()


def test_the_user_directory_answers_state_factor_sign_in_and_memberships(
    directory: psycopg.Connection, fresh_db: str
) -> None:
    with _caller(fresh_db, OPERATOR_WS, "session") as conn:
        rows = {r.user_id: r for r in _named(conn, DIRECTORY_USERS, (None, None))}
        op = rows[uuid.UUID(OPERATOR_USER)]
        assert (op.state, op.two_factor_enrolled) == ("active", True)
        assert op.last_sign_in_at is not None and op.last_sign_in_at.year == 2026
        assert sorted((m["workspace_id"], m["role"]) for m in op.memberships) == sorted(
            [(OPERATOR_WS, "owner"), (OUTSIDER, "viewer")]
        )
        owner = rows[uuid.UUID(OWNER_USER)]
        assert (owner.state, owner.two_factor_enrolled, owner.last_sign_in_at) == (
            "unverified",
            False,
            None,
        )
        assert [r.user_id for r in _named(conn, DIRECTORY_USERS, ("OP@EXAMPLE", None))] == [
            uuid.UUID(OPERATOR_USER)
        ]
        assert [
            r.user_id for r in _named(conn, DIRECTORY_USERS, (None, [uuid.UUID(OWNER_USER)]))
        ] == [uuid.UUID(OWNER_USER)]
        conn.rollback()


def test_the_user_directory_answers_no_secret_column(directory: psycopg.Connection) -> None:
    """The declared result shape, so a column added later fails here whatever a call selects."""
    columns = [
        r[0]
        for r in directory.execute(
            "SELECT unnest(p.proargnames[array_length(p.proargtypes, 1) + 1:]) "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'oaf' AND p.proname = 'operator_user_directory'"
        )
    ]
    assert columns == [
        "user_id",
        "name",
        "email",
        "state",
        "created_at",
        "two_factor_enrolled",
        "last_sign_in_at",
        "memberships",
    ]


def _named(conn: psycopg.Connection, statement: str, params: tuple[object, ...]) -> list:  # type: ignore[type-arg]
    cur = conn.cursor(row_factory=namedtuple_row)
    return cur.execute(statement, params).fetchall()
