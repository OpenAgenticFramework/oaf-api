# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Task 22's definers on a real Postgres 16: A94, A129, A130 and A133 (oaf-api#16).

A separate file from ``test_m01_definers.py`` rather than an addition to it: that file is Task 21a's
and over a thousand lines, and two lanes editing one file is the collision this repository's
worktree rule exists to avoid.

Credentials are seeded with ``seed_credential`` (ruling I7). Rows a definer only reads or writes
behind the wall are planted by the cluster administrator, as that file does it.

**The wall is load-bearing here, and this file proves it rather than asserting it.** The ruling on
oaf-api#16 kept A94's owner as ``oaf_minting`` *because* it has no ``BYPASSRLS``, so ``tenant_wall``
confines the definer on the read and the insert alike. That argument was made from the policy's
text; ``test_the_policy_is_evaluated_and_bypassrls_switches_it_off`` measures it, in both
directions.
"""

import uuid
from collections.abc import Iterator
from datetime import timedelta

import psycopg
import pytest
from psycopg import errors
from pydantic import SecretStr

from tests.conftest_seed import SeedCredential, bearer_hash

from .conftest import Install

T_A = uuid.UUID(int=0xA1)
T_B = uuid.UUID(int=0xB1)
U_OWNER = uuid.UUID(int=0x11)
U_VIEWER = uuid.UUID(int=0x12)
U_OTHER = uuid.UUID(int=0x13)
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
ROTATE = "SELECT api_key_id, credential, expires_at FROM oaf.rotate_api_key()"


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


def _user(su: psycopg.Connection, user: uuid.UUID, email: str) -> None:
    su.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, %s)",
        (user, email, email.partition("@")[0]),
    )


def _member(su: psycopg.Connection, user: uuid.UUID, tenant: uuid.UUID, role: str) -> None:
    su.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s)",
        (user, tenant, role),
    )


def _credential_id(su: psycopg.Connection, value: SecretStr) -> uuid.UUID:
    row = su.execute(
        "SELECT credential_id FROM oaf.credentials WHERE hash = %s", (bearer_hash(value),)
    ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _key_row(
    su: psycopg.Connection,
    key_id: uuid.UUID,
    tenant: uuid.UUID,
    *,
    role: str = "admin",
    self_rotating: bool = False,
    lifetime: timedelta = timedelta(days=30),
    name: str = "the buyer's key",
) -> None:
    """The ``api_keys`` row for an already-seeded ``api_key`` credential.

    ``id`` is the credential's ``credential_id`` -- that is the invariant
    ``0001_identity.py:187`` states and ``create_api_key`` implements, and it is what lets A130
    revoke the credential and the row together without a second copy of the key.
    """
    su.execute(
        "INSERT INTO m01_identity.api_keys "
        "(tenant_id, id, name, role, scope, rate_limit, created_at, expires_at, self_rotating) "
        "VALUES (%s, %s, %s, %s, %s, %s, now(), now() + %s, %s)",
        (tenant, key_id, name, role, '{"a": 1}', 300, lifetime, self_rotating),
    )


def _plant_key(
    su: psycopg.Connection,
    seed: SeedCredential,
    tenant: uuid.UUID,
    **kw: object,
) -> tuple[SecretStr, uuid.UUID]:
    value = seed("api_key", tenant, U_OWNER)
    key_id = _credential_id(su, value)
    _key_row(su, key_id, tenant, **kw)  # type: ignore[arg-type]
    return value, key_id


# ------------------------------------------------------------------------------- A94, rotation


def test_rotation_replaces_the_key_and_revokes_the_presenting_one(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    value, key_id = _plant_key(superuser, seed_credential, T_A, self_rotating=True)
    app = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
    row = app.execute(ROTATE).fetchone()
    assert row is not None
    new_id, credential, expires_at = row
    app.commit()

    assert uuid.UUID(str(new_id)) != key_id
    # The successor inherits the name, role, scope and rate limit, and records its predecessor.
    successor = superuser.execute(
        "SELECT name, role, scope, rate_limit, self_rotating, rotated_from, revoked_at "
        "FROM m01_identity.api_keys WHERE id = %s",
        (new_id,),
    ).fetchone()
    assert successor is not None
    assert successor[:5] == ("the buyer's key", "admin", {"a": 1}, 300, True)
    assert uuid.UUID(str(successor[5])) == key_id and successor[6] is None
    # The presenting key is revoked in the same transaction, **row and credential alike** -- and
    # the credential is the half this test did not check until review round 1 pointed at it. A94
    # updated only api_keys.revoked_at, so the rotated-away key went on authenticating until its
    # original expiry: the row said revoked and the credential said live, which is the same defect
    # class as oaf.mint_api_key's hardcoded ninety days, in the migration that fixes it.
    assert superuser.execute(
        "SELECT revoked_at IS NOT NULL FROM m01_identity.api_keys WHERE id = %s", (key_id,)
    ).fetchone() == (True,)
    assert superuser.execute(
        "SELECT revoked FROM oaf.credentials WHERE credential_id = %s", (key_id,)
    ).fetchone() == (True,), "the rotated-away credential is still live at the admission layer"
    # The value is a usable bearer: its hash is the credential's, which is what makes it resolve.
    assert superuser.execute(
        "SELECT credential_id, kind, NOT revoked FROM oaf.credentials WHERE hash = %s",
        (bearer_hash(SecretStr(credential)),),
    ).fetchone() == (new_id, "api_key", True)
    assert expires_at is not None


def test_rotation_caps_the_successor_at_one_year_however_long_the_original_was(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """The successor never outlives the one-year ceiling, whatever the original lifetime was.

    **What this test can and cannot show, corrected in review round 1.** The claim here used to be
    that planting a one-year lifetime gives ``least(now() + lifetime, now() + 1 year)`` something
    to choose. It does not: ``api_keys`` carries
    ``CHECK (expires_at <= created_at + interval '1 year')``, so no source row can hold a lifetime
    the ``least`` would have to clamp, and replacing it with a plain ``now() + lifetime`` passes
    this test unchanged. The ``least`` is unreachable defensive code **given that CHECK**, and
    saying so is better than a test that implies otherwise.

    So this asserts the guarantee that *is* enforceable and does matter: the successor's row and
    its credential agree, and both sit inside the ceiling. A rotation that wrote one expiry to the
    row and another to the credential is exactly the defect found elsewhere in this change, so the
    agreement is the half worth asserting.
    """
    value, _ = _plant_key(
        superuser, seed_credential, T_A, self_rotating=True, lifetime=timedelta(days=365)
    )
    app = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
    row = app.execute(ROTATE).fetchone()
    app.commit()
    assert row is not None
    held = superuser.execute(
        "SELECT k.expires_at - now(), k.expires_at = c.expires_at "
        "  FROM m01_identity.api_keys k "
        "  JOIN oaf.credentials c ON c.credential_id = k.id "
        " WHERE k.id = %s",
        (row[0],),
    ).fetchone()
    assert held is not None
    assert timedelta(days=364) < held[0] <= timedelta(days=365), "outside the one-year ceiling"
    assert held[1] is True, "the successor's row and its credential disagree about the expiry"


def test_an_ordinary_key_cannot_rotate_itself(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """A refusal, not an empty result: ``self_rotating`` is false, so there is nothing to rotate."""
    value, key_id = _plant_key(superuser, seed_credential, T_A, self_rotating=False)
    app = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
    with pytest.raises(errors.NoDataFound):
        app.execute(ROTATE)
    app.rollback()
    # And nothing was written: no successor, and the presenting key is untouched.
    assert superuser.execute("SELECT count(*) FROM m01_identity.api_keys").fetchone() == (1,)
    assert superuser.execute(
        "SELECT revoked_at FROM m01_identity.api_keys WHERE id = %s", (key_id,)
    ).fetchone() == (None,)


def test_rotation_refuses_a_presenting_key_scoped_to_another_tenant(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """The coordinator's first condition on the grant ruling (oaf-api#16, 2026-11-03).

    A key of tenant A presented while the scope says tenant B is **refused**, and the refusal is an
    exception rather than zero rows affected -- those are different outcomes and only one of them
    shows that something checked.
    """
    value, key_id = _plant_key(superuser, seed_credential, T_A, self_rotating=True)
    app = _scoped(connect("oaf_app"), value, T_B)  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute(ROTATE)
    app.rollback()
    assert superuser.execute(
        "SELECT count(*) FROM m01_identity.api_keys WHERE revoked_at IS NOT NULL"
    ).fetchone() == (0,)
    assert superuser.execute(
        "SELECT revoked_at FROM m01_identity.api_keys WHERE id = %s", (key_id,)
    ).fetchone() == (None,)


def test_the_policy_is_evaluated_and_bypassrls_switches_it_off(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """The coordinator's second condition, and the answer is not the one the condition expected.

    The condition asked for a mutation granting ``BYPASSRLS`` to ``oaf_minting`` that makes the
    cross-tenant test above **fail**. It does not, and that is a fact about A94 rather than about
    the test: the body carries its own ``c.tenant_id = current_setting('app.tenant_id')`` predicate,
    so the cross-tenant case is refused before ``api_keys`` is reached at all, whatever the wall is
    doing. A mutation cannot break a check that is not the one doing the work.

    So this measures the wall directly instead, in both directions, which is what the condition was
    protecting:

    * **the policy is evaluated** -- withdraw ``oaf_minting``'s ``EXECUTE`` on the function the
      policy calls and a legitimate rotation stops working, naming that function. If the wall were
      bypassed the policy would never be reached and the rotation would succeed.
    * **``BYPASSRLS`` switches it off** -- with the grant still withdrawn, make the owner bypassing
      and the same rotation succeeds, because the policy is no longer evaluated.

    Together they show the policy is on this path and that the owner's lack of ``BYPASSRLS`` is what
    keeps it there. Which is exactly why the ruling kept ``oaf_minting`` and not ``oaf_crossmint``.

    **The role changes are cluster-wide and committed**, so they are restored in ``finally`` and the
    restoration is asserted. A role is not per-database: left behind, this would silently switch the
    wall off for every later test in this cluster.
    """
    value, _ = _plant_key(superuser, seed_credential, T_A, self_rotating=True)
    try:
        superuser.execute("REVOKE EXECUTE ON FUNCTION oaf.current_tenant() FROM oaf_minting")
        superuser.commit()
        blocked = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
        with pytest.raises(errors.InsufficientPrivilege) as refused:
            blocked.execute(ROTATE)
        blocked.rollback()
        # Named, so this cannot pass because of some other permission problem.
        assert "current_tenant" in str(refused.value)

        superuser.execute("ALTER ROLE oaf_minting BYPASSRLS")
        superuser.commit()
        bypassing = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
        row = bypassing.execute(ROTATE).fetchone()
        bypassing.commit()
        assert row is not None, "with the policy bypassed the rotation should go through"
    finally:
        superuser.execute("ALTER ROLE oaf_minting NOBYPASSRLS")
        superuser.execute("GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO oaf_minting")
        superuser.commit()
    restored = superuser.execute(
        "SELECT rolbypassrls, has_function_privilege('oaf_minting', 'oaf.current_tenant()', "
        "'EXECUTE') FROM pg_roles WHERE rolname = 'oaf_minting'"
    ).fetchone()
    assert restored == (False, True), "the roster was left mutated for every later test"


# ------------------------------------------------------- A129, the operator's second-factor time


def _family(su: psycopg.Connection, user: uuid.UUID, value: SecretStr, *, factor: bool) -> None:
    """A refresh family for ``user``, joined to the session credential, with or without a factor."""
    family = uuid.uuid4()
    su.execute(
        "INSERT INTO m01_identity.refresh_tokens (hash, user_id, family_id, idle_expires_at, "
        "absolute_expires_at, auth_time, auth_method, second_factor_at, second_factor_method) "
        "VALUES (%s, %s, %s, now() + interval '7 days', now() + interval '30 days', now(), "
        "'password', CASE WHEN %s THEN now() END, CASE WHEN %s THEN 'totp' END)",
        (uuid.uuid4().hex + uuid.uuid4().hex, user, family, factor, factor),
    )
    su.execute(
        "UPDATE oaf.credentials SET refresh_family_id = %s WHERE hash = %s",
        (family, bearer_hash(value)),
    )


def test_second_factor_time_is_null_unless_a_live_operator_session_presented_one(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """NULL is every refusal, so no caller can tell them apart (A129).

    The positive case is asserted first: without it, a function that returned NULL unconditionally
    would pass every negative case here.
    """
    _user(superuser, U_OWNER, "op@example.test")
    _user(superuser, U_OTHER, "someone@example.test")
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (U_OWNER,))

    operator = seed_credential("session", T_A, U_OWNER)
    _family(superuser, U_OWNER, operator, factor=True)
    app = _scoped(connect("oaf_app"), operator, T_A)  # type: ignore[operator]
    presented = app.execute("SELECT oaf.current_session_second_factor_at()").fetchone()
    app.rollback()
    assert presented is not None and presented[0] is not None

    unenrolled = seed_credential("session", T_A, U_OWNER)
    _family(superuser, U_OWNER, unenrolled, factor=False)
    not_operator = seed_credential("session", T_A, U_OTHER)
    _family(superuser, U_OTHER, not_operator, factor=True)
    restore = seed_credential("session", T_A, U_OWNER, auth_method="restore")
    _family(superuser, U_OWNER, restore, factor=True)
    not_a_session = seed_credential("api_key", T_A, U_OWNER)
    no_family = seed_credential("session", T_A, U_OWNER)

    for label, value, tenant in (
        ("an operator who never presented a factor", unenrolled, T_A),
        ("a session whose user is not the operator", not_operator, T_A),
        ("a restore session", restore, T_A),
        ("an api_key, not a session", not_a_session, T_A),
        ("a session with no refresh family", no_family, T_A),
        ("the operator's own hash presented for another tenant", operator, T_B),
    ):
        conn = _scoped(connect("oaf_app"), value, tenant)  # type: ignore[operator]
        got = conn.execute("SELECT oaf.current_session_second_factor_at()").fetchone()
        conn.rollback()
        assert got == (None,), label


def test_second_factor_time_ignores_a_revoked_or_superseded_row_of_the_family(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """A129 reads the family's **newest unrevoked** row. A revoked one must not answer for it:
    otherwise logging out and back in without a factor would still look recently stepped up."""
    _user(superuser, U_OWNER, "op@example.test")
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (U_OWNER,))
    value = seed_credential("session", T_A, U_OWNER)
    _family(superuser, U_OWNER, value, factor=True)
    superuser.execute("UPDATE m01_identity.refresh_tokens SET revoked = true")
    app = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
    assert app.execute("SELECT oaf.current_session_second_factor_at()").fetchone() == (None,)
    app.rollback()

    superuser.execute(
        "UPDATE m01_identity.refresh_tokens SET revoked = false, superseded_at = now()"
    )
    app2 = _scoped(connect("oaf_app"), value, T_A)  # type: ignore[operator]
    assert app2.execute("SELECT oaf.current_session_second_factor_at()").fetchone() == (None,)
    app2.rollback()


# -------------------------------------------------------------------------- A130, revoking a key


def test_revoke_takes_the_credential_and_the_row_together(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    _user(superuser, U_OWNER, "owner@example.test")
    _member(superuser, U_OWNER, T_A, "owner")
    session = seed_credential("session", T_A, U_OWNER)
    _, key_id = _plant_key(superuser, seed_credential, T_A, role="viewer")

    app = _scoped(connect("oaf_app"), session, T_A)  # type: ignore[operator]
    assert app.execute("SELECT oaf.revoke_api_key(%s)", (key_id,)).fetchone() == (True,)
    app.commit()
    assert superuser.execute(
        "SELECT revoked_at IS NOT NULL FROM m01_identity.api_keys WHERE id = %s", (key_id,)
    ).fetchone() == (True,)
    assert superuser.execute(
        "SELECT revoked FROM oaf.credentials WHERE credential_id = %s", (key_id,)
    ).fetchone() == (True,)


def test_revoke_answers_false_for_unknown_already_revoked_and_another_tenants_key(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """One ``false`` for all three, so the route's single 404 is not a pretence.

    The other-tenant case is the one that matters, and **the wall is what makes it false, not the
    body.** Measured by a two-step mutation sweep rather than argued:

    * remove A130's own ``tenant_id = caller_tenant`` predicate -- this test still passes, so the
      predicate is not what hides another tenant's row;
    * remove it **and** set ``oaf_key_revoker`` ``BYPASSRLS`` in the roster -- this test fails,
      A130 answering ``true`` because it has just revoked another tenant's key.

    So ``tenant_wall`` is load-bearing here rather than belt-and-braces, and the roster assertion
    in ``test_bootstrap.py`` that this role is ``NOBYPASSRLS`` is what keeps it so. Both mutations
    were reverted and the tree checked byte-identical afterwards.

    Worth contrasting with A94, where the same mutation **cannot** be made to bite: that body
    filters the credential by ``app.tenant_id`` before ``api_keys`` is read at all, so the
    cross-tenant case never reaches the wall. Same table, same policy, two different mechanisms
    doing the confining -- which is why each is tested for the one that actually applies.
    """
    _user(superuser, U_OWNER, "owner@example.test")
    _member(superuser, U_OWNER, T_A, "owner")
    session = seed_credential("session", T_A, U_OWNER)
    _, revoked_id = _plant_key(superuser, seed_credential, T_A)
    superuser.execute(
        "UPDATE m01_identity.api_keys SET revoked_at = now() WHERE id = %s", (revoked_id,)
    )
    elsewhere = seed_credential("api_key", T_B, U_OWNER)
    other_id = _credential_id(superuser, elsewhere)
    _key_row(superuser, other_id, T_B)

    for label, target in (
        ("a key that never existed", uuid.uuid4()),
        ("a key already revoked", revoked_id),
        ("another tenant's key", other_id),
    ):
        app = _scoped(connect("oaf_app"), session, T_A)  # type: ignore[operator]
        assert app.execute("SELECT oaf.revoke_api_key(%s)", (target,)).fetchone() == (False,), label
        app.rollback()
    # And the other tenant's key is untouched, which "false" alone would not establish.
    assert superuser.execute(
        "SELECT revoked_at FROM m01_identity.api_keys WHERE id = %s", (other_id,)
    ).fetchone() == (None,)


def test_revoke_refuses_below_admin_from_inside_the_definer(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """``auth.forbidden``'s SQLSTATE, raised by A130 itself rather than left to the route.

    A refusal and a ``false`` are different answers on purpose: a caller who may not revoke at all
    should learn that, not be told the key is missing.
    """
    _user(superuser, U_VIEWER, "viewer@example.test")
    _member(superuser, U_VIEWER, T_A, "viewer")
    viewer = seed_credential("session", T_A, U_VIEWER)
    _, key_id = _plant_key(superuser, seed_credential, T_A)

    app = _scoped(connect("oaf_app"), viewer, T_A)  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute("SELECT oaf.revoke_api_key(%s)", (key_id,))
    app.rollback()
    assert superuser.execute(
        "SELECT revoked_at FROM m01_identity.api_keys WHERE id = %s", (key_id,)
    ).fetchone() == (None,)


def test_an_api_key_of_admin_role_may_revoke_and_a_viewer_key_may_not(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """The caller's role comes from the key's own row when the caller is a key, not from a
    membership -- an API key has no user whose membership could be read."""
    admin_value, _ = _plant_key(superuser, seed_credential, T_A, role="admin")
    viewer_value, viewer_id = _plant_key(superuser, seed_credential, T_A, role="viewer")
    _, target_id = _plant_key(superuser, seed_credential, T_A, role="viewer")

    app = _scoped(connect("oaf_app"), admin_value, T_A)  # type: ignore[operator]
    assert app.execute("SELECT oaf.revoke_api_key(%s)", (target_id,)).fetchone() == (True,)
    app.commit()

    low = _scoped(connect("oaf_app"), viewer_value, T_A)  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        low.execute("SELECT oaf.revoke_api_key(%s)", (viewer_id,))
    low.rollback()


# ----------------------------------------------------------------------- A133, the sign-up policy


def test_signup_policy_is_written_only_by_an_operator(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    _user(superuser, U_OWNER, "op@example.test")
    _user(superuser, U_OTHER, "someone@example.test")
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (U_OWNER,))
    operator = seed_credential("session", T_A, U_OWNER)
    ordinary = seed_credential("session", T_A, U_OTHER)

    app = _scoped(connect("oaf_app"), operator, T_A)  # type: ignore[operator]
    app.execute("SELECT oaf.write_signup_policy('open', ARRAY['example.com'])")
    app.commit()
    assert superuser.execute(
        "SELECT signup_mode, signup_email_domains FROM m01_identity.installation_auth_settings"
    ).fetchone() == ("open", ["example.com"])

    refused = _scoped(connect("oaf_app"), ordinary, T_A)  # type: ignore[operator]
    with pytest.raises(errors.InsufficientPrivilege):
        refused.execute("SELECT oaf.write_signup_policy('invite_only', ARRAY[]::text[])")
    refused.rollback()
    # Unchanged by the refusal, which "it raised" alone would not establish.
    assert superuser.execute(
        "SELECT signup_mode FROM m01_identity.installation_auth_settings"
    ).fetchone() == ("open",)


def test_signup_policy_accepts_open_with_no_domains_and_refuses_a_blank_one(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential
) -> None:
    """**Open with an empty list is legitimate** -- four phase 1 contract tests set exactly that,
    so a "needs at least one domain" rule would contradict the suite A133 exists to satisfy. What
    is refused is a NULL or unknown mode, a NULL array, and a blank member: a domain list holding
    an empty string matches nothing and would read as a configured restriction.
    """
    _user(superuser, U_OWNER, "op@example.test")
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (U_OWNER,))
    operator = seed_credential("session", T_A, U_OWNER)

    app = _scoped(connect("oaf_app"), operator, T_A)  # type: ignore[operator]
    app.execute("SELECT oaf.write_signup_policy('open', ARRAY[]::text[])")
    app.commit()
    assert superuser.execute(
        "SELECT signup_mode, signup_email_domains FROM m01_identity.installation_auth_settings"
    ).fetchone() == ("open", [])

    for label, call in (
        ("a NULL mode", "oaf.write_signup_policy(NULL, ARRAY['a.com'])"),
        ("an unknown mode", "oaf.write_signup_policy('everyone', ARRAY['a.com'])"),
        ("a NULL array", "oaf.write_signup_policy('open', NULL)"),
        ("a NULL member", "oaf.write_signup_policy('open', ARRAY[NULL]::text[])"),
        ("a blank member", "oaf.write_signup_policy('open', ARRAY['a.com', '  '])"),
    ):
        conn = _scoped(connect("oaf_app"), operator, T_A)  # type: ignore[operator]
        with pytest.raises(errors.InvalidParameterValue) as refused:
            conn.execute(f"SELECT {call}")  # noqa: S608
        conn.rollback()
        # A133's own refusal, named: 22023 from somewhere else would otherwise pass this.
        assert "write_signup_policy: invalid argument" in str(refused.value), label
