# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A170 ``oaf.current_credential_person()`` on a real Postgres 16 (oaf-orchestrator#61).

The user behind the credential in scope, which M9's creator rule compares so that one person cannot
create a pending action with their API key and answer it from their session. Each test names the
invariant it would catch broken:

* a session answers its user, and a key answers the member who minted it;
* a key with no member behind it answers NULL -- a buyer's first key, a key whose creator left the
  tenant -- so M9 falls back to its subject compare rather than matching a stranger;
* the function takes no argument and reads only the credential in scope, so it cannot be aimed at
  another key: the same key's hash presented under another tenant answers NULL;
* only ``oaf_app`` may execute it.

Credentials are seeded with ``seed_credential`` (ruling I7); key rows and memberships are planted by
the cluster administrator, as ``test_m01_keys_and_operator.py`` does.
"""

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors
from pydantic import SecretStr

from tests.conftest_seed import SeedCredential, bearer_hash

from .conftest import Install

T_A = uuid.UUID(int=0xA170)
T_B = uuid.UUID(int=0xB170)
U_ALICE = uuid.UUID(int=0x1701)
U_BOB = uuid.UUID(int=0x1702)
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
PERSON = "SELECT oaf.current_credential_person()"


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


def _person(conn: psycopg.Connection, value: SecretStr, tenant: uuid.UUID) -> object:
    conn.execute(SCOPE, (bearer_hash(value), str(tenant)))
    row = conn.execute(PERSON).fetchone()
    conn.rollback()
    assert row is not None
    return row[0]


def _user(su: psycopg.Connection, user: uuid.UUID) -> None:
    su.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, %s)",
        (user, f"{user.hex}@example.test", user.hex[:8]),
    )


def _member(su: psycopg.Connection, user: uuid.UUID, tenant: uuid.UUID) -> None:
    su.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'admin')",
        (user, tenant),
    )


def _key(
    su: psycopg.Connection,
    seed: SeedCredential,
    tenant: uuid.UUID,
    created_by: str | None,
    subject: uuid.UUID | None = None,
) -> SecretStr:
    """An ``api_key`` credential and its ``api_keys`` row (``id`` is the ``credential_id``)."""
    value = seed("api_key", tenant, subject)
    row = su.execute(
        "SELECT credential_id FROM oaf.credentials WHERE hash = %s", (bearer_hash(value),)
    ).fetchone()
    assert row is not None
    su.execute(
        "INSERT INTO m01_identity.api_keys "
        "(tenant_id, id, name, role, created_at, expires_at, created_by) "
        "VALUES (%s, %s, 'k', 'admin', now(), now() + interval '30 days', %s)",
        (tenant, row[0], created_by),
    )
    return value


def _usr(user: uuid.UUID) -> str:
    return f"usr_{user.hex}"


@pytest.fixture
def people(superuser: psycopg.Connection) -> None:
    _user(superuser, U_ALICE)
    _user(superuser, U_BOB)
    _member(superuser, U_ALICE, T_A)


def test_a_session_answers_its_user(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential, people: None
) -> None:
    session = seed_credential("session", T_A, U_ALICE)
    app = connect("oaf_app")  # type: ignore[operator]
    assert _person(app, session, T_A) == U_ALICE


def test_a_key_answers_the_member_who_minted_it(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential, people: None
) -> None:
    """The key's own subject is deliberately someone else: the answer is ``created_by``."""
    key = _key(superuser, seed_credential, T_A, _usr(U_ALICE), subject=U_BOB)
    app = connect("oaf_app")  # type: ignore[operator]
    assert _person(app, key, T_A) == U_ALICE


def test_a_key_with_no_member_behind_it_answers_null(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential, people: None
) -> None:
    """A buyer's first key records no creator; a key whose creator is not a member of the key's
    tenant (minted, then the creator left, or a publisher's actor) is no person of this tenant;
    and a ``created_by`` that is not a user id names nobody. None of them may name a person, or a
    stranger's key would be refused as their own action."""
    buyer_first_key = _key(superuser, seed_credential, T_A, None)
    non_member = _key(superuser, seed_credential, T_A, _usr(U_BOB))
    not_a_user = _key(superuser, seed_credential, T_A, "key_" + U_ALICE.hex)
    app = connect("oaf_app")  # type: ignore[operator]
    assert _person(app, buyer_first_key, T_A) is None
    assert _person(app, non_member, T_A) is None
    assert _person(app, not_a_user, T_A) is None


def test_other_kinds_and_no_credential_answer_null(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential, people: None
) -> None:
    app = connect("oaf_app")  # type: ignore[operator]
    for kind in ("run", "job"):
        assert _person(app, seed_credential(kind, T_A, U_ALICE), T_A) is None, kind
    delegation = seed_credential("delegation", T_A, U_ALICE, acting_tenant=T_B)
    assert _person(app, delegation, T_A) is None
    row = app.execute(PERSON).fetchone()
    assert row == (None,)


def test_it_cannot_be_aimed_at_another_key(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential, people: None
) -> None:
    """No argument at all, and the credential is matched on its hash **and** the scoped tenant:
    a key presented under another tenant is nobody, and no overload takes a key or a user."""
    key = _key(superuser, seed_credential, T_A, _usr(U_ALICE))
    app = connect("oaf_app")  # type: ignore[operator]
    assert _person(app, key, T_B) is None
    forms = superuser.execute(
        "SELECT p.pronargs FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
        "WHERE n.nspname = 'oaf' AND p.proname = 'current_credential_person'"
    ).fetchall()
    assert forms == [(0,)]
    with pytest.raises(errors.UndefinedFunction):
        app.execute("SELECT oaf.current_credential_person(%s)", (str(uuid.uuid4()),))
    app.rollback()


def test_only_oaf_app_may_execute_it(
    superuser: psycopg.Connection, connect: object, seed_credential: SeedCredential, people: None
) -> None:
    session = seed_credential("session", T_A, U_ALICE)
    for role in ("oaf_worker", "oaf_auth"):
        conn = connect(role)  # type: ignore[operator]
        conn.execute(SCOPE, (bearer_hash(session), str(T_A)))
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute(PERSON)
        conn.rollback()
