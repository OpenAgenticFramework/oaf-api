# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Round-0 credential rules: an API key's expiry, and no hash in a duplicate's error."""

import hashlib
import uuid
from collections.abc import Callable
from datetime import timedelta

import psycopg
import pytest

from .conftest import Install

TENANT = str(uuid.UUID(int=0xA))
BUYER = str(uuid.UUID(int=0xB))
USER = str(uuid.UUID(int=0x1))
FAMILY = str(uuid.UUID(int=0xF1))
INSTALLATION = str(uuid.UUID(int=0x100))
SESSION = hashlib.sha256(b"t5-session").hexdigest()
TAKEN = hashlib.sha256(b"t5-already-taken").hexdigest()
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> psycopg.Connection:
    """A member with a refresh family, a live session of tenant A, an installation of A's in
    buyer B, a taken hash."""
    superuser.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, 't5@example.com', 't5')",
        (USER,),
    )
    superuser.execute(
        "INSERT INTO m01_identity.refresh_tokens (hash, user_id, family_id, last_tenant_id, "
        "idle_expires_at, absolute_expires_at, auth_time, auth_method) VALUES (%s, %s, %s, %s, "
        "now() + interval '7 days', now() + interval '30 days', now(), 'password')",
        (hashlib.sha256(b"t5-refresh").hexdigest(), USER, FAMILY, TENANT),
    )
    superuser.execute(
        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'owner')",
        (USER, TENANT),
    )
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, 'session', %s, now() + interval '1 hour')",
        (SESSION, TENANT, USER),
    )
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
        "VALUES (%s, %s, 'job', now() + interval '1 hour')",
        (TAKEN, BUYER),
    )
    superuser.execute(
        "INSERT INTO oaf.installations (installation_id, tenant_id, publisher_tenant_id) "
        "VALUES (%s, %s, %s)",
        (INSTALLATION, BUYER, TENANT),
    )
    return superuser


def _as(install: Install, role: str, db: str) -> psycopg.Connection:
    return psycopg.connect(install.url(role, db))


def test_api_key_credential_expires_exactly_when_the_caller_asked(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The expiry is the caller's, not a constant (oaf-api#16).

    This replaces ``test_api_key_expires_in_90_days``, which asserted the old one-argument form's
    hardcoded ``now() + interval '90 days'``. That constant was the defect: the route wrote the
    caller's expiry to ``api_keys`` and the definer wrote ninety days to the credential, so a key
    created to last an hour stayed usable for ninety days -- and the credential is the half that
    admits a request. The ceiling is asserted below rather than here.
    """
    key = hashlib.sha256(b"t5-new-key").hexdigest()
    with _as(install, "oaf_app", fresh_db) as c:
        c.execute(SCOPE, (SESSION, TENANT))
        c.execute("SELECT oaf.mint_api_key(%s, now() + interval '2 hours')", (key,))
        c.commit()
    row = seeded.execute(
        "SELECT tenant_id::text, expires_at - created_at FROM oaf.credentials WHERE hash = %s",
        (key,),
    ).fetchone()
    assert row is not None
    assert row[0] == TENANT
    # Not 90 days, and not merely "less than a year": the value the caller passed.
    assert timedelta(hours=1, minutes=59) < row[1] < timedelta(hours=2, minutes=1)


@pytest.mark.parametrize(
    ("expiry", "why"),
    [
        ("NULL", "null"),
        ("now() - interval '1 second'", "already past"),
        ("now()", "the boundary itself, which is not in (now, now + 1 year]"),
        ("now() + interval '1 year' + interval '1 second'", "beyond the one-year ceiling"),
    ],
)
def test_api_key_expiry_outside_the_window_is_refused(
    install: Install, fresh_db: str, seeded: psycopg.Connection, expiry: str, why: str
) -> None:
    """``(now, now + 1 year]`` and nothing else, so no route can mint a credential that outlives
    the ceiling ``api_keys`` already carries as a CHECK (oaf-api#16)."""
    key = hashlib.sha256(f"t5-bad-{why}".encode()).hexdigest()
    with _as(install, "oaf_app", fresh_db) as c:
        c.execute(SCOPE, (SESSION, TENANT))
        with pytest.raises(psycopg.errors.InvalidParameterValue):
            c.execute(f"SELECT oaf.mint_api_key(%s, {expiry})", (key,))  # noqa: S608
    # Refused, not merely unused: no credential row was written for that hash.
    assert (
        seeded.execute("SELECT count(*) FROM oaf.credentials WHERE hash = %s", (key,)).fetchone()
    ) == (0,)


def test_api_key_expiry_at_exactly_one_year_is_accepted(
    install: Install, fresh_db: str, seeded: psycopg.Connection
) -> None:
    """The ceiling is inclusive, so the boundary itself is a pass and the second past it is the
    refusal above. Asserted because a ``<`` where the contract says ``<=`` refuses a legitimate key
    and nothing else in this file would notice."""
    key = hashlib.sha256(b"t5-one-year").hexdigest()
    with _as(install, "oaf_app", fresh_db) as c:
        c.execute(SCOPE, (SESSION, TENANT))
        # **Exactly** the boundary. The five-second margin this used to carry made the test
        # non-boundary -- a definer changed from <= to < would refuse a legitimate key and this
        # would still pass -- and the comment justifying the margin was wrong: ``now()`` is the
        # transaction timestamp, so the value passed here and the ``now()`` inside the definer are
        # the same instant and there is no race to avoid (review round 1).
        c.execute("SELECT oaf.mint_api_key(%s, now() + interval '1 year')", (key,))
        c.commit()
    row = seeded.execute(
        "SELECT expires_at - created_at FROM oaf.credentials WHERE hash = %s", (key,)
    ).fetchone()
    assert row is not None and timedelta(days=364) < row[0] <= timedelta(days=365)


@pytest.mark.parametrize(
    ("expires", "allowed"),
    [
        ("now() + interval '1 year'", True),
        ("now() + interval '1 year 1 second'", False),
        ("NULL", False),
    ],
    ids=["one-year", "over-one-year", "never"],
)
def test_api_key_lifetime_is_capped_at_one_year(
    seeded: psycopg.Connection, expires: str, allowed: bool
) -> None:
    """The cap is the table's, so every path that writes a key (the mint functions of later
    tasks included) is held to it."""
    key = hashlib.sha256(expires.encode()).hexdigest()
    insert = (
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
        f"VALUES (%s, %s, 'api_key', {expires})"
    )
    if allowed:
        seeded.execute(insert, (key, TENANT))  # type: ignore[arg-type]
    else:
        with pytest.raises(psycopg.errors.CheckViolation):
            seeded.execute(insert, (key, TENANT))  # type: ignore[arg-type]


def _session(c: psycopg.Connection) -> None:
    c.execute(
        "SELECT oaf.mint_session(%s, %s, %s, %s, now(), 'password')", (USER, TAKEN, TENANT, FAMILY)
    )


def _api_key(c: psycopg.Connection) -> None:
    c.execute(SCOPE, (SESSION, TENANT))
    c.execute("SELECT oaf.mint_api_key(%s, now() + interval '1 day')", (TAKEN,))


def _delegation(c: psycopg.Connection) -> None:
    c.execute(SCOPE, (SESSION, TENANT))
    c.execute("SELECT oaf.mint_delegation(%s, %s)", (TAKEN, INSTALLATION))


@pytest.mark.parametrize(
    ("role", "call"),
    [("oaf_auth", _session), ("oaf_app", _api_key), ("oaf_app", _delegation)],
    ids=["mint_session", "mint_api_key", "mint_delegation"],
)
def test_a_duplicate_hash_is_refused_without_the_hash(
    install: Install,
    fresh_db: str,
    seeded: psycopg.Connection,
    role: str,
    call: Callable[[psycopg.Connection], None],
) -> None:
    with _as(install, role, fresh_db) as c:
        with pytest.raises(psycopg.errors.UniqueViolation) as raised:
            call(c)
    exc = raised.value
    fields = [
        str(exc),
        repr(exc),
        exc.diag.message_primary,
        exc.diag.message_detail,
        exc.diag.message_hint,
        exc.diag.context,
        exc.diag.internal_query,
    ]
    assert exc.diag.message_primary is not None and "already exists" in exc.diag.message_primary
    for field in fields:
        assert TAKEN not in (field or ""), field
        assert TAKEN[:16] not in (field or ""), field
