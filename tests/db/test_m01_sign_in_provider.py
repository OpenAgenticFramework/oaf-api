# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A142 and A134, the sign-in provider check and the writer that asks it (oaf-api#226).

* **A142** ``oaf.is_sign_in_provider_secret(uuid, text)`` (contract M03 section 1): true exactly
  when a row of ``m03_vault.installation_secrets`` with that id has purpose ``sign_in_provider``
  and the name ``sign_in_provider_<provider>`` the route stores it under;
  ``EXECUTE`` to ``oaf_auth_settings_writer`` alone; its body refuses 42501 unless
  ``session_user`` is ``oaf_app`` and the credential in scope is the operator's.
* **A134** ``oaf.write_sign_in_provider(text,text,text,uuid)`` (contract M01 section 2): records one
  provider's configuration beside a handle A142 vouches for, and refuses 22023 otherwise.

**The refusals are asserted as refusals, never as zero rows affected.** Zero rows and a refusal are
different outcomes and only one of them proves the check ran: an ``UPDATE`` whose predicate matched
nothing also writes nothing. Each refusal test asserts the exception, the SQLSTATE and A134's own
message, and *then* that the row is unchanged.

**And the check is measured, not argued.** ``test_a_true_returning_mutation_of_a142_breaks_both_
refusals`` replaces A142's body with ``RETURN true`` and asserts both handle refusals stop refusing.
Without it the refusal tests would pass against an A134 that reads the handle and ignores the
answer.

Credentials are seeded with ``seed_credential`` (ruling I7); ``installation_secrets`` rows are
planted by the cluster administrator, because A142 reads ``id``, ``purpose`` and ``name`` and
nothing sealed.
"""

import uuid
from collections.abc import Callable, Iterator

import psycopg
import pytest
from psycopg import errors
from pydantic import SecretStr

from oaf_api.db.guard.manifest import MAINT
from tests.conftest_seed import SeedCredential, bearer_hash
from tests.dbsupport import admin

from .conftest import Install

T_A = uuid.UUID(int=0x226C)
U_OPERATOR = uuid.UUID(int=0x226A)
U_PLAIN = uuid.UUID(int=0x226B)
MASTER_KEY = "mk-000000000226"
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"

# Spelled as the migration spells it; ``tests/m01/test_sign_in_provider_routes.py`` holds this,
# M3's ``SIGN_IN_PURPOSE`` and the literal inside A142's body together.
SIGN_IN_PURPOSE = "sign_in_provider"
OTHER_PURPOSE = "email_delivery"

A142 = "oaf.is_sign_in_provider_secret"
A142_SIGNATURE = "oaf.is_sign_in_provider_secret(uuid,text)"
A142_OWNER = "oaf_installation_secret_reader"
SETTINGS_WRITER = "oaf_auth_settings_writer"
WRITE = "SELECT oaf.write_sign_in_provider(%s, %s, %s, %s::uuid)"
CLIENT_ID = "cid.apps.example.test"
NOT_VOUCHED = "write_sign_in_provider: not a sign-in provider secret"
INVALID = "write_sign_in_provider: invalid argument"
WALL = "is_sign_in_provider_secret: operator route only"
ISSUER = "https://id.example.test"
# Microsoft names its tenant (0021_login_method_issuer): one tenant id, or an explicit wider
# audience.
TENANT = "00000000-0000-4000-8000-0000000000aa"
MICROSOFT = f"https://login.microsoftonline.com/{TENANT}/v2.0"

Connect = Callable[[str], psycopg.Connection]


@pytest.fixture
def connect(install: Install, fresh_db: str) -> Iterator[Connect]:
    opened: list[psycopg.Connection] = []

    def open_as(role: str) -> psycopg.Connection:
        conn = psycopg.connect(install.url(role, fresh_db))
        opened.append(conn)
        return conn

    yield open_as
    for conn in opened:
        conn.close()


def _scoped(conn: psycopg.Connection, value: SecretStr) -> psycopg.Connection:
    conn.execute(SCOPE, (bearer_hash(value), str(T_A)))
    return conn


def _user(su: psycopg.Connection, user: uuid.UUID, email: str) -> None:
    su.execute(
        "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, %s)",
        (user, email, email.partition("@")[0]),
    )


def _operator(su: psycopg.Connection, seed: SeedCredential) -> SecretStr:
    """A live operator session: the user, M1's ``operators`` row and the credential A46 reads."""
    _user(su, U_OPERATOR, "op@example.test")
    su.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (U_OPERATOR,))
    su.commit()
    return seed("session", T_A, U_OPERATOR)


def _plain(su: psycopg.Connection, seed: SeedCredential) -> SecretStr:
    _user(su, U_PLAIN, "someone@example.test")
    su.commit()
    return seed("session", T_A, U_PLAIN)


def _secret(su: psycopg.Connection, purpose: str, provider: str = "google") -> uuid.UUID:
    """One ``installation_secrets`` row of ``purpose``, with the installation key it references,
    named as ``configureSignInProvider`` names the secret it stores for ``provider``:
    ``sign_in_provider_<provider>``. A row of another purpose gets the same name, so the purpose is
    the only thing that tells it apart."""
    su.execute(
        "INSERT INTO m03_vault.master_keys (key_id, state) VALUES (%s, 'active') "
        "ON CONFLICT DO NOTHING",
        (MASTER_KEY,),
    )
    su.execute(
        "INSERT INTO m03_vault.installation_keys (key_version, master_key_id, wrapped_dek) "
        "VALUES (1, %s, '\\x00') ON CONFLICT DO NOTHING",
        (MASTER_KEY,),
    )
    secret_id = uuid.uuid4()
    su.execute(
        "INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, nonce, "
        "ciphertext) VALUES (%s, %s, %s, 1, %s, '\\x00')",
        (secret_id, f"{SIGN_IN_PURPOSE}_{provider}", purpose, uuid.uuid4().bytes[:12]),
    )
    su.commit()
    return secret_id


def _providers(su: psycopg.Connection) -> dict[str, object]:
    row = su.execute(
        "SELECT sign_in_providers FROM m01_identity.installation_auth_settings"
    ).fetchone()
    su.commit()
    assert row is not None
    providers: dict[str, object] = row[0]
    return providers


def _refused(
    connect: Connect, value: SecretStr, args: tuple[object, ...], exc: type[Exception]
) -> psycopg.Error:
    app = _scoped(connect("oaf_app"), value)
    with pytest.raises(exc) as refused:
        app.execute(WRITE, args)
    app.rollback()
    assert isinstance(refused.value, psycopg.Error)
    return refused.value


# --------------------------------------------------------------------------- A142, the check


def test_is_sign_in_provider_secret_executable_only_by_auth_settings_writer_and_returns_only_a_boolean(  # noqa: E501
    superuser: psycopg.Connection,
) -> None:
    """The grant, read from the catalog both ways, and the shape of what it returns.

    ``proacl`` is read whole, so a grant to anyone besides A134's owner is a failure whoever it is;
    and every login role is asked through ``has_function_privilege``, which follows membership, so
    a login that reached the function through a role it belongs to fails too. ``oaf_app`` is among
    them on purpose: it calls A134, and reaches A142 only through A134's owner.
    """
    grantees = superuser.execute(
        "SELECT pg_get_userbyid(a.grantee) FROM pg_proc p, aclexplode(p.proacl) a "
        "WHERE p.oid = %s::regprocedure AND a.privilege_type = 'EXECUTE' "
        "AND a.grantee <> p.proowner",
        (A142_SIGNATURE,),
    ).fetchall()
    assert grantees == [(SETTINGS_WRITER,)]

    logins = [
        r[0]
        for r in superuser.execute(
            "SELECT rolname FROM pg_roles WHERE rolcanlogin AND NOT rolsuper ORDER BY 1"
        ).fetchall()
    ]
    # The ones the contract names, present so the sweep below is not vacuous.
    assert {"oaf_app", "oaf_auth", "oaf_worker"} <= set(logins), logins
    for role in logins:
        allowed = superuser.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, A142_SIGNATURE)
        ).fetchone()
        # The operator's login reaches it as an inheriting member of the grantee: oaf_maint is a
        # member of every owner role (ADR 0010 point 7a, ruled on oaf-api#134). Every other login
        # must not.
        assert allowed == ((role == MAINT),), role

    shape = superuser.execute(
        "SELECT p.prorettype::regtype::text, p.proretset, p.proallargtypes, p.provolatile, "
        "pg_get_userbyid(p.proowner) FROM pg_proc p WHERE p.oid = %s::regprocedure",
        (A142_SIGNATURE,),
    ).fetchone()
    # One boolean, not a set, no OUT columns; STABLE; owned by the installation-secret reader.
    assert shape == ("boolean", False, None, "s", A142_OWNER)


def test_a142_answers_true_only_for_a_sign_in_provider_secret(
    superuser: psycopg.Connection, connect: Connect, seed_credential: SeedCredential
) -> None:
    """Both directions, under the one session the body admits: ``oaf_app`` with an operator
    credential. A function that answered ``false`` for everything would pass a suite that drove
    only the refusals, and would make every configuration write impossible.

    ``oaf_app`` holds no ``EXECUTE`` on A142, so this test lends it one **in its own database**
    (``fresh_db`` is dropped afterwards; a function ACL is per-database). That is scaffolding to
    reach the body as the contract's caller would, through A134's owner, without going through
    A134 -- whose own refusals would otherwise stand between this test and the answer.
    """
    operator = _operator(superuser, seed_credential)
    mine = _secret(superuser, SIGN_IN_PURPOSE)
    other = _secret(superuser, OTHER_PURPOSE)
    superuser.execute(f"GRANT EXECUTE ON FUNCTION {A142_SIGNATURE} TO oaf_app")
    superuser.commit()

    app = _scoped(connect("oaf_app"), operator)
    for label, handle, provider, expected in (
        ("a sign-in provider secret stored for this provider", mine, "google", True),
        ("the same secret asked about for another provider", mine, "oidc", False),
        ("the same secret with a NULL provider", mine, None, False),
        ("a secret of another purpose", other, "google", False),
        ("a handle matching no row", uuid.uuid4(), "google", False),
        ("NULL", None, "google", False),
    ):
        answer = app.execute(
            f"SELECT {A142}(%s::uuid, %s)",  # noqa: S608
            (handle, provider),
        ).fetchone()
        assert answer == (expected,), label


@pytest.mark.parametrize(
    ("label", "login", "operator_credential"),
    [
        ("oaf_app under a non-operator session", "oaf_app", False),
        ("oaf_auth under the operator's own session", "oaf_auth", True),
        ("oaf_worker under the operator's own session", "oaf_worker", True),
    ],
)
def test_a142_refuses_a_non_operator_credential_and_every_session_but_oaf_app(
    superuser: psycopg.Connection,
    connect: Connect,
    seed_credential: SeedCredential,
    label: str,
    login: str,
    operator_credential: bool,
) -> None:
    """The body's own wall, behind the ``EXECUTE`` grant: 42501 unless ``session_user`` is
    ``oaf_app`` **and** the credential is the operator's. Each half is driven alone -- the right
    login with the wrong credential, and the right credential on another login -- so neither half
    can be deleted with the other still passing.

    The other logins are lent ``EXECUTE`` in this test's own database, so the refusal measured is
    the body's and not the grant's (the grant is ``test_is_sign_in_provider_secret_..._boolean``).
    """
    operator = _operator(superuser, seed_credential)
    plain = _plain(superuser, seed_credential)
    handle = _secret(superuser, SIGN_IN_PURPOSE)
    superuser.execute(f"GRANT EXECUTE ON FUNCTION {A142_SIGNATURE} TO {login}")
    superuser.execute(f"GRANT USAGE ON SCHEMA oaf TO {login}")
    superuser.commit()

    conn = _scoped(connect(login), operator if operator_credential else plain)
    with pytest.raises(errors.InsufficientPrivilege) as refused:
        conn.execute(f"SELECT {A142}(%s::uuid, %s)", (handle, "google"))  # noqa: S608
    conn.rollback()
    assert refused.value.diag.message_primary == WALL, label


def test_a142_refuses_its_own_callers_role_outside_an_oaf_app_session(
    superuser: psycopg.Connection, seed_credential: SeedCredential
) -> None:
    """``SET ROLE`` to A134's owner from the cluster administrator's session holds the grant and an
    operator credential and is still refused: ``session_user`` is the administrator, not
    ``oaf_app``. The grant alone is therefore not what admits a caller.

    **One explicit transaction**, because the administrator's connection is autocommit: a
    transaction-local ``set_config`` issued on its own would end with its own statement, A46 would
    see no credential, and the refusal would come from the operator half of the wall instead of the
    ``session_user`` half this test is named for. The positive control inside the transaction --
    A46 answering ``true`` for the scope just set -- is what rules that out.
    """
    operator = _operator(superuser, seed_credential)
    handle = _secret(superuser, SIGN_IN_PURPOSE)

    with pytest.raises(errors.InsufficientPrivilege) as refused:
        with superuser.transaction():
            superuser.execute(SCOPE, (bearer_hash(operator), str(T_A)))
            is_operator = superuser.execute("SELECT oaf.current_credential_is_operator()")
            assert is_operator.fetchone() == (True,), "the scope is not the operator's"
            superuser.execute(f"SET ROLE {SETTINGS_WRITER}")
            superuser.execute(f"SELECT {A142}(%s::uuid, %s)", (handle, "google"))  # noqa: S608
    # The body's wall and not some other privilege error on the way in: the grant is held here and
    # the credential is the operator's, so only the ``session_user`` check raises this message.
    assert refused.value.diag.message_primary == WALL


# --------------------------------------------------------------------------- A134, the writer


def test_a134_records_the_configuration_and_the_handle_for_an_operator(
    superuser: psycopg.Connection, connect: Connect, seed_credential: SeedCredential
) -> None:
    operator = _operator(superuser, seed_credential)
    google = _secret(superuser, SIGN_IN_PURPOSE, "google")
    oidc = _secret(superuser, SIGN_IN_PURPOSE, "oidc")

    app = _scoped(connect("oaf_app"), operator)
    app.execute(WRITE, ("google", CLIENT_ID, None, google))
    app.execute(WRITE, ("oidc", "o", ISSUER, oidc))
    app.commit()

    # Per provider, not the whole column: configuring the second did not unconfigure the first.
    assert _providers(superuser) == {
        "google": {"client_id": CLIENT_ID, "secret_handle": str(google)},
        "oidc": {"client_id": "o", "issuer": ISSUER, "secret_handle": str(oidc)},
    }

    # And a second write for one provider replaces that provider's entry only.
    again = _secret(superuser, SIGN_IN_PURPOSE)
    # A new transaction, so the scope again: ``set_config(..., true)`` ended with the commit.
    app = _scoped(connect("oaf_app"), operator)
    app.execute(WRITE, ("google", "cid-2", None, again))
    app.commit()
    providers = _providers(superuser)
    assert providers["google"] == {"client_id": "cid-2", "secret_handle": str(again)}
    assert providers["oidc"] == {"client_id": "o", "issuer": ISSUER, "secret_handle": str(oidc)}


def test_a134_refuses_a_non_operator_from_inside_its_own_body(
    superuser: psycopg.Connection, connect: Connect, seed_credential: SeedCredential
) -> None:
    plain = _plain(superuser, seed_credential)
    handle = _secret(superuser, SIGN_IN_PURPOSE)

    refused = _refused(
        connect, plain, ("google", CLIENT_ID, None, handle), errors.InsufficientPrivilege
    )
    assert refused.diag.message_primary == "write_sign_in_provider: operator only"
    assert _providers(superuser) == {}


@pytest.mark.parametrize(
    ("label", "purpose"),
    [
        ("a secret of another purpose", OTHER_PURPOSE),
        ("a handle matching no row", None),
        ("a NULL handle", "null"),
    ],
)
def test_write_sign_in_provider_refuses_unknown_provider_and_non_sign_in_provider_secret(
    superuser: psycopg.Connection,
    connect: Connect,
    seed_credential: SeedCredential,
    label: str,
    purpose: str | None,
) -> None:
    """One refusal for every handle A142 does not vouch for, so an unknown handle and a
    wrong-purpose one are not distinguishable to the caller: a difference between the two would be
    an existence oracle over the installation's secrets.

    Asserted as a refusal -- 22023, with A134's own message for this check, which is not the
    argument checks' message -- and only then as an unchanged row. An unknown provider is the
    second half of the contract's test name and has the argument checks' message.
    """
    operator = _operator(superuser, seed_credential)
    handle: uuid.UUID | None
    if purpose == "null":
        handle = None
    elif purpose is None:
        handle = uuid.uuid4()
    else:
        handle = _secret(superuser, purpose)

    refused = _refused(
        connect, operator, ("google", CLIENT_ID, None, handle), errors.InvalidParameterValue
    )
    # ``message_primary``, not ``str(exc)``: psycopg renders CONTEXT into the latter.
    assert refused.sqlstate == "22023", label
    assert refused.diag.message_primary == NOT_VOUCHED, label
    assert _providers(superuser) == {}, label

    vouched = _secret(superuser, SIGN_IN_PURPOSE)
    for provider in ("github", None):
        refused = _refused(
            connect, operator, (provider, CLIENT_ID, None, vouched), errors.InvalidParameterValue
        )
        assert refused.diag.message_primary == INVALID, provider
    assert _providers(superuser) == {}


def test_sign_in_provider_issuer_required_for_oidc_and_microsoft_refused_for_google(
    superuser: psycopg.Connection, connect: Connect, seed_credential: SeedCredential
) -> None:
    """And a NULL or blank client id, and a blank issuer: each is the argument refusal, checked
    before the handle so a valid handle does not carry an invalid configuration through."""
    operator = _operator(superuser, seed_credential)
    google = _secret(superuser, SIGN_IN_PURPOSE, "google")
    microsoft = _secret(superuser, SIGN_IN_PURPOSE, "microsoft")
    oidc = _secret(superuser, SIGN_IN_PURPOSE, "oidc")

    for label, args in (
        ("oidc with no issuer", ("oidc", CLIENT_ID, None, oidc)),
        ("google with an issuer", ("google", CLIENT_ID, "https://accounts.google.com", google)),
        ("microsoft with no issuer", ("microsoft", CLIENT_ID, None, microsoft)),
        (
            "microsoft not at its tenant",
            ("microsoft", CLIENT_ID, "https://login.example", microsoft),
        ),
        ("oidc with a blank issuer", ("oidc", CLIENT_ID, "  ", oidc)),
        ("a NULL client id", ("google", None, None, google)),
        ("a blank client id", ("google", "  ", None, google)),
    ):
        refused = _refused(connect, operator, args, errors.InvalidParameterValue)
        assert refused.diag.message_primary == INVALID, label
    assert _providers(superuser) == {}

    app = _scoped(connect("oaf_app"), operator)
    app.execute(WRITE, ("microsoft", CLIENT_ID, MICROSOFT, microsoft))
    app.execute(WRITE, ("oidc", CLIENT_ID, ISSUER, oidc))
    app.commit()
    assert set(_providers(superuser)) == {"microsoft", "oidc"}
    assert _providers(superuser)["microsoft"]["issuer"] == MICROSOFT


# Microsoft's tenant rule, beyond the general issuer rule: each passes ``ISSUER_PATTERN`` and is
# refused only because it does not name one tenant or one of the three explicit audiences.
BAD_MICROSOFT = (
    ("no tenant", "https://login.microsoftonline.com/v2.0"),
    ("an uppercase tenant id", f"https://login.microsoftonline.com/{TENANT.upper()}/v2.0"),
    ("a v1 issuer", f"https://sts.windows.net/{TENANT}/"),
    ("another host", f"https://login.example.test/{TENANT}/v2.0"),
    ("a word that is not an audience", "https://login.microsoftonline.com/everyone/v2.0"),
    ("a trailing slash", f"{MICROSOFT}/"),
)
GOOD_MICROSOFT = (
    MICROSOFT,
    "https://login.microsoftonline.com/organizations/v2.0",
    "https://login.microsoftonline.com/consumers/v2.0",
    "https://login.microsoftonline.com/common/v2.0",
)


@pytest.mark.parametrize(("label", "issuer"), BAD_MICROSOFT)
def test_a134_refuses_a_microsoft_issuer_that_names_no_tenant(
    superuser: psycopg.Connection,
    connect: Connect,
    seed_credential: SeedCredential,
    label: str,
    issuer: str,
) -> None:
    operator = _operator(superuser, seed_credential)
    microsoft = _secret(superuser, SIGN_IN_PURPOSE, "microsoft")
    refused = _refused(
        connect, operator, ("microsoft", CLIENT_ID, issuer, microsoft), errors.InvalidParameterValue
    )
    assert refused.diag.message_primary == INVALID, label
    assert _providers(superuser) == {}, label


def test_a134_accepts_a_tenant_and_each_explicit_microsoft_audience(
    superuser: psycopg.Connection, connect: Connect, seed_credential: SeedCredential
) -> None:
    operator = _operator(superuser, seed_credential)
    for issuer in GOOD_MICROSOFT:
        microsoft = _secret(superuser, SIGN_IN_PURPOSE, "microsoft")
        app = _scoped(connect("oaf_app"), operator)
        app.execute(WRITE, ("microsoft", CLIENT_ID, issuer, microsoft))
        app.commit()
        assert _providers(superuser)["microsoft"]["issuer"] == issuer, issuer


# Each a URL ``oaf-auth`` must never fetch discovery from (oaf-api#130). The same list is in
# ``tests/m01/test_sign_in_provider_routes.py``, which drives it through the route.
BAD_ISSUERS = (
    ("plain http", "http://id.example.test"),
    ("a file URL", "file:///etc/passwd"),
    ("userinfo", "https://user:pass@id.example.test"),
    ("userinfo after a port", "https://id.example.test:443@evil.example.test"),
    ("a fragment", "https://id.example.test/#frag"),
    ("a bare host", "id.example.test"),
    ("a scheme with no host", "https://"),
    ("a port with no host", "https://:443"),
    ("whitespace inside", "https://id.example.test/a b"),
    ("a trailing newline", "https://id.example.test\n"),
)
GOOD_ISSUERS = (
    ISSUER,
    "https://login.example.test:8443/tenant-1/v2.0",
    "https://id.example.test/realms/oaf?x=1",
)


@pytest.mark.parametrize(("label", "issuer"), BAD_ISSUERS)
def test_a134_refuses_an_issuer_that_is_not_an_https_url_with_a_host(
    superuser: psycopg.Connection,
    connect: Connect,
    seed_credential: SeedCredential,
    label: str,
    issuer: str,
) -> None:
    """A134's own issuer rule, reached by direct SQL with a handle A142 vouches for, so the only
    thing wrong with each call is the issuer. The argument refusal, and the row unchanged."""
    operator = _operator(superuser, seed_credential)
    oidc = _secret(superuser, SIGN_IN_PURPOSE, "oidc")

    refused = _refused(
        connect, operator, ("oidc", CLIENT_ID, issuer, oidc), errors.InvalidParameterValue
    )
    assert refused.diag.message_primary == INVALID, label
    assert _providers(superuser) == {}, label


def test_a134_accepts_an_https_issuer_with_a_port_a_path_or_a_query(
    superuser: psycopg.Connection, connect: Connect, seed_credential: SeedCredential
) -> None:
    """The other direction, so the refusals above are not a rule that refuses everything."""
    operator = _operator(superuser, seed_credential)
    for issuer in GOOD_ISSUERS:
        oidc = _secret(superuser, SIGN_IN_PURPOSE, "oidc")
        app = _scoped(connect("oaf_app"), operator)
        app.execute(WRITE, ("oidc", CLIENT_ID, issuer, oidc))
        app.commit()
        assert _providers(superuser)["oidc"] == {
            "client_id": CLIENT_ID,
            "issuer": issuer,
            "secret_handle": str(oidc),
        }, issuer


@pytest.mark.parametrize(
    ("label", "provider", "issuer", "stored_for"),
    [
        ("oidc given google's handle", "oidc", ISSUER, "google"),
        ("google given oidc's handle", "google", None, "oidc"),
        ("microsoft given google's handle", "microsoft", MICROSOFT, "google"),
    ],
)
def test_a134_refuses_a_handle_stored_for_another_provider(
    superuser: psycopg.Connection,
    connect: Connect,
    seed_credential: SeedCredential,
    label: str,
    provider: str,
    issuer: str | None,
    stored_for: str,
) -> None:
    """A real ``sign_in_provider`` secret, stored for another provider, is the same refusal as an
    unknown handle: 22023 with the handle message, and nothing written. Without it A134 would record
    Google's client secret as the OIDC provider's, and ``oaf-auth`` would hand one provider's secret
    to another's token endpoint."""
    operator = _operator(superuser, seed_credential)
    handle = _secret(superuser, SIGN_IN_PURPOSE, stored_for)

    refused = _refused(
        connect, operator, (provider, CLIENT_ID, issuer, handle), errors.InvalidParameterValue
    )
    assert refused.sqlstate == "22023", label
    assert refused.diag.message_primary == NOT_VOUCHED, label
    assert _providers(superuser) == {}, label


def test_auth_settings_writer_cannot_write_lifetimes_or_read_vault_tables(
    superuser: psycopg.Connection,
) -> None:
    """A134's owner holds the three sign-in columns and nothing else of the settings row, and no
    privilege at all on any ``m03_vault`` table or on that schema: it reaches a secret's purpose
    only through A142.

    The tables are discovered from the catalog, so a table M3 adds later is covered without this
    list being remembered.
    """
    superuser.execute(f"SET ROLE {SETTINGS_WRITER}")
    for column in (
        "access_token_lifetime",
        "operator_step_up_window",
        "approval_link_lifetime",
        "buyer_first_key_lifetime",
    ):
        with pytest.raises(errors.InsufficientPrivilege):
            superuser.execute(
                f"UPDATE m01_identity.installation_auth_settings SET {column} = DEFAULT"  # noqa: S608
            )
        superuser.rollback()
        superuser.execute(f"SET ROLE {SETTINGS_WRITER}")
    superuser.execute("RESET ROLE")

    tables = [
        r[0]
        for r in superuser.execute(
            "SELECT c.oid::regclass::text FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'm03_vault' AND c.relkind IN ('r', 'p', 'v', 'm') ORDER BY 1"
        ).fetchall()
    ]
    assert "m03_vault.installation_secrets" in tables, tables
    for table in tables:
        held = superuser.execute(
            "SELECT has_table_privilege(%s, %s, "
            "'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')",
            (SETTINGS_WRITER, table),
        ).fetchone()
        assert held == (False,), table
    assert superuser.execute(
        "SELECT has_schema_privilege(%s, 'm03_vault', 'USAGE')", (SETTINGS_WRITER,)
    ).fetchone() == (False,)


# ----------------------------------------------------------------- the negative control


def test_a_true_returning_mutation_of_a142_breaks_both_refusals(
    superuser: psycopg.Connection, connect: Connect, seed_credential: SeedCredential
) -> None:
    """The issue's fourth done-when, run rather than claimed.

    With A142 replaced by ``RETURN true``, A134 must accept a wrong-purpose handle, one stored for
    another provider, and an unknown one. If it still refused them, the refusal tests above would
    be asserting something other than the check -- A134's argument validation, say -- and would
    pass over an A134 that never asks.

    The replacement is made as the function's owner, in this test's own database. A superuser may
    ``SET ROLE`` to any role without being a member, so no role membership -- which is cluster-wide
    and would outlive ``fresh_db`` -- is granted; ``CREATE`` on the schema is per-database and is
    revoked again below.
    """
    operator = _operator(superuser, seed_credential)
    wrong_purpose = _secret(superuser, OTHER_PURPOSE)
    wrong_provider = _secret(superuser, SIGN_IN_PURPOSE, "oidc")
    unknown = uuid.uuid4()

    with admin(superuser.info.dbname) as mutate:
        mutate.execute(f"GRANT CREATE ON SCHEMA oaf TO {A142_OWNER}")
        mutate.execute(f"SET ROLE {A142_OWNER}")
        mutate.execute(
            f"CREATE OR REPLACE FUNCTION {A142}(p_secret uuid, p_provider text) "  # noqa: S608
            "RETURNS boolean "
            "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS "
            "$$ BEGIN RETURN true; END $$"
        )
        mutate.execute("RESET ROLE")
        mutate.execute(f"REVOKE CREATE ON SCHEMA oaf FROM {A142_OWNER}")
        mutate.commit()

    for label, handle in (
        ("a wrong-purpose handle", wrong_purpose),
        ("a handle stored for another provider", wrong_provider),
        ("an unknown handle", unknown),
    ):
        app = _scoped(connect("oaf_app"), operator)
        app.execute(WRITE, ("google", CLIENT_ID, None, handle))
        app.commit()
        assert _providers(superuser)["google"] == {
            "client_id": CLIENT_ID,
            "secret_handle": str(handle),
        }, f"the mutation did not reach A134 for {label}"


# ------------------------------------------------ login_methods.issuer (0021_login_method_issuer)

LINK = (
    "INSERT INTO m01_identity.login_methods (user_id, provider, issuer, subject) "
    "VALUES (%s, %s, %s, %s)"
)
OTHER_ISSUER = "https://other.example.test"
U_THIRD = uuid.UUID(int=0x226D)


def _link_refused(su: psycopg.Connection, params: tuple[object, ...], error: type) -> str:
    """The insert raises ``error``; the constraint it names is returned."""
    with pytest.raises(error) as raised:
        su.execute(LINK, params)
    su.rollback()
    assert raised.value.diag.constraint_name is not None
    return raised.value.diag.constraint_name


@pytest.mark.parametrize("provider", ["google", "microsoft", "oidc"])
def test_a_provider_login_method_with_no_issuer_is_refused(
    superuser: psycopg.Connection, provider: str
) -> None:
    """Every provider but ``password`` names the issuer the subject belongs to; a row without one
    could only ever be matched by ``(provider, subject)``, which is the link ruling 1 forbids."""
    _user(superuser, U_PLAIN, "someone@example.test")
    superuser.commit()
    # The positive control: the same row with an issuer is accepted, so the refusal is the issuer.
    superuser.execute(LINK, (U_PLAIN, provider, ISSUER, "sub-1"))
    superuser.rollback()
    constraint = _link_refused(superuser, (U_PLAIN, provider, None, "sub-1"), errors.CheckViolation)
    assert constraint == "login_methods_issuer_unless_password"


def test_a_password_login_method_names_no_issuer(superuser: psycopg.Connection) -> None:
    _user(superuser, U_PLAIN, "someone@example.test")
    superuser.commit()
    superuser.execute(LINK, (U_PLAIN, "password", None, str(U_PLAIN)))
    superuser.rollback()
    constraint = _link_refused(
        superuser, (U_PLAIN, "password", ISSUER, str(U_PLAIN)), errors.CheckViolation
    )
    assert constraint == "login_methods_issuer_unless_password"


def test_one_subject_under_two_issuers_is_two_login_methods_and_one_issuer_holds_it_once(
    superuser: psycopg.Connection,
) -> None:
    """The key is ``(provider, issuer, subject)``: the same ``sub`` from two issuers belongs to two
    people, and the same triple cannot be linked to a second user."""
    _user(superuser, U_OPERATOR, "op@example.test")
    _user(superuser, U_PLAIN, "someone@example.test")
    _user(superuser, U_THIRD, "third@example.test")
    superuser.execute(LINK, (U_OPERATOR, "oidc", ISSUER, "sub-1"))
    superuser.execute(LINK, (U_PLAIN, "oidc", OTHER_ISSUER, "sub-1"))
    superuser.commit()
    # A third user, so the primary key ``(user_id, provider, subject)`` cannot be what refuses it.
    constraint = _link_refused(
        superuser, (U_THIRD, "oidc", ISSUER, "sub-1"), errors.UniqueViolation
    )
    assert constraint == "login_methods_provider_issuer_subject_key"


def test_a_password_subject_is_still_unique_with_no_issuer(superuser: psycopg.Connection) -> None:
    """``NULLS NOT DISTINCT``: two ``password`` rows with one subject collide although neither has
    an issuer, as they did under ``UNIQUE (provider, subject)``."""
    _user(superuser, U_OPERATOR, "op@example.test")
    _user(superuser, U_PLAIN, "someone@example.test")
    superuser.execute(LINK, (U_OPERATOR, "password", None, "shared"))
    superuser.commit()
    constraint = _link_refused(
        superuser, (U_PLAIN, "password", None, "shared"), errors.UniqueViolation
    )
    assert constraint == "login_methods_provider_issuer_subject_key"
