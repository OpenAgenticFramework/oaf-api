# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m01_identity.issue_member_reset_token``, driven directly as ``oaf_app`` (oaf-api#232).

The service checks the credential kind, the tenant's state and the caller's role before it opens
this call, so a test that went only through the service would pass against a definer with those
checks deleted. Here the definer is the only thing under test: each refusal is driven with the
arguments that should trip it and **nothing else different**, so deleting that one clause from the
body turns exactly one of these red.

Every refusal is paired with the control that would still pass if the clause refused everyone:
``test_an_owner_may_reset_a_member_of_this_tenant_alone`` is the positive for all three
``reset_link_not_allowed`` halves, and the role test resets an admin before it refuses one.

**The negative controls come first** (class ``WhyThisDefinerExists``): ``oaf_app`` holds no
privilege on ``m01_identity.email_tokens``, ``users``, ``operators`` or ``two_factor``, and none on
``oaf.memberships``. Without those, "the definer answers this" is indistinguishable from "the route
could have answered it itself", and the whole function would be ceremony.
"""

import hashlib
import uuid
from datetime import timedelta

import psycopg
import pytest

from .conftest import Install

OWNER_USER = str(uuid.UUID(int=0x2320))
ADMIN_USER = str(uuid.UUID(int=0x2321))
BUILDER_USER = str(uuid.UUID(int=0x2322))
ALONE_USER = str(uuid.UUID(int=0x2323))
SHARED_USER = str(uuid.UUID(int=0x2324))
OPERATOR_USER = str(uuid.UUID(int=0x2325))
ENROLLED_USER = str(uuid.UUID(int=0x2326))
HALF_ENROLLED_USER = str(uuid.UUID(int=0x2327))
OTHER_OWNER_USER = str(uuid.UUID(int=0x2328))

TENANT = str(uuid.UUID(int=0x2330))
OTHER_TENANT = str(uuid.UUID(int=0x2331))

OWNER_SESSION = "a0" * 32
ADMIN_SESSION = "a1" * 32
BUILDER_SESSION = "a2" * 32
OWNER_API_KEY = "a3" * 32
OTHER_TENANT_SESSION = "a4" * 32

_TENANT_OF = {
    OWNER_SESSION: TENANT,
    ADMIN_SESSION: TENANT,
    BUILDER_SESSION: TENANT,
    OWNER_API_KEY: TENANT,
    OTHER_TENANT_SESSION: OTHER_TENANT,
}

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
# Both arguments cast: an untyped NULL would leave Postgres to infer the parameter type, and
# the NULL-membership case below is one of the refusals under test.
ISSUE = "SELECT * FROM m01_identity.issue_member_reset_token(%s::uuid, %s::text)"
# A real token hash is sha256 hex; the body refuses anything else before it reads a row.
HASH = hashlib.sha256(b"planted-reset-token").hexdigest()
OTHER_HASH = hashlib.sha256(b"planted-reset-token-2").hexdigest()

# Who is a member of what, with the role. The users this fixture plants exist so that one membership
# id each is enough to name every case the body decides.
_MEMBERS = (
    (OWNER_USER, TENANT, "owner"),
    (ADMIN_USER, TENANT, "admin"),
    (BUILDER_USER, TENANT, "builder"),
    (ALONE_USER, TENANT, "builder"),
    (SHARED_USER, TENANT, "builder"),
    (SHARED_USER, OTHER_TENANT, "owner"),  # the same account, another tenant
    (OPERATOR_USER, TENANT, "viewer"),
    (ENROLLED_USER, TENANT, "viewer"),
    (HALF_ENROLLED_USER, TENANT, "viewer"),
    (OTHER_OWNER_USER, OTHER_TENANT, "owner"),
)


@pytest.fixture
def seeded(superuser: psycopg.Connection) -> dict[str, str]:
    """The users, memberships and credentials above; returns each member's membership id by user.

    Planted by the cluster administrator: what is under test is the definer's decision, not how a
    membership gets written, and the rows it reads are behind privileges no test login holds.
    """
    for user in (
        OWNER_USER,
        ADMIN_USER,
        BUILDER_USER,
        ALONE_USER,
        SHARED_USER,
        OPERATOR_USER,
        ENROLLED_USER,
        HALF_ENROLLED_USER,
        OTHER_OWNER_USER,
    ):
        superuser.execute(
            "INSERT INTO m01_identity.users (id, email, name, password_hash) "
            "VALUES (%s, %s, 'Planted', 'planted-argon2-hash')",
            (user, f"{user}@example.test"),
        )
    superuser.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (OPERATOR_USER,))
    superuser.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, installation_key_version, "
        "enrolled_at) VALUES (%s, '\\x00'::bytea, 1, now())",
        (ENROLLED_USER,),
    )
    # An enrolment begun and never confirmed: the row is there and ``enrolled_at`` is NULL, which is
    # what every other M1 read treats as "no second factor" (login's step-up, A139). The control
    # below proves this definer agrees, so the clause cannot drift into refusing an account that
    # nothing actually protects.
    superuser.execute(
        "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, installation_key_version) "
        "VALUES (%s, '\\x00'::bytea, 1)",
        (HALF_ENROLLED_USER,),
    )
    memberships: dict[str, str] = {}
    for user, tenant, role in _MEMBERS:
        row = superuser.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s) "
            "RETURNING id",
            (user, tenant, role),
        ).fetchone()
        assert row is not None
        memberships.setdefault(user, str(row[0]))
        if tenant == TENANT:
            memberships[user] = str(row[0])
    for cred, kind, subject in (
        (OWNER_SESSION, "session", OWNER_USER),
        (ADMIN_SESSION, "session", ADMIN_USER),
        (BUILDER_SESSION, "session", BUILDER_USER),
        (OWNER_API_KEY, "api_key", OWNER_USER),
        (OTHER_TENANT_SESSION, "session", OTHER_OWNER_USER),
    ):
        superuser.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
            "expires_at) VALUES (%s, %s, %s, %s, 'password', now() + interval '1 hour')",
            (cred, _TENANT_OF[cred], kind, subject),
        )
    return memberships


def _connect(install: Install, db: str, role: str, cred: str | None) -> psycopg.Connection:
    """``role`` on ``db`` with ``cred`` presented for the open transaction (not autocommit, so the
    transaction-local scope survives to the call)."""
    conn = psycopg.connect(install.url(role, db))
    if cred is not None:
        conn.execute(SCOPE, (cred, _TENANT_OF[cred]))
    return conn


def _issue(
    install: Install, db: str, cred: str | None, membership: str | None, token_hash: str = HASH
) -> list[tuple[object, ...]]:
    """One call as ``oaf_app``, committed when it succeeds."""
    with _connect(install, db, "oaf_app", cred) as conn:
        rows = conn.execute(ISSUE, (membership, token_hash)).fetchall()
        conn.commit()
        return rows


def _refused(
    install: Install, db: str, cred: str | None, membership: str | None, token_hash: str = HASH
) -> tuple[str | None, str]:
    with pytest.raises(psycopg.Error) as caught:
        _issue(install, db, cred, membership, token_hash)
    exc = caught.value
    return exc.sqlstate, (exc.diag.message_primary or "")


def _all_columns(
    superuser: psycopg.Connection, table: str, schema: str = "m01_identity"
) -> list[str]:
    """Every column of ``schema.table``, sorted: what a table-wide grant reaches."""
    rows = superuser.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = %s ORDER BY 1",
        (schema, table),
    ).fetchall()
    assert rows, f"{schema}.{table} has no columns, so nothing was compared"
    return [str(r[0]) for r in rows]


def _tokens(superuser: psycopg.Connection) -> list[tuple[object, ...]]:
    return superuser.execute(
        "SELECT hash, user_id, purpose, expires_at, used_at FROM m01_identity.email_tokens "
        "ORDER BY hash"
    ).fetchall()


# ------------------------------------------------------- why this definer exists at all


class TestWhyThisDefinerExists:
    """``oaf_app`` can answer none of this itself. Without these, the definer is ceremony."""

    def test_the_api_role_cannot_write_a_reset_token(
        self, install: Install, fresh_db: str, seeded: dict[str, str]
    ) -> None:
        with _connect(install, fresh_db, "oaf_app", OWNER_SESSION) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "INSERT INTO m01_identity.email_tokens (hash, user_id, purpose, expires_at) "
                    "VALUES (%s, %s, 'password_reset', now() + interval '24 hours')",
                    (HASH, ALONE_USER),
                )

    @pytest.mark.parametrize(
        "statement",
        [
            "SELECT 1 FROM oaf.memberships",
            "SELECT 1 FROM m01_identity.users",
            "SELECT 1 FROM m01_identity.operators",
            "SELECT 1 FROM m01_identity.two_factor",
        ],
    )
    def test_the_api_role_cannot_read_the_rows_the_refusal_turns_on(
        self, install: Install, fresh_db: str, statement: str
    ) -> None:
        with _connect(install, fresh_db, "oaf_app", OWNER_SESSION) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)

    def test_the_owner_role_can_neither_log_in_nor_bypass_the_wall(
        self, superuser: psycopg.Connection
    ) -> None:
        row = superuser.execute(
            "SELECT rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = 'oaf_reset_link'"
        ).fetchone()
        assert row == (False, False)

    def test_the_owner_role_holds_only_what_its_body_needs(
        self, superuser: psycopg.Connection
    ) -> None:
        """The role's **whole** table and column ACL, equal to an exact expected set.

        Read from the catalogue and not from the migration text: a grant made in some other
        migration, or carried in by a role membership, would not show up in this one. Written as an
        equality over everything the role holds rather than as a list of privileges it must lack,
        because the claim is the word "only" -- a per-privilege loop can only ever say that the
        pairs somebody thought of are absent, and would pass against a later ``UPDATE`` on
        ``two_factor`` or a ``SELECT`` on ``oaf.credentials``. Nothing else closes this: the guard
        pins roles, policies, schema ``USAGE`` and definers, and pins no table or column privilege
        at all, so this equality is the whole mechanism for the grant list the design rests on.
        """
        # Table-wide grants: the INSERT and the DELETE on email_tokens and the membership read, and
        # nothing else anywhere in the database.
        tables = superuser.execute(
            "SELECT table_schema || '.' || table_name, privilege_type "
            "FROM information_schema.role_table_grants WHERE grantee = 'oaf_reset_link' "
            "ORDER BY 1, 2"
        ).fetchall()
        assert tables == [
            ("m01_identity.email_tokens", "DELETE"),
            ("m01_identity.email_tokens", "INSERT"),
            ("oaf.memberships", "SELECT"),
        ]
        # Every column the role can reach, grouped by table and privilege: its column grants, and
        # the two table-wide grants above, which ``column_privileges`` expands over every column.
        # ``password_hash``, ``disabled_at``, ``email_verified_at``, ``sealed_seed``,
        # ``installation_key_version`` and ``last_used_step`` are absent by being absent from this
        # mapping, which is what makes the assertion exact rather than a spot check.
        #
        # ``email_tokens`` is table-wide **INSERT** on purpose: the body names five columns and the
        # rest take their defaults. The property that matters is next to it: its SELECT there is
        # the three columns the retiring DELETE's WHERE reads (M01 amendment 24) and never
        # ``hash``, so the role cannot read back a hash it wrote. DELETE is a table privilege and
        # ``column_privileges`` does not list it; it is in the table-wide list above.
        # ``oaf.memberships``'s four are its whole column list, read from the catalogue rather than
        # written out, so a column added there does not quietly turn this into a narrower claim
        # than the grant actually makes.
        columns = superuser.execute(
            "SELECT table_schema || '.' || table_name, privilege_type, column_name "
            "FROM information_schema.column_privileges WHERE grantee = 'oaf_reset_link' "
            "ORDER BY 1, 2, 3"
        ).fetchall()
        reach: dict[tuple[str, str], list[str]] = {}
        for table, privilege, column in columns:
            reach.setdefault((table, privilege), []).append(column)
        assert reach == {
            ("m01_identity.email_tokens", "INSERT"): _all_columns(superuser, "email_tokens"),
            ("m01_identity.email_tokens", "SELECT"): ["purpose", "used_at", "user_id"],
            ("m01_identity.operators", "SELECT"): ["user_id"],
            ("m01_identity.two_factor", "SELECT"): ["enrolled_at", "user_id"],
            ("m01_identity.users", "SELECT"): ["email", "id"],
            ("oaf.memberships", "SELECT"): _all_columns(superuser, "memberships", schema="oaf"),
        }
        # And it is a member of nothing, so none of the above can arrive through a grant to
        # another role.
        assert superuser.execute(
            "SELECT count(*) FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member "
            "WHERE m.rolname = 'oaf_reset_link'"
        ).fetchone() == (0,)

    def test_execute_is_the_api_role_s_alone(self, superuser: psycopg.Connection) -> None:
        rows = superuser.execute(
            "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, "
            "aclexplode(p.proacl) a "
            "WHERE n.nspname = 'm01_identity' AND p.proname = 'issue_member_reset_token' "
            "AND a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner ORDER BY 1"
        ).fetchall()
        assert rows == [("oaf_app",)]


# ----------------------------------------------------------------- the decision itself


def test_an_owner_may_reset_a_member_of_this_tenant_alone(
    install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
) -> None:
    """The positive control for every refusal below: this call must go through.

    Also what the service needs back -- the new row's id (the mail key), the user, the address and
    the expiry -- and what lands in the table: the **hash** only, purpose ``password_reset``,
    unused, on the database clock.
    """
    rows = _issue(install, fresh_db, OWNER_SESSION, seeded[ALONE_USER])

    assert len(rows) == 1
    token_id, user_id, email, expires_at = rows[0]
    assert superuser.execute(
        "SELECT hash FROM m01_identity.email_tokens WHERE id = %s", (token_id,)
    ).fetchone() == (HASH,)
    assert str(user_id) == ALONE_USER
    assert email == f"{ALONE_USER}@example.test"
    stored = _tokens(superuser)
    assert len(stored) == 1
    assert stored[0][:3] == (HASH, uuid.UUID(ALONE_USER), "password_reset")
    assert stored[0][4] is None  # unused
    assert stored[0][3] == expires_at
    now = superuser.execute("SELECT now()").fetchone()
    assert now is not None
    assert abs((expires_at - now[0]) - timedelta(hours=24)) < timedelta(minutes=1)


def test_an_admin_may_reset_a_builder(
    install: Install, fresh_db: str, seeded: dict[str, str]
) -> None:
    rows = _issue(install, fresh_db, ADMIN_SESSION, seeded[BUILDER_USER])
    assert [str(rows[0][1])] == [BUILDER_USER]


def test_a_half_finished_enrolment_is_not_an_enrolled_second_factor(
    install: Install, fresh_db: str, seeded: dict[str, str]
) -> None:
    """The control that keeps ``enrolled_at IS NOT NULL`` honest.

    A ``two_factor`` row with no ``enrolled_at`` protects nothing -- login's step-up and A139 both
    read it that way -- so refusing here would lock a member out for a factor they do not have. A
    clause that refused on the row's mere existence would turn this red.
    """
    rows = _issue(install, fresh_db, OWNER_SESSION, seeded[HALF_ENROLLED_USER])
    assert [str(rows[0][1])] == [HALF_ENROLLED_USER]


class TestEachRefusal:
    """One test per clause of the body, each with the same arguments as a passing call but one."""

    def test_a_credential_that_is_not_a_session_is_refused_before_any_row_is_read(
        self, install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
    ) -> None:
        state, _ = _refused(install, fresh_db, OWNER_API_KEY, seeded[ALONE_USER])
        assert state == "42501"
        assert _tokens(superuser) == []

    def test_no_credential_at_all_is_refused(
        self, install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
    ) -> None:
        """``current_credential_kind()`` answers NULL, and ``IS DISTINCT FROM`` refuses it.

        Written as its own test because ``<>`` would have answered NULL here, the ``IF`` would not
        have fired, and an unauthenticated caller would have reached the reads below.
        """
        state, _ = _refused(install, fresh_db, None, seeded[ALONE_USER])
        assert state == "42501"
        assert _tokens(superuser) == []

    @pytest.mark.parametrize("token_hash", ["", "not-a-digest", "A" * 64, "ab" * 31])
    def test_a_hash_that_is_not_a_sha256_digest_is_refused(
        self,
        install: Install,
        fresh_db: str,
        superuser: psycopg.Connection,
        seeded: dict[str, str],
        token_hash: str,
    ) -> None:
        state, _ = _refused(install, fresh_db, OWNER_SESSION, seeded[ALONE_USER], token_hash)
        assert state == "22023"
        assert _tokens(superuser) == []

    def test_a_caller_below_admin_is_refused(
        self, install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
    ) -> None:
        """The definer's own copy of the check the service makes first, read from the credential's
        subject rather than from anything the call claims."""
        assert _refused(install, fresh_db, BUILDER_SESSION, seeded[ALONE_USER]) == (
            "P0001",
            "auth.forbidden",
        )
        assert _tokens(superuser) == []

    def test_an_unknown_and_a_foreign_membership_are_one_answer(
        self, install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
    ) -> None:
        """Two ids, one refusal: the lookup is bounded to ``oaf.current_tenant()``, so the
        function never tells a caller that a membership it cannot see exists. A **malformed** id
        never reaches here -- the service turns it into the same code before it opens the call, and
        ``tests/m01/test_reset_link.py`` is where that half is measured -- so the third case here is
        the one the type still permits: NULL.
        """
        unknown = str(uuid.UUID(int=0x2399))
        for membership in (unknown, seeded[OTHER_OWNER_USER]):
            assert _refused(install, fresh_db, OWNER_SESSION, membership) == (
                "P0001",
                "auth.membership_not_found",
            ), membership
        assert _refused(install, fresh_db, OWNER_SESSION, None) == (
            "22023",
            "issue_member_reset_token: invalid argument",
        )
        assert _tokens(superuser) == []

    def test_the_target_role_must_be_strictly_lower(
        self, install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
    ) -> None:
        """An owner may reset an admin, not another owner and not themselves; an admin may reset a
        builder, not another admin. Each pair is one step of the order, so a comparison using ``>``
        rather than ``>=`` turns the self and same-rank halves red."""
        assert _issue(install, fresh_db, OWNER_SESSION, seeded[ADMIN_USER])  # the control
        for cred, membership in (
            (OWNER_SESSION, seeded[OWNER_USER]),  # themselves
            (ADMIN_SESSION, seeded[ADMIN_USER]),  # themselves
            (ADMIN_SESSION, seeded[OWNER_USER]),  # above them
        ):
            assert _refused(install, fresh_db, cred, membership, OTHER_HASH) == (
                "P0001",
                "auth.role_too_high",
            ), membership
        assert [t[1] for t in _tokens(superuser)] == [uuid.UUID(ADMIN_USER)]

    def test_a_role_outside_the_order_is_refused_rather_than_compared(
        self,
        install: Install,
        fresh_db: str,
        superuser: psycopg.Connection,
        seeded: dict[str, str],
    ) -> None:
        """``array_position`` answers NULL for an unknown role, and ``NULL >= NULL`` is NULL.

        Unreachable while ``oaf.memberships.role`` carries its ``CHECK``, so the control drops that
        constraint to reach it -- which is the only way to measure a fail-closed property rather
        than assert it in a comment. A body comparing the two positions and nothing else leaves the
        ``IF`` unfired here and issues the token.

        The **target** side is what this measures. The body guards the caller's position as well,
        and that half is not reachable even with the constraint gone: the admin check above it has
        already narrowed ``caller_role`` to ``admin`` or ``owner``, both of which are in the order.
        It is one line of belt and braces against a later reorder of the checks, and saying so is
        more honest than a test that pretends to exercise it.
        """
        superuser.execute("ALTER TABLE oaf.memberships DROP CONSTRAINT memberships_role_check")
        superuser.execute(
            "UPDATE oaf.memberships SET role = 'superhero' WHERE id = %s",
            (seeded[ALONE_USER],),
        )

        assert _refused(install, fresh_db, OWNER_SESSION, seeded[ALONE_USER]) == (
            "P0001",
            "auth.role_too_high",
        )
        assert _tokens(superuser) == []

    @pytest.mark.parametrize(
        ("user", "why"),
        [
            (SHARED_USER, "a member of another tenant"),
            (OPERATOR_USER, "the installation operator"),
            (ENROLLED_USER, "a second factor enrolled"),
        ],
    )
    def test_the_target_account_must_be_this_tenants_alone(
        self,
        install: Install,
        fresh_db: str,
        superuser: psycopg.Connection,
        seeded: dict[str, str],
        user: str,
        why: str,
    ) -> None:
        """Each of the three halves of ``auth.reset_link_not_allowed``, on its own.

        Deleting any one clause from the body leaves the other two passing and turns exactly this
        parametrisation red for that user, which is why they are three cases and not one.
        """
        assert _refused(install, fresh_db, OWNER_SESSION, seeded[user]) == (
            "P0001",
            "auth.reset_link_not_allowed",
        ), why
        assert _tokens(superuser) == []


def test_a_refusal_leaves_the_members_existing_tokens_untouched(
    install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
) -> None:
    """A refused call retires nothing: the member's live self-service token still stands.

    The body's DELETE comes after every check, and a refusal raised before or after it aborts the
    whole statement either way -- so this holds by statement atomicity as much as by order. It is
    pinned because it is the user-visible half: an admin who is refused must not have logged the
    member out of a reset they asked for themselves.
    """
    superuser.execute(
        "INSERT INTO m01_identity.email_tokens (hash, user_id, purpose, expires_at) "
        "VALUES (%s, %s, 'password_reset', now() + interval '1 hour')",
        (OTHER_HASH, SHARED_USER),
    )
    _refused(install, fresh_db, OWNER_SESSION, seeded[SHARED_USER])
    assert [t[0] for t in _tokens(superuser)] == [OTHER_HASH]


def test_a_second_link_retires_the_first(
    install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
) -> None:
    """A new reset token deletes the member's older unused ones (M01 section 1, amendment 24).

    The same rule ``requestPasswordReset`` follows, so whichever path minted last holds the only
    live reset for that member: a link an admin handed out and then handed out again cannot be
    redeemed in its first form.
    """
    _issue(install, fresh_db, OWNER_SESSION, seeded[ALONE_USER], HASH)
    _issue(install, fresh_db, OWNER_SESSION, seeded[ALONE_USER], OTHER_HASH)
    assert [t[0] for t in _tokens(superuser)] == [OTHER_HASH]


def test_the_retirement_reaches_only_the_targets_unused_resets(
    install: Install, fresh_db: str, superuser: psycopg.Connection, seeded: dict[str, str]
) -> None:
    """The DELETE's three predicates, each with a row that only that predicate keeps.

    A used reset of the target (``used_at``), an unused verification token of the target
    (``purpose``) and an unused reset of another user (``user_id``) all survive; the target's
    unused reset does not. The role holds DELETE on the whole table, so this is what narrows it.
    """
    planted = {
        "used": (hashlib.sha256(b"used").hexdigest(), ALONE_USER, "password_reset", True),
        "verify": (hashlib.sha256(b"verify").hexdigest(), ALONE_USER, "verify_email", False),
        "other": (hashlib.sha256(b"other").hexdigest(), BUILDER_USER, "password_reset", False),
        "retired": (hashlib.sha256(b"retired").hexdigest(), ALONE_USER, "password_reset", False),
    }
    for token_hash, user, purpose, used in planted.values():
        superuser.execute(
            "INSERT INTO m01_identity.email_tokens (hash, user_id, purpose, expires_at, used_at) "
            "VALUES (%s, %s, %s, now() + interval '1 hour', CASE WHEN %s THEN now() END)",
            (token_hash, user, purpose, used),
        )

    _issue(install, fresh_db, OWNER_SESSION, seeded[ALONE_USER], HASH)

    kept = {t[0] for t in _tokens(superuser)}
    assert kept == {planted[k][0] for k in ("used", "verify", "other")} | {HASH}
