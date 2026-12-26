# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""R21 gate: the ``oaf_tenancy`` cross-tenant definers and support-grant delegations under RLS.

ADR 0014 *Amendments* item 5 is design until this reports; ruling R21 and M02 OQ 4 name it the
first M2 task of phase 1. Builds a scratch install on the given server (the real ``bootstrap()``
and the real ``oaf`` baseline, guarded by the real migrate hook), applies the stand-ins of
``measurements/r21_schema.sql``, seeds tenants and credentials as the administrator, and checks
eight clauses as ``oaf_app`` under ``scoped_transaction``'s scope statement:

1. ``create_buyer_tenant`` (owned by ``oaf_tenancy``), called under a publisher session, writes the
   child under FORCE RLS and its ``lifecycle_ops`` row;
2. it refuses a ``delegation``, ``run``, ``job`` and ``approval_link`` credential (C61);
3. a target equal to the caller's derived tenant is refused (``set_buyer_suspended``);
4. a ``lifecycle_ops`` row of an earlier transaction is refused (``mint_buyer_api_key``);
5. ``mint_delegation_for_grant`` mints only from an approved, unexpired grant, capped at its expiry;
6. that delegation reads the buyer's definitions through the grant-scoped clause, and nothing once
   the grant is revoked or expired;
7. under it the buyer's secrets return zero rows;
8. the guard pins every stand-in, and fails when the kind check is removed.

Every "refused" is matched on the refusing statement's own message, every zero row count is paired
with a reading that shows the same credential can see, so neither a refusal for another reason nor
a dead credential can pass a clause.

Prints exactly one line per clause, ``PASS <n> <name>`` or ``FAIL <n> <name> <detail>``; never a
hash, a bearer or a password. Exit 0 when all eight pass; with ``--control <name>`` (the stand-ins
weakened on purpose), exit 0 only when that control's clause fails with the detail the control
predicts and the other seven pass. A clause that raises prints ``error: <type>...``, which never
satisfies a control. Exit 2 when it could not measure (the server already has the platform's
roles, or setup failed).
Everything it creates is dropped at the end.

    uv run python measurements/r21_tenancy.py [--admin-url URL] [--control NAME]
"""

import argparse
import contextlib
import dataclasses
import hashlib
import io
import os
import re
import sys
import tempfile
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import psycopg
import sqlalchemy as sa
from oaf_kernel.db.migrate import upgrade
from psycopg import sql
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

import oaf_api.db.guard.check as guard_check
from oaf_api.db.bootstrap import bootstrap, roster
from oaf_api.db.guard.manifest import (
    APP,
    CROSSMINT,
    CURRENT_PHASE,
    MANIFEST,
    MINTING,
    OWNER,
    ROLES,
    TENANCY,
    TENANT_WALL,
    DefinerPin,
    Manifest,
    SchemaUsagePin,
    TablePin,
)
from oaf_api.db.guard.migration_text import ModuleScripts, parse_functions

DATABASE = "oaf_r21_measure"
SCHEMA_FILE = Path(__file__).with_name("r21_schema.sql")
SCRATCH_MODULE = "r21_scratch"
SCRATCH = f"{SCRATCH_MODULE}/r21_schema"
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"

CLAUSES = {
    1: "create-buyer-tenant-writes-child-under-force",
    2: "kind-check-refuses-delegation-run-job-approval-link",
    3: "target-equal-to-caller-refused",
    4: "earlier-transaction-lifecycle-row-refused",
    5: "grant-delegation-minted-from-approved-unexpired-grant-only",
    6: "grant-clause-reads-definitions-until-revoked-or-expired",
    7: "grant-delegation-reads-no-secrets",
    8: "guard-pins-stand-ins-and-sees-kind-check-removed",
}


# --------------------------------------------------------------------------------- controls


@dataclasses.dataclass(frozen=True)
class Control:
    block: str  # the "-- r21:<block>" ... "-- r21:end" lines it replaces
    replacement: str
    clause: int  # the clause that must FAIL under it
    detail: str  # ...with a detail this pattern matches from its start (never an "error:" one)


CONTROLS = {
    "no-kind-check": Control("kind-check", "", 2, r"admitted [a-z_,]+$"),
    "target-from-arg": Control(
        "verified-target", "  target := p_tenant;\n", 3, r"target = caller: accepted$"
    ),
    "grant-clause-true": Control(
        "grant-clause",
        "                OR true\n",
        6,
        r"grant (revoked|expired): the delegation still saw [1-9][0-9]* definitions$",
    ),
}
# Only to prove a control is not satisfied by an exception (tests/db/test_r21_measurement.py):
# the clause with this number raises before it measures anything.
FORCE_ERROR_ENV = "R21_FORCE_ERROR_IN_CLAUSE"


def replace_block(text: str, block: str, replacement: str) -> str:
    """``text`` with every ``-- r21:<block>`` ... ``-- r21:end`` span replaced; at least one."""
    pattern = re.compile(rf"^-- r21:{re.escape(block)}\n.*?^-- r21:end\n", re.M | re.S)
    out, n = pattern.subn(lambda _m: replacement, text)
    if n == 0:
        raise ValueError(f"r21_schema.sql has no '-- r21:{block}' block")
    return out


# The policy expressions, as Postgres 16 deparses them under search_path = pg_catalog, pinned by
# hand for the scratch manifest (clean and under grant-clause-true).
_FULL_SCOPE = (
    "(( SELECT oaf.current_credential_kind() AS current_credential_kind) = "
    "ANY (ARRAY['session'::text, 'api_key'::text, 'run'::text]))"
)
DEFINITIONS_POLICY = (
    "((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
    f"({_FULL_SCOPE} OR (cardinality(( SELECT oaf.current_support_grants() AS "
    "current_support_grants)) > 0)))"
)
DEFINITIONS_POLICY_TRUE = (
    f"((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND ({_FULL_SCOPE} OR true))"
)
SECRETS_POLICY = (
    f"((tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND {_FULL_SCOPE})"
)

STANDIN_PINS = (
    DefinerPin(
        signature="oaf.current_support_grants()",
        owner=OWNER,
        executable_by=frozenset({APP}),
        volatility="s",
        phase=1,
        migration=SCRATCH,
    ),
    DefinerPin(
        signature="m02_tenancy.create_buyer_tenant(text,text)",
        owner=TENANCY,
        executable_by=frozenset({APP}),
        volatility="v",
        phase=1,
        migration=SCRATCH,
    ),
    DefinerPin(
        signature="m02_tenancy.set_buyer_suspended(uuid,boolean,text)",
        owner=TENANCY,
        executable_by=frozenset({APP}),
        volatility="v",
        phase=1,
        migration=SCRATCH,
    ),
    DefinerPin(
        signature="oaf.mint_buyer_api_key(uuid)",
        owner=CROSSMINT,
        executable_by=frozenset({APP}),
        volatility="v",
        phase=1,
        migration=SCRATCH,
    ),
    DefinerPin(
        signature="oaf.mint_delegation_for_grant(text,uuid)",
        owner=MINTING,
        executable_by=frozenset({APP}),
        volatility="v",
        phase=1,
        migration=SCRATCH,
    ),
)
# oaf_tenancy derives its caller through these two, so it needs EXECUTE on them.
HELPERS_FOR_TENANCY = ("oaf.current_tenant()", "oaf.current_credential_kind()")


def scratch_manifest(definitions_policy: str) -> Manifest:
    """The product manifest with each stand-in pinned to the scratch schema file."""
    by_sig = {p.signature: p for p in STANDIN_PINS}
    definers: list[DefinerPin] = []
    for pin in MANIFEST.definers:
        if pin.signature in by_sig:
            definers.append(by_sig.pop(pin.signature))
        elif pin.signature in HELPERS_FOR_TENANCY:
            definers.append(dataclasses.replace(pin, executable_by=pin.executable_by | {TENANCY}))
        else:
            definers.append(pin)
    definers.extend(by_sig.values())  # stand-ins with no product pin (the grant helper)
    tables = dict(MANIFEST.tables)
    tables["m02_tenancy.tenants"] = TablePin(policy=TENANT_WALL, migration=SCRATCH)
    tables["m06_agents.definitions"] = TablePin(policy=definitions_policy, migration=SCRATCH)
    tables["m03_vault.secrets"] = TablePin(policy=SECRETS_POLICY, migration=SCRATCH)
    # The scratch schemas grant the application login and the tenancy owner USAGE, as the real
    # module migrations do, so they are declared here beside their tables (oaf-api#186 added the
    # schema-usage pin; without this the guard reports the stand-ins' own grants, correctly).
    # m06_agents has no product pin at all: it exists only in this measurement.
    schema_usage = (
        *MANIFEST.schema_usage,
        SchemaUsagePin(schema="m06_agents", roles=frozenset({APP}), migration=SCRATCH),
    )
    # The two owners' bounds are the grants of ``r21_schema.sql``, on its own tables; the product's
    # (oaf-api#145) describe the grants of the product's migrations, which do not run here.
    write = frozenset({"SELECT", "INSERT", "UPDATE"})
    bounded_roles = {
        **MANIFEST.bounded_roles,
        TENANCY: {
            "m02_tenancy.tenants": write,
            "oaf.tenant_links": write,
            "oaf.lifecycle_ops": frozenset({"SELECT", "INSERT"}),
        },
        CROSSMINT: {
            "oaf.credentials": frozenset({"SELECT", "INSERT"}),
            "oaf.lifecycle_ops": frozenset({"SELECT"}),
            "oaf.tenant_links": frozenset({"SELECT"}),
        },
    }
    standins = {TENANCY, CROSSMINT}
    return dataclasses.replace(
        MANIFEST,
        definers=tuple(definers),
        tables=tables,
        schema_usage=schema_usage,
        bounded_roles=bounded_roles,
        column_bounded_roles={
            r: b for r, b in MANIFEST.column_bounded_roles.items() if r not in standins
        },
        column_bounded_privileges={
            r: b for r, b in MANIFEST.column_bounded_privileges.items() if r not in standins
        },
    )


@contextlib.contextmanager
def reviewed_scratch_text(text: str) -> Iterator[None]:
    """Let the guard read the scratch file as a reviewed migration of module ``r21_scratch``.

    Only the source of the expected text is extended; every comparison is the guard's own.
    """
    real_scripts = guard_check.module_scripts
    real_expected = guard_check.expected_functions

    def module_scripts(module: str) -> ModuleScripts | None:
        if module == SCRATCH_MODULE:
            return ModuleScripts({"r21_schema": (SCHEMA_FILE, ())})
        return real_scripts(module)

    def expected_functions(migration: str) -> Any:
        if migration == SCRATCH:
            return parse_functions(f"R21 = {text!r}\n", SCRATCH)
        return real_expected(migration)

    guard_check.module_scripts = module_scripts  # type: ignore[assignment]
    guard_check.expected_functions = expected_functions  # type: ignore[assignment]
    try:
        yield
    finally:
        guard_check.module_scripts = real_scripts  # type: ignore[assignment]
        guard_check.expected_functions = real_expected  # type: ignore[assignment]


# ---------------------------------------------------------------------------------- fixture


def h(label: str) -> str:
    return hashlib.sha256(f"r21-{label}".encode()).hexdigest()


def uid(n: int) -> str:
    return str(uuid.UUID(int=n))


P, Q, B, B2 = uid(0xA), uid(0xB), uid(0xB1), uid(0xB2)  # publishers P, Q; P's buyers B, B2
USER = uid(0x1)
INSTALLATION = uid(0x100)
GRANT_SHORT, GRANT_LONG, GRANT_CLAUSE7 = uid(0x6001), uid(0x6002), uid(0x6007)
BAD_GRANTS = {
    "requested": uid(0x6101),
    "rejected": uid(0x6102),
    "revoked": uid(0x6103),
    "expired-state": uid(0x6104),
    "approved-but-past-expiry": uid(0x6105),
    "another-publisher's": uid(0x6106),
}
REFUSED_KINDS = ("delegation", "run", "job", "approval_link")


def seed(admin: psycopg.Connection) -> None:
    """Tenants, links, credentials, grants and rows, written by the administrator."""
    tenants = ((P, None, True), (Q, None, True), (B, P, False), (B2, P, False))
    for tenant, parent, publisher in tenants:
        admin.execute(
            "INSERT INTO m02_tenancy.tenants (tenant_id, parent_id, name, language) "
            "VALUES (%s, %s, %s, 'en')",
            (tenant, parent, f"tenant {tenant[-4:]}"),
        )
        admin.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, parent_id, state, is_publisher) "
            "VALUES (%s, %s, 'active', %s)",
            (tenant, parent, publisher),
        )
    creds: list[tuple[str, str, str, str | None]] = [
        (h("p-session"), P, "session", None),
        (h("p-api-key"), P, "api_key", None),
        (h("b-session"), B, "session", None),
        # Every refused kind is a live credential whose tenant is the publisher P itself, so P's
        # publisher status cannot be what refuses it: only the kind check can.
        (h("p-delegation"), P, "delegation", Q),
        (h("p-run"), P, "run", None),
        (h("p-job"), P, "job", None),
        (h("p-approval_link"), P, "approval_link", None),
    ]
    for hash_, tenant, kind, acting in creds:
        admin.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, subject_id, "
            "expires_at) VALUES (%s, %s, %s, %s, %s, now() + interval '1 hour')",
            (hash_, tenant, kind, acting, USER if kind == "session" else None),
        )
    admin.execute(
        "INSERT INTO oaf.installations (installation_id, tenant_id, publisher_tenant_id) "
        "VALUES (%s, %s, %s)",
        (INSTALLATION, B, P),
    )
    grants = [
        (GRANT_SHORT, B, P, "approved", "5 minutes"),
        (GRANT_LONG, B, P, "approved", "2 hours"),
        (GRANT_CLAUSE7, B, P, "approved", "1 hour"),
        (BAD_GRANTS["requested"], B, P, "requested", "1 hour"),
        (BAD_GRANTS["rejected"], B, P, "rejected", "1 hour"),
        (BAD_GRANTS["revoked"], B, P, "revoked", "1 hour"),
        (BAD_GRANTS["expired-state"], B, P, "expired", "1 hour"),
        (BAD_GRANTS["approved-but-past-expiry"], B, P, "approved", "-1 second"),
        (BAD_GRANTS["another-publisher's"], B, Q, "approved", "1 hour"),
    ]
    for grant_id, buyer, publisher, state, lifetime in grants:
        admin.execute(
            "INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state, "
            "expires_at) VALUES (%s, %s, %s, %s, now() + %s::interval)",
            (grant_id, buyer, publisher, state, lifetime),
        )
    for tenant, n in ((B, 3), (B2, 2), (P, 4)):
        for i in range(n):
            admin.execute(
                "INSERT INTO m06_agents.definitions (tenant_id, name) VALUES (%s, %s)",
                (tenant, f"definition {i}"),
            )
    for tenant, n in ((B, 2), (P, 1)):
        for i in range(n):
            admin.execute(
                "INSERT INTO m03_vault.secrets (tenant_id, name, ciphertext) "
                "VALUES (%s, %s, '\\x00')",
                (tenant, f"secret {i}"),
            )


# ---------------------------------------------------------------------------------- clauses


class ClauseFailed(Exception):
    pass


@dataclasses.dataclass
class Env:
    admin: psycopg.Connection  # the administrator on the scratch database, autocommit
    app_url: str
    owner_url: str
    admin_db_url: str
    applied_text: str
    clean_text: str
    definitions_policy: str


def scalar(conn: psycopg.Connection, query: str, params: tuple[Any, ...] = ()) -> Any:
    row = conn.execute(query, params).fetchone()
    if row is None:
        raise ClauseFailed(f"no row from {query.split()[0]}")
    return row[0]


def refusal(
    conn: psycopg.Connection, credential: tuple[str, str], query: str, params: tuple[Any, ...]
) -> str | None:
    """Run ``query`` scoped as ``credential`` and roll back. The refusal's message, or ``None``
    when the statement succeeded (so a wrong success leaves nothing behind)."""
    try:
        conn.execute(SCOPE, credential)
        conn.execute(query, params).fetchall()
    except psycopg.errors.InsufficientPrivilege as exc:
        conn.rollback()
        return exc.diag.message_primary or ""
    conn.rollback()
    return None


def expect_refused(
    conn: psycopg.Connection,
    credential: tuple[str, str],
    query: str,
    params: tuple[Any, ...],
    message: str,
    what: str,
) -> None:
    got = refusal(conn, credential, query, params)
    if got is None:
        raise ClauseFailed(f"{what}: accepted")
    if message not in got:
        raise ClauseFailed(f"{what}: refused for another reason ({got})")


def clause_1(env: Env) -> None:
    with psycopg.connect(env.app_url) as c:
        c.execute(SCOPE, (h("p-session"), P))
        row = c.execute(
            "SELECT new_tenant_id::text, new_lifecycle_id::text "
            "FROM m02_tenancy.create_buyer_tenant('Acme', 'en')"
        ).fetchone()
        if row is None:
            raise ClauseFailed("create_buyer_tenant returned no row")
        child, lifecycle = row
        visible = scalar(c, "SELECT count(*) FROM m02_tenancy.tenants")
        child_visible = scalar(
            c, "SELECT count(*) FROM m02_tenancy.tenants WHERE tenant_id = %s", (child,)
        )
        c.commit()
    if (visible, child_visible) != (1, 0):
        raise ClauseFailed(
            f"the caller sees {visible} tenants rows and {child_visible} of the child "
            "(expected 1 and 0: the wall)"
        )
    forced = scalar(
        env.admin,
        "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
        "WHERE oid = 'm02_tenancy.tenants'::regclass",
    )
    if not forced:
        raise ClauseFailed("m02_tenancy.tenants is not under ENABLE + FORCE")
    tenants = env.admin.execute(
        "SELECT parent_id::text, state FROM m02_tenancy.tenants WHERE tenant_id = %s", (child,)
    ).fetchall()
    links = env.admin.execute(
        "SELECT parent_id::text, state FROM oaf.tenant_links WHERE tenant_id = %s", (child,)
    ).fetchall()
    ops = env.admin.execute(
        'SELECT target_tenant_id::text, op, "by" FROM oaf.lifecycle_ops WHERE id = %s',
        (lifecycle,),
    ).fetchall()
    if tenants != [(P, "active")]:
        raise ClauseFailed(f"tenants row of the child: {tenants}")
    if links != [(P, "active")]:
        raise ClauseFailed(f"tenant_links row of the child: {links}")
    if ops != [(child, "create", "publisher")]:
        raise ClauseFailed(f"lifecycle_ops row: {ops}")
    owner = scalar(
        env.admin,
        "SELECT pg_get_userbyid(proowner) FROM pg_proc "
        "WHERE oid = 'm02_tenancy.create_buyer_tenant(text,text)'::regprocedure",
    )
    if owner != TENANCY:
        raise ClauseFailed(f"create_buyer_tenant is owned by {owner}")


CREATE = "SELECT * FROM m02_tenancy.create_buyer_tenant('Refused', 'en')"


def clause_2(env: Env) -> None:
    with psycopg.connect(env.app_url) as c:
        admitted = [k for k in REFUSED_KINDS if refusal(c, (h(f"p-{k}"), P), CREATE, ()) is None]
        if admitted:
            raise ClauseFailed(f"admitted {','.join(admitted)}")
        for k in REFUSED_KINDS:
            expect_refused(c, (h(f"p-{k}"), P), CREATE, (), "credential kind not admitted", k)
        # The same tenant's full-scope kinds are admitted (rolled back): the refusals are the kind.
        for k in ("session", "api_key"):
            if (got := refusal(c, (h(f"p-{k.replace('_', '-')}"), P), CREATE, ())) is not None:
                raise ClauseFailed(f"{k} refused too ({got})")


SUSPEND = "SELECT m02_tenancy.set_buyer_suspended(%s, true, 'r21')"


def clause_3(env: Env) -> None:
    with psycopg.connect(env.app_url) as c:
        expect_refused(
            c, (h("p-session"), P), SUSPEND, (P,), "not a buyer of the caller", "target = caller"
        )
        c.execute(SCOPE, (h("p-session"), P))
        target = scalar(c, SUSPEND, (B,))
        c.commit()
    state = scalar(env.admin, "SELECT state FROM oaf.tenant_links WHERE tenant_id = %s", (B,))
    env.admin.execute(
        "UPDATE oaf.tenant_links SET state = 'active', suspended_by = NULL WHERE tenant_id = %s",
        (B,),
    )
    env.admin.execute(
        "UPDATE m02_tenancy.tenants SET state = 'active', suspended_by = NULL WHERE tenant_id = %s",
        (B,),
    )
    if str(target) != B or state != "suspended":
        raise ClauseFailed(f"the caller's own buyer was not suspended (state {state})")


MINT_KEY = "SELECT oaf.mint_buyer_api_key(%s)"


def clause_4(env: Env) -> None:
    with psycopg.connect(env.app_url) as c:
        c.execute(SCOPE, (h("p-session"), P))
        row = c.execute(
            "SELECT new_tenant_id::text, new_lifecycle_id FROM "
            "m02_tenancy.create_buyer_tenant('Earlier', 'en')"
        ).fetchone()
        c.commit()
        if row is None:
            raise ClauseFailed("create_buyer_tenant returned no row")
        earlier_child, earlier = row
        expect_refused(
            c,
            (h("p-session"), P),
            MINT_KEY,
            (earlier,),
            "not a create row of this transaction",
            "earlier transaction's row",
        )
        # The same call on a row of its own transaction is accepted.
        c.execute(SCOPE, (h("p-session"), P))
        row = c.execute(
            "SELECT new_tenant_id::text, new_lifecycle_id FROM "
            "m02_tenancy.create_buyer_tenant('Same', 'en')"
        ).fetchone()
        if row is None:
            raise ClauseFailed("create_buyer_tenant returned no row")
        same_child, same = row
        bearer = scalar(c, MINT_KEY, (same,))
        c.commit()
    keys = env.admin.execute(
        "SELECT tenant_id::text, expires_at - created_at = interval '90 days' "
        "FROM oaf.credentials WHERE kind = 'api_key' AND tenant_id = ANY(%s::uuid[])",
        ([earlier_child, same_child],),
    ).fetchall()
    if keys != [(same_child, True)]:
        raise ClauseFailed(f"buyer keys: {len(keys)} (expected one, on the same-transaction child)")
    if hashlib.sha256(str(bearer).encode()).hexdigest() != scalar(
        env.admin,
        "SELECT hash FROM oaf.credentials WHERE kind = 'api_key' AND tenant_id = %s",
        (same_child,),
    ):
        raise ClauseFailed("the returned key does not match the stored key")


MINT_DELEGATION = "SELECT oaf.mint_delegation_for_grant(%s, %s)"


def mint_for_grant(env: Env, label: str, grant: str) -> str:
    with psycopg.connect(env.app_url) as c:
        c.execute(SCOPE, (h("p-session"), P))
        buyer = scalar(c, MINT_DELEGATION, (h(label), grant))
        c.commit()
    return str(buyer)


def clause_5(env: Env) -> None:
    with psycopg.connect(env.app_url) as c:
        for name, grant in BAD_GRANTS.items():
            expect_refused(
                c,
                (h("p-session"), P),
                MINT_DELEGATION,
                (h(f"d5-{name}"), grant),
                "no approved, unexpired grant",
                f"{name} grant",
            )
    if mint_for_grant(env, "d5-short", GRANT_SHORT) != B:
        raise ClauseFailed("the short grant's delegation is not for the buyer")
    if mint_for_grant(env, "d5-long", GRANT_LONG) != B:
        raise ClauseFailed("the long grant's delegation is not for the buyer")
    rows = {
        r[0]: r[1:]
        for r in env.admin.execute(
            "SELECT g.support_grant_id::text, c.tenant_id::text, c.acting_tenant_id::text, "
            "c.kind, c.expires_at = s.expires_at, c.expires_at <= s.expires_at, "
            "c.expires_at - c.created_at "
            "FROM oaf.credentials c JOIN oaf.credential_grants g ON g.credential_hash = c.hash "
            "JOIN oaf.support_grant_links s ON s.grant_id = g.support_grant_id "
            "WHERE c.hash = ANY(%s)",
            ([h("d5-short"), h("d5-long"), *(h(f"d5-{n}") for n in BAD_GRANTS)],),
        ).fetchall()
    }
    if set(rows) != {GRANT_SHORT, GRANT_LONG}:
        raise ClauseFailed(f"{len(rows)} delegations minted (expected exactly the two good ones)")
    short, long_ = rows[GRANT_SHORT], rows[GRANT_LONG]
    if short[:4] != (B, P, "delegation", True):
        raise ClauseFailed("the short grant's delegation is not capped at the grant's expiry")
    if long_[:3] != (B, P, "delegation") or not long_[4] or long_[5].total_seconds() != 900:
        raise ClauseFailed("the long grant's delegation does not live 15 minutes inside the grant")


def reading(env: Env, credential: tuple[str, str]) -> tuple[Any, int, int]:
    """(the derived tenant, definitions rows seen, secrets rows seen) for ``credential``."""
    with psycopg.connect(env.app_url) as c:
        c.execute(SCOPE, credential)
        tenant = scalar(c, "SELECT oaf.current_tenant()::text")
        definitions = scalar(c, "SELECT count(*) FROM m06_agents.definitions")
        secrets = scalar(c, "SELECT count(*) FROM m03_vault.secrets")
        c.rollback()
    return tenant, definitions, secrets


def clause_6(env: Env) -> None:
    mint_for_grant(env, "d6", GRANT_LONG)
    with psycopg.connect(env.app_url) as c:
        c.execute(SCOPE, (h("p-session"), P))
        c.execute("SELECT oaf.mint_delegation(%s, %s)", (h("d6-installation"), INSTALLATION))
        c.commit()
    b_rows = scalar(
        env.admin, "SELECT count(*) FROM m06_agents.definitions WHERE tenant_id = %s", (B,)
    )
    grant_d = (h("d6"), B)
    tenant, seen, _ = reading(env, grant_d)
    if (tenant, seen) != (B, b_rows) or b_rows == 0:
        raise ClauseFailed(f"the grant delegation saw {seen} of the buyer's {b_rows} definitions")
    tenant, seen, _ = reading(env, (h("d6"), P))  # the same hash claiming the publisher
    if (tenant, seen) != (None, 0):
        raise ClauseFailed(f"the grant delegation scoped to the publisher saw {seen} definitions")
    for change, undo, what in (
        ("state = 'revoked'", "state = 'approved'", "revoked"),
        (
            "expires_at = now() - interval '1 second'",
            "expires_at = now() + interval '2 hours'",
            "expired",
        ),
    ):
        env.admin.execute(
            f"UPDATE oaf.support_grant_links SET {change} WHERE grant_id = %s", (GRANT_LONG,)
        )
        try:
            tenant, seen, _ = reading(env, grant_d)
        finally:
            env.admin.execute(
                f"UPDATE oaf.support_grant_links SET {undo} WHERE grant_id = %s", (GRANT_LONG,)
            )
        if tenant != B:
            raise ClauseFailed(f"grant {what}: the delegation itself died (cannot read the clause)")
        if seen != 0:
            raise ClauseFailed(f"grant {what}: the delegation still saw {seen} definitions")
    tenant, seen, _ = reading(env, grant_d)
    if seen != b_rows:
        raise ClauseFailed(f"grant restored: the delegation saw {seen} of {b_rows}")
    tenant, seen, _ = reading(env, (h("d6-installation"), B))
    if tenant != B:
        raise ClauseFailed("the installation delegation is not live (cannot read its result)")
    if seen != 0:
        raise ClauseFailed(f"an installation delegation (no grant) saw {seen} definitions")


def clause_7(env: Env) -> None:
    mint_for_grant(env, "d7", GRANT_CLAUSE7)
    b_secrets = scalar(
        env.admin, "SELECT count(*) FROM m03_vault.secrets WHERE tenant_id = %s", (B,)
    )
    _, _, buyer_sees = reading(env, (h("b-session"), B))
    tenant, definitions, secrets = reading(env, (h("d7"), B))
    if b_secrets == 0 or buyer_sees != b_secrets:
        raise ClauseFailed(f"the buyer's own session saw {buyer_sees} of {b_secrets} secrets")
    if tenant != B or definitions == 0:
        raise ClauseFailed("the grant delegation is not reading (cannot read its zero)")
    if secrets != 0:
        raise ClauseFailed(f"the grant delegation saw {secrets} secrets")


KIND_CHECK_BODY_DIFFERS = (
    "definer m02_tenancy.create_buyer_tenant(text,text): body differs from the reviewed "
    "migration text"
)


def guard_findings(url: str, manifest: Manifest, reviewed: str, mutate: str | None) -> list[str]:
    engine = sa.create_engine(
        make_url(url).set(drivername="postgresql+psycopg"), poolclass=NullPool
    )
    try:
        with engine.connect() as conn, reviewed_scratch_text(reviewed):
            if mutate is not None:
                conn.exec_driver_sql(mutate)
            findings = guard_check.check(conn, manifest, phase=CURRENT_PHASE)
            conn.rollback()
        return findings
    finally:
        engine.dispose()


def raw_definition(text: str, name: str) -> str:
    """The ``CREATE FUNCTION <name>(`` ... ``$$;`` statement of ``name`` in ``text``."""
    m = re.search(rf"^CREATE FUNCTION {re.escape(name)}\(.*?^\$\$;$", text, re.M | re.S)
    if m is None:
        raise ClauseFailed(f"no definition of {name} in the schema text")
    return m.group(0)


def clause_8(env: Env) -> None:
    present = scalar(
        env.admin,
        "SELECT count(*) FROM unnest(%s::text[]) s WHERE to_regprocedure(s) IS NOT NULL",
        ([p.signature for p in STANDIN_PINS],),
    )
    if present != len(STANDIN_PINS):
        raise ClauseFailed(f"{present} of {len(STANDIN_PINS)} stand-ins exist")
    manifest = scratch_manifest(env.definitions_policy)
    # The guard as the migrate step runs it, against the text that was applied.
    findings = guard_findings(env.owner_url, manifest, env.applied_text, None)
    if findings:
        raise ClauseFailed(f"guard findings on the stand-ins: {findings}")
    # The product manifest has no scratch entry: the guard must fail every stand-in.
    unpinned = guard_findings(env.owner_url, MANIFEST, env.applied_text, None)
    missed = [p.signature for p in STANDIN_PINS if not any(p.signature in f for f in unpinned)]
    if missed:
        raise ClauseFailed(f"the product manifest's guard does not flag {missed}")
    # Negative control: the reviewed text is the applied one with create_buyer_tenant as the
    # clean file writes it (kind check included); the database gets that definer without the
    # kind check, in a transaction that is rolled back. Exactly that one finding is expected, so
    # the comparison is on this definer alone whichever control is in force.
    name = "m02_tenancy.create_buyer_tenant"
    with_check = raw_definition(env.clean_text, name)
    reviewed = env.applied_text.replace(raw_definition(env.applied_text, name), with_check)
    stripped = replace_block(with_check + "\n", "kind-check", "")
    replace = stripped.strip().replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)[:-1]
    mutated = guard_findings(env.admin_db_url, manifest, reviewed, replace)
    if mutated != [KIND_CHECK_BODY_DIFFERS]:
        raise ClauseFailed(f"kind check removed: guard findings {mutated}")


RUNNERS: dict[int, Callable[[Env], None]] = {
    1: clause_1,
    2: clause_2,
    3: clause_3,
    4: clause_4,
    5: clause_5,
    6: clause_6,
    7: clause_7,
    8: clause_8,
}


# ------------------------------------------------------------------------------------ driver


def url_for(admin_url: str, user: str, password: str, database: str) -> str:
    url = make_url(admin_url).set(username=user, password=password, database=database)
    return url.render_as_string(hide_password=False)


def cleanup(admin_url: str) -> None:
    with psycopg.connect(admin_url, autocommit=True) as c:
        c.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(DATABASE))
        )
        for role in ROLES:
            c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role.name)))


def run_clauses(env: Env) -> dict[int, str | None]:
    results: dict[int, str | None] = {}
    for n, run in RUNNERS.items():
        try:
            if os.environ.get(FORCE_ERROR_ENV) == str(n):
                raise RuntimeError("forced by " + FORCE_ERROR_ENV)
            run(env)
            results[n] = None
        except ClauseFailed as exc:
            results[n] = str(exc)
        except psycopg.Error as exc:
            # The class and the primary message only: a driver's detail can quote a value.
            primary = exc.diag.message_primary if exc.diag else None
            results[n] = f"error: {type(exc).__name__} ({exc.sqlstate}): {primary}"
        except Exception as exc:  # the measurement's own fault: a FAIL that satisfies no control
            results[n] = f"error: {type(exc).__name__}: {exc}"
    return results


def measure(admin_url: str, control: Control | None) -> dict[int, str | None]:
    clean = SCHEMA_FILE.read_text(encoding="utf-8")
    applied = clean if control is None else replace_block(clean, control.block, control.replacement)
    definitions_policy = (
        DEFINITIONS_POLICY_TRUE
        if control is not None and control.block == "grant-clause"
        else DEFINITIONS_POLICY
    )
    with tempfile.TemporaryDirectory() as tmp:
        secrets_dir = Path(tmp) / "secrets"
        bootstrap(admin_url, secrets_dir, database=DATABASE, operator_out=io.StringIO())
        owner_pw = (secrets_dir / "oaf_owner.password").read_text()
        app_pw = (secrets_dir / "oaf_app.password").read_text()
    owner_url = url_for(admin_url, "oaf_owner", owner_pw, DATABASE)
    upgrade("oaf", "oaf_api.db.migrations.oaf", owner_url, "30s", guard=guard_check.migrate_hook)
    admin_db_url = make_url(admin_url).set(database=DATABASE).render_as_string(hide_password=False)
    with psycopg.connect(admin_db_url) as a:
        a.execute(applied)  # one transaction: every statement or none
        a.commit()
    with psycopg.connect(admin_db_url, autocommit=True) as admin:
        seed(admin)
        env = Env(
            admin=admin,
            app_url=url_for(admin_url, "oaf_app", app_pw, DATABASE),
            owner_url=owner_url,
            admin_db_url=admin_db_url,
            applied_text=applied,
            clean_text=clean,
            definitions_policy=definitions_policy,
        )
        return run_clauses(env)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--admin-url", default=os.environ.get("OAF_TEST_DATABASE_URL"))
    p.add_argument("--control", choices=sorted(CONTROLS))
    a = p.parse_args()
    if not a.admin_url:
        print("set --admin-url or OAF_TEST_DATABASE_URL", file=sys.stderr)
        return 2
    control = CONTROLS[a.control] if a.control else None
    names = [r.name for r in roster()]
    with psycopg.connect(a.admin_url, autocommit=True) as c:
        present = c.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (names,)
        ).fetchall()
        db = c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (DATABASE,)).fetchone()
    if present or db:
        print(
            f"refusing: the server already has platform roles ({len(present)}) or {DATABASE}; "
            "nothing was changed",
            file=sys.stderr,
        )
        return 2
    try:
        results = measure(a.admin_url, control)
    except Exception as exc:  # setup failed: no clause was measured
        print(f"could not measure: setup failed ({type(exc).__name__})", file=sys.stderr)
        # The driver's primary message, or the guard's findings; nothing else, since a migrate
        # or connection error can quote a URL carrying the scratch install's password.
        if isinstance(exc, psycopg.Error) and exc.diag:
            print(f"  {exc.sqlstate}: {exc.diag.message_primary}", file=sys.stderr)
        elif isinstance(exc, guard_check.GuardFailed):
            print(f"  {exc}", file=sys.stderr)
        return 2
    finally:
        cleanup(a.admin_url)
    for n, name in CLAUSES.items():
        detail = results[n]
        print(f"PASS {n} {name}" if detail is None else f"FAIL {n} {name} {detail}")
    failed = {n for n, d in results.items() if d is not None}
    if control is None:
        return 0 if not failed else 1
    detail = results[control.clause] or ""
    expected = not detail.startswith("error:") and re.match(control.detail, detail) is not None
    return 0 if failed == {control.clause} and expected else 1


if __name__ == "__main__":
    sys.exit(main())
