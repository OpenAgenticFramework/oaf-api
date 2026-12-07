# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's connections, for slice 2 (contract M05 section 1; section 2 *Slice 2 subset*, S10-1).

One table, behind the tenant wall:

* ``connections`` — a tenant's connection to a service a **tool** reaches. **Every column of the
  full section 1 row from the start**, nullable or defaulted empty where slice 2 does not write it
  (2026-11-11 repo-slice plan, S12): a later task fills a column in and never has to widen a row
  the slice shipped narrow. What the slice writes is the name, the kind (``github_token`` only),
  the vault handle of the secret, the one ``repository`` the kind takes, the kind's
  ``secret_hosts``, the status (``untested``) and the creator. ``repositories`` is phase 6's
  several-repositories kind (``github_app``), here so that kind adds rows rather than a column.

**No secret value is stored here** (rules 6). ``secret_id`` is the **handle** M3 gave the secret,
never its value; the value lives in the vault, and the public API never returns either.

**No foreign key leaves this schema** (rules 4, ``test_module_edges``). ``secret_id`` names a
secret of M3, ``team_id`` a team of M1, ``oauth_app_id`` and ``installation_id`` rows this module
or M14 will own: each is a plain ``uuid`` and the lookup is the owning module's contract call. The
prose names other modules by number for the reason M4's and M6's migrations give: the
database-access lint reads every name in the file.

**Two policies, created that way in this first revision** (the shape M6 shipped, oaf-api#291).
Section 3 admits a ``delegation`` to ``listConnections`` and ``getConnection`` and to no write, so
the wall refuses a delegation in both directions and a ``FOR SELECT`` policy gives back exactly
those reads. Under one policy covering both, a publisher's delegation in a buyer workspace could
insert or delete the buyer's connections -- and a connection decides which repository the
buyer's token is pushed to.

**What the application login holds.** ``SELECT``, ``INSERT`` and ``DELETE``, and no ``UPDATE``:
slice 2 has no operation that changes a connection (``updateConnection``,
``replaceConnectionSecret``, the connection test and the OAuth refresh are phase 3), so no route
here can rewrite a row's ``repository`` or ``secret_id`` even by mistake. Phase 3 grants
``UPDATE`` with the operations that need it.

**No outbox, no definer, no purge, and none of that is an omission.** M05's events
(``tools.connection.*``), its event readers and its ``purge_tenant_rows`` arrive with phase 3
Task 0, which is where ``EMITTING_MODULES`` and ``PURGING_MODULES`` pin them; every read and write
here happens in the caller's own tenant scope through the kernel's ``scoped_transaction``.
"""

from alembic import op

revision = "0001_connections"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"
# The wall, and the two halves of it this module's table carries. Written as the manifest's
# ``NO_DELEGATION_CLAUSE`` and ``TENANT_WALL_CLAUSE`` write them; the guard pins the Postgres 16
# deparse of each.
TENANT_WALL = "tenant_id = (SELECT oaf.current_tenant())"
NO_DELEGATION = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
)

STATUSES = ("ok", "needs_attention", "untested")
OAUTH_APPS = ("platform", "tenant", "buyer")
# One ``owner/name`` (S10-1): each part 1-100 of ``A-Z a-z 0-9 - _ .``. The service checks the
# whole rule (``check_repository``: neither part ``.`` or ``..``, no ``.git`` suffix) and answers
# ``connection.repository_invalid``; this is the database's half, so a row that reached the table
# some other way still cannot carry a ``/`` too many into a route path.
REPOSITORY = "^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$"


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3), so the first
    # statement here is a table and never a CREATE SCHEMA.
    f"""
    CREATE TABLE {SCHEMA}.connections (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        -- Set only when the connection belongs to a template installation (ADR 0014,
        -- installation-scoped delegation).
        installation_id uuid,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
        -- A slug of the shipped connection_kinds catalogue (a file in the package, not a table).
        kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{{0,59}}$'),
        -- The M3 handle of the connection's secret: a name, never a value. Nullable for a kind
        -- whose secret arrives later (an OAuth connection before its consent, phase 3).
        secret_id uuid,
        -- The kind's non-secret settings. ``repository`` is github_token's one repository
        -- (S10-1); ``repositories`` is phase 6's several-repositories kind.
        repository text CHECK (repository IS NULL OR repository ~ '{REPOSITORY}'),
        repositories text[],
        -- The hosts this connection's secret may ever be sent to (ruling R29): the kind's own,
        -- plus hosts the creator or a tenant admin adds (phase 3).
        secret_hosts text[] NOT NULL DEFAULT '{{}}',
        status text NOT NULL DEFAULT 'untested' CHECK (status IN ({_in(STATUSES)})),
        last_tested_at timestamptz,
        last_test_error text,
        last_used_at timestamptz,
        -- The OAuth access token's expiry, for the due-refresh scan (phase 3).
        oauth_token_expires_at timestamptz,
        -- Set only by a tenant admin (6.3 way 3, phase 3); github_token never enters the box.
        enters_box boolean NOT NULL DEFAULT false,
        -- Which OAuth app the connection's consent used, and the tenant's or buyer's own app.
        oauth_app text CHECK (oauth_app IS NULL OR oauth_app IN ({_in(OAUTH_APPS)})),
        oauth_app_id uuid,
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        -- The team the connection is shared with, when it is; a team of M1.
        team_id uuid,
        -- Per-connection method and path limits, narrowing the kind's (phase 3).
        limits jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(limits) = 'object'),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((oauth_app = 'buyer') = (oauth_app_id IS NOT NULL)),
        -- The target of this module's own foreign keys, when it has some: a child row may never
        -- point at another tenant's connection.
        UNIQUE (tenant_id, id)
    )
    """,
    f"CREATE INDEX connections_by_tenant ON {SCHEMA}.connections (tenant_id, created_at, id)",
)

GRANTS: tuple[str, ...] = (
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    # The API login serves every public route of this module and the internal listener's two
    # reads. No other login enters this schema in slice 2.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app",
    # No UPDATE: see the module docstring.
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.connections TO oaf_app",
)


def _walls() -> list[str]:
    """``ENABLE`` and ``FORCE``, the wall that refuses a delegation every write, and the
    ``FOR SELECT`` policy that gives back the reads section 3 admits one to."""
    table = f"{SCHEMA}.connections"
    return [
        f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY tenant_wall ON {table} "
        f"USING ({NO_DELEGATION}) WITH CHECK ({NO_DELEGATION})",
        f"CREATE POLICY tenant_read ON {table} FOR SELECT USING ({TENANT_WALL})",
    ]


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
