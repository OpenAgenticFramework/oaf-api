# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2 Tenancy, phase 1 tables and the tenant wall (contract M02 section 1; ADR 0014; ADR 0010).

Five tables are behind the wall, each with row-level security **enabled and forced** and **exactly
one** fail-closed policy on ``oaf.current_tenant()``:

* ``tenants`` is walled on **its own key**, ``id``, not on a ``tenant_id`` column — a tenant sees
  one row, its own (ADR 0014 measured ``tenants rows visible=1``). That is a different policy
  expression from every other table here, so it is pinned separately in the manifest.
* ``support_grants``, ``delegations`` and ``exports`` are keyed ``(tenant_id, id)`` and walled on
  ``tenant_id``, which for the first two is **the buyer**: a support grant and a delegation are
  rows in the buyer's tenant, read by the publisher only through a delegation credential.
* ``outbox`` follows the R10 shape M3 already ships — the same columns and the same wall, so the
  outbox reader and event-job definers of a later sub-issue see one shape across modules rather
  than two. (Other modules' schema names are not written out in this file: the data-access lint
  reads any module schema but this one's as a foreign schema, in prose as much as in SQL.)

``purge_schedule`` is **not** walled, because no application role holds any privilege on it: it is
written by the deletion and restore definers and read by the grace-end purge definers, all of the
next sub-issues. A table no application role can reach is not behind the tenant wall, it is behind
having no grant at all, and the guard holds no policy pin for it.

**Reads, and one write.** Application roles get ``SELECT`` where section 1 says so, and
``oaf_app`` gets ``INSERT`` on ``outbox`` and on nothing else — events are written in the
transaction of their change (rule 10), so that one path cannot go through a definer of its own.
Every other insert and every lifecycle change goes through an ``oaf_tenancy`` definer of the next
sub-issues, which also keeps ``oaf.tenant_links`` in step. So a test here that needs any other write
belongs to the ticket that adds that definer.

**Not here:** the support-grant policy clause, which widens who may read a buyer's rows under a
delegation. It belongs to the support-grants sub-issue (oaf-api#126). Each table keeps exactly one
policy until then.

No foreign key leaves this schema: ``parent_id`` references ``tenants`` itself, and ``exports``'
``file_id`` is an M18 file handle held as text, not a reference into M18's schema (ADR 0010
point 2).
"""

from alembic import op

revision = "0001_tenancy"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
# The wall for every table keyed by a tenant column.
TENANT_WALL = "tenant_id = (SELECT oaf.current_tenant())"
# ``tenants``' own wall: the row IS the tenant, so the key is the tenant column.
OWN_ROW_WALL = "id = (SELECT oaf.current_tenant())"
WALLED = ("support_grants", "delegations", "exports", "outbox")
# Section 2's SupportAction, which support_grants.actions is a subset of.
SUPPORT_ACTIONS = (
    "runs.read_outside_installations",
    "definitions.read",
    "definitions.write",
)

TABLES = (
    f"""
    CREATE TABLE {SCHEMA}.tenants (
        id uuid PRIMARY KEY,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
        kind text NOT NULL CHECK (kind IN ('standard', 'buyer')),
        parent_id uuid REFERENCES {SCHEMA}.tenants (id),
        is_publisher boolean NOT NULL DEFAULT false,
        state text NOT NULL DEFAULT 'active'
            CHECK (state IN ('active', 'suspended', 'deleted')),
        suspended_at timestamptz,
        suspended_by text CHECK (suspended_by IN ('operator', 'publisher')),
        deleted_at timestamptz,
        purge_after timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        default_language text NOT NULL DEFAULT 'en'
            CHECK (default_language IN ('en', 'es')),
        -- A buyer has a parent and nothing else does, and a buyer is never itself a publisher.
        -- These do NOT establish that a buyer's parent is a publisher, or that the tree is one
        -- level deep: a row cannot see another row from a CHECK. That invariant belongs to
        -- create_buyer_tenant, which refuses a caller that is not a publisher (section 2), and
        -- it is the definer sub-issue's to assert.
        CHECK (parent_id IS NULL OR parent_id <> id),
        CHECK ((kind = 'buyer') = (parent_id IS NOT NULL)),
        CHECK (NOT (is_publisher AND kind = 'buyer')),
        -- Two kinds of check, and the difference matters. The state implications are one
        -- directional, because a later state keeps the record of an earlier one: a tenant
        -- suspended and then deleted still carries suspended_at, and a restore keeps deleted_at
        -- until the definer clears it, both of which a biconditional refuses. The completeness
        -- checks are biconditional, because a half-written record is never right whatever the
        -- state: who suspended without when, or a purge date with no deletion, is a row no definer
        -- should be able to leave behind.
        CHECK (state <> 'suspended' OR suspended_at IS NOT NULL),
        CHECK ((suspended_at IS NULL) = (suspended_by IS NULL)),
        -- purge_after is deleted_at + 30 days, written by the deletion definer.
        CHECK (state <> 'deleted' OR deleted_at IS NOT NULL),
        CHECK ((deleted_at IS NULL) = (purge_after IS NULL))
    )
    """,
    f"CREATE INDEX tenants_parent_idx ON {SCHEMA}.tenants (parent_id)",
    f"""
    CREATE TABLE {SCHEMA}.support_grants (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL,
        publisher_tenant_id uuid NOT NULL,
        actions text[] NOT NULL CHECK (
            cardinality(actions) > 0
            AND actions <@ ARRAY[{", ".join(f"'{a}'" for a in SUPPORT_ACTIONS)}]::text[]
        ),
        reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
        requested_by text NOT NULL,
        state text NOT NULL CHECK (
            state IN ('requested', 'approved', 'rejected', 'revoked', 'expired')
        ),
        duration interval NOT NULL,
        approved_by text,
        approved_at timestamptz,
        expires_at timestamptz,
        revoked_by text,
        revoked_at timestamptz,
        PRIMARY KEY (tenant_id, id),
        CHECK (publisher_tenant_id <> tenant_id),
        -- As on tenants: the state implications are one directional, because an approved grant
        -- that is later revoked or expires keeps the record of its approval. The completeness
        -- checks are biconditional: an approval is who, when and until when together, and a
        -- revocation is who and when together, in any state.
        CHECK (state <> 'approved' OR approved_at IS NOT NULL),
        CHECK (
            (approved_at IS NULL) = (approved_by IS NULL)
            AND (approved_at IS NULL) = (expires_at IS NULL)
        ),
        CHECK (state <> 'revoked' OR revoked_at IS NOT NULL),
        CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.delegations (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL,
        publisher_tenant_id uuid NOT NULL,
        installation_id uuid,
        support_grant_id uuid,
        actions text[] NOT NULL CHECK (cardinality(actions) > 0),
        issued_to text NOT NULL,
        expires_at timestamptz NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id),
        CHECK (publisher_tenant_id <> tenant_id),
        -- One or the other names why this delegation exists, never both and never neither.
        CHECK ((installation_id IS NULL) <> (support_grant_id IS NULL))
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.exports (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL,
        state text NOT NULL DEFAULT 'queued'
            CHECK (state IN ('queued', 'running', 'done', 'failed')),
        requested_by text NOT NULL,
        -- An M18 file handle, held as text: no foreign key leaves this schema (ADR 0010 point 2).
        file_id text,
        created_at timestamptz NOT NULL DEFAULT now(),
        finished_at timestamptz,
        error text,
        PRIMARY KEY (tenant_id, id),
        -- Biconditional here, unlike tenants and support_grants, because an export's lifecycle is
        -- monotone: queued to running to done or failed, and it never leaves a terminal state, so
        -- there is no earlier record for a later state to keep. A queued export carrying a finish
        -- time, or a successful one carrying an error, is wrong in every state it can reach.
        CHECK ((state IN ('done', 'failed')) = (finished_at IS NOT NULL)),
        CHECK ((state = 'done') = (file_id IS NOT NULL)),
        CHECK ((state = 'failed') = (error IS NOT NULL))
    )
    """,
    # Ruling R10, the shape shipped as m03_vault.outbox.
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE,
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type ~ '^tenancy\\.[a-z_]+\\.[a-z_]+$'),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    # One row per deleted tenant awaiting the end of its grace, and no application-role privilege.
    # Exactly what section 1 describes and nothing more: which tenant, and when the grace ends --
    # the index below is what step 1 of the grace-end purge reads. How a claim is recorded, and
    # where a failed claim is retried from, are the claim definer's to decide in the sub-issue that
    # writes it; section 1 enumerates no column here, unlike every other table, so a claim column
    # invented now would be a guess about that definer's shape.
    f"""
    CREATE TABLE {SCHEMA}.purge_schedule (
        tenant_id uuid PRIMARY KEY,
        purge_after timestamptz NOT NULL
    )
    """,
    f"CREATE INDEX purge_schedule_due_idx ON {SCHEMA}.purge_schedule (purge_after)",
)

GRANTS = (
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app, oaf_auth",
    # Section 1: the API reads these behind the wall, and writes none of them.
    f"GRANT SELECT ON {SCHEMA}.tenants, {SCHEMA}.support_grants, {SCHEMA}.delegations, "
    f"{SCHEMA}.exports TO oaf_app",
    # oaf-auth reads the tenant's own row to resolve a sign-in's workspace and its language.
    f"GRANT SELECT ON {SCHEMA}.tenants TO oaf_auth",
    # The outbox is written in the transaction of the change (rule 10) and read through this
    # module's reader definer, which a later sub-issue adds.
    f"GRANT INSERT ON {SCHEMA}.outbox TO oaf_app",
)


def _wall(table: str, expression: str) -> tuple[str, ...]:
    return (
        f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
        f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
        f"USING ({expression}) WITH CHECK ({expression})",
    )


def _walls() -> list[str]:
    out = list(_wall("tenants", OWN_ROW_WALL))
    for table in WALLED:
        out += _wall(table, TENANT_WALL)
    return out


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
