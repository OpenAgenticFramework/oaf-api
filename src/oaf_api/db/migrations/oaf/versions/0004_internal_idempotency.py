# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two idempotency tables of mutating internal calls, and their sweeping definer.

ADR 0020 point 6 and amendment 7 (as corrected by OpenAgenticFramework#115). ``oaf-api`` is the
first callee of mutating internal calls, so the kernel's helper creates the pair in this
repository's own ``oaf`` schema; the kernel creates no table and owns no runtime data.

* ``oaf.oaf_internal_idempotency`` — the rows of operations that take a credential. Tenant in the
  primary key, row-level security ``ENABLE`` and ``FORCE``, one pinned fail-closed policy on
  ``oaf.current_tenant()``, so a stored response can never cross a tenant.
* ``oaf.oaf_internal_idempotency_installation`` — the rows of no-tenant operations, with no tenant
  column and no wall. It is on the guard's installation allowlist.

Both tables, their policy, their indexes and the service login's privileges come from
``oaf_kernel.internal.idempotency.idempotency_tables_sql``, so the shape the kernel's adapter reads
and the shape this migration creates cannot drift. ``oaf_app`` — this process's own login — gets
``SELECT`` and ``INSERT`` and nothing else. **Nobody is granted ``UPDATE`` or ``TRUNCATE`` at all,
and the only ``DELETE`` is the sweep owner's below**, which its definer's body needs: so a row is
never edited, and the only way one leaves is that definer.

**Why the definer is not owned by ``oaf_owner``.** Both tables are owned by ``oaf_owner`` and the
tenant one is ``FORCE`` row-level security, which applies to the table's owner too. The sweep runs
as a scheduled job carrying no tenant credential, so ``oaf.current_tenant()`` is NULL, the policy
matches no row, and a definer owned by ``oaf_owner`` would delete **nothing from the tenant table
while reporting success**. It is therefore owned by ``oaf_internal_sweep``, which bypasses the wall
and holds ``SELECT`` and ``DELETE`` on these two tables and nothing else — the same shape ADR 0006
A3 uses for the per-module ``purge_tenant_rows`` definers and their ``oaf_purge`` owner.

``EXECUTE`` is revoked from ``PUBLIC`` and granted to ``oaf_sweeper`` alone (owner decision D1,
option A, OpenAgenticFramework#42): scheduled jobs run as ``oaf_sweeper``, which holds no privilege
on either table and so cannot read or write a stored response directly. ``oaf_sweeper`` is created
by bootstrap from the manifest roster, like every other role in this repository; no migration here
can create a role, because ``oaf_owner`` is pinned ``NOCREATEROLE``. oaf-api#24 turns it into a
login with its own ``0400`` password file and adds the scheduled jobs.

The definer below is spelled out rather than built from the manifest constants: the guard reads its
body from this file's string literals, and an f-string is not one it can read.
``test_internal_idempotency`` asserts these names are the kernel's and the manifest's.
"""

from alembic import op
from oaf_kernel.internal.idempotency import idempotency_tables_sql

from oaf_api.db.guard.manifest import APP, IDEMPOTENCY_SCHEMA, INTERNAL_SWEEP, SWEEPER

revision = "0004_internal_idempotency"
down_revision = "0003_tenant_bound_values"
branch_labels = None
depends_on = None

SWEEP = "oaf.sweep_internal_idempotency()"
TENANT_TABLE = "oaf.oaf_internal_idempotency"
NO_TENANT_TABLE = "oaf.oaf_internal_idempotency_installation"

# Both tables, one statement per object, exactly as the kernel's adapter expects to find them.
TABLES = idempotency_tables_sql(IDEMPOTENCY_SCHEMA, APP)

DEFINERS = (
    # Rows older than 24 hours, from both tables, returning how many went. The cutoff is taken
    # from the database clock, never from an argument: the sweep has nothing to be told.
    """CREATE FUNCTION oaf.sweep_internal_idempotency() RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  cutoff timestamptz := now() - interval '24 hours';
  removed bigint := 0;
  went bigint;
BEGIN
  DELETE FROM oaf.oaf_internal_idempotency WHERE created_at < cutoff;
  GET DIAGNOSTICS went = ROW_COUNT;
  removed := removed + went;
  DELETE FROM oaf.oaf_internal_idempotency_installation WHERE created_at < cutoff;
  GET DIAGNOSTICS went = ROW_COUNT;
  removed := removed + went;
  RETURN removed;
END
$$""",
)

GRANTS = (
    # The default privileges already withhold EXECUTE from PUBLIC; said again for this definer.
    f"REVOKE EXECUTE ON FUNCTION {SWEEP} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SWEEP} TO {SWEEPER}",
    # EXECUTE alone cannot reach the function: naming anything in a schema needs USAGE on it.
    # This is the runner's only privilege in `oaf`, and it carries none on either table.
    f"GRANT USAGE ON SCHEMA {IDEMPOTENCY_SCHEMA} TO {SWEEPER}",
    # What the sweep owner's body needs, and nothing else. No INSERT and no UPDATE: it only
    # reaps. oaf_sweeper itself is granted nothing at all on either table.
    f"GRANT USAGE ON SCHEMA {IDEMPOTENCY_SCHEMA} TO {INTERNAL_SWEEP}",
    f"GRANT SELECT, DELETE ON {TENANT_TABLE}, {NO_TENANT_TABLE} TO {INTERNAL_SWEEP}",
)

# Hand the definer to its owner role: the baseline's momentary grant, taken back at once. Postgres
# 16 lets a non-superuser hand an object only to a role it can SET ROLE to, and the new owner needs
# CREATE on the schema to hold it.
OWNERS = (
    f"GRANT {INTERNAL_SWEEP} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {IDEMPOTENCY_SCHEMA} TO {INTERNAL_SWEEP}",
    f"ALTER FUNCTION {SWEEP} OWNER TO {INTERNAL_SWEEP}",
    f"REVOKE CREATE ON SCHEMA {IDEMPOTENCY_SCHEMA} FROM {INTERNAL_SWEEP}",
    f"REVOKE {INTERNAL_SWEEP} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
