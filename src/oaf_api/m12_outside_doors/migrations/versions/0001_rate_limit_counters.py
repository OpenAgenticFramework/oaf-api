# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M12 section 1's rate-limit counters, their tenant wall, grants and ``purge_tenant_rows``.

Runs as ``oaf_owner``, which owns the table. ``rate_limit_counters`` is a tenant table: row-level
security ``ENABLE`` and ``FORCE`` and exactly one policy, the tenant wall on
``oaf.current_tenant()``.
The API counts each request in its own short transaction under the caller's credential, so every
replica shares the counters. The sweep of windows older than ten minutes runs as installation
maintenance (the maintenance login bypasses the wall); the grace-end purge goes through
``m12_outside_doors.purge_tenant_rows(uuid)``, maintenance only, refused unless M2 has claimed the
tenant's purge. This file names only ``m12_outside_doors`` and ``oaf``.
"""

from alembic import op

revision = "0001_rate_limit_counters"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m12_outside_doors"

TABLES = (
    f"""
    CREATE TABLE {SCHEMA}.rate_limit_counters (
        tenant_id uuid NOT NULL,
        scope text NOT NULL CHECK (scope IN ('api_key', 'tenant')),
        subject_id uuid NOT NULL,
        window_start timestamptz NOT NULL,
        count integer NOT NULL CHECK (count > 0),
        PRIMARY KEY (tenant_id, scope, subject_id, window_start)
    )
    """,
    # The sweep deletes by window age across every tenant.
    f"CREATE INDEX rate_limit_counters_window_idx ON {SCHEMA}.rate_limit_counters (window_start)",
    f"ALTER TABLE {SCHEMA}.rate_limit_counters ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.rate_limit_counters FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.rate_limit_counters "
    "USING (tenant_id = (SELECT oaf.current_tenant())) "
    "WITH CHECK (tenant_id = (SELECT oaf.current_tenant()))",
)

DEFINERS = (
    # The grace-end purge of this module's tenant rows (ruling R16; M02 *Grace-end purge* step 2),
    # maintenance only, refused unless M2 has claimed the tenant's purge. Owned by the purge owner,
    # which bypasses the tenant wall: the maintenance call carries no tenant credential.
    # A plain literal, not an f-string: the guard reads the expected body from this file's text.
    """CREATE FUNCTION m12_outside_doors.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m12_outside_doors.rate_limit_counters c WHERE c.tenant_id = p_tenant;
END
$$""",
)

PURGE = f"{SCHEMA}.purge_tenant_rows(uuid)"

GRANTS = (
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    # The API counts requests behind the wall: one upsert per request, nothing else.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app",
    f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.rate_limit_counters TO oaf_app",
    # The default privileges already withhold EXECUTE from PUBLIC; said again for the definer.
    f"REVOKE EXECUTE ON FUNCTION {PURGE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {PURGE} TO oaf_maint",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone, and the
    # claim check it calls.
    "GRANT USAGE ON SCHEMA oaf TO oaf_purge",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_purge",
    f"GRANT SELECT, DELETE ON {SCHEMA}.rate_limit_counters TO oaf_purge",
)

# Hand the definer to its owner role: the baseline's momentary grant, taken back at once.
OWNERS = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    f"ALTER FUNCTION {PURGE} OWNER TO oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
