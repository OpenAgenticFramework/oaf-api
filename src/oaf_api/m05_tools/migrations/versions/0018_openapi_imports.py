# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's OpenAPI imports (contract M05 sections 1 and 3 *OpenAPI imports*; phase 4 Task 5j,
oaf-api#66).

``0005_tools`` left the two OpenAPI tables to this task. They arrive here, each behind the wall
every other M05 tenant table but ``connections``, ``oauth_apps`` and ``outbox`` has: ``ENABLE`` and
``FORCE`` row-level security with exactly one pinned policy, ``tenant_wall``, refusing a
delegation, a ``job`` and a ``file_link`` (section 1: **no other M05 table admits ``job``**).

* ``openapi_imports``: the document -- an M18 file handle **or** the URL it was fetched from,
  exactly one --, the chosen operations, the connection whose secret the tools carry, the current
  snapshot. ``deleted_at`` withdraws an import as ``mcp_servers``' does: the tool versions it made
  stay describable for a pin, and are neither listed nor pinnable again.
* ``openapi_snapshots``: one immutable snapshot of the chosen operations (ADR 0002 rule 10): the
  document's digest, its one server URL, and how each operation is called.

``tenant_tool_versions`` gains ``openapi_snapshot_id``, with the ``CHECK`` that a row's source is
``openapi`` exactly when it names one, and a foreign key to the snapshot inside the schema that
carries ``tenant_id``, so a version never names another tenant's snapshot.

**What the application login gains** (each table keeps its one wall, so every grant reaches the
caller's own tenant only): ``SELECT`` on both tables; ``INSERT`` of the columns creation writes;
``UPDATE`` of ``operations``, ``current_snapshot_id``, ``updated_at`` (choosing operations again)
and ``deleted_at`` (a delete) on ``openapi_imports``; ``INSERT`` of a snapshot; ``INSERT`` of
``openapi_snapshot_id`` on ``tenant_tool_versions``. No ``UPDATE`` or ``DELETE`` of a snapshot or a
version: both are immutable.

**The purge** (ADR 0006 A3) is replaced in place by its owner to empty the two new tables, after the
tool versions that reference a snapshot and before the connections an import references; its
owner gains ``SELECT`` and ``DELETE`` on both. No other definer is added, and no ``job`` or
delegation reach.

No foreign key leaves the schema (rules 4): ``document_file_id`` is an M18 handle, a plain column.
"""

from alembic import op

revision = "0018_openapi_imports"
down_revision = "0017_mcp_endpoint_immutable"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

#: The most operations one import may hold; the service bounds the same.
MAX_OPERATIONS = 256

# The wall ``0005_tools`` gives every M05 tenant table that refuses the ``job`` credential.
NO_DELEGATION_NO_JOB_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

NEW_TABLES = ("openapi_imports", "openapi_snapshots")

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.openapi_imports (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        installation_id uuid,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
        document_file_id uuid,
        document_url text CHECK (length(document_url) BETWEEN 1 AND 2048
                                 AND document_url ~ '^https://'),
        connection_id uuid,
        operations text[] NOT NULL
            CHECK (cardinality(operations) BETWEEN 1 AND {MAX_OPERATIONS}),
        current_snapshot_id uuid,
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        deleted_at timestamptz,
        CHECK ((document_file_id IS NULL) <> (document_url IS NULL)),
        UNIQUE (tenant_id, id),
        -- Deleting the connection leaves the import without one (Gap 12's rule for connections).
        FOREIGN KEY (tenant_id, connection_id) REFERENCES {SCHEMA}.connections (tenant_id, id)
            ON DELETE SET NULL (connection_id)
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.openapi_snapshots (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        openapi_import_id uuid NOT NULL,
        document_digest text NOT NULL CHECK (document_digest ~ '^sha256:[0-9a-f]{{64}}$'),
        server_url text NOT NULL CHECK (length(server_url) BETWEEN 1 AND 2048
                                        AND server_url ~ '^https://'),
        operations jsonb NOT NULL CHECK (jsonb_typeof(operations) = 'array'),
        tool_count integer NOT NULL CHECK (tool_count >= 0),
        taken_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, openapi_import_id)
            REFERENCES {SCHEMA}.openapi_imports (tenant_id, id)
    )
    """,
    f"ALTER TABLE {SCHEMA}.tenant_tool_versions "
    "ADD COLUMN openapi_snapshot_id uuid, "
    "ADD CONSTRAINT tenant_tool_versions_openapi_snapshot "
    "CHECK ((source = 'openapi') = (openapi_snapshot_id IS NOT NULL)), "
    "ADD CONSTRAINT tenant_tool_versions_openapi_snapshot_fk "
    "FOREIGN KEY (tenant_id, openapi_snapshot_id) "
    f"REFERENCES {SCHEMA}.openapi_snapshots (tenant_id, id)",
)


def _walls() -> list[str]:
    statements: list[str] = []
    for table in NEW_TABLES:
        statements += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION_NO_JOB_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_JOB_NO_LINK})",
        ]
    return statements


# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT ON {SCHEMA}.openapi_imports, {SCHEMA}.openapi_snapshots TO oaf_app",
    "GRANT INSERT (id, tenant_id, name, document_file_id, document_url, connection_id, "
    f"operations, created_by) ON {SCHEMA}.openapi_imports TO oaf_app",
    "GRANT UPDATE (operations, current_snapshot_id, updated_at, deleted_at) "
    f"ON {SCHEMA}.openapi_imports TO oaf_app",
    "GRANT INSERT (id, tenant_id, openapi_import_id, document_digest, server_url, operations, "
    f"tool_count) ON {SCHEMA}.openapi_snapshots TO oaf_app",
    f"GRANT INSERT (openapi_snapshot_id) ON {SCHEMA}.tenant_tool_versions TO oaf_app",
    # The purge owner, for purge_tenant_rows alone.
    f"GRANT SELECT, DELETE ON {SCHEMA}.openapi_imports, {SCHEMA}.openapi_snapshots TO oaf_purge",
)

# The purge, replaced in place as its owner: ``0006``'s, with the two new tables emptied after
# the tool versions that reference a snapshot and before the connections an import references.
PURGE = """CREATE OR REPLACE FUNCTION m05_tools.purge_tenant_rows(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m05_tools.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m05_tools.tenant_tool_versions v WHERE v.tenant_id = p_tenant;
  DELETE FROM m05_tools.mcp_snapshots s WHERE s.tenant_id = p_tenant;
  DELETE FROM m05_tools.mcp_servers m WHERE m.tenant_id = p_tenant;
  DELETE FROM m05_tools.openapi_snapshots n WHERE n.tenant_id = p_tenant;
  DELETE FROM m05_tools.openapi_imports i WHERE i.tenant_id = p_tenant;
  DELETE FROM m05_tools.tenant_packages p WHERE p.tenant_id = p_tenant;
  DELETE FROM m05_tools.oauth_flows f WHERE f.tenant_id = p_tenant;
  DELETE FROM m05_tools.oauth_apps a WHERE a.tenant_id = p_tenant;
  DELETE FROM m05_tools.connections c WHERE c.tenant_id = p_tenant;
END
$$"""

REPLACEMENT: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *GRANTS, *REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
