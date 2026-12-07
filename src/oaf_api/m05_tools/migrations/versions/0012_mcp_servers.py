# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's MCP servers (contract M05 section 3 *MCP servers*; phase 3 Task 2b, oaf-api#44).

``0005_tools`` created ``mcp_servers``, ``mcp_snapshots`` and ``tenant_tool_versions`` behind the
wall that refuses a delegation, a ``job`` and a ``file_link``, and granted the application login
nothing on them. This revision adds what registration, refresh and delete need, and nothing more.

**Two columns on ``mcp_servers``:**

* ``read_tools``: the MCP tool names the builder admitted as reads at registration (P3S-5, C80).
  Every other imported tool is ``write_act``; MCP annotations are never the source of an effect.
  Kept on the server so a refresh marks the same tools the same way.
* ``deleted_at``: ``deleteMcpServer`` withdraws a server rather than removing its rows. A snapshot
  is referenced by the tool versions it produced, and a registered tool schema version is never
  rewritten or removed (``0005_tools``' trigger; rules 10), so a version pinned by a published
  agent stays describable after its server is gone. A withdrawn server's tools are neither listed
  nor pinnable again.

``url`` gains a ``CHECK`` that it is ``https``: the service refuses anything else as
``mcp_server.url_invalid`` before it is stored, and this is the database's half.

**What the application login gains** (each table keeps its one pinned wall, so every grant below
reaches the caller's own tenant only):

* ``mcp_servers``: ``SELECT``; ``INSERT`` of the columns registration writes; ``UPDATE`` of
  ``current_snapshot_id``, ``status``, ``updated_at`` (a refresh) and ``deleted_at`` (a delete).
  Not ``url``, ``connection_id`` or ``read_tools``: no operation re-points a server.
* ``mcp_snapshots`` and ``tenant_tool_versions``: ``SELECT`` and ``INSERT``. No ``UPDATE`` or
  ``DELETE``: a snapshot is immutable (ADR 0002 rule 10), and so is a tool version.

No definer is added, and no ``job`` or delegation reach: the walls are unchanged.
"""

from alembic import op

revision = "0012_mcp_servers"
down_revision = "0011_connections_phase3"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

#: The most tool names a builder may mark ``read`` on one server; the service bounds the same.
MAX_READ_TOOLS = 256

SCHEMA_CHANGES: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.mcp_servers "
    "ADD COLUMN read_tools text[] NOT NULL DEFAULT '{}' "
    f"CHECK (cardinality(read_tools) <= {MAX_READ_TOOLS}), "
    "ADD COLUMN deleted_at timestamptz, "
    "ADD CONSTRAINT mcp_servers_url_https CHECK (url ~ '^https://')",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT ON {SCHEMA}.mcp_servers, {SCHEMA}.mcp_snapshots, "
    f"{SCHEMA}.tenant_tool_versions TO oaf_app",
    f"GRANT INSERT (id, tenant_id, name, url, connection_id, status, read_tools, created_by) "
    f"ON {SCHEMA}.mcp_servers TO oaf_app",
    f"GRANT UPDATE (current_snapshot_id, status, updated_at, deleted_at) "
    f"ON {SCHEMA}.mcp_servers TO oaf_app",
    f"GRANT INSERT (id, tenant_id, mcp_server_id, tools, tool_count) "
    f"ON {SCHEMA}.mcp_snapshots TO oaf_app",
    f"GRANT INSERT (tenant_id, tool_id, schema_version, source, mcp_snapshot_id, descriptor) "
    f"ON {SCHEMA}.tenant_tool_versions TO oaf_app",
)


def upgrade() -> None:
    for statement in (*SCHEMA_CHANGES, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
