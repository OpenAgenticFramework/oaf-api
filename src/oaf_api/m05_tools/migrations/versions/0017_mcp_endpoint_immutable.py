# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A registered MCP server's endpoint and connection never change under its id (oaf-kernel#192).

The broker's route to a pinned MCP server is answered by ``mcp_server_route`` and its secret, later,
by M3's ``credential_for_broker`` with ``mcp_server_id``. The broker's request names only the
server, so the secret goes to the host the route was answered with only while the server's ``url``
is the one it had then. No application login holds ``UPDATE`` on ``url`` or ``connection_id``
(``0012_mcp_servers``); this trigger refuses the change from every role, the owner included, so
the endpoint a route was answered with is the server's endpoint for as long as the id exists. A new
endpoint is a new registration, a new id, which no published version pins.

Only ``UPDATE`` is refused, and only of those two columns: a refresh and a delete still write
``current_snapshot_id``, ``status``, ``updated_at`` and ``deleted_at``, and the tenant purge's
``DELETE`` is untouched.
"""

from alembic import op

revision = "0017_mcp_endpoint_immutable"
down_revision = "0016_oauth_routes"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

STATEMENTS: tuple[str, ...] = (
    """CREATE FUNCTION m05_tools.mcp_server_endpoint_immutable() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.url IS DISTINCT FROM OLD.url OR NEW.connection_id IS DISTINCT FROM OLD.connection_id THEN
    RAISE EXCEPTION 'a registered MCP server''s endpoint and connection are immutable'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.mcp_server_endpoint_immutable() FROM PUBLIC",
    f"CREATE TRIGGER mcp_server_endpoint_immutable BEFORE UPDATE ON {SCHEMA}.mcp_servers "
    "FOR EACH ROW EXECUTE FUNCTION m05_tools.mcp_server_endpoint_immutable()",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
