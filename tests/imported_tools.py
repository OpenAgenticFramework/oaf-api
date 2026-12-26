# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A tenant's imported tool version, planted for the upgrade checks (oaf-api#193)."""

import uuid

import psycopg
from oaf_kernel.context import TenantContext
from oaf_kernel.ids import to_uuid


def plant_imported(
    su: psycopg.Connection, ctx: TenantContext, tool_id: str, version: int, *, source: str
) -> None:
    """The row an ``openapi`` or ``mcp`` import registers, without the import it came from."""
    column = {"openapi": "openapi_snapshot_id", "mcp": "mcp_snapshot_id"}[source]
    su.execute("SET session_replication_role = replica")
    su.execute(
        "INSERT INTO m05_tools.tenant_tool_versions (tenant_id, tool_id, schema_version, source, "
        f"{column}, descriptor) VALUES (%s, %s, %s, %s, %s, '{{}}'::jsonb)",  # type: ignore[arg-type]
        (to_uuid(ctx.tenant_id, "ten"), tool_id, version, source, uuid.uuid4()),
    )
    su.execute("SET session_replication_role = DEFAULT")
