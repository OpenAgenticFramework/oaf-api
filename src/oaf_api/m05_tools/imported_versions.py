# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tool versions a tenant imported itself, for the pre-upgrade checks (oaf-api#193).

A tool from an MCP server or an OpenAPI document is pinned without a package, as a built-in tool
is, but no release ships it: its version is a row of the tenant's own, which an upgrade keeps. So
the checks of M6 and M8 ask here before they say a new release lacks a tool.

A version stays here after its import is withdrawn or stops listing it. That tool may no longer
answer, but the new release did not take it away.
"""

from collections import defaultdict
from collections.abc import Mapping
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

__all__ = ["imported_versions"]

# A package's tools ('extension') are left out: their pins name the package.
_IMPORTED = text(
    "SELECT tenant_id, tool_id, schema_version FROM m05_tools.tenant_tool_versions "
    "WHERE source IN ('mcp', 'openapi')"
)


async def imported_versions(conn: AsyncConnection) -> Mapping[UUID, set[tuple[str, int]]]:
    """Each tenant's imported ``(tool_id, schema_version)``; a tenant with none is absent.

    ``conn`` is the maintenance role's: under the tenant wall any other login would read none of
    them, or one tenant's."""
    found: defaultdict[UUID, set[tuple[str, int]]] = defaultdict(set)
    for row in await conn.execute(_IMPORTED):
        found[row.tenant_id].add((row.tool_id, row.schema_version))
    return dict(found)
