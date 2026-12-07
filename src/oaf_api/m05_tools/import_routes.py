# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker route of an imported API (OpenAgenticFramework#598, part B5).

``Connections.route_specs`` answers, beside a bound connection's own routes, **one route per live
OpenAPI import that names that connection and has a tool the run pins**. It is named
``<connection id>.<import id>`` (``RouteSpec``'s ``<connection_id>.<template>``, with the import
id as the template), so the box reaches an imported operation at
``/c/<connection id>.<import id><path>``.

**Built from the pinned versions, never the import's current snapshot.** The pins are the run's own
(``RunToolVersions``: M9's ``get_run_pins`` then M6's frozen agent), read under the run's
credential; a version is read from ``tenant_tool_versions`` with the snapshot that registered it,
so choosing operations again later never widens or moves what a published version reaches. Each
pinned version's ``http_call`` becomes one exact allowlist entry: its method, its path with every
``{name}`` written ``{id}`` (the kernel matcher's one-segment placeholder, which refuses ``.``,
``..``, ``/`` and ``%``), and its declared ``query`` parameters as the free query keys.

**The route is named only when everything holds, and is otherwise left out** (the broker then
refuses it as an unknown route; fail closed):

* the connection has a secret, does not enter the box, and is ``brokered``;
* the connection **allows imported operations** (``allows_imported_operations``, M05 B3) -- for a
  document import as for a catalogue import;
* every pinned version of the import names an ``http_call`` and the **one** host its snapshot's
  server URL names, and that host is in the connection's ``secret_hosts`` (R29);
* the kind's test request says where the broker writes the secret (``broker_placement``);
* at least one operation becomes an entry. An operation whose path the matcher cannot hold exactly
  (a placeholder inside a longer segment, a literal that would need percent-encoding, a dot
  segment) is left out on its own.

A withdrawn import (``deleted_at``) has no route. The connection row and the imports are read in one
transaction, so the switch and the hosts the route is checked against are one state.

**When the pins cannot be read** the whole answer is ``platform.unavailable`` (503), never "no
imported routes" (``run_packages``' rule); the pins are read only when a bound connection has a live
import at all, so a run without one never depends on M9 here.
"""

import json
import logging
import re
import uuid
from dataclasses import dataclass
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import HttpCall, RouteSpec, ToolDescriptor
from oaf_kernel.contracts.m10_runner import ID_PLACEHOLDER, AllowedRequest
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.kinds import KindDefinition, url_host
from oaf_api.m05_tools.mcp_routes import RunToolVersions, broker_placement

logger = logging.getLogger(__name__)

__all__ = ["ImportCandidate", "ImportRoutes", "allowed_entry"]

SCHEMA = "m05_tools"
_PLACEHOLDER = re.compile(r"^\{[^{}/]+\}$")
# A literal path segment the box sends as it is: RFC 3986 pchar without '%', so the raw path the
# broker compares is the template's own text.
_LITERAL = re.compile(r"^[A-Za-z0-9\-._~!$&'()*+,;=:@]+$")


@dataclass(frozen=True)
class ImportCandidate:
    """A bound connection ``route_specs`` has already admitted and read."""

    row_id: uuid.UUID
    connection_id: str
    kind: KindDefinition
    secret_id: str
    settings: dict[str, Any]


def _allowed_path(template: str) -> str | None:
    """The allowlist path of an operation's template, or ``None`` when the matcher cannot hold it
    exactly."""
    segments = template.split("/")
    out = [""]
    for segment in segments[1:]:
        if _PLACEHOLDER.fullmatch(segment):
            out.append(ID_PLACEHOLDER)
        elif segment in ("", ".", "..") or not _LITERAL.fullmatch(segment):
            return None
        else:
            out.append(segment)
    return "/".join(out)


def allowed_entry(call: HttpCall) -> AllowedRequest | None:
    """One exact entry for an imported operation, or ``None`` when it cannot be one."""
    path = _allowed_path(call.path)
    if path is None:
        return None
    keys = frozenset(p.name for p in call.parameters if p.where == "query")
    try:
        return AllowedRequest(method=call.method, path=path, query_keys=keys)
    except ValidationError:
        return None  # a query key the broker cannot name


def _import_of(tool_id: str) -> str | None:
    head, dot, _ = tool_id.partition(".")
    return head if dot and head.startswith("opi_") else None


class ImportRoutes:
    """The imported-API routes of a run's bound connections (the module docstring is the design)."""

    def __init__(self, engine: AsyncEngine, pins: RunToolVersions | None) -> None:
        self._engine = engine
        self._pins = pins

    async def routes(
        self, ctx: TenantContext, candidates: list[ImportCandidate]
    ) -> list[RouteSpec]:
        usable = {c.row_id: c for c in candidates if c.kind.delivery == "brokered"}
        if not usable:
            return []
        async with scoped_transaction(self._engine, ctx) as conn:
            imports = (
                await conn.execute(
                    text(
                        "SELECT i.id, i.connection_id, c.allows_imported_operations, "
                        "c.secret_hosts, c.enters_box, c.secret_id "
                        f"FROM {SCHEMA}.openapi_imports i "
                        f"JOIN {SCHEMA}.connections c ON c.id = i.connection_id "
                        "WHERE i.connection_id = ANY(:ids) AND i.deleted_at IS NULL "
                        "ORDER BY i.id"
                    ),
                    {"ids": list(usable)},
                )
            ).all()
            if not imports:
                return []
            pinned = await self._run_pins(ctx)
            wanted = {
                (tool_id, version)
                for tool_id, version in pinned
                if _import_of(tool_id) in {from_uuid(r.id, "opi") for r in imports}
            }
            if not wanted:
                return []
            ordered = sorted(wanted)
            versions = (
                await conn.execute(
                    text(
                        "SELECT v.tool_id, v.descriptor, s.server_url, s.openapi_import_id "
                        f"FROM {SCHEMA}.tenant_tool_versions v "
                        f"JOIN {SCHEMA}.openapi_snapshots s ON s.id = v.openapi_snapshot_id "
                        "JOIN unnest(CAST(:tools AS text[]), CAST(:versions AS integer[])) "
                        "AS p(tool_id, schema_version) "
                        "ON p.tool_id = v.tool_id AND p.schema_version = v.schema_version "
                        "WHERE v.source = 'openapi'"
                    ),
                    {"tools": [t for t, _ in ordered], "versions": [v for _, v in ordered]},
                )
            ).all()
        by_import: dict[uuid.UUID, list[Any]] = {}
        for version in versions:
            by_import.setdefault(version.openapi_import_id, []).append(version)
        specs: list[RouteSpec] = []
        for row in imports:
            pinned_versions = by_import.get(row.id)
            if not pinned_versions:
                continue
            spec = self._route(usable[row.connection_id], row, pinned_versions)
            if spec is not None:
                specs.append(spec)
        return specs

    async def _run_pins(self, ctx: TenantContext) -> frozenset[tuple[str, int]]:
        if self._pins is None:
            raise ApiError("platform.unavailable", status=503)
        return await self._pins.tool_pins(ctx)

    def _route(self, candidate: ImportCandidate, row: Any, versions: list[Any]) -> RouteSpec | None:
        import_id = from_uuid(row.id, "opi")
        if (
            not row.allows_imported_operations
            or row.enters_box
            or row.secret_id is None
            or from_uuid(row.secret_id, "sec") != candidate.secret_id
        ):
            return None
        server_urls = {v.server_url for v in versions}
        if len(server_urls) != 1:
            return None  # one route has one base URL
        (server_url,) = server_urls
        host = url_host(server_url)
        if host not in tuple(row.secret_hosts or ()):
            return None  # R29
        entries: dict[tuple[str, str, frozenset[str]], AllowedRequest] = {}
        for version in versions:
            stored = version.descriptor
            if not isinstance(stored, dict):
                stored = json.loads(stored)
            try:
                descriptor = ToolDescriptor.model_validate(stored)
            except ValidationError:
                logger.warning("import %s: a pinned version does not validate", import_id)
                return None
            call = descriptor.http_call
            if call is None or call.server_host != host:
                return None  # every pinned descriptor names the one host
            entry = allowed_entry(call)
            if entry is not None:
                entries[(entry.method, entry.path, entry.query_keys)] = entry
        if not entries:
            return None
        placement = broker_placement(candidate.kind, candidate.settings)
        if placement is None:
            return None
        header, scheme, encoding, field = placement
        return RouteSpec(
            route=f"{candidate.connection_id}.{import_id}",
            connection_id=candidate.connection_id,
            template=import_id,
            delivery="brokered",
            base_url=server_url,
            inject_header=header,
            inject_scheme=scheme,
            inject_encoding=encoding,  # type: ignore[arg-type]
            secret_id=candidate.secret_id,
            secret_field=field,
            auth=candidate.kind.route_auth,
            allowed=tuple(entries[k] for k in sorted(entries, key=lambda k: (k[1], k[0]))),
        )
