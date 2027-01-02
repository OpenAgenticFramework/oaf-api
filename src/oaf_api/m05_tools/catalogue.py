# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The static built-in tool catalogue (S10-2). The shipped connection kinds are ``kinds.py``'s
(oaf-api#42).

One file shipped in this package, read once at import:

* ``builtin_tools.json`` — the six built-in tools: slice 2's four (``files.list``,
  ``files.read``, ``files.write``, ``git.open_pull_request``) and the reviewer's two of slices 3
  and 4 (``github.get_pull_request_files``, ``github.post_pull_request_review``, S30-5), each at
  schema version 1 with ``source`` ``builtin`` and no package. **A byte-for-byte copy of
  oaf-box's ``src/oaf_box/tools/builtin_tools.json``**, the single source: the tools run in the
  engine image and validate input and output against that file, so the agent must be offered
  exactly it. A test pins the copy's sha256, so drift fails.

``StaticToolCatalogue`` is M05 section 2's ``ToolCatalogue`` for the slice: ``find_tools``,
``describe_tool`` and ``pin_tools`` over the six. No package, MCP or OpenAPI table exists in slice
2, so nothing else can be found or pinned (S10-2). The catalogue is installation data that names
no tenant, so it reads no database; the one check is the credential kind each operation admits.
"""

import json
import logging
from collections.abc import Iterable, Mapping, Sequence
from importlib import resources
from itertools import combinations
from typing import Any

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import (
    BUILTIN_TOOL_IDS,
    GENERAL_TOOLS,
    PLATFORM_PUBLISHER,
    CertifiedPackageMount,
    NewerTool,
    PackageMount,
    PinnedTool,
    ToolDescriptor,
    ToolList,
    ToolQuery,
    ToolRef,
    query_words,
    search_score,
)
from oaf_kernel.contracts.m05_tools import ToolSummary as CatalogueToolSummary
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m15_assistant import ASSISTANT_PACKAGE
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.packages.manifest import semver_key
from oaf_kernel.pagination import PageParams, decode_cursor, encode_cursor
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.types import ToolSummary

__all__ = [
    "ASSISTANT_ONLY",
    "BUILTIN_TOOLS",
    "PostgresToolCatalogue",
    "StaticToolCatalogue",
    "load_tools",
]

#: The credential kinds each catalogue operation admits (M05 section 2's callers table).
#: ``run (on-behalf-of)`` on the public reads is the assistant's (R20), which is phase 3.
FIND_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
PIN_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})


#: ``details.reason`` of a refusal because the tool is the assistant's own (oaf-api#175).
ASSISTANT_ONLY = "assistant_only"

logger = logging.getLogger(__name__)


def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


def _read(name: str) -> Any:
    return json.loads(resources.files(__package__).joinpath(name).read_text(encoding="utf-8"))


def load_tools(document: Sequence[Mapping[str, Any]]) -> tuple[ToolDescriptor, ...]:
    """The descriptors of a JSON list, refused unless each is a well-formed built-in.

    A shipped file is part of the release, so a defect in it is the release's and fails the
    process at import rather than at the first agent that pins it: every tool built-in with no
    package, each schema an object schema, and no ``(tool, version)`` listed twice. That each
    schema is a valid JSON Schema (draft 2020-12) is asserted by the catalogue's tests, which have
    a validator to hand; this process does not otherwise need one.
    """
    tools = tuple(ToolDescriptor.model_validate(item) for item in document)
    seen: set[tuple[str, int]] = set()
    for tool in tools:
        if tool.source != "builtin":
            raise ValueError(f"{tool.tool_id}: the shipped catalogue holds built-in tools only")
        key = (tool.tool_id, tool.schema_version)
        if key in seen:
            raise ValueError(f"{tool.tool_id} v{tool.schema_version} is listed twice")
        seen.add(key)
        for schema in (tool.input_schema, tool.output_schema):
            if schema.get("type") != "object":
                raise ValueError(f"{tool.tool_id}: input and output schemas describe objects")
    return tools


BUILTIN_TOOLS: tuple[ToolDescriptor, ...] = load_tools(_read("builtin_tools.json"))


def assistant_only(tool: ToolDescriptor) -> bool:
    """Whether the tool is the assistant's own. A box runs the tools of ``oaf/assistant`` only in an
    assistant conversation and refuses to start any other run that pins one, so an agent or a
    workflow holding one can never run (oaf-api#175)."""
    return tool.package == ASSISTANT_PACKAGE


def _pinnable(tool: ToolDescriptor) -> ToolDescriptor:
    """``tool``, or ``tool.not_found`` saying why when it is the assistant's own: M15 pins those
    itself (``pin_package_tools``), so no caller of ``pin_tools`` may hold one."""
    if assistant_only(tool):
        raise ApiError(
            "tool.not_found",
            status=404,
            details={"tool_id": tool.tool_id, "reason": ASSISTANT_ONLY},
        )
    return tool


#: One installed copy of a package: its name, version and identity digest.
_Copy = tuple[str | None, str | None, str | None]


def _copy(pin: PinnedTool) -> _Copy:
    return (pin.package, pin.package_version, pin.identity_digest)


def _declared(manifest: Any) -> frozenset[tuple[str, int]]:
    """The ``(tool id, schema version)`` pairs a stored package manifest declares."""
    stored = manifest if isinstance(manifest, dict) else json.loads(manifest)
    return frozenset((str(t["name"]), int(t["schema_version"])) for t in stored["tools"])


def _unmountable(pins: Sequence[PinnedTool], one: _Copy, other: _Copy) -> ApiError:
    """``package.version_conflict`` naming the package and a tool pinned to each copy."""
    tools = [next(p for p in pins if _copy(p) == copy) for copy in (one, other)]
    return ApiError(
        "package.version_conflict",
        status=409,
        details={
            "package": one[0],
            "tools": [
                {
                    "tool_id": p.tool_id,
                    "schema_version": p.schema_version,
                    "package_version": p.package_version,
                }
                for p in tools
            ],
        },
    )


def _summary(tool: ToolDescriptor, *, general: bool = False) -> CatalogueToolSummary:
    """The row ``listTools`` answers: always the public ``ToolSummary``, typed as the kernel's."""
    return ToolSummary(
        general=general,
        tool_id=tool.tool_id,
        name=tool.name,
        description=tool.description,
        schema_version=tool.schema_version,
        effect=tool.effect,
        connection_kind=tool.connection_kind,
        source=tool.source,
        assistant_only=assistant_only(tool),
    )


def _filtered(tool: ToolDescriptor, query: ToolQuery) -> bool:
    """The query's exact filters: source, effect and connection kind."""
    if query.source is not None and tool.source != query.source:
        return False
    if query.effect is not None and tool.effect != query.effect:
        return False
    if query.connection_kind is not None and tool.connection_kind != query.connection_kind:
        return False
    return True


def ranked(latest: Sequence[ToolDescriptor], query: ToolQuery) -> list[ToolDescriptor]:
    """M05 B7: the tools that pass the filters and match **any** word of ``q`` (the kernel's
    ``query_words`` and ``search_score``, over id, name, description and keywords), ordered by the
    number of distinct words matched, then by tool id. Without words every filtered tool, in tool
    id order."""
    words = query_words(query.q)
    scored: list[tuple[int, ToolDescriptor]] = []
    for tool in latest:
        if not _filtered(tool, query):
            continue
        score = search_score(words, (tool.tool_id, tool.name, tool.description), tool.keywords)
        if words and score == 0:
            continue
        scored.append((score, tool))
    scored.sort(key=lambda pair: (-pair[0], pair[1].tool_id))
    return [tool for _, tool in scored]


def general_tools(
    latest: Mapping[str, ToolDescriptor], query: ToolQuery, matched: Iterable[str]
) -> list[CatalogueToolSummary]:
    """M05 B7: the general web tools (``GENERAL_TOOLS``) a search with ``with_general`` lists
    after its matches, those present that did not match and pass the filters."""
    if not query.with_general:
        return []
    seen = set(matched)
    return [
        _summary(latest[t], general=True)
        for t in GENERAL_TOOLS
        if t in latest and t not in seen and _filtered(latest[t], query)
    ]


def _offset(params: PageParams, ctx: TenantContext) -> int:
    """The offset a cursor carries. The catalogue is a fixed list in a fixed order, so an offset
    cannot skip or repeat a row the way it could over a table that changes during paging."""
    if params.cursor is None:
        return 0
    found = decode_cursor(params.cursor, ctx).get("o")
    if not isinstance(found, int) or isinstance(found, bool) or found < 0:
        raise ApiError("request.bad_cursor", status=400)
    return found


class StaticToolCatalogue:
    """``ToolCatalogue`` over the shipped built-in tools (M05 section 2, S10-2)."""

    def __init__(self, tools: Iterable[ToolDescriptor] = BUILTIN_TOOLS) -> None:
        self._versions: dict[str, dict[int, ToolDescriptor]] = {}
        for tool in tools:
            self._versions.setdefault(tool.tool_id, {})[tool.schema_version] = tool

    def _latest(self) -> list[ToolDescriptor]:
        """The newest schema version of every tool, in tool id order."""
        return [versions[max(versions)] for _, versions in sorted(self._versions.items())]

    def versions_of(self, tool_id: str) -> tuple[int, ...]:
        """Every schema version of one tool, oldest first; ``tool.not_found`` for none."""
        versions = self._versions.get(tool_id)
        if not versions:
            raise ApiError("tool.not_found", status=404)
        return tuple(sorted(versions))

    def _descriptor(self, ref: ToolRef) -> ToolDescriptor:
        versions = self._versions.get(ref.tool_id)
        if not versions:
            raise ApiError("tool.not_found", status=404)
        found = versions.get(ref.schema_version)
        if found is None:
            raise ApiError("tool.version_not_found", status=404)
        return found

    async def find_tools(
        self, ctx: TenantContext, query: ToolQuery, params: PageParams
    ) -> ToolList:
        _admit(ctx, FIND_KINDS)
        latest = self._latest()
        rows = ranked(latest, query)
        start = _offset(params, ctx)
        page = rows[start : start + params.limit]
        end = start + len(page)
        cursor = encode_cursor({"o": end}, ctx) if end < len(rows) else None
        general = (
            general_tools({t.tool_id: t for t in latest}, query, (t.tool_id for t in rows))
            if start == 0
            else []
        )
        return ToolList(items=[_summary(t) for t in page], next_cursor=cursor, general=general)

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor:
        _admit(ctx, FIND_KINDS)
        return self._descriptor(ref)

    async def latest_tool(self, ctx: TenantContext, tool_id: str) -> ToolDescriptor:
        """``getTool``'s descriptor: the newest schema version of one tool."""
        _admit(ctx, FIND_KINDS)
        versions = self.versions_of(tool_id)
        return self._descriptor(ToolRef(tool_id=tool_id, schema_version=versions[-1]))

    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]:
        """Each ref resolved to its immutable pin (rules.md 10), in the order given.

        All or nothing: one unknown tool (``tool.not_found``) or schema version
        (``tool.version_not_found``) refuses the whole list, so a publish never freezes a partial
        set of tools. Built-in pins carry no package, version or identity digest (S10-2).
        """
        _admit(ctx, PIN_KINDS)
        resolved = [_pinnable(self._descriptor(ref)) for ref in refs]
        return [
            PinnedTool(
                tool_id=tool.tool_id,
                schema_version=tool.schema_version,
                package=tool.package,
                package_version=tool.package_version,
                identity_digest=tool.identity_digest,
            )
            for tool in resolved
        ]

    async def newer_versions(self, ctx: TenantContext, pins: list[PinnedTool]) -> list[NewerTool]:
        """For each pin, the newest schema version when it is newer: offered, never applied
        (6.15), as ``PostgresToolCatalogue.newer_versions`` answers it."""
        _admit(ctx, NEWER_KINDS)
        offers: list[NewerTool] = []
        for pin in pins:
            found = self._versions.get(pin.tool_id)
            if found and max(found) > pin.schema_version:
                offers.append(NewerTool(current=pin, newer=_pin(found[max(found)])))
        return offers


# The shipped catalogue is exactly the kernel's built-in tools (S10-2, S30-5): checked once, here,
# so a file that lost or gained a tool fails the import rather than shipping a different catalogue.
if {t.tool_id for t in BUILTIN_TOOLS} != set(BUILTIN_TOOL_IDS):
    raise ValueError("builtin_tools.json must hold exactly the kernel's built-in tools")


# ---------------------------------------------------------------- phase 3 (oaf-api#41)

#: ``newer_versions`` and ``package_mounts``: who may ask (M05 section 2's callers table). Publish
#: and the editor ask for offers; a box's mounts are asked by the run's orchestrator.
NEWER_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation", "run"})
MOUNT_KINDS: frozenset[CredentialKind] = frozenset({"run"})

_INSTALLED = (
    "SELECT v.tool_id, v.schema_version, v.descriptor, p.publisher, p.name, p.version, "
    "p.identity_digest, p.archive_object, p.signature_objects "
    "FROM m05_tools.installation_tool_versions v "
    "LEFT JOIN m05_tools.installation_packages p ON p.id = v.package_id"
)


# A tenant's MCP imports (oaf-api#44) and OpenAPI imports (oaf-api#66), behind the tenant wall:
# each version with whether its tool is still offered -- its server or import not withdrawn, and
# its current snapshot listing it.
_IMPORTED = (
    "SELECT * FROM ("
    "SELECT v.tool_id, v.schema_version, v.descriptor, "
    "(m.deleted_at IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(c.tools) e "
    "WHERE e ->> 'tool_id' = v.tool_id)) AS listed "
    "FROM m05_tools.tenant_tool_versions v "
    "JOIN m05_tools.mcp_snapshots s ON s.id = v.mcp_snapshot_id "
    "JOIN m05_tools.mcp_servers m ON m.id = s.mcp_server_id "
    "LEFT JOIN m05_tools.mcp_snapshots c ON c.id = m.current_snapshot_id "
    "WHERE v.source = 'mcp' "
    "UNION ALL "
    "SELECT v.tool_id, v.schema_version, v.descriptor, "
    "(i.deleted_at IS NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(c.operations) e "
    "WHERE e ->> 'tool_id' = v.tool_id)) AS listed "
    "FROM m05_tools.tenant_tool_versions v "
    "JOIN m05_tools.openapi_snapshots s ON s.id = v.openapi_snapshot_id "
    "JOIN m05_tools.openapi_imports i ON i.id = s.openapi_import_id "
    "LEFT JOIN m05_tools.openapi_snapshots c ON c.id = i.current_snapshot_id "
    "WHERE v.source = 'openapi'"
    ") x WHERE true"
)


def _imported(row: Any) -> ToolDescriptor:
    stored = row.descriptor if isinstance(row.descriptor, dict) else json.loads(row.descriptor)
    return ToolDescriptor.model_validate(stored)


def _installed(row: Any) -> ToolDescriptor:
    """A registered tool version: its stored descriptor and its package's own three fields."""
    stored = row.descriptor if isinstance(row.descriptor, dict) else json.loads(row.descriptor)
    if row.publisher is None:
        return ToolDescriptor.model_validate(stored)
    return ToolDescriptor.model_validate(
        {
            **stored,
            "package": f"{row.publisher}/{row.name}",
            "package_version": row.version,
            "identity_digest": row.identity_digest,
        }
    )


def _pin(tool: ToolDescriptor) -> PinnedTool:
    return PinnedTool(
        tool_id=tool.tool_id,
        schema_version=tool.schema_version,
        package=tool.package,
        package_version=tool.package_version,
        identity_digest=tool.identity_digest,
    )


class PostgresToolCatalogue:
    """M05 section 2's ``ToolCatalogue`` from phase 3: the shipped built-ins and every tool
    version an installation package registered (``m05_tools.installation_tool_versions``).

    The built-ins are the release's and are never shadowed: install refuses a tool id a built-in
    holds (``packages.py``), and a built-in is answered first here regardless. A tenant's MCP
    imports (``m05_tools.tenant_tool_versions``, source ``mcp``, oaf-api#44) and OpenAPI imports
    (source ``openapi``, oaf-api#66) come after both and shadow neither; tenant packages join with
    their own task. A
    registered schema version is immutable (``0005_tools``' trigger), so a pin resolved here
    never changes afterwards.

    Reads run under the caller's own credential; the installation tables carry no tenant and the
    API login reads them, so every caller of a tenant sees the same installation catalogue.
    """

    def __init__(self, engine: AsyncEngine, builtins: StaticToolCatalogue | None = None) -> None:
        self._engine = engine
        self._builtins = builtins or StaticToolCatalogue()

    async def _versions(
        self, ctx: TenantContext, tool_id: str | None = None, *, withdrawn: bool = False
    ) -> dict[str, dict[int, ToolDescriptor]]:
        """Every tool's schema versions: the built-ins, then the installation rows, then the
        caller's tenant's MCP and OpenAPI imports (oaf-api#44, oaf-api#66), each kind never
        shadowing the one before it.

        An imported tool is answered only while its server is registered and its current
        snapshot lists it; ``withdrawn`` adds the rest, for the reads a published pin still needs
        (``describe_tool``, ``getTool``): a version is never removed while anything can run it
        (rules 10), but a withdrawn tool is neither listed nor pinned again.
        """
        if tool_id is not None:
            return await self._versions_of(ctx, frozenset({tool_id}), withdrawn=withdrawn)
        return await self._versions_of(ctx, None, withdrawn=withdrawn)

    async def _versions_of(
        self, ctx: TenantContext, tool_ids: frozenset[str] | None, *, withdrawn: bool
    ) -> dict[str, dict[int, ToolDescriptor]]:
        """``_versions`` for every tool (``None``) or for exactly these tool ids, read in one
        transaction. Each id is answered as ``_versions`` answers it alone: a built-in from the
        release, never from a row; any other from the installation rows, then the tenant's
        imports."""
        versions: dict[str, dict[int, ToolDescriptor]] = {
            t: dict(v) for t, v in self._builtins._versions.items()
        }
        wanted = None if tool_ids is None else sorted(tool_ids - set(versions))
        if wanted == []:
            return {t: versions[t] for t in tool_ids or () if t in versions}
        statement = _INSTALLED + ("" if wanted is None else " WHERE v.tool_id = ANY(:t)")
        tenant = _IMPORTED + ("" if wanted is None else " AND x.tool_id = ANY(:t)")
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (await conn.execute(text(statement), {"t": wanted})).all()
            imported = (await conn.execute(text(tenant), {"t": wanted})).all()
        for row in rows:
            if row.tool_id in self._builtins._versions:
                continue  # a built-in is the release's (never reached: install refuses it)
            versions.setdefault(row.tool_id, {})[row.schema_version] = _installed(row)
        held = set(versions)
        for row in imported:
            if row.tool_id in held:
                continue  # never shadows a built-in or an installation tool (import refuses it)
            if not (withdrawn or row.listed):
                continue
            versions.setdefault(row.tool_id, {})[row.schema_version] = _imported(row)
        if tool_ids is not None:
            return {t: versions[t] for t in tool_ids if t in versions}
        return versions

    @staticmethod
    def _resolve(versions: dict[str, dict[int, ToolDescriptor]], ref: ToolRef) -> ToolDescriptor:
        found = versions.get(ref.tool_id)
        if not found:
            raise ApiError("tool.not_found", status=404)
        descriptor = found.get(ref.schema_version)
        if descriptor is None:
            raise ApiError("tool.version_not_found", status=404)
        return descriptor

    async def find_tools(
        self, ctx: TenantContext, query: ToolQuery, params: PageParams
    ) -> ToolList:
        """The newest schema version of each tool. Without words in ``q``, in tool id order, the
        cursor carrying the last tool id answered, so a tool registered while paging is neither
        skipped nor repeated. With words, ranked by M05 B7's rule, the cursor carrying an offset
        into that ranking. ``with_general`` adds the general web tools that did not match, on the
        first page only, outside ``items``."""
        _admit(ctx, FIND_KINDS)
        cursor_data: dict[str, Any] = {}
        if params.cursor is not None:
            cursor_data = decode_cursor(params.cursor, ctx)
        versions = await self._versions(ctx)
        latest = {t: versions[t][max(versions[t])] for t in sorted(versions)}
        rows = ranked(list(latest.values()), query)
        first = params.cursor is None
        if query_words(query.q):
            offset = cursor_data.get("o", 0)
            if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
                raise ApiError("request.bad_cursor", status=400)
            page = rows[offset : offset + params.limit]
            more = offset + params.limit < len(rows)
            cursor = encode_cursor({"o": offset + params.limit}, ctx) if more else None
        else:
            after = cursor_data.get("after")
            if params.cursor is not None and not isinstance(after, str):
                raise ApiError("request.bad_cursor", status=400)
            rest = [t for t in rows if after is None or t.tool_id > after]
            page = rest[: params.limit]
            cursor = (
                encode_cursor({"after": page[-1].tool_id}, ctx)
                if len(rest) > params.limit and page
                else None
            )
        general = general_tools(latest, query, (t.tool_id for t in rows)) if first else []
        return ToolList(items=[_summary(t) for t in page], next_cursor=cursor, general=general)

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor:
        _admit(ctx, FIND_KINDS)
        return self._resolve(await self._versions(ctx, ref.tool_id, withdrawn=True), ref)

    async def describe_tools(
        self, ctx: TenantContext, refs: Sequence[ToolRef]
    ) -> list[ToolDescriptor | ApiError]:
        """``describe_tool`` for each ref, in order, from one read of the catalogue: each entry
        is the descriptor ``describe_tool`` answers for that ref, or the ``ApiError`` it raises.
        Nothing is cached; every call reads the rows as they stand."""
        try:
            _admit(ctx, FIND_KINDS)
        except ApiError as refused:
            return [refused for _ in refs]
        versions = await self._versions_of(ctx, frozenset(r.tool_id for r in refs), withdrawn=True)
        answers: list[ToolDescriptor | ApiError] = []
        for ref in refs:
            try:
                answers.append(self._resolve(versions, ref))
            except ApiError as refused:
                answers.append(refused)
        return answers

    async def describe_tools_or_current(
        self, ctx: TenantContext, wanted: Sequence[tuple[str, int | None]]
    ) -> list[ToolDescriptor | ApiError]:
        """``describe_tools`` where a schema version may be ``None``: that entry is the tool's
        current descriptor, as ``latest_tool`` answers it. One read of the catalogue for all of
        them (M08's trio reads a ``listWorkflows`` page's tool effects with it)."""
        try:
            _admit(ctx, FIND_KINDS)
        except ApiError as refused:
            return [refused for _ in wanted]
        versions = await self._versions_of(ctx, frozenset(t for t, _ in wanted), withdrawn=True)
        answers: list[ToolDescriptor | ApiError] = []
        for tool_id, schema_version in wanted:
            found = versions.get(tool_id)
            try:
                if schema_version is None and found:
                    answers.append(found[max(found)])
                else:
                    answers.append(
                        self._resolve(
                            versions, ToolRef(tool_id=tool_id, schema_version=schema_version or 1)
                        )
                    )
            except ApiError as refused:
                answers.append(refused)
        return answers

    async def tool_versions(self, ctx: TenantContext, tool_id: str) -> tuple[int, ...]:
        """Every schema version of one tool, oldest first; ``tool.not_found`` for none."""
        _admit(ctx, FIND_KINDS)
        found = (await self._versions(ctx, tool_id, withdrawn=True)).get(tool_id)
        if not found:
            raise ApiError("tool.not_found", status=404)
        return tuple(sorted(found))

    async def latest_tool(self, ctx: TenantContext, tool_id: str) -> ToolDescriptor:
        """``getTool``'s descriptor: the newest schema version of one tool."""
        _admit(ctx, FIND_KINDS)
        found = (await self._versions(ctx, tool_id, withdrawn=True)).get(tool_id)
        if not found:
            raise ApiError("tool.not_found", status=404)
        return found[max(found)]

    async def pin_tools(self, ctx: TenantContext, refs: list[ToolRef]) -> list[PinnedTool]:
        """All or nothing, in the order given (rules.md 10); a package tool's pin names its
        package, version and identity digest, a built-in's none (S10-2).

        The pins given back together can be mounted in one box (oaf-api#230): see
        :meth:`_mountable`."""
        _admit(ctx, PIN_KINDS)
        versions = await self._versions(ctx)
        pins = [_pin(_pinnable(self._resolve(versions, ref))) for ref in refs]
        return await self._mountable(ctx, pins)

    async def _mountable(self, ctx: TenantContext, pins: list[PinnedTool]) -> list[PinnedTool]:
        """``pins``, with no two copies of one package that a box would refuse together.

        A tool version's row names the copy that registered it first, so tools added in different
        releases of a package name different copies of it. A box mounts every copy its pins name,
        and refuses two that declare the same tool version (``package.version_conflict``).

        Copies with no tool version in common are left as they are. When two clash, a platform
        package's pins all move to one copy that declares every tool pinned from it: the lowest
        such version, so installing a newer release does not change the answer. Install refuses a
        tool version registered again with another descriptor, so it is the same tool in either
        copy. Another publisher's pins are not moved, because a run accepts a moved pin from the
        platform alone (the orchestrator's ``same_tool``). Pins that cannot be moved are refused
        here, naming two tools, rather than at every start of every run."""
        copies: dict[str, set[_Copy]] = {}
        for pin in pins:
            if pin.package is not None:
                copies.setdefault(pin.package, set()).add(_copy(pin))
        mixed = sorted(package for package, found in copies.items() if len(found) > 1)
        if not mixed:
            return pins
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "SELECT publisher || '/' || name AS package, version, identity_digest, "
                        "manifest FROM m05_tools.installation_packages "
                        "WHERE publisher || '/' || name = ANY(:p)"
                    ),
                    {"p": mixed},
                )
            ).all()
        declared = {(r.package, r.version, r.identity_digest): _declared(r.manifest) for r in rows}
        moved: dict[str, _Copy] = {}
        for package in mixed:
            clash = next(
                (
                    (one, other)
                    for one, other in combinations(sorted(copies[package], key=str), 2)
                    if declared.get(one, frozenset()) & declared.get(other, frozenset())
                ),
                None,
            )
            if clash is None:
                continue
            wanted = {(p.tool_id, p.schema_version) for p in pins if p.package == package}
            whole = [c for c, tools in declared.items() if c[0] == package and wanted <= tools]
            if not whole or package.split("/", 1)[0] != PLATFORM_PUBLISHER:
                raise _unmountable(pins, *clash)
            moved[package] = min(whole, key=lambda c: semver_key(str(c[1])))
        return [
            pin
            if pin.package not in moved
            else pin.model_copy(
                update={
                    "package_version": moved[pin.package][1],
                    "identity_digest": moved[pin.package][2],
                }
            )
            for pin in pins
        ]

    async def newer_versions(self, ctx: TenantContext, pins: list[PinnedTool]) -> list[NewerTool]:
        """For each pin, the newest schema version when it is newer: offered, never applied
        (6.15). A pin with nothing newer, or of a tool no longer listed, is left out."""
        _admit(ctx, NEWER_KINDS)
        versions = await self._versions(ctx)
        offers: list[NewerTool] = []
        for pin in pins:
            found = versions.get(pin.tool_id)
            if found and max(found) > pin.schema_version:
                offers.append(NewerTool(current=pin, newer=_pin(found[max(found)])))
        return offers

    async def package_mounts(
        self, ctx: TenantContext, pins: list[PinnedTool]
    ) -> list[PackageMount]:
        """The installation objects a box mounts for these pins (ADR 0002 rule 5): one per
        package version, none for a built-in, each with its archive, signatures **and the
        publisher key certificates** install stored (M05 *Amendments (2026-11-18)* item 4), so the
        box can chain the signer to a pinned root at start; ``package.not_found`` for a pin whose
        package version is not installed with that identity."""
        _admit(ctx, MOUNT_KINDS)
        wanted = {
            (p.package, p.package_version, p.identity_digest) for p in pins if p.package is not None
        }
        packages: list[PackagePin] = []
        for package, version, identity in sorted(wanted, key=str):
            if version is None or identity is None:
                raise ApiError("package.not_found", status=404)
            packages.append(PackagePin(package=package, version=version, identity_digest=identity))
        return list(await self.mounts_of_packages(ctx, packages))

    async def mounts_of_packages(
        self, ctx: TenantContext, packages: Sequence[PackagePin]
    ) -> list[CertifiedPackageMount]:
        """The mount of each package, in the order asked: the installed row whose publisher, name,
        version **and** identity digest all equal the pin's, as the kernel's
        ``CertifiedPackageMount`` (oaf-kernel#185; it retires the local subclass that carried the
        certificates until the kernel did). ``package.not_found`` for the first that is not
        installed so, and nothing is answered for the rest.

        This says nothing about whose pins these are: ``RunPackageMounts`` checks them against the
        caller's own run before asking. A stored row the kernel's type refuses (no certificate, or
        a handle M18 could not fetch) cannot start a box, so it is ``package.not_found`` too, and
        logged, since install refuses to write one."""
        _admit(ctx, MOUNT_KINDS)
        mounts: list[CertifiedPackageMount] = []
        async with scoped_transaction(self._engine, ctx) as conn:
            for pin in packages:
                if pin.identity_digest is None or "/" not in pin.package:
                    raise ApiError("package.not_found", status=404)
                publisher, name = pin.package.split("/", 1)
                row = (
                    await conn.execute(
                        text(
                            "SELECT archive_object, signature_objects, certificate_objects "
                            "FROM m05_tools.installation_packages WHERE publisher = :p "
                            "AND name = :n AND version = :v AND identity_digest = :i"
                        ),
                        {"p": publisher, "n": name, "v": pin.version, "i": pin.identity_digest},
                    )
                ).first()
                if row is None:
                    raise ApiError("package.not_found", status=404)
                try:
                    mount = CertifiedPackageMount(
                        package=pin.package,
                        package_version=pin.version,
                        identity_digest=pin.identity_digest,
                        archive_object=row.archive_object,
                        signature_objects=tuple(row.signature_objects),
                        certificate_objects=tuple(row.certificate_objects or ()),
                    )
                except ValidationError:
                    logger.error("an installed package's row cannot be mounted; refused")
                    raise ApiError("package.not_found", status=404) from None
                mounts.append(mount)
        return mounts
