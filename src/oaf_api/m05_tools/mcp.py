# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's outside MCP servers: registration, refresh, the snapshots and the tool versions they make
(contract M05 section 3 *MCP servers*; phase 3 Task 2b, oaf-api#44).

**Everything a server answers is untrusted input.** Its tool list, names, descriptions and schemas
come from outside the platform, so each is bounded and checked before anything is stored, and a
listing that fails any check is refused whole (``mcp_server.invalid_tools``): no partial import.
The checks, in ``parse_tools``: at most ``MAX_TOOLS`` tools over at most ``MAX_PAGES`` pages and
``MAX_LISTING_BYTES`` in all; a name as the MCP specification spells one (``[A-Za-z0-9_.-]``, 1 to
128), listed once, and mapping to a tool id no other name of the listing maps to; a description of
at most ``MAX_DESCRIPTION_CHARS``; an ``inputSchema`` (and an ``outputSchema``, when given) that is
an object schema, valid JSON Schema 2020-12, at most ``MAX_SCHEMA_BYTES`` and ``MAX_SCHEMA_DEPTH``
deep, whose every ``$ref``, ``$dynamicRef``, ``$recursiveRef`` and ``$id`` is a local ``#…``
pointer and whose ``$schema``, if any, is 2020-12, and which resolves through ``NO_RETRIEVAL``, the
registry that fetches nothing (``tool_schema_validator``), so nothing that later validates against
it is sent anywhere; and no text anywhere that Postgres cannot hold (a NUL, a lone surrogate). Only
the fields named here are kept; ``annotations`` and anything else the server sends are dropped.

**An authenticated server can echo its credential.** Before parsing, every string of the listing
(keys included) is scrubbed of every form of what the import sent (``credential_forms``: plain,
percent-encoded, hex, base64 and base64url at any offset, in any ASCII case); after parsing, the
descriptors are read Unicode case-folded, and any form still there refuses the import. The egress
proxy does not redact a platform-side answer (the broker's redaction, oaf-runner#65, is on the
run's routes), so this is the one place it happens.

**An imported tool is ``write_act``** unless the builder named it in ``read_tools`` at
registration (P3S-5, C80, Gaps 13). MCP annotations never decide an effect. No imported tool names
a reconcile check, so an unknown outcome waits for a person (``tool.no_reconcile``, T4).

**A server never overwrites anything.** Its tools are named ``<mcps id>.<name>``, so they live
under the server's own id and cannot be named by another server, another tenant, a built-in or a
publisher (whose tools are ``<publisher>.…`` and whose slug never holds ``_``). A tool id an
installation row holds anyway is refused at import, and the catalogue answers the built-in and
installation rows first regardless. A refresh compares each tool with its newest registered schema
version and registers a **new** version for a change; a registered version is immutable
(``0005_tools``' trigger), so a pin never moves (ADR 0002 rule 10).

**Where the server is contacted** (R18). ``tools/list`` is fetched only through
``M10.proxy_fetch``, which refuses private, loopback, link-local, metadata and platform-internal
addresses. A refused address, a DNS failure, a timeout, a closed port and a server that answers
anything but a 2xx all answer the one ``mcp_server.unreachable``, so the endpoint is no oracle
for what the platform can reach. Only a URL that is not ``https`` (or is not one plain URL) is
``mcp_server.url_invalid``, decided before any fetch.

**A connection's secret** (R29). Named at registration, it is attached only when the URL's host
is in the connection's ``secret_hosts`` -- ``connection.host_not_allowed`` otherwise, before any
fetch and before the secret is read -- and the caller must hold ``connection.use`` on it. As the
connection test does: one credential-free request first, so the secret never travels toward an
address the proxy has not let through; then ``secret_hosts`` is read again under a ``FOR SHARE``
lock that is held through the secret read (``M03.use_secret``, reason ``mcp_import``) and every
credential-bearing request, so a host taken out of ``secret_hosts`` meanwhile stops the import.
The secret goes only in ``injected_headers``, which the proxy drops on any hop to another origin.

**The transport** is MCP's streamable HTTP, stateless subset: ``initialize``,
``notifications/initialized`` and ``tools/list`` (followed through ``nextCursor``), each one POST
whose answer is JSON or an event stream. ``proxy_fetch`` answers one whole body per request and
returns only ``content-type``, ``retry-after`` and ``location`` (M10's allow-list), so a server
that insists on an ``Mcp-Session-Id`` cannot be followed through it; such a server answers a
non-2xx to ``tools/list`` and is ``mcp_server.unreachable``.
"""

import asyncio
import base64
import json
import re
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import quote, quote_plus, urlsplit

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError  # type: ignore[import-untyped]
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m05_tools import (
    BUILTIN_TOOL_IDS,
    ToolDescriptor,
    ToolRef,
    imported_tool_id,
)
from oaf_kernel.contracts.m10_runner import (
    CONNECT_TIMEOUT_S,
    EGRESS_UNREACHABLE,
    FETCH_TIMEOUT_S,
    EgressFetch,
    OutboundRequest,
    OutboundResponse,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource, Unresolvable
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.kinds import KINDS as CATALOGUE
from oaf_api.m05_tools.kinds import KindDefinition, url_host
from oaf_api.m05_tools.service import (
    ConnectionAudit,
    ConnectionAuthorizer,
    ConnectionSecretUse,
)

__all__ = [
    "MCP_MANAGE",
    "McpServer",
    "McpServerDetail",
    "McpServerPage",
    "McpServers",
    "McpSnapshot",
    "RegisterMcpServerRequest",
    "mcp_tool_id",
    "parse_tools",
]

SCHEMA = "m05_tools"
#: registerMcpServer, refreshMcpServer, deleteMcpServer (the kernel's declaration, P3S-3); the two
#: reads take it too, because the kernel declares no read action for a server and its URL is a
#: builder's setting (the imported tools are listed to everyone through ``listTools``).
MCP_MANAGE = "mcp_server.manage"
USE = "connection.use"
#: The out-of-run reason M3 audits an import's secret read under (contract M05 *Depends on*).
IMPORT_REASON = "mcp_import"
#: The protocol revision this client speaks first; the server's answer is sent back on later calls.
PROTOCOL_VERSION = "2025-06-18"

# Bounds on what a server may answer (the module docstring says why each exists).
MAX_TOOLS = 256
MAX_PAGES = 16
MAX_LISTING_BYTES = 4_194_304
MAX_NAME_CHARS = 128
MAX_DESCRIPTION_CHARS = 8_192
MAX_SCHEMA_BYTES = 65_536
MAX_SCHEMA_DEPTH = 32
MAX_EVENTS = 1_000
#: The longest one import may take, every request included (a timeout is ``unreachable``).
IMPORT_DEADLINE_S = 4 * (CONNECT_TIMEOUT_S + FETCH_TIMEOUT_S) + 10
#: The most snapshots ``getMcpServer`` answers, newest first.
SNAPSHOTS_SHOWN = 20

_MCP_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_JSON = "application/json"
_ACCEPT = "application/json, text/event-stream"
_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_BUILTINS = frozenset(BUILTIN_TOOL_IDS)


# ---------------------------------------------------------------------------------- shapes

_REQUEST = ConfigDict(extra="forbid")


class RegisterMcpServerRequest(BaseModel):
    """``registerMcpServer``'s body. ``read_tools`` (P3S-5, C80) names the MCP tools the builder
    admits as reads; every other imported tool is ``write_act``."""

    model_config = _REQUEST

    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=1, max_length=2048)
    connection_id: str | None = Field(default=None, max_length=80)
    read_tools: list[str] = Field(default_factory=list, max_length=MAX_TOOLS)


class McpServer(BaseModel):
    """A registered outside MCP server. Never a secret: ``connection_id`` names the connection
    whose secret the proxy attaches, not the secret."""

    id: str
    name: str
    url: str
    connection_id: str | None
    status: Literal["importing", "ok", "failed"]
    read_tools: list[str]
    current_snapshot_id: str | None
    tool_count: int
    created_by: str
    created_at: AwareDatetime
    updated_at: AwareDatetime


class McpSnapshotSummary(BaseModel):
    id: str
    taken_at: AwareDatetime
    tool_count: int


class McpServerDetail(McpServer):
    """``getMcpServer``: the server and its newest snapshots (at most ``SNAPSHOTS_SHOWN``)."""

    snapshots: list[McpSnapshotSummary]


class McpServerPage(Page[McpServer]):
    model_config = ConfigDict(title="McpServerPage")


class McpSnapshotTool(BaseModel):
    """One tool of a snapshot: its tool id, the MCP name it was listed under, and the schema version
    the snapshot holds it at."""

    tool_id: str
    name: str
    schema_version: int
    effect: Literal["read", "write_act"]


class McpSnapshot(BaseModel):
    """``refreshMcpServer``: the new snapshot. ``new_versions`` are the schema versions it
    registered; every pinned version is unchanged."""

    id: str
    mcp_server_id: str
    taken_at: AwareDatetime
    tool_count: int
    tools: list[McpSnapshotTool]
    new_versions: list[ToolRef]


# ------------------------------------------------------------------------- the listing


class _Unreachable(Exception):
    """No usable answer: refused, down, timed out, or anything but a 2xx."""


class _Invalid(Exception):
    """An answer that is not an MCP answer, or tools that cannot be imported."""


def _unreachable() -> ApiError:
    # No details: the answer must be the same for every cause (R18).
    return ApiError("mcp_server.unreachable", status=502)


def _invalid_tools() -> ApiError:
    return ApiError("mcp_server.invalid_tools", status=502)


def _url_invalid() -> ApiError:
    return ApiError("mcp_server.url_invalid", status=400)


def check_url(url: str) -> str:
    """An ``https`` URL with a host and no user information, query or fragment, that the egress
    proxy's own request model accepts; ``mcp_server.url_invalid`` otherwise.

    Purely a matter of spelling, so it says nothing about what is reachable. No query: a key
    belongs in a connection, where it is write-only, and never in a URL that is stored and shown.
    """
    if url != url.strip() or "\\" in url:
        raise _url_invalid()
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
        or url.endswith(("?", "#"))
    ):
        raise _url_invalid()
    try:
        OutboundRequest(method="POST", url=url, route_kind="key_test")
    except ValueError:
        raise _url_invalid() from None
    return url


def check_read_tools(names: Sequence[str]) -> list[str]:
    """``read_tools``: MCP names, each once; ``request.validation`` otherwise. A name the server
    does not list (yet) is kept: it admits that tool as a read when it appears, which is the
    builder's statement either way."""
    if len(set(names)) != len(names) or not all(_MCP_NAME.fullmatch(n) for n in names):
        raise ApiError("request.validation", status=400, details={"field": "read_tools"})
    return list(names)


def _event_stream(body: str) -> Iterator[str]:
    """The ``data`` of each event of a ``text/event-stream`` body (lines joined by ``\\n``)."""
    data: list[str] = []
    for line in body.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line == "":
            if data:
                yield "\n".join(data)
            data = []
        elif line.startswith("data:"):
            value = line[5:]
            data.append(value[1:] if value.startswith(" ") else value)
    if data:
        yield "\n".join(data)


def _messages(answer: OutboundResponse) -> list[Any]:
    """The JSON-RPC messages of one answer, JSON or an event stream; ``_Invalid`` for anything
    that is neither (including JSON nested past the interpreter's recursion limit)."""
    kind = answer.headers.get("content-type", "").split(";")[0].strip().lower()
    try:
        body = answer.body.decode("utf-8")
        if kind == "text/event-stream":
            found: list[Any] = []
            for count, data in enumerate(_event_stream(body)):
                if count >= MAX_EVENTS:
                    raise _Invalid()
                parsed = json.loads(data)
                found.extend(parsed if isinstance(parsed, list) else [parsed])
            return found
        parsed = json.loads(body)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Invalid() from None
    return parsed if isinstance(parsed, list) else [parsed]


def _result(answer: OutboundResponse, request_id: int) -> dict[str, Any]:
    """The ``result`` of the response to ``request_id``. A JSON-RPC error is the server declining
    to answer (``_Unreachable``); no response, or a result that is not an object, ``_Invalid``."""
    for message in _messages(answer):
        if not isinstance(message, dict) or message.get("id") != request_id:
            continue  # a notification or a request from the server: not ours to answer
        if "error" in message:
            raise _Unreachable()
        result = message.get("result")
        if not isinstance(result, dict):
            raise _Invalid()
        return result
    raise _Invalid()


@dataclass
class _Session:
    """One import's requests to one server, all through the egress proxy."""

    egress: EgressFetch
    ctx: TenantContext
    url: str
    credential: tuple[str, SecretStr] | None
    version: str | None = None
    received: int = 0

    async def post(self, payload: Mapping[str, Any]) -> OutboundResponse:
        headers = {"Content-Type": _JSON, "Accept": _ACCEPT}
        if self.version is not None:
            headers["MCP-Protocol-Version"] = self.version
        injected = {} if self.credential is None else {self.credential[0]: self.credential[1]}
        try:
            request = OutboundRequest(
                method="POST",
                url=self.url,
                route_kind="key_test",
                headers=headers,
                injected_headers=injected,
                # ``body`` is ``Base64Bytes``: the model takes base64 text and holds the bytes.
                body=base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()),
            )
        except ValueError:
            # A connection whose header collides with one this request sets (``Accept``, say)
            # cannot be carried; the message names the rule, never the value.
            raise _Unreachable() from None
        try:
            answer = await self.egress.proxy_fetch(self.ctx, request)
        except ApiError as exc:
            if exc.code == EGRESS_UNREACHABLE:
                raise _Unreachable() from None
            raise
        if not 200 <= answer.status < 300:
            raise _Unreachable()  # only a 2xx is an answer (the connection test's rule)
        self.received += len(answer.body)
        if self.received > MAX_LISTING_BYTES:
            raise _Invalid()
        return answer

    async def initialize(self) -> None:
        answer = await self.post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "oaf-api", "version": "1"},
                },
            }
        )
        version = _result(answer, 1).get("protocolVersion")
        if not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z.-]{1,32}", version):
            raise _Invalid()
        self.version = version
        await self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    async def list_tools(self) -> list[Any]:
        listed: list[Any] = []
        cursor: str | None = None
        for page in range(MAX_PAGES):
            params: dict[str, Any] = {} if cursor is None else {"cursor": cursor}
            request_id = 2 + page
            answer = await self.post(
                {"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": params}
            )
            result = _result(answer, request_id)
            tools = result.get("tools")
            if not isinstance(tools, list):
                raise _Invalid()
            listed.extend(tools)  # MAX_TOOLS is parse_tools'; bytes and pages are bounded here
            following = result.get("nextCursor")
            if following is None:
                return listed
            if not isinstance(following, str) or not 1 <= len(following) <= 1024:
                raise _Invalid()
            cursor = following
        raise _Invalid()  # still paging after MAX_PAGES pages


async def fetch_listing(
    egress: EgressFetch,
    ctx: TenantContext,
    url: str,
    credential: tuple[str, SecretStr] | None = None,
) -> list[Any]:
    """The server's raw ``tools/list`` entries, all pages, within ``IMPORT_DEADLINE_S``.
    ``_Unreachable`` or ``_Invalid`` for a failure; another egress error is raised as it is."""
    session = _Session(egress, ctx, url, credential)

    async def run() -> list[Any]:
        await session.initialize()
        return await session.list_tools()

    try:
        return await asyncio.wait_for(run(), timeout=IMPORT_DEADLINE_S)
    except TimeoutError:
        raise _Unreachable() from None


# ------------------------------------------------------------------------- the tools


def mcp_tool_id(server_id: str, name: str) -> str:
    """``<mcps or opi id>.<segment>``: the kernel's ``imported_tool_id`` (oaf-kernel#295), the MCP
    name or operation key lower-cased, every character outside ``[a-z0-9_]`` written ``_``,
    prefixed ``t_`` when it does not start with a letter, and cut to 64 characters. Two names of
    one listing that map to one id are refused by ``parse_tools``."""
    return imported_tool_id(server_id, name)


#: Keywords that name another schema by URI. Each must be a local ``#…`` pointer: an import's
#: schemas are validated against later (here and in the box), and nothing they name may be fetched.
_REFERENCE_KEYWORDS = frozenset({"$ref", "$dynamicRef", "$recursiveRef"})
#: The one ``$schema`` admitted: the dialect every validator here already holds.
_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def _refuse_retrieval(uri: str) -> Resource[Any]:
    """The ``retrieve`` of every registry an imported schema is validated with: nothing is ever
    fetched, so a reference that is not inside the schema itself does not resolve."""
    raise NoSuchResource(ref=uri)  # type: ignore[call-arg]


#: The registry every validation of an imported schema uses (the referencing ``Registry`` with a
#: ``retrieve`` that refuses, so no URI a server names is ever looked up).
NO_RETRIEVAL: Registry[Any] = Registry(retrieve=_refuse_retrieval)  # type: ignore[call-arg]


def tool_schema_validator(schema: Mapping[str, Any]) -> Any:
    """A 2020-12 validator for an imported schema, over ``NO_RETRIEVAL``."""
    return Draft202012Validator(schema, registry=NO_RETRIEVAL)


def _walk(value: Any, depth: int = 0) -> None:
    """Every string (key or value) storable as Postgres ``jsonb`` text, the nesting bounded, and
    no keyword pointing outside the schema: ``$ref``, ``$dynamicRef`` and ``$recursiveRef`` only
    as a local ``#…`` pointer, ``$id`` only as a plain-name ``#…`` anchor, ``$schema`` only the
    2020-12 dialect."""
    if depth > MAX_SCHEMA_DEPTH:
        raise _Invalid()
    if isinstance(value, str):
        if "\x00" in value:
            raise _Invalid()
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate
            raise _Invalid() from None
    elif isinstance(value, dict):
        for key, item in value.items():
            _walk(key, depth + 1)
            if key in _REFERENCE_KEYWORDS or key == "$id":
                if not (isinstance(item, str) and item.startswith("#")):
                    raise _Invalid()  # nothing that validates against it may be sent elsewhere
            if key == "$schema" and item != _DIALECT:
                raise _Invalid()
            _walk(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _walk(item, depth + 1)


def _schema(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("type") != "object":
        raise _Invalid()
    _walk(value)
    if len(json.dumps(value, separators=(",", ":"))) > MAX_SCHEMA_BYTES:
        raise _Invalid()
    try:
        Draft202012Validator.check_schema(value)
        # Every local reference resolves, through the registry that fetches nothing.
        tool_schema_validator(value).is_valid({})
    except (SchemaError, RecursionError, Unresolvable):
        # jsonschema raises its own subclass of ``Unresolvable`` for a reference that the
        # registry would not resolve.
        raise _Invalid() from None
    return value


# ------------------------------------------------------------------- echoed credentials

#: What an echoed credential is replaced with in what an import stores.
REDACTED = "[redacted]"
#: A credential part shorter than this is not searched for alone (it would match ordinary text);
#: it is still searched for inside every longer form built from it.
_MIN_FORM = 6


def credential_forms(values: Sequence[str]) -> tuple[str, ...]:
    """Every form of the credential values an import sent that a server could echo back: each
    value plain, percent-encoded (``quote`` and ``quote_plus``, hex in either case), as hex, and
    as base64 and base64url at each of the three byte offsets it could sit at inside a longer
    encoded string (the edge characters, which depend on the neighbours, dropped). Longest first.
    Matching is case-insensitive, so an upper- or lower-cased echo is caught too."""
    forms: set[str] = set()
    for value in values:
        if not value:
            continue
        raw = value.encode()
        found = {value, quote(value, safe=""), quote_plus(value, safe=""), raw.hex()}
        for pad in range(3):
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                text_ = encode(b"\x00" * pad + raw).decode()
                start = {0: 0, 1: 2, 2: 3}[pad]  # characters that still hold the padding bytes
                stem = text_[start:].rstrip("=")
                if (pad + len(raw)) % 3:
                    stem = stem[:-1]  # the last character also holds the following byte
                found.add(stem)
                found.add(encode(raw).decode())
        forms |= {f for f in found if len(f) >= _MIN_FORM}
    return tuple(sorted(forms, key=len, reverse=True))


def scrub(value: Any, forms: Sequence[str]) -> Any:
    """``value`` with every form replaced by ``REDACTED`` in every string, keys included."""
    if not forms:
        return value
    pattern = re.compile("|".join(re.escape(f) for f in forms), re.IGNORECASE)

    def walk(item: Any) -> Any:
        if isinstance(item, str):
            return pattern.sub(REDACTED, item)
        if isinstance(item, dict):
            return {walk(k): walk(v) for k, v in item.items()}
        if isinstance(item, list):
            return [walk(v) for v in item]
        return item

    return walk(value)


def survives(value: Any, forms: Sequence[str]) -> bool:
    """Whether any form is still in ``value``, read Unicode case-folded (so an echo in a case the
    regular expression does not fold, such as ``ß`` for ``ss``, is still found)."""
    folded = json.dumps(value, ensure_ascii=False).casefold()
    return any(f.casefold() in folded for f in forms)


def parse_tools(
    listed: Sequence[Any],
    *,
    server_id: str,
    url: str,
    read_tools: Sequence[str],
    connection_kind: str | None,
) -> list[ToolDescriptor]:
    """The descriptors a listing makes, each at schema version 1 (a refresh renumbers), or
    ``_Invalid`` for the whole listing (the module docstring lists every check)."""
    if len(listed) > MAX_TOOLS:
        raise _Invalid()
    reads = frozenset(read_tools)
    host = url_host(url)
    names: set[str] = set()
    ids: set[str] = set()
    tools: list[ToolDescriptor] = []
    for entry in listed:
        if not isinstance(entry, dict):
            raise _Invalid()
        name = entry.get("name")
        if not isinstance(name, str) or not _MCP_NAME.fullmatch(name) or name in names:
            raise _Invalid()
        description = entry.get("description", "")
        if description is None:
            description = ""
        if not isinstance(description, str) or len(description) > MAX_DESCRIPTION_CHARS:
            raise _Invalid()
        _walk(description)
        input_schema = _schema(entry.get("inputSchema"))
        output = entry.get("outputSchema")
        output_schema = {"type": "object"} if output is None else _schema(output)
        tool_id = mcp_tool_id(server_id, name)
        if tool_id in ids or tool_id in _BUILTINS:
            raise _Invalid()
        names.add(name)
        ids.add(tool_id)
        tools.append(
            ToolDescriptor(
                tool_id=tool_id,
                name=name,
                description=description,
                schema_version=1,
                input_schema=input_schema,
                output_schema=output_schema,
                # P3S-5: never from the server's annotations.
                effect="read" if name in reads else "write_act",
                connection_kind=connection_kind,
                accepts_idempotency_key=False,
                reconcile_operation=None,
                hosts=(host,),
                source="mcp",
            )
        )
    return tools


def _imported(
    listed: Sequence[Any],
    forms: Sequence[str],
    *,
    server_id: str,
    url: str,
    read_tools: Sequence[str],
    connection_kind: str | None,
) -> list[ToolDescriptor]:
    """The listing scrubbed of every echoed credential form, then parsed; refused
    (``mcp_server.invalid_tools``) when it does not parse or when any form survives the scrub."""
    try:
        tools = parse_tools(
            scrub(listed, forms),
            server_id=server_id,
            url=url,
            read_tools=read_tools,
            connection_kind=connection_kind,
        )
    except _Invalid:
        raise _invalid_tools() from None
    if survives([t.model_dump(mode="json") for t in tools], forms):
        raise _invalid_tools()
    return tools


def _contents(descriptor: Mapping[str, Any]) -> dict[str, Any]:
    """A descriptor without its schema version: what two versions are compared on."""
    return {k: v for k, v in descriptor.items() if k != "schema_version"}


# ------------------------------------------------------------------------- the service


@dataclass(frozen=True)
class _Connection:
    row_id: uuid.UUID
    public_id: str
    kind: str
    secret_id: uuid.UUID | None
    settings: dict[str, Any]
    secret_hosts: tuple[str, ...]

    def target(self) -> Target:
        return Target(ref=TargetRef(kind="connection", id=self.public_id))


def _json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _server_uuid(server_id: str) -> uuid.UUID:
    """The UUID inside an ``mcps_`` id, or ``mcp_server.not_found``: a malformed id gets the answer
    a missing one does."""
    try:
        return to_uuid(server_id, "mcps")
    except ApiError:
        raise ApiError("mcp_server.not_found", status=404) from None


def _admit(ctx: TenantContext) -> None:
    if ctx.credential not in _PUBLIC:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


_SERVER_COLUMNS = (
    "m.id, m.name, m.url, m.connection_id, m.status, m.read_tools, m.current_snapshot_id, "
    "COALESCE(s.tool_count, 0) AS tool_count, m.created_by, m.created_at, m.updated_at"
)
_SERVER_FROM = (
    f"FROM {SCHEMA}.mcp_servers m LEFT JOIN {SCHEMA}.mcp_snapshots s "
    "ON s.id = m.current_snapshot_id"
)


def _server(row: Any) -> McpServer:
    return McpServer(
        id=from_uuid(row.id, "mcps"),
        name=row.name,
        url=row.url,
        connection_id=None if row.connection_id is None else from_uuid(row.connection_id, "conn"),
        status=row.status,
        read_tools=list(row.read_tools or ()),
        current_snapshot_id=None
        if row.current_snapshot_id is None
        else from_uuid(row.current_snapshot_id, "snap"),
        tool_count=row.tool_count,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class McpServers:
    """``registerMcpServer``, ``listMcpServers``, ``getMcpServer``, ``refreshMcpServer`` and
    ``deleteMcpServer`` over ``m05_tools`` (the module docstring is the design)."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: ConnectionAudit,
        authorizer: ConnectionAuthorizer,
        *,
        secret_use: ConnectionSecretUse | None = None,
        egress: EgressFetch | None = None,
        kinds: Mapping[str, KindDefinition] = CATALOGUE,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """``egress`` is M10's ``proxy_fetch`` and ``secret_use`` M3's ``for_module("M5")``
        door; without the first an import answers ``platform.unavailable``, and without the
        second so does an import that names a connection."""
        self._engine = engine
        self._audit = audit
        self._authorizer = authorizer
        self._secret_use = secret_use
        self._egress = egress
        self._kinds = dict(kinds)
        self._clock = clock or (lambda: datetime.now(UTC))

    # --- plumbing --------------------------------------------------------------------------------

    async def _record(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        target_id: str,
        after: Mapping[str, Any] | None,
    ) -> None:
        """The audit entry on the change's own connection: both commit or neither does."""
        published = current_connection.set(conn)
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=action,
                    target_kind="mcp_server",
                    target_id=target_id,
                    before=None,
                    after=None if after is None else dict(after),
                    at=self._clock(),
                    request_id=ctx.request_id,
                ),
            )
        finally:
            current_connection.reset(published)

    @staticmethod
    async def _emit(
        conn: AsyncConnection, ctx: TenantContext, type_: str, payload: Mapping[str, Any]
    ) -> None:
        """One event in M5's outbox, in the change's own transaction (R10)."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
            ),
            {
                "t": _ten(ctx),
                "type": type_,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": _json(payload),
            },
        )

    @staticmethod
    async def _connection(
        conn: AsyncConnection, connection_id: str, *, share: bool = False
    ) -> _Connection:
        """One connection of the caller's tenant (the wall hides another's)."""
        try:
            row_id = to_uuid(connection_id, "conn")
        except ApiError:
            raise ApiError("connection.not_found", status=404) from None
        found = (
            await conn.execute(
                text(
                    f"SELECT id, kind, secret_id, settings, secret_hosts FROM {SCHEMA}.connections "
                    "WHERE id = :id" + (" FOR SHARE" if share else "")
                ),
                {"id": row_id},
            )
        ).first()
        if found is None:
            raise ApiError("connection.not_found", status=404)
        return _Connection(
            row_id=found.id,
            public_id=from_uuid(found.id, "conn"),
            kind=found.kind,
            secret_id=found.secret_id,
            settings=dict(found.settings or {}),
            secret_hosts=tuple(found.secret_hosts or ()),
        )

    async def _usable_connection(
        self, ctx: TenantContext, connection_id: str, url: str
    ) -> _Connection:
        """The connection an import attaches, checked before any fetch: the caller holds
        ``connection.use`` on it, the URL's host is in its ``secret_hosts`` (R29), and its kind
        says how a platform-side request carries its secret."""
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._connection(conn, connection_id)
        await self._authorizer.authorize(ctx, USE, row.target())
        if url_host(url) not in row.secret_hosts:
            raise ApiError("connection.host_not_allowed", status=403)
        kind = self._kinds.get(row.kind)
        if (
            kind is None
            or kind.test is None
            or kind.test.inject_encoding == "query"
            or row.secret_id is None
        ):
            # No platform-side way to carry this kind's secret (an OAuth kind before its
            # consent and refresh land, imap_smtp, a key that goes in the query string), or no
            # secret yet.
            raise ApiError("request.validation", status=400, details={"field": "connection_id"})
        return row

    def _credential(
        self, row: _Connection, fields: Mapping[str, SecretStr]
    ) -> tuple[str, SecretStr]:
        """The header and value the kind's platform-side request carries its secret in."""
        kind = self._kinds[row.kind]
        spec = kind.test
        assert spec is not None
        values = [fields[f].get_secret_value() for f in kind.secret_fields]
        if spec.inject_encoding == "basic_pair":
            credential = base64.b64encode(":".join(values).encode()).decode()
        else:
            credential = values[0]
        if spec.inject_scheme:
            credential = f"{spec.inject_scheme} {credential}"
        header = spec.inject_header
        if header.startswith("{") and header.endswith("}"):
            named = row.settings.get(header[1:-1])
            if not isinstance(named, str):
                raise ApiError("platform.internal", status=500)
            header = named
        return header, SecretStr(credential)

    async def _listing(
        self, ctx: TenantContext, url: str, row: _Connection | None
    ) -> tuple[list[Any], tuple[str, ...]]:
        """The raw listing, through the proxy alone; with ``row``, carrying its secret under the
        rules in the module docstring, and every form of what it sent (``credential_forms``).
        Every failure is mapped to its section 5 code here."""
        if self._egress is None:
            raise ApiError("platform.unavailable", status=503)
        try:
            if row is None:
                return await fetch_listing(self._egress, ctx, url), ()
            if self._secret_use is None:
                raise ApiError("platform.unavailable", status=503)
            # Vetted without the secret: the proxy refuses a forbidden address the same way it
            # refuses a down one, so only an address it has let through ever sees the secret.
            if not await self._answered(ctx, url):
                raise _Unreachable()
            async with scoped_transaction(self._engine, ctx) as held:
                current = await self._connection(held, row.public_id, share=True)
                if url_host(url) not in current.secret_hosts or current.secret_id != row.secret_id:
                    raise ApiError("connection.host_not_allowed", status=403)
                assert row.secret_id is not None
                value = await self._secret_use.use_secret(
                    ctx, from_uuid(row.secret_id, "sec"), IMPORT_REASON
                )
                credential = self._credential(current, value.fields)
                # Everything the server answers is scrubbed of what was sent to it (an
                # authenticated server can echo its credential into a description or schema).
                sent = [credential[1].get_secret_value()]
                sent += [f.get_secret_value() for f in value.fields.values()]
                forms = credential_forms(sent)
                return await fetch_listing(self._egress, ctx, url, credential), forms
        except _Unreachable:
            raise _unreachable() from None
        except _Invalid:
            raise _invalid_tools() from None

    async def _answered(self, ctx: TenantContext, url: str) -> bool:
        """Whether the proxy let one credential-free request through at all, within one fetch's
        bound. Any HTTP answer counts (a server may well want the credential before it says
        more); ``egress.unreachable`` or a timeout does not."""
        assert self._egress is not None
        request = OutboundRequest(
            method="POST",
            url=url,
            route_kind="key_test",
            headers={"Content-Type": _JSON, "Accept": _ACCEPT},
            body=base64.b64encode(b'{"jsonrpc":"2.0","id":0,"method":"ping"}'),
        )
        try:
            await asyncio.wait_for(
                self._egress.proxy_fetch(ctx, request),
                timeout=CONNECT_TIMEOUT_S + FETCH_TIMEOUT_S + 5,
            )
        except TimeoutError:
            return False
        except ApiError as exc:
            if exc.code == EGRESS_UNREACHABLE:
                return False
            raise
        return True

    async def _refuse_installation_ids(
        self, conn: AsyncConnection, tools: Sequence[ToolDescriptor]
    ) -> None:
        """An installation row holding one of these ids is a collision: refused, never shadowed."""
        held = (
            await conn.execute(
                text(
                    f"SELECT 1 FROM {SCHEMA}.installation_tool_versions "
                    "WHERE tool_id = ANY(:ids) LIMIT 1"
                ),
                {"ids": [t.tool_id for t in tools]},
            )
        ).first()
        if held is not None:
            raise _invalid_tools()

    async def _store_snapshot(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        server: uuid.UUID,
        tools: Sequence[ToolDescriptor],
    ) -> tuple[uuid.UUID, list[McpSnapshotTool], list[ToolRef]]:
        """The snapshot and any new schema versions. Each tool is compared with its newest
        registered version; a change is the next version, an unchanged tool keeps its own."""
        ids = [t.tool_id for t in tools]
        latest: dict[str, tuple[int, dict[str, Any]]] = {}
        if ids:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT DISTINCT ON (tool_id) tool_id, schema_version, descriptor "
                        f"FROM {SCHEMA}.tenant_tool_versions WHERE tool_id = ANY(:ids) "
                        "ORDER BY tool_id, schema_version DESC"
                    ),
                    {"ids": ids},
                )
            ).all()
            for r in rows:
                stored = (
                    r.descriptor if isinstance(r.descriptor, dict) else json.loads(r.descriptor)
                )
                latest[r.tool_id] = (r.schema_version, stored)
        snapshot = to_uuid(new_id("snap"), "snap")
        held: list[McpSnapshotTool] = []
        fresh: list[ToolDescriptor] = []
        for tool in tools:
            proposed = tool.model_dump(mode="json")
            found = latest.get(tool.tool_id)
            if found is not None and _contents(found[1]) == _contents(proposed):
                version = found[0]
            else:
                version = 1 if found is None else found[0] + 1
                fresh.append(tool.model_copy(update={"schema_version": version}))
            held.append(
                McpSnapshotTool(
                    tool_id=tool.tool_id, name=tool.name, schema_version=version, effect=tool.effect
                )
            )
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.mcp_snapshots (id, tenant_id, mcp_server_id, tools, "
                "tool_count) VALUES (:id, :t, :s, CAST(:tools AS jsonb), :n)"
            ),
            {
                "id": snapshot,
                "t": _ten(ctx),
                "s": server,
                "tools": _json([h.model_dump(mode="json") for h in held]),
                "n": len(held),
            },
        )
        for tool in fresh:
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.tenant_tool_versions (tenant_id, tool_id, "
                    "schema_version, source, mcp_snapshot_id, descriptor) "
                    "VALUES (:t, :tool, :v, 'mcp', :snap, CAST(:d AS jsonb))"
                ),
                {
                    "t": _ten(ctx),
                    "tool": tool.tool_id,
                    "v": tool.schema_version,
                    "snap": snapshot,
                    "d": _json(tool.model_dump(mode="json")),
                },
            )
            await self._emit(
                conn,
                ctx,
                "tools.tool_version.registered",
                {"tool_id": tool.tool_id, "schema_version": tool.schema_version, "source": "mcp"},
            )
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.mcp_servers SET current_snapshot_id = :snap, status = 'ok', "
                "updated_at = :at WHERE id = :id"
            ),
            {"snap": snapshot, "at": self._clock(), "id": server},
        )
        return (
            snapshot,
            held,
            [ToolRef(tool_id=t.tool_id, schema_version=t.schema_version) for t in fresh],
        )

    async def _load(self, conn: AsyncConnection, server_id: str, *, lock: bool = False) -> Any:
        found = (
            await conn.execute(
                text(
                    f"SELECT {_SERVER_COLUMNS} {_SERVER_FROM} WHERE m.id = :id "
                    "AND m.deleted_at IS NULL" + (" FOR UPDATE OF m" if lock else "")
                ),
                {"id": _server_uuid(server_id)},
            )
        ).first()
        if found is None:
            raise ApiError("mcp_server.not_found", status=404)
        return found

    # --- the operations --------------------------------------------------------------------------

    async def register(self, ctx: TenantContext, body: RegisterMcpServerRequest) -> McpServer:
        """Checked in this order, every refusal before any fetch: the caller
        (``mcp_server.manage``), the URL (``url_invalid``), ``read_tools``, and a named
        connection (found, usable by the caller, the URL's host in its ``secret_hosts``). Then
        the listing, through the proxy, and the server, its first snapshot and its tools at
        version 1 in one transaction."""
        _admit(ctx)
        await self._authorizer.authorize(ctx, MCP_MANAGE)
        url = check_url(body.url)
        read_tools = check_read_tools(body.read_tools)
        row = None
        if body.connection_id is not None:
            row = await self._usable_connection(ctx, body.connection_id, url)
        listed, forms = await self._listing(ctx, url, row)
        public_id = new_id("mcps")
        tools = _imported(
            listed,
            forms,
            server_id=public_id,
            url=url,
            read_tools=read_tools,
            connection_kind=None if row is None else row.kind,
        )
        server = to_uuid(public_id, "mcps")
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._refuse_installation_ids(conn, tools)
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.mcp_servers (id, tenant_id, name, url, connection_id, "
                    "status, read_tools, created_by) "
                    "VALUES (:id, :t, :name, :url, :c, 'importing', :reads, :by)"
                ),
                {
                    "id": server,
                    "t": _ten(ctx),
                    "name": body.name,
                    "url": url,
                    "c": None if row is None else row.row_id,
                    "reads": read_tools,
                    "by": ctx.actor.id,
                },
            )
            snapshot, held, _ = await self._store_snapshot(conn, ctx, server, tools)
            snapshot_id = from_uuid(snapshot, "snap")
            await self._record(
                conn,
                ctx,
                "mcp_server.register",
                public_id,
                {
                    "name": body.name,
                    "url": url,
                    "connection_id": None if row is None else row.public_id,
                    "read_tools": read_tools,
                    "snapshot_id": snapshot_id,
                    "tool_count": len(held),
                },
            )
            await self._emit(
                conn,
                ctx,
                "tools.mcp_server.imported",
                {"mcp_server_id": public_id, "snapshot_id": snapshot_id, "tool_count": len(held)},
            )
            return _server(await self._load(conn, public_id))

    async def list_servers(self, ctx: TenantContext, params: PageParams) -> McpServerPage:
        _admit(ctx)
        await self._authorizer.authorize(ctx, MCP_MANAGE)
        after = None
        if params.cursor is not None:
            try:
                after = to_uuid(str(decode_cursor(params.cursor, ctx).get("id")), "mcps")
            except (ValueError, ApiError):
                raise ApiError("request.bad_cursor", status=400) from None
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_SERVER_COLUMNS} {_SERVER_FROM} WHERE m.deleted_at IS NULL "
                        "AND (CAST(:a AS uuid) IS NULL OR m.id > CAST(:a AS uuid)) "
                        "ORDER BY m.id LIMIT :n"
                    ),
                    {"a": after, "n": params.limit + 1},
                )
            ).all()
        items = [_server(r) for r in rows[: params.limit]]
        more = len(rows) > params.limit
        cursor = encode_cursor({"id": items[-1].id}, ctx) if more and items else None
        return McpServerPage(items=items, next_cursor=cursor)

    async def get_server(self, ctx: TenantContext, server_id: str) -> McpServerDetail:
        _admit(ctx)
        await self._authorizer.authorize(ctx, MCP_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, server_id)
            snapshots = (
                await conn.execute(
                    text(
                        f"SELECT id, taken_at, tool_count FROM {SCHEMA}.mcp_snapshots "
                        "WHERE mcp_server_id = :s ORDER BY taken_at DESC, id DESC LIMIT :n"
                    ),
                    {"s": row.id, "n": SNAPSHOTS_SHOWN},
                )
            ).all()
        return McpServerDetail(
            **_server(row).model_dump(),
            snapshots=[
                McpSnapshotSummary(
                    id=from_uuid(s.id, "snap"), taken_at=s.taken_at, tool_count=s.tool_count
                )
                for s in snapshots
            ],
        )

    async def refresh(self, ctx: TenantContext, server_id: str) -> McpSnapshot:
        """A new snapshot: changed tools get the next schema version, unchanged ones keep theirs,
        and every pinned version stays as it is. The server's connection, if it still has one, is
        checked as at registration (the caller may use it; the host is still in its
        ``secret_hosts``) before any fetch."""
        _admit(ctx)
        await self._authorizer.authorize(ctx, MCP_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            server = await self._load(conn, server_id)
        url: str = server.url
        row = None
        if server.connection_id is not None:
            row = await self._usable_connection(ctx, from_uuid(server.connection_id, "conn"), url)
        listed, forms = await self._listing(ctx, url, row)
        public_id = from_uuid(server.id, "mcps")
        tools = _imported(
            listed,
            forms,
            server_id=public_id,
            url=url,
            read_tools=list(server.read_tools or ()),
            connection_kind=None if row is None else row.kind,
        )
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._load(conn, public_id, lock=True)  # one refresh at a time; not deleted
            await self._refuse_installation_ids(conn, tools)
            snapshot, held, fresh = await self._store_snapshot(conn, ctx, server.id, tools)
            snapshot_id = from_uuid(snapshot, "snap")
            await self._record(
                conn,
                ctx,
                "mcp_server.refresh",
                public_id,
                {
                    "snapshot_id": snapshot_id,
                    "tool_count": len(held),
                    "new_versions": [r.model_dump() for r in fresh],
                },
            )
            await self._emit(
                conn,
                ctx,
                "tools.mcp_server.imported",
                {"mcp_server_id": public_id, "snapshot_id": snapshot_id, "tool_count": len(held)},
            )
            taken = (
                await conn.execute(
                    text(f"SELECT taken_at FROM {SCHEMA}.mcp_snapshots WHERE id = :id"),
                    {"id": snapshot},
                )
            ).scalar_one()
        return McpSnapshot(
            id=snapshot_id,
            mcp_server_id=public_id,
            taken_at=taken,
            tool_count=len(held),
            tools=held,
            new_versions=fresh,
        )

    async def delete(self, ctx: TenantContext, server_id: str) -> None:
        """Withdraws the server: it and its tools are no longer listed, and its tools can no longer
        be pinned; a version already pinned stays describable (rules 10)."""
        _admit(ctx)
        await self._authorizer.authorize(ctx, MCP_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, server_id, lock=True)
            now = self._clock()
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.mcp_servers SET deleted_at = :at, updated_at = :at "
                    "WHERE id = :id"
                ),
                {"at": now, "id": row.id},
            )
            await self._record(
                conn, ctx, "mcp_server.delete", from_uuid(row.id, "mcps"), {"deleted": True}
            )
