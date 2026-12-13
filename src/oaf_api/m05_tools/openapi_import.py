# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's OpenAPI imports: a builder points at an OpenAPI document, picks operations, and each one
becomes a tool (contract M05 section 3 *OpenAPI imports*; phase 4 Task 5j, oaf-api#66).

**The document is untrusted input.** Whether a builder uploaded it (an M18 file of owner kind
``openapi_import``) or named it by URL, it comes from outside the platform, so it is bounded and
checked before anything is stored, and a document that fails any check is refused whole
(``openapi_import.invalid_document``): no partial import. The checks, in ``parse_document``: at
most ``MAX_DOCUMENT_BYTES`` of UTF-8 JSON, nested at most ``MAX_DOCUMENT_DEPTH`` deep, with no text
Postgres cannot hold (a NUL, a lone surrogate); ``openapi`` 3.0 or 3.1; at most
``MAX_DOCUMENT_OPERATIONS`` operations, each ``operationId`` used once; one server, ``https``, whose
host is the only host every imported operation reaches (an operation or path naming a server on
another URL is refused); and for each chosen operation at most ``MAX_PARAMETERS`` parameters, a
JSON request body if it has one, and schemas that become a tool's input and output schemas under
the rules ``mcp.py`` holds an imported schema to: valid JSON Schema 2020-12, at most
``MAX_SCHEMA_BYTES`` and ``MAX_SCHEMA_DEPTH`` deep, validated only through ``NO_RETRIEVAL``.

**Every reference is local.** A ``$ref`` in a chosen operation names a component of the same
document (``#/components/schemas/…``, ``…/parameters/…``, ``…/requestBodies/…``,
``…/responses/…``) and nothing else: a URL, a relative file or a pointer elsewhere refuses the
document. Component schemas a tool needs are copied into its schema's ``$defs`` and every
reference rewritten to point there, so each stored schema is self-contained, and no validation of
it ever has anything to fetch. ``$id``, ``$dynamicRef`` and ``$recursiveRef`` must be local ``#…``
pointers and ``$schema`` the 2020-12 dialect, as for an MCP import.

**Where the document is fetched** (R18). A document named by URL is fetched only through
``M10.proxy_fetch``. Every failure to fetch it -- a refused address, a DNS failure, a timeout, a
closed port, a non-2xx answer -- answers the one ``openapi_import.invalid_document``, so the
endpoint is no oracle for what the platform can reach. The fetch is credential-free first; only when
that is answered with a non-2xx, the import names a connection, and the document's host is in that
connection's ``secret_hosts``, is it fetched again carrying the connection's secret -- under a
``FOR SHARE`` lock on the connection held through the secret read (``M03.use_secret``, reason
``openapi_import``) and the request, as an MCP import does. The secret goes only in
``injected_headers``, which the proxy drops on any hop to another origin.

**An authenticated fetch can echo its credential.** Every string of a document fetched with a
secret (keys included) is scrubbed of every form of what was sent (``mcp.credential_forms``)
before it is parsed, and any form still there after parsing refuses the import.

**A connection's secret** (R29). Named on the import, the caller must hold ``connection.use`` on
it, and the **document's server host must be in its ``secret_hosts``**: that host is the one the
imported tools send the connection's secret to at run time, so ``connection.host_not_allowed``
otherwise, before anything is stored.

**An operation's effect** is the method's: ``read`` for ``GET`` and ``HEAD``, ``write_act`` for
every other. No imported tool accepts an idempotency key or names a reconcile check, so an unknown
outcome of a ``write_act`` operation is never retried by itself and waits for a person
(``tool.no_reconcile``, T4).

**An import never overwrites anything.** Its tools are named ``<opi id>.<operation>`` (as an MCP
server's are, ``mcp.mcp_tool_id``), so they live under the import's own id. Choosing operations
again (``setOpenApiImportOperations``) reads the document again and takes a new immutable
snapshot: a changed operation registers the next schema version, an unchanged one keeps its own,
and every registered version stays as it is (``0005_tools``' trigger), so a pin never moves.

**Operations are named** by ``operationId``, or, for an operation without one, by
``"<METHOD> <path>"`` (the method upper-cased, the path as the document writes it).
"""

import asyncio
import base64
import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from urllib.parse import urljoin, urlsplit

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError  # type: ignore[import-untyped]
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m05_tools import (
    BUILTIN_TOOL_IDS,
    MAX_KEYWORDS,
    HttpCall,
    HttpParameter,
    ToolDescriptor,
    ToolRef,
)
from oaf_kernel.contracts.m10_runner import (
    CONNECT_TIMEOUT_S,
    EGRESS_UNREACHABLE,
    FETCH_TIMEOUT_S,
    EgressFetch,
    OutboundRequest,
    OutboundResponse,
)
from oaf_kernel.contracts.m18_files import FileMeta
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr
from referencing.exceptions import Unresolvable
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.kinds import KINDS as CATALOGUE
from oaf_api.m05_tools.kinds import KindDefinition, url_host
from oaf_api.m05_tools.mcp import (
    credential_forms,
    mcp_tool_id,
    scrub,
    survives,
    tool_schema_validator,
)
from oaf_api.m05_tools.service import (
    ConnectionAudit,
    ConnectionAuthorizer,
    ConnectionSecretUse,
)

__all__ = [
    "IMPORT_MANAGE",
    "CreateOpenApiImportRequest",
    "DocumentFiles",
    "OpenApiImport",
    "OpenApiImportPage",
    "OpenApiImports",
    "OpenApiPreview",
    "OpenApiSnapshot",
    "PreviewOpenApiDocumentRequest",
    "SetOpenApiImportOperationsRequest",
    "operation_key",
    "parse_document",
]

SCHEMA = "m05_tools"
#: The kernel's action for every OpenAPI import operation and the catalogue import (M05 B3,
#: OpenAgenticFramework#598); it replaces the interim reuse of ``mcp_server.manage``.
IMPORT_MANAGE = "openapi_import.manage"
USE = "connection.use"
#: The out-of-run reason M3 audits a document fetch's secret read under.
IMPORT_REASON = "openapi_import"
#: The M18 owner kind an uploaded document is stored under (contract M18 section 2).
OWNER_KIND = "openapi_import"

# Bounds on what a document may hold (the module docstring says why each exists).
MAX_DOCUMENT_BYTES = 4_194_304
MAX_DOCUMENT_DEPTH = 64
MAX_DOCUMENT_OPERATIONS = 4_096
#: The most operations one import may choose; the database bounds the same.
MAX_OPERATIONS = 256
MAX_OPERATION_KEY_CHARS = 300
MAX_PARAMETERS = 64
MAX_PARAMETER_NAME_CHARS = 128
MAX_DESCRIPTION_CHARS = 8_192
MAX_SCHEMA_BYTES = 262_144
MAX_SCHEMA_DEPTH = 32
MAX_DEFS = 256
#: How many ``$ref`` hops a parameter, request body or response may take to its component.
MAX_REF_HOPS = 8
#: The longest the document fetch may take, both requests included.
FETCH_DEADLINE_S = 2 * (CONNECT_TIMEOUT_S + FETCH_TIMEOUT_S) + 5

_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_BUILTINS = frozenset(BUILTIN_TOOL_IDS)
_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_READ_METHODS = frozenset({"GET", "HEAD"})
_JSON = "application/json"
_DIALECT = "https://json-schema.org/draft/2020-12/schema"
_COMPONENT = re.compile(
    r"^#/components/(schemas|parameters|requestBodies|responses)/([^/~]{1,128})$"
)
_DEF_NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PARAMETER_IN = frozenset({"path", "query", "header"})
#: Header parameters an operation may not set: the credential and the transport are the
#: platform's (the connection's secret goes in the header its kind names, through the broker).
_RESERVED_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "host", "content-length", "content-type"}
)
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
_ID_MAX = 80
#: A document digest as ``previewOpenApiDocument`` answers it and every import must send back.
DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
#: The most characters of an operation's summary a preview lists.
MAX_PREVIEW_SUMMARY_CHARS = 300


# ---------------------------------------------------------------------------------- shapes

_REQUEST = ConfigDict(extra="forbid")


class CreateOpenApiImportRequest(BaseModel):
    """``createOpenApiImport``'s body: the document, as an uploaded M18 file or a URL (exactly
    one), the operations to import, and the connection whose secret the tools carry."""

    model_config = ConfigDict(extra="forbid", title="CreateOpenApiImportRequest")

    document_file_id: str | None = Field(default=None, min_length=1, max_length=_ID_MAX)
    document_url: str | None = Field(default=None, min_length=1, max_length=2048)
    #: The ``document_digest`` ``previewOpenApiDocument`` answered (M05 B4): the import is of
    #: exactly the bytes that were previewed, or ``openapi_import.document_changed``.
    expected_digest: str = Field(pattern=DIGEST_PATTERN)
    operations: list[str] = Field(min_length=1, max_length=MAX_OPERATIONS)
    connection_id: str | None = Field(default=None, max_length=_ID_MAX)
    name: str | None = Field(default=None, min_length=1, max_length=120)


class SetOpenApiImportOperationsRequest(BaseModel):
    """``setOpenApiImportOperations``' body: the operations the import holds from now on."""

    model_config = ConfigDict(extra="forbid", title="SetOpenApiImportOperationsRequest")

    operations: list[str] = Field(min_length=1, max_length=MAX_OPERATIONS)
    #: The digest of the document as last previewed; the import reads it again and refuses
    #: ``openapi_import.document_changed`` when it is anything else (M05 B4).
    expected_digest: str = Field(pattern=DIGEST_PATTERN)


class PreviewOpenApiDocumentRequest(BaseModel):
    """``previewOpenApiDocument``'s body: the document, as an uploaded M18 file or a URL (exactly
    one). ``connection_id`` is additive: a description only that connection's secret can fetch is
    fetched as ``createOpenApiImport`` would fetch it, under the same rules."""

    model_config = ConfigDict(extra="forbid", title="PreviewOpenApiDocumentRequest")

    document_file_id: str | None = Field(default=None, min_length=1, max_length=_ID_MAX)
    document_url: str | None = Field(default=None, min_length=1, max_length=2048)
    connection_id: str | None = Field(default=None, max_length=_ID_MAX)


class OpenApiPreviewOperation(BaseModel):
    """One operation a document holds, as a person picks it."""

    key: str
    method: str
    path: str
    summary: str | None
    effect: Literal["read", "write_act"]
    #: Whether choosing it imports: the operation passes every per-operation check an import
    #: applies (parameters, body, schemas, one server). An operation that does not is listed so a
    #: person sees it, and choosing it is ``openapi_import.invalid_document``.
    importable: bool


class OpenApiPreview(BaseModel):
    """What ``previewOpenApiDocument`` read: nothing is stored. ``document_digest`` is what an
    import of these operations must send as ``expected_digest``."""

    title: str
    server_host: str
    document_digest: str
    operations: list[OpenApiPreviewOperation]


class OpenApiOperationTool(BaseModel):
    """One chosen operation of a snapshot: its tool id, the operation's name, how it is called,
    and the schema version the snapshot holds it at."""

    tool_id: str
    operation: str
    method: str
    path: str
    schema_version: int
    effect: Literal["read", "write_act"]


class OpenApiImport(BaseModel):
    """An OpenAPI import. Never a secret: ``connection_id`` names the connection, not its secret.
    ``tools`` are the current snapshot's."""

    id: str
    name: str
    document_file_id: str | None
    document_url: str | None
    connection_id: str | None
    operations: list[str]
    server_url: str | None
    current_snapshot_id: str | None
    tools: list[OpenApiOperationTool]
    #: The API catalogue entry it was imported from, or null for a document import (M05 B2).
    catalogue_entry: str | None = None
    created_by: str
    created_at: AwareDatetime
    updated_at: AwareDatetime


class OpenApiImportPage(Page[OpenApiImport]):
    model_config = ConfigDict(title="OpenApiImportPage")


class OpenApiSnapshot(BaseModel):
    """``setOpenApiImportOperations``: the new snapshot. ``new_versions`` are the schema versions
    it registered; every pinned version is unchanged."""

    id: str
    openapi_import_id: str
    taken_at: AwareDatetime
    tool_count: int
    tools: list[OpenApiOperationTool]
    new_versions: list[ToolRef]


class DocumentFiles(Protocol):
    """M18's ``get_file`` and ``open_file`` under the caller's credential."""

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta: ...

    def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> Any: ...


# ------------------------------------------------------------------------- the document


class _Invalid(Exception):
    """A document that is not one this import can take, or one it could not fetch."""


class _Unknown(Exception):
    """A chosen operation the document does not hold."""


def _invalid() -> ApiError:
    # No details: the answer is the same for every cause (R18 for a fetch).
    return ApiError("openapi_import.invalid_document", status=400)


def _unknown() -> ApiError:
    return ApiError("openapi_import.unknown_operation", status=400)


def check_document_url(url: str) -> str:
    """An ``https`` URL with a host and no user information, query or fragment that the egress
    proxy's own request model accepts; ``request.validation`` otherwise, before any fetch. No
    query: a key belongs in a connection, where it is write-only, never in a stored URL."""
    parts = urlsplit(url)
    refused = (
        url != url.strip()
        or "\\" in url
        or parts.scheme != "https"
        or not parts.hostname
        or "@" in parts.netloc
        or bool(parts.query)
        or bool(parts.fragment)
        or url.endswith(("?", "#"))
    )
    if not refused:
        try:
            OutboundRequest(method="GET", url=url, route_kind="key_test")
        except ValueError:
            refused = True
    if refused:
        raise ApiError("request.validation", status=400, details={"field": "document_url"})
    return url


def normalized_host(url: str) -> str | None:
    """A URL's host as a credential is bound to it: the parsed hostname (never the netloc, so no
    user information or port takes part), lower-cased, its trailing dot stripped; ``None`` for a
    URL with no host."""
    host = urlsplit(url).hostname
    if not host:
        return None
    return host.lower().rstrip(".") or None


def may_carry_secret(url: str, secret_hosts: Sequence[str]) -> bool:
    """Whether a request to ``url`` may carry a connection's secret: its normalized host is one of
    the connection's ``secret_hosts`` (R29), compared normalized the same way."""
    host = normalized_host(url)
    allowed = {h.lower().rstrip(".") for h in secret_hosts}
    return host is not None and host in allowed


def check_operations(names: Sequence[str]) -> list[str]:
    """The chosen operation names, each once and bounded; ``request.validation`` otherwise."""
    if len(set(names)) != len(names) or not all(
        0 < len(n) <= MAX_OPERATION_KEY_CHARS and "\x00" not in n for n in names
    ):
        raise ApiError("request.validation", status=400, details={"field": "operations"})
    return list(names)


def _text_ok(value: str) -> None:
    if "\x00" in value:
        raise _Invalid()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate
        raise _Invalid() from None


def _walk_document(value: Any, depth: int = 0) -> None:
    """Every string storable as Postgres text and the nesting bounded."""
    if depth > MAX_DOCUMENT_DEPTH:
        raise _Invalid()
    if isinstance(value, str):
        _text_ok(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            _text_ok(key)
            _walk_document(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _walk_document(item, depth + 1)


def load_document(body: bytes) -> dict[str, Any]:
    """The document's JSON object, bounded; ``_Invalid`` for anything else (YAML included)."""
    if len(body) > MAX_DOCUMENT_BYTES:
        raise _Invalid()
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Invalid() from None
    if not isinstance(parsed, dict):
        raise _Invalid()
    _walk_document(parsed)
    return parsed


def operation_key(method: str, path: str, operation: Mapping[str, Any]) -> str:
    """An operation's name: its ``operationId``, or ``"<METHOD> <path>"`` without one."""
    found = operation.get("operationId")
    if isinstance(found, str) and found:
        return found
    return f"{method.upper()} {path}"


@dataclass(frozen=True)
class _Operation:
    key: str
    method: str
    path: str
    operation: Mapping[str, Any]
    path_item: Mapping[str, Any]


@dataclass(frozen=True)
class CallSpec:
    """How an imported operation is called: what the snapshot stores beside its tool version."""

    tool_id: str
    operation: str
    method: str
    path: str
    parameters: tuple[tuple[str, str, bool], ...]  # (name, in, required)
    body: Literal["none", "json"]

    def stored(self, schema_version: int, effect: str) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "operation": self.operation,
            "method": self.method,
            "path": self.path,
            "schema_version": schema_version,
            "effect": effect,
            "parameters": [{"name": n, "in": i, "required": r} for n, i, r in self.parameters],
            "body": self.body,
        }


@dataclass
class ParsedDocument:
    """What a document yields for the chosen operations."""

    title: str
    server_url: str
    host: str
    tools: list[ToolDescriptor] = field(default_factory=list)
    calls: list[CallSpec] = field(default_factory=list)


def _server_url(servers: Any, base: str | None) -> str | None:
    """The first server's URL with its variables at their defaults, resolved against ``base``
    (the document's own URL) when relative; ``None`` when ``servers`` names none."""
    if servers is None:
        return None
    if not isinstance(servers, list) or not servers or not isinstance(servers[0], dict):
        raise _Invalid()
    first = servers[0]
    url = first.get("url")
    if not isinstance(url, str) or not url:
        raise _Invalid()
    variables = first.get("variables") or {}
    if not isinstance(variables, dict):
        raise _Invalid()

    def default(match: re.Match[str]) -> str:
        spec = variables.get(match.group(1))
        value = spec.get("default") if isinstance(spec, dict) else None
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{0,253}", value):
            raise _Invalid()
        return value

    url = re.sub(r"\{([^{}]{1,64})\}", default, url)
    if "{" in url or "}" in url:
        raise _Invalid()
    if base is not None:
        url = urljoin(base, url)
    return url


def _check_server(url: str) -> str:
    """An absolute ``https`` server URL with no user information, query or fragment."""
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
        or "\\" in url
    ):
        raise _Invalid()
    try:
        OutboundRequest(method="GET", url=url, route_kind="key_test")
    except ValueError:
        raise _Invalid() from None
    return url.rstrip("/")


def _index(document: Mapping[str, Any]) -> dict[str, _Operation]:
    """Every operation of ``paths`` by name, each name once, at most
    ``MAX_DOCUMENT_OPERATIONS``."""
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise _Invalid()
    found: dict[str, _Operation] = {}
    for path, item in paths.items():
        if not path.startswith("/") or not isinstance(item, dict) or "$ref" in item:
            raise _Invalid()  # a path item by reference is not followed
        for method in _METHODS:
            operation = item.get(method)
            if operation is None:
                continue
            if not isinstance(operation, dict):
                raise _Invalid()
            key = operation_key(method, path, operation)
            if key in found or len(found) >= MAX_DOCUMENT_OPERATIONS:
                raise _Invalid()
            found[key] = _Operation(key, method.upper(), path, operation, item)
    return found


def _credential_parameters(components: Mapping[str, Any]) -> frozenset[tuple[str, str]]:
    """``(in, lowercased name)`` of every ``apiKey`` scheme the document declares in a header or
    the query. An operation's parameter of that name and place is the credential, which only the
    broker writes, so it is never declared as a tool input. Every scheme in the document counts,
    not only those an operation's ``security`` names: a document that declares a scheme and
    forgets to require it still sends that header as the credential. A scheme that is not an
    object, or is a reference, refuses the import (nothing it might name is guessed)."""
    schemes = components.get("securitySchemes", {})
    if not isinstance(schemes, dict):
        raise _Invalid()
    found: set[tuple[str, str]] = set()
    for scheme in schemes.values():
        if not isinstance(scheme, dict) or "$ref" in scheme:
            raise _Invalid()
        if scheme.get("type") != "apiKey":
            continue
        name, where = scheme.get("name"), scheme.get("in")
        if not isinstance(name, str) or where not in ("header", "query", "cookie"):
            raise _Invalid()
        found.add((where, name.lower()))
    return frozenset(found)


class _Resolver:
    """Follows local component references and gathers the component schemas a tool needs."""

    def __init__(self, document: Mapping[str, Any], version: str) -> None:
        components = document.get("components") or {}
        if not isinstance(components, dict):
            raise _Invalid()
        self.components = components
        self.legacy = version.startswith("3.0.")
        self.credentials = _credential_parameters(components)

    def component(self, value: Any) -> Any:
        """``value``, or the component its ``$ref`` names (at most ``MAX_REF_HOPS`` hops)."""
        for _ in range(MAX_REF_HOPS):
            if not isinstance(value, dict) or "$ref" not in value:
                return value
            ref = value["$ref"]
            match = _COMPONENT.fullmatch(ref) if isinstance(ref, str) else None
            if match is None:
                raise _Invalid()  # nothing outside the document is ever followed
            section = self.components.get(match.group(1))
            if not isinstance(section, dict) or match.group(2) not in section:
                raise _Invalid()
            value = section[match.group(2)]
        raise _Invalid()

    def schema(self, value: Any, defs: dict[str, Any]) -> Any:
        """``value`` as JSON Schema 2020-12 whose every component reference points into
        ``defs``, which gathers each component schema it reaches (transitively)."""
        pending: list[str] = []
        converted = self._convert(value, pending, 0)
        while pending:
            name = pending.pop()
            if name in defs:
                continue
            if len(defs) >= MAX_DEFS:
                raise _Invalid()
            schemas = self.components.get("schemas")
            if not isinstance(schemas, dict) or name not in schemas:
                raise _Invalid()
            defs[name] = {}  # reserved first, so a recursive schema ends
            defs[name] = self._convert(schemas[name], pending, 0)
        return converted

    def _convert(self, value: Any, pending: list[str], depth: int) -> Any:
        if depth > MAX_SCHEMA_DEPTH:
            raise _Invalid()
        if isinstance(value, list):
            return [self._convert(v, pending, depth + 1) for v in value]
        if not isinstance(value, dict):
            return value
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key == "$ref":
                match = _COMPONENT.fullmatch(item) if isinstance(item, str) else None
                if match is None or match.group(1) != "schemas":
                    raise _Invalid()  # a schema names another schema of this document only
                if not _DEF_NAME.fullmatch(match.group(2)):
                    raise _Invalid()
                pending.append(match.group(2))
                out[key] = f"#/$defs/{match.group(2)}"
            elif key in ("$dynamicRef", "$recursiveRef", "$id"):
                if not (isinstance(item, str) and item.startswith("#")):
                    raise _Invalid()
                out[key] = item
            elif key == "$schema":
                if item != _DIALECT:
                    raise _Invalid()
                out[key] = item
            elif key == "$defs":
                raise _Invalid()  # every definition comes from components, under its own name
            else:
                out[key] = self._convert(item, pending, depth + 1)
        if self.legacy:
            out = _from_legacy(out)
        return out


def _from_legacy(schema: dict[str, Any]) -> dict[str, Any]:
    """An OpenAPI 3.0 schema object's two departures from JSON Schema 2020-12, rewritten:
    ``nullable`` and the boolean ``exclusiveMinimum``/``exclusiveMaximum``."""
    if schema.pop("nullable", False) is True:
        kind = schema.get("type")
        if isinstance(kind, str):
            schema["type"] = [kind, "null"]
    for bound, limit in (("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")):
        flag = schema.get(bound)
        if isinstance(flag, bool):
            del schema[bound]
            if flag and limit in schema:
                schema[bound] = schema.pop(limit)
    return schema


def _checked_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """A tool schema as ``mcp.py`` holds an imported one: bounded, valid 2020-12, and every
    reference resolved through the registry that fetches nothing."""
    if len(json.dumps(schema, separators=(",", ":"))) > MAX_SCHEMA_BYTES:
        raise _Invalid()
    defs = schema.get("$defs", {})
    for ref in _refs(schema):
        if not (ref.startswith("#/$defs/") and ref[len("#/$defs/") :] in defs):
            raise _Invalid()
    try:
        Draft202012Validator.check_schema(schema)
        tool_schema_validator(schema).is_valid({})
    except (SchemaError, RecursionError, Unresolvable):
        raise _Invalid() from None
    return schema


def _refs(value: Any) -> list[str]:
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if key == "$ref" and isinstance(child, str):
                    found.append(child)
                else:
                    stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)
    return found


def _json_media(content: Any) -> Any:
    """The schema of the first JSON media type of a ``content`` map (``application/json`` or
    ``…+json``), ``{}`` if it names no schema, ``None`` if no media type is JSON."""
    if not isinstance(content, dict):
        raise _Invalid()
    for media, spec in content.items():
        kind = media.split(";")[0].strip().lower()
        if kind == _JSON or kind.endswith("+json"):
            if not isinstance(spec, dict):
                raise _Invalid()
            return spec.get("schema", {})
    return None


def _description(operation: Mapping[str, Any]) -> str:
    parts = [operation.get("summary"), operation.get("description")]
    found = "\n\n".join(p for p in parts if isinstance(p, str) and p)
    return found[:MAX_DESCRIPTION_CHARS]


_WORD = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


def tag_keywords(tags: Any) -> tuple[str, ...]:
    """An operation's tags as search keywords (M05 B7): lowercased words of letters, digits and
    ``-``, each once, at most ``MAX_KEYWORDS``."""
    words: dict[str, None] = {}
    for tag in tags if isinstance(tags, list) else ():
        if isinstance(tag, str):
            for word in re.split(r"[^a-z0-9-]+", tag.lower()):
                if _WORD.fullmatch(word):
                    words.setdefault(word, None)
    return tuple(words)[:MAX_KEYWORDS]


def merged_keywords(*groups: Sequence[str]) -> tuple[str, ...]:
    """Keyword groups in order, each word once, cut to ``MAX_KEYWORDS``."""
    words: dict[str, None] = {}
    for group in groups:
        for word in group:
            if _WORD.fullmatch(word):
                words.setdefault(word, None)
    return tuple(words)[:MAX_KEYWORDS]


def with_call(
    parsed: "ParsedDocument",
    digest: str,
    *,
    catalogue_entry: str | None = None,
    keywords: Sequence[str] = (),
) -> "ParsedDocument":
    """``parsed`` with each descriptor carrying its HTTP call, the digest of the document it was
    parsed from, the catalogue slug it came from and its search keywords (M05 B5, B2, B7). A
    server host the kernel's ``HttpCall`` refuses (an address literal, a port) refuses the
    document: such a tool could never be sent."""
    tools: list[ToolDescriptor] = []
    for tool, call in zip(parsed.tools, parsed.calls, strict=True):
        try:
            http_call = HttpCall(
                method=call.method,  # type: ignore[arg-type]
                path=call.path,
                server_host=parsed.host,
                parameters=tuple(
                    HttpParameter.model_validate({"name": n, "in": w, "required": r})
                    for n, w, r in call.parameters
                ),
                body=call.body,
            )
            tools.append(
                ToolDescriptor.model_validate(
                    {
                        **tool.model_dump(mode="json"),
                        "http_call": http_call.model_dump(mode="json"),
                        "document_digest": digest,
                        "catalogue_entry": catalogue_entry,
                        "keywords": list(merged_keywords(keywords, tool.keywords)),
                    }
                )
            )
        except ValueError:
            raise _Invalid() from None
    return ParsedDocument(
        title=parsed.title,
        server_url=parsed.server_url,
        host=parsed.host,
        tools=tools,
        calls=list(parsed.calls),
    )


def _operation_tool(
    resolver: _Resolver,
    op: _Operation,
    *,
    import_id: str,
    host: str,
    server_url: str,
    connection_kind: str | None,
) -> tuple[ToolDescriptor, CallSpec]:
    """One chosen operation as a tool descriptor at schema version 1, and its call spec."""
    for scope in (op.operation, op.path_item):
        if "servers" in scope:
            own = _server_url(scope["servers"], None)
            if own is None or _check_server(own) != server_url:
                raise _Invalid()  # its host would not be the one checked against the connection
    declared: dict[tuple[str, str], dict[str, Any]] = {}
    for listed in (op.path_item.get("parameters", []), op.operation.get("parameters", [])):
        if not isinstance(listed, list):
            raise _Invalid()
        for raw in listed:
            parameter = resolver.component(raw)
            if not isinstance(parameter, dict):
                raise _Invalid()
            name, where = parameter.get("name"), parameter.get("in")
            if not isinstance(name, str) or not 0 < len(name) <= MAX_PARAMETER_NAME_CHARS:
                raise _Invalid()
            if where == "cookie" or where not in _PARAMETER_IN:
                raise _Invalid()  # a cookie is the platform's to set, never a tool input
            if where in ("header", "query") and (where, name.lower()) in resolver.credentials:
                continue  # an apiKey scheme's credential: the broker's, never a tool input
            if where == "header":
                if not _HEADER_NAME.fullmatch(name):
                    raise _Invalid()
                if name.lower() in _RESERVED_HEADERS:
                    continue  # the credential and the transport are the platform's
                name = name.lower()
            declared[(where, name)] = parameter  # an operation's own overrides its path's
    if len(declared) > MAX_PARAMETERS:
        raise _Invalid()
    template = set(re.findall(r"\{([^{}/]+)\}", op.path))
    if template != {n for w, n in declared if w == "path"}:
        raise _Invalid()  # every path placeholder is a declared path parameter, and only those
    defs: dict[str, Any] = {}
    groups: dict[str, dict[str, Any]] = {}
    required_groups: list[str] = []
    calls: list[tuple[str, str, bool]] = []
    for (where, name), parameter in sorted(declared.items()):
        required = where == "path" or parameter.get("required") is True
        schema = parameter.get("schema")
        if schema is None and "content" in parameter:
            schema = _json_media(parameter["content"])
        if schema is None:
            schema = {}
        group = groups.setdefault(
            where, {"type": "object", "properties": {}, "additionalProperties": False}
        )
        group["properties"][name] = resolver.schema(schema, defs)
        if required:
            group.setdefault("required", []).append(name)
            if where not in required_groups:
                required_groups.append(where)
        calls.append((name, where, required))
    body: Literal["none", "json"] = "none"
    raw_body = op.operation.get("requestBody")
    properties: dict[str, Any] = dict(groups)
    if raw_body is not None:
        request_body = resolver.component(raw_body)
        if not isinstance(request_body, dict):
            raise _Invalid()
        schema = _json_media(request_body.get("content"))
        if schema is None:
            raise _Invalid()  # JSON request bodies only
        properties["body"] = resolver.schema(schema, defs)
        body = "json"
        if request_body.get("required") is True:
            required_groups.append("body")
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required_groups:
        input_schema["required"] = sorted(required_groups)
    output_body: Any = {}
    responses = op.operation.get("responses", {})
    if not isinstance(responses, dict):
        raise _Invalid()
    for status in sorted(str(s) for s in responses):
        if status.startswith("2"):
            response = resolver.component(responses[status])
            if not isinstance(response, dict):
                raise _Invalid()
            found = (
                _json_media(response["content"]) if "content" in response else None
            )  # a response with no JSON media type leaves the body open
            output_body = {} if found is None else resolver.schema(found, defs)
            break
    output_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"status": {"type": "integer"}, "body": output_body},
    }
    if defs:
        input_schema["$defs"] = defs
        output_schema["$defs"] = defs
    tool_id = mcp_tool_id(import_id, op.key)
    effect: Literal["read", "write_act"] = "read" if op.method in _READ_METHODS else "write_act"
    descriptor = ToolDescriptor(
        tool_id=tool_id,
        name=op.key,
        description=_description(op.operation),
        schema_version=1,
        input_schema=_checked_schema(input_schema),
        output_schema=_checked_schema(output_schema),
        effect=effect,
        connection_kind=connection_kind,
        accepts_idempotency_key=False,
        reconcile_operation=None,
        hosts=(host,),
        source="openapi",
        keywords=tag_keywords(op.operation.get("tags")),
    )
    return descriptor, CallSpec(tool_id, op.key, op.method, op.path, tuple(calls), body)


def parse_document(
    document: Mapping[str, Any],
    operations: Sequence[str],
    *,
    import_id: str,
    document_url: str | None,
    connection_kind: str | None,
) -> ParsedDocument:
    """The tools a document makes for the chosen operations, each at schema version 1, or
    ``_Invalid`` (the module docstring lists every check) or ``_Unknown`` for the whole import."""
    version = document.get("openapi")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.\d{1,3}", version):
        raise _Invalid()
    server = _server_url(document.get("servers"), document_url)
    if server is None:
        if document_url is None:
            raise _Invalid()  # an uploaded document says where its API is, or it cannot be called
        server = urljoin(document_url, "/")
    server_url = _check_server(server)
    host = url_host(server_url)
    index = _index(document)
    missing = [name for name in operations if name not in index]
    if missing:
        raise _Unknown()
    info = document.get("info")
    title = info.get("title") if isinstance(info, dict) else None
    parsed = ParsedDocument(
        title=title[:120] if isinstance(title, str) and title.strip() else "OpenAPI import",
        server_url=server_url,
        host=host,
    )
    resolver = _Resolver(document, version)
    ids: set[str] = set()
    for name in operations:
        descriptor, call = _operation_tool(
            resolver,
            index[name],
            import_id=import_id,
            host=host,
            server_url=server_url,
            connection_kind=connection_kind,
        )
        if descriptor.tool_id in ids or descriptor.tool_id in _BUILTINS:
            raise _Invalid()  # two operation names that map to one tool id
        ids.add(descriptor.tool_id)
        parsed.tools.append(descriptor)
        parsed.calls.append(call)
    return parsed


def _identity(
    descriptor: Mapping[str, Any], server_url: str | None, call: Mapping[str, Any] | None
) -> dict[str, Any]:
    """What two versions of an imported operation are compared on: the descriptor without its
    schema version, the server URL, and the call spec without its schema version. A version with
    no call spec on record (never written by this module) matches nothing."""
    return {
        "descriptor": {k: v for k, v in descriptor.items() if k != "schema_version"},
        "server_url": server_url,
        "call": None if call is None else {k: v for k, v in call.items() if k != "schema_version"},
        "known": call is not None and server_url is not None,
    }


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


@dataclass(frozen=True)
class _Fetched:
    """A document's bytes and every form of a credential that was sent for it."""

    body: bytes
    forms: tuple[str, ...] = ()


def _json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _import_uuid(import_id: str) -> uuid.UUID:
    """The UUID inside an ``opi_`` id, or ``openapi_import.not_found``."""
    try:
        return to_uuid(import_id, "opi")
    except ApiError:
        raise ApiError("openapi_import.not_found", status=404) from None


def _admit(ctx: TenantContext) -> None:
    if ctx.credential not in _PUBLIC:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


_COLUMNS = (
    "i.id, i.name, i.document_file_id, i.document_url, i.connection_id, i.operations, "
    "i.current_snapshot_id, i.created_by, i.created_at, i.updated_at, i.catalogue_entry, "
    "s.server_url, s.operations AS snapshot_operations"
)
_FROM = (
    f"FROM {SCHEMA}.openapi_imports i LEFT JOIN {SCHEMA}.openapi_snapshots s "
    "ON s.id = i.current_snapshot_id"
)


def _held(stored: Any) -> list[OpenApiOperationTool]:
    if stored is None:
        return []
    items = stored if isinstance(stored, list) else json.loads(stored)
    return [
        OpenApiOperationTool(
            tool_id=i["tool_id"],
            operation=i["operation"],
            method=i["method"],
            path=i["path"],
            schema_version=i["schema_version"],
            effect=i["effect"],
        )
        for i in items
    ]


def _import(row: Any) -> OpenApiImport:
    return OpenApiImport(
        id=from_uuid(row.id, "opi"),
        name=row.name,
        document_file_id=None
        if row.document_file_id is None
        else from_uuid(row.document_file_id, "fil"),
        document_url=row.document_url,
        connection_id=None if row.connection_id is None else from_uuid(row.connection_id, "conn"),
        operations=list(row.operations or ()),
        server_url=row.server_url,
        current_snapshot_id=None
        if row.current_snapshot_id is None
        else from_uuid(row.current_snapshot_id, "snap"),
        tools=_held(row.snapshot_operations),
        catalogue_entry=row.catalogue_entry,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class OpenApiImports:
    """``createOpenApiImport``, ``listOpenApiImports``, ``getOpenApiImport``,
    ``setOpenApiImportOperations`` and ``deleteOpenApiImport`` over ``m05_tools`` (the module
    docstring is the design)."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: ConnectionAudit,
        authorizer: ConnectionAuthorizer,
        *,
        files: DocumentFiles | None = None,
        secret_use: ConnectionSecretUse | None = None,
        egress: EgressFetch | None = None,
        kinds: Mapping[str, KindDefinition] = CATALOGUE,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """``files`` is M18, ``egress`` M10's ``proxy_fetch`` and ``secret_use`` M3's
        ``for_module("M5")`` door; a document that needs one that is absent answers
        ``platform.unavailable``."""
        self._engine = engine
        self._audit = audit
        self._authorizer = authorizer
        self._files = files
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
                    target_kind="openapi_import",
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

    async def _usable_connection(self, ctx: TenantContext, connection_id: str) -> _Connection:
        """The connection an import names: found in the caller's tenant, and the caller holds
        ``connection.use`` on it. Its ``secret_hosts`` are checked against the document's server
        once the document is read."""
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._connection(conn, connection_id)
        await self._authorizer.authorize(ctx, USE, row.target())
        return row

    def _credential(
        self, row: _Connection, fields: Mapping[str, SecretStr]
    ) -> tuple[str, SecretStr] | None:
        """The header and value the kind's platform-side request carries its secret in, or
        ``None`` for a kind that carries it in no header."""
        kind = self._kinds.get(row.kind)
        spec = None if kind is None else kind.test
        if kind is None or spec is None or spec.inject_encoding == "query":
            return None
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
                return None
            header = named
        return header, SecretStr(credential)

    async def _get(
        self, ctx: TenantContext, url: str, credential: tuple[str, SecretStr] | None
    ) -> OutboundResponse:
        """One GET through the proxy; ``_Invalid`` when the proxy reaches nothing."""
        assert self._egress is not None
        try:
            request = OutboundRequest(
                method="GET",
                url=url,
                route_kind="key_test",
                headers={"Accept": _JSON},
                injected_headers={} if credential is None else {credential[0]: credential[1]},
            )
        except ValueError:
            raise _Invalid() from None  # the connection's header collides with ``Accept``
        try:
            return await self._egress.proxy_fetch(ctx, request)
        except ApiError as exc:
            if exc.code == EGRESS_UNREACHABLE:
                raise _Invalid() from None
            raise

    async def _fetch_url(self, ctx: TenantContext, url: str, row: _Connection | None) -> _Fetched:
        """A document named by URL, through the proxy alone (the module docstring's rules)."""
        if self._egress is None:
            raise ApiError("platform.unavailable", status=503)
        answer = await self._get(ctx, url, None)
        if 200 <= answer.status < 300:
            return _Fetched(answer.body)
        # The secret is bound to its hosts before it is read: a document on any other host gets
        # the one refusal and the secret is never touched (R29). Checked again under the lock, so a
        # host taken out of ``secret_hosts`` meanwhile stops the fetch.
        if row is None or row.secret_id is None or not may_carry_secret(url, row.secret_hosts):
            raise _Invalid()
        if self._secret_use is None:
            raise ApiError("platform.unavailable", status=503)
        async with scoped_transaction(self._engine, ctx) as held:
            current = await self._connection(held, row.public_id, share=True)
            if (
                not may_carry_secret(url, current.secret_hosts)
                or current.secret_id != row.secret_id
            ):
                raise _Invalid()
            assert row.secret_id is not None
            value = await self._secret_use.use_secret(
                ctx, from_uuid(row.secret_id, "sec"), IMPORT_REASON
            )
            credential = self._credential(current, value.fields)
            if credential is None:
                raise _Invalid()
            sent = [credential[1].get_secret_value()]
            sent += [f.get_secret_value() for f in value.fields.values()]
            forms = credential_forms(sent)
            answer = await self._get(ctx, url, credential)
        # The proxy drops ``injected_headers`` on the first hop to another origin and never
        # restores them (M10), so a redirect never carries the secret off its host; an answer that
        # is still a redirect is refused, never followed here.
        if not 200 <= answer.status < 300:
            raise _Invalid()
        return _Fetched(answer.body, forms)

    async def _fetch_file(self, ctx: TenantContext, file_id: str) -> _Fetched:
        """An uploaded document: an M18 file of owner kind ``openapi_import`` the caller can
        read, stored, and at most ``MAX_DOCUMENT_BYTES``. A file that is missing, another
        tenant's, of another owner kind or too large is ``invalid_document``."""
        if self._files is None:
            raise ApiError("platform.unavailable", status=503)
        try:
            meta = await self._files.get_file(ctx, file_id)
        except ApiError as exc:
            if exc.code in ("file.not_found", "auth.forbidden"):
                raise _Invalid() from None
            raise
        if meta.owner.kind != OWNER_KIND or meta.state != "stored":
            raise _Invalid()
        if meta.size > MAX_DOCUMENT_BYTES:
            raise _Invalid()
        body = bytearray()
        try:
            async for chunk in self._files.open_file(ctx, file_id, None):
                body += chunk
                if len(body) > MAX_DOCUMENT_BYTES:
                    raise _Invalid()
        except ApiError as exc:
            if exc.code in ("file.not_found", "auth.forbidden"):
                raise _Invalid() from None
            raise
        return _Fetched(bytes(body))

    async def _read(
        self,
        ctx: TenantContext,
        *,
        file_id: str | None,
        url: str | None,
        row: _Connection | None,
        expected_digest: str | None,
    ) -> tuple[dict[str, Any], _Fetched, str]:
        """The document read and scrubbed, and the digest of the bytes read. With
        ``expected_digest``, bytes that hash to anything else are
        ``openapi_import.document_changed`` before they are even parsed (M05 B4)."""
        try:
            if url is not None:
                fetched = await asyncio.wait_for(
                    self._fetch_url(ctx, url, row), timeout=FETCH_DEADLINE_S
                )
            else:
                assert file_id is not None
                fetched = await self._fetch_file(ctx, file_id)
        except TimeoutError:
            raise _invalid() from None
        except _Invalid:
            raise _invalid() from None
        digest = "sha256:" + hashlib.sha256(fetched.body).hexdigest()
        if expected_digest is not None and digest != expected_digest:
            raise ApiError("openapi_import.document_changed", status=409)
        try:
            document = load_document(fetched.body)
        except _Invalid:
            raise _invalid() from None
        if fetched.forms:
            # Everything an authenticated fetch answers is scrubbed of what was sent.
            document = scrub(document, fetched.forms)
        return document, fetched, digest

    async def _parse(
        self,
        ctx: TenantContext,
        *,
        import_id: str,
        file_id: str | None,
        url: str | None,
        operations: Sequence[str],
        row: _Connection | None,
        expected_digest: str,
    ) -> tuple[ParsedDocument, str]:
        """The document read, scrubbed and parsed, and its digest (which must be
        ``expected_digest``); the connection's ``secret_hosts`` checked against its server
        (R29)."""
        document, fetched, digest = await self._read(
            ctx, file_id=file_id, url=url, row=row, expected_digest=expected_digest
        )
        try:
            parsed = parse_document(
                document,
                operations,
                import_id=import_id,
                document_url=url,
                connection_kind=None if row is None else row.kind,
            )
        except _Invalid:
            raise _invalid() from None
        except _Unknown:
            raise _unknown() from None
        if fetched.forms and survives(
            [
                [t.model_dump(mode="json") for t in parsed.tools],
                [c.stored(1, "read") for c in parsed.calls],
                parsed.title,
                parsed.server_url,
            ],
            fetched.forms,
        ):
            raise _invalid()
        if row is not None and not may_carry_secret(parsed.server_url, row.secret_hosts):
            raise ApiError("connection.host_not_allowed", status=403)
        try:
            return with_call(parsed, digest), digest
        except _Invalid:
            raise _invalid() from None

    async def _refuse_installation_ids(
        self, conn: AsyncConnection, tools: Sequence[ToolDescriptor]
    ) -> None:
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
            raise _invalid()

    async def _store_snapshot(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        import_row: uuid.UUID,
        parsed: ParsedDocument,
        digest: str,
    ) -> tuple[uuid.UUID, list[OpenApiOperationTool], list[ToolRef]]:
        """The snapshot and any new schema versions; each tool compared with its newest
        registered version, a change the next version, an unchanged tool keeping its own.

        A version's identity is everything that decides the call, not only the descriptor: the
        server URL and the operation's method, path template, parameters and body kind, as the
        snapshot that registered the version stored them. A version is registered by exactly one
        snapshot, so that snapshot's call spec is the version's, and an operation that moves (the
        same ``operationId`` on another path, say) is a new version, never the old one reused."""
        ids = [t.tool_id for t in parsed.tools]
        latest: dict[str, tuple[int, dict[str, Any]]] = {}
        rows = (
            await conn.execute(
                text(
                    "SELECT DISTINCT ON (v.tool_id) v.tool_id, v.schema_version, v.descriptor, "
                    "s.server_url, (SELECT e FROM jsonb_array_elements(s.operations) e "
                    "WHERE e ->> 'tool_id' = v.tool_id LIMIT 1) AS call "
                    f"FROM {SCHEMA}.tenant_tool_versions v "
                    f"LEFT JOIN {SCHEMA}.openapi_snapshots s ON s.id = v.openapi_snapshot_id "
                    "WHERE v.tool_id = ANY(:ids) ORDER BY v.tool_id, v.schema_version DESC"
                ),
                {"ids": ids},
            )
        ).all()
        for r in rows:
            stored = r.descriptor if isinstance(r.descriptor, dict) else json.loads(r.descriptor)
            call = r.call if r.call is None or isinstance(r.call, dict) else json.loads(r.call)
            latest[r.tool_id] = (r.schema_version, _identity(stored, r.server_url, call))
        snapshot = to_uuid(new_id("snap"), "snap")
        held: list[dict[str, Any]] = []
        fresh: list[ToolDescriptor] = []
        for tool, call in zip(parsed.tools, parsed.calls, strict=True):
            proposed = _identity(
                tool.model_dump(mode="json"), parsed.server_url, call.stored(1, tool.effect)
            )
            found = latest.get(tool.tool_id)
            if found is not None and found[1] == proposed:
                version = found[0]
            else:
                version = 1 if found is None else found[0] + 1
                fresh.append(tool.model_copy(update={"schema_version": version}))
            held.append(call.stored(version, tool.effect))
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.openapi_snapshots (id, tenant_id, openapi_import_id, "
                "document_digest, server_url, operations, tool_count) "
                "VALUES (:id, :t, :i, :digest, :server, CAST(:ops AS jsonb), :n)"
            ),
            {
                "id": snapshot,
                "t": _ten(ctx),
                "i": import_row,
                "digest": digest,
                "server": parsed.server_url,
                "ops": _json(held),
                "n": len(held),
            },
        )
        for tool in fresh:
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.tenant_tool_versions (tenant_id, tool_id, "
                    "schema_version, source, openapi_snapshot_id, descriptor) "
                    "VALUES (:t, :tool, :v, 'openapi', :snap, CAST(:d AS jsonb))"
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
                {
                    "tool_id": tool.tool_id,
                    "schema_version": tool.schema_version,
                    "source": "openapi",
                },
            )
        return (
            snapshot,
            _held(held),
            [ToolRef(tool_id=t.tool_id, schema_version=t.schema_version) for t in fresh],
        )

    async def _load(self, conn: AsyncConnection, import_id: str, *, lock: bool = False) -> Any:
        found = (
            await conn.execute(
                text(
                    f"SELECT {_COLUMNS} {_FROM} WHERE i.id = :id AND i.deleted_at IS NULL"
                    + (" FOR UPDATE OF i" if lock else "")
                ),
                {"id": _import_uuid(import_id)},
            )
        ).first()
        if found is None:
            raise ApiError("openapi_import.not_found", status=404)
        return found

    # --- the operations --------------------------------------------------------------------------

    async def create(self, ctx: TenantContext, body: CreateOpenApiImportRequest) -> OpenApiImport:
        """Checked in this order: the caller, the request (exactly one document, the operations,
        a document URL's spelling), a named connection (found, usable by the caller); then the
        document is read and parsed, the connection's ``secret_hosts`` checked against its server,
        and the import, its first snapshot and its tools stored in one transaction."""
        _admit(ctx)
        await self._authorizer.authorize(ctx, IMPORT_MANAGE)
        if (body.document_file_id is None) == (body.document_url is None):
            raise ApiError("request.validation", status=400, details={"field": "document"})
        url = None if body.document_url is None else check_document_url(body.document_url)
        file_uuid = None
        if body.document_file_id is not None:
            try:
                file_uuid = to_uuid(body.document_file_id, "fil")
            except ApiError:
                raise _invalid() from None
        operations = check_operations(body.operations)
        row = None
        if body.connection_id is not None:
            row = await self._usable_connection(ctx, body.connection_id)
        public_id = new_id("opi")
        parsed, digest = await self._parse(
            ctx,
            import_id=public_id,
            file_id=body.document_file_id,
            url=url,
            operations=operations,
            row=row,
            expected_digest=body.expected_digest,
        )
        name = body.name or parsed.title
        import_row = to_uuid(public_id, "opi")
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._refuse_installation_ids(conn, parsed.tools)
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.openapi_imports (id, tenant_id, name, "
                    "document_file_id, document_url, connection_id, operations, created_by) "
                    "VALUES (:id, :t, :name, :file, :url, :c, :ops, :by)"
                ),
                {
                    "id": import_row,
                    "t": _ten(ctx),
                    "name": name,
                    "file": file_uuid,
                    "url": url,
                    "c": None if row is None else row.row_id,
                    "ops": operations,
                    "by": ctx.actor.id,
                },
            )
            snapshot, held, _ = await self._store_snapshot(conn, ctx, import_row, parsed, digest)
            await self._point(conn, import_row, snapshot, operations, digest)
            snapshot_id = from_uuid(snapshot, "snap")
            await self._record(
                conn,
                ctx,
                "openapi_import.create",
                public_id,
                {
                    "name": name,
                    "document_file_id": body.document_file_id,
                    "document_url": url,
                    "connection_id": None if row is None else row.public_id,
                    "operations": operations,
                    "snapshot_id": snapshot_id,
                    "tool_count": len(held),
                    "catalogue_entry": None,
                },
            )
            await self._emit(
                conn,
                ctx,
                "tools.openapi_import.imported",
                {
                    "openapi_import_id": public_id,
                    "snapshot_id": snapshot_id,
                    "tool_count": len(held),
                    "catalogue_entry": None,
                },
            )
            return _import(await self._load(conn, public_id))

    async def _point(
        self,
        conn: AsyncConnection,
        import_row: uuid.UUID,
        snapshot: uuid.UUID,
        operations: Sequence[str],
        digest: str,
    ) -> None:
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.openapi_imports SET current_snapshot_id = :snap, "
                "operations = :ops, document_digest = :digest, updated_at = :at WHERE id = :id"
            ),
            {
                "snap": snapshot,
                "ops": list(operations),
                "digest": digest,
                "at": self._clock(),
                "id": import_row,
            },
        )

    async def preview(
        self, ctx: TenantContext, body: PreviewOpenApiDocumentRequest
    ) -> OpenApiPreview:
        """``previewOpenApiDocument`` (M05 B4): the document read under every rule an import
        applies (the same fetch, scrub, bounds and document checks), its operations listed and the
        digest of the bytes read answered. **Nothing is stored**: no import, no snapshot, no tool,
        no audit row and no event."""
        _admit(ctx)
        await self._authorizer.authorize(ctx, IMPORT_MANAGE)
        if (body.document_file_id is None) == (body.document_url is None):
            raise ApiError("request.validation", status=400, details={"field": "document"})
        url = None if body.document_url is None else check_document_url(body.document_url)
        if body.document_file_id is not None:
            try:
                to_uuid(body.document_file_id, "fil")
            except ApiError:
                raise _invalid() from None
        row = None
        if body.connection_id is not None:
            row = await self._usable_connection(ctx, body.connection_id)
        document, fetched, digest = await self._read(
            ctx, file_id=body.document_file_id, url=url, row=row, expected_digest=None
        )
        try:
            parsed = parse_document(
                document, [], import_id="opi_preview", document_url=url, connection_kind=None
            )
            index = _index(document)
        except (_Invalid, _Unknown):
            raise _invalid() from None
        resolver = _Resolver(document, str(document["openapi"]))
        operations = []
        for op in index.values():
            try:
                _operation_tool(
                    resolver,
                    op,
                    import_id="opi_preview",
                    host=parsed.host,
                    server_url=parsed.server_url,
                    connection_kind=None,
                )
                importable = len(op.key) <= MAX_OPERATION_KEY_CHARS
            except _Invalid:
                importable = False
            summary = op.operation.get("summary")
            operations.append(
                OpenApiPreviewOperation(
                    key=op.key,
                    method=op.method,
                    path=op.path,
                    summary=summary[:MAX_PREVIEW_SUMMARY_CHARS]
                    if isinstance(summary, str) and summary
                    else None,
                    effect="read" if op.method in _READ_METHODS else "write_act",
                    importable=importable,
                )
            )
        preview = OpenApiPreview(
            title=parsed.title,
            server_host=parsed.host,
            document_digest=digest,
            operations=operations,
        )
        if fetched.forms and survives(preview.model_dump(mode="json"), fetched.forms):
            raise _invalid()
        if row is not None and not may_carry_secret(parsed.server_url, row.secret_hosts):
            raise ApiError("connection.host_not_allowed", status=403)
        return preview

    async def list_imports(self, ctx: TenantContext, params: PageParams) -> OpenApiImportPage:
        _admit(ctx)
        await self._authorizer.authorize(ctx, IMPORT_MANAGE)
        after = None
        if params.cursor is not None:
            try:
                after = to_uuid(str(decode_cursor(params.cursor, ctx).get("id")), "opi")
            except (ValueError, ApiError):
                raise ApiError("request.bad_cursor", status=400) from None
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} {_FROM} WHERE i.deleted_at IS NULL "
                        "AND (CAST(:a AS uuid) IS NULL OR i.id > CAST(:a AS uuid)) "
                        "ORDER BY i.id LIMIT :n"
                    ),
                    {"a": after, "n": params.limit + 1},
                )
            ).all()
        items = [_import(r) for r in rows[: params.limit]]
        more = len(rows) > params.limit
        cursor = encode_cursor({"id": items[-1].id}, ctx) if more and items else None
        return OpenApiImportPage(items=items, next_cursor=cursor)

    async def get_import(self, ctx: TenantContext, import_id: str) -> OpenApiImport:
        _admit(ctx)
        await self._authorizer.authorize(ctx, IMPORT_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            return _import(await self._load(conn, import_id))

    async def stored(self, ctx: TenantContext, import_id: str) -> OpenApiImport:
        """The import as stored, for a caller its own operation already admitted
        (``importApiFromCatalogue``'s answer, which a run may reach)."""
        async with scoped_transaction(self._engine, ctx) as conn:
            return _import(await self._load(conn, import_id))

    async def set_operations(
        self, ctx: TenantContext, import_id: str, body: SetOpenApiImportOperationsRequest
    ) -> OpenApiSnapshot:
        """A new snapshot of the chosen operations, the document read again: changed operations
        get the next schema version, unchanged ones keep theirs, every pinned version stays. The
        import's connection, if it still has one, is checked again as at creation."""
        _admit(ctx)
        await self._authorizer.authorize(ctx, IMPORT_MANAGE)
        operations = check_operations(body.operations)
        async with scoped_transaction(self._engine, ctx) as conn:
            current = await self._load(conn, import_id)
        if current.catalogue_entry is not None:
            # A catalogue import has no document of its own: it changes through
            # ``importApiFromCatalogue``, which reads the shipped copy (M05 B3).
            raise ApiError("request.validation", status=400, details={"field": "operations"})
        public_id = from_uuid(current.id, "opi")
        row = None
        if current.connection_id is not None:
            row = await self._usable_connection(ctx, from_uuid(current.connection_id, "conn"))
        parsed, digest = await self._parse(
            ctx,
            import_id=public_id,
            file_id=None
            if current.document_file_id is None
            else from_uuid(current.document_file_id, "fil"),
            url=current.document_url,
            operations=operations,
            row=row,
            expected_digest=body.expected_digest,
        )
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._load(conn, public_id, lock=True)  # one change at a time; not deleted
            await self._refuse_installation_ids(conn, parsed.tools)
            snapshot, held, fresh = await self._store_snapshot(
                conn, ctx, current.id, parsed, digest
            )
            await self._point(conn, current.id, snapshot, operations, digest)
            snapshot_id = from_uuid(snapshot, "snap")
            await self._record(
                conn,
                ctx,
                "openapi_import.set_operations",
                public_id,
                {
                    "operations": operations,
                    "snapshot_id": snapshot_id,
                    "tool_count": len(held),
                    "new_versions": [r.model_dump() for r in fresh],
                },
            )
            await self._emit(
                conn,
                ctx,
                "tools.openapi_import.imported",
                {
                    "openapi_import_id": public_id,
                    "snapshot_id": snapshot_id,
                    "tool_count": len(held),
                    "catalogue_entry": None,
                },
            )
            taken = (
                await conn.execute(
                    text(f"SELECT taken_at FROM {SCHEMA}.openapi_snapshots WHERE id = :id"),
                    {"id": snapshot},
                )
            ).scalar_one()
        return OpenApiSnapshot(
            id=snapshot_id,
            openapi_import_id=public_id,
            taken_at=taken,
            tool_count=len(held),
            tools=held,
            new_versions=fresh,
        )

    async def delete(self, ctx: TenantContext, import_id: str) -> None:
        """Withdraws the import: it and its tools are no longer listed or pinnable; a version
        already pinned stays describable (rules 10)."""
        _admit(ctx)
        await self._authorizer.authorize(ctx, IMPORT_MANAGE)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, import_id, lock=True)
            now = self._clock()
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.openapi_imports SET deleted_at = :at, updated_at = :at "
                    "WHERE id = :id"
                ),
                {"at": now, "id": row.id},
            )
            await self._record(
                conn, ctx, "openapi_import.delete", from_uuid(row.id, "opi"), {"deleted": True}
            )
