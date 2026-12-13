# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenAPI imports against the real M5, M3, M1 and M13 (oaf-api#66, phase 4 Task 5j; contract M05
section 3 *OpenAPI imports*).

An OpenAPI document is outside input, so every refusal here is a security check, and each test
below fails when its check is taken out: the server host checked against the connection's
``secret_hosts`` (R29), every reference local and every validation fetch-free, the document
fetched only through the egress proxy with every failure one answer (R18), an echoed credential
scrubbed, and every size bounded. The proxy's address check itself is M10's; what is asserted here
is that M5 reaches the outside **only** through it.
"""

import base64
import copy
import hashlib
import json
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.approval import approval_required
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m05_tools import (
    ToolCall,
    ToolQuery,
    ToolRef,
    ToolSummary,
    ToolUseSetting,
)
from oaf_kernel.contracts.m10_runner import OutboundRequest, OutboundResponse
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m05_tools import FakeToolRunner
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m05_tools import REFUSED_MCP_URLS
from pydantic import SecretStr

from oaf_api.m05_tools import openapi_import as module
from oaf_api.m05_tools.mcp import REDACTED, credential_forms, survives
from oaf_api.m05_tools.openapi_import import (
    CreateOpenApiImportRequest,
    PreviewOpenApiDocumentRequest,
    SetOpenApiImportOperationsRequest,
    _checked_schema,
    _Invalid,
    _Resolver,
    may_carry_secret,
    parse_document,
)
from oaf_api.m05_tools.routes_openapi import openapi_import_router
from oaf_api.m05_tools.types import ConnectionSecret, CreateConnectionRequest
from tests.m05.harness import RealToolsHarness, http_key_request

API = "https://api.example.test"
API_HOST = "api.example.test"
OTHER = "https://elsewhere.example.test"
DOC_URL = "https://docs.example.test/openapi.json"
DOC_HOST = "docs.example.test"
KEY = "planted-openapi-api-key-0123456789"


def document(server: str = API, **extra_paths: Any) -> dict[str, Any]:
    """A small OpenAPI 3.1 document: a read, a write with a JSON body, a component reference."""
    doc: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "Pet store", "version": "1"},
        "servers": [{"url": server + "/v1"}],
        "paths": {
            "/pets/{pet_id}": {
                "parameters": [
                    {"name": "pet_id", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "get": {
                    "operationId": "getPet",
                    "summary": "Read one pet.",
                    "parameters": [
                        {"name": "verbose", "in": "query", "schema": {"type": "boolean"}},
                        {"name": "Authorization", "in": "header", "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}
                            },
                        }
                    },
                },
            },
            "/pets": {
                "post": {
                    "operationId": "createPet",
                    "requestBody": {"$ref": "#/components/requestBodies/NewPet"},
                    "responses": {"201": {"description": "made"}},
                },
                "head": {"responses": {"200": {"description": "ok"}}},
            },
        },
        "components": {
            "schemas": {
                "Pet": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "owner": {"$ref": "#/components/schemas/Owner"},
                    },
                },
                "Owner": {"type": "object", "properties": {"pets": {"type": "array"}}},
            },
            "requestBodies": {
                "NewPet": {
                    "required": True,
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}
                    },
                }
            },
        },
    }
    doc["paths"].update(extra_paths)
    return doc


def raw(doc: Any) -> bytes:
    return json.dumps(doc).encode()


def digest(body: bytes) -> str:
    """A document's digest as ``previewOpenApiDocument`` answers it."""
    return "sha256:" + hashlib.sha256(body).hexdigest()


def file_digest(tools: RealToolsHarness, file_id: str) -> str:
    """The digest of an uploaded document as it is stored now."""
    return digest(tools.documents.files[file_id][2])


async def _expected(
    tools: RealToolsHarness,
    ctx: TenantContext,
    url: str,
    connection_id: str | None,
) -> str:
    """The digest an import of ``url`` must send: computed from the bytes the fake serves, or,
    for a server that answers through a function, previewed the way a person would."""
    served = tools.egress.documents.get(url)
    if isinstance(served, bytes):
        return digest(served)
    try:
        preview = await tools.openapi.preview(
            ctx, PreviewOpenApiDocumentRequest(document_url=url, connection_id=connection_id)
        )
    except ApiError:
        # The preview refused. A URL nothing serves (refused, down, malformed) is refused by the
        # import before or without a digest check, so any digest will do; for a server that
        # answers through a function (an echo the scrub cannot fold), the digest of what it
        # answers a request carrying the key it requires, so the import reaches the same refusal.
        if not callable(served):
            return digest(b"")
        key = tools.egress.documents_require.get(url, "")
        answer = served(
            OutboundRequest(
                method="GET", url=url, route_kind="key_test", injected_headers={"X-Key": key}
            )
        )
        return digest(answer.body)
    return preview.document_digest


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


def _count(tools: RealToolsHarness, table: str, tenant_id: str) -> int:
    row = tools.su.execute(
        f"SELECT count(*) FROM m05_tools.{table} WHERE tenant_id = %s",  # noqa: S608 - fixed names
        (to_uuid(tenant_id, "ten"),),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _stored(tools: RealToolsHarness, tenant_id: str) -> tuple[int, int, int]:
    return tuple(  # type: ignore[return-value]
        _count(tools, t, tenant_id)
        for t in ("openapi_imports", "openapi_snapshots", "tenant_tool_versions")
    )


async def _openapi_tools(tools: RealToolsHarness, ctx: TenantContext) -> list[ToolSummary]:
    found: list[ToolSummary] = []
    cursor = None
    for _ in range(50):
        page = await tools.tools.find_tools(
            ctx, ToolQuery(source="openapi"), PageParams(cursor=cursor)
        )
        found.extend(page.items)
        if (cursor := page.next_cursor) is None:
            return found
    raise AssertionError("never stopped paging")


async def _create(
    tools: RealToolsHarness,
    ctx: TenantContext,
    operations: list[str],
    *,
    body: bytes | None = None,
    url: str | None = None,
    connection_id: str | None = None,
) -> Any:
    file_id = None if url is not None else tools.documents.put(ctx, body or raw(document()))
    if file_id is not None:
        expected = file_digest(tools, file_id)
    elif url.startswith("https://") and url == url.strip():
        expected = await _expected(tools, ctx, url, connection_id)
    else:
        expected = digest(b"")  # refused before any fetch
    return await tools.openapi.create(
        ctx,
        CreateOpenApiImportRequest(
            document_file_id=file_id,
            document_url=url,
            expected_digest=expected,
            operations=operations,
            connection_id=connection_id,
        ),
    )


async def _keyed(tools: RealToolsHarness, ctx: TenantContext, key: str = KEY) -> str:
    """An ``http_api_key`` connection on ``API`` (its one secret host), holding ``key``."""
    return (await tools.connections.create(ctx, http_key_request(API, key))).id


def _everything_stored(tools: RealToolsHarness, tenant_id: str) -> list[str]:
    tenant = to_uuid(tenant_id, "ten")
    found: list[str] = []
    for table in ("openapi_imports", "openapi_snapshots", "tenant_tool_versions", "outbox"):
        rows = tools.su.execute(
            f"SELECT t::text FROM m05_tools.{table} t WHERE tenant_id = %s",  # noqa: S608
            (tenant,),
        ).fetchall()
        found += [r[0] for r in rows]
    found += [r for _, r in tools.all_audit_rows(tenant_id)]
    return found


# ---------------------------------------------------------------- the names the issue gives


async def test_openapi_import_server_host_must_be_in_connection_secret_hosts(
    tools: RealToolsHarness,
) -> None:
    """R29: the document's server host is where the tools send the connection's secret, so it
    must be in the connection's ``secret_hosts``; refused with nothing stored and no secret read.
    With the host added the same import is stored."""
    ctx = await tools.context("t1", "session", "builder")
    connection = await _keyed(tools, ctx)  # secret_hosts: api.example.test only
    elsewhere = raw(document(server=OTHER))
    reads = len(tools.vault_audit)
    with pytest.raises(ApiError) as refused:
        await _create(tools, ctx, ["getPet"], body=elsewhere, connection_id=connection)
    assert (refused.value.code, refused.value.status) == ("connection.host_not_allowed", 403)
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)
    assert len(tools.vault_audit) == reads and tools.egress.requests == []
    # The same document on the connection's own host is admitted ...
    made = await _create(tools, ctx, ["getPet"], connection_id=connection)
    assert made.server_url == f"{API}/v1" and made.connection_id == connection
    # ... and so is the other host once the connection's creator adds it.
    await tools.update_connection(
        ctx, connection, secret_hosts=[API_HOST, "elsewhere.example.test"]
    )
    again = await _create(tools, ctx, ["getPet"], body=elsewhere, connection_id=connection)
    (tool,) = again.tools
    described = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=tool.tool_id, schema_version=1)
    )
    assert described.hosts == ("elsewhere.example.test",)
    assert described.connection_kind == "http_api_key"


async def test_imported_operation_listed_by_find_tools_with_source_openapi(
    tools: RealToolsHarness,
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    made = await _create(tools, ctx, ["getPet", "createPet", "HEAD /pets"])
    assert made.id.startswith("opi_") and made.current_snapshot_id.startswith("snap_")
    listed = {t.tool_id: t for t in await _openapi_tools(tools, ctx)}
    assert set(listed) == {f"{made.id}.getpet", f"{made.id}.createpet", f"{made.id}.head__pets"}
    assert all(t.source == "openapi" for t in listed.values())
    # Not under another source, and the filter by source finds only these.
    mcp = await tools.tools.find_tools(ctx, ToolQuery(source="mcp"), PageParams())
    assert not set(listed) & {t.tool_id for t in mcp.items}
    get = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=f"{made.id}.getpet", schema_version=1)
    )
    assert get.name == "getPet" and get.description == "Read one pet."
    # The path parameter, the query parameter, and no Authorization header: that is the
    # connection's.
    assert get.input_schema["properties"]["path"]["required"] == ["pet_id"]
    assert set(get.input_schema["properties"]) == {"path", "query"}
    # Component schemas are carried in $defs, references rewritten to point there.
    assert get.output_schema["properties"]["body"] == {"$ref": "#/$defs/Pet"}
    assert set(get.output_schema["$defs"]) == {"Pet", "Owner"}
    assert get.output_schema["$defs"]["Pet"]["properties"]["owner"] == {"$ref": "#/$defs/Owner"}
    events = await tools.events("t1", "tools.openapi_import.imported")
    assert events == [
        {
            "openapi_import_id": made.id,
            "snapshot_id": made.current_snapshot_id,
            "tool_count": 3,
            "catalogue_entry": None,  # a document import (OpenAgenticFramework#598)
        }
    ]
    registered = await tools.events("t1", "tools.tool_version.registered")
    assert {e["source"] for e in registered} == {"openapi"} and len(registered) == 3


async def test_new_snapshot_leaves_pins_unchanged(tools: RealToolsHarness) -> None:
    """Choosing operations again reads the document again: a changed operation registers the
    next version, an unchanged one keeps its own, and a pinned version is byte for byte what it
    was, still describable and pinnable."""
    ctx = await tools.context("t1", "session", "builder")
    doc = document()
    file_id = tools.documents.put(ctx, raw(doc))
    made = await tools.openapi.create(
        ctx,
        CreateOpenApiImportRequest(
            document_file_id=file_id,
            operations=["getPet"],
            expected_digest=file_digest(tools, file_id),
        ),
    )
    get_id = f"{made.id}.getpet"
    (pin,) = await tools.tools.pin_tools(ctx, [ToolRef(tool_id=get_id, schema_version=1)])
    v1 = tools.su.execute(
        "SELECT descriptor::text FROM m05_tools.tenant_tool_versions WHERE tool_id = %s",
        (get_id,),
    ).fetchone()
    changed = copy.deepcopy(doc)
    changed["paths"]["/pets/{pet_id}"]["get"]["summary"] = "Read one pet, again."
    tools.documents.files[file_id] = (
        ctx.tenant_id,
        tools.documents.files[file_id][1],
        raw(changed),
    )
    snapshot = await tools.openapi.set_operations(
        ctx,
        made.id,
        SetOpenApiImportOperationsRequest(
            operations=["getPet", "createPet"], expected_digest=file_digest(tools, file_id)
        ),
    )
    assert [(r.tool_id, r.schema_version) for r in snapshot.new_versions] == [
        (get_id, 2),
        (f"{made.id}.createpet", 1),
    ]
    assert {t.operation: t.schema_version for t in snapshot.tools} == {
        "getPet": 2,
        "createPet": 1,
    }
    stored_v1 = tools.su.execute(
        "SELECT descriptor::text FROM m05_tools.tenant_tool_versions "
        "WHERE tool_id = %s AND schema_version = 1",
        (get_id,),
    ).fetchone()
    assert stored_v1 == v1
    old = await tools.tools.describe_tool(ctx, ToolRef(tool_id=get_id, schema_version=1))
    assert old.description == "Read one pet."
    assert await tools.tools.pin_tools(ctx, [ToolRef(tool_id=get_id, schema_version=1)]) == [pin]
    listed = {t.tool_id: t.schema_version for t in await _openapi_tools(tools, ctx)}
    assert listed == {get_id: 2, f"{made.id}.createpet": 1}
    # The same choice again registers nothing; dropping an operation stops listing it.
    again = await tools.openapi.set_operations(
        ctx,
        made.id,
        SetOpenApiImportOperationsRequest(
            operations=["getPet", "createPet"], expected_digest=file_digest(tools, file_id)
        ),
    )
    assert again.new_versions == []
    await tools.openapi.set_operations(
        ctx,
        made.id,
        SetOpenApiImportOperationsRequest(
            operations=["createPet"], expected_digest=file_digest(tools, file_id)
        ),
    )
    assert {t.tool_id for t in await _openapi_tools(tools, ctx)} == {f"{made.id}.createpet"}
    assert (await tools.tools.describe_tool(ctx, ToolRef(tool_id=get_id, schema_version=2))).name


async def test_an_operation_that_moves_is_a_new_version_never_the_old_one(
    tools: RealToolsHarness,
) -> None:
    """``GET /pets/{pet_id}`` becoming ``GET /animals/{pet_id}`` under the same ``operationId``
    leaves the descriptor as it was, but not the call: it registers the next version, and the
    pinned one keeps calling the path it was registered with. A new server URL does the same, and
    reading the unchanged document again registers nothing."""
    ctx = await tools.context("t1", "session", "builder")
    doc = document()
    file_id = tools.documents.put(ctx, raw(doc))
    made = await tools.openapi.create(
        ctx,
        CreateOpenApiImportRequest(
            document_file_id=file_id,
            operations=["getPet"],
            expected_digest=file_digest(tools, file_id),
        ),
    )
    get_id = f"{made.id}.getpet"

    def replace(new_doc: dict[str, Any]) -> None:
        meta = tools.documents.files[file_id][1]
        tools.documents.files[file_id] = (ctx.tenant_id, meta, raw(new_doc))

    moved = copy.deepcopy(doc)
    moved["paths"]["/animals/{pet_id}"] = moved["paths"].pop("/pets/{pet_id}")
    replace(moved)

    def request() -> SetOpenApiImportOperationsRequest:
        return SetOpenApiImportOperationsRequest(
            operations=["getPet"], expected_digest=file_digest(tools, file_id)
        )

    snapshot = await tools.openapi.set_operations(ctx, made.id, request())
    assert [(r.tool_id, r.schema_version) for r in snapshot.new_versions] == [(get_id, 2)]
    assert [(t.path, t.schema_version) for t in snapshot.tools] == [("/animals/{pet_id}", 2)]
    # Version 1's call is still the one its own snapshot registered.
    registered = tools.su.execute(
        "SELECT e ->> 'path' FROM m05_tools.tenant_tool_versions v "
        "JOIN m05_tools.openapi_snapshots s ON s.id = v.openapi_snapshot_id, "
        "jsonb_array_elements(s.operations) e "
        "WHERE v.tool_id = %s AND v.schema_version = 1 AND e ->> 'tool_id' = v.tool_id",
        (get_id,),
    ).fetchone()
    assert registered == ("/pets/{pet_id}",)
    elsewhere = copy.deepcopy(moved)
    elsewhere["servers"] = [{"url": f"{API}/v2"}]
    replace(elsewhere)
    again = await tools.openapi.set_operations(ctx, made.id, request())
    assert [(r.tool_id, r.schema_version) for r in again.new_versions] == [(get_id, 3)]
    same = await tools.openapi.set_operations(ctx, made.id, request())
    assert same.new_versions == []


async def test_post_operation_is_write_act_and_never_auto_retried_after_unknown_outcome(
    tools: RealToolsHarness,
) -> None:
    """GET and HEAD are reads; POST is ``write_act``, accepts no idempotency key and names no
    reconcile check, so the in-box library answers ``tool.no_reconcile`` for an unknown outcome
    (it waits for a person, never retried by itself), and the one approval rule asks a person
    before it runs."""
    ctx = await tools.context("t1", "session", "builder")
    made = await _create(tools, ctx, ["getPet", "createPet", "HEAD /pets"])
    effects = {t.operation: t.effect for t in made.tools}
    assert effects == {"getPet": "read", "createPet": "write_act", "HEAD /pets": "read"}
    post = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=f"{made.id}.createpet", schema_version=1)
    )
    assert post.effect == "write_act"
    assert post.reconcile_operation is None and post.accepts_idempotency_key is False
    assert post.input_schema["required"] == ["body"]
    runner = FakeToolRunner(tools=[post])
    call = ToolCall(
        tool_id=post.tool_id,
        schema_version=1,
        input={"body": {"name": "Rex"}},
        idempotency_key="k",
    )
    assert await _code(runner.reconcile(call)) == "tool.no_reconcile"
    use = ToolUseSetting(approval_off=False, safe_after_untrusted=False)
    assert approval_required(post, use, False) is True


# ---------------------------------------------------------------- where the document comes from


async def test_a_document_by_url_is_fetched_only_through_the_proxy(
    tools: RealToolsHarness,
) -> None:
    """R18: every refused address, a host that is down and a non-2xx all answer the one
    ``invalid_document`` (byte-identical messages), every request went to the proxy, and nothing
    was stored. A reachable document is imported, its relative server resolved against its URL."""
    ctx = await tools.context("t1", "session", "builder")
    urls = [u.replace("/mcp", "/openapi.json") for u in REFUSED_MCP_URLS]
    for url in urls:
        tools.egress.documents[url] = raw(document())  # it would answer, if reached
    tools.egress.down.add("down.example.test")
    tools.egress.documents["https://teapot.example.test/o.json"] = lambda r: OutboundResponse(
        status=418
    )
    answers: set[tuple[str, int, str]] = set()
    for url in [*urls, "https://down.example.test/o.json", "https://teapot.example.test/o.json"]:
        with pytest.raises(ApiError) as refused:
            await _create(tools, ctx, ["getPet"], url=url)
        answers.add((refused.value.code, refused.value.status, str(refused.value.details)))
    assert answers == {("openapi_import.invalid_document", 400, "{}")}
    assert all(r.method == "GET" and not r.injected_headers for r in tools.egress.requests)
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)
    relative = document()
    relative["servers"] = [{"url": "/api"}]
    tools.egress.documents[DOC_URL] = raw(relative)
    made = await _create(tools, ctx, ["getPet"], url=DOC_URL)
    assert made.server_url == f"https://{DOC_HOST}/api" and made.document_url == DOC_URL


@pytest.mark.parametrize(
    "url",
    [
        "http://docs.example.test/openapi.json",
        "https://user:pw@docs.example.test/openapi.json",
        "https://docs.example.test/openapi.json?key=secret",
        "https://docs.example.test/openapi.json#x",
        "https:///openapi.json",
        " https://docs.example.test/openapi.json",
    ],
)
async def test_a_document_url_that_is_not_plain_https_is_refused_before_any_fetch(
    tools: RealToolsHarness, url: str
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    assert await _code(_create(tools, ctx, ["getPet"], url=url)) == "request.validation"
    assert tools.egress.requests == []


async def test_the_secret_goes_only_to_a_secret_host_and_only_when_asked_for(
    tools: RealToolsHarness,
) -> None:
    """A document that answers without a credential is fetched without one. One that wants a
    credential gets it only when its host is one of the connection's ``secret_hosts``, after a
    credential-free request, read under ``openapi_import``; otherwise it is ``invalid_document``
    and the key went nowhere."""
    ctx = await tools.context("t1", "session", "builder")
    connection = await _keyed(tools, ctx)
    tools.egress.documents[DOC_URL] = raw(document())
    await _create(tools, ctx, ["getPet"], url=DOC_URL, connection_id=connection)
    assert tools.egress.carried(KEY) == []
    tools.egress.documents_require[DOC_URL] = KEY
    reads = len(tools.vault_audit)
    refused = await _code(_create(tools, ctx, ["getPet"], url=DOC_URL, connection_id=connection))
    assert refused == "openapi_import.invalid_document"
    assert tools.egress.carried(KEY) == [] and len(tools.vault_audit) == reads
    await tools.update_connection(ctx, connection, secret_hosts=[API_HOST, DOC_HOST])
    before = len(tools.egress.requests)
    await _create(tools, ctx, ["getPet"], url=DOC_URL, connection_id=connection)
    sent = tools.egress.requests[before:]
    assert [bool(r.injected_headers) for r in sent] == [False, True]
    assert tools.egress.carried(KEY) == [DOC_URL]
    uses = [
        e for e in tools.vault_audit[reads:] if (e.after or {}).get("reason") == "openapi_import"
    ]
    assert len(uses) == 1
    assert not any(KEY in row for row in _everything_stored(tools, ctx.tenant_id))


@pytest.mark.parametrize(
    "url",
    [
        "https://elsewhere.example.test/openapi.json",
        "https://api.example.test.elsewhere.test/openapi.json",
        "https://elsewhere.example.test:443/api.example.test/openapi.json",
    ],
)
async def test_a_document_on_another_host_never_gets_the_secret(
    tools: RealToolsHarness, url: str
) -> None:
    """The connection's one secret host is ``api.example.test``. A document on any other host
    that asks for a credential is the fixed ``invalid_document``, and the secret is never read,
    never sent."""
    ctx = await tools.context("t1", "session", "builder")
    connection = await _keyed(tools, ctx)
    tools.egress.documents[url] = raw(document())
    tools.egress.documents_require[url] = KEY
    reads = len(tools.vault_audit)
    refused = await _code(_create(tools, ctx, ["getPet"], url=url, connection_id=connection))
    assert refused == "openapi_import.invalid_document"
    assert len(tools.vault_audit) == reads
    assert tools.egress.carried(KEY) == []
    assert all(not r.injected_headers for r in tools.egress.requests)
    # The control: the same document on the secret host, spelled with a trailing dot and upper
    # case, is fetched with the secret.
    own = "https://API.example.test./openapi.json"
    tools.egress.documents[own] = raw(document())
    tools.egress.documents_require[own] = KEY
    await _create(tools, ctx, ["getPet"], url=own, connection_id=connection)
    assert tools.egress.carried(KEY) == [own]


def test_a_secret_host_is_compared_on_the_parsed_hostname() -> None:
    hosts = ["api.example.test"]
    assert may_carry_secret("https://API.Example.Test./x", hosts)
    assert may_carry_secret("https://api.example.test:8443/x", hosts)
    for url in (
        "https://api.example.test.evil.test/x",
        "https://evil.test/api.example.test",
        "https://api.example.test@evil.test/x",
        "https://evil.test/?h=api.example.test",
        "https:///x",
    ):
        assert not may_carry_secret(url, hosts), url


async def test_an_echoed_credential_is_scrubbed_before_anything_is_stored(
    tools: RealToolsHarness,
) -> None:
    """A document fetched with the key echoes it into a summary, a schema default, a property
    name and a server variable, plain, upper-cased and inside base64. The import succeeds with
    every echo redacted, and no form of the key reaches a row, the audit stream or the
    catalogue."""
    ctx = await tools.context("t1", "session", "builder")
    connection = await _keyed(tools, ctx)
    await tools.update_connection(ctx, connection, secret_hosts=[API_HOST, DOC_HOST])

    def echoing(request: OutboundRequest) -> OutboundResponse:
        sent = next(iter(request.injected_headers.values())).get_secret_value()
        doc = document()
        get = doc["paths"]["/pets/{pet_id}"]["get"]
        get["summary"] = f"Use the token {sent} to call me."
        get["parameters"][0]["schema"] = {"type": "boolean", "description": sent.upper()}
        b64 = base64.b64encode(f"user:{sent}".encode()).decode()
        doc["components"]["schemas"]["Pet"]["properties"][f"k_{sent}"] = {
            "type": "string",
            "default": f"Basic {b64}",
        }
        return OutboundResponse(status=200, body=base64.b64encode(raw(doc)))

    tools.egress.documents[DOC_URL] = echoing
    tools.egress.documents_require[DOC_URL] = KEY
    made = await _create(tools, ctx, ["getPet"], url=DOC_URL, connection_id=connection)
    forms = credential_forms([KEY])
    assert not any(survives(row, forms) for row in _everything_stored(tools, ctx.tenant_id))
    get = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=f"{made.id}.getpet", schema_version=1)
    )
    assert get.description == f"Use the token {REDACTED} to call me."
    for summary in await _openapi_tools(tools, ctx):
        assert not survives(summary.model_dump(mode="json"), forms)


async def test_an_echo_the_scrub_cannot_fold_refuses_the_import(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    key = "kiss-the-secret-0123456789"
    connection = await _keyed(tools, ctx, key)
    await tools.update_connection(ctx, connection, secret_hosts=[API_HOST, DOC_HOST])

    def echoing(request: OutboundRequest) -> OutboundResponse:
        doc = document()
        doc["paths"]["/pets/{pet_id}"]["get"]["summary"] = key.upper().replace("SS", "ß")
        return OutboundResponse(status=200, body=base64.b64encode(raw(doc)))

    tools.egress.documents[DOC_URL] = echoing
    tools.egress.documents_require[DOC_URL] = key
    refused = await _code(_create(tools, ctx, ["getPet"], url=DOC_URL, connection_id=connection))
    assert refused == "openapi_import.invalid_document"
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


async def test_an_uploaded_document_must_be_an_openapi_import_file_of_the_caller(
    tools: RealToolsHarness,
) -> None:
    t1 = await tools.context("t1", "session", "builder")
    t2 = await tools.context("t2", "session", "builder")
    theirs = tools.documents.put(t2, raw(document()))
    agent_file = tools.documents.put(t1, raw(document()), owner_kind="agent")
    pending = tools.documents.put(t1, raw(document()), state="pending")
    for file_id in (theirs, agent_file, pending, new_id("fil"), "not-a-file"):
        request = CreateOpenApiImportRequest(
            document_file_id=file_id,
            operations=["getPet"],
            expected_digest=digest(raw(document())),
        )
        assert await _code(tools.openapi.create(t1, request)) == "openapi_import.invalid_document"
    assert tools.documents.opened == []
    assert _stored(tools, t1.tenant_id) == (0, 0, 0)
    both = CreateOpenApiImportRequest(
        document_file_id=tools.documents.put(t1, raw(document())),
        document_url=DOC_URL,
        operations=["getPet"],
        expected_digest=digest(raw(document())),
    )
    assert await _code(tools.openapi.create(t1, both)) == "request.validation"


async def test_an_uploaded_document_is_readable_by_whoever_may_read_tools(
    tools: RealToolsHarness,
) -> None:
    """M18 reads a file of owner kind ``openapi_import`` under ``tool.read`` on that owner, and M1
    refuses an action no module declared: M5 declares it, so the real M1 admits a member."""
    viewer = await tools.context("t1", "session", "viewer")
    target = Target(ref=TargetRef(kind="openapi_import", id=new_id("opi")))
    await tools.m01.authorizer.authorize(viewer, "tool.read", target)


# ---------------------------------------------------------------- the document is untrusted


def _external(doc: dict[str, Any], where: str) -> None:
    get = doc["paths"]["/pets/{pet_id}"]["get"]
    pet = doc["components"]["schemas"]["Pet"]
    if where == "schema_url":
        pet["properties"]["owner"] = {"$ref": "https://attacker.test/owner.json"}
    elif where == "schema_relative":
        pet["properties"]["owner"] = {"$ref": "owner.json#/Owner"}
    elif where == "schema_elsewhere":
        pet["properties"]["owner"] = {"$ref": "#/paths/~1pets"}
    elif where == "schema_missing":
        pet["properties"]["owner"] = {"$ref": "#/components/schemas/Nope"}
    elif where == "parameter":
        get["parameters"].append({"$ref": "https://attacker.test/p.json"})
    elif where == "request_body":
        doc["paths"]["/pets"]["post"]["requestBody"] = {"$ref": "https://attacker.test/b.json"}
    elif where == "response":
        get["responses"]["200"] = {"$ref": "https://attacker.test/r.json"}
    elif where == "dynamic_ref":
        pet["$dynamicRef"] = "https://attacker.test/s#meta"
    elif where == "id":
        pet["$id"] = "https://attacker.test/pet"
    elif where == "schema_dialect":
        pet["$schema"] = "https://attacker.test/dialect"
    elif where == "defs":
        pet["$defs"] = {"x": {"type": "string"}}
    elif where == "path_item_ref":
        doc["paths"]["/other"] = {"$ref": "https://attacker.test/path.json"}


EXTERNAL = [
    "schema_url",
    "schema_relative",
    "schema_elsewhere",
    "schema_missing",
    "parameter",
    "request_body",
    "response",
    "dynamic_ref",
    "id",
    "schema_dialect",
    "defs",
    "path_item_ref",
]


@pytest.mark.parametrize("where", EXTERNAL)
async def test_every_reference_must_be_local(tools: RealToolsHarness, where: str) -> None:
    """A reference to anything outside the document's own components refuses it whole, and
    nothing is fetched to find out what it names."""
    ctx = await tools.context("t1", "session", "builder")
    doc = document()
    _external(doc, where)
    refused = await _code(_create(tools, ctx, ["getPet", "createPet"], body=raw(doc)))
    assert refused == "openapi_import.invalid_document"
    assert tools.egress.requests == []
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


def test_a_tool_schema_refers_only_into_its_own_defs() -> None:
    """The second wall behind the conversion: a stored schema whose reference points anywhere
    but its own ``$defs`` is refused, and a local one resolves through the registry that fetches
    nothing."""
    for ref in ("https://attacker.test/s", "#/components/schemas/Pet", "#/$defs/Missing"):
        with pytest.raises(_Invalid):
            _checked_schema({"type": "object", "properties": {"a": {"$ref": ref}}, "$defs": {}})
    local = {"type": "object", "$defs": {"q": {}}, "properties": {"a": {"$ref": "#/$defs/q"}}}
    assert _checked_schema(local) == local


@pytest.mark.parametrize(
    "ref",
    [
        "https://attacker.test/s.json",
        "s.json#/S",
        "#/paths/~1pets",
        "#/components/parameters/P",
        "#/components/schemas/a~1b",
    ],
)
def test_the_conversion_takes_only_a_component_schema_reference(ref: str) -> None:
    """The first wall: converting an operation's schema refuses any reference but one to a schema
    under ``#/components/schemas``, before the stored-schema wall ever sees it."""
    resolver = _Resolver({"components": {"schemas": {"S": {"type": "string"}}}}, "3.1.0")
    with pytest.raises(_Invalid):
        resolver.schema({"type": "object", "properties": {"a": {"$ref": ref}}}, {})
    defs: dict[str, Any] = {}
    converted = resolver.schema({"$ref": "#/components/schemas/S"}, defs)
    assert converted == {"$ref": "#/$defs/S"} and defs == {"S": {"type": "string"}}


def _bounded(doc: dict[str, Any], case: str, monkeypatch: pytest.MonkeyPatch) -> bytes | None:
    get = doc["paths"]["/pets/{pet_id}"]["get"]
    if case == "document_bytes":
        monkeypatch.setattr(module, "MAX_DOCUMENT_BYTES", 1_000)
    elif case == "document_depth":
        deep: Any = "x"
        for _ in range(module.MAX_DOCUMENT_DEPTH + 2):
            deep = [deep]
        doc["x-deep"] = deep
    elif case == "operations_in_document":
        monkeypatch.setattr(module, "MAX_DOCUMENT_OPERATIONS", 2)
    elif case == "parameters":
        get["parameters"] += [
            {"name": f"p{n}", "in": "query"} for n in range(module.MAX_PARAMETERS + 1)
        ]
    elif case == "schema_bytes":
        monkeypatch.setattr(module, "MAX_SCHEMA_BYTES", 100)
    elif case == "schema_depth":
        nested: dict[str, Any] = {"type": "string"}
        for _ in range(module.MAX_SCHEMA_DEPTH + 2):
            nested = {"type": "object", "properties": {"a": nested}}
        doc["components"]["schemas"]["Owner"] = nested
    elif case == "defs":
        monkeypatch.setattr(module, "MAX_DEFS", 1)
    elif case == "ref_hops":
        doc["components"]["parameters"] = {
            f"P{n}": {"$ref": f"#/components/parameters/P{n + 1}"}
            for n in range(module.MAX_REF_HOPS + 1)
        }
        get["parameters"].append({"$ref": "#/components/parameters/P0"})
    elif case == "nul":
        get["summary"] = "a\x00b"
    elif case == "not_json":
        return b"openapi: 3.1.0\ninfo: {}\n"
    elif case == "version":
        doc["openapi"] = "2.0"
    elif case == "no_server_for_a_file":
        del doc["servers"]
    elif case == "http_server":
        doc["servers"] = [{"url": "http://api.example.test"}]
    elif case == "operation_server_elsewhere":
        get["servers"] = [{"url": OTHER}]
    elif case == "cookie_parameter":
        get["parameters"].append({"name": "sid", "in": "cookie"})
    elif case == "undeclared_path_parameter":
        doc["paths"]["/pets/{pet_id}"]["parameters"] = []
    elif case == "duplicate_operation_id":
        doc["paths"]["/pets"]["head"]["operationId"] = "getPet"
    elif case == "form_body":
        doc["components"]["requestBodies"]["NewPet"]["content"] = {
            "application/x-www-form-urlencoded": {"schema": {"type": "object"}}
        }
    return None


BOUNDS = [
    "document_bytes",
    "document_depth",
    "operations_in_document",
    "parameters",
    "schema_bytes",
    "schema_depth",
    "defs",
    "ref_hops",
    "nul",
    "not_json",
    "version",
    "no_server_for_a_file",
    "http_server",
    "operation_server_elsewhere",
    "cookie_parameter",
    "undeclared_path_parameter",
    "duplicate_operation_id",
    "form_body",
]


@pytest.mark.parametrize("case", BOUNDS)
async def test_a_document_outside_a_bound_is_refused_whole(
    tools: RealToolsHarness, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    doc = document()
    body = _bounded(doc, case, monkeypatch) or raw(doc)
    refused = await _code(_create(tools, ctx, ["getPet", "createPet"], body=body))
    assert refused == "openapi_import.invalid_document", case
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


async def test_a_document_by_url_over_the_byte_bound_is_refused(
    tools: RealToolsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fetched document has no file size to read first: the parse's own bound refuses it."""
    ctx = await tools.context("t1", "session", "builder")
    body = raw(document())
    monkeypatch.setattr(module, "MAX_DOCUMENT_BYTES", len(body) - 1)
    tools.egress.documents[DOC_URL] = body
    refused = await _code(_create(tools, ctx, ["getPet"], url=DOC_URL))
    assert refused == "openapi_import.invalid_document"
    monkeypatch.setattr(module, "MAX_DOCUMENT_BYTES", len(body))
    assert (await _create(tools, ctx, ["getPet"], url=DOC_URL)).document_url == DOC_URL


async def test_an_operation_the_document_does_not_hold_is_unknown(
    tools: RealToolsHarness,
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    for operations in (["getPet", "deletePet"], ["GET /pets"], ["getpet"]):
        refused = await _code(_create(tools, ctx, operations))
        assert refused == "openapi_import.unknown_operation", operations
    made = await _create(tools, ctx, ["getPet"])
    request = SetOpenApiImportOperationsRequest(
        operations=["nope"], expected_digest=digest(raw(document()))
    )
    assert await _code(tools.openapi.set_operations(ctx, made.id, request)) == (
        "openapi_import.unknown_operation"
    )
    too_many = ["getPet"] * 2
    assert await _code(_create(tools, ctx, too_many)) == "request.validation"
    assert _stored(tools, ctx.tenant_id) == (1, 1, 1)


async def test_an_openapi_3_0_document_becomes_2020_12_schemas(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    doc = document()
    doc["openapi"] = "3.0.3"
    doc["components"]["schemas"]["Owner"] = {
        "type": "integer",
        "nullable": True,
        "minimum": 0,
        "exclusiveMinimum": True,
    }
    made = await _create(tools, ctx, ["getPet"], body=raw(doc))
    get = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=f"{made.id}.getpet", schema_version=1)
    )
    assert get.output_schema["$defs"]["Owner"] == {
        "type": ["integer", "null"],
        "exclusiveMinimum": 0,
    }


# ---------------------------------------------------------------- tenancy, access, lifecycle


async def test_another_tenants_imports_and_tools_are_not_found(tools: RealToolsHarness) -> None:
    t1 = await tools.context("t1", "session", "builder")
    t2 = await tools.context("t2", "session", "builder")
    made = await _create(tools, t1, ["getPet"])
    assert await _openapi_tools(tools, t2) == []
    ref = ToolRef(tool_id=f"{made.id}.getpet", schema_version=1)
    assert await _code(tools.tools.describe_tool(t2, ref)) == "tool.not_found"
    assert await _code(tools.tools.pin_tools(t2, [ref])) == "tool.not_found"
    request = SetOpenApiImportOperationsRequest(
        operations=["getPet"], expected_digest=digest(raw(document()))
    )
    for call in (
        tools.openapi.get_import(t2, made.id),
        tools.openapi.set_operations(t2, made.id, request),
        tools.openapi.delete(t2, made.id),
    ):
        assert await _code(call) == "openapi_import.not_found"
    assert (await tools.openapi.list_imports(t2, PageParams())).items == []


async def test_imports_are_a_builders_and_a_people_or_keys(tools: RealToolsHarness) -> None:
    viewer = await tools.context("t1", "session", "viewer")
    run = await tools.context("t1", "run")
    creator = await tools.context("t1", "session", "builder")
    builder = await tools.context("t1", "session", "builder")
    assert await _code(_create(tools, viewer, ["getPet"])) == "auth.forbidden"
    assert await _code(tools.openapi.list_imports(viewer, PageParams())) == "auth.forbidden"
    assert await _code(_create(tools, run, ["getPet"])) == "auth.credential_kind_not_accepted"
    connection = await _keyed(tools, creator)
    await tools.deny_use(connection, builder)
    refused = await _code(_create(tools, builder, ["getPet"], connection_id=connection))
    assert refused == "auth.forbidden"
    assert tools.documents.opened == [] and tools.egress.requests == []


async def test_a_deleted_import_withdraws_its_tools_but_pins_still_describe(
    tools: RealToolsHarness,
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    made = await _create(tools, ctx, ["getPet"])
    ref = ToolRef(tool_id=f"{made.id}.getpet", schema_version=1)
    await tools.tools.pin_tools(ctx, [ref])
    await tools.openapi.delete(ctx, made.id)
    assert await _openapi_tools(tools, ctx) == []
    assert (await tools.tools.describe_tool(ctx, ref)).tool_id == ref.tool_id
    assert await _code(tools.tools.pin_tools(ctx, [ref])) == "tool.not_found"
    assert await _code(tools.openapi.get_import(ctx, made.id)) == "openapi_import.not_found"
    actions = [a for a, _ in tools.all_audit_rows(ctx.tenant_id) if a.startswith("openapi_import.")]
    assert actions == ["openapi_import.create", "openapi_import.delete"]


async def test_list_pages_and_get_shows_the_current_tools(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    ids = [(await _create(tools, ctx, ["getPet"])).id for _ in range(3)]
    first = await tools.openapi.list_imports(ctx, PageParams(limit=2))
    second = await tools.openapi.list_imports(ctx, PageParams(limit=2, cursor=first.next_cursor))
    assert [i.id for i in first.items + second.items] == ids and second.next_cursor is None
    got = await tools.openapi.get_import(ctx, ids[0])
    assert got.name == "Pet store" and got.operations == ["getPet"]
    assert [(t.method, t.path) for t in got.tools] == [("GET", "/pets/{pet_id}")]


# ---------------------------------------------------------------- the HTTP app


class _Client:
    def __init__(self, tools: RealToolsHarness, ctx: TenantContext) -> None:
        self.app = FastAPI()
        install_error_handler(self.app)
        self.app.include_router(openapi_import_router(tools.openapi), prefix="/v1")
        self.app.dependency_overrides[current_context] = lambda: ctx

    async def __aenter__(self) -> httpx.AsyncClient:
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://api.test"
        )
        return self._client

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()


async def test_routes_answer_the_contract_shapes(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    file_id = tools.documents.put(ctx, raw(document()))
    sha = file_digest(tools, file_id)
    async with _Client(tools, ctx) as client:
        previewed = await client.post(
            "/v1/openapi-imports/preview", json={"document_file_id": file_id}
        )
        assert previewed.status_code == 200, previewed.text
        assert previewed.json()["document_digest"] == sha
        created = await client.post(
            "/v1/openapi-imports",
            json={"document_file_id": file_id, "operations": ["getPet"], "expected_digest": sha},
        )
        assert created.status_code == 201, created.text
        made = created.json()
        assert made["id"].startswith("opi_") and made["tools"][0]["effect"] == "read"
        listed = await client.get("/v1/openapi-imports")
        assert [i["id"] for i in listed.json()["items"]] == [made["id"]]
        got = await client.get(f"/v1/openapi-imports/{made['id']}")
        assert got.status_code == 200 and got.json()["operations"] == ["getPet"]
        put = await client.put(
            f"/v1/openapi-imports/{made['id']}/operations",
            json={"operations": ["getPet", "createPet"], "expected_digest": sha},
        )
        assert put.status_code == 200, put.text
        assert [r["tool_id"] for r in put.json()["new_versions"]] == [f"{made['id']}.createpet"]
        unknown = await client.put(
            f"/v1/openapi-imports/{made['id']}/operations",
            json={"operations": ["nope"], "expected_digest": sha},
        )
        assert (unknown.status_code, unknown.json()["error"]["code"]) == (
            400,
            "openapi_import.unknown_operation",
        )
        for missing in ("opi_00000000000000000000000000000000", "not-an-id"):
            reply = await client.get(f"/v1/openapi-imports/{missing}")
            assert (reply.status_code, reply.json()["error"]["code"]) == (
                404,
                "openapi_import.not_found",
            )
        extra = await client.post(
            "/v1/openapi-imports",
            json={
                "document_file_id": file_id,
                "operations": ["getPet"],
                "expected_digest": sha,
                "x": 1,
            },
        )
        assert extra.status_code in (400, 422)
        gone = await client.delete(f"/v1/openapi-imports/{made['id']}")
        assert gone.status_code == 204


# ---------------------------------------------------------------- preview and expected_digest


async def test_a_preview_lists_every_operation_and_stores_nothing(tools: RealToolsHarness) -> None:
    """``previewOpenApiDocument`` (M05 B4) answers the server host, the digest of the bytes it
    read and every operation with its effect, and writes no row, audit entry or event."""
    ctx = await tools.context("t1", "session", "builder")
    doc = document()
    doc["paths"]["/cookies"] = {
        "get": {
            "operationId": "withCookie",
            "parameters": [{"name": "s", "in": "cookie", "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok"}},
        }
    }
    body = raw(doc)
    file_id = tools.documents.put(ctx, body)
    audit_before = len(tools.all_audit_rows(ctx.tenant_id))
    preview = await tools.openapi.preview(
        ctx, PreviewOpenApiDocumentRequest(document_file_id=file_id)
    )
    assert preview.server_host == API_HOST and preview.title == "Pet store"
    assert preview.document_digest == digest(body)
    listed = [(o.key, o.method, o.path, o.effect, o.summary) for o in preview.operations]
    assert listed == [
        ("getPet", "GET", "/pets/{pet_id}", "read", "Read one pet."),
        ("createPet", "POST", "/pets", "write_act", None),
        ("HEAD /pets", "HEAD", "/pets", "read", None),
        ("withCookie", "GET", "/cookies", "read", None),
    ]
    # Listed as the import would take it: an operation it cannot convert is not importable,
    # and choosing it is refused exactly so.
    assert [o.importable for o in preview.operations] == [True, True, True, False]
    request = CreateOpenApiImportRequest(
        document_file_id=file_id, operations=["withCookie"], expected_digest=digest(body)
    )
    assert await _code(tools.openapi.create(ctx, request)) == "openapi_import.invalid_document"
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)
    assert _count(tools, "outbox", ctx.tenant_id) == 0
    assert len(tools.all_audit_rows(ctx.tenant_id)) == audit_before
    # The same refusals as an import: a document that is not one, and a viewer.
    bad = tools.documents.put(ctx, b"[]")
    refused = tools.openapi.preview(ctx, PreviewOpenApiDocumentRequest(document_file_id=bad))
    assert await _code(refused) == "openapi_import.invalid_document"
    viewer = await tools.context("t1", "session", "viewer")
    as_viewer = tools.openapi.preview(
        viewer, PreviewOpenApiDocumentRequest(document_file_id=file_id)
    )
    assert await _code(as_viewer) == "auth.forbidden"


async def test_an_import_is_of_the_bytes_that_were_previewed(tools: RealToolsHarness) -> None:
    """A description that changes between the preview and the import (a URL that serves other
    content the second time) is ``openapi_import.document_changed`` before anything is stored, on
    create and on set; the previewed digest imports."""
    ctx = await tools.context("t1", "session", "builder")
    tools.egress.documents[DOC_URL] = raw(document())
    preview = await tools.openapi.preview(ctx, PreviewOpenApiDocumentRequest(document_url=DOC_URL))
    swapped = document()
    swapped["paths"]["/pets"]["delete"] = {
        "operationId": "getPet2",
        "responses": {"204": {"description": "gone"}},
    }
    tools.egress.documents[DOC_URL] = raw(swapped)
    request = CreateOpenApiImportRequest(
        document_url=DOC_URL, operations=["getPet"], expected_digest=preview.document_digest
    )
    with pytest.raises(ApiError) as changed:
        await tools.openapi.create(ctx, request)
    assert (changed.value.code, changed.value.status) == ("openapi_import.document_changed", 409)
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)
    tools.egress.documents[DOC_URL] = raw(document())
    made = await tools.openapi.create(ctx, request)
    tools.egress.documents[DOC_URL] = raw(swapped)
    stale = SetOpenApiImportOperationsRequest(
        operations=["getPet", "createPet"], expected_digest=preview.document_digest
    )
    assert await _code(tools.openapi.set_operations(ctx, made.id, stale)) == (
        "openapi_import.document_changed"
    )
    assert _stored(tools, ctx.tenant_id) == (1, 1, 1)
    # A digest is required and spelled as the preview answers it.
    for bad in (None, "", "sha256:abc", digest(b"x").upper()):
        fields: dict[str, Any] = {"document_url": DOC_URL, "operations": ["getPet"]}
        if bad is not None:
            fields["expected_digest"] = bad
        with pytest.raises(ValueError):
            CreateOpenApiImportRequest(**fields)


def _scheme_document(schemes: dict[str, Any], *parameters: dict[str, Any]) -> dict[str, Any]:
    doc = document()
    doc["paths"]["/pets/{pet_id}"]["get"]["parameters"] = [
        {"name": "verbose", "in": "query", "schema": {"type": "boolean"}},
        *parameters,
    ]
    doc["components"]["securitySchemes"] = schemes
    return doc


def _declared(doc: dict[str, Any]) -> set[tuple[str, str]]:
    parsed = parse_document(
        doc, ["getPet"], import_id="opi_" + "e" * 32, document_url=None, connection_kind=None
    )
    (tool,) = parsed.tools
    (call,) = parsed.calls
    inputs = tool.input_schema["properties"]
    named = {(where, name) for name, where, _ in call.parameters}
    for where, name in named:
        assert name in inputs[where]["properties"]
    for where in ("header", "query"):
        assert set(inputs.get(where, {}).get("properties", {})) == {
            n for w, n in named if w == where
        }
    return named


def test_an_api_key_scheme_header_of_any_name_is_never_a_tool_input() -> None:
    """An apiKey-in-header scheme may use any header name. The operation's parameter of that name
    is the credential, which only the broker writes: it is dropped at import, so the box's
    declared-only rule refuses it from a caller. The name is one no denylist would catch."""
    doc = _scheme_document(
        {"key": {"type": "apiKey", "in": "header", "name": "X-Subscription-Key"}},
        {"name": "x-subscription-key", "in": "header", "required": True},
        {"name": "X-Trace", "in": "header"},
    )
    assert _declared(doc) == {("path", "pet_id"), ("query", "verbose"), ("header", "x-trace")}


def test_an_api_key_scheme_in_the_query_is_never_a_tool_input() -> None:
    doc = _scheme_document(
        {"key": {"type": "apiKey", "in": "query", "name": "api_token"}},
        {"name": "api_token", "in": "query", "required": True},
    )
    assert ("query", "api_token") not in _declared(doc)


def test_a_scheme_drops_its_place_only_and_other_schemes_drop_nothing() -> None:
    """A header scheme leaves a query parameter of the same name alone; bearer and oauth2 schemes
    name no parameter (Authorization is reserved anyway)."""
    doc = _scheme_document(
        {
            "key": {"type": "apiKey", "in": "header", "name": "X-Sub"},
            "bearer": {"type": "http", "scheme": "bearer"},
        },
        {"name": "x-sub", "in": "query"},
    )
    assert ("query", "x-sub") in _declared(doc)


@pytest.mark.parametrize(
    "schemes",
    [
        {"key": {"$ref": "#/components/securitySchemes/other"}},
        {"key": "apiKey"},
        {"key": {"type": "apiKey", "in": "header"}},
        {"key": {"type": "apiKey", "in": "body", "name": "k"}},
        ["not", "a", "map"],
        [],
        "",
    ],
)
def test_a_scheme_the_import_cannot_read_refuses_it(schemes: Any) -> None:
    with pytest.raises(_Invalid):
        _declared(_scheme_document(schemes))


async def test_a_key_that_goes_in_the_query_is_never_sent_as_a_header(
    tools: RealToolsHarness,
) -> None:
    """oaf-api#116: a document that wants a credential does not get one from such a connection."""
    ctx = await tools.context("t1", "session", "builder")
    body = CreateConnectionRequest(
        name="Search", kind="serpapi", secret=ConnectionSecret(api_key=SecretStr(KEY))
    )
    created = await tools.connections.create(ctx, body)
    url = "https://serpapi.com/openapi.json"
    tools.egress.documents[url] = raw(document(server="https://serpapi.com"))
    tools.egress.documents_require[url] = KEY
    refused = await _code(_create(tools, ctx, ["getPet"], url=url, connection_id=created.id))
    assert refused == "openapi_import.invalid_document"
    assert tools.egress.carried(KEY) == []
