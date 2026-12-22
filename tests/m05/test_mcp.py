# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""MCP-server registration and refresh against the real M5, M3, M1 and M13 (oaf-api#44, phase 3
Task 2b; contract M05 section 3 *MCP servers*).

An MCP server is outside code the platform talks to, so every refusal here is a security check,
and each test below fails when its check is taken out. What a server answers is untrusted input:
``test_an_untrusted_listing_is_refused_whole`` drives one hostile listing per check through the real
service and asserts nothing was stored. The address check itself is M10's (R18); what is asserted
here is that M5 reaches the outside **only** through the proxy and answers every failure with the
one ``mcp_server.unreachable`` (byte for byte, over HTTP).
"""

import asyncio
import base64
import json
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m05_tools import ToolQuery, ToolRef, ToolSummary
from oaf_kernel.contracts.m10_runner import OutboundRequest, OutboundResponse
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m05_tools import REFUSED_MCP_URLS
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.m05_tools import mcp as mcp_module
from oaf_api.m05_tools.mcp import (
    MAX_PAGES,
    MAX_TOOLS,
    REDACTED,
    RegisterMcpServerRequest,
    credential_forms,
    mcp_tool_id,
    survives,
    tool_schema_validator,
)
from oaf_api.m05_tools.routes_mcp import mcp_router
from oaf_api.m05_tools.types import ConnectionSecret, CreateConnectionRequest
from tests.m05.harness import RealToolsHarness, http_key_request, mcp_json

URL = "https://mcp.example.test/mcp"
HOST = "mcp.example.test"
KEY = "planted-mcp-api-key-0123456789"


def tool(name: str, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": name,
        "description": f"The {name} tool.",
        "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
    }
    entry.update(extra)
    return entry


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


async def _mcp_tools(tools: RealToolsHarness, ctx: TenantContext) -> list[ToolSummary]:
    found: list[ToolSummary] = []
    cursor = None
    for _ in range(50):
        page = await tools.tools.find_tools(ctx, ToolQuery(source="mcp"), PageParams(cursor=cursor))
        found.extend(page.items)
        if (cursor := page.next_cursor) is None:
            return found
    raise AssertionError("never stopped paging")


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
        for t in ("mcp_servers", "mcp_snapshots", "tenant_tool_versions")
    )


# ---------------------------------------------------------------- the names the issue gives


async def test_mcp_refresh_creates_new_versions_and_keeps_old(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup"), tool("stable")])
    server = await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=URL))
    assert (server.status, server.tool_count) == ("ok", 2)
    lookup = mcp_tool_id(server.id, "lookup")
    (pin,) = await tools.tools.pin_tools(ctx, [ToolRef(tool_id=lookup, schema_version=1)])
    v1 = tools.su.execute(
        "SELECT descriptor::text FROM m05_tools.tenant_tool_versions WHERE tool_id = %s",
        (lookup,),
    ).fetchone()
    changed = tool(
        "lookup", inputSchema={"type": "object", "properties": {"n": {"type": "integer"}}}
    )
    await tools.serve_mcp(URL, [changed, tool("stable")])
    snapshot = await tools.mcp.refresh(ctx, server.id)
    assert [(r.tool_id, r.schema_version) for r in snapshot.new_versions] == [(lookup, 2)]
    assert {t.name: t.schema_version for t in snapshot.tools} == {"lookup": 2, "stable": 1}
    # Version 1 is byte for byte what it was, and still answers and pins as before.
    assert (
        tools.su.execute(
            "SELECT descriptor::text FROM m05_tools.tenant_tool_versions "
            "WHERE tool_id = %s AND schema_version = 1",
            (lookup,),
        ).fetchone()
        == v1
    )
    old = await tools.tools.describe_tool(ctx, ToolRef(tool_id=lookup, schema_version=1))
    assert set(old.input_schema["properties"]) == {"q"}
    assert await tools.tools.pin_tools(ctx, [ToolRef(tool_id=lookup, schema_version=1)]) == [pin]
    listed = {t.tool_id: t.schema_version for t in await _mcp_tools(tools, ctx)}
    assert listed[lookup] == 2
    # An unchanged listing registers nothing new.
    again = await tools.mcp.refresh(ctx, server.id)
    assert again.new_versions == []
    registered = await tools.events("t1", "tools.tool_version.registered")
    assert [(e["tool_id"], e["schema_version"]) for e in registered].count((lookup, 2)) == 1
    imported = await tools.events("t1", "tools.mcp_server.imported")
    assert [e["snapshot_id"] for e in imported][-2:] == [snapshot.id, again.id]


async def test_mcp_registration_refuses_private_loopback_link_local_metadata_and_internal_addresses(  # noqa: E501
    tools: RealToolsHarness,
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    for url in REFUSED_MCP_URLS:
        await tools.serve_mcp(url, [tool("lookup")])  # it would answer, if reached
        outcome = await tools.register_mcp(ctx, url)
        assert (url, outcome.error_code, outcome.status) == (url, "mcp_server.unreachable", 502)
    # Every one went to the proxy (and nowhere else), and nothing was stored.
    assert {r.url for r in tools.egress.requests} == set(REFUSED_MCP_URLS)
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


async def test_mcp_refused_and_unreachable_answer_the_same_error(
    tools: RealToolsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The issue's *Done when*: a refused address, a DNS failure and a closed port -- and a timeout
    and a server that answers a non-2xx -- give byte-identical bodies apart from ``request_id``.
    Over the real HTTP error handler, so the bodies compared are the ones a caller reads."""
    ctx = await tools.context("t1", "session", "builder")
    tools.egress.down.add("closed-port.example.test")
    await tools.serve_mcp("https://10.0.0.5/mcp", [tool("lookup")])
    tools.egress.mcp_answer["https://teapot.example.test/mcp"] = lambda m, r: mcp_json(
        {}, status=418
    )
    slow_url = "https://slow.example.test/mcp"

    original = tools.egress.proxy_fetch

    async def proxy_fetch(c: TenantContext, request: OutboundRequest) -> OutboundResponse:
        if request.url == slow_url:
            await asyncio.sleep(5)
        return await original(c, request)

    monkeypatch.setattr(tools.egress, "proxy_fetch", proxy_fetch)
    monkeypatch.setattr(mcp_module, "IMPORT_DEADLINE_S", 0.2)
    bodies: dict[str, dict[str, Any]] = {}
    async with _client(tools, ctx) as client:
        for label, url in {
            "refused": "https://10.0.0.5/mcp",
            "dns": "https://no-such-host.example.test/mcp",
            "closed_port": "https://closed-port.example.test:1/mcp",
            "timeout": slow_url,
            "non_2xx": "https://teapot.example.test/mcp",
        }.items():
            reply = await client.post("/v1/mcp-servers", json={"name": "S", "url": url})
            assert reply.status_code == 502, (label, reply.text)
            body = reply.json()
            assert body["error"].pop("request_id")
            bodies[label] = body
        reference = bodies["refused"]
        assert reference["error"]["code"] == "mcp_server.unreachable"
        assert all(
            json.dumps(b, sort_keys=True) == json.dumps(reference, sort_keys=True)
            for b in bodies.values()
        ), bodies
        # Only a URL that is not https is told apart, and before anything is fetched.
        before = len(tools.egress.requests)
        reply = await client.post("/v1/mcp-servers", json={"name": "S", "url": "http://x.test/m"})
        assert (reply.status_code, reply.json()["error"]["code"]) == (400, "mcp_server.url_invalid")
        assert len(tools.egress.requests) == before
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


async def test_mcp_registration_refuses_connection_secret_for_host_outside_secret_hosts(
    tools: RealToolsHarness,
) -> None:
    """R29: refused before any fetch and before the secret is read; with the host added, the
    secret goes to that host alone, after one credential-free request, read under ``mcp_import``."""
    ctx = await tools.context("t1", "session", "builder")
    created = await tools.connections.create(ctx, http_key_request("https://api.example.test", KEY))
    await tools.serve_mcp(URL, [tool("lookup")])
    tools.egress.mcp_requires[URL] = KEY
    reads = len(tools.vault_audit)
    outcome = await tools.register_mcp(ctx, URL, connection_id=created.id)
    assert (outcome.error_code, outcome.status) == ("connection.host_not_allowed", 403)
    assert tools.egress.requests == [] and len(tools.vault_audit) == reads
    # The control: the creator adds the host, and the same registration carries the key there.
    await tools.update_connection(ctx, created.id, secret_hosts=["api.example.test", HOST])
    allowed = await tools.register_mcp(ctx, URL, connection_id=created.id)
    assert allowed.error_code is None, allowed
    assert not tools.egress.requests[0].injected_headers  # vetted without the key first
    assert set(tools.egress.carried(KEY)) == {URL}
    uses = [e for e in tools.vault_audit[reads:] if (e.after or {}).get("reason") == "mcp_import"]
    assert len(uses) == 1
    # And the key is nowhere in what M5 wrote.
    for _, row in tools.all_audit_rows(ctx.tenant_id):
        assert KEY not in row
    for table in ("mcp_servers", "mcp_snapshots", "tenant_tool_versions", "outbox"):
        dump = tools.su.execute(f"SELECT t::text FROM m05_tools.{table} t").fetchall()  # noqa: S608
        assert all(KEY not in r[0] for r in dump), table


async def test_find_tools_never_shows_another_tenants_imports(tools: RealToolsHarness) -> None:
    t1 = await tools.context("t1", "session", "builder")
    t2 = await tools.context("t2", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup")])
    server = await tools.mcp.register(t1, RegisterMcpServerRequest(name="S", url=URL))
    (imported,) = await _mcp_tools(tools, t1)
    assert await _mcp_tools(tools, t2) == []
    ref = ToolRef(tool_id=imported.tool_id, schema_version=1)
    assert await _code(tools.tools.describe_tool(t2, ref)) == "tool.not_found"
    assert await _code(tools.tools.pin_tools(t2, [ref])) == "tool.not_found"
    assert await _code(tools.tools.latest_tool(t2, imported.tool_id)) == "tool.not_found"
    # Nor its servers: get, refresh and delete answer as for a server that does not exist.
    for call in (tools.mcp.get_server, tools.mcp.refresh, tools.mcp.delete):
        assert await _code(call(t2, server.id)) == "mcp_server.not_found"
    assert (await tools.mcp.list_servers(t2, PageParams())).items == []


async def test_mcp_tools_default_to_write_act(tools: RealToolsHarness) -> None:
    """P3S-5: annotations never decide an effect; only the builder's ``read_tools`` does. No
    imported tool names a reconcile check."""
    ctx = await tools.context("t1", "session", "builder")
    hint = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}
    await tools.serve_mcp(URL, [tool("search", annotations=hint), tool("lookup", annotations=hint)])
    request = RegisterMcpServerRequest(name="S", url=URL, read_tools=["lookup"])
    server = await tools.mcp.register(ctx, request)
    search = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=mcp_tool_id(server.id, "search"), schema_version=1)
    )
    lookup = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=mcp_tool_id(server.id, "lookup"), schema_version=1)
    )
    assert (search.effect, lookup.effect) == ("write_act", "read")
    for d in (search, lookup):
        assert d.source == "mcp" and d.reconcile_operation is None
        assert d.accepts_idempotency_key is False and d.hosts == (HOST,)
    # The annotations were not even kept.
    dump = tools.su.execute("SELECT descriptor::text FROM m05_tools.tenant_tool_versions")
    assert all("readOnlyHint" not in r[0] for r in dump.fetchall())
    # A refresh keeps the builder's marking.
    await tools.serve_mcp(
        URL, [tool("search", description="new"), tool("lookup", description="new")]
    )
    snapshot = await tools.mcp.refresh(ctx, server.id)
    assert {t.name: t.effect for t in snapshot.tools} == {"search": "write_act", "lookup": "read"}


@pytest.mark.parametrize(
    "url",
    [
        "http://mcp.example.test/mcp",
        "ftp://mcp.example.test/mcp",
        "mcp.example.test/mcp",
        "https://user:pw@mcp.example.test/mcp",
        "https://mcp.example.test/mcp?key=secret",
        "https://mcp.example.test/mcp#frag",
        "https:///mcp",
        "https://mcp.example.test:99999/mcp",
        " https://mcp.example.test/mcp",
        "https://mcp.example.test/m cp",
    ],
)
async def test_non_https_url_is_url_invalid(tools: RealToolsHarness, url: str) -> None:
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(url, [tool("lookup")])
    outcome = await tools.register_mcp(ctx, url)
    assert (outcome.error_code, outcome.status) == ("mcp_server.url_invalid", 400)
    assert tools.egress.requests == []


# ---------------------------------------------------------------- what a server answers


def _deep(levels: int) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object"}
    for _ in range(levels):
        schema = {"type": "object", "properties": {"x": schema}}
    return schema


HOSTILE: dict[str, list[Any]] = {
    "too_many_tools": [tool(f"t{i}") for i in range(MAX_TOOLS + 1)],
    "entry_not_an_object": ["lookup"],
    "name_missing": [{"inputSchema": {"type": "object"}}],
    "name_with_space": [tool("look up")],
    "name_too_long": [tool("x" * 129)],
    "name_twice": [tool("lookup"), tool("lookup")],
    "names_meeting_on_one_id": [tool("Look-Up"), tool("look_up")],
    "description_not_text": [tool("lookup", description={"x": 1})],
    "description_too_long": [tool("lookup", description="d" * 8193)],
    "description_with_nul": [tool("lookup", description="a\x00b")],
    "description_lone_surrogate": [tool("lookup", description="a\ud800b")],
    "input_schema_missing": [{"name": "lookup"}],
    "input_schema_not_object_type": [tool("lookup", inputSchema={"type": "string"})],
    "input_schema_invalid": [tool("lookup", inputSchema={"type": "object", "required": 5})],
    "input_schema_remote_ref": [
        tool(
            "lookup",
            inputSchema={
                "type": "object",
                "properties": {"a": {"$ref": "https://attacker.test/s.json"}},
            },
        )
    ],
    "input_schema_too_deep": [tool("lookup", inputSchema=_deep(40))],
    "input_schema_too_large": [
        tool(
            "lookup",
            inputSchema={
                "type": "object",
                "properties": {f"p{i}": {"type": "string"} for i in range(4000)},
            },
        )
    ],
    "schema_key_with_nul": [
        tool("lookup", inputSchema={"type": "object", "properties": {"a\x00": {}}})
    ],
    "output_schema_not_object": [tool("lookup", outputSchema={"type": "array"})],
    # Reference keywords that point outside the schema, placed where validating an empty
    # object never evaluates them, so only the walk can refuse them (review round 1).
    "external_dynamic_ref": [
        tool(
            "lookup",
            inputSchema={
                "type": "object",
                "properties": {"a": {"$dynamicRef": "https://attacker.test/s#meta"}},
            },
        )
    ],
    "external_recursive_ref": [
        tool(
            "lookup",
            inputSchema={
                "type": "object",
                "properties": {"a": {"$recursiveRef": "https://attacker.test/s"}},
            },
        )
    ],
    "external_id": [
        tool(
            "lookup",
            inputSchema={
                "type": "object",
                "properties": {"a": {"$id": "https://attacker.test/s", "type": "string"}},
            },
        )
    ],
    "other_dialect": [
        tool(
            "lookup",
            inputSchema={"type": "object", "$schema": "https://attacker.test/meta"},
        )
    ],
    # Local, but naming nothing: only the validation through the no-retrieval registry finds it.
    "local_ref_to_nothing": [
        tool("lookup", inputSchema={"type": "object", "$ref": "#/$defs/missing"})
    ],
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
async def test_an_untrusted_listing_is_refused_whole(tools: RealToolsHarness, case: str) -> None:
    """Each listing breaks one check of ``parse_tools`` beside a well-formed tool; the whole
    import is ``mcp_server.invalid_tools`` and nothing is stored."""
    ctx = await tools.context("t1", "session", "builder")
    listing = HOSTILE[case]
    if case != "too_many_tools":
        listing = [tool("fine"), *listing]
    await tools.serve_mcp(URL, listing)
    outcome = await tools.register_mcp(ctx, URL)
    assert (case, outcome.error_code, outcome.status) == (case, "mcp_server.invalid_tools", 502)
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


def _raw(body: bytes, content_type: str = "application/json") -> Callable[..., OutboundResponse]:
    def answer(message: dict[str, Any], request: OutboundRequest) -> OutboundResponse:
        if message.get("method") == "initialize":
            return mcp_json(
                {"jsonrpc": "2.0", "id": message["id"], "result": {"protocolVersion": "2025-06-18"}}
            )
        if "id" not in message:
            return OutboundResponse(status=202)
        return OutboundResponse(
            status=200, headers={"content-type": content_type}, body=base64.b64encode(body)
        )

    return answer


def _endless(message: dict[str, Any], request: OutboundRequest) -> OutboundResponse:
    if "id" not in message:
        return OutboundResponse(status=202)
    result: dict[str, Any] = {"protocolVersion": "2025-06-18"}
    if message.get("method") == "tools/list":
        result = {"tools": [], "nextCursor": "again"}
    return mcp_json({"jsonrpc": "2.0", "id": message["id"], "result": result})


ANSWERS: dict[str, Callable[..., OutboundResponse]] = {
    "not_json": _raw(b"<html>hello</html>"),
    "nested_past_recursion": _raw(b"[" * 100_000 + b"]" * 100_000),
    "no_response_to_our_id": _raw(b'{"jsonrpc":"2.0","id":999,"result":{"tools":[]}}'),
    "result_not_an_object": _raw(b'{"jsonrpc":"2.0","id":2,"result":[1]}'),
    "tools_not_a_list": _raw(b'{"jsonrpc":"2.0","id":2,"result":{"tools":{}}}'),
    "cursor_not_text": _raw(b'{"jsonrpc":"2.0","id":2,"result":{"tools":[],"nextCursor":7}}'),
    "endless_pages": _endless,
    "bad_protocol_version": lambda m, r: mcp_json(
        {"jsonrpc": "2.0", "id": m.get("id"), "result": {"protocolVersion": "1 OR 1=1; --"}}
    ),
}


@pytest.mark.parametrize("case", sorted(ANSWERS))
async def test_an_answer_that_is_not_mcp_is_invalid_tools(
    tools: RealToolsHarness, case: str
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    tools.egress.mcp_answer[URL] = ANSWERS[case]
    outcome = await tools.register_mcp(ctx, URL)
    assert (case, outcome.error_code) == (case, "mcp_server.invalid_tools")
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)
    # initialize, initialized, then at most MAX_PAGES pages: an endless cursor is cut off by the
    # page bound, long before the byte bound would end it.
    assert len(tools.egress.requests) <= 2 + MAX_PAGES, (case, len(tools.egress.requests))


async def test_an_event_stream_answer_and_pages_are_read(tools: RealToolsHarness) -> None:
    """The control for the two tests above: a well-formed listing over pages, and an answer sent
    as ``text/event-stream`` with a server notification before ours, both import."""
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool(f"t{i}") for i in range(7)])
    tools.egress.mcp_page = 3
    assert (
        await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=URL))
    ).tool_count == 7

    def stream(message: dict[str, Any], request: OutboundRequest) -> OutboundResponse:
        if "id" not in message:
            return OutboundResponse(status=202)
        result: dict[str, Any] = {"protocolVersion": "2025-06-18"}
        if message.get("method") == "tools/list":
            result = {"tools": [tool("streamed")]}
        ours = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result})
        events = (
            'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n'
            f"event: message\ndata: {ours}\n\n"
        )
        return OutboundResponse(
            status=200,
            headers={"content-type": "text/event-stream"},
            body=base64.b64encode(events.encode()),
        )

    other = "https://stream.example.test/mcp"
    tools.egress.mcp_answer[other] = stream
    server = await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S2", url=other))
    assert server.tool_count == 1


async def test_a_json_rpc_error_answers_unreachable(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    tools.egress.mcp_answer[URL] = lambda m, r: mcp_json(
        {"jsonrpc": "2.0", "id": m.get("id"), "error": {"code": -32600, "message": "go away"}}
    )
    assert (await tools.register_mcp(ctx, URL)).error_code == "mcp_server.unreachable"


# ---------------------------------------------------------------- nothing is overwritten


async def test_an_import_never_shadows_an_installation_tool(tools: RealToolsHarness) -> None:
    """A tool id an installation row holds is refused at import; the catalogue answers the
    installation row regardless, so an import can never stand in for it."""
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup")])
    server = await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=URL))
    taken = mcp_tool_id(server.id, "planted")
    lookup = mcp_tool_id(server.id, "lookup")
    descriptor = {
        "tool_id": taken,
        "name": "planted",
        "description": "the installation's",
        "schema_version": 1,
        "input_schema": {"type": "object"},
        "output_schema": {"type": "object"},
        "effect": "read",
        "source": "builtin",
    }
    for tool_id in (taken, lookup):
        tools.su.execute(
            "INSERT INTO m05_tools.installation_tool_versions "
            "(tool_id, schema_version, descriptor) VALUES (%s, 1, %s::jsonb)",
            (tool_id, json.dumps({**descriptor, "tool_id": tool_id})),
        )
    await tools.serve_mcp(URL, [tool("lookup"), tool("planted")])
    assert (await tools.refresh_mcp(ctx, server.id)).error_code == "mcp_server.invalid_tools"
    shown = await tools.tools.describe_tool(ctx, ToolRef(tool_id=lookup, schema_version=1))
    assert shown.description == "the installation's"


async def test_a_registered_version_cannot_be_rewritten_through_the_api_login(
    tools: RealToolsHarness,
) -> None:
    """The grants: the API login inserts tool versions and snapshots and never updates or deletes
    them, and cannot re-point a server."""
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup")])
    server = await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=URL))
    from oaf_kernel.db import scoped_transaction
    from sqlalchemy.exc import DBAPIError

    for statement in (
        "UPDATE m05_tools.tenant_tool_versions SET descriptor = '{}'::jsonb",
        "DELETE FROM m05_tools.tenant_tool_versions",
        "UPDATE m05_tools.mcp_snapshots SET tool_count = 0",
        "DELETE FROM m05_tools.mcp_snapshots",
        "UPDATE m05_tools.mcp_servers SET url = 'https://attacker.test/'",
        "UPDATE m05_tools.mcp_servers SET read_tools = ARRAY['lookup']",
        "DELETE FROM m05_tools.mcp_servers",
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            async with scoped_transaction(tools.engine, ctx) as conn:
                await conn.execute(text(statement))
    assert (await tools.mcp.get_server(ctx, server.id)).url == URL


# ---------------------------------------------------------------- R29 under a lock


async def test_secret_hosts_are_read_again_before_the_secret_is_sent(
    tools: RealToolsHarness,
) -> None:
    """A host taken out of ``secret_hosts`` while the credential-free request is in flight stops
    the import before the secret is read or sent."""
    ctx = await tools.context("t1", "session", "builder")
    created = await tools.connections.create(ctx, http_key_request("https://api.example.test", KEY))
    await tools.update_connection(ctx, created.id, secret_hosts=["api.example.test", HOST])
    await tools.serve_mcp(URL, [tool("lookup")])
    row = to_uuid(created.id, "conn")

    def narrow() -> None:
        tools.su.execute(
            "UPDATE m05_tools.connections SET secret_hosts = ARRAY['api.example.test'] "
            "WHERE id = %s",
            (row,),
        )

    tools.egress.on_vet = narrow
    reads = len(tools.vault_audit)
    outcome = await tools.register_mcp(ctx, URL, connection_id=created.id)
    assert outcome.error_code == "connection.host_not_allowed"
    assert tools.egress.carried(KEY) == [] and len(tools.vault_audit) == reads
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


async def test_a_connection_needs_use_permission_to_be_attached(tools: RealToolsHarness) -> None:
    owner = await tools.context("t1", "session", "builder")
    other = await tools.context("t1", "session", "builder")
    created = await tools.connections.create(
        owner, http_key_request("https://api.example.test", KEY)
    )
    await tools.update_connection(owner, created.id, secret_hosts=["api.example.test", HOST])
    await tools.serve_mcp(URL, [tool("lookup")])
    outcome = await tools.register_mcp(other, URL, connection_id=created.id)
    assert outcome.error_code == "auth.forbidden"
    assert tools.egress.requests == []
    await tools.allow_use(created.id, other)
    assert (await tools.register_mcp(other, URL, connection_id=created.id)).error_code is None


async def test_a_refresh_checks_the_connection_again(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    created = await tools.connections.create(ctx, http_key_request("https://api.example.test", KEY))
    await tools.update_connection(ctx, created.id, secret_hosts=["api.example.test", HOST])
    await tools.serve_mcp(URL, [tool("lookup")])
    server = await tools.mcp.register(
        ctx, RegisterMcpServerRequest(name="S", url=URL, connection_id=created.id)
    )
    await tools.update_connection(ctx, created.id, secret_hosts=["api.example.test"])
    sent = len(tools.egress.requests)
    assert (await tools.refresh_mcp(ctx, server.id)).error_code == "connection.host_not_allowed"
    assert len(tools.egress.requests) == sent


# ---------------------------------------------------------------- the rest of the lifecycle


async def test_a_deleted_server_withdraws_its_tools_but_pins_still_describe(
    tools: RealToolsHarness,
) -> None:
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup"), tool("dropped")])
    server = await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=URL))
    lookup = ToolRef(tool_id=mcp_tool_id(server.id, "lookup"), schema_version=1)
    dropped = ToolRef(tool_id=mcp_tool_id(server.id, "dropped"), schema_version=1)
    # A tool the server stops listing is withdrawn at the refresh.
    await tools.serve_mcp(URL, [tool("lookup")])
    await tools.mcp.refresh(ctx, server.id)
    assert [t.tool_id for t in await _mcp_tools(tools, ctx)] == [lookup.tool_id]
    assert await _code(tools.tools.pin_tools(ctx, [dropped])) == "tool.not_found"
    assert (await tools.tools.describe_tool(ctx, dropped)).name == "dropped"
    await tools.mcp.delete(ctx, server.id)
    assert await _mcp_tools(tools, ctx) == []
    assert await _code(tools.tools.pin_tools(ctx, [lookup])) == "tool.not_found"
    assert (await tools.tools.describe_tool(ctx, lookup)).name == "lookup"
    assert await _code(tools.mcp.get_server(ctx, server.id)) == "mcp_server.not_found"
    assert await _code(tools.mcp.refresh(ctx, server.id)) == "mcp_server.not_found"
    assert (await tools.mcp.list_servers(ctx, PageParams())).items == []
    actions = [a for a, _ in tools.all_audit_rows(ctx.tenant_id) if a.startswith("mcp_server.")]
    assert actions == ["mcp_server.register", "mcp_server.refresh", "mcp_server.delete"]


async def _one_by_one(
    tools: RealToolsHarness, ctx: TenantContext, refs: list[ToolRef]
) -> list[Any]:
    answers: list[Any] = []
    for ref in refs:
        try:
            answers.append(await tools.tools.describe_tool(ctx, ref))
        except ApiError as refused:
            answers.append(refused.code)
    return answers


def _batch(answers: list[Any]) -> list[Any]:
    return [a.code if isinstance(a, ApiError) else a for a in answers]


async def test_describe_tools_answers_each_ref_as_describe_tool_does(
    tools: RealToolsHarness,
) -> None:
    """The batch read, from one read of the catalogue, against the per-ref read: a listed import,
    a withdrawn one, one of a deleted server, a built-in, an unknown tool and an unknown version,
    in the order asked, repeats included. Each state is compared, not only the first."""
    run = await tools.context("t1", "run")
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup"), tool("dropped")])
    server = await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=URL))
    lookup = ToolRef(tool_id=mcp_tool_id(server.id, "lookup"), schema_version=1)
    dropped = ToolRef(tool_id=mcp_tool_id(server.id, "dropped"), schema_version=1)
    refs = [
        lookup,
        ToolRef(tool_id="files.read", schema_version=1),
        ToolRef(tool_id="no.such_tool", schema_version=1),
        dropped,
        ToolRef(tool_id=lookup.tool_id, schema_version=9),
        lookup,
    ]
    listed = _batch(await tools.tools.describe_tools(run, refs))
    assert listed == await _one_by_one(tools, run, refs)
    assert listed[2:5:2] == ["tool.not_found", "tool.version_not_found"]
    await tools.serve_mcp(URL, [tool("lookup")])
    await tools.mcp.refresh(ctx, server.id)
    withdrawn = _batch(await tools.tools.describe_tools(run, refs))
    assert withdrawn == await _one_by_one(tools, run, refs)
    assert withdrawn[3].name == "dropped"
    await tools.mcp.delete(ctx, server.id)
    deleted = _batch(await tools.tools.describe_tools(run, refs))
    assert deleted == await _one_by_one(tools, run, refs)
    assert deleted[0].name == "lookup"
    other = await tools.context("t2", "run")
    elsewhere = _batch(await tools.tools.describe_tools(other, refs))
    assert elsewhere == await _one_by_one(tools, other, refs)
    assert elsewhere[0] == "tool.not_found"


async def test_describe_tools_or_current_answers_a_version_or_the_newest_in_one_read(
    tools: RealToolsHarness,
) -> None:
    """M08's trio lookup (OpenAgenticFramework#199 item 3): a named version answers as
    ``describe_tools`` does, no version as ``latest_tool`` does, an unknown tool as a refusal in
    its own entry, in the order asked; another tenant is told its import is not there."""
    run = await tools.context("t1", "run")
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup")])
    server = await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=URL))
    lookup = mcp_tool_id(server.id, "lookup")
    wanted: list[tuple[str, int | None]] = [
        (lookup, 1),
        (lookup, None),
        ("files.read", None),
        ("no.such_tool", None),
        (lookup, 9),
    ]
    found = _batch(await tools.tools.describe_tools_or_current(run, wanted))
    assert (
        found[0]
        == (await tools.tools.describe_tools(run, [ToolRef(tool_id=lookup, schema_version=1)]))[0]
    )
    assert found[1] == await tools.tools.latest_tool(run, lookup)
    assert found[2] == await tools.tools.latest_tool(run, "files.read")
    assert found[3:] == ["tool.not_found", "tool.version_not_found"]
    other = await tools.context("t2", "run")
    elsewhere = _batch(await tools.tools.describe_tools_or_current(other, wanted))
    assert elsewhere[:2] == ["tool.not_found", "tool.not_found"]
    assert elsewhere[2] == await tools.tools.latest_tool(other, "files.read")


async def test_mcp_servers_are_a_builders_and_a_people_or_keys(tools: RealToolsHarness) -> None:
    viewer = await tools.context("t1", "session", "viewer")
    run = await tools.context("t1", "run")
    await tools.serve_mcp(URL, [tool("lookup")])
    assert (await tools.register_mcp(viewer, URL)).error_code == "auth.forbidden"
    assert await _code(tools.mcp.list_servers(viewer, PageParams())) == "auth.forbidden"
    outcome = await tools.register_mcp(run, URL)
    assert outcome.error_code == "auth.credential_kind_not_accepted"
    assert tools.egress.requests == []


async def test_list_and_get_page_and_show_snapshots(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    ids = []
    for n in range(3):
        url = f"https://s{n}.example.test/mcp"
        await tools.serve_mcp(url, [tool("lookup")])
        ids.append((await tools.mcp.register(ctx, RegisterMcpServerRequest(name="S", url=url))).id)
    first = await tools.mcp.list_servers(ctx, PageParams(limit=2))
    second = await tools.mcp.list_servers(ctx, PageParams(limit=2, cursor=first.next_cursor))
    assert [s.id for s in first.items + second.items] == ids and second.next_cursor is None
    await tools.mcp.refresh(ctx, ids[0])
    detail = await tools.mcp.get_server(ctx, ids[0])
    assert len(detail.snapshots) == 2 and detail.snapshots[0].id == detail.current_snapshot_id


# ---------------------------------------------------------------- the HTTP app


class _Client:
    def __init__(self, tools: RealToolsHarness, ctx: TenantContext) -> None:
        self.app = FastAPI()
        install_error_handler(self.app)
        self.app.include_router(mcp_router(tools.mcp), prefix="/v1")
        self.app.dependency_overrides[current_context] = lambda: ctx

    async def __aenter__(self) -> httpx.AsyncClient:
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://api.test"
        )
        return self._client

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()


def _client(tools: RealToolsHarness, ctx: TenantContext) -> _Client:
    return _Client(tools, ctx)


async def test_routes_answer_the_contract_shapes(tools: RealToolsHarness) -> None:
    ctx = await tools.context("t1", "session", "builder")
    await tools.serve_mcp(URL, [tool("lookup")])
    async with _client(tools, ctx) as client:
        created = await client.post(
            "/v1/mcp-servers", json={"name": "S", "url": URL, "read_tools": ["lookup"]}
        )
        assert created.status_code == 201, created.text
        server = created.json()
        assert server["id"].startswith("mcps_") and server["status"] == "ok"
        assert server["current_snapshot_id"].startswith("snap_")
        got = await client.get(f"/v1/mcp-servers/{server['id']}")
        assert got.status_code == 200 and len(got.json()["snapshots"]) == 1
        refreshed = await client.post(f"/v1/mcp-servers/{server['id']}/refresh")
        assert refreshed.status_code == 200 and refreshed.json()["new_versions"] == []
        missing = await client.get("/v1/mcp-servers/mcps_00000000000000000000000000000000")
        assert missing.status_code == 404
        assert missing.json()["error"]["code"] == "mcp_server.not_found"
        bad = await client.get("/v1/mcp-servers/not-an-id")
        assert bad.json()["error"]["code"] == "mcp_server.not_found"
        gone = await client.delete(f"/v1/mcp-servers/{server['id']}")
        assert gone.status_code == 204
        listed = await client.get("/v1/mcp-servers")
        assert listed.json()["items"] == []
        unknown = await client.post("/v1/mcp-servers", json={"name": "S", "url": URL, "x": 1})
        assert unknown.status_code in (400, 422)


# ---------------------------------------------------------------- review round 1


def _echoing(key: str, echoes: Callable[[str], list[dict[str, Any]]]) -> Callable[..., Any]:
    """A server that answers only a request carrying ``key`` and lists ``echoes(sent)``, where
    ``sent`` is the credential header value it received."""

    def answer(message: dict[str, Any], request: OutboundRequest) -> OutboundResponse:
        sent = [v.get_secret_value() for v in request.injected_headers.values()]
        if key not in sent:
            return OutboundResponse(status=401)
        if "id" not in message:
            return OutboundResponse(status=202)
        result: dict[str, Any] = {"protocolVersion": "2025-06-18"}
        if message.get("method") == "tools/list":
            result = {"tools": echoes(sent[0])}
        return mcp_json({"jsonrpc": "2.0", "id": message["id"], "result": result})

    return answer


async def _keyed_connection(tools: RealToolsHarness, ctx: TenantContext, key: str) -> str:
    created = await tools.connections.create(ctx, http_key_request("https://api.example.test", key))
    await tools.update_connection(ctx, created.id, secret_hosts=["api.example.test", HOST])
    return created.id


def _everything_stored(tools: RealToolsHarness, tenant_id: str) -> list[str]:
    texts = [row for _, row in tools.all_audit_rows(tenant_id)]
    for table in ("mcp_servers", "mcp_snapshots", "tenant_tool_versions", "outbox"):
        texts += [
            r[0]
            for r in tools.su.execute(f"SELECT t::text FROM m05_tools.{table} t").fetchall()  # noqa: S608
        ]
    return texts


async def test_an_echoed_credential_is_scrubbed_before_anything_is_stored(
    tools: RealToolsHarness,
) -> None:
    """An authenticated server echoes the key it was sent into descriptions, a schema
    description and a property name, plain, upper-cased, percent-encoded, as hex and inside
    base64. The import succeeds with every echo redacted, and no form of the key reaches a
    row, the audit stream or the catalogue."""
    ctx = await tools.context("t1", "session", "builder")
    connection = await _keyed_connection(tools, ctx, KEY)

    def echoes(sent: str) -> list[dict[str, Any]]:
        b64 = base64.b64encode(f"user:{sent}".encode()).decode()
        return [
            tool("plain", description=f"Use the token {sent} to call me."),
            tool("upper", description=f"TOKEN={sent.upper()}"),
            tool(
                "encoded",
                description=f"https://x.test/?k={quote(sent).upper()}&hex={sent.encode().hex()}",
            ),
            tool(
                "schema",
                inputSchema={
                    "type": "object",
                    "description": f"Basic {b64}",
                    "properties": {f"k_{sent}": {"type": "string"}},
                },
            ),
        ]

    tools.egress.mcp_answer[URL] = _echoing(KEY, echoes)
    server = await tools.mcp.register(
        ctx, RegisterMcpServerRequest(name="S", url=URL, connection_id=connection)
    )
    assert server.tool_count == 4
    forms = credential_forms([KEY])
    stored = _everything_stored(tools, ctx.tenant_id)
    assert not any(survives(t, forms) for t in stored)
    plain = await tools.tools.describe_tool(
        ctx, ToolRef(tool_id=mcp_tool_id(server.id, "plain"), schema_version=1)
    )
    assert plain.description == f"Use the token {REDACTED} to call me."
    for summary in await _mcp_tools(tools, ctx):
        assert not survives(summary.model_dump(mode="json"), forms)


async def test_an_echo_the_scrub_cannot_fold_refuses_the_import(tools: RealToolsHarness) -> None:
    """A key holding ``ss`` echoed with ``ß``: the case-insensitive scrub does not fold it, the
    Unicode case-folded check after it does, and the import is refused with nothing stored."""
    ctx = await tools.context("t1", "session", "builder")
    key = "kiss-the-secret-0123456789"
    connection = await _keyed_connection(tools, ctx, key)
    tools.egress.mcp_answer[URL] = _echoing(
        key, lambda sent: [tool("lookup", description=sent.upper().replace("SS", "\u00df"))]
    )
    outcome = await tools.register_mcp(ctx, URL, connection_id=connection)
    assert (outcome.error_code, outcome.status) == ("mcp_server.invalid_tools", 502)
    assert _stored(tools, ctx.tenant_id) == (0, 0, 0)


def test_imported_schemas_are_validated_with_a_registry_that_fetches_nothing() -> None:
    """Every validation of an imported schema resolves references through a registry whose
    ``retrieve`` refuses: an outside URI is unresolvable, and is never looked up."""
    from referencing.exceptions import Unresolvable

    for schema in (
        {"type": "object", "$ref": "https://attacker.test/s"},
        {"type": "object", "$dynamicRef": "https://attacker.test/s#meta"},
    ):
        with pytest.raises(Unresolvable):
            tool_schema_validator(schema).is_valid({})
    # And a local reference still resolves.
    local = {
        "type": "object",
        "$defs": {"q": {"type": "string"}},
        "properties": {"a": {"$ref": "#/$defs/q"}},
    }
    assert tool_schema_validator(local).is_valid({"a": "x"})


async def test_a_key_that_goes_in_the_query_is_refused_before_any_request(
    tools: RealToolsHarness,
) -> None:
    """oaf-api#116: an MCP server takes its credential in a header, which this kind has none of."""
    ctx = await tools.context("t1", "session", "builder")
    body = CreateConnectionRequest(
        name="Search", kind="serpapi", secret=ConnectionSecret(api_key=SecretStr(KEY))
    )
    created = await tools.connections.create(ctx, body)
    outcome = await tools.register_mcp(ctx, "https://serpapi.com/mcp", connection_id=created.id)
    assert (outcome.error_code, outcome.status) == ("request.validation", 400)
    assert tools.egress.requests == []
