# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``credential_for_broker`` for route kind ``mcp`` (oaf-kernel#192): a pinned MCP server's
connection's secret for the broker, with the real M1 (the run's scope), the real M5
(``McpServerRoutes`` over the real tables, the run's tool pins planted) and the real vault.

Every refusal is paired with the same call admitted. The checks are made against the current state
on every call, and again after the read.
"""

import dataclasses
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.testing.m05_tools import MCP_HOST, MCP_URL, REPOSITORY, TOKEN

from tests.dbsupport import Install
from tests.m05.harness import RealConnectionsHarness
from tests.m05.runner_harness import RealRunnerMcpHarness

GITHUB_HOSTS = ["api.github.com", "github.com"]


class _NoProviders:
    async def get_provider_secret_handle(self, ctx: TenantContext, provider_id: str) -> None:
        return None


@pytest.fixture
async def h(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[RealRunnerMcpHarness]:
    built = RealRunnerMcpHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
    await built.start()
    built.vault.use_run_credentials(
        identity=built.m01.credentials, providers=_NoProviders(), connections=built.connections
    )
    built.vault.use_mcp_secrets(built.mcp_routes)
    try:
        yield built
    finally:
        await built.close()


async def _code(step: Any) -> str | None:
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


async def _pinned_run(h: RealRunnerMcpHarness, tool_ids: list[str]) -> TenantContext:
    """A run with a recorded scope (M1) whose version pins ``tool_ids``."""
    run = await RealConnectionsHarness.run_context(h, "t1", [])
    h.run_tools.runs[(run.tenant_id, run.actor.id)] = frozenset(tool_ids)
    return run


async def test_the_pinned_servers_secret_and_nothing_else(h: RealRunnerMcpHarness) -> None:
    creator = await h.context("t1", "session", "builder")
    connection_id = await h.create_github_connection(creator, REPOSITORY, TOKEN)
    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST])
    await h.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
    outcome = await h.register_mcp(creator, MCP_URL, connection_id=connection_id)
    assert outcome.id is not None, outcome
    server = outcome.id
    run = await _pinned_run(h, [f"{server}.lookup"])
    other = await _pinned_run(h, ["web.fetch"])

    value = await h.vault.credential_for_broker_mcp(run, server)
    assert value.fields["token"].get_secret_value() == TOKEN
    assert await _code(h.vault.credential_for_broker_mcp(other, server)) == "vault.not_bound_to_run"
    assert await _code(h.vault.credential_for_broker_mcp(run, "mcps_" + "0" * 32)) == (
        "vault.not_bound_to_run"
    )
    # The host leaves secret_hosts: refused on the next call, and admitted again once restored.
    await h.update_connection(creator, connection_id, secret_hosts=GITHUB_HOSTS)
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) == "vault.not_bound_to_run"
    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST])
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) is None
    # Deleted: refused.
    await h.mcp.delete(creator, server)
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) == "vault.not_bound_to_run"
    session = await h.context("t1", "session", "admin")
    assert await _code(h.vault.credential_for_broker_mcp(session, server)) == (
        "auth.credential_kind_not_accepted"
    )


async def test_a_server_no_longer_admitted_after_the_read_gets_nothing(
    h: RealRunnerMcpHarness,
) -> None:
    """Fault caught: the value released when M5's answer changed while it was being read."""
    creator = await h.context("t1", "session", "builder")
    connection_id = await h.create_github_connection(creator, REPOSITORY, TOKEN)
    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST])
    await h.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
    server = (await h.register_mcp(creator, MCP_URL, connection_id=connection_id)).id
    assert server is not None
    run = await _pinned_run(h, [f"{server}.lookup"])
    real = h.mcp_routes.secret_connection
    calls = 0

    async def changing(ctx: TenantContext, server_id: str) -> Any:
        nonlocal calls
        calls += 1
        return await real(ctx, server_id) if calls == 1 else None  # withdrawn during the read

    h.mcp_routes.secret_connection = changing  # type: ignore[method-assign]
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) == "vault.not_bound_to_run"
    assert calls == 2


async def test_an_ended_run_is_refused_before_m5_is_asked_and_nothing_is_read(
    h: RealRunnerMcpHarness,
) -> None:
    """At run end the orchestrator revokes the run's credential. M3 refuses on M1's answer first,
    so M5 is never asked about the server, no secret is read and nothing is audited; the same run
    was served immediately before."""
    creator = await h.context("t1", "session", "builder")
    connection_id = await h.create_github_connection(creator, REPOSITORY, TOKEN)
    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST])
    await h.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
    server = (await h.register_mcp(creator, MCP_URL, connection_id=connection_id)).id
    assert server is not None
    run = await _pinned_run(h, [f"{server}.lookup"])
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) is None
    reads_before = _reads(h, run.tenant_id)
    audit_before = len(h.vault_audit)
    real = h.mcp_routes.secret_connection
    asked: list[str] = []

    async def counting(ctx: TenantContext, server_id: str) -> Any:
        asked.append(server_id)
        return await real(ctx, server_id)

    h.mcp_routes.secret_connection = counting  # type: ignore[method-assign]
    await h.m01.credentials.revoke_run_credential(run)

    assert await _code(h.vault.credential_for_broker_mcp(run, server)) == "auth.unauthenticated"
    assert asked == []
    assert _reads(h, run.tenant_id) == reads_before
    assert len(h.vault_audit) == audit_before


def _reads(h: RealRunnerMcpHarness, tenant_id: str) -> list[tuple[str, str | None, str]]:
    """M3's ``secret_access_log`` for one tenant, oldest first: (service, run, reason)."""
    rows = h.su.execute(
        "SELECT service_identity, run_id, reason FROM m03_vault.secret_access_log "
        "WHERE tenant_id = %s ORDER BY at, id",
        (to_uuid(tenant_id, "ten"),),
    ).fetchall()
    return [(s, None if r is None else from_uuid(r, "run"), reason) for s, r, reason in rows]


async def test_an_edit_between_route_and_secret_never_sends_the_secret_to_another_host(
    h: RealRunnerMcpHarness,
) -> None:
    """The broker holds a route to host A. The server cannot be re-pointed at host B (its endpoint
    is immutable under its id, from every role), so the only edit left is A leaving the
    connection's ``secret_hosts`` for B: from then the secret is refused, before any read."""
    creator = await h.context("t1", "session", "builder")
    other_host = "mcp-b.example.test"
    connection_id = await h.create_github_connection(creator, REPOSITORY, TOKEN)
    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST])
    await h.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
    server = (await h.register_mcp(creator, MCP_URL, connection_id=connection_id)).id
    assert server is not None
    run = await _pinned_run(h, [f"{server}.lookup"])
    route = await h.mcp_routes.route(run, server)
    assert route.base_url == MCP_URL and route.inject_header is not None
    reads_before = _reads(h, run.tenant_id)

    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable"):
        h.su.execute(
            "UPDATE m05_tools.mcp_servers SET url = %s WHERE id = %s",
            (f"https://{other_host}/mcp", to_uuid(server, "mcps")),
        )
    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, other_host])
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) == "vault.not_bound_to_run"
    assert _reads(h, run.tenant_id) == reads_before


async def test_the_release_is_bound_to_the_host_answered_before_the_read(
    h: RealRunnerMcpHarness,
) -> None:
    """M3 binds the release to the destination: an answer after the read naming another host, even
    one the connection admits, gets nothing; and an answer whose host the connection does not
    admit is refused before the read, whatever M5 said."""
    creator = await h.context("t1", "session", "builder")
    other_host = "mcp-b.example.test"
    connection_id = await h.create_github_connection(creator, REPOSITORY, TOKEN)
    await h.update_connection(
        creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST, other_host]
    )
    await h.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
    server = (await h.register_mcp(creator, MCP_URL, connection_id=connection_id)).id
    assert server is not None
    run = await _pinned_run(h, [f"{server}.lookup"])
    real = h.mcp_routes.secret_connection
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) is None

    calls = 0

    async def moved(ctx: TenantContext, server_id: str) -> Any:
        nonlocal calls
        calls += 1
        found = await real(ctx, server_id)
        return found if calls == 1 else dataclasses.replace(found, host=other_host)

    h.mcp_routes.secret_connection = moved  # type: ignore[method-assign]
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) == "vault.not_bound_to_run"
    assert calls == 2

    async def unadmitted(ctx: TenantContext, server_id: str) -> Any:
        found = await real(ctx, server_id)
        return dataclasses.replace(found, host="nowhere.example.test")

    h.mcp_routes.secret_connection = unadmitted  # type: ignore[method-assign]
    reads_before = _reads(h, run.tenant_id)
    assert await _code(h.vault.credential_for_broker_mcp(run, server)) == "vault.not_bound_to_run"
    assert _reads(h, run.tenant_id) == reads_before
