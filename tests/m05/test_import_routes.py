# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An imported API's broker route (OpenAgenticFramework#598, part B5), over the real M5, M3, M1 and
M13: ``PostgresConnections.route_specs`` with ``ImportRoutes`` bound, and the allowlist entry an
imported operation becomes.

The run's pins are planted (``_Pins``): in production they are M9's ``get_run_pins`` then M6's
frozen agent (``OrchestratorRunTools``, held in ``test_mcp_routes.py``).
"""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import (
    CatalogueImportIn,
    CatalogueOperation,
    HttpCall,
    HttpParameter,
    RouteSpec,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m05_tools import REPOSITORY, TOKEN, catalogue_entry

from oaf_api.m05_tools.import_routes import ImportRoutes, allowed_entry
from oaf_api.m05_tools.mcp import mcp_tool_id
from tests.dbsupport import Install
from tests.m05.catalogue_harness import RealCatalogueHarness

DEMO = "demo"
HOST = "api.example.test"
HOSTS = ["api.github.com", "github.com", HOST]
DIGEST_B = "sha256:" + "b" * 64
PRIVATE = ("repos/list-private", "issues/create", "repos/get")


class _Pins:
    """The run's pinned ``(tool id, version)`` pairs; ``fail`` when they cannot be read."""

    def __init__(self) -> None:
        self.pins: frozenset[tuple[str, int]] = frozenset()
        self.fail = False
        self.asked = 0

    async def tool_pins(self, ctx: TenantContext) -> frozenset[tuple[str, int]]:
        self.asked += 1
        if self.fail:
            raise ApiError("platform.unavailable", status=503)
        return self.pins


@pytest.fixture
async def cat(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealCatalogueHarness]:
    h = RealCatalogueHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _imported(
    cat: RealCatalogueHarness, pins: _Pins
) -> tuple[TenantContext, TenantContext, str, str]:
    """A connection that allows imports, its import of three private operations, and a run that
    binds it. Answers (builder, run, connection id, import id)."""
    cat.base.connections.use_import_routes(ImportRoutes(cat.base.engine, pins))
    await cat.ship_entry(catalogue_entry())
    builder = await cat.context("t1", "session", "builder")
    connection = await cat.create_github_connection(builder, REPOSITORY, TOKEN)
    await cat.update_connection(
        builder, connection, secret_hosts=HOSTS, allows_imported_operations=True
    )
    opi = await cat.catalogue().import_entry(
        builder, DEMO, CatalogueImportIn(operations=PRIVATE, connection_id=connection)
    )
    run = await cat.base.run_context("t1", [connection])
    return builder, run, connection, opi


def _import_route(specs: list[RouteSpec], connection: str, opi: str) -> RouteSpec | None:
    found = [s for s in specs if s.route == f"{connection}.{opi}"]
    assert len(found) <= 1
    return found[0] if found else None


async def test_import_route_spec_names_only_the_runs_pinned_operations_of_that_import(
    cat: RealCatalogueHarness,
) -> None:
    pins = _Pins()
    _builder, run, connection, opi = await _imported(cat, pins)
    specs = await cat.base.connections.route_specs(run, [connection])
    assert _import_route(specs, connection, opi) is None  # nothing of it pinned
    assert any(s.template == "github_api" for s in specs)  # the kind's own route stays

    pins.pins = frozenset(
        {
            (mcp_tool_id(opi, "issues/create"), 1),
            (mcp_tool_id(opi, "repos/get"), 1),
            ("web.fetch", 1),
            ("opi_" + "f" * 32 + ".repos_get", 1),  # another import's: not this route's
        }
    )
    route = _import_route(
        await cat.base.connections.route_specs(run, [connection]), connection, opi
    )
    assert route is not None
    assert (route.connection_id, route.template, route.base_url) == (
        connection,
        opi,
        f"https://{HOST}",
    )
    assert {(a.method, a.path) for a in route.allowed} == {
        ("POST", "/repos/{id}/{id}/issues"),
        ("GET", "/repos/{id}/{id}"),
    }
    assert (route.inject_header, route.inject_scheme, route.secret_field, route.auth) == (
        "Authorization",
        "Bearer",
        "token",
        "api_key",
    )
    assert TOKEN not in route.model_dump_json()


async def test_import_route_refused_unless_the_connection_allows_imported_operations(
    cat: RealCatalogueHarness,
) -> None:
    pins = _Pins()
    builder, run, connection, opi = await _imported(cat, pins)
    pins.pins = frozenset({(mcp_tool_id(opi, "repos/list-private"), 1)})

    async def route() -> RouteSpec | None:
        return _import_route(
            await cat.base.connections.route_specs(run, [connection]), connection, opi
        )

    assert await route() is not None
    await cat.update_connection(builder, connection, allows_imported_operations=False)
    assert await route() is None
    await cat.update_connection(builder, connection, allows_imported_operations=True)
    assert await route() is not None
    # R29: the import's host leaves the connection's secret_hosts.
    await cat.update_connection(builder, connection, secret_hosts=HOSTS[:2])
    assert await route() is None
    await cat.update_connection(builder, connection, secret_hosts=HOSTS)
    assert await route() is not None
    await cat.base.openapi.delete(builder, opi)  # a withdrawn import has no route
    assert await route() is None


async def test_import_route_is_built_from_pinned_descriptors_not_the_imports_current_snapshot(
    cat: RealCatalogueHarness,
) -> None:
    pins = _Pins()
    builder, run, connection, opi = await _imported(cat, pins)
    moved = catalogue_entry(DIGEST_B)
    moved = moved.model_copy(
        update={
            "operations": tuple(
                op
                if op.key != "repos/get"
                else CatalogueOperation(
                    key=op.key, method="GET", path="/v2/repos/{owner}/{repo}", effect="read"
                )
                for op in moved.operations
            )
        }
    )
    await cat.ship_entry(moved)
    again = await cat.catalogue().import_entry(
        builder, DEMO, CatalogueImportIn(operations=PRIVATE, connection_id=connection)
    )
    assert again == opi  # extended, and repos/get registered its version 2

    tool = mcp_tool_id(opi, "repos/get")
    for version, path in ((1, "/repos/{id}/{id}"), (2, "/v2/repos/{id}/{id}")):
        pins.pins = frozenset({(tool, version)})
        route = _import_route(
            await cat.base.connections.route_specs(run, [connection]), connection, opi
        )
        assert route is not None
        assert [(a.method, a.path) for a in route.allowed] == [("GET", path)]


async def test_unreadable_pins_are_unavailable_and_only_read_for_a_live_import(
    cat: RealCatalogueHarness,
) -> None:
    pins = _Pins()
    builder, run, connection, opi = await _imported(cat, pins)
    pins.fail = True
    with pytest.raises(ApiError) as down:
        await cat.base.connections.route_specs(run, [connection])
    assert down.value.code == "platform.unavailable"
    # Unbound: the same answer, never "no imported routes".
    cat.base.connections._import_routes = None
    with pytest.raises(ApiError) as unbound:
        await cat.base.connections.route_specs(run, [connection])
    assert unbound.value.code == "platform.unavailable"

    # A connection with no import never asks for the pins.
    cat.base.connections.use_import_routes(ImportRoutes(cat.base.engine, pins))
    other = await cat.create_github_connection(builder, REPOSITORY, TOKEN)
    lone = await cat.base.run_context("t1", [other])
    asked = pins.asked
    assert await cat.base.connections.route_specs(lone, [other])
    assert pins.asked == asked


def _call(path: str, *params: tuple[str, str]) -> HttpCall:
    return HttpCall(
        method="GET",
        path=path,
        server_host=HOST,
        parameters=tuple(
            HttpParameter.model_validate({"name": n, "in": w, "required": w == "path"})
            for n, w in params
        ),
    )


def test_import_route_and_executor_refuse_dot_segment_path_values() -> None:
    """The route half: a ``{name}`` is the matcher's ``{id}``, which refuses ``.``, ``..`` and a
    segment holding ``..``; an encoded slash or dot is never admitted either."""
    entry = allowed_entry(_call("/files/{name}", ("name", "path")))
    assert entry is not None and entry.path == "/files/{id}"
    assert entry.admits("GET", "/files/report.json", [])
    for value in (".", "..", "a..b", "%2e%2e", "a%2Fb"):
        assert not entry.admits("GET", f"/files/{value}", []), value
    assert not entry.admits("GET", "/files/a/b", [])


def test_an_operation_the_matcher_cannot_hold_exactly_has_no_entry() -> None:
    queried = allowed_entry(_call("/search", ("q", "query"), ("X-Trace", "header")))
    assert queried is not None and queried.query_keys == frozenset({"q"})
    assert queried.admits("GET", "/search", [("q", "x")])
    assert not queried.admits("GET", "/search", [("other", "x")])
    unheld: list[Any] = [
        _call("/files/{name}.json", ("name", "path")),  # a placeholder inside a segment
        _call("/a/../b"),
        _call("/a/./b"),
        _call("/a%20b"),
        _call("/a//b"),
        _call("/q", ("a b", "query")),  # a query key the broker cannot name
    ]
    for call in unheld:
        assert allowed_entry(call) is None, call.path
