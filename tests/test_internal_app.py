# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The internal listener as a process: its port, its path space, and the wall between it and the
public app.

``tests/db/test_internal_calls.py`` holds what the listener *does* with a real database. This
holds what is true of it without one, and the half the issue states as a negative: **no route on
the public port answers ``/internal/``**.
"""

from typing import Any, Protocol

import pytest
from fastapi.testclient import TestClient
from oaf_kernel.contracts.m01_identity import IdentityInternalV1
from oaf_kernel.contracts.m03_vault import VaultInternalV1
from oaf_kernel.contracts.m04_providers import ProvidersInternalV1
from oaf_kernel.contracts.m05_tools import ToolsInternalV1
from oaf_kernel.contracts.m06_agents import AgentsInternalV1
from oaf_kernel.contracts.m08_workflows import WorkflowsInternalV1
from oaf_kernel.contracts.m13_observability import ObservabilityInternalV1
from oaf_kernel.contracts.m15_assistant import AssistantInternalV1
from oaf_kernel.contracts.m18_files import FilesInternalV1
from oaf_kernel.internal.contract import contract, contract_id, declared_operations, operation
from oaf_kernel.internal.http import ForwardedCall
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_api.app import create_app, create_internal_app
from oaf_api.db.guard.manifest import IDEMPOTENCY_SCHEMA, MANIFEST
from oaf_api.internal_app import build_internal_app
from oaf_api.m01_identity import internal as m01_internal
from oaf_api.settings import Settings

INTERNAL_PATHS = (
    "/internal/m03/v1/create_tenant_key_for_signup",
    "/internal/m13/v1/record_audit",
    "/internal/",
    "/internal/anything/at/all",
)


class Request(BaseModel):
    note: str


class Reply(BaseModel):
    note: str


@contract(module="m99_probe", major=1)
class MutatingContract(Protocol):
    @operation(
        callers=frozenset({"oaf-auth"}),
        kinds=frozenset({"session"}),
        mutating=True,
        errors=(),
    )
    async def write(self, request: Request) -> Reply: ...


@contract(module="m99_reader", major=1)
class ReadOnlyContract(Protocol):
    @operation(callers=frozenset({"oaf-auth"}), kinds=None, mutating=False, errors=())
    async def read(self, request: Request) -> Reply: ...


class Impl:
    async def write(self, request: Request) -> Reply:
        return Reply(note=request.note)

    async def read(self, request: Request) -> Reply:
        return Reply(note=request.note)


async def _resolver(conn: AsyncConnection, forwarded: ForwardedCall):  # type: ignore[no-untyped-def]
    raise AssertionError("no call in this module reaches the resolver")


def _internal_app(engine: object = None) -> object:
    # A fake resolver: no admission cache, so there is nothing for the polls to refresh.
    return build_internal_app(
        Settings(), engine=engine, context_resolver=_resolver, cache_refresh_for=None
    )  # type: ignore[arg-type]


def _paths(app: object) -> list[str]:
    """Every route path of ``app``, including the ones inside an included router.

    ``app.routes`` is not flat in this FastAPI version: an ``include_router`` leaves one
    ``_IncludedRouter`` with no ``path``, so reading ``r.path`` off the top level alone finds
    nothing and any "no route is under /internal" assertion over it would pass for free.
    """
    found: list[str] = []
    todo = list(getattr(app, "routes", []) or [])
    while todo:
        route = todo.pop()
        path = getattr(route, "path", None)
        if isinstance(path, str):
            found.append(path)
        inner = getattr(route, "original_router", None)
        todo.extend(getattr(inner, "routes", []) or [])
        todo.extend(getattr(route, "routes", []) or [])
    return sorted(set(found))


# ----------------------------------------------------------------------------------- the port


def test_the_declared_internal_port_is_9000_by_default() -> None:
    """``internal_port`` is the port the listener is **declared** to be served on, not a port this
    process binds: an ASGI factory returns an app and the server chooses the socket (uvicorn reads
    ``--port`` before calling the factory). So this asserts the declared default and nothing about
    a socket. What it is for: the log line at startup, and callers building a base URL for this
    callee. A deployment that serves it on another port and does not set this is a misconfiguration
    nothing here can catch.
    """
    assert Settings().internal_port == 9000


def test_the_declared_internal_port_is_configurable_and_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OAF_INTERNAL_PORT", "9100")
    assert Settings().internal_port == 9100
    monkeypatch.setenv("OAF_INTERNAL_PORT", "0")
    with pytest.raises(ValueError):
        Settings()


# ------------------------------------------------- the public port serves no internal path


@pytest.mark.parametrize("path", INTERNAL_PATHS)
def test_the_public_app_does_not_serve_an_internal_path(path: str) -> None:
    client = TestClient(create_app(), raise_server_exceptions=False)
    assert client.get(path).status_code == 404, f"GET {path} was served"
    assert client.post(path, json={}).status_code == 404, f"POST {path} was served"


def test_no_route_of_the_public_app_is_under_internal() -> None:
    """No public route is **declared** under ``/internal``.

    This matches path templates literally, so it does **not** catch a route that could answer an
    internal path without being spelled that way — a catch-all such as ``/{rest:path}`` would
    swallow ``/internal/anything`` and pass this filter. The request tests above are what catch
    that, so this adds the second assertion for a route that exists but answers something other
    than 404; the catch-all case is covered by ``test_the_public_app_declares_no_catch_all``.
    """
    paths = _paths(create_app())
    # The collector really collected: without this the assertion below passes on an empty list.
    assert "/healthz" in paths, f"the route collector found {paths}"
    offenders = [p for p in paths if p.startswith("/internal")]
    assert offenders == [], f"public routes under /internal: {offenders}"


def test_the_public_app_declares_no_catch_all() -> None:
    """A public route whose first segment is a parameter would answer any path, ``/internal/…``
    included, whatever the four request tests happen to probe. The existing forward
    ``/v1/auth/{forwarded_path:path}`` is fine: its first segment is the literal ``v1``.
    """
    swallowing = [
        path
        for path in _paths(create_app())
        if path.startswith("/{") or path in ("", "/{path:path}")
    ]
    assert swallowing == [], f"public routes that could answer any path: {swallowing}"


def test_the_public_app_still_serves_its_own_routes() -> None:
    """The control for the two tests above: a 404 for /internal/ means something only if the
    same client gets a non-404 for a path the public app does serve."""
    client = TestClient(create_app())
    assert client.get("/healthz").status_code == 200


# --------------------------------------------------- the internal app serves no public path


def test_the_internal_app_does_not_serve_the_public_api() -> None:
    client = TestClient(_internal_app(), raise_server_exceptions=False)  # type: ignore[arg-type]
    for path in ("/v1/openapi.json", "/v1/members", "/v1/auth/login", "/docs"):
        assert client.get(path).status_code == 404, path


def test_the_internal_app_publishes_no_openapi_document() -> None:
    app = _internal_app()
    assert app.openapi_url is None  # type: ignore[attr-defined]
    assert app.docs_url is None  # type: ignore[attr-defined]
    client = TestClient(app, raise_server_exceptions=False)  # type: ignore[arg-type]
    assert client.get("/openapi.json").status_code == 404


def test_the_internal_app_answers_its_own_health_probe() -> None:
    assert TestClient(_internal_app()).get("/healthz").status_code == 200  # type: ignore[arg-type]


# ------------------------------------------------------- deduplication cannot be left off


def test_mounting_a_contract_puts_it_under_the_internal_prefix() -> None:
    app = _internal_app()
    app.state.internal.mount("m99_reader", 1, Impl(), ReadOnlyContract)  # type: ignore[attr-defined]
    assert "/internal/m99_reader/v1/read" in _paths(app)


def test_the_listener_binds_the_idempotency_schema_for_a_mutating_contract() -> None:
    """``mount_internal`` refuses a mutating contract with no schema (``ValueError``). The
    listener supplies this callee's, so mounting one succeeds — which is the whole point of
    going through it rather than calling ``mount_internal`` at each site.
    """
    app = _internal_app()
    app.state.internal.mount("m99_probe", 1, Impl(), MutatingContract)  # type: ignore[attr-defined]
    assert app.state.internal.mounted == ["m99_probe/v1"]  # type: ignore[attr-defined]
    assert "/internal/m99_probe/v1/write" in _paths(app)


def test_the_schema_the_listener_binds_is_the_one_the_migration_builds() -> None:
    """The listener's schema and the guard's pinned tables must name the same schema, or
    deduplication would write where nothing is guarded."""
    assert IDEMPOTENCY_SCHEMA == "oaf"
    assert f"{IDEMPOTENCY_SCHEMA}.oaf_internal_idempotency" in MANIFEST.tables
    assert f"{IDEMPOTENCY_SCHEMA}.oaf_internal_idempotency_installation" in MANIFEST.global_tables


def test_the_kernel_refuses_a_mutating_contract_with_no_schema() -> None:
    """The negative control for the test above: without the binding, mounting the same contract
    fails. If this ever stops raising, the listener is no longer the thing keeping dedup on.
    """
    from oaf_kernel.internal.http import mount_internal

    with pytest.raises(ValueError, match="idempotency_schema"):
        mount_internal(
            _internal_app(),  # type: ignore[arg-type]
            "m99_probe",
            1,
            Impl(),
            MutatingContract,
            engine=None,  # type: ignore[arg-type]
            context_resolver=_resolver,
            idempotency_schema=None,
        )


def test_the_process_factory_is_wired_in_app_py(monkeypatch: pytest.MonkeyPatch) -> None:
    """``uvicorn oaf_api.app:create_internal_app --factory`` is the entry point, so the factory
    must build the whole app from the settings alone."""
    app = create_internal_app()
    assert app.state.internal is not None
    assert app.state.database_role == "oaf_app"
    paths = _paths(app)
    assert "/healthz" in paths
    assert [p for p in paths if p.startswith("/v1")] == []

    # This asserted "nothing is mounted yet" until oaf-api#148 mounted M13, "M13 alone" until
    # oaf-api#281 mounted M3, those two until oaf-api#291 mounted M6's two reads, and those three
    # until the thin slice's wiring (OpenAgenticFramework#246) mounted M1's and M4's, and those
    # five until slice 2's S12 (oaf-api#307) mounted M5's two run-side reads, and those six until
    # oaf-kernel#181 mounted M18's three runner operations (and oaf-kernel#185 the box start's
    # five: M3's mint and revoke, M5's package mounts and trust policy, M18's package objects), and
    # those until oaf-api#510 mounted M8's five section 2 reads. The expectation is derived from
    # the declarations rather than listed, so an operation added to either contract and mounted
    # shows up here without this test being edited again. M3 is mounted even with no vault
    # configured, as here: its operations then answer vault.unavailable
    # (tests/m03/test_internal.py), never a 404 that reads like a wrong address.
    mounted = sorted(p for p in paths if p.startswith("/internal"))
    assert mounted == sorted(
        [
            f"/internal/m13/v{contract_id(ObservabilityInternalV1).major}/{op.name}"
            for op in declared_operations(ObservabilityInternalV1)
        ]
        + [
            f"/internal/m03/v{contract_id(VaultInternalV1).major}/{op.name}"
            for op in declared_operations(VaultInternalV1)
        ]
        + [
            f"/internal/m06/v{contract_id(AgentsInternalV1).major}/{op.name}"
            for op in declared_operations(AgentsInternalV1)
        ]
        + [
            f"/internal/m01/v{contract_id(IdentityInternalV1).major}/{op.name}"
            for op in declared_operations(IdentityInternalV1)
        ]
        + [
            f"/internal/m04/v{contract_id(ProvidersInternalV1).major}/{op.name}"
            for op in declared_operations(ProvidersInternalV1)
        ]
        + [
            f"/internal/m05/v{contract_id(ToolsInternalV1).major}/{op.name}"
            for op in declared_operations(ToolsInternalV1)
        ]
        + [
            f"/internal/m18/v{contract_id(FilesInternalV1).major}/{op.name}"
            for op in declared_operations(FilesInternalV1)
        ]
        + [
            f"/internal/m08/v{contract_id(WorkflowsInternalV1).major}/{op.name}"
            for op in declared_operations(WorkflowsInternalV1)
        ]
        # glue#377 (oaf-orchestrator#6): M15's definition read for M9's claim.
        + [
            f"/internal/m15/v{contract_id(AssistantInternalV1).major}/{op.name}"
            for op in declared_operations(AssistantInternalV1)
        ]
    ), (
        "the factory mounts exactly M13's, M3's, M6's, M1's, M4's, M5's, M18's, M8's and M15's "
        "operations"
    )


def test_the_internal_m01_resolves_run_workflows_for_m9s_bound_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """oaf-kernel#241: M9 re-asks M15's ``previewExpression`` row over this listener, so its M1
    must know the row and resolve the binding it names. Without either, the assistant's preview
    by run is refused in a deployed install while every in-process test passes."""
    seen: dict[str, Any] = {}
    real_mount = m01_internal.mount

    def recording(listener: Any, **kwargs: Any) -> None:
        seen.update(kwargs)
        real_mount(listener, **kwargs)

    monkeypatch.setattr(m01_internal, "mount", recording)
    create_internal_app()
    entry = seen["authorizer"].registry.operation_reads("previewExpression")
    assert entry is not None and entry.bound_to == "run_workflows"
    assert set(seen["bound_targets"]) == {"run_workflows"}


def test_the_internal_m01_knows_the_operation_table_m9s_test_run_start_is_judged_by(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenAgenticFramework#76: M9 starts the assistant's test run of a draft after asking this
    listener's M1 for ``agent.test`` while ``startAgentTestRun`` is served (oaf-orchestrator#140).
    M1 admits the assistant's run only for the action its served operation checks, read from the
    registry's operation table. A registry with no table refused every such start with
    ``auth.forbidden`` in a deployed install, while the API process, which declares it, admitted
    the same call."""
    seen: dict[str, Any] = {}
    real_mount = m01_internal.mount

    def recording(listener: Any, **kwargs: Any) -> None:
        seen.update(kwargs)
        real_mount(listener, **kwargs)

    monkeypatch.setattr(m01_internal, "mount", recording)
    create_internal_app()
    registry = seen["authorizer"].registry
    assert registry.operation_action("startAgentTestRun") == "agent.test"
    assert registry.operation_action("publishAgent") == "agent.publish"


def test_the_internal_m06_knows_the_operation_its_test_snapshot_read_is_judged_by(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """oaf-api#582: ``get_test_snapshot`` under the assistant's run asks ``agent.test`` while
    serving ``startAgentTestRun``, through M06's own authorizer on this listener. Without the
    operation table that read is refused and M9 cannot start the test run."""
    from oaf_api.m06_agents import internal as m06_internal

    seen: dict[str, Any] = {}
    real_mount = m06_internal.mount

    def recording(listener: Any, **kwargs: Any) -> None:
        seen.update(kwargs)
        real_mount(listener, **kwargs)

    monkeypatch.setattr(m06_internal, "mount", recording)
    create_internal_app()
    registry = seen["agents"]._authorizer.registry
    assert registry.operation_action("startAgentTestRun") == "agent.test"


def test_the_internal_m15_definition_read_can_answer_a_first_build(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenAgenticFramework#591: M9 reads ``build_waiver`` through this listener, and M15 needs the
    owning modules to say which of a build's targets were ever published. Mounted without them,
    every build's definition carries no waiver and every card is raised in a deployed install,
    while every in-process test passes."""
    from oaf_api.app import AssistantTargets
    from oaf_api.m15_assistant import internal as m15_internal_module

    seen: dict[str, Any] = {}
    real_mount = m15_internal_module.mount

    def recording(listener: Any, **kwargs: Any) -> None:
        seen.update(kwargs)
        real_mount(listener, **kwargs)

    monkeypatch.setattr(m15_internal_module, "mount", recording)
    create_internal_app()
    assert isinstance(seen.get("targets"), AssistantTargets)


def test_the_internal_m08_binds_run_workflows_for_m9s_change_classification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenAgenticFramework#627: M9's gate asks ``classify_change`` over this listener for every
    assistant ``updateWorkflowDraft``, and M8 reads the workflow bound to the conversation's
    workflows. Mounted without M15's reader the set was empty, so every change of the assistant's
    own target was ``workflow.not_found`` and the gate answered 503, while in-process tests
    passed."""
    from oaf_api.m08_workflows import internal as m08_internal_module
    from oaf_api.m15_assistant.service import RunWorkflowsReader

    seen: dict[str, Any] = {}
    real_mount = m08_internal_module.mount

    def recording(listener: Any, **kwargs: Any) -> None:
        seen.update(kwargs)
        real_mount(listener, **kwargs)

    monkeypatch.setattr(m08_internal_module, "mount", recording)
    create_internal_app()
    assert isinstance(seen["workflows"]._run_workflows, RunWorkflowsReader)


def test_the_internal_m06_decides_the_assistants_agent_reads_by_its_users_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenAgenticFramework#642: M9's gate asks M6's ``classify_change`` over this listener for
    every assistant change of an agent, and M6 reads it while serving ``getAgent``. Without M6's
    user reads declared on this listener's registries, M1 judged that read by ``agent.read``'s
    ``pinned_child`` scope, which an assistant run never meets, so every such change was
    ``agent.not_found`` and the gate answered 503."""
    from oaf_api.m06_agents import internal as m06_internal

    seen: dict[str, Any] = {}
    real_mount = m06_internal.mount

    def recording(listener: Any, **kwargs: Any) -> None:
        seen.update(kwargs)
        real_mount(listener, **kwargs)

    monkeypatch.setattr(m06_internal, "mount", recording)
    m01_seen: dict[str, Any] = {}
    real_m01_mount = m01_internal.mount

    def m01_recording(listener: Any, **kwargs: Any) -> None:
        m01_seen.update(kwargs)
        real_m01_mount(listener, **kwargs)

    monkeypatch.setattr(m01_internal, "mount", m01_recording)
    create_internal_app()
    for registry in (seen["agents"]._authorizer.registry, m01_seen["authorizer"].registry):
        for served in ("listAgents", "getAgent", "getAgentVersion"):
            assert registry.user_read(served) == "agent.read", served
