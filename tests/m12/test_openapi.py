# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The public API document (Task 14): generated from the code, checked in, served as it is, every
public surface in it once, and the kernel's rules clean on it."""

import json
from datetime import date

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from oaf_kernel.contracts.m01_identity import COOKIE_GUARDED_OPERATIONS
from oaf_kernel.contracts.m12_gateway import ApiVersionInfo
from oaf_kernel.openapi_rules import TENANT_NAMING_OPERATIONS
from pydantic import BaseModel

from oaf_api.app import create_app
from oaf_api.m12_outside_doors.forwarded_auth import AUTH_OPERATIONS
from oaf_api.m12_outside_doors.forwarded_orchestrator import ORCHESTRATOR_OPERATIONS
from oaf_api.m12_outside_doors.forwarded_runner import RUNNER_OPERATIONS
from oaf_api.m12_outside_doors.forwarded_triggers import (
    INBOUND_EMAIL_OPERATIONS,
    TRIGGER_OPERATIONS,
)
from oaf_api.m12_outside_doors.openapi_document import (
    DocumentConflict,
    checked_in_path,
    checked_in_text,
    export_openapi,
    generated,
    operation_ids,
    problems,
)
from oaf_api.m12_outside_doors.versions import FileApiVersions, parse_versions, versions_json


@pytest.fixture(scope="module")
def document() -> dict:  # type: ignore[type-arg]
    return json.loads(checked_in_path("v1").read_text("utf-8"))


def test_openapi_document_matches_code(document: dict) -> None:  # type: ignore[type-arg]
    assert document["paths"], "the checked-in document has operations"
    assert generated("v1") == document


def test_every_cookie_guarded_operation_in_document(document: dict) -> None:  # type: ignore[type-arg]
    assert len(COOKIE_GUARDED_OPERATIONS) == 9
    assert COOKIE_GUARDED_OPERATIONS <= operation_ids(document)


def test_every_public_surface_is_in_the_one_document(document: dict) -> None:  # type: ignore[type-arg]
    ids = operation_ids(document)
    expected = {
        op
        for _, _, op in (
            *AUTH_OPERATIONS,
            *RUNNER_OPERATIONS,
            *ORCHESTRATOR_OPERATIONS,
            *TRIGGER_OPERATIONS,
            *INBOUND_EMAIL_OPERATIONS,
        )
    }
    assert expected | {"getHealth", "getOpenApiDocument"} <= ids
    assert "getApiDocs" not in ids and "/v1/docs" not in document["paths"]
    assert all(path.startswith("/v1/") for path in document["paths"])  # no /healthz, /readyz
    assert document["openapi"].startswith("3.1")


def test_no_operation_names_a_tenant_unless_allowlisted(document: dict) -> None:  # type: ignore[type-arg]
    assert problems(document, TENANT_NAMING_OPERATIONS) == []


# M09 section 3's table, written out rather than imported so a row dropped from the code cannot
# move both sides: (method, path under /v1, operationId). The phase 4 box rows are listed apart.
M09_PUBLIC_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("POST", "/runs", "startRun"),
    ("GET", "/runs", "listRuns"),
    ("GET", "/runs/{run_id}", "getRun"),
    ("POST", "/runs/{run_id}/cancel", "cancelRun"),
    ("GET", "/runs/{run_id}/steps", "listRunSteps"),
    ("POST", "/runs/{run_id}/inputs", "sendRunInput"),
    ("GET", "/runs/{run_id}/inputs", "listRunInputs"),
    ("GET", "/runs/{run_id}/events", "listRunEvents"),
    ("GET", "/runs/{run_id}/events/stream", "streamRunEvents"),
    ("POST", "/runs/{run_id}/events", "appendRunEvents"),
    ("POST", "/runs/{run_id}/operations", "beginOperation"),
    ("GET", "/runs/{run_id}/operations", "listRunOperations"),
    ("PUT", "/runs/{run_id}/operations/{key}", "completeOperation"),
    ("GET", "/runs/{run_id}/operations/{key}", "getOperation"),
    ("POST", "/pending-actions", "createPendingAction"),
    ("GET", "/pending-actions", "listPendingActions"),
    ("GET", "/pending-actions/{action_id}", "getPendingAction"),
    ("POST", "/pending-actions/{action_id}/approve", "approvePendingAction"),
    ("POST", "/pending-actions/{action_id}/reject", "rejectPendingAction"),
    ("POST", "/pending-actions/{action_id}/submit", "submitPendingActionForm"),
    ("GET", "/settings/runs", "getRunSettings"),
    ("PUT", "/settings/runs", "updateRunSettings"),
    ("GET", "/settings/web-access", "getWebAccess"),
    ("PUT", "/settings/web-access", "updateWebAccess"),
    ("PUT", "/operator/workspaces/{workspace_id}/run-cap", "setWorkspaceRunCap"),
    ("PUT", "/operator/run-cap", "setDefaultRunCap"),
)
M09_PHASE_4_OPERATIONS = frozenset({"getStepWork", "reportStepResult"})


def test_the_run_operations_collection_answers_get_as_well_as_post(document: dict) -> None:  # type: ignore[type-arg]
    """The collection path is declared for **both** methods (oaf-api#570).

    **This is a statement about the document, not about routing**, and the 405 a resuming box met
    was neither: the gateway forwards every method under ``/v1/runs/`` regardless of what is
    declared, and the refusal came from oaf-orchestrator's public collection (oaf-orchestrator#134).
    A mutation of this test is what established that -- removing the declaration row left it
    passing, which it could not have done if the row were what allowed the method.

    What it does hold is that the published document names both operations on this path, and it
    asserts the pair rather than only the new one, because asserting one would pass just as well if
    the ``POST`` were lost.
    """
    item = document["paths"]["/v1/runs/{run_id}/operations"]
    assert set(item) >= {"get", "post"}, sorted(item)
    assert item["get"]["operationId"] == "listRunOperations"
    assert item["post"]["operationId"] == "beginOperation"
    # The read's own parameters: the box pages with a cursor and sends no filter, but the contract
    # offers one, so the door declares it rather than being narrower than the operation.
    names = {p["name"] for p in item["get"].get("parameters", [])}
    assert {"run_id", "limit", "cursor", "states"} <= names, sorted(names)
    # Summary-only is the orchestrator's to enforce; what this door must not do is promise an
    # untyped answer. **A `content` key is not a type**: `{"content": {}}` would satisfy a check
    # for its presence, so this names the media type and the schema it must reference.
    answer = item["get"]["responses"]["200"]["content"]["application/json"]
    assert answer["schema"]["$ref"].endswith("/RunOperationPage"), answer["schema"]


def test_openapi_contains_every_m09_public_operation(document: dict) -> None:  # type: ignore[type-arg]
    """Every phase 2 row of M09 section 3, and phase 4's form answer, is in the one document
    (Ruling I3), at the method and path the table gives it, and typed rather than declared bare.

    The two box rows the contract marks *phase 4* are asserted **absent**.
    """
    paths = document["paths"]
    assert {op for _, _, op in ORCHESTRATOR_OPERATIONS} == {
        op for _, _, op in M09_PUBLIC_OPERATIONS
    }
    for method, path, operation_id in M09_PUBLIC_OPERATIONS:
        item = paths.get(f"/v1{path}")
        assert item is not None, f"/v1{path} is not in the document"
        operation = item.get(method.lower())
        assert operation is not None, f"{method} /v1{path} is not in the document"
        assert operation["operationId"] == operation_id
        # Typed: a success response that names a schema, not an untyped 200.
        answers = {
            code: body
            for code, body in operation["responses"].items()
            if code.startswith("2") and "content" in body
        }
        assert answers, (operation_id, operation["responses"])
    stream = paths["/v1/runs/{run_id}/events/stream"]["get"]
    assert set(stream["responses"]["200"]["content"]) == {"text/event-stream"}
    assert M09_PHASE_4_OPERATIONS & operation_ids(document) == set()


def test_awaited_is_optional_with_no_default_in_the_start_run_body(document: dict) -> None:  # type: ignore[type-arg]
    """``StartRunBody.awaited`` is optional, nullable and carries **no** ``default``.

    ``oaf-orchestrator`` refuses ``awaited`` on a top-level run: its ``parent_link`` validator
    answers 400 ``request.validation`` on field ``awaited`` whenever ``parent_run_id`` is absent.
    A ``default`` in the document is not a free annotation -- a generated client types a property
    that has one as always-present and sends it on every call, which is how every top-level run
    from the UI arrived with ``awaited: false`` and was refused. So the assertion is on the key's
    absence, not only on ``required``: ``awaited`` already was outside ``required`` while the
    document still shipped the default.
    """
    body = document["components"]["schemas"]["StartRunBody"]
    awaited = body["properties"]["awaited"]
    assert "awaited" not in body.get("required", []), body.get("required")
    assert "default" not in awaited, awaited
    assert awaited["anyOf"] == [{"type": "boolean"}, {"type": "null"}], awaited
    # The optional run fields of M09 section 3 are documented alike; ``test`` keeps its default
    # because the orchestrator accepts it on a run at any depth.
    for name in ("thread_key", "parent_run_id"):
        assert "default" not in body["properties"][name], name


def test_start_run_body_carries_awaited_only_when_the_caller_sends_it() -> None:
    """The model the document is generated from leaves ``awaited`` unset when it is not sent.

    The gateway forwards ``POST /v1/runs`` as bytes, so this is what the document promises rather
    than what one process hands another; the forward itself is asserted in ``tests/m12``.
    """
    from oaf_api.m12_outside_doors.forwarded_orchestrator import StartRunBody

    definition = {"kind": "agent", "id": "agt_1", "version": 1}
    top_level = StartRunBody.model_validate({"definition": definition, "input": {"message": "hi"}})
    assert top_level.awaited is None
    assert "awaited" not in top_level.model_dump(exclude_unset=True)
    child = StartRunBody.model_validate(
        {"definition": definition, "parent_run_id": "run_1", "awaited": True}
    )
    assert child.model_dump(exclude_unset=True)["awaited"] is True


def test_list_runs_filters_by_definition_kind_and_starter(document: dict) -> None:  # type: ignore[type-arg]
    """``listRuns`` offers ``definition_kind`` and ``started_by``, both optional, and each row
    says who started the run.

    The filter is the definition's kind (``agent``, ``workflow`` or ``assistant``), not the run's
    kind: an assistant run has run kind ``agent``, so only ``definition.kind`` tells it apart.
    The values are asserted as the closed set the kernel declares, so a door that widened them to
    a free string would fail here. Every parameter the operation had before is asserted too, so
    adding two cannot pass while dropping one.
    """
    operation = document["paths"]["/v1/runs"]["get"]
    assert operation["operationId"] == "listRuns"
    parameters = {p["name"]: p for p in operation["parameters"]}
    assert {
        "agent_id",
        "workflow_id",
        "trigger_id",
        "status",
        "parent_run_id",
        "started_after",
        "started_before",
        "limit",
        "cursor",
    } <= set(parameters), sorted(parameters)

    kind = parameters["definition_kind"]
    assert kind["in"] == "query" and kind["required"] is False, kind
    kind_values = [
        option["enum"] for option in kind["schema"]["anyOf"] if option.get("type") == "string"
    ]
    assert kind_values == [["agent", "workflow", "assistant"]], kind["schema"]
    assert {"type": "null"} in kind["schema"]["anyOf"], kind["schema"]

    starter = parameters["started_by"]
    assert starter["in"] == "query" and starter["required"] is False, starter
    starter_options = [option for option in starter["schema"]["anyOf"] if option.get("type")]
    assert {"minLength": 1, "type": "string"} in starter_options, starter["schema"]
    assert {"type": "null"} in starter_options, starter["schema"]

    # The row: the same Actor getRun returns in Run.started_by, and always present.
    summary = document["components"]["schemas"]["RunSummary"]
    assert summary["properties"]["started_by"] == {"$ref": "#/components/schemas/Actor"}
    assert "started_by" in summary["required"], summary["required"]
    run = document["components"]["schemas"]["Run"]
    assert run["properties"]["started_by"] == summary["properties"]["started_by"]


def test_only_the_workspace_run_cap_names_a_tenant_among_m09_operations(
    document: dict,  # type: ignore[type-arg]
) -> None:
    """``setWorkspaceRunCap`` names the tenant it caps (R9) and is on the allowlist; taken off
    it, the document's own check refuses it -- so the allowlist is what lets it through."""
    assert "setWorkspaceRunCap" in TENANT_NAMING_OPERATIONS
    refused = problems(document, TENANT_NAMING_OPERATIONS - {"setWorkspaceRunCap"})
    assert refused and all("setWorkspaceRunCap" in line for line in refused), refused


# M11 section 3's table, written out rather than imported for the reason M09's is. The two
# operator inbound-email rows are phase 4's and are listed apart (oaf-api#544).
M11_PUBLIC_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("POST", "/triggers", "createTrigger"),
    ("GET", "/triggers", "listTriggers"),
    ("GET", "/triggers/{trigger_id}", "getTrigger"),
    ("PATCH", "/triggers/{trigger_id}", "updateTrigger"),
    ("DELETE", "/triggers/{trigger_id}", "deleteTrigger"),
    ("POST", "/triggers/{trigger_id}/enable", "enableTrigger"),
    ("POST", "/triggers/{trigger_id}/disable", "disableTrigger"),
    ("POST", "/triggers/{trigger_id}/rotate-secret", "rotateTriggerSecret"),
    ("POST", "/triggers/{trigger_id}/test", "testTrigger"),
    ("GET", "/triggers/{trigger_id}/firings", "listTriggerFirings"),
    ("POST", "/hooks/{hook_token}", "receiveWebhook"),
)
M11_PHASE_4_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("GET", "/operator/inbound-email", "getInboundEmailSettings"),
    ("PUT", "/operator/inbound-email", "updateInboundEmailSettings"),
)


def test_openapi_contains_every_m11_public_operation(document: dict) -> None:  # type: ignore[type-arg]
    """Every M11 section 3 row ``oaf-triggers`` serves is in the one document (P2-G5), at the
    method and path the table gives it; every one but ``deleteTrigger`` (a bare 204) answers a
    typed body. The phase 4 operator inbound-email rows are there too, both answering
    ``InboundEmailSettings``; none of them names a tenant (none is on the allowlist)."""
    paths = document["paths"]
    assert {op for _, _, op in TRIGGER_OPERATIONS} == {op for _, _, op in M11_PUBLIC_OPERATIONS}
    assert set(INBOUND_EMAIL_OPERATIONS) == set(M11_PHASE_4_OPERATIONS)
    for method, path, operation_id in (*M11_PUBLIC_OPERATIONS, *M11_PHASE_4_OPERATIONS):
        item = paths.get(f"/v1{path}")
        assert item is not None, f"/v1{path} is not in the document"
        operation = item.get(method.lower())
        assert operation is not None, f"{method} /v1{path} is not in the document"
        assert operation["operationId"] == operation_id
        answers = {
            code: body
            for code, body in operation["responses"].items()
            if code.startswith("2") and "content" in body
        }
        if operation_id == "deleteTrigger":
            assert "204" in operation["responses"] and not answers
        else:
            assert answers, (operation_id, operation["responses"])
        assert operation_id not in TENANT_NAMING_OPERATIONS
    hook = paths["/v1/hooks/{hook_token}"]["post"]
    assert "202" in hook["responses"] and set(hook["requestBody"]["content"]) == {"*/*"}
    created = document["components"]["schemas"]["TriggerCreated"]["properties"]
    assert set(created) == {"trigger", "secret"}
    settings = paths["/v1/operator/inbound-email"]
    for method in ("get", "put"):
        answer = settings[method]["responses"]["200"]["content"]["application/json"]["schema"]
        assert answer == {"$ref": "#/components/schemas/InboundEmailSettings"}
    assert set(document["components"]["schemas"]["InboundEmailSettings"]["properties"]) == {
        "mail_domain"
    }


def test_buyer_id_and_workspace_id_treated_as_tenant_names() -> None:
    router = APIRouter()

    @router.get("/buyers/{buyer_id}", operation_id="plantedReadBuyer")
    async def read_buyer(buyer_id: str) -> dict[str, str]:
        return {}

    @router.get("/workspaces", operation_id="plantedListWorkspace")
    async def list_workspace(workspace_id: str) -> dict[str, str]:
        return {}

    app = FastAPI()
    app.include_router(router, prefix="/v1")
    found = problems(export_openapi(app), TENANT_NAMING_OPERATIONS)
    for operation in ("plantedReadBuyer", "plantedListWorkspace"):
        assert any(operation in p for p in found), (operation, found)


def test_the_served_document_is_the_checked_in_file() -> None:
    client = TestClient(create_app())
    served = client.get("/v1/openapi.json")
    assert served.status_code == 200 and served.text == checked_in_text("v1")
    assert served.headers["content-type"].startswith("application/json")
    docs = client.get("/v1/docs")
    assert docs.status_code == 200 and "/v1/openapi.json" in docs.text
    assert client.get("/openapi.json").status_code == 404  # FastAPI's own is not served
    assert client.get("/docs").status_code == 404


def _app(*routes: tuple[str, str, str]) -> FastAPI:
    app = FastAPI()
    router = APIRouter()
    for method, path, op in routes:

        async def handler() -> dict[str, str]:
            return {}

        router.add_api_route(path, handler, methods=[method], operation_id=op)
    app.include_router(router, prefix="/v1")
    return app


def test_export_refuses_a_duplicate_operation_id_and_a_path_served_twice() -> None:
    with pytest.raises(DocumentConflict, match="operationId plantedA"):
        export_openapi(_app(("GET", "/a", "plantedA")), _app(("GET", "/b", "plantedA")))
    with pytest.raises(DocumentConflict, match="served by two surfaces"):
        export_openapi(_app(("GET", "/a", "plantedA")), _app(("GET", "/a", "plantedB")))
    merged = export_openapi(_app(("GET", "/a", "plantedA")), _app(("POST", "/a", "plantedB")))
    assert set(merged["paths"]["/v1/a"]) == {"get", "post"}  # the control: two methods merge


def test_export_refuses_one_path_and_method_routed_twice_in_one_app() -> None:
    app = _app(("GET", "/a", "plantedA"), ("GET", "/a", "plantedB"))
    with pytest.raises(DocumentConflict, match="GET /v1/a: two routes"):
        export_openapi(app)


def test_export_refuses_two_routes_that_differ_only_by_a_converter() -> None:
    app = FastAPI()

    @app.get("/v1/items/{item_id:int}", operation_id="plantedByNumber")
    async def by_number(item_id: int) -> dict[str, str]:
        return {}

    @app.get("/v1/items/{item_id}", operation_id="plantedByName")
    async def by_name(item_id: str) -> dict[str, str]:
        return {}

    with pytest.raises(DocumentConflict, match="GET /v1/items/{item_id}: two routes"):
        export_openapi(app)


def test_export_keeps_every_component_section() -> None:
    from fastapi import Depends
    from fastapi.security import HTTPBearer

    app = FastAPI()
    bearer = HTTPBearer()

    @app.get("/v1/secured", operation_id="plantedSecured", dependencies=[Depends(bearer)])
    async def secured() -> dict[str, str]:
        return {}

    document = export_openapi(app)
    assert "HTTPBearer" in document["components"]["securitySchemes"]


def test_export_refuses_two_schemas_under_one_name() -> None:
    def app_with(field_type: type) -> FastAPI:
        model = type("Thing", (BaseModel,), {"__annotations__": {"x": field_type}})
        app = FastAPI()

        async def handler() -> model:  # type: ignore[valid-type]
            raise NotImplementedError

        app.add_api_route(
            "/v1/thing", handler, methods=["GET"], operation_id=f"get{field_type.__name__}"
        )
        return app

    with pytest.raises(DocumentConflict, match="components.schemas.Thing"):
        export_openapi(app_with(int), _route_moved(app_with(str)))


def _route_moved(app: FastAPI) -> FastAPI:
    moved = FastAPI()
    for route in app.routes:
        if getattr(route, "path", "") == "/v1/thing":
            moved.add_api_route(
                "/v1/other",
                route.endpoint,  # type: ignore[attr-defined]
                methods=["GET"],
                operation_id=route.operation_id,  # type: ignore[attr-defined]
            )
    return moved


def test_versions_file_round_trips_and_drives_the_headers() -> None:
    versions = [
        ApiVersionInfo(
            version="v1", released_on=date(2027, 1, 1), successor_released_on=date(2028, 3, 1)
        ),
        ApiVersionInfo(version="v2", released_on=date(2028, 3, 1), successor_released_on=None),
    ]
    text = versions_json(versions)
    assert parse_versions(text, "x") == versions
    served = FileApiVersions(text, "x")
    assert served.response_headers("v1") == {
        "Deprecation": "@1835481600",
        "Sunset": "Thu, 01 Mar 2029 00:00:00 GMT",
    }
    assert served.response_headers("v2") == {}
    for bad in ("{}", "[{}]", '[{"version": "v1", "released": "soon"}]', "not json"):
        with pytest.raises(ValueError, match="not a versions file"):
            parse_versions(bad, "x")


def test_the_shipped_versions_file_lists_no_release_yet() -> None:
    assert parse_versions((checked_in_path("v1").parent / "versions.json").read_text(), "x") == []


# --- typed auth models and the kernel error shape (oaf-api#114) ----------------------------------

_BODILESS = {"logout", "logoutEverywhere", "refreshSession", "getSignInOptions"}
_OPERATIONS = ("get", "put", "post", "delete", "patch")


def _operations(document: dict) -> list[tuple[str, str, dict]]:  # type: ignore[type-arg]
    return [
        (m, p, op)
        for p, item in document["paths"].items()
        for m, op in item.items()
        if m in _OPERATIONS
    ]


def _empty_schemas(node: object) -> int:
    """How many ``schema: {}`` the node carries, however deep."""
    if isinstance(node, dict):
        return sum(
            (1 if k == "schema" and v == {} else 0) + _empty_schemas(v) for k, v in node.items()
        )
    if isinstance(node, list):
        return sum(_empty_schemas(v) for v in node)
    return 0


def test_every_auth_operation_is_typed(document: dict) -> None:  # type: ignore[type-arg]
    by_id = {op["operationId"]: op for _, _, op in _operations(document)}
    for _, path, operation_id in AUTH_OPERATIONS:
        operation = by_id[operation_id]
        assert _empty_schemas(operation) == 0, f"{operation_id} {path} has schema: {{}}"
        has_body = "requestBody" in operation
        expects_body = operation_id not in _BODILESS and operation_id != "handleProviderCallback"
        assert has_body == expects_body, f"{operation_id}: request body declared={has_body}"
        ok = [c for c in operation["responses"] if c.startswith(("2", "3"))]
        assert len(ok) == 1, f"{operation_id}: one success status, got {ok}"


def test_auth_request_and_response_fields_match_m01_section_3(document: dict) -> None:  # type: ignore[type-arg]
    schemas = document["components"]["schemas"]

    def fields(name: str) -> tuple[set[str], set[str]]:
        schema = schemas[name]
        return set(schema["properties"]), set(schema.get("required", []))

    assert fields("MembershipRef") == ({"membership_id"}, {"membership_id"})
    assert fields("StepUpRequest") == ({"code"}, {"code"})
    assert fields("CompleteLoginRequest") == ({"code", "verifier"}, {"code", "verifier"})
    assert fields("SecondFactorRequest") == ({"attempt_id", "code"}, {"attempt_id", "code"})
    assert fields("AccessToken") == ({"access_token", "expires_at"}, {"access_token", "expires_at"})
    assert fields("SignUpRequest")[0] == {
        "email",
        "password",
        "name",
        "language",
        "invitation_token",
    }
    assert "invitation_token" not in fields("SignUpRequest")[1]
    assert fields("SignInOptions")[0] == {"methods", "sign_up"}
    assert schemas["StartRedirectLoginRequest"]["properties"]["provider"]["enum"] == [
        "google",
        "microsoft",
        "oidc",
    ]
    by_id = {op["operationId"]: op for _, _, op in _operations(document)}
    for operation_id in ("stepUp", "logout", "logoutEverywhere", "confirmPasswordReset"):
        assert "204" in by_id[operation_id]["responses"]
    assert {"202"} & set(by_id["signUp"]["responses"]) and "202" in by_id["requestPasswordReset"][
        "responses"
    ]
    assert "302" in by_id["handleProviderCallback"]["responses"]


def test_the_served_access_token_has_the_documented_fields(document: dict) -> None:  # type: ignore[type-arg]
    from oaf_api.m01_identity.routes_auth import AccessToken as Served

    served = Served.model_json_schema()
    assert set(served["properties"]) == set(
        document["components"]["schemas"]["AccessToken"]["properties"]
    )


def test_every_operation_declares_the_kernel_error_shape(document: dict) -> None:  # type: ignore[type-arg]
    ref = {"$ref": "#/components/schemas/ErrorResponse"}
    for method, path, operation in _operations(document):
        where = f"{method.upper()} {path}"
        assert operation["responses"]["default"]["content"]["application/json"]["schema"] == ref, (
            where
        )
        if "422" in operation["responses"]:
            assert operation["responses"]["422"]["content"]["application/json"]["schema"] == ref, (
                where
            )
    schemas = document["components"]["schemas"]
    assert "HTTPValidationError" not in schemas and "ValidationError" not in schemas
    assert "HTTPValidationError" not in json.dumps(document)


def test_the_error_component_matches_what_the_kernel_renders(document: dict) -> None:  # type: ignore[type-arg]
    from oaf_kernel.errors import error_body

    rendered = error_body("request.validation", language="en", request_id="req_x", details={"a": 1})
    schemas = document["components"]["schemas"]
    assert set(schemas["ErrorResponse"]["properties"]) == set(rendered) == {"error"}
    assert set(schemas["ErrorBody"]["properties"]) == set(rendered["error"])
    assert set(schemas["ErrorBody"]["required"]) == set(rendered["error"])


def test_a_real_validation_failure_answers_in_the_documented_shape(document: dict) -> None:  # type: ignore[type-arg]
    """The 422 the kernel handler renders for a bad body carries exactly the documented keys."""
    from oaf_kernel.errors import install_error_handler

    app = FastAPI()
    install_error_handler(app)

    class Body(BaseModel):
        code: str

    @app.post("/x")
    async def route(body: Body) -> None: ...

    response = TestClient(app).post("/x", json={})
    assert response.status_code == 422
    body = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == set(document["components"]["schemas"]["ErrorBody"]["properties"])
    assert body["error"]["code"] == "request.validation"


def test_the_door_accepts_the_proposed_call_and_publishes_it(document: dict) -> None:
    """**The fourth implementer.** This door re-declares `beginOperation`'s body instead of using
    the kernel's `OperationIntent`, and it is `extra="forbid"`.

    So `proposed_call` -- which the kernel, the orchestrator and the engine all knew -- would have
    been **refused here**, and every write/act call would have failed on its first write for a
    reason in neither the engine nor the orchestrator. Three repositories were enumerated for the
    rollout and this one was not, because a door that re-declares a shape is invisible to anyone
    grepping for the contract type.

    Asserted on the **published document** rather than on the model: the document is what a box is
    written against, and a field the model accepts but the schema does not name is a field no
    caller knows it may send.
    """
    body = document["paths"]["/v1/runs/{run_id}/operations"]["post"]["requestBody"]
    ref = body["content"]["application/json"]["schema"]["$ref"]
    name = ref.rsplit("/", 1)[-1]
    schema = document["components"]["schemas"][name]
    assert "proposed_call" in schema["properties"], sorted(schema["properties"])
    # Optional, because an engine that does not send it must still be accepted -- the rollout has
    # the orchestrator and this door accepting before any engine emits.
    assert "proposed_call" not in schema.get("required", []), schema.get("required")
    # And the five fields it carried before are still required, so widening did not loosen them.
    assert {"step_id", "item_index", "tool", "fencing", "args_digest"} <= set(
        schema.get("required", [])
    ), schema.get("required")


def test_the_operations_page_still_withholds_the_call(document: dict) -> None:
    """The outbound half, which the kernel bump fixes for free and which must stay fixed.

    `RunOperationPage` is `Page[LedgerEntry]`, so its items gain the field with the kernel -- and
    the kernel's own `ListRunOperationsResponse` validator refuses a page carrying one, because a
    proposed call is model-generated text about to be executed and so outside content, exactly as
    a ledger result is. A box reads one by key instead.
    """
    item = document["paths"]["/v1/runs/{run_id}/operations/{key}"]["get"]
    assert item["operationId"] == "getOperation"
    ref = item["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    entry = document["components"]["schemas"][ref.rsplit("/", 1)[-1]]
    assert "proposed_call" in entry["properties"], sorted(entry["properties"])


def test_a_pending_action_publishes_the_call_it_gates_as_optional_text(document: dict) -> None:
    """OpenAgenticFramework#27. Optional, because every reader that may not see the arguments (a
    list, an approval link, a run, a run that keeps only summaries) is sent an action without it.
    The arguments are text, so a client can show a long number with every digit it was sent."""
    action = document["components"]["schemas"]["PendingAction"]
    assert {"$ref": "#/components/schemas/ApprovalCall"} in (
        action["properties"]["proposed_call"]["anyOf"]
    )
    assert "proposed_call" not in action["required"] and "subject" in action["required"]
    call = document["components"]["schemas"]["ApprovalCall"]
    assert call["properties"]["arguments"]["type"] == "string"
    assert set(call["required"]) == {"tool_id", "schema_version", "arguments", "args_digest"}


def test_web_access_mode_is_required_and_closed(document: dict) -> None:  # type: ignore[type-arg]
    """OpenAgenticFramework#55: no default, so a generated client never sends a mode it was not
    given, and only the four modes."""
    schema = document["components"]["schemas"]["WebAccessSettings"]
    assert schema["required"] == ["mode"]
    mode = schema["properties"]["mode"]
    assert "default" not in mode
    assert sorted(mode["enum"]) == ["any_public", "ask", "listed_only", "none"]
    for method in ("get", "put"):
        operation = document["paths"]["/v1/settings/web-access"][method]
        answer = operation["responses"]["200"]["content"]["application/json"]["schema"]
        assert answer == {"$ref": "#/components/schemas/WebAccessSettings"}, method


def _body_schema(document: dict, path: str) -> dict:  # type: ignore[type-arg]
    ref = document["paths"][path]["post"]["requestBody"]["content"]["application/json"]["schema"]
    return document["components"]["schemas"][ref["$ref"].rsplit("/", 1)[-1]]  # type: ignore[no-any-return]


def test_approve_takes_a_host_scope_and_reject_does_not(document: dict) -> None:  # type: ignore[type-arg]
    approve = _body_schema(document, "/v1/pending-actions/{action_id}/approve")
    reject = _body_schema(document, "/v1/pending-actions/{action_id}/reject")
    scope = approve["properties"]["host_scope"]
    enum = next(option["enum"] for option in scope["anyOf"] if "enum" in option)
    assert sorted(enum) == ["always", "once"]
    assert "host_scope" not in reject["properties"]
