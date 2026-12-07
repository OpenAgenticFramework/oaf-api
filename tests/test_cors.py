# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import json
import logging
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from oaf_api.app import _deployment, create_app
from oaf_api.m03_vault import masking
from oaf_api.m17_setup.service import DeploymentOrigins
from oaf_api.settings import Settings


def _app(settings: Settings | None = None) -> FastAPI:
    """An app whose admitted origins need no database.

    CORS admits the origins **M17 records**, and M17 reads them from the database (oaf-api#18).
    These tests are about the CORS headers and run with no database at all, so the origin source
    here is the reader that answers from this process's own configuration -- the same answer an
    install gives before setup has recorded anything. Left as the database-backed reader, every
    assertion below would fail for one reason: a failed read admits no origin, so there are no
    CORS headers to check.
    """
    settings = settings or Settings()
    app = create_app(settings)
    app.state.gateway.setup = DeploymentOrigins(_deployment(settings))
    return app


@pytest.fixture
def client() -> TestClient:
    return TestClient(_app())


def test_allowed_origin_gets_cors_headers(client: TestClient) -> None:
    r = client.get("/healthz", headers={"Origin": "http://localhost:8080"})
    assert r.headers["access-control-allow-origin"] == "http://localhost:8080"
    # Credentials are allowed cross-origin only on /v1/auth/* (M12 section 2a point 4).
    assert "access-control-allow-credentials" not in r.headers
    exposed = {h.strip().lower() for h in r.headers["access-control-expose-headers"].split(",")}
    assert exposed == {"deprecation", "etag", "retry-after", "sunset", "x-request-id"}


def test_unknown_origin_gets_no_cors_headers(client: TestClient) -> None:
    r = client.get("/healthz", headers={"Origin": "http://evil.test"})
    assert "access-control-allow-origin" not in r.headers


def test_lookalike_origin_gets_no_cors_headers(client: TestClient) -> None:
    r = client.get("/healthz", headers={"Origin": "http://localhost:8080.evil.test"})
    assert "access-control-allow-origin" not in r.headers


def test_preflight_from_disallowed_origin_gets_no_cors_headers(client: TestClient) -> None:
    r = client.options(
        "/healthz",
        headers={"Origin": "http://evil.test", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in r.headers


def test_wildcard_origin_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(allowed_origins=["*"])


def test_preflight_from_allowed_origin(client: TestClient) -> None:
    r = client.options(
        "/healthz",
        headers={"Origin": "http://localhost:8080", "Access-Control-Request-Method": "POST"},
    )
    assert r.status_code == 204
    assert r.headers["access-control-allow-origin"] == "http://localhost:8080"
    allowed = {h.strip().lower() for h in r.headers["access-control-allow-headers"].split(",")}
    # The UI's writes: If-Match on PATCH and publish, Idempotency-Key on POST /v1/runs.
    assert {"if-match", "idempotency-key"} <= allowed


def test_error_response_from_allowed_origin_has_cors_headers() -> None:
    app = _app(Settings(database_url="postgresql://x@127.0.0.1:1/none"))
    r = TestClient(app).get("/readyz", headers={"Origin": "http://localhost:8080"})
    assert r.status_code == 503
    assert r.headers["access-control-allow-origin"] == "http://localhost:8080"
    assert r.json()["error"]["code"] == "platform.database_unreachable"


def test_unhandled_error_is_logged_with_traceback(caplog: pytest.LogCaptureFixture) -> None:
    app = _app()

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("boom-marker")

    with caplog.at_level(logging.ERROR):
        r = TestClient(app, raise_server_exceptions=False).get("/boom")
    assert r.status_code == 500
    records = [x for x in caplog.records if x.getMessage() == "unhandled error"]
    assert records
    # The process masks every record as it is made (oaf-api#205), which formats the traceback into
    # ``exc_text`` and drops ``exc_info``: the traceback is on the record as the text a handler
    # writes.
    assert records[0].exc_info is None
    assert records[0].exc_text and "Traceback (most recent call last)" in records[0].exc_text
    assert "RuntimeError: boom-marker" in records[0].exc_text
    assert "RuntimeError: boom-marker" in caplog.text


def test_unhandled_error_keeps_its_traceback_under_log_masking(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # M3's masking filter replaces exc_info with a masked exc_text (ADR 0016 point 9); the
    # traceback must still reach the formatted line, not only the record (oaf-api#150).
    app = _app()

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("boom-marker")

    masking.install_masking(caplog.handler)
    try:
        with caplog.at_level(logging.ERROR):
            r = TestClient(app, raise_server_exceptions=False).get("/boom")
    finally:
        caplog.handler.removeFilter(masking.MASK)
    assert r.status_code == 500
    records = [x for x in caplog.records if x.getMessage() == "unhandled error"]
    assert records and records[0].exc_info is None  # the filter really ran
    assert "Traceback (most recent call last)" in caplog.text
    assert "RuntimeError: boom-marker" in caplog.text


def test_unhandled_error_from_allowed_origin_has_cors_headers() -> None:
    app = _app()

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("boom")

    r = TestClient(app, raise_server_exceptions=False).get(
        "/boom", headers={"Origin": "http://localhost:8080"}
    )
    assert r.status_code == 500
    assert r.headers["access-control-allow-origin"] == "http://localhost:8080"


# Every request header the UI sends cross-origin (oaf-api#605). The UI's API client is generated
# from ``openapi/v1.json`` (oaf-ui ``gen:api``), so every header parameter in that document is a
# header the UI may send; the rest the client sets itself, outside the document: ``Authorization``
# and ``X-OAF-Auth`` (``src/api/session.ts``), ``Content-Type: application/json`` on every JSON
# body, ``Idempotency-Key`` on ``POST /v1/runs`` (``src/screens/m06/Chat.tsx``) and
# ``Last-Event-ID`` on a resumed stream (``src/api/sse.ts``). A new header parameter in the document
# fails here rather than in a browser; a header the client starts setting by hand has to be added to
# ``_UI_CLIENT_HEADERS``.
_UI_CLIENT_HEADERS = (
    "Authorization",
    "Content-Type",
    "Idempotency-Key",
    "Last-Event-ID",
    "X-OAF-Auth",
)
# Headers a browser sends without a preflight (the Fetch standard's CORS-safelisted request
# headers, for the values the UI sends): they never need to be in the allowed list.
_SAFELISTED = {"accept", "accept-language", "content-language", "range"}


def _document_headers() -> list[tuple[str, str, str]]:
    document = json.loads((Path(__file__).parents[1] / "openapi" / "v1.json").read_text())
    found: list[tuple[str, str, str]] = []
    for path, operations in document["paths"].items():
        for method, operation in operations.items():
            if not isinstance(operation, dict):
                continue
            for parameter in operation.get("parameters", []):
                if "$ref" in parameter:
                    name = parameter["$ref"].split("/")[-1]
                    parameter = document["components"]["parameters"][name]
                if parameter.get("in") == "header" and parameter["name"].lower() not in _SAFELISTED:
                    found.append((method.upper(), path, parameter["name"]))
    return found


_DOCUMENT_HEADERS = _document_headers()


def _preflight_allows(client: TestClient, method: str, path: str, header: str) -> bool:
    r = client.options(
        path,
        headers={
            "Origin": "http://localhost:8080",
            "Access-Control-Request-Method": method,
            "Access-Control-Request-Headers": header.lower(),
        },
    )
    assert r.status_code == 204, (method, path, r.status_code)
    assert r.headers["access-control-allow-origin"] == "http://localhost:8080"
    allowed = {h.strip().lower() for h in r.headers["access-control-allow-headers"].split(",")}
    methods = {m.strip() for m in r.headers["access-control-allow-methods"].split(",")}
    # The UI sends ``credentials: "include"`` on /v1/auth/* only, and a credentialed request's
    # preflight is refused without this header (M12 section 2a point 4).
    credentials = r.headers.get("access-control-allow-credentials")
    assert credentials == ("true" if path.startswith("/v1/auth/") else None), (path, credentials)
    return header.lower() in allowed and method in methods


def test_the_document_has_the_conditional_headers() -> None:
    # Guards the enumeration below: an empty or mis-parsed document would make it pass vacuously.
    names = {name.lower() for _, _, name in _DOCUMENT_HEADERS}
    assert {"if-match", "if-none-match", "authorization", "last-event-id"} <= names
    assert ("GET", "/v1/agents/{agent_id}", "if-none-match") in {
        (m, p, n.lower()) for m, p, n in _DOCUMENT_HEADERS
    }


@pytest.mark.parametrize(("method", "path", "header"), _DOCUMENT_HEADERS)
def test_preflight_allows_every_header_parameter_of_the_document(
    client: TestClient, method: str, path: str, header: str
) -> None:
    assert _preflight_allows(client, method, path, header), (method, path, header)


@pytest.mark.parametrize("header", _UI_CLIENT_HEADERS)
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/v1/agents/agt_x"),
        ("PATCH", "/v1/agents/agt_x"),
        ("POST", "/v1/runs"),
        ("POST", "/v1/auth/login/password"),
        ("GET", "/v1/runs/run_x/events/stream"),
    ],
)
def test_preflight_allows_every_header_the_ui_client_sets(
    client: TestClient, method: str, path: str, header: str
) -> None:
    assert _preflight_allows(client, method, path, header), (method, path, header)
