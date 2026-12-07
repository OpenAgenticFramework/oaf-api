# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

import pytest
from fastapi.testclient import TestClient
from oaf_kernel.openapi_rules import TENANT_NAMING_OPERATIONS, check_openapi

from oaf_api.app import create_app
from oaf_api.settings import Settings


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


def test_healthz_reports_version_and_commit(client: TestClient) -> None:
    r = client.get("/healthz")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["commit"] == "dev"
    assert body["version"]


def test_readyz_fails_cleanly_without_database() -> None:
    app = create_app(Settings(database_url="postgresql://x@127.0.0.1:1/none"))
    r = TestClient(app).get("/readyz")
    assert r.status_code == 503
    error = r.json()["error"]
    assert error["code"] == "platform.database_unreachable"
    assert error["message_key"] == "errors.platform.database_unreachable"
    assert error["details"] == {}
    assert error["request_id"]


def test_app_openapi_is_clean() -> None:
    """Checked against the kernel's allowlist, not a set written here.

    The hand-written ``{"createBuyerTenant"}`` was right while that was the only tenant-naming
    operation this app served. M2's routes (oaf-api#123) add five more, and a set maintained here
    would have to be widened by hand every time -- which is the same edit as relaxing the check,
    made for the same reason, and indistinguishable from it afterwards.
    ``TENANT_NAMING_OPERATIONS`` is the allowlist ruling R9 refers to, and
    ``scripts/export_openapi.py`` already checks the document against exactly it.
    """
    assert check_openapi(create_app().openapi(), allow=TENANT_NAMING_OPERATIONS) == []
