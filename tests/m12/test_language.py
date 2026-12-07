# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Review focus 3: a Spanish browser sending a regional tag gets Spanish messages."""

import pytest
from fastapi.testclient import TestClient
from oaf_kernel.errors import load_messages

from oaf_api.app import create_app


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


def test_regional_spanish_tag_gets_spanish_messages(client: TestClient) -> None:
    for tag in ("es-CL,es;q=0.9", "es-419", "es-MX"):
        r = client.get("/v1/does-not-exist", headers={"Accept-Language": tag})
        assert r.json()["error"]["message"] == load_messages("es")["request.not_found"]


def test_other_languages_get_english_messages(client: TestClient) -> None:
    for tag in ("fr-FR", "en-GB", ""):
        r = client.get("/v1/does-not-exist", headers={"Accept-Language": tag})
        assert r.json()["error"]["message"] == load_messages("en")["request.not_found"]
