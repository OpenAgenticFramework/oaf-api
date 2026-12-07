# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``listModels``' document (contract M04, amended 2026-11-28, OpenAgenticFramework#653): the
response is additive, so a client of the earlier one still reads it."""

from typing import Any

from oaf_api.m12_outside_doors.openapi_document import generated


def _schema(name: str) -> dict[str, Any]:
    found: dict[str, Any] = generated("v1")["components"]["schemas"][name]
    return found


def _types(prop: dict[str, Any]) -> set[str]:
    return {o.get("type") or o["$ref"].rsplit("/", 1)[1] for o in prop.get("anyOf", [prop])}


#: The response before the amendment, copied from the document it was served with.
PAGE = {"items": {"array"}, "next_cursor": {"string", "null"}}
ITEM = {
    "provider_id": {"string", "null"},
    "model_name": {"string"},
    "capabilities": {"ModelCapabilities"},
    "context_window": {"integer", "null"},
    "embedding_dimensions": {"integer", "null"},
    "price_per_input_token": {"string", "null"},
    "price_per_output_token": {"string", "null"},
    "price_per_cached_token": {"string", "null"},
}


def test_list_models_response_is_additive() -> None:
    operation = generated("v1")["paths"]["/v1/models"]["get"]
    answer = operation["responses"]["200"]["content"]["application/json"]["schema"]
    assert answer["$ref"].endswith("/ModelList")
    for name, before, required in (
        ("ModelList", PAGE, ["items"]),
        ("ListedModel", ITEM, ["model_name"]),
    ):
        schema = _schema(name)
        assert {k: _types(schema["properties"][k]) for k in before} == before, name
        assert schema["required"] == required, name
        added = set(schema["properties"]) - set(before)
        assert added == (
            {"reference", "empty_because"}
            if name == "ModelList"
            else {"provider_name", "provider_status"}
        )
        for field in added:
            assert "null" in _types(schema["properties"][field]), field
    items = _schema("ModelList")["properties"]["items"]["items"]
    assert items["$ref"].endswith("/ListedModel")
    # The per-provider routes keep the page they had.
    for path, verb in (
        ("/v1/providers/{provider_id}/models", "get"),
        ("/v1/providers/{provider_id}/models/refresh", "post"),
    ):
        route = generated("v1")["paths"][path][verb]
        kept = route["responses"]["200"]["content"]["application/json"]["schema"]
        assert kept["$ref"].endswith("/ModelPage"), path
    assert set(_schema("ModelPage")["properties"]) == set(PAGE)
    assert set(_schema("ModelInfo")["properties"]) == set(ITEM)


def test_every_list_models_parameter_is_optional() -> None:
    parameters = generated("v1")["paths"]["/v1/models"]["get"]["parameters"]
    assert {p["name"] for p in parameters if p["in"] == "query"} == {
        "capability",
        "cheaper_than_model_name",
        "cheaper_than_provider_id",
        "cursor",
        "limit",
        "model_name",
        "order",
        "provider_id",
        "q",
    }
    assert not [p["name"] for p in parameters if p["in"] == "query" and p.get("required")]
