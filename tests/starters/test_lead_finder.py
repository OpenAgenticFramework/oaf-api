# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The lead finder's steps (oaf-api#110). The places are shaped as the service's own API document
shows them."""

import csv
import io
import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from oaf_kernel.contracts.m10_runner import AllowedRequest

from oaf_api.m05_tools.types import NewConnectionLimit
from oaf_api.starters.lead_finder import SERVICE
from oaf_api.starters.lead_finder_kinds import KINDS
from oaf_api.starters.types import Language
from tests.starters.test_shipped_starters import VALUES, built, graph_of

CITIES = VALUES["lead-finder"]["cities"]


def step(name: str, items: list[dict[str, Any]], language: Language = "en") -> list[Any]:
    graph = graph_of(built("lead-finder", language))
    source = next(n for n in graph.nodes if n.id == name).settings["source"]
    scope: dict[str, Any] = {}
    exec(source, scope)
    made: list[Any] = scope["run"](items)
    return made


def said(body: Any, status: int = 200, truncated: bool = False) -> dict[str, Any]:
    text = body if isinstance(body, str) else json.dumps(body)
    return {"status": status, "headers": {}, "body": text, "truncated": truncated}


def place(name: str | None, **more: Any) -> dict[str, Any]:
    known = {
        "name": name,
        "place_id": f"id-{name}",
        "categories": [
            "healthcare",
            "healthcare.dentist",
            "wheelchair.yes",
            "internet_access.free",
        ],
        "formatted": f"{name}, 1 Main St",
        "city": "Austin",
        "country": "United States",
    }
    return {"type": "Feature", "properties": {**known, **more}}


def table(*places: dict[str, Any], language: Language = "en") -> list[list[str]]:
    (out,) = step("table", [said({"features": list(places)})], language)
    assert out["text"].startswith("﻿")
    return list(csv.reader(io.StringIO(out["text"][1:])))


def test_every_kind_is_one_the_service_could_list() -> None:
    assert len(set(KINDS)) == len(KINDS) > 300
    assert {"healthcare.dentist", "catering.restaurant.italian", "office.lawyer"} <= set(KINDS)


@pytest.mark.parametrize(
    ("answer", "chosen"),
    [
        (
            "healthcare.dentist, healthcare.dentist.orthodontics",
            "healthcare.dentist,healthcare.dentist.orthodontics",
        ),
        ("The closest is `Healthcare.Dentist`.", "healthcare.dentist"),
        ("healthcare.dentist, healthcare.unicorn, healthcare.dentist", "healthcare.dentist"),
    ],
)
def test_only_kinds_that_exist_are_searched(answer: str, chosen: str) -> None:
    made = step("look", [{"answer": answer}])
    assert [item["categories"] for item in made] == [chosen, chosen]
    assert [parse_qs(urlsplit(i["path"]).query)["text"] for i in made] == [[c] for c in CITIES]


def test_a_kind_nobody_knows_stops_the_run_and_says_so() -> None:
    with pytest.raises(ValueError, match=r"try other words: dentists \{near\} us"):
        step("look", [{"answer": "none"}])


def test_every_request_is_one_the_new_connection_allows() -> None:
    limits = [NewConnectionLimit(**limit.model_dump()) for limit in SERVICE.limits]
    allowed = [
        AllowedRequest(method=x.method, path=x.path, query_keys=frozenset(x.query_keys))
        for x in limits
    ]
    found = said({"results": [{"place_id": "51ab"}]})
    paths = [i["path"] for i in step("look", [{"answer": "healthcare.dentist"}])]
    paths += [i["path"] + "healthcare.dentist" for i in step("pages", [found, found])]
    assert len(paths) == 4
    assert all("limit=125&" in path for path in paths[2:])
    for path in paths:
        asked = urlsplit(path)
        query = [(k, v) for k, vs in parse_qs(asked.query).items() for v in vs]
        assert any(entry.admits("GET", asked.path, query) for entry in allowed), path
    # The connection's test is its first request, which must work with no query.
    assert SERVICE.limits[0].query_keys == ()


def test_a_city_that_is_not_found_is_named() -> None:
    with pytest.raises(ValueError, match="add its country: Valparaíso, Chile"):
        step("pages", [said({"results": [{"place_id": "51ab"}]}), said({"results": []})])


@pytest.mark.parametrize("name", ["pages", "table"])
@pytest.mark.parametrize(
    ("status", "why"), [(401, "refused the key"), (429, "no searches left"), (500, "error: 500")]
)
def test_an_error_of_the_service_is_said_plainly(name: str, status: int, why: str) -> None:
    with pytest.raises(ValueError, match=why):
        step(name, [said({"message": "no"}, status)] * 2)


def test_an_answer_cut_short_is_an_error() -> None:
    with pytest.raises(ValueError, match="answered with an error"):
        step("table", [said('{"features": [', truncated=True)])


def test_a_business_is_copied_from_the_answer() -> None:
    found = table(
        place("Plain"),
        place(
            "Full",
            contact={"phone": "+1-512-555-0100", "email": "a@b.example"},
            website="https://b.example",
        ),
        place(
            "Raw",
            datasource={"raw": {"contact:phone": "+56 32 1234567", "website": "https://c.example"}},
        ),
        place(None),
    )
    assert found[0][:5] == ["Name", "Kind", "Phone", "Email", "Website"]
    assert [r[:5] for r in found[1:]] == [
        ["Full", "dentist", "+1-512-555-0100", "a@b.example", "https://b.example"],
        ["Raw", "dentist", "+56 32 1234567", "", "https://c.example"],
        ["Plain", "dentist", "", "", ""],
    ]
    assert found[1][5:] == [
        "Full, 1 Main St",
        "Austin",
        "United States",
        "© OpenStreetMap contributors, via Geoapify",
    ]


def test_a_business_listed_twice_is_kept_once() -> None:
    assert len(table(place("Full"), place("Full"), place("Other"))) == 3


def test_a_name_that_is_a_formula_is_kept_as_text() -> None:
    assert table(place('=HYPERLINK("x")'))[1][0] == '\'=HYPERLINK("x")'


def test_nothing_found_stops_the_run() -> None:
    with pytest.raises(ValueError, match="no se encontró ningún negocio"):
        table(language="es")
