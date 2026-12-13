# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every starter against the steps and tools this release ships, and the table code
(oaf-api#100)."""

import csv
import io
from typing import Any

import pytest
from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from oaf_kernel.contracts.m08_workflows import WorkflowGraph
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.workflows.graph import validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

from oaf_api.m06_agents.types import AgentModelChoice
from oaf_api.starters.service import STARTERS
from oaf_api.starters.table import table_source
from oaf_api.starters.types import Built, Language
from oaf_api.starters.values import check_values
from tests.starters.shipped import shipped_tools
from tests.starters.test_newsletter import VALUES as NEWSLETTER_VALUES

MODEL = AgentModelChoice(provider_id="prv_1", model_name="m")
PAGES = ["https://example.com/a", "https://www.example.org/"]
VALUES: dict[str, dict[str, Any]] = {
    "newsletter": NEWSLETTER_VALUES,
    "competitor-watch": {
        "name": "Rivals",
        "pages": PAGES,
        "send_at": "07:30",
        "time_zone": "America/Santiago",
        "to": ["ana@example.com"],
        "connection_id": "conn_1",
    },
    "website-to-csv": {"name": "Shop", "pages": PAGES, "columns": ["Título {x}", "price"]},
    "lead-research": {
        "name": "Leads",
        "sites": PAGES,
        "offer": "Boxes for {small} shops",
        "good_fit": ["Sells online", "Ships parcels"],
    },
    "lead-finder": {
        "name": "Dentists",
        "business": "dentists {near} us",
        "cities": ["Austin, Texas", "Valparaíso, Chile"],
        "connection_id": "conn_1",
    },
    "market-research": {
        "name": "Dog food",
        "market": "dog food {at} home __PLACE__",
        "place": "Santiago, Chile",
        "search_id": "conn_2",
        "to": ["ana@example.com"],
        "connection_id": "conn_1",
    },
    "seo-check": {"name": "Our site", "pages": PAGES},
    "answers-from-documents": {"name": "Help desk", "about": "returns {and} manuals"},
}
SPECS = {spec.starter.slug: spec for spec in STARTERS}


def built(slug: str, language: Language = "en", **change: Any) -> Built:
    spec = SPECS[slug]
    checked = check_values(spec.starter, {**VALUES[slug], **change})
    kinds = {f.name: f.connection_kinds[0] for f in spec.starter.fields if f.connection_kinds}
    return spec.build(checked, kinds, MODEL, language, None)


def graph_of(made: Built) -> WorkflowGraph:
    assert made.graph is not None
    return made.graph({key: f"agt_{n}" for n, key in enumerate(made.agents)})


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("slug", sorted(SPECS))
def test_it_fits_the_steps_and_tools_we_ship(slug: str, language: Language) -> None:
    made = built(slug, language)
    tools = {tool.tool_id: tool for tool in shipped_tools()}
    assert (made.graph is not None) == (SPECS[slug].starter.kind == "workflow")
    if made.graph is not None:
        assert validate(graph_of(made), CATALOGUE_V1, library=CelExpressionLibrary()) == []
    for agent in made.agents.values():
        for choice in agent.change.tools or []:
            # No approval is waited for and no account is needed, so the first run just works.
            assert tools[choice.tool_id].effect == "read"
            assert tools[choice.tool_id].connection_kind is None
        if agent.change.output_schema is not None:
            Draft202012Validator.check_schema(agent.change.output_schema)


@pytest.mark.parametrize("slug", sorted(SPECS))
def test_the_persons_words_reach_the_agent_whole(slug: str) -> None:
    said = str([a.change.model_dump() for a in built(slug).agents.values()])
    for key, value in VALUES[slug].items():
        if key in ("offer", "about"):
            assert value in said
        if key in ("good_fit", "columns"):
            assert all(entry in said for entry in value)


@pytest.mark.parametrize("slug", ["website-to-csv", "lead-research", "seo-check"])
def test_the_agent_may_open_only_the_listed_sites(slug: str) -> None:
    (agent,) = built(slug).agents.values()
    assert agent.change.allowed_hosts == [
        "example.com",
        "www.example.com",
        "www.example.org",
        "example.org",
    ]


@pytest.mark.parametrize("slug", ["seo-check", "answers-from-documents"])
def test_an_agent_of_its_own_can_be_chatted_with(slug: str) -> None:
    (agent,) = built(slug).agents.values()
    assert agent.change.memory is not None and agent.change.memory.conversation


def test_twenty_sites_stay_inside_an_agents_limit() -> None:
    sites = [f"https://s{n}.example.com/" for n in range(20)]
    (agent,) = built("lead-research", sites=sites).agents.values()
    assert len(agent.change.allowed_hosts or []) == 40


def test_the_documents_agent_says_what_to_do_before_publishing() -> None:
    told = {slug for slug, spec in SPECS.items() if spec.starter.before_publish is not None}
    assert told == {"answers-from-documents"}


# --- the table step's code ------------------------------------------------------------------

COLUMNS = [("c1", "Title"), ("c2", "Price")]


def table(*items: dict[str, Any] | None, **more: Any) -> list[list[str]]:
    scope: dict[str, Any] = {}
    exec(table_source(PAGES, more.pop("columns", COLUMNS), "en", **more), scope)
    (out,) = scope["run"]([{"answer": "", "data": item} for item in items])
    assert out["text"].startswith("﻿")
    return list(csv.reader(io.StringIO(out["text"][1:])))


def page(address: str, *rows: tuple[str, str]) -> dict[str, Any]:
    items = [{"c1": title, "c2": price} for title, price in rows]
    return {"page": address, "read": True, "items": items}


def test_commas_quotes_and_lines_stay_in_their_cell() -> None:
    found = table(page(PAGES[0], ('1,000 "Places"\nto see', "£5")), page(PAGES[1], ("B", "")))
    assert found == [
        ["Title", "Price", "Page"],
        ['1,000 "Places"\nto see', "£5", PAGES[0]],
        ["B", "", PAGES[1]],
    ]


def test_a_row_on_two_pages_is_kept_once_and_an_empty_one_dropped() -> None:
    found = table(page(PAGES[0], ("A", "1"), ("", "")), page(PAGES[1], ("A", "1")))
    assert found[1:] == [["A", "1", PAGES[0]]]


@pytest.mark.parametrize("missing", [None, {"page": PAGES[1], "read": False, "items": []}])
def test_a_page_that_failed_is_named(missing: dict[str, Any] | None) -> None:
    found = table(page(PAGES[0], ("A", "1")), missing)
    assert found[-1] == ["(this page could not be read)", "", PAGES[1]]


@pytest.mark.parametrize("said", ["https://www.example.org", "http://Example.org/", "example.org"])
def test_an_address_the_agent_changed_is_still_the_same_page(said: str) -> None:
    found = table(page(PAGES[0], ("A", "1")), page(said, ("B", "2")))
    assert found[1:] == [["A", "1", PAGES[0]], ["B", "2", PAGES[1]]]


def test_no_page_read_fails_the_run() -> None:
    with pytest.raises(ValueError, match="none of the pages"):
        table(None, {"page": PAGES[1], "read": False, "items": []})


@pytest.mark.parametrize(
    ("given", "shown"),
    [
        ('=HYPERLINK("x")', '\'=HYPERLINK("x")'),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("+A1+1", "'+A1+1"),
        ("-12.5%", "-12.5%"),
        ("+56 9 1234-5678", "+56 9 1234-5678"),
    ],
)
def test_a_formula_is_kept_as_text(given: str, shown: str) -> None:
    assert table(page(PAGES[0], (given, "1")), page(PAGES[1]))[1][0] == shown


def test_the_best_fit_comes_first_whatever_the_score_is_sent_as() -> None:
    rows = [{"fit": 2}, {"fit": "9"}, {"fit": "high"}, {"fit": 5}, "not a row"]
    data = {"page": PAGES[0], "read": True, "items": rows}
    found = table(data, page(PAGES[1]), columns=[("fit", "Fit")], best_first="fit")
    assert [r[0] for r in found[1:]] == ["9", "5", "2", "high"]


def test_the_persons_words_never_become_code_or_a_formula() -> None:
    pages = ["https://example.com/?q=__COLUMNS__", "https://example.com/'+__PAGE__"]
    scope: dict[str, Any] = {}
    exec(table_source(pages, [("c1", "=A1 __UNREAD__")], "es"), scope)
    assert scope["PAGES"] == pages
    (out,) = scope["run"]([{"data": page(pages[0], ("A", ""))}, {"data": page(pages[1])}])
    assert out["text"].splitlines()[0] == "\ufeff'=A1 __UNREAD__,Página"
