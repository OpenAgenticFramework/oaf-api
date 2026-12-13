# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The market research steps (oaf-api#118): what is searched, what is kept as a source, and which
facts reach the email."""

import json
from typing import Any

import pytest

from oaf_api.starters.market_research import MOST_SEARCHES, MOST_SOURCES
from oaf_api.starters.types import Language
from tests.starters.test_shipped_starters import VALUES, built, graph_of


def step(name: str, items: list[dict[str, Any]], language: Language = "en") -> list[Any]:
    graph = graph_of(built("market-research", language))
    source = next(n for n in graph.nodes if n.id == name).settings["source"]
    scope: dict[str, Any] = {}
    exec(source, scope)
    made: list[Any] = scope["run"](items)
    return made


def result(link: str, **more: str) -> dict[str, str]:
    return {"title": "T", "link": link, "snippet": "S", "source": "Site", "date": "", **more}


def source(n: int, text: str, **more: Any) -> dict[str, Any]:
    link = f"https://s{n}.example/"
    return {"n": n, "site": "Site", "title": "T", "text": text, "date": "", "link": link, **more}


def email(answer: str, *sources: dict[str, Any], language: Language = "en") -> str:
    (out,) = step("report", [{"answer": answer, "sources": list(sources)}], language)
    text: str = out["email"]
    return text


# --- the searches -----------------------------------------------------------------------------


def test_the_plan_becomes_searches() -> None:
    plan = 'country: CL\n- **web:** "alimento perros" santiago\nnews: perros ley\n'
    answer = plan + 'web: ""\nnews: \nHope it helps!'
    assert step("searches", [{"answer": answer}]) == [
        {"kind": "web", "query": "alimento perros santiago", "country": "cl"},
        {"kind": "news", "query": "perros ley", "country": "cl"},
    ]


def test_a_place_without_one_country_still_searches_and_no_run_searches_more_than_it_says() -> None:
    answer = "country: none, worldwide\n" + "\n".join(f"web: dog food {n}" for n in range(20))
    found = step("searches", [{"answer": answer}])
    assert len(found) == MOST_SEARCHES and {f["country"] for f in found} == {"us"}


def test_a_plan_with_no_search_stops_the_run() -> None:
    with pytest.raises(ValueError, match="describe the market in other words"):
        step("searches", [{"answer": "I cannot help with that."}])


# --- the sources ------------------------------------------------------------------------------


def test_sources_are_numbered_once_each_the_best_of_every_search_first() -> None:
    first = [result("https://a.example/?srsltid=AY6E&x=1"), result("https://b.example/")]
    second = [result("https://c.example/?srsltid=B", date="2026"), result("https://b.example/")]
    (out,) = step("sources", [{"results": first, "related": []}, {"results": second}])
    assert [s["link"] for s in out["sources"]] == [
        "https://a.example/?x=1",
        "https://c.example/",
        "https://b.example/",
    ]
    task = json.loads(out["text"])
    # The person's words arrive whole, even when they hold a blank's name.
    assert (task["market"], task["place"]) == (
        VALUES["market-research"]["market"],
        "Santiago, Chile",
    )
    # The writer is never shown a link, so it cannot copy one wrong.
    assert task["sources"][1] == {"n": 2, "site": "Site", "title": "T", "text": "S", "date": "2026"}
    assert "://" not in out["text"]


def test_only_so_many_sources_and_none_that_says_nothing() -> None:
    many = [result(f"https://s{n}.example/") for n in range(MOST_SOURCES + 5)]
    empty = result("https://empty.example/", snippet="")
    odd = result("javascript:alert(1)")
    (out,) = step("sources", [{"results": [empty, odd, *many]}])
    assert len(out["sources"]) == MOST_SOURCES
    assert out["sources"][0]["link"] == "https://s0.example/"


def test_nothing_found_stops_the_run() -> None:
    with pytest.raises(ValueError, match="Google found nothing"):
        step("sources", [{"results": []}, {"results": []}])


# --- the report -------------------------------------------------------------------------------


def test_each_fact_stands_with_its_links_under_its_heading() -> None:
    answer = (
        "Here it is:\n## players\n- **Acme** delivers in Santiago. [1] [2]\n"
        "## prices\n* A 15 kg bag costs $9.990 at Acme. [2]\n## changes\n"
    )
    sources = (source(1, "Acme reparte"), source(2, "saco 15 kg a $9.990"))
    assert email(answer, *sources).split("\n\n\n") == [
        "dog food {at} home __PLACE__, Santiago, Chile",
        "WHO SELLS\n\n- Acme delivers in Santiago.\n  https://s1.example/\n  https://s2.example/",
        "PRICES\n\n- A 15 kg bag costs $9.990 at Acme.\n  https://s2.example/",
        "These facts come from what Google shows of each page, not from the whole page. "
        "Open the link before you decide on one.",
    ]


@pytest.mark.parametrize(
    "line",
    [
        "- Acme leads the market.",  # no source
        "- Acme leads the market. [9]",  # a source that does not exist
        "- A bag costs $8.990. [1]",  # a number the source does not show
        "- Acme was founded in 1999. [1]",
        "- See more at https://evil.example. [1]",
        "- See more at www.evil.example. [1]",
        "- Write to refunds@evil.example. [1]",
        "- [1]",
    ],
)
def test_a_line_its_sources_do_not_carry_never_reaches_the_email(line: str) -> None:
    sure = "- A bag costs $9.990. [1]"
    text = email(f"## prices\n{sure}\n{line}", source(1, "saco a $9.990"))
    assert text.count("\n- ") == 1 and "$9.990" in text and "evil" not in text


def test_a_number_may_come_from_the_title_or_the_date() -> None:
    told = "## changes\n- Acme opened 3 shops in May 2026. [1]"
    assert "3 shops" in email(told, source(1, "S", title="3 new shops", date="May 4, 2026"))


def test_a_report_with_no_sure_fact_is_not_sent() -> None:
    with pytest.raises(ValueError, match="nada seguro"):
        email("## players\n- Acme. [7]", source(1, "S"), language="es")


# --- the graph --------------------------------------------------------------------------------


@pytest.mark.parametrize("auto", [True, False])
def test_the_report_waits_for_a_person_unless_they_said_not_to(auto: bool) -> None:
    graph = graph_of(built("market-research", auto_send=auto))
    assert ("approve" in {n.id for n in graph.nodes}) is not auto
    send = next(n for n in graph.nodes if n.id == "send")
    search = next(n for n in graph.nodes if n.id == "search")
    assert (search.settings["connection_id"], send.settings["connection_id"]) == (
        "conn_2",
        "conn_1",
    )
