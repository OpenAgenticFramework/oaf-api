# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The competitor watch starter without a database: its graph and its code."""

import json
from typing import Any

import pytest
from oaf_kernel.contracts.m08_workflows import Node, WorkflowGraph
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.workflows.graph import validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

from oaf_api.m06_agents.types import AgentModelChoice
from oaf_api.starters.competitor_watch import (
    COMPETITOR_WATCH,
    KEPT_CHARS,
    MAX_PAGES,
    UNREAD_KEY,
    page_key,
    report_source,
    tasks_source,
)
from oaf_api.starters.types import Language
from oaf_api.starters.values import check_values

MODEL = AgentModelChoice(provider_id="prv_1", model_name="m")
A, B = "https://a.example/prices", "https://b.example/__PAGES__/'+x"


def graph(language: Language = "en", pages: int = 2, **change: Any) -> WorkflowGraph:
    values = {
        "name": 'Rivales "uno"',
        "pages": [f"https://s{n}.example.com/" for n in range(pages)],
        "send_at": "07:30",
        "time_zone": "America/Santiago",
        "to": ["ana@example.com"],
        "connection_id": "conn_1",
        **change,
    }
    checked = check_values(COMPETITOR_WATCH.starter, values)
    made = COMPETITOR_WATCH.build(checked, {"connection_id": "gmail"}, MODEL, language, "usr_1")
    assert made.graph is not None
    hosts = made.agents["reader"].change.allowed_hosts
    assert hosts is not None and len(hosts) == 2 * pages
    return made.graph({"reader": "agt_1"})


def find(made: WorkflowGraph, name: str) -> Node:
    return next(n for n in made.nodes if n.id == name)


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("auto_send", [False, True])
@pytest.mark.parametrize("pages", [1, MAX_PAGES])
def test_the_graph_has_no_problems(language: Language, auto_send: bool, pages: int) -> None:
    made = graph(language, pages, auto_send=auto_send)
    assert validate(made, CATALOGUE_V1, library=CelExpressionLibrary()) == []
    assert ("approve" in [n.id for n in made.nodes]) is not auto_send


@pytest.mark.parametrize("auto_send", [False, True])
def test_it_remembers_only_after_the_email(auto_send: bool) -> None:
    edges = [(e.from_node, e.from_port, e.to_node) for e in graph(auto_send=auto_send).edges]
    assert [e for e in edges if e[2] == "keep"] == [("send", "main", "keep")]
    assert [e for e in edges if e[2] == "remember"] == [("keep", "main", "remember")]
    before_send = ("report", "main", "send") if auto_send else ("approve", "approved", "send")
    assert [e for e in edges if e[2] == "send"] == [before_send]


def test_a_page_that_fails_does_not_stop_the_others() -> None:
    made = graph()
    assert find(made, "look").on_error == "continue"
    # A memory that cannot be read stops the run: every page would look new.
    assert find(made, "recall").on_error == "stop"


# --- the steps' code ------------------------------------------------------------------------


def saw(page: str, *notes: str, changes: list[tuple[str, str, str]] | None = None) -> Any:
    found = [dict(zip(("what", "before", "now"), c, strict=True)) for c in changes or []]
    return {"page": page, "read": True, "changes": found, "notes": list(notes)}


class Watch:
    """The steps over the days: what is kept one day is what they are given the next."""

    def __init__(self, pages: list[str], language: Language = "en") -> None:
        self.pages = pages
        self.kept: dict[str, str] = {}
        self.tasks: dict[str, Any] = {}
        self.report: dict[str, Any] = {}
        exec(tasks_source(pages), self.tasks)
        exec(report_source(pages, language), self.report)

    def recalled(self) -> list[dict[str, Any]]:
        return [
            {"key": k, "found": k in self.kept, "text": self.kept.get(k, ""), "saved_at": ""}
            for k in (*map(page_key, self.pages), UNREAD_KEY)
        ]

    def given(self) -> list[dict[str, Any]]:
        return [json.loads(item["text"]) for item in self.tasks["run"](self.recalled())]

    def day(self, *answers: Any, save: bool = True) -> str | None:
        """The email, with an answer of None for an agent that failed: those come last."""
        seen = [{"answer": None, "data": a, "files": [], "run": "run_1"} for a in answers if a]
        seen += [{"error": {"code": "step.agent_failed"}} for a in answers if a is None]
        out = self.report["run"]([*self.recalled(), *seen])
        if not out:
            return None
        (item,) = out
        if save:
            self.kept.update({k["key"]: k["text"] for k in item["keep"]})
        email: str = item["email"]
        return email


def test_the_first_day_names_the_pages_and_a_quiet_day_says_and_keeps_nothing() -> None:
    watch = Watch([A, B])
    assert watch.given() == [{"page": A, "notes": None}, {"page": B, "notes": None}]
    # There is nothing to compare with on the first day, whatever the agent says.
    first = watch.day(saw(A, "Plan A: $10", changes=[("Plan A", "", "$10")]), saw(B, "Hello"))
    assert first == f"Watched from today. You will hear when something on them changes:\n{A}\n{B}"
    assert watch.given() == [
        {"page": A, "notes": ["Plan A: $10"]},
        {"page": B, "notes": ["Hello"]},
    ]
    assert watch.day(saw(A, "Plan A costs $10"), saw(B, "Hello")) is None
    assert watch.kept[A] == "Plan A: $10"


def test_changes_are_told_until_the_email_goes_out() -> None:
    watch = Watch([A, B])
    watch.day(saw(A, "Plan A: $10", "Plan C: $30"), saw(B, "Hello"))
    changes = [
        ("Plan A", "Plan A: $10", "$12"),
        ("Plan B", "", "$20\n a month"),
        ("Plan C", "$30", ""),
    ]
    for save in (False, True):
        told = watch.day(saw(A, "Plan A: $12", changes=changes), saw(B, "Hello"), save=save)
        assert told == (
            f"{A}\n- Plan A: it was $10, now it is $12\n- New: Plan B: $20 a month\n"
            "- No longer there: Plan C: $30"
        )
        assert watch.kept[A] == ("Plan A: $12" if save else "Plan A: $10\nPlan C: $30")


def test_a_change_that_changes_nothing_is_not_told() -> None:
    watch = Watch([A])
    watch.day(saw(A, "Plan A: $10"))
    assert watch.day(saw(A, "Plan A: $10", changes=[("Plan A", "$10", " $10 ")])) is None


@pytest.mark.parametrize(
    "failed", [None, {**saw(B), "read": False}, saw(B, changes=[("Plan", "", "$1")])]
)
def test_a_page_that_fails_is_told_once_and_again_when_it_is_back(failed: Any) -> None:
    watch = Watch([A, B])
    watch.day(saw(A, "Plan A"), saw(B, "Hello"))
    gone = watch.day(saw(A, "Plan A"), failed)
    assert gone is not None and gone.startswith("Could not be read,") and gone.endswith(f":\n{B}")
    assert watch.kept[B] == "Hello"
    assert watch.day(saw(A, "Plan A"), failed) is None
    assert watch.day(saw(A, "Plan A"), saw(B, "Hello")) == f"Can be read again:\n{B}"
    assert watch.day(saw(A, "Plan A"), saw(B, "Hello")) is None


def test_a_quiet_day_without_notes_is_not_a_failed_page() -> None:
    watch = Watch([A])
    watch.day(saw(A, "Plan A: $10"))
    assert watch.day(saw(A + "/")) is None


def test_no_answer_at_all_is_told_once_and_then_fails_the_run() -> None:
    watch = Watch([A, B])
    watch.day(saw(A, "Plan A: $10"), saw(B, "Hello"))
    told = watch.day(None, None)
    assert told is not None and told.startswith("Could not be read") and told.endswith(f"{A}\n{B}")
    with pytest.raises(ValueError, match="no page got an answer"):
        watch.day(None, None)
    back = watch.day(saw(A, "Plan A: $10"), saw(B, "Hello"))
    assert back == f"Can be read again:\n{A}\n{B}"


def test_the_only_page_going_down_is_told_once_and_keeps_its_notes() -> None:
    down = {**saw(A), "read": False}
    watch = Watch([A])
    watch.day(saw(A, "Plan A: $10"))
    told = watch.day(down)
    assert told is not None and told.startswith("Could not be read") and A in told
    assert watch.kept[A] == "Plan A: $10"
    assert watch.day(down) is None
    assert watch.day(saw(A, "Plan A: $10")) == f"Can be read again:\n{A}"


def test_the_email_is_in_the_language_asked() -> None:
    told = Watch([A], "es").day(saw(A, "Plan A"))
    assert told is not None and told.startswith("Se vigilan desde hoy.")


def test_long_notes_are_cut_at_a_line() -> None:
    watch = Watch([A])
    watch.day(saw(A, *(f"line {n} " + "x" * 90 for n in range(1000))))
    assert KEPT_CHARS - 200 < len(watch.kept[A]) <= KEPT_CHARS
    assert watch.kept[A].splitlines()[-1].endswith("x" * 90)


def test_what_was_cut_from_long_notes_is_not_new_every_day() -> None:
    watch = Watch([A])
    facts = [f"line {n} " + "x" * 90 for n in range(1000)]
    watch.day(saw(A, *facts))
    tail = [("line 999", "", "there"), ("line 1", "$1", "$2")]
    for _ in range(2):
        assert watch.day(saw(A, *facts, changes=tail)) == f"{A}\n- line 1: it was $1, now it is $2"


def test_a_page_whose_facts_all_went_away_is_told() -> None:
    watch = Watch([A])
    watch.day(saw(A, "Plan A: $10"))
    told = watch.day(saw(A, changes=[("Plan A", "$10", "")]))
    assert told == f"{A}\n- No longer there: Plan A: $10"


def test_a_change_without_a_name_still_reads_well() -> None:
    watch = Watch([A])
    watch.day(saw(A, "Plan A: $10"))
    assert watch.day(saw(A, "Plan A: $10", changes=[("", "", "Plan Z")])) == f"{A}\n- New: Plan Z"


def test_a_long_address_has_a_key_that_fits_and_is_its_own() -> None:
    one, two = ("https://a.example/?" + "q" * 300 + end for end in "12")
    assert len(page_key(one)) <= 200 and page_key(one) != page_key(two)
    assert page_key(A) == A
