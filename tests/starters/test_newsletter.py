# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The newsletter starter without a database: its form, its graph and its code (oaf-api#92)."""

import json
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

import pytest
from oaf_kernel.contracts.m08_workflows import WorkflowGraph
from oaf_kernel.errors import ApiError
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.workflows.graph import validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

from oaf_api.m06_agents.types import AgentModelChoice
from oaf_api.starters.newsletter import FIRST_STORIES, NEWSLETTER, SEND_TOOLS, collect_source
from oaf_api.starters.parts import site_hosts
from oaf_api.starters.types import Built, Language
from oaf_api.starters.values import check_values
from tests.starters.shipped import shipped_tools

MODEL = AgentModelChoice(provider_id="prv_1", model_name="m")
VALUES: dict[str, Any] = {
    "name": 'Noticias "del día"',
    "feeds": ["https://example.com/feed.xml", "https://www.example.org/rss"],
    "topics": ["Space", "Energy"],
    "send_at": "07:30",
    "time_zone": "America/Santiago",
    "to": ["ana@example.com", "luis@example.com"],
    "connection_id": "conn_1",
}


def built(kind: str = "gmail", language: Language = "en", **change: Any) -> Built:
    checked = check_values(NEWSLETTER.starter, {**VALUES, **change})
    return NEWSLETTER.build(checked, {"connection_id": kind}, MODEL, language, "usr_" + "1" * 32)


def graph_of(made: Built) -> WorkflowGraph:
    assert made.graph is not None
    return made.graph({"reader": "agt_1"})


def settings(made: Built, node: str) -> dict[str, Any]:
    return next(n.settings for n in graph_of(made).nodes if n.id == node)


@pytest.mark.parametrize("kind", sorted(SEND_TOOLS))
@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("auto_send", [False, True])
def test_the_graph_has_no_problems(kind: str, language: Language, auto_send: bool) -> None:
    made = built(kind, language, auto_send=auto_send)
    assert validate(graph_of(made), CATALOGUE_V1, library=CelExpressionLibrary()) == []
    assert settings(made, "send")["tool"]["tool_id"] == SEND_TOOLS[kind]


def test_it_asks_before_sending_unless_turned_off() -> None:
    def into_send(made: Built) -> list[tuple[str, str]]:
        return [(e.from_node, e.from_port) for e in graph_of(made).edges if e.to_node == "send"]

    assert into_send(built()) == [("approve", "approved")]
    assert into_send(built(auto_send=True)) == [("write", "main")]
    assert "approve" not in [n.id for n in graph_of(built(auto_send=True)).nodes]


def test_the_approval_shows_the_issue_to_who_made_it_and_lapses_to_no() -> None:
    asks = settings(built(), "approve")
    assert asks["description"] == "{{ item.answer }}"
    assert asks["recipients"] == ["usr_" + "1" * 32]
    assert asks["deadline_outcome"] == "reject" and asks["deadline_s"] < 24 * 60 * 60
    assert VALUES["name"] in asks["subject"]
    limit = built().settings.max_run_time_s
    # The deadline counts from the question, the limit from the start: past the limit the run fails.
    assert limit is not None and limit - asks["deadline_s"] >= 3 * 60 * 60


def test_an_api_key_names_nobody_and_a_long_name_still_fits() -> None:
    checked = check_values(NEWSLETTER.starter, {**VALUES, "name": "n" * 120})
    made = NEWSLETTER.build(checked, {"connection_id": "gmail"}, MODEL, "es", None)
    assert "recipients" not in settings(made, "approve")
    assert validate(graph_of(made), CATALOGUE_V1, library=CelExpressionLibrary()) == []


def test_a_title_with_quotes_and_every_address_reach_the_email() -> None:
    fields = settings(built(), "send")["args"]["fields"]
    assert json.loads(fields["subject"]) == VALUES["name"]
    assert json.loads(fields["to"]) == VALUES["to"]


def test_the_reader_may_open_only_the_feeds_sites() -> None:
    change = built().agents["reader"].change
    assert change.allowed_hosts == [
        "example.com",
        "www.example.com",
        "www.example.org",
        "example.org",
    ]
    assert change.tools is not None and [t.tool_id for t in change.tools] == ["rss.read"]
    assert change.prompt is not None and "Space, Energy" in change.prompt


def test_its_tools_exist_and_send_takes_a_connection_the_form_offers() -> None:
    shipped = {(t.tool_id, t.schema_version): t for t in shipped_tools()}
    assert ("rss.read", 1) in shipped
    for kind, tool in SEND_TOOLS.items():
        assert shipped[(tool, 1)].connection_kind == kind


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("name", "Hello {{ item.x }}", "characters"),
        ("name", "two\nlines", "characters"),
        ("name", " ", "required"),
        ("feeds", [], "required"),
        ("feeds", ["ftp://example.com/a"], "url"),
        ("feeds", ["https://user:pw@example.com/a"], "url"),
        ("feeds", ["https://example.com:99999/a"], "url"),
        ("feeds", ["http://localhost/rss"], "url"),
        ("feeds", ["http://169.254.169.254/rss"], "url"),
        ("feeds", [f"https://example.com/{n}" for n in range(11)], "too_many"),
        ("topics", "Space", "required"),
        ("send_at", "25:00", "time"),
        ("time_zone", "Mars/Olympus", "time_zone"),
        ("to", ["not an address"], "email"),
        ("to", ["ana\u202e@example.com"], "email"),
        ("to", ["ana\x00@example.com"], "email"),
        ("to", ['"ana"@example.com'], "email"),
        ("auto_send", "yes", "switch"),
        ("colour", "red", "unknown"),
    ],
)
def test_a_wrong_value_names_its_field(field: str, value: Any, reason: str) -> None:
    with pytest.raises(ApiError) as caught:
        check_values(NEWSLETTER.starter, {**VALUES, field: value})
    assert caught.value.code == "request.validation"
    assert caught.value.details == {"field": field, "reason": reason}


def test_a_missing_value_names_its_field() -> None:
    with pytest.raises(ApiError) as caught:
        check_values(NEWSLETTER.starter, {k: v for k, v in VALUES.items() if k != "to"})
    assert caught.value.details == {"field": "to", "reason": "required"}


# --- the collect step's code ----------------------------------------------------------------


def collect(
    *feeds: list[dict[str, str]] | None, expected: int | None = None, sent: str | None = None
) -> Any:
    scope: dict[str, Any] = {}
    exec(collect_source(len(feeds) if expected is None else expected), scope)
    kept = {"key": "sent", "found": sent is not None, "text": sent}
    return scope["run"]([kept, *({"data": None if f is None else {"items": f}} for f in feeds)])


def story(link: str, published: str = "") -> dict[str, str]:
    return {"title": link, "link": link, "published": published, "summary": "s", "topic": "Space"}


def links(result: Any) -> list[str]:
    return [s["link"] for s in json.loads(result[0]["text"])["stories"]]


def ago(**time: float) -> datetime:
    return datetime.now(UTC) - timedelta(**time)


def test_the_first_issue_has_the_latest_stories_however_old() -> None:
    stories = [story(str(n), format_datetime(ago(days=60 + n))) for n in (3, 1, 7, 2, 6, 5)]
    newest = story("newest", ago(days=59).isoformat().replace("+00:00", "Z"))
    first = collect([*stories, newest, story("no date")])
    assert links(first) == ["newest", "1", "2", "3", "5"] and FIRST_STORIES == 5


def test_the_next_issue_has_only_what_is_new_since_the_last_one_sent() -> None:
    feed = [story(str(n), format_datetime(ago(days=60 + n))) for n in range(8)]
    sent = collect(feed)[0]["kept"]
    # The three stories the first issue had no room for are not news either.
    assert collect(feed, sent=sent) == []
    later = collect([story("new", format_datetime(ago(hours=1))), *feed], sent=sent)
    assert links(later) == ["new"]
    assert collect([story("new"), *feed], sent=later[0]["kept"]) == []


def test_an_old_story_from_a_feed_that_could_not_be_read_before_is_not_news() -> None:
    sent = collect([story("a")], None)[0]["kept"]
    back = [story("old", ago(days=9).isoformat()), story("day", ago(hours=30).isoformat())]
    assert links(collect([story("a")], back, sent=sent)) == ["day"]


def test_what_was_sent_is_kept_while_its_feed_cannot_be_read() -> None:
    sent = collect([story("a")], [story("b")])[0]["kept"]
    sent = collect([story("a"), story("c")], None, sent=sent)[0]["kept"]
    assert collect([story("a"), story("c")], [story("b")], sent=sent) == []


def test_what_it_remembers_fits_in_one_note() -> None:
    sent = json.dumps({"at": ago(days=1).isoformat(), "stories": ["0" * 12] * 5000})
    assert len(collect([story("a")], sent=sent)[0]["kept"]) < 100_000


def test_it_remembers_only_after_the_email_went_out() -> None:
    for made in (built(), built(auto_send=True)):
        graph = graph_of(made)
        assert [e.from_node for e in graph.edges if e.to_node == "remember"] == ["send"]
        keys = [settings(made, n)["args"]["fields"]["key"] for n in ("recall", "remember")]
        assert keys[0] == keys[1]


def test_a_story_with_no_date_or_an_odd_one_is_kept() -> None:
    assert links(collect([story("a"), story("b", "last Tuesday"), story("c", "99")])) == [
        "a",
        "b",
        "c",
    ]


def test_a_story_in_two_feeds_is_shown_once() -> None:
    assert links(collect([story("a"), story("b")], [story("a")])) == ["a", "b"]


def test_empty_feeds_give_no_item_so_no_email() -> None:
    assert collect([], []) == []


@pytest.mark.parametrize("failed", [(None,), ()])
def test_a_feed_that_failed_is_counted(failed: tuple[None, ...]) -> None:
    found = collect([story("a")], *failed, expected=2)
    assert json.loads(found[0]["text"])["feeds_not_read"] == 1


def test_every_feed_failing_fails_the_run() -> None:
    with pytest.raises(ValueError, match="none of the feeds"):
        collect(None, None)


def test_a_host_with_no_www_twin_is_allowed_alone() -> None:
    assert site_hosts(["https://93.184.216.34/rss"]) == ["93.184.216.34"]
    assert site_hosts(["https://www.com/feed"]) == ["www.com"]
