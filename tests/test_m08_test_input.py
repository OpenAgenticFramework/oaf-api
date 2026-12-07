# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A test run's input from its trigger, read from the draft graph (OpenAgenticFramework#612). No
database: ``input_from_trigger`` is driven with a stand-in for M11's ``sample_watcher``."""

from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m11_triggers import TriggerSample
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m08_workflows import graph
from pydantic import SecretStr

from oaf_api.m08_workflows.test_input import entry_trigger, input_from_trigger

CTX = TenantContext(
    tenant_id="ten_p",
    actor=Actor(kind="user", id="usr_p"),
    credential="session",
    credential_hash=SecretStr("planted"),
    source="ui",
    request_id="req_p",
)
NOW = datetime(2026, 11, 28, 9, 30, 41, tzinfo=UTC)


def _graph(*nodes: str, settings: dict[str, dict[str, Any]] | None = None) -> Any:
    drawn = graph([*nodes, "data.code:step"], [(nodes[0].split(":")[1], "step")])
    planted = settings or {}
    return drawn.model_copy(
        update={
            "nodes": [
                n.model_copy(update={"settings": planted[n.id]}) if n.id in planted else n
                for n in drawn.nodes
            ]
        }
    )


class Sampler:
    def __init__(self, fail: ApiError | None = None) -> None:
        self.fail, self.calls = fail, 0

    async def sample_watcher(self, ctx: TenantContext, spec: Any) -> TriggerSample:
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return TriggerSample(
            item={"item": {"title": "T"}}, item_key="k", title="T", fetched_at=NOW, source="rss"
        )


FEED = {"feed": {"source": "rss", "url": "https://feeds.example.com/x", "interval_s": 300}}


def test_the_entry_is_the_first_api_then_manual_then_any_trigger_node() -> None:
    both = _graph("trigger.webhook:hook", "trigger.manual:by_hand")
    assert entry_trigger(both).id == "by_hand"  # type: ignore[union-attr]
    assert entry_trigger(_graph("trigger.watcher:feed", settings=FEED)).id == "feed"  # type: ignore[union-attr]


async def test_a_feed_entry_takes_the_newest_item() -> None:
    sampler = Sampler()
    run_input, sample = await input_from_trigger(
        CTX, _graph("trigger.watcher:feed", settings=FEED), sampler
    )
    assert run_input == {"item": {"title": "T"}} and sampler.calls == 1
    assert (sample.source, sample.node_id, sample.kind, sample.title, sample.item_key) == (
        "trigger",
        "feed",
        "trigger.watcher",
        "T",
        "k",
    )


@pytest.mark.parametrize(
    ("raised", "reason"),
    [
        (
            ApiError("trigger.sample_failed", status=502, details={"reason": "egress.unreachable"}),
            "egress.unreachable",
        ),
        (ApiError("trigger.sample_empty", status=422), "trigger.sample_empty"),
    ],
)
async def test_a_failed_sample_is_trigger_sample_failed_with_the_reason(
    raised: ApiError, reason: str
) -> None:
    with pytest.raises(ApiError) as failed:
        await input_from_trigger(
            CTX, _graph("trigger.watcher:feed", settings=FEED), Sampler(raised)
        )
    assert (failed.value.code, failed.value.status) == ("workflow.trigger_sample_failed", 502)
    assert failed.value.details == {"node_id": "feed", "reason": reason}


async def test_a_schedule_entry_takes_the_current_minute() -> None:
    run_input, sample = await input_from_trigger(
        CTX, _graph("trigger.schedule:nightly"), None, now=lambda: NOW
    )
    assert run_input == {"slot": "2026-11-28T09:30:00Z"}
    assert sample.kind == "trigger.schedule"


async def test_a_manual_entry_runs_with_defaults_or_asks_for_a_required_field() -> None:
    schema = {"type": "object", "properties": {"lang": {"type": "string", "default": "es"}}}
    run_input, _ = await input_from_trigger(
        CTX, _graph("trigger.manual:go", settings={"go": {"input_schema": schema}}), None
    )
    assert run_input == {"lang": "es"}
    needs = {**schema, "required": ["topic"]}
    with pytest.raises(ApiError) as refused:
        await input_from_trigger(
            CTX, _graph("trigger.manual:go", settings={"go": {"input_schema": needs}}), None
        )
    assert refused.value.code == "workflow.test_input_required"


@pytest.mark.parametrize("node", ["trigger.webhook:hook", "trigger.email:mail"])
async def test_other_entries_ask_for_an_input(node: str) -> None:
    sampler = Sampler()
    with pytest.raises(ApiError) as refused:
        await input_from_trigger(CTX, _graph(node), sampler)
    assert (refused.value.code, refused.value.status) == ("workflow.test_input_required", 422)
    assert sampler.calls == 0


async def test_a_connector_watcher_asks_for_an_input_and_fetches_nothing() -> None:
    connector = {
        "feed": {"source": {"kind": "gmail.new_message", "params": {}}, "connection_id": "con_p"}
    }
    sampler = Sampler()
    with pytest.raises(ApiError) as refused:
        await input_from_trigger(CTX, _graph("trigger.watcher:feed", settings=connector), sampler)
    assert refused.value.code == "workflow.test_input_required"
    assert sampler.calls == 0


async def test_a_feed_without_m11_bound_is_unavailable() -> None:
    with pytest.raises(ApiError) as refused:
        await input_from_trigger(CTX, _graph("trigger.watcher:feed", settings=FEED), None)
    assert refused.value.code == "platform.unavailable"
