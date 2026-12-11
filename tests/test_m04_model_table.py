# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The shipped model table and the listing parser (``oaf_api.m04_providers.catalogue``).

A provider's ``/models`` answers names. What a model can do and what it costs comes from
``model_table.json``, so this file is where that data and the code that reads it are held to
account: a price read as a float, a capability nobody declared, or a listing shape misread would
each put a wrong number on a tenant's bill with nothing else to catch it.

No database: this runs in the unit job.
"""

import json
from decimal import Decimal
from pathlib import Path

import pytest
from oaf_kernel.providers.types import PROTOCOL_BY_KIND

from oaf_api.m04_providers.catalogue import (
    MODEL_TABLE,
    Listed,
    ModelTableError,
    enrich,
    listing_request,
    load_model_table,
    parse_listing,
)

PROVIDER = "prv_0190c0de0000700080000000000000ff"
# The seven kinds the platform offers at launch, written out rather than read from the kernel: the
# shipped table must cover every one of them, and a kind added to the kernel without a line here
# would otherwise pass by being absent from both.
LAUNCH_KINDS = (
    "anthropic",
    "openai",
    "openrouter",
    "bedrock",
    "gemini",
    "ollama",
    "openai_compatible",
)


def test_the_shipped_table_covers_every_launch_kind() -> None:
    assert set(LAUNCH_KINDS) == set(PROTOCOL_BY_KIND)
    for kind in LAUNCH_KINDS:
        assert kind in MODEL_TABLE.fallback, kind


def test_a_dated_snapshot_is_read_by_the_longest_matching_prefix() -> None:
    """``gpt-4o-mini-2024-07-18`` is a mini, not a ``gpt-4o``: the longest prefix wins.

    Without that the two entries overlap and the cheaper model is priced at the dearer one's
    rate, which is the whole reason the match is on the longest prefix and not the first.
    """
    mini = MODEL_TABLE.describe("openai", "gpt-4o-mini-2024-07-18")
    full = MODEL_TABLE.describe("openai", "gpt-4o-2024-08-06")
    assert mini is not None and full is not None
    assert mini.prefix == "gpt-4o-mini" and full.prefix == "gpt-4o"
    assert mini.prices[0] is not None and full.prices[0] is not None
    assert mini.prices[0] < full.prices[0]


# Anthropic's effort page (platform.claude.com/docs/en/build-with-claude/effort), read 2026-12-10:
# which Claude models take ``output_config.effort`` and which levels each takes. Written out as
# real model ids, not prefixes, so a prefix that grows too wide fails here by name.
CLAUDE_EFFORT = {
    "claude-sonnet-4-20250514": [],
    "claude-sonnet-4-5-20250929": [],
    "claude-opus-4-20250514": [],
    "claude-opus-4-1-20250805": [],
    "claude-3-5-haiku-20241022": [],
    "claude-opus-4-5-20251101": ["low", "medium", "high"],
    "claude-opus-4-6": ["low", "medium", "high", "max"],
    "claude-sonnet-4-6": ["low", "medium", "high", "max"],
    "claude-opus-4-7": ["low", "medium", "high", "xhigh", "max"],
    "claude-opus-4-8": ["low", "medium", "high", "xhigh", "max"],
    "claude-opus-5": ["low", "medium", "high", "xhigh", "max"],
    "claude-opus-5-5": ["low", "medium", "high", "xhigh", "max"],
    "claude-sonnet-5": ["low", "medium", "high", "xhigh", "max"],
    "claude-sonnet-5-5": ["low", "medium", "high", "xhigh", "max"],
    "claude-haiku-5": [],
    "claude-haiku-5-5": ["low", "medium", "high", "xhigh", "max"],
    "claude-fable-5": ["low", "medium", "high", "xhigh", "max"],
    "claude-fable-5-1": ["low", "medium", "high", "xhigh", "max"],
    "claude-fable-5-2": ["low", "medium", "high", "xhigh", "max"],
}


@pytest.mark.parametrize(("model", "modes"), sorted(CLAUDE_EFFORT.items()))
def test_a_claude_model_offers_exactly_the_effort_levels_anthropic_accepts(
    model: str, modes: list[str]
) -> None:
    """An agent can only save a reasoning strategy its model lists, and publish trusts the list.

    A mode offered on a model that does not take ``effort`` saves fine, and the docs say the API
    then refuses the request at run time. So an older Claude model must list none, and a newer
    one must list every level it takes.
    """
    entry = MODEL_TABLE.describe("anthropic", model)
    assert entry is not None, model
    assert entry.capabilities.reasoning_modes == modes


def test_every_claude_reasoning_mode_is_one_the_anthropic_adapter_sends() -> None:
    """The kernel's adapter drops a mode outside its effort set without a word, so a mode the
    table offers and the adapter does not know would be saved and then silently ignored."""
    from oaf_kernel.providers.anthropic_messages import EFFORTS

    offered = {
        mode
        for entry in MODEL_TABLE.entries["anthropic"]
        for mode in entry.capabilities.reasoning_modes
    }
    assert offered and offered <= EFFORTS


def test_no_gemini_model_offers_a_reasoning_mode() -> None:
    """The kernel's Gemini adapter does not send ``ChatRequest.reasoning`` (oaf-kernel#37), so a
    mode offered here would be saved and then silently ignored. Offer one again only with that."""
    known = MODEL_TABLE.entries["gemini"]
    assert known
    assert all(not entry.capabilities.reasoning_modes for entry in known)
    assert not MODEL_TABLE.fallback["gemini"].reasoning_modes


def test_every_price_in_the_shipped_table_is_a_decimal() -> None:
    """A per-token rate is five to nine decimal places; a float would round it.

    Asserted over the loaded table rather than over the file, because what matters is the type the
    cost arithmetic sees.
    """
    found = 0
    for entries in MODEL_TABLE.entries.values():
        for entry in entries:
            for price in entry.prices:
                assert price is None or isinstance(price, Decimal), entry.prefix
                found += price is not None
    assert found > 0, "no price in the shipped table, so this test asserts nothing"


def test_a_model_the_table_does_not_know_gets_no_price_and_the_kinds_fallback() -> None:
    """Unknown is ``None``, never zero: ``estimated_cost`` is then ``None`` (ADR 0001 rule 7)."""
    [info] = enrich("openai", PROVIDER, [Listed("some-model-nobody-listed")])
    assert info.provider_id == PROVIDER
    assert (
        info.price_per_input_token,
        info.price_per_output_token,
        info.price_per_cached_token,
    ) == (None, None, None)
    assert info.capabilities == MODEL_TABLE.fallback["openai"]
    assert info.embedding_dimensions is None


def test_enrich_keeps_the_providers_own_listing_order() -> None:
    names = ["gpt-4o", "text-embedding-3-small", "gpt-4o-mini"]
    assert [m.model_name for m in enrich("openai", PROVIDER, [Listed(n) for n in names])] == names


@pytest.mark.parametrize(
    ("kind", "body", "expected"),
    [
        ("openai", {"data": [{"id": "gpt-4o"}, {"id": "o3"}]}, ["gpt-4o", "o3"]),
        ("anthropic", {"data": [{"id": "claude-sonnet-4"}]}, ["claude-sonnet-4"]),
        ("openrouter", {"data": [{"id": "x/y"}]}, ["x/y"]),
        ("openai_compatible", {"data": [{"id": "local"}]}, ["local"]),
        # Gemini names a model ``models/<id>``; the catalogue keeps the id the broker will send.
        ("gemini", {"models": [{"name": "models/gemini-2.5-pro"}]}, ["gemini-2.5-pro"]),
        ("ollama", {"models": [{"name": "llama3:latest"}]}, ["llama3:latest"]),
        # A repeat is one model, not two.
        ("openai", {"data": [{"id": "gpt-4o"}, {"id": "gpt-4o"}]}, ["gpt-4o"]),
        # An empty catalogue is an answer; it is not "could not be read".
        ("openai", {"data": []}, []),
    ],
)
def test_a_listing_is_read_in_the_shape_each_kind_answers_with(
    kind: str, body: dict[str, object], expected: list[str]
) -> None:
    assert parse_listing(kind, json.dumps(body).encode()) == [Listed(n) for n in expected]


@pytest.mark.parametrize(
    "body",
    [
        b"not json at all",
        b"[]",  # a list, not an object
        b'{"data": {"gpt-4o": {}}}',  # the container is not a list
        b'{"data": ["gpt-4o"]}',  # the entries are not objects
        b'{"data": [{"name": "gpt-4o"}]}',  # the wrong field names the model
        b'{"data": [{"id": 4}]}',  # the name is not a string
        b"{}",  # no container at all
    ],
)
def test_a_listing_that_cannot_be_read_is_not_an_empty_catalogue(body: bytes) -> None:
    """``None``, not ``[]``: the caller turns it into ``provider.unreachable`` rather than storing
    an empty catalogue over a working one."""
    assert parse_listing("openai", body) is None


@pytest.mark.parametrize(
    ("broken", "says"),
    [
        ({"version": 2, "kinds": {}}, "version"),
        ({"version": 1, "kinds": {"nope": {"models": []}}}, "not a provider kind"),
        (
            {
                "version": 1,
                "kinds": {"openai": {"models": [{"prefix": "a", "capabilities": {"wings": True}}]}},
            },
            "unknown capabilities",
        ),
        (
            {
                "version": 1,
                "kinds": {"openai": {"models": [{"prefix": "a", "price_per_input_token": 0.1}]}},
            },
            "written as a string",
        ),
        (
            {
                "version": 1,
                "kinds": {"openai": {"models": [{"prefix": "a", "price_per_input_token": "x"}]}},
            },
            "not a decimal",
        ),
        (
            {"version": 1, "kinds": {"openai": {"models": [{"prefix": "a"}, {"prefix": "a"}]}}},
            "appears twice",
        ),
        ({"version": 1, "kinds": {"openai": {"models": [{}]}}}, "prefix is a non-empty string"),
        (
            {"version": 1, "kinds": {"openai": {"models": [{"prefix": "a", "context_window": 0}]}}},
            "positive integer",
        ),
    ],
)
def test_the_loader_refuses_a_table_it_cannot_read(
    tmp_path: Path, broken: dict[str, object], says: str
) -> None:
    """Loudly, and at load time.

    The table is data, and data that is read leniently prices a call wrongly and says nothing.
    Each of these is a mutation of the shipped file's shape; every one must fail.
    """
    path = tmp_path / "table.json"
    path.write_text(json.dumps(broken), encoding="utf-8")
    with pytest.raises(ModelTableError, match=says):
        load_model_table(path)


def test_the_loader_reads_a_table_that_is_correct(tmp_path: Path) -> None:
    """The control for the test above: a loader that refused everything would pass it."""
    path = tmp_path / "table.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "kinds": {
                    "openai": {
                        "fallback": {"tools": True},
                        "models": [
                            {
                                "prefix": "a",
                                "capabilities": {"embeddings": True},
                                "embedding_dimensions": 4,
                                "price_per_input_token": "0.5",
                            }
                        ],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    table = load_model_table(path)
    entry = table.describe("openai", "a-1")
    assert entry is not None
    assert entry.prices == (Decimal("0.5"), None, None)
    assert entry.capabilities.embeddings and entry.embedding_dimensions == 4
    assert table.fallback["openai"].tools


@pytest.mark.parametrize(
    ("kind", "base", "url", "headers"),
    [
        ("openai", None, "https://api.openai.com/v1/models", {}),
        (
            "anthropic",
            None,
            "https://api.anthropic.com/v1/models",
            {"anthropic-version": "2023-06-01"},
        ),
        ("openrouter", None, "https://openrouter.ai/api/v1/models", {}),
        ("gemini", None, "https://generativelanguage.googleapis.com/v1beta/models", {}),
        ("openai_compatible", "https://x.test/v1", "https://x.test/v1/models", {}),
        ("ollama", "http://x.test:11434/", "http://x.test:11434/api/tags", {}),
    ],
)
def test_the_listing_request_per_kind(
    kind: str, base: str | None, url: str, headers: dict[str, str]
) -> None:
    """Glue M04 ruling 4's table, including the trailing slash a base URL may carry."""
    assert listing_request(kind, base) == ("GET", url, headers)
