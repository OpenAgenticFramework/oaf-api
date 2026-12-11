# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which reasoning modes an Ollama model offers is Ollama's answer (oaf-api#89).

``m04/ollama_thinking_capture.json`` holds real answers of one Ollama 0.40.21: its ``/api/tags``
and the ``/api/show`` of a model that thinks (qwen3:0.6b) and one that does not (smollm2:135m).
Its ``note`` records what that Ollama answered to ``reasoning_effort``: 400 on the model that does
not think, and on qwen3 thinking for every level but ``none``. ``m04/ollama_capture.json`` is an
older Ollama 0.35.0's answers, read here for its gemma4 and nimble. No database.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from oaf_api.m04_providers.catalogue import (
    Listed,
    enrich,
    parse_listing,
    parse_ollama_show_reasoning,
)
from oaf_api.m04_providers.egress import KeyTests
from tests.test_m04_ollama_capabilities import BASE, CTX, TARGET, Ollama

HERE = Path(__file__).parent / "m04"
NOW: dict[str, Any] = json.loads((HERE / "ollama_thinking_capture.json").read_text("utf-8"))
OLDER: dict[str, Any] = json.loads((HERE / "ollama_capture.json").read_text("utf-8"))
PROVIDER = "prv_0190c0de0000700080000000000000ff"


def _show(answer: dict[str, Any]) -> bytes:
    return json.dumps(answer).encode()


def test_the_listing_settles_a_model_that_does_not_think_and_leaves_one_that_does() -> None:
    """``/api/tags`` says whether a model thinks but never at which levels."""
    listed = parse_listing("ollama", json.dumps(NOW["tags"]).encode())
    assert listed is not None
    modes = {m.name: m.reasoning_modes for m in listed}
    assert modes == {"smollm2:135m": (), "qwen3:0.6b": None}


def test_levels_in_a_listing_are_not_read_only_an_answer_from_show_is() -> None:
    """Levels in ``/api/tags`` are ignored, so a thinking model is still left for ``/api/show``."""
    tags = json.loads(json.dumps(NOW["tags"]))
    for model in tags["models"]:
        model["thinking"] = {"values": ["high"]}
    listed = parse_listing("ollama", json.dumps(tags).encode())
    assert listed is not None
    assert {m.name: m.reasoning_modes for m in listed} == {"smollm2:135m": (), "qwen3:0.6b": None}


@pytest.mark.parametrize(
    ("capture", "name", "expected"),
    [
        # On or off only: off is "none"; on is what the model's default already does.
        (NOW, "qwen3:0.6b", ("none",)),
        (OLDER, "gemma4-e2b-ctx32k", ("none",)),
        # Says it thinks, with no thinking metadata: which value works is not said.
        (OLDER, "nimble:latest", None),
        # Does not think: Ollama answers 400 to any reasoning_effort.
        (NOW, "smollm2:135m", ()),
        (OLDER, "llama3:latest", ()),
    ],
)
def test_a_show_answer_gives_the_modes_its_thinking_values_allow(
    capture: dict[str, Any], name: str, expected: tuple[str, ...] | None
) -> None:
    assert parse_ollama_show_reasoning(_show(capture["show"][name])) == expected


def test_named_levels_are_offered_as_named_and_off_as_none() -> None:
    """Ollama's docs show levels for gpt-oss; no such model was run here, so this is the shape the
    docs give, with ``false`` added to check both are read."""
    answer = {**NOW["show"]["qwen3:0.6b"], "thinking": {"values": [False, "low", "medium", "high"]}}
    assert parse_ollama_show_reasoning(_show(answer)) == ("none", "low", "medium", "high")


@pytest.mark.parametrize(
    "thinking",
    [
        None,
        "high",
        [],
        {"values": "high"},
        {"values": [True]},
        {"values": [0, "", "Hi!", "x" * 17]},
    ],
)
def test_thinking_values_that_name_no_mode_offer_none(thinking: Any) -> None:
    answer = {**NOW["show"]["qwen3:0.6b"], "thinking": thinking}
    got = parse_ollama_show_reasoning(_show(answer))
    assert got in (None, ()), got


def test_only_known_levels_from_the_first_values_are_offered() -> None:
    """The answer comes from a server the tenant names, so a long or odd list is not stored."""
    values: list[Any] = ["turbo"] * 20 + [False, "high"]
    answer = {**NOW["show"]["qwen3:0.6b"], "thinking": {"values": values}}
    assert parse_ollama_show_reasoning(_show(answer)) == ()


@pytest.mark.parametrize("body", [b"", b"{", b"[]", b'"x"', b"null"])
def test_an_answer_that_cannot_be_read_says_nothing(body: bytes) -> None:
    assert parse_ollama_show_reasoning(body) is None


async def test_a_thinking_model_is_asked_even_when_the_listing_said_tools() -> None:
    """A recent ``/api/tags`` answers tools for every model, so asking only where tools is unknown
    would never learn a thinking model's levels."""
    listed = parse_listing("ollama", json.dumps(NOW["tags"]).encode())
    assert listed is not None
    assert all(m.tools is not None for m in listed)
    fetch = Ollama({name: answer for name, answer in NOW["show"].items()})
    found = {
        m.name: m for m in await KeyTests(fetch).ollama_capabilities(CTX, TARGET, BASE, listed)
    }
    asked = [json.loads(r.body or b"")["model"] for r in fetch.sent]
    assert asked == ["qwen3:0.6b"]
    assert found["qwen3:0.6b"].reasoning_modes == ("none",)
    assert found["qwen3:0.6b"].tools is True
    assert found["smollm2:135m"].reasoning_modes == ()


async def test_a_model_whose_show_fails_offers_no_mode() -> None:
    listed = [Listed("qwen3:0.6b", tools=True)]
    fetch = Ollama({})  # every model answers Ollama's 404
    found = await KeyTests(fetch).ollama_capabilities(CTX, TARGET, BASE, listed)
    assert [json.loads(r.body or b"")["model"] for r in fetch.sent] == ["qwen3:0.6b"]
    assert found[0].reasoning_modes is None
    (info,) = enrich("ollama", PROVIDER, found)
    assert info.capabilities.reasoning_modes == []


def test_the_modes_reach_the_model_an_agent_picks_from() -> None:
    listed = [Listed("qwen3:0.6b", tools=True, reasoning_modes=("none",))]
    (info,) = enrich("ollama", PROVIDER, listed)
    assert info.capabilities.reasoning_modes == ["none"]
