# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Whether an Ollama model takes tools is Ollama's answer, not a guess from its name.

``m04/ollama_capture.json`` holds real answers of one Ollama 0.35.0, captured 9 December 2026: its
whole ``/api/tags``, four ``/api/show`` answers and the 404 it gives for a model it does not have.
Fields M4 does not read are dropped where the file's ``note`` says; nothing is changed. The "older
Ollama" cases are those answers with ``capabilities`` removed, the one field an older Ollama does
not send. No database.
"""

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import EGRESS_UNREACHABLE, OutboundRequest, OutboundResponse
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.m04_providers import egress
from oaf_api.m04_providers.catalogue import (
    OLLAMA_SHOW_MAX,
    Listed,
    enrich,
    parse_listing,
    parse_ollama_show,
)
from oaf_api.m04_providers.egress import KeyTests, KeyTestTarget

CAPTURE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "m04" / "ollama_capture.json").read_text("utf-8")
)
BASE = "http://ollama.lan:11434"
PROVIDER = "prv_0190c0de0000700080000000000000ff"
TARGET = KeyTestTarget(kind="ollama", name="local", provider_id=PROVIDER)
CTX = TenantContext(
    tenant_id="ten_00000000000000000000000000000001",
    actor=Actor(kind="user", id="usr_00000000000000000000000000000001"),
    credential="session",
    credential_hash=SecretStr("not-a-credential"),
    source="ui",
    request_id="req_ollama_capabilities",
)


def _without_capabilities(answer: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in answer.items() if k != "capabilities"}


def _tags(*, older: bool = False) -> bytes:
    tags = CAPTURE["tags"]
    if older:
        tags = {"models": [_without_capabilities(m) for m in tags["models"]]}
    return json.dumps(tags).encode()


def _answer(status: int, body: dict[str, Any]) -> OutboundResponse:
    return OutboundResponse(status=status, body=base64.b64encode(json.dumps(body).encode()))


class Ollama:
    """``KeyTestFetch`` answering ``/api/show`` from ``answers``: a dict is a 200 with that body, an
    int a status with Ollama's 404 body, an exception is raised, ``"hang"`` never answers."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.sent: list[OutboundRequest] = []
        self.in_flight = 0
        self.most_in_flight = 0

    async def fetch(
        self, ctx: TenantContext, target: KeyTestTarget, request: OutboundRequest
    ) -> OutboundResponse:
        self.sent.append(request)
        self.in_flight += 1
        self.most_in_flight = max(self.most_in_flight, self.in_flight)
        try:
            await asyncio.sleep(0.01)
            answer = self.answers.get(json.loads(request.body or b"")["model"], 404)
            if answer == "hang":
                await asyncio.sleep(3600)
            if isinstance(answer, Exception):
                raise answer
            if isinstance(answer, int):
                return _answer(answer, CAPTURE["show_missing"]["body"])
            return _answer(200, answer)
        finally:
            self.in_flight -= 1


async def _ask(models: list[Listed], fetch: Ollama) -> dict[str, bool | None]:
    found = await KeyTests(fetch).ollama_capabilities(CTX, TARGET, BASE, models)
    return {m.name: m.tools for m in found}


# --- the listing ----------------------------------------------------------------------------------


def test_a_recent_listing_says_tools_for_every_model_itself() -> None:
    listed = parse_listing("ollama", _tags())
    assert listed is not None and len(listed) == len(CAPTURE["tags"]["models"]) == 25
    tools = {m.name: m.tools for m in listed}
    for entry in CAPTURE["tags"]["models"]:
        assert tools[entry["name"]] is ("tools" in entry["capabilities"])
    # Custom tags the model table has no prefix for, and Ollama says take tools.
    assert tools["granite3.3-ctx32k:latest"] is True
    assert tools["gemma4-e2b-ctx32k:latest"] is True
    assert tools["nimble:latest"] is True
    # And one the table's ``llama3`` prefix would call tool-capable, that Ollama says is not.
    assert tools["llama3:latest"] is False


def test_what_the_listing_says_wins_over_the_model_table() -> None:
    listed = parse_listing("ollama", _tags())
    assert listed is not None
    caps = {m.model_name: m.capabilities for m in enrich("ollama", PROVIDER, listed)}
    assert caps["granite3.3-ctx32k:latest"].tools is True
    assert caps["nimble:9b-q4_K_M"].tools is True
    assert caps["llama3:latest"].tools is False
    # The table still gives what Ollama's answer is not read for.
    assert caps["qwen3:8b"].long_context is True


def test_an_older_listing_leaves_tools_to_the_model_table() -> None:
    listed = parse_listing("ollama", _tags(older=True))
    assert listed is not None and all(m.tools is None for m in listed)
    caps = {m.model_name: m.capabilities for m in enrich("ollama", PROVIDER, listed)}
    assert caps["llama3.1-8b-ctx32k:latest"].tools is True  # the ``llama3`` prefix
    assert caps["granite3.3-ctx32k:latest"].tools is False  # the ollama fallback


# --- /api/show ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("granite3.3-ctx32k", True),
        ("gemma4-e2b-ctx32k", True),
        ("nimble:latest", True),
        ("llama3:latest", False),
    ],
)
def test_a_show_answer_says_whether_the_model_takes_tools(name: str, expected: bool) -> None:
    show = CAPTURE["show"][name]
    assert parse_ollama_show(json.dumps(show).encode()) is expected
    assert parse_ollama_show(json.dumps(_without_capabilities(show)).encode()) is None


@pytest.mark.parametrize(
    "body",
    [
        json.dumps(CAPTURE["show_missing"]["body"]).encode(),
        b"not json",
        b"[]",
        json.dumps({"capabilities": "tools"}).encode(),
        json.dumps({"capabilities": [1, "tools"]}).encode(),
    ],
)
def test_a_show_answer_that_does_not_say_is_unknown(body: bytes) -> None:
    assert parse_ollama_show(body) is None


async def test_each_unknown_model_is_asked_once_keyless_through_the_proxy() -> None:
    show = CAPTURE["show"]
    fetch = Ollama({"granite3.3-ctx32k": show["granite3.3-ctx32k"]})
    # nimble's listing answered both questions: tools, and (no thinking levels to ask about) none.
    models = [Listed("granite3.3-ctx32k"), Listed("nimble:latest", tools=True, reasoning_modes=())]
    assert await _ask(models, fetch) == {"granite3.3-ctx32k": True, "nimble:latest": True}
    assert len(fetch.sent) == 1, "a model the listing already answered for was asked again"
    (request,) = fetch.sent
    assert request.method == "POST"
    assert request.url == f"{BASE}/api/show"
    assert request.route_kind == "key_test"
    assert request.injected_headers == {}
    assert json.loads(request.body or b"") == {"model": "granite3.3-ctx32k"}


async def test_a_failed_or_older_answer_leaves_tools_unknown_and_never_fails() -> None:
    show = CAPTURE["show"]
    fetch = Ollama(
        {
            "granite3.3-ctx32k": show["granite3.3-ctx32k"],
            "llama3:latest": show["llama3:latest"],
            "gemma4-e2b-ctx32k": _without_capabilities(show["gemma4-e2b-ctx32k"]),
            "unreachable": ApiError(EGRESS_UNREACHABLE, status=502),
            "broken": RuntimeError("anything else"),
            "server-error": 500,
        }
    )
    names = ["granite3.3-ctx32k", "llama3:latest", "gemma4-e2b-ctx32k"]
    names += ["no-such-model", "unreachable", "broken", "server-error"]
    assert await _ask([Listed(n) for n in names], fetch) == {
        "granite3.3-ctx32k": True,
        "llama3:latest": False,
        "gemma4-e2b-ctx32k": None,  # an older Ollama: no capabilities
        "no-such-model": None,  # Ollama's real 404
        "unreachable": None,
        "broken": None,
        "server-error": None,
    }


async def test_unknown_still_falls_back_to_the_table_and_embeddings_stay() -> None:
    fetch = Ollama({})  # every model answers 404
    found = await KeyTests(fetch).ollama_capabilities(
        CTX, TARGET, BASE, [Listed("nomic-embed-text:latest"), Listed("qwen3:8b")]
    )
    caps = {m.model_name: m for m in enrich("ollama", PROVIDER, found)}
    assert caps["nomic-embed-text:latest"].capabilities.embeddings is True
    assert caps["nomic-embed-text:latest"].embedding_dimensions == 768
    assert caps["qwen3:8b"].capabilities.tools is True


async def test_a_slow_answer_is_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "OLLAMA_SHOW_TIMEOUT_S", 0.05)
    show = CAPTURE["show"]
    fetch = Ollama({"slow": "hang", "nimble:latest": show["nimble:latest"]})
    found = await asyncio.wait_for(_ask([Listed("slow"), Listed("nimble:latest")], fetch), 5)
    assert found == {"slow": None, "nimble:latest": True}


async def test_all_the_asking_has_one_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "OLLAMA_SHOW_BUDGET_S", 0.1)
    fetch = Ollama({f"m{n}": "hang" for n in range(6)})
    found = await asyncio.wait_for(_ask([Listed(f"m{n}") for n in range(6)], fetch), 5)
    assert set(found.values()) == {None}


async def test_how_many_are_asked_and_how_many_at_once_is_capped() -> None:
    granite = CAPTURE["show"]["granite3.3-ctx32k"]
    names = [f"model-{n}" for n in range(OLLAMA_SHOW_MAX + 10)]
    fetch = Ollama(dict.fromkeys(names, granite))
    found = await _ask([Listed(n) for n in names], fetch)
    assert len(fetch.sent) == OLLAMA_SHOW_MAX
    assert fetch.most_in_flight == egress.OLLAMA_SHOW_CONCURRENCY
    assert [found[n] for n in names] == [True] * OLLAMA_SHOW_MAX + [None] * 10
