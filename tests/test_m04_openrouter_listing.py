# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What OpenRouter's own listing is read for (OpenAgenticFramework#653): prices, context windows and
tool support. ``m04/openrouter_listing.json`` holds whole entries, unedited, of the public
``https://openrouter.ai/api/v1/models`` as it answered on 1 December 2026. No database.
"""

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m04_providers import ModelPrice, UsageRecordIn
from oaf_kernel.providers.types import ModelInfo, ProviderProtocol

from oaf_api.m04_providers.catalogue import (
    Listed,
    enrich,
    is_same_model,
    load_model_table,
    parse_listing,
)
from oaf_api.m04_providers.service import estimated_cost

LISTING = (Path(__file__).parent / "m04" / "openrouter_listing.json").read_bytes()
LUNA = "openai/gpt-6-luna"
PROVIDER = "prv_0190c0de0000700080000000000000ff"


def _models(body: bytes = LISTING) -> dict[str, ModelInfo]:
    listed = parse_listing("openrouter", body)
    assert listed is not None
    return {m.model_name: m for m in enrich("openrouter", PROVIDER, listed)}


def _prices(model: ModelInfo) -> tuple[Decimal | None, ...]:
    return (
        model.price_per_input_token,
        model.price_per_output_token,
        model.price_per_cached_token,
    )


def _entry(**changes: Any) -> bytes:
    """Luna's recorded entry with ``changes``, beside one that is left as recorded."""
    by_id = {e["id"]: e for e in json.loads(LISTING)["data"]}
    return json.dumps(
        {"data": [{**by_id[LUNA], **changes}, by_id["sao10k/l3-lunaris-8b"]]}
    ).encode()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (LUNA, ("0.0000001", "0.0000005", "0.00000001")),
        # Tiered above 272,000 tokens: the base rate, not the override's 0.000016 / 0.00006.
        ("openai/gpt-6.2-astra", ("0.000008", "0.00004", "0.0000004")),
        # Cheaper for part of the day: the listed rate, which is the dearer one.
        ("minimax/minimax-m3.1-flash", ("0.00000015", "0.0000006", "0.000000015")),
        ("~google/gemini-neon-latest", ("0.000003", "0.000015", "0.00000015")),
        # No cached price listed: unknown, not free.
        ("sao10k/l3-lunaris-8b", ("0.00000004", "0.00000005", None)),
        # A known 0 is a price.
        ("google/gemma-4-31b-it:free", ("0", "0", None)),
        ("openrouter/free", ("0", "0", None)),
        # -1: it varies.
        ("openrouter/auto", (None, None, None)),
        # Half of luna's price, and served by /batches alone: no agent can call it.
        ("openai/gpt-6-luna:batch", (None, None, None)),
        # Lists 0 a token and charges per song.
        ("google/lyria-3-pro-preview", (None, None, None)),
    ],
)
def test_each_recorded_entry_has_the_price_openrouter_lists(
    name: str, expected: tuple[str | None, ...]
) -> None:
    found = _prices(_models()[name])
    assert found == tuple(None if e is None else Decimal(e) for e in expected)
    assert all(p is None or type(p) is Decimal for p in found)


def test_every_recorded_entry_is_listed_in_its_order() -> None:
    assert list(_models()) == [e["id"] for e in json.loads(LISTING)["data"]]


def test_the_context_window_and_tool_support_are_the_listings() -> None:
    models = _models()
    assert models[LUNA].context_window == 1_050_000
    assert models["sao10k/l3-lunaris-8b"].context_window == 8_192
    assert models[LUNA].capabilities.tools is True
    # The kind's fallback says tools; the listing says this one has none, and wins.
    assert models["sao10k/l3-lunaris-8b"].capabilities.tools is False


@pytest.mark.parametrize(
    "value",
    [
        None,
        "-1",
        "-0",
        "-0.0000001",
        "",
        "free",
        "NaN",
        "Infinity",
        "1e99",  # no token costs this, and it would overflow a total
        "1e-99",  # nor this: the box refuses a rate too small to write
        "1.1",
        "1_0",
        " 0.1",
        "0.1\n",
        "٠.1",
        0.0000001,  # a JSON number is a float by the time it is read
        0,
        True,
        [],
        {"amount": "0.1"},
    ],
)
def test_a_price_that_is_not_a_decimal_string_is_unknown_and_fails_nothing(value: Any) -> None:
    models = _models(_entry(pricing={"prompt": value, "completion": "0.0000005"}))
    assert _prices(models[LUNA]) == (None, Decimal("0.0000005"), None)
    assert models["sao10k/l3-lunaris-8b"].price_per_input_token == Decimal("0.00000004")


def test_a_price_written_with_an_exponent_is_read() -> None:
    """How a JSON writer prints a small number, should OpenRouter ever print its prices that way."""
    models = _models(_entry(pricing={"prompt": "1e-7", "completion": "5E-7"}))
    assert _prices(models[LUNA])[:2] == (Decimal("0.0000001"), Decimal("0.0000005"))


@pytest.mark.parametrize("pricing", [None, [], "0.1", {}])
def test_an_entry_without_readable_pricing_is_listed_unpriced(pricing: Any) -> None:
    assert _prices(_models(_entry(pricing=pricing))[LUNA]) == (None, None, None)


@pytest.mark.parametrize("window", [None, 0, -1, True, "1050000", 1.5, 2**31])
def test_a_context_window_that_is_not_one_is_unknown(window: Any) -> None:
    model = _models(_entry(context_length=window))[LUNA]
    assert model.context_window is None
    assert model.price_per_input_token == Decimal("0.0000001")


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        # Listed as max, xhigh, high, medium, low, none: all but max, in order.
        (LUNA, ["none", "low", "medium", "high", "xhigh"]),
        ("openai/gpt-6.2-astra", ["low", "medium", "high", "xhigh"]),
        ("~google/gemini-neon-latest", ["low", "medium", "high", "xhigh"]),
        # No reasoning at all, and a reasoning block with no level list: no effort choice.
        ("sao10k/l3-lunaris-8b", []),
        ("google/gemma-4-31b-it:free", []),
        # The router itself lists reasoning_effort but names no levels of its own.
        ("openrouter/auto", []),
    ],
)
def test_the_reasoning_modes_are_the_levels_the_listing_names(
    name: str, expected: list[str]
) -> None:
    """An agent can pick only a mode its model lists, and publish trusts the list, so a level is
    offered only when OpenRouter names it and the documented ``reasoning_effort`` takes it."""
    assert _models()[name].capabilities.reasoning_modes == expected


def test_no_reasoning_mode_is_offered_without_the_reasoning_effort_parameter() -> None:
    """The adapter sends the strategy as ``reasoning_effort``: levels on a model that does not
    take that parameter would be saved and then refused or ignored."""
    by_id = {e["id"]: e for e in json.loads(LISTING)["data"]}
    with_it = by_id[LUNA]["supported_parameters"]
    without = [p for p in with_it if p != "reasoning_effort"]
    assert _models(_entry(supported_parameters=with_it))[LUNA].capabilities.reasoning_modes
    assert _models(_entry(supported_parameters=without))[LUNA].capabilities.reasoning_modes == []


@pytest.mark.parametrize("reasoning", [None, "high", [], {"supported_efforts": "high"}])
def test_a_reasoning_block_that_cannot_be_read_offers_no_mode(reasoning: Any) -> None:
    assert _models(_entry(reasoning=reasoning))[LUNA].capabilities.reasoning_modes == []


@pytest.mark.parametrize("parameters", [None, "tools", {}])
def test_unstated_tool_support_is_the_kinds_fallback(parameters: Any) -> None:
    assert _models(_entry(supported_parameters=parameters))[LUNA].capabilities.tools is True


@pytest.mark.parametrize("field", ["endpoints", "architecture"])
def test_a_listing_that_does_not_say_how_a_model_is_called_still_prices_it(field: str) -> None:
    assert _prices(_models(_entry(**{field: None}))[LUNA])[0] == Decimal("0.0000001")


@pytest.mark.parametrize("broken", [None, "x", {}, {"id": 4}, {"id": "a\x00b"}, {"id": "\ud800"}])
def test_an_entry_without_a_name_is_left_out_and_the_rest_is_kept(broken: Any) -> None:
    items = json.loads(LISTING)["data"]
    body = json.dumps({"data": [items[0], broken, items[1]]}).encode()
    assert list(_models(body)) == [items[0]["id"], items[1]["id"]]
    # Nothing but those is not a listing, and must not empty a working catalogue.
    assert parse_listing("openrouter", json.dumps({"data": [broken]}).encode()) is None
    assert parse_listing("openrouter", b'{"data": []}') == []


def test_no_other_kind_takes_a_price_from_its_listing() -> None:
    """An ``openai_compatible`` endpoint states whatever it likes."""
    listed = parse_listing("openai_compatible", LISTING)
    assert listed is not None and Listed(LUNA) in listed
    assert all(m == Listed(m.name) for m in listed)


def test_the_table_fills_only_what_the_listing_left_null(tmp_path: Path) -> None:
    entry = {
        "prefix": "",
        "capabilities": {"images": True},
        "context_window": 7,
        "price_per_input_token": "0.5",
        "price_per_output_token": "0.5",
        "price_per_cached_token": "0.5",
    }
    entries = [{**entry, "prefix": p} for p in ("sao10k/", "unknown/")]
    path = tmp_path / "table.json"
    path.write_text(json.dumps({"version": 1, "kinds": {"openrouter": {"models": entries}}}))
    table = load_model_table(path)
    listed = parse_listing("openrouter", LISTING)
    assert listed is not None
    models = {
        m.model_name: m
        for m in enrich("openrouter", PROVIDER, [*listed, Listed("unknown/x")], table)
    }
    own = models["sao10k/l3-lunaris-8b"]
    assert _prices(own) == (Decimal("0.00000004"), Decimal("0.00000005"), Decimal("0.5"))
    assert (own.context_window, own.capabilities.images, own.capabilities.tools) == (
        8_192,
        True,
        False,
    )
    assert _prices(models["unknown/x"]) == (Decimal("0.5"),) * 3
    assert models["unknown/x"].context_window == 7


def _with_a_table_for_everything(tmp_path: Path, body: bytes) -> dict[str, ModelInfo]:
    listed = parse_listing("openrouter", body)
    assert listed is not None
    entries = [
        {
            "prefix": m.name,
            "price_per_input_token": "0.5",
            "price_per_output_token": "0.5",
            "price_per_cached_token": "0.5",
        }
        for m in listed
    ]
    path = tmp_path / "table.json"
    path.write_text(json.dumps({"version": 1, "kinds": {"openrouter": {"models": entries}}}))
    models = enrich("openrouter", PROVIDER, listed, load_model_table(path))
    return {m.model_name: m for m in models}


@pytest.mark.parametrize(
    "name", ["openai/gpt-6-luna:batch", "google/lyria-3-pro-preview", "openrouter/auto"]
)
def test_the_table_never_prices_what_the_listing_rejected(tmp_path: Path, name: str) -> None:
    """Batch-only, billed by the item, and "varies": each is null by what the listing says."""
    models = _with_a_table_for_everything(tmp_path, LISTING)
    assert _prices(models[name]) == (None, None, None)
    # The control: this table does fill a price the listing does not state.
    assert models["sao10k/l3-lunaris-8b"].price_per_cached_token == Decimal("0.5")


@pytest.mark.parametrize(
    ("pricing", "expected"),
    [
        # Nothing stated: the table's.
        (None, ("0.5", "0.5", "0.5")),
        ({}, ("0.5", "0.5", "0.5")),
        ({"prompt": None, "completion": "0.1"}, ("0.5", "0.1", "0.5")),
        # Stated and not kept: null, and no table price beside it.
        ({"prompt": "-1", "completion": "0.1"}, (None, "0.1", None)),
        ({"prompt": "0.1", "completion": 0.1}, ("0.1", None, None)),
        ({"prompt": "0.1", "completion": "0.1", "input_cache_read": "x"}, ("0.1", "0.1", None)),
        ("0.1", (None, None, None)),
    ],
)
def test_a_price_the_listing_does_not_state_is_the_tables_and_one_it_rejects_is_nobodys(
    tmp_path: Path, pricing: Any, expected: tuple[str | None, ...]
) -> None:
    model = _with_a_table_for_everything(tmp_path, _entry(pricing=pricing))[LUNA]
    assert _prices(model) == tuple(None if e is None else Decimal(e) for e in expected)


@pytest.mark.parametrize(
    "shape",
    [{"endpoints": ["/api/v1/batches"]}, {"architecture": {"output_modalities": ["image"]}}],
)
def test_a_model_no_agent_can_be_priced_on_is_rejected_whatever_its_pricing_says(
    tmp_path: Path, shape: dict[str, Any]
) -> None:
    body = _entry(pricing=None, **shape)
    assert _prices(_with_a_table_for_everything(tmp_path, body)[LUNA]) == (None, None, None)


# --- the cost of a call ---------------------------------------------------------------------------

PRICE = ModelPrice(
    price_per_input_token=Decimal("0.0000001"),
    price_per_output_token=Decimal("0.0000005"),
    price_per_cached_token=Decimal("0.00000001"),
)
NO_CACHED = PRICE.model_copy(update={"price_per_cached_token": None})


@pytest.mark.parametrize(
    ("protocol", "price", "tokens", "expected"),
    [
        # 100 of the 1,000 input tokens fresh, 900 cached.
        ("openai_chat", PRICE, (1000, 200, 900), "0.000119"),
        # Anthropic's input count is the fresh tokens only.
        ("anthropic_messages", PRICE, (1000, 200, 900), "0.000209"),
        ("openai_chat", PRICE, (1000, 200, None), "0.0002"),
        ("openai_chat", NO_CACHED, (1000, 200, 0), "0.0002"),
        # A cached token with no cached price is a call nobody can price.
        ("openai_chat", NO_CACHED, (1000, 200, 1), None),
        # All of the input cached, and then more than all of it, which is no usage to price.
        ("openai_chat", PRICE, (900, 200, 900), "0.000109"),
        ("openai_chat", PRICE, (899, 200, 900), None),
        ("anthropic_messages", PRICE, (100, 200, 900), "0.000119"),
        ("openai_chat", PRICE, (None, 200, 0), None),
        ("openai_chat", PRICE, (1000, None, 0), None),
        ("openai_chat", None, (1000, 200, 0), None),
    ],
)
def test_what_a_call_costs(
    protocol: ProviderProtocol,
    price: ModelPrice | None,
    tokens: tuple[int | None, int | None, int | None],
    expected: str | None,
) -> None:
    record = UsageRecordIn(
        call_id="c1",
        run_id="run_0190c0de0000700080000000000000aa",
        version_ref="agent:a:1",
        provider_id=PROVIDER,
        requested_model=LUNA,
        answered_model=LUNA,
        input_tokens=tokens[0],
        output_tokens=tokens[1],
        cached_tokens=tokens[2],
        latency_ms=1,
        status="ok",
    )
    found = estimated_cost(record, price, protocol)
    assert found == (None if expected is None else Decimal(expected))


@pytest.mark.parametrize(
    ("answered", "requested", "is_one"),
    [
        (LUNA, LUNA, True),
        ("openai/gpt-6-luna-20260922", LUNA, True),
        ("google/gemma-4-31b-it-20260402", "google/gemma-4-31b-it:free", True),
        ("google/gemma-4-31b-it", "google/gemma-4-31b-it:free", True),
        ("google/gemma-4-31b-it-20260402:free", "google/gemma-4-31b-it:free", True),
        ("openai/gpt-6-luna-20260922:free", LUNA, False),
        ("openai/gpt-6-luna:batch", LUNA, False),
        ("openai/gpt-6-luna:batch", "openai/gpt-6-luna:free", False),
        ("openai/gpt-6-luna-pro-20260922", LUNA, False),
        ("openai/gpt-6-luna-pro", LUNA, False),
        ("openai/gpt-6-lunatic", LUNA, False),
        ("-20260922", "", False),
    ],
)
def test_another_name_of_the_requested_model_is_told_from_another_model(
    answered: str, requested: str, is_one: bool
) -> None:
    assert is_same_model(answered, requested) is is_one


def test_the_dated_names_are_the_ones_the_listing_gives() -> None:
    by_id = {e["id"]: e["canonical_slug"] for e in json.loads(LISTING)["data"]}
    assert is_same_model(by_id[LUNA], LUNA)
    assert is_same_model(by_id["openai/gpt-6-luna:batch"], "openai/gpt-6-luna:batch")
