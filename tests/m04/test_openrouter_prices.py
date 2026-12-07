# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""OpenRouter's listed prices, end to end (OpenAgenticFramework#653): a provider stored with no
price gets them when its key is tested or its models are refreshed, ``cheaper_than`` then
answers, a call is costed and the spend limit counts it. The listing is the recorded one
(``openrouter_listing.json``); reading it is ``tests/test_m04_openrouter_listing.py``'s.
"""

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import (
    ModelRef,
    ProviderCreate,
    SpendLimit,
    SpendLimits,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import ModelInfo
from pydantic import SecretStr

from tests.m04.harness import RealProvidersHarness

LISTING = (Path(__file__).parent / "openrouter_listing.json").read_bytes()
KEY = "sk-planted-openrouter-0123456789abcd"
LUNA = "openai/gpt-6-luna"
ASTRA = "openai/gpt-6.2-astra"


async def _stored_without_prices(
    h: RealProvidersHarness,
) -> tuple[TenantContext, str]:
    """An existing install: the provider's models were stored before prices were read."""
    admin = await h.context("a", "session", "admin")
    created = await h.service.create_provider(
        admin, ProviderCreate(kind="openrouter", name="main", key=SecretStr(KEY))
    )
    names = [e["id"] for e in json.loads(LISTING)["data"]]
    await h.set_catalogue(admin, created.id, [ModelInfo(model_name=n) for n in names])
    h.proxy.set_raw_answer(admin.tenant_id, created.id, 200, LISTING)
    return admin, created.id


async def _call(
    h: RealProvidersHarness, run: TenantContext, provider: str, call_id: str, **changes: Any
) -> UsageRecord:
    fields: dict[str, Any] = {
        "call_id": call_id,
        "run_id": new_id("run"),
        "version_ref": "agent:agt_1:1",
        "provider_id": provider,
        "requested_model": LUNA,
        "answered_model": LUNA,
        "input_tokens": 1000,
        "output_tokens": 200,
        "cached_tokens": 0,
        "latency_ms": 1,
        "status": "ok",
    }
    return await h.service.record_usage(run, UsageRecordIn(**{**fields, **changes}))


@pytest.mark.parametrize("by", ["refresh", "key test"])
async def test_an_existing_provider_gets_its_prices_and_a_cheaper_model_can_be_found(
    harness: RealProvidersHarness, by: str
) -> None:
    h = harness
    admin, provider = await _stored_without_prices(h)
    against = ModelRef(provider_id=provider, model_name=ASTRA)
    before = await h.service.list_models(admin, None, PageParams(), cheaper_than=against)
    assert (before.items, before.empty_because) == ([], "reference_price_unknown")

    if by == "refresh":
        await h.service.refresh_provider_models(admin, provider)
    else:
        assert (await h.service.test_provider(admin, provider)).ok

    after = await h.service.list_models(
        admin, "tools", PageParams(), cheaper_than=against, order="price"
    )
    assert after.reference is not None
    assert after.reference.price_per_input_token == Decimal("0.000008")
    # Not among them: the batch entry (half of luna's price, not callable by an agent), the one
    # that varies, the one billed per song, and the ones without tools.
    assert [(m.model_name, m.price_per_input_token) for m in after.items] == [
        ("google/gemma-4-31b-it:free", Decimal(0)),
        ("openrouter/free", Decimal(0)),
        (LUNA, Decimal("0.0000001")),
        ("minimax/minimax-m3.1-flash", Decimal("0.00000015")),
        ("~google/gemini-neon-latest", Decimal("0.000003")),
    ]
    luna = await h.service.get_model(admin, provider, LUNA)
    assert (luna.context_window, luna.price_per_cached_token) == (1_050_000, Decimal("0.00000001"))


async def test_a_call_is_costed_and_counts_toward_the_spend_limit(
    harness: RealProvidersHarness,
) -> None:
    h = harness
    admin, provider = await _stored_without_prices(h)
    run = await h.context("a", "run")
    await h.service.set_spend_limits(
        admin,
        SpendLimits(limits=[SpendLimit(period="day", amount=Decimal("0.0003"), currency="USD")]),
    )

    async def passed() -> int:
        return len([e for e in await h.events(admin) if e.type == "provider.spend_limit.passed"])

    # Before a refresh every call is unpriced, and a limit counts none of them.
    unpriced = await _call(h, run, provider, "c0", input_tokens=10**9)
    assert unpriced.estimated_cost is None and await passed() == 0

    await h.service.refresh_provider_models(admin, provider)
    first = await _call(h, run, provider, "c1")
    assert first.estimated_cost == Decimal("0.0002") and await passed() == 0
    # 900 of the 1,000 input tokens were cached: 100 fresh, 900 cached, 200 out.
    second = await _call(h, run, provider, "c2", cached_tokens=900)
    assert second.estimated_cost == Decimal("0.000119") and await passed() == 1


async def test_the_dated_name_openrouter_gives_a_model_is_costed_as_that_model(
    harness: RealProvidersHarness,
) -> None:
    h = harness
    admin, provider = await _stored_without_prices(h)
    await h.service.refresh_provider_models(admin, provider)
    run = await h.context("a", "run")
    dated = await _call(h, run, provider, "c1", answered_model=f"{LUNA}-20260922")
    assert dated.estimated_cost == Decimal("0.0002")
    # Another model's name is not priced as this one, listed or not.
    other = await _call(h, run, provider, "c2", answered_model=f"{LUNA}-pro-20260922")
    assert other.estimated_cost is None
    listed = await _call(h, run, provider, "c3", answered_model=ASTRA)
    assert listed.estimated_cost == Decimal("0.016")
    # And a model that answered unpriced stays so: ``openrouter/auto`` varies.
    auto = await _call(
        h, run, provider, "c4", requested_model="openrouter/auto", answered_model=None
    )
    assert auto.estimated_cost is None


@pytest.mark.parametrize("answered", ["google/gemma-4-31b-it-20260402", "google/gemma-4-31b-it"])
async def test_a_variants_call_is_costed_at_the_variants_price_when_both_are_listed(
    harness: RealProvidersHarness, answered: str
) -> None:
    """``x:free`` answered under a name that is also listed, at the paid rate, costs nothing; the
    paid model asked for by that name costs its own."""
    h = harness
    admin, provider = await _stored_without_prices(h)
    free = "google/gemma-4-31b-it:free"

    def model(name: str, price: str) -> ModelInfo:
        return ModelInfo(
            model_name=name,
            price_per_input_token=Decimal(price),
            price_per_output_token=Decimal(price),
        )

    await h.set_catalogue(admin, provider, [model(free, "0"), model(answered, "0.001")])
    run = await h.context("a", "run")
    call = await _call(h, run, provider, "c1", requested_model=free, answered_model=answered)
    assert call.estimated_cost == 0
    paid = await _call(h, run, provider, "c2", requested_model=answered, answered_model=answered)
    assert paid.estimated_cost == Decimal("1.2")
    # Another variant that answered is another model, and costs its own price.
    other = await _call(h, run, provider, "c3", requested_model=answered, answered_model=free)
    assert other.estimated_cost == 0
    # A requested variant nobody priced is unpriced, never the paid model's price.
    await h.set_catalogue(admin, provider, [ModelInfo(model_name=free), model(answered, "0.001")])
    left = await _call(h, run, provider, "c4", requested_model=free, answered_model=answered)
    assert left.estimated_cost is None
    # A model that is not the requested one is priced as itself: what a router chose.
    chosen = await _call(
        h, run, provider, "c5", requested_model="openrouter/auto", answered_model=answered
    )
    assert chosen.estimated_cost == Decimal("1.2")


async def test_no_other_kinds_dated_name_is_costed_as_the_requested_model(
    harness: RealProvidersHarness,
) -> None:
    """Only OpenRouter's listing says what its dated names are."""
    h = harness
    admin = await h.context("a", "session", "admin")
    created = await h.service.create_provider(
        admin, ProviderCreate(kind="openai", name="main", key=SecretStr(KEY))
    )
    priced = ModelInfo(
        model_name=LUNA,
        price_per_input_token=Decimal("0.0000001"),
        price_per_output_token=Decimal("0.0000005"),
    )
    await h.set_catalogue(admin, created.id, [priced])
    run = await h.context("a", "run")
    assert (await _call(h, run, created.id, "c1")).estimated_cost == Decimal("0.0002")
    dated = await _call(h, run, created.id, "c2", answered_model=f"{LUNA}-20260922")
    assert dated.estimated_cost is None
