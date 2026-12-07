# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Answers M4 has to give that the contract suite does not describe.

The contract's section 6 control scripts a key test as passing, rejected or unreachable. A real
provider can also answer a 500, or a 200 whose body is not a listing, and what M4 does with those
decides whether a tenant's working catalogue survives a bad five minutes at its provider. The
same goes for the ids and fields a caller can send that the suite never sends.
"""

import pytest
from oaf_kernel.contracts.m04_providers import ProviderCreate, ProviderUpdate
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from tests.m04.harness import RealProvidersHarness

KEY = "sk-planted-edges-0123456789abcdef01"


async def _provider(harness: RealProvidersHarness) -> tuple[object, str]:
    ctx = await harness.context("a", "session", "admin")
    created = await harness.service.create_provider(
        ctx, ProviderCreate(kind="openai", name="main", key=SecretStr(KEY))
    )
    return ctx, created.id


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (500, b'{"error": "upstream is having a bad day"}'),
        (429, b'{"error": "slow down"}'),
        (301, b""),
        # Reached, and did not say what it offers: HTML from a captive portal, or a proxy's page.
        (200, b"<html>sign in to the hotel wifi</html>"),
        (200, b'{"data": "not a list"}'),
    ],
)
async def test_an_answer_that_is_not_a_listing_keeps_the_catalogue_it_already_had(
    harness: RealProvidersHarness, status: int, body: bytes
) -> None:
    """``provider.unreachable``, and the models the last good test found are still there.

    Storing an empty catalogue over a working one is the failure this guards: every agent pinned
    to one of those models would stop resolving, and the provider would still read ``ok``.
    """
    ctx, provider = await _provider(harness)
    before = (await harness.service.list_provider_models(ctx, provider, PageParams())).items
    assert before, "no catalogue to lose, so this test asserts nothing"
    harness.proxy.set_raw_answer(ctx.tenant_id, provider, status, body)
    with pytest.raises(ApiError) as refused:
        await harness.service.test_provider(ctx, provider)
    assert (refused.value.code, refused.value.status) == ("provider.unreachable", 502)
    after = (await harness.service.list_provider_models(ctx, provider, PageParams())).items
    assert [m.model_name for m in after] == [m.model_name for m in before]
    # And the row still says what the last test that *reached* the provider said.
    kept = await harness.service.get_provider(ctx, provider)
    assert (kept.status, kept.last_test_error) == ("ok", None)


async def test_an_empty_listing_is_an_answer_and_does_empty_the_catalogue(
    harness: RealProvidersHarness,
) -> None:
    """The control for the test above: a provider that lists nothing has said so.

    Without this, "keep what we had" would be indistinguishable from "never update", and a
    provider that genuinely withdrew every model would keep offering them for ever.
    """
    ctx, provider = await _provider(harness)
    harness.proxy.set_raw_answer(ctx.tenant_id, provider, 200, b'{"object": "list", "data": []}')
    result = await harness.service.test_provider(ctx, provider)
    assert result.ok and result.models_found == 0
    assert (await harness.service.list_provider_models(ctx, provider, PageParams())).items == []


@pytest.mark.parametrize("identifier", ["not-a-provider-id", "ten_0190", "prv_nothex", "", "prv_"])
async def test_a_malformed_provider_id_is_answered_as_one_that_names_nothing(
    harness: RealProvidersHarness, identifier: str
) -> None:
    """One answer for "this id names no provider of yours", however the id is wrong.

    ``request.bad_id`` here would tell a caller which of its two mistakes it made about a row it
    may not see either way. The same reading M3 gives a malformed secret id.
    """
    ctx = await harness.context("a", "session", "admin")
    with pytest.raises(ApiError) as refused:
        await harness.service.get_provider(ctx, identifier)
    assert (refused.value.code, refused.value.status) == ("provider.not_found", 404)


async def test_a_name_cannot_be_removed_by_an_update(harness: RealProvidersHarness) -> None:
    """An explicit ``null`` name is refused, and the provider is untouched.

    An update that answers 200 having changed nothing is worse than a 400, and the
    ``provider.provider.updated`` event would have named a field that did not move.
    """
    ctx, provider = await _provider(harness)
    before = await harness.service.get_provider(ctx, provider)
    with pytest.raises(ApiError) as refused:
        await harness.service.update_provider(ctx, provider, ProviderUpdate(name=None))
    assert refused.value.code == "request.validation"
    assert refused.value.details.get("field") == "name"
    assert await harness.service.get_provider(ctx, provider) == before
    assert not [e for e in await harness.events(ctx) if e.type == "provider.provider.updated"]


async def test_deleting_a_provider_takes_its_catalogue_with_it(
    harness: RealProvidersHarness,
) -> None:
    """The cascade, measured: a model row whose provider is gone would be in every later
    ``listModels`` page, naming a provider nobody can reach."""
    ctx, provider = await _provider(harness)
    kept = await harness.service.create_provider(
        ctx, ProviderCreate(kind="anthropic", name="kept", key=SecretStr(KEY))
    )
    before = (await harness.service.list_models(ctx, None, PageParams())).items
    assert {m.provider_id for m in before} == {provider, kept.id}
    await harness.service.delete_provider(ctx, provider)
    after = (await harness.service.list_models(ctx, None, PageParams())).items
    assert {m.provider_id for m in after} == {kept.id}
    assert after, "the surviving provider lost its catalogue too"


async def test_usage_outlives_the_provider_it_names(harness: RealProvidersHarness) -> None:
    """A deleted provider does not take a tenant's spend with it.

    ``usage_records`` carries no foreign key to ``providers`` for exactly this reason: the record
    of what was spent is not a detail of a row the tenant may delete. Measured here because a
    cascade added later would pass every other test in this repository.
    """
    ctx, provider = await _provider(harness)
    before = len(await harness.usage_records(ctx))
    assert before > 0, "the create's own key test recorded nothing, so this proves nothing"
    await harness.service.delete_provider(ctx, provider)
    kept = await harness.usage_records(ctx)
    assert len(kept) == before
    assert {r.provider_id for r in kept} == {provider}
