# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What M4 does with a Bedrock provider, and what it refuses to claim about one.

The contract suite's ``test_bedrock_takes_access_key_pair_and_region`` asserts what is *returned*:
the kind and protocol, the region in its own column, no base URL, a key stored once in M3, and a
route that says ``sign_sigv4``. It says nothing about the half that matters most here -- that M4
makes **no request at all** for this kind, and therefore records no outcome.

That is the whole decision of this change. A Bedrock key has to be signed per request (SigV4) and
the signer lives in the broker (``oaf-runner#6``, phase 3), so there is no platform-side request
this process could make. An unsigned ``GET`` to ``bedrock-runtime.<region>.amazonaws.com`` comes
back 401 or 403 from a key that is perfectly good, and ``_key_test`` reads 401 and 403 as
``provider.key_rejected`` -- so a key test made anyway would store a working provider as
``failing``, bill a usage row for a call that proved nothing, and announce
``provider.key.tested {ok: false}`` to every consumer of the outbox. Each of those is asserted
absent below, because each of them is what the next person to "just run the test like every other
kind" would reintroduce.

``region``'s own column is asserted here too and not only through the suite: the create used to
insert a literal ``NULL`` there, so a region that round-trips is the thing that was broken.
"""

import pytest
from oaf_kernel.contracts.m04_providers import (
    AwsAccessKey,
    ProviderCreate,
    ProviderUpdate,
    SigV4Injection,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from tests.m04.harness import RealProvidersHarness

AWS_ID = "AKIAPLANTEDBEDROCKEXAM"
AWS_SECRET = "planted/bedrock/secret/0123456789abcdefABCD"
AWS_ID_2 = "AKIAPLANTEDBEDROCKTWO2"
AWS_SECRET_2 = "planted/bedrock/second/0123456789abcdefABCD"
KEY = "sk-planted-bedrock-0123456789abcdef"
REGION = "eu-west-1"


def _pair(key_id: str = AWS_ID, secret: str = AWS_SECRET) -> AwsAccessKey:
    return AwsAccessKey(access_key_id=SecretStr(key_id), secret_access_key=SecretStr(secret))


async def _bedrock(harness: RealProvidersHarness, name: str = "aws"):
    ctx = await harness.context("a", "session", "admin")
    created = await harness.service.create_provider(
        ctx, ProviderCreate(kind="bedrock", name=name, region=REGION, key=_pair())
    )
    return ctx, created


async def test_creating_a_bedrock_provider_sends_nothing_through_the_proxy(
    harness: RealProvidersHarness,
) -> None:
    """Not one request, not even the unauthenticated vet.

    The vet exists to find out whether a key may be handed to an address. There is no key test
    after it for this kind, so there is nothing for it to protect and no address to vet: the only
    address a Bedrock provider has is built from its region and is never fetched.
    """
    ctx, created = await _bedrock(harness)
    assert harness.proxy.sent == []
    assert await harness.secret_reads(ctx) == []  # and nothing was read back out of M3
    assert await harness.provider_key_secret_count(ctx) == 1  # but it is stored


async def test_an_untested_bedrock_provider_claims_no_outcome(
    harness: RealProvidersHarness,
) -> None:
    """``untested``, and the three outcome columns agree with that.

    The database's own CHECK ties ``status = 'untested'`` to ``last_tested_at IS NULL``, so a
    status invented here would not even insert -- but ``ok`` or ``failing`` with a planted
    timestamp would, and that is the shape this refuses.
    """
    ctx, created = await _bedrock(harness)
    assert (created.status, created.last_tested_at, created.last_test_error) == (
        "untested",
        None,
        None,
    )
    stored = await harness.service.get_provider(ctx, created.id)
    assert (stored.status, stored.last_tested_at, stored.last_test_error) == (
        "untested",
        None,
        None,
    )


async def test_the_create_response_says_the_key_was_not_tested(
    harness: RealProvidersHarness,
) -> None:
    """``createProvider`` must return a ``KeyTestResult``, and the contract has no shape for "not
    attempted" -- so it carries ``ok: false`` with ``provider.kind_unsupported``.

    ``ok: true`` with no models would be a claim about a key nothing has used, which is the one
    answer a UI would show as a working provider.
    """
    _, created = await _bedrock(harness)
    assert created.test.ok is False
    assert created.test.error_code == "provider.kind_unsupported"
    assert created.test.models_found == 0
    assert created.models == []


async def test_no_usage_record_and_no_tested_event_for_a_call_never_made(
    harness: RealProvidersHarness,
) -> None:
    """A usage row is a record of a call that happened, and a key test is one of those calls.

    No call was made, so there is nothing to record: a row here would be spend that was never
    spent, and ``provider.key.tested {ok: false}`` would tell M13 and every other consumer that a
    tenant's key had been rejected.
    """
    ctx, created = await _bedrock(harness)
    assert await harness.usage_records(ctx) == []
    types = [e.type for e in await harness.events(ctx)]
    assert types == ["provider.provider.created"]
    assert [e.payload["status"] for e in await harness.events(ctx)] == ["untested"]


async def test_the_region_lands_in_its_own_column_and_no_base_url_is_stored(
    harness: RealProvidersHarness,
) -> None:
    """The region is the address for this kind, and the route is built from it.

    Asserted off a re-read rather than the create's own answer: the insert used to write a literal
    ``NULL`` into ``region``, which a response built from the body would have hidden.
    """
    ctx, created = await _bedrock(harness)
    stored = await harness.service.get_provider(ctx, created.id)
    assert (stored.region, stored.base_url) == (REGION, None)
    run = await harness.context("a", "run")
    route = await harness.service.get_provider_route(run, created.id)
    assert route.base_url == f"https://bedrock-runtime.{REGION}.amazonaws.com"
    assert route.injection == SigV4Injection(region=REGION)


@pytest.mark.parametrize("operation", ["test", "refresh"])
async def test_testing_a_bedrock_provider_is_refused_and_changes_nothing(
    harness: RealProvidersHarness, operation: str
) -> None:
    """``testProvider`` and ``refreshProviderModels`` answer ``provider.kind_unsupported`` (400).

    The alternative -- running the test and storing what an unsigned request said -- is the defect
    this is here to catch: it would mark the provider ``failing`` on a 403 that says nothing about
    the key. So the refusal is asserted together with the row, the proxy, the usage and the events
    being untouched.
    """
    ctx, created = await _bedrock(harness)
    before = await harness.service.get_provider(ctx, created.id)
    call = (
        harness.service.test_provider(ctx, created.id)
        if operation == "test"
        else harness.service.refresh_provider_models(ctx, created.id)
    )
    with pytest.raises(ApiError) as refused:
        await call
    assert (refused.value.code, refused.value.status) == ("provider.kind_unsupported", 400)
    assert await harness.service.get_provider(ctx, created.id) == before
    assert harness.proxy.sent == []
    assert await harness.usage_records(ctx) == []
    assert [e.type for e in await harness.events(ctx)] == ["provider.provider.created"]
    assert [a.action for a in await harness.audit_entries(ctx)] == ["provider.create"]


async def test_replacing_a_bedrock_key_stores_it_without_testing_it(
    harness: RealProvidersHarness,
) -> None:
    """The new pair reaches M3 through the same door, and the row's outcome is left alone.

    One secret, not two: ``replaceProviderKey`` replaces the value behind the handle the provider
    already points at, so a second ``provider_key`` secret here would be a tenant's old key left
    in the vault with nothing naming it.
    """
    ctx, created = await _bedrock(harness)
    handle = await harness.service.get_provider_secret_handle(
        await harness.context("a", "run"), created.id
    )
    assert handle is not None
    replaced = await harness.service.replace_provider_key(
        ctx, created.id, _pair(AWS_ID_2, AWS_SECRET_2)
    )
    assert replaced.test.ok is False
    assert replaced.test.error_code == "provider.kind_unsupported"
    assert (replaced.status, replaced.last_tested_at, replaced.last_test_error) == (
        "untested",
        None,
        None,
    )
    assert harness.proxy.sent == []
    assert await harness.provider_key_secret_count(ctx) == 1
    meta = await harness.secret_meta(ctx, handle)
    assert meta is not None and meta.last_rotated_at is not None
    assert [e.type for e in await harness.events(ctx)] == [
        "provider.provider.created",
        "provider.key.replaced",
    ]
    assert await harness.usage_records(ctx) == []


async def test_a_bedrock_region_can_be_changed_and_moves_the_route(
    harness: RealProvidersHarness,
) -> None:
    """``updateProvider`` takes a new region, and the route follows it with no request made."""
    ctx, created = await _bedrock(harness)
    after = await harness.service.update_provider(
        ctx, created.id, ProviderUpdate(region="us-east-1")
    )
    assert after.region == "us-east-1"
    run = await harness.context("a", "run")
    route = await harness.service.get_provider_route(run, created.id)
    assert route.base_url == "https://bedrock-runtime.us-east-1.amazonaws.com"
    assert route.injection == SigV4Injection(region="us-east-1")
    assert harness.proxy.sent == []


async def test_an_empty_region_cannot_be_set_on_a_bedrock_provider(
    harness: RealProvidersHarness,
) -> None:
    """A region is this kind's address, so removing it is ``provider.base_url_required``."""
    ctx, created = await _bedrock(harness)
    with pytest.raises(ApiError) as refused:
        await harness.service.update_provider(ctx, created.id, ProviderUpdate(region=None))
    assert (refused.value.code, refused.value.status) == ("provider.base_url_required", 400)
    assert (await harness.service.get_provider(ctx, created.id)).region == REGION


async def test_a_base_url_sent_at_create_is_not_stored_for_bedrock(
    harness: RealProvidersHarness,
) -> None:
    """``createProvider`` drops it too, and for the same reason ``updateProvider`` does.

    Asserted separately because the two code paths are separate: the create writes its own row and
    the update writes another, so one of them honouring an address the route never reads would not
    be caught by the other's test.
    """
    ctx = await harness.context("a", "session", "admin")
    created = await harness.service.create_provider(
        ctx,
        ProviderCreate(
            kind="bedrock",
            name="aws",
            region=REGION,
            base_url="https://not-bedrock.example.com/v1",
            key=_pair(),
        ),
    )
    assert created.base_url is None
    assert (await harness.service.get_provider(ctx, created.id)).base_url is None
    run = await harness.context("a", "run")
    route = await harness.service.get_provider_route(run, created.id)
    assert route.base_url == f"https://bedrock-runtime.{REGION}.amazonaws.com"
    assert harness.proxy.sent == []


async def test_a_base_url_means_nothing_to_a_bedrock_provider(
    harness: RealProvidersHarness,
) -> None:
    """An address sent for this kind is dropped, the mirror of a region being dropped for the
    others.

    Dropped rather than refused, because that is the reading ``updateProvider`` already gives a
    field the kind has no use for. What must not happen is it being *taken*: ``route_base_url``
    builds this kind's host from the region and would never read it, and the update would run a
    key test against it on the way in -- for a kind with no key test to make.
    """
    ctx, created = await _bedrock(harness)
    after = await harness.service.update_provider(
        ctx, created.id, ProviderUpdate(base_url="https://not-bedrock.example.com/v1")
    )
    assert after.base_url is None
    assert harness.proxy.sent == []
    assert (await harness.service.get_provider(ctx, created.id)).base_url is None


async def test_a_bedrock_provider_has_no_catalogue_and_is_not_in_list_models(
    harness: RealProvidersHarness,
) -> None:
    """Nothing listed its models, so the tenant's catalogue has none of them.

    Recorded here as the cost of the decision rather than hidden: until the broker signs SigV4
    (``oaf-runner#6``) there is no listing to read, so a Bedrock model cannot be pinned by an
    agent. An empty page is the honest answer; a catalogue invented from the shipped model table
    would be a list of models nothing has confirmed this account can call.
    """
    ctx, created = await _bedrock(harness)
    assert (await harness.service.list_provider_models(ctx, created.id, PageParams())).items == []
    assert (await harness.service.list_models(ctx, None, PageParams())).items == []


async def test_a_string_key_is_refused_for_bedrock_and_a_pair_for_every_other_kind(
    harness: RealProvidersHarness,
) -> None:
    """The halves a wrong type would pass, and neither stores anything.

    ``ProviderCreate.key`` is ``SecretStr | AwsAccessKey``, so pydantic accepts both for every
    kind and the service is the only thing that can tell them apart.
    """
    ctx = await harness.context("a", "session", "admin")
    with pytest.raises(ApiError) as string_for_bedrock:
        await harness.service.create_provider(
            ctx,
            ProviderCreate(kind="bedrock", name="aws", region=REGION, key=SecretStr(KEY)),
        )
    assert string_for_bedrock.value.code == "request.validation"
    assert string_for_bedrock.value.details.get("field") == "key"
    with pytest.raises(ApiError) as pair_for_openai:
        await harness.service.create_provider(
            ctx, ProviderCreate(kind="openai", name="main", key=_pair())
        )
    assert pair_for_openai.value.code == "request.validation"
    assert await harness.provider_key_secret_count(ctx) == 0
    assert harness.proxy.sent == []


# The region is interpolated into the broker's host, ``bedrock-runtime.<region>.amazonaws.com``.
# Each refused value below would hand that host to somebody else: ``x@attacker.example/`` makes the
# authority ``attacker.example``, ``us-east-1.evil.com`` is a domain AWS does not own, and an
# uppercase or trailing-newline name is not a region AWS has.
HOSTILE_REGIONS = ["x@attacker.example/", "us-east-1.evil.com", "US-EAST-1", "us-east-1\n"]
GOOD_REGIONS = ["us-east-1", "eu-west-2", "us-gov-west-1"]


@pytest.mark.parametrize("region", HOSTILE_REGIONS)
async def test_create_refuses_a_region_that_is_not_an_aws_region(
    harness: RealProvidersHarness, region: str
) -> None:
    ctx = await harness.context("a", "session", "admin")
    with pytest.raises(ApiError) as refused:
        await harness.service.create_provider(
            ctx, ProviderCreate(kind="bedrock", name="aws", region=region, key=_pair())
        )
    assert (refused.value.code, refused.value.status) == ("request.validation", 400)
    assert refused.value.details == {"field": "region"}
    assert (await harness.service.list_providers(ctx, PageParams())).items == []
    assert await harness.provider_key_secret_count(ctx) == 0


async def test_create_refuses_an_empty_region(harness: RealProvidersHarness) -> None:
    ctx = await harness.context("a", "session", "admin")
    with pytest.raises(ApiError) as refused:
        await harness.service.create_provider(
            ctx, ProviderCreate(kind="bedrock", name="aws", region="", key=_pair())
        )
    assert (refused.value.code, refused.value.status) == ("provider.base_url_required", 400)
    assert (await harness.service.list_providers(ctx, PageParams())).items == []


@pytest.mark.parametrize("region", GOOD_REGIONS)
async def test_create_accepts_an_aws_region(harness: RealProvidersHarness, region: str) -> None:
    ctx = await harness.context("a", "session", "admin")
    created = await harness.service.create_provider(
        ctx, ProviderCreate(kind="bedrock", name="aws", region=region, key=_pair())
    )
    assert created.region == region


@pytest.mark.parametrize("region", [*HOSTILE_REGIONS, ""])
async def test_update_refuses_a_region_that_is_not_an_aws_region(
    harness: RealProvidersHarness, region: str
) -> None:
    ctx, created = await _bedrock(harness)
    with pytest.raises(ApiError) as refused:
        await harness.service.update_provider(ctx, created.id, ProviderUpdate(region=region))
    expected = "provider.base_url_required" if region == "" else "request.validation"
    assert (refused.value.code, refused.value.status) == (expected, 400)
    assert (await harness.service.get_provider(ctx, created.id)).region == REGION
    run = await harness.context("a", "run")
    route = await harness.service.get_provider_route(run, created.id)
    assert route.base_url == f"https://bedrock-runtime.{REGION}.amazonaws.com"


@pytest.mark.parametrize("region", GOOD_REGIONS)
async def test_update_accepts_an_aws_region(harness: RealProvidersHarness, region: str) -> None:
    ctx, created = await _bedrock(harness)
    after = await harness.service.update_provider(ctx, created.id, ProviderUpdate(region=region))
    assert after.region == region
