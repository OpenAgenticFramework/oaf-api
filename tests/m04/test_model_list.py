# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``listModels`` and ``listProviders`` as routes (contract M04, amended 2026-11-28,
OpenAgenticFramework#653): who reaches them, and what a request may name. The list itself is the
kernel's ``M04ModelListSuite`` (``tests/contract/test_m04_model_list_real.py``)."""

from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from fastapi.routing import APIRoute
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, serving_operation
from oaf_kernel.contracts.m04_providers import ProviderCreate
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import ModelInfo
from pydantic import SecretStr

from oaf_api.m04_providers.routes import providers_router
from oaf_api.m04_providers.service import OPERATION_ACTIONS
from tests.m04.harness import RealProvidersHarness

KEY = "sk-planted-model-list-0123456789abcd"
ROUTES = ("listModels", "listProviders")


def _route(h: RealProvidersHarness, operation: str) -> Callable[[TenantContext], Awaitable[Any]]:
    """The route's own handler, so its checks run as they are served, for one caller."""
    router = providers_router(h.service, h.m01.authorizer)
    endpoint = next(
        r.endpoint for r in router.routes if isinstance(r, APIRoute) and r.operation_id == operation
    )

    async def call(ctx: TenantContext, **query: Any) -> Any:
        return await endpoint(ctx, PageParams(), **query)

    return call


async def _code(call: Awaitable[Any]) -> str | None:
    try:
        await call
    except ApiError as exc:
        return exc.code
    return None


async def _assistant(
    h: RealProvidersHarness, user: TenantContext, operations: frozenset[str]
) -> TenantContext:
    """The meta assistant's run on behalf of ``user`` (R12), as M9 records it at start."""
    run_id = new_id("run")
    await h.m01.record_run_scope(
        user,
        run_id,
        RunScope(
            version_ref="assistant:assistant:1",
            started_by=user.actor.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
            on_behalf_of_user_id=user.actor.id,
            allowed_operations=operations,
        ),
    )
    ctx: TenantContext = (await h.m01.claim_run("tenant_a", run_id)).ctx
    return ctx


async def _seed(h: RealProvidersHarness) -> str:
    admin = await h.context("tenant_a", "session", "admin")
    created = await h.service.create_provider(
        admin, ProviderCreate(kind="openai", name="main", key=SecretStr(KEY))
    )
    return created.id


async def test_list_models_and_list_providers_admit_an_on_behalf_of_run_and_refuse_a_plain_run(
    harness: RealProvidersHarness,
) -> None:
    h = harness
    h.m01.registry.declare_operations(OPERATION_ACTIONS)
    provider = await _seed(h)
    viewer = await h.context("tenant_a", "session", "viewer")
    assistant = await _assistant(h, viewer, frozenset(ROUTES))
    plain = await h.context("tenant_a", "run")
    for operation in ROUTES:
        route = _route(h, operation)
        with serving_operation(operation):
            page = await route(assistant)
            assert page.items and {
                getattr(i, "provider_id", None) or getattr(i, "id", None) for i in page.items
            } == {provider}
            assert await _code(route(plain)) == "auth.forbidden", operation
            # Only what its own list holds, and only while it serves it.
            narrow = await _assistant(h, viewer, frozenset(ROUTES) - {operation})
            assert await _code(route(narrow)) == "auth.forbidden", operation
        assert await _code(route(assistant)) == "auth.forbidden", operation
        # The people who read it already still do.
        assert await _code(route(viewer)) is None, operation
    # No other read of the module opened with them.
    with serving_operation("listModels"):
        assert (
            await _code(h.service.get_spend_limits(assistant))
            == "auth.credential_kind_not_accepted"
        )
    # A run of another tenant's user reads that tenant's, never this one's.
    other = await h.context("tenant_b", "session", "viewer")
    run_id = new_id("run")
    await h.m01.record_run_scope(
        other,
        run_id,
        RunScope(
            version_ref="assistant:assistant:1",
            started_by=other.actor.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
            on_behalf_of_user_id=other.actor.id,
            allowed_operations=frozenset(ROUTES),
        ),
    )
    theirs = (await h.m01.claim_run("tenant_b", run_id)).ctx
    with serving_operation("listModels"):
        route = _route(h, "listModels")
        assert (await route(theirs)).items == []
        assert await _code(route(theirs, provider_id=provider)) == "provider.not_found"


async def test_the_route_passes_every_filter_through(harness: RealProvidersHarness) -> None:
    h = harness
    provider = await _seed(h)
    admin = await h.context("tenant_a", "session", "admin")
    await h.set_catalogue(
        admin,
        provider,
        [
            ModelInfo(model_name="current", price_per_input_token=2, price_per_output_token=2),
            ModelInfo(model_name="small", price_per_input_token=1, price_per_output_token=1),
            ModelInfo(model_name="smaller", price_per_input_token=0, price_per_output_token=1),
        ],
    )
    route = _route(h, "listModels")

    async def names(**query: Any) -> list[str]:
        return [m.model_name for m in (await route(admin, **query)).items]

    compared = {"cheaper_than_provider_id": provider, "cheaper_than_model_name": "current"}
    assert await names() == ["current", "small", "smaller"]
    assert await names(order="price") == ["smaller", "small", "current"]
    assert await names(**compared, order="price") == ["smaller", "small"]
    assert await names(model_name="small") == ["small"]
    assert await names(q="current") == ["current"]
    assert await names(capability="images") == []
    assert await names(provider_id=provider) == ["current", "small", "smaller"]


async def test_a_models_own_row_is_read_by_its_exact_name_and_reference_needs_a_comparison(
    harness: RealProvidersHarness,
) -> None:
    """What the assistant's prompt relies on for the price of the model an agent has now
    (OpenAgenticFramework#653): the exact provider and model name give that model's own row, with
    its prices, and ``reference`` is null because no comparison was sent. Sending one to get a
    ``reference`` would filter the page to cheaper models, so a change to a dearer model could not
    be found in it."""
    h = harness
    provider = await _seed(h)
    admin = await h.context("tenant_a", "session", "admin")
    await h.set_catalogue(
        admin,
        provider,
        [
            ModelInfo(model_name="current", price_per_input_token=2, price_per_output_token=2),
            ModelInfo(model_name="small", price_per_input_token=1, price_per_output_token=1),
            ModelInfo(model_name="smaller", price_per_input_token=0, price_per_output_token=1),
        ],
    )
    route = _route(h, "listModels")

    own = await route(admin, provider_id=provider, model_name="current")
    assert [m.model_name for m in own.items] == ["current"]
    assert own.items[0].price_per_input_token is not None
    assert own.items[0].price_per_output_token is not None
    assert own.reference is None
    # An unlisted model has no row to read, which is not a price of zero.
    nothing = await route(admin, provider_id=provider, model_name="not-listed")
    assert nothing.items == [] and nothing.reference is None

    # The comparison names its own reference, and the dearer model is not on the page.
    against_small = await route(
        admin, cheaper_than_provider_id=provider, cheaper_than_model_name="small"
    )
    assert against_small.reference is not None and against_small.reference.model_name == "small"
    assert [m.model_name for m in against_small.items] == ["smaller"]


@pytest.mark.parametrize("half", ["cheaper_than_provider_id", "cheaper_than_model_name"])
async def test_one_half_of_a_comparison_is_a_validation_error(
    harness: RealProvidersHarness, half: str
) -> None:
    """Dropping the other half would answer the whole catalogue as if it were cheaper."""
    await _seed(harness)
    admin = await harness.context("tenant_a", "session", "admin")
    route = _route(harness, "listModels")
    assert await _code(route(admin, **{half: "prv_1"})) == "request.validation"
    assert await _code(route(admin)) is None


async def test_the_listed_order_is_by_provider_id_not_by_creation(
    harness: RealProvidersHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The suite's negative control creates its providers in id order, since ids are time-ordered;
    here the two orders are made to differ."""
    later, earlier = sorted((new_id("prv"), new_id("prv")), reverse=True)
    ids = iter([later, earlier])
    monkeypatch.setattr(
        "oaf_api.m04_providers.service.new_id", lambda p: next(ids) if p == "prv" else new_id(p)
    )
    admin = await harness.context("tenant_a", "session", "admin")
    for name in ("first", "second"):
        created = await harness.service.create_provider(
            admin, ProviderCreate(kind="openai", name=name, key=SecretStr(KEY))
        )
        await harness.set_catalogue(
            admin, created.id, [ModelInfo(model_name="z"), ModelInfo(model_name="a")]
        )
    page = await harness.service.list_models(admin, None, PageParams())
    assert [(m.provider_name, m.model_name) for m in page.items] == [
        ("second", "z"),
        ("second", "a"),
        ("first", "z"),
        ("first", "a"),
    ]
