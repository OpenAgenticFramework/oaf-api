# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tenant's embedding default and ``provider.in_use`` for published agent versions (oaf-api#48).

The kernel's ``M04ProvidersSuite`` runs ``test_embedding_default_must_embed`` and
``test_delete_provider_refused_while_published_agent_version_pins_its_model`` against this module
(``tests/contract/test_m04_real.py``). What this file adds is what the suite does not say:

* the task's exit line -- a provider named **only** in a published version's fallback list still
  cannot be deleted, and the refusal removes nothing (not the row, not its key in M3);
* that the HTTP route keeps "left out" apart from "null", which is the whole of the rule that an
  update without ``embedding_model`` keeps it;
* the database's own rule that the default is a provider and a model together or neither;
* the order of the two refusals, and another tenant's model.

M6 is ``PublishedVersions``, the harness's stand-in (``tests/m04/harness.py``).
"""

import asyncio
from collections.abc import AsyncIterator

import httpx2 as httpx
import psycopg
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m04_providers import (
    ModelDefaultsUpdate,
    ModelRef,
    ProviderCreate,
    ProviderWithTest,
)
from oaf_kernel.contracts.m06_agents import ACTIONS as M06_ACTIONS
from oaf_kernel.editlock import LOCK_LEASE
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import ModelCapabilities, ModelInfo
from pydantic import SecretStr

from oaf_api.app import ProviderModels
from oaf_api.m04_providers.catalogue import ASSISTANT_CAPABILITY, runs_assistant
from oaf_api.m04_providers.egress import KeyTests
from oaf_api.m04_providers.routes import providers_router
from oaf_api.m04_providers.service import PostgresProviders
from oaf_api.m05_tools.catalogue import StaticToolCatalogue
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import Agent, AgentDraftChange, AgentModelChoice, EngineChoice
from tests.dbsupport import admin
from tests.m04.harness import RealProvidersHarness
from tests.m06.harness import MINIMAL, StubConnections, StubEngines

KEY = "sk-planted-defaults-0123456789abcdef"


async def _openai(
    harness: RealProvidersHarness, ctx: TenantContext, name: str = "main"
) -> ProviderWithTest:
    return await harness.service.create_provider(
        ctx, ProviderCreate(kind="openai", name=name, key=SecretStr(KEY))
    )


def _embedding(created: ProviderWithTest) -> ModelRef:
    model = next(m for m in created.models if m.capabilities.embeddings)
    return ModelRef(provider_id=created.id, model_name=model.model_name)


def _chat(created: ProviderWithTest) -> ModelRef:
    model = next(m for m in created.models if not m.capabilities.embeddings)
    return ModelRef(provider_id=created.id, model_name=model.model_name)


async def _code(awaitable: object) -> tuple[str, int] | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code, exc.status
    return None


# --- provider.in_use ---------------------------------------------------------------------------


async def test_a_provider_pinned_only_in_a_fallback_list_still_cannot_be_deleted(
    harness: RealProvidersHarness,
) -> None:
    ctx = await harness.context("a", "session", "admin")
    pinned = await _openai(harness, ctx, "pinned")
    fallback = await _openai(harness, ctx, "fallback")
    # The version pins another provider's model and names this one only as a fallback.
    harness.versions.publish(ctx.tenant_id, _chat(pinned), [_chat(fallback)])
    keys_before = await harness.provider_key_secret_count(ctx)
    audit_before = len(await harness.audit_entries(ctx))
    events_before = len(await harness.events(ctx))

    assert await _code(harness.service.delete_provider(ctx, fallback.id)) == (
        "provider.in_use",
        409,
    )
    # Nothing removed: the row, its catalogue, its key in M3, and no delete recorded or emitted.
    assert (await harness.service.get_provider(ctx, fallback.id)).has_key
    assert await harness.service.get_model(ctx, fallback.id, _chat(fallback).model_name)
    assert await harness.provider_key_secret_count(ctx) == keys_before
    assert len(await harness.audit_entries(ctx)) == audit_before
    assert len(await harness.events(ctx)) == events_before
    # M4 asked about this provider, in this tenant.
    assert harness.versions.asked[-1] == (ctx.tenant_id, fallback.id)


async def test_a_version_in_another_tenant_does_not_hold_a_provider(
    harness: RealProvidersHarness,
) -> None:
    """The count is asked under the caller's own context, so another tenant's published version
    naming the same provider id cannot block this tenant's delete."""
    ctx = await harness.context("a", "session", "admin")
    other = await harness.context("b", "session", "admin")
    created = await _openai(harness, ctx)
    harness.versions.publish(other.tenant_id, _chat(created))
    await harness.service.delete_provider(ctx, created.id)
    assert await _code(harness.service.get_provider(ctx, created.id)) == (
        "provider.not_found",
        404,
    )


# --- the embedding default ---------------------------------------------------------------------


async def test_embedding_default_must_embed_and_a_refusal_writes_nothing(
    harness: RealProvidersHarness,
) -> None:
    ctx = await harness.context("a", "session", "admin")
    created = await _openai(harness, ctx)
    chat = _chat(created)
    await harness.service.set_model_defaults(
        ctx, ModelDefaultsUpdate(new_agent_model=chat, fallback_order=[])
    )
    events_before = len(await harness.events(ctx))
    with pytest.raises(ApiError) as refused:
        await harness.service.set_model_defaults(
            ctx, ModelDefaultsUpdate(fallback_order=[chat], embedding_model=chat)
        )
    assert (refused.value.code, refused.value.status) == ("model.capability_missing", 400)
    assert refused.value.details == {"field": "embedding_model", "capability": "embeddings"}
    # One write or none: the fallback order in the refused body did not land either.
    kept = await harness.service.get_model_defaults(ctx)
    assert (kept.new_agent_model, kept.fallback_order, kept.embedding_model) == (chat, [], None)
    assert len(await harness.events(ctx)) == events_before


async def test_an_unknown_model_is_not_found_before_the_capability_is_judged(
    harness: RealProvidersHarness,
) -> None:
    ctx = await harness.context("a", "session", "admin")
    created = await _openai(harness, ctx)
    missing = ModelRef(provider_id=created.id, model_name="no-such-model")
    body = ModelDefaultsUpdate(fallback_order=[missing], embedding_model=_chat(created))
    assert await _code(harness.service.set_model_defaults(ctx, body)) == ("model.not_found", 404)
    unknown_embedding = ModelDefaultsUpdate(fallback_order=[], embedding_model=missing)
    assert await _code(harness.service.set_model_defaults(ctx, unknown_embedding)) == (
        "model.not_found",
        404,
    )


async def test_another_tenants_embedding_model_is_not_found(
    harness: RealProvidersHarness,
) -> None:
    ctx = await harness.context("a", "session", "admin")
    other = await harness.context("b", "session", "admin")
    theirs = await _openai(harness, other)
    body = ModelDefaultsUpdate(fallback_order=[], embedding_model=_embedding(theirs))
    assert await _code(harness.service.set_model_defaults(ctx, body)) == ("model.not_found", 404)
    assert (await harness.service.get_model_defaults(ctx)).embedding_model is None


async def test_the_database_refuses_half_an_embedding_default(
    harness: RealProvidersHarness,
) -> None:
    ctx = await harness.context("a", "session", "admin")
    created = await _openai(harness, ctx)
    tenant = to_uuid(ctx.tenant_id, "ten")
    for provider, model in ((to_uuid(created.id, "prv"), None), (None, "text-embedding-3-small")):
        with pytest.raises(psycopg.errors.CheckViolation):
            harness.su.execute(
                "INSERT INTO m04_providers.model_defaults "
                "(tenant_id, embedding_provider_id, embedding_model) VALUES (%s, %s, %s)",
                (tenant, provider, model),
            )


# --- the assistant and new-agent defaults (oaf-api#27) -------------------------------------------


async def _with_image_model(
    harness: RealProvidersHarness, ctx: TenantContext
) -> tuple[ModelRef, ModelRef]:
    """A provider whose catalogue holds one chat model and one image model, as an OpenAI listing
    does: the image model cannot call tools, so it cannot run the assistant."""
    created = await _openai(harness, ctx)
    await harness.set_catalogue(
        ctx,
        created.id,
        [
            ModelInfo(model_name="chat", capabilities=ModelCapabilities(tools=True)),
            ModelInfo(model_name="image", capabilities=ModelCapabilities(images=True)),
        ],
    )
    return (
        ModelRef(provider_id=created.id, model_name="chat"),
        ModelRef(provider_id=created.id, model_name="image"),
    )


@pytest.mark.parametrize("field", ["assistant_model", "new_agent_model"])
async def test_a_default_that_cannot_run_the_assistant_is_refused_and_writes_nothing(
    harness: RealProvidersHarness, field: str
) -> None:
    ctx = await harness.context("a", "session", "admin")
    chat, image = await _with_image_model(harness, ctx)
    events_before = len(await harness.events(ctx))
    with pytest.raises(ApiError) as refused:
        await harness.service.set_model_defaults(
            ctx, ModelDefaultsUpdate(fallback_order=[chat], **{field: image})
        )
    assert (refused.value.code, refused.value.status) == ("model.capability_missing", 400)
    assert refused.value.details == {"field": field, "capability": ASSISTANT_CAPABILITY}
    kept = await harness.service.get_model_defaults(ctx)
    assert (kept.assistant_model, kept.new_agent_model, kept.fallback_order) == (None, None, [])
    assert len(await harness.events(ctx)) == events_before


@pytest.mark.parametrize("field", ["assistant_model", "new_agent_model"])
async def test_a_stored_default_that_cannot_run_the_assistant_is_kept_when_sent_back_unchanged(
    harness: RealProvidersHarness, field: str
) -> None:
    """A default stored before the rule, or whose catalogue row lost ``tools`` on a refresh, does
    not block every later write that sends it back as it was (the picker sends all three). Only
    a change to it is judged, so moving it to another such model is still refused."""
    ctx = await harness.context("a", "session", "admin")
    chat, image = await _with_image_model(harness, ctx)
    await harness.service.set_model_defaults(ctx, ModelDefaultsUpdate(fallback_order=[]))
    column = field.removesuffix("_model")
    harness.su.execute(
        f"UPDATE m04_providers.model_defaults SET {column}_provider_id = %s, {field} = %s "
        "WHERE tenant_id = %s",
        (to_uuid(image.provider_id, "prv"), image.model_name, to_uuid(ctx.tenant_id, "ten")),
    )
    kept = await harness.service.set_model_defaults(
        ctx, ModelDefaultsUpdate(fallback_order=[chat], **{field: image})
    )
    assert (getattr(kept, field), kept.fallback_order) == (image, [chat])

    created = await _openai(harness, ctx, "second")
    await harness.set_catalogue(
        ctx,
        created.id,
        [ModelInfo(model_name="speech", capabilities=ModelCapabilities())],
    )
    other = ModelRef(provider_id=created.id, model_name="speech")
    with pytest.raises(ApiError) as refused:
        await harness.service.set_model_defaults(
            ctx, ModelDefaultsUpdate(fallback_order=[], **{field: other})
        )
    assert refused.value.details == {"field": field, "capability": ASSISTANT_CAPABILITY}
    assert getattr(await harness.service.get_model_defaults(ctx), field) == image


async def test_a_default_that_can_run_the_assistant_is_accepted(
    harness: RealProvidersHarness,
) -> None:
    ctx = await harness.context("a", "session", "admin")
    chat, _ = await _with_image_model(harness, ctx)
    saved = await harness.service.set_model_defaults(
        ctx, ModelDefaultsUpdate(assistant_model=chat, new_agent_model=chat, fallback_order=[])
    )
    assert (saved.assistant_model, saved.new_agent_model) == (chat, chat)


async def test_the_picker_offers_exactly_the_models_the_write_accepts(
    harness: RealProvidersHarness,
) -> None:
    """The picker lists ``listModels?capability=<ASSISTANT_CAPABILITY>``; every model on that
    list is accepted as the assistant's default and every model left off it is refused."""
    ctx = await harness.context("a", "session", "admin")
    await _with_image_model(harness, ctx)
    offered = {
        m.model_name
        for m in (await harness.service.list_models(ctx, ASSISTANT_CAPABILITY, PageParams())).items
    }
    everything = (await harness.service.list_models(ctx, None, PageParams())).items
    assert offered == {"chat"}
    for model in everything:
        ref = ModelRef(provider_id=model.provider_id, model_name=model.model_name)
        outcome = await _code(
            harness.service.set_model_defaults(
                ctx, ModelDefaultsUpdate(assistant_model=ref, fallback_order=[])
            )
        )
        expected = None if model.model_name in offered else ("model.capability_missing", 400)
        assert outcome == expected, model.model_name
        assert runs_assistant(model.capabilities) == (model.model_name in offered)


# --- through the route --------------------------------------------------------------------------


@pytest.fixture
async def admin_http(
    harness: RealProvidersHarness,
) -> AsyncIterator[tuple[httpx.AsyncClient, TenantContext]]:
    """The real router over the real service, as the gateway mounts it under ``/v1``."""
    ctx = await harness.context("a", "session", "admin")
    app = FastAPI()
    install_error_handler(app)
    app.include_router(providers_router(harness.service, harness.m01.authorizer), prefix="/v1")
    app.dependency_overrides[current_context] = lambda: ctx
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
        yield http, ctx


async def test_the_route_keeps_a_left_out_embedding_default_and_clears_an_explicit_null(
    harness: RealProvidersHarness,
    admin_http: tuple[httpx.AsyncClient, TenantContext],
) -> None:
    http, ctx = admin_http
    created = await _openai(harness, ctx)
    embed = _embedding(created).model_dump()

    set_it = await http.put(
        "/v1/model-defaults", json={"fallback_order": [], "embedding_model": embed}
    )
    assert (set_it.status_code, set_it.json()["embedding_model"]) == (200, embed)

    # A phase 2 body, which never names the field: kept.
    left_out = await http.put("/v1/model-defaults", json={"fallback_order": []})
    assert (left_out.status_code, left_out.json()["embedding_model"]) == (200, embed)
    read = await http.get("/v1/model-defaults")
    assert read.json()["embedding_model"] == embed

    # An explicit null: cleared.
    cleared = await http.put(
        "/v1/model-defaults", json={"fallback_order": [], "embedding_model": None}
    )
    assert (cleared.status_code, cleared.json()["embedding_model"]) == (200, None)

    refused = await http.put(
        "/v1/model-defaults",
        json={"fallback_order": [], "embedding_model": _chat(created).model_dump()},
    )
    assert (refused.status_code, refused.json()["error"]["code"]) == (
        400,
        "model.capability_missing",
    )


# --- the production wiring: M4 over the real M6 -------------------------------------------------


def _unbound(harness: RealProvidersHarness) -> PostgresProviders:
    """M4 built the way ``build_providers`` builds it: no M6 handed in at construction."""
    return PostgresProviders(
        harness.engine,
        harness.vault.for_module("M4"),
        harness.audit,
        harness.m01.authorizer,
        KeyTests(harness.proxy),
        clock=harness.now,
        table=harness.service._table,
    )


async def _publish_pinning(
    harness: RealProvidersHarness, providers: PostgresProviders, ctx: TenantContext, model: ModelRef
) -> PostgresAgents:
    """The real M6 over the real M4 (``ProviderModels``, as ``create_app`` builds it), and one
    agent published with ``model`` pinned."""
    agents, draft = await _draft_pinning(harness, providers, ctx, model)
    await agents.publish_agent(ctx, draft.id, draft.revision)
    return agents


async def _draft_pinning(
    harness: RealProvidersHarness, providers: PostgresProviders, ctx: TenantContext, model: ModelRef
) -> tuple[PostgresAgents, Agent]:
    """The real M6 over the real M4, and one draft naming ``model``, not yet published."""
    harness.m01.registry.declare(M06_ACTIONS)
    agents = PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        ProviderModels(providers),
        StubEngines(),
        tools=StaticToolCatalogue(),
        connections=StubConnections(),
        pins=providers,
        clock=harness.now,
    )
    draft = await agents.create_agent(ctx, "Helper", None)
    draft = await agents.update_agent_draft(
        ctx,
        draft.id,
        draft.revision,
        AgentDraftChange(
            prompt="Answer briefly.",
            model=AgentModelChoice(provider_id=model.provider_id, model_name=model.model_name),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    return agents, draft


async def test_the_production_wiring_refuses_deleting_a_provider_a_published_version_pins(
    harness: RealProvidersHarness,
) -> None:
    ctx = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    pinned = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="pinned", key=SecretStr(KEY))
    )
    free = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="free", key=SecretStr(KEY))
    )
    agents = await _publish_pinning(harness, providers, ctx, _chat(pinned))

    # Unbound, the check cannot run, and the delete is refused rather than allowed.
    assert await _code(providers.delete_provider(ctx, free.id)) == ("platform.unavailable", 503)
    assert (await providers.get_provider(ctx, free.id)).has_key

    providers.use_agents(agents)  # what create_app does once M6 exists
    assert await _code(providers.delete_provider(ctx, pinned.id)) == ("provider.in_use", 409)
    assert (await providers.get_provider(ctx, pinned.id)).has_key
    # The control: a provider no version uses still deletes through the same wiring.
    await providers.delete_provider(ctx, free.id)
    assert await _code(providers.get_provider(ctx, free.id)) == ("provider.not_found", 404)


async def test_the_real_count_sees_a_provider_named_only_in_a_fallback_list(
    harness: RealProvidersHarness,
) -> None:
    """The slice publishes no fallback list yet, so the version is a copy of a published one with
    its pin moved to another provider and this one only in ``fallback``."""
    ctx = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    primary = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="primary", key=SecretStr(KEY))
    )
    backup = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="backup", key=SecretStr(KEY))
    )
    agents = await _publish_pinning(harness, providers, ctx, _chat(primary))
    providers.use_agents(agents)
    assert await agents.count_versions_using_provider(ctx, backup.id) == 0
    model = {"provider_id": backup.id, "model_name": _chat(backup).model_name}
    harness.su.execute(
        "INSERT INTO m06_agents.agent_versions "
        "(tenant_id, agent_id, version, definition, created_by) "
        "SELECT tenant_id, agent_id, version + 1, jsonb_set(jsonb_set(definition, "
        "'{model,fallback}', jsonb_build_array(%s::jsonb)), '{model,provider_ids}', "
        "jsonb_build_array(definition #>> '{model,model,provider_id}')), created_by "
        "FROM m06_agents.agent_versions WHERE tenant_id = %s",
        (psycopg.types.json.Jsonb(model), to_uuid(ctx.tenant_id, "ten")),
    )
    assert await agents.count_versions_using_provider(ctx, backup.id) == 1
    assert await _code(providers.delete_provider(ctx, backup.id)) == ("provider.in_use", 409)
    # Another tenant asking about the same id counts nothing: the count is inside the wall.
    other = await harness.context("b", "session", "owner")
    assert await agents.count_versions_using_provider(other, backup.id) == 0


# --- two transactions at once -------------------------------------------------------------------


async def _blocked(task: "asyncio.Task[object]") -> bool:
    await asyncio.sleep(0.5)
    return not task.done()


async def test_a_left_out_embedding_default_is_read_under_the_row_lock_and_not_written_back(
    harness: RealProvidersHarness,
) -> None:
    """While another transaction holds the defaults row and clears the embedding default, an
    update that leaves the field out waits, and then keeps the other transaction's value -- not
    the one it would have read before the lock."""
    ctx = await harness.context("a", "session", "admin")
    created = await _openai(harness, ctx)
    await harness.service.set_model_defaults(
        ctx, ModelDefaultsUpdate(fallback_order=[], embedding_model=_embedding(created))
    )
    tenant = to_uuid(ctx.tenant_id, "ten")
    other = admin(harness.database)
    other.autocommit = False
    try:
        other.execute(
            "SELECT 1 FROM m04_providers.model_defaults WHERE tenant_id = %s FOR UPDATE", (tenant,)
        )
        update = asyncio.create_task(
            harness.service.set_model_defaults(
                ctx, ModelDefaultsUpdate(new_agent_model=_chat(created), fallback_order=[])
            )
        )
        assert await _blocked(update), "the update did not wait for the row lock"
        other.execute(
            "UPDATE m04_providers.model_defaults "
            "SET embedding_provider_id = NULL, embedding_model = NULL WHERE tenant_id = %s",
            (tenant,),
        )
        other.commit()
        result = await asyncio.wait_for(update, 10)
    finally:
        other.close()
    # The other transaction cleared it; the stale value from before the lock is not written back.
    assert (result.embedding_model, result.new_agent_model) == (None, _chat(created))
    assert (await harness.service.get_model_defaults(ctx)).embedding_model is None


async def test_a_delete_waits_for_a_concurrent_default_naming_the_provider_and_is_refused(
    harness: RealProvidersHarness,
) -> None:
    """A transaction that names the provider as a default while holding the row commits first;
    the delete that started meanwhile waits for it and then refuses."""
    ctx = await harness.context("a", "session", "admin")
    created = await _openai(harness, ctx)
    await harness.service.set_model_defaults(ctx, ModelDefaultsUpdate(fallback_order=[]))
    tenant = to_uuid(ctx.tenant_id, "ten")
    other = admin(harness.database)
    other.autocommit = False
    try:
        other.execute(
            "SELECT 1 FROM m04_providers.model_defaults WHERE tenant_id = %s FOR UPDATE", (tenant,)
        )
        delete = asyncio.create_task(harness.service.delete_provider(ctx, created.id))
        assert await _blocked(delete), "the delete did not wait for the row lock"
        other.execute(
            "UPDATE m04_providers.model_defaults "
            "SET new_agent_provider_id = %s, new_agent_model = %s WHERE tenant_id = %s",
            (to_uuid(created.id, "prv"), _chat(created).model_name, tenant),
        )
        other.commit()
        outcome = await asyncio.wait_for(_code(delete), 10)
    finally:
        other.close()
    assert outcome == ("provider.in_use", 409)
    assert (await harness.service.get_provider(ctx, created.id)).has_key


async def test_a_default_naming_a_provider_waits_for_its_delete_and_finds_it_gone(
    harness: RealProvidersHarness,
) -> None:
    """The other order: the delete holds the row, so the update that names the provider waits
    and then answers ``model.not_found`` rather than storing a default for a deleted provider."""
    ctx = await harness.context("a", "session", "admin")
    created = await _openai(harness, ctx)
    await harness.service.set_model_defaults(ctx, ModelDefaultsUpdate(fallback_order=[]))
    gate = asyncio.Event()
    release = asyncio.Event()
    real = harness.versions.count_versions_using_provider

    async def held(ctx_: TenantContext, provider_id: str) -> int:
        gate.set()  # the delete is inside its transaction, holding the row
        await release.wait()
        return await real(ctx_, provider_id)

    harness.versions.count_versions_using_provider = held  # type: ignore[method-assign]
    delete = asyncio.create_task(harness.service.delete_provider(ctx, created.id))
    await asyncio.wait_for(gate.wait(), 10)
    update = asyncio.create_task(
        harness.service.set_model_defaults(
            ctx, ModelDefaultsUpdate(new_agent_model=_chat(created), fallback_order=[])
        )
    )
    assert await _blocked(update), "the update did not wait for the delete's row lock"
    release.set()
    await asyncio.wait_for(delete, 10)
    assert await asyncio.wait_for(_code(update), 10) == ("model.not_found", 404)
    assert (await harness.service.get_model_defaults(ctx)).new_agent_model is None


# --- publish against deleteProvider (oaf-api#47, carried from oaf-api#456) -----------------------


async def test_a_publish_waits_for_a_concurrent_delete_of_its_provider_and_is_refused(
    harness: RealProvidersHarness,
) -> None:
    """``deleteProvider`` holds the defaults row (and has counted no version); a publish pinning
    that provider waits on the same lock in its write transaction, then finds it gone. Without
    the lock the publish would commit a version pinning a provider that no longer exists."""
    ctx = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    created = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="pinned", key=SecretStr(KEY))
    )
    agents, draft = await _draft_pinning(harness, providers, ctx, _chat(created))
    providers.use_agents(agents)
    gate, release = asyncio.Event(), asyncio.Event()
    real = agents.count_versions_using_provider

    async def held(ctx_: TenantContext, provider_id: str) -> int:
        counted = await real(ctx_, provider_id)
        gate.set()  # the delete is inside its transaction, holding the row, having counted 0
        await release.wait()
        return counted

    agents.count_versions_using_provider = held  # type: ignore[method-assign]
    delete = asyncio.create_task(providers.delete_provider(ctx, created.id))
    await asyncio.wait_for(gate.wait(), 10)
    publish = asyncio.create_task(agents.publish_agent(ctx, draft.id, draft.revision))
    assert await _blocked(publish), "the publish did not wait for the delete's row lock"
    release.set()
    await asyncio.wait_for(delete, 10)
    assert await asyncio.wait_for(_code(publish), 10) == ("provider.not_found", 404)
    assert harness.su.execute("SELECT count(*) FROM m06_agents.agent_versions").fetchone() == (0,)


async def test_a_delete_waits_for_a_concurrent_publish_pinning_its_provider_and_is_refused(
    harness: RealProvidersHarness,
) -> None:
    """The other order: the publish holds the row in its write transaction, so the delete waits,
    then counts the version that publish committed and answers ``provider.in_use``."""
    ctx = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    created = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="pinned", key=SecretStr(KEY))
    )
    agents, draft = await _draft_pinning(harness, providers, ctx, _chat(created))
    providers.use_agents(agents)
    gate, release = asyncio.Event(), asyncio.Event()
    real = providers.hold_providers_for_pin

    async def held(conn: object, ctx_: TenantContext, provider_ids: object) -> None:
        await real(conn, ctx_, provider_ids)  # type: ignore[arg-type]
        gate.set()  # the publish holds the row inside its write transaction
        await release.wait()

    providers.hold_providers_for_pin = held  # type: ignore[method-assign,assignment]
    publish = asyncio.create_task(agents.publish_agent(ctx, draft.id, draft.revision))
    await asyncio.wait_for(gate.wait(), 10)
    delete = asyncio.create_task(providers.delete_provider(ctx, created.id))
    assert await _blocked(delete), "the delete did not wait for the publish's row lock"
    release.set()
    assert (await asyncio.wait_for(publish, 10)).version == 1
    assert await asyncio.wait_for(_code(delete), 10) == ("provider.in_use", 409)


async def test_a_publish_that_waits_on_the_defaults_row_past_its_lease_is_refused(
    harness: RealProvidersHarness,
) -> None:
    """The edit lock is judged after the defaults row is granted, not before. A delete of another
    provider holds the defaults row; the publish waits on it in its write transaction while its
    caller's 120 s lease runs out. Checked before the wait, the lock would still look live and the
    publish would commit with nobody holding the lock -- an admin could already have taken it."""
    ctx = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    pinned = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="pinned", key=SecretStr(KEY))
    )
    other = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="other", key=SecretStr(KEY))
    )
    agents, draft = await _draft_pinning(harness, providers, ctx, _chat(pinned))
    providers.use_agents(agents)
    gate, release = asyncio.Event(), asyncio.Event()
    real = agents.count_versions_using_provider

    async def held(ctx_: TenantContext, provider_id: str) -> int:
        counted = await real(ctx_, provider_id)
        gate.set()  # the delete is inside its transaction, holding the defaults row
        await release.wait()
        return counted

    agents.count_versions_using_provider = held  # type: ignore[method-assign]
    delete = asyncio.create_task(providers.delete_provider(ctx, other.id))
    await asyncio.wait_for(gate.wait(), 10)
    publish = asyncio.create_task(agents.publish_agent(ctx, draft.id, draft.revision))
    assert await _blocked(publish), "the publish did not wait for the defaults row"
    await harness.advance(LOCK_LEASE)  # the lease runs out while the publish waits
    release.set()
    await asyncio.wait_for(delete, 10)
    assert await asyncio.wait_for(_code(publish), 10) == ("agent.lock_not_held", 409)
    assert harness.su.execute("SELECT count(*) FROM m06_agents.agent_versions").fetchone() == (0,)


# ------------------------------- a refused draft model, over the real M4 (OpenAgenticFramework#573)


async def test_a_refused_draft_model_names_the_real_providers(
    harness: RealProvidersHarness,
) -> None:
    """The production wiring (``ProviderModels``) names the tenant's providers from M4's own
    rows, with no ``provider.read`` asked of M1 -- the assistant's run serving the draft write is
    never granted that read, so a list taken through ``listProviders`` came back empty for it."""
    ctx = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    feed = await providers.create_provider(
        ctx, ProviderCreate(kind="openai", name="Feeds key", key=SecretStr(KEY))
    )
    agents, draft = await _draft_pinning(harness, providers, ctx, _chat(feed))
    typo = feed.id[:-2]  # the live mistake: two characters dropped
    with pytest.raises(ApiError) as caught:
        await agents.update_agent_draft(
            ctx,
            draft.id,
            draft.revision,
            AgentDraftChange(model=AgentModelChoice(provider_id=typo, model_name="gpt-x")),
        )
    assert (caught.value.code, caught.value.status) == ("request.validation", 400)
    assert caught.value.details["reason"] == "provider_not_found"
    assert caught.value.details["providers"] == [{"id": feed.id, "name": "Feeds key"}]


async def test_a_caller_without_agent_edit_is_refused_before_any_model_lookup(
    harness: RealProvidersHarness,
) -> None:
    """The refusal that names providers comes only after ``agent.edit``: a viewer is refused by
    authorization, never sees a provider, and M4 is not asked about the model."""
    owner = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    feed = await providers.create_provider(
        owner, ProviderCreate(kind="openai", name="Feeds key", key=SecretStr(KEY))
    )
    agents, draft = await _draft_pinning(harness, providers, owner, _chat(feed))
    viewer = await harness.context("a", "session", "viewer")
    asked: list[str] = []
    real_get_model = providers.get_model

    async def spy(ctx: TenantContext, provider_id: str, model_name: str) -> object:
        asked.append(provider_id)
        return await real_get_model(ctx, provider_id, model_name)

    providers.get_model = spy  # type: ignore[assignment,method-assign]
    with pytest.raises(ApiError) as caught:
        await agents.update_agent_draft(
            viewer,
            draft.id,
            draft.revision,
            AgentDraftChange(model=AgentModelChoice(provider_id=feed.id[:-2], model_name="x")),
        )
    assert caught.value.code in ("auth.forbidden", "agent.not_found")
    assert "providers" not in caught.value.details
    assert feed.id not in str(caught.value.details)
    assert asked == []


async def test_the_provider_list_names_every_provider_whatever_its_models(
    harness: RealProvidersHarness,
) -> None:
    """Read from the providers themselves, not derived from a page of models: a provider with no
    models is listed, and so are the others when one has more models than any page holds."""
    import json

    ctx = await harness.context("a", "session", "owner")
    providers = _unbound(harness)
    made = []
    for name in ("Empty", "Big", "Plain"):
        made.append(
            await providers.create_provider(
                ctx, ProviderCreate(kind="openai", name=name, key=SecretStr(KEY))
            )
        )
    empty, big, plain = made
    harness.proxy.set_raw_answer(ctx.tenant_id, empty.id, 200, b'{"object": "list", "data": []}')
    assert (await providers.test_provider(ctx, empty.id)).models_found == 0
    many = {"object": "list", "data": [{"id": f"gpt-bulk-{n:03d}"} for n in range(250)]}
    harness.proxy.set_raw_answer(ctx.tenant_id, big.id, 200, json.dumps(many).encode())
    assert (await providers.test_provider(ctx, big.id)).models_found == 250

    named = await ProviderModels(providers).list_provider_names(ctx)
    assert named == [(empty.id, "Empty"), (big.id, "Big"), (plain.id, "Plain")]
