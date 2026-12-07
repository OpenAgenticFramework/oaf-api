# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A draft's ``model`` must name a model M4 knows, and a refusal says what to send instead
(M06 amendment 2026-11-27, OpenAgenticFramework#573).

Measured on a live assistant build: a provider id with two characters dropped answered a bare
``request.bad_id``, a well-formed id naming no provider was stored silently, and the assistant gave
up with no model on the agent.
"""

import pytest
from oaf_kernel.errors import ApiError

from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice
from tests.m06.harness import STUB_MODEL, STUB_PROVIDER, STUB_TOOLS_MODEL, RealAgentsHarness

#: The live typo: the real id with two characters dropped (30 hex digits, not 32).
TYPO = "prv_01a21d3cf1ad728bb75e88bffcbfb3"
#: Well formed, and no provider of the tenant.
UNKNOWN = "prv_" + "9" * 32


async def _draft(h: RealAgentsHarness) -> tuple[object, str, int]:
    ctx = await h.context("t1", "session", "owner")
    agent = await h.service.create_agent(ctx, "Digest", None)
    return ctx, agent.id, agent.revision


async def _refused(h: RealAgentsHarness, provider_id: str, model_name: str) -> ApiError:
    ctx, agent_id, revision = await _draft(h)
    h.models.names[STUB_PROVIDER] = "OpenAI"
    with pytest.raises(ApiError) as caught:
        await h.service.update_agent_draft(
            ctx,  # type: ignore[arg-type]
            agent_id,
            revision,
            AgentDraftChange(
                model=AgentModelChoice(provider_id=provider_id, model_name=model_name)
            ),
        )
    # Nothing was written: the draft is at the revision it was read at, with no model.
    after = await h.service.get_agent(ctx, agent_id)  # type: ignore[arg-type]
    assert (after.revision, after.model) == (revision, None)
    return caught.value


def _expected(reason: str) -> dict[str, object]:
    return {
        "field": "model",
        "reason": reason,
        "expected_fields": ["provider_id", "model_name"],
        "providers": [{"id": STUB_PROVIDER, "name": "OpenAI"}],
    }


async def test_a_draft_model_naming_an_unknown_provider_is_refused_with_the_providers(
    harness: RealAgentsHarness,
) -> None:
    refused = await _refused(harness, UNKNOWN, STUB_MODEL)
    assert (refused.code, refused.status) == ("request.validation", 400)
    assert refused.details == _expected("provider_not_found")


async def test_a_draft_model_with_a_malformed_provider_id_is_refused_with_the_providers(
    harness: RealAgentsHarness,
) -> None:
    """The live typo answers the same refusal, not a bare ``request.bad_id``."""
    refused = await _refused(harness, TYPO, STUB_MODEL)
    assert (refused.code, refused.status) == ("request.validation", 400)
    assert refused.details == _expected("provider_not_found")


async def test_a_draft_model_unknown_to_the_catalogue_is_refused(
    harness: RealAgentsHarness,
) -> None:
    refused = await _refused(harness, STUB_PROVIDER, "no-such-model")
    assert (refused.code, refused.status) == ("request.validation", 400)
    assert refused.details == _expected("model_not_found")


async def test_a_known_model_is_written(harness: RealAgentsHarness) -> None:
    """The control: the check refuses only what M4 does not know."""
    ctx, agent_id, revision = await _draft(harness)
    chosen = AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)
    agent = await harness.service.update_agent_draft(
        ctx,  # type: ignore[arg-type]
        agent_id,
        revision,
        AgentDraftChange(model=chosen),
    )
    assert (agent.model, agent.revision) == (chosen, revision + 1)


async def test_an_unchanged_stale_model_does_not_block_saving_other_fields(
    harness: RealAgentsHarness,
) -> None:
    """A model that left the catalogue after it was chosen: the screen sends the whole draft on
    save, so re-sending the stored model must not block a prompt edit."""
    ctx, agent_id, revision = await _draft(harness)
    harness.models.add(STUB_PROVIDER, "retiring")
    chosen = AgentModelChoice(provider_id=STUB_PROVIDER, model_name="retiring")
    agent = await harness.service.update_agent_draft(
        ctx,  # type: ignore[arg-type]
        agent_id,
        revision,
        AgentDraftChange(model=chosen),
    )
    del harness.models.models[(STUB_PROVIDER, "retiring")]
    agent = await harness.service.update_agent_draft(
        ctx,  # type: ignore[arg-type]
        agent_id,
        agent.revision,
        AgentDraftChange(prompt="Summarise the feed.", model=chosen),
    )
    assert (agent.prompt, agent.model) == ("Summarise the feed.", chosen)


async def test_an_unchanged_model_saves_while_m4_is_unavailable(
    harness: RealAgentsHarness,
) -> None:
    """A prompt-only save of the whole draft asks M4 nothing about the stored model."""
    ctx, agent_id, revision = await _draft(harness)
    chosen = AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)
    agent = await harness.service.update_agent_draft(
        ctx,  # type: ignore[arg-type]
        agent_id,
        revision,
        AgentDraftChange(model=chosen),
    )

    async def down(*_: object) -> None:
        raise ApiError("platform.unavailable", status=503)

    harness.models.get_model = down  # type: ignore[assignment,method-assign]
    agent = await harness.service.update_agent_draft(
        ctx,  # type: ignore[arg-type]
        agent_id,
        agent.revision,
        AgentDraftChange(prompt="Summarise the feed.", model=chosen),
    )
    assert (agent.prompt, agent.model) == ("Summarise the feed.", chosen)
    # The control: a changed model does ask M4, and its outage is not turned into a refusal.
    with pytest.raises(ApiError) as caught:
        await harness.service.update_agent_draft(
            ctx,  # type: ignore[arg-type]
            agent_id,
            agent.revision,
            AgentDraftChange(
                model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL)
            ),
        )
    assert caught.value.code == "platform.unavailable"
