# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The output schema an agent declares, checked at the write (oaf-api#708).

``input_schema`` was checked with the kernel's ``input_schema_problem`` from the day it was added;
``output_schema`` was stored unvalidated. Measured on a live install, 2026-12-02: the assistant
built an agent whose schema nested ``required`` **inside** ``properties``, so a property's value was
an array. It saved, it published, and the first run failed at the provider:

    engine.llm_error -- the model call failed: request.validation status=400
      field=schema keyword=type at=properties/<name>

after a box had started, naming the model rather than the agent's own definition. The metaschema
reaches the same verdict in the same words (``keyword=type``, ``at=properties/required``) with no
run at all, which is what these tests hold.

**Legality only, deliberately.** A provider's structured-output mode accepts a narrower subset than
JSON Schema, so a legal schema can still be refused at a run; narrowing here would refuse schemas
that already publish and work. The last test pins that boundary so nobody tightens it by accident.
"""

from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.providers.structured import check_schema as runtime_check_schema

from oaf_api.m06_agents import service as m06_service
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import MINIMAL, STUB_PROVIDER, STUB_TOOLS_MODEL, RealAgentsHarness

#: The corrected form of the schema that produced the ticket: ``required`` beside ``properties``.
GOOD: dict[str, Any] = {
    "type": "object",
    "properties": {
        "watches": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["model_name", "price"],
                "properties": {"model_name": {"type": "string"}, "price": {"type": "string"}},
            },
        }
    },
    "required": ["watches"],
}

#: Exactly what was stored on the live install: ``required`` nested inside ``properties``, so the
#: value at ``properties/required`` is an array where a schema must be.
BROKEN: dict[str, Any] = {
    "type": "object",
    "properties": {
        "watches": GOOD["properties"]["watches"],
        "required": ["watches"],
    },
}


async def _draft(harness: RealAgentsHarness, ctx: TenantContext) -> tuple[str, int]:
    agent = await harness.service.create_agent(ctx, "Watches", None)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Read the page and list the watches.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    return agent.id, agent.revision


async def _refusal(harness: RealAgentsHarness, schema: Any) -> ApiError:
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    with pytest.raises(ApiError) as caught:
        await harness.service.update_agent_draft(
            ctx, agent_id, revision, AgentDraftChange(output_schema=schema)
        )
    after = await harness.service.get_agent(ctx, agent_id)
    assert (after.output_schema, after.revision) == (None, revision), "a refusal wrote nothing"
    return caught.value


async def test_the_schema_from_the_live_failure_is_refused_at_the_write(
    harness: RealAgentsHarness,
) -> None:
    """The regression, by value rather than by description."""
    error = await _refusal(harness, BROKEN)
    assert (error.code, error.status) == ("request.validation", 400)
    assert error.details == {
        "field": "output_schema",
        "at": "properties/required",
        "keyword": "type",
    }


async def test_a_schema_that_is_not_a_schema_at_all_is_refused(
    harness: RealAgentsHarness,
) -> None:
    error = await _refusal(harness, {"type": "nonsense"})
    assert error.details["field"] == "output_schema"
    assert error.details["at"] == "type"


async def test_a_valid_schema_is_stored_frozen_and_snapshotted(
    harness: RealAgentsHarness,
) -> None:
    """The case that must NOT be refused, so the check cannot be one that rejects everything --
    carried through **publish and a test snapshot**, which is where the second check sits."""
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    saved = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(output_schema=GOOD)
    )
    assert saved.output_schema == GOOD
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent_id)
    assert (await harness.service.get_test_snapshot(ctx, snapshot)).output_schema == GOOD
    version = await harness.service.publish_agent(ctx, agent_id, saved.revision)
    assert version.definition.output_schema == GOOD


async def test_the_api_refuses_exactly_what_the_run_refuses(
    harness: RealAgentsHarness,
) -> None:
    """**The invariant both review rounds were really about.** This check defers to the kernel's
    ``check_schema``, which is what the run applies before a model answer is validated.

    A Draft 7 tuple ``items`` is the case that pins it. An earlier version honoured ``$schema`` and
    admitted this -- and the run would then have refused it, making the API more permissive than
    the platform. Draft 2020-12 is the runtime's dialect, so this is refused here too, and the
    author is told at the write instead of after a box starts.
    """
    draft7 = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "array",
        "items": [{"type": "string"}],
    }
    error = await _refusal(harness, draft7)
    assert error.details["field"] == "output_schema"
    assert error.details["at"] == "items"
    # The same input, through the kernel's own check: the two must agree, or this service is
    # stricter or looser than the run it is protecting.
    with pytest.raises(ApiError) as runtime:
        runtime_check_schema(draft7)
    assert runtime.value.details["at"] == error.details["at"]


async def test_a_schema_that_makes_the_metaschema_itself_raise_is_a_refusal_not_a_500(
    harness: RealAgentsHarness,
) -> None:
    """The metaschema raises more than ``SchemaError``, and the first version let those escape.

    ``a{4294967296}`` in a ``pattern`` raises ``OverflowError``; deep nesting raises
    ``RecursionError``. Escaping meant a 500 where the old behaviour was the provider's 400 -- worse
    than the fault being fixed. Both must answer ``request.validation``.
    """
    # TWO depths, because they take different paths and a round found the test proving only one.
    # Measured: `json.dumps` serialises 2,000 levels fine, so that depth clears the probe and the
    # RecursionError comes from the VALIDATOR; at 10,000 `json.dumps` itself raises and the probe
    # refuses it before the validator is reached. Narrowing either handler must fail this test.
    shallow: Any = {}
    for _ in range(2_000):
        shallow = {"not": shallow}
    deep: Any = {}
    for _ in range(10_000):
        deep = {"not": deep}
    for schema in ({"pattern": "a{4294967296}"}, shallow, deep):
        error = await _refusal(harness, schema)
        assert (error.code, error.status) == ("request.validation", 400), schema
        assert error.details["field"] == "output_schema"


async def test_only_at_and_keyword_are_passed_on(harness: RealAgentsHarness) -> None:
    """A validator message embeds the offending value, so this refusal forwards an allowlist rather
    than every key the kernel supplied. Without it, a future kernel detail would echo an author's
    schema content into the error."""
    error = await _refusal(harness, BROKEN)
    assert set(error.details) == {"field", "at", "keyword"}, error.details


async def test_a_value_that_is_not_json_is_refused(harness: RealAgentsHarness) -> None:
    """``json.dumps`` emits bare ``NaN`` by default and ``const`` constrains nothing, so without
    ``allow_nan=False`` a non-JSON value passed as JSON."""
    error = await _refusal(harness, {"const": float("nan")})
    assert error.details == {"field": "output_schema", "at": "(root)"}


async def test_the_location_names_the_property_the_author_wrote(
    harness: RealAgentsHarness,
) -> None:
    """The first version built the location by rewriting the path string with
    ``.replace(".", "/")``, so a fault under a property called ``a.b`` was reported under ``a/b`` --
    a different property. The segments are joined, never rewritten."""
    error = await _refusal(harness, {"properties": {"a.b": []}})
    assert error.details["at"] == "properties/a.b"


async def test_the_draft_whose_schema_is_now_refused_cannot_be_frozen(
    harness: RealAgentsHarness,
) -> None:
    """**The second check, and why it is there.** A draft saved before this existed can hold a
    schema the write would now refuse. Freezing it would put it beyond repair: a published version
    cannot be edited, so an agent whose only fault is its schema would never run and could not be
    fixed. The write is bypassed here exactly as history would have."""
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    # The write check is turned off for this one save, which is the state a draft stored before
    # this change is in. Nothing else is faked: the row goes through the real write path.
    original = m06_service._check_output_schema
    m06_service._check_output_schema = lambda schema: None  # type: ignore[assignment]
    try:
        saved = await harness.service.update_agent_draft(
            ctx, agent_id, revision, AgentDraftChange(output_schema=BROKEN)
        )
    finally:
        m06_service._check_output_schema = original  # type: ignore[assignment]
    assert saved.output_schema == BROKEN, "the bypass stored the legacy draft"

    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, saved.revision)
    assert caught.value.details["field"] == "output_schema"
    assert caught.value.details["at"] == "properties/required"
    assert caught.value.details["keyword"] == "type"

    # And a test snapshot, which freezes through the same helper: a round pointed out that testing
    # publish alone would pass while snapshots still froze the malformed draft.
    with pytest.raises(ApiError) as snapshotted:
        await harness.service.freeze_draft_for_test(ctx, agent_id)
    assert snapshotted.value.details["field"] == "output_schema"


async def test_a_legal_schema_a_provider_may_still_refuse_is_admitted(
    harness: RealAgentsHarness,
) -> None:
    """The boundary: this check is about legality, not about one provider's subset.

    A root that is not an object, and a schema with no ``additionalProperties: false``, are both
    outside OpenAI's structured-output subset and both legal JSON Schema. Refusing them here would
    break agents that publish today, so they are admitted and the run reports the provider's own
    refusal. If this test is ever changed to expect a refusal, that is a behaviour change and wants
    its own ruling (oaf-api#708).
    """
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    saved = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(output_schema={"type": "string"})
    )
    assert saved.output_schema == {"type": "string"}
