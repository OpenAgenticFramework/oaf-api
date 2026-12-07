# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The per-case rules moved out of the prompt into the kernel's recipes (OpenAgenticFramework#743).

Each rule below was a prompt paragraph written after a failure on the beta tester. It now lives in
one place, ``oaf_kernel.workflows.recipes``: a run whose pins carry ``recipes.find`` searches it,
and a run whose pins do not is served every recipe as text. The incidents stay named on each test.
"""

from typing import Any

import pytest
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.workflows.recipes import render_recipes

from oaf_api.m15_assistant.definition import (
    RECIPE_TOOL,
    TOOL_LINES,
    package_tools,
    pin_package_tools,
    prompt,
    recipe_fallback,
    served_definition,
    served_prompt,
    tool_lines,
)


def _pins(*tools: str) -> list[ToolPin]:
    return [
        ToolPin(
            package="oaf/assistant",
            package_version="0.6.0",
            tool_id=tool,
            schema_version=1,
            identity_digest="sha256:" + "0" * 64,
        )
        for tool in tools
    ]


RECIPES = " ".join(render_recipes().split())

#: The sentences each moved rule kept, as the recipes carry them, with the incident behind it.
MOVED: dict[str, tuple[str, ...]] = {
    # OpenAgenticFramework#534: a webhook's question mapped as item.body.question; the reply read
    # as item.answer in a respond step that has only items.
    "agent step message": (
        "takes its message from the field task of the mapping on its incoming connection",
        '{"task": "item.question"}',
        '{"question": "..."}',
        "step.agent_message_missing",
        "{answer, data, files, run}",
        "item.answer",
        "items[0].answer",
    ),
    # OpenAgenticFramework#645: a classifier's fields put into task as JSON text.
    "input fields": (
        "one field named input whose expression is a CEL map literal",
        "input.title is refused",
        "request.validation",
    ),
    # OpenAgenticFramework#628: item.id and item.description over a watcher's item.
    "feed item shape": (
        "the entry is under item.item, with guid, link, title, summary and published",
        "never item.title, item.id or item.description",
        'Its item is {"slot": "..."}',
    ),
    # The prompts' "Test a workflow that starts from a feed or a schedule without an input": an
    # empty test proves nothing, and the trigger's real sample is the test.
    "test without an input": (
        "Test it without an input: the test uses the feed's newest entry as its sample.",
        "Test it without an input: the test uses the schedule's current time as its sample.",
        "Never make fields optional or add defaults so that an empty item passes a test",
    ),
    # OpenAgenticFramework#704 and #671: an rss.read step in a workflow.
    "tool step connection": (
        "A tool.call step reaches a site only through the connection it names",
        "With no connection a tool.call step cannot reach any site",
        "and use an agent step",
    ),
    # OpenAgenticFramework#733: the workflow test asked for before its agent's publish.
    "publish the agent first": (
        "Build and publish the agent first with agents.request_publish, and ask for the "
        "workflow's test only once that publish is done",
    ),
    # OpenAgenticFramework#741: three watchers for "collect three feeds into one file".
    "collect several sources": (
        "Start with trigger.schedule, never one trigger.watcher per source.",
        "joins every item's data.items into one list",
        "The agent reads an RSS or Atom feed with rss.read and a web page with web.fetch",
        "output.write_file only when they asked for a file, output.message to send a message",
        "Each run delivers the newest items again: tell the person so.",
    ),
    # OpenAgenticFramework#740: a download built on files.write, which needs a checkout.
    "downloadable file": (
        "Give the agent files.save_artifact.",
        "It needs no checkout and no files.write",
    ),
}

#: What the prompts no longer carry, literally (one sentence of each moved paragraph).
GONE = {
    "en": (
        "takes its message from the field `task`",
        "A feed watcher's item is",
        "A workflow's `tool.call` step reaches a site only through the connection it names",
        "A workflow step that uses an agent you built (`agent.published`) runs that agent's",
        "Test a workflow that starts from a feed or a schedule **without an input**",
        "never build one watcher per source",
        "When the person wants a file they can download",
    ),
    "es": (
        "toma su mensaje del campo `task`",
        "El elemento de un vigilante de feed",
        "Un paso `tool.call` de un flujo llega a un sitio solo por la conexión que nombra",
        "Un paso de un flujo que usa un agente que construiste (`agent.published`)",
        "Prueba un flujo que empieza con un feed o una programación **sin entrada**",
        "nunca construyas un vigilante por fuente",
        "Cuando la persona quiera un archivo que pueda descargar",
    ),
}


@pytest.mark.parametrize("rule", sorted(MOVED))
def test_each_moved_rule_is_in_the_recipes(rule: str) -> None:
    for sentence in MOVED[rule]:
        assert sentence in RECIPES, (rule, sentence)


@pytest.mark.parametrize("language", ["en", "es"])
def test_the_prompts_no_longer_carry_the_moved_rules(language: str) -> None:
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    for sentence in GONE[language]:
        assert sentence not in text, (language, sentence)
    assert "`recipes.find`" not in text  # served only with its pin, through TOOL_LINES


@pytest.mark.parametrize("language", ["en", "es"])
def test_the_prompts_keep_what_is_about_behaviour_not_pieces(language: str) -> None:
    """What stayed: reading a refused tool input, a trigger sample that failed, and who gives the
    sample for a trigger with no sample of its own."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    for needle in ("`tool.input_invalid`", "`workflow.trigger_sample_failed`"):
        assert needle in text, (language, needle)
    assert {"en": "never with the same input", "es": "nunca con la misma entrada"}[language] in text
    assert {
        "en": "A workflow that starts from a webhook, an email or a connected account is tested",
        "es": "Un flujo que empieza con un webhook, un correo o una cuenta conectada se prueba",
    }[language] in text


@pytest.mark.parametrize("language", [None, "en", "es"])
def test_a_run_with_the_recipe_tool_is_told_to_search_and_is_not_served_the_recipes(
    language: Any,
) -> None:
    served = served_prompt(language, _pins(*sorted(package_tools())))
    assert "`recipes.find`" in served
    assert tool_lines(language or "en", _pins(RECIPE_TOOL)) in served
    assert render_recipes() not in served


@pytest.mark.parametrize("language", [None, "en", "es"])
def test_a_run_without_the_recipe_tool_is_served_every_recipe_as_text(language: Any) -> None:
    """A run pinned to an ``oaf/assistant`` copy before 0.6.0 cannot call ``recipes.find``: it is
    served the recipes from the same source instead, so the guidance it had is not lost."""
    served = served_prompt(language, _pins(*sorted(package_tools() - {RECIPE_TOOL})))
    assert "`recipes.find`" not in served
    assert recipe_fallback(language or "en") in served
    for rule, sentences in MOVED.items():
        for sentence in sentences:
            assert sentence in " ".join(served.split()), (language, rule, sentence)
    if language is not None:  # the language line still closes the prompt
        assert served.rstrip().endswith(
            {
                "en": "until the person writes in another language.",
                "es": "hasta que la persona escriba en otro idioma.",
            }[language]
        )


#: The trigger, literally: every build, change, test or repair, with no condition on what is new.
TRIGGER = {
    "en": (
        "Before you build, change, test or repair a workflow or agent, call `recipes.find` with "
        "what the person asked for"
    ),
    "es": (
        "Antes de construir, cambiar, probar o reparar un flujo o un agente, llama a "
        "`recipes.find` con lo que pidió la persona"
    ),
}
FALLBACK_TRIGGER = {
    "en": "Before you build, change, test or repair a workflow or agent, find the recipe",
    "es": "Antes de construir, cambiar, probar o reparar un flujo o un agente, busca la receta",
}


@pytest.mark.parametrize("language", ["en", "es"])
def test_the_search_is_asked_for_on_every_build_change_test_or_repair(language: str) -> None:
    """The moved rules applied to an edit, a test and a repair as much as to a build. The trigger
    is unconditional (TPM decision, #743 round 3): no "new node kind or tool" condition, whose
    gaps a model can reason its way through."""
    line = " ".join(TOOL_LINES[RECIPE_TOOL][language].split())  # type: ignore[index]
    header = " ".join(recipe_fallback(language).split())  # type: ignore[arg-type]
    assert line.startswith("- " + TRIGGER[language])
    assert FALLBACK_TRIGGER[language] in header
    for text in (line, header):
        assert "not used" not in text and "no hayas usado" not in text, (language, text[:120])


def test_the_recipe_line_has_both_languages_and_names_the_tool() -> None:
    lines = TOOL_LINES[RECIPE_TOOL]
    assert set(lines) == {"en", "es"}
    for text in lines.values():
        assert "`recipes.find`" in text and "`node_kinds.list`" in text


def _schemas(*leave_out: str) -> dict[str, int]:
    return {tool: 1 for tool in package_tools() if tool not in leave_out}


def test_a_copy_without_the_recipe_tool_is_pinned_without_it_and_served_the_recipes() -> None:
    """An install whose box still carries ``oaf/assistant`` 0.5.0 keeps starting conversations
    (``OPTIONAL_PACKAGE_TOOLS``): the run pins every other tool, offers no ``recipes.find``, and
    is served the recipes as text."""
    pins = pin_package_tools("0.5.0", "sha256:" + "0" * 64, _schemas(RECIPE_TOOL))
    assert {p.tool_id for p in pins} == package_tools() - {RECIPE_TOOL}
    served = served_definition("asc_1", ModelRef(provider_id="prv_1", model_name="m"), pins, "en")
    assert RECIPE_TOOL not in served.platform_tools
    assert "node_kinds.list" in served.platform_tools
    assert recipe_fallback("en") in served.prompt


def test_a_copy_with_the_recipe_tool_pins_it() -> None:
    pins = pin_package_tools("0.6.0", "sha256:" + "0" * 64, _schemas())
    assert {p.tool_id for p in pins} == package_tools()
    served = served_definition("asc_1", ModelRef(provider_id="prv_1", model_name="m"), pins, "en")
    assert served.platform_tools[RECIPE_TOOL] == "listRecipes"
    assert recipe_fallback("en") not in served.prompt


def test_a_copy_without_any_other_package_tool_is_still_unavailable() -> None:
    """Only the recipe search is optional: a copy that lacks another package tool cannot carry
    this definition (negative control for the exception above)."""
    with pytest.raises(ApiError) as refused:
        pin_package_tools("0.5.0", "sha256:" + "0" * 64, _schemas("node_kinds.list"))
    assert refused.value.code == "platform.unavailable"
