# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The model list's prompt lines (M15 *Amendments (2026-11-28, OpenAgenticFramework#653)*, section 7
*The model list*), and who they are served to."""

import json
import re
from pathlib import Path
from typing import Any, Literal, get_args

import pytest
from oaf_kernel.contracts.m04_providers import Capability, ModelListEmptyReason, ModelRef
from oaf_kernel.definitions import ToolPin

from oaf_api.m15_assistant.definition import (
    MODEL_LIST_TOOL,
    model_list_prompt,
    package_tools,
    prompt,
    served_definition,
)

Language = Literal["en", "es"]
LANGUAGES: tuple[Language, ...] = ("en", "es")
both = pytest.mark.parametrize("language", LANGUAGES)


def _lines(language: Language) -> str:
    """Compared on words, not on where a line happens to wrap."""
    return " ".join(model_list_prompt(language).split())


def _says(language: Language, shared: tuple[str, ...], en: tuple[str, ...], es: tuple[str, ...]):  # type: ignore[no-untyped-def]
    text = _lines(language)
    for phrase in (*shared, *(en if language == "en" else es)):
        assert phrase in text, (language, phrase)


@both
def test_assistant_prompt_asks_for_the_tools_capability(language: Language) -> None:
    _says(
        language,
        ("`capability` `tools`", "`cheaper_than_provider_id`", "`cheaper_than_model_name`"),
        ("tools or an output schema",),
        ("herramientas o un esquema de salida",),
    )
    # It names no capability M04 does not have: the value sent is one of them.
    sent = re.findall(r"`capability` `(\w+)`", _lines(language))
    assert sent and set(sent) <= set(get_args(Capability))


@both
def test_assistant_prompt_sets_only_a_model_that_meets_every_requirement(
    language: Language,
) -> None:
    _says(
        language,
        ("`tools`", "`images`", "`reasoning_modes`", "`context_window`", "`next_cursor`"),
        (
            "only if its own row meets every requirement",
            "or states as null, is not met",
            "call it again with that `cursor`",
            "If none is left, say so and ask",
            "Never say that no suitable model exists while `next_cursor` is not null",
            "both prices per million tokens of both models",
            "The current one's is from its own row",
            "send no comparison for it",
            "state none",
            "never free",
            # Rows, none of which fits: ``empty_because`` is null, so there is no reason to read.
            "`empty_because` is null: name the requirement they do not meet yourself, and ask",
        ),
        (
            "solo si su propia fila cumple todos los requisitos",
            "o dice como null, no se cumple",
            "llámala otra vez con ese `cursor`",
            "Si no queda ninguna, dilo y pregunta",
            "Nunca digas que no existe un modelo adecuado mientras `next_cursor` no sea null",
            "los dos precios por millón de tokens de los dos modelos",
            "Los del actual son los de su propia fila",
            "no envíes comparación para eso",
            "no des ninguno",
            "nunca gratis",
            "`empty_because` es null: nombra tú el requisito que no cumplen, y pregunta",
        ),
    )


@both
def test_assistant_prompt_resolves_a_named_provider_to_its_exact_id(language: Language) -> None:
    _says(
        language,
        ("`provider_id`", "`items`", "`provider_name`", "`next_cursor`"),
        (
            "ignoring upper and lower case",
            "never through `q`",
            "If no row equals it, the rows that do carry more than one `provider_id`, or "
            "`next_cursor` is not null, ask",
            "check that the `provider_id` of the row you chose is exactly that one",
        ),
        (
            "sin distinguir mayúsculas de minúsculas",
            "nunca por `q`",
            "Si ninguna fila es igual, si las que lo son tienen más de un `provider_id` o si "
            "`next_cursor` no es null, pregunta",
            "comprueba que el `provider_id` de la fila que elegiste es exactamente ese",
        ),
    )


@both
def test_assistant_prompt_with_no_current_model_says_so_and_compares_nothing(
    language: Language,
) -> None:
    _says(
        language,
        (),
        (
            "say that no model is set, so nothing can be compared, and ask",
            "without calling any of them cheaper",
            "Such a list has no `empty_because`",
            "say only that nothing was listed",
        ),
        (
            "di que no hay ningún modelo puesto, así que no se puede comparar nada, y pregunta",
            "sin llamar a ninguno más barato",
            "Esa lista no tiene `empty_because`",
            "di solo que no se listó nada",
        ),
    )


@both
def test_the_prompt_claims_nothing_the_catalogue_does_not_say(language: Language) -> None:
    _says(
        language,
        tuple(f"`{reason}`" for reason in get_args(ModelListEmptyReason)),
        (
            "Never call a model cheaper from what you remember",
            "never say that one is faster",
            'say that you read "smaller" as cheaper',
            "State the trade-off and ask",
        ),
        (
            "Nunca digas que un modelo es más barato por lo que recuerdas",
            "nunca digas que uno es más rápido",
            'di que entiendes "más pequeño" como más barato',
            "Di qué se gana y qué se pierde, y pregunta",
        ),
    )


def _served(language: Language | None, without: frozenset[str] = frozenset()) -> str:
    pins = [
        ToolPin(
            package="oaf/assistant",
            package_version="1.0.0",
            tool_id=tool,
            schema_version=1,
            identity_digest="sha256:" + "a" * 64,
        )
        for tool in sorted(package_tools() - without)
    ]
    ref = ModelRef(provider_id="prv_1", model_name="m")
    return served_definition("asc_1", ref, pins, language).prompt


@pytest.mark.parametrize("language", [*LANGUAGES, None])
def test_model_list_prompt_is_served_only_to_a_run_whose_pins_carry_the_tool(
    language: Language | None,
) -> None:
    """A conversation whose pins were fixed on a package without the tool, claimed again by this
    release: its prompt does not name the tool."""
    assert MODEL_LIST_TOOL in package_tools()
    older = _served(language, frozenset({MODEL_LIST_TOOL}))
    assert MODEL_LIST_TOOL not in older
    newer = _served(language)
    lines = model_list_prompt(language or "en").strip()
    assert lines in newer and newer.count(lines) == 1
    # It changes nothing else: the same prompt with the lines taken out, and the line that names
    # the person's language still ends it.
    assert newer.replace(lines, "").split() == older.split()
    assert newer.rstrip().splitlines()[-1] == older.rstrip().splitlines()[-1] or language is None
    # The shipped prompt itself never names it, so no path but the pins reaches the lines.
    assert all(MODEL_LIST_TOOL not in prompt(each) for each in LANGUAGES)


# --- the prose against the operation it tells the assistant to call ----------------------------

OPENAPI = Path(__file__).resolve().parents[2] / "openapi" / "v1.json"
IDENTIFIER = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")


def _enum_values(node: Any) -> set[str]:
    """Every string an ``enum`` carries anywhere under ``node``."""
    found: set[str] = set()
    if isinstance(node, dict):
        found.update(str(v) for v in node.get("enum", ()))
        for child in node.values():
            found |= _enum_values(child)
    elif isinstance(node, list):
        for child in node:
            found |= _enum_values(child)
    return found


def _list_models_names() -> tuple[set[str], set[str], set[str]]:
    """What ``listModels`` accepts and answers, read from the committed document that
    ``scripts/export_openapi.py --check`` holds equal to the code: (query parameters, the answer's
    keys, every other name a row or an enum of the answer carries)."""
    document = json.loads(OPENAPI.read_text(encoding="utf-8"))
    operation = document["paths"]["/v1/models"]["get"]
    assert operation["operationId"] == "listModels"
    schemas = document["components"]["schemas"]
    parameters = {p["name"] for p in operation["parameters"]}
    answer = schemas[
        operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"].rsplit(
            "/", 1
        )[1]
    ]
    keys = set(answer["properties"])
    row = schemas[answer["properties"]["items"]["items"]["$ref"].rsplit("/", 1)[1]]
    rest = set(row["properties"]) | _enum_values(operation) | _enum_values(answer)
    rest |= _enum_values(row)
    for name in ("ModelCapabilities",):
        rest |= set(schemas[name]["properties"]) | _enum_values(schemas[name])
    return parameters, keys, rest


def _named(language: Language) -> set[str]:
    return {t for t in re.findall(r"`([^`]+)`", model_list_prompt(language)) if IDENTIFIER.match(t)}


@both
def test_every_identifier_the_prompt_names_is_one_the_operation_has(language: Language) -> None:
    """The prose is read against ``openapi/v1.json``, not against itself: a rename of a parameter
    or of a key of the answer breaks this instead of silently telling the assistant to send or read
    a name that is not there. The four names this once got wrong (``providers``,
    ``providers_more``, ``query``, ``cheaper_than``) are not in the document, so they fail it."""
    parameters, keys, rest = _list_models_names()
    allowed = parameters | keys | rest | {MODEL_LIST_TOOL}
    unknown = sorted(_named(language) - allowed)
    assert unknown == [], (language, unknown)


@both
def test_what_the_prompt_tells_the_assistant_to_send_and_read_is_in_the_right_place(
    language: Language,
) -> None:
    """The names are in the document, and each is where the prose puts it: the ones it says to
    send are parameters, the ones it says to read are keys of the answer or of a row."""
    parameters, keys, _ = _list_models_names()
    named = _named(language)
    assert {"provider_id", "q", "capability", "cheaper_than_provider_id"} <= named & parameters
    assert {"items", "next_cursor", "reference", "empty_because"} <= named & keys
    # The comparison is two paired parameters, and the route refuses one of them alone.
    assert {"cheaper_than_provider_id", "cheaper_than_model_name"} <= parameters
    assert ("cheaper_than_provider_id" in named) == ("cheaper_than_model_name" in named)
    # A row says which provider it is of by ``provider_name``: the field the prose matches on.
    document = json.loads(OPENAPI.read_text(encoding="utf-8"))
    assert "provider_name" in document["components"]["schemas"]["ListedModel"]["properties"]
    assert "provider_name" in named


def test_the_identifier_check_fails_on_a_name_the_document_does_not_have() -> None:
    """The check above is not vacuous: the old prose, with its four names, would fail it."""
    parameters, keys, rest = _list_models_names()
    old = {"providers", "providers_more", "query", "cheaper_than"}
    assert old.isdisjoint(parameters | keys | rest)


def _bullets(language: Language) -> list[str]:
    """The prompt's rules, each as one string on words."""
    out: list[str] = []
    for line in model_list_prompt(language).splitlines():
        if line.startswith("- "):
            out.append(line[2:].strip())
        elif line.strip() and out and line.startswith("  "):
            out[-1] += " " + line.strip()
    return out


def test_the_document_says_reference_is_answered_only_with_a_comparison() -> None:
    """The fact the next two tests rest on, read from the document rather than from the code: with
    no comparison ``reference`` is ``None``, so a rule that reads a price from it elsewhere has
    nothing to read."""
    document = json.loads(OPENAPI.read_text(encoding="utf-8"))
    description = " ".join(document["components"]["schemas"]["ModelList"]["description"].split())
    assert "Without ``cheaper_than`` both are ``None``" in description


@both
def test_the_prompt_reads_reference_only_on_the_comparison_path(language: Language) -> None:
    """A schema check cannot see that a key that exists is null on the path a rule uses it: an
    ordinary "change the model to X" sends no comparison (it filters the page to cheaper models,
    so it cannot be sent for a dearer one), and then ``reference`` is null. Every rule that reads
    ``reference`` must therefore be one that sends the comparison."""
    reading = [b for b in _bullets(language) if "`reference`" in b]
    assert reading, "the prompt no longer says where the current model's price is read from"
    for bullet in reading:
        assert "`cheaper_than_provider_id`" in bullet, (language, bullet)


@both
def test_the_prompt_reads_the_current_models_price_from_its_own_row(language: Language) -> None:
    """Without a comparison the current model's price comes from its own row, asked for by the
    exact provider and model name, and when there is no such row the assistant says the price is not
    known rather than stating one."""
    price = next(b for b in _bullets(language) if "per million tokens" in b or "por millón" in b)
    assert "`reference`" not in price
    for name in ("`providers.list_models`", "`provider_id`", "`model_name`", "`items`"):
        assert name in price, (language, name)
