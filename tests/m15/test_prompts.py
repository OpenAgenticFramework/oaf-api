# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The shipped prompts name the draft fields the assistant can set (oaf-box#60)."""

import json
import re

import pytest
from oaf_kernel.definitions import ToolPin

from oaf_api.m15_assistant.definition import LIMITS, prompt, served_prompt


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_tell_the_assistant_about_schema_examples_and_hosts(language: str) -> None:
    """The fields ``agents.update_draft`` gained, in both languages: a fixed-format agent gets an
    output schema, and the hosts are approved by a person; a published target changes in its next
    version."""
    text = prompt(language)  # type: ignore[arg-type]
    for field in ("`output_schema`", "`allowed_hosts`", "`data`"):
        assert field in text, (language, field)
    words = {
        "en": ("examples", "approves", "next version"),
        "es": ("ejemplos", "aprueba", "próxima versión"),
    }[language]
    for word in words:
        assert word in text, (language, word)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_keep_an_agent_that_writes_for_a_person_on_text(language: str) -> None:
    """OpenAgenticFramework#76: asked for "one bullet per item, with its title and link", the
    assistant gave the RSS digest an output schema of ``items`` objects, so every answer came back
    as JSON under ``data`` and the saved test, which reads the bullets under ``answer``, failed
    with ``testformat.schema_mismatch``. The prompt must say that a schema is for fields a program
    reads, and that text for a person (a summary, bullets) stays text under ``answer``."""
    text = prompt(language)  # type: ignore[arg-type]
    words = {
        "en": ("a program reads", "gets no output schema", "`answer`", "bullets"),
        "es": ("lee un", "no lleva esquema de salida", "`answer`", "viñetas"),
    }[language]
    for word in words:
        assert word in text, (language, word)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_propose_an_output_structure_for_data_unasked(language: str) -> None:
    """OpenAgenticFramework#601: asked for an agent that lists each repository with its stars, the
    builder set no output schema and never asked what the answer should look like. The prompt must
    tell it to decide the shape itself when the purpose is data (items with the same named values),
    propose a structure, set it with a matching example, and say so, naming where the person
    changes it."""
    # Compared on words, not on where a line happens to wrap.
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    words = {
        "en": (
            "without being asked",
            "each repository with its name and its stars",
            '"stars": {"type": "integer"}',
            "one example whose output is a JSON value",
            "Configuration, Output",
        ),
        "es": (
            "sin que te lo pidan",
            "cada repositorio con su nombre y sus estrellas",
            '"stars": {"type": "integer"}',
            "un ejemplo cuya",
            "Configuración, Salida",
        ),
    }[language]
    for word in words:
        assert word in text, (language, word)
    # Every inline JSON object (one with a quoted key) is valid JSON: the builder copies them.
    # ``{answer, data, files, run}`` elsewhere is notation for an item's fields, not JSON.
    snippets = re.findall(r'`(\{"[^`]*\})`', text)
    assert len(snippets) >= 2, snippets
    for snippet in snippets:
        json.loads(snippet)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_declare_an_input_with_sensible_defaults(language: str) -> None:
    """OpenAgenticFramework#601 (28 Nov scope): the builder declares an agent's input and gives a
    field with a sensible value a default (the star checker's ``org: SemClone``), says so, and falls
    back to the prompt where the installation does not take input schemas yet."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    words = {
        "en": (
            "`input_schema`",
            '"default": "SemClone"',
            "a schedule or a webhook",
            "Say which defaults",
        ),
        "es": (
            "`input_schema`",
            '"default": "SemClone"',
            "una programación o un webhook",
            "Di qué valores",
        ),
    }[language]
    for word in (*words, "`agent.setting_unsupported`"):
        assert word in text, (language, word)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_blame_the_installation_not_the_engine_for_the_flag(language: str) -> None:
    """oaf-api#704 point 3: the one cause of ``agent.setting_unsupported`` an operator can fix has
    a user-facing message in both languages, and it is the opposite of the one the assistant
    invented.

    Reported on the owner's own builder session: given the refusal, the assistant said "the
    platform's current engine does not support setting an input schema" and then retried input
    shapes. ``details.reason`` now separates the installation's setting from the engine's own
    refusal, and the prompt must read that field, name the setting to turn on, and say the engine
    is not the cause -- in each language, or a Spanish session gets the invented answer back.
    """
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    for needle in ("`details.reason`", "`installation_setting_off`", "`details.flag`"):
        assert needle in text, (language, needle)
    words = {
        "en": (
            "**this installation**",
            "**not** the agent's engine",
            "do not tell the person their engine cannot do it",
        ),
        "es": (
            "**esta instalación**",
            "**no** el motor del agente",
            "no le digas a la persona que su motor no puede hacerlo",
        ),
    }[language]
    for word in words:
        assert word in text, (language, word)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_keep_a_workflow_build_on_the_workflow_request_tools(language: str) -> None:
    """OpenAgenticFramework#548: asked to "run a test ... and then publish the workflow", the
    assistant published with ``workflows.request_publish`` and then called
    ``agents.request_test_run``, a fourth prompt for a test of something that is not an agent. The
    prompt must name the workflow request tools for a workflow and forbid the agent ones there."""
    text = prompt(language)  # type: ignore[arg-type]
    for needle in (
        "`workflows.request_test_run`",
        "`workflows.request_publish`",
        "`agents.request_test_run`",
    ):
        assert needle in text, (language, needle)
    words = {"en": ("Never use", "for a workflow"), "es": ("Nunca uses", "para un flujo")}[language]
    for word in words:
        assert word in text, (language, word)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_end_onboarding_with_one_suggestion_saved_with_the_answers(
    language: str,
) -> None:
    """OpenAgenticFramework#569: the model fills the suggestion only when the tool offers it, in the
    same save as the answers, calls no tool after it (a run that failed after a later
    ``tools.find`` kept nothing, oaf-engines#99), and retries without it once."""
    text = prompt(language)  # type: ignore[arg-type]
    for field in ("`onboarding.save_profile`", "`suggestion`", "`agent`", "`workflow`"):
        assert field in text, (language, field)
    words = {
        "en": ("takes a `suggestion`", "in one `onboarding.save_profile` call", "call no", "once"),
        "es": ("acepte una `suggestion`", "una sola llamada", "no llames", "una sola vez"),
    }[language]
    for word in words:
        assert word in text, (language, word)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_say_a_first_builds_test_run_needs_no_approval(language: str) -> None:
    """OpenAgenticFramework#591: the test run of something new this conversation created is
    approved at once, so the assistant must not tell the person to approve it; its first publish
    still waits unless the per-build switch is on, and anything published before keeps every
    approval."""
    text = prompt(language)  # type: ignore[arg-type]
    words = {
        "en": (
            "never been published needs no approval for its test run",
            "Do not tell the person they must approve that test run",
            '"Build and publish without asking"',
            "Something that has been published before keeps every approval",
        ),
        "es": (
            "nunca se ha publicado no necesita aprobación para su ejecución de prueba",
            "No le digas a la persona que debe aprobar esa ejecución de prueba",
            '"Construir y publicar sin preguntar"',
            "Lo que ya se publicó antes mantiene todas las aprobaciones",
        ),
    }[language]
    for phrase in words:
        assert phrase in " ".join(text.split()), (language, phrase)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_reply_in_the_persons_language_not_the_tasks(language: str) -> None:
    """OpenAgenticFramework#611: a person wrote in English asking for a workflow that localizes
    posts into Spanish, and the assistant answered in Spanish from its first reply. The prompt must
    say the reply follows the person's language, that the task's language does not change it, and
    give that very case."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    words = {
        "en": (
            "Reply in the language the person writes their messages in",
            "What you are building never changes it",
            "gets every reply in English, while the agent you build is told to write Spanish",
            "whatever language the task is about",
        ),
        "es": (
            "Responde en el idioma en que la persona escribe sus mensajes",
            "Lo que estás construyendo no lo cambia",
            "recibe todas tus respuestas en inglés, mientras que al agente que construyes se le "
            "indica escribir en español",
            "sea cual sea el idioma del que trate la tarea",
        ),
    }[language]
    for phrase in words:
        assert phrase in text, (language, phrase)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_never_call_an_automatic_approval_pending(language: str) -> None:
    """OpenAgenticFramework#611: with Act without asking on, three actions were approved by the
    setting and the assistant called each "pending your approval". The request tools now answer
    ``approved`` with ``approved_by`` ``automatically`` (oaf-box); the prompt must name both
    answers, say only ``waiting_for_approval`` waits, and forbid calling the other pending or the
    person's."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    for needle in (
        "`waiting_for_approval`",
        "`approved`",
        "`approved_by`",
        "`automatically`",
        "`person`",
    ):
        assert needle in text, (language, needle)
    words = {
        "en": (
            "Only `waiting_for_approval` waits for a person",
            "nobody was asked",
            "never say it is pending, waits for their approval, or that they approved it",
            "Say it was approved automatically",
        ),
        "es": (
            "Solo `waiting_for_approval` espera a una persona",
            "no se preguntó a nadie",
            "nunca digas que está pendiente, que espera su aprobación ni que la persona la aprobó",
            "Di que se aprobó automáticamente",
        ),
    }[language]
    for phrase in words:
        assert phrase in text, (language, phrase)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_call_a_completed_action_done_and_keep_one_workflow(language: str) -> None:
    """OpenAgenticFramework#627: after the agent's publish had happened (its request answered
    ``done``) the assistant said the publish was "still awaiting approval", and after a pause for
    an approval it created a second workflow instead of continuing the one it had built. The
    prompt must name ``done`` and ``already_used`` as finished, send the assistant back to the
    request tool before it calls anything pending, and keep a build on one workflow."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    for needle in ("`done`", "`already_used`", "`workflows.create`", "`workflows.get`"):
        assert needle in text, (language, needle)
    words = {
        "en": (
            "say it is done, never that it is pending or still waits for an approval",
            "call its request tool again with that action id before anything else",
            "Build one workflow per conversation",
            "Never call `workflows.create` a second time",
            "Create another workflow only when the person asks for a separate one",
        ),
        "es": (
            "di que está hecha, nunca que está pendiente o que aún espera una aprobación",
            "vuelve a llamar a su herramienta de solicitud con ese id de acción antes de cualquier",
            "Construye un solo flujo de trabajo por conversación",
            "Nunca llames a `workflows.create` una segunda vez",
            "Crea otro flujo solo cuando la persona pida uno distinto",
        ),
    }[language]
    for phrase in words:
        assert phrase in text, (language, phrase)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_map_a_feeds_real_fields_and_publish_after_a_passing_test(
    language: str,
) -> None:
    """OpenAgenticFramework#628: the builder mapped ``item.id`` and ``item.description`` over a
    feed watcher's item, whose entry is under ``item.item``, and every test run failed at the
    first mapping. The prompt sends a ``field_missing`` failure back to the fields it lists and
    holds the publish offer until a test has passed; the watcher's real shape is the recipe
    ``read-a-feed`` since OpenAgenticFramework#743 (tests/m15/test_recipe_prompt.py)."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    for needle in ("`expression.field_missing`", "`item has: item, watcher`", "`node_kinds.list`"):
        assert needle in text, (language, needle)
    words = {
        "en": (
            "Map only fields you have seen",
            "Offer to publish only after you have read the test run's result",
        ),
        "es": (
            "Mapea solo campos que hayas visto",
            "Ofrece publicar solo después de haber leído el resultado de la ejecución de prueba",
        ),
    }[language]
    for phrase in words:
        assert phrase in text, (language, phrase)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_connect_every_trigger_to_an_output_step(language: str) -> None:
    """OpenAgenticFramework#649: the builder left a digest branch with no connection from the
    step before it, and the workflow tested and published without ever reaching it."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    assert "`graph.node_unreachable`" in text, language
    phrase = {
        "en": "After every edit, check that each trigger connects, step by step, to an output step",
        "es": (
            "Después de cada cambio, comprueba que cada disparador se conecta, paso a paso, con "
            "un paso de salida"
        ),
    }[language]
    assert phrase in text, language


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_stop_on_a_repeated_failure_within_the_turn_budget(language: str) -> None:
    """OpenAgenticFramework#637: on a step that failed with a bare ``box_exited``, the assistant
    kept adding and removing nodes and testing again. Both prompts say: stop on the same step and
    code twice and ask; on no readable cause read the events once and stop; no add-then-remove;
    the budget's numbers and code, which are the definition's; follow ``platform_note``."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    shared = (
        "`box_exited`",
        "`runs.events`",
        "`assistant.turn_budget_reached`",
        "`platform_note`",
        f"{LIMITS.turn_test_runs} ",
        f"{LIMITS.turn_draft_edits} ",
    )
    words = {
        "en": ("same step with the same code", "stop changing things", "only to add it back"),
        "es": ("mismo paso con el mismo código", "deja de cambiar cosas", "volver a añadirlo"),
    }[language]
    for word in (*shared, *words):
        assert word in text, (language, word)


def test_the_turn_budget_is_the_kernels() -> None:
    """The definition's numbers are the ones the engine enforces, when the kernel carries them."""
    contract = pytest.importorskip("oaf_kernel.contracts.m15_assistant")
    if not hasattr(contract, "TURN_DRAFT_EDIT_BUDGET"):
        pytest.skip("the pinned kernel predates OpenAgenticFramework#637")
    assert LIMITS.turn_draft_edits == contract.TURN_DRAFT_EDIT_BUDGET
    assert LIMITS.turn_test_runs == contract.TURN_TEST_RUN_BUDGET


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_look_before_asking_for_a_connection_and_never_loop(language: str) -> None:
    """OpenAgenticFramework#667: a form approved with no connection behind it was read as
    connected, the model could not list connections, and Gmail could not be connected there."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    for name in (
        "`connections.list`",
        "`setup_needed`",
        "`oauth_app`",
        "`public_https_address`",
        "`mail_route`",
    ):
        assert name in text, (language, name)
    words = {
        "en": ("Only `connected` means it is connected", "do not ask again unless the person"),
        "es": ("Solo `connected` significa que está conectada", "no vuelvas a pedirla salvo que"),
    }[language]
    for word in words:
        assert word in text, (language, word)


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_never_narrow_any_website_to_the_examples_host(language: str) -> None:
    """OpenAgenticFramework#740: asked for an agent that reads "a website URL" the person gives
    it, with one Wikipedia page as the example, the assistant set the allowed hosts to
    ``en.wikipedia.org`` alone and did not say the agent could read no other site. A host is exact
    (``check_allowed_host`` refuses a wildcard), so the prompt must say there is no "any website",
    forbid narrowing silently, and say how the person widens it."""
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    words = {
        "en": (
            "An allowed host is one exact host name, and there is no wildcard",
            "never narrow it silently to the example's host",
            "the agent can read only the sites listed under Sites it may reach",
            "to read another site they ask you to add its host (up to 50)",
        ),
        "es": (
            "Un host permitido es un nombre de host exacto, y no hay comodín",
            "nunca lo limites en silencio al host del ejemplo",
            "el agente solo puede leer los sitios de Sitios a los que puede acceder",
            "para leer otro sitio te piden que añadas su host (hasta 50)",
        ),
    }[language]
    for phrase in words:
        assert phrase in text, (language, phrase)


#: OpenAgenticFramework#741: waiting for a test run in the same turn, literally.
WAIT_FOR_THE_TEST_RUN = {
    "en": (
        "After a test run starts, wait for it in the same turn: call `runs.get` with its "
        "`run_id` and `wait_s` 60 until the answer says `ended` is true, then tell the person "
        "the result. If it has not ended after three waits, tell the person it is still running, "
        "that its result will show on the run's page, and to check back in a few minutes. Never "
        "end your turn saying you have not seen the result without saying when to look."
    ),
    "es": (
        "Cuando empiece una ejecución de prueba, espérala en el mismo turno: llama a `runs.get` "
        "con su `run_id` y `wait_s` 60 hasta que la respuesta diga que `ended` es true, y luego "
        "dile a la persona el resultado. Si no ha terminado después de tres esperas, dile a la "
        "persona que sigue en curso, que su resultado aparecerá en la página de la ejecución y "
        "que vuelva a mirar en unos minutos. Nunca termines tu turno diciendo que no has visto el "
        "resultado sin decir cuándo mirar."
    ),
}


def _runs_get(schema_version: int) -> list[ToolPin]:
    return [
        ToolPin(
            package="oaf/assistant",
            package_version="0.5.0",
            tool_id="runs.get",
            schema_version=schema_version,
            identity_digest="sha256:" + "a" * 64,
        )
    ]


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_wait_for_a_test_run_within_the_turn(language: str) -> None:
    """OpenAgenticFramework#741: the assistant read a 27-second test run nine times and ended its
    turn five seconds before it succeeded, saying it had not seen the result. The rule names
    ``runs.get``'s ``wait_s``, which only ``runs.get@3`` (oaf/assistant 0.5.0) takes: a run pinned
    to an earlier version is never told to send it, since that tool refuses the field."""
    served = " ".join(served_prompt(language, _runs_get(3)).split())  # type: ignore[arg-type]
    assert "- " + WAIT_FOR_THE_TEST_RUN[language] in served
    earlier = " ".join(served_prompt(language, _runs_get(2)).split())  # type: ignore[arg-type]
    assert WAIT_FOR_THE_TEST_RUN[language] not in earlier
    assert "wait_s" not in earlier
    assert "wait_s" not in prompt(language)  # type: ignore[arg-type]


#: OpenAgenticFramework#750, measured on the owner's tester: the assistant started a test run, asked
#: to publish at once, and wrote "The test run passed: 60 books" on the card before reading the run.
#: Written out in full: these are the words the model reads, in the order it must act on them.
READ_BEFORE_PUBLISH = {
    "en": (
        "Offer to publish only after you have read the test run's result with `runs.get` and it "
        "passed: a test run's `done` means only that it started. In a publish request, say only "
        "what that result showed, never a figure you have not read."
    ),
    "es": (
        "Ofrece publicar solo después de haber leído el resultado de la ejecución de prueba con "
        "`runs.get` y de que haya pasado: el `done` de una ejecución de prueba solo significa que "
        "empezó. En una solicitud de publicación, di solo lo que mostró ese resultado, nunca una "
        "cifra que no hayas leído."
    ),
}


@pytest.mark.parametrize("language", ["en", "es"])
def test_both_prompts_say_to_read_the_test_before_asking_to_publish(language: str) -> None:
    text = " ".join(prompt(language).split())  # type: ignore[arg-type]
    assert READ_BEFORE_PUBLISH[language] in text
    # The rule it replaces said only "after a test run has passed", which a started run satisfied.
    old = {
        "en": "Offer to publish only after a test run has passed.",
        "es": "Ofrece publicar solo después de que una ejecución de prueba haya pasado.",
    }[language]
    assert old not in text
