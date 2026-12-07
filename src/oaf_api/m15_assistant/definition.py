# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The assistant's frozen definition, shipped with this code (contract M15 section 1).

It is not a tenant agent row in M6: it is versioned with the platform, and a conversation's run
names it as ``DefinitionRef(kind="assistant", id="assistant", version=DEFINITION_VERSION)``. What
it holds:

* **the prompt per language** (``prompts/en.md``, ``prompts/es.md``);
* **the tools**: every name of ``ASSISTANT_TOOLS`` -- section 3's phase 3 tools and their steps,
  phase 4's workflow tools (P4S-34, ``WORKFLOW_TOOLS``; oaf-api#67) and the web API tools and
  steps (``API_TOOLS``; OpenAgenticFramework#598, part B) -- each wrapping exactly
  one public operation (rule 1), with **approval off** for every one of them. The five workflow
  editing tools share ``updateWorkflowDraft``, each sending the whole changed graph with
  ``If-Match``.
  The configuration-building tools are the assistant's purpose; the three actions rule 5 reserves
  for a person -- publish, a test run, connecting an account -- are never a tool call that goes
  through: their request tools create a pending action and the confirmed call is made only after a
  person approved it (R14); the workflow request tools go through the same gate for
  ``publishWorkflow`` and ``startWorkflowTestRun``. ``assistant.record_change`` is called by every
  changing tool, never by the model, and the memory operations by the engine;
* **the memory binding** ``assistant_conversation``: the engine reads and writes the conversation's
  turns through ``listAssistantTurns`` and ``appendAssistantTurns`` (M07);
* **the limits**: ``max_steps`` 200 per input, at most 3 test-run requests per input and 8 draft
  edits per input once it is testing (OpenAgenticFramework#637, enforced by the engine),
  long-lived (6.6), its run time the long-lived default of 24 hours (Gaps 4), and an idle pause
  of 90 s (amended 2026-11-26,
  oaf-orchestrator#147): a conversation waiting that long for the person is paused by M9 and
  gives its worker up, and resumes on the next message. The model is not here: it is the
  tenant's assistant default, read from M4 when the run starts (6.4).

``allowed_operations()`` is the operation list M9 records as the run's scope (R12, R20). It is
derived from the tool list, so the two cannot drift apart: the operations of the tools and their
steps, plus ``recordAssistantChange`` and the two memory operations. It is one list for every
mode: a workflow conversation's run holds exactly it, and so does an agent conversation's.

**The modes** are section 1's six. Which of them a conversation may start in is the service's
(``PostgresAssistant``): the two workflow modes only with the ``assistant_workflow_modes``
setting on, which it is by default since oaf-api#533.
"""

import logging
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Literal

from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m05_tools import ToolUseSetting
from oaf_kernel.contracts.m06_agents import AgentLimits
from oaf_kernel.contracts.m07_engines import MemoryBinding
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef
from oaf_kernel.contracts.m15_assistant import (
    API_TOOLS,
    ASSISTANT_DRAFT_TOOLS,
    ASSISTANT_PACKAGE,
    ASSISTANT_PACKAGE_TOOLS,
    ASSISTANT_TOOLS,
    MEMORY_OPERATIONS,
    OPTIONAL_PACKAGE_TOOLS,
    PHASE_3_MODES,
    PHASE_4_MODES,
    SECTION_3_TOOLS,
    TOOL_STEPS,
    WORKFLOW_TOOLS,
)
from oaf_kernel.contracts.m15_assistant import AssistantDefinition as ServedDefinition
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.workflows.recipes import render_recipes

__all__ = [
    "DEFINITION_ID",
    "DEFINITION_VERSION",
    "ENGINE",
    "LIMITS",
    "MEMORY_BINDING",
    "AssistantDefinition",
    "AssistantLimits",
    "AssistantTool",
    "allowed_operations",
    "definition",
    "definition_ref",
    "interface_language_line",
    "member_language",
    "model_list_prompt",
    "package_tools",
    "pin_package_tools",
    "prompt",
    "served_definition",
    "served_prompt",
]

logger = logging.getLogger(__name__)

Language = Literal["en", "es"]

#: The person's interface language as the served prompt states it, in that prompt's own language
#: (OpenAgenticFramework#611). Before the person writes anything the prompt's own rule -- reply in
#: the language they write in -- has nothing to go on, and a model left to guess has opened an
#: English install in Spanish.
_INTERFACE_LANGUAGE_LINES: dict[str, str] = {
    "en": (
        "The person's interface language is English. Use it from your first reply, until the "
        "person writes in another language."
    ),
    "es": (
        "El idioma de la interfaz de la persona es el español. Úsalo desde tu primera respuesta, "
        "hasta que la persona escriba en otro idioma."
    ),
}

#: The definition's name and version, as a conversation's run names it.
DEFINITION_ID = "assistant"
#: 2: phase 4's workflow tools and modes joined the phase 3 definition (oaf-api#67).
DEFINITION_VERSION = 2
#: ADR 0001 rule 8: the assistant is an agent on the minimal engine, in a box.
ENGINE = "minimal"
MEMORY_BINDING = "assistant_conversation"
#: The one tool whose prompt lines follow the run's pins (OpenAgenticFramework#653).
MODEL_LIST_TOOL = "providers.list_models"
#: The changing tools record each change they make through this operation (R19).
RECORD_OPERATION = "recordAssistantChange"


@dataclass(frozen=True)
class AssistantTool:
    """One tool or tool step: its name, the one public operation it wraps, and its approval."""

    name: str
    operation_id: str
    approval: bool = False


@dataclass(frozen=True)
class AssistantLimits:
    max_steps: int
    max_run_time_s: int
    long_lived: bool
    idle_pause_s: int
    #: The per-turn budget (OpenAgenticFramework#637; M15 *Amendments (2026-11-28, #637)*): test-run
    #: requests per input, and draft edits per input once the turn has started testing. The minimal
    #: engine enforces them (the kernel's ``TURN_TEST_RUN_BUDGET`` / ``TURN_DRAFT_EDIT_BUDGET``);
    #: they are not fields of the served ``AgentLimits``, and the prompt states them.
    turn_test_runs: int = 3
    turn_draft_edits: int = 8


#: Gaps 4: a long-lived run's time defaults to 24 hours; the assistant's steps are 200 per input.
#: The idle pause is short (oaf-orchestrator#147): each orchestrator worker drives one run, so a
#: conversation that kept the kernel's 600 s held a worker for ten minutes after every answer, and
#: two idle conversations held both workers of an install.
LIMITS = AssistantLimits(
    max_steps=200, max_run_time_s=24 * 60 * 60, long_lived=True, idle_pause_s=90
)


@dataclass(frozen=True)
class AssistantDefinition:
    version: int
    engine: str
    prompts: dict[str, str]
    tools: tuple[AssistantTool, ...]
    memory_binding: str
    limits: AssistantLimits
    modes: frozenset[str]


def member_language(value: object) -> Language | None:
    """M1's ``users.language`` as a prompt language: ``en`` or ``es``, and ``None`` for anything
    else, so an unknown value is never read as one of the two."""
    if value == "en":
        return "en"
    if value == "es":
        return "es"
    return None


def interface_language_line(language: Language) -> str:
    """The sentence that names the person's interface language, in that language."""
    return _INTERFACE_LANGUAGE_LINES[language]


def prompt(language: Language) -> str:
    """The shipped prompt for ``language``."""
    return (
        resources.files("oaf_api.m15_assistant")
        .joinpath("prompts", f"{language}.md")
        .read_text(encoding="utf-8")
    )


@cache
def definition() -> AssistantDefinition:
    """The definition. Every tool of section 3, every step of ``TOOL_STEPS``, every workflow
    tool and step of ``WORKFLOW_TOOLS`` and every web API tool and step of ``API_TOOLS`` is in
    it, and nothing else."""
    names = SECTION_3_TOOLS | TOOL_STEPS | frozenset(WORKFLOW_TOOLS) | frozenset(API_TOOLS)
    if names != frozenset(ASSISTANT_TOOLS):
        raise RuntimeError("the assistant's tool list and the contract's disagree")
    tools = tuple(
        AssistantTool(name=name, operation_id=ASSISTANT_TOOLS[name]) for name in sorted(names)
    )
    return AssistantDefinition(
        version=DEFINITION_VERSION,
        engine=ENGINE,
        prompts={"en": prompt("en"), "es": prompt("es")},
        tools=tools,
        memory_binding=MEMORY_BINDING,
        limits=LIMITS,
        modes=PHASE_3_MODES | PHASE_4_MODES,
    )


def allowed_operations() -> frozenset[str]:
    """What M9 records as the run's ``allowed_operations`` (R12): the tools' operations, the
    change record, and the memory binding's two operations."""
    return (
        frozenset(t.operation_id for t in definition().tools)
        | {RECORD_OPERATION}
        | MEMORY_OPERATIONS
    )


def definition_ref() -> DefinitionRef:
    """The reference a conversation's run carries (``M09.start_run``)."""
    return DefinitionRef(kind="assistant", id=DEFINITION_ID, version=DEFINITION_VERSION)


def package_tools() -> frozenset[str]:
    """The tools of this definition the ``oaf/assistant`` package carries, so the ones
    ``tool_pins`` pins: no step, and not ``assistant.record_change``."""
    return frozenset(t.name for t in definition().tools) & ASSISTANT_PACKAGE_TOOLS


def pin_package_tools(version: str, identity_digest: str, schemas: dict[str, int]) -> list[ToolPin]:
    """One pin per package tool at the stored copy ``(version, identity_digest)``, each at its
    schema version in that copy's manifest (``schemas``). A copy whose manifest lacks one of them
    cannot carry this definition's tools: ``platform.unavailable``, unless the tool is one of
    ``OPTIONAL_PACKAGE_TOOLS`` (OpenAgenticFramework#743), which is left out of the pins instead:
    the run is served without it, and with every recipe as text in place of ``recipes.find``."""
    wanted = sorted(
        tool for tool in package_tools() if tool in schemas or tool not in OPTIONAL_PACKAGE_TOOLS
    )
    if any(tool not in schemas for tool in wanted):
        raise ApiError("platform.unavailable", status=503)
    return [
        ToolPin(
            package=ASSISTANT_PACKAGE,
            package_version=version,
            tool_id=tool,
            schema_version=schemas[tool],
            identity_digest=identity_digest,
        )
        for tool in wanted
    ]


def draft_tool_settings(tool_pins: list[ToolPin]) -> dict[str, ToolUseSetting]:
    """The approval settings this definition serves: ``approval_off`` for the draft tools it pins.

    **A draft is not live** (OpenAgenticFramework#456). Editing one changes nothing a customer sees,
    so the tools of ``ASSISTANT_DRAFT_TOOLS`` do not ask a person per call: the agent draft tools,
    and since OpenAgenticFramework#508 the workflow ones (the five graph edits and
    ``workflows.lock``). Creating keeps its per-call approval.

    **Publishing and test runs are approved on their change card** (OpenAgenticFramework#529).
    ``agents.request_publish`` and ``workflows.request_publish`` are in that set since then and get
    ``approval_off`` here: call 1 only creates the ``assistant_change`` pending action the person
    approves, and call 2's ``publishAgent`` / ``publishWorkflow`` is refused from a run without that
    approval for the same draft revision (M06 / M08, ``_need_approval`` and ``_consume_approval``),
    so a per-call prompt in front of either call was a second and third approval for one decision.
    ``agents.request_test_run`` and ``workflows.request_test_run`` are the same protocol in front of
    ``startAgentTestRun`` / ``startWorkflowTestRun``, refused from a run on the same terms, and get
    the same setting.

    **Only the tools actually pinned.** A setting naming an unpinned tool is refused by
    ``AssistantDefinition``, and which tools are pinned depends on the conversation's
    ``platform_tools``: a phase 3 conversation does not pin the phase 4 tools.

    **``safe_after_untrusted`` is on for every tool here** (owner decision A, 2026-11-27,
    OpenAgenticFramework#571; the request tools since #548). M9 asks ``(not approval_off) or
    (untrusted_input_seen and not safe_after_untrusted)``, so these never ask per call, even after
    the run has read outside content. A draft is never live: nothing in it runs or goes public
    until a person approves the test-run or publish card, bound to the revision and content hash it
    shows. Measured before: with one model, ``tools.find`` marked the run untrusted and every later
    ``agents.update_draft`` asked, four or more cards in two minutes. Tools outside the set
    (``agents.create``, ``workflows.create``) get no setting and keep asking.
    """
    pinned = {pin.tool_id for pin in tool_pins}
    return {
        tool_id: ToolUseSetting(approval_off=True, safe_after_untrusted=True)
        for tool_id in sorted(ASSISTANT_DRAFT_TOOLS & pinned)
    }


def _pinned(name: str, pinned: frozenset[str]) -> bool:
    """Whether a run with these pins carries ``name``: a package tool only when it is pinned, a step
    with its tool, and what the package never carries (the change record) always."""
    owner = next(
        (t for t in package_tools() if name == t or name.startswith(t + ".")),
        None,
    )
    return owner is None or owner in pinned


#: Prompt lines about one tool, served only to a run whose ``tool_pins`` name it: the pins are
#: fixed for a run and the prompt is not, so a run resumed after an upgrade must not be told to
#: call a tool its package does not carry (M15 *Amendments (2026-11-28,
#: OpenAgenticFramework#653)* section 2; #657). A key ``<tool>@<n>`` is served only to a run that
#: pins that tool at schema version ``n`` or later: a line about a field the tool gained at ``n``
#: (OpenAgenticFramework#741: ``runs.get``'s ``wait_s``, refused as unknown by ``runs.get@2``).
TOOL_LINES: dict[str, dict[Language, str]] = {
    "runs.get@3": {
        "en": (
            "- After a test run starts, wait for it in the same turn: call `runs.get` with its "
            "`run_id` and `wait_s` 60 until the answer says `ended` is true, then tell the person "
            "the result. If it has not ended after three waits, tell the person it is still "
            "running, that its result will show on the run's page, and to check back in a few "
            "minutes. Never end your turn saying you have not seen the result without saying when "
            "to look."
        ),
        "es": (
            "- Cuando empiece una ejecución de prueba, espérala en el mismo turno: llama a "
            "`runs.get` con su `run_id` y `wait_s` 60 hasta que la respuesta diga que `ended` es "
            "true, y luego dile a la persona el resultado. Si no ha terminado después de tres "
            "esperas, dile a la persona que sigue en curso, que su resultado aparecerá en la página"
            " de la ejecución y que vuelva a mirar en unos minutos. Nunca termines tu turno "
            "diciendo que no has visto el resultado sin decir cuándo mirar."
        ),
    },
    # OpenAgenticFramework#743: the per-case rules on combining pieces are recipes now
    # (``oaf_kernel.workflows.recipes``); a run that cannot search them is served them as text
    # (``RECIPE_TOOL``, ``recipe_fallback``).
    "recipes.find": {
        "en": (
            "- Before you build, change, test or repair a workflow or agent, call `recipes.find` "
            "with what the person asked for, in plain words, and follow the recipe's steps and "
            "limits. It answers which node kinds and tools to combine, in which order, what does "
            "not work, and a minimal example. If none fits, search again with other words, then "
            "read `node_kinds.list`, and tell the person what you are unsure of rather than "
            "guessing."
        ),
        "es": (
            "- Antes de construir, cambiar, probar o reparar un flujo o un agente, llama a "
            "`recipes.find` con lo que pidió la persona, en palabras sencillas, y sigue los pasos "
            "y los límites de la receta. Responde qué tipos de nodo y qué herramientas combinar, "
            "en qué orden, qué no funciona y un ejemplo mínimo. Si ninguna encaja, busca otra "
            "vez con otras palabras, luego lee `node_kinds.list`, y dile a la persona de qué no "
            "estás seguro en lugar de adivinar."
        ),
    },
    "workflows.request_triggers": {
        "en": (
            "- When a person asks to start, stop, pause or resume a **published** workflow's "
            "triggers, schedules or watchers, use `workflows.request_triggers` (`enabled` true to "
            "start, false to stop). It asks them on a card that names the published version: say "
            "which version, and call it again with the action id only as the rules above say. It "
            "changes every trigger of that version and publishes nothing, so never publish again "
            "to restart triggers. If it answers `workflow.live_version_changed`, nothing changed: "
            "say so, and ask again only if the person still wants it."
        ),
        "es": (
            "- Cuando una persona pida iniciar, detener, pausar o reanudar los disparadores, las "
            "programaciones o los vigilantes de un flujo **publicado**, usa "
            "`workflows.request_triggers` (`enabled` true para iniciar, false para detener). Lo "
            "pregunta en una tarjeta que nombra la versión publicada: di qué versión es, y vuelve "
            "a llamarla con el id de acción solo como dicen las reglas de arriba. Cambia todos los "
            "disparadores de esa versión y no publica nada, así que nunca publiques de nuevo para "
            "reiniciar los disparadores. Si responde `workflow.live_version_changed`, no cambió "
            "nada: dilo, y pregunta otra vez solo si la persona aún lo quiere."
        ),
    },
}


def _carries(key: str, tool_pins: list[ToolPin]) -> bool:
    """Whether these pins carry ``TOOL_LINES``' ``key``: its tool, at ``@<n>`` or later if named."""
    tool, _, at = key.partition("@")
    least = int(at) if at else 1
    return any(pin.tool_id == tool and pin.schema_version >= least for pin in tool_pins)


#: The recipe search (OpenAgenticFramework#743). A run whose pins do not carry it -- one started on
#: an ``oaf/assistant`` copy before 0.6.0, or a new one on an install whose newest copy predates it
#: (``OPTIONAL_PACKAGE_TOOLS``, ``pin_package_tools``) -- is served every recipe as text instead
#: (``recipe_fallback``): the guidance the per-case prompt rules gave it, from the one source the
#: tool searches.
RECIPE_TOOL = "recipes.find"

_RECIPE_FALLBACK_HEADER: dict[Language, str] = {
    "en": (
        "Recipes: which pieces to combine for a task. Before you build, change, test or repair a "
        "workflow or agent, find the recipe that fits what the person asked for, and follow its "
        "steps and its limits:"
    ),
    "es": (
        "Recetas: qué piezas combinar para una tarea (en inglés). Antes de construir, cambiar, "
        "probar o reparar un flujo o un agente, busca la receta que encaje con lo que pidió la "
        "persona y sigue sus pasos y sus límites:"
    ),
}


def recipe_fallback(language: Language) -> str:
    """Every recipe as prompt text, for a run that cannot call ``RECIPE_TOOL``."""
    return f"{_RECIPE_FALLBACK_HEADER[language]}\n\n{render_recipes()}"


def tool_lines(language: Language, tool_pins: list[ToolPin]) -> str:
    """The prompt lines of the tools these pins name, or nothing."""
    lines = [text[language] for key, text in sorted(TOOL_LINES.items()) if _carries(key, tool_pins)]
    return "".join(f"\n{line}\n" for line in lines)


def model_list_prompt(language: Language) -> str:
    """The lines that tell the assistant to use ``MODEL_LIST_TOOL``, in ``language``
    (OpenAgenticFramework#653)."""
    return (
        resources.files("oaf_api.m15_assistant")
        .joinpath("prompts", f"models.{language}.md")
        .read_text(encoding="utf-8")
    )


def served_prompt(language: Language | None, tool_pins: list[ToolPin] | None = None) -> str:
    """The system prompt a run is served: the shipped prompt of ``language`` alone, never both,
    ending with the line that names that language (OpenAgenticFramework#611). ``None`` -- the
    person's language could not be read -- is the ``en`` prompt with no such line, which is what
    every run was served before.

    Two kinds of extra lines are in it only when the run's pins name their tool, for one reason:
    the pins are fixed for a run and this prompt is the one shipped with the process that serves
    the claim, so a run resumed after an upgrade must not be told to call a tool its package does
    not carry. The model list's lines come from a shipped markdown file
    (OpenAgenticFramework#653); the per-tool lines come from ``TOOL_LINES`` (#657). Both land
    between the prompt and the language line. The other way round, a run whose pins do **not**
    carry ``RECIPE_TOOL`` is served every recipe as text (``recipe_fallback``,
    OpenAgenticFramework#743), so the rules moved out of the prompt still reach it."""
    pins = tool_pins or []
    pinned = {pin.tool_id for pin in pins}
    text = prompt(language or "en")
    if MODEL_LIST_TOOL in pinned:
        text = f"{text.rstrip()}\n\n{model_list_prompt(language or 'en')}"
    if RECIPE_TOOL not in pinned:
        text = f"{text.rstrip()}\n\n{recipe_fallback(language or 'en')}"
    lines = tool_lines(language or "en", pins)
    if language is None:
        return text + lines
    return f"{text.rstrip()}\n{lines}\n{interface_language_line(language)}\n"


def served_definition(
    conversation_id: str,
    provider_ref: ModelRef,
    tool_pins: list[ToolPin],
    language: Language | None = None,
) -> ServedDefinition:
    """What ``M15.get_assistant_definition`` answers for the run of ``conversation_id``
    (amended 2026-11-20, glue#377): this definition as M9 builds an engine spec from it.

    * ``prompt``: the shipped prompt of the conversation's person's interface language
      (``language``, M1's ``users.language``), and only that one, ending with a line that names
      the language so the first reply uses it before the person has written anything
      (OpenAgenticFramework#611). Without a language it is the ``en`` prompt with no such line.
      The model list's lines are in it only when the pins name that tool
      (OpenAgenticFramework#653). The mode and target reach the engine as the run's own input
      (``start_run``).
    * ``platform_tools``: every tool and step of the definition with the operation it wraps --
      the same list ``allowed_operations()`` is derived from, so the tools and the run's recorded
      scope cannot disagree -- **less what this run's pins do not
      carry** (OpenAgenticFramework#653). The pins are fixed for a run and the definition is this
      process's, so a run started before an upgrade that added a tool pins one tool fewer than the
      definition lists. The contract refuses a definition that lists it all the same ("pins exactly
      the package tools of platform_tools"), so that run could never be claimed again.
      The other way round, a pin naming a tool this release no longer has, the run cannot be built
      as it was: it is refused ``assistant.conversation_closed``, on which M9 ends the run and the
      person is told to start a new conversation, rather than an error at every claim.
    * ``memory_binding``: ``assistant_conversation``, bound to this conversation.
    * ``limits``: ``LIMITS``, as M6's ``AgentLimits``: steps, run time and the idle pause
      (amended 2026-11-26, oaf-orchestrator#147).
    * ``provider_ref``: the model the conversation's run started on (R22), passed in by the caller
      from the conversation row, never read from M4 here.
    * ``tool_pins``: the run's pins of the ``oaf/assistant`` copy it was first defined on
      (oaf-api#556), fixed by the caller on the conversation row.
    * ``tool_settings``: ``approval_off`` for the draft tools among those pins and nothing else
      (OpenAgenticFramework#456) -- see ``draft_tool_settings``.
    """
    pinned = frozenset(pin.tool_id for pin in tool_pins)
    removed = sorted(pinned - package_tools())
    if removed:
        logger.warning("a conversation pins tools this release no longer has: %s", removed)
        raise ApiError("assistant.conversation_closed", status=409)
    return ServedDefinition(
        prompt=served_prompt(language, tool_pins),
        platform_tools={
            tool.name: tool.operation_id
            for tool in definition().tools
            if _pinned(tool.name, pinned)
        },
        tool_pins=tool_pins,
        tool_settings=draft_tool_settings(tool_pins),
        memory_binding=MemoryBinding(
            kind="assistant_conversation", conversation_id=conversation_id
        ),
        limits=AgentLimits(
            max_steps=LIMITS.max_steps,
            max_run_time_s=LIMITS.max_run_time_s,
            idle_pause_s=LIMITS.idle_pause_s,
        ),
        provider_ref=provider_ref,
    )
