# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The assistant's frozen definition (oaf-api#52) and M15's error texts, without a database."""

from typing import Any

import pytest
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m05_tools import ToolUseSetting
from oaf_kernel.contracts.m15_assistant import (
    API_TOOLS,
    ASSISTANT_ALLOWED_OPERATIONS,
    ASSISTANT_DRAFT_TOOLS,
    ASSISTANT_TOOLS,
    ERROR_CODES,
    M08_OPERATIONS,
    PHASE_3_MODES,
    PHASE_4_MODES,
    SECTION_3_TOOLS,
    TOOL_STEPS,
    WORKFLOW_TOOLS,
)
from oaf_kernel.contracts.m15_assistant import AssistantDefinition as ServedDefinition
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError, load_messages
from oaf_kernel.testing.m05_packages import TestKey

from oaf_api.m15_assistant.definition import (
    LIMITS,
    TOOL_LINES,
    allowed_operations,
    definition,
    definition_ref,
    draft_tool_settings,
    package_tools,
    prompt,
    served_definition,
    served_prompt,
    tool_lines,
)
from oaf_api.m15_assistant.service import KINDS, OPERATIONS

#: Operations the assistant's run may never hold (R12, R20, M15 section 3).
NEVER = {
    "createConnection",
    "deleteConnection",
    "approvePendingAction",
    "rejectPendingAction",
    "stopAgent",
    "deleteAgent",
}


def test_allowed_operations_equal_the_tool_list() -> None:
    """The ticket's done-when, on this side: what M9 is to record is exactly the contract's list,
    derived from the tools -- phase 4's workflow tools and M8's operations included (oaf-api#67)
    -- and holds none of the operations the run must never make."""
    assert allowed_operations() == ASSISTANT_ALLOWED_OPERATIONS
    assert M08_OPERATIONS <= allowed_operations()
    assert not allowed_operations() & NEVER


def test_every_tool_and_step_wraps_one_operation_and_none_asks_approval() -> None:
    tools = definition().tools
    assert {t.name for t in tools} == (
        SECTION_3_TOOLS | TOOL_STEPS | frozenset(WORKFLOW_TOOLS) | frozenset(API_TOOLS)
    )
    assert all(t.operation_id == ASSISTANT_TOOLS[t.name] for t in tools)
    # Approval is off for the configuration-building tools; the person's confirmation of a
    # publish, a test run or a connection is the request tools' pending action (rule 5, R14).
    assert not any(t.approval for t in tools)
    for request in (
        "agents.request_publish",
        "agents.request_test_run",
        "workflows.request_publish",
        "workflows.request_test_run",
    ):
        assert ASSISTANT_TOOLS[request] == "createPendingAction"
    # Publish and a test run are only ever a request tool's confirmed step.
    confirmed = {
        t.name for t in tools if t.operation_id in {"publishWorkflow", "startWorkflowTestRun"}
    }
    assert confirmed == {
        "workflows.request_publish.confirmed",
        "workflows.request_test_run.confirmed",
    }


def test_the_definition_is_long_lived_on_the_minimal_engine_with_conversation_memory() -> None:
    frozen = definition()
    assert frozen.engine == "minimal" and frozen.memory_binding == "assistant_conversation"
    assert frozen.limits.max_steps == 200 and frozen.limits.long_lived
    assert frozen.limits.max_run_time_s == 24 * 60 * 60
    assert frozen.modes == PHASE_3_MODES | PHASE_4_MODES
    ref = definition_ref()
    assert (ref.kind, ref.id, ref.version) == ("assistant", "assistant", frozen.version)


@pytest.mark.parametrize("language", ["en", "es"])
def test_the_prompt_ships_in_both_languages_and_keeps_rule_5(language: str) -> None:
    text = prompt(language)  # type: ignore[arg-type]
    assert text.strip()
    assert ("approve" in text) if language == "en" else ("apruebe" in text)


def test_model_check_message_is_plain_in_both_languages() -> None:
    """Section 5's exact ``en`` and ``es`` text of ``assistant.model_cannot_use_tools``."""
    assert load_messages("en")["assistant.model_cannot_use_tools"] == (
        "This model can't use tools, so it can't build for you. Pick another."
    )
    assert load_messages("es")["assistant.model_cannot_use_tools"] == (
        "Este modelo no puede usar herramientas, así que no puede construir por ti. Elige otro."
    )
    assert ERROR_CODES["assistant.model_cannot_use_tools"] == 409


def test_operation_table_names_section_3_and_admits_a_run_only_where_it_says() -> None:
    assert set(OPERATIONS) == {
        "getAssistantStatus",
        "getOnboardingProfile",
        "saveOnboardingProfile",
        "createAssistantConversation",
        "listAssistantConversations",
        "getAssistantConversation",
        "sendAssistantMessage",
        "listAssistantTurns",
        "appendAssistantTurns",
        "recordAssistantChange",
        "listAssistantChanges",
        "undoAssistantChange",
        # OpenAgenticFramework#572: the workspace's settings; neither admits a run.
        "getAssistantSettings",
        "updateAssistantSettings",
        # OpenAgenticFramework#591: the per-build switch; it admits no run.
        "updateAssistantConversationSettings",
        # OpenAgenticFramework#664: builds in progress and Discard; neither admits a run.
        "listAssistantBuilds",
        "discardAssistantConversation",
    }
    runs = {op for op, kinds in KINDS.items() if "run" in kinds}
    assert runs == {"save_profile", "list_turns", "append_turns", "record_change"}


@pytest.mark.parametrize("on", [None, "true", "false"])
def test_the_workflow_modes_are_on_unless_the_setting_turns_them_off(
    monkeypatch: pytest.MonkeyPatch, on: str | None
) -> None:
    """``assistant_workflow_modes`` is on by default (oaf-api#533): the app's M15 offers phase
    3's and phase 4's modes, and only ``false`` takes the workflow modes away again (they then
    answer ``mode_unavailable``)."""
    from oaf_api.app import create_app
    from oaf_api.settings import Settings

    monkeypatch.setenv("OAF_PLATFORM_ROOT_FINGERPRINT", TestKey("platform-root").fingerprint)
    if on is None:
        monkeypatch.delenv("OAF_ASSISTANT_WORKFLOW_MODES", raising=False)
    else:
        monkeypatch.setenv("OAF_ASSISTANT_WORKFLOW_MODES", on)
    modes = create_app(Settings()).state.assistant.modes
    assert modes == (PHASE_3_MODES if on == "false" else PHASE_3_MODES | PHASE_4_MODES)


def _pins(*tool_ids: str) -> list[ToolPin]:
    return [
        ToolPin(
            package="oaf/assistant",
            package_version="1.0.0",
            tool_id=tool_id,
            schema_version=1,
            identity_digest="sha256:" + "a" * 64,
        )
        for tool_id in tool_ids
    ]


def test_the_draft_and_request_tools_lose_per_call_approval_and_creating_keeps_it() -> None:
    """A draft is not live, so editing one does not ask a person per call
    (OpenAgenticFramework#456). Publishing and test runs are approved on their change card, so
    their calls do not ask per call either (OpenAgenticFramework#529); creating keeps its
    approval."""
    settings = draft_tool_settings(_pins(*sorted(ASSISTANT_DRAFT_TOOLS), "agents.create"))
    assert set(settings) == ASSISTANT_DRAFT_TOOLS
    assert set(REQUEST_TOOLS) <= set(settings)
    assert "agents.create" not in settings
    for tool_id, setting in settings.items():
        assert setting.approval_off is True, tool_id
        # Every tool of the set carries safe_after_untrusted (#548, owner decision A #571).
        assert setting.safe_after_untrusted is True, tool_id


def test_only_the_draft_tools_this_run_pins_get_a_setting() -> None:
    """Which tools are pinned depends on the conversation, and a setting naming an unpinned tool
    is refused by the contract -- so a phase 3 run must not be handed phase 4's settings."""
    assert draft_tool_settings(_pins("agents.update_draft")) == {
        "agents.update_draft": ToolUseSetting(approval_off=True, safe_after_untrusted=True)
    }
    assert draft_tool_settings(_pins("agents.get")) == {}
    assert draft_tool_settings([]) == {}


def test_the_approval_flag_and_the_served_settings_say_different_things() -> None:
    """The reason the 120 approvals on glue#76 existed at all.

    ``Tool.approval`` is declared false for every assistant tool, documented against rule 5 and
    R14, and asserted by ``test_every_tool_and_step_wraps_one_operation_and_none_asks_approval``
    above. It has never reached M9's gate, because ``ToolPin`` has no field for it, which is why
    every assistant pin resolved bare and a person was asked for each write.

    **What this test establishes is the difference, not the disconnection.** Two rounds went at
    the wording of this one. An earlier docstring claimed the flag "is read by nothing", which no
    assertion here can show: proving a negative about a whole codebase is not something a unit test
    does, and the sentence would have survived the flag being wired up tomorrow. The replacement
    then said "what M15 serves" while the body called the helper, so it compared the flag against
    something M15 does not serve.

    It now compares the flag against ``served_definition`` itself. **If a second path ever begins
    consuming ``Tool.approval`` this test will not notice** -- that is the limit of what a unit test
    reaches, and it is named here rather than implied away.
    Widening that to match the flag would be the blanket bypass M9 rejected, so they differ on
    purpose and the difference is recorded here rather than inferred.
    """
    flag_says_no_approval = {tool.name for tool in definition().tools if not tool.approval}
    assert flag_says_no_approval == {tool.name for tool in definition().tools}, (
        "the flag claims approval is off for every assistant tool"
    )
    served = served_definition(
        "asc_1", ModelRef(provider_id="prv_1", model_name="m"), _pins(*sorted(package_tools()))
    )
    assert set(served.tool_settings) == ASSISTANT_DRAFT_TOOLS, "M15 serves the draft tools"
    assert set(served.tool_settings) < flag_says_no_approval
    assert "agents.create" in flag_says_no_approval - set(served.tool_settings), (
        "creating an agent is the clearest case of the two disagreeing"
    )


def test_the_served_definition_carries_the_settings() -> None:
    """The wiring, which the helper tests do not reach.

    A round found that deleting ``tool_settings=draft_tool_settings(tool_pins)`` from
    ``served_definition`` left all three of the tests above green: they call the helper, and the
    helper is not what the orchestrator receives. This calls what M15 actually answers with.
    """
    # The real pin set: served_definition builds platform_tools from the definition, and the
    # contract refuses a definition whose pins are not exactly its package tools -- so a hand-made
    # list of four is not a definition this function can answer with.
    pins = _pins(*sorted(package_tools()))
    served = served_definition("asc_1", ModelRef(provider_id="prv_1", model_name="m"), pins)
    assert ASSISTANT_DRAFT_TOOLS <= package_tools(), "the draft tools are package tools"
    assert set(served.tool_settings) == ASSISTANT_DRAFT_TOOLS
    assert all(setting.approval_off for setting in served.tool_settings.values())
    assert all(setting.safe_after_untrusted for setting in served.tool_settings.values())
    # And the definition that comes back is one the contract accepts, since the orchestrator will
    # validate it on arrival: a served definition the kernel would refuse is a broken run, not a
    # failed assertion here.
    ServedDefinition.model_validate(served.model_dump())


def test_a_run_pinned_before_a_tool_was_added_is_still_served() -> None:
    """OpenAgenticFramework#653: ``tool_pins`` are fixed per run and the tool list is this
    process's, so a run started on an earlier release pins fewer tools than the definition has. It
    was answered with a definition the contract refuses, so the run could not be claimed again."""
    ref = ModelRef(provider_id="prv_1", model_name="m")
    everything = served_definition("asc_1", ref, _pins(*sorted(package_tools())))
    for missing in ("apis.request_add", "tools.find", "agents.get", "workflows.lock"):
        pins = _pins(*sorted(package_tools() - {missing}))
        served = served_definition("asc_1", ref, pins)
        ServedDefinition.model_validate(served.model_dump())
        gone = set(everything.platform_tools) - set(served.platform_tools)
        # The tool and its own steps, and nothing beside them.
        assert gone == {
            t for t in ASSISTANT_TOOLS if t == missing or t.startswith(missing + ".")
        }, missing
        assert missing in gone
    # The control: with every tool pinned, every tool and step is served.
    assert everything.platform_tools == dict(ASSISTANT_TOOLS)


def test_a_tool_the_run_did_not_pin_is_neither_served_nor_given_a_setting() -> None:
    """The reverse of adding it: the box offers the pins, M9's gate admits the pins, and the engine
    spec is built from the definition, so a tool in none of the three is one the run cannot call."""
    ref = ModelRef(provider_id="prv_1", model_name="m")
    missing = "agents.update_draft"  # a draft tool, so it would carry a setting
    served = served_definition("asc_1", ref, _pins(*sorted(package_tools() - {missing})))
    assert missing in ASSISTANT_DRAFT_TOOLS
    assert missing not in served.platform_tools
    assert missing not in served.tool_settings
    assert missing not in {pin.tool_id for pin in served.tool_pins}
    # The change record is no package tool: it is served whatever is pinned.
    assert "assistant.record_change" in served.platform_tools


def test_a_run_that_pins_a_tool_this_release_removed_is_refused_clearly() -> None:
    """Ends the conversation (M9 ends the run on this code), never a ``platform.internal`` that
    every later claim would answer again."""
    ref = ModelRef(provider_id="prv_1", model_name="m")
    pins = _pins(*sorted(package_tools() | {"agents.gone"}))
    with pytest.raises(ApiError) as refused:
        served_definition("asc_1", ref, pins)
    assert (refused.value.code, refused.value.status) == ("assistant.conversation_closed", 409)


def test_the_served_definition_exempts_the_workflow_draft_and_request_tools_only() -> None:
    """OpenAgenticFramework#508: a workflow draft is not live either; and #529: publishing and test
    runs are approved on their change card. Named, not read from the contract's set, so the served
    answer is held to the eight tools those decisions cover and the one that keeps asking. 46
    approvals for three workflow drafts were measured before."""
    served = served_definition(
        "asc_1", ModelRef(provider_id="prv_1", model_name="m"), _pins(*sorted(package_tools()))
    )
    workflow_settings = {t for t in served.tool_settings if t.startswith("workflows.")}
    assert workflow_settings == {
        "workflows.add_node",
        "workflows.remove_node",
        "workflows.connect_nodes",
        "workflows.disconnect",
        "workflows.set_mapping",
        "workflows.lock",
        "workflows.request_publish",
        "workflows.request_test_run",
        "workflows.request_triggers",
    }
    for tool_id in workflow_settings:
        setting = served.tool_settings[tool_id]
        assert (setting.approval_off, setting.safe_after_untrusted) == (True, True), tool_id
    for tool_id in ("workflows.create",):
        assert tool_id in package_tools(), tool_id
        assert tool_id not in served.tool_settings, tool_id


def test_the_served_definition_exempts_the_onboarding_tools() -> None:
    """oaf-api#600: the wizard has no approve button, and a gated ``onboarding.ask`` left a new
    person's first conversation in ``run.run.waiting``. Named, not read from the contract's set.
    Both write only the person's own profile; both carry ``safe_after_untrusted`` (#571)."""
    served = served_definition(
        "asc_1", ModelRef(provider_id="prv_1", model_name="m"), _pins(*sorted(package_tools()))
    )
    for tool_id in ("onboarding.ask", "onboarding.save_profile"):
        assert tool_id in package_tools(), tool_id
        setting = served.tool_settings[tool_id]
        assert (setting.approval_off, setting.safe_after_untrusted) == (True, True), tool_id
    ServedDefinition.model_validate(served.model_dump())


@pytest.mark.parametrize(
    ("language", "phrase", "refusal"),
    [
        ("en", "conversation memory on", "conversation stays empty"),
        ("es", "memoria de conversación", "conversación queda vacía"),
    ],
)
def test_the_prompt_tells_the_assistant_to_turn_conversation_memory_on(
    language: str, phrase: str, refusal: str
) -> None:
    """Every agent the assistant built was unchattable, and the prompt never mentioned memory.

    `memory.conversation` is off by default, so an agent the assistant builds and a person then
    chats with is refused at `POST /v1/runs` with `agent.memory_off`, and the conversation shows
    **nothing at all** -- not even the person's own message, because a thread's turns are written
    by a succeeded run and a refused one writes none. Measured on the kept phase 3 stack:
    `memory_conversation = false` on all nine agents the assistant had built, and
    `grep -i memory` over both prompt files matched nothing.

    Asserted **per language, with its own phrase**, because a single assertion over both files
    passes when one of them is missing the instruction -- and `es` is the one a reviewer reading
    English will not notice. The consequence is asserted too, not only the instruction: an
    instruction without its reason is the first line a later edit drops as redundant.
    """
    text = prompt(language)  # type: ignore[arg-type]
    assert phrase in text, f"{language}: the prompt does not say to turn conversation memory on"
    assert refusal in text, f"{language}: the prompt does not say what happens when it is off"


def test_the_draft_field_the_assistant_writes_carries_the_same_warning() -> None:
    """The prompt tells it to; the field it writes says so too, in the schema it is handed.

    The assistant writes memory through `updateAgentDraft`, whose `memory.conversation` was a bare
    `bool` with no description: the model saw the type and nothing about what off costs. A prompt
    line and a field description fail independently -- a model that skips the instruction may still
    read the schema -- so both are asserted, and this one is asserted on the **generated schema**
    rather than on the source line, because the schema is what the assistant is actually given.
    """
    from oaf_api.m06_agents.types import AgentMemory

    field = AgentMemory.model_json_schema()["properties"]["conversation"]
    described = field.get("description", "")
    assert "chat with needs this on" in described, described[:120]
    assert "agent.memory_off" in described, described[:120]
    assert AgentMemory().conversation is False, "the default is off, which is why this matters"


@pytest.mark.parametrize(
    ("language", "rule", "refusal"),
    [
        ("en", "Leave notes memory off unless", "agent.setting_unsupported"),
        ("es", "Deja desactivadas las notas de memoria salvo", "agent.setting_unsupported"),
    ],
)
def test_the_prompt_tells_the_assistant_to_leave_notes_off_on_an_engine_without_them(
    language: str, rule: str, refusal: str
) -> None:
    """The RSS digest of the 25 Nov run (OpenAgenticFramework#76) was never tested or published.

    Its description asks for "the new items since it last looked", so the assistant turned notes
    memory on, which no engine of the release supports (``minimal@0.4.0`` lists ``git`` and
    ``memory.conversation``). M6 refused its test run and its publish with
    ``agent.setting_unsupported`` (``details.setting = "memory.notes"``), the assistant's tool
    passed on the code without the details, and it spent 61 model calls asking for the same
    refused publish. The prompt said to turn conversation memory on and nothing about notes.

    Asserted per language with its own phrase, for the reason the conversation-memory test gives;
    the refusal is asserted too, so a later edit cannot keep the rule and drop its reason. Both
    files name the setting the engine has to list, which is what the check at publish reads.
    """
    text = prompt(language)  # type: ignore[arg-type]
    assert rule in text, f"{language}: the prompt does not say to leave notes memory off"
    assert refusal in text, f"{language}: the prompt does not say what turning notes on costs"
    assert "`memory.notes`" in text, f"{language}: the prompt does not name the engine setting"


def test_the_notes_field_says_which_engines_refuse_it() -> None:
    """The schema the assistant is handed says the same about notes as the prompt does.

    ``memory.notes`` was a bare ``bool``: the model saw a switch and nothing about the engine
    check behind it. Asserted on the generated schema, as for ``conversation``.
    """
    from oaf_api.m06_agents.types import AgentMemory

    field = AgentMemory.model_json_schema()["properties"]["notes"]
    described = field.get("description", "")
    assert "agent.setting_unsupported" in described, described[:120]
    assert "`memory.notes`" in described, described[:120]
    assert AgentMemory().notes is False, "the default stays off"


def test_the_notes_rule_matches_the_check_at_publish() -> None:
    """The prompt and the field name the setting publish actually checks for notes, so a rename
    of ``NOTES_SETTING`` cannot leave the assistant pointing at a setting nothing reads."""
    from oaf_api.m06_agents.service import NOTES_SETTING

    assert NOTES_SETTING == "memory.notes"
    for language in ("en", "es"):
        assert f"`{NOTES_SETTING}`" in prompt(language)  # type: ignore[arg-type]


def test_assistant_definition_idle_pause_is_short() -> None:
    """oaf-orchestrator#147: each orchestrator worker drives one run, so a conversation that kept
    the kernel's 600 s idle pause held a worker for ten minutes after every answer. The served
    limits carry the short pause, and since it differs from the kernel's default the field is
    written on the wire, where an orchestrator reads it."""
    pins = _pins(*sorted(package_tools()))
    served = served_definition("asc_1", ModelRef(provider_id="prv_1", model_name="m"), pins)
    assert served.limits.idle_pause_s == LIMITS.idle_pause_s == 90
    wire = served.model_dump(mode="json")
    assert wire["limits"]["idle_pause_s"] == 90
    assert ServedDefinition.model_validate(wire).limits.idle_pause_s == 90


#: OpenAgenticFramework#529: the request tools whose approval is their change card.
REQUEST_TOOLS = (
    "agents.request_publish",
    "agents.request_test_run",
    "workflows.request_publish",
    "workflows.request_test_run",
    "workflows.request_triggers",
)


def test_the_served_definition_exempts_the_request_calls_on_the_change_card() -> None:
    """OpenAgenticFramework#529: three approvals were measured for one publish (a per-call one for
    call 1, the change card, a per-call one again for call 2), and the same pattern for test runs.
    The four request tools carry ``approval_off`` and, since #548, ``safe_after_untrusted``: a
    workflow build that read its test run with ``runs.get`` asked per call again for the
    confirming publish."""
    served = served_definition(
        "asc_1", ModelRef(provider_id="prv_1", model_name="m"), _pins(*sorted(package_tools()))
    )
    for tool_id in REQUEST_TOOLS:
        setting = served.tool_settings[tool_id]
        assert (setting.approval_off, setting.safe_after_untrusted) == (True, True), tool_id
    for tool_id in ("agents.create", "workflows.create"):
        assert tool_id not in served.tool_settings, tool_id


def test_the_draft_edit_tools_carry_safe_after_untrusted_and_creating_does_not() -> None:
    """OpenAgenticFramework#571, owner decision A: ``tools.find`` marked a run untrusted and every
    later ``agents.update_draft`` asked per call. The draft edit tools now carry both settings, so
    after outside content they do not ask; ``agents.create`` and ``workflows.create`` carry no
    setting and keep asking."""
    served = served_definition(
        "asc_1", ModelRef(provider_id="prv_1", model_name="m"), _pins(*sorted(package_tools()))
    )
    for tool_id in ("agents.update_draft", "agents.add_tool", "workflows.add_node"):
        setting = served.tool_settings[tool_id]
        assert (setting.approval_off, setting.safe_after_untrusted) == (True, True), tool_id
    for tool_id in ("agents.create", "workflows.create"):
        assert tool_id not in served.tool_settings, tool_id


TRIGGERS_TOOL = "workflows.request_triggers"


@pytest.mark.parametrize(("language", "word"), [(None, "pause"), ("en", "pause"), ("es", "pausar")])
def test_the_triggers_line_is_served_only_to_a_run_that_has_the_tool(
    language: Any, word: str
) -> None:
    full = served_definition(
        "asc_1",
        ModelRef(provider_id="prv_1", model_name="m"),
        _pins(*sorted(package_tools())),
        language,
    ).prompt
    without = served_prompt(language, _pins(*sorted(package_tools() - {TRIGGERS_TOOL})))
    assert "`workflows.request_triggers`" in full and word in full
    # This used to also assert ``without == served_prompt(language)``, which said that pinning
    # every tool but this one changes nothing -- true while the triggers line was the only
    # pin-dependent block. OpenAgenticFramework#653 adds a second one, the model list, so a run
    # pinning every tool but this one legitimately carries those lines. What this test is about is
    # the triggers line, so it is now asserted directly; the model list's own pin-dependence is
    # tests/m15/test_model_list_prompt.py::
    # test_model_list_prompt_is_served_only_to_a_run_whose_pins_carry_the_tool.
    assert TRIGGERS_TOOL not in without
    assert tool_lines(language or "en", _pins(TRIGGERS_TOOL)) not in without
    assert full.replace(tool_lines(language or "en", _pins(TRIGGERS_TOOL)), "") == without


def test_every_tool_line_has_both_languages() -> None:
    for key, text in TOOL_LINES.items():
        tool, _, at = key.partition("@")
        assert tool in package_tools() and (not at or int(at) >= 1), key
        assert set(text) == {"en", "es"} and all(line.startswith("- ") for line in text.values())


def test_the_input_schema_field_says_whose_refusal_the_installations_is() -> None:
    """The schema the assistant is handed says what the prompt says (oaf-api#704).

    ``input_schema`` was a bare ``dict | None``: the model saw a field and nothing about the
    installation's setting behind it, so a refusal read as the engine's. Asserted on the generated
    schema, as for ``notes`` and ``conversation``, and the engine is named only to deny it.
    """
    from oaf_api.m06_agents.types import AgentDraftChange

    field = AgentDraftChange.model_json_schema()["properties"]["input_schema"]
    described = field.get("description", "")
    assert "agent.setting_unsupported" in described, described[:120]
    assert "`installation_setting_off`" in described, described[:120]
    assert "`details.flag`" in described, described[:120]
    assert "not the engine" in described, described[:200]
