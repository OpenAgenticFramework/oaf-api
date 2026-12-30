# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The public shapes of M6's slice routes (contract M06 section 3).

**Why these are declared here and not imported from the kernel.** The kernel's ``m06_agents``
contract carries what crosses a process boundary -- ``FrozenAgent``, ``AgentVersionRef`` and the
two internal operations -- because that is what another repository compiles against. ``Agent``,
``AgentSummary`` and ``AgentVersion`` are this document's own response shapes, so they live with
the routes that answer them, the way M2's and M4's page types do.

**The table is the full width of section 1; this API is the slice's.** The ``agents`` table ships
with every column of the full contract from the start (nullable where unused), so a later task
fills one in rather than widening a shipped row. These models deliberately do **not** mirror that:
a field for a deferred feature would be public API that always answers ``null``, which is a
promise this release does not keep. Each later task adds its fields here with the routes that
write them.
"""

from decimal import Decimal
from typing import Annotated, Any, Literal

from oaf_kernel.contracts.m06_agents import (
    AgentEngineSettings,
    FrozenAgent,
    HostGrant,
    Note,
    NotesScope,
    Thread,
)
from oaf_kernel.contracts.m06_agents import ThreadMessage as SliceThreadMessage
from oaf_kernel.providers.types import Message, Part
from oaf_kernel.testformat import Assertion, AssertionResult
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic.types import AwareDatetime

from oaf_api.m06_agents.robot_key import SEED_MAX, SEED_PATTERN

__all__ = [
    "MAX_APPEND_MESSAGES",
    "MAX_NOTE_CHARS",
    "AGENT_ACTIONS",
    "Agent",
    "AgentAction",
    "AppendThreadMessagesRequest",
    "DraftExample",
    "Specialisation",
    "SpecialisationPage",
    "SpecialisationText",
    "AgentDraftChange",
    "AgentMemory",
    "AgentModelChoice",
    "AgentPage",
    "AgentSummary",
    "AgentTool",
    "NotePage",
    "SaveAgentNoteRequest",
    "SliceThreadMessagePage",
    "ThreadMessage",
    "AgentToolChoice",
    "AgentTest",
    "AgentTestPage",
    "AgentTestResult",
    "AgentTestResultPage",
    "AgentTestResultStatus",
    "AgentVersion",
    "Engine",
    "EnginePage",
    "CreateAgentTestFromRunRequest",
    "CreateAgentTestRequest",
    "OverrideFailingAgentTests",
    "PublishAgentRequest",
    "RunAgentTestsRequest",
    "StartAgentTestRunRequest",
    "StartAgentTestRunResponse",
    "StopAgentRequest",
    "TestRun",
    "TestRunEntry",
    "UpdateAgentTestRequest",
    "NewerToolVersion",
    "NewerVersions",
    "NewerVersion",
    "AgentRobot",
    "AgentRobotSeeds",
    "AgentRobots",
    "LookupAgentRobotsRequest",
    "CopyAgentRequest",
    "SuggestAgentRobotsRequest",
    "AgentVersionSummary",
    "AgentVersionPage",
    "CreateAgentRequest",
    "EngineChoice",
    "GitSetting",
    "Lock",
    "ThreadMessagePage",
    "ThreadPage",
]

AgentState = Literal["draft", "published"]
#: What a caller may do with one agent (``Agent.allowed_actions``): ``edit`` (``updateAgentDraft``
#: and the lock), ``test`` (``startAgentTestRun``), ``draft`` (see and work from the draft: edit or
#: test rights, the rule ``getAgent`` and the draft's own reads apply), ``run`` (M09's
#: ``startRun``), ``publish``, ``stop``, ``copy`` and ``delete`` (the operations of those names).
AgentAction = Literal["edit", "test", "draft", "run", "publish", "stop", "copy", "delete"]
#: ``AgentAction``'s values in the order ``allowed_actions`` lists them.
AGENT_ACTIONS: tuple[AgentAction, ...] = (
    "edit",
    "test",
    "draft",
    "run",
    "publish",
    "stop",
    "copy",
    "delete",
)
# ``agt_`` at the boundary (rules.md 7); the length bound is the kernel's id shape, not a guess.
AgentId = Field(min_length=1, max_length=80)


class AgentModelChoice(BaseModel):
    """One model of one provider: the pair M4's catalogue answers and a frozen definition pins.

    The same two fields as the kernel's ``ModelChoice``, declared here because this one is a
    **request** shape as well as a response one. Reusing one model in both places is what splits a
    schema into ``...Input`` and ``...Output`` the moment its validation and serialisation differ,
    and the kernel's schema-name rule refuses both names; declaring the request side separately is
    the shape M4's ``SpendLimitChange`` already records.
    """

    model_config = ConfigDict(extra="forbid")

    provider_id: str = Field(min_length=1, max_length=80)  # prv_…
    model_name: str = Field(min_length=1, max_length=200)


class EngineChoice(BaseModel):
    """The engine a draft asks for: its id and the exact version, never a range.

    A version and not "the latest": a published definition that deferred to whatever version was
    installed would run differently after an upgrade, which is the thing a frozen definition
    exists to prevent (6.4). The slice's agents name ``minimal`` at the version the release's
    descriptor file lists.
    """

    model_config = ConfigDict(extra="forbid")

    engine_id: str = Field(min_length=1, max_length=60)
    version: str = Field(min_length=1, max_length=40)


# One tool id of the built-in catalogue (``files.list``, ``git.open_pull_request``): dotted
# lower-case words. The catalogue is the authority on which exist; this only bounds the shape.
ToolId = Field(min_length=1, max_length=100, pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
#: The most tools one draft may name. The slice's catalogue has four; the bound is generous and
#: exists so a request body cannot make publish describe and pin an unbounded list.
MAX_TOOLS = 50
#: The most child agents one draft may name (oaf-api#47 slice 2). A bound for the same reason as
#: ``MAX_TOOLS``: each is a row lock and a pin at publish, and the contract sets no number.
MAX_CHILD_AGENTS = 20
#: Bounds on the rest of the profile (oaf-api#47 slice 3). The contract sets no numbers; each is a
#: list a person writes by hand, and an unbounded one is a request body nobody can review.
MAX_EXAMPLES = 20
MAX_EXAMPLE_TEXT = 20_000
MAX_CONNECTIONS = 20
MAX_RUNNER_LABELS = 20
MAX_ALLOWED_HOSTS = 50
MAX_TEXT = 20_000
#: The avatar is an M18 file id (``fil_``); the bound is the kernel's id shape, not a guess.
AvatarFileId = Field(default=None, min_length=1, max_length=80)
# The text the agent's robot is drawn from: ``SEED_PATTERN`` and ``SEED_MAX`` are
# ``robot_key.py``'s, the one definition. Never shown; a client sends back only a seed the API
# gave it.


def _no_default(schema: dict[str, Any]) -> None:
    """Drop the ``default`` an absent member would otherwise document: absent means unchanged (or
    "the API picks"), and ``null`` is refused, so a ``"default": null`` would describe neither."""
    schema.pop("default", None)


# Absent members default to this, and only an absent member can have it: an explicit ``null`` is
# refused by the member's type, which is not nullable. ``model_fields_set`` says what was sent.
_ABSENT: Any = None


def proposed_seed(description: str) -> Any:
    """A seed a request may propose: absent, or a seed; never ``null``."""
    return Field(
        default=_ABSENT,
        min_length=1,
        max_length=SEED_MAX,
        pattern=SEED_PATTERN,
        description=description,
        json_schema_extra=_no_default,
    )


_TAKEN_RULE = (
    "If that robot is already used by another live agent of the workspace, the API stores a free "
    "one instead and answers it: compare the answer's `avatar_seed` with the one sent."
)


class AgentToolChoice(BaseModel):
    """One tool a draft asks for (``updateAgentDraft``'s ``tools``; contract M06 section 1, "tools
    with per-tool configuration, ``approval_off`` and ``safe_after_untrusted`` per tool").

    ``schema_version`` may be left out: the draft then takes the catalogue's newest version of
    that tool **at the time of the write**, and stores it, so the draft names an exact version and
    publish pins exactly what the draft shows (``AgentTool``). A version that does not exist, or a
    tool the built-in catalogue does not have, is ``tool.version_not_found`` (S10-6).

    ``approval_off`` is how an agent states in its own definition that a write/act tool runs
    unattended. Left ``False`` (the default), every call of a write/act tool waits for a person's
    approval at run time (M9 ``begin_operation`` opens a ``tool_approval``); publish accepts both
    (oaf-api#547, undoing slice 2's S10-5 refusal).
    """

    model_config = ConfigDict(extra="forbid")

    tool_id: str = ToolId
    schema_version: int | None = Field(default=None, ge=1)
    approval_off: bool = False
    safe_after_untrusted: bool = False


class DraftExample(BaseModel):
    """One input/output example (contract M06 section 1, "input/output examples"): platform text
    that goes into the agent's prompt."""

    model_config = ConfigDict(extra="forbid")

    input: str = Field(max_length=MAX_EXAMPLE_TEXT)
    output: str = Field(max_length=MAX_EXAMPLE_TEXT)


class AgentTool(BaseModel):
    """One tool of a draft as ``getAgent`` answers it: always an exact schema version."""

    tool_id: str
    schema_version: int = Field(ge=1)
    approval_off: bool
    safe_after_untrusted: bool


class GitSetting(BaseModel):
    """The minimal engine's ``git`` setting (contract M07 *The minimal engine in slice 2*, S10-4):
    the connection the run's checkout comes through, and the ref it starts from.

    Not a public schema of its own -- ``engine_settings`` is open, each engine naming its settings
    -- but publish reads it with this model so a malformed value is refused rather than frozen.
    ``base_ref`` reaches ``git clone`` in the box as the ref to check out, so it is bounded to a
    plain ref name: no leading ``-`` (an option to git), no whitespace, no ``..``, no ``@{``, no
    empty component.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    connection_id: str = Field(min_length=1, max_length=80)
    base_ref: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9_][A-Za-z0-9._/-]*$")

    @field_validator("base_ref")
    @classmethod
    def _a_plain_ref_name(cls, value: str) -> str:
        if ".." in value or "//" in value or value.endswith(("/", ".", ".lock")):
            raise ValueError("base_ref must be a plain branch, tag or commit name")
        return value


class AgentMemory(BaseModel):
    """An agent's memory settings (contract M06 section 1, "memory settings"; 6.6).

    ``conversation`` keeps the turns of a run's thread, tool work included, and hands them to the
    next run of that thread; ``publishAgent`` admits it on an engine whose descriptor lists
    ``memory.conversation`` and never on a ``summary_only`` agent (S30-1). ``notes`` lets a run save
    facts it chose to keep, agent-wide by default or per thread when ``notes_scope`` is
    ``thread``; ``publishAgent`` admits it on an engine whose descriptor lists ``memory.notes``
    (oaf-api#50). ``extra="forbid"`` makes a request naming anything else a 422 rather than a draft
    that seems to have saved it.
    """

    model_config = ConfigDict(extra="forbid")

    conversation: bool = Field(
        default=False,
        description=(
            "Keep the thread's turns and hand them to the next run of that thread. **An agent a "
            "person will chat with needs this on.** With it off, sending a message to the agent "
            "is refused with `agent.memory_off` and the conversation stays empty -- not even the "
            "person's own message appears in it, because a thread's turns are written by a "
            "succeeded run and a refused one writes nothing. Leave it off only for an agent meant "
            "to run once per input and keep nothing."
        ),
    )
    notes: bool = Field(
        default=False,
        description=(
            "Let a run save facts it chose to keep and read them back on later runs. **Publish and "
            "test runs refuse it with `agent.setting_unsupported` unless the agent's engine lists "
            "`memory.notes` among its supported settings**, which the minimal engine up to and "
            "including 0.4.0 does not. Leave it off on such an engine."
        ),
    )
    notes_scope: NotesScope = "agent"


class Lock(BaseModel):
    """Who holds a draft's edit lock, since when, and until when (P3S-9: a 120 s lease the holder
    renews every 30 s). ``expires_at`` is ``renewed_at`` plus the lease; at that instant the lock
    is free (``oaf_kernel.editlock``)."""

    holder: str = Field(min_length=1, max_length=80)
    acquired_at: AwareDatetime
    renewed_at: AwareDatetime
    expires_at: AwareDatetime


class Agent(BaseModel):
    """One agent as ``getAgent``, ``createAgent`` and ``updateAgentDraft`` answer it.

    ``revision`` is the draft revision the ``ETag`` header carries (``"<revision>-<robot>"``,
    ``routes.py``) and ``updateAgentDraft`` takes back as ``If-Match``. A robot-only change does
    not move it. ``current_version`` is the live version while the agent is published and
    ``null`` while it is a draft.
    """

    id: str = AgentId
    name: str
    specialisation: str | None = None
    role: str | None = None
    purpose: str | None = None
    #: The agent's picture: an M18 file (``fil_``) the reader can fetch through ``getFile`` and
    #: ``downloadFileContent``. The id and nothing else -- M6 stores no image and serves no bytes.
    avatar_file_id: str | None = AvatarFileId
    #: The seed of the agent's robot, drawn when it has no picture (``robot_key.py``). Metadata:
    #: not draft content, so changing it never makes ``unpublished_changes`` true and every reader
    #: sees the new robot at once. No two live agents of a workspace draw the same robot at
    #: 16 or 20 px, while the workspace has fewer than 20,928 of them.
    avatar_seed: str = Field(min_length=1, max_length=SEED_MAX, pattern=SEED_PATTERN)
    background_knowledge: str | None = None
    prompt: str
    guidelines: str | None = None
    examples: list[DraftExample] = []
    model: AgentModelChoice | None = None
    reasoning_strategy: str | None = None
    creativity: float | None = Field(default=None, ge=0, le=1)
    max_tokens: int | None = Field(default=None, ge=1)
    #: The models tried after ``model``, in order, or ``"use_tenant"``: the tenant's fallback
    #: order as it is at publish (6.4).
    fallback: list[AgentModelChoice] | Literal["use_tenant"] = "use_tenant"
    engine: EngineChoice | None = None
    engine_settings: AgentEngineSettings = AgentEngineSettings()
    tools: list[AgentTool] = []
    #: The connections the agent binds (``conn_``), checked at publish (``M05.check_usable``; on
    #: runner labels, ``check_bindable_on_runner``).
    connections: list[str] = []
    runner_labels: list[str] = []
    allowed_hosts: list[str] = []
    output_schema: dict[str, Any] | None = None
    #: The input the agent declares (OpenAgenticFramework#593): a JSON Schema whose top level is
    #: an object, or ``None`` when it needs no input and may be run with none.
    input_schema: dict[str, Any] | None = None
    summary_only: bool = False
    max_steps: int | None = Field(default=None, ge=1)
    max_spend: Decimal | None = Field(default=None, gt=0)
    long_lived: bool = False
    idle_pause: int | None = Field(default=None, ge=1, description="seconds")
    #: The agents this draft uses, by id (``agt_``). Publish pins each to its current published
    #: version (``agent.child_not_published`` otherwise); the draft never names a version.
    child_agents: list[str] = []
    memory: AgentMemory = AgentMemory()
    max_run_time: int | None = Field(default=None, ge=1, description="seconds")
    state: AgentState
    current_version: int | None = Field(default=None, ge=1)
    #: When the agent was first published, kept through a stop (OpenAgenticFramework#597): a
    #: target that has ever been published asks a person before a risky change. ``None`` until
    #: its first publish.
    first_published_at: AwareDatetime | None = None
    #: The version that is live, or for a stopped agent the one that was live when it stopped
    #: (OpenAgenticFramework#597). A publish or a roll back moves it; a stop keeps it.
    last_live_version: int | None = Field(default=None, ge=1)
    #: Whether the draft differs from the live version ("published, with unpublished changes",
    #: OpenAgenticFramework#597). Always ``False`` while no version is live. Answered by
    #: ``getAgent`` and ``updateAgentDraft``; ``False`` elsewhere.
    unpublished_changes: bool = False
    #: What the caller may do with this agent now, decided by the same permission checks the
    #: operations make (``AgentAction``). A permission, not a promise that the operation will
    #: succeed: ``publish`` still needs the edit lock and passing tests, ``run`` a live version.
    #: Answered by ``getAgent`` only; ``None`` elsewhere.
    allowed_actions: list[AgentAction] | None = None
    revision: int = Field(ge=1)
    lock: Lock | None = None
    created_by: str
    created_at: AwareDatetime
    updated_at: AwareDatetime


class RollbackAgentRequest(BaseModel):
    """``rollbackAgent``'s body (OpenAgenticFramework#597): the retained version to make live."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)


class AgentSummary(BaseModel):
    """One row of ``listAgents``.

    ``created_by`` and ``unpublished_changes`` (oaf-api#125) and ``avatar_file_id`` (oaf-ui#231)
    are ``getAgent``'s own values for the same agent, so a list need not open each agent to show
    who made it, that its draft has moved on from what runs, or its picture.
    """

    id: str = AgentId
    name: str
    state: AgentState
    current_version: int | None = Field(default=None, ge=1)
    #: The agent's picture: an M18 file (``fil_``) the reader can fetch through ``getFile`` and
    #: ``downloadFileContent``. The id and nothing else -- M6 stores no image and serves no bytes.
    avatar_file_id: str | None = AvatarFileId
    #: ``getAgent``'s ``avatar_seed``: the agent's robot, the same for every reader.
    avatar_seed: str = Field(min_length=1, max_length=SEED_MAX, pattern=SEED_PATTERN)
    #: Who made the agent: the actor ``createAgent`` recorded (a ``usr_…`` or ``key_…`` id).
    created_by: str
    #: A published agent whose draft differs from its live version, by ``getAgent``'s rule;
    #: ``False`` for a draft.
    unpublished_changes: bool = False
    updated_at: AwareDatetime


class AgentVersion(BaseModel):
    """One published version: the frozen definition, and when it was frozen.

    ``definition`` is the kernel's ``FrozenAgent`` -- the same document ``get_frozen`` hands
    ``oaf-orchestrator`` -- so what a person reads here is exactly what a run executes, and not a
    second rendering of it that could drift.
    """

    agent_id: str = AgentId
    version: int = Field(ge=1)
    definition: FrozenAgent
    created_by: str
    created_at: AwareDatetime


MigrationCandidateStatus = Literal["pending", "passed", "failed", "outdated"]


class MigrationCandidate(BaseModel):
    """The newest candidate ``migrateAgentGeneration`` froze from a version, and where its tests
    stand (oaf-ui#138, for oaf-ui#126's Versions tab). Read only: reading it starts nothing.

    ``status`` is ``outdated`` when one of the agent's current tests has no outcome on the
    candidate (written after it was frozen: the next ``migrateAgentGeneration`` freezes again and
    runs them all), else ``pending`` while any test still runs, else ``failed`` when any failed,
    else ``passed``. The counts are of the agent's current tests; the per-test outcomes are
    ``listAgentTestResults``'s rows with this ``snapshot_id``. A candidate the catalogue has moved
    on from (the next call would freeze a different definition) is not detected here.
    """

    snapshot_id: str
    #: The release generation the candidate was frozen against.
    target_generation: str
    status: MigrationCandidateStatus
    tests_passed: int = Field(ge=0)
    tests_failed: int = Field(ge=0)
    tests_pending: int = Field(ge=0)
    created_at: AwareDatetime


class AgentVersionSummary(BaseModel):
    """One row of ``listAgentVersions``: which version, by whom, when; its release generation and
    its newest migration candidate (oaf-ui#138)."""

    version: int = Field(ge=1)
    created_by: str
    created_at: AwareDatetime
    #: The release generation the version is frozen against; null only for a version from before
    #: generations were recorded and not yet backfilled.
    release_generation: str | None = None
    #: The newest candidate ``migrateAgentGeneration`` froze from this version, or null. Always
    #: null for a delegation, which ``listAgentTestResults`` does not admit either.
    migration_candidate: MigrationCandidate | None = None


class HostGrantList(BaseModel):
    """``listAgentHostGrants``' response (OpenAgenticFramework#55): every grant of the agent,
    oldest first. Not paged: one row per site, and the agent's page shows them all."""

    model_config = ConfigDict(title="HostGrantList")

    items: list[HostGrant]


class AgentVersionPage(BaseModel):
    """``listAgentVersions``'s response, newest first."""

    model_config = ConfigDict(title="AgentVersionPage")

    items: list[AgentVersionSummary]
    next_cursor: str | None = None
    #: The installation's current release generation, so a client can tell a version already on
    #: it (nothing to move to) from an older one (oaf-ui#358). Null when this install records no
    #: generations, or none is current yet.
    current_release_generation: str | None = None


class NewerVersion(BaseModel):
    """One child agent the draft pins with a newer published version (6.6): reported, never
    applied."""

    agent_id: str = AgentId
    pinned: int = Field(ge=1)
    newer: int = Field(ge=1)


class NewerToolVersion(BaseModel):
    """One tool the latest published version pins with a newer schema version (6.15): reported,
    never applied."""

    tool_id: str
    pinned: int = Field(ge=1)
    newer: int = Field(ge=1)


class NewerVersions(BaseModel):
    """``getAgentNewerVersions``'s response."""

    child_agents: list[NewerVersion] = []
    tools: list[NewerToolVersion] = []


class StopAgentRequest(BaseModel):
    """``stopAgent``'s body."""

    model_config = ConfigDict(extra="forbid")

    cancel_running: bool = False


class CopyAgentRequest(BaseModel):
    """``copyAgent``'s body: the copy's name, or the original's with " (copy)", and optionally the
    copy's robot. The copy never keeps the original's robot."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    avatar_seed: str = proposed_seed(
        "The copy's robot, as `suggestAgentRobots` offered it. Left out, or the original's own, "
        "the API picks a free one. " + _TAKEN_RULE
    )


class SuggestAgentRobotsRequest(BaseModel):
    """``suggestAgentRobots``' body."""

    model_config = ConfigDict(extra="forbid")

    count: int = Field(ge=1, le=12)
    differ_from: str = proposed_seed(
        "A seed (the agent's current one): every suggestion then has another hue and another "
        "head than its robot."
    )


class AgentRobotSeeds(BaseModel):
    """``suggestAgentRobots``' answer: seeds whose robots no live agent of the workspace uses now,
    each a different robot. Not reserved. Fewer than asked only in a nearly full workspace."""

    seeds: list[Annotated[str, Field(min_length=1, max_length=SEED_MAX, pattern=SEED_PATTERN)]]


#: The most agents one ``lookupAgentRobots`` names: a page of runs, approvals or a diagram.
MAX_ROBOT_LOOKUP = 100


class LookupAgentRobotsRequest(BaseModel):
    """``lookupAgentRobots``' body: the agents whose robots a screen draws."""

    model_config = ConfigDict(extra="forbid")

    ids: list[Annotated[str, AgentId]] = Field(min_length=1, max_length=MAX_ROBOT_LOOKUP)


class AgentRobot(BaseModel):
    """One agent's robot: its id and seed, and nothing else."""

    id: str = AgentId
    avatar_seed: str = Field(min_length=1, max_length=SEED_MAX, pattern=SEED_PATTERN)


class AgentRobots(BaseModel):
    """``lookupAgentRobots``' answer: the robot of each agent named that is the caller's
    workspace's, deleted ones included, in the order named. An id naming no agent of the
    workspace is left out."""

    items: list[AgentRobot]


class AgentPage(BaseModel):
    """``listAgents``'s response.

    Written out rather than ``Page[AgentSummary]``: FastAPI names a schema after its model class,
    a generic alias becomes ``Page_AgentSummary_``, and the kernel's schema-name rule refuses it.
    A subclass that adds no field is collapsed back onto that computed name, so the title matters
    as much as the subclass.
    """

    model_config = ConfigDict(title="AgentPage")

    items: list[AgentSummary]
    next_cursor: str | None = None


#: The ids ``listAgentSpecialisations`` serves, named here so the document can **advertise** them.
#:
#: **Why a literal tuple rather than an import.** ``specialisations.py`` imports this module for
#: ``Specialisation`` and ``SpecialisationText``, so importing it back would be circular.
#: ``test_the_advertised_specialisations_are_the_shipped_ones`` compares the two, so adding a
#: specialisation without advertising it fails rather than going unmentioned.
SPECIALISATION_IDS: tuple[str, ...] = (
    "tooling",
    "reasoning",
    "conversational",
    "data_extractor",
    "coding",
)


class CreateAgentRequest(BaseModel):
    """``createAgent``'s body. ``specialisation`` (one of ``listAgentSpecialisations``) seeds the
    prompt, guidelines and examples in the request's language; an unknown one is
    ``agent.specialisation_not_found``.

    **The schema enumerates the five ids, and the server still accepts any string.** Measured on a
    live assistant build: the model invented specialisations and this endpoint refused 92 of them
    with ``agent.specialisation_not_found`` — a handled refusal the assistant recovers from by
    creating the agent without one, at the cost of 92 wasted round trips per build and a run log
    that reads like a fault.

    The model only ever sees this field through the published document, so enumerating the ids is
    how it learns them. **It is advertisement, not enforcement**, and the difference matters: a
    generating client that honours an enum cannot offer another value, and one that ignores it is
    refused exactly as before. Neither this field nor this comment makes the model obey — what it
    removes is the model having to guess a value the platform could simply have listed.

    The accepted type is deliberately unchanged: widening a 404 into a 422 would be a breaking
    contract change for a caller that is behaving correctly today, and the domain refusal is still
    the right answer for an id this installation does not have.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    specialisation: str | None = Field(
        default=None,
        min_length=1,
        max_length=60,
        # **``None`` belongs in the enum because the field is nullable.** An enum beside an
        # ``anyOf`` that admits null is an additional constraint, not an alternative one, so
        # listing only the five ids would make an explicit ``"specialisation": null`` fail a strict
        # reader -- and that is the assistant's own recovery path when a specialisation is refused.
        json_schema_extra={"enum": [*SPECIALISATION_IDS, None]},
    )
    avatar_seed: str = proposed_seed(
        "The new agent's robot, as `suggestAgentRobots` offered it. Left out, the API picks a "
        "free one. " + _TAKEN_RULE
    )


class AgentDraftChange(BaseModel):
    """``updateAgentDraft``'s body: the draft fields the slice can set.

    **Absent and null are different, and both are meaningful.** A field left out is not changed; a
    field sent as ``null`` is cleared. ``model_fields_set`` is what tells them apart, so the
    service reads that rather than comparing against a default -- without it, "clear the
    guidelines" and "leave the guidelines alone" would be the same request.

    ``extra="forbid"`` so a misspelled field is a 422 and not a draft saved with the change
    silently dropped.
    """

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    role: str | None = Field(default=None, max_length=MAX_TEXT)
    purpose: str | None = Field(default=None, max_length=MAX_TEXT)
    #: An M18 file (``fil_``) the caller can read, checked with M18 before anything is written
    #: (the same check a knowledge file source gets); ``null`` clears the avatar.
    avatar_file_id: str | None = AvatarFileId
    avatar_seed: str = proposed_seed(
        "Another robot for the agent (Another robot, or back to the previous one). Not draft "
        "content: no new version is needed and `unpublished_changes` does not change. Sent alone, "
        "it does not move `revision` either (a pending approval and the tests that passed at the "
        "revision stay valid); only the `ETag`'s robot part changes. `null` is refused. "
        + _TAKEN_RULE
    )
    background_knowledge: str | None = Field(default=None, max_length=MAX_TEXT)
    prompt: str | None = None
    guidelines: str | None = None
    #: ``null`` or ``[]`` clears them.
    examples: list[DraftExample] | None = Field(default=None, max_length=MAX_EXAMPLES)
    model: AgentModelChoice | None = None
    reasoning_strategy: str | None = Field(default=None, min_length=1, max_length=60)
    creativity: float | None = Field(default=None, ge=0, le=1)
    max_tokens: int | None = Field(default=None, ge=1)
    #: ``null`` is ``"use_tenant"``.
    fallback: list[AgentModelChoice] | Literal["use_tenant"] | None = Field(
        default=None, max_length=10
    )
    connections: list[Annotated[str, Field(min_length=1, max_length=80)]] | None = Field(
        default=None, max_length=MAX_CONNECTIONS
    )
    runner_labels: list[Annotated[str, Field(min_length=1, max_length=63)]] | None = Field(
        default=None, max_length=MAX_RUNNER_LABELS
    )
    allowed_hosts: list[Annotated[str, Field(min_length=1, max_length=253)]] | None = Field(
        default=None, max_length=MAX_ALLOWED_HOSTS
    )
    output_schema: dict[str, Any] | None = None
    input_schema: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The input the agent declares: a JSON Schema whose top level is an object, or `null` "
            "for an agent that needs none. **An installation may have input schemas turned off, "
            "and then a non-null value is refused with `agent.setting_unsupported` whose "
            "`details.reason` is `installation_setting_off` and whose `details.flag` names the "
            "setting its operator turns on.** That refusal is the installation's, not the "
            "engine's: it names no engine, and picking another engine does not lift it. The same "
            "code with no `details.reason` only rules this out: it is either the engine's own "
            "refusal or a stored value the platform cannot read."
        ),
    )
    summary_only: bool | None = None
    max_steps: int | None = Field(default=None, ge=1)
    max_spend: Decimal | None = Field(default=None, gt=0)
    long_lived: bool | None = None
    idle_pause: int | None = Field(default=None, ge=1, description="seconds")
    engine: EngineChoice | None = None
    engine_settings: AgentEngineSettings | None = None
    tools: list[AgentToolChoice] | None = Field(default=None, max_length=MAX_TOOLS)
    #: Agent ids (``agt_``); ``null`` or ``[]`` clears them. A version is never named here:
    #: publish pins each to its current published version.
    child_agents: list[Annotated[str, Field(min_length=1, max_length=80)]] | None = Field(
        default=None, max_length=MAX_CHILD_AGENTS
    )
    #: ``null`` turns conversation memory off, as ``{"conversation": false}`` does.
    memory: AgentMemory | None = None
    max_run_time: int | None = Field(default=None, ge=1, description="seconds")

    def changes(self) -> dict[str, Any]:
        """The fields this request actually carried, absent ones left out."""
        return {name: getattr(self, name) for name in self.model_fields_set}


class ThreadPage(BaseModel):
    """``listThreads``' response: one agent's threads the caller may see, newest first (contract
    M06 *Memory in slices 3 and 4*). Titled for the reason ``AgentPage`` gives."""

    model_config = ConfigDict(title="ThreadPage")

    items: list[Thread]
    next_cursor: str | None = None


class SliceThreadMessagePage(BaseModel):
    """The slices' text-only page of one thread's turns (``PostgresThreads``), oldest first by
    ``seq``. The public ``listThreadMessages`` answers ``ThreadMessagePage`` (oaf-api#50)."""

    model_config = ConfigDict(title="SliceThreadMessagePage")

    items: list[SliceThreadMessage]
    next_cursor: str | None = None


# ---------------------------------------------------------------- memory (oaf-api#50)

#: The most messages one ``appendThreadMessages`` call carries.
MAX_APPEND_MESSAGES = 100
#: The longest note a run may save, in characters.
MAX_NOTE_CHARS = 4000


class ThreadMessage(BaseModel):
    """One stored message of a thread (contract M06 *Memory (6.6)*): ADR 0001's neutral message,
    tool calls, tool results and opaque provider parts included, with where it sits in the thread.

    A superset of the slices' ``ThreadMessage``, under the same schema name, so a reader of the
    slice shape keeps working: ``text`` is the message's text parts joined, and a slice row's
    ``parts`` is that one text part. ``seq`` is per thread and history is ordered by it.
    """

    model_config = ConfigDict(title="ThreadMessage", extra="forbid")

    seq: int = Field(ge=1)
    role: Literal["user", "assistant", "tool"]
    text: str
    parts: list[Part]
    run_id: str = Field(min_length=1)
    created_at: AwareDatetime


class ThreadMessagePage(BaseModel):
    """``listThreadMessages``' response: one thread's messages, oldest first by ``seq``."""

    model_config = ConfigDict(title="ThreadMessagePage")

    items: list[ThreadMessage]
    next_cursor: str | None = None


class AppendThreadMessagesRequest(BaseModel):
    """``appendThreadMessages``: a run's turns, tool work included, in the neutral format."""

    model_config = ConfigDict(extra="forbid")

    messages: list[Message] = Field(min_length=1, max_length=MAX_APPEND_MESSAGES)


class SaveAgentNoteRequest(BaseModel):
    """``saveAgentNote``: a fact the run chose to keep; ``thread_id`` names its own thread."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=MAX_NOTE_CHARS)
    thread_id: str | None = Field(default=None, max_length=80)


#: The most characters one remembered text may hold: a long page's text.
MAX_MEMORY_CHARS = 100_000
#: The most keys one workflow or agent may hold.
MAX_MEMORY_KEYS = 200
#: How much of a remembered text ``listWorkflowMemory`` and ``listAgentNotes`` show.
MEMORY_PREVIEW_CHARS = 4000

MemoryKey = Annotated[
    str,
    Field(
        min_length=1,
        max_length=200,
        pattern=r"^[^\x00]+$",  # the database refuses a NUL
        description="The name the text is kept under, for example a page's address.",
    ),
]


class SaveMemoryRequest(BaseModel):
    """``saveMemory``: what the run's own workflow or agent shall remember under ``key``."""

    model_config = ConfigDict(extra="forbid")

    key: MemoryKey
    text: str = Field(
        max_length=MAX_MEMORY_CHARS,
        description="The text to keep. It replaces whatever was kept under this key.",
    )


class SavedMemory(BaseModel):
    """``saveMemory``'s answer."""

    key: str
    saved_at: AwareDatetime


class RememberedText(BaseModel):
    """``readMemory``'s answer. Nothing kept under the key is an answer, not an error."""

    key: str
    found: bool
    text: str = Field(description="What was kept under the key, or an empty text.")
    saved_at: AwareDatetime | None


class WorkflowMemoryEntry(BaseModel):
    """One thing a workflow remembers, as a person sees it."""

    key: str
    preview: str = Field(description="The start of the text.")
    characters: int = Field(description="The length of the whole text.")
    run_id: str = Field(description="The run that saved it.")
    saved_at: AwareDatetime


class WorkflowMemory(BaseModel):
    """``listWorkflowMemory``'s answer: everything the workflow remembers, newest first."""

    items: list[WorkflowMemoryEntry]


class NotePage(BaseModel):
    """``listAgentNotes``' response: an agent's notes, newest first."""

    model_config = ConfigDict(title="NotePage")

    items: list[Note]
    next_cursor: str | None = None


class SpecialisationText(BaseModel):
    """What a specialisation seeds a new agent with, in one language."""

    name: str
    prompt: str
    guidelines: str
    examples: list[DraftExample]


class Specialisation(BaseModel):
    """One agent type of ``listAgentSpecialisations`` (6.6), in every language the platform
    ships (``en`` and ``es``)."""

    id: str
    en: SpecialisationText
    es: SpecialisationText


class SpecialisationPage(BaseModel):
    """``listAgentSpecialisations``' response: the five agent types, in one page."""

    model_config = ConfigDict(title="SpecialisationPage")

    items: list[Specialisation]
    next_cursor: str | None = None


# ------------------------------------------------------------- the engine catalogue (oaf-api#487)


class Engine(BaseModel):
    """One engine and version of this release, as ``listEngines`` answers it (M07 section 1).

    The fields a builder's screen needs to choose an engine and then show only what that engine
    can do: ``supported_settings`` is the whole of what ``engine_settings`` may name on an agent
    that picks it (publish refuses anything else with ``agent.setting_unsupported``), and
    ``supported_provider_protocols`` is which providers it can speak to at all.

    **``image_digest`` is deliberately not here.** It is the pin the box resolves and nothing a
    person choosing an engine can act on; the public document is the API (rules 12), so a field
    served here is one a client may build on, and this one would be served for nobody.
    """

    engine_id: str
    version: str
    #: Sorted, so two releases listing the same set answer the same document.
    supported_settings: list[str]
    supported_provider_protocols: list[str]
    optional_events: list[str]
    can_resume: bool
    needs_workspace: bool
    needs_git_checkout: bool


class EnginePage(BaseModel):
    """``listEngines``' response: the release's engines, in the descriptor file's own order.

    Titled for the reason ``AgentPage`` gives. ``next_cursor`` is always ``null``: a release lists
    a handful of engines and the whole catalogue is one page, but the field is there so the shape
    is every other list's and a later release can page without a breaking change.
    """

    model_config = ConfigDict(title="EnginePage")

    items: list[Engine]
    next_cursor: str | None = None


# --------------------------------------------------------------------------- tests (oaf-api#51)

TestId = Annotated[str, Field(min_length=1, max_length=80)]


class AgentTest(BaseModel):
    """One saved test: an input and its assertions, the kernel's shared ``TestCase`` (P3S-20).
    A reviewer-agent assertion names the reviewer version pinned when the test was written or
    last edited (P3S-11)."""

    __test__ = False  # not a pytest class

    id: str
    agent_id: str
    name: str
    input: dict[str, Any]
    assertions: list[Assertion]
    created_by: str
    created_at: AwareDatetime
    updated_at: AwareDatetime


class AgentTestPage(BaseModel):
    """``listAgentTests``; titled for the reason ``AgentPage`` gives."""

    model_config = ConfigDict(title="AgentTestPage")

    items: list[AgentTest]
    next_cursor: str | None = None


class CreateAgentTestRequest(BaseModel):
    """``createAgentTest``: the kernel's ``TestCase`` and an optional name."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    input: dict[str, Any]
    assertions: list[Assertion] = Field(min_length=1, max_length=50)


class UpdateAgentTestRequest(BaseModel):
    """``updateAgentTest``: any of the name, the input and the assertions; a field left out is
    unchanged."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    input: dict[str, Any] | None = None
    assertions: list[Assertion] | None = Field(default=None, min_length=1, max_length=50)


class CreateAgentTestFromRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=1, max_length=80)


class RunAgentTestsRequest(BaseModel):
    """``runAgentTests``: the tests to run, every test of the agent when left out."""

    model_config = ConfigDict(extra="forbid")

    test_ids: list[TestId] | None = Field(default=None, min_length=1, max_length=100)


class TestRunEntry(BaseModel):
    __test__ = False  # not a pytest class

    test_id: str
    run_id: str


class TestRun(BaseModel):
    """``runAgentTests``' answer: the one test snapshot every run executes, its draft revision,
    and one test run per test."""

    __test__ = False  # not a pytest class

    agent_id: str
    snapshot_id: str
    draft_revision: int
    runs: list[TestRunEntry]


AgentTestResultStatus = Literal["pending", "passed", "failed"]


class AgentTestResult(BaseModel):
    """One test run's outcome: ``pending`` until M9 reports the run ended. ``run_id`` is null
    for the moment between the snapshot and the run's start, and for good when the run could not
    be started (the outcome is then ``failed``)."""

    id: str
    agent_id: str
    test_id: str
    run_id: str | None
    draft_revision: int | None
    version: int | None
    #: The test snapshot the run executed (``runAgentTests``' ``snapshot_id``, or a migration
    #: candidate's); null for an outcome recorded before snapshots were kept (oaf-ui#138).
    snapshot_id: str | None = None
    status: AgentTestResultStatus
    details: list[AssertionResult]
    created_at: AwareDatetime
    completed_at: AwareDatetime | None


class AgentTestResultPage(BaseModel):
    model_config = ConfigDict(title="AgentTestResultPage")

    items: list[AgentTestResult]
    next_cursor: str | None = None


class StartAgentTestRunRequest(BaseModel):
    """``startAgentTestRun``: one test run on a snapshot frozen now."""

    model_config = ConfigDict(extra="forbid")

    input: dict[str, Any]
    thread_key: str | None = Field(default=None, min_length=1, max_length=120)
    #: The meta assistant's approved ``assistant_change``, required from its ``run
    #: (on-behalf-of)`` and used once (R14, R26).
    approved_action_id: str | None = Field(default=None, min_length=1, max_length=80)


class StartAgentTestRunResponse(BaseModel):
    run_id: str


class OverrideFailingAgentTests(BaseModel):
    """``publishAgent``'s ``override_failing_tests``: publish although tests fail; audited with
    the reason and the failing test ids."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=500)


class MigrateAgentGenerationRequest(BaseModel):
    """``migrateAgentGeneration``'s optional body (OpenAgenticFramework#35): the generation to move
    to (the current one when omitted), and ``override_failing_tests`` as ``publishAgent`` takes it.
    ``approved_action_id`` is accepted for the contract's shape; no assistant run is admitted."""

    model_config = ConfigDict(extra="forbid")

    target_generation: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    override_failing_tests: OverrideFailingAgentTests | None = None
    approved_action_id: str | None = Field(default=None, min_length=1, max_length=80)


class PublishAgentRequest(BaseModel):
    """``publishAgent``'s optional body: ``override_failing_tests`` publishes although tests fail
    (audited with the reason and the failing test ids)."""

    model_config = ConfigDict(extra="forbid")

    override_failing_tests: OverrideFailingAgentTests | None = None
    #: The meta assistant's approved ``assistant_change``, required from its ``run
    #: (on-behalf-of)`` and used once (R14, R26).
    approved_action_id: str | None = Field(default=None, min_length=1, max_length=80)
