# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresAssistant``: M15's platform side (contract M15 sections 2 and 3; oaf-api#52).

What it serves: the assistant's **status** and model check, **conversations** and their long-lived
assistant runs, the user's **messages** as the run's next input, the conversation's **turns** (the
memory binding ``assistant_conversation``), the **onboarding profile**, and the **change records**
of the undo log, and **undo** (oaf-api#53, ``undo.py``) with its ``assistant.change.undone``.

**Modes.** Phase 3's four always; phase 4's ``build_workflow`` and ``change_workflow`` (oaf-api#67)
only when built with ``workflow_modes`` (``app.py`` takes it from the ``assistant_workflow_modes``
setting, on by default since oaf-api#533), else
``assistant.mode_unavailable``. A targeted
mode's target must exist **and be of the mode's kind**, read under the caller's own credential:
``change_agent`` an agent, ``explain`` an agent or a run, ``change_workflow`` a workflow (M8's
``getWorkflow``). Anything else is ``assistant.target_not_found``. The run's operation list is the
same for every mode (``definition.allowed_operations``): the workflow tools reach M8 through its
public operations under the run's on-behalf-of credential, so M8's own checks -- the lock,
``If-Match``, the confirmation gate on publish and test runs -- decide each call.

**Status (rule 2).** ``needs_provider`` while the tenant has no AI provider (M4's
``listProviders``) or no assistant default model (``get_defaults().assistant_model``);
``model_cannot_use_tools(model)`` when that default lacks tool calling in M4's catalogue, or is
missing from it; ``ready(model)`` otherwise. A conversation is refused unless ready, with the
status's own code.

**A conversation's run** is started through M9 with ``DefinitionRef(kind="assistant")`` under the
user's session (C21), keyed by the conversation's own id so a retried start is one run. M9 records
the run's on-behalf-of scope (R12). One run per conversation: the database's unique
``(tenant_id, run_id)`` makes a ``run`` credential name exactly one conversation.

**Who reaches a conversation.** Its user; a tenant admin, for reading; and its own assistant run,
for the operations section 3 gives a run (``listAssistantTurns``, ``appendAssistantTurns``,
``recordAssistantChange``, and ``saveOnboardingProfile`` for its user's profile). Anyone else is
``assistant.conversation_not_found``, the answer for a conversation that does not exist, so the
API is no oracle for another user's conversations. A run is checked by M1: ``authorize`` with the
conversation's run as the target's parent, under the run's ``own_run`` scope **and** its
on-behalf-of operation list and its user's ceiling (R12); a run that is not this conversation's is
refused, and answered as not found.

**Change records (R19).** The box sends a reference to the forward call only (``ChangeIn``, which
refuses a reversing call). M15 reads that call's audit entry with ``M13.query_audit`` **under the
run's credential**, which answers only that run's own entries, by request id. The entry must
describe the claimed call -- source ``assistant``, the same target, and for an operation of the
undo table its audit action and the audited revision -- or the change is
``assistant.change_not_recorded``. The reversal is then derived through the kernel's
``derive_reversal`` and nothing else; an operation outside the table, or an entry the table
cannot reverse, is recorded as not undoable. Recording the same forward call twice answers the
first record. An ``updateWorkflowDraft``'s reversal is a reference to M8's draft edit history,
because M8's audit names fields and never values (``undo.py``).

**Undo (R19, R32).** The conversation's user only, under ``M01.on_behalf_of_undo_context``: the
run's on-behalf-of scope narrowed to the one reversing operation on the one target, bound to the
call's body digest and ``If-Match``. Refused, writing nothing, when the target moved since the
change (its draft revision, or an agent's robot, which changes without moving the revision:
``assistant.change_superseded``, the change then marked so), when it was undone already
or has no reversal (``assistant.change_not_undoable``), or for the undo of a create whose target
has a published version (superseded). ``undo.py`` has the order of the checks.

**Every transaction opens through ``scoped_transaction``**, so the tenant is the database's wall;
the per-user rule is this service's, over ``user_id``.
"""

import asyncio
import json
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import (
    Target,
    TargetRef,
    serving_operation,
    serving_request,
)
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m13_observability import AuditFilter, AuditRecord
from oaf_kernel.contracts.m15_assistant import (
    ACT_WITHOUT_ASKING_LIFETIME,
    ASSISTANT_PACKAGE,
    BUILD_MODES,
    BUILD_SETTINGS_ACTION,
    CHANGE_MODES,
    MAX_ONBOARDING_QUESTIONS,
    PHASE_3_MODES,
    PHASE_4_MODES,
    SETTINGS_MANAGE_ACTION,
    TARGETED_MODES,
    Accepted,
    ActWithoutAsking,
    AssistantSettings,
    AssistantSettingsIn,
    AssistantStatus,
    BuildMode,
    BuildWaiver,
    Change,
    ChangeIn,
    ChangeWaiver,
    Conversation,
    ConversationSettingsIn,
    Message,
    Mode,
    ModelCannotUseTools,
    NeedsProvider,
    OnboardingProfile,
    OnboardingProfileIn,
    OnboardingSuggestion,
    Ready,
    ReversingCall,
    Turn,
)
from oaf_kernel.contracts.m15_assistant import AssistantDefinition as ServedDefinition
from oaf_kernel.db import current_tenant_context, scoped_transaction
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.providers.types import ModelInfo
from oaf_kernel.undo import UNDO_TABLE, audited_revision, body_digest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m04_providers.catalogue import runs_assistant
from oaf_api.m05_tools.platform_install import newest_platform_package
from oaf_api.m15_assistant import events, undo
from oaf_api.m15_assistant.definition import (
    DEFINITION_ID,
    Language,
    member_language,
    pin_package_tools,
    served_definition,
)
from oaf_api.m15_assistant.types import AssistantBuild, BuildDraft

__all__ = [
    "ONBOARDING_KICKOFF",
    "AssistantAudit",
    "AssistantRunPackagePins",
    "AssistantPrincipal",
    "AssistantRuns",
    "Authorizes",
    "PostgresAssistant",
    "ProviderReads",
    "RunWorkflowsReader",
    "Targets",
    "UndoContexts",
    "onboarding_kickoff",
    "read_member_language",
]

SCHEMA = "m15_assistant"

# The actions of section 3, as the kernel declares them (``ACTIONS``).
READ = "assistant.read"
CONVERSE = "assistant.converse"
PROFILE = "assistant.profile"
RECORD = "assistant.record"
UNDO = "assistant.undo"
#: updateAssistantSettings (OpenAgenticFramework#572): admin+, session only.
SETTINGS = SETTINGS_MANAGE_ACTION
#: updateAssistantConversationSettings (OpenAgenticFramework#591): the conversation's own user,
#: builder+, session only.
BUILD = BUILD_SETTINGS_ACTION

#: Section 3's operationIds and the action each checks: the table M1 confines the assistant's run
#: by (``ActionRegistry.declare_operations``).
OPERATIONS: Mapping[str, str] = {
    "getAssistantStatus": READ,
    "getOnboardingProfile": READ,
    "saveOnboardingProfile": PROFILE,
    "createAssistantConversation": CONVERSE,
    "listAssistantConversations": READ,
    "getAssistantConversation": READ,
    "sendAssistantMessage": CONVERSE,
    "listAssistantTurns": READ,
    "appendAssistantTurns": RECORD,
    "recordAssistantChange": RECORD,
    "listAssistantChanges": READ,
    "undoAssistantChange": UNDO,
    "getAssistantSettings": READ,
    "updateAssistantSettings": SETTINGS,
    "updateAssistantConversationSettings": BUILD,
    # OpenAgenticFramework#664: which builds are in progress, and closing a conversation.
    "listAssistantBuilds": READ,
    "discardAssistantConversation": CONVERSE,
}

# Section 3's Kinds column, per operation. One table rather than a check per method.
_SESSION: frozenset[CredentialKind] = frozenset({"session"})
_SESSION_OR_RUN: frozenset[CredentialKind] = frozenset({"session", "run"})
_RUN: frozenset[CredentialKind] = frozenset({"run"})
KINDS: dict[str, frozenset[CredentialKind]] = {
    "status": _SESSION,
    "get_profile": _SESSION,
    "save_profile": _SESSION_OR_RUN,
    "start_conversation": _SESSION,
    "list_conversations": _SESSION,
    "get_conversation": _SESSION,
    "send_message": _SESSION,
    "list_turns": _SESSION_OR_RUN,
    "append_turns": _RUN,
    "record_change": _RUN,
    "list_changes": _SESSION,
    "undo": _SESSION,
    "get_settings": _SESSION,
    "update_settings": _SESSION,
    "update_conversation_settings": _SESSION,
    "list_builds": _SESSION,
    "discard": _SESSION,
}

_CONVERSATION_COLUMNS = (
    "id, user_id, mode, target_id, run_id, state, created_at, build_without_asking_at"
)

#: **The onboarding kickoff (oaf-api#600).** An onboarding conversation's first input, queued by
#: M15 at start: the wizard waits for the assistant's first question (M15 rule 3) and the run's
#: engine acts only on a queued input, so without this nobody ever spoke. M17 step 7 has the
#: assistant *start* the wizard, which is what this is. It is the platform's, not the person's:
#: ``list_turns`` leaves it out for everyone but the run itself (``_is_kickoff``). ``message`` is
#: the run-input key the engine renders as plain text.
#:
#: **It names the person's interface language** (OpenAgenticFramework#611): with nothing written
#: yet, the prompt's "reply in the language they write in" has nothing to go on, and an English
#: install opened in Spanish. ``onboarding_kickoff`` adds it; this text alone is the kickoff when
#: the language could not be read, and of every conversation started before the change.
ONBOARDING_KICKOFF: dict[str, str] = {
    "message": (
        "The person has just opened the onboarding wizard and has said nothing yet. Greet them in "
        "one short sentence and ask your first question."
    )
}
_LANGUAGE_NAMES: dict[str, str] = {"en": "English", "es": "Spanish"}


def onboarding_kickoff(language: Language | None) -> dict[str, str]:
    """The kickoff for a person whose interface language is ``language``."""
    if language is None:
        return dict(ONBOARDING_KICKOFF)
    return {
        "message": (
            f"{ONBOARDING_KICKOFF['message']} Their interface language is "
            f"{_LANGUAGE_NAMES[language]}: write in {_LANGUAGE_NAMES[language]} until they write "
            "in another language."
        )
    }


#: Every text a stored kickoff can carry: the language-less one and one per language.
_KICKOFF_LANGUAGES: tuple[Language | None, ...] = (None, "en", "es")
_KICKOFF_TEXTS = frozenset(
    onboarding_kickoff(language)["message"] for language in _KICKOFF_LANGUAGES
)
_CHANGE_COLUMNS = (
    "id, conversation_id, request_id, operation_id, target_kind, target_id, revision_after, "
    "reversing_call, state, created_at, robot_after"
)
#: An ``onboarding`` conversation ``c`` has ended (contract M15, amended 2026-11-26,
#: oaf-orchestrator#147): a save completed its person's profile at or after its start. Its run's
#: definition read and its messages then answer ``assistant.conversation_closed``, so M9 ends the
#: run at idle and no message reaches it meanwhile.
_ENDED = (
    "(c.mode = 'onboarding' AND EXISTS (SELECT 1 FROM m15_assistant.onboarding_profiles AS p "
    "WHERE p.user_id = c.user_id AND p.completed_at >= c.created_at))"
)
# A statement, not ``text(...)`` at the call: ``send_message`` names its argument ``text``.
_CONVERSATION_ENDED = text(
    f"SELECT {_ENDED} FROM m15_assistant.conversations AS c WHERE c.id = :id"
)
#: What a discard's cancel may be answered and still be done: the run ended or is gone, or the
#: caller may not cancel runs (``agent.run``). The definition read ends the run in the last case.
_NOTHING_TO_CANCEL = frozenset({"run.not_found", "run.not_cancellable", "auth.forbidden"})
#: The most builds ``list_builds`` answers (contract M15, *Amendments (2026-11-29)*).
MAX_BUILDS = 20
#: A build's creates: those of the kind its mode builds. Another kind's is no draft of it.
_OWN_CREATES = (
    "h.operation_id = CASE c.mode WHEN 'build_agent' THEN 'createAgent' ELSE 'createWorkflow' END"
)
#: A caller's open builds, newest first, with the creates of each and whether the last stored
#: turn is the assistant's own words (no tool call) ending with a question mark.
_OPEN_BUILDS = (
    f"SELECT {_CONVERSATION_COLUMNS}, "
    "(SELECT jsonb_agg(jsonb_build_object('kind', h.target_kind, 'id', h.target_id, "
    "'undone', h.state = 'undone') ORDER BY h.created_at) "
    f"FROM {SCHEMA}.changes AS h WHERE h.conversation_id = c.id AND {_OWN_CREATES}) AS creates, "
    "coalesce((SELECT right(rtrim(string_agg(p.value ->> 'text', '' ORDER BY p.ordinality), "
    ":trailing), 1) = '?' "
    f"FROM {SCHEMA}.turns AS t, jsonb_array_elements(t.message -> 'parts') "
    "WITH ORDINALITY AS p "
    "WHERE t.conversation_id = c.id AND t.seq = c.last_turn_seq "
    "AND t.message ->> 'role' = 'assistant' AND p.value ->> 'type' = 'text' "
    "AND NOT t.message -> 'parts' @> CAST(:call AS jsonb)), false) AS asks "
    f"FROM {SCHEMA}.conversations AS c "
    "WHERE user_id = :u AND run_id IS NOT NULL AND state = 'open' AND mode = ANY(:modes) "
    "ORDER BY created_at DESC, id DESC"
)
#: What may follow a question mark at the end of a message and still leave it a question: white
#: space, markdown emphasis, a closing quote or bracket.
_AFTER_A_QUESTION = " \n\r\t*_`\"')]}»”’"
_PROFILE_COLUMNS = (
    "user_id, user_type, technical_level, goals, completed, skipped, questions_asked, suggestion"
)
#: The answers a profile save may set, mapped to their columns. A whitelist: the names go into an
#: UPDATE statement, so a field that is not here cannot reach the database.
_ANSWERS = ("user_type", "technical_level", "goals")
#: How many audit entries one forward call's request may have written: a create and its lock, or
#: an update. A page well above that; an entry past it is not one of this call's.
_AUDIT_PAGE = 20


class AssistantPrincipal(Protocol):
    """M1's answer about the credential in scope: the user it acts as or for, whether that user is
    a tenant admin now (sessions only), and a run credential's own run."""

    @property
    def user_id(self) -> str | None: ...

    @property
    def admin(self) -> bool: ...

    @property
    def run_id(self) -> str | None: ...

    @property
    def run_version_ref(self) -> str | None:
        """A ``run`` credential's recorded pin, ``<kind>:<id>:<version>`` (M1's run scope)."""
        ...


class Authorizes(Protocol):
    """What M15 uses of M1: ``authorize`` and who the credential is."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...

    async def thread_principal(self, ctx: TenantContext) -> AssistantPrincipal: ...


class MemberRoles(Protocol):
    """M1's directory: the role a member holds now (``describe_users``), for the act-without-asking
    setting, which answers in its changer's name and lapses with their role."""

    async def describe_users(self, ctx: TenantContext, user_ids: Any) -> Any: ...


class AssistantAudit(Protocol):
    """M13: M15's own writes are audited (``record_audit``); a forward call's entry is read under
    the run's credential (``query_audit``, R19)."""

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...

    async def query_audit(
        self, ctx: TenantContext, flt: AuditFilter, params: PageParams
    ) -> Page[AuditRecord]: ...


class ProviderReads(Protocol):
    """M4: whether the tenant has a provider, its assistant default, and that model's entry."""

    async def has_provider(self, ctx: TenantContext) -> bool: ...

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults: ...

    async def get_model(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelInfo: ...


class AssistantRuns(Protocol):
    """M9, in process (C21): start a conversation's long-lived run under the user's session, and
    queue a message as its next input."""

    async def start(
        self,
        ctx: TenantContext,
        conversation_id: str,
        mode: Mode,
        target_id: str | None,
        model: ModelRef,
    ) -> str:
        """The new run's id. Keyed by ``conversation_id``: a retry is the same run. ``model`` is
        the assistant model the status named at this start: M9 records its provider in the run's
        scope (R22), and the conversation row keeps the same pair for the run's definition."""
        ...

    async def send_input(self, ctx: TenantContext, run_id: str, payload: dict[str, Any]) -> int:
        """The input's sequence number, strictly increasing per run."""
        ...

    async def cancel(self, ctx: TenantContext, run_id: str) -> None:
        """End a discarded conversation's run (M9's ``cancel_run``), under the caller's session."""
        ...

    async def waiting_on_a_person(self, ctx: TenantContext) -> frozenset[str]:
        """The runs of the workspace with an open pending action, under the caller's session
        (M9's ``list_pending_actions``). A read M9 cannot answer is raised, never an empty set."""
        ...


class Targets(Protocol):
    """What a targeted mode acts on, and a change's target now, read under the caller's own
    credential through the owning module (M6 for an agent, M8 for a workflow, M9 for a run)."""

    async def exists(self, ctx: TenantContext, target_id: str) -> bool: ...

    async def revision(self, ctx: TenantContext, target_kind: str, target_id: str) -> int | None:
        """The target's draft revision now; ``None`` when it is gone or cannot be read."""
        ...

    async def robot(self, ctx: TenantContext, target_kind: str, target_id: str) -> str | None:
        """An agent's robot (``avatar_seed``) now: a robot change alone moves no draft revision,
        so a change of an agent is superseded when either moved. ``None`` for a workflow, and
        when the agent is gone or cannot be read."""
        ...

    async def published(self, ctx: TenantContext, target_kind: str, target_id: str) -> bool:
        """Whether the target has a published version now (an undo of its create is refused)."""
        ...

    async def ever_published(
        self, ctx: TenantContext, target_kind: str, target_id: str
    ) -> bool | None:
        """Whether the target has ever been published, answered by its owning module in process
        under the assistant's own run (OpenAgenticFramework#591); ``None`` when it is gone or
        cannot be read."""
        ...

    async def unpublished_draft(
        self, ctx: TenantContext, target_kind: str, target_id: str
    ) -> BuildDraft | None:
        """The target while it has never been published, read under the caller's session;
        ``None`` once it has been, and for one that is gone or not the caller's to see."""
        ...

    async def draft_edit(
        self, ctx: TenantContext, workflow_id: str, revision_after: int
    ) -> tuple[int, tuple[str, ...], dict[str, Any]] | None:
        """M8's draft edit that left ``revision_after``: ``(revision_before, changed fields,
        their values before)``, read under ``ctx``; ``None`` when M8 kept none."""
        ...

    async def take_lock(self, ctx: TenantContext, target_kind: str, target_id: str) -> None:
        """The target's edit lock for ``ctx``'s user if it is free or already theirs; the owning
        module's refusal otherwise."""
        ...

    async def reverse(self, ctx: TenantContext, call: ReversingCall, body: dict[str, Any]) -> None:
        """Make the reversing ``call`` with ``body`` through the owning module's public
        operation, under ``ctx`` (the undo context), in process."""
        ...


class UndoContexts(Protocol):
    """M1's ``on_behalf_of_undo_context`` (R32), in process."""

    async def on_behalf_of_undo_context(
        self,
        ctx: TenantContext,
        run_id: str,
        operation_id: str,
        target: TargetRef,
        *,
        body_digest: str | None = None,
        if_match: Any = ...,
    ) -> TenantContext: ...


#: Each targeted mode and the id prefixes its target may carry: a target of another kind is not
#: the mode's target, whatever exists under that id.
_TARGET_PREFIXES: Mapping[str, tuple[str, ...]] = {
    "change_agent": ("agt_",),
    "explain": ("agt_", "run_"),
    "change_workflow": ("wf_",),
}


def _conversation_not_found() -> ApiError:
    return ApiError("assistant.conversation_not_found", status=404)


def _not_recorded() -> ApiError:
    return ApiError("assistant.change_not_recorded", status=409)


def _change_not_found() -> ApiError:
    return ApiError("assistant.change_not_found", status=404)


def _not_undoable() -> ApiError:
    return ApiError("assistant.change_not_undoable", status=409)


def _superseded() -> ApiError:
    return ApiError("assistant.change_superseded", status=409)


def _already_undone() -> ApiError:
    return ApiError(
        "assistant.change_not_undoable", status=409, details={"reason": "already_undone"}
    )


#: What the owning module answers when the target moved or was published between M15's check and
#: the reversal: the change is superseded, not an error of the undo.
_MOVED_SINCE = frozenset(
    {
        "agent.stale_draft",
        "workflow.stale_draft",
        "agent.published_read_only",
        "workflow.published_read_only",
    }
)


def _admit(operation: str, ctx: TenantContext) -> None:
    if ctx.credential not in KINDS[operation]:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


def _ten(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _conversation_uuid(conversation_id: str) -> uuid.UUID:
    """The UUID inside an ``asc_`` id; a malformed id names no conversation."""
    try:
        return to_uuid(conversation_id, "asc")
    except ApiError:
        raise _conversation_not_found() from None


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _conversation(row: Any) -> Conversation:
    return Conversation(
        id=from_uuid(row.id, "asc"),
        user_id=row.user_id,
        mode=row.mode,
        target_id=row.target_id,
        run_id=row.run_id,
        state=row.state,
        created_at=row.created_at,
        # The switch (OpenAgenticFramework#591): on while its time is set, which the table's check
        # allows only in a build mode.
        build_without_asking=row.build_without_asking_at is not None,
        build_without_asking_at=row.build_without_asking_at,
    )


def _profile(row: Any) -> OnboardingProfile:
    return OnboardingProfile(
        user_id=row.user_id,
        user_type=row.user_type,
        technical_level=row.technical_level,
        goals=row.goals,
        completed=row.completed,
        skipped=row.skipped,
        questions_asked=int(row.questions_asked),
        suggestion=(
            None if row.suggestion is None else OnboardingSuggestion.model_validate(row.suggestion)
        ),
    )


def _target(conversation: Any) -> Target:
    """A conversation as M1 sees it: its own run is its parent, which is what ``own_run`` reads."""
    return Target(
        ref=TargetRef(kind="assistant_conversation", id=from_uuid(conversation.id, "asc")),
        parents=(TargetRef(kind="run", id=conversation.run_id),),
    )


class PostgresAssistant:
    """Section 2's ``Assistant`` over ``m15_assistant``."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: AssistantAudit,
        authorizer: Authorizes,
        providers: ProviderReads,
        runs: AssistantRuns,
        targets: Targets,
        *,
        clock: Callable[[], datetime] | None = None,
        workflow_modes: bool = False,
        undo_contexts: UndoContexts | None = None,
        roles: MemberRoles | None = None,
    ) -> None:
        self._engine = engine
        #: M1's directory, for whether the setting's changer is still admin+. ``None`` reads the
        #: setting as off everywhere: it fails closed (OpenAgenticFramework#572).
        self._roles = roles
        self._audit = audit
        self._authorizer = authorizer
        self._providers = providers
        self._runs = runs
        self._targets = targets
        self._clock = clock or (lambda: datetime.now(UTC))
        self._modes = PHASE_3_MODES | (PHASE_4_MODES if workflow_modes else frozenset())
        self._undo_contexts = undo_contexts

    @property
    def modes(self) -> frozenset[str]:
        """The modes a conversation may start in here."""
        return self._modes

    async def get_assistant_definition(self, ctx: TenantContext, run_id: str) -> ServedDefinition:
        """``read_definition`` over this service's database and M1 (amended 2026-11-20,
        glue#377)."""
        return await read_definition(
            self._engine,
            self._authorizer,
            ctx,
            run_id,
            roles=self._roles,
            targets=self._targets,
            clock=self._clock,
        )

    # --- workspace settings (OpenAgenticFramework#572) --------------------------------------

    async def get_settings(self, ctx: TenantContext) -> AssistantSettings:
        """The **effective** setting: on only while its changer is still admin+ (it answers in
        their name) and before its 24 hours end (amended 2026-12-02, OpenAgenticFramework#572),
        so a lapsed setting reads off for every member and the banner.

        A read is a read, except once: the first one that finds the stored value on past its end
        records that end (``_record_end``), under the row lock ``update_settings`` takes."""
        _admit("get_settings", ctx)
        await self._authorizer.authorize(ctx, READ)
        now = self._clock()
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await _settings_row(conn, ctx, lock=False)
            if _ended(row, now):
                row, now = await self._record_end(conn, ctx)
        return await _effective(self._roles, ctx, row, now)

    async def _record_end(self, conn: AsyncConnection, ctx: TenantContext) -> tuple[Any, datetime]:
        """M15 section 3 *It switches itself off after 24 hours*: lock the row, **then** read the
        time, and if it is still stored on past its end, store it off and record
        ``assistant.settings.lapsed`` in this transaction. A second reader waits on the lock and
        then finds it off: one entry. The time is read after the lock, so a caller that waited on
        it while the 24 hours ran out sees them over. ``changed_by`` / ``changed_at`` stay who
        turned it on and when. Answers the row and that time, for the caller to decide with."""
        row = await _settings_row(conn, ctx, lock=True)
        now = self._clock()
        if not _ended(row, now):
            return row, now
        ends_at = _ends_at(row)
        assert ends_at is not None
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.workspace_settings SET act_without_asking = false, "
                "revision = revision + 1 WHERE tenant_id = :t"
            ),
            {"t": _ten(ctx)},
        )
        await self._audit_in(
            conn,
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action="assistant.settings.lapsed",
                target_kind="workspace",
                target_id=ctx.tenant_id,
                before={"act_without_asking": True},
                after={
                    "act_without_asking": False,
                    "enabled_by": row.changed_by,
                    "enabled_at": _utc(row.changed_at).isoformat(),
                    "ended_at": ends_at.isoformat(),
                },
                at=now,
                request_id=ctx.request_id,
            ),
        )
        return await _settings_row(conn, ctx, lock=True), now

    async def _audit_in(self, conn: AsyncConnection, ctx: TenantContext, entry: AuditEntry) -> None:
        """Record ``entry`` in this transaction (M13 joins the published connection), so the
        change and its record commit or fail together. The connection's scope is this ``ctx``'s,
        so it is bound with it: M13 joins only a connection whose bound context names the same
        tenant and credential."""
        published = current_connection.set(conn)
        bound = current_tenant_context.set(ctx)
        try:
            await self._audit.record_audit(ctx, entry)
        finally:
            current_tenant_context.reset(bound)
            current_connection.reset(published)

    async def update_settings(
        self, ctx: TenantContext, body: AssistantSettingsIn
    ) -> AssistantSettings:
        """Admin+, session only (``assistant.settings.manage``; M1 checks the role, the Kinds row
        refuses every other credential). A write is a no-op only when both the stored and the
        effective value already equal it: turning a lapsed setting on re-records who did it, and
        turning one off clears the stored value even though it already reads off, so its enabler
        regaining the role cannot bring it back. Every change is audited as
        ``assistant.settings.updated``."""
        _admit("update_settings", ctx)
        await self._authorizer.authorize(ctx, SETTINGS)
        who = await self._user(ctx)
        if not who.admin:
            # M1 has already refused a role below admin; this is the same answer, kept here so the
            # rule does not rest on one check alone.
            raise ApiError("auth.forbidden", status=403)
        wanted = body.act_without_asking
        async with scoped_transaction(self._engine, ctx) as conn:
            # **The row exists before it is locked.** ``FOR UPDATE`` cannot lock a row that is not
            # there, so two admins turning it on at once would both read "off", both audit, and
            # the second overwrite the first's ``changed_by``. Inserting the default (off) row
            # first makes the second writer wait on the first and then read what it wrote.
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.workspace_settings (tenant_id) "
                    "VALUES (:t) ON CONFLICT (tenant_id) DO NOTHING"
                ),
                {"t": _ten(ctx)},
            )
            # The lock first, then the time (inside ``_record_end``): a PUT that waited on another
            # writer while the 24 hours ran out sees them over. An end not yet recorded is
            # recorded first, so its entry precedes this change's.
            row, now = await self._record_end(conn, ctx)
            stored = bool(row is not None and row.act_without_asking)
            effective = await _effective(self._roles, ctx, row, now)
            if stored == wanted and effective.act_without_asking == wanted:
                return effective
            changed = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.workspace_settings "
                        "(tenant_id, act_without_asking, changed_by, changed_at) "
                        "VALUES (:t, :on, :by, :at) "
                        "ON CONFLICT (tenant_id) DO UPDATE SET act_without_asking = :on, "
                        "changed_by = :by, changed_at = :at, "
                        "revision = workspace_settings.revision + 1 "
                        "RETURNING act_without_asking, changed_by, changed_at"
                    ),
                    # The service's clock, not the database's: the 24 hours are counted from it.
                    {"t": _ten(ctx), "on": wanted, "by": str(who.user_id), "at": now},
                )
            ).one()
            # **The audit entry is written in this same transaction**, so a failed audit leaves
            # the setting as it was, and a retry is not mistaken for a no-op.
            await self._audit_in(
                conn,
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action="assistant.settings.updated",
                    target_kind="workspace",
                    target_id=ctx.tenant_id,
                    before={"act_without_asking": stored},
                    after={"act_without_asking": wanted},
                    at=now,
                    request_id=ctx.request_id,
                ),
            )
        # The **effective** value, by the one computation GET and the definition use: a
        # changer the directory cannot confirm as admin reads off here too.
        return await _effective(self._roles, ctx, changed, now)

    # --- helpers ----------------------------------------------------------------------------

    async def _record(
        self,
        ctx: TenantContext,
        action: str,
        target_kind: str,
        target_id: str,
        after: dict[str, Any] | None,
    ) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=None,
                after=after,
                at=self._clock(),
                request_id=ctx.request_id,
            ),
        )

    @staticmethod
    async def _emit(
        conn: AsyncConnection, ctx: TenantContext, event_type: str, payload: dict[str, Any]
    ) -> None:
        """One section 4 event, in the transaction of the change (R10)."""
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
            ),
            {
                "t": _ten(ctx),
                "type": event_type,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": _json(payload),
            },
        )

    # --- the per-build switch (OpenAgenticFramework#591) ---------------------------------------

    async def update_conversation_settings(
        self, ctx: TenantContext, conversation_id: str, body: ConversationSettingsIn
    ) -> Conversation:
        """*Build and publish without asking*: the conversation's own user only, signed in, builder+
        (``assistant.build_settings``; M1 checks the role, the Kinds row refuses every other
        credential, so no run can turn it on). Only in a ``build_agent`` / ``build_workflow``
        conversation (``assistant.build_switch_unavailable`` otherwise); a closed conversation is
        ``assistant.conversation_closed``. A write of the value it already has records nothing;
        every change is audited as ``assistant.conversation.settings_updated`` in the write's own
        transaction."""
        _admit("update_conversation_settings", ctx)
        await self._authorizer.authorize(ctx, BUILD)
        who = await self._user(ctx)
        wanted = body.build_without_asking
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, _conversation_uuid(conversation_id), for_update=True)
            if row.user_id != who.user_id:
                # An admin may read another person's conversation, never switch it: the switch
                # answers cards in its user's name. Anyone else is told it is not there.
                if who.admin:
                    raise ApiError("auth.forbidden", status=403)
                raise _conversation_not_found()
            if row.state != "open":
                raise ApiError("assistant.conversation_closed", status=409)
            changing = row.mode in CHANGE_MODES
            if row.mode not in BUILD_MODES and not changing:
                raise ApiError("assistant.build_switch_unavailable", status=409)
            if changing and wanted:
                # *Change and publish without asking* (OpenAgenticFramework#634): only a person who
                # may publish the target turns it on, asked of M1 under their own session. Turning
                # it off never needs it.
                await self._authorizer.authorize(ctx, *_publish_of(row.mode, row.target_id))
            before = row.build_without_asking_at is not None
            if before == wanted:
                return _conversation(row)
            changed = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.conversations SET build_without_asking_at = "
                        "CASE WHEN :on THEN now() ELSE NULL END WHERE id = :id "
                        f"RETURNING {_CONVERSATION_COLUMNS}"
                    ),
                    {"on": wanted, "id": row.id},
                )
            ).one()
            published = current_connection.set(conn)
            bound = current_tenant_context.set(ctx)
            try:
                await self._audit.record_audit(
                    ctx,
                    AuditEntry(
                        tenant_id=ctx.tenant_id,
                        actor=ctx.actor,
                        source=ctx.source,
                        action="assistant.conversation.settings_updated",
                        target_kind="conversation",
                        target_id=from_uuid(row.id, "asc"),
                        before={"build_without_asking": before},
                        after=(
                            {
                                "build_without_asking": wanted,
                                "mode": row.mode,
                                "target_id": row.target_id,
                            }
                            if changing
                            else {"build_without_asking": wanted}
                        ),
                        at=self._clock(),
                        request_id=ctx.request_id,
                    ),
                )
            finally:
                current_tenant_context.reset(bound)
                current_connection.reset(published)
        return _conversation(changed)

    async def _user(self, ctx: TenantContext) -> AssistantPrincipal:
        who = await self._authorizer.thread_principal(ctx)
        if who.user_id is None:
            raise ApiError("auth.forbidden", status=403)
        return who

    @staticmethod
    async def _load(
        conn: AsyncConnection, conversation: uuid.UUID, *, for_update: bool = False
    ) -> Any:
        found = (
            await conn.execute(
                text(
                    f"SELECT {_CONVERSATION_COLUMNS}, last_turn_seq FROM {SCHEMA}.conversations "
                    "WHERE id = :id AND run_id IS NOT NULL" + (" FOR UPDATE" if for_update else "")
                ),
                {"id": conversation},
            )
        ).first()
        if found is None:
            raise _conversation_not_found()
        return found

    async def _admit_run(self, ctx: TenantContext, action: str, row: Any) -> None:
        """A run reaches its own conversation only: M1 decides, with the conversation's run as
        the target's parent; any refusal is answered as not found."""
        try:
            await self._authorizer.authorize(ctx, action, _target(row))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise _conversation_not_found() from None
            raise

    async def _readable(
        self, conn: AsyncConnection, ctx: TenantContext, conversation_id: str, action: str
    ) -> Any:
        """The conversation, if the caller may read it: its user, a tenant admin, or its own run.

        The admin read is the contract's, not a choice made here: M15 section 3, the paragraph
        under the operations table -- "A ``run`` credential is accepted only from the
        conversation's own assistant run. The user who owns a conversation, and tenant admins,
        can read it." (The kernel suite holds it too, in
        ``test_undo_only_by_the_conversations_user``.) Reading only: an admin never speaks in, or
        undoes in, another user's conversation."""
        row = await self._load(conn, _conversation_uuid(conversation_id))
        if ctx.credential == "run":
            await self._admit_run(ctx, action, row)
            return row
        who = await self._user(ctx)
        if row.user_id != who.user_id and not who.admin:
            raise _conversation_not_found()
        return row

    # --- status ------------------------------------------------------------------------------

    async def status(self, ctx: TenantContext) -> AssistantStatus:
        _admit("status", ctx)
        await self._authorizer.authorize(ctx, READ)
        return await self._status(ctx)

    async def _status(self, ctx: TenantContext) -> AssistantStatus:
        if not await self._providers.has_provider(ctx):
            return NeedsProvider()
        model = (await self._providers.get_defaults(ctx)).assistant_model
        if model is None:
            return NeedsProvider()
        try:
            info = await self._providers.get_model(ctx, model.provider_id, model.model_name)
        except ApiError as exc:
            if exc.code in {"model.not_found", "provider.not_found"}:
                return ModelCannotUseTools(model=model)
            raise
        # M4's one rule for a model the assistant can run on, which its picker lists by and its
        # ``setModelDefaults`` refuses by (oaf-api#27).
        if not runs_assistant(info.capabilities):
            return ModelCannotUseTools(model=model)
        return Ready(model=ModelRef(provider_id=model.provider_id, model_name=model.model_name))

    # --- conversations -----------------------------------------------------------------------

    async def start_conversation(
        self, ctx: TenantContext, mode: Mode, target: str | None
    ) -> Conversation:
        _admit("start_conversation", ctx)
        await self._authorizer.authorize(ctx, CONVERSE)
        who = await self._user(ctx)
        if mode not in self._modes:
            raise ApiError("assistant.mode_unavailable", status=400)
        status = await self._status(ctx)
        if isinstance(status, NeedsProvider):
            raise ApiError("assistant.needs_provider", status=409)
        if isinstance(status, ModelCannotUseTools):
            raise ApiError("assistant.model_cannot_use_tools", status=409)
        if mode in TARGETED_MODES:
            if (
                target is None
                or not target.startswith(_TARGET_PREFIXES[mode])
                or not await self._targets.exists(ctx, target)
            ):
                raise ApiError("assistant.target_not_found", status=404)
        else:
            target = None  # an untargeted mode carries none, whatever was sent
        row_id = uuid.uuid4()
        conversation_id = from_uuid(row_id, "asc")
        # The row first, committed, so the run M9 starts never finds no conversation behind its
        # credential, and the run-ended job never misses one. Its run id is set from M9's answer.
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.conversations (tenant_id, id, user_id, mode, target_id, "
                    "provider_id, model_name) "
                    "VALUES (:t, :id, :u, :mode, :target, :provider, :model)"
                ),
                {
                    "t": _ten(ctx),
                    "id": row_id,
                    "u": who.user_id,
                    "mode": mode,
                    "target": target,
                    # R22: the one model this start read, kept for the run's definition and handed
                    # to M9 below for the run's scope -- one read, two copies that cannot differ.
                    "provider": status.model.provider_id,
                    "model": status.model.model_name,
                },
            )
        try:
            run_id = await self._runs.start(ctx, conversation_id, mode, target, status.model)
        except BaseException:
            # M9 did not start it: the row is closed as a failed start and is never shown.
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.conversations SET state = 'closed', closed_at = now(), "
                        "closed_reason = 'start_failed' WHERE id = :id AND run_id IS NULL"
                    ),
                    {"id": row_id},
                )
            raise
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.conversations SET run_id = :run "
                        "WHERE id = :id AND run_id IS NULL AND state = 'open' "
                        f"RETURNING {_CONVERSATION_COLUMNS}"
                    ),
                    {"id": row_id, "run": run_id},
                )
            ).one()
        if mode == "onboarding":
            # After the run id is committed, because the run's box loads its memory through this
            # row before it reads an input; before the start is announced, because a
            # conversation whose kickoff never reached the run would wait forever and the wizard
            # picks up an open one on the next visit. A refused kickoff closes the row as a
            # failed start and detaches the run, so it is never listed or shown.
            try:
                language = await read_member_language(self._roles, ctx, str(who.user_id))
                await self._runs.send_input(ctx, run_id, onboarding_kickoff(language))
            except BaseException:
                async with scoped_transaction(self._engine, ctx) as conn:
                    await conn.execute(
                        text(
                            f"UPDATE {SCHEMA}.conversations SET state = 'closed', "
                            "closed_at = now(), closed_reason = 'start_failed', run_id = NULL "
                            "WHERE id = :id AND state = 'open'"
                        ),
                        {"id": row_id},
                    )
                raise
        async with scoped_transaction(self._engine, ctx) as conn:
            conversation = _conversation(row)
            await self._emit(
                conn,
                ctx,
                events.CONVERSATION_STARTED,
                events.conversation_started(conversation.id, mode, target, run_id),
            )
            await self._record(
                ctx,
                "assistant.conversation.started",
                "assistant_conversation",
                conversation.id,
                {"mode": mode, "target_id": target, "run_id": run_id},
            )
        return conversation

    async def get_conversation(self, ctx: TenantContext, conversation_id: str) -> Conversation:
        _admit("get_conversation", ctx)
        await self._authorizer.authorize(ctx, READ)
        async with scoped_transaction(self._engine, ctx) as conn:
            return _conversation(await self._readable(conn, ctx, conversation_id, READ))

    async def list_conversations(
        self, ctx: TenantContext, mode: Mode | None, params: PageParams
    ) -> Page[Conversation]:
        """The caller's own conversations, newest first."""
        _admit("list_conversations", ctx)
        await self._authorizer.authorize(ctx, READ)
        who = await self._user(ctx)
        clauses = ["user_id = :u", "run_id IS NOT NULL"]
        values: dict[str, Any] = {"u": who.user_id, "limit": params.limit + 1}
        if mode is not None:
            clauses.append("mode = :mode")
            values["mode"] = mode
        if params.cursor is not None:
            position = decode_cursor(params.cursor, ctx)
            at, row_id = position.get("at"), position.get("id")
            if not isinstance(at, str) or not isinstance(row_id, str):
                raise ApiError("request.bad_cursor", status=400)
            try:
                values["at"], values["id"] = datetime.fromisoformat(at), uuid.UUID(row_id)
            except ValueError:
                raise ApiError("request.bad_cursor", status=400) from None
            clauses.append("(created_at, id) < (:at, :id)")
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_CONVERSATION_COLUMNS} FROM {SCHEMA}.conversations "
                        f"WHERE {' AND '.join(clauses)} "
                        "ORDER BY created_at DESC, id DESC LIMIT :limit"
                    ),
                    values,
                )
            ).all()
        page = rows[: params.limit]
        cursor = None
        if len(rows) > params.limit and page:
            last = page[-1]
            cursor = encode_cursor({"at": last.created_at.isoformat(), "id": str(last.id)}, ctx)
        return Page[Conversation](items=[_conversation(r) for r in page], next_cursor=cursor)

    async def list_builds(self, ctx: TenantContext, mode: BuildMode | None) -> list[AssistantBuild]:
        """The caller's builds in progress (OpenAgenticFramework#664), read now, newest conversation
        first. A build's ``target_id`` is null for good, so what it made is its recorded creates."""
        _admit("list_builds", ctx)
        await self._authorizer.authorize(ctx, READ)
        who = await self._user(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(_OPEN_BUILDS),
                    {
                        "u": who.user_id,
                        "modes": [mode] if mode is not None else sorted(BUILD_MODES),
                        "trailing": _AFTER_A_QUESTION,
                        "call": '[{"type": "tool_call"}]',
                    },
                )
            ).all()
        builds: list[AssistantBuild] = []
        waiting: frozenset[str] | None = None  # M9 is asked once, and only if a build needs it
        for row in rows:
            created = [] if row.creates is None else _json_list(row.creates)
            if created:
                draft = await self._draft_of(ctx, created)
                if draft is not None:
                    builds.append(AssistantBuild(conversation=_conversation(row), draft=draft))
            else:
                asks = bool(row.asks)
                if not asks:
                    if waiting is None:
                        waiting = await self._runs.waiting_on_a_person(ctx)
                    asks = row.run_id in waiting
                if asks:
                    builds.append(AssistantBuild(conversation=_conversation(row), waiting=True))
            if len(builds) == MAX_BUILDS:
                break
        return builds

    async def _draft_of(
        self, ctx: TenantContext, created: list[dict[str, Any]]
    ) -> BuildDraft | None:
        """The never-published draft a build with these creates would continue, the one touched
        last. ``None``: everything it made is published, gone or not the caller's to see."""
        drafts = [
            found
            for c in created
            if not c["undone"]
            and (found := await self._targets.unpublished_draft(ctx, c["kind"], c["id"]))
            is not None
        ]
        return max(drafts, key=lambda d: d.updated_at, default=None)

    async def discard(self, ctx: TenantContext, conversation_id: str) -> Conversation:
        """The conversation's own user closes it (OpenAgenticFramework#664), audited in the write's
        own transaction, and then its run is cancelled. Nothing else is written: the draft stays. A
        conversation closed for another reason is answered as it is; one already discarded has its
        cancel retried. Where the cancel has nothing to end, or the caller may not cancel, the
        definition read (``assistant.conversation_closed``) is what ends the run."""
        _admit("discard", ctx)
        await self._authorizer.authorize(ctx, CONVERSE)
        who = await self._user(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, _conversation_uuid(conversation_id), for_update=True)
            if row.user_id != who.user_id:
                raise _conversation_not_found()
            if row.state == "open":
                await self._close_discarded(conn, ctx, row)
            closed = (
                await conn.execute(
                    text(
                        f"SELECT {_CONVERSATION_COLUMNS}, closed_reason "
                        f"FROM {SCHEMA}.conversations WHERE id = :id"
                    ),
                    {"id": row.id},
                )
            ).one()
        if closed.closed_reason == "discarded":
            # After the close is committed, so no message reaches a run being cancelled and a
            # refused cancel never leaves a live conversation behind a dead run.
            try:
                await self._runs.cancel(ctx, closed.run_id)
            except ApiError as exc:
                if exc.code not in _NOTHING_TO_CANCEL:
                    raise
        return _conversation(closed)

    async def _close_discarded(self, conn: AsyncConnection, ctx: TenantContext, row: Any) -> None:
        """The close of an open conversation as discarded, and its audit entry, on ``conn``."""
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.conversations SET state = 'closed', closed_at = now(), "
                "closed_reason = 'discarded' WHERE id = :id"
            ),
            {"id": row.id},
        )
        published = current_connection.set(conn)
        bound = current_tenant_context.set(ctx)
        try:
            await self._record(
                ctx,
                "assistant.conversation.discarded",
                "assistant_conversation",
                from_uuid(row.id, "asc"),
                {"mode": row.mode, "target_id": row.target_id, "run_id": row.run_id},
            )
        finally:
            current_tenant_context.reset(bound)
            current_connection.reset(published)

    async def send_message(self, ctx: TenantContext, conversation_id: str, text: str) -> Accepted:
        """The user's message, queued as the run's next input through M9 (6.6)."""
        _admit("send_message", ctx)
        await self._authorizer.authorize(ctx, CONVERSE)
        who = await self._user(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, _conversation_uuid(conversation_id))
            ended = (await conn.execute(_CONVERSATION_ENDED, {"id": row.id})).scalar_one()
        if row.user_id != who.user_id:
            raise _conversation_not_found()  # an admin reads a conversation and never speaks in it
        if row.state != "open" or ended:
            # An onboarding conversation has ended once its wizard is completed, before the
            # run-ended job closes the row: no message reaches a run M9 is ending (#147).
            raise ApiError("assistant.conversation_closed", status=409)
        seq = await self._runs.send_input(ctx, row.run_id, {"kind": "message", "text": text})
        return Accepted(seq=seq)

    async def close_for_run(self, ctx: TenantContext, run_id: str) -> bool:
        """The ``run.run.*`` job: close the conversation of the run that ended. Under the job's
        credential, which reaches ``conversations`` alone (C5). True when one was open."""
        return await events.close_for_run(self._engine, ctx, run_id)

    # --- turns -------------------------------------------------------------------------------

    async def credential_run(self, ctx: TenantContext) -> str:
        """A ``run`` credential's own run id, as M1 resolves it: what ``appendAssistantTurns``
        passes as ``run_id``, never a value the request names."""
        _admit("append_turns", ctx)
        run = (await self._authorizer.thread_principal(ctx)).run_id
        if run is None:
            raise _conversation_not_found()
        return run

    async def run_workflows(self, ctx: TenantContext) -> frozenset[str]:
        """The workflows M8's ``getWorkflow`` may reach for the assistant's run (oaf-api#525,
        ``OperationReads.bound_to="run_workflows"``); ``RunWorkflowsReader`` says which."""
        return await RunWorkflowsReader(self._engine, self._authorizer).run_workflows(ctx)

    async def run_user(self, ctx: TenantContext, run_id: str) -> str | None:
        """The user the conversation of ``run_id`` acts for, in the caller's tenant, or ``None``
        when the run is no conversation's (OpenAgenticFramework#667). Nothing else of the
        conversation is read; the gateway asks it about a connection form the caller has read."""
        async with scoped_transaction(self._engine, ctx) as conn:
            user = (
                await conn.execute(
                    text(f"SELECT user_id FROM {SCHEMA}.conversations WHERE run_id = :r"),
                    {"r": run_id},
                )
            ).scalar()
        return None if user is None else str(user)

    async def build_mode(self, ctx: TenantContext) -> BuildMode | None:
        """M15's ``build_mode`` (OpenAgenticFramework#628); ``RunWorkflowsReader`` says how."""
        return await RunWorkflowsReader(self._engine, self._authorizer).build_mode(ctx)

    async def list_turns(
        self, ctx: TenantContext, conversation_id: str, params: PageParams
    ) -> Page[Turn]:
        """The conversation, tool calls included, oldest first by ``seq``."""
        _admit("list_turns", ctx)
        if ctx.credential != "run":
            await self._authorizer.authorize(ctx, READ)
        after = _seq_after(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._readable(conn, ctx, conversation_id, READ)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT id, seq, run_id, message, created_at FROM {SCHEMA}.turns "
                        "WHERE conversation_id = :c AND seq > :after ORDER BY seq LIMIT :limit"
                    ),
                    {"c": row.id, "after": after, "limit": params.limit + 1},
                )
            ).all()
        page = rows[: params.limit]
        cursor = None
        if len(rows) > params.limit and page:
            cursor = encode_cursor({"seq": int(page[-1].seq)}, ctx)
        conversation = from_uuid(row.id, "asc")
        # The run reads its memory whole; anyone else is not shown the kickoff as a person's turn.
        hide_kickoff = ctx.credential != "run" and row.mode == "onboarding"
        return Page[Turn](
            items=[
                Turn(
                    id=from_uuid(r.id, "atn"),
                    conversation_id=conversation,
                    seq=int(r.seq),
                    run_id=r.run_id,
                    message=message,
                    created_at=r.created_at,
                )
                for r in page
                for message in (Message.model_validate(r.message),)
                if not (hide_kickoff and _is_kickoff(int(r.seq), message))
            ],
            next_cursor=cursor,
        )

    async def append_turns(
        self, ctx: TenantContext, conversation_id: str, run_id: str, turns: list[Message]
    ) -> None:
        """The run's memory writes, numbered after the conversation's last turn under its row's
        lock, so two appends at once never share a ``seq``. Each turn carries the conversation's
        own run id, whatever ``run_id`` says."""
        _admit("append_turns", ctx)
        if not turns:
            raise ApiError("request.validation", status=400, details={"field": "turns"})
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, _conversation_uuid(conversation_id), for_update=True)
            # M1 has just decided the credential is this conversation's own run (``own_run``),
            # so the turns are stored under the conversation's run id. ``run_id`` is the caller's
            # statement of it and is not what is stored: the credential is the authority.
            await self._admit_run(ctx, RECORD, row)
            seq = int(row.last_turn_seq)
            for message in turns:
                seq += 1
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.turns (tenant_id, conversation_id, seq, run_id, "
                        "message) VALUES (:t, :c, :seq, :run, CAST(:message AS jsonb))"
                    ),
                    {
                        "t": _ten(ctx),
                        "c": row.id,
                        "seq": seq,
                        "run": row.run_id,
                        "message": message.model_dump_json(),
                    },
                )
            await conn.execute(
                text(f"UPDATE {SCHEMA}.conversations SET last_turn_seq = :seq WHERE id = :c"),
                {"seq": seq, "c": row.id},
            )

    # --- changes (R19) -----------------------------------------------------------------------

    async def record_change(
        self, ctx: TenantContext, conversation_id: str, change: ChangeIn
    ) -> Change:
        _admit("record_change", ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._load(conn, _conversation_uuid(conversation_id))
        await self._admit_run(ctx, RECORD, row)
        entry = await self._forward_entry(ctx, change)
        reversal = undo.derive(entry, change)
        robot = None
        if reversal is not None and change.target_kind == "agent":
            # The robot the forward call left: the audited one when it wrote it (a create, or an
            # edit with ``avatar_seed``), else the agent's robot now, which that call did not touch.
            robot = undo.audited_robot(entry) or await self._targets.robot(
                ctx, change.target_kind, change.target_id
            )
        async with scoped_transaction(self._engine, ctx) as conn:
            inserted = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.changes (tenant_id, conversation_id, request_id, "
                        "operation_id, target_kind, target_id, revision_after, reversing_call, "
                        "robot_after) VALUES (:t, :c, :req, :op, :kind, :target, :rev, "
                        "CAST(:reversal AS jsonb), :robot) "
                        "ON CONFLICT (tenant_id, conversation_id, request_id) DO NOTHING "
                        f"RETURNING {_CHANGE_COLUMNS}"
                    ),
                    {
                        "t": _ten(ctx),
                        "c": row.id,
                        "req": change.request_id,
                        "op": change.operation_id,
                        "kind": change.target_kind,
                        "target": change.target_id,
                        "rev": change.revision_after,
                        "reversal": None if reversal is None else reversal.model_dump_json(),
                        "robot": robot,
                    },
                )
            ).first()
            if inserted is None:
                # This forward call was recorded before: the first record stands.
                stored = (
                    await conn.execute(
                        text(
                            f"SELECT {_CHANGE_COLUMNS} FROM {SCHEMA}.changes "
                            "WHERE conversation_id = :c AND request_id = :req"
                        ),
                        {"c": row.id, "req": change.request_id},
                    )
                ).one()
            else:
                stored = inserted
                await self._emit(
                    conn,
                    ctx,
                    events.CHANGE_RECORDED,
                    events.change_recorded(
                        from_uuid(stored.id, "ach"),
                        from_uuid(row.id, "asc"),
                        stored.operation_id,
                        stored.target_kind,
                        stored.target_id,
                    ),
                )
        return await self._change(ctx, stored)

    async def _forward_entry(self, ctx: TenantContext, change: ChangeIn) -> AuditEntry:
        """The audit entry of the forward call ``change`` names, read under the run's own
        credential (only its own entries, by request id); ``change_not_recorded`` unless one
        describes exactly that call."""
        page = await self._audit.query_audit(
            ctx, AuditFilter(request_id=change.request_id), PageParams(limit=_AUDIT_PAGE)
        )
        rule = UNDO_TABLE.get(change.operation_id)
        for record in page.items:
            entry = record.entry
            if (
                entry.request_id != change.request_id
                or entry.source != "assistant"
                or entry.target_id != change.target_id
            ):
                continue
            if rule is not None and (
                entry.action != rule.audit_action
                or entry.target_kind != rule.target_kind
                or change.target_kind != rule.target_kind
                or audited_revision(entry) != change.revision_after
            ):
                continue
            return entry
        raise _not_recorded()

    async def _change(self, ctx: TenantContext, row: Any) -> Change:
        """A stored change as section 2 returns it, ``undoable`` now: a reversal exists, the
        change is applied, and its target is still as it left it (R19, ``_moved_since``)."""
        reversal = (
            None if row.reversing_call is None else ReversingCall.model_validate(row.reversing_call)
        )
        undoable = reversal is not None and row.state == "applied"
        if undoable:
            undoable = not await self._moved_since(ctx, row)
        return Change(
            id=from_uuid(row.id, "ach"),
            conversation_id=from_uuid(row.conversation_id, "asc"),
            request_id=row.request_id,
            operation_id=row.operation_id,
            target_kind=row.target_kind,
            target_id=row.target_id,
            revision_after=int(row.revision_after),
            reversing_call=reversal,
            state=row.state,
            undoable=undoable,
            created_at=row.created_at,
        )

    async def list_changes(
        self,
        ctx: TenantContext,
        conversation_id: str | None,
        target_id: str | None,
        params: PageParams,
    ) -> Page[Change]:
        """The undo log of the caller's own conversations, newest first."""
        _admit("list_changes", ctx)
        await self._authorizer.authorize(ctx, READ)
        who = await self._user(ctx)
        clauses = ["c.user_id = :u"]
        values: dict[str, Any] = {"u": who.user_id, "limit": params.limit + 1}
        if conversation_id is not None:
            clauses.append("h.conversation_id = :c")
            values["c"] = _conversation_uuid(conversation_id)
        if target_id is not None:
            clauses.append("h.target_id = :target")
            values["target"] = target_id
        if params.cursor is not None:
            position = decode_cursor(params.cursor, ctx)
            at, row_id = position.get("at"), position.get("id")
            if not isinstance(at, str) or not isinstance(row_id, str):
                raise ApiError("request.bad_cursor", status=400)
            try:
                values["at"], values["id"] = datetime.fromisoformat(at), uuid.UUID(row_id)
            except ValueError:
                raise ApiError("request.bad_cursor", status=400) from None
            clauses.append("(h.created_at, h.id) < (:at, :id)")
        columns = ", ".join(f"h.{c.strip()}" for c in _CHANGE_COLUMNS.split(","))
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {columns} FROM {SCHEMA}.changes h "
                        f"JOIN {SCHEMA}.conversations c ON c.tenant_id = h.tenant_id "
                        "AND c.id = h.conversation_id "
                        f"WHERE {' AND '.join(clauses)} "
                        "ORDER BY h.created_at DESC, h.id DESC LIMIT :limit"
                    ),
                    values,
                )
            ).all()
        page = rows[: params.limit]
        cursor = None
        if len(rows) > params.limit and page:
            last = page[-1]
            cursor = encode_cursor({"at": last.created_at.isoformat(), "id": str(last.id)}, ctx)
        return Page[Change](items=[await self._change(ctx, r) for r in page], next_cursor=cursor)

    async def undo(self, ctx: TenantContext, change_id: str) -> Change:
        """``undoAssistantChange`` (``undo.py`` has the rule and the order of the checks).

        **One undo at a time per change.** The change row is locked ``FOR UPDATE`` for the whole
        undo, and its move to ``undone`` (with ``assistant.change.undone``) commits in that same
        transaction, right after the module accepted the reversal: a second undo waits for the
        row and then finds it ``undone`` (``assistant.change_not_undoable``, ``details.reason``
        ``already_undone``). The reversal itself is the owning module's own transaction, which
        checks the lock and ``If-Match`` under its row lock, a delete included.

        **The answer carries no value**: the reversing call comes back with its operation, target
        and revision and an empty ``body``, because an agent edit's body holds the audited values
        (a prompt can hold a secret)."""
        _admit("undo", ctx)
        await self._authorizer.authorize(ctx, UNDO)
        who = await self._user(ctx)
        row = await self._undo_row(ctx, change_id)
        if row.user_id != who.user_id:
            if who.admin:
                raise ApiError("auth.forbidden", status=403)
            raise _change_not_found()
        if self._undo_contexts is None:
            raise RuntimeError("M15 was built without M1's undo contexts")
        superseded = False
        async with scoped_transaction(self._engine, ctx) as conn:
            state = (
                await conn.execute(
                    text(f"SELECT state FROM {SCHEMA}.changes WHERE id = :id FOR UPDATE"),
                    {"id": row.id},
                )
            ).scalar_one()
            if state == "undone":
                raise _already_undone()
            if row.reversing_call is None:
                raise _not_undoable()
            if state == "superseded":
                raise _superseded()
            call = ReversingCall.model_validate(row.reversing_call)
            revision = int(row.revision_after)
            if await self._moved_since(ctx, row) or (
                call.operation_id in undo.DELETES
                and await self._targets.published(ctx, row.target_kind, row.target_id)
            ):
                superseded = True
            else:
                superseded = not await self._reverse(ctx, row, call, revision)
            if superseded:
                await self._set_state(conn, row, "superseded")
            else:
                undone = await self._set_state(conn, row, "undone")
                await self._emit(
                    conn,
                    ctx,
                    events.CHANGE_UNDONE,
                    events.change_undone(from_uuid(row.id, "ach"), row.target_id),
                )
        if superseded:
            raise _superseded()
        await self._record(
            ctx,
            "assistant.change.undone",
            "assistant_change",
            from_uuid(row.id, "ach"),
            {
                "operation_id": call.operation_id,
                "target_kind": row.target_kind,
                "target_id": row.target_id,
                "revision": revision,
            },
        )
        change = await self._change(ctx, undone)
        if change.reversing_call is not None:
            change = change.model_copy(
                update={"reversing_call": change.reversing_call.model_copy(update={"body": {}})}
            )
        return change

    async def _moved_since(self, ctx: TenantContext, row: Any) -> bool:
        """Whether the change's target moved since the change: its draft revision is not the one
        the change left, or, for an agent, its robot is not the one it left. A robot change alone
        moves no revision (it is metadata, M6's ``_robot_only``), so without the second check an
        undo would put back the robot from before the change over a person's later choice, or
        delete a created agent whose only later edit was its robot. A change recorded before its
        robot was (``robot_after`` null) compares the revision alone."""
        now = await self._targets.revision(ctx, row.target_kind, row.target_id)
        if now is None or now != int(row.revision_after):
            return True
        if row.robot_after is None:
            return False
        robot = await self._targets.robot(ctx, row.target_kind, row.target_id)
        return bool(robot != row.robot_after)

    async def _reverse(
        self, ctx: TenantContext, row: Any, call: ReversingCall, revision: int
    ) -> bool:
        """The reversing call: the edit lock taken for the user (free or already theirs), then
        the call under the undo context bound to its body digest and ``If-Match``. False when the
        module says the target moved or was published meanwhile (its own checks, under its row
        lock); any other refusal is raised."""
        assert self._undo_contexts is not None
        body = await self._reversing_body(ctx, call, revision)
        with serving_operation(undo.LOCK_OPERATIONS[row.target_kind]):
            await self._targets.take_lock(ctx, row.target_kind, row.target_id)
        digest = body_digest(body)
        narrowed = await self._undo_contexts.on_behalf_of_undo_context(
            ctx,
            row.run_id,
            call.operation_id,
            TargetRef(kind=row.target_kind, id=row.target_id),
            body_digest=digest,
            if_match=call.if_match,
        )
        try:
            with (
                serving_operation(call.operation_id),
                serving_request(body_digest=digest, if_match=call.if_match),
            ):
                await self._targets.reverse(narrowed, call, body)
        except ApiError as exc:
            if exc.code in _MOVED_SINCE:
                return False
            raise
        return True

    async def _undo_row(self, ctx: TenantContext, change_id: str) -> Any:
        try:
            change = to_uuid(change_id, "ach")
        except ApiError:
            raise _change_not_found() from None
        columns = ", ".join(f"h.{c.strip()}" for c in _CHANGE_COLUMNS.split(","))
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT {columns}, c.user_id, c.run_id FROM {SCHEMA}.changes h "
                        f"JOIN {SCHEMA}.conversations c ON c.tenant_id = h.tenant_id "
                        "AND c.id = h.conversation_id WHERE h.id = :id"
                    ),
                    {"id": change},
                )
            ).first()
        if row is None:
            raise _change_not_found()
        return row

    async def _reversing_body(
        self, ctx: TenantContext, call: ReversingCall, revision: int
    ) -> dict[str, Any]:
        """The body the reversing call sends: the stored one, or, for a draft edit reference, the
        replaced values M8 kept for the edit that left ``revision`` (read under the user's own
        session). An edit M8 no longer has, or one that is not the recorded edit, is not
        undoable."""
        reference = undo.draft_edit_reference(call)
        if reference is None:
            return dict(call.body)
        revision_before, fields = reference
        kept = await self._targets.draft_edit(ctx, call.target_id, revision)
        if kept is None:
            raise _not_undoable()
        kept_before, kept_fields, values = kept
        if (
            kept_before != revision_before
            or tuple(sorted(kept_fields)) != tuple(sorted(fields))
            or set(values) != set(fields)
        ):
            raise _not_undoable()
        return {field: values[field] for field in sorted(fields)}

    @staticmethod
    async def _set_state(conn: AsyncConnection, row: Any, state: str) -> Any:
        """Move the locked, applied change to ``state`` in ``conn``'s transaction."""
        return (
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.changes SET state = :state "
                    "WHERE id = :id AND state = 'applied' "
                    f"RETURNING {_CHANGE_COLUMNS}"
                ),
                {"id": row.id, "state": state},
            )
        ).one()

    # --- onboarding --------------------------------------------------------------------------

    async def get_profile(self, ctx: TenantContext) -> OnboardingProfile:
        _admit("get_profile", ctx)
        await self._authorizer.authorize(ctx, READ)
        who = await self._user(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT {_PROFILE_COLUMNS} FROM {SCHEMA}.onboarding_profiles "
                        "WHERE user_id = :u"
                    ),
                    {"u": who.user_id},
                )
            ).first()
        return OnboardingProfile(user_id=str(who.user_id)) if row is None else _profile(row)

    async def _profile_owner(self, ctx: TenantContext) -> str:
        """Whose profile a save writes: a session's user, or the user of the conversation whose
        own run calls (the onboarding tool), and never another."""
        if ctx.credential != "run":
            await self._authorizer.authorize(ctx, PROFILE)
            return str((await self._user(ctx)).user_id)
        run = (await self._authorizer.thread_principal(ctx)).run_id
        if run is None:
            raise ApiError("auth.forbidden", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT {_CONVERSATION_COLUMNS} FROM {SCHEMA}.conversations "
                        "WHERE run_id = :run"
                    ),
                    {"run": run},
                )
            ).first()
        if row is None:
            raise ApiError("auth.forbidden", status=403)
        await self._authorizer.authorize(ctx, PROFILE, _target(row))
        return str(row.user_id)

    async def save_profile(
        self, ctx: TenantContext, profile: OnboardingProfileIn
    ) -> OnboardingProfile:
        """Kept per (tenant, user). ``question_asked`` counts one question and refuses a sixth,
        writing nothing (Gaps 7). A save without it that sets an answer, or ``skipped``, ends the
        wizard; ``assistant.onboarding.completed`` is emitted once, on the first.

        ``suggestion`` (contract M15, amended 2026-11-27, OpenAgenticFramework#569), in the
        contract's order: a skip clears it, whatever else the save carries; a ``question_asked``
        save without a skip may not carry it (``request.validation``) and leaves it; a save that
        completes the wizard sets it, null when absent, so a repeat onboarding does not keep one
        made from older answers; a save of it alone sets it and completes nothing."""
        _admit("save_profile", ctx)
        sent = profile.model_fields_set
        # A skip wins first: recorded whatever else the save carries, and its ``question_asked``
        # counts nothing, so neither this refusal nor the question limit can refuse it.
        counted = profile.question_asked and profile.skipped is not True
        if counted and "suggestion" in sent:
            # A question counted is not the end of the wizard, so it carries no suggestion.
            raise ApiError("request.validation", status=422, details={"field": "suggestion"})
        user = await self._profile_owner(ctx)
        answers = {k: getattr(profile, k) for k in _ANSWERS if k in sent}
        skipped = profile.skipped if "skipped" in sent else None
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.onboarding_profiles (tenant_id, user_id) "
                    "VALUES (:t, :u) ON CONFLICT (tenant_id, user_id) DO NOTHING"
                ),
                {"t": _ten(ctx), "u": user},
            )
            current = (
                await conn.execute(
                    text(
                        f"SELECT {_PROFILE_COLUMNS} FROM {SCHEMA}.onboarding_profiles "
                        "WHERE user_id = :u FOR UPDATE"
                    ),
                    {"u": user},
                )
            ).one()
            asked = int(current.questions_asked)
            if counted:
                if asked >= MAX_ONBOARDING_QUESTIONS:
                    raise ApiError("assistant.onboarding_question_limit", status=409)
                asked += 1
            completes = skipped is True or (
                not counted and any(v is not None for v in answers.values())
            )
            values: dict[str, Any] = {
                "u": user,
                "asked": asked,
                "completed": bool(current.completed or completes),
                "skipped": bool(current.skipped if skipped is None else skipped),
            }
            assignments = [
                "questions_asked = :asked",
                "completed = :completed",
                "skipped = :skipped",
                "updated_at = now()",
            ]
            if completes:
                # Only a completing save: it is what ends an onboarding conversation
                # (``_ENDED``; oaf-orchestrator#147). A question counted leaves it alone.
                assignments.append("completed_at = now()")
            for name, value in answers.items():
                assignments.append(f"{name} = :{name}")
                values[name] = value
            writes_suggestion = skipped is True or (
                not counted and (completes or "suggestion" in sent)
            )
            if writes_suggestion:
                kept = None if skipped is True else profile.suggestion
                assignments.append("suggestion = CAST(:suggestion AS jsonb)")
                values["suggestion"] = None if kept is None else _json(kept.model_dump())
            row = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.onboarding_profiles SET {', '.join(assignments)} "
                        f"WHERE user_id = :u RETURNING {_PROFILE_COLUMNS}"
                    ),
                    values,
                )
            ).one()
            saved = _profile(row)
            if saved.completed and not current.completed:
                await self._emit(
                    conn,
                    ctx,
                    events.ONBOARDING_COMPLETED,
                    events.onboarding_completed(user, saved.skipped, saved.questions_asked),
                )
            await self._record(
                ctx,
                "assistant.profile.saved",
                "onboarding_profile",
                user,
                {
                    # The field's name only, never its text, as for the answers.
                    "fields": sorted([*answers, *(["suggestion"] if writes_suggestion else [])]),
                    "question_asked": counted,
                    "questions_asked": saved.questions_asked,
                    "completed": saved.completed,
                    "skipped": saved.skipped,
                },
            )
        return saved


def _is_kickoff(seq: int, message: Message) -> bool:
    """The onboarding kickoff as the run stored it: the conversation's first turn, a user turn
    whose last text part is the kickoff's text (the engine puts the run's own input in front of
    it). Only the first turn, so a person who later types the same words is shown them."""
    if seq != 1 or message.role != "user" or not message.parts:
        return False
    last = message.parts[-1]
    return getattr(last, "type", None) == "text" and (getattr(last, "text", None) in _KICKOFF_TEXTS)


def _seq_after(params: PageParams, ctx: TenantContext) -> int:
    """The ``seq`` a turn cursor carries, or 0 for the first page; anything else is
    ``request.bad_cursor``, never a 500."""
    if params.cursor is None:
        return 0
    seq = decode_cursor(params.cursor, ctx).get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or not 0 <= seq < 2**62:
        raise ApiError("request.bad_cursor", status=400)
    return seq


class RunWorkflowsReader:
    """``run_workflows`` from M15's own rows, needing only the engine and M1's
    ``thread_principal``: what ``PostgresAssistant.run_workflows`` answers, and what the internal
    listener's M1 resolves when M9 re-asks the bound ``workflow.read`` for the assistant's
    ``get_step_items`` (oaf-kernel#241), where no ``PostgresAssistant`` is built."""

    def __init__(self, engine: AsyncEngine, authorizer: Authorizes) -> None:
        self._engine = engine
        self._authorizer = authorizer

    async def run_workflows(self, ctx: TenantContext) -> frozenset[str]:
        """Those the run's conversation recorded a ``createWorkflow`` change for, and its own
        target in ``change_workflow`` mode. The run is the one M1 resolves from the credential,
        never a value a request names; any other credential, and a run that is no
        conversation's, gets none."""
        if ctx.credential != "run":
            return frozenset()
        run = (await self._authorizer.thread_principal(ctx)).run_id
        if run is None:
            return frozenset()
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT id, mode, target_id FROM {SCHEMA}.conversations WHERE run_id = :r"
                    ),
                    {"r": run},
                )
            ).first()
            if row is None:
                return frozenset()
            created = (
                await conn.execute(
                    text(
                        f"SELECT target_id FROM {SCHEMA}.changes WHERE conversation_id = :c "
                        "AND operation_id = 'createWorkflow' AND target_kind = 'workflow'"
                    ),
                    {"c": row.id},
                )
            ).scalars()
            found = set(created)
        if row.mode == "change_workflow" and row.target_id is not None:
            found.add(row.target_id)
        return frozenset(found)

    async def build_mode(self, ctx: TenantContext) -> BuildMode | None:
        """The build mode of the conversation whose run is the credential in scope (2026-11-28,
        OpenAgenticFramework#628): ``build_agent`` or ``build_workflow``, else ``None``, never an
        error. The run is the one M1 resolves from the credential; nothing else of the
        conversation is read. M8's ``createWorkflow`` asks it."""
        if ctx.credential != "run":
            return None
        run = (await self._authorizer.thread_principal(ctx)).run_id
        if run is None:
            return None
        async with scoped_transaction(self._engine, ctx) as conn:
            mode = (
                await conn.execute(
                    text(f"SELECT mode FROM {SCHEMA}.conversations WHERE run_id = :r"),
                    {"r": run},
                )
            ).scalar()
        if mode == "build_agent":
            return "build_agent"
        if mode == "build_workflow":
            return "build_workflow"
        return None


# --- the definition M9 reads at a claim (amended 2026-11-20, glue#377) --------------------------

#: The pin M9 records for an assistant run (``<kind>:<id>:<version>``), up to the version.
_ASSISTANT_PIN = f"assistant:{DEFINITION_ID}:"
#: How long a definition read waits for the conversation to name its run. ``start_conversation``
#: links the run id to the row right after M9's ``start_run`` answers, and the run is claimable
#: from M9's commit, so a worker can claim it -- and ask for its definition -- inside that gap.
_LINK_WAIT_S = 5.0
_LINK_POLL_S = 0.2


def _forbidden() -> ApiError:
    return ApiError("auth.forbidden", status=403)


async def read_definition(
    engine: AsyncEngine,
    authorizer: Authorizes,
    ctx: TenantContext,
    run_id: str,
    *,
    link_wait_s: float = _LINK_WAIT_S,
    roles: MemberRoles | None = None,
    targets: Targets | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ServedDefinition:
    """``M15.get_assistant_definition(ctx, run_id)``: the frozen definition of the assistant run
    ``run_id``, for M9 at every claim of that run, under that run's own credential.

    * **Only the run's own credential.** A credential of another kind is refused as every ``run``
      only operation here refuses it. ``run_id`` is compared with the credential's own run as M1
      derives it from the database, before anything about ``run_id`` is read, so another run's
      credential and an id that does not exist both answer ``auth.forbidden``.
    * **Only an assistant run.** The credential's recorded pin (M1's run scope) says which kind of
      run it is: any other kind is ``assistant.not_assistant_run``.
    * **The provider recorded at start** (R22): the conversation row's model, written by the same
      ``start_conversation`` that handed it to M9 for the run's scope. A conversation from before
      that column has none, and its run never had a box; it answers ``auth.forbidden``, never a
      model read from M4 now.
    * **The ``oaf/assistant`` copy fixed at the first definition** (oaf-api#556): the run's first
      definition pins every package tool to the newest stored copy and writes those pins to the
      conversation row once (``tool_pins IS NULL``); every later definition of the run answers
      them unchanged, even after a newer copy is installed. With no copy stored, or a copy whose
      manifest lacks one of the tools, the answer is ``platform.unavailable`` and nothing is
      fixed, so the same run is pinned once a copy is stored.
    * **An onboarding conversation ends with its profile** (amended 2026-11-26,
      oaf-orchestrator#147): once a save completed the person's profile at or after the
      conversation's start (``completed_at``, written only by a completing save), the read answers
      ``assistant.conversation_closed``. M9 reads it at
      idle and ends the run, so an onboarding run never holds a worker after the wizard. A repeat
      onboarding on a profile completed before it started is served until it completes again.
    """
    if ctx.credential != "run":
        raise ApiError("auth.credential_kind_not_accepted", status=403)
    who = await authorizer.thread_principal(ctx)
    if who.run_id is None or who.run_id != run_id:
        raise _forbidden()
    if not (who.run_version_ref or "").startswith(_ASSISTANT_PIN):
        if who.run_version_ref is None:
            raise _forbidden()
        raise ApiError("assistant.not_assistant_run", status=409)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + link_wait_s
    while True:
        async with scoped_transaction(engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT c.id, c.provider_id, c.model_name, c.tool_pins, c.target_id, "
                        f"c.mode, c.user_id, c.build_without_asking_at, c.closed_reason, "
                        f"{_ENDED} AS onboarded "
                        f"FROM {SCHEMA}.conversations AS c WHERE c.run_id = :run"
                    ),
                    {"run": run_id},
                )
            ).first()
        if row is not None or loop.time() >= deadline:
            break
        await asyncio.sleep(_LINK_POLL_S)
    if row is None or row.provider_id is None or row.model_name is None:
        raise _forbidden()
    if row.onboarded or row.closed_reason == "discarded":
        # The wizard is done (amended 2026-11-26, oaf-orchestrator#147): M9 asks once the run is
        # idle, so the turn that completed the profile is already stored, and ends the run. A
        # discarded conversation's run ends the same way (OpenAgenticFramework#664).
        raise ApiError("assistant.conversation_closed", status=409)
    pins = row.tool_pins
    if pins is None:
        pins = await _fix_tool_pins(engine, ctx, row.id)
    served = served_definition(
        from_uuid(row.id, "asc"),
        ModelRef(provider_id=row.provider_id, model_name=row.model_name),
        [ToolPin.model_validate(pin) for pin in _json_list(pins)],
        # The person's interface language (OpenAgenticFramework#611), read now like the waivers
        # below: the prompt of that language alone, naming it for the replies before the person
        # has written anything.
        await read_member_language(roles, ctx, str(row.user_id)),
    )
    # **Act without asking** (OpenAgenticFramework#572): read now, at every call, never frozen
    # with the run, so turning it off reaches this run's next call.
    # Its 24 hours are counted here too (amended 2026-12-02): this read never writes, it only
    # answers absent once they have ended, whether or not a settings read has recorded the end.
    # The clock is read inside, once the setting has been read, never before.
    waiver = await _act_without_asking(
        engine, roles, ctx, row.id, row.target_id, clock or (lambda: datetime.now(UTC))
    )
    if waiver is not None:
        served = served.model_copy(update={"act_without_asking": waiver})
    # **A first build** (OpenAgenticFramework#591): read now too, at every call.
    build = await _build_waiver(engine, roles, targets, ctx, row)
    if build is not None:
        served = served.model_copy(update={"build_waiver": build})
    # **Changing without asking** (OpenAgenticFramework#634): read now too, at every call.
    change = await _change_waiver(authorizer, roles, targets, ctx, row)
    return served if change is None else served.model_copy(update={"change_waiver": change})


def _publish_of(mode: str, target_id: Any) -> tuple[str, Target]:
    """The publish action of a change conversation's target, and the target as M1 takes it."""
    kind = "agent" if mode == "change_agent" else "workflow"
    return f"{kind}.publish", Target(ref=TargetRef(kind=kind, id=str(target_id)))


async def _change_waiver(
    authorizer: Any,
    roles: MemberRoles | None,
    targets: Targets | None,
    ctx: TenantContext,
    conversation: Any,
) -> ChangeWaiver | None:
    """A change conversation's *Change and publish without asking* while on
    (OpenAgenticFramework#634): its user, its one target and that target's kind. ``None`` outside
    the two change modes, while the switch is off, while the user is not builder+ or may no longer
    publish the target (M1's ``user_may``, the user's own permission now), and for a target the
    owning module cannot read: every card is then raised as before."""
    if conversation.mode not in CHANGE_MODES or conversation.build_without_asking_at is None:
        return None
    target_id = conversation.target_id
    kind: Literal["agent", "workflow"] = (
        "agent" if conversation.mode == "change_agent" else "workflow"
    )
    if not isinstance(target_id, str) or not target_id.startswith(
        "agt_" if kind == "agent" else "wf_"
    ):
        return None
    user_may = getattr(authorizer, "user_may", None)
    if targets is None or user_may is None:
        return None
    if not await _still_builder(roles, ctx, conversation.user_id):
        return None
    try:
        readable = await targets.revision(ctx, kind, target_id)
    except ApiError:
        readable = None
    if readable is None:
        return None
    action, target = _publish_of(conversation.mode, target_id)
    try:
        allowed = await user_may(ctx, str(conversation.user_id), action, target)
    except ApiError:
        allowed = False
    if allowed is not True:
        return None
    return ChangeWaiver(
        owner=conversation.user_id,
        target_kind=kind,
        target_id=target_id,
        without_asking_at=conversation.build_without_asking_at,
    )


async def read_member_language(
    roles: MemberRoles | None, ctx: TenantContext, user: str
) -> Language | None:
    """``user``'s interface language from M1's directory (``users.language``, which the UI shows
    itself in), or ``None`` when there is no directory, the read is refused, or the value is
    neither ``en`` nor ``es``. ``None`` serves what every run got before OpenAgenticFramework#611:
    the ``en`` prompt and a kickoff that names no language, never a language guessed for them."""
    if roles is None:
        return None
    try:
        found = await roles.describe_users(ctx, [user])
    except ApiError:
        return None
    for member in found:
        if getattr(member, "user_id", None) == user:
            return member_language(getattr(member, "language", None))
    return None


async def _still_builder(roles: MemberRoles | None, ctx: TenantContext, user: str) -> bool:
    """Whether ``user`` is still a member with role builder or higher. No directory, or any
    refusal reading it, is a no: the waiver fails closed."""
    if roles is None:
        return False
    try:
        found = await roles.describe_users(ctx, [user])
    except ApiError:
        return False
    return any(
        getattr(m, "user_id", None) == user
        and getattr(m, "role", None) in ("builder", "admin", "owner")
        for m in found
    )


async def _build_waiver(
    engine: AsyncEngine,
    roles: MemberRoles | None,
    targets: Targets | None,
    ctx: TenantContext,
    conversation: Any,
) -> BuildWaiver | None:
    """A build conversation's facts for M9 (OpenAgenticFramework#591): the conversation's user,
    the agents and workflows its run created (its recorded creates, derived from the audit, never a
    target it was handed), those of them never published, and the switch. ``None`` outside the two
    build modes, while the user is not builder+, or without the owning modules to ask: every card
    is then raised as before. A target the owning module cannot answer for is left out of
    ``unpublished``, never assumed unpublished."""
    if conversation.mode not in BUILD_MODES or targets is None:
        return None
    if not await _still_builder(roles, ctx, conversation.user_id):
        return None
    async with scoped_transaction(engine, ctx) as conn:
        created_rows = (
            await conn.execute(
                text(
                    f"SELECT DISTINCT target_kind, target_id FROM {SCHEMA}.changes "
                    "WHERE tenant_id = :t AND conversation_id = :c "
                    "AND operation_id IN ('createAgent', 'createWorkflow')"
                ),
                {"t": _ten(ctx), "c": conversation.id},
            )
        ).all()
    created = sorted({r.target_id for r in created_rows})
    unpublished: list[str] = []
    for r in sorted(created_rows, key=lambda x: x.target_id):
        if r.target_id in unpublished:
            continue
        try:
            ever = await targets.ever_published(ctx, r.target_kind, r.target_id)
        except ApiError:
            ever = None
        if ever is False:
            unpublished.append(r.target_id)
    return BuildWaiver(
        owner=conversation.user_id,
        created=created,
        unpublished=unpublished,
        without_asking_at=conversation.build_without_asking_at,
    )


async def _settings_row(conn: AsyncConnection, ctx: TenantContext, *, lock: bool) -> Any:
    """The tenant's settings row, or ``None``: read under the tenant's wall **and** an explicit
    tenant filter."""
    return (
        await conn.execute(
            text(
                "SELECT act_without_asking, changed_by, changed_at "
                f"FROM {SCHEMA}.workspace_settings WHERE tenant_id = :t"
                + (" FOR UPDATE" if lock else "")
            ),
            {"t": _ten(ctx)},
        )
    ).first()


async def _still_admin(roles: MemberRoles | None, ctx: TenantContext, user: str) -> bool:
    """Whether ``user`` is still a member with role admin or higher. No directory, or any refusal
    reading it, is a no: the setting fails closed."""
    if roles is None:
        return False
    try:
        found = await roles.describe_users(ctx, [user])
    except ApiError:
        return False
    return any(
        getattr(m, "user_id", None) == user and getattr(m, "role", None) in ("admin", "owner")
        for m in found
    )


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


def _ends_at(row: Any) -> datetime | None:
    """When a stored *on* switches itself off: its turn-on ``changed_at`` (a write of the value it
    already has records nothing, so while on that is when it was turned on) plus
    ``ACT_WITHOUT_ASKING_LIFETIME`` (amended 2026-12-02, OpenAgenticFramework#572)."""
    if row is None or not row.act_without_asking or row.changed_at is None:
        return None
    return _utc(row.changed_at) + ACT_WITHOUT_ASKING_LIFETIME


def _ended(row: Any, now: datetime) -> bool:
    """Stored on, and its 24 hours are over: the end is due to be recorded."""
    ends_at = _ends_at(row)
    return ends_at is not None and now >= ends_at


async def _effective(
    roles: MemberRoles | None, ctx: TenantContext, row: Any, now: datetime
) -> AssistantSettings:
    """The one computation every read uses: on only while stored on, before its end, and its
    changer still admin+. ``ends_at`` only while on."""
    if row is None:
        return AssistantSettings()
    ends_at = _ends_at(row)
    on = ends_at is not None and now < ends_at and await _still_admin(roles, ctx, row.changed_by)
    return AssistantSettings(
        act_without_asking=on,
        changed_by=row.changed_by,
        changed_at=None if row.changed_at is None else _utc(row.changed_at),
        ends_at=ends_at if on else None,
    )


async def _act_without_asking(
    engine: AsyncEngine,
    roles: MemberRoles | None,
    ctx: TenantContext,
    conversation: Any,
    target_id: str | None,
    clock: Callable[[], datetime],
) -> ActWithoutAsking | None:
    """The setting for this conversation's run while it is effectively on: who turned it on and
    when, and the conversation's own targets -- the agents and workflows its run created (its
    recorded ``createAgent`` / ``createWorkflow`` changes) plus its own target. Read under the
    tenant's wall and an explicit tenant filter."""
    async with scoped_transaction(engine, ctx) as conn:
        row = await _settings_row(conn, ctx, lock=False)
        # The time once the row is read: a read that waited (a lock, a busy pool) while the 24
        # hours ran out answers it absent, as a settings read would.
        now = clock()
        ends_at = _ends_at(row)
        if ends_at is None or now >= ends_at:
            return None
        created = (
            await conn.execute(
                text(
                    f"SELECT DISTINCT target_id FROM {SCHEMA}.changes WHERE tenant_id = :t "
                    "AND conversation_id = :c AND operation_id IN ('createAgent', 'createWorkflow')"
                ),
                {"t": _ten(ctx), "c": conversation},
            )
        ).scalars()
        targets = set(created)
    if not await _still_admin(roles, ctx, row.changed_by):
        return None
    if target_id:
        targets.add(target_id)
    return ActWithoutAsking(
        enabled_by=row.changed_by, enabled_at=row.changed_at, targets=sorted(targets)
    )


class AssistantRunPackagePins:
    """The packages an assistant run's box may mount (oaf-api#559): the ``oaf/assistant`` copy its
    ``tool_pins`` name, fixed on its conversation row by the run's first definition
    (``read_definition``), for M5's ``package_mounts`` and M18's package objects.

    An assistant run's credential resolves to the user it acts for, so M5 cannot take its run from
    ``ctx.actor`` and M9's ``get_run_pins`` refuses it as another run. The run is the one M1's run
    scope records for the credential (``thread_principal``), read from the database:

    * a credential of another kind, or a ``run`` credential whose scope is not an assistant run's
      (an agent run, or any other run acting for a user), is ``auth.credential_kind_not_accepted``;
    * the pins are those of the credential's own conversation only, so another run's ``tool_pins``
      are never read;
    * a run whose pins are not fixed yet (no conversation names it, or ``tool_pins`` is still
      ``NULL``) is ``platform.unavailable``: the claim fixes them before any box starts, so this is
      the two services disagreeing, never "the run pins nothing".
    """

    def __init__(self, engine: AsyncEngine, authorizer: Authorizes) -> None:
        self._engine = engine
        self._authorizer = authorizer

    async def packages(self, ctx: TenantContext) -> list[PackagePin]:
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        who = await self._authorizer.thread_principal(ctx)
        if who.run_id is None or not (who.run_version_ref or "").startswith(_ASSISTANT_PIN):
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            fixed = (
                await conn.execute(
                    text(f"SELECT tool_pins FROM {SCHEMA}.conversations WHERE run_id = :run"),
                    {"run": who.run_id},
                )
            ).scalar_one_or_none()
        if fixed is None:
            raise ApiError("platform.unavailable", status=503)
        packages: dict[tuple[str, str, str], PackagePin] = {}
        for raw in _json_list(fixed):
            pin = ToolPin.model_validate(raw)
            if pin.package is None or pin.package_version is None or not pin.identity_digest:
                # ``_fix_tool_pins`` writes package tools only; a row holding anything else was
                # not written by it, and is not read as "fewer pins".
                raise ApiError("platform.internal", status=500)
            key = (pin.package, pin.package_version, pin.identity_digest)
            packages.setdefault(
                key,
                PackagePin(
                    package=pin.package,
                    version=pin.package_version,
                    identity_digest=pin.identity_digest,
                ),
            )
        return list(packages.values())


def _json_list(value: Any) -> list[Any]:
    loaded = json.loads(value) if isinstance(value, str) else value
    if not isinstance(loaded, list):
        raise ApiError("platform.internal", status=500)
    return loaded


async def _fix_tool_pins(engine: AsyncEngine, ctx: TenantContext, conversation: Any) -> Any:
    """Pin the run's package tools to the newest stored ``oaf/assistant`` copy and write them to
    the conversation once. Two first definitions racing: the second's write matches no row, and
    both answer the pins that were written."""
    async with scoped_transaction(engine, ctx) as conn:
        stored = await newest_platform_package(conn, ASSISTANT_PACKAGE)
        if stored is None:
            raise ApiError("platform.unavailable", status=503)
        pins = pin_package_tools(stored.version, stored.identity_digest, stored.tools)
        body = json.dumps([pin.model_dump(mode="json") for pin in pins])
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.conversations SET tool_pins = CAST(:p AS jsonb) "
                "WHERE id = :c AND tool_pins IS NULL"
            ),
            {"p": body, "c": conversation},
        )
        fixed = (
            await conn.execute(
                text(f"SELECT tool_pins FROM {SCHEMA}.conversations WHERE id = :c"),
                {"c": conversation},
            )
        ).scalar_one()
    return fixed
