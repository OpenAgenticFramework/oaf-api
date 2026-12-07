# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's request bodies and page shapes (contract M15 section 3). The section 2 types themselves
(``Conversation``, ``Turn``, ``Change``, ``OnboardingProfile`` and the status union) are the
kernel's, used as they are; only what section 3 adds around them lives here."""

from typing import Annotated, Literal

from oaf_kernel.contracts.m15_assistant import Change, Conversation, Message, Mode, Turn
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

__all__ = [
    "AppendTurnsRequest",
    "AssistantBuild",
    "AssistantBuildList",
    "BuildDraft",
    "ChangePage",
    "ConversationPage",
    "CreateConversationRequest",
    "SendMessageRequest",
    "TurnPage",
]

_REQUEST = ConfigDict(extra="forbid", hide_input_in_errors=True)

#: The most turns one ``appendAssistantTurns`` call carries: one engine step's messages (the user's
#: input, the model's reply and the results of its tool calls) is a handful, so a bound well above
#: that keeps one request from holding a transaction open over an unbounded list.
MAX_TURNS_PER_APPEND = 100


class CreateConversationRequest(BaseModel):
    """``createAssistantConversation``: ``mode``, ``target_id?``."""

    model_config = _REQUEST

    mode: Mode
    target_id: Annotated[str | None, Field(default=None, min_length=1, max_length=80)]


class SendMessageRequest(BaseModel):
    """``sendAssistantMessage``: the user's text, the run's next input."""

    model_config = _REQUEST

    text: Annotated[str, Field(min_length=1, max_length=20_000)]


class AppendTurnsRequest(BaseModel):
    """``appendAssistantTurns``: the run's memory writes, in ADR 0001's neutral format. The run id
    is the credential's own, never a field: a run writes only its own conversation's turns."""

    model_config = _REQUEST

    turns: Annotated[list[Message], Field(min_length=1, max_length=MAX_TURNS_PER_APPEND)]


class ConversationPage(BaseModel):
    """``listAssistantConversations``: the caller's own conversations, newest first."""

    model_config = ConfigDict(title="AssistantConversationPage")

    items: list[Conversation]
    next_cursor: str | None = None


class BuildDraft(BaseModel):
    """The draft a build in progress would continue (OpenAgenticFramework#664)."""

    kind: Literal["agent", "workflow"]
    id: str
    name: str
    updated_at: AwareDatetime


class AssistantBuild(BaseModel):
    """One build in progress: its draft, or ``waiting`` on the person with nothing created yet."""

    conversation: Conversation
    draft: BuildDraft | None = None
    waiting: bool = False


class AssistantBuildList(BaseModel):
    """``listAssistantBuilds``: the caller's builds in progress, newest conversation first."""

    items: list[AssistantBuild]


class TurnPage(BaseModel):
    """``listAssistantTurns``: one conversation's turns, oldest first by ``seq``."""

    model_config = ConfigDict(title="AssistantTurnPage")

    items: list[Turn]
    next_cursor: str | None = None


class ChangePage(BaseModel):
    """``listAssistantChanges``: the undo log, newest first, each with ``undoable`` now."""

    model_config = ConfigDict(title="AssistantChangePage")

    items: list[Change]
    next_cursor: str | None = None
