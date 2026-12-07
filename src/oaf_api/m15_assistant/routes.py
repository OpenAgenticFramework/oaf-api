# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's public routes (contract M15 section 3). The paths, methods and operationIds are that
table's; nothing here invents one.

**No request names a tenant or a user.** Every handler acts in the tenant the resolver derived from
the credential, and as the user it names: the profile is the caller's own, and a conversation is
reached by its id inside the tenant, so M15 adds no entry to the tenant-naming allowlist.

``undoAssistantChange`` (oaf-api#53) takes no body: the change names everything, and the
reversing call is the one M15 derived when it recorded it.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m15_assistant import (
    Accepted,
    AssistantSettings,
    AssistantSettingsIn,
    AssistantStatus,
    BuildMode,
    Change,
    ChangeIn,
    Conversation,
    ConversationSettingsIn,
    Mode,
    OnboardingProfile,
    OnboardingProfileIn,
)
from oaf_kernel.pagination import PageParams, page_params

from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m15_assistant.service import PostgresAssistant
from oaf_api.m15_assistant.types import (
    AppendTurnsRequest,
    AssistantBuildList,
    ChangePage,
    ConversationPage,
    CreateConversationRequest,
    SendMessageRequest,
    TurnPage,
)

__all__ = ["assistant_router", "install_assistant"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
ConversationIdPath = Annotated[str, Path(max_length=80)]
ChangeIdPath = Annotated[str, Path(max_length=80)]


def assistant_router(assistant: PostgresAssistant) -> APIRouter:
    """M15's routes, mounted under ``/v1``."""
    router = APIRouter(tags=["assistant"])

    @router.get(
        "/assistant/status", operation_id="getAssistantStatus", response_model=AssistantStatus
    )
    async def get_assistant_status(ctx: Ctx) -> AssistantStatus:
        """``needs_provider``, ``model_cannot_use_tools`` (naming the model) or ``ready``."""
        return await assistant.status(ctx)

    @router.get(
        "/assistant/settings",
        operation_id="getAssistantSettings",
        response_model=AssistantSettings,
    )
    async def get_assistant_settings(ctx: Ctx) -> AssistantSettings:
        """The workspace's assistant settings as they act now (OpenAgenticFramework#572): *act
        without asking* reads off once the admin who turned it on is no longer one."""
        return await assistant.get_settings(ctx)

    @router.put(
        "/assistant/settings",
        operation_id="updateAssistantSettings",
        response_model=AssistantSettings,
    )
    async def update_assistant_settings(ctx: Ctx, body: AssistantSettingsIn) -> AssistantSettings:
        """Admin+, signed in (a session) only: turns *act without asking* on or off; every change
        is audited (OpenAgenticFramework#572)."""
        return await assistant.update_settings(ctx, body)

    @router.put(
        "/assistant/conversations/{conversation_id}/settings",
        operation_id="updateAssistantConversationSettings",
        response_model=Conversation,
    )
    async def update_assistant_conversation_settings(
        ctx: Ctx, conversation_id: str, body: ConversationSettingsIn
    ) -> Conversation:
        """*Build and publish without asking* for this build only: the conversation's own user,
        signed in, builder+; never in a change, explain or onboarding conversation. Every change is
        audited (OpenAgenticFramework#591)."""
        return await assistant.update_conversation_settings(ctx, conversation_id, body)

    @router.get(
        "/assistant/profile", operation_id="getOnboardingProfile", response_model=OnboardingProfile
    )
    async def get_onboarding_profile(ctx: Ctx) -> OnboardingProfile:
        return await assistant.get_profile(ctx)

    @router.put(
        "/assistant/profile",
        operation_id="saveOnboardingProfile",
        response_model=OnboardingProfile,
    )
    async def save_onboarding_profile(ctx: Ctx, body: OnboardingProfileIn) -> OnboardingProfile:
        """The caller's own profile, or, from the onboarding tool, the profile of the user whose
        conversation's run calls. ``question_asked`` counts one question; a sixth is
        ``assistant.onboarding_question_limit`` and writes nothing."""
        return await assistant.save_profile(ctx, body)

    @router.post(
        "/assistant/conversations",
        operation_id="createAssistantConversation",
        response_model=Conversation,
        status_code=201,
    )
    async def create_assistant_conversation(
        ctx: Ctx, body: CreateConversationRequest
    ) -> Conversation:
        """Opens a conversation and its long-lived assistant run; its ``run_id`` is the live log
        pane's."""
        return await assistant.start_conversation(ctx, body.mode, body.target_id)

    @router.get(
        "/assistant/conversations",
        operation_id="listAssistantConversations",
        response_model=ConversationPage,
    )
    async def list_assistant_conversations(
        ctx: Ctx, params: Params, mode: Annotated[Mode | None, Query()] = None
    ) -> ConversationPage:
        page = await assistant.list_conversations(ctx, mode, params)
        return ConversationPage(items=page.items, next_cursor=page.next_cursor)

    @router.get(
        "/assistant/builds",
        operation_id="listAssistantBuilds",
        response_model=AssistantBuildList,
    )
    async def list_assistant_builds(
        ctx: Ctx, mode: Annotated[BuildMode | None, Query()] = None
    ) -> AssistantBuildList:
        """The caller's builds in progress (OpenAgenticFramework#664), at most 20: an open build
        with a draft it created that was never published, or one that created nothing and waits on
        the person (an open card, or the assistant's unanswered question)."""
        return AssistantBuildList(items=await assistant.list_builds(ctx, mode))

    @router.post(
        "/assistant/conversations/{conversation_id}/discard",
        operation_id="discardAssistantConversation",
        response_model=Conversation,
    )
    async def discard_assistant_conversation(
        ctx: Ctx, conversation_id: ConversationIdPath
    ) -> Conversation:
        """The conversation's own user closes it. Its draft is left as it is; a conversation
        already closed is answered as it is."""
        return await assistant.discard(ctx, conversation_id)

    @router.get(
        "/assistant/conversations/{conversation_id}",
        operation_id="getAssistantConversation",
        response_model=Conversation,
    )
    async def get_assistant_conversation(
        ctx: Ctx, conversation_id: ConversationIdPath
    ) -> Conversation:
        return await assistant.get_conversation(ctx, conversation_id)

    @router.post(
        "/assistant/conversations/{conversation_id}/messages",
        operation_id="sendAssistantMessage",
        response_model=Accepted,
        status_code=202,
    )
    async def send_assistant_message(
        ctx: Ctx, conversation_id: ConversationIdPath, body: SendMessageRequest
    ) -> Accepted:
        """Queued as the run's next input; the answer is its sequence number."""
        return await assistant.send_message(ctx, conversation_id, body.text)

    @router.get(
        "/assistant/conversations/{conversation_id}/turns",
        operation_id="listAssistantTurns",
        response_model=TurnPage,
    )
    async def list_assistant_turns(
        ctx: Ctx, conversation_id: ConversationIdPath, params: Params
    ) -> TurnPage:
        """The conversation, tool calls included, oldest first: for its user, a tenant admin,
        or its own run."""
        page = await assistant.list_turns(ctx, conversation_id, params)
        return TurnPage(items=page.items, next_cursor=page.next_cursor)

    @router.post(
        "/assistant/conversations/{conversation_id}/turns",
        operation_id="appendAssistantTurns",
        status_code=204,
    )
    async def append_assistant_turns(
        ctx: Ctx, conversation_id: ConversationIdPath, body: AppendTurnsRequest
    ) -> Response:
        """The conversation's own run only: its memory writes."""
        run_id = await assistant.credential_run(ctx)
        await assistant.append_turns(ctx, conversation_id, run_id, body.turns)
        return Response(status_code=204)

    @router.post(
        "/assistant/conversations/{conversation_id}/changes",
        operation_id="recordAssistantChange",
        response_model=Change,
        status_code=201,
    )
    async def record_assistant_change(
        ctx: Ctx, conversation_id: ConversationIdPath, body: ChangeIn
    ) -> Change:
        """The conversation's own run only: a reference to the forward call it just made. The
        reversal is derived here from that call's audit entry; the request cannot carry one."""
        return await assistant.record_change(ctx, conversation_id, body)

    @router.get(
        "/assistant/changes", operation_id="listAssistantChanges", response_model=ChangePage
    )
    async def list_assistant_changes(
        ctx: Ctx,
        params: Params,
        conversation_id: Annotated[str | None, Query(max_length=80)] = None,
        target_id: Annotated[str | None, Query(max_length=80)] = None,
    ) -> ChangePage:
        page = await assistant.list_changes(ctx, conversation_id, target_id, params)
        return ChangePage(items=page.items, next_cursor=page.next_cursor)

    @router.post(
        "/assistant/changes/{change_id}/undo",
        operation_id="undoAssistantChange",
        response_model=Change,
    )
    async def undo_assistant_change(ctx: Ctx, change_id: ChangeIdPath) -> Change:
        """The conversation's user undoes one change the assistant made, by the reversing call
        M15 derived when it recorded it. ``assistant.change_superseded`` when the target changed
        since; ``assistant.change_not_undoable`` when it was undone already or cannot be."""
        return await assistant.undo(ctx, change_id)

    return router


def install_assistant(gateway: ApiGateway, assistant: PostgresAssistant) -> None:
    """Serve M15's routes through ``gateway``, which supplies the version prefix and the gate."""
    gateway.mount("m15_assistant", assistant_router(assistant))
