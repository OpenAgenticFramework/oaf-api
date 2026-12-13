# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's memory routes (contract M06 section 3, *Memory (6.6)*; oaf-api#50): threads, their
messages and an agent's notes. The paths, methods and operationIds are that table's.

``createThread`` opens a new UI chat; an API caller's thread is opened by ``startRun`` with a
``thread_key`` (M09). ``appendThreadMessages`` and ``saveAgentNote`` are a run's, called from its
box with its own credential: they reach only that run's own thread and its own agent. Who may read
what is ``PostgresMemory``'s, from the credential alone.

``readMemory`` and ``saveMemory`` (oaf-api#112) are a run's too and name no owner: they reach the
memory of the workflow or agent the run runs. ``listWorkflowMemory`` and ``clearWorkflowMemory`` are
a person's.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m06_agents import Note, Thread
from oaf_kernel.pagination import PageParams, page_params
from pydantic import Field

from oaf_api.m06_agents.memory import PostgresMemory
from oaf_api.m06_agents.types import (
    AppendThreadMessagesRequest,
    MemoryKey,
    NotePage,
    RememberedText,
    SaveAgentNoteRequest,
    SavedMemory,
    SaveMemoryRequest,
    ThreadMessagePage,
    ThreadPage,
    WorkflowMemory,
)

__all__ = ["memory_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
AgentIdPath = Annotated[str, Field(max_length=80)]
ThreadIdPath = Annotated[str, Field(max_length=80)]
NoteIdPath = Annotated[str, Field(max_length=80)]
WorkflowIdPath = Annotated[str, Field(max_length=80)]


def memory_router(memory: PostgresMemory) -> APIRouter:
    """The eleven memory operations, mounted under ``/v1``."""
    router = APIRouter(tags=["agents"])

    @router.post(
        "/agents/{agent_id}/threads",
        operation_id="createThread",
        response_model=Thread,
        status_code=201,
    )
    async def create_thread(ctx: Ctx, agent_id: AgentIdPath) -> Thread:
        """A new UI chat of the caller's with this agent; ``agent.memory_off`` when its current
        published version keeps no conversation."""
        return await memory.create_thread(ctx, agent_id)

    @router.get(
        "/agents/{agent_id}/threads",
        operation_id="listThreads",
        response_model=ThreadPage,
    )
    async def list_threads(ctx: Ctx, agent_id: AgentIdPath, params: Params) -> ThreadPage:
        """One agent's threads, newest first: the caller's own UI threads and the threads its API
        key created, or all of them for a workspace admin."""
        return await memory.list_threads(ctx, agent_id, params)

    @router.get(
        "/threads/{thread_id}/messages",
        operation_id="listThreadMessages",
        response_model=ThreadMessagePage,
    )
    async def list_thread_messages(
        ctx: Ctx, thread_id: ThreadIdPath, params: Params
    ) -> ThreadMessagePage:
        """One thread's messages, oldest first by ``seq``, tool work included: for its owner,
        read-only for a workspace admin, and for the run whose own thread it is. Anyone else gets
        ``thread.not_found``."""
        return await memory.list_thread_messages(ctx, thread_id, params)

    @router.post(
        "/threads/{thread_id}/messages",
        operation_id="appendThreadMessages",
        status_code=204,
    )
    async def append_thread_messages(
        ctx: Ctx, thread_id: ThreadIdPath, body: AppendThreadMessagesRequest
    ) -> Response:
        """A run's turns, tool calls and results included, appended to its own thread."""
        await memory.append_thread_messages(ctx, thread_id, body.messages)
        return Response(status_code=204)

    @router.get(
        "/agents/{agent_id}/notes",
        operation_id="listAgentNotes",
        response_model=NotePage,
    )
    async def list_agent_notes(
        ctx: Ctx,
        agent_id: AgentIdPath,
        params: Params,
        thread_id: Annotated[str | None, Query(max_length=80)] = None,
    ) -> NotePage:
        """An agent's notes, newest first, for whoever can see the agent; ``thread_id`` narrows
        them to one thread's."""
        return await memory.list_agent_notes(ctx, agent_id, thread_id, params)

    @router.post(
        "/agents/{agent_id}/notes",
        operation_id="saveAgentNote",
        response_model=Note,
        status_code=201,
    )
    async def save_agent_note(ctx: Ctx, agent_id: AgentIdPath, body: SaveAgentNoteRequest) -> Note:
        """A fact the run chose to keep; ``agent.notes_off`` when its agent keeps no notes."""
        return await memory.save_agent_note(ctx, agent_id, body.thread_id, body.text)

    @router.delete(
        "/agents/{agent_id}/notes/{note_id}",
        operation_id="deleteAgentNote",
        status_code=204,
    )
    async def delete_agent_note(ctx: Ctx, agent_id: AgentIdPath, note_id: NoteIdPath) -> Response:
        await memory.delete_agent_note(ctx, agent_id, note_id)
        return Response(status_code=204)

    @router.get("/memory", operation_id="readMemory", response_model=RememberedText)
    async def read_memory(ctx: Ctx, key: Annotated[MemoryKey, Query()]) -> RememberedText:
        """What this run's workflow or agent keeps under a key, from this run or an earlier one.
        For a run only. ``found`` is false when nothing is kept there."""
        return await memory.read_memory(ctx, key)

    @router.put("/memory", operation_id="saveMemory", response_model=SavedMemory)
    async def save_memory(ctx: Ctx, body: SaveMemoryRequest) -> SavedMemory:
        """Keep a text under a key for the next runs of this run's workflow or agent, in place of
        what was there. For a run only."""
        return await memory.save_memory(ctx, body.key, body.text)

    @router.get(
        "/workflows/{workflow_id}/memory",
        operation_id="listWorkflowMemory",
        response_model=WorkflowMemory,
    )
    async def list_workflow_memory(ctx: Ctx, workflow_id: WorkflowIdPath) -> WorkflowMemory:
        """Everything a workflow remembers between its runs, newest first."""
        return await memory.list_workflow_memory(ctx, workflow_id)

    @router.delete(
        "/workflows/{workflow_id}/memory", operation_id="clearWorkflowMemory", status_code=204
    )
    async def clear_workflow_memory(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        key: Annotated[MemoryKey | None, Query()] = None,
    ) -> Response:
        """Make a workflow forget one key, or everything when no key is given."""
        await memory.clear_workflow_memory(ctx, workflow_id, key)
        return Response(status_code=204)

    return router
