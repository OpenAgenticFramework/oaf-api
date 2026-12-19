# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run operations ``oaf-orchestrator`` serves (M09 section 3), as the gateway forwards them.

Ruling R11: M12's gateway routes the public ``/v1/runs…`` paths to ``oaf-orchestrator``, applying
CORS, the auth-origin check and the rate limits first. They belong in the one ``openapi/v1.json``
(Ruling I3), so this router declares the method, path, operation id and body of each; its handlers
are never served, because the requests go to ``oaf-orchestrator``. When that repository publishes
its own document this declaration gives way to it, exactly as ``forwarded_runner`` will.

**What is declared.** Every phase 2 row of M09 section 3 (oaf-api#32): the thin slice's five
(``startRun``, ``listRuns``, ``getRun``, ``listRunEvents``, ``appendRunEvents``, 2026-11-08 slice
plan S3), then ``cancelRun``, ``listRunSteps``, the input and ledger operations,
``streamRunEvents`` (SSE), the pending actions, the run settings and the operator run caps; and
phase 4's ``submitPendingActionForm``, a person's answer to a form step; and the workspace's web
access setting, ``getWebAccess`` and ``updateWebAccess`` (OpenAgenticFramework#55). The
contract's two box rows marked *phase 4* (``getStepWork``, ``reportStepResult``) are left out. A
path under ``/v1/runs/`` that nothing declares is still forwarded, and ``oaf-orchestrator``
answers it.

**Where each goes** (``ORCHESTRATOR_FORWARDS``): the run and pending-action collections and
everything under them, ``/v1/settings/runs`` and ``/v1/settings/web-access``, for any signed-in
caller; the two operator run-cap
paths only for the installation operator with a recent second factor. The workspace one is a
templated exact path, never a prefix, because M2's own ``/v1/operator/workspaces/…`` routes are the
API's.

**Why the request bodies are written again here rather than imported.** The kernel's
``StartRunRequest`` and ``AppendEventsRequest`` are the *internal* call's shapes: the first carries
``idempotency_key`` (a header on the public route) and the second a ``run_id`` (the path's). The
public body is section 3's own column, so it is declared as that -- and ``extra="forbid"``, so a
misspelled field is a 422 and not a run started with a silently dropped setting.
"""

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Header, Query, Response
from oaf_kernel.contracts.m09_orchestrator import (
    DefinitionRef,
    HostScope,
    LedgerDecision,
    LedgerEntry,
    LedgerState,
    OperationOutcome,
    PendingAction,
    PendingActionCreate,
    PendingActionKind,
    PendingActionStatus,
    ProposedCall,
    Run,
    RunDefinitionKindFilter,
    RunEventIn,
    RunInputAck,
    RunStatus,
    RunSummary,
    Step,
    ToolPin,
    WebAccessMode,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import Page
from oaf_kernel.run_events import RunEvent
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

__all__ = [
    "ORCHESTRATOR_FORWARDS",
    "ORCHESTRATOR_OPERATIONS",
    "orchestrator_operations_router",
]

# (method, path under /v1, operationId), M09 section 3's own table: every phase 2 row, and
# phase 4's form answer.
ORCHESTRATOR_OPERATIONS: tuple[tuple[str, str, str], ...] = (
    ("POST", "/runs", "startRun"),
    ("GET", "/runs", "listRuns"),
    ("GET", "/runs/{run_id}", "getRun"),
    ("POST", "/runs/{run_id}/cancel", "cancelRun"),
    ("GET", "/runs/{run_id}/steps", "listRunSteps"),
    ("POST", "/runs/{run_id}/inputs", "sendRunInput"),
    ("GET", "/runs/{run_id}/inputs", "listRunInputs"),
    ("GET", "/runs/{run_id}/events", "listRunEvents"),
    ("GET", "/runs/{run_id}/events/stream", "streamRunEvents"),
    ("POST", "/runs/{run_id}/events", "appendRunEvents"),
    ("POST", "/runs/{run_id}/operations", "beginOperation"),
    ("GET", "/runs/{run_id}/operations", "listRunOperations"),
    ("PUT", "/runs/{run_id}/operations/{key}", "completeOperation"),
    ("GET", "/runs/{run_id}/operations/{key}", "getOperation"),
    ("POST", "/pending-actions", "createPendingAction"),
    ("GET", "/pending-actions", "listPendingActions"),
    ("GET", "/pending-actions/{action_id}", "getPendingAction"),
    ("POST", "/pending-actions/{action_id}/approve", "approvePendingAction"),
    ("POST", "/pending-actions/{action_id}/reject", "rejectPendingAction"),
    ("POST", "/pending-actions/{action_id}/submit", "submitPendingActionForm"),
    ("GET", "/settings/runs", "getRunSettings"),
    ("PUT", "/settings/runs", "updateRunSettings"),
    ("GET", "/settings/web-access", "getWebAccess"),
    ("PUT", "/settings/web-access", "updateWebAccess"),
    ("PUT", "/operator/workspaces/{workspace_id}/run-cap", "setWorkspaceRunCap"),
    ("PUT", "/operator/run-cap", "setDefaultRunCap"),
)

# What ``create_app`` forwards to ``OAF_ORCHESTRATOR_URL``, in front of what check, and for which
# methods: ``signed_in`` (``ApiGateway.signed_in_forward``) or ``operator``
# (``ApiGateway.operator_forward``, the operator with a recent second factor); ``None`` forwards
# every method. A trailing slash is "and below" to ``ApiGateway.forward``, so each collection is
# listed twice: ``POST /v1/runs`` is not below ``/v1/runs/``. The two run caps are ``PUT`` only,
# their one operation each, so no other method is routed to an operator path.
ORCHESTRATOR_FORWARDS: tuple[
    tuple[str, Literal["signed_in", "operator"], tuple[str, ...] | None], ...
] = (
    ("/v1/runs", "signed_in", None),
    ("/v1/runs/", "signed_in", None),
    ("/v1/pending-actions", "signed_in", None),
    ("/v1/pending-actions/", "signed_in", None),
    ("/v1/settings/runs", "signed_in", None),
    ("/v1/settings/web-access", "signed_in", None),
    ("/v1/operator/run-cap", "operator", ("PUT",)),
    ("/v1/operator/workspaces/{workspace_id}/run-cap", "operator", ("PUT",)),
)


class RunPage(Page[RunSummary]):
    """``listRuns``'s response.

    A named subclass with an explicit title, not ``Page[RunSummary]`` inline: FastAPI names a
    schema after its model class, a generic alias becomes ``Page_RunSummary_``, and the kernel's
    schema-name rule refuses that. A subclass adding no field is collapsed back onto the computed
    name, so the title is needed as well as the subclass (the same measurement M2's and M4's pages
    record).
    """

    model_config = ConfigDict(title="RunPage")


class StartRunBody(BaseModel):
    """``startRun``'s body, M09 section 3: ``{definition, input, test?, thread_key?,
    parent_run_id?, awaited?}``.

    ``input`` carries the user turn as ``input.message`` for an agent run (slice amendment S0-2);
    anything else in it is rendered as one JSON block, and an empty object is
    ``request.validation`` -- both decided by ``oaf-orchestrator``, which is why ``input`` is typed
    here as the open map the contract gives and not narrowed to ``{message: str}``.

    ``awaited`` belongs to the parent link and is accepted **only** beside ``parent_run_id``:
    ``oaf-orchestrator`` answers 400 ``request.validation`` on field ``awaited`` for a top-level
    run that carries it at all, whatever the value. So it is declared ``bool | None`` with no
    default, and the document ships none: a property with a default is typed as always-present by
    a generated client, which then sends ``awaited: false`` on every top-level run and has each
    one refused. The field is the caller's to send or leave out, never this document's to fill
    in, and the gateway forwards the body as bytes, so an absent field stays absent upstream.
    """

    model_config = ConfigDict(extra="forbid")

    definition: DefinitionRef
    input: dict[str, Any] = Field(default_factory=dict)
    test: bool = False
    thread_key: str | None = None
    parent_run_id: str | None = None
    awaited: bool | None = None


class AppendRunEventsBody(BaseModel):
    """``appendRunEvents``'s body: ``{fencing, events}``. The run is the path's, never the body's.

    Accepted from the run's own credential alone (M09 section 4), which ``oaf-orchestrator``
    checks: the gateway resolves the credential and forwards it.
    """

    model_config = ConfigDict(extra="forbid")

    fencing: int = Field(ge=0)
    events: list[RunEventIn]


class AppendedRunEvents(BaseModel):
    """``appendRunEvents``'s response: the events as they were written, with their ids and seqs."""

    model_config = ConfigDict(title="AppendedRunEvents")

    items: list[RunEvent]


class RunEventBatch(BaseModel):
    """``listRunEvents``'s response: ``{items, reset}``.

    ``reset`` is true when the cursor named another epoch, so the reader starts again rather than
    resuming (ADR 0015 rules 6-8). The kernel's ``EventBatch`` is the same shape; it is declared
    here under a name of this document's own so the public schema does not move the day the
    internal one gains a field.
    """

    model_config = ConfigDict(title="RunEventBatch")

    items: list[RunEvent]
    reset: bool = False


class CancelRunBody(BaseModel):
    """``cancelRun``'s body: ``{reason?}``."""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = None


class RunOperationPage(Page[LedgerEntry]):
    """``listRunOperations``'s response, ``Page[LedgerEntry]`` (oaf-kernel#253).

    **Summary-only, and that is the orchestrator's to enforce, not this door's.** The kernel's
    ``ListRunOperationsResponse`` carries a validator refusing any page whose row holds a ``result``
    or an ``error``, and oaf-orchestrator's query selects neither -- so a row's tool output never
    leaves its database. This model is the same ``LedgerEntry`` the item read returns, because the
    fields a resuming box needs to match its own calls by content are ``tool`` and ``args_digest``,
    which are metadata and are carried.

    A named subclass with an explicit title for the reason ``RunPage`` records: FastAPI names a
    schema after its model class, and a generic alias would become ``Page_LedgerEntry_``.
    """

    model_config = ConfigDict(title="RunOperationPage")


class RunStepPage(Page[Step]):
    """``listRunSteps``'s response, ``Page[Step]``: the kernel's ``Step`` row (M09 section 2,
    oaf-kernel#234), so the run view reads declared fields -- ``node_finished`` on the node row,
    ``port``, ``outputs``, ``skip_reason`` -- rather than an open object a rename would empty.
    Narrowing the open object to the model is additive for ``oasdiff``.
    """

    model_config = ConfigDict(title="RunStepPage")


class SendRunInputBody(BaseModel):
    """``sendRunInput``'s body: ``{payload}``, for a long-lived run's input queue (6.6)."""

    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any]


class RunInputItem(BaseModel):
    """One ``RunInput``: ``{seq, payload}``. Declared again under a name of its own because the
    kernel's schema-name rule refuses any component name ending in ``Input``."""

    model_config = ConfigDict(title="RunInputItem")

    seq: int
    payload: dict[str, Any]


class RunInputBatch(BaseModel):
    """``listRunInputs``'s response: ``{items:[RunInput]}``, read by the run's own credential."""

    model_config = ConfigDict(title="RunInputBatch")

    items: list[RunInputItem]


class BeginOperationBody(BaseModel):
    """``beginOperation``'s body: ``{step_id, item_index, tool, fencing, args_digest,
    proposed_call?}``. The run is the path's, never the body's (the kernel's ``OperationIntent``
    carries it).

    **``proposed_call`` (amended 2026-11-23, oaf-orchestrator#135).** The call the engine is asking
    to make, which M9 stores so a resumed box can run the one an approval was granted for instead
    of asking its model again -- a digest identifies arguments and cannot reproduce them.

    **This model is why the door had to change at all.** It re-declares the body rather than using
    the kernel's ``OperationIntent``, and it is ``extra="forbid"``, so a field the kernel and M9
    both knew would have been **refused here** -- every write/act call failing on its first write,
    for a reason in neither the engine nor the orchestrator. A door that re-declares a shape is
    invisible to anyone grepping for the contract type, which is how three repositories were
    enumerated and this one was not.
    """

    model_config = ConfigDict(extra="forbid")

    step_id: str
    item_index: int = Field(ge=0)
    tool: ToolPin
    fencing: int = Field(ge=1)
    args_digest: str
    proposed_call: ProposedCall | None = None


class CompleteOperationBody(BaseModel):
    """``completeOperation``'s body: ``{fencing, outcome:{state, result?, error?}}``."""

    model_config = ConfigDict(extra="forbid")

    fencing: int = Field(ge=1)
    outcome: OperationOutcome


class PendingActionPage(Page[PendingAction]):
    """``listPendingActions``'s response, ``Page[PendingAction]`` (named for the reason
    ``RunPage`` gives)."""

    model_config = ConfigDict(title="PendingActionPage")


class PendingActionComment(BaseModel):
    """``approvePendingAction`` and ``rejectPendingAction``'s body: ``{comment?}``."""

    model_config = ConfigDict(extra="forbid")

    comment: str | None = None


class PendingActionApproval(BaseModel):
    """``approvePendingAction``'s body: ``{comment?, host_scope?}`` (OpenAgenticFramework#55).

    Its own schema, so ``rejectPendingAction`` never advertises ``host_scope``."""

    model_config = ConfigDict(extra="forbid", title="PendingActionApproval")

    comment: str | None = None
    host_scope: HostScope | None = Field(
        default=None,
        description=(
            "Only when allowing a site on a `host_access` card: `once` allows it for this run "
            "(the default), `always` also saves the site on the agent, so its later runs may "
            "open it without asking. Anywhere else it is refused."
        ),
    )


class PendingActionSubmit(BaseModel):
    """``submitPendingActionForm``'s body: ``{values, comment?}``. The values are checked against
    the action's ``form_schema`` by ``oaf-orchestrator`` (``pending_action.form_invalid``)."""

    model_config = ConfigDict(extra="forbid")

    values: dict[str, Any]
    comment: str | None = None


class RunSettings(BaseModel):
    """``getRunSettings`` and ``updateRunSettings``: ``{retention_days}``.

    The range, 1 to 365 days, is ``oaf-orchestrator``'s to refuse with
    ``run_settings.retention_out_of_range`` (400); declaring it as a schema bound here would
    promise a 422 the caller never gets."""

    model_config = ConfigDict(extra="forbid", title="RunSettings")

    retention_days: int = Field(description="Days an ended run is kept, 1 to 365.")


class WebAccessSettings(BaseModel):
    """``getWebAccess`` and ``updateWebAccess`` (OpenAgenticFramework#55): which websites agents
    may open in this workspace. Changed by an admin's session; ``oaf-orchestrator`` decides."""

    model_config = ConfigDict(extra="forbid", title="WebAccessSettings")

    mode: WebAccessMode = Field(
        description=(
            "`any_public`: any public website, without asking. `ask`: the sites listed on each "
            "agent, and a new site pauses the run and asks a person. `listed_only`: only the "
            "sites listed on each agent; anything else is refused, and nobody is asked (a "
            "workspace that never chose reads this). `none`: no websites; connections with their "
            "own credentials still work. Private and internal addresses are always blocked."
        )
    )


class DefaultRunCap(BaseModel):
    """``setDefaultRunCap``: ``{cap}``, the installation default for each tenant's runs going at
    once (6.9). The range, 1 to 1,000, is refused upstream as ``run_settings.cap_out_of_range``."""

    model_config = ConfigDict(extra="forbid", title="DefaultRunCap")

    cap: int = Field(description="Runs going at once per tenant, 1 to 1,000.")


class WorkspaceRunCap(BaseModel):
    """``setWorkspaceRunCap``: ``{cap | null}``; null puts the tenant back on the installation
    default. The one M09 operation that names a tenant, by its path (allow-listed, ruling R9)."""

    model_config = ConfigDict(extra="forbid", title="WorkspaceRunCap")

    cap: int | None = Field(
        description="Runs going at once for this workspace, 1 to 1,000; null for the default."
    )


async def _served_by_oaf_orchestrator() -> None:
    raise ApiError("platform.unavailable", status=503)


async def _start_run(payload: StartRunBody) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_runs(
    agent_id: Annotated[str | None, Query()] = None,
    workflow_id: Annotated[str | None, Query()] = None,
    trigger_id: Annotated[str | None, Query()] = None,
    status: Annotated[RunStatus | None, Query()] = None,
    parent_run_id: Annotated[str | None, Query()] = None,
    started_after: Annotated[AwareDatetime | None, Query()] = None,
    started_before: Annotated[AwareDatetime | None, Query()] = None,
    definition_kind: Annotated[RunDefinitionKindFilter | None, Query()] = None,
    started_by: Annotated[str | None, Query(min_length=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query()] = None,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _get_run(run_id: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_run_events(
    run_id: str,
    after: Annotated[str | None, Query(description="`<epoch>.<seq>`")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _append_run_events(run_id: str, payload: AppendRunEventsBody) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _cancel_run(run_id: str, payload: CancelRunBody) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_run_steps(
    run_id: str,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query()] = None,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_run_operations(
    run_id: str,
    states: Annotated[list[LedgerState] | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query()] = None,
) -> None:
    """A resuming box's view of the rows its own run already holds (oaf-engines#42).

    **This declaration is not what makes the method work, and the first version of this docstring
    said it was.** The gateway forwards everything under ``/v1/runs/`` for every method whether or
    not an operation is declared (``app.py``: *"a path under /v1/runs/ that nothing declares is
    still forwarded, and oaf-orchestrator answers it"*), so the ``request.method_not_allowed`` a
    resuming box met came from **oaf-orchestrator**, whose public collection served ``POST`` alone.
    That route is oaf-orchestrator#134.

    What declaring it here buys, which is worth having and is all it buys:

    * the operation appears in the **published document**, which
      ``test_openapi_contains_every_m09_public_operation`` exists to keep complete for everything
      the platform serves;
    * the isolation enumeration **classifies** it -- counted, exempted as a forwarded read with the
      oaf-orchestrator test that owns its cross-tenant case named, and its swept answer recorded;
    * a request to it is attributed to **its own name**. Undeclared, ``_operation_of`` resolves this
      path to ``beginOperation``, because a route matching the path but not the method names it too
      -- so a read was recorded under a write's name. Nothing today turns on that: neither name is
      in ``COOKIE_GUARDED_OPERATIONS``, the approval-link sets or
      ``RUN_WORKFLOWS_TARGETLESS_OPERATIONS``, and the rate limiter keys on the caller. It is a
      latent fault closed, not a live one fixed.

    ``states`` is declared because the contract offers it, not because the box sends it: the
    engine's client is ``list_run_operations(cursor=None)`` and filters nothing. Repeated, as
    ``?states=intended&states=outcome_unknown``, since the operation takes a set -- the only
    list-valued query parameter in this module, and the alternative of one state per request
    would lose the guarantee that the filtered answers partition the unfiltered one.
    """
    raise ApiError("platform.unavailable", status=503)


async def _send_run_input(run_id: str, payload: SendRunInputBody) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_run_inputs(
    run_id: str,
    fencing: Annotated[int, Query(ge=1)],
    after_seq: Annotated[int, Query(ge=0)] = 0,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _stream_run_events(
    run_id: str,
    after: Annotated[str | None, Query(description="`<epoch>.<seq>`")] = None,
    last_event_id: Annotated[
        str | None, Header(alias="Last-Event-ID", description="`<epoch>.<seq>`")
    ] = None,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _begin_operation(run_id: str, payload: BeginOperationBody) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _complete_operation(run_id: str, key: str, payload: CompleteOperationBody) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _get_operation(run_id: str, key: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _create_pending_action(payload: PendingActionCreate) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _list_pending_actions(
    status: Annotated[PendingActionStatus | None, Query()] = None,
    kind: Annotated[PendingActionKind | None, Query()] = None,
    run_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query()] = None,
) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _get_pending_action(action_id: str) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _approve_pending_action(action_id: str, payload: PendingActionApproval) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _reject_pending_action(action_id: str, payload: PendingActionComment) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _submit_pending_action_form(action_id: str, payload: PendingActionSubmit) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _get_run_settings() -> None:
    raise ApiError("platform.unavailable", status=503)


async def _update_run_settings(payload: RunSettings) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _get_web_access() -> None:
    raise ApiError("platform.unavailable", status=503)


async def _update_web_access(payload: WebAccessSettings) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _set_workspace_run_cap(workspace_id: str, payload: WorkspaceRunCap) -> None:
    raise ApiError("platform.unavailable", status=503)


async def _set_default_run_cap(payload: DefaultRunCap) -> None:
    raise ApiError("platform.unavailable", status=503)


# The SSE stream's one success answer, declared by media type: FastAPI would otherwise document a
# JSON body for it.
_EVENT_STREAM = "event-stream"

# operationId -> (handler, response model, status). The handler's signature is what FastAPI reads
# the parameters and the request body from; ``response_model`` is what it reads the answer from.
_DECLARATIONS: dict[str, tuple[Any, type[BaseModel] | str | None, int]] = {
    "startRun": (_start_run, Run, 202),
    "listRuns": (_list_runs, RunPage, 200),
    "getRun": (_get_run, Run, 200),
    "cancelRun": (_cancel_run, Run, 200),
    "listRunSteps": (_list_run_steps, RunStepPage, 200),
    "listRunOperations": (_list_run_operations, RunOperationPage, 200),
    "sendRunInput": (_send_run_input, RunInputAck, 202),
    "listRunInputs": (_list_run_inputs, RunInputBatch, 200),
    "listRunEvents": (_list_run_events, RunEventBatch, 200),
    "streamRunEvents": (_stream_run_events, _EVENT_STREAM, 200),
    "appendRunEvents": (_append_run_events, AppendedRunEvents, 200),
    "beginOperation": (_begin_operation, LedgerDecision, 200),
    "completeOperation": (_complete_operation, LedgerEntry, 200),
    "getOperation": (_get_operation, LedgerEntry, 200),
    "createPendingAction": (_create_pending_action, PendingAction, 201),
    "listPendingActions": (_list_pending_actions, PendingActionPage, 200),
    "getPendingAction": (_get_pending_action, PendingAction, 200),
    "approvePendingAction": (_approve_pending_action, PendingAction, 200),
    "rejectPendingAction": (_reject_pending_action, PendingAction, 200),
    "submitPendingActionForm": (_submit_pending_action_form, PendingAction, 200),
    "getRunSettings": (_get_run_settings, RunSettings, 200),
    "updateRunSettings": (_update_run_settings, RunSettings, 200),
    "getWebAccess": (_get_web_access, WebAccessSettings, 200),
    "updateWebAccess": (_update_web_access, WebAccessSettings, 200),
    "setWorkspaceRunCap": (_set_workspace_run_cap, WorkspaceRunCap, 200),
    "setDefaultRunCap": (_set_default_run_cap, DefaultRunCap, 200),
}


def orchestrator_operations_router() -> APIRouter:
    """One route per forwarded ``oaf-orchestrator`` operation, paths relative to ``/v1``."""
    router = APIRouter(tags=["runs"])
    for method, path, operation_id in ORCHESTRATOR_OPERATIONS:
        handler, response_model, status = _DECLARATIONS[operation_id]
        options: dict[str, Any] = {}
        if response_model is None:
            options["response_class"] = Response
        elif response_model == _EVENT_STREAM:
            options["response_class"] = Response
            options["responses"] = {
                status: {
                    "description": "Run events as server-sent events, ids `<epoch>.<seq>`.",
                    "content": {"text/event-stream": {"schema": {"type": "string"}}},
                }
            }
        else:
            options["response_model"] = response_model
        router.add_api_route(
            path,
            handler,
            methods=[method],
            operation_id=operation_id,
            summary=operation_id,
            status_code=status,
            **options,
        )
    return router
