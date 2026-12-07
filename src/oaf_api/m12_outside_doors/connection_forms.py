# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A connection form is approved only when the connection exists (OpenAgenticFramework#667; M09
*Amendments (2026-11-28, OpenAgenticFramework#667)* item 2).

The assistant asks for an account with a ``form`` pending action naming a connection kind. It is
answered through M09's ordinary approve and submit, which knew nothing of connections: a person
could approve it with none, and the assistant was told "connected". M9 reaches M05's connections
only for a run's bound ones, and both M05 and M15 (whose run the form is) are in this process, so
the answer is checked here, in front of the forward:

* the action is read from ``oaf-orchestrator`` with the **caller's** forwarded credential, so it
  says nothing the caller could not read itself;
* a ``form`` naming a kind, created by a run, is answered only when that run's conversation's
  **user** may use a set-up connection of that kind (``PostgresConnections.user_connected``).

**Fails closed.** A read that does not answer is ``platform.unavailable``, not an answer let
through. A read the upstream *refuses* (4xx) ends the answer with that refusal: nobody answers what
they may not read (M9 asks M1 the read before a link's answer for the same reason). A credential
that is not a person's own (an ``approval_link``, a delegation) sees
no conversation and approves no connection form. Rejecting is never checked.
"""

import re
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol
from urllib.parse import quote

from fastapi import Request
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError

from oaf_api.m12_outside_doors.gateway import Before

__all__ = ["CONNECTION_KIND_KEY", "ConnectionFormCheck", "ReadUpstream"]

#: Where a connection form's schema names its kind (``oaf_box.assistant_tools.connections``).
CONNECTION_KIND_KEY = "x-oaf-connection-kind"
#: The two answers that can complete a form. The path matched is the path forwarded: the gateway
#: refuses dot segments and any path its client would change.
_ANSWER = re.compile(r"/v1/pending-actions/(?P<action>[^/]+)/(?:approve|submit)/*\Z")
_PEOPLE = frozenset({"session", "api_key"})

#: ``ApiGateway.read_upstream``: the status and the JSON body of one ``GET`` from the upstream.
ReadUpstream = Callable[[Request, str, Mapping[str, str]], Awaitable[tuple[int, Any]]]


class RunUsers(Protocol):
    """M15: the user an assistant run acts for, ``None`` when the run is no conversation's."""

    async def run_user(self, ctx: TenantContext, run_id: str) -> str | None: ...


class UserConnections(Protocol):
    """M05: whether that user may use a set-up connection of a kind."""

    async def user_connected(self, ctx: TenantContext, user_id: str, kind: str) -> bool: ...


def _refusal(status: int, body: Any) -> ApiError:
    """The upstream's own refusal of the read, by its code; ``platform.unavailable`` when the body
    is not an error this platform writes."""
    error = body.get("error") if isinstance(body, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    if not isinstance(code, str) or not code:
        return ApiError("platform.unavailable", status=503)
    return ApiError(code, status=status)


class ConnectionFormCheck:
    """``before`` for the pending-action forwards: ``signed_in`` first, then the check above."""

    def __init__(
        self,
        signed_in: Before,
        read: ReadUpstream,
        upstream: str,
        *,
        assistant: Callable[[], RunUsers | None],
        connections: Callable[[], UserConnections | None],
    ) -> None:
        """``assistant`` and ``connections`` are read per request: both services are built after
        the forwards are mounted."""
        self._signed_in = signed_in
        self._read = read
        self._upstream = upstream.rstrip("/")
        self._assistant = assistant
        self._connections = connections

    async def __call__(
        self, request: Request, ctx: TenantContext | None
    ) -> Mapping[str, str] | None:
        headers = await self._signed_in(request, ctx)
        answer = _ANSWER.match(request.scope["path"])
        if answer is not None and request.method == "POST" and ctx is not None:
            await self._check(request, ctx, answer["action"], headers or {})
        return headers

    async def _check(
        self, request: Request, ctx: TenantContext, action_id: str, headers: Mapping[str, str]
    ) -> None:
        status, action = await self._read(
            request, f"{self._upstream}/v1/pending-actions/{quote(action_id, safe='')}", headers
        )
        if 400 <= status < 500:
            raise _refusal(status, action)
        if status != 200 or not isinstance(action, dict):
            raise ApiError("platform.unavailable", status=503)
        # The kernel's ``PendingAction`` always carries these three, the last two null when there is
        # none (an action a person made has no ``created_by_run``). An absent or malformed one is an
        # action that was not read, never one that is not a connection form.
        action_kind = action.get("kind")
        schema, run_id = action.get("form_schema", ...), action.get("created_by_run", ...)
        if (
            not isinstance(action_kind, str)
            or not isinstance(schema, dict | None)
            or not isinstance(run_id, str | None)
        ):
            raise ApiError("platform.unavailable", status=503)
        if (
            action_kind != "form"
            or schema is None
            or CONNECTION_KIND_KEY not in schema
            or run_id is None
        ):
            return
        kind = schema[CONNECTION_KIND_KEY]
        refused = ApiError(
            "pending_action.form_invalid",
            status=422,
            details={
                "reason": "not_connected",
                "connection_kind": kind if isinstance(kind, str) else None,
            },
        )
        if ctx.credential not in _PEOPLE or not isinstance(kind, str):
            raise refused
        assistant, connections = self._assistant(), self._connections()
        if assistant is None or connections is None:
            raise ApiError("platform.unavailable", status=503)
        user = await assistant.run_user(ctx, run_id)
        # No conversation names the run (its start has not recorded it yet, or failed): whose
        # connection it would be is unknown, so it is not connected. The key is the platform's own.
        if user is None or not await connections.user_connected(ctx, user, kind):
            raise refused
