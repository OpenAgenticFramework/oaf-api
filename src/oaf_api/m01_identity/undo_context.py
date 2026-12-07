# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The undo context (M01 ``on_behalf_of_undo_context``, rulings R19 and R32): in-process only.

M15's undo reverses one change the assistant's run made for a person, under that person's own
session, narrowed to the one public operation and the one target M15 derived. The context it gets
back is ``ctx`` with a new request id and the audit source ``assistant``; it keeps ``ctx``'s
credential hash, so the database wall reads exactly the session it read before and nothing is
widened. What narrows it lives here, in the process that minted it, because the contract keeps it
in-process: an ``UndoEntry`` per context, keyed by its request id.

``authorize`` asks ``governs`` first. It governs a context whose request id it minted, **and every
session context whose source is ``assistant``**, which only this module produces (the resolver
gives a session ``ui`` or ``mcp``). So a context whose entry was used, has expired or was pruned
is refused outright; it never falls back to the session's full authority. That is what makes it
safe to forget entries.

An entry is good for one admitted call: ``reserve`` takes it before the asynchronous checks run
(no other call can take it meanwhile) and ``settle`` either spends it or puts it back, so a refused
attempt -- the wrong target, the wrong operation -- does not use it up and a second concurrent
attempt is refused while the first is deciding.

**Bound to the exact call** (oaf-kernel#172): M15 passes the reversing call's body digest and its
``If-Match`` revision, and ``authorize`` then admits the context only while serving a request whose
``CURRENT_REQUEST`` carries that same digest and that same revision (``None`` admits only a request
that sends no ``If-Match``); with ``CURRENT_REQUEST`` unset it is refused. A refusal for a mismatch
does not use the entry up.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ServedRequest, TargetRef

#: How long an undo context stays usable (ruling recorded on oaf-api#46; the contract says "that
#: one call" and names no time). M15 asks for it and uses it within one request, so a minute is
#: generous, and the session's own expiry bounds it anyway.
UNDO_TTL_S = 60.0
#: Entries kept at most. Past it the oldest are dropped, which only makes them unusable.
MAX_ENTRIES = 10_000


@dataclass
class UndoEntry:
    tenant_id: str
    credential_hash: str  # the session's hash, compared with the presented context's
    run_id: str
    operation_id: str
    target: TargetRef
    expires_at: float
    state: Literal["open", "deciding", "used"] = "open"
    #: The exact call the context is bound to (oaf-kernel#172), or ``None`` when it is not bound:
    #: the body digest (``None`` when only the revision is bound) and the ``If-Match`` revision
    #: (``None``: the request sends none).
    bound: tuple[str | None, int | None] | None = None

    def admits_request(self, served: ServedRequest | None) -> bool:
        """Whether the request being served is the call this entry is bound to. An unbound entry
        admits any; a bound one only its own digest and revision, and never an unset request."""
        if self.bound is None:
            return True
        if served is None:
            return False
        digest, if_match = self.bound
        return (digest is None or served.body_digest == digest) and served.if_match == if_match


class UndoContexts:
    """The undo contexts this process minted. One instance per process (``UNDO_CONTEXTS``)."""

    def __init__(
        self, *, ttl: float = UNDO_TTL_S, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._ttl = ttl
        self._clock = clock
        self._entries: dict[str, UndoEntry] = {}

    def issue(
        self,
        ctx: TenantContext,
        run_id: str,
        operation_id: str,
        target: TargetRef,
        bound: tuple[str | None, int | None] | None = None,
    ) -> None:
        """Record ``ctx`` (already the undo context: new request id, source ``assistant``), bound
        to ``bound`` (the reversing call's body digest and ``If-Match``) when given."""
        now = self._clock()
        for key in [k for k, e in self._entries.items() if e.expires_at <= now]:
            del self._entries[key]
        while len(self._entries) >= MAX_ENTRIES:
            del self._entries[next(iter(self._entries))]
        self._entries[ctx.request_id] = UndoEntry(
            tenant_id=ctx.tenant_id,
            credential_hash=ctx.credential_hash.get_secret_value(),
            run_id=run_id,
            operation_id=operation_id,
            target=target,
            expires_at=now + self._ttl,
            bound=bound,
        )

    def governs(self, ctx: TenantContext) -> bool:
        """Whether ``authorize`` must decide ``ctx`` as an undo context (module docstring)."""
        return ctx.request_id in self._entries or (
            ctx.credential == "session" and ctx.source == "assistant"
        )

    def reserve(self, ctx: TenantContext) -> UndoEntry | None:
        """The open, unexpired entry minted for exactly this context, now held; else ``None``."""
        entry = self._entries.get(ctx.request_id)
        if (
            entry is None
            or entry.state != "open"
            or entry.expires_at <= self._clock()
            or ctx.credential != "session"
            or ctx.source != "assistant"
            or entry.tenant_id != ctx.tenant_id
            or entry.credential_hash != ctx.credential_hash.get_secret_value()
        ):
            return None
        entry.state = "deciding"
        return entry

    @staticmethod
    def settle(entry: UndoEntry, admitted: bool) -> None:
        """Spend the entry on an admitted call; put it back after a refused one."""
        entry.state = "used" if admitted else "open"


#: The process's one registry: ``PostgresCredentials`` mints into it and ``PostgresAuthorizer``
#: reads it, so the two need not be wired to each other.
UNDO_CONTEXTS = UndoContexts()
