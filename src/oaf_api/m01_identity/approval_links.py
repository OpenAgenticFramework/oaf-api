# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``approval_link`` credentials (oaf-api#62; ruling R16, P4S-37, M01 *Phase 4 start amendments*
item 3).

A chat or email approval carries a link ``…/approve#<credential>`` (the credential in the
fragment, never the path or query) that answers **one** pending action as **its recipient**,
before its expiry, with the recipient's role read at answer time, and only while that action is
still waiting for an answer.

**Who mints one.** Only M13, in process, inside ``notify_pending_action``, through
``approval_link_issuer("M13", engine)``. The credential goes straight into the message M13 sends;
it is never returned to any outside caller and no route or internal operation reaches the issuer.
``Identity.issue_approval_link`` -- the public contract method -- refuses every caller
(``auth.forbidden``): a caller that got the credential back could mint an admin's link for itself
and answer as that admin. ``ctx`` is the context M13 was called under; it names the tenant, and
the definer reads the tenant from that credential, never from an argument. The definer also
binds the link to the action through M9's ``oaf.pending_action_binding`` (oaf-orchestrator#93):
pending, live and in that tenant, for a recipient who may answer it (an answering role, not its
creator). Until M9 ships that binding, every mint is refused.

**What one admits** (``authorize`` step 1, ``authorize.py``): only while serving
``approvePendingAction`` or ``rejectPendingAction`` (``CURRENT_OPERATION``), only on its own
pending action, while that action is still pending and live (read through M9's binding at
answer time), then steps 2-4 for the recipient as they stand now (role, tenant state, sharing).
Nothing is spent at the check: an answer that fails in M9 leaves the link usable, and the link
dies when M9 records an answer (review round 1 ruling). Nothing here logs the value or its
hash.
"""

import re
import uuid
from dataclasses import dataclass
from datetime import datetime

from oaf_kernel.context import TenantContext
from oaf_kernel.db import scoped_transaction
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity.common import err

#: The two public operations an ``approval_link`` is accepted by (ruling R16).
APPROVAL_LINK_OPERATIONS = frozenset({"approvePendingAction", "rejectPendingAction"})
#: The one read a link is also admitted to, on its own action while it waits (oaf-kernel#220): the
#: approval page shows the action before the recipient answers. It spends nothing.
APPROVAL_LINK_READ_OPERATIONS = frozenset({"getPendingAction"})
#: The one action a link is admitted to: the answer M9's two operations check (the name the kernel
#: suite declares; no contract names another). Any other action on the same pending action, under
#: the same operation, is refused.
APPROVAL_LINK_ACTION = "pending_action.answer"
#: The one module given an issuer (P4S-37).
ISSUING_MODULE = "M13"
#: The kinds ``notify_pending_action`` runs under, as the definer admits them.
NOTIFYING_KINDS = frozenset({"session", "api_key", "run"})

_MINT = text(
    "SELECT oaf.mint_approval_link(CAST(:action AS uuid), CAST(:recipient AS uuid), "
    "CAST(:expires AS timestamptz))"
)
_CURRENT = text(
    "SELECT pending_action_id, pending, membership_id, role FROM oaf.current_approval_link()"
)
# A boundary id: a short prefix and 32 lowercase hex. What names the row is the uuid.
_BOUNDARY = re.compile(r"([a-z]{2,5})_([0-9a-f]{32})")


def boundary_uuid(value: str, prefix: str | None = None) -> uuid.UUID | None:
    """The uuid inside a boundary id (with ``prefix``, when given), or ``None`` for any other
    shape, which then names nothing."""
    found = _BOUNDARY.fullmatch(value)
    if found is None or (prefix is not None and found.group(1) != prefix):
        return None
    return uuid.UUID(hex=found.group(2))


@dataclass(frozen=True)
class ApprovalLink:
    """The live ``approval_link`` in scope, and its recipient's standing now."""

    pending_action_id: uuid.UUID
    pending: bool
    membership_id: uuid.UUID
    role: str


class ApprovalLinkIssuer:
    """M13's in-process handle: the only way the API mints an approval link."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        """A single-use link for ``recipient_user_id`` (a member of ``ctx``'s tenant) to answer
        ``pending_action_id``; the expiry is capped at the installation's approval-link lifetime
        (never more than 24 h). Anything else -- a non-member, another credential kind, a past
        expiry, a malformed id -- is ``auth.forbidden``, with no detail."""
        if ctx.credential not in NOTIFYING_KINDS:
            raise err("auth.forbidden")
        action = boundary_uuid(pending_action_id)
        recipient = boundary_uuid(recipient_user_id, "usr")
        if action is None or recipient is None:
            raise err("auth.forbidden")
        params = {"action": str(action), "recipient": str(recipient), "expires": expires_at}
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                value = (await conn.execute(_MINT, params)).scalar_one()
            except DBAPIError:
                refused = err("auth.forbidden")
            else:
                return SecretStr(value)
        raise refused


def approval_link_issuer(module: str, engine: AsyncEngine) -> ApprovalLinkIssuer:
    """The handle for ``module``; every module but M13 is refused (``auth.forbidden``)."""
    if module != ISSUING_MODULE:
        raise err("auth.forbidden")
    return ApprovalLinkIssuer(engine)


async def current_approval_link(conn: AsyncConnection) -> ApprovalLink | None:
    """Under a live ``approval_link``: its pending action, whether that action still waits for an
    answer (pending and live in the link's tenant, per M9's binding), and the
    recipient's membership and role now. ``None`` under any other credential, and when the
    recipient is no longer a member of the tenant."""
    row = (await conn.execute(_CURRENT)).first()
    if row is None or row.pending_action_id is None or row.role is None:
        return None
    return ApprovalLink(
        pending_action_id=row.pending_action_id,
        pending=bool(row.pending),
        membership_id=row.membership_id,
        role=str(row.role),
    )
