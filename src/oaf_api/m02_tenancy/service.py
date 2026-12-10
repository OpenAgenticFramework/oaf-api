# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's ``Tenants`` over Postgres (contract M02 section 2), oaf-api#123.

``PostgresTenancy`` is a typed skin over the eleven lifecycle definers A56–A69 and a scoped read of
the caller's own row. Almost nothing is decided here: the definers take every tenant from database
state, so this class holds no branch that could pick the wrong tenant.

**Why so little logic.** Each operation is one definer call in one transaction, and the checks that
matter -- is the caller a publisher, is the target its child, who suspended it -- are inside the
definer under a row lock. Repeating any of them here would make a second answer that can disagree
with the first, and the definer's is the one the database enforces.

**What the caller never names.** No method takes a tenant id for "where to act": the three that take
one (``suspend_buyer``, ``reactivate_buyer`` and the operator's) name a *target*, and the definer
verifies it against the caller's own authority row rather than trusting it. ``create_buyer_tenant``
takes ``(ctx, name, language)`` and nothing else, so a name that happens to look like a tenant id is
a workspace called that and not a tenant to act in.

**The transaction boundary is the feature.** ``create_buyer_tenant`` runs A57, M3's tenant key and
M1's first API key on one connection, so a buyer never exists without its key and a key is never
left behind by a buyer that rolled back. ``create_personal_tenant`` is the same shape with the key
either in-process (M17's setup) or deferred to M3's key worker (sign-up), decided by the login that
opened the transaction and not by an argument.

**Operator operations.** The four take an operator session; their definers refuse anything else
with a privilege fault, so ``require_operator`` is called here first and the definer is the
backstop. The two read the same credential row -- the definers read
``oaf.current_credential_is_operator()`` and M1's real check reads the row behind it -- and that is
now a measured property rather than a claim about a later task: the placeholder that refused
everyone was replaced by ``PostgresOperatorCheck`` in oaf-api#16, and
``tests/isolation/test_write_isolation.py``'s operator control is a 200 that changes the other
workspace, which only an admitting check can produce. M1's check additionally asks for a **recent
second factor** (A129), which the definers cannot see, so the first check is the stricter of the
two and the definer remains the backstop for identity alone.
"""

import asyncio
import logging
import re
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import BuyerApiKey as M01BuyerApiKey
from oaf_kernel.contracts.m02_tenancy import (
    BuyerApiKey,
    BuyerCreated,
    TenantExport,
    TenantRef,
    TenantState,
    TenantStateName,
    WorkspaceSummary,
)
from oaf_kernel.contracts.m18_files import OwnerRef
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m02_tenancy.access import (
    ACCESS_CODES,
    Authorizer,
    DelegationCredentials,
    PublisherAccessMixin,
)
from oaf_api.m02_tenancy.export import CONTENT_TYPE as EXPORT_CONTENT_TYPE
from oaf_api.m02_tenancy.export import MAX_ARCHIVE_BYTES, ExportSources, build_archive

logger = logging.getLogger(__name__)

# Every P0001 code these definers raise, with the status it answers, and nothing else becomes an
# ApiError. The same shape as M13's: a definer that serves a public route raises P0001 carrying the
# code, so an allowlist here is what stops other database text reaching a caller and keeps a
# genuine privilege fault a 500 instead of a plausible refusal.
#
# The privilege faults (42501) are deliberately absent, and what stands in front of each of them
# is named rather than assumed. The credential kind is checked by the route before the service is
# called. "The target is the caller" is checked here, by _not_self for the publisher's operations
# and _not_own_workspace for the operator's -- it used to say the route had already done it, which
# was true of neither, so all five of those calls reached the definer and came back as a 500.
# Reaching a 42501 now is a bug in this module, not a thing to tell a caller about.
DEFINER_CODES: dict[str, int] = {
    "request.bad_cursor": 400,
    "tenant.buyer_cannot_have_children": 409,
    "tenant.id_tombstoned": 409,
    "tenant.invalid_state": 409,
    "tenant.not_found": 404,
    "tenant.not_parent": 403,
    "tenant.not_publisher": 403,
    # 403, matching M1's own table for this code. M1 raises tenant.suspended from the resolver
    # when it refuses a credential, and the same code answering 403 there and 409 here would mean
    # a caller's retry logic has to know which module refused it to know what the status meant.
    # Asserted against M1's table in tests/m02/test_error_statuses.py so the two cannot drift.
    "tenant.suspended": 403,
    # 403 as well: the message is about who may act ("only the operator can reactivate it"), not
    # about the workspace being in the wrong state, which is what tenant.invalid_state says.
    "tenant.suspended_by_operator": 403,
    # A141 (oaf-api#131): a credential that is not a session, and a page size outside 1 to 100.
    # Both are refused by the route first; the definer is the backstop for an in-process caller.
    "auth.credential_kind_not_accepted": 403,
    "request.validation": 422,
    # A62's and A63's (oaf-api#125). 400 as the kernel's M02 fake answers it: the request named
    # the wrong workspace, which is the caller's to correct, not a state to wait out. 410 matches
    # M1's own table for the grace having ended -- the workspace is gone for good.
    "tenant.confirmation_mismatch": 400,
    "tenant.grace_expired": 410,
    # A62 (oaf-api#217): the owner deletes the buyers first. 409 as M02 section 5 gives it.
    "tenant.has_buyers": 409,
    # create_my_workspace: the installation operator has kept workspace creation to themselves.
    # 403 as M1's table has it: it is about who may act.
    "tenant.creation_not_allowed": 403,
    # A67-A70 and oaf-api#138's reads: section 5's support-grant and delegation codes.
    **ACCESS_CODES,
}

# The reasons a definer may name in the ``DETAIL`` of its refusal, each answered as
# ``details.reason``. An allowlist for the same reason DEFINER_CODES is one: the ``DETAIL`` of a
# database error is database text, and only a value decided here reaches a caller.
#
# A63's is the one entry so far (oaf-api#219, ruled 2026-11-05). The ruling reuses
# ``tenant.invalid_state`` rather than adding a code, so that one code now covers two states a
# caller would act on differently -- the workspace is not deleted, and the workspace's publisher
# is deleted -- and the generic message cannot tell them apart. This is what does.
DEFINER_REASONS = frozenset({"publisher_deleted"})

# What a state-changing call answers when the caller's own tenant is not active. Both codes are
# M1's too, with these statuses. The agreement test reads ANSWERED_STATUS below, not just
# DEFINER_CODES -- it used to read only the latter, so tenant.deleted was outside the guard while
# the comment beside it said the two tables agree.
NOT_ACTIVE_STATUS: dict[str, int] = {"tenant.suspended": 403, "tenant.deleted": 410}

# Every code this module or its routes answer with a status, for the test that asserts M1 and M2
# agree on each one they share. A code answered anywhere here and missing from this mapping is a
# code whose status nothing compares -- which is what the first version of this was, twice: it held
# only the definer codes, then only those plus the two inactive-state ones, while the sentence above
# it claimed the whole module both times.
ANSWERED_STATUS: dict[str, int] = {
    **DEFINER_CODES,
    **NOT_ACTIVE_STATUS,
    "auth.forbidden": 403,
    # Raised here when no operator check is configured, and by the operator check itself.
    "auth.operator_required": 403,
    # Raised by both route admission guards for a kind the operation does not admit.
    "auth.credential_kind_not_accepted": 403,
    # The operations whose collaborators this process does not build yet.
    "platform.unavailable": 503,
}

# The login oaf-auth owns. A transaction opened by it is a sign-up, which is the one path where the
# tenant key is created after this transaction commits, by M3's key worker. Read from the session
# rather than passed in: an argument could say "sign-up" on a connection that is not oaf-auth's,
# and the definer itself decides the same question from the same place (A56, ``session_user``).
AUTH_LOGIN = "oaf_auth"

# What A58 and A66 clamp their LIMIT to. Not a choice made here -- it is written into both definer
# bodies, and ``_page`` has to know it to tell a full page from a last page at that size.
DEFINER_PAGE_CAP = 200

# A cursor these definers cast to uuid. Checked before the call, because the cast's own failure is
# a database error the caller would receive as a 500 for what is a bad request -- the definer turns
# it into ``request.bad_cursor``, and this keeps a malformed cursor from reaching the cast at all.
_CURSOR = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")

_LIFECYCLE_FIELDS = "id, name, kind, state, is_publisher, has_parent, purge_after"
_WORKSPACE_FIELDS = "id, name, kind, state, created_at"

_CREATE_PERSONAL = text(
    "SELECT tenant_id, lifecycle_id FROM m02_tenancy.create_personal_tenant("
    "    :name, :language, :owner, :setup_token)"
)
_CREATE_BUYER = text(
    "SELECT tenant_id, lifecycle_id FROM m02_tenancy.create_buyer_tenant(:name, :language)"
)
_LIST_BUYERS = text(
    f"SELECT {_LIFECYCLE_FIELDS} FROM m02_tenancy.list_buyer_tenants(:after, :limit, :state)"
)
_GET_BUYER = text(f"SELECT {_LIFECYCLE_FIELDS} FROM m02_tenancy.get_buyer_tenant(:buyer)")
_SET_BUYER_SUSPENDED = text(
    f"SELECT {_LIFECYCLE_FIELDS} FROM m02_tenancy.set_buyer_suspended("
    "    :buyer, :suspended, :reason)"
)
_SET_WORKSPACE_SUSPENDED = text(
    f"SELECT {_WORKSPACE_FIELDS} FROM m02_tenancy.set_workspace_suspended_as_operator("
    "    :workspace, :suspended, :reason)"
)
_SET_PUBLISHER_STATUS = text(
    f"SELECT {_WORKSPACE_FIELDS} FROM m02_tenancy.set_workspace_publisher_status("
    "    :workspace, :is_publisher)"
)
_LIST_WORKSPACES = text(
    f"SELECT {_WORKSPACE_FIELDS} FROM m02_tenancy.list_workspaces_for_operator("
    "    :after, :limit, :state)"
)
# The caller's own row, behind the wall: the policy on oaf.current_tenant() is what makes this one
# row rather than a WHERE clause this code could get wrong.
_OWN_ROW = text(
    "SELECT id, name, kind, state, is_publisher, parent_id IS NOT NULL AS has_parent, purge_after "
    "  FROM m02_tenancy.tenants"
)
# The owner's export (oaf-api#31). Every statement is behind the wall (``m02_tenancy/0026``): no
# tenant id is named, and an id of another workspace's export matches no row.
#: An export whose heartbeat is older than this lost its process (the build runs in the process
#: that started it, and beats while it pages M9 and before it stores, ``0028``); ``start_export``
#: marks it failed so it cannot block the next one. A slow build that is still beating is never
#: swept, however long ago it was created.
EXPORT_ABANDONED_AFTER = timedelta(hours=1)
#: The most often a build touches its heartbeat while paging; well inside the window above.
EXPORT_HEARTBEAT_EVERY = 30.0
_ABANDON_STALE_EXPORTS = text(
    "UPDATE m02_tenancy.exports SET state = 'failed', finished_at = now(), "
    "error = 'platform.unavailable' "
    "WHERE state IN ('queued', 'running') AND heartbeat_at < now() - :after"
)
_BEAT_EXPORT = text(
    "UPDATE m02_tenancy.exports SET heartbeat_at = now() WHERE id = :id AND state = 'running'"
)
_INSERT_EXPORT = text(
    "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by) "
    "VALUES (oaf.current_tenant(), :id, :by)"
)
_MOVE_EXPORT = text(
    "UPDATE m02_tenancy.exports SET state = :to, heartbeat_at = now() "
    "WHERE id = :id AND state = :from"
)
_FINISH_EXPORT = text(
    "UPDATE m02_tenancy.exports SET state = 'done', file_id = :file, finished_at = now() "
    "WHERE id = :id AND state = 'running'"
)
_FAIL_EXPORT = text(
    "UPDATE m02_tenancy.exports SET state = 'failed', error = :error, finished_at = now() "
    "WHERE id = :id AND state IN ('queued', 'running')"
)
_READ_EXPORT = text("SELECT state, file_id, error FROM m02_tenancy.exports WHERE id = :id")
_EXPORT_SETTINGS = text(
    "SELECT id, name, kind, default_language, is_publisher, parent_id IS NOT NULL AS has_parent, "
    "created_at FROM m02_tenancy.tenants"
)
_MY_WORKSPACES = text(
    "SELECT membership_id, workspace_name, role, state "
    "  FROM m02_tenancy.my_workspaces(:after, :limit)"
)
# A signed-in person's own workspace (createMyWorkspace). The user is the session's subject inside
# the definer; nothing here names a user or a tenant.
_CREATE_MY_WORKSPACE = text(
    "SELECT tenant_id, lifecycle_id, membership_id "
    "  FROM m02_tenancy.create_my_workspace(:name, :language)"
)
_DELETE_CURRENT = text(
    f"SELECT {_LIFECYCLE_FIELDS} FROM m02_tenancy.delete_current_tenant(:confirm)"
)
_DELETE_BUYER = text(f"SELECT {_LIFECYCLE_FIELDS} FROM m02_tenancy.delete_buyer_tenant(:buyer)")
_RESTORE_CURRENT = text(
    f"SELECT {_LIFECYCLE_FIELDS}, key_job_enqueued FROM m02_tenancy.restore_current_tenant()"
)
_SESSION_LOGIN = text("SELECT session_user")

# The one privilege fault of A62 and A63 that is a caller's answer rather than this module's bug:
# a session whose subject is not an owner of the tenant. The kind is checked here before either is
# called, and the derived tenant always exists inside ``scoped_transaction``, so this is the only
# 42501 of the two bodies a caller can reach. Matched on the definer's own message, because a
# 42501 from anywhere else in the transaction -- a missing grant -- is a fault and stays a 500.
_NOT_AN_OWNER = frozenset(
    {
        "delete_current_tenant: an owner session is required",
        "restore_current_tenant: an owner session is required",
    }
)
_ENQUEUE_SIGNUP_KEY = text("SELECT oaf.enqueue_signup_key_job(:lifecycle)")
# A69's one privilege fault a caller can reach: approve or reject by a session that is not the
# buyer's admin or owner. Matched on the definer's own message, as _NOT_AN_OWNER is.
_NOT_AN_ADMIN = "set_support_grant_state: an admin session is required"


class OperatorTenantState(TenantState):
    """``TenantState`` plus the ``created_at`` the operator definers answer.

    The contract disagrees with itself here, and this is the narrowest way to serve both halves.
    Section 2's Python ``Tenants`` says the three operator mutators return ``TenantState``; section
    3's route table says they respond with the same row as ``listWorkspacesForOperator``, which is
    ``WorkspaceSummary`` -- five columns including ``created_at``, and the 2026-10-31 ruling that an
    operator sees lifecycle only. A ``TenantState`` subclass satisfies the protocol exactly, so no
    caller of it changes, and gives the routes the one field they need to answer the shape section 3
    specifies without a second query or a value invented here. Raised on oaf-api#123.
    """

    created_at: datetime


class PersonalTenantRef(TenantRef):
    """``TenantRef`` plus the ``create`` lifecycle row A56 wrote, for sign-up's after-commit call.

    The same narrowing as ``OperatorTenantState``: a subclass satisfies the protocol exactly, so no
    caller changes. Sign-up needs the row because M3's ``create_tenant_key_for_signup`` is keyed on
    it (rulings T11, T13), and ``oaf_auth`` holds no read of ``oaf.lifecycle_ops`` to find it again.
    """

    lifecycle_id: str


# A connection lent by M1's sign-up (oaf-api#128), so the verified email and the personal tenant
# commit together: a verification that committed without its tenant would leave a burned link and
# an account with no workspace. Read by ``create_personal_tenant`` only.
_joined: ContextVar[AsyncConnection | None] = ContextVar("oaf_m02_joined", default=None)


class Vault(Protocol):
    """What M2 uses of M3 (contract M03): the tenant key, created inside M2's own transaction."""

    def joined(self, conn: AsyncConnection) -> Any:
        """M2 lends its connection for the two tenant-key operations it drives."""
        ...

    async def create_tenant_key_for(self, ctx: TenantContext | None, lifecycle_id: str) -> None: ...

    async def create_tenant_key(self, ctx: TenantContext) -> None:
        """The restore's new key, for the tenant acting on itself, in M2's joined transaction."""
        ...

    async def destroy_tenant_keys(self, ctx: TenantContext) -> None:
        """The self-deletion's key destruction, in M2's joined transaction."""
        ...


class Credentials(DelegationCredentials, Protocol):
    """What M2 uses of M1's credential minting (contract M01), in M2's own transaction."""

    async def mint_buyer_api_key(
        self, ctx: TenantContext, lifecycle_id: str, *, conn: AsyncConnection
    ) -> M01BuyerApiKey: ...

    async def revoke_tenant_credentials(self, ctx: TenantContext, *, conn: AsyncConnection) -> None:
        """The self-deletion's last step: every credential and job of the tenant (A8)."""
        ...


class OperatorCheck(Protocol):
    """M1's ``require_operator``. The operator routes' authorisation (ADR 0020 point 4)."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class AuditSink(Protocol):
    """M13's ``AuditLog``: both streams (contract M13 section 2, ruling R5).

    ``record_audit`` is the tenant stream, written in the caller's transaction when the caller has
    published its connection (the deletion and the restore do); ``record_installation_audit`` is
    the operator's stream.
    """

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...

    async def record_installation_audit(
        self, ctx: TenantContext | None, entry: AuditEntry
    ) -> None: ...


@dataclass(frozen=True)
class MyWorkspace:
    """One of the caller's own memberships, as A141 answers it: never a tenant id."""

    membership_id: UUID
    workspace_name: str
    role: str
    state: str


def _definer_error(exc: DBAPIError, recode: dict[str, str] | None = None) -> ApiError | None:
    """The refusal a definer raised, or ``None`` for any other database error.

    ``recode`` is applied before the status is looked up, so the answer's status is always the one
    DEFINER_CODES holds for the code the caller actually receives.

    A ``DETAIL`` the definer named is answered as ``details.reason``, and only when DEFINER_REASONS
    holds it: it says **which** state refused a code more than one state can raise.
    """
    orig = exc.orig
    diag = getattr(orig, "diag", None)
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    code = getattr(diag, "message_primary", None)
    if not isinstance(code, str):
        return None
    code = (recode or {}).get(code, code)
    status = DEFINER_CODES.get(code)
    if status is None:
        return None
    reason = getattr(diag, "message_detail", None)
    details = {"reason": reason} if reason in DEFINER_REASONS else None
    return ApiError(code, status=status, details=details)


def _owner_refusal(exc: DBAPIError) -> Exception:
    """What A62 or A63's refusal answers: a definer code, ``auth.forbidden`` for a session that
    is not an owner's, or the database error itself for anything else."""
    known = _definer_error(exc)
    if known is not None:
        return known
    orig = exc.orig
    message = getattr(getattr(orig, "diag", None), "message_primary", None)
    if getattr(orig, "sqlstate", None) == "42501" and message in _NOT_AN_OWNER:
        return ApiError("auth.forbidden", status=403)
    return exc


def _session_only(ctx: TenantContext) -> None:
    """Delete and restore of the caller's own tenant admit an owner's ``session`` only (C61).

    Checked before the definer, which refuses every other kind with a privilege fault this module
    does not translate.
    """
    if ctx.credential != "session":
        raise ApiError("auth.credential_kind_not_accepted", status=403)


class _ExportSwept(Exception):
    """The export's row stopped being ``running`` under its build: the abandon sweep failed it."""


async def _one_chunk(data: bytes) -> AsyncIterator[bytes]:
    yield data


def _tenant_state(row: Any) -> TenantState:
    return TenantState(
        id=from_uuid(row.id, "ten"),
        name=row.name,
        state=row.state,
        kind=row.kind,
        is_publisher=row.is_publisher,
        has_parent=row.has_parent,
        purge_after=row.purge_after,
    )


def _workspace(row: Any) -> WorkspaceSummary:
    return WorkspaceSummary(
        id=from_uuid(row.id, "ten"),
        name=row.name,
        kind=row.kind,
        state=row.state,
        created_at=row.created_at,
    )


# What a publisher operation answers for every target that is not one of its children. ONE code
# for all of them, which is the point: the definer distinguishes "no such authority row"
# (tenant.not_found) from "exists but is not your child" (tenant.not_parent), and that difference
# is an existence oracle -- a publisher learns whether a workspace it may not see exists at all.
# Measured before this existed: self and a stranger answered tenant.not_parent/403, a well-formed
# unused id and a malformed one answered tenant.not_found/404.
#
# tenant.not_parent is the choice because the suite's fixed choices name it for exactly this case
# ("a publisher operation naming a tenant that is not its child, its own tenant included"). The
# contract's section 3 table lists tenant.not_found for suspendBuyerTenant instead, so the two
# halves of the contract disagree about which code; they do not disagree that it must be one code,
# and that is what this closes. Raised on oaf-api#123.
NOT_MINE = "tenant.not_parent"
NOT_MINE_STATUS = 403
# Applied to the two publisher suspension operations: the definer's own not-found becomes the same
# answer as its not-a-child.
_HIDE_EXISTENCE: dict[str, str] = {"tenant.not_found": NOT_MINE}


def _not_own_workspace(ctx: TenantContext, workspace_id: str) -> None:
    """An operator operation aimed at the operator's own workspace answers ``auth.forbidden``.

    A64 and A65 both refuse ``p_workspace = oaf.current_tenant()`` with a privilege fault, which
    this module does not translate -- so without this an operator suspending its own workspace got
    an unmapped database error and a 500. Measured: the harness's own definer tests confirm the
    refusal, and none of the three routes checked for it.

    ``auth.forbidden`` rather than one of the ``tenant.*`` codes, because it is a statement about
    the caller and not about the workspace: the operator can see its own workspace in
    ``listWorkspacesForOperator`` like any other, so there is nothing to hide here and nothing
    about its state to report. There is no existence oracle to worry about either -- an operator
    may read every workspace.
    """
    if workspace_id == ctx.tenant_id:
        raise ApiError("auth.forbidden", status=403)


def _not_self(ctx: TenantContext, tenant_id: str) -> None:
    """A publisher operation aimed at the caller's own tenant answers ``NOT_MINE``.

    The definers treat that case as a privilege fault -- ``the target is the caller``, SQLSTATE
    42501 -- which this module does not translate, so without this the caller would get a 500 for
    a case the contract names. Checked here and still checked there: this decides nothing the
    definer also decides, it only gives the case the answer the contract asks for.
    """
    if tenant_id == ctx.tenant_id:
        raise ApiError(NOT_MINE, status=NOT_MINE_STATUS)


def _target(tenant_id: str, *, code: str = "tenant.not_found", status: int = 404) -> UUID:
    """A tenant id a definer will compare against an authority row.

    A value that is not a tenant id is refused here rather than by a cast error from the driver,
    which the caller would receive as a 500 -- and it is refused with the **same** answer the
    operation gives for a well-formed id naming nothing, which is the point: a caller cannot tell
    a workspace it may not see from one that does not exist (A59, ruled 2026-11-01). The code is a
    parameter because the operations disagree about which one it is: A59's reads answer
    ``tenant.not_found`` and the publisher's suspensions answer ``NOT_MINE``.
    """
    try:
        return to_uuid(tenant_id, "ten")
    except (ApiError, ValueError):
        raise ApiError(code, status=status) from None


def _page(rows: list[Any], params: PageParams, of: Callable[[Any], Any]) -> Page[Any]:
    """One page, keyset paged on the tenant id, which is what the definers order by.

    The definer is asked for one row more than the caller wants, so "is there another page" is
    normally answered by a row that exists rather than by comparing a count to a limit.

    **At the maximum page size that over-fetch is impossible**, and this is where it would have
    gone wrong silently. Both definers clamp with ``LIMIT LEAST(GREATEST(COALESCE(p_limit, 50),
    1), 200)`` and the kernel's ``MAX_LIMIT`` is the same 200, so a caller asking for 200 makes
    this ask for 201 and receive 200 whether or not a 201st row exists -- and ``200 > 200`` is
    false, so a full page would be reported as the last one and the rest of the list would be
    unreachable. A full page therefore carries a cursor when the over-fetch could not happen. The
    cost is that a list whose length is exactly the page size hands out one extra request that
    answers empty, which is how keyset paging is read anyway: follow the cursor until a page has
    none.
    """
    more = len(rows) > params.limit
    if not more and len(rows) == params.limit and params.limit >= DEFINER_PAGE_CAP:
        more = True
    rows = rows[: params.limit]
    return Page(
        items=[of(r) for r in rows],
        next_cursor=str(rows[-1].id) if more and rows else None,
    )


class PostgresTenancy(PublisherAccessMixin):
    """M2's ``Tenants``, ``TenantExports``, and (``PublisherAccessMixin``, oaf-api#138)
    ``PublisherAccess`` and ``SupportGrants`` over Postgres. One instance per process.

    ``vault`` and ``credentials`` are M3 and M1 as this process holds them; both are used only
    inside this class's own transactions. ``operator_check`` is M1's ``require_operator``.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        vault: Vault | None = None,
        credentials: Credentials | None = None,
        operator_check: OperatorCheck | None = None,
        audit: AuditSink | None = None,
        clock: Callable[[], datetime] | None = None,
        authorizer: Authorizer | None = None,
    ) -> None:
        self._engine = engine
        self._authorizer = authorizer
        self._vault = vault
        self._credentials = credentials
        self._operator = operator_check
        self._audit = audit
        self._clock = clock or (lambda: datetime.now(UTC))
        self._observers: list[Callable[[str], None]] = []
        self._exports: ExportSources | None = None
        self._export_max_bytes = MAX_ARCHIVE_BYTES
        self._export_tasks: set[asyncio.Task[None]] = set()

    def use_audit(self, audit: AuditSink) -> None:
        """Give this service its audit sink after construction.

        Needed for the same reason ``notify_changes_to`` is: M13's audit log is built over an
        authorizer, M1's authorizer is built over this service, and this service wants the audit
        log. One of the three has to be attached afterwards, and this is the one whose absence is
        merely a missing record rather than a broken admission path.
        """
        self._audit = audit

    def use_vault(self, vault: Vault) -> None:
        """Give this service M3 after construction (oaf-api#209).

        The same cycle as ``use_audit``: the vault's audit entries go to M13, M13's log is built
        over M1's authorizer, and that authorizer reads this service. So the process builds this
        service first and hands it the vault once the vault exists.
        """
        self._vault = vault

    def notify_changes_to(self, observer: Callable[[str], None]) -> None:
        """Call ``observer(tenant_id)`` whenever this module changes a tenant's lifecycle.

        M1 caches an admission for a few seconds, so between a suspension and that entry ageing
        out a suspended tenant's live bearer is still admitted. The cache has an invalidation hook
        for exactly this and nothing was calling it: in a single process the module that made the
        change is the only thing that knows immediately.

        **This covers one process, not the installation.** Another API process holds its own cache
        and learns from M2's outbox through ``m02_tenancy.read_outbox`` (A76), which is the event
        worker's to drive. The observer is not a substitute for that; it closes the window for the
        process that performed the change, which is where the window is most obviously wrong.

        Registered rather than passed to ``__init__`` because the natural observer is M1's
        resolver, and the resolver is constructed over this service -- so one of the two has to be
        wired after the other exists.
        """
        self._observers.append(observer)

    def _changed(self, tenant_id: str) -> None:
        """Announce a committed lifecycle change. Never raises into the caller's path.

        An observer is a cache hint, so a failing one must not turn a change that has already
        committed into an error the caller sees -- the change happened, and reporting it as failed
        is the worse lie. The window closing late is the cost, which is the behaviour before this
        existed.
        """
        # A snapshot, not the live list: an observer that registers another would otherwise be
        # appending to the list this loop is walking, and the request would never finish -- after
        # its change had already committed.
        for observer in tuple(self._observers):
            try:
                observer(tenant_id)
            except Exception:  # noqa: BLE001 -- a cache hint may not break a committed change
                logger.warning("a tenancy change observer failed for one tenant", exc_info=True)

    # --- the two reads M1 makes ------------------------------------------------------------------

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        """The caller's derived tenant, read behind the wall.

        M1 calls this for every credential it admits, including a suspended tenant's -- which is
        the point, since ``state`` is what M1 refuses on. The policy returns the caller's own row
        and no other, so there is no tenant id in this query to get wrong.

        A credential whose tenant has no row is ``tenant.not_found``: it is reached by a credential
        that outlived its tenant, and answering a neutral "active" would admit it.
        """
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_OWN_ROW)).one_or_none()
        if row is None:
            raise ApiError("tenant.not_found", status=404)
        return _tenant_state(row)

    # --- creating ------------------------------------------------------------------------------

    @staticmethod
    @asynccontextmanager
    async def joined(conn: AsyncConnection) -> AsyncIterator[None]:
        """M1's sign-up lends its transaction to ``create_personal_tenant`` (oaf-api#128)."""
        token = _joined.set(conn)
        try:
            yield
        finally:
            _joined.reset(token)

    @asynccontextmanager
    async def _personal_txn(self) -> AsyncIterator[AsyncConnection]:
        conn = _joined.get()
        if conn is not None:
            yield conn
            return
        async with no_tenant_transaction(self._engine) as own:
            yield own

    async def create_personal_tenant(
        self,
        name: str,
        language: str,
        owner_user_id: str,
        setup_token_hash: str | None = None,
    ) -> PersonalTenantRef:
        """A56: sign-up, or the first admin through M17's setup token. No credential is presented.

        The tenant, its ``oaf.tenant_links`` row, the ``create`` lifecycle row, the owner
        membership and the durable ``create_tenant_key`` job that will key it are one transaction,
        so a tenant that commits always has the job that will make its key. **Neither path creates
        the key here.** A sign-up's job is enqueued by oaf-auth just below (rulings R23, T11,
        T13); the first admin's by A56 itself, on its ``setup`` branch (coordinator ruling on
        oaf-api#277): the installation's master key is setup step 3, after the first admin exists,
        so M3's vault cannot key the first workspace inside this transaction and M3's key worker
        keys it once a master key exists.

        Inside ``joined(conn)`` it runs on that connection instead of opening its own, so the
        caller's transaction decides whether all of it commits.
        """
        async with self._personal_txn() as conn:
            login = (await conn.execute(_SESSION_LOGIN)).scalar_one()
            try:
                row = (
                    await conn.execute(
                        _CREATE_PERSONAL,
                        {
                            "name": name,
                            "language": language,
                            "owner": to_uuid(owner_user_id, "usr"),
                            "setup_token": setup_token_hash,
                        },
                    )
                ).one()
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
            if login == AUTH_LOGIN:
                # The key is created after this commits, by M3's key worker. The job is enqueued
                # here so a sign-up that commits cannot be left with no key and nothing to make it.
                await conn.execute(_ENQUEUE_SIGNUP_KEY, {"lifecycle": row.lifecycle_id})
            # The ``setup`` branch: A56 enqueued the job itself, in the same statement.
        return PersonalTenantRef(
            id=from_uuid(row.tenant_id, "ten"), lifecycle_id=str(row.lifecycle_id)
        )

    async def create_buyer_tenant(
        self, ctx: TenantContext, name: str, language: str
    ) -> BuyerCreated:
        """A57: a buyer under the caller's own publisher tenant, with its key and its first API key.

        The parent is read from the caller's verified ``oaf.tenant_links`` row inside the definer,
        so this signature has nowhere to name one. All three steps share one connection: ruling R16
        says the publisher receives a buyer key exactly once, and that is only true if the key and
        the buyer commit together.
        """
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                created = (
                    await conn.execute(_CREATE_BUYER, {"name": name, "language": language})
                ).one()
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
            # The same row, in two forms, because its two readers take different ones: M3 parses
            # a bare uuid and M1 parses the prefixed id. Converting at each call rather than
            # picking one and hoping -- a mismatch here is refused as "this row is not valid",
            # which reads as a transaction problem and is a string format.
            await self._tenant_key(conn, str(created.lifecycle_id), ctx)
            api_key = await self._mint_buyer_key(ctx, from_uuid(created.lifecycle_id, "lcy"), conn)
            # Through the definer, not a read of the row: the buyer is behind its own wall and the
            # publisher's transaction cannot see it. A59 verifies the link before it answers.
            try:
                row = (await conn.execute(_GET_BUYER, {"buyer": created.tenant_id})).one()
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
        return BuyerCreated(tenant=_tenant_state(row), api_key=api_key)

    async def _tenant_key(
        self, conn: AsyncConnection, lifecycle_id: str, ctx: TenantContext | None
    ) -> None:
        """M3's version 1 for the tenant this transaction's lifecycle row names.

        ``ctx`` is the credential the key's audit entry is written under: the publisher's, for a
        buyer -- the only caller left since the first workspace's key is deferred (oaf-api#242).
        M3 reads the row's creator from the row itself and refuses a ``ctx`` that does not fit it
        (contract M03 section 2, *Where another tenant's key change is audited*; oaf-api#212).
        """
        if self._vault is None:
            raise ApiError("platform.unavailable", status=503)
        async with self._vault.joined(conn):
            await self._vault.create_tenant_key_for(ctx, lifecycle_id)

    async def _mint_buyer_key(
        self, ctx: TenantContext, lifecycle_id: str, conn: AsyncConnection
    ) -> BuyerApiKey:
        """M1's ``mint_buyer_api_key``, on the ``create`` row of this transaction (R16, R34).

        M01 and M02 each declare their own ``BuyerApiKey`` -- same four fields, two classes -- so
        the key is rebuilt into this contract's. Copied field by field rather than by unpacking,
        which catches a field added to **M02's** model and not M01's: that one fails here. A field
        added to **M01's** and not M02's is dropped without a sound, because there is nowhere in
        M02's model to put it; only the contract gaining the field makes it visible. Said plainly
        because the first draft of this sentence claimed both directions.
        """
        if self._credentials is None:
            raise ApiError("platform.unavailable", status=503)
        minted = await self._credentials.mint_buyer_api_key(ctx, lifecycle_id, conn=conn)
        return BuyerApiKey(
            api_key_id=minted.api_key_id,
            value=minted.value,
            role=minted.role,
            expires_at=minted.expires_at,
        )

    # --- reading the caller's children ----------------------------------------------------------

    async def list_buyer_tenants(
        self,
        ctx: TenantContext,
        params: PageParams,
        state: TenantStateName | None = None,
    ) -> Page[TenantState]:
        """A58: the caller's children, lifecycle state only, keyset paged on the id.

        ``state`` reaches the definer, which has a parameter for it, rather than being applied to
        the page afterwards. Filtering after paging is not merely slower: the limit would apply to
        the unfiltered rows, so ``?state=suspended&limit=1`` returns an empty page whenever an
        active child sorts before a suspended one -- an empty answer that means "look further"
        while reading as "there are none".

        The contract's signature is ``(ctx, params)``; this adds a defaulted third parameter, so it
        still satisfies that call and the route has somewhere to put the query string section 3
        offers.

        An unknown value is the definer's ``tenant.invalid_state`` -- reachable by an in-process
        caller only. Through the route the parameter is a ``Literal``, so a bad value is a 422
        before this is called, which is what ``test_the_state_filter_pages_over_matching_rows_only``
        asserts.
        """
        if ctx.credential not in ("session", "api_key"):
            # A58 refuses every other kind with a privilege fault this module does not translate;
            # a delegation into a buyer reaches it in-process (oaf-api#138).
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        rows = await self._call(
            ctx,
            _LIST_BUYERS,
            {"after": self._cursor(params), "limit": params.limit + 1, "state": state},
        )
        return _page(rows, params, _tenant_state)

    async def get_buyer_tenant(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        """A59: one of the caller's own children, or ``tenant.not_found`` for anything else.

        Not on the ``Tenants`` protocol -- ``getBuyerTenant`` is a route of M02 section 3 and the
        definer A59 answers it, so the route has something to call that is not a filtered list.

        No caller-is-the-target check here, unlike the two suspension operations: A59 answers
        ``tenant.not_found`` for the caller's own id on purpose (ruled 2026-11-01), so that a
        publisher cannot tell a workspace it may not see from one that does not exist. Mapping it
        to ``tenant.not_parent`` would undo that by telling the caller which case it hit.
        """
        rows = await self._call(ctx, _GET_BUYER, {"buyer": _target(buyer_id)})
        return _tenant_state(rows[0])

    async def _refuse_if_suspended(self, ctx: TenantContext) -> None:
        """Refuse a state-changing call made from a tenant that is not active.

        The contract's blanket rule: *"Every state-changing call in a suspended tenant is refused
        with tenant.suspended, except reads, the owner's export, and the restore and reactivation
        paths."* A57 enforces it for ``create_buyer_tenant`` inside the definer, under the row
        lock. **A60 does not enforce it at all** -- it checks the credential kind, the target, the
        parentage and the target's state, and never the caller's own -- so a suspended publisher
        could suspend and reactivate its buyers. Measured: the call succeeded.

        Nothing else covered it. Through a route M1's ``authorize`` refuses a non-``reads_only``
        action for a suspended tenant, so the HTTP path was closed, but with ``auth.forbidden``
        rather than the code the contract names; and the suite test that asserts this exact case
        is deselected here because it needs a delegation (oaf-api#138). So the in-process path --
        which is what the contract suite drives -- was open.

        **This is advisory where A57's is authoritative**, and the difference is worth stating: a
        read then a definer call is two statements, so a suspension committing between them is not
        refused. A57 reads its caller's row ``FOR UPDATE`` in the same transaction and cannot be
        raced. Closing that properly means the check moving into A60, which is a migration this
        task does not carry; raised on oaf-api#123. The window is a few milliseconds wide and the
        alternative was no check.
        """
        state = await self.get_tenant_state(ctx)
        if state.state == "active":
            return
        # A deleted tenant gets its own code. "Suspended" would be a false statement about a
        # workspace inside its deletion grace, and the two are different answers to the caller:
        # a suspension can be lifted by the publisher or the operator, a deletion is undone only
        # by the owner's restore, and the kernel gives them different statuses (403 and 410).
        code = "tenant.deleted" if state.state == "deleted" else "tenant.suspended"
        raise ApiError(code, status=NOT_ACTIVE_STATUS[code])

    # --- suspension, by the publisher -----------------------------------------------------------

    async def suspend_buyer(
        self, ctx: TenantContext, buyer_id: str, reason: str | None
    ) -> TenantState:
        """A60: the publisher suspends one of its own buyers."""
        await self._refuse_if_suspended(ctx)
        _not_self(ctx, buyer_id)
        rows = await self._call(
            ctx,
            _SET_BUYER_SUSPENDED,
            {
                "buyer": _target(buyer_id, code=NOT_MINE, status=NOT_MINE_STATUS),
                "suspended": True,
                "reason": reason,
            },
            recode=_HIDE_EXISTENCE,
        )
        self._changed(buyer_id)
        return _tenant_state(rows[0])

    async def reactivate_buyer(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        """A60: the publisher reactivates one of its own buyers.

        ``tenant.suspended_by_operator`` when the operator was the one who suspended it -- the
        definer reads the ``suspended_by`` its own suspension path wrote, so the two cannot drift.

        Refused when the **caller** is suspended, like the suspension above. The contract's
        exception for "the restore and reactivation paths" is about a tenant coming back itself,
        not about a suspended publisher changing another tenant; read the other way this would let
        a suspended publisher reactivate its buyers, which is a change made from a suspended
        tenant. Flagged on oaf-api#123 as the one reading of that sentence I had to choose.
        """
        await self._refuse_if_suspended(ctx)
        _not_self(ctx, buyer_id)
        rows = await self._call(
            ctx,
            _SET_BUYER_SUSPENDED,
            {
                "buyer": _target(buyer_id, code=NOT_MINE, status=NOT_MINE_STATUS),
                "suspended": False,
                "reason": None,
            },
            recode=_HIDE_EXISTENCE,
        )
        self._changed(buyer_id)
        return _tenant_state(rows[0])

    # --- the installation operator --------------------------------------------------------------

    async def suspend_as_operator(
        self, ctx: TenantContext, workspace_id: str, reason: str | None
    ) -> OperatorTenantState:
        """A64: the operator suspends any workspace, whoever's it is.

        "No tenant scope" in ADR 0020 point 4 is about the **operation**: it names no tenant to act
        in and the definer takes its target from the argument after checking the operator flag.
        The transaction is still a scoped one in the operator's own workspace, because the kernel
        has no door that binds a credential without a tenant -- ``scope_transaction`` requires
        both. So anything else running on that connection sees the operator's own tenant, not the
        target's. Said plainly here because the docstring used to claim the transaction had no
        scope, which is not true of the code beside it.
        """
        rows = await self._operator_call(
            ctx,
            _SET_WORKSPACE_SUSPENDED,
            {"suspended": True, "reason": reason},
            workspace_id=workspace_id,
        )
        self._changed(workspace_id)
        state = await self._state_after_operator_change(ctx, rows[0])
        await self._audit_installation(
            ctx, "tenant.suspended_by_operator", state, {"reason": reason}
        )
        return state

    async def reactivate_as_operator(
        self, ctx: TenantContext, workspace_id: str
    ) -> OperatorTenantState:
        """A64: the operator reactivates any workspace, including one a publisher suspended.

        Scoped in the operator's own workspace, as in ``suspend_as_operator`` -- see there.
        """
        rows = await self._operator_call(
            ctx,
            _SET_WORKSPACE_SUSPENDED,
            {"suspended": False, "reason": None},
            workspace_id=workspace_id,
        )
        self._changed(workspace_id)
        state = await self._state_after_operator_change(ctx, rows[0])
        await self._audit_installation(ctx, "tenant.reactivated_by_operator", state, None)
        return state

    async def set_publisher_status_as_operator(
        self, ctx: TenantContext, workspace_id: str, is_publisher: bool
    ) -> OperatorTenantState:
        """A65 (ruling R16): only the operator decides that a workspace sells.

        ``is_publisher`` is what A57 verifies before it will create a buyer, and the copy in
        ``oaf.tenant_links`` is what M1's minting definers read; the definer writes both.
        """
        rows = await self._operator_call(
            ctx,
            _SET_PUBLISHER_STATUS,
            {"is_publisher": is_publisher},
            workspace_id=workspace_id,
        )
        self._changed(workspace_id)
        state = await self._state_after_operator_change(ctx, rows[0], published=is_publisher)
        await self._audit_installation(
            ctx, "tenant.publisher_status_changed", state, {"is_publisher": is_publisher}
        )
        return state

    async def list_workspaces_for_operator(
        self,
        ctx: TenantContext,
        params: PageParams,
        state: TenantStateName | None = None,
    ) -> Page[WorkspaceSummary]:
        """A66: every workspace, lifecycle only -- the five columns are the whole boundary.

        ``WorkspaceSummary`` carries no tenant data, and the definer answers no other column, so
        neither side can widen it alone (ruled 2026-10-31). Scoped in the operator's own workspace;
        see ``suspend_as_operator`` on what "no tenant scope" does and does not mean here.
        """
        rows = await self._operator_call(
            ctx,
            _LIST_WORKSPACES,
            {"limit": params.limit + 1, "state": state},
            cursor=params,
        )
        return _page(rows, params, _workspace)

    async def list_my_workspaces(
        self, ctx: TenantContext, after: UUID | None, limit: int
    ) -> list[MyWorkspace]:
        """A141: the calling session's own memberships, ordered by membership id, after ``after``.

        Backs M1's ``listMyMemberships`` (M01 section 3), which owns the route, the cursor and the
        response shape; this is the read only. The user is the session's subject inside the
        definer, never an argument, and no row carries a tenant id. Any credential but a session
        is refused there with ``auth.credential_kind_not_accepted``.
        """
        rows = await self._call(ctx, _MY_WORKSPACES, {"after": after, "limit": limit})
        return [
            MyWorkspace(
                membership_id=r.membership_id,
                workspace_name=r.workspace_name,
                role=r.role,
                state=r.state,
            )
            for r in rows
        ]

    async def create_my_workspace(
        self, ctx: TenantContext, name: str, language: str
    ) -> MyWorkspace:
        """A signed-in person's own workspace: the tenant, its owner membership and the job that
        keys it, in one transaction, through ``create_my_workspace``.

        The definer asks the installation's workspace-creation setting itself and refuses with
        ``tenant.creation_not_allowed``; any credential but a session is refused there with a
        privilege fault, so the route checks the kind first. The answer is the new membership as
        ``listMyMemberships`` would show it, ``setting_up`` until M3's key worker has keyed it.
        """
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                row = (
                    await conn.execute(_CREATE_MY_WORKSPACE, {"name": name, "language": language})
                ).one()
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
        return MyWorkspace(
            membership_id=row.membership_id,
            workspace_name=name,
            role="owner",
            state="setting_up",
        )

    async def _audit_installation(
        self,
        ctx: TenantContext,
        action: str,
        state: TenantState,
        after: dict[str, Any] | None,
    ) -> None:
        """One entry in the **installation** stream for an operator's change to a workspace.

        ``scope="installation"`` with ``tenant_id=None`` on purpose (contract M13 section 2): an
        operator acting across workspaces is the installation's record, not the workspace's, and a
        copy in the tenant's own log would show a workspace's readers an operator action they
        cannot act on and did not cause. The workspace is named as the *target*, which is how the
        installation stream is searched.

        **The entry is written after the change commits, and a failure to write it does not fail
        the caller.** Both halves are deliberate and neither is what I would choose with a free
        hand.

        It cannot be inside the transaction: M13 joins a caller's connection only when the kernel's
        internal adapter has published it, and a module publishing its own connection to reach that
        path would be borrowing a mechanism that belongs to the adapter -- and would publish it to
        every other module that joins on it, not only to the audit. Making the write transactional
        needs an audit operation that takes a connection, which is a contract change. Raised on
        oaf-api#123.

        Given that, a failure after the commit has two possible answers and both are bad: fail the
        caller, who then sees an error for a change that happened and cannot retry it (a second
        suspend of an already-suspended workspace is ``tenant.invalid_state``), or keep the change
        and report the missing row. This takes the second and logs at error level, because the
        change itself is not lost -- the definer wrote its outbox event inside the transaction --
        so what is missing is the operator-facing copy, and a 500 over a committed suspension is
        the worse outcome for the operator. It is not silent.
        """
        if self._audit is None:
            # Loud, not silent. This used to return, which made every operator change in a process
            # built without a sink un-audited and unremarked -- while the docstring below said "It
            # is not silent". An operator action with no record is the thing the installation
            # stream exists to prevent, so a process that cannot write one says so on every call
            # rather than once at construction, where a reader of a log would never meet it.
            logger.error(
                "no audit sink: %s on %s was not recorded in the installation stream",
                action,
                state.id,
            )
            return
        try:
            await self._write_installation_audit(ctx, action, state, after)
        except Exception:  # noqa: BLE001 -- the change has committed; see the docstring
            logger.error(  # noqa: TRY400 -- this is the report, not a handler for a raised error
                "the installation audit entry for %s on %s was not written",
                action,
                state.id,
                exc_info=True,
            )

    async def _write_installation_audit(
        self,
        ctx: TenantContext,
        action: str,
        state: TenantState,
        after: dict[str, Any] | None,
    ) -> None:
        assert self._audit is not None
        await self._audit.record_installation_audit(
            ctx,
            AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="tenant",
                target_id=state.id,
                before=None,
                after=after,
                at=self._clock(),
                request_id=ctx.request_id,
            ),
        )

    async def _state_after_operator_change(
        self, ctx: TenantContext, row: Any, *, published: bool = False
    ) -> OperatorTenantState:
        """The operator definers answer ``WorkspaceSummary``'s five columns; the contract's return
        type is ``TenantState``, which has two more.

        ``has_parent`` is derived, not guessed: ``m02_tenancy.tenants`` carries
        ``CHECK ((kind = 'buyer') = (parent_id IS NOT NULL))``, so the ``kind`` the definer
        answered settles it exactly.

        ``is_publisher`` cannot be derived for a workspace that is not a buyer, and **the operator
        has no way to read it.** ``oaf.tenant_links`` grants ``SELECT`` to no application login,
        the operator holds no tenant scope over ``m02_tenancy.tenants``, and none of A64-A66
        answers that column -- deliberately, by the 2026-10-31 ruling that an operator sees
        lifecycle only. ``set_publisher_status_as_operator`` is the one case where the value is
        known, because it is the argument that was just written, and it passes it in.

        So for the two suspension operations the field is reported ``false`` for a buyer, where
        ``CHECK (NOT (is_publisher AND kind = 'buyer'))`` makes that certain, and ``false`` for a
        standard workspace, where it is **not** certain. That is the one value here that is not a
        measurement, and it is why the operator routes return ``WorkspaceSummary`` rather than
        this object: the field never reaches a caller. Raised on oaf-api#123 as a contract
        question, because a return type asking for a field the caller may not see is the contract
        disagreeing with its own ruling, not something to settle in a service.
        """
        is_buyer = row.kind == "buyer"
        return OperatorTenantState(
            id=from_uuid(row.id, "ten"),
            name=row.name,
            state=row.state,
            kind=row.kind,
            is_publisher=False if is_buyer else bool(published),
            has_parent=is_buyer,
            purge_after=None,
            created_at=row.created_at,
        )

    # --- exports --------------------------------------------------------------------------------

    def use_exports(self, sources: ExportSources, *, max_bytes: int = MAX_ARCHIVE_BYTES) -> None:
        """Give this service what an export reads and where it stores the archive (oaf-api#31).

        Attached after construction for the reason ``use_vault`` is: M18 is built over M1's
        authorizer, which is built over this service. Until it is attached ``start_export``
        answers 503 rather than a queued export that nothing is going to finish.
        """
        self._exports = sources
        self._export_max_bytes = max_bytes

    async def drain_exports(self) -> None:
        """Wait for every export this process has started to finish (shutdown, and tests)."""
        while self._export_tasks:
            await asyncio.gather(*tuple(self._export_tasks), return_exceptions=True)

    async def start_export(self, ctx: TenantContext) -> TenantExport:
        """Owner starts an export of the workspace: members, settings and run history
        (contract M02 section 2; design 6.2; ``export.py`` says what the archive holds).

        The row is written ``queued`` under the tenant wall and the answer is that row; the
        archive is then built in this process under the owner's own credential, stored through
        M18 and the row moved to ``done`` with the file, or ``failed`` with an error key. Built in
        the process that holds the credential because ``M09.export_runs_for_tenant`` admits an
        owner's ``session`` only, which no job credential can stand in for.

        Allowed while the workspace is suspended (6.2: "owners can still log in, read, and
        export"); refused once it is deleted. One export in progress per workspace: the partial
        unique index ``exports_one_in_progress`` answers the second ``tenant.export_in_progress``.
        An export left ``queued`` or ``running`` longer than ``EXPORT_ABANDONED_AFTER`` (its
        process stopped mid-way) is marked failed first, so a crash cannot block exports for good.
        """
        if ctx.credential != "session":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        state = await self.get_tenant_state(ctx)
        if state.state == "deleted":
            raise ApiError("tenant.deleted", status=NOT_ACTIVE_STATUS["tenant.deleted"])
        await self._authorize(ctx, "tenancy.export")
        sources = self._exports
        if sources is None:
            raise ApiError("platform.unavailable", status=503)
        export = to_uuid(new_id("exp"), "exp")
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(_ABANDON_STALE_EXPORTS, {"after": EXPORT_ABANDONED_AFTER})
                await conn.execute(_INSERT_EXPORT, {"id": export, "by": ctx.actor.id})
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) == "23505":
                raise ApiError("tenant.export_in_progress", status=409) from None
            raise
        task = asyncio.create_task(self._build_export(ctx, sources, export))
        self._export_tasks.add(task)
        task.add_done_callback(self._export_tasks.discard)
        return TenantExport(
            id=from_uuid(export, "exp"), state="queued", download_url=None, error_key=None
        )

    async def _build_export(self, ctx: TenantContext, sources: ExportSources, export: UUID) -> None:
        """Build, store and finish one export. Never raises: a failure is the row's ``failed``
        state with an error key, and the log line carries the export id and the error's class,
        never the error's text (it may quote tenant data)."""
        export_id = from_uuid(export, "exp")
        last_beat = time.monotonic()

        async def beat(*, now: bool = False) -> None:
            """Touch the heartbeat (at most every ``EXPORT_HEARTBEAT_EVERY`` unless ``now``);
            a row that is no longer ``running`` was swept, and the build stops."""
            nonlocal last_beat
            if not now and time.monotonic() - last_beat < EXPORT_HEARTBEAT_EVERY:
                return
            async with scoped_transaction(self._engine, ctx) as conn:
                moved = (await conn.execute(_BEAT_EXPORT, {"id": export})).rowcount
            if moved != 1:
                raise _ExportSwept
            last_beat = time.monotonic()

        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                moved = (
                    await conn.execute(
                        _MOVE_EXPORT, {"id": export, "to": "running", "from": "queued"}
                    )
                ).rowcount
                settings = (await conn.execute(_EXPORT_SETTINGS)).one()
            if moved != 1:
                raise _ExportSwept
            archive = await build_archive(
                ctx,
                sources,
                export_id=export_id,
                made_at=self._clock(),
                max_bytes=self._export_max_bytes,
                beat=beat,
                settings={
                    "id": from_uuid(settings.id, "ten"),
                    "name": settings.name,
                    "kind": settings.kind,
                    "default_language": settings.default_language,
                    "is_publisher": settings.is_publisher,
                    "has_parent": settings.has_parent,
                    "created_at": settings.created_at,
                },
            )
            await beat(now=True)
            stored = await sources.files.store_file(
                ctx,
                OwnerRef(kind="tenant_export", id=export_id),
                f"{export_id}.jsonl",
                EXPORT_CONTENT_TYPE,
                _one_chunk(archive),
            )
            async with scoped_transaction(self._engine, ctx) as conn:
                finished = (
                    await conn.execute(_FINISH_EXPORT, {"id": export, "file": stored.id})
                ).rowcount
            if finished != 1:
                # Swept while storing: the row is failed and names no file, so the file just
                # stored would be owned by nothing anyone can reach. Tombstone it.
                await sources.files.delete_file(ctx, stored.id)
                raise _ExportSwept
        except _ExportSwept:
            logger.warning("tenant export %s was swept as abandoned while building", export_id)
        except Exception as exc:  # noqa: BLE001 -- the row is the report; see the docstring
            logger.warning("tenant export %s failed: %s", export_id, type(exc).__name__)
            key = exc.code if isinstance(exc, ApiError) else "platform.unavailable"
            try:
                async with scoped_transaction(self._engine, ctx) as conn:
                    await conn.execute(_FAIL_EXPORT, {"id": export, "error": key})
            except Exception as again:  # noqa: BLE001 -- the stale sweep in start_export ends it
                logger.warning(
                    "tenant export %s could not be marked failed: %s",
                    export_id,
                    type(again).__name__,
                )

    async def get_export(self, ctx: TenantContext, export_id: str) -> TenantExport:
        """One export's state, with a fresh M18 download link once done (links last at most 15
        minutes, so each read issues its own).

        ``tenant.export_not_found`` for an id that names nothing, one that is not an export id,
        and another workspace's export alike (section 3, *Identity refusals*): the read is behind
        the wall, so the last is simply no row.
        """
        if ctx.credential != "session":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        await self._authorize(ctx, "tenancy.export")
        try:
            export = to_uuid(export_id, "exp")
        except (ApiError, ValueError):
            raise ApiError("tenant.export_not_found", status=404) from None
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_READ_EXPORT, {"id": export})).one_or_none()
        if row is None:
            raise ApiError("tenant.export_not_found", status=404)
        url: str | None = None
        if row.state == "done":
            if self._exports is None:
                raise ApiError("platform.unavailable", status=503)
            url = (await self._exports.files.issue_download_link(ctx, row.file_id)).url
        return TenantExport(id=export_id, state=row.state, download_url=url, error_key=row.error)

    # --- the deletion transaction ---------------------------------------------------------------

    async def delete_current_tenant(self, ctx: TenantContext, confirm_name: str) -> TenantState:
        """The owner deletes the caller's own tenant: contract M02 *The deletion transaction*.

        **One transaction**, on one connection, in this order:

        1. A62 -- the state, ``deleted_at``, ``purge_after``, the ``purge_schedule`` row, the
           ``delete`` lifecycle row, ``tenancy.tenant.deleted`` and the tombstone
           (``oaf.enqueue_tenant_purge()``, whose only grantee is A62's owner, so it runs inside
           A62 and therefore before the audit and the keys);
        2. M13's ``record_audit``, "tenant deleted", in the tenant's own log;
        3. M3's ``destroy_tenant_keys`` (ctx-based: the tenant acting on itself);
        4. M1's ``revoke_tenant_credentials``, **last**: every RLS policy re-derives the tenant from
           a live credential row, so any write after it would be refused.

        A failure at any step rolls back all of it, the audit entries included -- M2's entry and
        M3's ``vault.tenant_keys.destroyed`` are both written on this connection, not in
        transactions of their own (the vault publishes the connection it was handed for its own
        audit call, oaf-api#209), so a deletion that did not happen leaves no record saying it did.

        The confirmation name is compared by A62 after trimming surrounding whitespace (phase 1
        Review Focus 5); any other difference, case included, is ``tenant.confirmation_mismatch``.

        A62 also takes the deleted-tenant lock it shares with M3's sign-up key (A107, ruled
        2026-11-01), held to commit, so a sign-up key either commits first and is destroyed in
        step 3 or is refused because it sees this deletion.

        Announced to M1's admission cache after the commit: without it, the grace-period bearer
        that just deleted the tenant stays admitted for the cache's TTL (oaf-api#123's audit).
        """
        _session_only(ctx)
        await self._refuse_if_suspended_not_deleted(ctx)
        vault, credentials = self._vault, self._credentials
        if vault is None or credentials is None or self._audit is None:
            raise ApiError("platform.unavailable", status=503)
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                row = (await conn.execute(_DELETE_CURRENT, {"confirm": confirm_name})).one()
            except DBAPIError as exc:
                raise _owner_refusal(exc) from exc
            state = _tenant_state(row)
            await self._audit_in(conn, ctx, "tenant.deleted", ctx.tenant_id, None)
            async with vault.joined(conn):
                await vault.destroy_tenant_keys(ctx)
            await credentials.revoke_tenant_credentials(ctx, conn=conn)
        self._changed(ctx.tenant_id)
        return state

    async def delete_buyer_tenant(self, ctx: TenantContext, buyer_id: str) -> TenantState:
        """The publisher deletes one of its buyers, under its own credential (ruling R21).

        One transaction: M13's audit entry in the **publisher's** log ("buyer deleted"), written
        before the definer runs, then A61, which performs every other step for the child read from
        the verified link row -- state, purge schedule, ``delete`` lifecycle row, event, then
        ``oaf.destroy_tenant_keys_for``, ``oaf.enqueue_tenant_purge_for`` and, last,
        ``oaf.revoke_tenant_credentials_for``, each keyed on that row. **Nothing ctx-keyed runs
        here**, so the publisher's own keys and credentials cannot be reached. The buyer's own log
        gets no entry (minor m10): the publisher holds no credential there.

        Any id that is not the caller's child -- its own included -- answers ``tenant.not_found``,
        the code section 2 lists and the one ``get_buyer_tenant`` gives, so the call tells a
        publisher nothing about a workspace it cannot see.

        Announced for the **buyer**: the admissions to drop are its, not the publisher's.
        """
        if ctx.credential not in ("session", "api_key"):
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        await self._refuse_if_suspended(ctx)
        if buyer_id == ctx.tenant_id:
            raise ApiError("tenant.not_found", status=404)
        target = _target(buyer_id)
        if self._audit is None:
            raise ApiError("platform.unavailable", status=503)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._audit_in(conn, ctx, "tenant.buyer_deleted", buyer_id, None)
            try:
                row = (await conn.execute(_DELETE_BUYER, {"buyer": target})).one()
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
            state = _tenant_state(row)
        self._changed(buyer_id)
        return state

    async def restore_current_tenant(self, ctx: TenantContext) -> TenantState:
        """The owner undoes a deletion inside the grace (rulings R16, R39, T16).

        Reached through the owner's restore session (``createRestoreSession``): a deleted tenant
        has no other live credential, because the deletion revoked every one. A63 admits an
        owner's session only and refuses after ``purge_after`` or once the grace-end purge has
        claimed the tenant (``tenant.grace_expired``).

        In one transaction: A63 (state back, ``restore`` lifecycle row, ``tenancy.tenant.restored``
        and, for a deletion its publisher made, ``tenancy.buyer.restored`` in the publisher's
        tenant), then a new tenant key -- M3's ``create_tenant_key`` in this transaction, or, when
        the sign-up key never existed, the fresh ``create_tenant_key`` job A63 has already
        enqueued (T16) -- then the audit entry. M3's ``vault.tenant_key.created`` is written on
        this connection too (oaf-api#209), so it never commits for a restore that rolls back, and
        it is never a separate write under a tenant that is still deleted. Secrets and files stay
        destroyed.

        A suspended tenant comes back suspended (ruled on oaf-api#124): deleting and restoring
        cannot undo an operator's or a publisher's suspension. The tombstone stays.

        Announced after the commit, for the same reason as the deletion.
        """
        _session_only(ctx)
        if self._audit is None:
            raise ApiError("platform.unavailable", status=503)
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                row = (await conn.execute(_RESTORE_CURRENT)).one()
            except DBAPIError as exc:
                raise _owner_refusal(exc) from exc
            state = _tenant_state(row)
            if not row.key_job_enqueued:
                if self._vault is None:
                    raise ApiError("platform.unavailable", status=503)
                async with self._vault.joined(conn):
                    await self._vault.create_tenant_key(ctx)
            await self._audit_in(conn, ctx, "tenant.restored", ctx.tenant_id, None)
        self._changed(ctx.tenant_id)
        return state

    async def _refuse_if_suspended_not_deleted(self, ctx: TenantContext) -> None:
        """The blanket suspension rule for the self-deletion, and nothing more.

        A suspended tenant refuses every state-changing call except reads, the owner's export,
        restore and reactivation (contract section 3), and deletion is none of those. A tenant that
        is already deleted is left to A62, whose answer for it is ``tenant.invalid_state`` -- one
        of the two codes section 2 lists for this operation -- rather than ``tenant.deleted``.
        Advisory in the way ``_refuse_if_suspended`` is: a read, then the definer.
        """
        if (await self.get_tenant_state(ctx)).state == "suspended":
            raise ApiError("tenant.suspended", status=NOT_ACTIVE_STATUS["tenant.suspended"])

    async def _audit_in(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        action: str,
        target_id: str,
        after: dict[str, Any] | None,
    ) -> None:
        """One entry in ``ctx``'s own tenant log, written **on ``conn``**.

        M13 writes in the caller's transaction when the caller has published its connection and
        the scope bound to it is ``ctx``'s (``scoped_transaction`` has just bound it). Published
        for this one call and reset at once, the shape ``routes_me`` uses (oaf-api#131), so no
        other call that happens to run inside the deletion can find the connection.
        """
        assert self._audit is not None
        published = current_connection.set(conn)
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=action,
                    target_kind="tenant",
                    target_id=target_id,
                    before=None,
                    after=after,
                    at=self._clock(),
                    request_id=ctx.request_id,
                ),
            )
        finally:
            current_connection.reset(published)

    # --- plumbing -------------------------------------------------------------------------------

    def _refusal(self, exc: DBAPIError) -> Exception:
        """What a support-grant definer's refusal answers (``PublisherAccessMixin``).

        A code in ``DEFINER_CODES``; ``request.validation`` for the argument checks (22023);
        ``auth.forbidden`` for A69's one reachable privilege fault, a session that is not the
        buyer's admin; and the database error itself for anything else, which is a fault here and
        stays a 500."""
        known = _definer_error(exc)
        if known is not None:
            return known
        orig = exc.orig
        state = getattr(orig, "sqlstate", None)
        message = getattr(getattr(orig, "diag", None), "message_primary", None)
        if state == "22023":
            return ApiError("request.validation", status=422)
        if state == "42501" and message == _NOT_AN_ADMIN:
            return ApiError("auth.forbidden", status=403)
        return exc

    @staticmethod
    def _cursor(params: PageParams) -> str | None:
        """The cursor a definer will cast to uuid, or ``request.bad_cursor``."""
        if params.cursor is None:
            return None
        if not _CURSOR.fullmatch(params.cursor):
            raise ApiError("request.bad_cursor", status=400)
        return params.cursor

    async def _call(
        self,
        ctx: TenantContext,
        statement: Any,
        parameters: dict[str, Any],
        *,
        recode: dict[str, str] | None = None,
    ) -> list[Any]:
        """One definer call in one scoped transaction.

        ``recode`` maps a code the definer raised onto the one this operation answers, for the
        case where the definer is more specific than the caller may be told. It can only map onto
        a code already in ``DEFINER_CODES``, so a recode cannot invent a status.
        """
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                return list((await conn.execute(statement, parameters)).all())
            except DBAPIError as exc:
                raise _definer_error(exc, recode) or exc from exc

    async def _operator_call(
        self,
        ctx: TenantContext,
        statement: Any,
        parameters: dict[str, Any],
        *,
        workspace_id: str | None = None,
        cursor: PageParams | None = None,
    ) -> list[Any]:
        """An operator operation: M1's check, then this caller's inputs, then the definer.

        The order matters for what a non-operator is told. The definer answers a privilege fault,
        which this module does not translate, so without ``require_operator`` first a non-operator
        would get a 500 where the contract says ``auth.operator_required``.

        The transaction underneath is scoped to the operator's **own** tenant -- there is no
        credential-bound door without one -- and the definers ignore that scope, reading the target
        from their argument and the operator flag from the credential.

        **The caller's inputs are parsed in here, after the check, and that is why this takes the
        raw ``workspace_id`` and ``cursor`` rather than finished parameters.** Python evaluates an
        argument list before the call it belongs to, so building ``{"workspace": _target(...)}``
        at the call site ran the id parser first: a non-operator passing a malformed id was told
        ``tenant.not_found`` and a non-operator passing a well-formed one was told
        ``auth.operator_required``, which is a caller learning the shape of its own input from an
        endpoint it has no access to. The same held for a malformed cursor on the list.

        ``workspace_id`` also carries the three mutations' self-target check, which runs after
        ``require_operator`` for the same kind of reason: a non-operator naming its own tenant must
        be told it is not the operator and nothing else. Checking the target first answered
        ``auth.forbidden`` instead -- caught by the suite, which asserts ``auth.operator_required``
        for exactly that caller.
        """
        await self._require_operator(ctx)
        parameters = dict(parameters)
        if workspace_id is not None:
            _not_own_workspace(ctx, workspace_id)
            parameters["workspace"] = _target(workspace_id)
        if cursor is not None:
            parameters["after"] = self._cursor(cursor)
        return await self._call(ctx, statement, parameters)

    async def _require_operator(self, ctx: TenantContext) -> None:
        if self._operator is None:
            raise ApiError("auth.operator_required", status=403)
        await self._operator.require_operator(ctx)
