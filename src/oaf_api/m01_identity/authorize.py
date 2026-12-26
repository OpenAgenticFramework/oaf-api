# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The one permission check (M01 section 2, *How ``authorize`` decides*).

``PostgresAuthorizer`` evaluates every module's declared ``ActionSpec`` against the credential in
scope. It denies by default: an action nobody declared, a credential the database no longer admits,
and a kind it does not know are all refused with ``auth.forbidden``. A ``file_link`` reaches its
one file and method, a bound ``job`` only its ``bound_scope`` (``links.py``, oaf-api#27), an
``approval_link`` the answer to its one pending action (``approval_links.py``, oaf-api#62). The
role is re-read on every call.

Phase 3 (oaf-api#46, oaf-kernel#168 ruling 1): two credentials are confined to public operations,
read from ``CURRENT_OPERATION`` (the operationId M12's gateway is serving) and matched through the
registry's operation table (``declare_operations``), never on the action name alone -- two
operations may check one action. The assistant's run (``RunScope.on_behalf_of_user_id``) is
admitted only while serving one of its ``allowed_operations``, only to the action that operation
checks, and then steps 2-4 **for its user**, whose permissions are the ceiling; a run-scoped
action must satisfy its run scope as well (AND, never OR). An undo context
(``undo_context.py``) is admitted to its one operation on its one target, once, within its
session's own steps 2-4. Serving no operation, or one the table does not name, both refuse.

**Secondary reads** (oaf-api#525, oaf-kernel#227, R12 option A amended 2026-11-19): while the
assistant's run serves one of its ``allowed_operations``, it is also admitted the reads that
operation names (``OperationReads``, ``declare_operation_reads``), each decided by steps 2-4 for its
user and without the action's ``run_scope``, and only on a target in the set the owning module
resolved for that binding (``CURRENT_BOUND_TARGETS``, ``serving_bound_targets``). ``catalogue``
reaches no tenant row, so it is admitted only on a check with no target. No set, or a set resolved
for another binding, admits nothing. Under ``run_workflows`` a read with no target is refused except
while a source-free ``checkExpression`` is served (OpenAgenticFramework#370). Every other credential
is decided exactly as before.

**User checks** (oaf-api#686): while the assistant's run serves a publish or a test start, the
module that owns a connection the target names may ask ``run_user_may`` whether the run's **user**
may take one of the actions that operation declares (``declare_user_checks``). It is a question
about the user, as ``user_may`` is, and admits the run to nothing: ``authorize`` still refuses it.

Sharing data (``resources``, ``shares``, ``team_members``) is read behind the tenant wall in the
caller's own ``scoped_transaction``; the tenant's state comes from M2's ``get_tenant_state`` and a
delegation's actions from M2's ``delegation_actions``.
"""

import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, cast

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import (
    CURRENT_BOUND_TARGETS,
    CURRENT_OPERATION,
    CURRENT_REQUEST,
    RUN_WORKFLOWS_TARGETLESS_OPERATIONS,
    ActionSpec,
    OperationReads,
    Role,
    Target,
    TargetRef,
)
from oaf_kernel.contracts.m02_tenancy import TenantState
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from sqlalchemy import Row, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity.approval_links import (
    APPROVAL_LINK_ACTION,
    APPROVAL_LINK_OPERATIONS,
    APPROVAL_LINK_READ_OPERATIONS,
    boundary_uuid,
    current_approval_link,
)
from oaf_api.m01_identity.common import (
    CredentialFacts,
    Standing,
    actor_id,
    api_key_id,
    at_least,
    credential_facts,
    err,
    is_restore_session,
    standing,
    user_id,
)
from oaf_api.m01_identity.links import (
    BOUND_ONLY_ACTIONS,
    bound_job_allows,
    current_file_link,
    current_job_binding,
    file_link_allows,
)
from oaf_api.m01_identity.orchestrator_actions import PINNED_TARGETS
from oaf_api.m01_identity.undo_context import UNDO_CONTEXTS, UndoContexts


class TenancyReads(Protocol):
    """What M1 calls of M2 (M01 *Depends on*): a subset of ``Tenants`` and ``PublisherAccess``."""

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState: ...

    async def delegation_actions(self, ctx: TenantContext) -> frozenset[str]: ...


class ActionRegistry:
    """Every module's ``ActionSpec`` list, registered at app start. Unregistered means refused.

    Also the gateway's route table as M1 needs it (oaf-kernel#168 ruling 1): which action each
    public operationId checks. An operation nobody declared admits neither the assistant's run nor
    an undo context.
    """

    def __init__(self, specs: Iterable[ActionSpec] = ()) -> None:
        self._specs: dict[str, ActionSpec] = {}
        self._operations: dict[str, str] = {}
        self._operation_reads: dict[str, OperationReads] = {}
        self._user_reads: dict[str, str] = {}
        self._user_checks: dict[str, frozenset[str]] = {}
        self.declare(specs)

    def declare_operations(self, operations: Mapping[str, str]) -> None:
        """``{operationId: action}``, as the route table says. A second, different action for one
        operation is refused: the table is what confines the two operation-bound credentials."""
        for operation_id, action in operations.items():
            known = self._operations.get(operation_id)
            if known is not None and known != action:
                raise ValueError(f"operation {operation_id!r} is declared twice, differently")
            self._operations[operation_id] = action

    def operation_action(self, operation_id: str) -> str | None:
        return self._operations.get(operation_id)

    def declare_operation_reads(self, reads: Iterable[OperationReads]) -> None:
        """The secondary reads each operation names (each module's ``OPERATION_READS``, R12
        option A). A second, different declaration for one operation is refused, as for the
        operation table: these rows widen what the assistant's run may read."""
        for entry in reads:
            known = self._operation_reads.get(entry.operation_id)
            if known is not None and known != entry:
                raise ValueError(f"reads of {entry.operation_id!r} are declared twice, differently")
            self._operation_reads[entry.operation_id] = entry

    def operation_reads(self, operation_id: str) -> OperationReads | None:
        return self._operation_reads.get(operation_id)

    def declare_user_reads(self, operations: Mapping[str, str]) -> None:
        """``{operationId: read action}``: public reads whose Kinds column lists ``run
        (on-behalf-of)`` and that read **the user's own view** -- not a pinned child of the run --
        so the action's ``run_scope`` cannot be what decides them (oaf-api#562: ``listAgents``,
        ``getAgent``, ``getAgentVersion`` under ``agent.read``'s ``pinned_child``). For the
        assistant's run only, and only while it serves that operation from its own
        ``allowed_operations``, the read is decided by steps 2-4 for its user. Each must already be
        in the operation table with the same action, and only a read may be named: these rows
        widen what the assistant's run may read."""
        for operation_id, action in operations.items():
            if not action.endswith(".read") or self._operations.get(operation_id) != action:
                raise ValueError(f"{operation_id!r} is not a declared read of {action!r}")
            known = self._user_reads.get(operation_id)
            if known is not None and known != action:
                raise ValueError(f"user read {operation_id!r} is declared twice, differently")
            self._user_reads[operation_id] = action

    def user_read(self, operation_id: str) -> str | None:
        return self._user_reads.get(operation_id)

    def declare_user_checks(self, checks: Mapping[str, frozenset[str]]) -> None:
        """``{operationId: actions}``: what ``run_user_may`` may be asked about the assistant's
        user while its run serves that operation (oaf-api#686). Each operation must already be in
        the operation table and each action declared; a second, different row is refused, as for
        the other tables that reach the assistant's run."""
        for operation_id, actions in checks.items():
            if operation_id not in self._operations or not actions <= self._specs.keys():
                raise ValueError(f"user checks of {operation_id!r} name an undeclared thing")
            known = self._user_checks.get(operation_id)
            if known is not None and known != actions:
                raise ValueError(f"user checks of {operation_id!r} are declared twice, differently")
            self._user_checks[operation_id] = actions

    def user_checks(self, operation_id: str) -> frozenset[str]:
        return self._user_checks.get(operation_id, frozenset())

    def declare(self, specs: Iterable[ActionSpec]) -> None:
        for spec in specs:
            known = self._specs.get(spec.name)
            if known is not None and known != spec:
                raise ValueError(f"action {spec.name!r} is declared twice, differently")
            self._specs[spec.name] = spec

    def get(self, name: str) -> ActionSpec | None:
        return self._specs.get(name)

    def all(self) -> list[ActionSpec]:
        return sorted(self._specs.values(), key=lambda s: s.name)


_CREATOR = text(
    "SELECT r.created_by FROM m01_identity.resources r "
    "WHERE r.tenant_id = oaf.current_tenant() AND r.kind = :kind AND r.id = :id"
)
_SHARED = text(
    "SELECT 1 FROM m01_identity.shares s "
    "WHERE s.tenant_id = oaf.current_tenant() AND s.target_kind = :kind AND s.target_id = :id "
    "AND :action = ANY (s.actions) "
    "AND (s.user_id = CAST(:user AS uuid) OR s.team_id IN ("
    "  SELECT t.team_id FROM m01_identity.team_members t "
    "  WHERE t.tenant_id = oaf.current_tenant() AND t.membership_id = CAST(:membership AS uuid))) "
    "LIMIT 1"
)
# Every id of one kind that ``_CREATOR`` and ``_SHARED`` admit the caller to, in one read.
_REACHED = text(
    "SELECT r.id FROM m01_identity.resources r "
    "WHERE r.tenant_id = oaf.current_tenant() AND r.kind = :kind AND r.created_by = :me "
    "UNION "
    "SELECT s.target_id FROM m01_identity.shares s "
    "WHERE s.tenant_id = oaf.current_tenant() AND s.target_kind = :kind "
    "AND :action = ANY (s.actions) "
    "AND (s.user_id = CAST(:user AS uuid) OR s.team_id IN ("
    "  SELECT t.team_id FROM m01_identity.team_members t "
    "  WHERE t.tenant_id = oaf.current_tenant() AND t.membership_id = CAST(:membership AS uuid)))"
)
_RUN_SCOPE = text(
    "SELECT r.bound_connection_ids, r.child_refs, r.thread_id, r.agent_id, r.knowledge_set_id, "
    "r.version_ref, r.on_behalf_of_user_id, r.allowed_operations, r.started_by "
    "FROM m01_identity.run_scopes r "
    "WHERE r.tenant_id = oaf.current_tenant() AND r.run_id = oaf.current_subject()"
)
# The on-behalf-of user's role in the tenant in scope (R12's ceiling), read as a session's own role
# is (``common._SESSION_ROLE``) but for the user the run scope names rather than the credential's
# subject: ``oaf.member_profiles()`` admits a ``run`` and answers its own tenant's members only.
_USER_ROLE = text(
    "SELECT p.membership_id, p.role FROM oaf.member_profiles() p "
    "WHERE p.user_id = CAST(:user AS uuid)"
)
_INSERT_RESOURCE = text(
    "INSERT INTO m01_identity.resources (tenant_id, kind, id, created_by) "
    "VALUES (oaf.current_tenant(), :kind, :id, :created_by) ON CONFLICT DO NOTHING"
)
_DELETE_RESOURCE = text(
    "DELETE FROM m01_identity.resources "
    "WHERE tenant_id = oaf.current_tenant() AND kind = :kind AND id = :id"
)

_RESOURCE_KINDS = frozenset({"session", "api_key", "delegation"})


@dataclass(frozen=True)
class ThreadPrincipal:
    """Who the credential in scope is, as M6's threads need it (M06 *Threads in slices 3 and 4*).

    ``user_id`` is the person who owns threads through this credential: a session's user, or the
    user who minted an API key (its credential's subject, which ``api_keys.created_by`` also
    records), never the key itself. ``admin`` is whether that credential is a session whose user
    holds at least the admin role in the tenant now, which widens the public **reads** and nothing
    else; an API key never widens. ``run_id`` and ``run_thread_id`` are a ``run`` credential's
    own run and the thread its recorded scope names (``RunScope.thread_id``, ruling R13). Every
    field is derived by the database from the credential, never taken from a request.
    """

    user_id: str | None = None
    admin: bool = False
    run_id: str | None = None
    run_thread_id: str | None = None
    #: An API key's own id (``key_…``): the owner of the threads its runs open (M06 *Memory (6.6)*,
    #: plan Gaps 16). ``None`` for any other kind.
    key_id: str | None = None
    #: A ``run`` credential's recorded scope, as M6's full memory needs it (oaf-api#50): the agent
    #: it runs (``RunScope.agent_id``), the version it runs (``agent:<id>:<version>``) and who
    #: started it (an actor id: ``usr_…`` or ``key_…``), which owns the thread the run opens.
    run_agent_id: str | None = None
    run_version_ref: str | None = None
    run_started_by: str | None = None


@dataclass(frozen=True)
class _OnBehalfOf:
    """The one field of a run scope ``_user_standing`` reads: whose ceiling it decides for."""

    on_behalf_of_user_id: str


class PostgresAuthorizer:
    """M01's ``Authorizer`` over the real tables. One instance per process."""

    def __init__(
        self,
        engine: AsyncEngine,
        registry: ActionRegistry,
        tenancy: TenancyReads,
        *,
        undo_contexts: UndoContexts = UNDO_CONTEXTS,
    ) -> None:
        self._engine = engine
        self._registry = registry
        self._tenancy = tenancy
        self._undo = undo_contexts

    @property
    def registry(self) -> ActionRegistry:
        return self._registry

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        """Raises ``auth.forbidden`` unless every step allows the action."""
        if not await self._decide(ctx, action, target):
            raise err("auth.forbidden")

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]:
        return [t for t in targets if await self._decide(ctx, action, t)]

    async def reach(self, ctx: TenantContext, action: str, kind: str) -> frozenset[str] | None:
        """The ids of ``kind`` the caller may take ``action`` on now, or ``None`` when that is
        every one of them (an admin, an owner, a delegation): steps 2 to 4, read once for the whole
        kind instead of once per target. For the assistant's run, its user's.

        For a list to choose its rows by before it pages, so that nothing it answers depends on a
        row the caller may not see. It narrows and never admits: the list still asks
        ``filter_authorized`` about each row. For a kind whose targets have no ``parents``. A
        credential that lists nothing (a job, a link, an undo context, a plain run) reaches
        nothing."""
        spec = self._registry.get(action)
        if spec is None or self._undo.governs(ctx):
            return frozenset()
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                facts = await credential_facts(conn)
                held: Standing | None = None
                if facts is None:
                    return frozenset()
                if facts.kind == "run" and facts.subject is not None:
                    scope = (await conn.execute(_RUN_SCOPE)).first()
                    if scope is None or not scope.on_behalf_of_user_id:
                        return frozenset()
                    try:
                        user = to_uuid(scope.on_behalf_of_user_id, "usr")
                    except ApiError:
                        return frozenset()
                    row = (await conn.execute(_USER_ROLE, {"user": str(user)})).first()
                    if row is not None:
                        held = Standing(cast(Role, row.role), row.membership_id)
                    facts = CredentialFacts(
                        kind="session", subject=user, credential_id=facts.credential_id
                    )
                elif facts.kind in ("session", "api_key"):
                    if (
                        facts.kind == "session"
                        and not spec.reads_only
                        and await is_restore_session(conn)
                    ):
                        return frozenset()
                    held = await standing(conn, facts)
                elif facts.kind != "delegation":
                    return frozenset()
                reached: frozenset[str] | None = None
                if facts.kind != "delegation":
                    if held is None or not at_least(held.role, spec.min_role):
                        return frozenset()
                    if spec.shareable and not at_least(held.role, "admin"):
                        # As ``_may_use``: a share names a user or a team, never an API key.
                        person = facts.kind == "session" and facts.subject is not None
                        rows = await conn.execute(
                            _REACHED,
                            {
                                "kind": kind,
                                "action": action,
                                "me": actor_id(facts),
                                "user": str(facts.subject) if person else None,
                                "membership": (
                                    str(held.membership)
                                    if person and held.membership is not None
                                    else None
                                ),
                            },
                        )
                        reached = frozenset(rows.scalars())
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                return frozenset()  # the credential is no longer live for this tenant
            raise
        if held is None:
            admitted = action in await self._tenancy.delegation_actions(ctx)
            return None if admitted else frozenset()
        state = await self._tenancy.get_tenant_state(ctx)
        if state.state != "active" and not (spec.reads_only and held.role == "owner"):
            return frozenset()
        return reached

    async def user_may(self, ctx: TenantContext, user_id: str, action: str, target: Target) -> bool:
        """Whether ``user_id``, a member of ``ctx``'s tenant, may take ``action`` on ``target`` as
        that user's own session would be decided now: steps 2 (the role, re-read), 4 (sharing) and
        3 (the tenant's state). Whatever credential asks; it admits nothing for the caller.

        For M15's *Change and publish without asking* (OpenAgenticFramework#634), which answers
        cards in the conversation's user's name and so lapses with that user's own permission on
        the target, read at each ``get_assistant_definition`` under the assistant's run, where
        ``authorize`` would decide for the run instead. A value that names no user, or anyone no
        longer a member, is a no."""
        spec = self._registry.get(action)
        if spec is None or target is None:
            return False
        try:
            to_uuid(user_id, "usr")
        except ApiError:
            return False
        scope = _OnBehalfOf(on_behalf_of_user_id=user_id)
        facts = CredentialFacts(kind="session", subject=None, credential_id=uuid.UUID(int=0))
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                held = await self._user_standing(conn, cast(Any, scope), spec, target, facts)
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                return False
            raise
        if held is None:
            return False
        state = await self._tenancy.get_tenant_state(ctx)
        return state.state == "active" or (spec.reads_only and held.role == "owner")

    async def run_user_may(self, ctx: TenantContext, action: str, target: Target) -> bool:
        """Whether the **user** the assistant's run in scope acts for may take ``action`` on
        ``target`` now (``user_may``), for a check its operation makes of that user rather than of
        the run (oaf-api#686): ``connection.use`` of the connections a publish or a test start
        binds, which M05 decides for the person (M08 OpenAgenticFramework#672 item 1, R20).

        A no for every credential but a live run whose recorded scope names a user, and for that
        run unless it is serving one of its ``allowed_operations`` that declares this action
        (``declare_user_checks``). The user is the recorded scope's, never ``ctx.actor``. Nothing
        is admitted: ``authorize`` refuses the run ``connection.use`` exactly as before."""
        serving = CURRENT_OPERATION.get()
        if serving is None or action not in self._registry.user_checks(serving):
            return False
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                facts = await credential_facts(conn)
                if facts is None or facts.kind != "run" or facts.subject is None:
                    return False
                scope = (await conn.execute(_RUN_SCOPE)).first()
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                return False  # the credential is no longer live for this tenant
            raise
        if (
            scope is None
            or not scope.on_behalf_of_user_id
            or serving not in (scope.allowed_operations or ())
        ):
            return False
        return await self.user_may(ctx, scope.on_behalf_of_user_id, action, target)

    async def thread_principal(self, ctx: TenantContext) -> ThreadPrincipal:
        """The credential in scope as an owner of threads (``ThreadPrincipal``).

        An empty principal -- no user, no run -- for a credential the database no longer admits
        or of a kind that owns no thread (a job, a delegation), which M6 answers as
        ``thread.not_found``: a principal that names nobody owns nothing.
        """
        async with scoped_transaction(self._engine, ctx) as conn:
            facts = await credential_facts(conn)
            if facts is None:
                return ThreadPrincipal()
            if facts.kind == "run":
                if facts.subject is None:
                    return ThreadPrincipal()
                scope = (await conn.execute(_RUN_SCOPE)).first()
                return ThreadPrincipal(
                    run_id=_boundary_run(facts.subject),
                    run_thread_id=None if scope is None else scope.thread_id,
                    run_agent_id=None if scope is None else scope.agent_id,
                    run_version_ref=None if scope is None else scope.version_ref,
                    run_started_by=None if scope is None else scope.started_by,
                )
            # A session's subject is its user; an API key's is the user who minted it (the same
            # user ``api_keys.created_by`` records). The database's wall on M6's threads reads the
            # same subject, so the service and the wall agree on who owns a thread.
            if facts.kind not in ("session", "api_key") or facts.subject is None:
                return ThreadPrincipal()
            owner = user_id(facts.subject)
            # Admins read every thread through a session only. An API key's authority is its own
            # role, which M6's wall cannot read in SQL, so a key never widens there and does not
            # here either: the two answers must agree.
            held = await standing(conn, facts) if facts.kind == "session" else None
            return ThreadPrincipal(
                user_id=owner,
                admin=held is not None and at_least(held.role, "admin"),
                key_id=api_key_id(facts.credential_id) if facts.kind == "api_key" else None,
            )

    async def register_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        async with scoped_transaction(self._engine, ctx) as conn:
            facts = await self._facts_for(conn, _RESOURCE_KINDS | {"run"})
            if facts.kind == "run":
                # Only the assistant's run (R12) creates shareable things, and it creates them for
                # its user (``ctx.actor`` is that user): the creator is the user the run's scope
                # names, so what it builds is the user's own, shared with nobody. Any other run
                # creates nothing M1 records.
                scope = (await conn.execute(_RUN_SCOPE)).first()
                if scope is None or not scope.on_behalf_of_user_id:
                    raise err("auth.credential_kind_not_accepted")
                created_by = str(scope.on_behalf_of_user_id)
            else:
                # A delegation has no user or key of the buyer behind it: its resolver-built actor.
                created_by = actor_id(facts) or ctx.actor.id
            await conn.execute(
                _INSERT_RESOURCE, {"kind": ref.kind, "id": ref.id, "created_by": created_by}
            )

    async def forget_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._facts_for(conn, _RESOURCE_KINDS)
            # The shares go with it (foreign key, ON DELETE CASCADE).
            await conn.execute(_DELETE_RESOURCE, {"kind": ref.kind, "id": ref.id})

    @staticmethod
    async def _facts_for(conn: AsyncConnection, kinds: frozenset[str]) -> CredentialFacts:
        facts = await credential_facts(conn)
        if facts is None:
            raise err("auth.unauthenticated")
        if facts.kind not in kinds:
            raise err("auth.credential_kind_not_accepted")
        return facts

    # --- the five steps -------------------------------------------------------------------------

    async def _decide(self, ctx: TenantContext, action: str, target: Target | None) -> bool:
        spec = self._registry.get(action)
        if not self._undo.governs(ctx):
            return spec is not None and await self._steps(ctx, spec, target)
        # An undo context (R32): its one operation -- the operationId being served, not merely an
        # operation that checks the same action -- on its one target, once, and then the session's
        # own steps 2-4, so its user's permissions now are the ceiling. Not in allowed_operations:
        # the assistant's run is never given delete, and undoing a create is one.
        entry = self._undo.reserve(ctx)
        if entry is None:
            return False
        admitted = False
        try:
            admitted = (
                spec is not None
                and CURRENT_OPERATION.get() == entry.operation_id
                and self._registry.operation_action(entry.operation_id) == action
                and target is not None
                and target.ref == entry.target
                and entry.admits_request(CURRENT_REQUEST.get())
                and await self._steps(ctx, spec, target, session_only=True)
            )
        finally:
            self._undo.settle(entry, admitted)
        return admitted

    async def _steps(
        self,
        ctx: TenantContext,
        spec: ActionSpec,
        target: Target | None,
        *,
        session_only: bool = False,
    ) -> bool:
        action = spec.name
        held: Standing | None = None
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                facts = await credential_facts(conn)
                if facts is None or (session_only and facts.kind != "session"):
                    return False
                # Step 1: the credential's kind. A bound job reaches only what its binding names;
                # a plain one every job_ok action. The second read can land after a revocation the
                # first did not see (READ COMMITTED), so it answers the row live or not and only a
                # live row with no bound source is plain: no row, or a dead one, is refused.
                if facts.kind == "job":
                    binding = await current_job_binding(conn)
                    if binding is None or not binding.live:
                        return False
                    if binding.source_kind is not None:
                        return bound_job_allows(binding, spec, target)
                    return spec.job_ok and spec.name not in BOUND_ONLY_ACTIONS
                if facts.kind == "file_link":
                    link = await current_file_link(conn)
                    return link is not None and file_link_allows(link, spec, target)
                if facts.kind == "run":
                    scope = (
                        None if facts.subject is None else (await conn.execute(_RUN_SCOPE)).first()
                    )
                    if scope is None or not scope.on_behalf_of_user_id:
                        return self._run_allows(scope, spec, target, facts)
                    # The assistant's run (R12): its operation list and its user's ceiling always
                    # apply; a run-scoped action must satisfy its run scope as well, never instead.
                    # Failing that, a secondary read the served operation names (step 1, R12
                    # option A), which skips the run scope and is held to its bound targets.
                    # A user read (``declare_user_reads``) reads the user's own view, which no run
                    # scope describes, so its user's ceiling alone decides it.
                    held = None
                    if (
                        spec.run_scope == "none"
                        or self._serving_user_read(spec)
                        or self._run_allows(scope, spec, target, facts)
                    ):
                        held = await self._assistant_standing(conn, scope, spec, target, facts)
                    if held is None:
                        held = await self._secondary_read_standing(conn, scope, spec, target, facts)
                    if held is None:
                        return False
                    delegated = False
                elif facts.kind == "delegation":
                    delegated = True
                elif facts.kind in ("session", "api_key"):
                    delegated = False
                    # A restore session reads, whatever its tenant's state: once the restore has
                    # made the tenant active, step 3 below would otherwise admit it as an owner's.
                    if (
                        facts.kind == "session"
                        and not spec.reads_only
                        and await is_restore_session(conn)
                    ):
                        return False
                    held = await standing(conn, facts)
                    # Step 2: the role, re-read now.
                    if held is None or not at_least(held.role, spec.min_role):
                        return False
                    # Step 4: sharing, for shareable actions below admin.
                    if not await self._shared(conn, facts, held, spec, target):
                        return False
                elif facts.kind == "approval_link":
                    return await self._approval_link_allows(conn, ctx, facts, spec, target)
                else:  # a kind this module does not know
                    return False
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                return False  # the credential is no longer live for this tenant
            raise
        if delegated or held is None:
            return delegated and action in await self._tenancy.delegation_actions(ctx)
        # Step 3: a suspended tenant admits only reads, and only for owners; so does a deleted one,
        # whose only live sessions are its owners' restore sessions.
        state = await self._tenancy.get_tenant_state(ctx)
        if state.state != "active" and not (spec.reads_only and held.role == "owner"):
            return False
        # Step 5: the operator is not a tenant role; nothing above reads it.
        return True

    async def _approval_link_allows(
        self,
        conn: AsyncConnection,
        ctx: TenantContext,
        facts: CredentialFacts,
        spec: ActionSpec,
        target: Target | None,
    ) -> bool:
        """Step 1 for an ``approval_link`` (R16, oaf-api#62): only while serving M9's approve or
        reject, only the answer action, only on its own pending action, and only while that
        action is still pending and live (M9's binding, read now); then steps 2-4 for the
        recipient as they stand now (design 6.13). Nothing is spent here (review round 1
        ruling): an answer that fails in M9 leaves the link usable, and once M9 records an answer
        the action is no longer pending, so every later answer through the link is refused.
        ``getPendingAction`` (oaf-kernel#220) is admitted on the same terms, for the approval
        page to show the action before it is answered; a read spends nothing, and once the
        action is answered the link reads nothing either."""
        link = await current_approval_link(conn)
        wanted = (
            boundary_uuid(target.ref.id)
            if target is not None and target.ref.kind == "pending_action"
            else None
        )
        if (
            link is None
            or not link.pending
            or facts.subject is None
            or CURRENT_OPERATION.get()
            not in APPROVAL_LINK_OPERATIONS | APPROVAL_LINK_READ_OPERATIONS
            or spec.name != APPROVAL_LINK_ACTION
            or wanted is None
            or wanted != link.pending_action_id
        ):
            return False
        # Step 2: the recipient's membership role, re-read now (None once they left).
        held = Standing(cast(Role, link.role), link.membership_id)
        if not at_least(held.role, spec.min_role):
            return False
        # Step 4: sharing, read as the recipient's own session would be.
        recipient = CredentialFacts(
            kind="session", subject=facts.subject, credential_id=facts.credential_id
        )
        if not await self._shared(conn, recipient, held, spec, target):
            return False
        # Step 3: a suspended or deleted tenant admits only owners' reads; an answer is a write.
        state = await self._tenancy.get_tenant_state(ctx)
        if state.state != "active" and not (spec.reads_only and held.role == "owner"):
            return False
        return True

    async def _shared(
        self,
        conn: AsyncConnection,
        facts: CredentialFacts,
        held: Standing,
        spec: ActionSpec,
        target: Target | None,
    ) -> bool:
        if not spec.shareable or target is None or at_least(held.role, "admin"):
            return True
        if target.parents:
            # The owning module lists the whole ancestor chain, flat; any readable one admits it.
            if target.started_by is not None and target.started_by == actor_id(facts):
                return True
            for parent in target.parents:
                if await self._may_read(conn, facts, held, parent):
                    return True
            return False
        return await self._may_use(conn, facts, held, target.ref, spec.name)

    async def _may_read(
        self, conn: AsyncConnection, facts: CredentialFacts, held: Standing, parent: TargetRef
    ) -> bool:
        """``authorize`` allows ``<parent kind>.read`` on the parent, by the same rules."""
        spec = self._registry.get(f"{parent.kind}.read")
        if spec is None or not at_least(held.role, spec.min_role):
            return False
        if not spec.shareable or at_least(held.role, "admin"):
            return True
        return await self._may_use(conn, facts, held, parent, spec.name)

    @staticmethod
    async def _may_use(
        conn: AsyncConnection,
        facts: CredentialFacts,
        held: Standing,
        ref: TargetRef,
        action: str,
    ) -> bool:
        me = actor_id(facts)
        creator = (await conn.execute(_CREATOR, {"kind": ref.kind, "id": ref.id})).scalar()
        if creator is not None and creator == me:
            return True
        # Shares name users and teams; an API key is neither, so only its own creations reach it.
        if facts.kind != "session" or facts.subject is None:
            return False
        found = (
            await conn.execute(
                _SHARED,
                {
                    "kind": ref.kind,
                    "id": ref.id,
                    "action": action,
                    "user": str(facts.subject),
                    "membership": None if held.membership is None else str(held.membership),
                },
            )
        ).first()
        return found is not None

    async def _assistant_standing(
        self,
        conn: AsyncConnection,
        scope: Row[Any],
        spec: ActionSpec,
        target: Target | None,
        facts: CredentialFacts,
    ) -> Standing | None:
        """The assistant's run (R12), steps 1, 2 and 4: the on-behalf-of user's standing when the
        run may take ``spec`` on ``target``, else ``None``. Step 3 is the caller's, as for a
        session.

        Only while serving one of its ``allowed_operations``, and only the action that operation
        checks (the registry's operation table); then the role and the sharing are evaluated for
        the user, never for the run, so the run can never exceed what its user may do now.
        """
        serving = CURRENT_OPERATION.get()
        if (
            serving is None
            or serving not in (scope.allowed_operations or ())
            or self._registry.operation_action(serving) != spec.name
        ):
            return None
        return await self._user_standing(conn, scope, spec, target, facts)

    def _serving_user_read(self, spec: ActionSpec) -> bool:
        """Whether the operation being served is a declared user read of exactly ``spec``.
        ``_assistant_standing`` still requires it in the run's ``allowed_operations``."""
        serving = CURRENT_OPERATION.get()
        return serving is not None and self._registry.user_read(serving) == spec.name

    async def _secondary_read_standing(
        self,
        conn: AsyncConnection,
        scope: Row[Any],
        spec: ActionSpec,
        target: Target | None,
        facts: CredentialFacts,
    ) -> Standing | None:
        """Step 1's secondary reads for the assistant's run (R12 option A, amended 2026-11-19):
        while it serves one of its ``allowed_operations``, a read that operation names
        (``OperationReads``), on a target the owning module bound for this request; then steps 2
        and 4 for its user, and the action's ``run_scope`` is not applied. The on-behalf-of user's
        standing, else ``None``."""
        serving = CURRENT_OPERATION.get()
        if serving is None or serving not in (scope.allowed_operations or ()):
            return None
        entry = self._registry.operation_reads(serving)
        if entry is None or spec.name not in entry.reads or not spec.name.endswith(".read"):
            return None
        if not _bound_target_allows(entry, target):
            return None
        return await self._user_standing(conn, scope, spec, target, facts)

    async def _user_standing(
        self,
        conn: AsyncConnection,
        scope: Row[Any],
        spec: ActionSpec,
        target: Target | None,
        facts: CredentialFacts,
    ) -> Standing | None:
        """Steps 2 and 4 for the run's on-behalf-of user, never for the run: the user's role now
        and what that user's own session may reach by sharing."""
        try:
            user = to_uuid(scope.on_behalf_of_user_id, "usr")
        except ApiError:
            return None  # a value that names no user is no user's ceiling
        row = (await conn.execute(_USER_ROLE, {"user": str(user)})).first()
        if row is None:
            return None  # no longer a member of this tenant
        held = Standing(cast(Role, row.role), row.membership_id)
        if not at_least(held.role, spec.min_role):
            return None
        # Sharing, read as that user's session would be: their own creations and what is shared
        # with them or their teams.
        as_user = CredentialFacts(kind="session", subject=user, credential_id=facts.credential_id)
        if not await self._shared(conn, as_user, held, spec, target):
            return None
        return held

    @staticmethod
    def _run_allows(
        scope: Row[Any] | None,
        spec: ActionSpec,
        target: Target | None,
        facts: CredentialFacts,
    ) -> bool:
        """A run reaches only what its recorded scope names (6.1; the scope is written by M9)."""
        if scope is None or target is None or facts.subject is None or spec.run_scope == "none":
            return False
        ref = target.ref
        own = _boundary_run(facts.subject)
        match spec.run_scope:
            case "bound_connection":
                return ref.id in (scope.bound_connection_ids or ())
            case "pinned_child":
                # A run reads the frozen definition of the agent it is running (M9's worker calls
                # get_frozen with the run credential before it starts the box); it may still only
                # *run* a pinned child, never itself again.
                if spec.name == "agent.read" and ref.id == _running_agent(scope.version_ref):
                    return True
                pinned = PINNED_TARGETS.get(spec.name)
                if pinned is not None and (ref.kind, ref.id) != pinned:
                    # An action pinned to one child reference (M9's ``run.start_diagnostic`` to
                    # ``diagnostic:1``) admits no other, whatever else the scope pins.
                    return False
                return ref.id in (scope.child_refs or ())
            case "own_run":
                return ref.id == own or any(p.kind == "run" and p.id == own for p in target.parents)
            case "own_thread":
                return scope.thread_id is not None and ref.id == scope.thread_id
            case "own_agent_knowledge":
                return ref.id in {scope.agent_id, scope.knowledge_set_id} - {None}
        return False


def _bound_target_allows(entry: OperationReads, target: Target | None) -> bool:
    """``OperationReads.bound_to``: ``catalogue`` reaches no tenant row, so only a check with no
    target; every other binding only a target in the set the owning module resolved for this
    request, for this same binding. No set, or one resolved for another binding, admits nothing,
    so a read on another target is refused even when the user can see it."""
    if entry.bound_to == "catalogue":
        return target is None
    if target is None:
        # The one targetless read under ``run_workflows`` (OpenAgenticFramework#370): a
        # source-free ``checkExpression`` checks against a shape the request supplies and reads no
        # tenant row, as ``catalogue`` admits ``listNodeKinds``. Keyed on the operation being
        # served, so ``getWorkflow``, ``previewExpression`` or any other read with no target is
        # refused, and ``target_pins`` and ``confirmed_target`` admit no targetless read at all.
        return (
            entry.bound_to == "run_workflows"
            and entry.operation_id in RUN_WORKFLOWS_TARGETLESS_OPERATIONS
        )
    bound = CURRENT_BOUND_TARGETS.get()
    return (
        bound is not None and bound.bound_to == entry.bound_to and target.ref.id in bound.target_ids
    )


def _running_agent(version_ref: str | None) -> str | None:
    """The agent id in a run scope's ``version_ref`` (``agent:<id>:<version>``, written by M9), or
    None for any other shape, which then admits nothing."""
    parts = (version_ref or "").split(":")
    if len(parts) == 3 and parts[0] == "agent" and parts[1] and parts[2].isdecimal():
        return parts[1]
    return None


def _boundary_run(subject: uuid.UUID) -> str:
    return f"run_{subject.hex}"
