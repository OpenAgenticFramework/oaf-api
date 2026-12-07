# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The M1 wrappers M2 calls (Ruling I6: this task owns them; Task 19 consumes them), and the run
and broker credentials of the thin slice (oaf-api#290), completed by Phase 2 Task 0 (oaf-api#26).

Each is a thin call to a Task 21a definer, which takes the tenant from database state (the caller's
derived tenant, an authority row, or a lifecycle row of the current transaction), never from an
argument. ``revoke_tenant_credentials`` and ``mint_buyer_api_key`` must run inside M2's own
transaction (the definers read a lifecycle row or a deletion of *this* transaction), so they take
M2's connection; the others open their own ``scoped_transaction`` unless given one.

A credential hash is a bearer value at the database layer: it is passed as a bound parameter only,
and a database error is re-raised as an ``ApiError`` with neither the original error as cause nor
its text.

**The run scope is this module's own table and needs no definer.** ``record_run_scope`` and
``run_scope`` read and write ``m01_identity.run_scopes`` behind the tenant wall, under the caller's
own credential, so the wall is what confines them -- and ``run_scope`` additionally refuses a
``run_id`` that is not the run credential's own subject (ruling R37), which is what lets M3 call it
for the broker without ever reading this table.

**The broker's lookup is two resolutions, not one** (ADR 0014). ``resolve_broker_token`` carries no
credential: A9 answers from the authority schema alone -- the token, its binding, its tenant's
state and the run's live credential hash -- and this module then opens a transaction scoped to
*that* credential to read the run's scope. The second read answers only if the run credential
really is live for that tenant, so a token whose run has ended resolves to nothing even if the
token row itself were still there.
"""

import hmac
import json
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import (
    UNBOUND,
    BrokerBinding,
    BrokerGrant,
    BuyerApiKey,
    RunScope,
    TargetRef,
    Unbound,
)
from oaf_kernel.db import no_tenant_transaction, scope_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity.bearer import bearer_hash, new_value
from oaf_api.m01_identity.common import api_key_id, err, names_nothing
from oaf_api.m01_identity.links import ref_uuid
from oaf_api.m01_identity.undo_context import UNDO_CONTEXTS, UndoContexts

_HASH_LENGTH = 64
#: A broker token's value: 256 random bits as 64 lowercase hex, and **deliberately not** the bearer
#: value format of an ``oaf.credentials`` row (``bearer.py``, contracts C73). A broker token is
#: accepted by the broker and by no platform API (ruling R1), and the resolver refuses anything
#: that is not exactly in that format before it reads anything -- so the shape itself is the first
#: of the two reasons a broker token can never resolve as a credential, the second being that it
#: has no ``oaf.credentials`` row at all.
_BROKER_TOKEN_BYTES = 32

_MINT_DELEGATION = text("SELECT oaf.mint_delegation(:hash, CAST(:installation AS uuid))")
_MINT_FOR_GRANT = text("SELECT oaf.mint_delegation_for_grant(:hash, CAST(:grant AS uuid))")
_MINT_INSTALL = text("SELECT oaf.mint_install_delegation(:hash, CAST(:buyer AS uuid))")
_REVOKE_DELEGATIONS = text(
    "SELECT oaf.revoke_delegations(CAST(:installation AS uuid), CAST(:grant AS uuid))"
)
_REVOKE_TENANT = text("SELECT oaf.revoke_tenant_credentials()")
_MINT_BUYER_KEY = text(
    "SELECT k.api_key_id, k.credential, k.expires_at "
    "FROM oaf.mint_buyer_api_key(CAST(:lifecycle AS uuid)) k"
)

# --- the run scope: this module's own table, behind the wall ------------------------------------

_SCOPE_COLUMNS = (
    "version_ref, started_by, bound_connection_ids, providers, child_refs, agent_id, thread_id, "
    "knowledge_set_id, on_behalf_of_user_id, allowed_operations"
)
# The kind is a clause rather than a check on ``ctx``: the contract admits a person's credential,
# a parent run's (a child run's scope is recorded by its parent) and a firing's bound ``job`` (a
# triggered start, oaf-api#420 and oaf-api#421), and nothing else. Written this way so the kind that
# decides comes from the database on the same statement as the write, and a zero row count is the
# one thing that clause can cause.
#
# A ``job`` is admitted only when ``oaf.current_job_binding()`` says it is bound to a firing (one
# of ``FIRING_SOURCE_KINDS``), live, and bound to the trigger the start names: a firing of trigger
# A cannot record a scope for a run of trigger B. A trigger is named only under a firing's
# credential. That definer matches the credential row on the scope's hash **and** tenant, so the
# binding it answers is the firing's own, in the firing's tenant, and the row is written in that
# same tenant by ``oaf.current_tenant()``. A plain ``job`` (``oaf.dequeue_job()``: sweeps,
# deliveries, notifications) and an ``oauth_flow`` job have no business starting a run and stay
# refused, as does any credential of another tenant.
#
#: The bound ``job`` kinds a triggered start runs under (M01 *Amendments (2026-11-17,
#: oaf-api#420)* items 1 and 6): every firing's credential, and no other bound kind.
FIRING_SOURCE_KINDS = (
    "webhook_firing",
    "schedule_firing",
    "watcher_poll",
    "email_firing",
    "test_firing",
)
_FIRING_KINDS_SQL = ", ".join(f"'{kind}'" for kind in FIRING_SOURCE_KINDS)
_RECORD_RUN_SCOPE = text(
    f"INSERT INTO m01_identity.run_scopes (tenant_id, run_id, {_SCOPE_COLUMNS}) "
    "SELECT oaf.current_tenant(), :run, :version_ref, :started_by, :connections, :providers, "
    ":children, :agent, :thread, :knowledge, :on_behalf_of, :operations "
    # The assistant's run acts for the person whose session starts it, and for nobody else
    # (ruling R12, oaf-api#46): a scope naming an on-behalf-of user is written only under that
    # user's own session, so no caller can borrow another person's permissions as its ceiling.
    "WHERE (CAST(:on_behalf_of_user AS uuid) IS NULL OR ("
    "(SELECT oaf.current_credential_kind()) = 'session' "
    "AND oaf.current_subject() = CAST(:on_behalf_of_user AS uuid))) "
    "AND (((SELECT oaf.current_credential_kind()) IN ('session', 'api_key', 'run') "
    "AND CAST(:trigger AS text) IS NULL) "
    "OR ((SELECT oaf.current_credential_kind()) = 'job' AND EXISTS ("
    "SELECT 1 FROM oaf.current_job_binding() b "
    f"WHERE b.source_kind IN ({_FIRING_KINDS_SQL}) AND b.live "
    "AND b.scope ->> 'trigger_id' = CAST(:trigger AS text))) "
    # An alert rule's job (glue#372, P4S-40): one run of its rule's own workflow, no trigger
    # named. The version is M9's to hold to current_published; this clause holds the workflow.
    "OR ((SELECT oaf.current_credential_kind()) = 'job' AND CAST(:trigger AS text) IS NULL "
    "AND EXISTS (SELECT 1 FROM oaf.current_job_binding() b "
    "WHERE b.source_kind = 'alert_rule' AND b.live "
    "AND split_part(CAST(:version_ref AS text), ':', 1) = 'workflow' "
    "AND split_part(CAST(:version_ref AS text), ':', 2) "
    "= 'wf_' || replace(b.scope ->> 'workflow_id', '-', ''))))"
)
# Why nothing was written, read in the same transaction: a kind the row admits (so the trigger
# was wrong, missing, or named by a credential that may not name one) or a kind it does not.
_RUN_SCOPE_REFUSAL = text(
    "SELECT (SELECT oaf.current_credential_kind()) IN ('session', 'api_key', 'run') "
    "OR EXISTS (SELECT 1 FROM oaf.current_job_binding() b "
    f"WHERE b.source_kind IN ({_FIRING_KINDS_SQL}, 'alert_rule') AND b.live)"
)
_READ_RUN_SCOPE = text(
    f"SELECT {_SCOPE_COLUMNS} FROM m01_identity.run_scopes r "
    "WHERE r.tenant_id = oaf.current_tenant() AND r.run_id = :run "
    "AND r.run_id = oaf.current_subject() "
    "AND (SELECT oaf.current_credential_kind()) = 'run'"
)
# The undo context's check (R32): the run's on-behalf-of user, read behind the wall under the
# person's own session, so another tenant's run answers nothing.
_ON_BEHALF_OF_USER = text(
    "SELECT r.on_behalf_of_user_id, oaf.current_subject() AS subject "
    "FROM m01_identity.run_scopes r "
    "WHERE r.tenant_id = oaf.current_tenant() AND r.run_id = :run "
    "AND (SELECT oaf.current_credential_kind()) = 'session'"
)

# --- run and broker credentials: the authority schema, through A9, A13's siblings ---------------
# (A13 itself, and the lease renewal oaf.renew_run_credential, are called only by M9's definers.)

_REVOKE_RUN = text("SELECT oaf.revoke_current_run_credential()")
_ISSUE_BROKER = text("SELECT oaf.issue_broker_token(:hash, CAST(:run AS uuid))")
_BIND_BROKER = text("SELECT oaf.bind_broker_token(CAST(:run AS uuid), :source)")
_REVOKE_BROKER = text("SELECT oaf.revoke_broker_tokens(CAST(:run AS uuid))")
_RESOLVE_BROKER = text(
    "SELECT b.tenant_id, b.run_id, b.bound_source, b.tenant_state, b.run_credential_hash, "
    "b.expires_at FROM oaf.resolve_broker_token(:hash) b"
)
_BROKER_TOKEN_REVOKED = text(
    "INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) "
    "VALUES (oaf.current_tenant(), 'identity.broker_token.revoked', "
    "CAST(:actor AS jsonb), CAST(:payload AS jsonb))"
)
#: How a ``BrokerBinding`` is written into ``oaf.broker_tokens.bound_source``: one column, so the
#: kind is part of the value. Without the prefix a box address and a runner id could collide and a
#: token bound to one would resolve for the other.
_BINDING_PREFIX = {"box_address": "box:", "runner_id": "runner:"}


def _sqlstate(exc: DBAPIError) -> str | None:
    return getattr(exc.orig, "sqlstate", None)


class DefinerFailed(RuntimeError):
    """A definer failed for a reason that is not a refusal. Carries the SQLSTATE only."""


def _refusal(exc: DBAPIError) -> Exception:
    """A definer's refusal as M1's error. Anything unexpected stays an internal error."""
    state = _sqlstate(exc)
    if state in ("42501", "22023", "P0002"):
        return err("auth.forbidden")
    return DefinerFailed(f"definer failed (SQLSTATE {state})")


def _check_hash(token_hash: str) -> None:
    if len(token_hash) != _HASH_LENGTH or any(c not in "0123456789abcdef" for c in token_hash):
        raise err("request.validation")


def _json(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True)


def _bound_source(binding: BrokerBinding) -> str:
    """One ``bound_source`` string for a ``BrokerBinding``: exactly one field, with its kind.

    Both fields set, or neither, is ``request.validation`` rather than a guess: a binding that
    named a box *and* a runner would be stored as one of the two and then match a presentation the
    caller never asked for.
    """
    named = {
        field: value
        for field, value in (
            ("box_address", binding.box_address),
            ("runner_id", binding.runner_id),
        )
        if value
    }
    if len(named) != 1:
        raise err("request.validation")
    field, value = next(iter(named.items()))
    return f"{_BINDING_PREFIX[field]}{value}"


class PostgresCredentials:
    """M1's credential wrappers for M2 (phase 1 part of ``Credentials``)."""

    def __init__(self, engine: AsyncEngine, *, undo_contexts: UndoContexts = UNDO_CONTEXTS) -> None:
        self._engine = engine
        self._undo = undo_contexts

    @asynccontextmanager
    async def _txn(
        self, ctx: TenantContext, conn: AsyncConnection | None
    ) -> AsyncIterator[AsyncConnection]:
        if conn is not None:
            yield conn
            return
        async with scoped_transaction(self._engine, ctx) as own:
            yield own

    async def _call(
        self,
        ctx: TenantContext,
        statement: Any,
        params: dict[str, Any],
        conn: AsyncConnection | None,
    ) -> Any:
        async with self._txn(ctx, conn) as c:
            try:
                return (await c.execute(statement, params)).scalar_one()
            except DBAPIError as exc:
                refusal = _refusal(exc)
            raise refusal

    def delegation_value(self, buyer_id: str) -> tuple[SecretStr, str]:
        """A fresh delegation value naming ``buyer_id`` (contracts C73), and its hash: what M2
        hands ``mint_delegation_credential`` or ``mint_install_delegation``, and the token it shows
        the publisher once. The tenant part is the buyer M2's own view names; a wrong one makes a
        delegation that never resolves."""
        value = new_value("delegation", buyer_id)
        return value, bearer_hash(value.get_secret_value())

    async def mint_delegation_credential(
        self,
        ctx: TenantContext,
        token_hash: str,
        installation_id: str | None,
        support_grant_id: str | None,
        expires_at: datetime,
        *,
        conn: AsyncConnection | None = None,
    ) -> None:
        """The delegation row through ``oaf.mint_delegation`` (installation form) or
        ``oaf.mint_delegation_for_grant`` (support-grant form); the buyer comes from the database,
        and the row's subject is the minting caller's (the publisher actor, for audit).

        ``token_hash`` is the sha256 of a value the caller built with ``bearer.new_value(
        "delegation", buyer)``, the buyer its own M2 view names for that installation or grant
        (contracts C73); a value naming another tenant makes a delegation that never resolves.

        The expiry is the definer's: 15 minutes, capped at the grant's for the grant form
        (oaf-api#138, ruling S3; the installation form minted one hour before it). ``expires_at``
        cannot lengthen either.
        """
        _check_hash(token_hash)
        if (installation_id is None) == (support_grant_id is None):
            raise err("request.validation")
        if installation_id is not None:
            params = {"hash": token_hash, "installation": str(to_uuid(installation_id, "inst"))}
            await self._call(ctx, _MINT_DELEGATION, params, conn)
        else:
            assert support_grant_id is not None
            params = {"hash": token_hash, "grant": str(to_uuid(support_grant_id, "sgr"))}
            await self._call(ctx, _MINT_FOR_GRANT, params, conn)

    async def mint_install_delegation(
        self,
        ctx: TenantContext,
        token_hash: str,
        buyer_id: str,
        expires_at: datetime,
        *,
        conn: AsyncConnection | None = None,
    ) -> str:
        """A publisher's first install into its own buyer: the new installation's id."""
        _check_hash(token_hash)
        params = {"hash": token_hash, "buyer": str(to_uuid(buyer_id, "ten"))}
        installation = await self._call(ctx, _MINT_INSTALL, params, conn)
        return from_uuid(installation, "inst")

    async def revoke_delegations(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        conn: AsyncConnection | None = None,
    ) -> None:
        """Every delegation for that installation or grant, at once; exactly one argument."""
        if (installation_id is None) == (support_grant_id is None):
            raise err("request.validation")
        params = {
            "installation": None
            if installation_id is None
            else str(to_uuid(installation_id, "inst")),
            "grant": None if support_grant_id is None else str(to_uuid(support_grant_id, "sgr")),
        }
        await self._call(ctx, _REVOKE_DELEGATIONS, params, conn)

    async def revoke_tenant_credentials(self, ctx: TenantContext, *, conn: AsyncConnection) -> None:
        """M2's self-deletion transaction, last step: every credential and job of the tenant."""
        await self._call(ctx, _REVOKE_TENANT, {}, conn)

    # --- run scopes and run credentials (oaf-api#290) -------------------------------------------

    async def record_run_scope(
        self, ctx: TenantContext, run_id: str, scope: RunScope, *, trigger_id: str | None = None
    ) -> None:
        """What a run's credential will reach, written before the run is enqueued (6.1).

        ``trigger_id`` is a triggered start's trigger (oaf-api#420): required under a firing's
        credential and equal to its bound trigger, refused (``auth.forbidden``) under any
        other credential. It is checked, not stored.

        The tenant is the caller's own, taken from the database by ``oaf.current_tenant()`` and
        never from ``ctx``, so a scope can only ever be recorded in the tenant whose credential is
        in scope. A second scope for one run is refused (``auth.run_scope_exists``): the scope is
        what every later ``authorize`` decision for that run reads, so a rewrite would widen a
        running run.
        """
        run = to_uuid(run_id, "run")
        on_behalf_of_user = None
        if scope.on_behalf_of_user_id is not None:
            # A value that names no user is refused, as one naming another user is below.
            on_behalf_of_user = str(
                names_nothing(scope.on_behalf_of_user_id, "usr", "auth.forbidden")
            )
        # Read as ``authorize`` reads a binding's target (``ref_uuid``): the uuid inside the
        # boundary id. One that is not a boundary id names no trigger of any binding.
        trigger = None
        if trigger_id is not None:
            named = ref_uuid(TargetRef(kind="trigger", id=trigger_id))
            if named is None:
                raise err("auth.forbidden")
            trigger = str(named)
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                written = await conn.execute(
                    _RECORD_RUN_SCOPE,
                    {
                        "run": run,
                        "trigger": trigger,
                        "version_ref": scope.version_ref,
                        "started_by": scope.started_by,
                        "connections": sorted(scope.bound_connection_ids),
                        "providers": sorted(scope.providers),
                        "children": sorted(scope.child_refs),
                        "agent": scope.agent_id,
                        "thread": scope.thread_id,
                        "knowledge": scope.knowledge_set_id,
                        "on_behalf_of": scope.on_behalf_of_user_id,
                        "on_behalf_of_user": on_behalf_of_user,
                        "operations": (
                            None
                            if scope.allowed_operations is None
                            else sorted(scope.allowed_operations)
                        ),
                    },
                )
            except DBAPIError as exc:
                refusal = (
                    err("auth.run_scope_exists") if _sqlstate(exc) == "23505" else _refusal(exc)
                )
            else:
                if written.rowcount == 1:
                    return
                admitted = (await conn.execute(_RUN_SCOPE_REFUSAL)).scalar()
                refusal = err("auth.forbidden" if admitted else "auth.credential_kind_not_accepted")
        raise refusal

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope:
        """The recorded scope of ``ctx``'s **own** run (ruling R37).

        ``run_id`` must be the run credential's subject: the statement asks the database for it
        (``oaf.current_subject()``) rather than comparing anything the caller passed, so the one
        answer for a wrong kind, another run's id and a run with no recorded scope is the same
        ``auth.forbidden``. M3 calls this for ``credential_for_broker_provider``, which is why it
        never reads this table itself.
        """
        run = to_uuid(run_id, "run")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await conn.execute(_READ_RUN_SCOPE, {"run": run})).first()
        if row is None:
            raise err("auth.forbidden")
        return RunScope(
            version_ref=row.version_ref,
            started_by=row.started_by,
            bound_connection_ids=frozenset(row.bound_connection_ids or ()),
            providers=frozenset(row.providers or ()),
            child_refs=frozenset(row.child_refs or ()),
            agent_id=row.agent_id,
            thread_id=row.thread_id,
            knowledge_set_id=row.knowledge_set_id,
            on_behalf_of_user_id=row.on_behalf_of_user_id,
            allowed_operations=(
                None if row.allowed_operations is None else frozenset(row.allowed_operations)
            ),
        )

    async def on_behalf_of_undo_context(
        self,
        ctx: TenantContext,
        run_id: str,
        operation_id: str,
        target: TargetRef,
        *,
        body_digest: str | None = None,
        if_match: int | None | Unbound = UNBOUND,
    ) -> TenantContext:
        """M15's undo only, in-process (rulings R19, R32; ``undo_context.py``).

        ``ctx`` must be the session of the user the assistant's run ``run_id`` acts for, read from
        the run's recorded scope behind the wall; anything else -- another kind, another user (an
        admin included), a run with no on-behalf-of user, another tenant's run, an id that names
        no run -- is the one ``auth.forbidden``. The context returned keeps ``ctx``'s credential
        hash and actor, takes the audit source ``assistant`` and a new request id, and
        ``authorize`` admits it to ``operation_id`` on ``target`` once, within the user's
        permissions at that moment.

        ``body_digest`` and ``if_match`` bind it to that exact call (oaf-kernel#172): once either
        is given, ``authorize`` admits it only while serving a request with the same digest (when
        one was given) and the same ``If-Match`` (``None``, or left out beside a digest: no
        ``If-Match`` at all).
        """
        if ctx.credential != "session":
            raise err("auth.forbidden")
        run = names_nothing(run_id, "run", "auth.forbidden")
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (await conn.execute(_ON_BEHALF_OF_USER, {"run": run})).first()
        if (
            found is None
            or found.subject is None
            or not found.on_behalf_of_user_id
            or names_nothing(found.on_behalf_of_user_id, "usr", "auth.forbidden") != found.subject
        ):
            raise err("auth.forbidden")
        undo = ctx.model_copy(update={"source": "assistant", "request_id": new_id("req")})
        bound: tuple[str | None, int | None] | None = None
        if body_digest is not None or not isinstance(if_match, Unbound):
            bound = (body_digest, None if isinstance(if_match, Unbound) else if_match)
        self._undo.issue(undo, run_id, operation_id, target, bound)
        return undo

    async def revoke_run_credential(self, ctx: TenantContext) -> None:
        """The run's own credential, at run end. The definer takes no argument, so this reaches
        the credential in scope and nothing else."""
        await self._call(ctx, _REVOKE_RUN, {}, None)

    # --- broker tokens (ruling R1, ADR 0019) ----------------------------------------------------

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        """A broker-only token for ``ctx``'s own run, unusable until bound (ADR 0019 rule 2).

        The value is generated here and only its hash reaches the database, as for every other
        bearer value in this module. It never outlives the run credential that issued it: the
        definer takes the expiry from that credential's own row.
        """
        value = SecretStr(secrets.token_hex(_BROKER_TOKEN_BYTES))
        params = {
            "hash": bearer_hash(value.get_secret_value()),
            "run": str(to_uuid(run_id, "run")),
        }
        await self._call(ctx, _ISSUE_BROKER, params, None)
        return value

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        """The box address or the runner id, set once. Exactly one of the two, else
        ``request.validation``; a second binding is ``auth.broker_token_already_bound``."""
        params = {"run": str(to_uuid(run_id, "run")), "source": _bound_source(binding)}
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                await conn.execute(_BIND_BROKER, params)
            except DBAPIError as exc:
                refusal = (
                    err("auth.broker_token_already_bound")
                    if _sqlstate(exc) == "55000"
                    else _refusal(exc)
                )
            else:
                return
        raise refusal

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        """Every broker token of ``ctx``'s own run, with the event in the same transaction.

        The event is what makes a broker cache drop the token, so it is written in the transaction
        of the change (ruling R10): a committed revocation with no event would leave the broker
        serving a token the database has already refused.
        """
        run = to_uuid(run_id, "run")
        actor = {"kind": ctx.actor.kind, "id": ctx.actor.id}
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                revoked = (await conn.execute(_REVOKE_BROKER, {"run": str(run)})).scalar_one()
                if revoked:
                    await conn.execute(
                        _BROKER_TOKEN_REVOKED,
                        {"actor": _json(actor), "payload": _json({"run_id": run_id})},
                    )
            except DBAPIError as exc:
                refusal = _refusal(exc)
            else:
                return
        raise refusal

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        """The broker's lookup: a live, bound, source-matching token to its run.

        Two resolutions, as the module docstring sets out. A9 answers without any credential; the
        run's scope is then read in a transaction scoped to the run credential A9 named, so a
        token whose run has ended reaches nothing. ``auth.broker_token_invalid`` is the one answer
        for an unknown, revoked or expired token, a wrong source and a run that is over.

        A live token that is not bound yet is ``auth.broker_token_unbound`` (contract section 5,
        oaf-api#26): A9 answers its row with no run credential hash, so it reaches nothing either
        way. Only a caller already holding the token can be told this, which is why it is no oracle.

        The order is live, bound, source, then the workspace state: neither an unbound nor a
        wrong-source presentation learns anything about the tenant.
        """
        _check_hash(token_hash)
        # A presentation naming no source (or two) matches no binding: refused as a wrong source,
        # not as a malformed request, so the broker's caller learns nothing more from it.
        try:
            presented: str | None = _bound_source(source)
        except ApiError:
            presented = None
        async with no_tenant_transaction(self._engine) as conn:
            try:
                row = (await conn.execute(_RESOLVE_BROKER, {"hash": token_hash})).first()
            except DBAPIError as exc:
                raise _refusal(exc) from None
        if row is None:
            raise err("auth.broker_token_invalid")
        if row.bound_source is None:
            raise err("auth.broker_token_unbound")
        if presented is None or not hmac.compare_digest(row.bound_source, presented):
            raise err("auth.broker_token_invalid")
        if row.tenant_state != "active":
            raise err("tenant.suspended" if row.tenant_state == "suspended" else "tenant.deleted")
        if row.run_credential_hash is None:
            raise err("auth.broker_token_invalid")
        tenant_id = from_uuid(row.tenant_id, "ten")
        run_id = from_uuid(row.run_id, "run")
        scope = await self._scope_for_broker(row.run_credential_hash, tenant_id, row.run_id)
        return BrokerGrant(
            tenant_id=tenant_id,
            run_id=run_id,
            version_ref=scope.version_ref,
            bound_connection_ids=scope.bound_connection_ids,
            providers=scope.providers,
            run_credential_hash=SecretStr(row.run_credential_hash),
            # The token's own expiry (oaf-runner#4): the broker caps its grant cache at it.
            expires_at=row.expires_at,
        )

    async def _scope_for_broker(self, hash_: str, tenant_id: str, run: Any) -> RunScope:
        """The run's recorded scope, read under the run's own credential.

        ``scope_transaction`` is the resolver's admission, not a convenience: it admits the
        ``(hash, tenant)`` pair only when both agree with one live row, so this read is the second
        independent resolution and not a restatement of the first.
        """
        try:
            async with scope_transaction(self._engine, SecretStr(hash_), tenant_id) as (conn, kind):
                if kind != "run":
                    raise err("auth.broker_token_invalid")
                row = (await conn.execute(_READ_RUN_SCOPE, {"run": run})).first()
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                raise err("auth.broker_token_invalid") from None
            raise
        if row is None:
            raise err("auth.broker_token_invalid")
        return RunScope(
            version_ref=row.version_ref,
            started_by=row.started_by,
            bound_connection_ids=frozenset(row.bound_connection_ids or ()),
            providers=frozenset(row.providers or ()),
            child_refs=frozenset(row.child_refs or ()),
        )

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        """Not revoked, not expired, for its own tenant (M12's 5-second stream re-check)."""
        try:
            async with scope_transaction(self._engine, ctx.credential_hash, ctx.tenant_id) as (
                _conn,
                kind,
            ):
                return kind in ("session", "api_key", "run", "delegation")
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                return False
            raise

    async def mint_buyer_api_key(
        self, ctx: TenantContext, lifecycle_id: str, *, conn: AsyncConnection
    ) -> BuyerApiKey:
        """M2's ``create_buyer_tenant`` only, in its transaction: the buyer's admin-role,
        self-rotating first key, keyed on the ``create`` lifecycle row of this transaction."""
        params = {"lifecycle": str(to_uuid(lifecycle_id, "lcy"))}
        try:
            row = (await conn.execute(_MINT_BUYER_KEY, params)).one()
        except DBAPIError as exc:
            refusal = _refusal(exc)
        else:
            return BuyerApiKey(
                api_key_id=api_key_id(row.api_key_id),
                value=SecretStr(row.credential),
                role="admin",
                expires_at=row.expires_at,
            )
        raise refusal
