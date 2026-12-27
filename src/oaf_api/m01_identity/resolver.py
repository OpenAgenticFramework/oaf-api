# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The real ``ContextResolver`` (M01 section 2): a presented credential to a ``TenantContext``.

``resolve(request)`` takes the one ``Authorization: Bearer`` value and refuses it, before any
database query, unless it is exactly in the bearer value format (``bearer.py``; contracts C73). It
reads the tenant from the value's non-secret tenant part, hashes the **whole** value, and admits the
pair through ``resolve_credential``, which also requires the row's kind to be the one the prefix
names. Every refusal of a presented value, whatever its reason, is the same ``None``: the kernel's
one 401 ``auth.unauthenticated``, with the same body and no detail.

``resolve_credential(hash, tenant)`` is the whole admission: it opens ``scope_transaction`` with the
hash and the tenant, so the database admits the pair only when both agree with one live row; reads
the credential's kind and subject; sets ``source`` and ``actor`` by M01's source table; asks M2 for
the tenant's state; and refuses a suspended tenant for everything but an owner's session, and a
deleted one for everything but its owners' restore sessions (the only sessions a deleted tenant
keeps: deletion revoked every other credential). Internal calls forward the ``(hash, tenant)`` pair
and come in here directly; they never parse a value.

Admissions are cached per process, keyed by ``(hash, tenant)`` (ADR 0014 *open bug class*: every key
includes the tenant), for ``ttl`` seconds, and dropped on ``tenancy.tenant.*`` events and on the
``identity.*`` events that end a credential. A cached admission only saves this lookup: every later
transaction of the request derives the tenant from the live credential again, so a revoked
credential is refused at its first data access whatever the cache holds.

**What drives the invalidation** (oaf-api#145): :meth:`PostgresContextResolver.refresh_forever`,
started by the lifespan of each process that holds a cache -- ``create_app`` and
``create_internal_app``. It must be each process, because the cache is a plain ``dict`` on this
instance and there is one instance per process: a separate worker or sweeper polling these outboxes
would invalidate only its own. Several pollers do not interfere -- both readers are ``STABLE`` and
each cursor lives on its own instance.

**Which events drop what** (oaf-api#20):

* **an identity event drops its own tenant's admissions**: every type ending in ``.revoked``, and
  the two changes that end a credential under another name, ``identity.member.removed`` (the
  member's sessions in that tenant) and ``identity.api_key.rotated`` (the replaced key). Revoking a
  session, a delegation or a tenant's credentials writes its ``.revoked`` row inside the definer
  that revokes, in the tenant the credential reaches (m01_identity/0055), so no path revokes
  without it. The event names no credential, so the whole tenant is dropped;
* **a tenancy event drops everything, and that is the intended design.** M2's ``read_outbox``
  answers no tenant, and mapping an event to one would grant this process a read across every
  tenant's outbox. Tenant lifecycle changes are rare and a dropped admission costs one lookup.

It leaves out a run's or a job's credential, which its own claim or end revokes with no event. As
for every kind, ``scope_transaction`` refuses a revoked one before the caller's body runs a query,
whatever this cache holds.

What polling genuinely closes is tenant **state**: ``scope_transaction`` never asks it, so a
suspended tenant admitted from this cache has nothing else to catch it.

**The first-admin gate** (M01 section 2, *the first-admin exception*; README C26; oaf-api#242).
The session ``createFirstAdmin`` and ``recoverOperatorAccess`` hand off is issued without a second
factor, because none can exist yet. Until its user confirms enrolment, ``resolve(request)`` admits
that session only to ``ADMITTED_BEFORE_ENROLMENT`` -- the five operations the contract names, plus
``refreshSession`` and ``logoutEverywhere`` (ruling on oaf-api#281) -- and answers every other route
``auth.two_factor_enrolment_required`` (403). "That session" is read as
the fake reads it: a session whose user is the installation operator and has no confirmed
two-factor enrolment, which is exactly the state A131 leaves and A132 restores. It is decided in the
database, through A46 and A139 (both already ``oaf_app``'s), not from anything the request carries.

**The same gate for a workspace that requires two-factor** (oaf-api#91). A workspace can be set to
require a second factor of its members (``updateTenantAuthPolicy``), and until this ticket the
setting could only be satisfied by somebody already enrolled: entering the workspace answered
``auth.step_up_required``, which a user with no seed cannot answer, so turning it on locked out
every member who had not set two-factor up. A member of such a workspace who is not enrolled is now
held to **enrolment** -- the same ``ADMITTED_BEFORE_ENROLMENT`` list, the same
``auth.two_factor_enrolment_required`` -- and reaches the workspace once they enrol. That covers
somebody who registers or accepts an invitation into one too: the gate asks about the session in
hand and about nothing else the request carries, so no sign-up path has to remember to apply it.
The question is ``oaf.current_session_enrolment_required()`` (m01_identity/0053), asked of the
session's **own** tenant and ORed into the statement above.

**Turning the setting on does not cut off the people already signed in.** The policy row records
when the setting was last turned on (``require_two_factor_since``), and the gate holds only a
session whose login is at or after it, so an admin who turns it on at four o'clock does not strand
everybody mid-task; each of them is held at their next login. A row whose flag is on with no start
time at all -- which 0053 backfills, so only a row written outside ``updateTenantAuthPolicy`` can
still be in that state -- is read as "since always" rather than as "never": of the two readings
only that one refuses to keep the defect this gate removes.

**Cached in the safe direction only.** The flag is part of the admission, so a user who is not
enrolment-only costs nothing per request. A cached ``True`` is re-read on every refused request, so
the gate lifts at the first request after ``confirmTwoFactorEnrollment`` -- or after the policy is
turned off again -- rather than when the entry expires. A cached ``False`` cannot go stale into a
hole: an enrolled operator becomes unenrolled only through A132, which revokes every session that
user holds, and a revoked session is refused at its first data access whatever this cache says. For
the workspace policy a cached ``False`` can outlive its reason in one case: a member who removes
their factor from another workspace, which does not require it, keeps a session here until the entry
expires, a few seconds later, and is then held. Only ``resolve(request)`` gates -- the public door,
including the routes the gateway forwards to ``oaf-auth`` (oaf-api#281), whose operation it reads
through ``gateway.operation_of``. That covers a forwarded request **with a bearer** only: one that
carries just the refresh cookie resolves to no caller here, so ``oaf-auth`` applies the same gate to
the refresh family on its cookie-authenticated operations
(``routes_auth._refuse_before_enrolment``).
An internal call (``resolve_credential``) forwards a credential a public request already presented,
and the enrolment flow itself makes such calls (M3's seal of the new seed).
"""

import asyncio
import logging
import math
import time
from collections.abc import AsyncIterator, Callable, Iterable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, replace
from typing import Protocol

from oaf_kernel.context import Actor, AuditSource, TenantContext
from oaf_kernel.db import no_tenant_transaction, scope_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.requests import Request

from oaf_api.m01_identity.authorize import TenancyReads
from oaf_api.m01_identity.bearer import bearer_hash, parse_value
from oaf_api.m01_identity.common import (
    CredentialFacts,
    CredentialKindName,
    api_key_id,
    credential_facts,
    err,
    standing,
    user_id,
)
from oaf_api.m12_outside_doors.gateway import operation_of
from oaf_api.settings import ADMISSION_ENV

logger = logging.getLogger(__name__)

#: Identity events that end a credential under a type not ending in ``.revoked``.
_ENDS_A_CREDENTIAL = frozenset({"identity.member.removed", "identity.api_key.rotated"})

MCP_PREFIX = "/v1/mcp"
DEFAULT_TTL = 5.0
# How often a process re-reads the outboxes. Shorter than ``DEFAULT_TTL`` on purpose: at or above it
# the expiry would bound staleness first and the poll would buy nothing.
DEFAULT_REFRESH_S = 1.0
# A deadline per round. Without one, a stalled connection does not fail -- it hangs, so the round
# cap below cannot bound ``catch_up`` and the process would keep serving with expiry-only
# invalidation for as long as the stall lasted, with nothing raised and nothing logged.
POLL_TIMEOUT_S = 10.0

_ON_BEHALF_OF = text(
    "SELECT r.on_behalf_of_user_id FROM m01_identity.run_scopes r "
    "WHERE r.tenant_id = oaf.current_tenant() AND r.run_id = oaf.current_subject()"
)
# The gate's question, in the database, as two reasons ORed into one answer (oaf-api#91):
#
# * the first-admin exception -- the installation operator (A46, which refuses a restore session)
#   with no confirmed two-factor enrolment (A139's ``two_factor_enrolled``);
# * this session's own workspace requiring two-factor of a user who has not enrolled
#   (``oaf.current_session_enrolment_required()``, m01_identity/0053), which also carries the
#   grace that keeps a session signed in before the setting was turned on out of the gate.
#
# One SQL statement and one code for both: nothing a caller sees says which reason held it, and the
# route list that lifts the gate is the same list either way.
_LINK_TENANT_STATE = text("SELECT oaf.link_tenant_state()")
_ENROLMENT_ONLY = text(
    "SELECT (COALESCE(oaf.current_credential_is_operator(), false) "
    "        AND NOT COALESCE((SELECT p.two_factor_enrolled FROM oaf.my_profile() p), false)) "
    "    OR COALESCE(oaf.current_session_enrolment_required(), false)"
)
# M01 section 2: what a first-admin or recovered session may call before it enrols.
ENROLMENT_OPERATIONS = frozenset(
    {
        "getCurrentUser",
        "startTwoFactorEnrollment",
        "confirmTwoFactorEnrollment",
        "logout",
        "getSetupStatus",
    }
)
# The two refresh-family operations the ruling on oaf-api#281 adds to that list: ``refreshSession``
# only reissues a token the gate holds in the same way (without it an enrolment slower than the
# access-token lifetime locks the admin out), and ``logoutEverywhere`` only takes access away.
# ``oaf-auth`` admits them for the family too (``routes_auth._refuse_before_enrolment``).
ADMITTED_BEFORE_ENROLMENT = ENROLMENT_OPERATIONS | {"refreshSession", "logoutEverywhere"}
# A76: whole finished transactions after a transaction cursor; ``xact`` is the cursor to pass back.
_READ_OUTBOX = text(
    "SELECT o.xact, o.tenant_id, o.type FROM m01_identity.read_outbox(:after, :n) o"
)


class TenancyEvents(Protocol):
    """M2's outbox, as this module needs it (oaf-api#145).

    Declared here and implemented in M2's own ``outbox`` module because rule 1 forbids this module
    naming M2's schema -- in SQL, and by importing its code. The same seam as ``TenancyReads``.

    ``on_tenant_event`` is called when a batch holds a ``tenancy.tenant.*`` event, and M2's reader
    cannot say which tenant it was, so the only invalidation this can drive is a whole-cache one.
    """

    async def poll(self, on_tenant_event: Callable[[], None], limit: int = 500) -> int: ...


@dataclass(frozen=True)
class _Admission:
    kind: CredentialKindName
    actor: Actor
    source: AuditSource
    deadline: float
    # The enrolment gate (module docstring): a session of the operator who has not enrolled, or of
    # a member of a workspace that requires two-factor who has not enrolled either.
    enrolment_only: bool = False


def _bearer(request: Request) -> str | None:
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        return None
    scheme, _, value = values[0].partition(" ")
    if scheme.lower() != "bearer" or not value or len(value) > 1024:
        return None
    return value


def _actor_and_source(
    facts: CredentialFacts, on_behalf_of: str | None
) -> tuple[Actor, AuditSource]:
    """M01's source table (first matching row wins; ``mcp`` is applied by the caller)."""
    subject = facts.subject
    match facts.kind:
        case "run" if on_behalf_of is not None:
            return Actor(kind="user", id=on_behalf_of), "assistant"
        case "delegation" if subject is not None:
            # The minting caller's subject, recorded by every oaf.mint_delegation* (2026-11-01).
            return Actor(kind="publisher", id=user_id(subject)), "publisher"
        case "job":
            job = from_uuid(subject, "job") if subject is not None else None
            return Actor(kind="job", id=job or from_uuid(facts.credential_id, "cred")), "system"
        case "run" if subject is not None:
            return Actor(kind="run", id=from_uuid(subject, "run")), "system"
        case "approval_link" | "session" if subject is not None:
            return Actor(kind="user", id=user_id(subject)), "ui"
        case "api_key":
            return Actor(kind="api_key", id=api_key_id(facts.credential_id)), "api_key"
        case "file_link":
            return Actor(kind="system", id=from_uuid(facts.credential_id, "cred")), "file_link"
    raise err("auth.unauthenticated")  # a credential with no subject where one is required


class PostgresContextResolver:
    """M1's ``ContextResolver``. One instance per process; ``set_context_resolver`` installs it."""

    def __init__(
        self,
        engine: AsyncEngine,
        tenancy: TenancyReads,
        *,
        tenancy_events: TenancyEvents,
        events_engine: AsyncEngine | None,
        owns_events_engine: bool = False,
        ttl: float = DEFAULT_TTL,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._engine = engine
        # The admission cache's own login (oaf-api#460): M1's outbox reader is executable by it and
        # by the event worker, not by the API login ``engine`` is under. No default: ``None`` is
        # written out by a process without that login, and ``cache_refresh`` then says so and polls
        # nothing. ``owns_events_engine`` says whether ``aclose`` disposes it.
        self.events_engine = events_engine
        self._owns_events_engine = owns_events_engine
        self._tenancy = tenancy
        # No default: a process without it would serve normally and never invalidate on a tenancy
        # event, and nothing about such a caller would look wrong.
        self._tenancy_events = tenancy_events
        self._ttl = ttl
        self._clock = clock
        self._cache: dict[tuple[str, str], _Admission] = {}
        # Bumped by every invalidation. A lookup that started before one must not be cached after
        # it, whichever tenant the invalidation named: dropping a bystander's in-flight answer
        # costs one repeated lookup, and keeping a stale one admits a suspended tenant.
        self._generation = 0
        self._outbox_cursor = 0

    async def aclose(self) -> None:
        """Dispose the events engine if this resolver was handed it to own."""
        if self._owns_events_engine and self.events_engine is not None:
            await self.events_engine.dispose()

    async def resolve(self, request: Request) -> TenantContext | None:
        """``None`` (the kernel's one 401) for every value that is missing, malformed or names no
        live credential of its prefix's kind in its tenant part's tenant."""
        value = _bearer(request)
        if value is None:
            return None
        try:
            ctx = await self.resolve_value(
                SecretStr(value), mcp=request.url.path.startswith(MCP_PREFIX)
            )
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                return None
            raise
        # The route's own operationId, or on a route the gateway forwards to ``oaf-auth`` the
        # upstream operation it reaches (oaf-api#281): the gate covers both doors.
        operation = operation_of(request)
        if operation not in ADMITTED_BEFORE_ENROLMENT and await self.enrolment_only(ctx):
            raise err("auth.two_factor_enrolment_required")
        return ctx

    async def enrolment_only(self, ctx: TenantContext) -> bool:
        """Whether ``ctx`` is held to enrolment -- by the first-admin exception or by its own
        workspace's two-factor policy (module docstring).

        From the cached admission when it says no; re-read from the database when it says yes, so
        the gate lifts at the first request after enrolment is confirmed. A re-read that finds the
        user enrolled corrects the cached entry, so it is not asked again.
        """
        if ctx.credential != "session":
            return False
        key = (ctx.credential_hash.get_secret_value(), ctx.tenant_id)
        admitted = self._cache.get(key)
        if admitted is not None and not admitted.enrolment_only:
            return False
        async with scope_transaction(self._engine, ctx.credential_hash, ctx.tenant_id) as (
            conn,
            _kind,
        ):
            held = bool((await conn.execute(_ENROLMENT_ONLY)).scalar())
        if not held and admitted is not None and self._cache.get(key) is admitted:
            self._cache[key] = replace(admitted, enrolment_only=False)
        return held

    async def resolve_value(self, value: SecretStr, *, mcp: bool = False) -> TenantContext:
        """A presented bearer value: the format, then the admission of ``(sha256 of the whole
        value, its tenant part)`` for the kind its prefix names, or ``auth.unauthenticated``."""
        raw = value.get_secret_value()
        parsed = parse_value(raw)
        if parsed is None:
            raise err("auth.unauthenticated")  # before any database query
        kind, tenant_id = parsed
        return await self.resolve_credential(
            SecretStr(bearer_hash(raw)), tenant_id, mcp=mcp, kind=kind
        )

    async def resolve_credential(
        self,
        credential_hash: SecretStr,
        tenant_id: str,
        *,
        mcp: bool = False,
        kind: CredentialKindName | None = None,
    ) -> TenantContext:
        """Admit the pair or raise ``auth.unauthenticated``, ``tenant.suspended`` or
        ``tenant.deleted``. With ``kind`` (a presented value's prefix), a live row of any other
        kind is ``auth.unauthenticated`` too. A broker token has no ``oaf.credentials`` row."""
        key = (credential_hash.get_secret_value(), tenant_id)
        admitted = self._cache.get(key)
        if admitted is None or admitted.deadline <= self._clock():
            self._cache.pop(key, None)
            # Read before the lookup, checked after it. ``_admit`` awaits the database and M2, so
            # an event can be read, applied and its cursor advanced during that gap -- and this
            # answer was computed from state read *before* that event. Storing it would reinstate
            # exactly what the event dropped, with no later event to correct it, so the suspension
            # would stand admitted until the entry expired. The in-flight request still gets its
            # answer; it simply does not get cached.
            generation = self._generation
            admitted = await self._admit(credential_hash, tenant_id, kind)
            if self._generation == generation:
                self._cache[key] = admitted
        if kind is not None and admitted.kind != kind:  # a cached admission of another kind
            raise err("auth.unauthenticated")
        return TenantContext(
            tenant_id=tenant_id,
            actor=admitted.actor,
            credential=admitted.kind,
            credential_hash=credential_hash,
            source="mcp" if mcp else admitted.source,
            request_id=new_id("req"),
        )

    async def _admit(
        self, credential_hash: SecretStr, tenant_id: str, kind: CredentialKindName | None
    ) -> _Admission:
        async with scope_transaction(self._engine, credential_hash, tenant_id) as (conn, _kind):
            facts = await credential_facts(conn)
            # A row of another kind than the prefix's is refused like an unknown value, before
            # the tenant's state is asked for, so no later answer tells the two apart.
            if facts is None or (kind is not None and facts.kind != kind):
                raise err("auth.unauthenticated")
            on_behalf_of = None
            if facts.kind == "run":
                found = (await conn.execute(_ON_BEHALF_OF)).scalar()
                on_behalf_of = found if isinstance(found, str) and found else None
            held = await standing(conn, facts) if facts.kind == "session" else None
            enrolment_only = facts.kind == "session" and bool(
                (await conn.execute(_ENROLMENT_ONLY)).scalar()
            )
            # A file_link cannot read its workspace's row: M2's tenants wall refuses the kind
            # (m02_tenancy/0024). M2 answers the state alone through a definer that admits only
            # that kind (m02_tenancy/0027, oaf-api#415). The rule below is the same for it.
            link_state: str | None = None
            if facts.kind == "file_link":
                link_state = (await conn.execute(_LINK_TENANT_STATE)).scalar()
                if link_state is None:
                    raise ApiError("tenant.not_found", status=404)
        actor, source = _actor_and_source(facts, on_behalf_of)
        provisional = TenantContext(
            tenant_id=tenant_id,
            actor=actor,
            credential=facts.kind,
            credential_hash=credential_hash,
            source=source,
            request_id=new_id("req"),
        )
        if link_state is not None:
            state = link_state
        else:
            state = (await self._tenancy.get_tenant_state(provisional)).state
        owner_session = held is not None and held.role == "owner"
        if state == "deleted" and not owner_session:
            raise err("tenant.deleted")
        if state == "suspended" and not owner_session:
            raise err("tenant.suspended")
        return _Admission(
            facts.kind, actor, source, self._clock() + self._ttl, enrolment_only=enrolment_only
        )

    # --- cache invalidation ---------------------------------------------------------------------

    def invalidate_tenant(self, tenant_id: str) -> None:
        """``tenancy.tenant.*`` for one tenant: drop every admission into it."""
        self._generation += 1
        for key in [k for k in self._cache if k[1] == tenant_id]:
            del self._cache[key]

    def invalidate_all(self) -> None:
        self._generation += 1
        self._cache.clear()

    def apply_events(self, events: Iterable[tuple[str, str]]) -> None:
        """``(type, tenant)`` pairs from M1's and M2's outbox readers."""
        for event_type, tenant_id in events:
            if event_type.startswith("tenancy.tenant."):
                self.invalidate_tenant(tenant_id)
            elif event_type in _ENDS_A_CREDENTIAL or (
                event_type.startswith("identity.") and event_type.endswith(".revoked")
            ):
                # A revoked credential's hash is not in the event: drop the tenant's admissions.
                self.invalidate_tenant(tenant_id)

    async def poll_identity_outbox(self, limit: int = 500) -> int:
        """Read M1's own outbox after the last cursor (A76) and apply it; returns the count."""
        if self.events_engine is None:
            raise RuntimeError("the admission cache has no events login to poll with")
        async with no_tenant_transaction(self.events_engine) as conn:
            rows = (
                await conn.execute(_READ_OUTBOX, {"after": self._outbox_cursor, "n": limit})
            ).all()
        if rows:
            # Applied before the cursor moves: if this raised after the cursor had advanced, the
            # batch would be skipped for the life of the process rather than retried.
            self.apply_events([(r.type, from_uuid(r.tenant_id, "ten")) for r in rows])
            self._outbox_cursor = rows[-1].xact
        return len(rows)

    async def refresh_once(self) -> int:
        """Both outboxes once. Returns the number of event rows read, not the number applied."""
        own = await self.poll_identity_outbox()
        return own + await self._tenancy_events.poll(self.invalidate_all)

    async def catch_up(self, *, limit: int = 500, max_rounds: int = 1_000) -> int:
        """Read both outboxes forward to their heads, in as many rounds as that takes.

        Called once before the steady cadence begins. Without it a process starts at cursor zero
        and reads the **oldest** rows first, so on an installation with a long history the poll
        would spend minutes walking the past at one round a second while a live suspension waited
        behind it. Applying those historic events is safe but not free: because requests are served
        while this runs (below), a historical ``tenancy.tenant.*`` batch can flush an admission a
        request has just cached, costing that request's next call a repeated lookup. Bounded by the
        length of the backlog and over in one startup.

        **This does not run before the process serves.** ``cache_refresh`` starts it as a task and
        does not await it, so requests can be admitted and cached while it is still walking. An
        admission cached in the meantime is bounded by the expiry as before.

        **It does not miss an event committed out of order (oaf-api#185, resolved by the
        commit-safe watermark).** Both outboxes number their rows in allocation order, not commit
        order, and these cursors used to be those numbers, so a row committed after a later-numbered
        one was behind the cursor for ever. ``read_outbox`` now returns only rows whose transaction
        has finished, ordered by that transaction, and the cursor is the last row's transaction; a
        row whose transaction might still commit is deferred to a later round rather than skipped,
        and a rolled-back one never exists, so nothing stalls on it. What it costs is latency: an
        event waits for the oldest open writing transaction in the cluster, bounded for this cache
        by the expiry. A round can return a few rows past ``limit``, because it never stops inside
        one transaction, which the ``< limit`` test below reads as "not yet at the head" -- one
        extra round, no more.

        ``max_rounds`` bounds the rounds and ``POLL_TIMEOUT_S`` bounds each one, so neither a
        backlog arriving faster than it is read nor a stalled connection can hold this open.
        Falling through either way is safe, because the steady cadence keeps draining.
        """
        read = 0
        for _ in range(max_rounds):
            async with asyncio.timeout(POLL_TIMEOUT_S):
                identity = await self.poll_identity_outbox(limit)
                tenancy = await self._tenancy_events.poll(self.invalidate_all, limit)
            read += identity + tenancy
            if identity < limit and tenancy < limit:
                return read
        logger.warning(
            "admission cache catch-up stopped at %d rounds with rows still arriving; "
            "the steady refresh continues from here",
            max_rounds,
        )
        return read

    async def refresh_forever(self, interval: float = DEFAULT_REFRESH_S) -> None:
        """Catch up, then re-read both outboxes every ``interval`` seconds until cancelled.

        No outbox cursor advances past an event its own callback did not apply, so a failed or
        timed-out round retries the batch rather than skipping it. A round can still fail with the
        other outbox's cursor already advanced, which is safe: those events were applied. Staleness
        then falls back to the ``ttl`` the cached admission already carries -- the behaviour before
        anything polled, not a process that silently stops invalidating. Logged, and the loop
        continues.
        """
        interval = _usable_interval(interval)
        try:
            await self.catch_up()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning(
                "admission cache catch-up failed; the steady refresh will retry", exc_info=True
            )
        while True:
            try:
                # The wait is inside the guard as well as validated above: outside it, anything
                # raising here would leave the loop and this process would stop invalidating for
                # the rest of its life with nothing but a log line to say so.
                await asyncio.sleep(interval)
                async with asyncio.timeout(POLL_TIMEOUT_S):
                    await self.refresh_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning(
                    "admission cache refresh failed; staleness falls back to the %.1fs expiry",
                    self._ttl,
                    exc_info=True,
                )


def _usable_interval(interval: float) -> float:
    """A positive finite non-boolean number, else ``DEFAULT_REFRESH_S`` with a warning.

    Not "a value a wait would accept": ``asyncio.sleep(True)`` is valid and sleeps a second. A
    boolean is refused because an interval of ``True`` is a type confusion at the call site, not
    because the wait objects to it.

    Resolved before the loop rather than inside it, because an interval a wait cannot accept fails
    on **every** pass, and both ways out are worse than this. Raising leaves the loop, so the
    process stops invalidating for the rest of its life with a log line as the only consequence.
    Catching and continuing is worse still, and measurably so: the failure happens before the
    ``await`` suspends, so the loop never yields and **starves the event loop** -- measured when a
    mutation removed this check and the test process stopped serving entirely and had to be killed.

    Refused rather than passed through: NaN, which compares false both ways, hence
    ``math.isfinite`` rather than ``not interval > 0`` alone; infinity, which would make the steady
    loop sleep for ever and ignore every later event; and an integer too large to convert, whose
    ``float()`` raises **before** the loop's guard and so would leave the task permanently dead
    with only a log line. The conversion happens inside the check for that last one.
    """
    try:
        if isinstance(interval, bool) or not isinstance(interval, int | float):
            raise TypeError(type(interval).__name__)
        value = float(interval)
        if not math.isfinite(value) or value <= 0:
            raise ValueError(repr(interval))
    except (TypeError, ValueError, OverflowError):
        logger.warning(
            "admission cache refresh interval %r is unusable; using %.1fs",
            interval,
            DEFAULT_REFRESH_S,
        )
        return DEFAULT_REFRESH_S
    return value


def _report_if_it_died(task: "asyncio.Task[None]") -> None:
    """``refresh_forever`` swallows its own read failures, so it should only ever end cancelled.

    If it ends any other way the process keeps serving with a cache nothing invalidates again, and
    nothing downstream looks wrong -- the pre-fix behaviour, silently restored. Say so at once
    rather than at shutdown.

    **Worker ruling (oaf-api#145): this logs and does not stop the process.** A process whose
    refresh has died still bounds staleness by ``ttl``, which is exactly what every process did
    before this change; refusing to serve would be a larger outage than the one being prevented.
    The loop is written so that only cancellation can reach here, which is why this is a backstop
    rather than a recovery path.
    """
    if task.cancelled():
        return
    error = task.exception()
    if error is not None:
        logger.error(
            "the admission cache refresh stopped; this process now invalidates only on expiry",
            exc_info=error,
        )
    else:
        logger.error("the admission cache refresh returned, which it should never do")


@asynccontextmanager
async def cache_refresh(
    resolver: PostgresContextResolver | None, interval: float = DEFAULT_REFRESH_S
) -> AsyncIterator[None]:
    """Drive ``resolver``'s outbox polls for the life of the block.

    Every process holding an admission cache wraps its serving in this; the argument is deliberately
    required at each call site rather than defaulted, because a process that forgets it looks
    entirely healthy while invalidating nothing. ``None`` is the honest answer for an app built over
    a fake identity, which has no cache to refresh, and has to be written out to be chosen.

    A resolver with no events login (oaf-api#460) is not polled: the outbox readers refuse the API
    login, so every round would fail. The processes never build one -- they refuse to start without
    ``OAF_ADMISSION_PASSWORD_FILE`` (``app.build_engine_and_resolver``) -- so this is a resolver a
    test built; it is still said once, as an error, rather than passed over. The events engine is
    disposed when the block ends, if the resolver owns it.
    """
    if resolver is None:
        yield
        return
    if resolver.events_engine is None:
        logger.error(
            "the admission cache has no events login: %s not set; it is not invalidated by other "
            "processes' events and relies on expiry",
            ADMISSION_ENV,
        )
        yield
        return
    task = asyncio.create_task(resolver.refresh_forever(interval))
    task.add_done_callback(_report_if_it_died)
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        await resolver.aclose()
