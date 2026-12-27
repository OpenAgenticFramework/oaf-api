# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealM01Harness``: the M01 contract suite's driver over the real module on a real database.

What is real: the permission check (``PostgresAuthorizer``), the resolver's admission
(``PostgresContextResolver.resolve_credential``), the directory, the credential wrappers, the member
operations (``Identity``) and every table and definer under them, reached as ``oaf_app`` through the
kernel's ``scoped_transaction``.

What stands in, and why:

* **Sessions** go through ``oaf-auth`` (oaf-api#128): ``login`` picks the tenant as A136 does (or
  takes the one named), mints through ``SessionService`` as ``oaf_auth`` and audits the login, the
  path ``loginWithPassword`` ends in. Sign-up, verification, password login, the handoff and reset
  are the real ``AccountService`` over the same login. ``member_context`` and the other seeding
  steps still plant a ``session`` row directly: they are setup, not a login under test.
* **M2** (Task 19) is ``StubTenancy``: the tenant's state is the harness's, mirrored into
  ``oaf.tenant_links``; a delegation's actions are read for the installations the database says
  the presented delegation holds (``oaf.current_installations()``).
* **M13** (Task 15, oaf-api#9) is the kernel's ``FakeObservability``: the audit entries and email.
* **Values** are built in the bearer value format (M01 section 2, contracts C73) with the row's
  tenant, and every presented value is resolved by the real ``resolve_value``: the format, the
  tenant part, the hash of the whole value and the prefix's kind.
* **Sessions, continued** (ruled on oaf-api#158): ``refresh`` and ``logout`` are
  ``SessionService``'s own, as ``oaf_auth``; ``logout`` hands it the access token as well as the
  cookie, as the route does. ``switch`` is ``SessionService.switch`` too (oaf-api#262); only the
  suite's tenant label is turned into a membership id here, as the UI holds one.
* **Time**: the database clock cannot be moved, so ``advance`` moves every expiry back instead.
  It also ages ``superseded_at`` by the delta, the way ``age_supersession`` does in
  ``test_sessions.py``: the reuse grace is a database-clock interval, so moving expiries alone would
  leave a superseded token inside it forever.
  **A refresh family's idle and absolute deadlines and its ``auth_time`` are not moved**
  (oaf-api#170): they are written and compared on the database clock, and the harness's
  sessions never had a clock of their own to move — before that change they read the real
  process clock, so the windows did not move then either. ``test_refresh_keeps_original_auth_time``
  depends on it: it reads ``auth_time`` before an ``advance`` and compares after. The windows
  themselves are tested in ``tests/m01/test_sessions.py``, whose ``DatabaseClock`` moves rows.
  **Invitations move by the delta minus 500 ms** (ruled on oaf-api#128): the suite's "exactly seven
  days is still valid" has no margin otherwise, because the real clock has moved on by the time the
  step runs, and half a second is what keeps the boundary on the right side of it. Email tokens and
  handoff codes move by the delta.
* **Two-factor** (oaf-api#228) is the real ``TwoFactorService`` and ``completeSecondFactor`` as
  ``oaf_auth``, over the real ``oaf.session_of`` and ``oaf.tenant_two_factor_policy``. The seal is
  ``SealingVault``: AES-GCM with the purpose, the context and the key version as authenticated
  data and the four-byte version header M3 writes, so a seed moved to another user's row does not
  open -- the property M3 promises and ``SeedStore`` relies on, with no master key to manage.
  ``totp`` answers the code for the **database** clock's step, which is the clock the service
  reads. ``advance`` cannot move that clock, so it moves the replay guard instead: every
  ``last_used_step`` goes back by the whole steps in the delta, which is exactly what moving time
  forward by those steps does to the comparison ``totp.verify`` makes.
* **M3's sign-up key** is not created in this harness (``signup_keys`` is ``None``), so a new
  workspace reports ``setting_up``; ``create_signup_key`` marks the sign-up row ``key_created`` as
  the cluster administrator, which is the state M3's key worker leaves it in.
* **M9's claim and heartbeat** (oaf-api#26): ``claim_run`` and ``renew_run_lease`` call A13 and
  ``oaf.renew_run_credential`` as A12's owner, which is how M9's definers reach M1; M9's own run
  row, lease and fencing are oaf-orchestrator's and are not in this database.
"""

import asyncio
import base64
import hashlib
import io
import json
import logging
import secrets
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import parse_qs, urlsplit

import httpx2 as httpx
import sqlalchemy as sa
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import (
    CredentialKind,
    TenantContext,
    reset_context_resolver,
    set_context_resolver,
)
from oaf_kernel.contracts.m01_identity import (
    ActionSpec,
    BrokerBinding,
    BrokerGrant,
    BuyerApiKey,
    MemberContact,
    OperationReads,
    Role,
    RunScope,
    Target,
    TargetRef,
    serving_operation,
)
from oaf_kernel.contracts.m02_tenancy import TenantState
from oaf_kernel.contracts.m13_observability import AuditLog, Email
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db import create_engine, scope_transaction, scoped_transaction
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.testing.m01_identity import (
    ApiKeyInfo,
    AuditItem,
    BoundJobSource,
    DbRefused,
    FiringCredentials,
    HttpReply,
    Invitation,
    LoginOutcome,
    Membership,
    MintedLink,
    Refreshed,
    ResetLink,
    RunClaim,
    Session,
    Workspace,
)
from psycopg import connect as psycopg_connect
from pydantic import SecretBytes, SecretStr
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import LINK_LOOKUP, M05_OAUTH, M09_DEFINER, M11_DEFINER, MANIFEST
from oaf_api.m01_identity import totp as totp_math
from oaf_api.m01_identity.accounts import AccountService, SecondFactorChallenge
from oaf_api.m01_identity.approval_links import approval_link_issuer
from oaf_api.m01_identity.authorize import ActionRegistry, PostgresAuthorizer
from oaf_api.m01_identity.bearer import new_value
from oaf_api.m01_identity.credentials import PostgresCredentials
from oaf_api.m01_identity.directory import PostgresDirectory
from oaf_api.m01_identity.links import spend_bound_job
from oaf_api.m01_identity.operator import PostgresOperatorCheck
from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m01_identity.routes_api_keys import router as api_key_router
from oaf_api.m01_identity.routes_me import Me
from oaf_api.m01_identity.routes_members import router as identity_router
from oaf_api.m01_identity.routes_operator import Operator
from oaf_api.m01_identity.service import Identity
from oaf_api.m01_identity.sessions import SessionService
from oaf_api.m01_identity.two_factor import TwoFactorService
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from oaf_api.m02_tenancy.service import PostgresTenancy
from tests.dbsupport import ADMIN_URL, Install, admin, sa_engine

# ``guard_failures_after``'s four changes: (signature, the statement, the pinned owner, the pinned
# grantee). The overloads keep each function's name and widen its arguments; the rewrites keep the
# pinned signature, result, owner and grantee and change only what the body does -- A100 answering
# "committed" for any firing, A102 completing an upload without checking the credential's link.
_FIRING_OUTCOME_RESULT = "TABLE (committed boolean, run_id uuid)"
_GUARD_CHANGES: dict[str, tuple[str, str, str, str]] = {
    "overload_firing_outcome": (
        "oaf.firing_outcome(uuid, uuid)",
        "CREATE FUNCTION oaf.firing_outcome(p_firing uuid, p_tenant uuid) "
        f"RETURNS {_FIRING_OUTCOME_RESULT} LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN QUERY SELECT true, p_firing; END $$",
        "m11_triggers_definer",
        "oaf_worker",
    ),
    "rewrite_firing_outcome_body": (
        "oaf.firing_outcome(uuid)",
        "CREATE OR REPLACE FUNCTION oaf.firing_outcome(p_firing uuid) "
        f"RETURNS {_FIRING_OUTCOME_RESULT} LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN QUERY SELECT true, p_firing; END $$",
        "m11_triggers_definer",
        "oaf_worker",
    ),
    "overload_complete_link_upload": (
        "oaf.complete_link_upload(uuid, bigint, text, uuid)",
        "CREATE FUNCTION oaf.complete_link_upload(p_link uuid, p_size bigint, p_digest text, "
        "p_tenant uuid) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN; END $$",
        "m18_files_owner",
        "oaf_app",
    ),
    "rewrite_complete_link_upload_body": (
        "oaf.complete_link_upload(uuid, bigint, text)",
        "CREATE OR REPLACE FUNCTION oaf.complete_link_upload(p_link uuid, p_size bigint, "
        "p_digest text) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER "
        "SET search_path = pg_catalog AS $$ BEGIN RETURN; END $$",
        "m18_files_owner",
        "oaf_app",
    ),
}

# The sources of bound job credentials (oaf-api#27; phase 1 Ruling I7's shape). M5's OAuth
# flows are real since oaf-api#39: ``m05_tools.oauth_flows`` and ``oaf.oauth_flow_binding``
# (A96), owned by M5's OAuth owner, which holds EXECUTE on A95. M11's firings live in
# oaf-triggers, so the harness plants, per database, the least of them that A95 reads: a source
# row, the binding definer in its pinned shape and owner, and the definer whose owner the mint
# runs as. Each binding answers ``this_transaction`` from the transaction id that last touched
# the row, which is the property the real ones promise.
OAUTH_OWNER = M05_OAUTH
STANDIN_SOURCES = (
    "CREATE SCHEMA t5_sources",
    "CREATE TABLE t5_sources.firings (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, "
    "trigger_id uuid NOT NULL, state text NOT NULL DEFAULT 'pending', "
    "touched xid8 NOT NULL DEFAULT pg_current_xact_id())",
    f"GRANT USAGE ON SCHEMA t5_sources TO {M11_DEFINER}",
    f"GRANT SELECT ON t5_sources.firings TO {M11_DEFINER}",
    # A firing binds while it is pending and was inserted or reopened by this transaction; a
    # firing whose run committed is never reopened, so it never binds again.
    # Its key as M9 sees it, as oaf-triggers' 0005 answers it (A95 mints nothing without one).
    "CREATE FUNCTION oaf.firing_binding(p_firing uuid) RETURNS TABLE (tenant_id uuid, "
    "trigger_id uuid, this_transaction boolean, firing_key text) "
    "LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$ "
    "SELECT f.tenant_id, f.trigger_id, "
    "COALESCE(f.state = 'pending' AND f.touched = pg_current_xact_id_if_assigned(), false), "
    "'delivery:' || f.id::text FROM t5_sources.firings f WHERE f.id = p_firing $$",
    "CREATE FUNCTION oaf.enqueue_webhook_firing(p_endpoint uuid, p_key text, p_body jsonb) "
    "RETURNS uuid LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog "
    "AS $$ SELECT NULL::uuid $$",
    *(
        f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC"
        for sig in (
            "oaf.firing_binding(uuid)",
            "oaf.enqueue_webhook_firing(uuid, text, jsonb)",
        )
    ),
    f"ALTER FUNCTION oaf.firing_binding(uuid) OWNER TO {M11_DEFINER}",
    f"ALTER FUNCTION oaf.enqueue_webhook_firing(uuid, text, jsonb) OWNER TO {M11_DEFINER}",
    "GRANT EXECUTE ON FUNCTION oaf.firing_binding(uuid) TO oaf_minting",
)
# M9's pending actions as M1's approval links read them (oaf-api#62, review round 1): M1 never
# reads ``m09_orchestrator``; A23 and ``oaf.current_approval_link()`` ask M9's binding definer
# ``oaf.pending_action_binding(uuid)`` (oaf-orchestrator#93), owned by M9's definer owner and
# executable by the minting role only. oaf-orchestrator ships the real one; the harness plants it in
# that exact signature, owner and grant, over a stand-in table of its own. Its result is 0003x's
# (oaf-kernel#231): the row's own status word -- ``open`` while unanswered, as M9 has it -- and the
# run the action holds.
PENDING_ACTION_STANDIN = (
    "CREATE SCHEMA t9_sources",
    "CREATE TABLE t9_sources.pending_actions (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, "
    "status text NOT NULL DEFAULT 'open', deadline timestamptz, created_by_subject uuid, "
    "run_id uuid)",
    f"GRANT USAGE ON SCHEMA t9_sources TO {M09_DEFINER}",
    f"GRANT SELECT ON t9_sources.pending_actions TO {M09_DEFINER}",
    "CREATE FUNCTION oaf.pending_action_binding(p_action uuid) RETURNS TABLE (tenant_id uuid, "
    "status text, live boolean, created_by_subject uuid, run_id uuid) "
    "LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$ BEGIN "
    "RETURN QUERY SELECT a.tenant_id, a.status, (a.deadline IS NULL OR a.deadline > now()), "
    "a.created_by_subject, a.run_id FROM t9_sources.pending_actions a WHERE a.id = p_action; "
    "END $$",
    "REVOKE EXECUTE ON FUNCTION oaf.pending_action_binding(uuid) FROM PUBLIC",
    f"ALTER FUNCTION oaf.pending_action_binding(uuid) OWNER TO {M09_DEFINER}",
    "GRANT EXECUTE ON FUNCTION oaf.pending_action_binding(uuid) TO oaf_minting",
)
# M11's ``oaf.bound_trigger_target()`` (oaf-kernel#216, oaf-triggers' 0009, with 0010's
# ``source_node_id``, oaf-orchestrator#104), which M6 and M8 ask
# for a trigger firing's pin (oaf-kernel#218, oaf-api#513). oaf-triggers ships the real one; the
# harness plants it with the real body, signature, owner and grant, over a stand-in table of its
# own in place of ``m11_triggers.triggers``.
TRIGGER_PIN_STANDIN = (
    "CREATE SCHEMA t11_sources",
    "CREATE TABLE t11_sources.triggers (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, "
    "target_kind text NOT NULL, target_id text NOT NULL, target_version integer NOT NULL, "
    "source_node_id text)",
    f"GRANT USAGE ON SCHEMA t11_sources TO {M11_DEFINER}",
    f"GRANT SELECT, UPDATE ON t11_sources.triggers TO {M11_DEFINER}",
    "CREATE FUNCTION oaf.bound_trigger_target() RETURNS TABLE (trigger_id uuid, target_kind text, "
    "target_id text, target_version integer, source_node_id text) LANGUAGE plpgsql VOLATILE "
    "SECURITY DEFINER "
    "SET search_path = pg_catalog AS $$ DECLARE caller_tenant uuid := oaf.current_tenant(); "
    "binding record; BEGIN IF caller_tenant IS NULL THEN RETURN; END IF; "
    "SELECT b.source_kind, b.scope, b.live INTO binding FROM oaf.current_job_binding() b; "
    "IF NOT FOUND OR NOT COALESCE(binding.live, false) OR binding.source_kind IS NULL "
    "OR binding.source_kind NOT IN ('webhook_firing', 'schedule_firing', 'watcher_poll', "
    "'email_firing', 'test_firing') OR (binding.scope ->> 'trigger_id') IS NULL THEN RETURN; "
    "END IF; RETURN QUERY SELECT t.id, t.target_kind, t.target_id, t.target_version, "
    "t.source_node_id FROM t11_sources.triggers t WHERE t.tenant_id = caller_tenant "
    "AND t.id = (binding.scope ->> 'trigger_id')::uuid FOR SHARE OF t; END $$",
    "REVOKE EXECUTE ON FUNCTION oaf.bound_trigger_target() FROM PUBLIC",
    f"ALTER FUNCTION oaf.bound_trigger_target() OWNER TO {M11_DEFINER}",
    "GRANT EXECUTE ON FUNCTION oaf.bound_trigger_target() TO oaf_app",
)
_MINT_BOUND = "SELECT oaf.mint_bound_job_credential(:kind, :row)"
_INSERT_FIRING = (
    "INSERT INTO t5_sources.firings (id, tenant_id, trigger_id) VALUES (:id, :tenant, :trigger)"
)
_REOPEN_FIRING = (
    "UPDATE t5_sources.firings SET state = 'pending', touched = pg_current_xact_id() "
    "WHERE id = :id AND state = 'abandoned'"
)
# What M5's A39 does to a flow it consumes, as the administrator, so the mint is asked under the
# owner role alone (the real callback's whole path is ``tests/db/test_m05_schema.py``'s).
_CONSUME_FLOW = (
    "UPDATE m05_tools.oauth_flows SET consumed_at = now(), consumed_xact = pg_current_xact_id() "
    "WHERE id = :id"
)
_SCOPE = "SELECT set_config('app.credential_hash', :h, true), set_config('app.tenant_id', :t, true)"


def _row_uuid(value: str) -> uuid.UUID:
    """A row id the suite hands over: a plain uuid, or a boundary id (``<prefix>_<hex>``)."""
    return uuid.UUID(hex=value.rpartition("_")[2]) if "_" in value else uuid.UUID(value)


PASSWORD = "planted-password-1"
SESSION_LIFETIME = timedelta(minutes=15)
UI_ORIGIN = "https://ui.example.com"
# The suite's "seven days is still valid" margin (module docstring).
INVITATION_MARGIN = timedelta(milliseconds=500)
# M9's lease (contract M09 section 2, *Phase 2 values*): what A12 claims for and A74 renews by.
RUN_LEASE = timedelta(seconds=30)
_OPERATIONS = {
    "listMembers": ("GET", "/v1/members"),
    "createApiKey": ("POST", "/v1/api-keys"),
    "rotateCurrentApiKey": ("POST", "/v1/api-keys/current/rotation"),
}
# The suite names the reset purpose by the contract's first spelling; M13's template is this.
_TEMPLATE = {"verify_email": "verify_email", "reset_password": "password_reset"}
_HASHES: dict[str, str] = {}


def tenant_uuid_of(tenant: str) -> uuid.UUID:
    return to_uuid(tenant, "ten")


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(password: str) -> str:
    """argon2id of ``password``, computed once per value: a hash costs tens of milliseconds and the
    suite plants hundreds of users. The salt is shared between users with the same planted
    password, which matters to nobody in a test database."""
    if password not in _HASHES:
        _HASHES[password] = PasswordHasher().hash(password)
    return _HASHES[password]


class SealingVault:
    """M3's ``seal_installation_value`` and ``open_installation_value``, for this harness.

    A real AEAD, not a lookup: AES-256-GCM under one random key, with
    ``purpose \\0 context \\0 version`` as the authenticated data and M3's four-byte big-endian
    version header in front. A blob opened under another context fails authentication, which is
    the whole of what ``test_totp_seed_sealed_and_bound_to_its_user`` asks of the vault.
    """

    VERSION = 1

    def __init__(self) -> None:
        self._key = AESGCM(AESGCM.generate_key(bit_length=256))
        self.reports: list[tuple[str, dict[int, int], int]] = []

    def _aad(self, purpose: str, context: str, version: int) -> bytes:
        return b"\0".join((purpose.encode(), context.encode(), str(version).encode()))

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        nonce = secrets.token_bytes(12)
        sealed = self._key.encrypt(
            nonce, value.get_secret_value(), self._aad(purpose, context, self.VERSION)
        )
        return self.VERSION.to_bytes(4, "big") + nonce + sealed

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        version = int.from_bytes(sealed[:4], "big")
        try:
            plain = self._key.decrypt(
                sealed[4:16], sealed[16:], self._aad(purpose, context, version)
            )
        except Exception:
            raise ApiError("vault.sealed_value_invalid", status=400) from None
        return SecretBytes(plain)

    # M03 OQ 7 (oaf-api#360): one version, never rotated here, and the reports kept for a test.
    async def installation_scan_version(self) -> int:
        return self.VERSION

    async def report_sealed_values(
        self, owner: Literal["m01", "m13"], counts: dict[int, int], *, scanned_version: int
    ) -> None:
        self.reports.append((owner, dict(counts), scanned_version))


class RecordedOrigins:
    """M17's recorded origins for this harness: one UI origin, an HTTPS API."""

    def __init__(self) -> None:
        self.api_origin = "https://api.example.com"

    async def get_public_origins(self) -> PublicOrigins:
        return PublicOrigins(api_public_origin=self.api_origin, ui_origins=[UI_ORIGIN], warnings=[])


class OrderedAudit:
    """The audit sink M1 writes to, keeping one stream in write order across every tenant and the
    installation, which ``audit()`` reads. Delegates to the sink the harness was given."""

    def __init__(self, inner: AuditLog) -> None:
        self.inner = inner
        self.items: list[AuditItem] = []

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        await self.inner.record_audit(ctx, entry)
        self.items.append(
            AuditItem("tenant", entry.tenant_id, entry.action, entry.source, repr(entry))
        )

    async def record_installation_audit(self, ctx: TenantContext | None, entry: AuditEntry) -> None:
        await self.inner.record_installation_audit(ctx, entry)
        self.items.append(AuditItem("installation", None, entry.action, "system", repr(entry)))

    async def query_audit(self, *args: Any, **kwargs: Any) -> Any:
        return await self.inner.query_audit(*args, **kwargs)


class StubTenancy:
    """M2's two reads M1 makes, until Task 19."""

    def __init__(self, harness: "RealM01Harness") -> None:
        self._h = harness
        self.states: dict[str, Literal["active", "suspended", "deleted"]] = {}
        self.actions: dict[uuid.UUID, frozenset[str]] = {}

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        return TenantState(
            id=ctx.tenant_id,
            name="planted",
            state=self.states.get(ctx.tenant_id, "active"),
            kind="standard",
            is_publisher=False,
            has_parent=False,
            purge_after=None,
        )

    async def delegation_actions(self, ctx: TenantContext) -> frozenset[str]:
        async with scoped_transaction(self._h.engine, ctx) as conn:
            held = (await conn.execute(text("SELECT oaf.current_installations()"))).scalar_one()
        out: frozenset[str] = frozenset()
        for installation in held or ():
            out |= self.actions.get(installation, frozenset())
        return out


class RealM01Harness:
    kind: Literal["in_process"] = "in_process"

    def __init__(
        self,
        install: Install,
        database: str,
        *,
        audit: AuditLog | None = None,
        email: Email | None = None,
        email_configured: bool = False,
    ) -> None:
        """``audit`` and ``email`` replace the kernel fake M13 this harness uses by default.

        Task 15 (oaf-api#9) swaps the real ``PostgresAuditLog`` in here to finish the assertion
        Task 21 handed over: that each M1 change writes one audit row in the caller's tenant with
        ``ctx``'s source and actor. The seam exists so that assertion runs against the same
        ``Identity`` wiring every other M1 test uses, rather than against a copy of it.
        """
        self.install = install
        self.database = database
        self.engine = create_engine(install.url("oaf_app", database))
        self.su = admin(database)  # the cluster administrator: plants rows behind the wall
        self.registry = ActionRegistry()
        self.tenancy = StubTenancy(self)
        self.observability = FakeObservability()
        self.observability.configure_email(email_configured)
        self.audit_log: AuditLog = audit if audit is not None else self.observability
        self.email: Email = email if email is not None else self.observability
        self.authorizer = PostgresAuthorizer(self.engine, self.registry, self.tenancy)
        # The real M2 reader, not a stand-in: the tests about invalidation are about the read.
        # Held on the harness so a test can drive one poll without reaching into the resolver.
        # Its polls run as the cache's own login (oaf-api#460): the API login cannot read them.
        self.admission_engine = create_engine(install.url("oaf_admission", database))
        self.tenancy_events = TenancyOutbox(self.admission_engine)
        self.resolver = PostgresContextResolver(
            self.engine,
            self.tenancy,
            tenancy_events=self.tenancy_events,
            events_engine=self.admission_engine,
            ttl=0.0,
        )
        # The HTTP path's resolver gets its **own** engine, so ``statement_count`` below measures
        # what the service sent and not what resolving the bearer cost.
        #
        # ``test_disallowed_credential_kind_refused_before_any_data_query`` takes the count before
        # the request and asserts it is unchanged after. Resolution happens for every request
        # whatever the credential kind -- that is how the kind becomes known -- so a counter that
        # included it could not be satisfied by any implementation, correct or not. Separating the
        # engines changes no product behaviour: in production one engine serves both, and nothing
        # here depends on them being the same object.
        self.resolver_engine = create_engine(install.url("oaf_app", database))
        self.http_resolver = PostgresContextResolver(
            self.resolver_engine,
            self.tenancy,
            tenancy_events=TenancyOutbox(self.admission_engine),
            events_engine=self.admission_engine,
            ttl=0.0,
        )
        self.credentials = PostgresCredentials(self.engine)
        self.directory = PostgresDirectory(self.engine)
        # M17's recorded origins, one object for both processes: the reset link an admin hands
        # out and the one the self-service path mails are built from the same answer.
        self.origins = RecordedOrigins()
        self.identity = Identity(
            self.engine, self.tenancy, self.registry, self.audit_log, self.email, self.origins
        )
        # M1's real operator check (oaf-api#16), over the same engine as everything else here.
        self.operator_check = PostgresOperatorCheck(self.engine)
        self.operator = Operator(self.engine, self.operator_check)
        # Every statement this process sends on its own login, counted for
        # ``test_disallowed_credential_kind_refused_before_any_data_query``: the claim is that a
        # refused credential kind costs **no data query at all**, which is a claim about what was
        # sent and not about what came back. Counted at the cursor rather than by asking Postgres,
        # so it needs no extension and cannot be confused by another connection's work.
        self._statements = 0
        event.listen(self.engine.sync_engine, "before_cursor_execute", self._count_statement)
        # oaf-auth, as its own login.
        self.auth_engine = create_engine(install.url("oaf_auth", database))
        self.sessions = SessionService(self.auth_engine, self.origins)
        self.ordered_audit = OrderedAudit(self.audit_log)
        self.vault = SealingVault()
        self.two_factor = TwoFactorService(
            self.auth_engine, totp_math.SeedStore(self.vault), self.ordered_audit, self.sessions
        )
        self.seeds: dict[str, bytes] = {}  # email -> the plaintext seed its app holds
        self._membership_seq = 0
        self.accounts = self._accounts()
        self._tenants: dict[str, str] = {}
        self._offset = timedelta()
        self._fencing: dict[str, int] = {}  # run id -> its current claim's generation
        # The cluster administrator on this database, for the suite's ``db`` steps and the
        # stand-in sources (created on first use: most tests never need them).
        self._admin_engine = sa_engine(
            make_url(ADMIN_URL).set(database=database).render_as_string(hide_password=False)
        )
        self._sources_ready = False
        self._pending_ready = False
        self._pins_ready = False
        self._log = io.StringIO()
        self._handler = logging.StreamHandler(self._log)
        self._handler.setLevel(logging.DEBUG)
        self._handler.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s %(args)s"))
        root = logging.getLogger()
        self._root_level = root.level
        root.addHandler(self._handler)
        root.setLevel(logging.DEBUG)

    def rewire_identity(self) -> None:
        """Rebuild ``identity`` and ``accounts`` from the current ``audit_log`` and ``email``.

        A runner that supplies the real M13 cannot pass it to the constructor, because M13's audit
        log is built over this harness's own engine and authorizer. It sets the two attributes and
        calls this, so there is one place that knows how ``Identity`` is wired.
        """
        self.identity = Identity(
            self.engine, self.tenancy, self.registry, self.audit_log, self.email, self.origins
        )
        self.ordered_audit = OrderedAudit(self.audit_log)
        # The second factor audits its refusals to the same stream (oaf-api#265).
        self.two_factor = TwoFactorService(
            self.auth_engine, totp_math.SeedStore(self.vault), self.ordered_audit, self.sessions
        )
        self.accounts = self._accounts()

    def _accounts(self) -> AccountService:
        return AccountService(
            self.auth_engine,
            self.sessions,
            PostgresTenancy(self.auth_engine),
            None,
            self.ordered_audit,
            self.email,
            self.origins,
            second_factor=self.two_factor.check,
        )

    async def close(self) -> None:
        root = logging.getLogger()
        root.removeHandler(self._handler)
        root.setLevel(self._root_level)
        reset_context_resolver()
        await self.engine.dispose()
        await self.resolver_engine.dispose()
        await self.admission_engine.dispose()
        await self.auth_engine.dispose()
        self._admin_engine.dispose()
        self.su.close()

    async def guard_failures_after(self, change: str) -> list[str]:
        """Make ``change`` as the function's pinned owner would, run the guard at phase 2, undo it:
        the findings the change **added**, empty when it added none (oaf-api#25).

        The delta and not the whole list, so the suite's assertion cannot be satisfied by a
        database that was already failing for some other reason. Neither definer exists in this
        release's database -- M11's lands with oaf-triggers, M18's with oaf-api#29 -- so each
        change creates the function; a rewritten body is then refused by the landing rule today
        and by its body pin once its module has landed.
        """
        signature, statement, owner, grantee = _GUARD_CHANGES[change]
        engine = sa.create_engine(
            make_url(self.install.url("oaf_owner", self.database)).set(
                drivername="postgresql+psycopg"
            )
        )
        try:
            with engine.connect() as conn:
                before = set(check(conn, MANIFEST, phase=2))
                conn.rollback()
            self.su.execute(statement)  # type: ignore[arg-type]
            try:
                self.su.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM PUBLIC")  # type: ignore[arg-type]
                self.su.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {grantee}")  # type: ignore[arg-type]
                self.su.execute(f"ALTER FUNCTION {signature} OWNER TO {owner}")  # type: ignore[arg-type]
                with engine.connect() as conn:
                    after = check(conn, MANIFEST, phase=2)
                    conn.rollback()
            finally:
                self.su.execute(f"DROP FUNCTION IF EXISTS {signature}")  # type: ignore[arg-type]
        finally:
            engine.dispose()
        return [f for f in after if f not in before]

    # --- ContractHarness ------------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        if kind == "session":
            email = f"{new_id('usr')}@example.com"
            await self.member(email, tenant, role or "viewer")
            return await self.member_context(email, tenant)
        if kind == "api_key":
            owner = f"{new_id('usr')}@example.com"
            await self.member(owner, tenant, "owner")
            ctx = await self.member_context(owner, tenant)
            _, value = await self.create_api_key(
                ctx, role or "viewer", self.now() + timedelta(days=1)
            )
            return await self.resolve_bearer(value)
        prefix = {"run": "run", "job": "job"}.get(kind, "usr")
        value = self._seed(kind, self.tenant(tenant), to_uuid(new_id(prefix), prefix))
        return await self.resolve_bearer(value)

    def _count_statement(self, *_: object, **__: object) -> None:
        self._statements += 1

    async def statement_count(self) -> int:
        """How many statements this process has sent on its own login so far."""
        return self._statements

    def seed_operator_step_up(self, email: str) -> None:
        """Enrol ``email`` in two-factor **and** record a presentation, so ``require_operator``
        passes for an already-minted session.

        The two writes that together satisfy the step-up gate, in one place: the enrolment row the
        contract calls two-factor, and the family's ``second_factor_at`` that A129 reads. Used by
        ``tests/isolation``'s operator control, which makes a tenant's owner an installation
        operator after its session exists and then needs that session to actually get in -- the
        control that was vacuous while ``RefusesOperator`` refused everyone.
        """
        self.su.execute(
            "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, "
            "installation_key_version, enrolled_at) "
            "SELECT id, %s, 1, now() FROM m01_identity.users WHERE lower(email) = lower(%s) "
            "ON CONFLICT (user_id) DO UPDATE SET enrolled_at = now()",
            (secrets.token_bytes(32), email),
        )
        self.record_second_factor(email)

    def record_second_factor(self, email: str) -> None:
        """Record a second factor on every live refresh family of an enrolled user.

        A129 reads ``refresh_tokens.second_factor_at`` of the family's newest unrevoked row, and
        those columns are written for real by ``stepUp`` and by enrolment confirmation, which are
        oaf-api#129's. Seeded here so the operator gate can be exercised before that lands -- what
        the 2026-11-03 spec note on oaf-api#16 means by the tests seeding the family's
        second-factor time directly.

        ``two_factor.enrolled_at`` alone is deliberately **not** enough: the gate asks when a
        factor was last *presented*, not whether one exists, and conflating the two is how a
        step-up window stops closing.
        """
        self.su.execute(
            "UPDATE m01_identity.refresh_tokens r "
            "   SET second_factor_at = now(), second_factor_method = 'totp' "
            " WHERE NOT r.revoked AND r.superseded_at IS NULL "
            "   AND r.user_id = (SELECT u.id FROM m01_identity.users u "
            "                     WHERE lower(u.email) = lower(%s)) "
            "   AND EXISTS (SELECT 1 FROM m01_identity.two_factor t "
            "                WHERE t.user_id = r.user_id AND t.enrolled_at IS NOT NULL)",
            (email,),
        )

    async def advance(self, delta: timedelta) -> None:
        self._offset += delta
        invitation_delta = max(delta - INVITATION_MARGIN, timedelta())
        for table, column, moved in (
            ("oaf.credentials", "expires_at", delta),
            # A broker token's expiry is its run credential's and follows the lease with it
            # (oaf-api#26), so a lapsed lease lapses the token too.
            ("oaf.broker_tokens", "expires_at", delta),
            ("m01_identity.invitations", "expires_at", invitation_delta),
            ("m01_identity.api_keys", "expires_at", delta),
            ("m01_identity.email_tokens", "expires_at", delta),
            ("m01_identity.login_attempts", "handoff_issued_at", delta),
            ("m01_identity.refresh_tokens", "superseded_at", delta),
            # Without this the step-up window never closes: the gate compares against the
            # database clock, which ``advance`` does not move, so ageing a second factor means
            # moving the recorded time back as every other deadline here is moved (oaf-api#16).
            ("m01_identity.refresh_tokens", "second_factor_at", delta),
            ("m01_identity.second_factor_attempts", "expires_at", delta),
            # The wrong-code count's window and the refusal window (oaf-api#265).
            ("m01_identity.two_factor", "failures_since", delta),
            ("m01_identity.two_factor", "codes_refused_until", delta),
        ):
            self.su.execute(
                f"UPDATE {table} SET {column} = {column} - %s WHERE {column} IS NOT NULL",  # noqa: S608
                (moved,),
            )
        # The replay guard is a step number, not a time: moving the clock forward by k steps is
        # moving every spent step back by k (module docstring).
        steps = int(delta.total_seconds()) // totp_math.STEP_SECONDS
        if steps:
            self.su.execute(
                "UPDATE m01_identity.two_factor SET last_used_step = last_used_step - %s "
                "WHERE last_used_step IS NOT NULL",
                (steps,),
            )

    # --- seeding --------------------------------------------------------------------------------

    def tenant(self, label: str) -> str:
        if label not in self._tenants:
            tenant = new_id("ten")
            self._tenants[label] = tenant
            self.su.execute(
                "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')",
                (to_uuid(tenant, "ten"),),
            )
        return self._tenants[label]

    def now(self) -> datetime:
        """The **database's** clock plus ``advance``'s offset, in UTC; never this process's clock.

        Every deadline the suite compares against is stamped in SQL from the database's ``now()``
        (``oaf.mint_api_key``, email tokens, invitations, sessions), so a bracketing assertion is
        only sound when ``now()`` reads that same clock. The two clocks agree on some hosts and not
        on others: a database in a Docker Desktop VM was measured 44 ms ahead of the host's Python
        clock (``oaf-kernel`` ``testing/m02_tenancy.py``, ``M02Harness.now``). Read from the
        process, a value stamped by the database could fall outside any bracket of it on a skewed
        host, so the same test would pass on native Docker and fail on Docker Desktop, or the
        reverse.

        ``clock_timestamp()`` rather than ``now()``: the administrator's connection is autocommit,
        so the two agree today, but ``clock_timestamp()`` stays the current time even if a caller
        ever wraps it in a transaction, where ``now()`` would freeze at the transaction's start.

        **A tolerance was rejected** (as the kernel's ``M02Harness.now`` rejects it): widening the
        bracket by some margin hides the skew instead of removing it, and no margin is right on
        every host. ``tests/m01/test_harness_clock.py`` holds this to the database clock by skewing
        the process clock a year either way.

        ``advance`` cannot move the database clock, so it moves stored deadlines back by the delta
        and adds the delta here (module docstring, *Time*).
        """
        row = self.su.execute("SELECT clock_timestamp()").fetchone()
        assert row is not None
        database_now: datetime = row[0]
        return database_now.astimezone(UTC) + self._offset

    def _user_uuid(self, email: str) -> uuid.UUID | None:
        row = self.su.execute(
            "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)", (email,)
        ).fetchone()
        return None if row is None else row[0]

    async def user(
        self,
        email: str,
        *,
        password: str = PASSWORD,
        verified: bool = True,
        operator: bool = False,
        two_factor: bool = False,
    ) -> str:
        row = self.su.execute(
            "INSERT INTO m01_identity.users (email, name, email_verified_at, password_hash) "
            "VALUES (%s, %s, CASE WHEN %s THEN now() END, %s) RETURNING id",
            (email, email.partition("@")[0], verified, password_hash(password)),
        ).fetchone()
        assert row is not None
        if operator:
            self.su.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (row[0],))
        if two_factor:
            seed = totp_math.new_seed()
            sealed = await totp_math.SeedStore(self.vault).seal(row[0], seed)
            self.seeds[email.lower()] = seed.get_secret_value()
            self.su.execute(
                "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, "
                "installation_key_version, enrolled_at) VALUES (%s, %s, %s, now())",
                (row[0], sealed, totp_math.key_version(sealed)),
            )
        return from_uuid(row[0], "usr")

    async def member(self, email: str, tenant: str, role: Role) -> str:
        if self._user_uuid(email) is None:
            await self.user(email)
        user = self._user_uuid(email)
        # The id is stamped, increasing in the order members are planted, rather than left to the
        # column's gen_random_uuid(): A136 falls back to the lowest membership id, so a random id
        # made "which tenant does a first login land in" a coin flip between two planted
        # memberships, and a test that plants A before B means A (oaf-api#228).
        self._membership_seq += 1
        stamped = uuid.UUID(int=(time.time_ns() << 64) | self._membership_seq)
        row = self.su.execute(
            "INSERT INTO oaf.memberships (id, user_id, tenant_id, role) VALUES (%s, %s, %s, %s) "
            "RETURNING id",
            (stamped, user, to_uuid(self.tenant(tenant), "ten"), role),
        ).fetchone()
        assert row is not None
        return from_uuid(row[0], "mbr")

    def membership(self, email: str, tenant: str) -> str:
        """The prefixed membership id of a planted member, for a test that needs to name one."""
        return from_uuid(self._membership(email, tenant), "mbr")

    def _membership(self, email: str, tenant: str) -> uuid.UUID:
        row = self.su.execute(
            "SELECT id FROM oaf.memberships WHERE user_id = %s AND tenant_id = %s",
            (self._user_uuid(email), to_uuid(self.tenant(tenant), "ten")),
        ).fetchone()
        assert row is not None, (email, tenant)
        return row[0]

    async def team(self, tenant: str, name: str, emails: Sequence[str]) -> str:
        tenant_uuid = to_uuid(self.tenant(tenant), "ten")
        row = self.su.execute(
            "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, %s) RETURNING id",
            (tenant_uuid, name),
        ).fetchone()
        assert row is not None
        for email in emails:
            self.su.execute(
                "INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id) "
                "VALUES (%s, %s, %s)",
                (tenant_uuid, row[0], self._membership(email, tenant)),
            )
        return from_uuid(row[0], "team")

    async def set_tenant(
        self,
        label: str,
        *,
        state: Literal["active", "suspended", "deleted"] | None = None,
        is_publisher: bool | None = None,
        parent: str | None = None,
        purge_after: datetime | None = None,
        require_two_factor: bool | None = None,
    ) -> None:
        tenant = self.tenant(label)
        if purge_after is not None:
            # The kernel's protocol names it (a deleted tenant's grace end, 93077ee); held on the
            # authority row on the database clock, so the harness offset comes off.
            self.su.execute(
                "UPDATE oaf.tenant_links SET purge_after = %s WHERE tenant_id = %s",
                (purge_after - self._offset, to_uuid(tenant, "ten")),
            )
        if require_two_factor is not None:
            # updateTenantAuthPolicy's row, planted: the policy is the input under test, not the
            # route that writes it. ``require_two_factor_since`` is stamped ``now()`` whenever the
            # setting is planted on and cleared when it is planted off (oaf-api#91), so a session
            # signed in after this call is held by the gate and one signed in before it is not --
            # which is the behaviour, not an artefact of the planting. The route itself keeps an
            # existing start when an already-on policy is saved again; nothing here needs that
            # distinction, and stamping each call is the one a test can reason about.
            self.su.execute(
                "INSERT INTO m01_identity.tenant_auth_policy "
                "(tenant_id, require_two_factor, require_two_factor_since) "
                "VALUES (%s, %s, CASE WHEN %s THEN now() END) ON CONFLICT (tenant_id) "
                "DO UPDATE SET require_two_factor = EXCLUDED.require_two_factor, "
                "require_two_factor_since = EXCLUDED.require_two_factor_since",
                (to_uuid(tenant, "ten"), require_two_factor, require_two_factor),
            )
        if parent is not None:
            self.su.execute(
                "UPDATE oaf.tenant_links SET parent_id = %s WHERE tenant_id = %s",
                (to_uuid(self.tenant(parent), "ten"), to_uuid(tenant, "ten")),
            )
        if state is not None:
            self.tenancy.states[tenant] = state
            self.su.execute(
                "UPDATE oaf.tenant_links SET state = %s WHERE tenant_id = %s",
                (state, to_uuid(tenant, "ten")),
            )
            self.resolver.invalidate_tenant(tenant)  # what the tenancy.tenant.* event does
            self.http_resolver.invalidate_tenant(tenant)
        if is_publisher is not None:
            self.su.execute(
                "UPDATE oaf.tenant_links SET is_publisher = %s WHERE tenant_id = %s",
                (is_publisher, to_uuid(tenant, "ten")),
            )

    def suspend_leaving_the_cache_stale(self, label: str) -> None:
        """Suspend the tenant the way M2 does, and tell no resolver about it.

        The counterpart of :meth:`set_tenant`, which invalidates the caches itself to stand in for
        the event. A test about the outbox polls (oaf-api#145) cannot use that: the admission would
        be dropped before any poll ran, so the test would pass with the polls deleted. This writes
        the state and the event row and nothing else.

        The row is planted as the cluster administrator rather than through
        ``set_workspace_suspended_as_operator``, because what is under test is a resolver reading
        ``m02_tenancy.read_outbox``; that the M2 definer writes this row is M2's own concern.
        """
        tenant = self.tenant(label)
        self.tenancy.states[tenant] = "suspended"
        self.su.execute(
            "UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s",
            (to_uuid(tenant, "ten"),),
        )
        self.su.execute(
            "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (gen_random_uuid(), %s, 'tenancy.tenant.suspended', 'session', 'operator', "
            "'{}'::jsonb)",
            (to_uuid(tenant, "ten"),),
        )

    async def declare_actions(self, specs: Sequence[ActionSpec]) -> None:
        """Declare ``specs``, each replacing an earlier declaration of its name. The suite walks
        its planted table and then the modules' real tables (M05's and M06's ``ACTIONS``, kernel
        a649f7e), each on its own, and the planted one reuses some of their names with other
        values; the service's registry refuses that, which is right for a process that declares
        once at start and wrong for a harness the suite declares into twice. Within one call the
        last declaration of a name wins, as in the kernel fake: the secondary-read tests pass
        ``ACTIONS + RUN_ACTIONS + PINNED_READ_ACTIONS``, which declares ``agent.read`` twice."""
        last = {spec.name: spec for spec in specs}
        for spec in last.values():
            known = self.registry.get(spec.name)
            if known is not None and known != spec:
                del self.registry._specs[spec.name]  # noqa: SLF001
        self.registry.declare(last.values())

    async def declare_operations(self, operations: Mapping[str, str]) -> None:
        """The gateway's route table as M1 reads it (oaf-kernel#168 ruling 1)."""
        self.registry.declare_operations(operations)

    async def declare_operation_reads(self, reads: Sequence[OperationReads]) -> None:
        """The secondary reads each operation names (``OperationReads``, R12 option A), as the
        process declares each module's ``OPERATION_READS`` at start (oaf-api#525)."""
        self.registry.declare_operation_reads(reads)

    def declared_actions(self) -> list[ActionSpec]:
        return self.registry.all()

    def _seed(
        self,
        kind: str,
        tenant: str,
        subject: uuid.UUID | None,
        lifetime: timedelta = SESSION_LIFETIME,
    ) -> SecretStr:
        value = new_value(kind, tenant)  # type: ignore[arg-type]
        digest = sha256(value.get_secret_value())
        self.su.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_time, "
            "auth_method, expires_at) VALUES (%s, %s, %s, %s, "
            "CASE WHEN %s = 'session' THEN now() END, "
            "CASE WHEN %s = 'session' THEN 'password' END, now() + %s)",
            (digest, to_uuid(tenant, "ten"), kind, subject, kind, kind, lifetime),
        )
        return value

    # --- sessions -------------------------------------------------------------------------------

    @staticmethod
    def _session(minted: Any) -> Session:
        assert minted.refresh_token is not None
        return Session(access_token=minted.access_token, refresh_token=minted.refresh_token)

    async def login(self, email: str, tenant: str | None = None) -> Session:
        """Through ``oaf-auth``: the tenant chosen as A136 does unless one is named, a real session
        and refresh family minted as ``oaf_auth``, and the login audited."""
        user = self._user_uuid(email)
        assert user is not None, email
        named = None if tenant is None else to_uuid(self.tenant(tenant), "ten")
        enrolled = self.su.execute(
            "SELECT 1 FROM m01_identity.two_factor WHERE user_id = %s AND enrolled_at IS NOT NULL",
            (user,),
        ).fetchone()
        # An enrolled user's sign-in counts as presenting the factor, which is what A129 reads:
        # ``completeSecondFactor``'s, since no other login of an enrolled user mints (oaf-api#91).
        session = self._session(
            await self.accounts._start(
                user, "password", tenant=named, second_factor="totp" if enrolled else None
            )
        )
        self.record_second_factor(email)
        return session

    async def login_with_password(self, email: str, password: str) -> LoginOutcome:
        result = await self.accounts.login_with_password(email, SecretStr(password))
        if isinstance(result, SecondFactorChallenge):
            return LoginOutcome(None, result.attempt_id.get_secret_value())
        return LoginOutcome(self._session(result), None)

    async def complete_second_factor(self, attempt_id: str, code: str) -> Session:
        return self._session(
            await self.accounts.complete_second_factor(SecretStr(attempt_id), code)
        )

    def totp(self, email: str) -> str:
        """The code ``email``'s authenticator shows now, by the database clock (docstring)."""
        row = self.su.execute("SELECT now()").fetchone()
        assert row is not None
        seed = SecretBytes(self.seeds[email.lower()])
        return totp_math.code_for_step(seed, totp_math.step_at(row[0]))

    async def step_up(self, session: Session, code: str) -> None:
        await self.two_factor.step_up(session.access_token, session.refresh_token, code)

    async def start_two_factor(self, session: Session) -> str:
        """``startTwoFactorEnrollment``; the seed is read back out of the URI, as an app does."""
        enrollment = await self.two_factor.start_enrollment(session.access_token)
        query = parse_qs(urlsplit(enrollment.otpauth_uri.get_secret_value()).query)
        secret = query["secret"][0]
        seed = base64.b32decode(secret + "=" * (-len(secret) % 8))
        ctx = await self.resolve(session)
        email = self.su.execute(
            "SELECT email FROM m01_identity.users WHERE id = %s", (to_uuid(ctx.actor.id, "usr"),)
        ).fetchone()
        assert email is not None
        self.seeds[str(email[0]).lower()] = seed
        return enrollment.enrollment_id

    async def confirm_two_factor(self, session: Session, enrollment_id: str, code: str) -> None:
        await self.two_factor.confirm_enrollment(session.access_token, enrollment_id, code)

    async def remove_two_factor(self, session: Session, code: str) -> None:
        await self.two_factor.remove(session.access_token, code)

    async def stored_totp(self, email: str) -> bytes:
        """What ``two_factor.sealed_seed`` holds for ``email``: the blob, never the seed."""
        row = self.su.execute(
            "SELECT f.sealed_seed FROM m01_identity.two_factor f "
            "JOIN m01_identity.users u ON u.id = f.user_id WHERE lower(u.email) = lower(%s)",
            (email,),
        ).fetchone()
        assert row is not None
        return bytes(row[0])

    async def totp_seed(self, email: str) -> bytes:
        return self.seeds[email.lower()]

    async def move_totp(self, from_email: str, to_email: str) -> None:
        """Copy one user's sealed blob into another's row, as an attacker with write access to the
        table would. The seed the second user's app holds becomes the first user's."""
        blob = await self.stored_totp(from_email)
        self.su.execute(
            "UPDATE m01_identity.two_factor f SET sealed_seed = %s, last_used_step = NULL "
            "FROM m01_identity.users u WHERE u.id = f.user_id AND lower(u.email) = lower(%s)",
            (blob, to_email),
        )
        self.seeds[to_email.lower()] = self.seeds[from_email.lower()]

    async def current_user(self, session: Session) -> Mapping[str, Any]:
        ctx = await self.resolve(session)
        me = Me(self.engine, self.audit_log, self.tenancy)  # type: ignore[arg-type]
        return (await me.get_current_user(ctx)).model_dump()

    async def refresh(
        self, session: Session, *, access_token: SecretStr | None = None
    ) -> Refreshed:
        minted = await self.sessions.refresh(session.refresh_token, client_address=None)
        rotated = minted.refresh_token is not None
        refresh = minted.refresh_token if rotated else session.refresh_token
        assert refresh is not None
        return Refreshed(Session(minted.access_token, refresh), rotated)

    async def switch(self, session: Session, tenant: str) -> Session:
        """``switchTenant``: the real ``SessionService.switch`` as ``oaf_auth`` (oaf-api#262).

        The suite names a tenant and the operation takes a membership id, so the id is looked up
        here as the UI would hold it from ``listMyMemberships``: the presenting user's membership
        in ``tenant``. A user with none there is handed **another user's** membership in that
        tenant when one exists -- a real id that is not theirs -- and a well-formed id naming
        nothing otherwise, so the refusal is the service's and never this lookup's.
        """
        tenant_uuid = to_uuid(self.tenant(tenant), "ten")
        cookie = self.su.execute(
            "SELECT user_id FROM m01_identity.refresh_tokens WHERE hash = %s",
            (sha256(session.refresh_token.get_secret_value()),),
        ).fetchone()
        user = cookie[0] if cookie is not None else None
        row = self.su.execute(
            "SELECT id FROM oaf.memberships WHERE tenant_id = %s "
            "ORDER BY (user_id IS NOT DISTINCT FROM %s) DESC, id LIMIT 1",
            (tenant_uuid, user),
        ).fetchone()
        membership = from_uuid(row[0] if row is not None else uuid.uuid4(), "mbr")
        minted = await self.sessions.switch(session.access_token, session.refresh_token, membership)
        return Session(access_token=minted.access_token, refresh_token=session.refresh_token)

    async def logout(self, session: Session) -> None:
        await self.sessions.logout([session.refresh_token], access_tokens=[session.access_token])

    async def logout_everywhere(self, session: Session) -> None:
        """``logoutEverywhere``: ``SessionService``'s own, with the cookie, as the route does."""
        await self.sessions.logout_everywhere([session.refresh_token])

    async def handoff(self, email: str, verifier: str) -> SecretStr:
        """A redirect login's handoff code for ``email``, as the provider callback leaves one: the
        attempt row with the user, the verifier's hash and the code's hash, issued now. Planted:
        the callback is a later sub-issue's, and ``completeLogin`` is what is under test."""
        user = self._user_uuid(email)
        code = secrets.token_urlsafe(32)
        self.su.execute(
            "INSERT INTO m01_identity.login_attempts (verifier_hash, provider, state, user_id, "
            "handoff_code_hash, handoff_issued_at) VALUES (%s, 'google', %s, %s, %s, now())",
            (sha256(verifier), secrets.token_hex(16), user, sha256(code)),
        )
        return SecretStr(code)

    async def complete_login(self, code: SecretStr, verifier: str) -> Session:
        return self._session(await self.accounts.complete_login(code, SecretStr(verifier)))

    async def plant_row(self, tenant: str) -> str:
        """One row behind the tenant wall (a team), for the cross-tenant read checks."""
        row = self.su.execute(
            "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (%s, %s) RETURNING id",
            (to_uuid(self.tenant(tenant), "ten"), f"planted-{secrets.token_hex(4)}"),
        ).fetchone()
        assert row is not None
        return str(row[0])

    async def read_as(self, session: Session, tenant: str) -> list[str]:
        """What ``session`` can see of ``tenant``'s planted rows, through the wall."""
        ctx = await self.resolve(session)
        async with scoped_transaction(self.engine, ctx) as conn:
            rows = await conn.execute(
                text("SELECT id FROM m01_identity.teams WHERE tenant_id = :t ORDER BY id"),
                {"t": to_uuid(self.tenant(tenant), "ten")},
            )
            return [str(r.id) for r in rows]

    # --- sign-up and reset ----------------------------------------------------------------------

    async def set_email_configured(self, configured: bool) -> None:
        self.observability.configure_email(configured)

    async def set_sign_up_policy(
        self, mode: Literal["invite_only", "open"], domains: Sequence[str] = ()
    ) -> None:
        self.su.execute(
            "UPDATE m01_identity.installation_auth_settings "
            "SET signup_mode = %s, signup_email_domains = %s",
            (mode, list(domains)),
        )

    async def sign_up(self, email: str, *, invitation_token: SecretStr | None = None) -> str:
        return await self.accounts.sign_up(
            email, SecretStr(PASSWORD), email.strip().partition("@")[0], "en", invitation_token
        )

    def emailed_token(
        self, email: str, purpose: Literal["verify_email", "reset_password"]
    ) -> SecretStr | None:
        """The token of the newest message of that purpose to ``email``, from its link."""
        template = _TEMPLATE[purpose]
        wanted = email.strip().lower()
        sent = [
            m
            for m in self.observability.outbox
            if m.template == template and m.to.strip().lower() == wanted
        ]
        if not sent:
            return None
        return SecretStr(sent[-1].params["link"].partition("#token=")[2])

    async def confirm_email(self, token: SecretStr) -> Workspace | None:
        verified = await self.accounts.confirm_email_verification(token)
        if verified.workspace is None:
            return None
        return Workspace(verified.workspace.membership_id, verified.workspace.state)

    def _login_memberships(self, user: uuid.UUID) -> list[Any]:
        """A136's rows for ``user``, read as ``oaf_auth`` through the definer itself."""
        with psycopg_connect(self.install.url("oaf_auth", self.database)) as conn:
            return list(
                conn.execute(
                    "SELECT membership_id, tenant_id, role, state FROM oaf.login_memberships(%s)",
                    (user,),
                ).fetchall()
            )

    async def workspace_state(self, membership_id: str) -> str:
        row = self.su.execute(
            "SELECT user_id FROM oaf.memberships WHERE id = %s",
            (to_uuid(membership_id, "mbr"),),
        ).fetchone()
        assert row is not None
        for m in self._login_memberships(row[0]):
            if from_uuid(m[0], "mbr") == membership_id:
                return str(m[3])
        raise AssertionError(membership_id)

    async def create_signup_key(self, membership_id: str) -> None:
        self.su.execute(
            "UPDATE oaf.lifecycle_ops SET key_state = 'key_created' "
            "WHERE op = 'create' AND \"by\" = 'signup' AND target_tenant_id = "
            "(SELECT tenant_id FROM oaf.memberships WHERE id = %s)",
            (to_uuid(membership_id, "mbr"),),
        )

    async def memberships(self, session: Session) -> list[Membership]:
        ctx = await self.resolve(session)
        user = to_uuid(ctx.actor.id, "usr")
        return [
            Membership(from_uuid(m[0], "mbr"), from_uuid(m[1], "ten"), m[2], m[3])
            for m in self._login_memberships(user)
        ]

    async def request_password_reset(self, email: str) -> None:
        await self.accounts.request_password_reset(email)

    async def confirm_password_reset(self, token: SecretStr, password: str) -> None:
        await self.accounts.confirm_password_reset(token, SecretStr(password))

    async def audit(self) -> list[AuditItem]:
        return list(self.ordered_audit.items)

    async def counter(self, name: Literal["failed_logins", "refresh_grace_hits"]) -> int:
        row = self.su.execute(
            "SELECT COALESCE(sum(value), 0) FROM m01_identity.auth_counters WHERE name = %s",
            (name,),
        ).fetchone()
        assert row is not None
        return int(row[0])

    async def resolve(self, session: Session) -> TenantContext:
        return await self.resolve_bearer(session.access_token)

    async def resolve_bearer(self, value: SecretStr, *, mcp: bool = False) -> TenantContext:
        return await self.resolver.resolve_value(value, mcp=mcp)

    async def member_context(self, email: str, tenant: str) -> TenantContext:
        user = self._user_uuid(email)
        assert user is not None, email
        return await self.resolve_bearer(self._seed("session", self.tenant(tenant), user))

    # --- accounts -------------------------------------------------------------------------------

    async def invite(
        self, email: str, role: Role, *, tenant: str = "A", by: TenantContext | None = None
    ) -> Invitation:
        if by is None:
            inviter = f"inviter-{tenant.lower()}@example.com"
            if self._user_uuid(inviter) is None:
                await self.member(inviter, tenant, "owner")
            by = await self.member_context(inviter, tenant)
        view = await self.identity.create_invitation(by, email, role)
        if view.link is not None:  # email delivery is not configured: the copyable link
            token = SecretStr(view.link.partition("#token=")[2])
        else:
            sent = [m for m in self.observability.outbox if m.template == "invitation"]
            token = SecretStr(sent[-1].params["link"].partition("#token=")[2])
        return Invitation(view.invitation_id, token, view.link)

    async def accept(self, invitation: Invitation) -> str:
        row = self.su.execute(
            "SELECT email FROM m01_identity.invitations WHERE id = %s",
            (to_uuid(invitation.invitation_id, "inv"),),
        ).fetchone()
        assert row is not None
        if self._user_uuid(row[0]) is None:
            await self.member(row[0], f"home-{row[0]}", "owner")
        session = await self.login(row[0])
        return await self.identity.accept_invitation(await self.resolve(session), invitation.token)

    async def reset_link(self, ctx: TenantContext, membership_id: str) -> ResetLink:
        view = await self.identity.create_password_reset_link(ctx, membership_id)
        return ResetLink(link=view.link, sent=view.sent)

    async def update_role(self, ctx: TenantContext, membership_id: str, role: Role) -> None:
        await self.identity.update_member_role(ctx, membership_id, role)

    async def remove_member(self, ctx: TenantContext, membership_id: str) -> None:
        await self.identity.remove_member(ctx, membership_id)

    # --- permission checks ----------------------------------------------------------------------

    async def allowed(self, role: Role, action: str) -> bool:
        label = new_id("lbl")
        email = f"{new_id('usr')}@example.com"
        await self.member(email, label, role)
        return await self.can(await self.member_context(email, label), action)

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        await self.authorizer.authorize(ctx, action, target)

    async def can(
        self,
        ctx: TenantContext,
        action: str,
        target: Target | None = None,
        *,
        operation: str | None = None,
    ) -> bool:
        """``authorize``'s answer, serving ``operation`` as M12's gateway would
        (``serving_operation``); ``None`` is an in-process call, serving none."""
        try:
            if operation is None:
                await self.authorizer.authorize(ctx, action, target)
            else:
                with serving_operation(operation):
                    await self.authorizer.authorize(ctx, action, target)
        except ApiError as exc:
            assert exc.code == "auth.forbidden", exc.code
            return False
        if (
            ctx.credential == "approval_link"
            and target is not None
            and operation in ("approvePendingAction", "rejectPendingAction")
        ):
            # The answer the link was admitted to lands in M9 (oaf-api#62): the action leaves
            # ``pending``, which is what ends the link. ``authorize`` itself spends nothing.
            self.record_answer(
                target.ref.id, "rejected" if operation == "rejectPendingAction" else "approved"
            )
        return True

    async def register(self, ctx: TenantContext, ref: TargetRef) -> None:
        await self.authorizer.register_resource(ctx, ref)

    async def share(self, ref: TargetRef, grantee: str, actions: Sequence[str]) -> None:
        row = self.su.execute(
            "SELECT tenant_id FROM m01_identity.resources WHERE kind = %s AND id = %s",
            (ref.kind, ref.id),
        ).fetchone()
        assert row is not None, ref
        team = to_uuid(grantee, "team") if grantee.startswith("team_") else None
        user = to_uuid(grantee, "usr") if team is None else None
        self.su.execute(
            "INSERT INTO m01_identity.shares (tenant_id, target_kind, target_id, team_id, "
            "user_id, actions) VALUES (%s, %s, %s, %s, %s, %s)",
            (row[0], ref.kind, ref.id, team, user, list(actions)),
        )

    async def unshare(self, ref: TargetRef, grantee: str) -> None:
        """Every share of ``ref`` with the user ``grantee`` is removed."""
        self.su.execute(
            "DELETE FROM m01_identity.shares WHERE target_kind = %s AND target_id = %s "
            "AND user_id = %s",
            (ref.kind, ref.id, to_uuid(grantee, "usr")),
        )

    # --- API keys -------------------------------------------------------------------------------

    async def create_api_key(
        self, ctx: TenantContext, role: Role, expires_at: datetime | None
    ) -> tuple[ApiKeyInfo, SecretStr]:
        created = await self.identity.create_api_key(
            ctx, "planted key", role, None if expires_at is None else expires_at - self._offset
        )
        info = ApiKeyInfo(created.api_key_id, created.role, created.expires_at, False)
        return info, created.value

    async def list_api_keys(self, ctx: TenantContext) -> list[ApiKeyInfo]:
        return [
            ApiKeyInfo(k.api_key_id, k.role, k.expires_at + self._offset, k.revoked)
            for k in await self.identity.list_api_keys(ctx)
        ]

    async def update_api_key(self, ctx: TenantContext, api_key_id: str, role: Role) -> None:
        await self.identity.update_api_key(ctx, api_key_id, role)

    async def revoke_api_key(self, ctx: TenantContext, api_key_id: str) -> None:
        await self.identity.revoke_api_key(ctx, api_key_id)

    async def rotate_api_key(self, ctx: TenantContext) -> tuple[ApiKeyInfo, SecretStr]:
        rotated = await self.identity.rotate_current_api_key(ctx)
        info = ApiKeyInfo(
            rotated.api_key_id, rotated.role, rotated.expires_at + self._offset, False
        )
        return info, rotated.value

    async def require_operator(self, session: Session) -> None:
        await self.operator_check.require_operator(await self.resolve(session))

    # --- credentials ----------------------------------------------------------------------------

    async def bearer(
        self, kind: CredentialKind | Literal["broker"], tenant: str, *, subject: str | None = None
    ) -> SecretStr:
        if kind == "broker":
            return SecretStr(secrets.token_hex(32))  # no oaf.credentials row: never a credential
        if subject is None and kind == "session":
            # A session always belongs to a user, and the resolver refuses one with no subject --
            # rightly, since no product path mints one. So a caller that names no subject gets a
            # user of this harness's rather than a value that cannot resolve (oaf-api#290: the
            # suite's own ``test_broker_token_refused_by_platform_api`` resolves such a session as
            # its control). The other kinds are left alone: a subject-less ``run`` or ``job`` is
            # what several tests present on purpose.
            subject = self._anonymous_user()
        subject_uuid = None if subject is None else uuid.UUID(hex=subject.partition("_")[2])
        return self._seed(kind, self.tenant(tenant), subject_uuid)

    def _anonymous_user(self) -> str:
        """One user row this harness owns, created on first use: no password, no membership."""
        email = "seeded-session@example.com"
        held = self._user_uuid(email)
        if held is None:
            row = self.su.execute(
                "INSERT INTO m01_identity.users (email, name, email_verified_at) "
                "VALUES (%s, 'seeded session', now()) RETURNING id",
                (email,),
            ).fetchone()
            assert row is not None
            held = row[0]
        return from_uuid(held, "usr")

    async def record_run_scope(
        self, ctx: TenantContext, run_id: str, scope: RunScope, *, trigger_id: str | None = None
    ) -> None:
        """The real wrapper since oaf-api#290. It was planted as the cluster administrator before,
        which wrote six of the twelve columns -- so ``bound_connection_ids``, ``providers`` and
        ``child_refs`` were silently empty whatever the suite passed, and nothing read them."""
        await self.credentials.record_run_scope(ctx, run_id, scope, trigger_id=trigger_id)

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope:
        return await self.credentials.run_scope(ctx, run_id)

    async def revoke_run_credential(self, ctx: TenantContext) -> None:
        await self.credentials.revoke_run_credential(ctx)

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        return await self.credentials.issue_broker_token(ctx, run_id)

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        await self.credentials.bind_broker_token(ctx, run_id, binding)

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        grant = await self.credentials.resolve_broker_token(token_hash, source)
        if grant.expires_at is None:
            return grant
        # The database's time, moved onto the harness clock like every other expiry read here.
        return grant.model_copy(update={"expires_at": grant.expires_at + self._offset})

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        await self.credentials.revoke_broker_tokens(ctx, run_id)

    async def is_live(self, ctx: TenantContext) -> bool:
        """``is_credential_live`` for the four kinds it serves (M01 section 2); for a ``job`` or a
        ``file_link``, which it does not, whether the database still admits the credential: the
        same question asked the only way those kinds can be (oaf-api#27)."""
        if ctx.credential in ("session", "api_key", "run", "delegation"):
            return await self.credentials.is_credential_live(ctx)
        try:
            async with scope_transaction(self.engine, ctx.credential_hash, ctx.tenant_id) as (
                _conn,
                kind,
            ):
                return kind is not None
        except ApiError as exc:
            if exc.code == "auth.unauthenticated":
                return False
            raise

    # --- run claims (oaf-api#26) ----------------------------------------------------------------
    #
    # ``oaf.claim_run()`` (A12) and ``oaf.renew_run_lease`` (A74) are M9's definers, written and
    # migrated by oaf-orchestrator (Phase 2 Task 3) over M9's own tables, which this database does
    # not hold. What they do **in M1** is what these two steps drive, the way those bodies reach
    # it: as A12's owner, in one transaction, A13 with the lease's expiry for a claim and
    # ``oaf.renew_run_credential`` with the new lease expiry for a heartbeat. The lease length and
    # the fencing generation are M9's; they are kept here only so the suite can read them back.

    async def claim_run(self, tenant: str, run_id: str) -> RunClaim:
        run = to_uuid(run_id, "run")
        with self.su.transaction():
            self.su.execute(f"SET LOCAL ROLE {M09_DEFINER}")
            row = self.su.execute(
                "SELECT now() + %s, oaf.mint_run_credential(%s, now() + %s)",
                (RUN_LEASE, run, RUN_LEASE),
            ).fetchone()
        assert row is not None
        lease, value = row
        ctx = await self.resolve_bearer(SecretStr(value))
        # A13 takes the tenant from the run's recorded scope, never from its caller.
        assert ctx.tenant_id == self.tenant(tenant), (ctx.tenant_id, tenant)
        fencing = self._fencing.get(run_id, 0) + 1
        self._fencing[run_id] = fencing
        return RunClaim(
            ctx=ctx, run_id=run_id, fencing=fencing, lease_expires_at=lease + self._offset
        )

    async def renew_run_lease(self, claim: RunClaim) -> datetime:
        # A74 refuses a stale fencing in M9's own row before it reaches M1.
        assert self._fencing.get(claim.run_id) == claim.fencing, "stale fencing"
        with self.su.transaction():
            self.su.execute(f"SET LOCAL ROLE {M09_DEFINER}")
            row = self.su.execute(
                "SELECT oaf.renew_run_credential(%s, now() + %s)",
                (to_uuid(claim.run_id, "run"), RUN_LEASE),
            ).fetchone()
        assert row is not None and row[0] is not None, "no live run credential to renew"
        renewed: datetime = row[0]
        return renewed + self._offset

    async def credential_expires_at(self, ctx: TenantContext) -> datetime:
        row = self.su.execute(
            "SELECT expires_at FROM oaf.credentials WHERE hash = %s",
            (ctx.credential_hash.get_secret_value(),),
        ).fetchone()
        assert row is not None and row[0] is not None
        expires: datetime = row[0]
        return expires + self._offset

    async def credential_revoked(self, credential_hash: str) -> bool:
        # A credential row or a broker token row: the hash is either kind's key.
        rows = self.su.execute(
            "SELECT revoked FROM oaf.credentials WHERE hash = %s "
            "UNION ALL SELECT revoked FROM oaf.broker_tokens WHERE hash = %s",
            (credential_hash, credential_hash),
        ).fetchall()
        assert len(rows) == 1, len(rows)
        return bool(rows[0][0])

    async def describe_users(
        self, ctx: TenantContext, user_ids: Sequence[str]
    ) -> list[MemberContact]:
        return await self.directory.describe_users(ctx, user_ids)

    async def members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]:
        return await self.directory.list_members_with_role(ctx, roles)

    async def mint_buyer_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey:
        raise NotImplementedError("Task 19 drives the buyer key inside create_buyer_tenant")

    async def installation(self, buyer: str, publisher: str) -> str:
        installation = new_id("inst")
        self.su.execute(
            "INSERT INTO oaf.installations (installation_id, tenant_id, publisher_tenant_id) "
            "VALUES (%s, %s, %s)",
            (
                to_uuid(installation, "inst"),
                to_uuid(self.tenant(buyer), "ten"),
                to_uuid(self.tenant(publisher), "ten"),
            ),
        )
        return installation

    async def support_grant(self, buyer: str, publisher: str, expires_at: datetime) -> str:
        """An approved grant's authority copy, which is every row M1's minting and revocation read
        (M2's own grant row is oaf-api#138's and its suite's)."""
        grant = new_id("sgr")
        self.su.execute(
            "INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state, "
            "expires_at) VALUES (%s, %s, %s, 'approved', %s)",
            (
                to_uuid(grant, "sgr"),
                to_uuid(self.tenant(buyer), "ten"),
                to_uuid(self.tenant(publisher), "ten"),
                expires_at,
            ),
        )
        return grant

    async def mint_install_delegation(
        self, ctx: TenantContext, buyer: str, expires_at: datetime
    ) -> tuple[SecretStr, str]:
        value, digest = self.credentials.delegation_value(self.tenant(buyer))
        installation = await self.credentials.mint_install_delegation(
            ctx, digest, self.tenant(buyer), expires_at
        )
        return value, installation

    async def revoke_delegations(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
    ) -> None:
        await self.credentials.revoke_delegations(
            ctx, installation_id=installation_id, support_grant_id=support_grant_id
        )

    async def delegation_actions(self, installation_or_grant: str, actions: Sequence[str]) -> None:
        prefix = installation_or_grant.partition("_")[0]
        self.tenancy.actions[to_uuid(installation_or_grant, prefix)] = frozenset(actions)

    async def mint_delegation(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        expires_at: datetime,
    ) -> SecretStr:
        # M2's part (Task 19): the buyer its own view names for the installation or grant.
        if installation_id is not None:
            row = self.su.execute(
                "SELECT tenant_id FROM oaf.installations WHERE installation_id = %s",
                (to_uuid(installation_id, "inst"),),
            ).fetchone()
        else:
            assert support_grant_id is not None
            row = self.su.execute(
                "SELECT buyer_id FROM oaf.support_grant_links WHERE grant_id = %s",
                (to_uuid(support_grant_id, "sgr"),),
            ).fetchone()
        buyer = from_uuid(row[0], "ten") if row is not None else ctx.tenant_id
        value = new_value("delegation", buyer)
        digest = sha256(value.get_secret_value())
        await self.credentials.mint_delegation_credential(
            ctx, digest, installation_id, support_grant_id, expires_at
        )
        return value

    # --- the suite's database steps (phase 2, oaf-api#27) ---------------------------------------

    def _transaction(
        self,
        role: str,
        statements: Sequence[tuple[str, Mapping[str, Any]]],
        setup: Sequence[tuple[str, Mapping[str, Any]]] = (),
        ctx: TenantContext | None = None,
    ) -> list[list[tuple[Any, ...]]]:
        """One transaction: ``setup`` as the cluster administrator (who owns every schema here),
        then ``statements`` as ``role``, scoped to ``ctx``'s credential when given; committed.

        ``privilege`` is read off the message, as ``tests/m17/harness.py`` does: a missing grant and
        a definer's own refusal can share a SQLSTATE, and the suite's distinction is between "may
        not run it at all" and "ran and was refused"."""
        out: list[list[tuple[Any, ...]]] = []
        try:
            with self._admin_engine.connect() as conn:
                for statement, params in setup:
                    conn.execute(text(statement), dict(params))
                # The suite's ``oaf_owner`` statements are observations -- the catalogue and the
                # authority rows that role owns -- and run as the cluster administrator. As
                # ``oaf_owner`` itself, ``information_schema.routine_privileges`` would hide every
                # grant the minting role made on A93, A95 and A105: it shows a role only grants of
                # roles it inherits, and ``oaf_owner`` administers ``oaf_minting`` without
                # inheriting it, by design (0002's momentary grant). Every other role is SET.
                if role != "oaf_owner":
                    conn.execute(text(f'SET LOCAL ROLE "{role}"'))
                if ctx is not None:
                    conn.execute(
                        text(_SCOPE),
                        {
                            "h": ctx.credential_hash.get_secret_value(),
                            "t": str(to_uuid(ctx.tenant_id, "ten")),
                        },
                    )
                for statement, params in statements:
                    result = conn.execute(text(statement), dict(params))
                    out.append([tuple(r) for r in result] if result.returns_rows else [])
                conn.commit()
        except DBAPIError as exc:
            orig: Any = exc.orig
            diag = getattr(orig, "diag", None)
            message = (diag.message_primary if diag is not None else None) or str(orig)
            raise DbRefused(message, privilege=message.startswith("permission denied")) from None
        return out

    async def db(self, role: str, statement: str, params: Mapping[str, Any] | None = None) -> Any:
        self._ensure_sources()
        return self._transaction(role, [(statement, params or {})])[0]

    async def db_transaction(
        self,
        role: str,
        statements: Sequence[tuple[str, Mapping[str, Any]]],
        *,
        setup: Sequence[tuple[str, Mapping[str, Any]]] = (),
        ctx: TenantContext | None = None,
    ) -> list[Any]:
        self._ensure_sources()
        return list(self._transaction(role, statements, setup, ctx))

    def _ensure_sources(self) -> None:
        if self._sources_ready:
            return
        for statement in STANDIN_SOURCES:
            self.su.execute(statement)  # type: ignore[arg-type]
        self._sources_ready = True

    # file_link credentials, as M18's oaf.redeem_file_link reaches A93: as its owner.

    def _credential_id(self, ctx: TenantContext) -> uuid.UUID:
        row = self.su.execute(
            "SELECT credential_id FROM oaf.credentials WHERE hash = %s",
            (ctx.credential_hash.get_secret_value(),),
        ).fetchone()
        assert row is not None
        return row[0]  # type: ignore[no-any-return]

    def _mint_link(
        self,
        issuer: TenantContext,
        tenant: str,
        link_id: str,
        file_id: str,
        method: Literal["GET", "PUT"],
        link_expires_at: datetime,
    ) -> MintedLink:
        self._ensure_sources()
        [[(value, credential_id)]] = self._transaction(
            LINK_LOOKUP,
            [
                (
                    "SELECT credential, credential_id::text FROM oaf.mint_file_link_credential("
                    ":tenant, :link, :issuer, :file, :method, :expires)",
                    {
                        "tenant": to_uuid(tenant, "ten"),
                        "link": _row_uuid(link_id),
                        "issuer": self._credential_id(issuer),
                        "file": _row_uuid(file_id),
                        "method": method,
                        # The harness's clock is the database's plus what ``advance`` moved.
                        "expires": link_expires_at - self._offset,
                    },
                )
            ],
        )
        return MintedLink(value=SecretStr(value), credential_id=credential_id)

    async def mint_file_link(
        self,
        issuer: TenantContext,
        *,
        tenant: str,
        link_id: str,
        file_id: str,
        method: Literal["GET", "PUT"],
        link_expires_at: datetime,
    ) -> MintedLink:
        return self._mint_link(
            issuer, self.tenant(tenant), link_id, file_id, method, link_expires_at
        )

    async def issue_approval_link(
        self,
        issuer: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        """M13's in-process handle, under the notifying context ``issuer`` (oaf-api#62). M13
        notifies about an action that is waiting for an answer, so the action is made pending in
        M9's stand-in first: planted in the issuer's tenant, created by nobody the suite names,
        when the stand-in does not hold it, or set back to ``pending`` (keeping its tenant,
        deadline and creator) when an earlier answer in the same test closed it. Tests that need
        an action in any other state call the issuer directly. The expiry is the harness clock's,
        moved back to the database's as every deadline here is."""
        owner = issuer.actor.id if issuer.credential == "run" else None
        if self.pending_action_status(pending_action_id) is None:
            self.plant_pending_action(issuer.tenant_id, pending_action_id, run_id=owner)
        else:
            self.record_answer(pending_action_id, "open")
        return await approval_link_issuer("M13", self.engine).issue_approval_link(
            issuer, pending_action_id, recipient_user_id, expires_at - self._offset
        )

    def _ensure_trigger_pins(self) -> None:
        if self._pins_ready:
            return
        for statement in TRIGGER_PIN_STANDIN:
            self.su.execute(statement)  # type: ignore[arg-type]
        self._pins_ready = True

    async def pinned_firing_job(
        self, tenant: str, pins: tuple[str, str, int] | None, *, trigger: str | None = None
    ) -> TenantContext:
        """A webhook firing's bound ``job`` credential of ``tenant``, its trigger a new one (or
        ``trigger``) whose row pins ``pins`` -- ``(kind, id, version)`` -- in ``tenant``, as M11's
        row does. ``pins=None`` is a plain ``job`` of ``tenant``, bound to no firing at all."""
        self._ensure_trigger_pins()
        if pins is None:
            return await self.resolve_bearer(
                await self.bearer("job", tenant, subject=new_id("job"))
            )
        trigger = trigger or new_id("trg")
        kind, target_id, version = pins
        self.su.execute(
            "INSERT INTO t11_sources.triggers (id, tenant_id, target_kind, target_id, "
            "target_version) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (id) DO NOTHING",
            (_row_uuid(trigger), tenant_uuid_of(self.tenant(tenant)), kind, target_id, version),
        )
        return await self.bound_job(tenant, "webhook_firing", {"trigger_id": trigger})

    async def alert_rule_job(
        self, tenant: str, workflow_id: str | None, *, source_kind: str = "alert_rule"
    ) -> TenantContext:
        """A live ``job`` of ``tenant`` bound to a new alert rule whose channel targets
        ``workflow_id`` (glue#372, P4S-40): ``bound_scope`` ``{"alert_rule_id", "workflow_id"}``
        as uuid text, as every binding definer records it. Planted as the cluster administrator,
        standing in for ``oaf.dequeue_job()``'s bound mint, which M13's delivery builds.
        ``workflow_id=None`` is a plain ``job``; ``source_kind`` plants another binding kind with
        the same scope, for the refusals."""
        if workflow_id is None:
            return await self.resolve_bearer(
                await self.bearer("job", tenant, subject=new_id("job"))
            )
        value = new_value("job", self.tenant(tenant))
        rule = uuid.uuid4()
        self.su.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at, bound_source_kind, "
            "bound_source_id, bound_scope) VALUES (%s, %s, 'job', now() + interval '10 minutes', "
            "%s, %s, %s::jsonb)",
            (
                sha256(value.get_secret_value()),
                tenant_uuid_of(self.tenant(tenant)),
                source_kind,
                rule,
                json.dumps(
                    {"alert_rule_id": str(rule), "workflow_id": str(to_uuid(workflow_id, "wf"))}
                ),
            ),
        )
        return await self.resolve_bearer(value)

    def _ensure_pending_actions(self) -> None:
        if self._pending_ready:
            return
        for statement in PENDING_ACTION_STANDIN:
            self.su.execute(statement)  # type: ignore[arg-type]
        self._pending_ready = True

    def plant_pending_action(
        self,
        tenant_id: str,
        pending_action_id: str,
        *,
        status: str = "open",
        deadline: datetime | None = None,
        created_by: str | None = None,
        run_id: str | None = None,
    ) -> None:
        """M9's row for one pending action (``tenant_id`` a ``ten_`` boundary id), as its binding
        answers it, with the run it holds (a ``run_`` id, or none); insert or replace."""
        self._ensure_pending_actions()
        self.su.execute(
            "INSERT INTO t9_sources.pending_actions (id, tenant_id, status, deadline, "
            "created_by_subject, run_id) VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO "
            "UPDATE SET tenant_id = EXCLUDED.tenant_id, status = EXCLUDED.status, "
            "deadline = EXCLUDED.deadline, created_by_subject = EXCLUDED.created_by_subject, "
            "run_id = EXCLUDED.run_id",
            (
                _row_uuid(pending_action_id),
                tenant_uuid_of(tenant_id),
                status,
                deadline,
                None if created_by is None else _row_uuid(created_by),
                None if run_id is None else _row_uuid(run_id),
            ),
        )

    def pending_action_status(self, pending_action_id: str) -> str | None:
        self._ensure_pending_actions()
        row = self.su.execute(
            "SELECT status FROM t9_sources.pending_actions WHERE id = %s",
            (_row_uuid(pending_action_id),),
        ).fetchone()
        return None if row is None else str(row[0])

    def record_answer(self, pending_action_id: str, status: str = "approved") -> None:
        """What M9 does after M1 admits an answer and the answer lands: the action leaves
        ``pending``."""
        self._ensure_pending_actions()
        self.su.execute(
            "UPDATE t9_sources.pending_actions SET status = %s WHERE id = %s",
            (status, _row_uuid(pending_action_id)),
        )

    async def file_link_credential(
        self, issuer: TenantContext, file_id: str, method: Literal["GET", "PUT"]
    ) -> TenantContext:
        minted = self._mint_link(
            issuer,
            issuer.tenant_id,
            str(uuid.uuid4()),
            file_id,
            method,
            self.now() + timedelta(minutes=15),
        )
        return await self.resolve_bearer(minted.value)

    # bound job credentials, through the stand-in sources (``STANDIN_SOURCES``).

    def _mint_bound(
        self,
        owner: str,
        kind: str,
        source: uuid.UUID,
        setup: Sequence[tuple[str, Mapping[str, Any]]],
    ) -> SecretStr:
        self._ensure_sources()
        [[(value,)]] = self._transaction(
            owner, [(_MINT_BOUND, {"kind": kind, "row": source})], setup
        )
        return SecretStr(value)

    def _new_flow(self, tenant: str, scope: Mapping[str, str]) -> uuid.UUID:
        """A real M5 flow: an OAuth app holding the client-secret handle, a connection holding
        the connection's, and the flow between them, as the administrator."""
        self._ensure_sources()
        flow, app, connection = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        owner = tenant_uuid_of(self.tenant(tenant))
        self.su.execute(
            "INSERT INTO m05_tools.oauth_apps (id, tenant_id, provider, client_id, "
            "client_secret_id, created_by) VALUES (%s, %s, 'github', 'client', %s, 'test')",
            (app, owner, _row_uuid(scope.get("client_secret_id", new_id("sec")))),
        )
        self.su.execute(
            # The app it is consented through, by id (oaf-api#43).
            "INSERT INTO m05_tools.connections (id, tenant_id, name, kind, secret_id, "
            "oauth_app, oauth_app_id, created_by) VALUES (%s, %s, 'flow', 'github_oauth', %s, "
            "'tenant', %s, 'test')",
            (
                connection,
                owner,
                _row_uuid(scope.get("connection_secret_id", new_id("sec"))),
                app,
            ),
        )
        self.su.execute(
            "INSERT INTO m05_tools.oauth_flows (id, tenant_id, state_hash, connection_id, "
            "oauth_app_id, pkce_verifier_id, token_endpoint, redirect_after, started_by, "
            "expires_at) VALUES (%s, %s, encode(sha256(%s::bytea), 'hex'), %s, %s, %s, "
            "'https://github.com/login/oauth/access_token', '/connections', 'test', "
            "now() + interval '10 minutes')",
            (flow, owner, flow.hex.encode(), connection, app, uuid.uuid4()),
        )
        return flow

    def _firing_insert(self, tenant: str, trigger: str) -> tuple[uuid.UUID, tuple[str, Any]]:
        firing = uuid.uuid4()
        params = {
            "id": firing,
            "tenant": tenant_uuid_of(self.tenant(tenant)),
            "trigger": _row_uuid(trigger),
        }
        return firing, (_INSERT_FIRING, params)

    async def bound_job(
        self,
        tenant: str,
        kind: Literal["oauth_flow", "webhook_firing"],
        scope: Mapping[str, str],
    ) -> TenantContext:
        if kind == "oauth_flow":
            flow = self._new_flow(tenant, scope)
            value = self._mint_bound(OAUTH_OWNER, kind, flow, [(_CONSUME_FLOW, {"id": flow})])
        else:
            firing, insert = self._firing_insert(tenant, scope["trigger_id"])
            value = self._mint_bound(M11_DEFINER, kind, firing, [insert])
        return await self.resolve_bearer(value)

    async def firing_job(
        self,
        tenant: str,
        kind: str,
        trigger: str,
        key: str | None = None,
        secret: str | None = None,
    ) -> TenantContext:
        """A schedule, watcher, email or test-button firing's credential, the way it is really
        made (oaf-api#421): M11's definer owner writes the job through A169, and the worker login
        takes it through ``oaf.dequeue_firing_job``, which mints a ``job`` bound to that row.
        Every other queued firing job is cancelled first, so the dequeue takes this one."""
        self.su.execute(
            "UPDATE oaf.jobs SET state = 'cancelled' WHERE trigger_id IS NOT NULL "
            "AND state = 'queued'"
        )
        self._transaction(
            M11_DEFINER,
            [
                (
                    "SELECT oaf.enqueue_firing_job_row(:tenant, :kind, :trigger, :key, :secret)",
                    {
                        "tenant": tenant_uuid_of(self.tenant(tenant)),
                        "kind": kind,
                        "trigger": _row_uuid(trigger),
                        "key": key,
                        "secret": None if secret is None else _row_uuid(secret),
                    },
                )
            ],
        )
        # As the trigger service's firing login itself (oaf-triggers#24): the dequeue refuses a
        # role SET by any other session, and every other login.
        engine = sa.create_engine(
            make_url(self.install.url("oaf_triggers_worker", self.database)).set(
                drivername="postgresql+psycopg"
            )
        )
        with engine.connect() as conn:
            value = conn.execute(
                text("SELECT credential FROM oaf.dequeue_firing_job(:kind)"), {"kind": kind}
            ).scalar_one()
            conn.commit()
        engine.dispose()
        return await self.resolve_bearer(SecretStr(value))

    async def store_token(self, ctx: TenantContext, secret_id: str, *, fails: bool = False) -> None:
        """M3's replace, as far as M1 is concerned: the decision, then the write and the spend in
        one transaction. A write that fails rolls the spend back with it."""
        target = Target(ref=TargetRef(kind="secret", id=secret_id))
        await self.authorizer.authorize(ctx, "secret.replace", target)
        async with scoped_transaction(self.engine, ctx) as conn:
            if fails:
                raise ApiError("vault.unavailable", status=503)
            await spend_bound_job(conn)

    async def end_oauth_callback(self, ctx: TenantContext) -> None:
        """The callback's end spends whatever it still holds; a credential already spent is
        gone, which is the outcome."""
        if not await self.is_live(ctx):
            return
        async with scoped_transaction(self.engine, ctx) as conn:
            await spend_bound_job(conn)

    async def bound_job_source(
        self, tenant: str, kind: Literal["oauth_flow", "webhook_firing"]
    ) -> BoundJobSource:
        self._ensure_sources()
        if kind == "oauth_flow":
            flow = self._new_flow(tenant, {})
            return BoundJobSource(kind, str(flow), OAUTH_OWNER, [(_CONSUME_FLOW, {"id": flow})])
        firing, insert = self._firing_insert(tenant, new_id("trg"))
        return BoundJobSource(kind, str(firing), M11_DEFINER, [insert])

    async def reopened_firing(self, tenant: str, *, run_committed: bool) -> BoundJobSource:
        """Committed earlier as ``abandoned`` (its run never committed) or ``started``."""
        self._ensure_sources()
        firing, (statement, params) = self._firing_insert(tenant, new_id("trg"))
        self._transaction(
            "oaf_owner",
            [],
            [
                (statement, params),
                (
                    "UPDATE t5_sources.firings SET state = :state WHERE id = :id",
                    {"state": "started" if run_committed else "abandoned", "id": firing},
                ),
            ],
        )
        return BoundJobSource(
            "webhook_firing", str(firing), M11_DEFINER, [(_REOPEN_FIRING, {"id": firing})]
        )

    async def firing_credentials(self, tenant: str) -> FiringCredentials:
        trigger = new_id("trg")
        firing, insert = self._firing_insert(tenant, trigger)
        expired = await self.resolve_bearer(
            self._mint_bound(M11_DEFINER, "webhook_firing", firing, [insert])
        )
        # Its credential lapsed and the firing was abandoned; a keyed retry reopened it.
        self.su.execute(
            "UPDATE oaf.credentials SET expires_at = now() - interval '1 second' WHERE hash = %s",
            (expired.credential_hash.get_secret_value(),),
        )
        self.su.execute(
            "UPDATE t5_sources.firings SET state = 'abandoned' WHERE id = %s", (firing,)
        )
        reopened = await self.resolve_bearer(
            self._mint_bound(
                M11_DEFINER, "webhook_firing", firing, [(_REOPEN_FIRING, {"id": firing})]
            )
        )
        other, other_insert = self._firing_insert(tenant, trigger)
        other_firing = await self.resolve_bearer(
            self._mint_bound(M11_DEFINER, "webhook_firing", other, [other_insert])
        )
        return FiringCredentials(str(firing), expired, reopened, other_firing)

    async def firing_outcome_owner(self) -> str:
        return M11_DEFINER  # A100's pinned owner, M11's function owner

    def _revoke_firing(self, firing_id: str) -> None:
        with admin(self.database) as conn:
            conn.autocommit = False
            conn.execute(f"SET LOCAL ROLE {M11_DEFINER}")  # type: ignore[arg-type]
            conn.execute("SELECT oaf.revoke_firing_credentials(%s)", (firing_id,))
            conn.commit()

    def _revocation_waiting(self) -> bool:
        row = self.su.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND wait_event_type = 'Lock' AND query LIKE '%%revoke_firing_credentials%%'"
        ).fetchone()
        return row is not None and int(row[0]) > 0

    async def revocation_waits_for_scoped_transaction(
        self, firing_id: str, ctx: TenantContext
    ) -> tuple[bool, bool]:
        """The revocation from another connection, as M11's ``oaf.firing_outcome`` owner, while a
        transaction scoped by ``ctx`` is open. "Waiting" is read from the server: the revoking
        backend blocked on a lock, observed within a deadline, and not finished."""
        waited = False
        async with scoped_transaction(self.engine, ctx) as conn:
            await conn.execute(text("SELECT 1"))
            revoking = asyncio.ensure_future(asyncio.to_thread(self._revoke_firing, firing_id))
            for _ in range(200):  # 10 s at most
                if revoking.done():
                    break
                if self._revocation_waiting():
                    waited = not revoking.done()
                    break
                await asyncio.sleep(0.05)
        await asyncio.wait_for(revoking, timeout=30)
        revoked = await self.credential_revoked(ctx.credential_hash.get_secret_value())
        return waited, revoked

    # --- HTTP -----------------------------------------------------------------------------------

    def _app(self) -> FastAPI:
        """M1's routes alone, over this harness's own resolver and services.

        Not ``install_identity``: that mounts through the production gateway, and the contract
        suite drives M1 with a resolver of its own (``ttl=0``) and no rate limits. The production
        wiring is ``create_app``'s, exercised by ``tests/m01/test_app_wiring.py``.
        """
        app = FastAPI()
        install_error_handler(app)
        app.state.identity = self.identity
        app.state.authorizer = self.authorizer
        set_context_resolver(self.http_resolver)
        app.include_router(identity_router, prefix="/v1")
        # oaf-api#16's routes on the same hand-built app, so ``http("createApiKey", ...)`` reaches
        # a real handler. ``_OPERATIONS`` already named that operation and its path.
        app.include_router(api_key_router, prefix="/v1")
        return app

    async def http(
        self,
        operation_id: str,
        *,
        session: Session | None = None,
        headers: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> HttpReply:
        method, path = _OPERATIONS[operation_id]
        sent = dict(headers or {})
        if session is not None:
            sent["Authorization"] = f"Bearer {session.access_token.get_secret_value()}"
        transport = httpx.ASGITransport(app=self._app())
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            reply = await client.request(method, path, headers=sent, json=body)
        data = reply.json() if reply.content else {}
        code = data.get("error", {}).get("code") if isinstance(data, dict) else None
        return HttpReply(reply.status_code, code, (), data if isinstance(data, dict) else {})

    def logs(self) -> str:
        self._handler.flush()
        return self._log.getvalue()
