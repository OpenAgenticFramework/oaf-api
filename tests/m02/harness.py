# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealM02Harness``: the M02 contract suite over the real M2 on a real database.

What is real: ``PostgresTenancy`` and the eleven lifecycle definers under it, M3's tenant keys and
key worker, M1's credentials, admission and buyer-key minting, and M13's two audit streams. The
suspension tests mean nothing against a stub, so M1's admission here is built over **this** M2:
``PostgresContextResolver`` is given the real ``get_tenant_state``, which is also the issue's own
done-when for the ``create_app`` wiring.

**Three harnesses, composed rather than copied.** ``RealM01Harness`` owns users, memberships,
credentials and admission; ``RealVaultHarness`` owns the master key, tenant keys and the key
worker; this one owns M2 and the seeding the suite asks for. Re-deriving either would make a second
definition of "a tenant exists" that could drift from the one the other tests use.

What stands in, and why:

* **M1's ``require_operator``** is the database's own ``oaf.current_credential_is_operator()``:
  the identity half of what the real ``PostgresOperatorCheck`` reads, so nothing here passes
  against a weaker rule on that half. Its recency half (A129) is not stood in for -- this suite
  plants no second factor, and the window is M1's to own and M1's tests to measure.
* **The request email's dispatcher** (oaf-api#138). M2's buyer-side consumer is real
  (``SupportGrantRequestMail``); the event-job dispatcher that hands it a ``job`` credential is not
  in this repository. ``sent_emails`` therefore runs the real job path the dispatcher will run --
  ``m02_tenancy.enqueue_event_job`` and ``oaf.dequeue_event_job`` as ``oaf_worker``,
  M1's resolver on the job value -- once per new ``tenancy.support_grant.requested`` event, and the
  consumer under that job credential. M13 is the kernel's fake, delivery on.
* **Time** (coordinator ruling on oaf-api#138, 2026-11-04): the database clock cannot be moved, so
  ``advance`` backdates stored timestamps, which is ``RealM01Harness``'s and ``RealVaultHarness``'s
  behaviour and not a new one here. ``now()`` reads **the database clock** -- the start of the most
  recent transaction on this harness's engine, captured by a test-only listener, which is the
  ``now()`` every definer stamped in it -- plus the time ``advance`` has added. Values the service
  returns after an ``advance`` are moved by the same offset, so the suite compares stamps and
  readings in one frame.

**The deletion steps are measured in the database, not reported by the code under test**
(oaf-api#125). ``start`` installs, in this test database only, one row trigger per step on the
table that step writes -- the ``tenants`` state, the ``tenancy.tenant.deleted`` outbox row, the
``tenant.deleted`` audit entry, a ``tenant_keys`` deletion, a tombstone, a credential revoked --
each appending ``(tenant, step)`` to ``t5_harness.steps``. Rows written by a transaction that rolls
back vanish with it, so ``deletion_steps`` is what *committed*, in the order the writes really
happened. The same trigger raises when ``fail_step`` has named its step, so a forced failure is a
real database error at that point of the real transaction, not an exception thrown around it.
Nothing of this exists outside the test database: the template the suite copies is never touched.

**The next tenant id** (``plant_next_tenant_id``) cannot be planted, and this harness says so
rather than pretending. A56 draws it from ``gen_random_uuid()`` under ``search_path = pg_catalog``,
and replacing that function in a test database does not reach the call: measured on Postgres 16,
``CREATE OR REPLACE FUNCTION pg_catalog.gen_random_uuid()`` updates ``pg_proc`` and every call
still runs the built-in, because the function manager resolves a built-in by its OID before it
reads the catalogue. The one suite test that needs it is deselected with that reason.
"""

import hashlib
import tempfile
import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx2 as httpx
import psycopg
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec, BuyerApiKey
from oaf_kernel.contracts.m02_tenancy import ACTIONS, DelegationToken, SupportGrant
from oaf_kernel.contracts.m09_orchestrator import Run, RunExportRecord
from oaf_kernel.db import (
    create_engine,
    maintenance_transaction,
    scope_transaction,
    scoped_transaction,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import Page
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m02_tenancy import DELETION_STEPS, AuditItem
from pydantic import SecretStr
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity.authorize import PostgresAuthorizer
from oaf_api.m01_identity.credentials import DefinerFailed
from oaf_api.m01_identity.resolver import PostgresContextResolver
from oaf_api.m01_identity.service import Identity
from oaf_api.m01_identity.sessions import SECURE_COOKIE
from oaf_api.m02_tenancy.access import SupportGrantRequestMail
from oaf_api.m02_tenancy.export import ExportSources
from oaf_api.m02_tenancy.outbox import TenancyOutbox
from oaf_api.m02_tenancy.purge import PurgeStep
from oaf_api.m02_tenancy.service import PostgresTenancy
from oaf_api.m13_observability.audit import PostgresAuditLog
from oaf_api.m18_files.links import SealedSigningKey
from oaf_api.m18_files.service import ACTIONS as M18_ACTIONS
from oaf_api.m18_files.service import PostgresFiles, RunView
from oaf_api.m18_files.store_local import LocalDiskStore
from oaf_api.settings import Settings
from oaf_api.tenant_purge import run_tenant_purge
from tests.dbsupport import Install, url_for
from tests.m01.harness import UI_ORIGIN, RealM01Harness
from tests.m03.harness import RealVaultHarness, _admin_identity, _first

ActorKind = Literal["user", "api_key", "run", "publisher", "system", "assistant", "job"]

# What each credential kind's actor is, for a context this harness builds rather than resolves.
_CONTEXT_ACTOR: dict[str, ActorKind] = {
    "session": "user",
    "api_key": "api_key",
    "run": "run",
    "job": "job",
    "delegation": "publisher",
    # A one-action link (phase 3) has no actor of its own; the suite only presents it to a definer.
    "approval_link": "system",
}
_ACTOR_PREFIX: dict[str, str] = {
    "user": "usr",
    "api_key": "key",
    "run": "run",
    "job": "job",
    "publisher": "dlg",
    "system": "sys",
    "assistant": "ast",
}
# The one M2 event that belongs to the installation rather than to a tenant: the operator's
# decision that a workspace sells (ruling R16). Its Event carries no tenant_id, which the model
# itself enforces, and the workspace is named in the payload.
_INSTALLATION_EVENTS = (".publisher_status_changed", ".tenant.purged")


# The recorded API origin of the M1 harness's origins: HTTPS, so the cookie is the __Secure- one.
_API_ORIGIN = "https://api.example.com"


def _installation_scoped(event_type: str) -> bool:
    return event_type.endswith(_INSTALLATION_EVENTS)


def _sqlstate(exc: DBAPIError) -> str | None:
    return getattr(exc.orig, "sqlstate", None)


# What a definer raises when its own check refuses the caller: a privilege fault, or a code it
# raised deliberately. Anything else is a fault in the call, not a refusal of it.
_REFUSAL_STATES = frozenset({"42501", "P0001", "22023"})


def _actor_kind(stored: str) -> ActorKind:
    """The actor kind an outbox row holds, refused if it is not one this map knows.

    Defaulting to ``"system"`` meant a definer writing a wrong kind was read back as a system
    actor, and any assertion about the actor passed over it -- the reader quietly repairing the
    thing a test was looking for.
    """
    kind = _ACTOR_KIND.get(stored)
    if kind is None:
        raise AssertionError(f"the outbox holds an actor_kind this harness does not know: {stored}")
    return kind


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def value_hash(value: SecretStr) -> SecretStr:
    """The stored hash of a bearer value, which is what a ``TenantContext`` carries."""
    return SecretStr(_sha256(value.get_secret_value()))


_IS_OPERATOR = text("SELECT oaf.current_credential_is_operator()")

# What the outbox's actor_kind column holds, mapped to the kinds an ``Actor`` accepts. The column
# takes a credential kind (the definers write oaf.current_credential_kind()) or one of A56's two
# names for a caller with no credential at all.
_ACTOR_KIND: dict[str, ActorKind] = {
    "session": "user",
    "api_key": "api_key",
    "run": "run",
    "job": "job",
    "delegation": "publisher",
    "signup": "system",
    "setup": "system",
    # A26 writes tenancy.tenant.purged as the installation's maintenance, with no credential.
    "maintenance": "system",
}

# What the trigger of each deletion step raises when ``fail_step`` named it: a SQLSTATE of this
# harness's own, so the fault is recognised by its code wherever it surfaces -- as the database
# error itself, or wrapped by M1, which keeps only the SQLSTATE of a definer that failed.
PLANTED_FAULT = "T5F01"

# The deletion steps' probes and the id seam, installed by ``start`` in this test database only.
# Each trigger is AFTER ... FOR EACH ROW on the one table its step writes; every name is
# schema-qualified because a trigger runs under the search_path of whoever fired it, which inside
# a definer is pg_catalog alone. Invoker functions, not definers: the roles that fire them are
# given exactly the access to t5_harness they need, and nothing here can widen what they reach.
_PROBES = (
    "CREATE SCHEMA t5_harness",
    "GRANT USAGE ON SCHEMA t5_harness TO PUBLIC",
    "CREATE TABLE t5_harness.steps (seq bigserial PRIMARY KEY, tenant_id uuid NOT NULL, "
    "step text NOT NULL)",
    "CREATE TABLE t5_harness.fail (step text PRIMARY KEY)",
    "GRANT INSERT ON t5_harness.steps TO PUBLIC",
    "GRANT USAGE ON SEQUENCE t5_harness.steps_seq_seq TO PUBLIC",
    "GRANT SELECT ON t5_harness.fail TO PUBLIC",
    """CREATE FUNCTION t5_harness.step(p_tenant uuid, p_step text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM t5_harness.fail f WHERE f.step = p_step) THEN
    RAISE EXCEPTION 'harness.fail_step %', p_step USING ERRCODE = 'T5F01';
  END IF;
  INSERT INTO t5_harness.steps (tenant_id, step) VALUES (p_tenant, p_step);
END $$""",
    """CREATE FUNCTION t5_harness.on_new() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM t5_harness.step(NEW.tenant_id, TG_ARGV[0]);
  RETURN NULL;
END $$""",
    """CREATE FUNCTION t5_harness.on_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM t5_harness.step(NEW.id, 'state');
  RETURN NULL;
END $$""",
    """CREATE FUNCTION t5_harness.on_old() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM t5_harness.step(OLD.tenant_id, TG_ARGV[0]);
  RETURN NULL;
END $$""",
    "GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA t5_harness TO PUBLIC",
    "CREATE TRIGGER t5_state AFTER UPDATE OF state ON m02_tenancy.tenants FOR EACH ROW "
    "WHEN (NEW.state = 'deleted' AND OLD.state IS DISTINCT FROM 'deleted') "
    "EXECUTE FUNCTION t5_harness.on_state()",
    "CREATE TRIGGER t5_event AFTER INSERT ON m02_tenancy.outbox FOR EACH ROW "
    "WHEN (NEW.type = 'tenancy.tenant.deleted') EXECUTE FUNCTION t5_harness.on_new('event')",
    "CREATE TRIGGER t5_audit AFTER INSERT ON m13_observability.audit_entries FOR EACH ROW "
    "WHEN (NEW.action = 'tenant.deleted') EXECUTE FUNCTION t5_harness.on_new('audit')",
    "CREATE TRIGGER t5_keys AFTER DELETE ON m03_vault.tenant_keys FOR EACH ROW "
    "EXECUTE FUNCTION t5_harness.on_old('destroy_tenant_keys')",
    "CREATE TRIGGER t5_tombstone AFTER INSERT ON m18_files.tenant_tombstones FOR EACH ROW "
    "EXECUTE FUNCTION t5_harness.on_new('enqueue_tenant_purge')",
    "CREATE TRIGGER t5_revoke AFTER UPDATE OF revoked ON oaf.credentials FOR EACH ROW "
    "WHEN (NEW.revoked AND NOT OLD.revoked) "
    "EXECUTE FUNCTION t5_harness.on_new('revoke_tenant_credentials')",
)

# The three ``..._for`` definers M2's buyer deletion calls with its lifecycle row (R21).
_FOR_DEFINERS = (
    "oaf.destroy_tenant_keys_for",
    "oaf.enqueue_tenant_purge_for",
    "oaf.revoke_tenant_credentials_for",
)

# Every M1 authority table the grace-end purge empties, and how a row names the tenant.
_AUTHORITY_ROWS = {
    "memberships": "SELECT count(*) FROM oaf.memberships WHERE tenant_id = %(t)s",
    "credentials": "SELECT count(*) FROM oaf.credentials "
    "WHERE tenant_id = %(t)s OR acting_tenant_id = %(t)s",
    "credential_grants": "SELECT count(*) FROM oaf.credential_grants g "
    "WHERE g.credential_hash IN (SELECT hash FROM oaf.credentials "
    "                            WHERE tenant_id = %(t)s OR acting_tenant_id = %(t)s) "
    "OR g.installation_id IN (SELECT installation_id FROM oaf.installations "
    "                         WHERE %(t)s IN (tenant_id, publisher_tenant_id)) "
    "OR g.support_grant_id IN (SELECT grant_id FROM oaf.support_grant_links "
    "                          WHERE %(t)s IN (buyer_id, publisher_id))",
    "jobs": "SELECT count(*) FROM oaf.jobs WHERE tenant_id = %(t)s",
    "installations": "SELECT count(*) FROM oaf.installations "
    "WHERE %(t)s IN (tenant_id, publisher_tenant_id)",
    "broker_tokens": "SELECT count(*) FROM oaf.broker_tokens WHERE tenant_id = %(t)s",
    "support_grant_links": "SELECT count(*) FROM oaf.support_grant_links "
    "WHERE %(t)s IN (buyer_id, publisher_id)",
    "lifecycle_ops": "SELECT count(*) FROM oaf.lifecycle_ops WHERE target_tenant_id = %(t)s",
    "tenant_links": "SELECT count(*) FROM oaf.tenant_links WHERE tenant_id = %(t)s",
}


class _AuditSink:
    """M13's audit log, assigned once the authorizer it needs exists.

    Not a default and not a fallback: ``inner`` is set during ``start`` and a call before that is
    a programming error here, which is why it raises rather than dropping the entry. An audit sink
    that silently discarded would make every "it was audited" assertion pass for the wrong reason.
    """

    def __init__(self) -> None:
        self.inner: Any = None

    async def record_installation_audit(self, ctx: TenantContext | None, entry: Any) -> None:
        assert self.inner is not None, "the audit log is assigned in RealM02Harness.start()"
        await self.inner.record_installation_audit(ctx, entry)

    async def record_audit(self, ctx: TenantContext, entry: Any) -> None:
        assert self.inner is not None, "the audit log is assigned in RealM02Harness.start()"
        await self.inner.record_audit(ctx, entry)


class _DefinerOperatorCheck:
    """The identity half of M1's operator check, read from the database rather than guessed.

    ``oaf.current_credential_is_operator()`` is the same row ``PostgresOperatorCheck`` reads, so a
    test that passes here is not passing against a weaker rule on identity. The recency half is
    accepted and not answered; see the module docstring for why.
    """

    def __init__(self, harness: "RealM02Harness") -> None:
        self._h = harness

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        async with scoped_transaction(self._h.engine, ctx) as conn:
            is_operator = bool((await conn.execute(_IS_OPERATOR)).scalar())
        if not is_operator:
            raise ApiError("auth.operator_required", status=403)


# The operations whose answers carry a timestamp the definers stamped from the database clock: their
# answers are moved into the frame ``now()`` reads after an ``advance`` (module docstring).
_STAMPED_OPERATIONS = frozenset(
    {
        "request",
        "decide",
        "revoke",
        "list_for_buyer",
        "list_for_publisher",
        "issue_delegation_token",
        "issue_install_delegation",
    }
)


class _M2AsTwoProcesses:
    """``harness.tenancy``: the same M2, reached through the login the operation really runs under.

    ``create_personal_tenant`` has two callers and they are two processes. Sign-up is oaf-auth,
    whose login A56 recognises by ``session_user`` and whose path defers the key to M3's worker;
    everything else is oaf-api. One ``PostgresTenancy`` over one engine can only be one of them,
    and A56 refuses the oaf-api login outright when no setup token is given -- so the suite's
    ``create_personal_tenant(name, language, user)`` is the oaf-auth case and goes to the service
    built over that login.

    Two services over two engines, rather than one service that switches logins: the login is the
    process's, and a module that could change its own database identity mid-call is the thing the
    roster exists to prevent.
    """

    def __init__(self, api: Any, auth: Any, harness: "RealM02Harness") -> None:
        self._api = api
        self._auth = auth
        self._h = harness

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._api, name)
        if name not in _STAMPED_OPERATIONS:
            return attr

        async def shifted(*args: Any, **kwargs: Any) -> Any:
            return self._h.shifted(await attr(*args, **kwargs))

        return shifted

    async def delete_current_tenant(self, ctx: TenantContext, confirm_name: str) -> Any:
        return await self._h.planted(self._api.delete_current_tenant(ctx, confirm_name))

    async def delete_buyer_tenant(self, ctx: TenantContext, buyer_id: str) -> Any:
        return await self._h.planted(self._api.delete_buyer_tenant(ctx, buyer_id))

    async def create_personal_tenant(
        self,
        name: str,
        language: str,
        owner_user_id: str,
        setup_token_hash: str | None = None,
    ) -> Any:
        service = self._api if setup_token_hash is not None else self._auth
        return await service.create_personal_tenant(name, language, owner_user_id, setup_token_hash)


class ExportRunsStandIn:
    """``M09.export_runs_for_tenant`` as oaf-orchestrator answers it over its listener: the runs of
    the caller's own tenant and no other, to an owner's ``session`` only (contract M09 section 3).

    oaf-orchestrator is another repository and another process, so the M2 export is tested
    against this stand-in rather than M9's tables (rules 1: never reach into another module).
    ``summary_only_as_sent`` is what the far side sends for a summary-only run; M9 sends ``None``
    for its input and output, and a test sets them to prove M2 drops them whatever arrives.
    """

    def __init__(self) -> None:
        self.runs: dict[str, list[Run]] = {}
        self.asked: list[str] = []

    def add(self, tenant: str, run: Run) -> None:
        self.runs.setdefault(tenant, []).append(run)

    async def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[RunExportRecord]:
        if ctx.credential != "session":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        self.asked.append(ctx.tenant_id)
        for run in self.runs.get(ctx.tenant_id, []):
            yield RunExportRecord(run=run)


class _NoRunFiles:
    """M18's run lookup: the export's files are owned by the export, never a run."""

    async def get_run(self, ctx: TenantContext, run_id: str) -> RunView:
        raise ApiError("run.not_found", status=404)


#: The origin the files router is mounted under, for fetching an export through its download link.
FILES_ORIGIN = "http://api.test"


class RealM02Harness:
    """Driver over the real ``PostgresTenancy``, M1's credentials and M3's keys."""

    kind: Literal["in_process"] = "in_process"

    def __init__(
        self, install: Install, database: str, key_dir: Any = None, *, master_key: bool = True
    ) -> None:
        self.install = install
        self.database = database
        self.files_root = Path(tempfile.mkdtemp(prefix="m02-files-"))
        self.m01 = RealM01Harness(install, database)
        self.m03 = RealVaultHarness(install, database, key_dir, master_key=master_key)
        self.engine = self.m01.engine
        self.su = self.m01.su
        self.tenancy: Any
        self.vault: Any
        # tenant id -> the label RealM01Harness knows it by. Its credential steps are keyed on a
        # label, and this suite hands around ids, so every id this harness mints is recorded here.
        self._labels: dict[str, str] = {}
        # Lifecycle rows planted for the next create_owner_membership call, by row id.
        self._pending: dict[str, tuple[str, uuid.UUID, uuid.UUID | None]] = {}
        self._operator: TenantContext | None = None
        self._audit: PostgresAuditLog
        # The clock (module docstring): the last transaction start on ``engine``, and how far
        # ``advance`` has moved the rows back.
        self._offset = timedelta()
        self._stamp: datetime | None = None
        # The request email: M13's fake, and the outbox events already handed to the consumer.
        self.notices = FakeObservability()
        self.notices.configure_email(True)
        self._mailed: set[uuid.UUID] = set()

    # --- lifecycle of the harness ---------------------------------------------------------------

    async def start(self) -> None:
        """Build M2, and rebuild M1's admission over it.

        The order is forced by a cycle in the real wiring and is worth naming: M13's audit log
        needs an authorizer, M1's authorizer needs M2's ``get_tenant_state``, and M2 wants the
        audit log. It is broken the way the process breaks it -- the service is constructed with
        the audit sink it will use, and the authorizer that sink holds is built over the same
        service -- so ``self.tenancy`` is the one M2 everything here reads from, and no object is
        patched after the fact.
        """
        await self.m03.start()
        operator_check = _DefinerOperatorCheck(self)
        # A lazily-resolved sink: the audit log cannot exist until the authorizer does, and the
        # authorizer cannot exist until M2 does. The indirection holds exactly one object and is
        # resolved before any test runs, so nothing reads through it while it is empty.
        sink = _AuditSink()
        real = PostgresTenancy(
            self.engine,
            vault=self.m03.real,
            credentials=self.m01.credentials,
            operator_check=operator_check,
            audit=sink,
            clock=self.m01.now,
        )
        # oaf-auth's own login, for the sign-up path of create_personal_tenant only.
        self.auth_engine = create_engine(self.install.url("oaf_auth", self.database))
        as_auth = PostgresTenancy(
            self.auth_engine,
            vault=self.m03.real,
            credentials=self.m01.credentials,
            operator_check=operator_check,
            audit=sink,
            clock=self.m01.now,
        )
        self.tenancy = _M2AsTwoProcesses(real, as_auth, self)
        self.vault = self.m03.vault
        # The point of this harness: M1 admits credentials through *this* M2, not a stub that
        # reports every tenant active. Rebuilt rather than mutated, because the resolver caches
        # admissions and the authorizer holds the reference it was given.
        self.service = real
        self.m01.resolver = PostgresContextResolver(
            self.engine,
            real,
            tenancy_events=self.m01.tenancy_events,
            events_engine=self.m01.admission_engine,
            ttl=0.0,
        )
        self.m01.http_resolver = PostgresContextResolver(
            self.engine,
            real,
            tenancy_events=TenancyOutbox(self.m01.admission_engine),
            events_engine=self.m01.admission_engine,
            ttl=0.0,
        )
        self.m01.authorizer = PostgresAuthorizer(self.engine, self.m01.registry, real)
        self._audit = PostgresAuditLog(self.engine, self.m01.authorizer)
        sink.inner = self._audit
        real.use_authorizer(self.m01.authorizer)
        as_auth.use_authorizer(self.m01.authorizer)
        self.mail = SupportGrantRequestMail(self.m01.directory, self.notices)
        # The owner's export (oaf-api#31): M18 as the process builds it, over the same
        # authorizer, vault and audit log, and M9's export through the stand-in above.
        self.m01.registry.declare(M18_ACTIONS)
        self.files = PostgresFiles(
            self.engine,
            store=LocalDiskStore(self.files_root),
            keys=self.m03.real,
            authorizer=self.m01.authorizer,
            runs=_NoRunFiles(),
            signing=SealedSigningKey(self.engine, self.m03.real),
            links=self.m01.http_resolver,
            audit=self._audit,
            api_origin=lambda: FILES_ORIGIN,
        )
        self.export_runs = ExportRunsStandIn()
        real.use_exports(
            ExportSources(runs=self.export_runs, files=self.files, directory=self.m01.directory)
        )
        event.listen(self.engine.sync_engine, "after_cursor_execute", self._stamp_transaction)
        event.listen(self.engine.sync_engine, "commit", self._unstamp)
        event.listen(self.engine.sync_engine, "rollback", self._unstamp)
        self.m01.registry.declare(ACTIONS)
        for statement in _PROBES:
            self.su.execute(statement)
        # The maintenance role, as the scheduled-job runner holds it: the cluster administrator's
        # login with its role set to oaf_maint at connect, so every statement runs with
        # oaf_maint's privileges and nothing more. The test cluster stores no oaf_maint password.
        superuser = url_for(*_admin_identity(), self.database)
        self.maint = create_engine(superuser, connect_args={"options": "-c role=oaf_maint"})
        self._purged: list[PurgeStep] = []

    def _stamp_transaction(self, conn: Any, *_: Any) -> None:
        """Record the start of the transaction ``conn`` is in, once per transaction.

        ``now()`` is the transaction's start wherever it is read in it, so one read after its
        first statement is exactly what every definer in it stamped. Test-only: nothing in the
        service reads this, and no database clock is moved.
        """
        if conn.info.get("oaf_stamped"):
            return
        conn.info["oaf_stamped"] = True
        if conn.in_transaction():
            self._stamp = conn.exec_driver_sql("SELECT now()").scalar_one()

    @staticmethod
    def _unstamp(conn: Any) -> None:
        conn.info.pop("oaf_stamped", None)

    def shifted(self, value: Any) -> Any:
        """A service answer moved by the time ``advance`` has added (module docstring)."""
        if not self._offset:
            return value
        if isinstance(value, tuple):
            return tuple(self.shifted(v) for v in value)
        if isinstance(value, Page):
            return value.model_copy(update={"items": [self.shifted(i) for i in value.items]})
        if isinstance(value, SupportGrant):
            return value.model_copy(
                update={
                    "requested_at": value.requested_at + self._offset,
                    "expires_at": None
                    if value.expires_at is None
                    else value.expires_at + self._offset,
                }
            )
        if isinstance(value, DelegationToken):
            return value.model_copy(update={"expires_at": value.expires_at + self._offset})
        return value

    async def close(self) -> None:
        await self.service.drain_exports()
        event.remove(self.engine.sync_engine, "after_cursor_execute", self._stamp_transaction)
        event.remove(self.engine.sync_engine, "commit", self._unstamp)
        event.remove(self.engine.sync_engine, "rollback", self._unstamp)
        await self.maint.dispose()
        await self.auth_engine.dispose()
        await self.m03.close()
        await self.m01.close()

    # --- ContractHarness ------------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        """A credential of that kind in that tenant, built rather than admitted.

        **It does not go through M1's admission**, and that is the point. Admission is what the
        suspension tests are *about*: the resolver refuses a suspended tenant, so a setup step
        that resolved its own credential could not set up anything in a suspended tenant at all --
        and the suite reads a suspended tenant's state through this step. ``resolve`` is the
        admission path, used by the tests whose subject it is.
        """
        self._register(tenant)
        # A ``run`` or ``job`` credential has no membership, so a role means nothing to it, and
        # the suite passes one for every kind uniformly -- ``test_tenant_sees_only_its_own_row``
        # asks for ``("run", "viewer")``. Ignored for those kinds rather than refused, which is
        # also what ``RealM01Harness.context`` does. What is NOT ignored is a role for an
        # ``api_key``: that one can carry it, and planting a bare credential instead left the key
        # resolving and then failing authorisation for want of a role -- a different refusal with
        # the same status, which would let a test pass for the wrong reason.
        if role is not None and kind == "api_key":
            # A real API key through M1, so it carries the role asked for rather than resolving
            # and then failing authorisation -- which is a different refusal with the same status.
            owner = await self.member(tenant, "owner")
            return await self.resolve(await self.api_key_for(owner, role))
        value = await self.m01.bearer(kind, tenant)
        row = self.su.execute(
            "SELECT subject_id FROM oaf.credentials WHERE hash = %s",
            (_sha256(value.get_secret_value()),),
        ).fetchone()
        subject = None if row is None else row[0]
        actor_kind: ActorKind = _CONTEXT_ACTOR[kind]
        actor_id = (
            from_uuid(subject, "usr") if subject is not None else new_id(_ACTOR_PREFIX[actor_kind])
        )
        if role is not None and kind == "session":
            await self._member_row(tenant, role, actor_id)
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind=actor_kind, id=actor_id),
            credential=kind,
            credential_hash=value_hash(value),
            source="api_key" if kind == "api_key" else "ui",
            request_id=new_id("req"),
        )

    async def _member_row(self, tenant: str, role: Role, user: str) -> None:
        """A membership for a planted session, so an authorised step has a role to read."""
        self.su.execute(
            "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, 'Planted') "
            "ON CONFLICT (id) DO NOTHING",
            (to_uuid(user, "usr"), f"{user}@example.test"),
        )
        self.su.execute(
            "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, %s)",
            (to_uuid(user, "usr"), to_uuid(tenant, "ten"), role),
        )

    async def advance(self, delta: timedelta) -> None:
        await self.m01.advance(delta)
        await self.m03.advance(delta)
        self._offset += delta
        # The support grants' and delegations' own clock (oaf-api#138): every stamp a grant, its
        # authority copy and a delegation's metadata carry, so their distance from now() grows by
        # delta. M1's advance has moved the delegation credentials' expiry.
        for statement in (
            "UPDATE oaf.support_grant_links SET expires_at = expires_at - %(d)s "
            "WHERE expires_at IS NOT NULL",
            "UPDATE m02_tenancy.support_grants SET requested_at = requested_at - %(d)s, "
            "approved_at = approved_at - %(d)s, expires_at = expires_at - %(d)s, "
            "revoked_at = revoked_at - %(d)s",
            "UPDATE m02_tenancy.delegations SET expires_at = expires_at - %(d)s, "
            "created_at = created_at - %(d)s",
        ):
            self.su.execute(statement, {"d": delta})
        # The deletion's own clock: its grace end, in the three places A62, A63, A25-A27 and
        # mint_restore_session read it, and the moment of the claim.
        for statement in (
            "UPDATE m02_tenancy.tenants SET deleted_at = deleted_at - %(d)s, "
            "purge_after = purge_after - %(d)s WHERE deleted_at IS NOT NULL "
            "OR purge_after IS NOT NULL",
            "UPDATE oaf.tenant_links SET deleted_at = deleted_at - %(d)s, "
            "purge_after = purge_after - %(d)s WHERE deleted_at IS NOT NULL "
            "OR purge_after IS NOT NULL",
            "UPDATE m02_tenancy.purge_schedule SET purge_after = purge_after - %(d)s, "
            "claimed_at = claimed_at - %(d)s",
            # M18's tombstone, written in the same deletion transaction (oaf-api#30).
            "UPDATE m18_files.tenant_tombstones SET deleted_at = deleted_at - %(d)s",
        ):
            self.su.execute(statement, {"d": delta})

    def now(self) -> datetime:
        """The database clock (module docstring): the start of the last transaction on this
        harness's engine, plus the time ``advance`` has added."""
        if self._stamp is None:
            row = self.su.execute("SELECT now()").fetchone()
            assert row is not None
            stamp: datetime = row[0]
            return stamp.astimezone(UTC) + self._offset
        return self._stamp + self._offset

    # --- seeding --------------------------------------------------------------------------------

    async def seed_tenant(
        self,
        name: str,
        *,
        kind: Literal["standard", "buyer"] = "standard",
        parent: str | None = None,
        is_publisher: bool = False,
        state: Literal["active", "suspended", "deleted"] = "active",
    ) -> str:
        """A tenant with its key: the M2 row, its authority row, and M3's version 1.

        Both rows, not one. ``RealM01Harness.tenant`` writes only ``oaf.tenant_links``, which is
        enough for admission and not enough for ``get_tenant_state`` -- and a tenant that admits a
        credential but has no row of its own is a state no definer here can produce.
        """
        tenant = new_id("ten")
        tenant_uuid = to_uuid(tenant, "ten")
        parent_uuid = None if parent is None else to_uuid(parent, "ten")
        self.su.execute(
            "INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id, is_publisher, state, "
            "suspended_at, suspended_by) VALUES (%s, %s, %s, %s, %s, %s, "
            "CASE WHEN %s = 'suspended' THEN now() END, "
            "CASE WHEN %s = 'suspended' THEN 'operator' END)",
            (tenant_uuid, name, kind, parent_uuid, is_publisher, state, state, state),
        )
        self.su.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, parent_id, is_publisher, state, "
            "suspended_by) VALUES (%s, %s, %s, %s, "
            "CASE WHEN %s = 'suspended' THEN 'operator' END)",
            (tenant_uuid, parent_uuid, is_publisher, state, state),
        )
        # RealM01Harness keys its credential steps on a label; register this id as its own label so
        # both harnesses agree on which tenant a label means.
        self.m01._tenants[tenant] = tenant  # noqa: SLF001 -- the one place the two meet
        self._labels[tenant] = tenant
        await self._seed_key(tenant)
        return tenant

    async def _seed_key(self, tenant: str) -> None:
        """M3's version 1 for a planted tenant, through the real vault.

        A planted ``create`` row by ``setup`` and then the vault's own operation, which is how a
        tenant created by M17 gets its key -- rather than an INSERT into ``m03_vault.tenant_keys``,
        which would write a row no wrapping ever produced.
        """
        row = await self.m03.lifecycle_row(op="create", target=tenant, by="setup")
        await self.m03.vault.create_tenant_key_for(None, row)

    async def seed_installation(self, buyer: str, publisher: str) -> str:
        return await self.m01.installation(self._label(buyer), self._label(publisher))

    async def suspend(self, tenant: str, by: Literal["operator", "publisher"]) -> None:
        """Plant a suspension, for a test whose subject is what suspension *stops* rather than how
        it is reached."""
        tenant_uuid = to_uuid(tenant, "ten")
        for statement in (
            "UPDATE m02_tenancy.tenants SET state = 'suspended', suspended_at = now(), "
            "suspended_by = %s WHERE id = %s",
            "UPDATE oaf.tenant_links SET state = 'suspended', suspended_by = %s "
            "WHERE tenant_id = %s",
        ):
            self.su.execute(statement, (by, tenant_uuid))
        self.m01.resolver.invalidate_tenant(tenant)
        self.m01.http_resolver.invalidate_tenant(tenant)

    async def user(self) -> str:
        return await self.m01.user(f"{new_id('usr')}@example.test")

    async def member(self, tenant: str, role: Role, *, user: str | None = None) -> TenantContext:
        email = await self._email_for(user)
        await self.m01.member(email, self._label(tenant), role)
        ctx = await self.m01.member_context(email, self._label(tenant))
        self._labels[ctx.tenant_id] = self._label(tenant)
        return ctx

    async def session(self, user: str, tenant: str) -> TenantContext:
        return await self.m01.member_context(await self._email_for(user), self._label(tenant))

    async def owners(self, tenant: str) -> list[str]:
        rows = self.su.execute(
            "SELECT user_id FROM oaf.memberships WHERE tenant_id = %s AND role = 'owner' "
            "ORDER BY id",
            (to_uuid(tenant, "ten"),),
        ).fetchall()
        return [from_uuid(r[0], "usr") for r in rows]

    async def operator(self) -> TenantContext:
        """A session of the installation operator, second factor just given.

        The operator is a real user with an ``m01_identity.operators`` row, in a workspace of its
        own, so the database's own check answers true for this credential and false for every
        other. Its own workspace is not a target of any operator operation (the definers refuse a
        target equal to the caller's derived tenant), which is why it gets one rather than sharing
        a tenant with the test's subject.
        """
        if self._operator is not None:
            return self._operator
        tenant = await self.seed_tenant("Operator")
        email = f"{new_id('usr')}@operator.test"
        await self.m01.member(email, tenant, "owner")
        self.su.execute(
            "INSERT INTO m01_identity.operators (user_id) "
            "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)",
            (email,),
        )
        self._operator = await self.m01.member_context(email, tenant)
        return self._operator

    async def bearer(self, kind: CredentialKind, tenant: str) -> SecretStr:
        """A live credential of ``kind`` in ``tenant``, as M1 stores one.

        A ``run`` credential carries its run as the subject: M1's resolver refuses one without, as
        it must (a run acts for a run), so a bare one would test the refusal and not the tenant.
        """
        subject = new_id("run") if kind == "run" else None
        return await self.m01.bearer(kind, self._label(tenant), subject=subject)

    async def api_key_for(self, ctx: TenantContext, role: Role) -> SecretStr:
        """A real API key of ``ctx``'s tenant, through M1, so it carries a role a route can read.

        Distinct from ``bearer("api_key", ...)``, which plants a credential row with no
        ``m01_identity.api_keys`` row behind it: that one resolves and then fails authorisation for
        want of a role, which is a different refusal with the same status.
        """
        _, value = await self.m01.create_api_key(ctx, role, self.now() + timedelta(days=1))
        return value

    async def resolve(self, value: SecretStr) -> TenantContext:
        return await self.m01.resolve_bearer(value)

    async def rotate_key(self, ctx: TenantContext) -> SecretStr:
        # M1's service over this harness's M2 and the real audit log, whose entry is what is read.
        identity = Identity(
            self.engine,
            self.service,
            self.m01.registry,
            self._audit,
            self.m01.email,
            self.m01.origins,
        )
        return (await identity.rotate_current_api_key(ctx)).value

    async def declare_actions(self, specs: Sequence[ActionSpec]) -> None:
        await self.m01.declare_actions(specs)

    async def authorize(self, ctx: TenantContext, action: str) -> None:
        await self.m01.authorizer.authorize(ctx, action)

    # --- what the suite observes ----------------------------------------------------------------

    async def events(self) -> list[Event]:
        """Every event in M2's outbox, oldest first, read as the superuser.

        Read from storage rather than from a collecting sink: rule 10 says an event is written in
        the transaction of its change, and only the stored row shows that it was.
        """
        rows = self.su.execute(
            "SELECT id, tenant_id, type, actor_kind, actor_id, payload, created_at "
            "FROM m02_tenancy.outbox ORDER BY seq"
        ).fetchall()
        return [self._event(r) for r in rows]

    def _event(self, row: Any) -> Event:
        """One stored outbox row as an ``Event``.

        The outbox's ``tenant_id`` column is NOT NULL, so an installation-scoped event still has
        one there, while ``Event`` requires it to be absent for that scope. The mapping is
        therefore unavoidable -- and it is the kind of mapping that **hides** the thing a boundary
        test is looking for: dropping the stored value means a row naming another workspace reads
        the same as a correct one.

        So the stored value is checked against the payload's before it is dropped. The two are
        written by the same statement of the definer, so they agree or the definer is wrong, and
        this is the only place that can see both.

        **On its own that compares two values the same definer produced**, so a definer that wrote
        the wrong tenant into both would pass it. It is not on its own: the suite's
        ``test_publisher_status_set_by_operator_only`` asserts the payload equals
        ``{"tenant_id": <the tenant the test created>, ...}``, with that id coming from its own
        setup. Stored == payload here, payload == setup there, so stored == setup -- and both links
        are in ``BUILT``. The chain is written down because neither half states it, and removing
        either one silently re-opens the hole.
        """
        stored = from_uuid(row[1], "ten")
        payload = self._payload(row[5])
        if _installation_scoped(row[2]):
            named = payload.get("tenant_id")
            assert named == stored, (
                f"{row[2]} is stored against {stored} and names {named} in its payload"
            )
        return Event(
            id=from_uuid(row[0], "evt"),
            tenant_id=None if _installation_scoped(row[2]) else stored,
            type=row[2],
            scope="installation" if _installation_scoped(row[2]) else "tenant",
            actor=Actor(kind=_actor_kind(row[3]), id=str(row[4])),
            payload=payload,
            time=row[6],
        )

    @staticmethod
    def _payload(payload: dict[str, Any]) -> dict[str, Any]:
        """The stored payload with its uuids back in prefixed form.

        The outbox holds uuids, because that is what the definers have; the suite compares against
        the prefixed ids it was given. Converting here keeps that in one place rather than in every
        assertion.
        """
        out: dict[str, Any] = {}
        for key, value in payload.items():
            if key in ("tenant_id", "parent_id", "buyer_id") and isinstance(value, str):
                out[key] = from_uuid(uuid.UUID(value), "ten")
            else:
                out[key] = value
        return out

    async def audit(self) -> list[AuditItem]:
        """Both audit streams: the installation stream, then every tenant's own log.

        As the superuser, so the wall hides nothing from the reader checking what the wall let
        through -- a test asserting that an operator action is *not* in a tenant's log is only
        meaningful if this read could have seen it.
        """
        out: list[AuditItem] = []
        rows = self.su.execute(
            "SELECT action, target_id, actor_kind, actor_id, source, before, after "
            "FROM m13_observability.installation_audit ORDER BY seq"
        ).fetchall()
        out += [
            AuditItem(
                scope="installation",
                tenant_id=None,
                action=r[0],
                target_id=r[1],
                text=str(r),
            )
            for r in rows
        ]
        rows = self.su.execute(
            "SELECT tenant_id, action, target_id, actor_kind, actor_id, source, before, after "
            "FROM m13_observability.audit_entries ORDER BY seq"
        ).fetchall()
        out += [
            AuditItem(
                scope="tenant",
                tenant_id=from_uuid(r[0], "ten"),
                action=r[1],
                target_id=r[2],
                text=str(r),
            )
            for r in rows
        ]
        return out

    async def definer_clamp(self, function: str) -> str:
        """The body of one ``m02_tenancy`` definer, as the database holds it.

        For asserting a premise this module's own code depends on -- that the paging definers clamp
        their ``LIMIT`` -- against the database rather than against a constant copied out of it.
        """
        row = self.su.execute(
            "SELECT pg_get_functiondef(p.oid) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'm02_tenancy' AND p.proname = %s",
            (function,),
        ).fetchone()
        assert row is not None, function
        return str(row[0])

    async def key_versions(self, tenant: str) -> list[int]:
        return await self.m03.tenant_key_versions(tenant)

    async def live_credentials(self, tenant: str) -> int:
        row = self.su.execute(
            "SELECT count(*) FROM oaf.credentials WHERE tenant_id = %s AND NOT revoked "
            "AND expires_at > now()",
            (to_uuid(tenant, "ten"),),
        ).fetchone()
        return 0 if row is None else int(row[0])

    async def run_key_worker(self) -> int:
        return await self.m03.run_key_worker()

    # --- the lifecycle rows ---------------------------------------------------------------------

    async def create_row(self, tenant: str) -> str:
        """The ``create`` lifecycle row written when ``tenant`` was created."""
        row = self.su.execute(
            "SELECT id FROM oaf.lifecycle_ops WHERE target_tenant_id = %s AND op = 'create' "
            "ORDER BY created_at LIMIT 1",
            (to_uuid(tenant, "ten"),),
        ).fetchone()
        assert row is not None, tenant
        return from_uuid(row[0], "lcy")

    async def plant_create_row(
        self,
        tenant: str,
        owner_user: str,
        *,
        op: Literal["create", "delete"] = "create",
        earlier_transaction: bool = False,
    ) -> str:
        """A row for the next ``create_owner_membership``, in its transaction or already committed.

        A ``delete`` row carries no ``owner_user_id``: the table's own CHECK allows one only on a
        ``create`` row by ``signup`` or ``setup``. So the refusal such a row earns comes from the
        definer reading ``op``, which is the thing under test, and not from an INSERT this harness
        could not have written in the first place.
        """
        row_id = str(uuid.uuid4())
        owner = to_uuid(owner_user, "usr") if op == "create" else None
        if earlier_transaction:
            self.su.execute(
                'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by", owner_user_id) '
                "VALUES (%s, %s, %s, 'signup', %s)",
                (uuid.UUID(row_id), to_uuid(tenant, "ten"), op, owner),
            )
        else:
            self._pending[row_id] = (op, to_uuid(tenant, "ten"), owner)
        return from_uuid(uuid.UUID(row_id), "lcy")

    async def create_owner_membership(self, lifecycle_id: str) -> None:
        """``oaf.create_owner_membership(uuid)`` as ``oaf_tenancy``, with any planted row written
        in the same transaction -- which is the condition the definer checks (``txid``)."""
        row = to_uuid(lifecycle_id, "lcy")
        pending = self._pending.pop(str(row), None)
        async with maintenance_transaction(self.m03.root) as conn:
            if pending is not None:
                op, tenant, owner = pending
                await conn.execute(
                    text(
                        'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by", '
                        "owner_user_id) VALUES (:id, :t, :op, 'signup', :o)"
                    ),
                    {"id": row, "t": tenant, "op": op, "o": owner},
                )
            await conn.execute(text("SET LOCAL ROLE oaf_tenancy"))
            try:
                await conn.execute(text("SELECT oaf.create_owner_membership(:row)"), {"row": row})
            except DBAPIError as exc:
                # 42501 only, which is what A3 raises for a row that is not a create row of this
                # transaction. Translating every database error made the refusal indistinguishable
                # from a missing definer, a wrong grant or a wrong argument type -- and
                # test_lifecycle_row_from_another_transaction_refused, which is in BUILT, would
                # have passed in all four cases.
                if _sqlstate(exc) != "42501":
                    raise
                raise ApiError("auth.forbidden", status=403) from exc

    async def mint_buyer_key(self, ctx: TenantContext, lifecycle_id: str) -> BuyerApiKey:
        """M1's ``mint_buyer_api_key`` called directly, outside M2's own transaction.

        The point of the step: the definer takes the buyer from a ``create`` row **of the calling
        transaction**, so a publisher that kept a row id cannot come back for a second key. The
        refusal is the definer's, not a check in this harness.
        """
        async with scoped_transaction(self.engine, ctx) as conn:
            key: BuyerApiKey = await self.m01.credentials.mint_buyer_api_key(
                ctx, lifecycle_id, conn=conn
            )
        return key

    # --- M02RealHarness: the steps only a real implementation has -------------------------------

    async def lifecycle_row_committed_earlier(self, ctx: TenantContext, target: str) -> str:
        """A ``create`` row for ``target`` committed by an earlier transaction.

        Returned in the prefixed form the suite passes back to steps here. M3's harness answers a
        bare uuid, because that is what M3's own code parses -- the same two-forms-one-row split
        the service has to bridge between M1 and M3.
        """
        row = await self.m03.lifecycle_row_committed_earlier(op="create", target=target)
        return from_uuid(uuid.UUID(row), "lcy")

    async def call_for_definer(
        self, ctx: TenantContext, definer: str, lifecycle_id: str
    ) -> str | None:
        """Call one ``…_for`` definer with that row under ``ctx``; the refusal, or ``None``.

        A refusal is a SQLSTATE the definer raises, not any database error. Returning a string for
        every ``DBAPIError`` made a refusal assertion pass when the call named a function that
        does not exist, or carried a wrong argument type -- the last of the four helpers here that
        turned a fault in the call into evidence about the thing being called.
        """
        async with self._as_caller(ctx, "oaf_tenancy") as conn:
            try:
                await conn.execute(
                    text(f"SELECT {definer}(:row)"),  # noqa: S608 -- a fixed list in the suite
                    {"row": to_uuid(lifecycle_id, "lcy")},
                )
            except DBAPIError as exc:
                state = _sqlstate(exc)
                if state not in _REFUSAL_STATES:
                    raise
                return str(state)
        return None

    async def definer_refused(self, ctx: TenantContext, call: str) -> bool:
        """True when the definer's own check refused this caller.

        A refusal is a privilege fault or a raised code, not any database error: a call naming a
        function that does not exist, or carrying a syntax slip, would otherwise read as "the
        definer refused me" and a test over it would pass having exercised nothing.
        """
        async with self._as_caller(ctx, "oaf_app") as conn:
            try:
                await conn.execute(text(call))
            except DBAPIError as exc:
                state = _sqlstate(exc)
                if state not in _REFUSAL_STATES:
                    raise
                return True
        return False

    async def definer_columns(self, ctx: TenantContext, call: str) -> set[str]:
        async with self._as_caller(ctx, "oaf_app") as conn:
            result = await conn.execute(text(call))
            return set(result.keys())

    async def visible_rows(self, ctx: TenantContext, table: str) -> int:
        """Rows of ``table`` this credential can read directly.

        For a tenant table of **another** tenant that is none, which is the wall doing its job.
        It is **not** none for the caller's own tenant, including an operator's: an operator is
        signed in to a workspace and reads that workspace's row like anybody else. The suite test
        that expects zero for an operator is deselected as oaf-kernel#68 for exactly this reason,
        and this docstring used to repeat the claim that deselection refutes.
        """
        async with self._as_caller(ctx, "oaf_app") as conn:
            try:
                count = (
                    await conn.execute(text(f"SELECT count(*) FROM {table}"))  # noqa: S608
                ).scalar_one()
            except DBAPIError as exc:
                # ONLY a privilege refusal counts as "no rows visible". Swallowing every database
                # error made this an absence assertion that holds whether or not the thing is
                # there: a misspelled table name, or a schema that does not exist, answered zero
                # and an isolation test over it passed having checked nothing.
                if _sqlstate(exc) != "42501":
                    raise
                return 0
        return int(count)

    def _as_caller(self, ctx: TenantContext, role: str) -> Any:
        """``ctx``'s scope on the superuser connection, then the role the module's code holds.

        The superuser engine rather than ``oaf_app``'s, because a step may need a role the
        application login cannot ``SET`` into; the scope is still the caller's, so the wall applies
        exactly as it does to the real process.
        """
        return _WithRole(self.m03.root, ctx, role)

    # --- deletion, restore and the grace-end purge (oaf-api#125) ------------------------------

    async def planted(self, call: Any) -> Any:
        """Run one deletion; a failure this harness planted is answered as the API answers any
        database fault (``platform.internal``, 500), and the planted step is cleared either way.

        Translated here, and only for the planted fault: the suite reads a failure as an
        ``ApiError``, and the kernel's error handler is what turns a database error into one in
        the real process. Any other database error still reaches the test as itself.
        """
        try:
            return await call
        except DBAPIError as exc:
            if _sqlstate(exc) != PLANTED_FAULT:
                raise
            raise ApiError("platform.internal", status=500) from exc
        except DefinerFailed as exc:
            if f"SQLSTATE {PLANTED_FAULT}" not in str(exc):
                raise
            raise ApiError("platform.internal", status=500) from exc
        finally:
            self.su.execute("DELETE FROM t5_harness.fail")

    async def fail_step(self, step: str) -> None:
        assert step in DELETION_STEPS, step
        self.su.execute("INSERT INTO t5_harness.fail (step) VALUES (%s)", (step,))

    async def deletion_steps(self, tenant: str) -> list[str]:
        """The steps that committed for ``tenant``, in the order their writes happened.

        A step that writes several rows (every key version, every credential) is one step: runs of
        the same name are collapsed.
        """
        rows = self.su.execute(
            "SELECT step FROM t5_harness.steps WHERE tenant_id = %s ORDER BY seq",
            (to_uuid(tenant, "ten"),),
        ).fetchall()
        out: list[str] = []
        for (step,) in rows:
            if not out or out[-1] != step:
                out.append(step)
        return out

    async def restore_session(self, user: str, tenant: str) -> TenantContext:
        """``createRestoreSession`` through oaf-auth's route, then M1's admission of the value it
        returned.

        The route, the session service behind it and ``oaf.mint_restore_session`` are the real ones
        (M01, ruling R16), under the ``oaf_auth`` login: the definer refuses unless the membership
        is an owner's of a workspace inside its grace.
        """
        return await self.resolve(await self.restore_session_value(user, tenant))

    async def restore_session_value(self, user: str, tenant: str) -> SecretStr:
        """The bearer ``createRestoreSession`` returns, for a test that presents it over HTTP."""
        self._register(tenant)
        membership = self.su.execute(
            "SELECT id FROM oaf.memberships WHERE user_id = %s AND tenant_id = %s "
            "AND role = 'owner'",
            (to_uuid(user, "usr"), to_uuid(tenant, "ten")),
        ).fetchone()
        assert membership is not None, (user, tenant)
        reply = await self.create_restore_session(
            self.refresh_cookie(user, tenant), from_uuid(membership[0], "mbr")
        )
        assert reply.status_code == 200, reply.text
        assert "set-cookie" not in reply.headers, "a restore session sets no cookie"
        return SecretStr(reply.json()["access_token"])

    def refresh_cookie(self, user: str, tenant: str) -> SecretStr:
        """A live refresh family of ``user`` whose last tenant is ``tenant``: the cookie a login
        made before the deletion left its owner holding.

        Planted rather than minted, because a login is not the subject here and a deleted
        workspace's owner cannot log in to it; the row carries what ``SessionService.start``
        writes. Each call opens a family of its own.
        """
        value = SecretStr(uuid.uuid4().hex + uuid.uuid4().hex)
        self.su.execute(
            "INSERT INTO m01_identity.refresh_tokens "
            "(hash, user_id, family_id, last_tenant_id, idle_expires_at, absolute_expires_at, "
            " auth_time, auth_method) "
            "VALUES (%s, %s, %s, %s, now() + interval '7 days', now() + interval '30 days', "
            "        now(), 'password')",
            (
                _sha256(value.get_secret_value()),
                to_uuid(user, "usr"),
                uuid.uuid4(),
                to_uuid(tenant, "ten"),
            ),
        )
        return value

    async def create_restore_session(
        self, cookie: SecretStr, membership_id: str, *, origin: str = UI_ORIGIN
    ) -> httpx.Response:
        """``POST /v1/auth/restore-session`` on the ``oaf-auth`` process, as the UI sends it."""
        app = create_auth_app(Settings(allowed_origins=[UI_ORIGIN]), sessions=self.m01.sessions)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=_API_ORIGIN) as http:
            return await http.post(
                "/v1/auth/restore-session",
                headers={
                    "Origin": origin,
                    "X-OAF-Auth": "1",
                    "Cookie": f"{SECURE_COOKIE}={cookie.get_secret_value()}",
                },
                json={"membership_id": membership_id},
            )

    async def tombstoned(self, tenant: str) -> bool:
        row = self.su.execute(
            "SELECT 1 FROM m18_files.tenant_tombstones WHERE tenant_id = %s",
            (to_uuid(tenant, "ten"),),
        ).fetchone()
        return row is not None

    async def tenant_row_exists(self, tenant: str) -> bool:
        row = self.su.execute(
            "SELECT 1 FROM m02_tenancy.tenants WHERE id = %s", (to_uuid(tenant, "ten"),)
        ).fetchone()
        return row is not None

    async def secret_stored(self, tenant: str, secret_id: str) -> bool:
        row = self.su.execute(
            "SELECT 1 FROM m03_vault.secrets WHERE tenant_id = %s AND id = %s",
            (to_uuid(tenant, "ten"), to_uuid(secret_id, "sec")),
        ).fetchone()
        return row is not None

    async def outbox_types(self, tenant: str) -> list[str]:
        rows = self.su.execute(
            "SELECT type FROM m02_tenancy.outbox WHERE tenant_id = %s ORDER BY seq",
            (to_uuid(tenant, "ten"),),
        ).fetchall()
        return [r[0] for r in rows]

    async def outbox_id(self, tenant: str, type_: str) -> str:
        """The id of ``tenant``'s one outbox row of ``type_``, read as the cluster administrator.

        Exactly one: a test that names an event by tenant and type means a single row, and taking
        the first of several would answer about an event the test did not mean.
        """
        rows = self.su.execute(
            "SELECT id FROM m02_tenancy.outbox WHERE tenant_id = %s AND type = %s",
            (to_uuid(tenant, "ten"), type_),
        ).fetchall()
        assert len(rows) == 1, f"{tenant} has {len(rows)} outbox rows of type {type_}"
        return from_uuid(rows[0][0], "evt")

    async def _lifecycle_event_rows(self, outbox_id: str) -> list[Any]:
        """A78 called as the maintenance role, the caller M02 section 2 grants it to."""
        async with maintenance_transaction(self.maint) as conn:
            result = await conn.execute(
                text("SELECT tenant_id, event_type FROM m02_tenancy.tenant_lifecycle_event(:e)"),
                {"e": to_uuid(outbox_id, "evt")},
            )
            return list(result.all())

    async def lifecycle_event(self, outbox_id: str) -> tuple[str, str]:
        rows = await self._lifecycle_event_rows(outbox_id)
        assert len(rows) == 1, f"A78 answered {len(rows)} rows for {outbox_id}"
        tenant, event_type = rows[0]
        return from_uuid(tenant, "ten"), event_type

    async def lifecycle_event_refused(self, outbox_id: str) -> bool:
        """True only for A78's own refusal (22023). An answer is not a refusal, and any other
        database error is raised: a call that failed for another reason, a missing grant say,
        must not read as the definer refusing the type."""
        try:
            await self._lifecycle_event_rows(outbox_id)
        except DBAPIError as exc:
            if _sqlstate(exc) != "22023":
                raise
            return True
        return False

    async def authority_rows(self, tenant: str) -> dict[str, int]:
        """Rows of each M1 authority table naming ``tenant``, as the cluster administrator."""
        t = to_uuid(tenant, "ten")
        out: dict[str, int] = {}
        for table, query in _AUTHORITY_ROWS.items():
            row = self.su.execute(query, {"t": t}).fetchone()
            out[table] = 0 if row is None else int(row[0])
        return out

    async def run_grace_end(self) -> None:
        # The production run, with every registered module step (oaf-api#30): M18's step purges
        # an object root of this harness's own, empty unless a test writes into it.
        self.files_root.mkdir(exist_ok=True)
        await run_tenant_purge(
            self.maint, LocalDiskStore(self.files_root), on_step=self._purged.append
        )

    async def purge_steps(self, tenant: str) -> list[str]:
        """Every step of ``tenant``'s purge that completed, in order.

        A module whose purge is not installed here -- not shipped, or a later phase's -- is a step
        the run took and found nothing to call for; ``purged_by_step`` says which outcome each was,
        and ``tests/m02/test_purge.py`` asserts which modules were really called.
        """
        return [p.step for p in self._purged if p.tenant_id == tenant]

    def purged_by_step(self, tenant: str) -> dict[str, str]:
        return {p.step: p.outcome for p in self._purged if p.tenant_id == tenant}

    async def plant_next_tenant_id(self, tenant_id: str) -> None:
        """No seam exists: see the module docstring. Loud, so no test passes over it."""
        raise NotImplementedError(
            "A56 draws the tenant id from the built-in gen_random_uuid(); there is no seam to "
            "plant the next one (tests/contract/test_m02_real.py names the deselected test)"
        )

    async def lifecycle_definer_refusals(
        self, ctx: TenantContext, target: str
    ) -> dict[str, str | None]:
        """A ``delete`` lifecycle row for ``target`` written in a transaction under ``ctx``, then
        each ``..._for`` definer called with it as ``oaf_tenancy``, each in its own transaction.

        The answer per definer is the refusal -- the SQLSTATE, or the code a P0001 carries -- or
        ``None`` when it ran; a run is committed, which is what lets the suite see the keys gone. A
        database error that is not a refusal is raised, so a call that never reached the definer
        cannot read as one that refused.
        """
        out: dict[str, str | None] = {}
        for definer in _FOR_DEFINERS:
            row = uuid.uuid4()
            try:
                async with _first(
                    scope_transaction(self.m03.root, ctx.credential_hash, ctx.tenant_id)
                ) as conn:
                    await conn.execute(
                        text(
                            'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
                            "VALUES (:id, :t, 'delete', 'publisher')"
                        ),
                        {"id": row, "t": to_uuid(target, "ten")},
                    )
                    await conn.execute(text("SET LOCAL ROLE oaf_tenancy"))
                    await conn.execute(
                        text(f"SELECT {definer}(:row)"),  # noqa: S608 -- a fixed list above
                        {"row": row},
                    )
            except DBAPIError as exc:
                # The whole transaction rolled back, the row with it.
                state = _sqlstate(exc)
                if state not in _REFUSAL_STATES:
                    raise
                diag = getattr(exc.orig, "diag", None)
                primary = getattr(diag, "message_primary", None) if state == "P0001" else None
                out[definer] = primary or str(state)
                continue
            out[definer] = None
        return out

    # --- helpers --------------------------------------------------------------------------------

    def _register(self, tenant: str) -> str:
        """Make ``RealM01Harness`` agree that this id *is* a tenant, and its own label.

        Its credential steps take a label and **create a new tenant for an unknown one** -- a
        fresh id with its own authority row. So a tenant M2 itself created, handed back here as an
        id, would silently become a different tenant the moment a credential was minted in it.
        Registering the id as its own label is what keeps the two harnesses talking about the same
        row; the authority row already exists, so nothing is inserted.
        """
        self.m01._tenants.setdefault(tenant, tenant)  # noqa: SLF001 -- the one place the two meet
        self._labels[tenant] = tenant
        return tenant

    def _label(self, tenant: str) -> str:
        return self._register(tenant)

    async def _email_for(self, user: str | None) -> str:
        if user is None:
            return f"{new_id('usr')}@example.test"
        row = self.su.execute(
            "SELECT email FROM m01_identity.users WHERE id = %s", (to_uuid(user, "usr"),)
        ).fetchone()
        assert row is not None, user
        return str(row[0])

    async def record_installation_audit(self, ctx: TenantContext | None, entry: AuditEntry) -> None:
        await self._audit.record_installation_audit(ctx, entry)

    # --- the request email (oaf-api#138) --------------------------------------------------------

    async def email_of(self, user: str) -> str:
        return await self._email_for(user)

    async def sent_emails(self, template: str) -> list[str]:
        """Recipients M13 queued with ``template``, oldest first, after the buyer-side consumer has
        run once for every ``tenancy.support_grant.requested`` event not yet handed to it."""
        await self.run_request_mail()
        return [m.to for m in self.notices.outbox if m.template == template]

    async def run_request_mail(self) -> int:
        """The dispatcher's step for each new request event, through the real job path.

        ``m02_tenancy.enqueue_event_job`` (as ``oaf_worker``, its one grantee since oaf-api#460)
        queues the event's job in the event's own tenant; ``oaf.dequeue_event_job`` (as
        ``oaf_worker``) takes it and mints a ``job`` credential in that tenant; M1 resolves the
        value; the consumer runs under it. The job taken is asserted to be the one queued, in the
        buyer's tenant, so a stray job cannot stand in for it.
        """
        rows = self.su.execute(
            "SELECT id, tenant_id FROM m02_tenancy.outbox "
            "WHERE type = 'tenancy.support_grant.requested' ORDER BY seq"
        ).fetchall()
        handled = 0
        for event_id, tenant in rows:
            if event_id in self._mailed:
                continue
            self._mailed.add(event_id)
            with psycopg.connect(self.install.url("oaf_worker", self.database)) as enqueuer:
                job = enqueuer.execute(
                    "SELECT m02_tenancy.enqueue_event_job(%s, 'm13')", (event_id,)
                ).fetchone()
            with psycopg.connect(self.install.url("oaf_worker", self.database)) as worker:
                taken = worker.execute(
                    "SELECT job_id, job_tenant_id, credential FROM oaf.dequeue_event_job('m13')"
                ).fetchone()
            assert job is not None and taken is not None
            assert (taken[0], taken[1]) == (job[0], tenant), "the dispatcher took another job"
            ctx = await self.resolve(SecretStr(taken[2]))
            await self.mail.deliver(ctx)
            handled += 1
        return handled


class _WithRole:
    """An async context manager: a scoped transaction, then ``SET LOCAL ROLE``."""

    def __init__(self, engine: Any, ctx: TenantContext, role: str) -> None:
        self._engine = engine
        self._ctx = ctx
        self._role = role
        self._opened: Any = None

    async def __aenter__(self) -> Any:
        self._opened = scope_transaction(
            self._engine, self._ctx.credential_hash, self._ctx.tenant_id
        )
        connection, _kind = await self._opened.__aenter__()
        try:
            await connection.execute(text(f"SET LOCAL ROLE {self._role}"))
        except BaseException as exc:
            # The transaction is already open at this point, so without this its __aexit__ never
            # runs and the connection is held until the pool reclaims it -- a leak that shows up
            # as an unrelated later test hanging on a checkout.
            await self._opened.__aexit__(type(exc), exc, exc.__traceback__)
            raise
        return connection

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._opened.__aexit__(*exc)


__all__ = ["RealM02Harness"]
