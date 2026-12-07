# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealProvidersHarness``: the M04 contract suite over the real M4 on a real database.

What is real, and it is nearly all of it:

* **M4** — ``PostgresProviders`` over ``m04_providers``, its migration, its tenant wall and its
  own outbox, reached as ``oaf_app`` through the kernel's ``scoped_transaction``.
* **M3** — the real ``PostgresVault`` with a real master key on a real key volume, and M4's keys
  stored, replaced, deleted and read through the real provider-key door
  (``vault.for_module("M4")``). ``secret_reads`` is M3's own ``secret_access_log``. This task is
  the first caller to put a provider key through that door, so nothing about it is stood in for.
* **M1** — ``RealM01Harness``: credentials, the admission that resolves them, and the real
  ``authorize`` over M04's declared actions.
* **M13** — the real ``PostgresAuditLog``: the entries M4 writes land in the tenant's own stream.

What stands in, and why:

* **M10's egress proxy** is ``FakeEgressProxy`` (``tests/m04/proxy.py``). The proxy is
  ``oaf-runner``'s, this repository does not depend on it, and the kernel ships no M10 fake -- so
  there is nothing real to drive. Read that module's docstring for what the double does and does
  not prove.
* **M2** is ``RealM01Harness``'s ``StubTenancy`` for the tenant state M1's admission reads, with
  this harness writing the tenant key through M3's real R21 path.
* **The audit stream M3 writes to is not the one the suite reads.** M3 audits its own changes --
  ``vault.secret.created``, ``vault.secret.used`` -- and the suite counts *M4's* entries, one per
  M4 change. Wiring both into one stream would make
  ``test_every_change_writes_one_audit_entry_without_secrets`` unable to pass however correct M4
  was. So the vault gets its own sink, and ``test_m3_still_audits_its_own_writes`` asserts that
  sink is not empty: a split that hid a vault auditing nothing would be worse than no split.
* **M6** is ``PublishedVersions`` below: ``count_versions_using_provider`` over versions this
  harness publishes. M6 builds the real count in phase 3 Task 3, and the kernel ships no M6 fake
  with it; M4's half -- that a count above zero refuses the delete before anything is removed -- is
  what is under test here.
* **Time**: the service's clock is this harness's, so ``advance`` moves it. It also pushes every
  credential's expiry out by the same delta -- the database clock cannot be moved, and none of the
  steps that advance time is about a credential expiring, so a session dying mid-test would be the
  harness's fault and not a finding.
"""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m03_vault import SecretMeta
from oaf_kernel.contracts.m04_providers import ACTIONS as M04_ACTIONS
from oaf_kernel.contracts.m04_providers import ModelRef, UsageRecord
from oaf_kernel.db import create_engine, maintenance_transaction
from oaf_kernel.events import Event
from oaf_kernel.fakes.m04_providers import FIXTURE_MODELS
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.providers.types import ModelInfo, ProviderKind
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m03_vault import SecretRead
from sqlalchemy import text

from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m03_vault.vault import PROVIDER_KEY_PURPOSE, PostgresVault
from oaf_api.m04_providers.catalogue import load_model_table
from oaf_api.m04_providers.egress import KeyTests
from oaf_api.m04_providers.service import PostgresProviders
from oaf_api.m12_outside_doors.openapi_document import generated
from oaf_api.m13_observability.audit import PostgresAuditLog
from tests.dbsupport import ADMIN_URL, Install, url_for
from tests.m01.harness import RealM01Harness
from tests.m04.proxy import FakeEgressProxy

#: The fixture capability-and-price table, read through the shipping loader so the real path is
#: the one under test. Its contents mirror the kernel's ``FIXTURE_MODELS`` by hand: the suite's
#: expectation is the kernel's tuple, so a disagreement between the two fails the suite rather
#: than being papered over by deriving one from the other.
FIXTURE_TABLE_FILE = Path(__file__).with_name("fixture_model_table.json")


def _admin_identity() -> tuple[str, str]:
    from sqlalchemy.engine import make_url

    url = make_url(ADMIN_URL)
    return url.username or "postgres", url.password or ""


class PublishedVersions:
    """A stand-in for M6's ``count_versions_using_provider`` (``ProviderUsage``).

    Each published version is its pinned model plus its fallback list, per tenant; a version
    counts for a provider when either names one of that provider's models, which is the rule the
    contract gives M6 (a fallback-only reference counts too)."""

    def __init__(self) -> None:
        self._versions: dict[str, list[tuple[ModelRef | None, tuple[ModelRef, ...]]]] = {}
        self.asked: list[tuple[str, str]] = []

    def publish(
        self, tenant_id: str, pinned: ModelRef | None, fallbacks: Sequence[ModelRef] = ()
    ) -> None:
        self._versions.setdefault(tenant_id, []).append((pinned, tuple(fallbacks)))

    async def count_versions_using_provider(self, ctx: TenantContext, provider_id: str) -> int:
        self.asked.append((ctx.tenant_id, provider_id))
        return sum(
            1
            for pinned, fallbacks in self._versions.get(ctx.tenant_id, [])
            if any(ref.provider_id == provider_id for ref in (pinned, *fallbacks) if ref)
        )


class RealProvidersHarness:
    kind: Literal["in_process"] = "in_process"

    #: What a passing key test lists, per kind: the kernel's own fixture, which is also what the
    #: egress double answers a listing with.
    fixture_models: dict[ProviderKind, tuple[ModelInfo, ...]] = FIXTURE_MODELS

    def __init__(self, install: Install, database: str, key_dir: Path) -> None:
        self.install = install
        self.database = database
        self.key_dir = key_dir
        self.m01 = RealM01Harness(install, database)
        self.su = self.m01.su
        self.engine = self.m01.engine
        self.proxy = FakeEgressProxy()
        #: M3's own audit entries. Its own sink, deliberately: see the module docstring.
        self.vault_audit: list[AuditEntry] = []
        self._offset = timedelta()
        self._keyed: set[str] = set()
        self._labels: dict[str, str] = {}
        self.versions = PublishedVersions()
        self.vault: PostgresVault
        self.service: PostgresProviders

    def now(self) -> datetime:
        return datetime.now(UTC) + self._offset

    async def start(self) -> None:
        """What M17 does on first run, then M4 over it: a master key, then the service."""
        self.vault_engine = create_engine(self.install.url("oaf_vault_service", self.database))
        self.root = create_engine(url_for(*_admin_identity(), self.database))
        master = LocalFileMasterKey(self.key_dir)
        self.vault = PostgresVault(
            app=self.engine,
            notify=None,
            master=master,
            audit=self._record_vault,
            clock=self.now,
        )
        await self.vault.start()  # fails closed: there is no key yet
        lifecycle = MasterKeys(
            app=self.engine,
            service=self.vault_engine,
            master=master,
            backup_dir=self.key_dir,
            kms=False,
            rotation_period=timedelta(days=365),
            retention=timedelta(days=35),
            audit=self._record_lifecycle,
            clock=self.now,
            key_created=self.vault.start,
        )
        await lifecycle.create_initial_master_key(await self._operator())
        self.audit = PostgresAuditLog(self.engine, self.m01.authorizer)
        self.m01.registry.declare(M04_ACTIONS)
        self.service = PostgresProviders(
            self.engine,
            self.vault.for_module("M4"),
            self.audit,
            self.m01.authorizer,
            KeyTests(self.proxy),
            clock=self.now,
            table=load_model_table(FIXTURE_TABLE_FILE),
            agents=self.versions,
        )

    async def close(self) -> None:
        await self.root.dispose()
        await self.vault_engine.dispose()
        await self.m01.close()

    async def _record_vault(self, _ctx: TenantContext | None, entry: AuditEntry) -> None:
        self.vault_audit.append(entry)

    async def _record_lifecycle(self, entry: AuditEntry) -> None:
        self.vault_audit.append(entry)

    # --- ContractHarness --------------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        ctx = await self.m01.context(tenant, kind, role)
        self._labels[ctx.tenant_id] = tenant
        await self._tenant_key(ctx.tenant_id)
        return ctx

    async def advance(self, delta: timedelta) -> None:
        """Move the service's clock. The credentials move with it, deliberately.

        The database clock cannot be moved and ``oaf.current_tenant()`` refuses an expired
        credential, so a step that advances a day would otherwise kill every session the suite is
        holding -- and none of the steps that advance time is about expiry. Pushing the expiries
        out by the same delta keeps them exactly as live, relative to the moved clock, as they
        were before.
        """
        self._offset += delta
        self.su.execute(
            "UPDATE oaf.credentials SET expires_at = expires_at + %s WHERE expires_at IS NOT NULL",
            (delta,),
        )

    # --- M3: the tenant's key, through the real R21 path ------------------------------------------

    async def _tenant_key(self, tenant_id: str) -> None:
        """Version 1 for this tenant, as M2 creates it: a ``create`` lifecycle row written in the
        transaction the vault is handed (ruling R21). M2's service is not what this suite
        measures, so the row is planted and the vault's own definer does the rest."""
        if tenant_id in self._keyed:
            return
        self._keyed.add(tenant_id)
        row_id = uuid.uuid4()
        async with maintenance_transaction(self.root) as conn:
            await conn.execute(
                text(
                    'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by") '
                    "VALUES (:id, :t, 'create', 'setup')"
                ),
                {"id": row_id, "t": to_uuid(tenant_id, "ten")},
            )
            await conn.execute(text("SET LOCAL ROLE oaf_app"))
            async with PostgresVault.joined(conn):
                await self.vault.create_tenant_key_for(None, str(row_id))

    async def _operator(self) -> TenantContext:
        """A live session whose user is an installation operator, for A111's first-run call."""
        email = f"{new_id('usr')}@operator.test"
        await self.m01.member(email, "operator_tenant", "owner")
        self.su.execute(
            "INSERT INTO m01_identity.operators (user_id) "
            "SELECT id FROM m01_identity.users WHERE lower(email) = lower(%s)",
            (email,),
        )
        return await self.m01.member_context(email, "operator_tenant")

    # --- the egress proxy's controls --------------------------------------------------------------

    async def set_key_test_outcome(
        self, ctx: TenantContext, provider: str, error_code: str | None
    ) -> None:
        self.proxy.set_outcome(ctx.tenant_id, provider, error_code)

    async def allow_egress(self, base_url: str) -> None:
        self.proxy.allow_egress(base_url)

    async def revoke_egress(self, base_url: str) -> None:
        self.proxy.revoke_egress(base_url)

    async def resolve_name(self, name: str, *addresses: str) -> None:
        self.proxy.resolve(name, *addresses)

    async def set_catalogue(
        self, ctx: TenantContext, provider_id: str, models: Sequence[ModelInfo]
    ) -> None:
        """Replace one provider's stored catalogue, in the order given
        (``M04ModelListHarness``): the kernel's fixture listings carry too few priced rows to
        compare."""
        tenant, provider = to_uuid(ctx.tenant_id, "ten"), to_uuid(provider_id, "prv")
        self.su.execute("DELETE FROM m04_providers.models WHERE provider_id = %s", (provider,))
        for n, m in enumerate(models):
            self.su.execute(
                "INSERT INTO m04_providers.models (tenant_id, provider_id, model_name, ordinal, "
                "capabilities, context_window, embedding_dimensions, price_per_input_token, "
                "price_per_output_token, price_per_cached_token) "
                "VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)",
                (
                    tenant,
                    provider,
                    m.model_name,
                    n,
                    m.capabilities.model_dump_json(),
                    m.context_window,
                    m.embedding_dimensions,
                    m.price_per_input_token,
                    m.price_per_output_token,
                    m.price_per_cached_token,
                ),
            )

    # --- what M4 handed its neighbours ------------------------------------------------------------

    async def secret_reads(self, ctx: TenantContext) -> list[SecretRead]:
        """M3's ``secret_access_log`` for ctx's tenant, oldest first."""
        rows = self.su.execute(
            "SELECT tenant_id, secret_id, service_identity, run_id, reason "
            "FROM m03_vault.secret_access_log WHERE tenant_id = %s ORDER BY at, id",
            (to_uuid(ctx.tenant_id, "ten"),),
        ).fetchall()
        return [
            SecretRead(
                tenant=from_uuid(tenant, "ten"),
                secret=from_uuid(secret, "sec"),
                service=service,
                run=None if run is None else from_uuid(run, "run"),
                reason=reason,
            )
            for tenant, secret, service, run, reason in rows
        ]

    async def secret_meta(self, ctx: TenantContext, handle: str) -> SecretMeta | None:
        """M3's row for ``handle``, read with the wall bypassed.

        An inspection hook on purpose: the public ``get_secret_meta`` treats a ``provider_key``
        secret as absent (contract M03's M4 door), so the suite could not see the thing it has to
        make assertions about through any public read.
        """
        row = self.su.execute(
            "SELECT id, name, kind, description, created_by, created_at, last_used_at, "
            "last_rotated_at FROM m03_vault.secrets WHERE tenant_id = %s AND id = %s",
            (to_uuid(ctx.tenant_id, "ten"), to_uuid(handle, "sec")),
        ).fetchone()
        if row is None:
            return None
        return SecretMeta(
            id=from_uuid(row[0], "sec"),
            name=row[1],
            kind=row[2],
            description=row[3],
            created_by=row[4],
            created_at=row[5],
            last_used_at=row[6],
            last_rotated_at=row[7],
        )

    async def provider_key_secret_count(self, ctx: TenantContext) -> int:
        row = self.su.execute(
            "SELECT count(*) FROM m03_vault.secrets WHERE tenant_id = %s AND purpose = %s",
            (to_uuid(ctx.tenant_id, "ten"), PROVIDER_KEY_PURPOSE),
        ).fetchone()
        assert row is not None
        return int(row[0])

    async def audit_entries(self, ctx: TenantContext) -> list[AuditEntry]:
        """M13's tenant stream for ctx's tenant, oldest first, read as the cluster administrator
        so the wall hides nothing from the reader checking what the wall let through."""
        rows = self.su.execute(
            "SELECT actor_kind, actor_id, source, action, target_kind, target_id, before, after, "
            "at, request_id FROM m13_observability.audit_entries WHERE tenant_id = %s ORDER BY seq",
            (to_uuid(ctx.tenant_id, "ten"),),
        ).fetchall()
        return [
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=Actor(kind=kind, id=actor),
                source=source,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                before=before,
                after=after,
                at=at,
                request_id=request_id,
            )
            for (
                kind,
                actor,
                source,
                action,
                target_kind,
                target_id,
                before,
                after,
                at,
                request_id,
            ) in rows
        ]

    async def events(self, ctx: TenantContext) -> list[Event]:
        """This module's own outbox for ctx's tenant, in write order."""
        rows = self.su.execute(
            "SELECT id, type, actor_kind, actor_id, payload, created_at "
            "FROM m04_providers.outbox WHERE tenant_id = %s ORDER BY seq",
            (to_uuid(ctx.tenant_id, "ten"),),
        ).fetchall()
        return [
            Event(
                id=from_uuid(event_id, "evt"),
                tenant_id=ctx.tenant_id,
                type=type_,
                time=created_at,
                actor=Actor(kind=actor_kind, id=actor_id),
                payload=payload,
            )
            for event_id, type_, actor_kind, actor_id, payload, created_at in rows
        ]

    async def usage_records(self, ctx: TenantContext) -> list[UsageRecord]:
        """Every usage record of ctx's tenant, in the order stored."""
        rows = self.su.execute(
            "SELECT id, source, call_id, run_id, version_ref, provider_id, requested_model, "
            "answered_model, input_tokens, output_tokens, cached_tokens, estimated_cost, "
            "latency_ms, status, label_step_id, label_agent_version, engine_mismatch, at "
            "FROM m04_providers.usage_records WHERE tenant_id = %s ORDER BY at, id",
            (to_uuid(ctx.tenant_id, "ten"),),
        ).fetchall()
        names = (
            "id source call_id run_id version_ref provider_id requested_model answered_model "
            "input_tokens output_tokens cached_tokens estimated_cost latency_ms status "
            "label_step_id label_agent_version engine_mismatch at"
        ).split()
        out: list[UsageRecord] = []
        for row in rows:
            fields = dict(zip(names, row, strict=True))
            fields["id"] = from_uuid(fields["id"], "use")
            fields["provider_id"] = from_uuid(fields["provider_id"], "prv")
            if fields["run_id"] is not None:
                fields["run_id"] = from_uuid(fields["run_id"], "run")
            out.append(UsageRecord(**fields))
        return out

    # --- the broker's forwarded call --------------------------------------------------------------

    async def broker_forwarded_context(self, tenant: str) -> tuple[TenantContext, TenantContext]:
        """Ruling R2: a run's own context, and the context M4 derives when the broker forwards
        that run's credential hash in ``OAF-On-Behalf-Of`` (ADR 0020 point 4).

        The second is built through M1's ``resolve_credential`` -- the pair, never a bearer value
        -- which is the same admission the internal listener's resolver uses, so what M4 sees is
        the run's own credential and not the broker's service identity.
        """
        value = await self.m01.bearer("run", tenant, subject=new_id("run"))
        run = await self.m01.resolve_bearer(value)
        self._labels[run.tenant_id] = tenant
        await self._tenant_key(run.tenant_id)
        forwarded = await self.m01.resolver.resolve_credential(run.credential_hash, run.tenant_id)
        return run, forwarded

    # --- M6, stood in for ----------------------------------------------------------------------

    async def publish_version_pinning(self, ctx: TenantContext, model: ModelRef) -> None:
        """A published agent version in ctx's tenant pins ``model``."""
        self.versions.publish(ctx.tenant_id, model)

    # --- the public document ----------------------------------------------------------------------

    async def openapi(self) -> dict[str, Any]:
        """The document the code generates, which is what the drift check compares and what the
        UI and the SDKs read."""
        return generated("v1")

    # --- inspection for this directory's own tests ------------------------------------------------

    def sent_requests(self) -> Sequence[Any]:
        return self.proxy.sent
