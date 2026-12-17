# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The real M18 behind ``M18Harness`` (oaf-api#29): ``PostgresFiles`` over a migrated database,
the real vault for file keys (``tests/m03/harness.py``), M1's real authorizer, and one of two
object stores -- the kernel's ``FakeObjectStore`` or the local-disk adapter.

**Tenants.** The suite names tenants by label (``ten_m18_planted_a``), which is not a boundary
id; each label maps to a real tenant with a tenant key, created on first use. A key the suite
writes is translated label -> id before it reaches the store, and nothing else is.

**Who acts.** One admin session per tenant issues every link and makes every change, so
``issuing_credential_id`` and ``credential_id_in_scope`` name one credential; revoking it replaces
it. A ``run`` step acts under a run credential whose subject is that run.

**Runs** are M9's: ``get_run`` here answers a run of the caller's tenant and "not found" across
tenants, which is the part of "who sees a run" this part relies on. Nothing about runs is decided
in M18.

**Time.** ``advance`` moves the database's stored deadlines back (the link rows' expiry and every
credential's), as M1's and M3's harnesses do: a definer reads the cluster's ``now()``. For the
sweep and the purge (oaf-api#30) it also moves every stored time M18 and M3 keep about files --
expiries, tombstones, the tenant tombstones' claims, the file keys' creation -- and every object's
write time, on disk or in the fake. A time the suite hands in (``set_owner_expiry``) is moved by
the same offset the other way, so "now + 30 days" means what it says.

**Maintenance** runs on the maintenance login (``oaf_maint``), as ``oaf-files-maintenance`` does.
A tenant's deletion (``tombstone_tenant``) is what M2's transaction leaves behind for M18: the
tombstone row, and no ``oaf.tenant_links`` row once its grace-end purge has run.

**The HTTP steps** (``download``, ``upload``) go through the real routes on a small app that
mounts ``files_router`` behind the kernel's error handler, so the headers and codes asserted are
what a client receives.
"""

import hashlib
import inspect
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from fastapi import FastAPI
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import ActionSpec
from oaf_kernel.contracts.m02_tenancy import ACTIONS as M02_ACTIONS
from oaf_kernel.contracts.m02_tenancy import TenantState
from oaf_kernel.contracts.m06_agents import ACTIONS as M06_ACTIONS
from oaf_kernel.contracts.m18_files import (
    FileMeta,
    InstallationObjectKind,
    Link,
    OwnerRef,
    PurgeHealth,
    SweepReport,
)
from oaf_kernel.db import create_engine, no_tenant_transaction, scope_transaction
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m18_files import FakeObjectStore
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m01_identity import DbRefused
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B, Download, Event, Redemption
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m01_identity.authorize import ActionRegistry, PostgresAuthorizer
from oaf_api.m18_files import crypto
from oaf_api.m18_files.installation import PostgresInstallationObjects
from oaf_api.m18_files.links import SealedSigningKey
from oaf_api.m18_files.paths import object_path
from oaf_api.m18_files.purge import FilesMaintenance
from oaf_api.m18_files.routes import files_router
from oaf_api.m18_files.service import ACTIONS, PostgresFiles, Redeemed, RunView
from oaf_api.m18_files.store_local import LocalDiskStore
from tests.dbsupport import Install, admin, url_for
from tests.m03.harness import RealVaultHarness, _admin_identity

ORIGIN = "https://api.example.test"
# M18's actions and each owner kind's read action as its owning module declares it: M6's and M2's
# from the kernel, and the four whose modules are not built yet as they will be declared (a
# viewer reads; a template and a tool are read by builders), so the suite's owner kinds reach M1.
REGISTRY = (
    *ACTIONS,
    *(a for a in M06_ACTIONS if a.name == "agent.read"),
    *(a for a in M02_ACTIONS if a.name == "tenancy.export"),
    ActionSpec(name="workflow.read", min_role="builder", shareable=True, reads_only=True),
    ActionSpec(name="trigger.read", min_role="viewer", reads_only=True),
    ActionSpec(name="installation.read", min_role="viewer", reads_only=True),
    ActionSpec(name="template.read", min_role="viewer", reads_only=True),
    ActionSpec(name="tool.read", min_role="builder", reads_only=True),
)
_LABELS = (TENANT_A, TENANT_B)
StoreKind = Literal["fake", "local"]


class _Tenancy:
    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        return TenantState(
            id=ctx.tenant_id,
            name="planted",
            state="active",
            kind="standard",
            is_publisher=False,
            has_parent=False,
            purge_after=None,
        )

    async def delegation_actions(self, ctx: TenantContext) -> frozenset[str]:
        return frozenset()


class _Runs:
    """M9's ``get_run`` as M18 sees it: a run of the caller's tenant, and under a run credential
    only that run and its own awaited children, as oaf-orchestrator answers it."""

    def __init__(self) -> None:
        # run id -> (tenant id, started by, parent run id, awaited)
        self.rows: dict[str, tuple[str, str, str | None, bool]] = {}

    async def get_run(self, ctx: TenantContext, run_id: str) -> RunView:
        row = self.rows.get(run_id)
        if row is None or row[0] != ctx.tenant_id:
            raise ApiError("run.not_found", status=404)
        tenant, started_by, parent, awaited = row
        if ctx.credential == "run" and ctx.actor.id != run_id:
            if not (awaited and parent == ctx.actor.id):
                raise ApiError("auth.forbidden", status=403)
        return RunView(
            id=run_id,
            started_by=started_by,
            parents=() if parent is None else (parent,),
            parent_run_id=parent,
            awaited=awaited,
        )


class _LinkResolver:
    """The redeemed bearer as M1's resolver reads it: its tenant part and its hash. The database
    is still the judge -- every transaction under it re-checks the live row."""

    async def resolve_value(self, value: SecretStr) -> TenantContext:
        raw = value.get_secret_value()
        prefix, tenant_hex = raw.split("_")[0], raw.split("_")[2]
        if prefix != "oafl":
            raise ApiError("auth.unauthenticated", status=401)
        return TenantContext(
            tenant_id=f"ten_{tenant_hex}",
            actor=Actor(kind="system", id=new_id("cred")),
            credential="file_link",
            credential_hash=SecretStr(hashlib.sha256(raw.encode()).hexdigest()),
            source="file_link",
            request_id=new_id("req"),
        )


class _Audit:
    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        self.entries.append(entry)


class _FakeStores:
    """``StoreFactory`` over the kernel's fake: the bound tenant is the fake's second source."""

    def __init__(self) -> None:
        self.fake = FakeObjectStore()

    def bound(self, database_tenant: str | None) -> Any:
        fake = self.fake
        outer = self

        class _Bound:
            def __getattr__(self, name: str) -> Any:
                outer.fake.database_tenant = database_tenant
                return getattr(fake, name)

            async def age(self, resolved_tenant: str, key: str) -> timedelta:
                outer.fake.database_tenant = database_tenant
                fake._check(resolved_tenant, key)
                return fake._clock.now() - fake.written_at(key)

        return _Bound()

    def installation(self) -> "_FakeInstallation":
        return _FakeInstallation(self.fake)


class _FakeInstallation:
    """The installation scope over the fake's objects, which has no installation call of its own:
    ``installation/<kind>/<id>`` keys beside the tenant prefixes, as on disk."""

    def __init__(self, fake: FakeObjectStore) -> None:
        self._fake = fake

    async def put(self, key: str, data: AsyncIterator[bytes]) -> None:
        assert key.startswith("installation/")
        self._fake._objects[key] = b"".join([c async for c in data])
        self._fake._written_at[key] = self._fake._clock.now()

    async def get(self, key: str) -> AsyncIterator[bytes]:
        body = self._fake._objects.get(key)
        if body is None:
            raise ApiError("file.not_found", status=404)
        yield body

    async def delete(self, key: str) -> None:
        self._fake._objects.pop(key, None)
        self._fake._written_at.pop(key, None)

    async def age(self, key: str) -> timedelta:
        return self._fake._clock.now() - self._fake.written_at(key)

    async def list(self) -> AsyncIterator[str]:
        for key in sorted(self._fake._objects):
            if key.startswith("installation/"):
                yield key


class _RecordingKeys:
    """M3's real ``FileKeys``, recording each ``delete_file_key`` that deleted a key."""

    def __init__(self, real: Any) -> None:
        self._real = real
        self.deleted: list[str] = []

    async def create_file_key(self, ctx: TenantContext, file_id: str) -> Any:
        return await self._real.create_file_key(ctx, file_id)

    async def unwrap_file_key(self, ctx: TenantContext, file_id: str) -> Any:
        return await self._real.unwrap_file_key(ctx, file_id)

    async def delete_file_key(self, ctx: TenantContext, file_id: str) -> None:
        await self._real.delete_file_key(ctx, file_id)
        self.deleted.append(file_id)

    async def list_file_keys(self, ctx: TenantContext, created_before: Any, params: Any) -> Any:
        return await self._real.list_file_keys(ctx, created_before, params)


class _PurgeStores:
    """The store the maintenance purges through, with one planted failure on request."""

    def __init__(self, stores: Any) -> None:
        self._stores = stores
        self.fail_next: str | None = None

    def bound(self, database_tenant: str | None) -> Any:
        outer = self
        inner = self._stores.bound(database_tenant)

        class _Bound:
            async def purge_prefix(self, tenant_id: str) -> int:
                if outer.fail_next is not None:
                    error, outer.fail_next = outer.fail_next, None
                    raise RuntimeError(error)
                return int(await inner.purge_prefix(tenant_id))

            async def count_prefix(self, tenant_id: str) -> int:
                if hasattr(inner, "count_prefix"):
                    return int(await inner.count_prefix(tenant_id))
                fake = outer._stores.fake  # the kernel's fake has no count of its own
                return sum(1 for k in fake.keys() if k.startswith(f"tenants/{tenant_id}/"))

        return _Bound()


class _Pins:
    """``M09.get_run_pins``: the identity digests a run pins, its own run only."""

    def __init__(self) -> None:
        self.by_run: dict[str, frozenset[str]] = {}

    async def pinned_digests(self, ctx: TenantContext, run_id: str) -> frozenset[str]:
        return self.by_run.get(run_id, frozenset())


class RealFilesHarness:
    kind: Literal["in_process"] = "in_process"

    def __init__(self, install: Install, database: str, root: Path, store: StoreKind) -> None:
        self.vault = RealVaultHarness(install, database, root / "master-keys")
        self.database = database
        self.store_kind = store
        self.disk_root = root / "objects"
        self.runs = _Runs()
        self.pins = _Pins()
        self.audit_sink = _Audit()
        self._tenants: dict[str, str] = {}
        self._issuers: dict[str, TenantContext] = {}
        self._offset = timedelta()

    async def start(self) -> None:
        await self.vault.start()
        self.engine = self.vault.app
        if self.store_kind == "fake":
            self.fakes: _FakeStores | None = _FakeStores()
            stores: Any = self.fakes
        else:
            self.fakes = None
            self.disk_root.mkdir(mode=0o700)
            self.disk = LocalDiskStore(self.disk_root)
            stores = self.disk
        self.authorizer = PostgresAuthorizer(self.engine, ActionRegistry(REGISTRY), _Tenancy())
        self.signing_key = SealedSigningKey(self.engine, self.vault.real)
        self.keys = _RecordingKeys(self.vault.real)
        # The maintenance login, as M2's harness holds it: the cluster administrator's login with
        # its role set to oaf_maint at connect, so every statement runs with oaf_maint's
        # privileges and nothing more. The test cluster stores no oaf_maint password.
        self.maint = create_engine(self.maint_url(), connect_args={"options": "-c role=oaf_maint"})
        self.purge_stores = _PurgeStores(stores)
        installation = stores.installation()
        self.maintenance = FilesMaintenance(
            self.maint, store=self.purge_stores, installation=installation
        )
        self.installation = PostgresInstallationObjects(
            self.engine, store=installation, pins=self.pins, maintenance=self.maint
        )
        self.files = PostgresFiles(
            self.engine,
            store=stores,
            keys=self.keys,
            authorizer=self.authorizer,
            runs=self.runs,
            signing=self.signing_key,
            links=_LinkResolver(),
            audit=self.audit_sink,
            api_origin=lambda: ORIGIN,
        )
        app = FastAPI()
        install_error_handler(app)
        app.include_router(files_router(self.files), prefix="/v1")
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN)

    def maint_url(self) -> str:
        return url_for(*_admin_identity(), self.database)

    def replica(self, registry: Any = REGISTRY) -> PostgresFiles:
        """Another API process over the same database and object store: its own authorizer,
        its own link-signing key reader and cache, nothing shared in memory with ``files``."""
        stores: Any = self.fakes if self.fakes is not None else self.disk
        return PostgresFiles(
            self.engine,
            store=stores,
            keys=self.vault.real,
            authorizer=PostgresAuthorizer(self.engine, ActionRegistry(registry), _Tenancy()),
            runs=self.runs,
            signing=SealedSigningKey(self.engine, self.vault.real),
            links=_LinkResolver(),
            audit=self.audit_sink,
            api_origin=lambda: ORIGIN,
        )

    async def close(self) -> None:
        await self.http.aclose()
        await self.maint.dispose()
        await self.vault.close()

    # --- tenants, contexts and time --------------------------------------------------------------

    async def tenant(self, label: str) -> str:
        if label not in self._tenants:
            tenant = await self.vault.tenant_with_key()
            # The authority schema's row for a live tenant, which the sweep queue and the byte
            # purge's predicate read (M2 writes it at creation).
            with admin(self.database) as c:
                c.execute(
                    "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active') "
                    "ON CONFLICT (tenant_id) DO NOTHING",
                    (to_uuid(tenant, "ten"),),
                )
            self._tenants[label] = tenant
            self._plant_symlink(tenant)
        return self._tenants[label]

    def _plant_symlink(self, tenant: str) -> None:
        """The link ``test_local_disk_refuses_dotdot_and_symlinks`` writes through, pointing out
        of the tenant's directory."""
        key = f"tenants/{tenant}/symlink-to-elsewhere"
        if self.fakes is not None:
            self.fakes.fake._symlinks.add(key)
            return
        elsewhere = self.disk_root.parent / f"elsewhere-{tenant}"
        elsewhere.mkdir(exist_ok=True)
        directory = self.disk_root / "tenants" / tenant
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "symlink-to-elsewhere").symlink_to(elsewhere / "target")

    def _key(self, key: str) -> str:
        for label, tenant in self._tenants.items():
            key = key.replace(label, tenant)
        return key

    async def context(
        self, tenant: str, kind: CredentialKind, role: Any | None = None
    ) -> TenantContext:
        if kind == "job":
            # The only plain job M18 admits is the sweep (oaf-api#65), as it is really minted.
            return await self.dequeued_job(tenant, "file_sweep")
        ctx = await self.vault.context(await self.tenant(tenant), kind, role or "admin")
        if kind == "session":
            # M1 reads a session's role through its user's profile, so the user must exist.
            user = to_uuid(ctx.actor.id, "usr")
            with admin(self.database) as c:
                c.execute(
                    "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, 'Planted')",
                    (user, f"{user.hex}@files.test"),
                )
        return ctx

    async def dequeued_job(
        self, tenant: str, kind: Literal["file_sweep", "event"]
    ) -> TenantContext:
        """A plain job's credential as the worker really takes one: a ``file_sweep`` row through
        ``oaf.dequeue_job()`` (which marks the credential with the job's kind, ``oaf/0030``), an
        ``event`` row through ``oaf.dequeue_event_job``. Every other queued job either dequeue
        could take is cancelled first, so it takes this one."""
        tenant_id = await self.tenant(tenant)
        with admin(self.database) as c:
            c.execute(
                "UPDATE oaf.jobs SET state = 'cancelled' WHERE state = 'queued' "
                "AND kind NOT IN ('create_tenant_key', 'oauth_refresh') AND trigger_id IS NULL"
            )
            if kind == "event":
                c.execute(
                    "INSERT INTO oaf.jobs (tenant_id, kind, consumer, event_id) "
                    "VALUES (%s, 'event', 'm13', gen_random_uuid())",
                    (to_uuid(tenant_id, "ten"),),
                )
                take = "SELECT credential FROM oaf.dequeue_event_job('m13')"
            else:
                c.execute(
                    "INSERT INTO oaf.jobs (tenant_id, kind) VALUES (%s, 'file_sweep')",
                    (to_uuid(tenant_id, "ten"),),
                )
                take = "SELECT credential FROM oaf.dequeue_job()"
            c.execute("SET ROLE oaf_worker")
            row = c.execute(take).fetchone()
            c.execute("RESET ROLE")
        assert row is not None, kind
        return TenantContext(
            tenant_id=tenant_id,
            actor=Actor(kind="job", id=new_id("job")),
            credential="job",
            credential_hash=SecretStr(hashlib.sha256(row[0].encode()).hexdigest()),
            source="system",
            request_id=new_id("req"),
        )

    async def _issuer(self, tenant: str) -> TenantContext:
        if tenant not in self._issuers:
            # An owner: the suite's owner kinds include a tenant export, which is owner-only.
            self._issuers[tenant] = await self.context(tenant, "session", "owner")
        return self._issuers[tenant]

    async def _run_context(self, tenant: str, run_id: str) -> TenantContext:
        bearer = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        with admin(self.database) as c:
            c.execute(
                "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                "VALUES (%s, %s, 'run', %s, now() + interval '1 hour')",
                (bearer, to_uuid(await self.tenant(tenant), "ten"), to_uuid(run_id, "run")),
            )
        return TenantContext(
            tenant_id=await self.tenant(tenant),
            actor=Actor(kind="run", id=run_id),
            credential="run",
            credential_hash=SecretStr(bearer),
            source="system",
            request_id=new_id("req"),
        )

    def now(self) -> datetime:
        with admin(self.database) as c:
            row = c.execute("SELECT clock_timestamp()").fetchone()
        assert row is not None
        return row[0].astimezone(UTC) + self._offset  # type: ignore[no-any-return]

    async def advance(self, delta: timedelta) -> None:
        self._offset += delta
        with admin(self.database) as c:
            c.execute("UPDATE m18_files.file_links SET expires_at = expires_at - %s", (delta,))
            c.execute(
                "UPDATE oaf.credentials SET expires_at = expires_at - %s "
                "WHERE expires_at IS NOT NULL",
                (delta,),
            )
            c.execute(
                "UPDATE m18_files.files SET created_at = created_at - %(d)s, "
                "stored_at = stored_at - %(d)s, expires_at = expires_at - %(d)s, "
                "deleted_at = deleted_at - %(d)s, purged_at = purged_at - %(d)s",
                {"d": delta},
            )
            c.execute(
                "UPDATE m18_files.tenant_tombstones SET deleted_at = deleted_at - %(d)s, "
                "claimed_at = claimed_at - %(d)s, first_claimed_at = first_claimed_at - %(d)s, "
                "stalled_at = stalled_at - %(d)s, purged_at = purged_at - %(d)s",
                {"d": delta},
            )
            c.execute("UPDATE m03_vault.file_keys SET created_at = created_at - %s", (delta,))
        if self.fakes is not None:
            written = self.fakes.fake._written_at
            for key in written:
                written[key] -= delta
        else:
            for path in self.disk_root.rglob("*"):
                if path.is_file() and not path.is_symlink():
                    stat = path.stat()
                    seconds = delta.total_seconds()
                    os.utime(path, (stat.st_atime - seconds, stat.st_mtime - seconds))
        if delta >= timedelta(minutes=30):
            # Every cached session has expired with the shift; the next step makes a new one.
            self._issuers.clear()

    # --- seeding ----------------------------------------------------------------------------------

    async def run(
        self,
        tenant: str,
        *,
        started_by: str = "usr_planted",
        parent: str | None = None,
        awaited: bool = True,
    ) -> str:
        """A run M9 knows; with ``parent``, a child run of that run, awaited unless told not."""
        run_id = new_id("run")
        self.runs.rows[run_id] = (
            await self.tenant(tenant),
            started_by,
            parent,
            parent is not None and awaited,
        )
        return run_id

    async def pin_packages(self, run_id: str, digests: Sequence[str]) -> None:
        self.pins.by_run[run_id] = frozenset(digests)

    # --- files ------------------------------------------------------------------------------------

    async def _acting(self, tenant: str, kind: str, run_id: str | None) -> TenantContext:
        if kind == "run":
            assert run_id is not None
            return await self._run_context(tenant, run_id)
        if kind == "session":
            return await self._issuer(tenant)
        return await self.context(tenant, kind)  # type: ignore[arg-type]

    async def store(
        self,
        tenant: str,
        owner: OwnerRef,
        data: bytes,
        *,
        name: str = "planted.txt",
        content_type: str = "text/plain",
        kind: Literal["session", "api_key", "run", "job"] = "session",
        run_id: str | None = None,
    ) -> FileMeta:
        ctx = await self._acting(tenant, kind, run_id)

        async def chunks() -> AsyncIterator[bytes]:
            yield data

        return await self.files.store_file(ctx, owner, name, content_type, chunks())

    async def create(
        self, tenant: str, owner: OwnerRef, *, max_size: int, name: str = "planted.txt"
    ) -> tuple[FileMeta, Link]:
        return await self.files.create_file(
            await self._issuer(tenant), owner, name, "text/plain", max_size
        )

    async def get(self, file_id: str, *, tenant: str) -> FileMeta:
        return await self.files.get_file(await self._issuer(tenant), file_id)

    async def read(self, file_id: str, *, tenant: str) -> bytes:
        ctx = await self._issuer(tenant)
        return b"".join([c async for c in self.files.open_file(ctx, file_id, None)])

    async def pin(self, file_id: str, *, tenant: str) -> FileMeta:
        return await self.files.pin_file(await self._issuer(tenant), file_id)

    async def unpin(self, file_id: str, *, tenant: str) -> FileMeta:
        return await self.files.unpin_file(await self._issuer(tenant), file_id)

    async def delete(self, file_id: str, *, tenant: str) -> None:
        await self.files.delete_file(await self._issuer(tenant), file_id)

    async def list(self, tenant: str, owner: OwnerRef) -> list[FileMeta]:
        page = await self.files.list_files(await self._issuer(tenant), owner, PageParams())
        return page.items

    async def set_owner_expiry(
        self, tenant: str, owner: OwnerRef, expires_at: datetime | None
    ) -> int:
        # The suite's clock is the database's plus every advance so far (``now``).
        shifted = None if expires_at is None else expires_at - self._offset
        return await self.files.set_owner_expiry(await self._issuer(tenant), owner, shifted)

    async def delete_owner_files(self, tenant: str, owner: OwnerRef) -> int:
        return await self.files.delete_owner_files(await self._issuer(tenant), owner)

    # --- sweep, retention and purge (oaf-api#30) -------------------------------------------------

    async def sweep_tenant(self, tenant: str, *, kind: str = "job") -> SweepReport:
        if kind == "run":
            ctx = await self._run_context(tenant, await self.run(tenant))
        elif kind == "session":
            ctx = await self._issuer(tenant)
        else:
            ctx = await self.context(tenant, kind)  # type: ignore[arg-type]
        return await self.files.sweep_tenant(ctx)

    async def purge_grace(self) -> timedelta:
        return await self.maintenance.purge_grace()

    async def tombstone_tenant(self, tenant: str) -> None:
        """What M2 leaves for M18: the tombstone (A43's insert), and -- once its grace-end purge
        has run -- no tenant row in the authority schema."""
        tenant_uuid = to_uuid(await self.tenant(tenant), "ten")
        with admin(self.database) as c:
            c.execute(
                "INSERT INTO m18_files.tenant_tombstones (tenant_id) VALUES (%s) "
                "ON CONFLICT (tenant_id) DO NOTHING",
                (tenant_uuid,),
            )
            c.execute("DELETE FROM oaf.tenant_links WHERE tenant_id = %s", (tenant_uuid,))

    async def tenant_row_exists(self, tenant: str) -> bool:
        with admin(self.database) as c:
            row = c.execute(
                "SELECT EXISTS (SELECT 1 FROM oaf.tenant_links WHERE tenant_id = %s)",
                (to_uuid(await self.tenant(tenant), "ten"),),
            ).fetchone()
        assert row is not None
        return bool(row[0])

    async def purge_deleted_tenants(self) -> int:
        return await self.maintenance.purge_deleted_tenants()

    async def fail_next_purge(self, error: str) -> None:
        self.purge_stores.fail_next = error

    async def purge_health(self) -> PurgeHealth:
        return await self.maintenance.purge_health()

    async def is_tenant_id_tombstoned(self, tenant: str) -> bool:
        async with no_tenant_transaction(self.engine) as conn:
            return bool(
                (
                    await conn.execute(
                        text("SELECT oaf.tenant_id_tombstoned(:t)"),
                        {"t": to_uuid(await self.tenant(tenant), "ten")},
                    )
                ).scalar_one()
            )

    # --- installation scope -----------------------------------------------------------------------

    async def put_installation_object(
        self, kind: InstallationObjectKind, identity_digest: str, data: bytes
    ) -> None:
        async def chunks() -> AsyncIterator[bytes]:
            yield data

        await self.installation.put_installation_object(kind, identity_digest, chunks())

    async def installation_object_for_run(
        self, run_id: str, kind: InstallationObjectKind, identity_digest: str, *, tenant: str
    ) -> bytes:
        ctx = await self._run_context(tenant, run_id)
        stream = self.installation.get_installation_object_for_run(ctx, kind, identity_digest)
        return b"".join([c async for c in stream])

    # --- links ------------------------------------------------------------------------------------

    async def issue_download_link(self, file_id: str, *, tenant: str) -> Link:
        return await self.files.issue_download_link(await self._issuer(tenant), file_id)

    async def issue_upload_link(self, file_id: str, *, tenant: str) -> Link:
        return await self.files.issue_upload_link(await self._issuer(tenant), file_id)

    @staticmethod
    def _parts(link: Link) -> tuple[str, dict[str, str]]:
        split = urlsplit(link.url)
        file_id = split.path.split("/")[3]
        return file_id, {k: v[0] for k, v in parse_qs(split.query).items()}

    async def _redeem(self, link: Link, secret: str, signature: str) -> Redemption:
        file_id, query = self._parts(link)
        try:
            redeemed = await self.files.redeem(
                query["link"], secret, signature, file_id, link.method
            )
        except ApiError as exc:
            return Redemption(error_code=exc.code)
        return Redemption(
            file_id=redeemed.file_id, method=redeemed.method, tenant=None, credential=redeemed
        )

    async def redeem(self, link: Link, *, secret: str | None = None) -> Redemption:
        _, query = self._parts(link)
        return await self._redeem(link, query["secret"] if secret is None else secret, query["sig"])

    async def redeem_tampered(self, link: Link) -> Redemption:
        _, query = self._parts(link)
        sig = query["sig"]
        flipped = ("0" if sig[0] != "0" else "1") + sig[1:]
        return await self._redeem(link, query["secret"], flipped)

    async def serve(self, redeemed: Redemption, file_id: str) -> bytes:
        _, stream = await self.files.serve(redeemed.credential, file_id)
        return b"".join([c async for c in stream])

    def serve_awaitable(self, redeemed: Redemption, file_id: str) -> Any:
        return self.serve(redeemed, file_id)

    def complete_upload(self, redeemed: Redemption, file_id: str, data: bytes) -> Any:
        async def chunks() -> AsyncIterator[bytes]:
            yield data

        return self.files.upload(redeemed.credential, file_id, chunks())

    async def download(self, link: Link) -> Download:
        answer = await self.http.get(link.url)
        if answer.status_code >= 400:
            raise ApiError(answer.json()["error"]["code"], status=answer.status_code)
        return Download(data=answer.content, headers=answer.headers)

    async def upload(self, link: Link, data: bytes) -> FileMeta:
        answer = await self.http.put(link.url, content=data)
        if answer.status_code >= 400:
            raise ApiError(answer.json()["error"]["code"], status=answer.status_code)
        return FileMeta.model_validate(answer.json())

    async def upload_in_three_transactions(
        self, link: Link, data: bytes, *, redeem_as: Redemption | None = None
    ) -> FileMeta:
        """Redeem, then the upload's key, bytes and completion -- each its own transaction in
        ``PostgresFiles.upload`` -- under the link's credential, or ``redeem_as``'s."""
        redeemed = redeem_as if redeem_as is not None else await self.redeem(link)
        if redeemed.error_code is not None:
            raise ApiError(redeemed.error_code, status=403)
        file_id, _ = self._parts(link)
        return await self.complete_upload(redeemed, file_id, data)  # type: ignore[no-any-return]

    async def revoke_issuing_credential(self, link: Link) -> None:
        issuer = await self.issuing_credential_id(link)
        with admin(self.database) as c:
            c.execute(
                "UPDATE oaf.credentials SET revoked = true WHERE credential_id = %s", (issuer,)
            )
        for label, ctx in list(self._issuers.items()):
            if await self._credential_id(ctx) == issuer:
                del self._issuers[label]

    def api_origin(self) -> str:
        return ORIGIN

    def link_id(self, link: Link) -> str:
        return self._parts(link)[1]["link"]

    def link_secret(self, link: Link) -> str:
        return self._parts(link)[1]["secret"]

    async def issuing_credential_id(self, link: Link) -> str:
        with admin(self.database) as c:
            row = c.execute(
                "SELECT issuing_credential_id FROM m18_files.file_links WHERE id = %s",
                (to_uuid(self.link_id(link), "lnk"),),
            ).fetchone()
        assert row is not None
        return str(row[0])

    async def _credential_id(self, ctx: TenantContext) -> str:
        with admin(self.database) as c:
            row = c.execute(
                "SELECT credential_id FROM oaf.credentials WHERE hash = %s",
                (ctx.credential_hash.get_secret_value(),),
            ).fetchone()
        assert row is not None
        return str(row[0])

    async def credential_id_in_scope(self, tenant: str) -> str:
        return await self._credential_id(await self._issuer(tenant))

    # --- probes -----------------------------------------------------------------------------------

    def _label(self, key: str) -> str:
        for label, tenant in self._tenants.items():
            key = key.replace(tenant, label)
        return key

    async def object_keys(self) -> Sequence[str]:
        """Every object's key, with each tenant written as the suite's label for it."""
        if self.fakes is not None:
            return [self._label(k) for k in self.fakes.fake.keys()]
        return sorted(
            self._label(p.relative_to(self.disk_root).as_posix())
            for p in self.disk_root.rglob("*")
            if p.is_file() and not p.is_symlink()
        )

    async def raw_object(self, key: str) -> bytes:
        key = self._key(key)
        if self.fakes is not None:
            return self.fakes.fake.raw(key)
        return (self.disk_root / key).read_bytes()

    async def plant_orphan_object(self, tenant: str, *, age: timedelta) -> tuple[str, str]:
        """A crashed ``store_file``: a key and an object written, no row ever (rule 3's order),
        both ``age`` old. Answers the object's key (labelled) and the file id."""
        tenant_id = await self.tenant(tenant)
        file_id = new_id("fil")
        ctx = await self._issuer(tenant)
        data_key = (await self.vault.real.create_file_key(ctx, file_id)).key.get_secret_value()
        salt = crypto.new_salt()
        key = object_path(tenant_id, file_id, salt)
        sealed = crypto.seal_stream(
            crypto.object_key(data_key, salt, tenant_id, file_id),
            tenant_id,
            file_id,
            _chunks(b"planted orphan bytes"),
        )
        store: Any = self.fakes if self.fakes is not None else self.disk
        await store.bound(tenant_id).put(tenant_id, key, sealed)
        with admin(self.database) as c:
            c.execute(
                "UPDATE m03_vault.file_keys SET created_at = created_at - %s WHERE file_id = %s",
                (age, to_uuid(file_id, "fil")),
            )
        if self.fakes is not None:
            self.fakes.fake._written_at[key] -= age
        else:
            path = self.disk_root / key
            stat = path.stat()
            seconds = age.total_seconds()
            os.utime(path, (stat.st_atime - seconds, stat.st_mtime - seconds))
        return self._label(key), file_id

    async def plant_wrong_digest(self, file_id: str) -> None:
        """A stored row whose ``digest`` no longer describes its bytes, which is what a whole
        object replaced under the same key would leave behind (oaf-api#497)."""
        with admin(self.database) as c:
            c.execute(
                "UPDATE m18_files.files SET digest = %s WHERE id = %s",
                (hashlib.sha256(b"not these bytes").hexdigest(), to_uuid(file_id, "fil")),
            )

    async def deleted_file_keys(self) -> Sequence[str]:
        return list(self.keys.deleted)

    async def write_raw_object(self, key: str, data: bytes, *, resolved_tenant: str) -> None:
        """A write that passes the adapter's wall like any other: the key's own tenant stands for
        the database-derived source, which is what the row would say."""
        for label in _LABELS:
            if label in key:
                await self.tenant(label)
        key = self._key(key)
        resolved = (
            await self.tenant(resolved_tenant) if resolved_tenant in _LABELS else resolved_tenant
        )
        parts = key.split("/")
        database_tenant = parts[1] if len(parts) > 2 and parts[0] == "tenants" else None

        async def chunks() -> AsyncIterator[bytes]:
            yield data

        store: Any = self.fakes if self.fakes is not None else self.disk
        await store.bound(database_tenant).put(resolved, key, chunks())

    async def events(self) -> Sequence[Event]:
        with admin(self.database) as c:
            rows = c.execute(
                "SELECT type, payload, tenant_id FROM m18_files.outbox ORDER BY seq"
            ).fetchall()
        return [
            Event(type=r[0], payload=r[1], tenant_id=from_uuid(r[2], "ten") if r[2] else None)
            for r in rows
        ]

    async def audit(self) -> Sequence[Mapping[str, Any]]:
        """Both audit paths: M13's ``audit_entries`` as A104 writes it under a link, and the
        entries the service hands M13's ``record_audit`` for its own changes."""
        with admin(self.database) as c:
            rows = c.execute(
                "SELECT action, target_id, source, actor_kind, actor_id "
                "FROM m13_observability.audit_entries ORDER BY seq"
            ).fetchall()
        stored = [
            {"action": r[0], "file_id": r[1], "source": r[2], "actor": (r[3], r[4])} for r in rows
        ]
        sink = [
            {"action": e.action, "file_id": e.target_id, "source": e.source}
            for e in self.audit_sink.entries
        ]
        return [*stored, *sink]

    def operations(self) -> Mapping[str, Sequence[str]]:
        """Every operation a caller reaches -- the service's public methods and the routes'
        parameters -- with its parameter names."""
        out: dict[str, Sequence[str]] = {}
        for name, member in inspect.getmembers(PostgresFiles, inspect.isfunction):
            if not name.startswith("_"):
                out[name] = list(inspect.signature(member).parameters)[1:]
        for route in files_router(self.files).routes:
            endpoint = getattr(route, "endpoint", None)
            if endpoint is not None:
                out[getattr(route, "name", "route")] = list(inspect.signature(endpoint).parameters)
        return out

    # --- real only --------------------------------------------------------------------------------

    @staticmethod
    def _params(params: Mapping[str, Any] | None) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in (params or {}).items():
            if isinstance(v, str) and v.startswith("fil_"):
                out[k] = to_uuid(v, "fil")
            else:
                out[k] = v
        return out

    async def _as(
        self,
        engine: Any,
        ctx: TenantContext,
        statement: str,
        params: Mapping[str, Any] | None,
    ) -> Any:
        try:
            async with scope_transaction(engine, ctx.credential_hash, ctx.tenant_id) as (conn, _k):
                result = await conn.execute(text(statement), self._params(params))
                if result.returns_rows:
                    return [
                        from_uuid(r[0], "fil") if isinstance(r[0], uuid.UUID) else r[0]
                        for r in result
                    ]
                return result.rowcount
        except DBAPIError as exc:
            message = str(exc.orig).splitlines()[0]
            raise DbRefused(message, privilege=message.startswith("permission denied")) from None

    async def db(self, role: str, statement: str, params: Mapping[str, Any] | None = None) -> Any:
        """``role`` is a credential kind: the statement runs under such a credential of tenant A,
        as the login that kind reaches these tables through -- the worker for a job (C5's job
        tables), the API for every other kind."""
        ctx = await self.context(TENANT_A, role)  # type: ignore[arg-type]
        if role == "job":
            worker = create_engine(self.vault.install.url("oaf_worker", self.database))
            try:
                return await self._as(worker, ctx, statement, params)
            finally:
                await worker.dispose()
        return await self._as(self.engine, ctx, statement, params)

    async def grants(self, role: str) -> Sequence[tuple[str, str]]:
        with admin(self.database) as c:
            rows = c.execute(
                "SELECT table_schema || '.' || table_name, privilege_type "
                "FROM information_schema.table_privileges WHERE grantee = %s "
                "UNION SELECT table_schema || '.' || table_name, privilege_type "
                "FROM information_schema.column_privileges WHERE grantee = %s",
                (role, role),
            ).fetchall()
        return [(r[0], r[1]) for r in rows]

    async def as_credential(
        self, credential: Any, statement: str, params: Mapping[str, Any] | None = None
    ) -> Any:
        redeemed: Redeemed = credential
        return await self._as(self.engine, redeemed.ctx, statement, params)


async def _chunks(data: bytes) -> AsyncIterator[bytes]:
    yield data


def query_of(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def with_query(url: str, **changes: str) -> str:
    split = urlsplit(url)
    query = query_of(url) | changes
    return split._replace(query=urlencode(query)).geturl()
