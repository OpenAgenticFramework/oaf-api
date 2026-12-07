# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The real M03 harness: ``PostgresVault`` against a migrated database of its own.

It drives the vault exactly as ``oaf-api`` runs it (``oaf_app`` and ``oaf_notify`` logins, a key
file on its own directory) and supplies the steps the contract suite needs around it:

* **M2's transaction.** ``create_tenant_key_for`` and ``destroy_tenant_keys_for`` run inside M2's
  transaction (ruling R21). Until M2 (Task 19) exists, this harness opens that transaction itself,
  under the caller's scope, writes the planted ``oaf.lifecycle_ops`` row in it (as M2's definer
  would), and runs the vault in it as the role M2's code would hold there (``oaf_app`` to create,
  ``oaf_tenancy`` for M2's delete definer).
* **Credentials and the operator.** Live ``oaf.credentials`` rows, written directly; the operator is
  a session whose user has M1's ``operators`` row (what A46 reads).
* **Audit.** M13 is not built (oaf-kernel#47): the vault's audit sink is a list.
* **A run's reach** (phase 2, oaf-api#28). ``credential_for_broker``, ``..._provider`` and
  ``injection_for_run`` ask M1 for the run's scope, M4 for a provider's secret handle and M5 for a
  connection's. Those three seams are bound to small stand-ins here (``_RunReach``), which hold
  what ``bind_to_run`` and ``pin_provider`` set up and answer as those modules' contracts say --
  M1 refusing a ``run_id`` that is not the credential's own with ``auth.forbidden``, M5 answering
  ``connection.not_found``. M5 is a kernel fake in phase 2 (Gaps G9); the real M1 and M4 behind the
  same seams are what ``test_broker_provider_key.py`` and ``test_broker_connection.py`` drive.
* **File links.** ``file_link`` mints a real ``file_link`` credential through M1's A93, as M18's
  ``oaf.redeem_file_link`` would, for a file id of this harness's own making (M18's rows are not
  M3's to see; a ``GET`` link's file gets its key first, a ``PUT`` link's file none).

Steps of the suite that belong to Task 18 (oaf-api#11) raise ``NotImplementedError``.
"""

import hashlib
import io
import logging
import secrets
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import ConnectionInfo, MintSpec
from oaf_kernel.db import create_engine
from oaf_kernel.db.scope import maintenance_transaction, scope_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.events import Event
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.testing.m03_vault import PLANT, DbRefused, SecretRead, SignUp
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m03_vault import crypto, masking
from oaf_api.m03_vault.errors import raised_code, vault_error
from oaf_api.m03_vault.key_worker import KeyWorker, SignupKeys
from oaf_api.m03_vault.lifecycle import MasterKeys, key_check, seal_backup
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m03_vault.minting import MintRefused
from oaf_api.m03_vault.rotation import Rotations
from oaf_api.m03_vault.vault import ModuleClient, PostgresVault
from oaf_api.m05_tools.mcp_routes import McpSecretTarget
from tests.dbsupport import ADMIN_URL, Install, admin, url_for

TASK_18 = "built by oaf-api#11 (Task 18)"
#: The one host each planted MCP server's route sends to (``secret_connection``).
_MCP_HOST = "mcp.example.test"
#: The harness's per-run mint recipe (``_RunReach.issue``).
PLANTED_KIND = "planted_per_run"
_ACTOR_KIND: dict[str, Literal["user", "api_key", "run", "job"]] = {
    "api_key": "api_key",
    "run": "run",
    "job": "job",
}


def _ten(value: str) -> uuid.UUID:
    return to_uuid(value, "ten")


class _Captured(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.stream = io.StringIO()
        self.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        masking.install_masking(self)

    def emit(self, record: logging.LogRecord) -> None:
        self.stream.write(self.format(record) + "\n")


async def _no_sleep(_seconds: float) -> None:
    """The worker's back-off, with the waiting taken out: the suite drives the retries."""


class _AsService:
    """One service identity on the internal listener (ADR 0020 point 4).

    Only ``oaf-auth`` may ask for a sign-up key; the listener refuses every other service identity
    with ``vault.service_not_allowed``, which is the check this stands in for.
    """

    ALLOWED = {"create_tenant_key_for_signup": "oaf-auth"}

    def __init__(self, harness: "RealVaultHarness", service: str) -> None:
        self._h = harness
        self._service = service

    async def create_tenant_key_for_signup(self, lifecycle_id: str) -> str:
        if self._service != self.ALLOWED["create_tenant_key_for_signup"]:
            raise vault_error("vault.service_not_allowed")
        return await self._h.keys.create_tenant_key_for_signup(lifecycle_id)

    # oaf-api#429: oaf-triggers' four, on the real vault. Over HTTP the listener refuses another
    # service with ``auth.forbidden`` (``tests/m03/test_internal.py`` asserts that); the suite's
    # stand-in answers ``vault.service_not_allowed``, as the kernel's fake does.
    def _only(self, service: str) -> None:
        if self._service != service:
            raise vault_error("vault.service_not_allowed")

    async def verify_webhook_signature(
        self,
        secret_id: str,
        endpoint_id: str,
        algorithm: Literal["hmac-sha256"],
        message: bytes,
        signature: bytes,
        *,
        tenant_id: str | None = None,
    ) -> bool:
        self._only("oaf-triggers")
        return await self._h.real.verify_webhook_signature(
            secret_id, endpoint_id, algorithm, message, signature, tenant_id=tenant_id
        )

    async def create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> Any:
        self._only("oaf-triggers")
        return await self._h.real.create_webhook_secret(ctx, endpoint_id, name, value, description)

    async def replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> Any:
        self._only("oaf-triggers")
        return await self._h.real.replace_webhook_secret(ctx, endpoint_id, secret_id, value)

    async def delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None:
        self._only("oaf-triggers")
        await self._h.real.delete_webhook_secret(ctx, endpoint_id, secret_id)

    async def read_installation_secret(self, secret_id: str) -> SecretValue:
        """``oaf-auth``'s alone (R23): every other service is refused before anything is read."""
        self._only("oaf-auth")
        return await self._h.real.read_installation_secret_for(secret_id, "sign_in_provider")

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)

        async def not_yet(*_: object, **__: object) -> Any:
            raise NotImplementedError(f"{name}: {TASK_18}")

        return not_yet


class _RunReach:
    """M1's ``run_scope``, M4's ``get_provider_secret_handle`` and M5's ``get_connection``, for the
    contract suite's runs (module docstring). A run nobody bound anything to has an empty scope, as
    a run M1 recorded with no connections and no providers does.

    **M5's mint spec and a per-run recipe** (phase 3, oaf-api#40): ``mint_spec`` and
    ``report_needs_attention``, as M05 section 2 says them, and ``PlantedRecipe``, the kind
    ``planted_per_run`` that issues a fresh token for each run from the connection's secret, as a
    GitHub App installation token is issued (phase 6). Phase 3 ships no such kind and no OAuth kind
    mints (the 2026-11-18 ruling), so the recipe is the harness's. ``break_connection`` makes the
    provider refuse from then on (a revoked grant).
    """

    def __init__(self, harness: "RealVaultHarness") -> None:
        self._h = harness
        self.connections: dict[str, set[str]] = {}  # run -> bound connection ids
        self.providers: dict[str, set[str]] = {}  # run -> pinned provider ids
        self.connection_rows: dict[tuple[str, str], tuple[str, bool]] = {}  # secret, enters_box
        self.handles: dict[tuple[str, str], str] = {}  # (tenant, provider) -> secret
        # (tenant, connection) -> the secret it mints from, when not the bound one.
        self.mint_from: dict[tuple[str, str], str] = {}
        # connection -> the kind its spec names, when not ``planted_per_run``.
        self.kind_of: dict[str, str] = {}
        self.unmintable: set[str] = set()  # connections whose kind cannot mint
        self.broken: set[str] = set()  # connections whose provider refuses to issue
        self.token_life = timedelta(hours=2)  # what the provider issues
        # A spec bound past the hour, built without its own validation: an M5 M3 must not trust.
        self.lax_ttl_s: int | None = None
        self.spec_calls: list[tuple[str, str]] = []  # (tenant, connection), every ask
        self.issued: list[tuple[str, str]] = []  # (tenant, connection), every token issued
        self.next_token: str | None = None  # the value the provider issues next, when planted
        self.attention: list[tuple[str, str, str]] = []  # (tenant, connection, reason)
        # oaf-kernel#192: M5's MCP servers as M3 asks about them, read on every call. server ->
        # [tenant, secret id, host admitted by secret_hosts, deleted]; (tenant, run) -> servers.
        self.mcp_servers: dict[str, list[Any]] = {}
        self.mcp_pins: dict[tuple[str, str], set[str]] = {}

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope:
        if ctx.credential != "run" or ctx.actor.id != run_id:
            raise ApiError("auth.forbidden", status=403)
        return RunScope(
            version_ref="agent:agt_0190c0de000070008000000000000001:1",
            started_by=run_id,
            bound_connection_ids=frozenset(self.connections.get(run_id, set())),
            providers=frozenset(self.providers.get(run_id, set())),
            child_refs=frozenset(),
        )

    async def secret_connection(self, ctx: TenantContext, server_id: str) -> McpSecretTarget | None:
        """M5's ``McpServerRoutes.secret_connection``: the current state, every call, with the
        host the server's route sends to (one fixed host per server, as M5's endpoint is)."""
        found = self.mcp_servers.get(server_id)
        if found is None:
            return None
        tenant, secret_id, host_allowed, deleted = found
        pinned = server_id in self.mcp_pins.get((ctx.tenant_id, ctx.actor.id), set())
        if tenant != ctx.tenant_id or deleted or not host_allowed or not pinned:
            return None
        return McpSecretTarget(
            connection=ConnectionInfo(
                connection_id="conn_" + server_id.removeprefix("mcps_"),
                name=server_id,
                kind="http_bearer",
                status="ok",
                secret_id=secret_id,
                secret_hosts=(_MCP_HOST,),
            ),
            host=_MCP_HOST,
        )

    async def get_provider_secret_handle(self, ctx: TenantContext, provider_id: str) -> str | None:
        return self.handles.get((ctx.tenant_id, provider_id))

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        row = self.connection_rows.get((ctx.tenant_id, connection_id))
        # M5 re-checks connection.use: a connection outside the run's scope is not there for it.
        if row is None or connection_id not in self.connections.get(ctx.actor.id, set()):
            raise ApiError("connection.not_found", status=404)
        secret_id, enters_box = row
        return ConnectionInfo(
            connection_id=connection_id,
            name=connection_id,
            kind="api_key",
            status="ok",
            enters_box=enters_box,
            secret_id=secret_id,
        )

    def _bound(self, ctx: TenantContext, connection_id: str) -> None:
        if (ctx.tenant_id, connection_id) not in self.connection_rows or (
            connection_id not in self.connections.get(ctx.actor.id, set())
        ):
            raise ApiError("connection.not_found", status=404)

    async def mint_spec(self, ctx: TenantContext, connection_id: str) -> MintSpec:
        self.spec_calls.append((ctx.tenant_id, connection_id))
        self._bound(ctx, connection_id)
        if connection_id in self.unmintable:
            raise ApiError("connection.cannot_mint", status=409)
        secret_id = self.mint_from.get(
            (ctx.tenant_id, connection_id), self.connection_rows[(ctx.tenant_id, connection_id)][0]
        )
        kind = self.kind_of.get(connection_id, PLANTED_KIND)
        if self.lax_ttl_s is not None:
            return MintSpec.model_construct(
                connection_id=connection_id,
                kind=kind,
                secret_id=secret_id,
                max_ttl_s=self.lax_ttl_s,
            )
        return MintSpec(connection_id=connection_id, kind=kind, secret_id=secret_id)

    async def issue(
        self, ctx: TenantContext, spec: MintSpec, value: SecretValue
    ) -> tuple[str, datetime]:
        """``PlantedRecipe``: a fresh token per call, never the stored value."""
        if spec.connection_id in self.broken:
            raise MintRefused
        self.issued.append((ctx.tenant_id, spec.connection_id))
        token, self.next_token = self.next_token or f"tok-per-run-{secrets.token_hex(16)}", None
        return token, self._h.now + self.token_life

    async def report_needs_attention(
        self, ctx: TenantContext, connection_id: str, reason: str
    ) -> None:
        self.attention.append((ctx.tenant_id, connection_id, reason))


class _VaultInM2:
    """``harness.vault``: the vault, with the two R21 operations run inside M2's transaction."""

    def __init__(self, harness: "RealVaultHarness") -> None:
        self._h = harness

    def __getattr__(self, name: str) -> Any:
        return getattr(self._h.real, name)

    async def create_tenant_key_for(self, ctx: TenantContext | None, lifecycle_id: str) -> None:
        async with self._h.m2_transaction(ctx, "oaf_app", lifecycle_id) as conn:
            async with PostgresVault.joined(conn):
                await self._h.real.create_tenant_key_for(ctx, lifecycle_id)

    async def destroy_tenant_keys_for(self, ctx: TenantContext, lifecycle_id: str) -> None:
        async with self._h.m2_transaction(ctx, "oaf_tenancy", lifecycle_id) as conn:
            async with PostgresVault.joined(conn):
                await self._h.real.destroy_tenant_keys_for(ctx, lifecycle_id)

    # MasterKeys' first-run, backup and health half (oaf-api#118), as M17 and the operator routes
    # call it. The suite's create_initial_master_key takes no ctx: M17 sends the operator's
    # session, which is what this supplies.
    async def create_initial_master_key(self) -> Any:
        return await self._h.lifecycle.create_initial_master_key(await self._h.operator())

    async def export_sealed_backup(self, ctx: TenantContext, key_id: str, passphrase: Any) -> bytes:
        return await self._h.lifecycle.export_sealed_backup(ctx, key_id, passphrase)

    async def confirm_backup(self, ctx: TenantContext, sealed: bytes, passphrase: Any) -> Any:
        return await self._h.lifecycle.confirm_backup(ctx, sealed, passphrase)

    async def vault_health(self) -> Any:
        return await self._h.lifecycle.vault_health()

    async def restore_from_backup(self, sealed: bytes, passphrase: Any) -> Any:
        return await self._h.lifecycle.restore_from_backup(sealed, passphrase)

    async def destroy_retired_master_key(self, ctx: TenantContext, key_id: str) -> Any:
        return await self._h.lifecycle.destroy_retired_master_key(ctx, key_id)

    async def sealed_backups_for_backup_command(self) -> list[bytes]:
        return await self._h.lifecycle.sealed_backups_for_backup_command()

    # The rotations (oaf-api#119), as the operator routes and the scheduled job call them.
    # ``rotate_tenant_key`` is the real vault's own (oaf-api#348), reached through ``__getattr__``.
    async def start_master_rotation(self, ctx: TenantContext | None) -> Any:
        return await self._h.rotations.start_master_rotation(ctx)

    async def run_scheduled_master_rotation(self) -> Any:
        return await self._h.rotations.run_scheduled_master_rotation()

    async def rotation_progress(self) -> Any:
        return await self._h.rotations.rotation_progress()

    async def rotate_installation_key(self, ctx: TenantContext | None) -> Any:
        return await self._h.rotations.rotate_installation_key(ctx)

    # M03 OQ 7 (oaf-api#137). The kernel suite's ``report_sealed_values(owner, counts)`` has no
    # scan version: its counts are literals decided at the call, so the scan *is* the call, and
    # the version it scanned against is the one active now. A real owner reads it before counting.
    #
    # Since oaf-kernel#142 the suite reads ``installation_scan_version`` itself and passes it; the
    # two-argument form stays for this repository's own tests that report literals.
    async def installation_scan_version(self) -> int:
        return await self._h.real.installation_scan_version()

    async def report_sealed_values(
        self, owner: Any, counts: Any, *, scanned_version: int | None = None
    ) -> None:
        if scanned_version is None:
            scanned_version = await self._h.real.installation_scan_version()
        await self._h.real.report_sealed_values(owner, counts, scanned_version=scanned_version)

    # The destroy is MasterKeys', beside the master key's.
    async def destroy_retired_installation_key(
        self, ctx: TenantContext | None, key_version: int
    ) -> None:
        await self._h.lifecycle.destroy_retired_installation_key(ctx, key_version)


class RealVaultHarness:
    kind: Literal["in_process"] = "in_process"

    def __init__(
        self, install: Install, database: str, key_dir: Path, *, master_key: bool = True
    ) -> None:
        self.install = install
        self.database = database
        self.key_dir = key_dir
        # False: start leaves the install with no master key, as a real first boot has before
        # setup step 3 (oaf-api#242). The vault then stays closed until ``create_master_key``.
        self._master_key = master_key
        self.now = datetime.now(UTC)
        self.audit_log: list[AuditEntry] = []
        self._pending: dict[str, tuple[str, uuid.UUID, str]] = {}
        self.logs = _Captured()
        self.app: AsyncEngine
        self.notify: AsyncEngine
        self.service: AsyncEngine
        self.root: AsyncEngine
        self.master = LocalFileMasterKey(key_dir)
        self.real: PostgresVault
        self.lifecycle: MasterKeys
        self.rotations: Rotations
        self.keys: SignupKeys
        self.worker: KeyWorker
        self.vault: Any = _VaultInM2(self)
        self.reach = _RunReach(self)

    # --- lifecycle of the harness ----------------------------------------------------------------

    async def start(self) -> None:
        self.app = create_engine(self.install.url("oaf_app", self.database))
        self.notify = create_engine(self.install.url("oaf_notify", self.database))
        # M3's own service login (T15): the only login either sign-up definer is reachable from.
        self.service = create_engine(self.install.url("oaf_vault_service", self.database))
        root = url_for(*_admin_identity(), self.database)
        self.root = create_engine(root, pool_size=20, max_overflow=30)
        self.lifecycle = MasterKeys(
            app=self.app,
            service=self.service,
            master=self.master,
            backup_dir=self.key_dir,
            kms=False,
            rotation_period=timedelta(days=365),
            retention=timedelta(days=35),
            grace=timedelta(hours=6),
            audit=self._record,
            clock=lambda: self.now,
            key_created=self._reboot,
        )
        # The same period MasterKeys is built with: A113 sets the new key's rotation_due_at from it.
        self.rotations = Rotations(
            app=self.app,
            service=self.service,
            master=self.master,
            rotation_period=timedelta(days=365),
            clock=lambda: self.now,
        )
        self.real = await self.boot()  # fails closed: there is no key yet
        if self._master_key:
            # M17's first-run step 3, through the real path: A111 under an operator's session.
            await self.lifecycle.create_initial_master_key(await self.operator())
        self.keys = SignupKeys(
            service=self.service, master=self.master, audit=self._record, clock=lambda: self.now
        )
        # No sleeping in the suite: a retry is driven by the next call, not by wall-clock time.
        self.worker = KeyWorker(keys=self.keys, service=self.service, sleep=_no_sleep)
        logging.getLogger().addHandler(self.logs)

    async def boot(self) -> PostgresVault:
        vault = PostgresVault(
            app=self.app,
            notify=self.notify,
            master=self.master,
            audit=self._record_with_context,
            clock=lambda: self.now,
        )
        await vault.start()
        vault.use_run_credentials(identity=self.reach, providers=self.reach, connections=self.reach)
        vault.use_mint_recipes({PLANTED_KIND: self.reach})
        vault.use_mcp_secrets(self.reach)
        return vault

    async def _reboot(self) -> None:
        self.real = await self.boot()

    async def close(self) -> None:
        logging.getLogger().removeHandler(self.logs)
        for engine in (self.app, self.notify, self.service, self.root):
            await engine.dispose()

    async def _record(self, entry: AuditEntry) -> None:
        self.audit_log.append(entry)

    async def _record_with_context(self, _ctx: TenantContext | None, entry: AuditEntry) -> None:
        """The vault's sink takes the context too; the list keeps the entry only."""
        self.audit_log.append(entry)

    @asynccontextmanager
    async def rooted(self) -> AsyncIterator[AsyncConnection]:
        """The cluster administrator, for the rows a harness plants and reads."""
        async with maintenance_transaction(self.root) as conn:
            yield conn

    async def activate_new_master_key(self) -> str:
        """An activation as ADR 0016 point 3b takes it (``FOR UPDATE`` on ``vault_state``), for the
        lock tests; the re-wrap that follows it in a rotation is Task 18's."""
        key_id = self.master.create_key()
        # Its own engine: the activation must not queue behind the wraps for a connection.
        engine = create_engine(url_for(*_admin_identity(), self.database))
        async with maintenance_transaction(engine) as conn:
            old = (
                await conn.execute(
                    text("SELECT active_key_id FROM m03_vault.vault_state WHERE id = 1 FOR UPDATE")
                )
            ).scalar_one()
            await conn.execute(
                text(
                    "INSERT INTO m03_vault.master_keys (key_id, state, activated_at, "
                    "activation_seq, key_check) "
                    "VALUES (:k, 'active', now(), nextval('m03_vault.wrap_seq'), :c)"
                ),
                # The key check A112 records for a local key (oaf-api#118 round 1).
                {"k": key_id, "c": key_check(key_id, self.master.key_material(key_id))},
            )
            await conn.execute(
                text(
                    "UPDATE m03_vault.master_keys SET state = 'retired', retired_at = now() "
                    "WHERE key_id = :o"
                ),
                {"o": old},
            )
            await conn.execute(
                text("UPDATE m03_vault.vault_state SET active_key_id = :k WHERE id = 1"),
                {"k": key_id},
            )
        await engine.dispose()
        return key_id

    async def rewrap_rows_onto_active(self) -> int:
        """The re-wrap half of a master rotation (ADR 0016 point 3), as ``activate_new_master_key``
        is its activation half: every tenant-key and installation-key row moved onto the active
        key, one ``UPDATE`` per row with both columns together. The rotation itself is
        ``start_master_rotation`` (oaf-api#119); until it is built, this is what lets a destroy-gate
        test reach the one state only a rotation produces — a retired key with no rows on it.

        How many rows it moved, so a test that expects the gate to open can see that it did
        something: a step that silently moves nothing would make ``zero_rows`` hold for the wrong
        reason.
        """
        active = await self.active_master_key()
        moved = 0
        async with self.rooted() as conn:
            tenant_rows = list(
                await conn.execute(
                    text(
                        "SELECT tenant_id, key_version, master_key_id, wrapped_dek "
                        "FROM m03_vault.tenant_keys WHERE master_key_id <> :a"
                    ),
                    {"a": active},
                )
            )
            for row in tenant_rows:
                aad = crypto.tenant_key_aad(str(row.tenant_id), row.key_version)
                dek = self.master.unwrap(row.master_key_id, bytes(row.wrapped_dek), aad)
                await conn.execute(
                    text(
                        "UPDATE m03_vault.tenant_keys SET master_key_id = :a, wrapped_dek = :w "
                        "WHERE tenant_id = :t AND key_version = :v"
                    ),
                    {
                        "a": active,
                        "w": self.master.wrap(active, dek, aad),
                        "t": row.tenant_id,
                        "v": row.key_version,
                    },
                )
                moved += 1
            install_rows = list(
                await conn.execute(
                    text(
                        "SELECT key_version, master_key_id, wrapped_dek "
                        "FROM m03_vault.installation_keys WHERE master_key_id <> :a"
                    ),
                    {"a": active},
                )
            )
            for row in install_rows:
                aad = crypto.installation_key_aad(row.key_version)
                dek = self.master.unwrap(row.master_key_id, bytes(row.wrapped_dek), aad)
                await conn.execute(
                    text(
                        "UPDATE m03_vault.installation_keys SET master_key_id = :a, "
                        "wrapped_dek = :w WHERE key_version = :v"
                    ),
                    {"a": active, "w": self.master.wrap(active, dek, aad), "v": row.key_version},
                )
                moved += 1
        return moved

    # --- ContractHarness -------------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: str | None = None
    ) -> TenantContext:
        actor_kind = _ACTOR_KIND.get(kind, "user")
        prefix = {"user": "usr", "api_key": "key", "run": "run", "job": "job"}[actor_kind]
        actor = new_id(prefix)
        bearer = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        subject = to_uuid(actor, prefix) if actor_kind == "user" else None
        async with self.rooted() as conn:
            await conn.execute(
                text(
                    "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                    "VALUES (:h, :t, :k, :s, now() + interval '1 hour')"
                ),
                {"h": bearer, "t": _ten(tenant), "k": kind, "s": subject},
            )
            if subject is not None and role is not None:
                await conn.execute(
                    text(
                        "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (:u, :t, :r)"
                    ),
                    {"u": subject, "t": _ten(tenant), "r": role},
                )
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind=actor_kind, id=actor),
            credential=kind,
            credential_hash=SecretStr(bearer),
            source="api_key" if kind == "api_key" else "ui",
            request_id=new_id("req"),
        )

    async def advance(self, delta: timedelta) -> None:
        self.now += delta
        # The vault's own clock is injected, but a definer reads the cluster's ``now()``. So a step
        # that waits for a job's lease to lapse, or for a sign-up row to age past five minutes, is
        # moved by backdating the stored timestamps rather than by waiting.
        async with self.rooted() as conn:
            await conn.execute(
                text(
                    "UPDATE oaf.jobs SET lease_until = lease_until - :d, taken_at = taken_at - :d "
                    "WHERE lease_until IS NOT NULL OR taken_at IS NOT NULL"
                ),
                {"d": delta},
            )
            await conn.execute(
                text("UPDATE oaf.lifecycle_ops SET created_at = created_at - :d"), {"d": delta}
            )
            # The same for the master keys: A121 reads the cluster's now() against retired_at, so
            # R and G elapse by backdating every stamp on the row rather than by waiting. Every
            # row moves by the same delta, so their order (what A125 sorts by) is unchanged.
            await conn.execute(
                text(
                    "UPDATE m03_vault.master_keys SET created_at = created_at - :d, "
                    "activated_at = activated_at - :d, retired_at = retired_at - :d, "
                    "destroyed_at = destroyed_at - :d, rotation_due_at = rotation_due_at - :d, "
                    "backup_confirmed_at = backup_confirmed_at - :d"
                ),
                {"d": delta},
            )

    def for_module(self, module: str) -> ModuleClient:
        return self.real.for_module(module)

    def as_service(self, service: str) -> Any:
        """The internal listener's stand-in (ADR 0020).

        Its route is the parent's internal-listener sub-issue; what this supplies is the half the
        sign-up key needs — the operation under M3's service login, and the listener's own refusal
        of every service identity but ``oaf-auth``.
        """
        return _AsService(self, service)

    async def operator(self) -> TenantContext:
        """A live session whose user is an installation operator (M1's ``operators`` row, which
        ``oaf.current_credential_is_operator()`` reads)."""
        ctx = await self.context(new_id("ten"), "session", "owner")
        user = to_uuid(ctx.actor.id, "usr")
        async with self.rooted() as conn:
            await conn.execute(
                text(
                    "INSERT INTO m01_identity.users (id, email, name) VALUES (:u, :e, 'Operator')"
                ),
                {"u": user, "e": f"{user.hex}@operator.test"},
            )
            await conn.execute(
                text("INSERT INTO m01_identity.operators (user_id) VALUES (:u)"), {"u": user}
            )
        return ctx

    async def tenant_with_key(self) -> str:
        row = await self.lifecycle_row(op="create", target="", by="setup")
        await self.vault.create_tenant_key_for(None, row)
        return await self.lifecycle_target(row)

    async def sign_up(self) -> SignUp:
        """M1's sign-up, committed, with no fast-path call made.

        One transaction, as ``oaf-auth`` writes it: the tenant, its ``create`` lifecycle row by
        ``signup`` in key state ``pending_key``, and the ``create_tenant_key`` job A106 enqueues —
        which accepts only a row of the current transaction, so the three cannot come apart. The
        enqueue runs as ``oaf_auth``, the only role sign-up has.
        """
        tenant, row_id = uuid.uuid4(), uuid.uuid4()
        async with self.rooted() as conn:
            await conn.execute(
                text("INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (:t, 'active')"),
                {"t": tenant},
            )
            await self._insert_lifecycle(conn, str(row_id), "create", tenant, "signup")
            await conn.execute(text("SET LOCAL ROLE oaf_auth"))
            await conn.execute(text("SELECT oaf.enqueue_signup_key_job(:row)"), {"row": row_id})
            await conn.execute(text("RESET ROLE"))
        return SignUp(tenant_id=from_uuid(tenant, "ten"), lifecycle_id=str(row_id))

    async def kill_auth_after_signup_commit(self) -> SignUp:
        """``oaf-auth`` dies between the sign-up commit and its fast-path call: exactly what
        ``sign_up`` leaves behind, since it makes no such call."""
        return await self.sign_up()

    async def delete_tenant(self, tenant: str) -> None:
        """M2's self-deletion within the grace: the state changes, the lifecycle rows stay."""
        async with self.rooted() as conn:
            await conn.execute(
                text(
                    "UPDATE oaf.tenant_links SET state = 'deleted', deleted_at = now() "
                    "WHERE tenant_id = :t"
                ),
                {"t": _ten(tenant)},
            )

    async def restore_tenant(self, tenant: str) -> None:
        """M2's ``restore_current_tenant`` (T16): live again, and a fresh ``create_tenant_key`` job
        keyed on the same still-``pending_key`` sign-up row. Enqueued as ``oaf_tenancy``, the role
        M2's restore holds, in the transaction that writes its ``restore`` row."""
        row_id = uuid.uuid4()
        async with self.rooted() as conn:
            await conn.execute(
                text(
                    "UPDATE oaf.tenant_links SET state = 'active', deleted_at = NULL "
                    "WHERE tenant_id = :t"
                ),
                {"t": _ten(tenant)},
            )
            await self._insert_lifecycle(conn, str(row_id), "restore", _ten(tenant), "self")
            await conn.execute(text("SET LOCAL ROLE oaf_tenancy"))
            await conn.execute(text("SELECT oaf.enqueue_signup_key_job(:row)"), {"row": row_id})
            await conn.execute(text("RESET ROLE"))

    async def run_key_worker(self) -> int:
        return await self.worker.run_once()

    async def dequeue_key_job(self) -> tuple[str, str] | None:
        return await self.worker.dequeue()

    async def store_signup_key(
        self, lifecycle_id: str, *, wrapped_for: str, master_key_id: str | None = None
    ) -> str:
        """A107 alone, with a fresh data key wrapped for ``wrapped_for`` — which the definer never
        reads, so handing in a key built for another tenant is how the suite proves the stored key
        is bound to the row's own tenant."""
        active = master_key_id or await self.active_master_key()
        wrapped = self.master.wrap(
            active, crypto.new_data_key(), crypto.tenant_key_aad(str(_ten(wrapped_for)), 1)
        )
        async with maintenance_transaction(self.service) as conn:
            try:
                row = (
                    await conn.execute(
                        text("SELECT outcome FROM m03_vault.create_signup_tenant_key(:r, :w, :mk)"),
                        {"r": uuid.UUID(lifecycle_id), "w": wrapped, "mk": active},
                    )
                ).one()
            except DBAPIError as exc:
                code = raised_code(exc)
                if code is None:
                    raise
                raise vault_error(code) from None
        return str(row.outcome)

    async def key_job_states(self, lifecycle_id: str) -> list[str]:
        async with self.rooted() as conn:
            rows = await conn.execute(
                text(
                    "SELECT state FROM oaf.jobs WHERE kind = 'create_tenant_key' "
                    "AND lifecycle_id = :r ORDER BY created_at, id"
                ),
                {"r": uuid.UUID(lifecycle_id)},
            )
            return [r[0] for r in rows]

    async def plant_job(self, kind: str) -> str:
        """A job of another kind, for the negative control on A108's every statement."""
        async with self.rooted() as conn:
            return str(
                (
                    await conn.execute(
                        text(
                            "INSERT INTO oaf.jobs (tenant_id, kind, lifecycle_id) "
                            "VALUES (:t, :k, :r) RETURNING id"
                        ),
                        {"t": uuid.uuid4(), "k": kind, "r": uuid.uuid4()},
                    )
                ).scalar_one()
            )

    async def job_row(self, job_id: str) -> dict[str, Any]:
        async with self.rooted() as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT kind, state, consumer, event_id, lifecycle_id, tenant_id, "
                        "attempts, lease_until, taken_at FROM oaf.jobs WHERE id = :id"
                    ),
                    {"id": uuid.UUID(job_id)},
                )
            ).one()
            return dict(row._mapping)

    async def minted_credential_count(self) -> int:
        async with self.rooted() as conn:
            return int(
                (await conn.execute(text("SELECT count(*) FROM oaf.credentials"))).scalar_one()
            )

    async def lifecycle_row(
        self,
        *,
        op: Literal["create", "delete"],
        target: str,
        by: str,
        current_transaction: bool = True,
    ) -> str:
        tenant = _ten(target) if target else uuid.uuid4()
        row_id = str(uuid.uuid4())
        if current_transaction:
            self._pending[row_id] = (op, tenant, by)
        else:
            async with self.rooted() as conn:
                await self._insert_lifecycle(conn, row_id, op, tenant, by)
        return row_id

    async def lifecycle_row_committed_earlier(self, *, op: Literal["create"], target: str) -> str:
        return await self.lifecycle_row(op=op, target=target, by="setup", current_transaction=False)

    @staticmethod
    async def _insert_lifecycle(
        conn: AsyncConnection, row_id: str, op: str, tenant: uuid.UUID, by: str
    ) -> None:
        await conn.execute(
            text(
                'INSERT INTO oaf.lifecycle_ops (id, target_tenant_id, op, "by", key_state) '
                "VALUES (:id, :t, :op, :by, :ks)"
            ),
            {
                "id": uuid.UUID(row_id),
                "t": tenant,
                "op": op,
                "by": by,
                "ks": "pending_key" if (op, by) == ("create", "signup") else None,
            },
        )

    @asynccontextmanager
    async def m2_transaction(
        self, ctx: TenantContext | None, role: str, lifecycle_id: str
    ) -> AsyncIterator[AsyncConnection]:
        """M2's transaction: the caller's scope, the planted lifecycle row written in it, then the
        role M2's code holds there."""
        if ctx is None:
            opened = maintenance_transaction(self.root)
        else:
            opened = _first(scope_transaction(self.root, ctx.credential_hash, ctx.tenant_id))
        async with opened as conn:
            pending = self._pending.pop(lifecycle_id, None)
            if pending is not None:
                await self._insert_lifecycle(conn, lifecycle_id, *pending)
            await conn.execute(text(f"SET LOCAL ROLE {role}"))
            yield conn

    async def lifecycle_target(self, lifecycle_id: str) -> str:
        pending = self._pending.get(lifecycle_id)
        if pending is not None:
            return from_uuid(pending[1], "ten")
        async with self.rooted() as conn:
            tenant = (
                await conn.execute(
                    text("SELECT target_tenant_id FROM oaf.lifecycle_ops WHERE id = :id"),
                    {"id": uuid.UUID(lifecycle_id)},
                )
            ).scalar_one()
        return from_uuid(tenant, "ten")

    async def lifecycle_key_state(self, lifecycle_id: str) -> str | None:
        async with self.rooted() as conn:
            return (
                await conn.execute(
                    text("SELECT key_state FROM oaf.lifecycle_ops WHERE id = :id"),
                    {"id": uuid.UUID(lifecycle_id)},
                )
            ).scalar_one_or_none()

    async def active_master_key(self) -> str:
        async with self.rooted() as conn:
            return str(
                (
                    await conn.execute(text("SELECT active_key_id FROM m03_vault.vault_state"))
                ).scalar_one()
            )

    async def tenant_key_versions(self, tenant: str) -> list[int]:
        async with self.rooted() as conn:
            rows = await conn.execute(
                text(
                    "SELECT key_version FROM m03_vault.tenant_keys WHERE tenant_id = :t "
                    "ORDER BY key_version"
                ),
                {"t": _ten(tenant)},
            )
            return [r[0] for r in rows]

    async def tenant_key_opens(self, tenant: str) -> bool:
        async with self.rooted() as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT k.key_version, k.master_key_id, k.wrapped_dek "
                        "FROM m03_vault.tenant_key_state s JOIN m03_vault.tenant_keys k "
                        "ON k.tenant_id = s.tenant_id AND k.key_version = s.current_key_version "
                        "WHERE s.tenant_id = :t"
                    ),
                    {"t": _ten(tenant)},
                )
            ).first()
        if row is None:
            return False
        try:
            self.master.unwrap(
                row.master_key_id,
                bytes(row.wrapped_dek),
                crypto.tenant_key_aad(str(_ten(tenant)), row.key_version),
            )
        except crypto.Unopenable:
            return False
        return True

    async def tenant_key_master_ids(self) -> dict[tuple[str, int], str]:
        async with self.rooted() as conn:
            rows = await conn.execute(
                text("SELECT tenant_id, key_version, master_key_id FROM m03_vault.tenant_keys")
            )
            return {(from_uuid(r[0], "ten"), r[1]): r[2] for r in rows}

    async def installation_key_master_ids(self) -> dict[int, str]:
        async with self.rooted() as conn:
            rows = await conn.execute(
                text("SELECT key_version, master_key_id FROM m03_vault.installation_keys")
            )
            return {r[0]: r[1] for r in rows}

    async def installation_secret_versions(self) -> dict[str, int]:
        async with self.rooted() as conn:
            rows = await conn.execute(
                text("SELECT id, key_version FROM m03_vault.installation_secrets")
            )
            return {str(r[0]): r[1] for r in rows}

    async def _rewrite_current_wrap(self, tenant: str, wrapped: bytes) -> None:
        """Overwrite the tenant's current wrapped key, leaving ``master_key_id`` as it was."""
        async with self.rooted() as conn:
            await conn.execute(
                text(
                    "UPDATE m03_vault.tenant_keys k SET wrapped_dek = :w "
                    "FROM m03_vault.tenant_key_state s "
                    "WHERE s.tenant_id = k.tenant_id AND k.key_version = s.current_key_version "
                    "AND k.tenant_id = :t"
                ),
                {"w": wrapped, "t": _ten(tenant)},
            )

    async def damage_tenant_key(self, tenant: str) -> None:
        """Bytes that are not a wrap at all: right length, opens under no key."""
        await self._rewrite_current_wrap(tenant, secrets.token_bytes(60))

    async def plant_kms_blob_from_other_key(self, tenant: str) -> None:
        """A well-formed wrap of the tenant's own data key, made under a master key other than
        the one its row names.

        This harness's store is the key file, not a KMS, so what is planted is the local shape of
        the same fault: the blob is genuine and opens under *its* key, and the row says another.
        The rotation must report it damaged and leave it, not re-wrap it. The KMS adapter's own
        key-id comparison, which refuses such a blob before decrypting, is
        ``tests/test_m03_master.py``'s.
        """
        async with self.rooted() as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT k.key_version, k.master_key_id, k.wrapped_dek "
                        "FROM m03_vault.tenant_key_state s JOIN m03_vault.tenant_keys k "
                        "ON k.tenant_id = s.tenant_id AND k.key_version = s.current_key_version "
                        "WHERE s.tenant_id = :t"
                    ),
                    {"t": _ten(tenant)},
                )
            ).one()
        aad = crypto.tenant_key_aad(str(_ten(tenant)), row.key_version)
        data_key = self.master.unwrap(row.master_key_id, bytes(row.wrapped_dek), aad)
        other = self.master.create_key()
        await self._rewrite_current_wrap(tenant, self.master.wrap(other, data_key, aad))

    async def ciphertext_of(self, tenant: str, secret_id: str) -> object:
        async with self.rooted() as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT key_version, nonce, ciphertext FROM m03_vault.secrets "
                        "WHERE tenant_id = :t AND id = :id"
                    ),
                    {"t": _ten(tenant), "id": to_uuid(secret_id, "sec")},
                )
            ).one()
            return (row.key_version, bytes(row.nonce), bytes(row.ciphertext))

    async def put_ciphertext(self, tenant: str, secret_id: str, blob: object) -> None:
        version, nonce, ciphertext = blob  # type: ignore[misc]
        async with self.rooted() as conn:
            await conn.execute(
                text(
                    "UPDATE m03_vault.secrets SET key_version = :v, nonce = :n, ciphertext = :c "
                    "WHERE tenant_id = :t AND id = :id"
                ),
                {
                    "v": version,
                    "n": nonce,
                    "c": ciphertext,
                    "t": _ten(tenant),
                    "id": to_uuid(secret_id, "sec"),
                },
            )

    def reads(self) -> list[SecretRead]:
        """``secret_access_log`` (tenant reads) and the installation reads, in time order.

        Synchronous, as the suite calls it: a plain connection of the administrator."""
        with admin(self.database) as conn:
            rows = conn.execute(
                "SELECT tenant_id, secret_id, service_identity, run_id, reason, at "
                "FROM m03_vault.secret_access_log ORDER BY at, id"
            ).fetchall()
        tenant_reads = [
            (
                at,
                SecretRead(
                    tenant=from_uuid(tenant, "ten"),
                    secret=from_uuid(secret, "sec"),
                    service=service,
                    run=None if run is None else from_uuid(run, "run"),
                    reason=reason,
                ),
            )
            for tenant, secret, service, run, reason, at in rows
        ]
        installation = [
            (
                e.at,
                SecretRead(
                    tenant=None,
                    secret=e.target_id,
                    service=str((e.after or {}).get("service")),
                    run=None,
                    reason=str((e.after or {}).get("purpose")),
                ),
            )
            for e in self.audit_log
            if e.action == "vault.installation_secret.read"
        ]
        return [r for _, r in sorted(tenant_reads + installation, key=lambda pair: pair[0])]

    def audit(self) -> list[AuditEntry]:
        return list(self.audit_log)

    def events(self) -> list[Event]:
        with admin(self.database) as conn:
            rows = conn.execute(
                "SELECT id, tenant_id, type, actor_kind, actor_id, payload, created_at "
                "FROM m03_vault.outbox ORDER BY seq"
            ).fetchall()
        return [
            Event(
                id=from_uuid(event_id, "evt"),
                # An installation-scope event (A111-A122) carries no tenant.
                scope="tenant" if tenant is not None else "installation",
                tenant_id=None if tenant is None else from_uuid(tenant, "ten"),
                type=type_,
                time=created_at,
                actor=Actor(kind=actor_kind, id=actor_id),
                payload=payload,
            )
            for event_id, tenant, type_, actor_kind, actor_id, payload, created_at in rows
        ]

    # --- phase 2: a run's reach and file links (oaf-api#28) ---------------------------------------

    async def bind_to_run(
        self, run: TenantContext, connection_id: str, secret_id: str, *, enters_box: bool = False
    ) -> None:
        self.reach.connections.setdefault(run.actor.id, set()).add(connection_id)
        self.reach.connection_rows[(run.tenant_id, connection_id)] = (secret_id, enters_box)

    async def pin_mcp_server(
        self, run: TenantContext, server_id: str, secret_id: str, *, host_allowed: bool = True
    ) -> None:
        self.reach.mcp_servers[server_id] = [run.tenant_id, secret_id, host_allowed, False]
        self.reach.mcp_pins.setdefault((run.tenant_id, run.actor.id), set()).add(server_id)

    async def withdraw_mcp_server(self, server_id: str) -> None:
        self.reach.mcp_servers[server_id][3] = True

    async def remove_mcp_host(self, server_id: str) -> None:
        self.reach.mcp_servers[server_id][2] = False

    async def pin_provider(self, run: TenantContext, provider_id: str, secret_id: str) -> None:
        self.reach.providers.setdefault(run.actor.id, set()).add(provider_id)
        self.reach.handles[(run.tenant_id, provider_id)] = secret_id

    # --- phase 3: minted tokens and the installation root (oaf-api#40) ----------------------------

    def root_signing(self) -> PostgresVault:
        return self.real

    async def clock(self) -> datetime:
        return self.now

    async def break_connection(self, connection_id: str) -> None:
        self.reach.broken.add(connection_id)

    async def minted_tokens(self, run_id: str) -> list[tuple[int, datetime, datetime | None]]:
        """The run's ``minted_tokens`` rows, read as the cluster administrator."""
        async with self.rooted() as conn:
            rows = await conn.execute(
                text(
                    "SELECT key_version, expires_at, revoked_at FROM m03_vault.minted_tokens "
                    "WHERE run_id = :r ORDER BY issued_at, id"
                ),
                {"r": to_uuid(run_id, "run")},
            )
            return [(r.key_version, r.expires_at, r.revoked_at) for r in rows]

    async def provider_key(self, tenant: str, provider_id: str) -> str:
        admin = await self.context(tenant, "session", "admin")
        value = SecretValue(kind="api_key", fields={"api_key": SecretStr(PLANT)})
        meta = await self.for_module("M4").create_provider_key_secret(admin, provider_id, value)
        return meta.id

    async def file_link(
        self, tenant: str, method: Literal["GET", "PUT"]
    ) -> tuple[TenantContext, str]:
        issuer = await self.context(tenant, "session", "admin")
        file_id = new_id("fil")
        if method == "GET":
            await self.vault.create_file_key(issuer, file_id)
        async with self.rooted() as conn:
            credential_id = (
                await conn.execute(
                    text("SELECT credential_id FROM oaf.credentials WHERE hash = :h"),
                    {"h": issuer.credential_hash.get_secret_value()},
                )
            ).scalar_one()
            # A93, as M18's oaf.redeem_file_link calls it; the administrator stands in for its
            # owner, which is the only role granted it.
            bearer = (
                await conn.execute(
                    text(
                        "SELECT credential FROM oaf.mint_file_link_credential(:t, :l, :i, :f, :m, "
                        "now() + interval '15 minutes')"
                    ),
                    {
                        "t": _ten(tenant),
                        "l": uuid.uuid4(),
                        "i": credential_id,
                        "f": to_uuid(file_id, "fil"),
                        "m": method,
                    },
                )
            ).scalar_one()
        link = TenantContext(
            tenant_id=tenant,
            actor=issuer.actor,
            credential="file_link",
            credential_hash=SecretStr(hashlib.sha256(bearer.encode()).hexdigest()),
            source="file_link",
            request_id=new_id("req"),
        )
        return link, file_id

    async def rows_as(self, ctx: TenantContext, statement: str) -> list[tuple[Any, ...]]:
        """``statement`` as ``oaf_app`` under ``ctx``'s scope; ``DbRefused`` when the database
        refuses it (a missing privilege)."""
        try:
            opened = _first(scope_transaction(self.app, ctx.credential_hash, ctx.tenant_id))
            async with opened as conn:
                return [tuple(r) for r in await conn.execute(text(statement))]
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) == "42501":
                raise DbRefused(type(exc.orig).__name__) from None
            raise

    # --- M03VaultRealHarness ---------------------------------------------------------------------

    async def role_can_execute(self, role: str, function: str) -> bool:
        async with self.rooted() as conn:
            return bool(
                (
                    await conn.execute(
                        text("SELECT has_function_privilege(:r, :f, 'EXECUTE')"),
                        {"r": role, "f": function},
                    )
                ).scalar_one()
            )

    async def role_can_select(self, role: str, table: str) -> bool:
        async with self.rooted() as conn:
            return bool(
                (
                    await conn.execute(
                        text("SELECT has_table_privilege(:r, :t, 'SELECT')"),
                        {"r": role, "t": table},
                    )
                ).scalar_one()
            )

    async def role_summary(self, role: str) -> dict[str, Any]:
        """``attributes``, ``member_of``, ``members``, ``owns`` and ``privileges`` of a role.

        A privilege reads ``"<PRIVILEGE> <schema>.<relation>"`` for a table-level grant,
        ``"<PRIVILEGE> (<column>) <schema>.<relation>"`` for a column grant,
        ``"EXECUTE <schema>.<function>(<argument types>)"`` and ``"USAGE <schema>"``; only what
        the role holds directly, never through PUBLIC."""
        async with self.rooted() as conn:
            attrs = (
                await conn.execute(
                    text(
                        "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole "
                        "FROM pg_roles WHERE rolname = :r"
                    ),
                    {"r": role},
                )
            ).one()
            names = ("LOGIN", "SUPERUSER", "BYPASSRLS", "CREATEDB", "CREATEROLE")
            attributes = [n if on else f"NO{n}" for n, on in zip(names, attrs, strict=True)]

            async def column(statement: str) -> list[str]:
                rows = await conn.execute(text(statement), {"r": role})
                return sorted(str(r[0]) for r in rows)

            member_of = await column(
                "SELECT g.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid "
                "JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = :r"
            )
            members = await column(
                "SELECT u.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid "
                "JOIN pg_roles u ON u.oid = m.member WHERE g.rolname = :r"
            )
            owns = await column(
                "SELECT n.nspname || '.' || c.relname FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE pg_get_userbyid(c.relowner) = :r AND c.relkind IN ('r', 'p', 'v', 'S')"
            )
            tables = await column(
                "SELECT privilege_type || ' ' || table_schema || '.' || table_name "
                "FROM information_schema.role_table_grants WHERE grantee = :r"
            )
            columns = await column(
                "SELECT privilege_type || ' (' || column_name || ') ' || table_schema || '.' || "
                "table_name FROM information_schema.column_privileges c WHERE grantee = :r "
                "AND NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants t "
                "WHERE t.grantee = c.grantee AND t.table_schema = c.table_schema "
                "AND t.table_name = c.table_name AND t.privilege_type = c.privilege_type)"
            )
            functions = await column(
                "SELECT 'EXECUTE ' || n.nspname || '.' || p.proname || '(' || "
                "oidvectortypes(p.proargtypes) || ')' FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace, "
                "aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a "
                "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = :r) "
                "AND a.privilege_type = 'EXECUTE'"
            )
            schemas = await column(
                "SELECT 'USAGE ' || n.nspname FROM pg_namespace n, "
                "aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a "
                "WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = :r) "
                "AND a.privilege_type = 'USAGE'"
            )
        return {
            "attributes": attributes,
            "member_of": member_of,
            "members": members,
            "owns": owns,
            "privileges": sorted({*tables, *columns, *functions, *schemas}),
        }

    async def m03_functions(self) -> list[str]:
        """Every function in ``m03_vault``, and the ``oaf`` ones whose semantic owner is M3.

        ``oaf.enqueue_signup_key_job`` (A106) is **not** one of them, though it was listed here
        before it existed. Its owner is M1's minting role and it writes one ``oaf.jobs`` row; the
        contracts README gives it ``oaf_auth`` (sign-up) and ``oaf_tenancy`` (restore) as its only
        callers, and the manifest has pinned it that way since it was written. It reaches no vault
        table and no key.

        That matters because ``test_oaf_auth_has_no_grant_on_any_m03_function`` (T11) ranges over
        this list, and sign-up *must* enqueue its own job inside its own transaction — A106 accepts
        a lifecycle row of the current transaction only, so nothing else can do it for ``oaf-auth``.
        Counting A106 here made T11 and the manifest assert opposite things. What T11 is for is that
        ``oaf-auth`` can reach no master key and no secret: M3's own two sign-up definers, A107 and
        A108, are executable by ``oaf_vault_service`` alone, both are in this list, and
        ``test_create_signup_tenant_key_executable_only_by_vault_service_login`` refuses
        ``oaf_auth`` on A107 by name.
        """
        async with self.rooted() as conn:
            rows = await conn.execute(
                text(
                    "SELECT n.nspname || '.' || p.proname || '(' || "
                    "oidvectortypes(p.proargtypes) || ')' FROM pg_proc p "
                    "JOIN pg_namespace n ON n.oid = p.pronamespace "
                    "WHERE n.nspname = 'm03_vault' OR (n.nspname = 'oaf' AND p.proname IN "
                    "('read_installation_secret', 'read_installation_key', "
                    "'write_installation_secret')) ORDER BY 1"
                )
            )
            return [r[0] for r in rows]

    async def captured_logs(self) -> str:
        return self.logs.stream.getvalue()

    async def key_volume_files(self) -> list[str]:
        return sorted(p.name for p in self.key_dir.iterdir()) if self.key_dir.exists() else []

    async def key_volume_mode(self, path: str) -> int:
        return (self.key_dir / path).stat().st_mode & 0o777

    async def craft_sealed_backup(self, key_id: str, passphrase: SecretStr) -> bytes:
        """A well-formed sealed backup naming ``key_id`` (any string) over random key bytes."""
        return seal_backup(key_id, crypto.new_data_key(), passphrase)

    async def forget_master_keys(self) -> None:
        """The master-key rows and key files gone, every secret and key row kept, as after a
        partial restore."""
        async with self.rooted() as conn:
            ids = [
                r[0] for r in await conn.execute(text("SELECT key_id FROM m03_vault.master_keys"))
            ]
            await conn.execute(text("DELETE FROM m03_vault.master_keys"))
        for key_id in ids:
            self.master.destroy(key_id)

    async def remove_key_file_and_reboot(self) -> str:
        key_id = await self.active_master_key()
        self.master.destroy(key_id)
        self.real = await self.boot()
        return key_id

    def __getattr__(self, name: str) -> Any:
        # The suite's remaining steps (rotation, backup, sign-up, health) are Task 18's.
        if name.startswith("_"):
            raise AttributeError(name)

        async def not_yet(*_: object, **__: object) -> Any:
            raise NotImplementedError(f"{name}: {TASK_18}")

        return not_yet


@asynccontextmanager
async def _first(cm: Any) -> AsyncIterator[AsyncConnection]:
    async with cm as (conn, _kind):
        yield conn


def _admin_identity() -> tuple[str, str]:
    from sqlalchemy.engine import make_url

    url = make_url(ADMIN_URL)
    return url.username or "postgres", url.password or ""
