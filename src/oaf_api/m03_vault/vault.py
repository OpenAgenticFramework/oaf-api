# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``PostgresVault``: M03's phase 1 core in ``oaf-api`` (Task 17).

What it holds and where:

* Tenant secrets and keys, under the caller's credential: every transaction opens through the
  kernel's ``scoped_transaction`` as ``oaf_app``, so row-level security on ``oaf.current_tenant()``
  is the wall; the credential kind is checked first (contract M03 section 2's table).
* Another tenant's key (ruling R21): inside M2's own transaction, which M2 hands in with
  ``joined(conn)``; the target tenant comes only from the lifecycle row, through the definers.
* Installation secrets and sealed values: wrapped keys and ciphertexts are read through
  ``oaf.read_installation_key`` and ``oaf.read_installation_secret`` under M13's service login
  ``oaf_notify`` (never ``oaf_app``, minor m8); writes go through ``oaf.write_installation_secret``.
  A process that holds no ``oaf_notify`` login builds the vault with ``notify=None``, and every
  installation-secret read and sealed value answers ``vault.unavailable``.
* Audit: every entry goes to the sink with the context it was made under. An entry made inside
  M2's handed-in transaction is written on that transaction (see ``_record``), so the key change
  and its record commit or roll back together.
* The master key: a ``MasterKeyStore``. At start the active key named in ``vault_state`` must be
  present; if it is not, the vault **fails closed** — every call is ``vault.unavailable`` — and it
  never creates a key (ADR 0016 point 10).

No method returns a stored value except ``use_secret`` (through ``for_module``) and the installation
reader; no value, key or ciphertext is put in a message, an error, an audit entry or an event.
Every value handled is remembered by the process's log masking filter.

``rotate_tenant_key`` is here (oaf-api#348): the tenant's own version move under its credential,
then the re-encryption pass and the gated delete through A158-A160.

Not here: master-key creation, the sealed backup and its confirmation, and ``vault_health``
(``lifecycle.MasterKeys``, oaf-api#118); the sign-up key path (``key_worker``) and the internal
listener (``internal``); the master and installation rotations and the destroy gate (oaf-api#119,
oaf-api#137).
"""

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime
from typing import Any, Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, Target, TargetRef
from oaf_kernel.contracts.m03_vault import (
    FileKey,
    FileKeyHandle,
    MintedCredential,
    RotationProgress,
    SecretKind,
    SecretMeta,
    SecretValue,
)
from oaf_kernel.contracts.m05_tools import ConnectionInfo, MintSpec
from oaf_kernel.db.scope import (
    maintenance_transaction,
    no_tenant_transaction,
    scoped_transaction,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from oaf_kernel.time import utcnow
from pydantic import SecretBytes, SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from uuid6 import uuid7

from oaf_api.m03_vault import crypto, masking, minting
from oaf_api.m03_vault.errors import (
    database_error,
    key_file_detail,
    raised_code,
    vault_error,
)
from oaf_api.m03_vault.master import MasterKeyStore, valid_key_id
from oaf_api.m03_vault.root_key import (
    AUDITED_IN_FULL,
    MAX_DIGEST,
    MIN_DIGEST,
    ROOT_PURPOSE,
    ROOT_SCOPE,
    RootKey,
)

logger = logging.getLogger(__name__)

ALLOWED_MODULES = frozenset({"M4", "M5", "M11", "M12", "M13"})
SECRETS_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})
USE_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "job"})
#: ``replace_secret_value``'s: the public kinds, and a ``job`` where M1 admits ``secret.replace``
#: of that one secret (the OAuth callback's and refresh's token store, M05 R6 and R28).
_REPLACE_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "job"})
#: ``credential_for_broker_provider`` alone (ruling R22). A run's own credential and nothing else:
#: the operation exists because the broker holds that credential and no other.
BROKER_KINDS: frozenset[CredentialKind] = frozenset({"run"})
#: The audit label of a connection secret read for the broker (``credential_for_broker``, S10-3).
#: M10 is the module that adds the secret on the way out, and it is **not** in ``ALLOWED_MODULES``:
#: no in-process module can ask for a secret under this label, because the one path that uses it
#: passes it explicitly, after the run's scope has admitted the connection.
BROKER_MODULE = "M10"
#: The reason every such read is audited with (contract M03, ``credential_for_broker``).
BROKER_REASON = "broker"
#: The reason an injected read is audited with (``injection_for_run``, way 3).
INJECTION_REASON = "injection"
#: ``FileKeys.*`` (contract M03 section 2), less ``delegation``: since oaf-api#126 a delegation
#: sees no tenant key, so a file key could be neither wrapped nor opened under one (the ruling is
#: in ``0017_file_keys``). ``file_link`` is not here either: it reaches its one file only through
#: A99 (unwrap) and, for a ``PUT`` link, A103 (create).
FILE_KEY_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "run", "job"})
#: How many file keys the rotation's re-wrap pass reads at a time; each is stored in its own
#: transaction, as a secret is.
FILE_KEY_REWRAP_BATCH = 100
# ``file_link_key``: M18's link-signing key (oaf-api#29, P2-G13), one value per installation.
SEAL_PURPOSES = frozenset({"totp_seed", "email_link", "file_link_key"})
#: The owners of sealed installation values that report what they still hold (M03 OQ 7).
SEALED_VALUE_OWNERS = frozenset({"m01", "m13"})
#: The largest count A123 accepts: its digit check admits at most 15 digits.
_MAX_SEALED_COUNT = 10**15 - 1
DATA_KEY_TTL_S = 60.0  # P1 Ruling 6
ENCRYPTION_BLOCK = 1000  # ADR 0016 point 1: counts reserved per block
ENCRYPTION_WARN = 2**31  # well before the 2^32 random-nonce limit of AES-GCM
_SEALED_HEADER = 4
_PURPOSE = re.compile(r"[a-z][a-z0-9_]{0,62}")  # installation_secrets.purpose's CHECK

#: M4's provider keys (contract M03 section 2, *the M4 door*; oaf-api#188). A secret of this purpose
#: is **not there** for any public operation and for any module but M4: list skips it, and get,
#: update, replace, delete and ``use_secret`` answer ``vault.secret_not_found`` — the same answer as
#: an id that does not exist, so a hidden key has no oracle.
PROVIDER_KEY_PURPOSE = "provider_key"
#: The name every provider key takes, and a prefix the public create path refuses outright, so a
#: caller cannot occupy a name the door needs or make a row that looks like one.
PROVIDER_NAME_PREFIX = "provider:"
#: The one module the door admits. Any other gets ``vault.service_not_allowed`` on the door itself,
#: which is a different answer from ``use_secret``'s on purpose: asking for the door is a
#: programming error worth naming, while reading a key you may not see must not confirm it exists.
PROVIDER_KEY_MODULE = "M4"
#: Appended to every public statement's WHERE. One predicate rather than a branch per operation, so
#: "hidden from the public path" and "not found" are the same fact and cannot drift apart. The
#: public path sees ``general`` secrets only (contract M03 section 3): a ``provider_key`` is M4's
#: and a ``webhook_signing`` secret M11's, each managed through its own module (oaf-api#433).
_PUBLIC_ONLY = "AND purpose = 'general'"
#: M13's chat adapter tokens (contract M03 section 2 ``ChatAdapterSecrets``, P4S-31; oaf-api#63).
#: Hidden exactly as a provider key is: absent for every public operation, and for ``use_secret``
#: under any module but M13. The name is the door's (``chat_adapter:<adapter>``), a prefix the
#: public create path refuses, so nobody can squat the name the door needs.
CHAT_ADAPTER_PURPOSE = "chat_adapter"
CHAT_ADAPTER_NAME_PREFIX = "chat_adapter:"
CHAT_ADAPTER_MODULE = "M13"
#: The reason a chat token read under a run is logged with (contract M13 section 3).
CHAT_DELIVERY_REASON = "chat_delivery"
CHAT_ADAPTERS = frozenset({"mattermost"})
#: M11's inbound webhook signing secrets (ruling R24, oaf-api#429): created, replaced and deleted
#: only through ``WebhookSecrets``, and read only by A91 for ``verify_webhook_signature``.
WEBHOOK_PURPOSE = "webhook_signing"
#: The predicate of M11's two handle operations: one ``webhook_signing`` secret **bound to the
#: endpoint the request names** and nothing else, so a general secret's, a provider key's or another
#: endpoint's handle answers ``vault.secret_not_found`` (``:endpoint`` is bound by the caller).
_WEBHOOK_ONLY = f"AND purpose = '{WEBHOOK_PURPOSE}' AND bound_ref = :endpoint"
#: How many rows A158 is asked for at a time. It bounds the cursor, not a transaction: each row is
#: still re-encrypted in a transaction of its own.
TENANT_REENCRYPT_BATCH = 100
#: Sweeps of the re-encryption pass before the old version is left in place and reported. A sweep
#: after the first runs only when the delete was refused and the sweep before it stored something.
TENANT_REENCRYPT_SWEEPS = 3
# ADR 0016 point 3b: every wrap reads the active key under this lock, in its own transaction.
LOCK_ACTIVE_KEY_SQL = "SELECT active_key_id FROM m03_vault.vault_state WHERE id = 1 FOR SHARE"

AuditSink = Callable[[AuditEntry], Awaitable[None]]
#: The vault's own sink: the entry and the context it was made under (``None`` for the system).
#: M13's tenant stream needs the caller's context to write an entry at all, so the vault hands it
#: on rather than leaving the sink to guess it from whatever scope happens to be bound.
VaultAuditSink = Callable[[TenantContext | None, AuditEntry], Awaitable[None]]

# M2's transaction, when M2 hands it in (ruling R21: the lifecycle row is in it).
_joined: ContextVar[AsyncConnection | None] = ContextVar("oaf_m03_joined", default=None)


def _where_the_key_should_be(master: MasterKeyStore, key_id: str) -> str:
    """Where the locked-vault log tells the operator to look, for the key that did not load.

    ``MasterKeyStore.key_file`` answers ``None`` for **two** unrelated reasons -- there is no file
    because the key lives in a KMS, and there is no file because the id is not a key id -- and its
    own docstring says so. Reading that one ``None`` as "the KMS" sends an operator who runs the
    local backend to a KMS they do not use, which is the kind of misdirection oaf-api#237 exists to
    remove. So the two are separated here by the same predicate the local store itself uses.
    """
    named = master.key_file(key_id)
    if named is not None:
        return named
    if not valid_key_id(key_id):
        return "nowhere: the stored active key id is not a key id"
    return "the KMS"


def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
    if ctx.credential not in kinds:
        raise vault_error("auth.credential_kind_not_accepted")


def who_acts(ctx: TenantContext | None, system: str = "oaf-api") -> tuple[Actor, Any, str]:
    if ctx is None:
        return Actor(kind="system", id=system), "system", new_id("req")
    return ctx.actor, ctx.source, ctx.request_id


def _refuse_reserved_name(name: str) -> None:
    """``request.validation`` for a name in the door's reserved space.

    Called by **every** public path that sets a name, not only create. A rename was the hole: with
    the check on create alone, a tenant admin could make an ordinary secret and rename it to
    ``provider:<prv_id>``, which did two things. It **squatted** the name, so M4's door then failed
    with ``vault.secret_name_taken`` and that provider could never store a key; and because the
    table is ``UNIQUE (tenant_id, name)``, the rename's own answer told the caller whether a key for
    that provider already existed — an existence oracle built out of a uniqueness constraint.

    Both were reproduced before this was written, and both now answer ``request.validation``
    whether or not the key exists, which is what makes the oracle silent as well as closed.
    """
    if name.startswith((PROVIDER_NAME_PREFIX, CHAT_ADAPTER_NAME_PREFIX)):
        raise ApiError("request.validation", status=400, details={"field": "name"})


def _tenant(ctx: TenantContext) -> uuid.UUID:
    return to_uuid(ctx.tenant_id, "ten")


def _one_field(value: SecretValue) -> None:
    """A webhook signing secret is one opaque value, the HMAC key. Any other shape could never
    verify, so it is refused before anything is stored (review round 2 of oaf-api#429)."""
    if len(value.fields) != 1:
        raise ApiError("vault.invalid_secret_value", status=400, details={"field": "value"})


def _endpoint_text(endpoint_id: str) -> str:
    """M11's endpoint id as the canonical UUID text ``bound_ref`` holds. Anything else names no
    endpoint, so it is the answer a missing secret gets."""
    try:
        return str(uuid.UUID(endpoint_id))
    except (ValueError, TypeError, AttributeError):
        raise vault_error("vault.secret_not_found") from None


def _secret_uuid(secret_id: str) -> uuid.UUID:
    try:
        return to_uuid(secret_id, "sec")
    except ApiError:
        # A malformed id names no secret this tenant has: the same answer as a missing one.
        raise vault_error("vault.secret_not_found") from None


def _lifecycle_uuid(lifecycle_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(lifecycle_id)
    except (ValueError, TypeError, AttributeError):
        raise vault_error("vault.lifecycle_row_invalid") from None


def _remember(fields: Mapping[str, str]) -> None:
    for value in fields.values():
        masking.remember(value)


def _remember_key(key: bytes) -> None:
    """A file's data key is bytes, and ``remember`` takes text: the forms a key would be written in
    by mistake are remembered instead -- base64 (both alphabets), hex, and the bytes' own
    ``repr``, which is what ``%r``, ``%s`` and ``str()`` of the bytes all write."""
    masking.remember(repr(key))
    masking.remember(base64.b64encode(key).decode())
    masking.remember(base64.urlsafe_b64encode(key).decode())
    masking.remember(key.hex())


def _file_uuid(file_id: str) -> uuid.UUID:
    try:
        return to_uuid(file_id, "fil")
    except ApiError:
        # A malformed id names no file this tenant has a key for: the same answer as a missing one.
        raise vault_error("vault.file_key_not_found") from None


def _meta(row: Any) -> SecretMeta:
    return SecretMeta(
        id=from_uuid(row.id, "sec"),
        name=row.name,
        kind=row.kind,
        description=row.description,
        created_by=row.created_by,
        created_at=row.created_at,
        last_used_at=row.last_used_at,
        last_rotated_at=row.last_rotated_at,
    )


_META_COLUMNS = "id, name, kind, description, created_by, created_at, last_used_at, last_rotated_at"


class JobSecretAuthorizer(Protocol):
    """M1's ``authorize``, the one call M3 makes for a ``job`` credential's secret reach."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...


class RunScopeReads(Protocol):
    """What M3 calls of M1 for the broker's provider key (ruling R37): one read, by contract.

    Declared here and implemented by M1 because rule 4 forbids this module reading M1's
    run-scope table -- in SQL and by importing M1's code. The same seam M1 uses for M2's two
    reads. ``run_scope`` refuses a ``run_id`` that is not the credential's own subject, so the
    refusal that matters is M1's and not a comparison this module could get wrong.
    """

    async def run_scope(self, ctx: TenantContext, run_id: str) -> RunScope: ...


class ProviderSecretHandles(Protocol):
    """What M3 calls of M4: the handle of a provider's key secret, or ``None`` when it has none.

    M4 owns which secret a provider's key is in; this module owns the secret. Reading M4's own
    provider row from here would be the same rule-4 violation as reading M1's.
    """

    async def get_provider_secret_handle(
        self, ctx: TenantContext, provider_id: str
    ) -> str | None: ...


class ConnectionHandles(Protocol):
    """What M3 calls of M5 for the broker's connection secret (S10-3): one read, by contract.

    ``M05.get_connection`` under the run's own credential: M5 checks ``connection.use``, which M1
    admits only for a connection in the run's ``bound_connection_ids``, and answers the connection's
    vault handle -- never a value. M3 owns the secret and M5 owns which secret a connection is in,
    so reading M5's table from here would be the same rule-4 violation as reading M1's.
    """

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo: ...

    async def record_first_use(
        self, ctx: TenantContext, connection_id: str, assignment_id: str
    ) -> None:
        """M05's last check before a restricted connection's value is released
        (OpenAgenticFramework#671): this assignment instance still stands, and its first use is
        recorded. ``connection.not_assigned`` when it does not."""
        ...


class McpSecretTarget(Protocol):
    """M5's answer for a pinned MCP server's secret: the connection whose secret the route
    injects, and the one host the broker sends it to (the host of the server's registered
    endpoint, ``url_host(base_url)`` of the route M5 answers)."""

    @property
    def connection(self) -> ConnectionInfo: ...

    @property
    def host(self) -> str: ...


class McpSecretConnections(Protocol):
    """What M3 calls of M5 for a pinned MCP server's secret (oaf-kernel#192): one read.

    M5 answers the connection whose secret the server's broker route injects and the host that
    route sends to, under the run's own credential, checked on every call: the server is the run's
    tenant's, not deleted, pinned by the run's version, and the connection's ``secret_hosts`` holds
    the server's current host (R29). ``None`` for anything else. M3 never reads M5's tables
    (rule 4).

    **The host the broker was routed to is the server's current host.** The broker's request names
    only the server (``BrokerCredential`` has no host), so the binding rests on M5's rule that a
    registered server's endpoint and connection never change under its id (M5's own migration
    refuses the change from every role), and a re-registered endpoint is a new id, which no run
    pins."""

    async def secret_connection(
        self, ctx: TenantContext, server_id: str
    ) -> McpSecretTarget | None: ...


def _admits_host(target: McpSecretTarget) -> bool:
    """R29 at M3, whatever M5 answered: the host is one of the connection's ``secret_hosts``."""
    return target.host in tuple(target.connection.secret_hosts or ())


def locked_key_file_detail(master: MasterKeyStore, active_key_id: str | None) -> dict[str, str]:
    """Which master-key file a locked vault could not use, for the refusal every call then gets.

    The fail-closed boot check (ADR 0016 point 10) learns only that ``has_key`` said no -- it
    swallows the ``Unopenable`` -- so ``vault.unavailable`` used to reach the operator with nothing
    in it at all, and the file they had made unreadable was never named anywhere (oaf-api#237).
    The name comes from the active key id, so it is the file the vault needed whether that file is
    absent, unreadable or not a key. Nothing is read here: loading it is what failed.

    Empty where there is no file to name: an install with no active key yet, and a KMS key.
    """
    if active_key_id is None:
        return {}
    name = master.key_file(active_key_id)
    return {"key_file": name} if name else {}


class PostgresVault:
    """Implements ``Secrets``, ``TenantKeys`` (``create_tenant_key``, ``destroy_tenant_keys``,
    ``create_tenant_key_for``, ``destroy_tenant_keys_for``) and ``InstallationSecrets``
    (``store_installation_secret``, ``read_installation_secret``, ``seal_installation_value``,
    ``open_installation_value``); ``SecretUse`` through ``for_module``."""

    def __init__(
        self,
        *,
        app: AsyncEngine,
        notify: AsyncEngine | None,
        master: MasterKeyStore,
        audit: VaultAuditSink,
        clock: Callable[[], datetime] = utcnow,
        data_key_ttl_s: float = DATA_KEY_TTL_S,
    ) -> None:
        self._app = app
        self._notify = notify
        self._master = master
        self._audit = audit
        self._clock = clock
        self._ttl = data_key_ttl_s
        self._started = False
        self._key_ok = False
        self.active_key_id: str | None = None
        self.missing_key_id: str | None = None
        # Unwrapped data keys for a short TTL (ADR 0016 point 8), keyed by the wrapped bytes too,
        # so a re-wrapped or replaced row is never served from the cache.
        self._data_keys: dict[tuple[object, ...], tuple[float, bytes]] = {}
        self._reserved: dict[tuple[uuid.UUID, int], int] = {}
        # Bound by ``use_run_credentials``, after M4's and M5's services exist (see there).
        self._identity: RunScopeReads | None = None
        self._providers: ProviderSecretHandles | None = None
        self._connections: ConnectionHandles | None = None
        self._mcp: McpSecretConnections | None = None  # ``use_mcp_secrets`` (oaf-kernel#192)
        # The kinds M3 mints for (``use_mint_recipes``): none in phase 3.
        self._recipes: dict[str, minting.MintRecipe] = {}
        # Bound by ``use_job_secrets`` (oaf-api#43): M1's decision on a ``job`` credential's
        # secret reach, and the spend of a single-use one at the token store.
        self._job_authorizer: JobSecretAuthorizer | None = None
        self._spend: Callable[[AsyncConnection], Awaitable[bool]] | None = None

    # --- boot ------------------------------------------------------------------------------------

    async def start(self) -> None:
        """The fail-closed boot check (ADR 0016 point 10). Never creates a key.

        ``maintenance_transaction`` and not ``no_tenant_transaction``: the read names no tenant,
        and ``recheck_while_keyless`` runs it inside a call that has a credential bound -- the
        broker's ``credential_for_broker_provider`` on the internal listener, under the run's own
        -- where the no-credential door refuses to open. It reads one installation row and writes
        nothing, as ``_installation_key`` below does through the same door."""
        async with maintenance_transaction(self._app) as conn:
            row = (
                await conn.execute(text("SELECT active_key_id FROM m03_vault.vault_state"))
            ).first()
        self.active_key_id = None if row is None else str(row.active_key_id)
        self._key_ok = self.active_key_id is not None and self._master.has_key(self.active_key_id)
        self.missing_key_id = (
            self.active_key_id if self.active_key_id is not None and not self._key_ok else None
        )
        if self.missing_key_id is not None:
            logger.error(
                "vault locked: the active master key %s did not load from %s (absent, unreadable, "
                "or not a key); restore it from its sealed backup",
                self.missing_key_id,
                _where_the_key_should_be(self._master, self.missing_key_id),
            )
        self._started = True

    async def recheck_while_keyless(self) -> None:
        """Re-run the boot check, but only while the install had **no** active master key.

        For a second process over the same key volume (the internal listener, oaf-api#281). The
        first master key is made in the API process, by ``createFirstAdmin``, and that process
        reboots its own vault through ``MasterKeys``' ``key_created``; nothing tells this one. On a
        first boot the internal listener starts before any key exists, so without this its vault
        would stay closed until a restart, and enrolment's seal -- the very next step -- would
        answer ``vault.unavailable``.

        It never opens a vault that found its active key **missing**: that is the restore case of
        ADR 0016 point 10, which stays closed until the operator restores the key and restarts. And
        it never creates anything; it is the same read ``start`` makes.
        """
        if self._key_ok or self.missing_key_id is not None:
            return
        try:
            await self.start()
        except (DBAPIError, OSError) as exc:
            # The vault stays closed and the caller's own check answers ``vault.unavailable``, a
            # code every operation declares, rather than an unmapped 500 for a database blip.
            logger.warning(  # noqa: TRY400 -- the report, without the connection details
                "the vault's boot check could not reach the database (%s); it stays closed",
                type(exc).__name__,
            )

    @property
    def key_file_ok(self) -> bool:
        return self._key_ok

    def _enter(self) -> None:
        if not self._key_ok:
            detail = locked_key_file_detail(self._master, self.active_key_id)
            raise vault_error("vault.unavailable", **detail)

    # --- transactions ----------------------------------------------------------------------------

    @staticmethod
    @asynccontextmanager
    async def joined(conn: AsyncConnection) -> AsyncIterator[None]:
        """M2 hands in its transaction for ``create_tenant_key_for`` / ``destroy_tenant_keys_for``
        (and, inside its own restore or self-deletion, ``create_tenant_key`` and
        ``destroy_tenant_keys``)."""
        token = _joined.set(conn)
        try:
            yield
        finally:
            _joined.reset(token)

    @asynccontextmanager
    async def _tenant_txn(
        self, ctx: TenantContext, *, join: bool = False
    ) -> AsyncIterator[AsyncConnection]:
        """The caller's own scoped transaction. Only the tenant-key operations M2 calls inside its
        restore or self-deletion, and ``replace_secret_value`` inside M5's token store
        (oaf-api#43), use a handed-in transaction (``join=True``), and only when that
        transaction's derived tenant is ``ctx``'s."""
        conn = _joined.get() if join else None
        if conn is None:
            async with scoped_transaction(self._app, ctx) as own:
                yield own
            return
        derived = (await conn.execute(text("SELECT oaf.current_tenant()"))).scalar_one_or_none()
        if derived != _tenant(ctx):
            raise vault_error("auth.forbidden")
        yield conn

    async def _record(
        self,
        ctx: TenantContext | None,
        action: str,
        target_kind: str,
        target_id: str,
        tenant: str | None,
        after: dict[str, object] | None = None,
        *,
        system: str = "oaf-api",
        on: AsyncConnection | None = None,
    ) -> None:
        """One audit entry, through the sink.

        ``on`` is M2's handed-in transaction, for the three tenant-key operations that ran in it
        and record (oaf-api#209; ``destroy_tenant_keys_for`` records nothing, oaf-api#212). It
        is published to M13 for this one call and reset at once -- the shape M2's own
        ``_audit_in`` uses -- so M13 writes the entry on that connection instead of
        committing it in a transaction of its own. Without it, a self-deletion that failed after
        the key step rolled back and still left a committed ``vault.tenant_keys.destroyed``, and a
        restore's ``vault.tenant_key.created`` was written as a separate transaction under a
        tenant that was still deleted. No other operation passes it: their changes have committed
        by the time they record, and publishing a connection they did not use would hand M13 a
        transaction the change was never in.
        """
        actor, source, request_id = who_acts(ctx, system)
        entry = AuditEntry(
            scope="tenant" if tenant is not None else "installation",
            tenant_id=tenant,
            actor=actor,
            source=source,
            action=action,
            target_kind=target_kind,
            target_id=target_id,
            before=None,
            after=after,
            at=self._clock(),
            request_id=request_id,
        )
        if on is None:
            await self._audit(ctx, entry)
            return
        published = current_connection.set(on)
        try:
            await self._audit(ctx, entry)
        finally:
            current_connection.reset(published)

    @staticmethod
    async def _emit(
        conn: AsyncConnection,
        ctx: TenantContext,
        tenant: uuid.UUID,
        type_: str,
        payload: dict[str, object],
    ) -> None:
        """An event in ``m03_vault.outbox``, in the transaction of the change (ruling R10)."""
        await conn.execute(
            text(
                "INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
                "VALUES (:id, :t, :type, :ak, :ai, CAST(:p AS jsonb))"
            ),
            {
                "id": uuid7(),
                "t": tenant,
                "type": type_,
                "ak": ctx.actor.kind,
                "ai": ctx.actor.id,
                "p": json.dumps(payload),
            },
        )

    # --- data keys -------------------------------------------------------------------------------

    def _unwrap_cached(
        self, scope: tuple[object, ...], master_key_id: str, wrapped: bytes, aad: bytes
    ) -> bytes:
        cache_key = (*scope, master_key_id, hashlib.sha256(wrapped).digest())
        now = time.monotonic()
        hit = self._data_keys.get(cache_key)
        if hit is not None and hit[0] > now:
            return hit[1]
        key = self._master.unwrap(master_key_id, wrapped, aad)
        self._data_keys[cache_key] = (now + self._ttl, key)
        if len(self._data_keys) > 10_000:
            self._data_keys = {k: v for k, v in self._data_keys.items() if v[0] > now}
        return key

    def _tenant_dek(
        self, tenant: uuid.UUID, version: int, master_key_id: str, wrapped: bytes
    ) -> bytes:
        return self._unwrap_cached(
            ("tenant", tenant, version),
            master_key_id,
            bytes(wrapped),
            crypto.tenant_key_aad(str(tenant), version),
        )

    async def _current_key(self, conn: AsyncConnection, tenant: uuid.UUID) -> tuple[int, bytes]:
        """The tenant's current key version and data key, with ``tenant_key_state`` locked
        ``FOR SHARE`` against a rotation's version move (contract M03, *Same-tenant writes*).

        Two statements, the lock first, on purpose. As one join locking ``FOR SHARE OF s``, a write
        that waited on a version move re-read the moved ``tenant_key_state`` row but re-checked the
        join against the key row of its *original* snapshot -- the old version -- so the join
        matched nothing and the write failed ``vault.tenant_key_pending`` on a tenant that has a
        key. Read after the lock is granted, the key row comes from a fresh snapshot (READ
        COMMITTED) and is the version the lock now names (oaf-api#348)."""
        version = (
            await conn.execute(
                text(
                    "SELECT current_key_version FROM m03_vault.tenant_key_state "
                    "WHERE tenant_id = :t FOR SHARE"
                ),
                {"t": tenant},
            )
        ).scalar_one_or_none()
        if version is None:
            raise vault_error("vault.tenant_key_pending")
        row = (
            await conn.execute(
                text(
                    "SELECT key_version AS v, master_key_id, wrapped_dek "
                    "FROM m03_vault.tenant_keys WHERE tenant_id = :t AND key_version = :v"
                ),
                {"t": tenant, "v": version},
            )
        ).first()
        if row is None:
            raise vault_error("vault.tenant_key_pending")
        try:
            return row.v, self._tenant_dek(tenant, row.v, row.master_key_id, row.wrapped_dek)
        except crypto.Unopenable as exc:
            # ``from None`` stays: a vault internal must not reach a caller. What the operator can
            # act on -- the key file, when reading it is what failed -- goes on the error instead.
            raise vault_error(
                "platform.internal", row_id=f"tenant_keys/{row.v}", **key_file_detail(exc)
            ) from None

    async def _count_encryption(self, ctx: TenantContext, tenant: uuid.UUID, version: int) -> None:
        """Reserve encryptions in blocks (ADR 0016 point 1), in a transaction of its own so a
        failed write can only over-count, never under-count."""
        key = (tenant, version)
        if self._reserved.get(key, 0) > 0:
            self._reserved[key] -= 1
            return
        async with scoped_transaction(self._app, ctx) as conn:
            total = (
                await conn.execute(
                    text(
                        "UPDATE m03_vault.tenant_keys SET encryptions = encryptions + :n "
                        "WHERE tenant_id = :t AND key_version = :v RETURNING encryptions"
                    ),
                    {"n": ENCRYPTION_BLOCK, "t": tenant, "v": version},
                )
            ).scalar_one_or_none()
        if total is None:
            # The key row is not visible to another transaction yet (it was created in the
            # caller's own, uncommitted one): reserve nothing, so the next write counts again.
            return
        if total >= ENCRYPTION_WARN:
            logger.warning("a tenant key is due for rotation: %d encryptions reserved", total)
        self._reserved[key] = ENCRYPTION_BLOCK - 1

    # --- Secrets ---------------------------------------------------------------------------------

    @staticmethod
    def _check_description(description: str | None) -> None:
        if description is not None and (
            not isinstance(description, str) or len(description) > 2000
        ):
            raise ApiError("request.validation", status=400, details={"field": "description"})

    @staticmethod
    def _check_name(name: str) -> str:
        if not isinstance(name, str) or not 1 <= len(name) <= 200:
            raise ApiError("request.validation", status=400, details={"field": "name"})
        return name

    def _encrypt_secret(
        self,
        tenant: uuid.UUID,
        secret: uuid.UUID,
        version: int,
        dek: bytes,
        kind: str,
        fields: dict[str, str],
    ) -> tuple[bytes, bytes]:
        return crypto.seal(
            dek,
            crypto.encode_value(kind, fields),
            crypto.secret_aad(str(tenant), str(secret), version),
        )

    def _fields(self, value: SecretValue) -> dict[str, str]:
        try:
            fields = crypto.normalise(value)
        except crypto.InvalidValue:
            raise vault_error("vault.invalid_secret_value") from None
        _remember(fields)
        return fields

    async def create_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None = None,
        purpose: Literal["general", "webhook_signing"] = "general",
        bound_ref: str | None = None,
    ) -> SecretMeta:
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        self._check_name(name)
        self._check_description(description)
        # The public path cannot make a provider key, by purpose or by name. Checked at run time
        # and not left to the signature's Literal: a caller reaching this with a cast, which is
        # what the contract suite does, must be refused by the service rather than by a type.
        if purpose == PROVIDER_KEY_PURPOSE:
            raise ApiError("request.validation", status=400, details={"field": "purpose"})
        _refuse_reserved_name(name)
        if (purpose == "webhook_signing") != (bound_ref is not None):
            raise ApiError("request.validation", status=400, details={"field": "bound_ref"})
        return await self._insert_secret(ctx, name, value, description, purpose, bound_ref)

    async def _insert_secret(
        self,
        ctx: TenantContext,
        name: str,
        value: SecretValue,
        description: str | None,
        purpose: str,
        bound_ref: str | None,
    ) -> SecretMeta:
        """Write one secret row, encrypt its value and record the change.

        Shared by the public ``create_secret`` and by M4's door, which is the point: the two differ
        only in what they are allowed to ask for, and the encryption, the counting, the event and
        the audit entry are identical. Leaving the door its own copy is how one of them would later
        stop counting an encryption or stop emitting an event.
        """
        fields = self._fields(value)
        tenant, secret = _tenant(ctx), uuid7()
        try:
            async with self._tenant_txn(ctx) as conn:
                version, dek = await self._current_key(conn, tenant)
                nonce, ciphertext = self._encrypt_secret(
                    tenant, secret, version, dek, value.kind, fields
                )
                await self._count_encryption(ctx, tenant, version)
                row = (
                    await conn.execute(
                        text(
                            "INSERT INTO m03_vault.secrets (tenant_id, id, name, kind, "
                            "description, purpose, bound_ref, key_version, nonce, ciphertext, "
                            "created_by) VALUES (:t, :id, :name, :kind, :d, :p, :b, :v, :n, :c, "
                            f":by) RETURNING {_META_COLUMNS}"
                        ),
                        {
                            "t": tenant,
                            "id": secret,
                            "name": name,
                            "kind": value.kind,
                            "d": description,
                            "p": purpose,
                            "b": bound_ref,
                            "v": version,
                            "n": nonce,
                            "c": ciphertext,
                            "by": ctx.actor.id,
                        },
                    )
                ).one()
                meta = _meta(row)
                await self._emit(
                    conn,
                    ctx,
                    tenant,
                    "vault.secret.created",
                    {"secret_id": meta.id, "name": name, "kind": value.kind},
                )
        except IntegrityError as exc:
            if getattr(exc.orig, "sqlstate", None) == "23505":
                raise vault_error("vault.secret_name_taken") from None
            raise ApiError("request.validation", status=400) from None
        await self._record(
            ctx,
            "vault.secret.created",
            "secret",
            meta.id,
            ctx.tenant_id,
            {"name": name, "kind": value.kind},
        )
        return meta

    # --- ProviderKeySecrets: M4's door -----------------------------------------------------------

    @staticmethod
    def _admit_door(module: str) -> None:
        """``vault.service_not_allowed`` for any module but M4.

        A different answer from ``use_secret``'s deliberately. Calling the door at all is a
        programming error and worth naming; *reading* a key you may not see must answer exactly as
        a missing id does, or the error is an oracle for which providers a tenant has.
        """
        if module != PROVIDER_KEY_MODULE:
            raise vault_error("vault.service_not_allowed")

    async def _create_provider_key(
        self, module: str, ctx: TenantContext, provider_id: str, value: SecretValue
    ) -> SecretMeta:
        self._enter()
        self._admit_door(module)
        _admit(ctx, SECRETS_KINDS)
        if not isinstance(provider_id, str) or not provider_id.startswith("prv_"):
            raise ApiError("request.validation", status=400, details={"field": "provider_id"})
        # The name and the binding are the door's, never the caller's: that is what makes
        # `provider:<prv_id>` a reserved name rather than a convention.
        return await self._insert_secret(
            ctx,
            f"{PROVIDER_NAME_PREFIX}{provider_id}",
            value,
            None,
            PROVIDER_KEY_PURPOSE,
            provider_id,
        )

    async def _replace_provider_key(
        self, module: str, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        self._enter()
        self._admit_door(module)
        _admit(ctx, SECRETS_KINDS)
        secret = _secret_uuid(secret_id)
        fields = self._fields(value)
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx) as conn:
            kind = (
                await conn.execute(
                    text(
                        "SELECT kind FROM m03_vault.secrets WHERE tenant_id = :t AND id = :id "
                        f"AND purpose = '{PROVIDER_KEY_PURPOSE}' FOR UPDATE"
                    ),
                    {"t": tenant, "id": secret},
                )
            ).scalar_one_or_none()
            if kind is None:
                # Including a secret that exists and is not a provider key: the door sees its own
                # rows and nothing else, so a general secret is absent here too.
                raise vault_error("vault.secret_not_found")
            if kind != value.kind:
                raise vault_error("vault.invalid_secret_value")
            version, dek = await self._current_key(conn, tenant)
            nonce, ciphertext = self._encrypt_secret(tenant, secret, version, dek, kind, fields)
            await self._count_encryption(ctx, tenant, version)
            row = (
                await conn.execute(
                    text(
                        "UPDATE m03_vault.secrets SET key_version = :v, nonce = :n, "
                        "ciphertext = :c, last_rotated_at = now() "
                        f"WHERE tenant_id = :t AND id = :id RETURNING {_META_COLUMNS}"
                    ),
                    {"v": version, "n": nonce, "c": ciphertext, "t": tenant, "id": secret},
                )
            ).one()
            meta = _meta(row)
            after = await self._changed(ctx, conn, tenant, meta, "value")
        await self._record(ctx, "vault.secret.changed", "secret", meta.id, ctx.tenant_id, after)
        return meta

    async def _delete_provider_key(self, module: str, ctx: TenantContext, secret_id: str) -> None:
        self._enter()
        self._admit_door(module)
        _admit(ctx, SECRETS_KINDS)
        secret = _secret_uuid(secret_id)
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx) as conn:
            gone = (
                await conn.execute(
                    text(
                        "DELETE FROM m03_vault.secrets WHERE tenant_id = :t AND id = :id "
                        f"AND purpose = '{PROVIDER_KEY_PURPOSE}' RETURNING id"
                    ),
                    {"t": tenant, "id": secret},
                )
            ).first()
            if gone is None:
                raise vault_error("vault.secret_not_found")
            await self._emit(conn, ctx, tenant, "vault.secret.deleted", {"secret_id": secret_id})
        await self._record(ctx, "vault.secret.deleted", "secret", secret_id, ctx.tenant_id)

    # --- ChatAdapterSecrets: M13's door (oaf-api#63) ---------------------------------------------

    async def _create_chat_adapter(
        self, module: str, ctx: TenantContext, adapter: str, value: SecretValue
    ) -> SecretMeta:
        self._enter()
        if module != CHAT_ADAPTER_MODULE:
            raise vault_error("vault.service_not_allowed")
        _admit(ctx, SECRETS_KINDS)
        if adapter not in CHAT_ADAPTERS:
            raise ApiError("request.validation", status=400, details={"field": "adapter"})
        # M13 deletes the token its settings name before it asks for a new one, so a secret still
        # holding the door's name here is an orphan (a configure that failed between the two
        # writes). It is deleted, audited as any delete, rather than blocking every retry.
        async with self._tenant_txn(ctx) as conn:
            orphan = (
                await conn.execute(
                    text(
                        "SELECT id FROM m03_vault.secrets WHERE tenant_id = :t AND name = :n "
                        f"AND purpose = '{CHAT_ADAPTER_PURPOSE}'"
                    ),
                    {"t": _tenant(ctx), "n": f"{CHAT_ADAPTER_NAME_PREFIX}{adapter}"},
                )
            ).scalar_one_or_none()
        if orphan is not None:
            await self._delete_chat_adapter(module, ctx, from_uuid(orphan, "sec"))
        return await self._insert_secret(
            ctx,
            f"{CHAT_ADAPTER_NAME_PREFIX}{adapter}",
            value,
            None,
            CHAT_ADAPTER_PURPOSE,
            adapter,
        )

    async def _delete_chat_adapter(self, module: str, ctx: TenantContext, secret_id: str) -> None:
        """The door sees its own rows only: any other secret answers ``vault.secret_not_found``."""
        self._enter()
        if module != CHAT_ADAPTER_MODULE:
            raise vault_error("vault.service_not_allowed")
        _admit(ctx, SECRETS_KINDS)
        secret = _secret_uuid(secret_id)
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx) as conn:
            gone = (
                await conn.execute(
                    text(
                        "DELETE FROM m03_vault.secrets WHERE tenant_id = :t AND id = :id "
                        f"AND purpose = '{CHAT_ADAPTER_PURPOSE}' RETURNING id"
                    ),
                    {"t": tenant, "id": secret},
                )
            ).first()
            if gone is None:
                raise vault_error("vault.secret_not_found")
            await self._emit(conn, ctx, tenant, "vault.secret.deleted", {"secret_id": secret_id})
        await self._record(ctx, "vault.secret.deleted", "secret", secret_id, ctx.tenant_id)

    async def _changed(
        self,
        ctx: TenantContext,
        conn: AsyncConnection,
        tenant: uuid.UUID,
        meta: SecretMeta,
        what: str,
    ) -> dict[str, object]:
        payload: dict[str, object] = {
            "secret_id": meta.id,
            "name": meta.name,
            "kind": meta.kind,
            "what": what,
        }
        await self._emit(conn, ctx, tenant, "vault.secret.changed", payload)
        return {"name": meta.name, "kind": meta.kind, "what": what}

    async def replace_secret_value(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        """Also under a ``job`` credential (M05 R6 and R28): the OAuth refresh and the OAuth
        callback store a token set this way, each only where M1 admits ``secret.replace`` of that
        one secret (``_job_reach``).

        Run inside the caller's transaction when the caller hands it in (``joined``) and that
        transaction's tenant is ``ctx``'s: M5 stores a token set and the connection's record of
        it in one transaction, under the connection's row lock (oaf-api#43)."""
        return await self._replace_value(
            ctx, secret_id, value, _PUBLIC_ONLY, kinds=_REPLACE_KINDS, join=True
        )

    async def _replace_value(
        self,
        ctx: TenantContext,
        secret_id: str,
        value: SecretValue,
        which: str,
        bound: Mapping[str, object] | None = None,
        *,
        kinds: frozenset[CredentialKind] = SECRETS_KINDS,
        join: bool = False,
    ) -> SecretMeta:
        """A new value for one secret of the caller's tenant that ``which`` (a fixed predicate,
        never caller text) admits: the public path's, or M11's ``webhook_signing`` only.

        Under a ``job`` credential the audit entry is written in the store's own transaction, and
        an OAuth callback's single-use credential is spent there as its last statement (M05 fix
        round 3): a store that fails rolls both back and leaves the credential for the retry."""
        self._enter()
        _admit(ctx, kinds)
        secret = _secret_uuid(secret_id)
        fields = self._fields(value)
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx, join=join) as conn:
            if ctx.credential == "job":
                await self._job_reach(conn, ctx, "secret.replace", secret_id)
            kind = (
                await conn.execute(
                    text(
                        "SELECT kind FROM m03_vault.secrets WHERE tenant_id = :t AND id = :id "
                        f"{which} FOR UPDATE"
                    ),
                    {"t": tenant, "id": secret, **(bound or {})},
                )
            ).scalar_one_or_none()
            if kind is None:
                raise vault_error("vault.secret_not_found")
            if kind != value.kind:
                raise vault_error("vault.invalid_secret_value")
            version, dek = await self._current_key(conn, tenant)
            nonce, ciphertext = self._encrypt_secret(tenant, secret, version, dek, kind, fields)
            await self._count_encryption(ctx, tenant, version)
            row = (
                await conn.execute(
                    text(
                        "UPDATE m03_vault.secrets SET key_version = :v, nonce = :n, "
                        "ciphertext = :c, last_rotated_at = now() "
                        f"WHERE tenant_id = :t AND id = :id RETURNING {_META_COLUMNS}"
                    ),
                    {"v": version, "n": nonce, "c": ciphertext, "t": tenant, "id": secret},
                )
            ).one()
            meta = _meta(row)
            after = await self._changed(ctx, conn, tenant, meta, "value")
            if ctx.credential == "job":
                await self._record(
                    ctx, "vault.secret.changed", "secret", meta.id, ctx.tenant_id, after, on=conn
                )
                if self._spend is None:
                    raise vault_error("vault.unavailable")
                await self._spend(conn)
                return meta
        await self._record(ctx, "vault.secret.changed", "secret", meta.id, ctx.tenant_id, after)
        return meta

    async def _job_reach(
        self, conn: AsyncConnection, ctx: TenantContext, action: str, secret_id: str
    ) -> None:
        """What a ``job`` credential may do to one secret (M05 R28, fix round 3; oaf-api#43).

        A **bound** job -- an OAuth callback's or an OAuth refresh job's -- reaches only what its
        binding names, and M1 decides that (``authorize`` step 1), so every use and replace under
        one is asked of M1 first. A plain job's ``use_secret`` is admitted as before (watcher
        polls, deliveries, R6); its ``replace_secret_value`` is asked of M1 too. With no
        authorizer bound, each of those is refused rather than admitted."""
        row = (
            await conn.execute(text("SELECT source_kind FROM oaf.current_job_binding()"))
        ).first()
        if row is None:
            raise ApiError("auth.unauthenticated", status=401)
        if action == "secret.use" and row.source_kind is None:
            return
        if self._job_authorizer is None:
            raise vault_error("auth.forbidden")
        await self._job_authorizer.authorize(
            ctx, action, Target(ref=TargetRef(kind="secret", id=secret_id))
        )

    def use_job_secrets(
        self,
        authorizer: "JobSecretAuthorizer",
        spend: Callable[[AsyncConnection], Awaitable[bool]],
    ) -> None:
        """Bind M1's ``authorize`` for a job credential's secret reach, and M1's spend of a
        single-use credential at the token store (``links.spend_if_single_use``). Late, as
        ``use_run_credentials`` is; unbound, a bound job reaches no secret and no job replaces
        one."""
        self._job_authorizer = authorizer
        self._spend = spend

    async def update_secret_meta(
        self,
        ctx: TenantContext,
        secret_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> SecretMeta:
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        secret = _secret_uuid(secret_id)
        if name is not None:
            self._check_name(name)
            _refuse_reserved_name(name)
        self._check_description(description)
        tenant = _tenant(ctx)
        try:
            async with self._tenant_txn(ctx) as conn:
                row = (
                    await conn.execute(
                        text(
                            "UPDATE m03_vault.secrets SET name = COALESCE(:name, name), "
                            "description = COALESCE(:d, description) "
                            f"WHERE tenant_id = :t AND id = :id {_PUBLIC_ONLY} "
                            f"RETURNING {_META_COLUMNS}"
                        ),
                        {"name": name, "d": description, "t": tenant, "id": secret},
                    )
                ).first()
                if row is None:
                    raise vault_error("vault.secret_not_found")
                meta = _meta(row)
                after = await self._changed(ctx, conn, tenant, meta, "metadata")
        except IntegrityError as exc:
            if getattr(exc.orig, "sqlstate", None) == "23505":
                raise vault_error("vault.secret_name_taken") from None
            raise ApiError("request.validation", status=400) from None
        await self._record(ctx, "vault.secret.changed", "secret", meta.id, ctx.tenant_id, after)
        return meta

    async def delete_secret(self, ctx: TenantContext, secret_id: str) -> None:
        await self._delete_row(ctx, secret_id, _PUBLIC_ONLY)

    async def _delete_row(
        self,
        ctx: TenantContext,
        secret_id: str,
        which: str,
        bound: Mapping[str, object] | None = None,
    ) -> None:
        """Delete one secret of the caller's tenant that ``which`` admits, as in
        ``_replace_value``."""
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        secret = _secret_uuid(secret_id)
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx) as conn:
            gone = (
                await conn.execute(
                    text(
                        "DELETE FROM m03_vault.secrets WHERE tenant_id = :t AND id = :id "
                        f"{which} RETURNING id"
                    ),
                    {"t": tenant, "id": secret, **(bound or {})},
                )
            ).first()
            if gone is None:
                raise vault_error("vault.secret_not_found")
            await self._emit(conn, ctx, tenant, "vault.secret.deleted", {"secret_id": secret_id})
        await self._record(ctx, "vault.secret.deleted", "secret", secret_id, ctx.tenant_id)

    # --- WebhookSecrets and WebhookSigning: M11's signing secrets (oaf-api#429, R24) ------------

    async def create_webhook_secret(
        self,
        ctx: TenantContext,
        endpoint_id: str,
        name: str,
        value: SecretValue,
        description: str | None = None,
    ) -> SecretMeta:
        """Store an inbound webhook's signing secret for M11, bound to its endpoint row.

        The purpose is this method's, never the caller's, and ``bound_ref`` is the endpoint id's
        canonical UUID text, which is what A91 compares. No authorization of M1's ``secret.*``
        here: ``oaf-triggers`` has asked M1 for ``trigger.edit`` and the target gate before it
        calls, and a builder who may edit a trigger is not a secrets admin. The tenant is the
        credential's, as for every secret. Returns metadata only."""
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        self._check_name(name)
        self._check_description(description)
        _refuse_reserved_name(name)
        try:
            parsed = uuid.UUID(endpoint_id)
        except (ValueError, TypeError, AttributeError):
            parsed = uuid.UUID(int=0)
        if parsed.int == 0:  # malformed, or the nil UUID, which no endpoint row has
            raise ApiError("request.validation", status=400, details={"field": "endpoint_id"})
        _one_field(value)
        bound = str(parsed)
        return await self._insert_secret(ctx, name, value, description, WEBHOOK_PURPOSE, bound)

    async def replace_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        """A new value for one of M11's signing secrets, bound to ``endpoint_id``; any other
        handle, another endpoint's in the same tenant included, is not there."""
        bound = {"endpoint": _endpoint_text(endpoint_id)}
        _one_field(value)
        return await self._replace_value(ctx, secret_id, value, _WEBHOOK_ONLY, bound)

    async def delete_webhook_secret(
        self, ctx: TenantContext, endpoint_id: str, secret_id: str
    ) -> None:
        """From this call on, the handle verifies nothing; any other handle, another endpoint's
        included, is not there."""
        bound = {"endpoint": _endpoint_text(endpoint_id)}
        await self._delete_row(ctx, secret_id, _WEBHOOK_ONLY, bound)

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
        """R24: is ``signature`` the HMAC-SHA256 of ``message`` under the signing secret
        ``secret_id`` bound to ``endpoint_id`` (and of ``tenant_id``, when given)? With no
        credential, before any job exists. oaf-triggers sends no tenant: A79 never answers one, and
        the handle bound to the endpoint, both unguessable, with the HMAC, is the check.

        A91 returns the row only for a ``webhook_signing`` secret (of that tenant, when given) whose
        ``bound_ref`` is that endpoint, and writes the access record (service ``oaf-triggers``,
        reason ``webhook_signature``) in the same statement. **Every non-match answers ``False``**,
        the answer a wrong signature gets: an unknown, malformed, deleted, other-tenant or
        other-endpoint handle, a malformed tenant or endpoint, and a signature of any length alike,
        so no answer given with no credential says which handles exist. With no secret the MAC is
        still computed under a throwaway key and compared. A malformed id skips the database (it can
        match no row) rather than being turned into some other id; a well-formed id that matches
        nothing makes the same round trip a match does. Accepted (review round 2): a matching handle
        and endpoint costs a little more work than a miss, since both ids are unguessable and never
        shown across tenants. The comparison is ``hmac.compare_digest``; the value, the key and the
        expected MAC stay here and are remembered by the log mask."""
        self._enter()
        if algorithm != "hmac-sha256":
            raise ApiError("request.validation", status=400, details={"field": "algorithm"})
        key = await self._webhook_key(tenant_id, secret_id, endpoint_id)
        used = key if key is not None else secrets.token_hex(32)
        expected = hmac.new(used.encode(), message, hashlib.sha256).digest()
        matches = hmac.compare_digest(expected, bytes(signature))
        return matches and key is not None

    async def _webhook_key(
        self, tenant_id: str | None, secret_id: str, endpoint_id: str
    ) -> str | None:
        """The signing key A91 returns for that tenant, handle and endpoint, or ``None`` for any
        reason it would return nothing, a malformed id included."""
        try:
            tenant = None if tenant_id is None else to_uuid(tenant_id, "ten")
            secret = to_uuid(secret_id, "sec")
            endpoint = uuid.UUID(endpoint_id)
        except (ApiError, ValueError, TypeError, AttributeError):
            return None
        async with no_tenant_transaction(self._app) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT tenant_id, key_version, nonce, ciphertext, master_key_id, "
                        "wrapped_dek FROM m03_vault.read_webhook_signing_secret(:t, :s, :e)"
                    ),
                    {"t": tenant, "s": secret, "e": endpoint},
                )
            ).first()
        if row is None:
            return None
        try:
            dek = self._tenant_dek(
                row.tenant_id, row.key_version, row.master_key_id, row.wrapped_dek
            )
            value = crypto.decode_value(
                crypto.open_sealed(
                    dek,
                    bytes(row.nonce),
                    bytes(row.ciphertext),
                    crypto.secret_aad(str(row.tenant_id), str(secret), row.key_version),
                )
            )
        except crypto.Unopenable as exc:
            # A data-integrity fault, not a caller's mistake: 500 naming the row id, as every read,
            # and the key file too when an unreadable key file is what the fault really was.
            raise vault_error(
                "platform.internal", row_id=from_uuid(secret, "sec"), **key_file_detail(exc)
            ) from None
        fields = {k: v.get_secret_value() for k, v in value.fields.items()}
        _remember(fields)
        # Create and replace store one field only; a row of another shape is not a usable key.
        return next(iter(fields.values())) if len(fields) == 1 else None

    async def get_secret_meta(self, ctx: TenantContext, secret_id: str) -> SecretMeta:
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        secret = _secret_uuid(secret_id)
        async with self._tenant_txn(ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"SELECT {_META_COLUMNS} FROM m03_vault.secrets "
                        f"WHERE tenant_id = :t AND id = :id {_PUBLIC_ONLY}"
                    ),
                    {"t": _tenant(ctx), "id": secret},
                )
            ).first()
        if row is None:
            raise vault_error("vault.secret_not_found")
        return _meta(row)

    async def list_secrets(
        self, ctx: TenantContext, params: PageParams, *, kind: SecretKind | None = None
    ) -> Page[SecretMeta]:
        """Metadata only; ``kind`` is section 3's optional filter on ``listSecrets``."""
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        after = uuid.UUID(int=0)
        if params.cursor:
            try:
                after = uuid.UUID(str(decode_cursor(params.cursor, ctx)["after"]))
            except (KeyError, ValueError):
                raise ApiError("request.bad_cursor", status=400) from None
        async with self._tenant_txn(ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_META_COLUMNS} FROM m03_vault.secrets "
                        "WHERE tenant_id = :t AND id > :after "
                        f"{_PUBLIC_ONLY} "
                        "AND (CAST(:kind AS text) IS NULL OR kind = :kind) ORDER BY id LIMIT :n"
                    ),
                    {"t": _tenant(ctx), "after": after, "kind": kind, "n": params.limit + 1},
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"after": str(page[-1].id)}, ctx) if len(rows) > params.limit else None
        )
        return Page[SecretMeta](items=[_meta(r) for r in page], next_cursor=cursor)

    # --- SecretUse -------------------------------------------------------------------------------

    def for_module(self, module: str) -> "ModuleClient":
        """A client bound to an in-process module's identity: an audit label, not a security
        boundary (contract M03 section 2; README C32)."""
        return ModuleClient(self, module)

    async def _use_secret(
        self,
        module: str,
        ctx: TenantContext,
        secret_id: str,
        reason: str,
        *,
        kinds: frozenset[CredentialKind] = USE_KINDS,
        run: str | None = None,
        provider: str | None = None,
        connection: str | None = None,
        modules: frozenset[str] = ALLOWED_MODULES,
        purpose: str | None = None,
    ) -> SecretValue:
        """``kinds``, ``run`` and ``provider`` are the broker's provider-key path's (ruling R22).

        ``USE_KINDS`` does not admit a ``run`` credential and must not: ``use_secret`` is the
        in-process door a module calls on a person's behalf. The broker reads a provider key under
        the run's own credential, and ruling R22 puts that behind one operation --
        ``credential_for_broker_provider`` -- which has already read the run's scope and found the
        provider in it. So the widening is this argument, passed by that one caller, rather than a
        kind added to the set every module's ``use_secret`` shares; and the audit entry carries the
        run and the provider, which is what makes a key read attributable to a run.

        ``connection`` and ``modules`` are the broker's connection path's
        (``credential_for_broker``, S10-3): it reads under ``BROKER_MODULE``, which
        ``ALLOWED_MODULES`` deliberately lacks, so that path names the one module set that admits
        it and no other caller can.

        ``purpose``, when given, is the only purpose read: any other secret answers as an unknown
        id. M13's chat delivery under a ``run`` (``use_chat_adapter_secret``) passes it, so that
        widening reaches the tenant's chat token and nothing else.
        """
        self._enter()
        _admit(ctx, kinds)
        after: dict[str, object] = {"service": module, "reason": reason, "run": run}
        if provider is not None:
            after["provider"] = provider
        if connection is not None:
            after["connection"] = connection
        if module not in modules:
            raise vault_error("vault.service_not_allowed")
        if not isinstance(reason, str) or not 1 <= len(reason) <= 100:
            raise ApiError("request.validation", status=400, details={"field": "reason"})
        secret = _secret_uuid(secret_id)
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx) as conn:
            if ctx.credential == "job":
                await self._job_reach(conn, ctx, "secret.use", secret_id)
            # One statement joining the secret to its key row (ADR 0016 point 1).
            row = (
                await conn.execute(
                    text(
                        "SELECT s.id, s.key_version, s.nonce, s.ciphertext, s.purpose, "
                        "k.master_key_id, k.wrapped_dek "
                        "FROM m03_vault.secrets s JOIN m03_vault.tenant_keys k "
                        "ON k.tenant_id = s.tenant_id AND k.key_version = s.key_version "
                        "WHERE s.tenant_id = :t AND s.id = :id"
                    ),
                    {"t": tenant, "id": secret},
                )
            ).first()
            if row is None:
                raise vault_error("vault.secret_not_found")
            if (
                (row.purpose == PROVIDER_KEY_PURPOSE and module != PROVIDER_KEY_MODULE)
                or (row.purpose == CHAT_ADAPTER_PURPOSE and module != CHAT_ADAPTER_MODULE)
                or (purpose is not None and row.purpose != purpose)
            ):
                # The same answer as an id that does not exist. Not `service_not_allowed`: that
                # would confirm the secret is there to a module that may not see it.
                raise vault_error("vault.secret_not_found")
            try:
                dek = self._tenant_dek(tenant, row.key_version, row.master_key_id, row.wrapped_dek)
                value = crypto.decode_value(
                    crypto.open_sealed(
                        dek,
                        bytes(row.nonce),
                        bytes(row.ciphertext),
                        crypto.secret_aad(str(tenant), str(secret), row.key_version),
                    )
                )
            except crypto.Unopenable as exc:
                # A data-integrity fault, not a caller error: the row id, and the key file when
                # that is what could not be read.
                raise vault_error(
                    "platform.internal", row_id=from_uuid(secret, "sec"), **key_file_detail(exc)
                ) from None
            _remember({k: v.get_secret_value() for k, v in value.fields.items()})
            await conn.execute(
                text(
                    "INSERT INTO m03_vault.secret_access_log (tenant_id, secret_id, "
                    "service_identity, run_id, reason) VALUES (:t, :id, :svc, :run, :r)"
                ),
                {
                    "t": tenant,
                    "id": secret,
                    "svc": module,
                    # The column has been there since ``0001_vault`` and nothing wrote it: the
                    # broker's provider-key read is the first use_secret that belongs to a run.
                    "run": None if run is None else to_uuid(run, "run"),
                    "r": reason,
                },
            )
            await conn.execute(
                text(
                    "UPDATE m03_vault.secrets SET last_used_at = now() "
                    "WHERE tenant_id = :t AND id = :id"
                ),
                {"t": tenant, "id": secret},
            )
        await self._record(
            ctx,
            "vault.secret.used",
            "secret",
            secret_id,
            ctx.tenant_id,
            after,
        )
        return value

    # --- RunCredentials: the broker's provider key (ruling R22) ----------------------------------

    def use_run_credentials(
        self,
        *,
        identity: "RunScopeReads",
        providers: "ProviderSecretHandles",
        connections: "ConnectionHandles",
    ) -> None:
        """Bind M1's run-scope read, M4's secret-handle read and M5's connection read, late.

        Late, and not in ``__init__``, because they are mutually dependent: M4's service is built
        over ``vault.for_module("M4")`` and M5's over the vault's ``create_secret``, so neither can
        exist before the vault does. The same shape ``Tenancy.use_authorizer`` uses for the
        identical knot. Unbound, the two operations that need them answer ``vault.unavailable``
        rather than ``AttributeError``. All three are required, so a process cannot bind the
        provider path and silently leave the connection path answering ``vault.unavailable``.
        """
        self._identity = identity
        self._providers = providers
        self._connections = connections

    def use_mcp_secrets(self, mcp: McpSecretConnections) -> None:
        """Bind M5's MCP-server read (oaf-kernel#192), late, for the reason
        ``use_run_credentials`` is late. Unbound, ``credential_for_broker_mcp`` answers
        ``vault.unavailable``."""
        self._mcp = mcp

    async def credential_for_broker_mcp(self, ctx: TenantContext, server_id: str) -> SecretValue:
        """Way 1 for a pinned MCP server's broker route (oaf-kernel#192): the secret of the
        connection the route injects.

        In this order: a ``run`` credential only; M1's ``run_scope`` of the credential's own run
        (a revoked credential is refused there); then M5's ``secret_connection``, which checks
        the current state every time -- the server is the tenant's, not deleted, pinned by the
        run's version, and its connection admits its host (R29). Anything else is
        ``vault.not_bound_to_run``, one answer, before any secret is read. Then the read, under
        ``BROKER_MODULE`` with reason ``broker``, audited with the run and the connection. After
        the read both checks run again and must answer the same host and connection, still
        admitted, and a run that ended or a server no longer admitted gets nothing: the value is
        dropped here."""
        self._enter()
        _admit(ctx, BROKER_KINDS)
        if self._identity is None or self._mcp is None:
            raise vault_error("vault.unavailable")
        run_id = ctx.actor.id
        await self._identity.run_scope(ctx, run_id)
        first = await self._mcp.secret_connection(ctx, server_id)
        if first is None or not _admits_host(first):
            raise vault_error("vault.not_bound_to_run")
        info = first.connection
        value = await self._use_secret(
            BROKER_MODULE,
            ctx,
            info.secret_id,
            BROKER_REASON,
            kinds=BROKER_KINDS,
            run=run_id,
            connection=info.connection_id,
            modules=frozenset({BROKER_MODULE}),
        )
        await self._identity.run_scope(ctx, run_id)
        # After the read, the release is bound to the destination: the same host, still in the
        # same connection's current ``secret_hosts``, and the same secret. A server whose host
        # or connection answered differently while the value was read gets nothing.
        again = await self._mcp.secret_connection(ctx, server_id)
        if (
            again is None
            or not _admits_host(again)
            or again.host != first.host
            or again.connection.connection_id != info.connection_id
            or again.connection.secret_id != info.secret_id
        ):
            raise vault_error("vault.not_bound_to_run")
        await self._first_use(ctx, again.connection)
        return value

    async def _first_use(self, ctx: TenantContext, info: ConnectionInfo) -> None:
        """The last thing before a restricted connection's value leaves this process
        (OpenAgenticFramework#671, M03 amendment item 3): ``M05.record_first_use`` with the
        instance M5's **second** answer found. ``connection.not_assigned`` from it drops the value
        and passes through; any other failure is ``vault.unavailable``, and nothing is released
        either way. An unrestricted connection has no instance, and M5 is not asked."""
        if info.assignment_id is None:
            return
        if self._connections is None:
            raise vault_error("vault.unavailable")
        try:
            await self._connections.record_first_use(ctx, info.connection_id, info.assignment_id)
        except ApiError as exc:
            if exc.code == "connection.not_assigned":
                raise
            logger.warning("a first use could not be recorded (%s); refused", exc.code)
            raise vault_error("vault.unavailable") from None
        except Exception as exc:  # noqa: BLE001 - nothing is released on an unknown outcome
            logger.warning("a first use could not be recorded (%s); refused", type(exc).__name__)
            raise vault_error("vault.unavailable") from None

    async def credential_for_broker(self, ctx: TenantContext, connection_id: str) -> SecretValue:
        """Way 1 (6.3; S10-3): a connection's secret for the broker, for the run's own bound
        connections only.

        The refusals, in this order, and the order is the point:

        1. **The kind.** A ``run`` credential and nothing else, so no session, key or job reaches
           any of what follows.
        2. **The run is the credential's own.** The request names no run: the run is the
           credential's subject, and M1's ``run_scope`` is asked for exactly that one. A revoked
           credential -- the run has ended -- is ``auth.unauthenticated`` from M1's own scope
           check, before any scope is read; a run with no recorded scope is ``auth.forbidden``.
        3. **The connection is bound to the run.** One outside ``RunScope.bound_connection_ids`` is
           ``vault.not_bound_to_run``, decided from the scope **before** M5 is asked about the
           connection, so the answer is the same whether the connection exists or not: a run
           cannot probe the tenant's connections through this door.
        4. **M5's own check and handle.** ``M05.get_connection`` under the same run credential
           re-checks ``connection.use`` (M1 admits only a bound connection) and reads the row
           behind the tenant wall, so a scope that names another tenant's connection id finds
           nothing. That is ``vault.secret_not_found``: ``connection.not_found`` is not this
           operation's code, and either way there is no secret here for this run.
        5. **Still live after the read.** The scope is read again once the value is in hand; a run
           revoked in between is refused and the value is dropped (below).
        6. **Still assigned after the read** (OpenAgenticFramework#671). M5 is asked again, and for
           a restricted connection ``record_first_use`` with the instance that second answer
           found is the last step before the value leaves (``_first_use``). M5's
           ``connection.not_assigned``, at the first ask or either later one, passes through
           unchanged.

        Then the read itself, under ``BROKER_MODULE`` with reason ``broker``, audited
        ``vault.secret.used`` with the run and the connection and never the value, and written to
        M3's access log with the run's id. The handle is M5's, never a name of this module's
        choosing, and a ``provider_key`` secret behind it answers exactly as a missing one.
        """
        self._enter()
        _admit(ctx, BROKER_KINDS)
        if self._identity is None or self._connections is None:
            raise vault_error("vault.unavailable")
        run_id = ctx.actor.id
        scope = await self._identity.run_scope(ctx, run_id)
        if connection_id not in scope.bound_connection_ids:
            raise vault_error("vault.not_bound_to_run")
        try:
            info = await self._connections.get_connection(ctx, connection_id)
        except ApiError as exc:
            if exc.code == "connection.not_found":
                raise vault_error("vault.secret_not_found") from None
            raise
        value = await self._use_secret(
            BROKER_MODULE,
            ctx,
            info.secret_id,
            BROKER_REASON,
            kinds=BROKER_KINDS,
            run=run_id,
            connection=connection_id,
            modules=frozenset({BROKER_MODULE}),
        )
        # The run may have ended while the secret was being read: the read's own transaction saw
        # a live credential when it began, and a revocation can commit after that. So the scope
        # is asked again, after the read, and a run that has ended by then gets nothing -- the
        # value is dropped here and never leaves this process. M1's check is the one that refuses
        # (``auth.unauthenticated`` for a revoked credential), as it does before the read. A
        # revocation that commits after this check is ordered after the release, which is the
        # order the broker saw them in.
        after = await self._identity.run_scope(ctx, run_id)
        if connection_id not in after.bound_connection_ids:
            raise vault_error("vault.not_bound_to_run")
        # M5 is asked again once the value is in hand (OpenAgenticFramework#671): an assignment
        # removed while the value was read refuses here, and the value is dropped. Its refusal
        # passes through unchanged, as the first one's does.
        try:
            again = await self._connections.get_connection(ctx, connection_id)
        except ApiError as exc:
            if exc.code == "connection.not_found":
                raise vault_error("vault.secret_not_found") from None
            raise
        # The release is bound to the secret that was read: a connection whose secret was replaced
        # while it was read (``replaceConnectionSecret`` points the row at a new secret) gets
        # nothing, as the MCP way already refuses a changed secret. The old value is dropped here.
        if again.connection_id != info.connection_id or again.secret_id != info.secret_id:
            raise vault_error("vault.not_bound_to_run")
        await self._first_use(ctx, again)
        return value

    async def credential_for_broker_provider(
        self, ctx: TenantContext, run_id: str, provider_id: str
    ) -> SecretValue:
        """An LLM provider's key for the broker, within the run's own scope (ruling R22).

        Three refusals, in this order, and the order is the point. The kind first, so nothing but
        a run credential reaches any of it. Then M1's ``run_scope``, which refuses a ``run_id``
        that is not this credential's own subject -- so M3 never reads M1's run-scope table and
        a run cannot ask about another run's providers. Then the scope's ``providers``: a
        provider the run was not pinned to is ``vault.provider_not_bound_to_run``, which is a
        different answer from ``vault.secret_not_found`` on purpose, because the provider's
        existence is the tenant's own business and the run is in that tenant.

        The handle comes from M4 (``get_provider_secret_handle``), never from a secret name of
        this module's choosing, and the read itself goes through the M4 door, so a secret that is
        not a ``provider_key`` answers exactly as a missing one.
        """
        self._enter()
        _admit(ctx, BROKER_KINDS)
        if self._identity is None or self._providers is None:
            raise vault_error("vault.unavailable")
        scope = await self._identity.run_scope(ctx, run_id)
        if provider_id not in scope.providers:
            raise vault_error("vault.provider_not_bound_to_run")
        handle = await self._providers.get_provider_secret_handle(ctx, provider_id)
        if handle is None:
            raise vault_error("vault.secret_not_found")
        return await self._use_secret(
            PROVIDER_KEY_MODULE,
            ctx,
            handle,
            f"broker route for {provider_id}",
            kinds=BROKER_KINDS,
            run=run_id,
            provider=provider_id,
        )

    async def injection_for_run(
        self, ctx: TenantContext, connection_id: str, *, on_remote_runner: bool
    ) -> SecretValue:
        """Way 3 (6.3; ADR 0017): a connection's secret for M10 to place inside the box, only for a
        connection a tenant admin marked "enters the box", and never on a remote runner.

        The refusals, in this order:

        1. **The kind**: a ``run`` credential only, as for the brokered way.
        2. **A remote runner**: ``vault.no_injection_on_remote_runner`` before anything is read.
           The flag is the caller's (M10 knows where the box runs; contract OQ 6 keeps the
           refusal in M6/M8 publish and M10's claim too), and anything but ``False`` counts as
           remote, so a missing or malformed flag never lets a secret into a box.
        3. **The run's scope** and **M5's handle**, exactly as ``credential_for_broker`` reads them:
           a connection outside ``bound_connection_ids`` is ``vault.not_bound_to_run``.
        4. **The mark**: a bound connection without ``enters_box`` is ``vault.not_injectable``. The
           same secret stays reachable the brokered way; the refusal is the mark, not the secret.

        Then the read, audited per run with reason ``injection`` and the connection, and the scope
        asked again once the value is in hand, so a run that ended during the read gets nothing.
        """
        self._enter()
        _admit(ctx, BROKER_KINDS)
        if on_remote_runner is not False:
            raise vault_error("vault.no_injection_on_remote_runner")
        if self._identity is None or self._connections is None:
            raise vault_error("vault.unavailable")
        run_id = ctx.actor.id
        scope = await self._identity.run_scope(ctx, run_id)
        if connection_id not in scope.bound_connection_ids:
            raise vault_error("vault.not_bound_to_run")
        try:
            info = await self._connections.get_connection(ctx, connection_id)
        except ApiError as exc:
            if exc.code == "connection.not_found":
                raise vault_error("vault.secret_not_found") from None
            raise
        if info.enters_box is not True:
            raise vault_error("vault.not_injectable")
        value = await self._use_secret(
            BROKER_MODULE,
            ctx,
            info.secret_id,
            INJECTION_REASON,
            kinds=BROKER_KINDS,
            run=run_id,
            connection=connection_id,
            modules=frozenset({BROKER_MODULE}),
        )
        after = await self._identity.run_scope(ctx, run_id)
        if connection_id not in after.bound_connection_ids:
            raise vault_error("vault.not_bound_to_run")
        return value

    # --- RunCredentials: minted tokens (way 2; oaf-api#40) ---------------------------------------

    def use_mint_recipes(self, recipes: Mapping[str, minting.MintRecipe]) -> None:
        """The kinds M3 mints for, each with its per-run recipe (``minting``'s docstring). None in
        phase 3: every kind is ``vault.mint_not_supported`` until phase 6 registers the first."""
        self._recipes = dict(recipes)

    def _mint_source(self) -> minting.MintSource | None:
        """M5's spec read, when the bound M5 offers one. Read from the object
        ``use_run_credentials`` bound rather than bound on its own, so a process cannot bind M5 for
        the broker and forget it for minting: an M5 without ``mint_spec`` mints nothing."""
        source = self._connections
        if source is None or not all(
            callable(getattr(source, name, None))
            for name in ("mint_spec", "report_needs_attention")
        ):
            return None
        return source  # type: ignore[return-value]

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential:
        """Way 2 (6.3): a short-lived token made for this run, for one of its own bound
        connections, at most an hour, recorded encrypted under the tenant key so run end can
        revoke it.

        The refusals, in this order, and the order is the point:

        1. **The kind**: a ``run`` credential and nothing else (section 2's table).
        2. **The run's scope**: M1's ``run_scope`` for the credential's own run, and a connection
           outside ``bound_connection_ids`` is ``vault.not_bound_to_run`` -- decided before M5 is
           asked anything, so the answer is the same whether the connection exists or not.
        3. **M5's spec**: ``connection.cannot_mint`` (or an M5 that offers no spec) is
           ``vault.mint_not_supported``; a connection M5 does not find for this run is
           ``vault.not_bound_to_run``.
        4. **A per-run recipe for the kind**, or ``vault.mint_not_supported`` **before the secret is
           read**: no OAuth kind has one (the 2026-11-18 ruling in ``minting``).
        5. **The secret**: read under ``MINT_MODULE`` with reason ``mint``, audited per run; an
           ``oauth_token_set`` is ``vault.mint_not_supported`` whatever the kind said; a secret
           that is gone, or a provider that refuses, is "needs attention".
        6. **Still live**: the scope is asked again, and the insert re-checks under the run's lock
           that run end has not closed minting for the run.

        Only then is the record written and the token returned, once.
        """
        self._enter()
        _admit(ctx, BROKER_KINDS)
        if self._identity is None or self._connections is None:
            raise vault_error("vault.unavailable")
        run_id = ctx.actor.id
        scope = await self._identity.run_scope(ctx, run_id)
        if connection_id not in scope.bound_connection_ids:
            raise vault_error("vault.not_bound_to_run")
        source = self._mint_source()
        if source is None:
            raise vault_error("vault.mint_not_supported")
        try:
            spec = await source.mint_spec(ctx, connection_id)
        except ApiError as exc:
            if exc.code == "connection.cannot_mint":
                raise vault_error("vault.mint_not_supported") from None
            if exc.code == "connection.not_found":
                raise vault_error("vault.not_bound_to_run") from None
            raise
        if spec.connection_id != connection_id:
            raise vault_error("platform.internal")
        recipe = self._recipes.get(spec.kind)
        if recipe is None:
            raise vault_error("vault.mint_not_supported")
        try:
            value = await self._use_secret(
                minting.MINT_MODULE,
                ctx,
                spec.secret_id,
                minting.MINT_REASON,
                kinds=BROKER_KINDS,
                run=run_id,
                connection=connection_id,
                modules=frozenset({minting.MINT_MODULE}),
            )
        except ApiError as exc:
            if exc.code != "vault.secret_not_found":
                raise
            await self._mint_failed(ctx, source, spec, run_id)
            raise vault_error("vault.connection_needs_attention") from None
        if value.kind == minting.OAUTH_TOKEN_SET:
            raise vault_error("vault.mint_not_supported")
        try:
            token, token_expires = await recipe.issue(ctx, spec, value)
        except minting.MintRefused:
            await self._mint_failed(ctx, source, spec, run_id)
            raise vault_error("vault.connection_needs_attention") from None
        masking.remember(token)
        after = await self._identity.run_scope(ctx, run_id)
        if connection_id not in after.bound_connection_ids:
            raise vault_error("vault.not_bound_to_run")
        return await self._store_minted(ctx, spec, run_id, token, token_expires)

    async def _mint_failed(
        self, ctx: TenantContext, source: minting.MintSource, spec: MintSpec, run_id: str
    ) -> None:
        """The "connection needs attention" case (6.3): ``vault.secret.mint_failed`` in M3's own
        outbox, committed whatever the caller then does, and M5 told so it marks the connection.
        The event names the handle, the connection, the run and the code -- never a value."""
        reason = "vault.connection_needs_attention"
        async with self._tenant_txn(ctx) as conn:
            await self._emit(
                conn,
                ctx,
                _tenant(ctx),
                "vault.secret.mint_failed",
                {
                    "secret_id": spec.secret_id,
                    "connection_id": spec.connection_id,
                    "run_id": run_id,
                    "reason_key": reason,
                },
            )
        try:
            await source.report_needs_attention(ctx, spec.connection_id, minting.MINT_REFUSED)
        except ApiError as exc:
            # The event above is the record M13 alerts on; the mark on M5's row is a second
            # signal, and failing to set it must not turn the run's answer into another code.
            logger.warning("M5 did not record a connection as needing attention (%s)", exc.code)

    async def _store_minted(
        self,
        ctx: TenantContext,
        spec: MintSpec,
        run_id: str,
        token: str,
        token_expires: datetime,
    ) -> MintedCredential:
        """The record, under the run's lock (``minting.RUN_LOCK``): a run whose end has already
        closed minting (``minting_closed``) gets nothing, and a run end waiting on the lock
        revokes this record when it goes on."""
        tenant, record, run = _tenant(ctx), uuid7(), to_uuid(run_id, "run")
        issued = self._clock()
        expires = minting.minted_expiry(issued, token_expires, spec)
        mnt = from_uuid(record, "mnt")
        try:
            async with self._tenant_txn(ctx) as conn:
                await conn.execute(text(minting.RUN_LOCK), {"t": tenant, "r": run})
                closed = (
                    await conn.execute(
                        text(
                            "SELECT 1 FROM m03_vault.minting_closed "
                            "WHERE tenant_id = :t AND run_id = :r"
                        ),
                        {"t": tenant, "r": run},
                    )
                ).first()
                if closed is not None:
                    raise vault_error("vault.not_bound_to_run")
                version, dek = await self._current_key(conn, tenant)
                nonce, ciphertext = crypto.seal(
                    dek, token.encode(), crypto.minted_token_aad(str(tenant), str(record), version)
                )
                await self._count_encryption(ctx, tenant, version)
                await conn.execute(
                    text(
                        "INSERT INTO m03_vault.minted_tokens (tenant_id, id, run_id, "
                        "connection_id, secret_id, kind, key_version, nonce, ciphertext, "
                        "issued_at, expires_at) VALUES (:t, :id, :run, :con, :sec, :kind, :v, "
                        ":n, :c, :iat, :exp)"
                    ),
                    {
                        "t": tenant,
                        "id": record,
                        "run": run,
                        "con": spec.connection_id,
                        "sec": _secret_uuid(spec.secret_id),
                        "kind": spec.kind,
                        "v": version,
                        "n": nonce,
                        "c": ciphertext,
                        "iat": issued,
                        "exp": expires,
                    },
                )
        except DBAPIError as exc:
            raise database_error(exc) from None
        await self._record(
            ctx,
            "vault.minted_token.created",
            "minted_token",
            mnt,
            ctx.tenant_id,
            {"connection": spec.connection_id, "run": run_id, "expires_at": expires.isoformat()},
        )
        return MintedCredential(value=SecretStr(token), expires_at=expires, id=mnt)

    async def revoke_minted_for_run(self, ctx: TenantContext, run_id: str) -> None:
        """At run end (M9, after ``M10.stop_box``): revoke every token minted for the run, and
        close minting for it.

        A ``run`` credential, for its own run only (``auth.forbidden`` for any other, and nothing
        is revoked). Under the run's lock (``minting.RUN_LOCK``), the run's ``minting_closed`` row
        is written and every record still live gets ``revoked_at``; one already revoked keeps its
        first stamp, so a second call is a no-op. A mint waiting on the lock finds the run closed
        and is refused; one that took the lock first has committed its record, which this revokes.

        **Revocation is the record** for the providers that cannot be told: a per-run token
        expires within the hour anyway, and the token stays encrypted on the record (M03 OQ 5) so
        a recipe whose provider can revoke it presents it then (phase 6).
        """
        self._enter()
        _admit(ctx, BROKER_KINDS)
        if run_id != ctx.actor.id:
            raise vault_error("auth.forbidden")
        tenant, run = _tenant(ctx), to_uuid(run_id, "run")
        async with self._tenant_txn(ctx) as conn:
            await conn.execute(text(minting.RUN_LOCK), {"t": tenant, "r": run})
            await conn.execute(
                text(
                    "INSERT INTO m03_vault.minting_closed (tenant_id, run_id, closed_at) "
                    "VALUES (:t, :r, :now) ON CONFLICT (tenant_id, run_id) DO NOTHING"
                ),
                {"t": tenant, "r": run, "now": self._clock()},
            )
            revoked = (
                await conn.execute(
                    text(
                        "UPDATE m03_vault.minted_tokens SET revoked_at = :now "
                        "WHERE tenant_id = :t AND run_id = :r AND revoked_at IS NULL RETURNING id"
                    ),
                    {"now": self._clock(), "t": tenant, "r": run},
                )
            ).all()
        await self._record(
            ctx,
            "vault.minted_tokens.revoked",
            "run",
            run_id,
            ctx.tenant_id,
            {"revoked": len(revoked)},
        )

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None:
        """Exactly these records of ctx's own run (oaf-kernel#168): M10's ``start_box`` undoing
        what one failed start minted, while the run's live box keeps its own tokens.

        All or nothing: a record of another run, one this tenant does not have, or an id that is
        not a ``mnt_`` id at all is ``auth.forbidden`` and **nothing** is revoked, the check and the
        update in one transaction under the rows' locks. One already revoked keeps its stamp.
        """
        self._enter()
        _admit(ctx, BROKER_KINDS)
        if isinstance(minted_ids, str):
            raise ApiError("request.validation", status=400, details={"field": "minted_ids"})
        try:
            wanted = {to_uuid(m, "mnt") for m in minted_ids}
        except (ApiError, AttributeError, TypeError, ValueError):
            raise vault_error("auth.forbidden") from None
        if not wanted:
            return
        run, tenant = to_uuid(ctx.actor.id, "run"), _tenant(ctx)
        async with self._tenant_txn(ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "SELECT id, run_id FROM m03_vault.minted_tokens "
                        "WHERE tenant_id = :t AND id = ANY(:ids) FOR UPDATE"
                    ),
                    {"t": tenant, "ids": list(wanted)},
                )
            ).all()
            if len(rows) != len(wanted) or any(r.run_id != run for r in rows):
                raise vault_error("auth.forbidden")
            await conn.execute(
                text(
                    "UPDATE m03_vault.minted_tokens SET revoked_at = COALESCE(revoked_at, :now) "
                    "WHERE tenant_id = :t AND id = ANY(:ids)"
                ),
                {"now": self._clock(), "t": tenant, "ids": list(wanted)},
            )
        await self._record(
            ctx,
            "vault.minted_tokens.revoked",
            "run",
            ctx.actor.id,
            ctx.tenant_id,
            {"revoked": len(wanted), "records": sorted(from_uuid(m, "mnt") for m in wanted)},
        )

    # --- FileKeys (contract M03 section 2; ADR 0006 rules 5, 9; A2) ------------------------------

    async def create_file_key(self, ctx: TenantContext, file_id: str) -> FileKey:
        """M18, before writing bytes: a new random 32-byte data key for one object, wrapped under
        the tenant's current key version and stored; the plaintext key is returned once.

        A ``file_link`` credential creates only the key of its own ``PUT`` link's file, through
        A103. Every other admitted kind writes the row itself, behind ``file_keys``' wall."""
        self._enter()
        if ctx.credential == "file_link":
            return await self._create_file_key_for_link(ctx, file_id)
        _admit(ctx, FILE_KEY_KINDS)
        try:
            file = to_uuid(file_id, "fil")
        except ApiError:
            raise ApiError("request.validation", status=400, details={"field": "file_id"}) from None
        tenant = _tenant(ctx)
        data_key = crypto.new_data_key()
        _remember_key(data_key)
        try:
            async with self._tenant_txn(ctx) as conn:
                version, dek = await self._current_key(conn, tenant)
                nonce, wrapped = crypto.seal(
                    dek, data_key, crypto.file_key_aad(str(tenant), str(file), version)
                )
                await self._count_encryption(ctx, tenant, version)
                await conn.execute(
                    text(
                        "INSERT INTO m03_vault.file_keys (tenant_id, file_id, key_version, nonce, "
                        "wrapped_key) VALUES (:t, :f, :v, :n, :w)"
                    ),
                    {"t": tenant, "f": file, "v": version, "n": nonce, "w": wrapped},
                )
        except IntegrityError as exc:
            if getattr(exc.orig, "sqlstate", None) == "23505":
                raise vault_error("vault.file_key_exists") from None
            raise vault_error("platform.internal") from None
        return FileKey(file_id=file_id, key=SecretBytes(data_key))

    async def _create_file_key_for_link(self, ctx: TenantContext, file_id: str) -> FileKey:
        """A ``PUT`` link's one file, through A103 (fix round 4).

        The link, its file and its method are read from ``oaf.current_file_link()`` and checked
        here first, so the answer names what is wrong: a ``GET`` link is
        ``auth.credential_kind_not_accepted`` and another file ``auth.forbidden``. A103 checks all
        of it again in the database, and takes the file from the credential, never this call.
        The tenant's current key is read and counted through A168 (oaf-api#405), since the link
        reads neither ``tenant_keys`` nor ``tenant_key_state`` directly."""
        tenant = _tenant(ctx)
        try:
            file = to_uuid(file_id, "fil")
        except ApiError:
            raise vault_error("auth.forbidden") from None
        data_key = crypto.new_data_key()
        _remember_key(data_key)
        try:
            async with self._tenant_txn(ctx) as conn:
                link = (
                    await conn.execute(text("SELECT file_id, method FROM oaf.current_file_link()"))
                ).first()
                if link is None or link.method != "PUT":
                    raise vault_error("auth.credential_kind_not_accepted")
                if link.file_id != file:
                    raise vault_error("auth.forbidden")
                version, dek = await self._current_key_for_link(conn, tenant)
                nonce, wrapped = crypto.seal(
                    dek, data_key, crypto.file_key_aad(str(tenant), str(file), version)
                )
                await self._count_encryption_for_link(ctx, tenant, version)
                made = (
                    await conn.execute(
                        text("SELECT m03_vault.create_file_key_for_link(:v, :n, :w)"),
                        {"v": version, "n": nonce, "w": wrapped},
                    )
                ).scalar_one()
                if made != file:
                    # A103 keyed the credential's file, which is not the one asked for; raised
                    # inside the transaction, so that row is rolled back with it.
                    raise vault_error("auth.forbidden")
        except DBAPIError as exc:
            raise self._link_error(exc) from None
        return FileKey(file_id=file_id, key=SecretBytes(data_key))

    async def _current_key_for_link(
        self, conn: AsyncConnection, tenant: uuid.UUID
    ) -> tuple[int, bytes]:
        """``_current_key`` for a ``PUT`` link, through A168 with a count of 0 (oaf-api#405).

        The link reads neither key table itself: both walls refuse it. A168 takes
        ``tenant_key_state`` ``FOR SHARE`` in this, the write's own transaction, and returns the
        current version's wrapped data key, which is opened here as every other write's is."""
        row = (
            await conn.execute(
                text(
                    "SELECT key_version AS v, master_key_id, wrapped_dek "
                    "FROM m03_vault.current_key_for_link(0)"
                )
            )
        ).first()
        if row is None:
            raise vault_error("vault.tenant_key_pending")
        try:
            return row.v, self._tenant_dek(tenant, row.v, row.master_key_id, row.wrapped_dek)
        except crypto.Unopenable as exc:
            # ``from None`` stays: a vault internal must not reach a caller. What the operator can
            # act on -- the key file, when reading it is what failed -- goes on the error instead.
            raise vault_error(
                "platform.internal", row_id=f"tenant_keys/{row.v}", **key_file_detail(exc)
            ) from None

    async def _count_encryption_for_link(
        self, ctx: TenantContext, tenant: uuid.UUID, version: int
    ) -> None:
        """``_count_encryption`` for a ``PUT`` link, through A168 with a count of one block.

        The same reservation and the same transaction of its own, so a failed write over-counts
        and never under-counts. A168 counts on the tenant's current version, read without a lock:
        the write's transaction holds ``tenant_key_state`` ``FOR SHARE``, so no version move can
        have committed since ``version`` was read, and a different answer is refused rather than
        taken as this version's count."""
        key = (tenant, version)
        if self._reserved.get(key, 0) > 0:
            self._reserved[key] -= 1
            return
        async with scoped_transaction(self._app, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT key_version AS v, encryptions "
                        "FROM m03_vault.current_key_for_link(:n)"
                    ),
                    {"n": ENCRYPTION_BLOCK},
                )
            ).first()
        if row is None or row.v != version:
            raise vault_error("platform.internal")
        if row.encryptions >= ENCRYPTION_WARN:
            logger.warning(
                "a tenant key is due for rotation: %d encryptions reserved", row.encryptions
            )
        self._reserved[key] = ENCRYPTION_BLOCK - 1

    @staticmethod
    def _link_error(exc: DBAPIError) -> ApiError:
        """A99 or A103's refusal: a section 5 code it raised, ``auth.forbidden`` for no link (or no
        upload link) in scope, and ``platform.internal`` for anything else."""
        code = raised_code(exc)
        if code is not None:
            return vault_error(code)
        if getattr(exc.orig, "sqlstate", None) == "42501":
            return vault_error("auth.forbidden")
        return vault_error("platform.internal")

    async def unwrap_file_key(self, ctx: TenantContext, file_id: str) -> FileKey:
        """M18, to read: the file's data key, opened under its tenant-key version.

        Another tenant's row is invisible behind the wall, so it answers exactly as a file with no
        key does: ``vault.file_key_not_found``. A ``file_link`` reads through A99, which returns the
        one row its credential names -- any other file is the same not-found."""
        self._enter()
        file = _file_uuid(file_id)
        tenant = _tenant(ctx)
        if ctx.credential == "file_link":
            try:
                async with self._tenant_txn(ctx) as conn:
                    row = (
                        await conn.execute(text("SELECT * FROM m03_vault.file_key_for_link()"))
                    ).first()
            except DBAPIError as exc:
                raise self._link_error(exc) from None
            if row is not None and row.file_id != file:
                row = None
        else:
            _admit(ctx, FILE_KEY_KINDS)
            async with self._tenant_txn(ctx) as conn:
                row = (
                    await conn.execute(
                        text(
                            "SELECT f.file_id, f.key_version, f.nonce, f.wrapped_key, "
                            "k.master_key_id, k.wrapped_dek FROM m03_vault.file_keys f "
                            "JOIN m03_vault.tenant_keys k "
                            "ON k.tenant_id = f.tenant_id AND k.key_version = f.key_version "
                            "WHERE f.tenant_id = :t AND f.file_id = :f"
                        ),
                        {"t": tenant, "f": file},
                    )
                ).first()
        if row is None:
            raise vault_error("vault.file_key_not_found")
        try:
            dek = self._tenant_dek(tenant, row.key_version, row.master_key_id, row.wrapped_dek)
            data_key = crypto.open_sealed(
                dek,
                bytes(row.nonce),
                bytes(row.wrapped_key),
                crypto.file_key_aad(str(tenant), str(file), row.key_version),
            )
        except crypto.Unopenable as exc:
            raise vault_error("platform.internal", row_id=file_id, **key_file_detail(exc)) from None
        _remember_key(data_key)
        return FileKey(file_id=file_id, key=SecretBytes(data_key))

    async def delete_file_key(self, ctx: TenantContext, file_id: str) -> None:
        """M18's sweeper, after the grace. Never under a ``file_link``."""
        self._enter()
        _admit(ctx, FILE_KEY_KINDS)
        file = _file_uuid(file_id)
        async with self._tenant_txn(ctx) as conn:
            gone = (
                await conn.execute(
                    text(
                        "DELETE FROM m03_vault.file_keys WHERE tenant_id = :t AND file_id = :f "
                        "RETURNING file_id"
                    ),
                    {"t": _tenant(ctx), "f": file},
                )
            ).first()
        if gone is None:
            raise vault_error("vault.file_key_not_found")

    async def list_file_keys(
        self, ctx: TenantContext, created_before: datetime, params: PageParams
    ) -> Page[FileKeyHandle]:
        """M18's reconciliation: ids and creation times only, never key material (ADR 0006 rule
        5), oldest-first by file id, of the keys created before ``created_before``."""
        self._enter()
        _admit(ctx, FILE_KEY_KINDS)
        after = uuid.UUID(int=0)
        if params.cursor:
            try:
                after = uuid.UUID(str(decode_cursor(params.cursor, ctx)["after"]))
            except (KeyError, ValueError):
                raise ApiError("request.bad_cursor", status=400) from None
        async with self._tenant_txn(ctx) as conn:
            rows = (
                await conn.execute(
                    text(
                        "SELECT file_id, created_at FROM m03_vault.file_keys "
                        "WHERE tenant_id = :t AND file_id > :after AND created_at < :before "
                        "ORDER BY file_id LIMIT :n"
                    ),
                    {
                        "t": _tenant(ctx),
                        "after": after,
                        "before": created_before,
                        "n": params.limit + 1,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"after": str(page[-1].file_id)}, ctx)
            if len(rows) > params.limit
            else None
        )
        return Page[FileKeyHandle](
            items=[
                FileKeyHandle(file_id=from_uuid(r.file_id, "fil"), created_at=r.created_at)
                for r in page
            ],
            next_cursor=cursor,
        )

    # --- TenantKeys ------------------------------------------------------------------------------

    async def _lock_active_key(self, conn: AsyncConnection) -> str:
        """``vault_state`` ``FOR SHARE`` (ADR 0016 point 3b): an activation waits until this
        transaction commits, and a wrap arriving during one reads the new key."""
        active = (await conn.execute(text(LOCK_ACTIVE_KEY_SQL))).scalar_one_or_none()
        if active is None or not self._master.has_key(str(active)):
            raise vault_error("vault.unavailable")
        return str(active)

    def _wrap_new(self, tenant: uuid.UUID, version: int, master_key_id: str) -> bytes:
        try:
            return self._master.wrap(
                master_key_id, crypto.new_data_key(), crypto.tenant_key_aad(str(tenant), version)
            )
        except crypto.Unopenable as exc:
            raise vault_error("vault.unavailable", **key_file_detail(exc)) from None

    async def create_tenant_key(self, ctx: TenantContext) -> None:
        """A tenant acting on itself (M2's restore): a new current version under the active
        master key. Never for another tenant (ruling R21)."""
        self._enter()
        _admit(ctx, frozenset({"session"}))
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx, join=True) as conn:
            active = await self._lock_active_key(conn)
            version = (
                await conn.execute(
                    text(
                        "SELECT COALESCE(max(key_version), 0) + 1 FROM m03_vault.tenant_keys "
                        "WHERE tenant_id = :t"
                    ),
                    {"t": tenant},
                )
            ).scalar_one()
            await conn.execute(
                text(
                    "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, "
                    "wrapped_dek) VALUES (:t, :v, :mk, :w)"
                ),
                {
                    "t": tenant,
                    "v": version,
                    "mk": active,
                    "w": self._wrap_new(tenant, version, active),
                },
            )
            await conn.execute(
                text(
                    "INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) "
                    "VALUES (:t, :v) ON CONFLICT (tenant_id) "
                    "DO UPDATE SET current_key_version = EXCLUDED.current_key_version"
                ),
                {"t": tenant, "v": version},
            )
        await self._record(
            ctx,
            "vault.tenant_key.created",
            "tenant_key",
            str(version),
            ctx.tenant_id,
            on=_joined.get(),
        )

    async def destroy_tenant_keys(self, ctx: TenantContext) -> None:
        """A tenant deleting itself: its secrets, its file keys, its minted-token records and every
        key version, in one transaction (ADR 0016 point 5). Publisher keys join in phase 5."""
        self._enter()
        _admit(ctx, frozenset({"session"}))
        tenant = _tenant(ctx)
        async with self._tenant_txn(ctx, join=True) as conn:
            for table in (
                "secrets",
                "file_keys",
                "minted_tokens",
                "tenant_key_state",
                "tenant_keys",
            ):
                await conn.execute(
                    text(f"DELETE FROM m03_vault.{table} WHERE tenant_id = :t"), {"t": tenant}
                )
        self._data_keys = {k: v for k, v in self._data_keys.items() if k[1] != tenant}
        await self._record(
            ctx,
            "vault.tenant_keys.destroyed",
            "tenant",
            ctx.tenant_id,
            ctx.tenant_id,
            on=_joined.get(),
        )

    # --- rotate_tenant_key (oaf-api#348; definers A158-A160) -------------------------------------

    async def rotate_tenant_key(self, ctx: TenantContext) -> RotationProgress:
        """A new tenant key version, every secret of the tenant re-encrypted under it one row per
        transaction, then every old version deleted once nothing references it (contract M03
        section 2).

        Three steps, none of which holds a lock across rows:

        1. **The version move**, in one transaction under the caller's credential: the active
           master key ``FOR SHARE``, ``tenant_key_state`` ``FOR UPDATE`` (so every write in flight
           commits first, under the old version, and is then re-encrypted), the next version
           inserted and made current, and ``vault.tenant_key.rotated`` written. When an older
           version is still there -- an earlier rotation that was interrupted or left damaged rows
           -- nothing is minted and the call resumes that rotation instead, so at most two
           versions are ever in use and a retry is idempotent.
        2. **The re-encryption pass**: A158 pages the secrets still off the current version; each
           is opened under its own version, sealed under the current one, opened again under the
           new key and compared with the original bytes, and stored through A159, which writes
           only while the row's version and nonce are unchanged. A value replaced meanwhile is
           therefore never overwritten with the stale one. A row that does not open is skipped,
           counted in ``damaged_rows``, and keeps its version alive.
        3. **The delete**: A160 for each old version, which refuses while any secret references it.

        The plaintext is handled as bytes and never decoded, so what is re-sealed is exactly what
        was stored; it is never logged, returned or put in an error.
        """
        self._enter()
        _admit(ctx, USE_KINDS)
        tenant = _tenant(ctx)
        started = self._clock()
        minted = await self._move_tenant_key_version(ctx, tenant)
        damaged: set[uuid.UUID] = set()
        for _ in range(TENANT_REENCRYPT_SWEEPS):
            stored, skipped = await self._reencrypt_tenant_secrets(ctx, tenant)
            rewrapped, unopened = await self._rewrap_tenant_file_keys(ctx, tenant)
            resealed, unsealed = await self._reencrypt_minted_tokens(ctx, tenant)
            damaged |= skipped | unopened | unsealed
            left = await self._delete_old_tenant_versions(ctx, tenant)
            if not left or not (stored or rewrapped or resealed):
                break
        rows_left = await self._tenant_rows_off_current(ctx, tenant)
        if minted is not None:
            await self._record(
                ctx, "vault.tenant_key.rotated", "tenant_key", str(minted), ctx.tenant_id
            )
        return RotationProgress(
            kind="tenant", rows_left=rows_left, damaged_rows=len(damaged), started_at=started
        )

    async def _move_tenant_key_version(self, ctx: TenantContext, tenant: uuid.UUID) -> int | None:
        """Step 1: the version minted, or ``None`` when an earlier rotation is resumed."""
        try:
            async with self._tenant_txn(ctx) as conn:
                active = await self._lock_active_key(conn)
                current = (
                    await conn.execute(
                        text(
                            "SELECT current_key_version FROM m03_vault.tenant_key_state "
                            "WHERE tenant_id = :t FOR UPDATE"
                        ),
                        {"t": tenant},
                    )
                ).scalar_one_or_none()
                if current is None:
                    raise vault_error("vault.tenant_key_pending")
                versions = (
                    (
                        await conn.execute(
                            text(
                                "SELECT key_version FROM m03_vault.tenant_keys WHERE tenant_id = :t"
                            ),
                            {"t": tenant},
                        )
                    )
                    .scalars()
                    .all()
                )
                if any(v != current for v in versions):
                    return None
                version = int(max(versions)) + 1
                await conn.execute(
                    text(
                        "INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, "
                        "master_key_id, wrapped_dek) VALUES (:t, :v, :mk, :w)"
                    ),
                    {
                        "t": tenant,
                        "v": version,
                        "mk": active,
                        "w": self._wrap_new(tenant, version, active),
                    },
                )
                await conn.execute(
                    text(
                        "UPDATE m03_vault.tenant_key_state SET current_key_version = :v "
                        "WHERE tenant_id = :t"
                    ),
                    {"t": tenant, "v": version},
                )
                await self._emit(
                    conn, ctx, tenant, "vault.tenant_key.rotated", {"key_version": version}
                )
        except DBAPIError as exc:
            raise database_error(exc) from None
        return version

    async def _reencrypt_tenant_secrets(
        self, ctx: TenantContext, tenant: uuid.UUID
    ) -> tuple[int, set[uuid.UUID]]:
        """Step 2, one sweep: how many rows were stored, and the ids of the rows that would not
        open. The cursor passes a damaged row, so it is never read again in the same sweep."""
        stored = 0
        damaged: set[uuid.UUID] = set()
        cursor: uuid.UUID | None = None
        while True:
            try:
                async with self._tenant_txn(ctx) as conn:
                    rows = (
                        await conn.execute(
                            text("SELECT * FROM m03_vault.tenant_reencrypt_batch(:c, :n)"),
                            {"c": cursor, "n": TENANT_REENCRYPT_BATCH},
                        )
                    ).all()
            except DBAPIError as exc:
                raise database_error(exc) from None
            if not rows:
                return stored, damaged
            for row in rows:
                cursor = row.secret_id
                sealed = self._reseal(tenant, row)
                if sealed is None:
                    damaged.add(row.secret_id)
                    continue
                nonce, ciphertext = sealed
                try:
                    async with self._tenant_txn(ctx) as conn:
                        changed = (
                            await conn.execute(
                                text(
                                    "SELECT m03_vault.reencrypt_tenant_secret(:id, :ov, :on, "
                                    ":nv, :nn, :c)"
                                ),
                                {
                                    "id": row.secret_id,
                                    "ov": row.key_version,
                                    "on": row.nonce,
                                    "nv": row.current_version,
                                    "nn": nonce,
                                    "c": ciphertext,
                                },
                            )
                        ).scalar_one()
                except DBAPIError as exc:
                    raise database_error(exc) from None
                stored += bool(changed)

    def _reseal(self, tenant: uuid.UUID, row: Any) -> tuple[bytes, bytes] | None:
        """One row's value sealed under the current version, or ``None`` if the row does not
        open. The new ciphertext is opened again under the new key and compared with the original
        plaintext before it is handed back, so a sealing fault is never stored as a rotated row."""
        secret = str(row.secret_id)
        try:
            old_key = self._tenant_dek(
                tenant, row.key_version, row.row_master_key_id, row.row_wrapped_dek
            )
            new_key = self._tenant_dek(
                tenant, row.current_version, row.current_master_key_id, row.current_wrapped_dek
            )
            plaintext = crypto.open_sealed(
                old_key,
                bytes(row.nonce),
                bytes(row.ciphertext),
                crypto.secret_aad(str(tenant), secret, row.key_version),
            )
            new_aad = crypto.secret_aad(str(tenant), secret, row.current_version)
            nonce, ciphertext = crypto.seal(new_key, plaintext, new_aad)
            check = crypto.open_sealed(new_key, nonce, ciphertext, new_aad)
        except crypto.Unopenable:
            return None
        # Opening proves only that the bytes are what was sealed, not that what was sealed is the
        # value that was stored: compared in constant time, and a mismatch is never written.
        if not hmac.compare_digest(check, plaintext):
            return None
        return nonce, ciphertext

    async def _delete_old_tenant_versions(self, ctx: TenantContext, tenant: uuid.UUID) -> int:
        """Step 3: A160 for every version but the current one; how many are still there."""
        try:
            async with self._tenant_txn(ctx) as conn:
                old = (
                    (
                        await conn.execute(
                            text(
                                "SELECT k.key_version FROM m03_vault.tenant_keys k "
                                "JOIN m03_vault.tenant_key_state s ON s.tenant_id = k.tenant_id "
                                "WHERE k.tenant_id = :t AND k.key_version <> s.current_key_version "
                                "ORDER BY k.key_version"
                            ),
                            {"t": tenant},
                        )
                    )
                    .scalars()
                    .all()
                )
        except DBAPIError as exc:
            raise database_error(exc) from None
        left = 0
        for version in old:
            try:
                async with self._tenant_txn(ctx) as conn:
                    await conn.execute(
                        text("SELECT m03_vault.delete_tenant_key_version(:v)"), {"v": version}
                    )
            except DBAPIError as exc:
                code = raised_code(exc)
                if code == "vault.key_not_found":
                    continue  # a concurrent rotation of the same tenant deleted it first
                if code == "vault.destroy_condition_not_met":
                    left += 1
                    continue
                if getattr(exc.orig, "sqlstate", None) == "23503":
                    # A file key or minted-token record still on the version (``ON DELETE
                    # RESTRICT``): A160 counts the secrets, and the foreign key is the backstop
                    # for the other two.
                    left += 1
                    continue
                raise database_error(exc) from None
            self._data_keys = {
                k: v
                for k, v in self._data_keys.items()
                if not (k[:3] == ("tenant", tenant, version))
            }
        return left

    async def _tenant_rows_off_current(self, ctx: TenantContext, tenant: uuid.UUID) -> int:
        async with self._tenant_txn(ctx) as conn:
            return int(
                (
                    await conn.execute(
                        text(
                            "SELECT (SELECT count(*) FROM m03_vault.secrets x "
                            "JOIN m03_vault.tenant_key_state s ON s.tenant_id = x.tenant_id "
                            "WHERE x.tenant_id = :t AND x.key_version <> s.current_key_version) "
                            "+ (SELECT count(*) FROM m03_vault.file_keys f "
                            "JOIN m03_vault.tenant_key_state s ON s.tenant_id = f.tenant_id "
                            "WHERE f.tenant_id = :t AND f.key_version <> s.current_key_version) "
                            "+ (SELECT count(*) FROM m03_vault.minted_tokens m "
                            "JOIN m03_vault.tenant_key_state s ON s.tenant_id = m.tenant_id "
                            "WHERE m.tenant_id = :t AND m.key_version <> s.current_key_version)"
                        ),
                        {"t": tenant},
                    )
                ).scalar_one()
            )

    async def _rewrap_tenant_file_keys(
        self, ctx: TenantContext, tenant: uuid.UUID
    ) -> tuple[int, set[uuid.UUID]]:
        """The rotation's file-key pass, one sweep: how many were re-wrapped, and the files whose
        key would not open.

        A file key is **re-wrapped, not replaced**: the 32-byte data key is opened under its own
        tenant-key version and sealed again under the current one, so the bytes M18 already wrote
        under it still open, and they are never read. Each store is its own transaction, under
        ``tenant_key_state`` ``FOR SHARE`` (a second rotation's version move waits for it), and
        writes only while the row is still on the version and nonce the batch read, so a key
        deleted or re-wrapped meanwhile is left as it is. The new wrap is opened again and compared
        before it is stored, as a re-encrypted secret is."""
        rewrapped = 0
        unopened: set[uuid.UUID] = set()
        cursor: uuid.UUID | None = None
        while True:
            async with self._tenant_txn(ctx) as conn:
                rows = (
                    await conn.execute(
                        text(
                            "SELECT f.file_id, f.key_version, f.nonce, f.wrapped_key, "
                            "k.master_key_id AS row_master_key_id, "
                            "k.wrapped_dek AS row_wrapped_dek, "
                            "s.current_key_version AS current_version, "
                            "c.master_key_id AS current_master_key_id, "
                            "c.wrapped_dek AS current_wrapped_dek "
                            "FROM m03_vault.file_keys f "
                            "JOIN m03_vault.tenant_keys k "
                            "ON k.tenant_id = f.tenant_id AND k.key_version = f.key_version "
                            "JOIN m03_vault.tenant_key_state s ON s.tenant_id = f.tenant_id "
                            "JOIN m03_vault.tenant_keys c ON c.tenant_id = s.tenant_id "
                            "AND c.key_version = s.current_key_version "
                            "WHERE f.tenant_id = :t AND f.key_version <> s.current_key_version "
                            "AND (CAST(:c AS uuid) IS NULL OR f.file_id > CAST(:c AS uuid)) "
                            "ORDER BY f.file_id LIMIT :n"
                        ),
                        {"t": tenant, "c": cursor, "n": FILE_KEY_REWRAP_BATCH},
                    )
                ).all()
            if not rows:
                return rewrapped, unopened
            for row in rows:
                cursor = row.file_id
                sealed = self._rewrap_file_key(tenant, row)
                if sealed is None:
                    unopened.add(row.file_id)
                    continue
                nonce, wrapped = sealed
                await self._count_encryption(ctx, tenant, row.current_version)
                async with self._tenant_txn(ctx) as conn:
                    current = (
                        await conn.execute(
                            text(
                                "SELECT current_key_version FROM m03_vault.tenant_key_state "
                                "WHERE tenant_id = :t FOR SHARE"
                            ),
                            {"t": tenant},
                        )
                    ).scalar_one_or_none()
                    if current != row.current_version:
                        continue  # another rotation moved on; the next sweep reads it again
                    changed = (
                        await conn.execute(
                            text(
                                "UPDATE m03_vault.file_keys SET key_version = :nv, nonce = :nn, "
                                "wrapped_key = :w WHERE tenant_id = :t AND file_id = :f "
                                "AND key_version = :ov AND nonce = :on"
                            ),
                            {
                                "nv": row.current_version,
                                "nn": nonce,
                                "w": wrapped,
                                "t": tenant,
                                "f": row.file_id,
                                "ov": row.key_version,
                                "on": row.nonce,
                            },
                        )
                    ).rowcount
                rewrapped += bool(changed)

    def _rewrap_file_key(self, tenant: uuid.UUID, row: Any) -> tuple[bytes, bytes] | None:
        """One file key wrapped under the current version, or ``None`` if it does not open."""
        file_id = str(row.file_id)
        try:
            old_key = self._tenant_dek(
                tenant, row.key_version, row.row_master_key_id, row.row_wrapped_dek
            )
            new_key = self._tenant_dek(
                tenant, row.current_version, row.current_master_key_id, row.current_wrapped_dek
            )
            data_key = crypto.open_sealed(
                old_key,
                bytes(row.nonce),
                bytes(row.wrapped_key),
                crypto.file_key_aad(str(tenant), file_id, row.key_version),
            )
            _remember_key(data_key)
            new_aad = crypto.file_key_aad(str(tenant), file_id, row.current_version)
            nonce, wrapped = crypto.seal(new_key, data_key, new_aad)
            check = crypto.open_sealed(new_key, nonce, wrapped, new_aad)
        except crypto.Unopenable:
            return None
        if not hmac.compare_digest(check, data_key):
            return None
        return nonce, wrapped

    async def _reencrypt_minted_tokens(
        self, ctx: TenantContext, tenant: uuid.UUID
    ) -> tuple[int, set[uuid.UUID]]:
        """The rotation's minted-token pass, one sweep: how many records were re-encrypted, and
        the ones that would not open (contract M03 section 1: rotation covers every row on the
        key). Revoked records too: each keeps its token for revocation (OQ 5) and its version
        alive until it moves. Each store is its own transaction under ``tenant_key_state``
        ``FOR SHARE``, written only while the row is on the version and nonce the batch read, and
        the new ciphertext is opened again and compared before it is stored."""
        moved = 0
        unopened: set[uuid.UUID] = set()
        cursor: uuid.UUID | None = None
        while True:
            async with self._tenant_txn(ctx) as conn:
                rows = (
                    await conn.execute(
                        text(
                            "SELECT m.id, m.key_version, m.nonce, m.ciphertext, "
                            "k.master_key_id AS row_master_key_id, "
                            "k.wrapped_dek AS row_wrapped_dek, "
                            "s.current_key_version AS current_version, "
                            "c.master_key_id AS current_master_key_id, "
                            "c.wrapped_dek AS current_wrapped_dek "
                            "FROM m03_vault.minted_tokens m "
                            "JOIN m03_vault.tenant_keys k "
                            "ON k.tenant_id = m.tenant_id AND k.key_version = m.key_version "
                            "JOIN m03_vault.tenant_key_state s ON s.tenant_id = m.tenant_id "
                            "JOIN m03_vault.tenant_keys c ON c.tenant_id = s.tenant_id "
                            "AND c.key_version = s.current_key_version "
                            "WHERE m.tenant_id = :t AND m.key_version <> s.current_key_version "
                            "AND (CAST(:c AS uuid) IS NULL OR m.id > CAST(:c AS uuid)) "
                            "ORDER BY m.id LIMIT :n"
                        ),
                        {"t": tenant, "c": cursor, "n": TENANT_REENCRYPT_BATCH},
                    )
                ).all()
            if not rows:
                return moved, unopened
            for row in rows:
                cursor = row.id
                sealed = self._reseal_minted(tenant, row)
                if sealed is None:
                    unopened.add(row.id)
                    continue
                nonce, ciphertext = sealed
                await self._count_encryption(ctx, tenant, row.current_version)
                async with self._tenant_txn(ctx) as conn:
                    current = (
                        await conn.execute(
                            text(
                                "SELECT current_key_version FROM m03_vault.tenant_key_state "
                                "WHERE tenant_id = :t FOR SHARE"
                            ),
                            {"t": tenant},
                        )
                    ).scalar_one_or_none()
                    if current != row.current_version:
                        continue  # another rotation moved on; the next sweep reads it again
                    changed = (
                        await conn.execute(
                            text(
                                "UPDATE m03_vault.minted_tokens SET key_version = :nv, "
                                "nonce = :nn, ciphertext = :c WHERE tenant_id = :t AND id = :id "
                                "AND key_version = :ov AND nonce = :on"
                            ),
                            {
                                "nv": row.current_version,
                                "nn": nonce,
                                "c": ciphertext,
                                "t": tenant,
                                "id": row.id,
                                "ov": row.key_version,
                                "on": row.nonce,
                            },
                        )
                    ).rowcount
                moved += bool(changed)

    def _reseal_minted(self, tenant: uuid.UUID, row: Any) -> tuple[bytes, bytes] | None:
        """One record's token sealed under the current version, or ``None`` if it does not open."""
        record = str(row.id)
        try:
            old_key = self._tenant_dek(
                tenant, row.key_version, row.row_master_key_id, row.row_wrapped_dek
            )
            new_key = self._tenant_dek(
                tenant, row.current_version, row.current_master_key_id, row.current_wrapped_dek
            )
            token = crypto.open_sealed(
                old_key,
                bytes(row.nonce),
                bytes(row.ciphertext),
                crypto.minted_token_aad(str(tenant), record, row.key_version),
            )
            new_aad = crypto.minted_token_aad(str(tenant), record, row.current_version)
            nonce, ciphertext = crypto.seal(new_key, token, new_aad)
            check = crypto.open_sealed(new_key, nonce, ciphertext, new_aad)
        except crypto.Unopenable:
            return None
        if not hmac.compare_digest(check, token):
            return None
        return nonce, ciphertext

    @staticmethod
    def _in_m2_transaction() -> AsyncConnection:
        conn = _joined.get()
        if conn is None:
            raise RuntimeError(
                "create_tenant_key_for and destroy_tenant_keys_for run inside M2's transaction "
                "(PostgresVault.joined)"
            )
        return conn

    async def create_tenant_key_for(self, ctx: TenantContext | None, lifecycle_id: str) -> None:
        """Ruling R21: version 1 for the tenant M2's lifecycle row of this transaction names.

        **Where its entry goes** (contract M03 section 2, *Where another tenant's key change is
        audited*; oaf-api#212) follows the row's ``by``, which A71 reads and answers. It is never
        decided by whether ``ctx`` is present, and never taken from the caller:

        * ``publisher`` (a buyer's first key): the publisher's own log, under the publisher's
          credential, ``target_kind = 'tenant'`` and ``target_id`` = the buyer. Nothing goes to
          the buyer's log, where the publisher holds no credential. Refused with
          ``vault.lifecycle_row_invalid`` when no publisher credential is in hand -- no ``ctx``,
          or a ``ctx`` that is not the one M2's transaction is scoped to -- and never filed
          elsewhere.
        * ``setup`` (M17's first admin): the installation stream, ``target_kind = 'tenant'``,
          ``target_id`` = the new tenant, no ``tenant_id``. Refused the same way when a ``ctx`` is
          handed in: nobody holds a credential before the first admin exists, so one present here
          is a caller wiring the wrong path.

        Every refusal comes from the verify-only call, before a key is wrapped or stored, and the
        entry is written on M2's transaction, so it commits with the key or not at all.
        """
        self._enter()
        if ctx is not None:
            _admit(ctx, SECRETS_KINDS)
        conn = self._in_m2_transaction()
        row = _lifecycle_uuid(lifecycle_id)
        call = text(
            "SELECT target_tenant, created_by FROM m03_vault.create_tenant_key_for(:row, :w, :mk)"
        )
        try:
            # The row names the tenant and its creator; the key is wrapped for that tenant alone.
            probe = (await conn.execute(call, {"row": row, "w": None, "mk": None})).one()
            target, creator = probe.target_tenant, str(probe.created_by)
            await self._check_key_creator(conn, ctx, creator)
            active = await self._lock_active_key(conn)
            await conn.execute(
                call, {"row": row, "w": self._wrap_new(target, 1, active), "mk": active}
            )
        except DBAPIError as exc:
            code = raised_code(exc)
            if code is None:
                raise
            raise vault_error(code) from None
        tenant = from_uuid(target, "ten")
        # The publisher's own tenant for a buyer; the installation stream for the first admin.
        log = ctx.tenant_id if creator == "publisher" and ctx is not None else None
        await self._record(
            ctx, "vault.tenant_key.created", "tenant", tenant, log, {"key_version": 1}, on=conn
        )

    @staticmethod
    async def _check_key_creator(
        conn: AsyncConnection, ctx: TenantContext | None, creator: str
    ) -> None:
        """The credential the row's creator needs for its entry, or ``vault.lifecycle_row_invalid``.

        A71 has already refused any creator but these two, and a publisher's row in a transaction
        with no credential bound. This is the half only the caller can answer: that the ``ctx`` it
        hands in is the one M2's transaction is scoped to, since the entry is written under it.
        """
        if creator == "setup":
            if ctx is not None:
                raise vault_error("vault.lifecycle_row_invalid")
            return
        if creator != "publisher" or ctx is None:
            raise vault_error("vault.lifecycle_row_invalid")
        derived = (await conn.execute(text("SELECT oaf.current_tenant()"))).scalar_one_or_none()
        if derived != _tenant(ctx):
            raise vault_error("vault.lifecycle_row_invalid")

    async def destroy_tenant_keys_for(self, ctx: TenantContext, lifecycle_id: str) -> None:
        """Ruling R21: as ``destroy_tenant_keys``, for the tenant M2's delete row of this
        transaction names; refused for the caller's own tenant. In production M2's buyer-deletion
        definer calls the database function directly (its owner ``oaf_tenancy`` may execute it).

        **No entry of its own** (contract M03 section 2, *Where another tenant's key change is
        audited*; oaf-api#212): it runs inside M2's buyer deletion, whose "buyer deleted" entry in
        the publisher's log is the record. A second one here would name the buyer, whose log the
        publisher holds no credential in.
        """
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        conn = self._in_m2_transaction()
        try:
            target = (
                await conn.execute(
                    text("SELECT oaf.destroy_tenant_keys_for(:row)"),
                    {"row": _lifecycle_uuid(lifecycle_id)},
                )
            ).scalar_one()
        except DBAPIError as exc:
            code = raised_code(exc)
            if code is None:
                raise
            raise vault_error(code) from None
        self._data_keys = {k: v for k, v in self._data_keys.items() if k[1] != target}

    # --- InstallationSecrets ---------------------------------------------------------------------

    def _notify_engine(self) -> AsyncEngine:
        """``oaf_notify``'s engine, or ``vault.unavailable`` in a process built without one."""
        if self._notify is None:
            raise vault_error("vault.unavailable")
        return self._notify

    async def _installation_key(self, version: int | None) -> tuple[int, bytes]:
        """An installation data key, through ``oaf.read_installation_key`` under ``oaf_notify``.

        ``maintenance_transaction`` is the kernel's door for a read with no tenant scope that may
        run inside a request (a credential bound to the call context refuses the no-credential
        door); the login, not a credential, is the authority here."""
        async with maintenance_transaction(self._notify_engine()) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT key_version, master_key_id, wrapped_dek "
                        "FROM oaf.read_installation_key(:v)"
                    ),
                    {"v": version},
                )
            ).first()
        if row is None:
            raise crypto.Unopenable
        key = self._unwrap_cached(
            ("installation", row.key_version),
            row.master_key_id,
            bytes(row.wrapped_dek),
            crypto.installation_key_aad(row.key_version),
        )
        return row.key_version, key

    async def store_installation_secret(
        self, ctx: TenantContext | None, name: str, purpose: str, value: SecretValue
    ) -> str:
        """Operator settings (ctx: the operator's session; the definer checks it is the
        operator's). The M17 commands write under the maintenance login in their own process."""
        self._enter()
        if ctx is None:
            raise RuntimeError("an installation secret with no ctx is written by the M17 commands")
        _admit(ctx, frozenset({"session"}))
        self._check_name(name)
        # The installation root is M3's own and made only by M3 (``root_key``): a caller that
        # could store one could plant the key every trust root chains to.
        if (
            not isinstance(purpose, str)
            or not _PURPOSE.fullmatch(purpose)
            or purpose == ROOT_PURPOSE
        ):
            raise ApiError("request.validation", status=400, details={"field": "purpose"})
        fields = self._fields(value)
        plaintext = crypto.encode_value(value.kind, fields)
        for _attempt in range(3):
            try:
                version, key = await self._installation_key(None)
            except crypto.Unopenable as exc:
                raise vault_error("vault.unavailable", **key_file_detail(exc)) from None
            # The row id is derived from the nonce (see oaf.write_installation_secret), so the
            # associated data binds the row before the row exists.
            nonce = crypto.new_nonce()
            secret_id = str(uuid.UUID(hashlib.sha256(nonce).hexdigest()[:32]))
            ciphertext = crypto.seal_at(
                key, nonce, plaintext, crypto.installation_secret_aad(secret_id, version)
            )
            try:
                async with scoped_transaction(self._app, ctx) as conn:
                    stored = (
                        await conn.execute(
                            text("SELECT oaf.write_installation_secret(:name, :p, :v, :n, :c)"),
                            {"name": name, "p": purpose, "v": version, "n": nonce, "c": ciphertext},
                        )
                    ).scalar_one()
            except DBAPIError as exc:
                code = raised_code(exc)
                if code == "vault.rotation_in_progress":
                    continue  # the installation key moved between the read and the write
                if code is None:
                    raise
                raise vault_error(code) from None
            if str(stored) != secret_id:
                raise vault_error("platform.internal", row_id=str(stored))
            await self._record(
                ctx,
                "vault.installation_secret.stored",
                "installation_secret",
                secret_id,
                None,
                {"name": name, "purpose": purpose},
            )
            return secret_id
        raise vault_error("vault.rotation_in_progress")

    async def read_installation_secret(self, secret_id: str) -> SecretValue:
        return await self._read_installation("oaf-api", secret_id, None)

    async def read_installation_secret_for(self, secret_id: str, purpose: str) -> SecretValue:
        """``read_installation_secret`` bound to one purpose: a secret stored under any other
        answers ``vault.service_not_allowed`` and is never opened. M13's delivery credential is
        read this way (oaf-api#349), so a setting that names another installation secret -- a
        sign-in provider's client secret, say -- cannot send it to an SMTP server as a password."""
        return await self._read_installation("oaf-api", secret_id, purpose)

    async def _read_installation(
        self, service: str, secret_id: str, only_purpose: str | None
    ) -> SecretValue:
        self._enter()
        try:
            sid = uuid.UUID(secret_id)
        except (ValueError, TypeError, AttributeError):
            raise vault_error("vault.secret_not_found") from None
        async with maintenance_transaction(self._notify_engine()) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT secret_purpose, key_version, nonce, ciphertext, master_key_id, "
                        "wrapped_dek FROM oaf.read_installation_secret(:id)"
                    ),
                    {"id": sid},
                )
            ).first()
        # The installation root is used only inside M3 (``root_key``): to every reader of an
        # installation secret it is not there, the same answer as an id that does not exist.
        if row is None or row.secret_purpose == ROOT_PURPOSE:
            raise vault_error("vault.secret_not_found")
        if only_purpose is not None and row.secret_purpose != only_purpose:
            raise vault_error("vault.service_not_allowed")
        try:
            key = self._unwrap_cached(
                ("installation", row.key_version),
                row.master_key_id,
                bytes(row.wrapped_dek),
                crypto.installation_key_aad(row.key_version),
            )
            value = crypto.decode_value(
                crypto.open_sealed(
                    key,
                    bytes(row.nonce),
                    bytes(row.ciphertext),
                    crypto.installation_secret_aad(str(sid), row.key_version),
                )
            )
        except crypto.Unopenable as exc:
            raise vault_error(
                "platform.internal", row_id=str(sid), **key_file_detail(exc)
            ) from None
        _remember({k: v.get_secret_value() for k, v in value.fields.items()})
        await self._record(
            None,
            "vault.installation_secret.read",
            "installation_secret",
            str(sid),
            None,
            {"service": service, "purpose": row.secret_purpose},
            system=service,
        )
        return value

    async def seal_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, value: SecretBytes
    ) -> bytes:
        self._enter()
        if purpose not in SEAL_PURPOSES or not isinstance(context, str) or not context:
            raise ApiError("request.validation", status=400, details={"field": "purpose"})
        try:
            version, key = await self._installation_key(None)
        except crypto.Unopenable as exc:
            raise vault_error("vault.unavailable", **key_file_detail(exc)) from None
        nonce, ciphertext = crypto.seal(
            key, value.get_secret_value(), crypto.installation_value_aad(purpose, context, version)
        )
        return version.to_bytes(_SEALED_HEADER, "big") + nonce + ciphertext

    async def open_installation_value(
        self, purpose: Literal["totp_seed", "email_link"], context: str, sealed: bytes
    ) -> SecretBytes:
        self._enter()
        if purpose not in SEAL_PURPOSES or not isinstance(context, str):
            raise vault_error("vault.sealed_value_invalid")
        if len(sealed) < _SEALED_HEADER + crypto.NONCE_BYTES + 16:
            raise vault_error("vault.sealed_value_invalid")
        version = int.from_bytes(sealed[:_SEALED_HEADER], "big")
        head = _SEALED_HEADER + crypto.NONCE_BYTES
        try:
            got, key = await self._installation_key(version)
            if got != version:
                raise crypto.Unopenable
            return SecretBytes(
                crypto.open_sealed(
                    key,
                    sealed[_SEALED_HEADER:head],
                    sealed[head:],
                    crypto.installation_value_aad(purpose, context, version),
                )
            )
        except crypto.Unopenable as exc:
            raise vault_error("vault.sealed_value_invalid", **key_file_detail(exc)) from None

    @staticmethod
    def installation_value_version(sealed: bytes) -> int:
        """The installation-key version a sealed value names in its header, for an owner counting
        what it holds per version. A number, never a key; a blob too short to have a header is
        ``vault.sealed_value_invalid``."""
        if len(sealed) < _SEALED_HEADER:
            raise vault_error("vault.sealed_value_invalid")
        return int.from_bytes(sealed[:_SEALED_HEADER], "big")

    async def hold_installation_version(self, conn: AsyncConnection, sealed: bytes) -> bool:
        """The barrier an owner runs **on its own connection, before it persists** a sealed value:
        ``vault_state`` ``FOR SHARE`` held to the end of the owner's transaction, and whether the
        value's version is still the active one.

        ``False`` means a rotation committed between the seal and this write: the owner re-seals
        and tries again, and never stores the stale blob. ``True`` means the version stays active
        until the owner's transaction ends -- A117 (the rotation) and A124 (the destroy) take
        ``vault_state`` ``FOR UPDATE`` and wait for it -- so the value is committed before any
        rotation retires its version, and any scan that starts after that rotation sees it. Without
        this, a seal that read version 1 and was persisted after the rotation and both owners' zero
        reports would be stored under a version the destroy had just deleted.
        """
        version = self.installation_value_version(sealed)
        row = (
            await conn.execute(
                text(
                    "SELECT active_installation_key_version FROM m03_vault.vault_state "
                    "WHERE id = 1 FOR SHARE"
                )
            )
        ).first()
        return row is not None and int(row[0]) == version

    async def installation_scan_version(self) -> int:
        """The active installation-key version, which an owner of sealed values reads **before**
        it starts counting and passes to ``report_sealed_values`` as ``scanned_version``.

        Only versions below it are covered by that report: they were already retired when the
        scan began, so nothing can still be sealed under them that the scan did not see. A report
        whose scan began before a version was retired therefore never counts towards destroying
        it, however late it arrives. A version number, never a key.
        """
        async with maintenance_transaction(self._app) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT active_installation_key_version FROM m03_vault.vault_state "
                        "WHERE id = 1"
                    )
                )
            ).first()
        if row is None:
            raise vault_error("vault.unavailable")
        return int(row[0])

    async def report_sealed_values(
        self,
        owner: Literal["m01", "m13"],
        counts: dict[int, int],
        *,
        scanned_version: int,
    ) -> None:
        """Contract ``report_sealed_values`` (M03 OQ 7) through A123: how many sealed values
        ``owner`` still holds per installation-key version, as its scan found them. It replaces
        that owner's previous report, and a version left out means 0, for every version below
        ``scanned_version`` -- the version ``installation_scan_version`` answered before the scan
        started. A version at or above it is not covered: its retirement may postdate the scan.

        No tenant and no credential: M13's sweep calls it in-process, and M1's report reaches it
        through the internal listener (oaf-api#360), which admits only ``oaf-auth`` and only for
        ``m01``. Counts only: nothing here reads or returns a key. The arguments are checked here
        and again by A123, which also refuses a version that does not exist and a scan version
        above the active one. Not gated on the master key being loadable: a report touches no key
        material.
        """
        if (
            not isinstance(owner, str)
            or owner not in SEALED_VALUE_OWNERS
            or not isinstance(counts, dict)
            or type(scanned_version) is not int
            or scanned_version < 1
            or any(
                type(version) is not int
                or type(count) is not int
                or version < 1
                or not 0 <= count <= _MAX_SEALED_COUNT
                for version, count in counts.items()
            )
        ):
            raise ApiError("request.validation", status=400, details={"field": "counts"})
        payload = json.dumps({str(version): count for version, count in counts.items()})
        try:
            async with maintenance_transaction(self._app) as conn:
                await conn.execute(
                    text("SELECT m03_vault.report_sealed_values(:o, CAST(:c AS jsonb), :s)"),
                    {"o": owner, "c": payload, "s": scanned_version},
                )
        except DBAPIError as exc:
            if raised_code(exc) == "request.validation":
                raise ApiError(
                    "request.validation", status=400, details={"field": "counts"}
                ) from None
            raise database_error(exc) from None

    # --- Signing: the installation root (phase 3, P3S-1; ``root_key``) ---------------------------

    async def installation_root_public_key(self) -> tuple[str, bytes]:
        """ADR 0018: ``(key_id, public key)`` of the installation root, made on first use. No
        credential (installation scope); the private half never leaves this process."""
        self._enter()
        root = await self._installation_root()
        return root.key_id, root.public_bytes

    async def sign(
        self,
        ctx: TenantContext,
        scope: Literal["publisher", "installation_root"],
        key_id: str,
        digest: bytes,
    ) -> bytes:
        """ADR 0018 ``sign(scope, keyId, digest)`` for scope ``installation_root`` (P3S-1): the
        installation operator only, the root's own key id only, a bare signature back, audited in
        the installation stream. The order of the refusals is ``root_key``'s docstring."""
        self._enter()
        _admit(ctx, SECRETS_KINDS)
        if scope != ROOT_SCOPE:
            raise vault_error("vault.signing_key_not_found")  # publisher keys are phase 5
        if not isinstance(digest, bytes) or not MIN_DIGEST <= len(digest) <= MAX_DIGEST:
            raise ApiError("request.validation", status=400, details={"field": "digest"})
        if not await self._is_operator(ctx):
            raise vault_error("auth.forbidden")
        root = await self._installation_root()
        if not isinstance(key_id, str) or not hmac.compare_digest(
            key_id.encode(), root.key_id.encode()
        ):
            raise vault_error("vault.signing_key_not_found")
        signature = root.sign(digest)
        await self._record(
            ctx,
            "vault.signed",
            "signing_key",
            root.key_id,
            None,
            {"scope": scope, "digest": digest.hex()}
            if len(digest) <= AUDITED_IN_FULL
            else {"scope": scope, "message_sha256": hashlib.sha256(digest).hexdigest()},
        )
        return signature

    async def _is_operator(self, ctx: TenantContext) -> bool:
        """M1's A46 under the caller's own credential: is it the installation operator's?"""
        async with scoped_transaction(self._app, ctx) as conn:
            answer = (
                await conn.execute(text("SELECT oaf.current_credential_is_operator()"))
            ).scalar_one_or_none()
        return answer is True

    async def _root_row(self) -> Any:
        async with maintenance_transaction(self._notify_engine()) as conn:
            return (
                await conn.execute(
                    text(
                        "SELECT secret_id, key_version, nonce, ciphertext, master_key_id, "
                        "wrapped_dek FROM oaf.installation_root_key()"
                    )
                )
            ).first()

    async def _installation_root(self) -> RootKey:
        """The root, opened; made first when there is none. A row that does not open is a
        data-integrity fault named by its row id, never by anything it holds."""
        row = await self._root_row()
        if row is None:
            await self._create_installation_root()
            row = await self._root_row()
            if row is None:
                raise vault_error("vault.signing_key_not_found")
        try:
            key = self._unwrap_cached(
                ("installation", row.key_version),
                row.master_key_id,
                bytes(row.wrapped_dek),
                crypto.installation_key_aad(row.key_version),
            )
            value = crypto.decode_value(
                crypto.open_sealed(
                    key,
                    bytes(row.nonce),
                    bytes(row.ciphertext),
                    crypto.installation_secret_aad(str(row.secret_id), row.key_version),
                )
            )
            root = RootKey.from_value(value)
        except (crypto.Unopenable, ValueError, KeyError) as exc:
            raise vault_error(
                "platform.internal", row_id=str(row.secret_id), **key_file_detail(exc)
            ) from None
        masking.remember(root.private_hex())
        return root

    async def _create_installation_root(self) -> None:
        """A fresh root sealed under the active installation key and stored through its definer,
        which admits one row only: a call that loses a race stores nothing and the caller reads
        the root that won. Retried when the installation key moves between the read and the
        write, as ``store_installation_secret`` is."""
        root = RootKey.generate()
        masking.remember(root.private_hex())
        value = root.to_value()
        plaintext = crypto.encode_value(
            value.kind, {k: v.get_secret_value() for k, v in value.fields.items()}
        )
        for _attempt in range(3):
            try:
                version, key = await self._installation_key(None)
            except crypto.Unopenable as exc:
                raise vault_error("vault.unavailable", **key_file_detail(exc)) from None
            nonce = crypto.new_nonce()
            secret_id = str(uuid.UUID(hashlib.sha256(nonce).hexdigest()[:32]))
            ciphertext = crypto.seal_at(
                key, nonce, plaintext, crypto.installation_secret_aad(secret_id, version)
            )
            try:
                async with maintenance_transaction(self._notify_engine()) as conn:
                    made = (
                        await conn.execute(
                            text("SELECT oaf.create_installation_root_key(:v, :n, :c)"),
                            {"v": version, "n": nonce, "c": ciphertext},
                        )
                    ).scalar_one()
            except DBAPIError as exc:
                if raised_code(exc) == "vault.rotation_in_progress":
                    continue
                raise database_error(exc) from None
            if made is not None:
                if str(made) != secret_id:
                    raise vault_error("platform.internal", row_id=str(made))
                await self._record(
                    None,
                    "vault.installation_root_key.created",
                    "installation_secret",
                    secret_id,
                    None,
                    {"key_id": root.key_id},
                )
            return
        raise vault_error("vault.rotation_in_progress")


class ModuleClient:
    """``vault.for_module(module)``: ``use_secret`` under a declared in-process module identity."""

    def __init__(self, vault: PostgresVault, module: str) -> None:
        self._vault = vault
        self.module = module

    async def use_secret(self, ctx: TenantContext, secret_id: str, reason: str) -> SecretValue:
        return await self._vault._use_secret(self.module, ctx, secret_id, reason)

    # --- ProviderKeySecrets (contract M03 section 2): M4's door, and M4's alone ------------------

    async def create_provider_key_secret(
        self, ctx: TenantContext, provider_id: str, value: SecretValue
    ) -> SecretMeta:
        return await self._vault._create_provider_key(self.module, ctx, provider_id, value)

    async def replace_provider_key_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        return await self._vault._replace_provider_key(self.module, ctx, secret_id, value)

    async def delete_provider_key_secret(self, ctx: TenantContext, secret_id: str) -> None:
        await self._vault._delete_provider_key(self.module, ctx, secret_id)

    # --- ChatAdapterSecrets (contract M03 section 2, P4S-31): M13's door (oaf-api#63) ----------
    #
    # Purpose `chat_adapter` (m03_vault/0026), admitted for M13 alone; every other module gets
    # `vault.service_not_allowed`. The token is bound to its URL by M13, which discards the secret
    # and stores a new one when the URL changes, so a replace in place is not offered: a token
    # under a new URL is a new secret, never the old id with new content.

    async def create_chat_adapter_secret(
        self, ctx: TenantContext, adapter: Literal["mattermost"], value: SecretValue
    ) -> SecretMeta:
        return await self._vault._create_chat_adapter(self.module, ctx, adapter, value)

    async def replace_chat_adapter_secret(
        self, ctx: TenantContext, secret_id: str, value: SecretValue
    ) -> SecretMeta:
        raise vault_error("vault.service_not_allowed")

    async def delete_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> None:
        await self._vault._delete_chat_adapter(self.module, ctx, secret_id)

    async def use_chat_adapter_secret(self, ctx: TenantContext, secret_id: str) -> SecretValue:
        """M13's read of the tenant's chat token for a delivery under the ``run`` that owns a
        pending action (oaf-kernel#231; M13 section 2: "reads the adapter's bot token through its
        own in-process M3 door"). ``use_secret`` admits no ``run`` and must not; this door does,
        for module M13 alone, for purpose ``chat_adapter`` alone (any other secret answers
        ``vault.secret_not_found``), with reason ``chat_delivery``, and the access log names the
        run, as the broker's provider-key read does."""
        _admit(ctx, frozenset({"run"}))
        return await self._vault._use_secret(
            self.module,
            ctx,
            secret_id,
            CHAT_DELIVERY_REASON,
            kinds=frozenset({"run"}),
            run=ctx.actor.id,
            modules=frozenset({CHAT_ADAPTER_MODULE}),
            purpose=CHAT_ADAPTER_PURPOSE,
        )
