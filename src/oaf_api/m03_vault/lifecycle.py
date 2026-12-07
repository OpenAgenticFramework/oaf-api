# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``MasterKeys``: the master key's first-run, backup, restore, destroy and health half (contract
M03 section 2 ``MasterKeys``; ADR 0016 points 3a, 6a, 7 and 10; oaf-api#118).

What is here, and the definers each step runs through:

* ``create_initial_master_key``: a new key in the configured ``MasterKeyStore``, installation key
  version 1 wrapped under it, then A111 with the rotation period P, ``kms`` and the key's **key
  check** (``key_check``; NULL on KMS). Under the operator's session (class O) or a setup token's
  hash (class S). Never called at boot.
* ``export_sealed_backup``: the key file sealed under the operator's passphrase (scrypt, then
  AES-256-GCM). A local key file only: on KMS the key material never leaves the KMS.
* ``confirm_backup``: the upload is unsealed, its key id checked against ``mk-`` plus 12 lowercase
  hex **before** it is used in any path, its key compared in constant time with the key file, the
  sealed file stored on the key volume as ``<key_id>.sealed`` (``0600``, directory ``0700``), then
  A120.
* ``restore_from_backup``: M17's restore command, with no credential. The upload is unsealed, its
  key id checked the same way **before** it is used in any path, matched against a master-key row
  that A125 reports under M3's service login, its key proved to be **that** key by the key check
  recorded when the key was created, and only then written back to the key volume. It writes the
  key file and nothing else: no row changes, so an install whose key file was lost comes back
  without the database being touched.
* ``destroy_retired_master_key``: A121 with the installation's R and G, which re-checks every part
  of ADR 0016 point 3a under ``vault_state FOR UPDATE`` and names each failing part. The key file
  and its sealed backup are deleted **only after that transaction commits**; on a KMS the new key
  is checked to be unwrapping first and the old key's deletion is then scheduled (point 8). If
  that step fails, the destruction stays **pending** -- the row says destroyed while the store
  still holds the key -- which is audited, and ``complete_pending_destructions`` finishes it at
  the next process start, the next ``vault_health`` pass or the next destruction.
* ``destroy_retired_installation_key``: A124 (M03 OQ 7, oaf-api#137), under the operator's session
  or M3's service login. A retired installation-key version is deleted only once no installation
  secret uses it and both owners of sealed values have reported 0 on it since its rotation;
  otherwise the refusal names what failed. The reports themselves are ``PostgresVault``'s
  ``report_sealed_values`` (A123).
* ``sealed_backups_for_backup_command``: M17's backup command. The sealed files on the key volume
  of every key still within R, and **never one past R** — otherwise the backup set would carry the
  means to undo the crypto-shred of point 6. A sealed file that should be there and cannot be read
  fails the command, naming the file: a smaller backup set reported as success is found out only
  at restore time.
* ``vault_health``: under M3's service login (class V) through A125 (each key's state) and A126 (the
  sign-up keys pending over five minutes); the key file's presence from the store.

The rotations -- ``start_master_rotation``, ``run_scheduled_master_rotation``,
``rotation_progress`` and ``rotate_installation_key`` -- are ``rotation.Rotations`` (oaf-api#119),
not here. ``vault_health().rotation`` is still ``None``: health is not wired to them yet.

No key, passphrase, sealed blob or token hash is put in a message, an error, an audit entry or a
log line. A database refusal reaches a caller only as the M03 code a definer raised; anything else
is ``platform.internal`` without its detail.
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import stat
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import MasterKeyInfo, VaultHealth
from oaf_kernel.db.scope import maintenance_transaction, no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.time import utcnow
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault.errors import (
    database_error,
    key_file_detail,
    raised_code,
    vault_error,
)
from oaf_api.m03_vault.master import (
    KeyFileDamaged,
    MasterKeyStore,
    entry_exists,
    valid_key_id,
    write_all,
)
from oaf_api.m03_vault.vault import who_acts

logger = logging.getLogger(__name__)

AuditSink = Callable[[AuditEntry], Awaitable[None]]

# The sealed backup (ADR 0016 point 7): MAGIC | salt | nonce | AES-256-GCM under
# scrypt(passphrase, salt) of {"key_id", "key"}, the header bound as associated data. scrypt at
# n = 2^15, r = 8, p = 1 (32 MiB).
MAGIC = b"OAFMK1\0"
SALT_BYTES = 16
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
MAX_SEALED_BYTES = 4096
PENDING_SIGNUP_AFTER = timedelta(minutes=5)

# ``past_retention`` is computed here rather than in Python (oaf-api#223): whether a retired key is
# past R decides what ``sealed_backups_for_backup_command`` puts in a backup set, and a backup set
# built on a clock running behind the database's carries a key whose era the database considers
# crypto-shredded. A121 refuses a premature destroy on ``now()`` either way, so the two now read
# the same clock. A retired key whose ``retired_at`` is somehow NULL reads as *not* past R: the
# backup command keeps it and health does not ask the operator to destroy it, which is the
# direction that loses nothing. ``master_key_status`` is M3's own definer and this wraps it, so no
# migration is involved.
STATUS_SQL = (
    "SELECT s.*, (s.state = 'retired' AND s.retired_at IS NOT NULL "
    "AND s.retired_at + CAST(:retention AS interval) <= now()) AS past_retention "
    "FROM m03_vault.master_key_status(:hash) s ORDER BY s.created_at, s.key_id"
)
PENDING_SQL = "SELECT m03_vault.pending_signup_key_count(:after)"
DESTROY_SQL = "SELECT m03_vault.destroy_retired_master_key(:key, :retention, :grace)"
DESTROY_INSTALLATION_SQL = "SELECT m03_vault.destroy_retired_installation_key(:version)"
KEY_CHECK_SQL = "SELECT m03_vault.master_key_check(:key)"

# The key check (oaf-api#118 round 1): HMAC-SHA256 under the key over this label and the key id.
# Recorded with the key's row when it is created, so a restore can prove an upload holds *that*
# key and not merely bytes sealed under the right id. A commitment, not key material.
KEY_CHECK_LABEL = b"oaf master key check v1\0"

# ADR 0016 point 3a's parts. A121 collects the ones that fail and raises them in the DETAIL as its
# own short words; the contract's detail names them as the fake does, so this is that map. An
# unmapped word is passed through rather than dropped, so a part added to A121 later shows up in
# the detail instead of silently vanishing from it.
DESTROY_PARTS = {
    "rows": "zero_rows",
    "retention": "retention_elapsed",
    "grace": "grace_elapsed",
    "backup": "new_backup_confirmed",
}
# Hosted only (point 3a): in place of the new key's sealed backup, the new KMS key must be enabled
# and unwrapping. A121 skips its ``backup`` part when ``vault_state.kms`` is true, so this part is
# checked here, where the KMS is reachable, and never inside the database.
KMS_NEW_KEY_PART = "new_key_usable"


class BackupInvalid(Exception):
    """An upload that does not unseal, is malformed, or names no acceptable key id."""


class SealedBackupUnreadable(Exception):
    """M17's backup command cannot carry a sealed backup it must carry. The command fails rather
    than hand back a smaller set as if it were whole; the message names the file and never its
    contents."""

    def __init__(self, name: str, why: str) -> None:
        super().__init__(
            f"the sealed backup {name} on the master-key volume cannot be included ({why}); "
            "the backup set was not produced"
        )
        self.file = name


def key_check(key_id: str, key: bytes) -> bytes:
    """The key check recorded for a local key at creation: only ``key`` reproduces it, and it
    reveals nothing about ``key``."""
    return hmac.new(key, KEY_CHECK_LABEL + key_id.encode(), hashlib.sha256).digest()


def _derive(passphrase: SecretStr, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=crypto.KEY_BYTES, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(
        passphrase.get_secret_value().encode()
    )


def seal_backup(key_id: str, key: bytes, passphrase: SecretStr) -> bytes:
    """``key`` sealed under ``passphrase``, naming ``key_id``. The id is not checked here: the
    reader checks it, so a crafted file naming any string is refused where it is read."""
    salt = os.urandom(SALT_BYTES)
    header = MAGIC + salt
    plaintext = json.dumps({"key_id": key_id, "key": key.hex()}, sort_keys=True).encode()
    nonce, ciphertext = crypto.seal(_derive(passphrase, salt), plaintext, header)
    return header + nonce + ciphertext


def unseal_backup(sealed: bytes, passphrase: SecretStr) -> tuple[str, bytes]:
    """``(key_id, key)`` from a sealed backup, the key id already checked against ``mk-`` plus 12
    lowercase hex; ``BackupInvalid`` for anything else, and nothing about why."""
    head = len(MAGIC) + SALT_BYTES
    if (
        not isinstance(sealed, bytes | bytearray)
        or len(sealed) > MAX_SEALED_BYTES
        or len(sealed) <= head + crypto.NONCE_BYTES
        or bytes(sealed[: len(MAGIC)]) != MAGIC
    ):
        raise BackupInvalid
    sealed = bytes(sealed)
    header, nonce, ciphertext = (
        sealed[:head],
        sealed[head : head + crypto.NONCE_BYTES],
        sealed[head + crypto.NONCE_BYTES :],
    )
    try:
        plaintext = crypto.open_sealed(
            _derive(passphrase, sealed[len(MAGIC) : head]), nonce, ciphertext, header
        )
        data = json.loads(plaintext)
        key_id, key = data["key_id"], bytes.fromhex(data["key"])
    except (crypto.Unopenable, ValueError, TypeError, KeyError):
        raise BackupInvalid from None
    if not valid_key_id(key_id) or len(key) != crypto.KEY_BYTES:
        raise BackupInvalid
    return key_id, key


def _refused(exc: DBAPIError) -> ApiError:
    """A definer's refusal of the caller (``42501``: not V, O or S) is ``auth.operator_required``:
    the class checks are inside the definers by design, and for a setup token (class S) there is
    no other check at all. Every other database error is mapped as ``database_error`` maps it."""
    if getattr(exc.orig, "sqlstate", None) == "42501":
        return vault_error("auth.operator_required")
    return database_error(exc)


def _destroy_refused(exc: DBAPIError) -> ApiError:
    """A121's refusal, with the failing parts of point 3a in the detail.

    The parts **are** the answer: ``destroy_condition_not_met`` with nothing in it would tell an
    operator only that something is pending. So a detail this cannot read is reported as
    ``platform.internal`` rather than as a condition with an empty list; nothing was destroyed
    either way, which is the refusing direction.
    """
    if raised_code(exc) != "vault.destroy_condition_not_met":
        return _refused(exc)
    detail = getattr(getattr(exc.orig, "diag", None), "message_detail", None) or ""
    parts = sorted({DESTROY_PARTS.get(word, word) for word in detail.split(",") if word})
    if not parts:
        return vault_error("platform.internal")
    return vault_error("vault.destroy_condition_not_met", failing=parts)


def _installation_destroy_refused(exc: DBAPIError) -> ApiError:
    """A124's refusal, with what failed as its details: ``active``, ``installation_secrets`` (a
    count) and ``pending`` (owner -> count, or ``None`` for an owner that has not reported since
    the rotation). A124 writes them as a JSON object holding counts and owner names only.

    As for A121, a detail this cannot read is ``platform.internal``, never a condition with nothing
    in it; nothing was destroyed either way.
    """
    if raised_code(exc) != "vault.destroy_condition_not_met":
        return _refused(exc)
    detail = getattr(getattr(exc.orig, "diag", None), "message_detail", None) or ""
    try:
        parsed = json.loads(detail)
    except ValueError:
        return vault_error("platform.internal")
    if not isinstance(parsed, dict) or not parsed:
        return vault_error("platform.internal")
    details: dict[str, object] = {}
    if parsed.get("active") is True:
        details["active"] = True
    secrets_on_it = parsed.get("installation_secrets")
    if type(secrets_on_it) is int and secrets_on_it > 0:
        details["installation_secrets"] = secrets_on_it
    pending = parsed.get("pending")
    if isinstance(pending, dict) and pending:
        if not all(
            owner in ("m01", "m13") and (count is None or (type(count) is int and count > 0))
            for owner, count in pending.items()
        ):
            return vault_error("platform.internal")
        details["pending"] = dict(pending)
    if not details:
        return vault_error("platform.internal")
    return vault_error("vault.destroy_condition_not_met", **details)


def _active_refusal() -> list[str]:
    """Point 3a's failing parts for the **active** key, from its state alone.

    A121 answers ``vault.key_not_found`` for a key that is not retired, which is the right answer
    for a key id that names nothing and the wrong one for the active key: that key exists, and what
    is true of it is that the gate does not hold. So this layer refuses it as the condition, with
    the two parts measured from ``retired_at`` — NULL, so neither R nor G can have elapsed — and the
    new key's backup, because the key under the knife *is* the active one and there is no newer key
    whose backup could stand in for it.

    A **pending** key is not answered here: it never becomes destroyable by waiting (A112 destroys
    it, or A113 makes it active), so naming parts that "have not elapsed yet" would tell the
    operator to wait for something that will not come. It is ``vault.key_not_found``, as A121 says.

    ``zero_rows`` is deliberately **not** named: this layer holds no privilege that counts rows,
    and the database gate that does was never reached. Naming it would be a guess in the one field
    an operator reads to decide what to do next.
    """
    return ["grace_elapsed", "new_backup_confirmed", "retention_elapsed"]


def _read_sealed(path: Path, *, confirmed: bool) -> bytes | None:
    """A sealed backup read from the key volume for the backup command.

    ``None`` only when there is no file **and** the key's backup was never confirmed: then there
    is nothing that should have been there. Every other way of not getting a sealed backup out —
    a confirmed key whose file is missing, a file that cannot be opened, a symlink (``O_NOFOLLOW``),
    something that is not a regular file, longer than a sealed backup, or not one at all — raises
    ``SealedBackupUnreadable`` naming the file, because quietly leaving it out would hand back a
    backup set that cannot restore that key.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if confirmed:
            raise SealedBackupUnreadable(
                path.name, "missing, though its backup is confirmed"
            ) from None
        return None
    except OSError as exc:
        raise SealedBackupUnreadable(
            path.name, f"cannot be opened: {exc.strerror or type(exc).__name__}"
        ) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SealedBackupUnreadable(path.name, "not a regular file")
        data = os.read(fd, MAX_SEALED_BYTES + 1)
    except OSError as exc:
        raise SealedBackupUnreadable(
            path.name, f"cannot be read: {exc.strerror or type(exc).__name__}"
        ) from None
    finally:
        os.close(fd)
    if len(data) > MAX_SEALED_BYTES:
        raise SealedBackupUnreadable(path.name, "longer than a sealed backup")
    if not data.startswith(MAGIC):
        raise SealedBackupUnreadable(path.name, "not a sealed backup")
    return data


def _info(row: Any) -> MasterKeyInfo:
    return MasterKeyInfo(
        key_id=row.key_id,
        state=row.state,
        backup_confirmed_at=row.backup_confirmed_at,
        retired_at=row.retired_at,
    )


class MasterKeys:
    """The first-run, backup and health half of ``MasterKeys`` over Postgres.

    ``app`` is the API's ``oaf_app`` engine (operator and setup calls); ``service`` is M3's service
    login ``oaf_vault_service`` (``vault_health``, which takes no ctx). ``backup_dir`` is the
    master-key volume, which holds the sealed backups beside the key files; ``None`` on KMS, where
    there is no key file to seal. ``key_created`` runs after a first key commits (the vault's boot
    check, so a process that had failed closed opens without a restart).
    """

    def __init__(
        self,
        *,
        app: AsyncEngine,
        service: AsyncEngine,
        master: MasterKeyStore,
        backup_dir: Path | None,
        kms: bool,
        rotation_period: timedelta,
        retention: timedelta,
        grace: timedelta = timedelta(hours=6),
        kms_deletion_window: timedelta = timedelta(0),
        audit: AuditSink,
        clock: Callable[[], datetime] = utcnow,
        key_created: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        if kms != (backup_dir is None):
            raise ValueError("a sealed-backup directory is a local key file's, never a KMS key's")
        if rotation_period <= timedelta(0) or retention <= timedelta(0) or grace <= timedelta(0):
            raise ValueError("the rotation period, the retention and the grace must be positive")
        self._app = app
        self._service = service
        self._master = master
        self._backup_dir = backup_dir
        self._kms = kms
        self._period = rotation_period
        self._retention = retention
        self._grace = grace
        self._kms_window = kms_deletion_window
        self._audit = audit
        self._clock = clock
        self._key_created = key_created

    # --- transactions ----------------------------------------------------------------------------

    @asynccontextmanager
    async def _caller_txn(
        self, ctx: TenantContext | None, setup_token_hash: SecretStr | None
    ) -> AsyncIterator[AsyncConnection]:
        """Class O under the operator's own scoped transaction, or class S with no credential and
        the token's hash as the definer's argument. Exactly one of the two."""
        if (ctx is None) == (setup_token_hash is None):
            raise vault_error("auth.operator_required")
        if ctx is not None:
            if ctx.credential != "session":
                raise vault_error("auth.operator_required")
            async with scoped_transaction(self._app, ctx) as conn:
                yield conn
        else:
            async with no_tenant_transaction(self._app) as conn:
                yield conn

    async def _statuses(
        self, conn: AsyncConnection, setup_token_hash: SecretStr | None
    ) -> list[Any]:
        rows = await conn.execute(
            text(STATUS_SQL),
            {
                "hash": None if setup_token_hash is None else setup_token_hash.get_secret_value(),
                "retention": self._retention,
            },
        )
        return list(rows)

    async def _service_statuses(self) -> list[Any]:
        """Every key's state under M3's service login (class V), for the two operations M17's
        commands call with no credential at all."""
        try:
            async with maintenance_transaction(self._service) as conn:
                return await self._statuses(conn, None)
        except DBAPIError as exc:
            raise _refused(exc) from None

    async def _record(self, ctx: TenantContext | None, action: str, key_id: str) -> None:
        actor, source, request_id = who_acts(ctx, "oaf-setup" if ctx is None else "oaf-api")
        await self._audit(
            AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=actor,
                source=source,
                action=action,
                target_kind="master_key",
                target_id=key_id,
                before=None,
                after=None,
                at=self._clock(),
                request_id=request_id,
            )
        )

    # --- MasterKeys ------------------------------------------------------------------------------

    async def create_initial_master_key(
        self, ctx: TenantContext | None = None, *, setup_token_hash: SecretStr | None = None
    ) -> MasterKeyInfo:
        """The first master key and installation key version 1, together (ADR 0006 A4).

        A key already recorded refuses before the store is touched. If the definer then refuses
        (a secret or key row exists, or another initialiser won), the new key is removed again: it
        was never active. If the outcome is unknown (the commit itself failed), the key is kept,
        because it may be the one the database now names.
        """
        try:
            async with self._caller_txn(ctx, setup_token_hash) as conn:
                if await self._statuses(conn, setup_token_hash):
                    raise vault_error("vault.master_key_exists")
        except DBAPIError as exc:
            raise _refused(exc) from None
        key_id = self._master.create_key()
        reached_commit = False
        try:
            wrapped = self._master.wrap(
                key_id, crypto.new_data_key(), crypto.installation_key_aad(1)
            )
            check = None if self._kms else key_check(key_id, self._master.key_material(key_id))
            async with self._caller_txn(ctx, setup_token_hash) as conn:
                await conn.execute(
                    text(
                        "SELECT m03_vault.create_initial_master_key(:hash, :key, :wrapped, "
                        ":period, :kms, :check)"
                    ),
                    {
                        "hash": None
                        if setup_token_hash is None
                        else setup_token_hash.get_secret_value(),
                        "key": key_id,
                        "wrapped": wrapped,
                        "period": self._period,
                        "kms": self._kms,
                        "check": check,
                    },
                )
                [row] = [
                    r for r in await self._statuses(conn, setup_token_hash) if r.key_id == key_id
                ]
                # Past here an error can only come from the commit, whose outcome is unknown.
                reached_commit = True
        except BaseException as exc:
            if not reached_commit:
                self._master.destroy(key_id)
            if isinstance(exc, DBAPIError):
                raise _refused(exc) from None
            raise
        await self._record(ctx, "vault.master_key.created", key_id)
        if self._key_created is not None:
            await self._key_created()
        return _info(row)

    def _sealed_path(self, key_id: str) -> Path:
        if self._backup_dir is None or not valid_key_id(key_id):
            raise vault_error("vault.backup_invalid")
        return self._backup_dir / f"{key_id}.sealed"

    async def _operator_statuses(self, ctx: TenantContext) -> list[Any]:
        try:
            async with self._caller_txn(ctx, None) as conn:
                return await self._statuses(conn, None)
        except DBAPIError as exc:
            raise _refused(exc) from None

    async def export_sealed_backup(
        self, ctx: TenantContext, key_id: str, passphrase: SecretStr
    ) -> bytes:
        """The key file sealed under ``passphrase``. Exporting is not confirming: only an upload
        that unseals and matches confirms the backup."""
        if not valid_key_id(key_id):
            raise vault_error("vault.key_not_found")
        statuses = await self._operator_statuses(ctx)
        if not any(r.key_id == key_id and r.state in ("pending", "active") for r in statuses):
            raise vault_error("vault.key_not_found")
        if self._kms:
            raise vault_error("vault.key_not_found")  # the key material never leaves the KMS
        if not passphrase.get_secret_value():
            raise ApiError("request.validation", status=400, details={"field": "passphrase"})
        try:
            key = self._master.key_material(key_id)
        except crypto.Unopenable as exc:
            # ``from None`` stays -- the store's exception is not the operator's business -- but
            # the file it could not read is: this is the one refusal they can act on, and it used
            # to name nothing (oaf-api#237). The row says the key is there, so an unreadable file
            # is the likeliest reason there is nothing to seal.
            raise vault_error("vault.key_not_found", **key_file_detail(exc)) from None
        sealed = await asyncio.to_thread(seal_backup, key_id, key, passphrase)  # scrypt: off loop
        await self._record(ctx, "vault.master_key_backup.exported", key_id)
        return sealed

    async def confirm_backup(
        self, ctx: TenantContext, sealed: bytes, passphrase: SecretStr
    ) -> MasterKeyInfo:
        """Confirmed only when ``sealed`` unseals under ``passphrase``, names a valid key id and
        carries exactly that key's bytes. The sealed file is stored before A120 runs, and removed
        again if A120 refuses and it was not there before."""
        if self._kms or self._backup_dir is None:
            raise vault_error("vault.backup_invalid")
        # The operator check first (class O, A125), so nothing below runs for any other caller.
        statuses = await self._operator_statuses(ctx)
        try:
            key_id, key = await asyncio.to_thread(unseal_backup, sealed, passphrase)
        except BackupInvalid:
            raise vault_error("vault.backup_invalid") from None
        path = self._sealed_path(key_id)  # the id was checked by unseal_backup and again here
        try:
            mine = self._master.key_material(key_id)
        except crypto.Unopenable as exc:
            # ``from None`` stays, for the reason above. Naming the file matters more here than
            # anywhere: the refusal says the **backup** is invalid when the fault may be the key
            # file on the volume, and an operator reading only the code would discard a good
            # backup (oaf-api#237).
            raise vault_error("vault.backup_invalid", **key_file_detail(exc)) from None
        if not hmac.compare_digest(mine, key):
            raise vault_error("vault.backup_invalid")
        if not any(r.key_id == key_id and r.state in ("pending", "active") for r in statuses):
            raise vault_error("vault.key_not_found")
        created = self._store_sealed(path, bytes(sealed))
        try:
            async with self._caller_txn(ctx, None) as conn:
                await conn.execute(
                    text("SELECT m03_vault.confirm_master_key_backup(:key)"), {"key": key_id}
                )
                [row] = [r for r in await self._statuses(conn, None) if r.key_id == key_id]
        except BaseException as exc:
            if created:
                path.unlink(missing_ok=True)
            if isinstance(exc, DBAPIError):
                raise _refused(exc) from None
            raise
        # Audited once, when this call is the one that confirmed it (A120 sets the time once).
        if not any(r.key_id == key_id and r.backup_confirmed_at is not None for r in statuses):
            await self._record(ctx, "vault.master_key_backup.confirmed", key_id)
        return _info(row)

    def _store_sealed(self, path: Path, sealed: bytes) -> bool:
        """``path`` written once, mode ``0600``, in a ``0700`` directory; whether it was created
        now. An existing file is a backup of this key stored by an earlier upload (confirmed, or
        whose A120 call never completed) and is left as it is: it opens to the same key."""
        directory = path.parent
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink() or not directory.is_dir():
            raise vault_error("platform.internal")
        os.chmod(directory, 0o700)
        if path.exists() or path.is_symlink():
            return False
        tmp = directory / f".{path.name}.{os.urandom(6).hex()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
                write_all(fd, sealed)
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(tmp, path)  # fails rather than replace a file that appeared meanwhile
            except FileExistsError:
                return False
        finally:
            tmp.unlink(missing_ok=True)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return True

    async def _restore_reads(self, key_id: str) -> tuple[Any | None, bytes | None]:
        """The key's row (A125) and its key check, in one transaction under M3's service login."""
        try:
            async with maintenance_transaction(self._service) as conn:
                row = next(
                    (r for r in await self._statuses(conn, None) if r.key_id == key_id), None
                )
                check = (await conn.execute(text(KEY_CHECK_SQL), {"key": key_id})).scalar_one()
        except DBAPIError as exc:
            raise _refused(exc) from None
        return row, None if check is None else bytes(check)

    async def restore_from_backup(self, sealed: bytes, passphrase: SecretStr) -> MasterKeyInfo:
        """M17's restore command: the key file written back from a sealed backup, nothing else.

        There is no operator session here — the install may have no database row to authenticate
        against yet — so the only reads are under M3's own service login. The key id is checked
        against ``mk-`` plus 12 lowercase hex by ``unseal_backup``, and again by the store before it
        becomes a path; a backup naming a key this install does not have, or one already destroyed,
        is ``vault.key_not_found``.

        **The backup must prove it holds that key.** The passphrase only proves who sealed it, and
        ``seal_backup`` will seal any bytes under any id. So the key inside is checked against the
        key check recorded when the key was created (``key_check``); bytes that merely carry the
        right id are ``vault.backup_invalid``, and nothing is written. A key created before key
        checks existed has none, and then the only thing a backup can be proved against is an
        identical key file already on the volume: it is restored over that (a no-op) and never into
        a gap, which is refused as ``vault.backup_invalid``.

        **A file already on the volume is never replaced.** One that is not a readable key, or
        whose bytes fail the key check this backup passes, raises ``KeyFileDamaged`` naming that
        file: the fault is on the volume, not in the backup, and only the operator can move it.

        **A destruction wins.** The row is read again after the file is written; a destroy that
        committed in between has its file removed again and the restore is ``vault.key_not_found``.

        Nothing in the database changes. Restoring the **active** key's file re-runs the vault's
        fail-closed boot check, so a process that started locked opens without a restart.
        """
        if self._kms:
            # Hosted: the key material never left the KMS, so there is no sealed file to import.
            raise vault_error("vault.backup_invalid")
        try:
            key_id, key = await asyncio.to_thread(unseal_backup, sealed, passphrase)
        except BackupInvalid:
            raise vault_error("vault.backup_invalid") from None
        row, check = await self._restore_reads(key_id)
        if row is None or row.state == "destroyed":
            raise vault_error("vault.key_not_found")
        if check is not None:
            if not hmac.compare_digest(key_check(key_id, key), check):
                raise vault_error("vault.backup_invalid")
        else:
            try:
                present = self._master.key_material(key_id)
            except crypto.Unopenable as exc:
                # ``from None`` stays. The key has no recorded check, so the file already on the
                # volume is the only thing this backup can be proved against: which file that is
                # is the whole of what the operator needs (oaf-api#237).
                raise vault_error("vault.backup_invalid", **key_file_detail(exc)) from None
            if not hmac.compare_digest(present, key):
                raise vault_error("vault.backup_invalid")
        try:
            await asyncio.to_thread(self._master.restore_key, key_id, key)
        except crypto.Unopenable as exc:
            if check is not None:
                # The backup passed the key check, so the different key on the volume is the one
                # that is wrong.
                raise KeyFileDamaged(
                    f"{key_id}.key", "it holds a different key from the one this id was made with"
                ) from None
            # ``from None`` stays; the file the store refused to write over is named, as the
            # ``KeyFileDamaged`` branch above already names its own.
            raise vault_error("vault.backup_invalid", **key_file_detail(exc)) from None
        after, _ = await self._restore_reads(key_id)
        if after is None or after.state == "destroyed":
            await asyncio.to_thread(self._master.destroy, key_id)
            raise vault_error("vault.key_not_found")
        await self._record(None, "vault.master_key.restored", key_id)
        if after.state == "active" and self._key_created is not None:
            await self._key_created()
        return _info(after)

    async def destroy_retired_master_key(self, ctx: TenantContext, key_id: str) -> MasterKeyInfo:
        """A retired key destroyed once every part of ADR 0016 point 3a holds (A121, which
        re-checks all of them under ``vault_state FOR UPDATE``), otherwise a refusal naming each
        part that fails. A pending key is ``vault.key_not_found``, as A121 says; the active key is
        the condition, with its parts (``_active_refusal``).

        **The files go after the commit, never before.** If the row cannot be marked destroyed,
        deleting the key file first would leave a live key with nothing to open it — the one
        unrecoverable outcome in this module. So the order is: check, commit, then delete the key
        file and its sealed backup (on a KMS, schedule the key's deletion).

        **A failure after the commit is never silent.** The destruction has happened in the
        database and is audited as ``vault.master_key.destroyed`` either way. If removing the files
        or scheduling the KMS deletion fails, the key is left **destroy pending** — the row says
        destroyed and the store still holds it — which is audited as
        ``vault.master_key.destroy_pending`` and logged, and the call still answers the destroyed
        key, because that is what the database now says. ``complete_pending_destructions`` finishes
        every pending destruction: at the next process start, at every ``vault_health`` pass, and
        at the end of this call for keys an earlier one left. Removing a file and re-scheduling a
        KMS deletion are both idempotent, so finishing twice costs nothing.
        """
        if not valid_key_id(key_id):
            raise vault_error("vault.key_not_found")
        statuses = await self._operator_statuses(ctx)
        current = next((r for r in statuses if r.key_id == key_id), None)
        if current is None or current.state in ("destroyed", "pending"):
            raise vault_error("vault.key_not_found")
        active = next((r for r in statuses if r.state == "active"), None)
        if current.state != "retired":
            raise vault_error("vault.destroy_condition_not_met", failing=_active_refusal())
        if self._kms and (active is None or not self._master.has_key(active.key_id)):
            raise vault_error("vault.destroy_condition_not_met", failing=[KMS_NEW_KEY_PART])
        try:
            async with self._caller_txn(ctx, None) as conn:
                await conn.execute(
                    text(DESTROY_SQL),
                    {"key": key_id, "retention": self._retention, "grace": self._grace},
                )
                [row] = [r for r in await self._statuses(conn, None) if r.key_id == key_id]
        except DBAPIError as exc:
            raise _destroy_refused(exc) from None
        failure = await asyncio.to_thread(self._remove_destroyed, key_id)
        await self._record(ctx, "vault.master_key.destroyed", key_id)
        if failure is not None:
            logger.error(
                "master key %s is destroyed in the database but its removal failed (%s); it is "
                "pending and the next start or health pass completes it",
                key_id,
                failure,
            )
            await self._record(ctx, "vault.master_key.destroy_pending", key_id)
        # Keys an earlier destruction left pending (a crash or a failure after its commit).
        await self._complete(r.key_id for r in statuses if r.state == "destroyed")
        return _info(row)

    async def destroy_retired_installation_key(
        self, ctx: TenantContext | None, key_version: int
    ) -> None:
        """Contract ``destroy_retired_installation_key`` (M03 OQ 7) through A124: a retired
        installation-key version deleted once no installation secret uses it and both owners of
        sealed values (``m01``, ``m13``) have reported 0 on it since the rotation that retired it.

        The operator's session (``ctx``) or the maintenance job (``None``, M3's service login).
        A124 re-checks everything under ``vault_state FOR UPDATE``; a refusal is
        ``vault.destroy_condition_not_met`` with what failed in its details, the active version
        included, and an unknown version is ``vault.key_not_found``. Nothing here reads or returns
        a key: the version is deleted in the database, and the wrapped key goes with its row.
        """
        if type(key_version) is not int or key_version < 1:
            raise vault_error("vault.key_not_found")
        if ctx is not None and ctx.credential != "session":
            raise vault_error("auth.operator_required")
        try:
            if ctx is None:
                async with maintenance_transaction(self._service) as conn:
                    await conn.execute(text(DESTROY_INSTALLATION_SQL), {"version": key_version})
            else:
                async with scoped_transaction(self._app, ctx) as conn:
                    await conn.execute(text(DESTROY_INSTALLATION_SQL), {"version": key_version})
        except DBAPIError as exc:
            raise _installation_destroy_refused(exc) from None
        actor, source, request_id = who_acts(ctx, "oaf-maintenance")
        await self._audit(
            AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=actor,
                source=source,
                action="vault.installation_key.destroyed",
                target_kind="installation_key",
                target_id=str(key_version),
                before=None,
                after=None,
                at=self._clock(),
                request_id=request_id,
            )
        )

    def _remove_destroyed(self, key_id: str) -> str | None:
        """The store's copy of a destroyed key removed (a KMS key: its deletion scheduled) and its
        sealed backup deleted; ``None``, or the class of the error that stopped it. Never raises:
        the caller has a committed destruction to report either way."""
        try:
            self._master.destroy(key_id)
            if self._backup_dir is not None:
                self._sealed_path(key_id).unlink(missing_ok=True)
        except Exception as exc:  # noqa: BLE001 -- reported as pending, never swallowed
            return type(exc).__name__
        return None

    def _destruction_pending(self, key_id: str) -> bool:
        if self._master.holds(key_id):
            return True
        return self._backup_dir is not None and entry_exists(self._sealed_path(key_id))

    async def _complete(self, key_ids: Any) -> list[str]:
        """Finish each destroyed key whose removal is pending; the ids still pending after."""
        still: list[str] = []
        for key_id in key_ids:
            if not await asyncio.to_thread(self._destruction_pending, key_id):
                continue
            failure = await asyncio.to_thread(self._remove_destroyed, key_id)
            if failure is None:
                await self._record(None, "vault.master_key.destroy_completed", key_id)
            else:
                logger.error(
                    "master key %s is still destroy pending: removing it failed again (%s)",
                    key_id,
                    failure,
                )
                still.append(key_id)
        return still

    async def complete_pending_destructions(self) -> list[str]:
        """Every destruction the database has committed and the store has not finished, finished
        now: each destroyed key the store still holds removed (a KMS key re-scheduled), each
        completion audited as ``vault.master_key.destroy_completed``. Returns the key ids still
        pending, which are logged. Run at process start and from ``vault_health``."""
        statuses = await self._service_statuses()
        return await self._complete(r.key_id for r in statuses if r.state == "destroyed")

    async def sealed_backups_for_backup_command(self) -> list[bytes]:
        """M17's backup command: the sealed backup of every key still within R, by key id.

        A key past R, and a destroyed one, are left out: a backup set carrying them would carry
        the means to open a database backup from their era and undo the crypto-shred of point 6.
        A key whose backup was never confirmed has no sealed file, and that is not an error. Any
        sealed file that should be carried and cannot be raises ``SealedBackupUnreadable`` naming
        it, and no set is returned: there is no partial success. Hosted: none at all, because the
        KMS holds the key and nothing was ever sealed.
        """
        if self._backup_dir is None:
            return []
        found: list[bytes] = []
        for row in sorted(await self._service_statuses(), key=lambda r: r.key_id):
            if row.state == "destroyed" or row.past_retention:
                continue
            if not valid_key_id(row.key_id):  # pragma: no cover - the column's own CHECK
                raise vault_error("platform.internal")
            sealed = await asyncio.to_thread(
                _read_sealed,
                self._backup_dir / f"{row.key_id}.sealed",
                confirmed=row.backup_confirmed_at is not None,
            )
            if sealed is not None:
                found.append(sealed)
        return found

    async def vault_health(self) -> VaultHealth:
        """Under M3's service login: each key's state (A125), the sign-up keys pending over five
        minutes (A126), and whether the active key's file is present. Fails closed: no active key
        reads as ``key_file_ok`` false.

        Each pass also finishes any destruction left pending (``complete_pending_destructions``).
        That never fails the health read: a pass that cannot finish one logs it and tries again
        next time."""
        try:
            await self.complete_pending_destructions()
        except Exception:  # noqa: BLE001 -- health must answer; the pending key is logged
            logger.exception("finishing pending master-key destructions failed")
        try:
            async with maintenance_transaction(self._service) as conn:
                statuses = await self._statuses(conn, None)
                pending = (
                    await conn.execute(text(PENDING_SQL), {"after": PENDING_SIGNUP_AFTER})
                ).scalar_one()
        except DBAPIError as exc:
            raise _refused(exc) from None
        active = next((r for r in statuses if r.state == "active"), None)
        key_ok = active is not None and self._master.has_key(active.key_id)
        past_retention = [r.key_id for r in statuses if r.past_retention]
        bound = self._period + self._retention + (self._kms_window if self._kms else timedelta(0))
        return VaultHealth(
            key_file_ok=key_ok,
            missing_key_id=None if active is None or key_ok else active.key_id,
            backup_confirmed=active is not None and active.backup_confirmed_at is not None,
            rotation=None,
            retired_backups_to_destroy=past_retention,
            deletion_bound_days=bound.days,
            pending_signup_keys_over_5_min=int(pending),
        )

    async def master_key_infos(self, ctx: TenantContext) -> list[MasterKeyInfo]:
        """Every key's state, for ``getVaultStatus`` (class O)."""
        return [_info(r) for r in await self._operator_statuses(ctx)]
