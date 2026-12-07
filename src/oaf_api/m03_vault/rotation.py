# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Master-key and installation-key rotations (oaf-api#119, ADR 0016 point 3).

The activation half is two definers under the caller's own login (A112, A113): the operator's for
``startMasterKeyRotation``, M3's service login for the scheduled rotation. The re-wrap pass that
follows is A114-A116 under M3's service login, **one row per transaction**, so a rotation can run
for as long as it needs while every reader keeps reading. Nothing here holds a lock across rows:
A113 takes ``vault_state FOR UPDATE`` for the moment of the swap, and each re-wrap takes
``FOR SHARE`` and updates only where the row is still on the old key.

**The check this module exists to make.** A115 and A116 receive a new wrap as opaque bytes. The
database cannot tell whether that blob opens to the same data key as the old one — it has no key
material and could not use it if it had. So a wrong wrap stored here is accepted by the definer,
leaves the row looking rotated, keeps the guard green, and destroys the secret at the moment the old
master key is destroyed, which may be weeks later and will not look like this code's fault. Before
every re-wrap this module therefore unwraps its *own* new blob and compares the result against the
old data key, in constant time, and a row that does not match is never written.

``rotate_tenant_key`` is ``PostgresVault``'s (oaf-api#348): a tenant rotation re-encrypts that
tenant's secrets under the caller's own credential, which is the vault's path.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import RotationProgress
from oaf_kernel.db.scope import maintenance_transaction, scoped_transaction
from oaf_kernel.time import utcnow
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m03_vault import crypto
from oaf_api.m03_vault.errors import database_error, raised_code, vault_error
from oaf_api.m03_vault.lifecycle import key_check
from oaf_api.m03_vault.master import MasterKeyStore

logger = logging.getLogger(__name__)

#: How many rows A114 is asked for at a time. The batch bounds the *cursor*, not a transaction:
#: each row in the batch is still re-wrapped in a transaction of its own.
BATCH = 100
#: How many times an installation rotation re-reads the version after losing a race for it.
INSTALLATION_ATTEMPTS = 3

Kind = Literal["master", "installation"]


@dataclass
class RotationStats:
    """What a rotation did, as the rotation itself can honestly report it.

    Deliberately **not** carrying a count of concurrent reads. A rotation that reported how many
    reads overlapped it would be asserting a fact about callers it does not control, and a test
    reading that number from the thing under test could not fail. The suite counts overlap from the
    readers' side; see ``tests/m03/test_rotation_concurrency.py``.
    """

    kind: Kind
    started_at: datetime
    rewrapped: int = 0
    damaged_rows: int = 0
    new_key_id: str = ""
    retired_key_id: str = ""
    #: Rows still on a key other than the active one when the pass finished. Zero after a clean
    #: rotation; non-zero exactly when ``damaged_rows`` is, which is the state that keeps the old
    #: key alive on purpose.
    rows_on_old_key: int = 0
    damaged: list[str] = field(default_factory=list)

    def as_progress(self, rows_left: int | None = None) -> RotationProgress:
        """The contract's ``RotationProgress``: counts and a time, never a row's identity."""
        return RotationProgress(
            kind=self.kind,
            rows_left=self.rows_on_old_key if rows_left is None else rows_left,
            damaged_rows=self.damaged_rows,
            started_at=self.started_at,
        )


@dataclass(frozen=True)
class RotationCounts:
    """What A122 reports: counts and the active master key id.

    No key material and no row contents — the counts are the whole answer, which is why the read is
    safe to expose on an operator route.
    """

    active_key_id: str
    tenant_keys_off_active: int
    installation_keys_off_active: int
    installation_secrets_off_active: int
    #: The version the installation rotation binds ``+ 1`` into its wrap (m03_vault/0014).
    active_installation_key_version: int

    @property
    def master_rows_left(self) -> int:
        """Key rows a master rotation has still to re-wrap."""
        return self.tenant_keys_off_active + self.installation_keys_off_active


class _NotDue(Exception):  # noqa: N818 - a control-flow signal, mapped before any caller sees it
    """A112 or A113 refused M3's service login with ``42501``: the active key is not due yet."""


class _Probe(Exception):  # noqa: N818 - a control-flow sentinel, not an error anybody sees
    """Raised inside the dry run of A112 so its transaction rolls back whatever A112 did."""


def _same_data_key(a: bytes, b: bytes) -> bool:
    """Whether two data keys are the same, in constant time.

    ``==`` on bytes short-circuits at the first differing byte, so the time it takes reports how
    much of the key the caller guessed. The comparison is of our own unwrap against our own data
    key, so the attacker-controlled path is narrow — but this runs once per row over every secret in
    the installation, which is the most generous timing oracle in the module, and
    ``compare_digest`` costs nothing.
    """
    return hmac.compare_digest(a, b)


#: A114 orders installation rows (tenant NULL) with the nil uuid in the tenant's place, and refuses
#: a cursor with only some of its three parts set -- so an installation row's cursor names the nil
#: uuid, never NULL.
NIL_TENANT = "00000000-0000-0000-0000-000000000000"


def _cursor_after(row: Any) -> tuple[str, str, int]:
    """A114's cursor for the rows after ``row``: all three parts set, always."""
    tenant = str(row.tenant_id) if row.tenant_id is not None else NIL_TENANT
    return str(row.scope), tenant, int(row.key_version)


def _refused_caller(exc: DBAPIError) -> bool:
    return getattr(exc.orig, "sqlstate", None) == "42501"


class Rotations:
    """Master and installation key rotations over Postgres.

    ``app`` is the API's ``oaf_app`` engine, used for the operator's half (A112, A113, A117, A122);
    ``service`` is M3's ``oaf_vault_service`` login, which is the only role that may execute the
    re-wrap and re-encrypt definers (A114-A116, A118, A119), and runs the scheduled rotation.

    ``rotation_period`` is P (ADR 0016 point 6): A113 sets the new key's ``rotation_due_at`` to
    now + P. It is the installation's setting, the one ``MasterKeys`` is built with.
    """

    def __init__(
        self,
        *,
        app: AsyncEngine,
        service: AsyncEngine,
        master: MasterKeyStore,
        rotation_period: timedelta,
        kms: bool = False,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._app = app
        self._service = service
        self._master = master
        self._period = rotation_period
        self._kms = kms
        self._clock = clock
        self._wrap_hook: Callable[[bytes], bytes] | None = None
        # One re-wrap pass at a time in this process: a route's background pass and the scheduled
        # run's resumption would otherwise walk the same rows twice. Two processes may still both
        # run one; every write is conditional on the row still being on the old key, so the second
        # writer's update is a no-op (A115, A116 return false), never a lost write.
        self._pass_lock = asyncio.Lock()
        # The pass this process is running, per kind, for ``rotation_progress``.
        self._running: dict[Kind, RotationStats] = {}
        self._last: dict[Kind, RotationStats] = {}
        self._background: set[asyncio.Task[None]] = set()

    # -- the seam the damaged-row test uses ------------------------------------------------------

    @contextmanager
    def substituted_wrap(self, make: Callable[[bytes], bytes]) -> Iterator[None]:
        """Replace what gets wrapped, for the test that plants a wrap of the wrong data key.

        A production seam for a test is usually a smell, and the alternative here is worse: the
        test would have to patch ``MasterKeyStore.wrap`` globally, which also patches the unwrap
        side's expectations and the activation's own wrap, so the planted row would no longer be
        the only thing that changed. This narrows the substitution to the data key handed to
        ``wrap`` inside the re-wrap pass, which is exactly the one input the verification is meant
        to catch.
        """
        previous = self._wrap_hook
        self._wrap_hook = make
        try:
            yield
        finally:
            self._wrap_hook = previous

    # -- transactions -----------------------------------------------------------------------------

    def _caller(self, ctx: TenantContext | None) -> Any:
        """Class O under the operator's own scoped transaction, or class V with no credential."""
        if ctx is None:
            return maintenance_transaction(self._service)
        if ctx.credential != "session":
            raise vault_error("auth.operator_required")
        return scoped_transaction(self._app, ctx)

    # -- the master rotation ---------------------------------------------------------------------

    async def start_master_rotation(self, ctx: TenantContext | None) -> RotationProgress:
        """Contract ``MasterKeys.start_master_rotation``: activate, then the whole re-wrap pass.

        This waits for the pass. ``startMasterKeyRotation`` does not -- it calls
        ``begin_master_rotation`` -- and the contract suite's callers want the finished numbers.
        """
        return (await self.run_master_rotation(ctx)).as_progress()

    async def run_master_rotation(self, ctx: TenantContext | None) -> RotationStats:
        """Register and activate a new master key, then re-wrap every row; the full numbers.

        With no ``ctx`` this is the scheduled path, which the definers admit only once the active
        key is due; before that the answer is ``auth.operator_required`` -- without an operator,
        nobody may rotate early. ``run_scheduled_master_rotation`` asks first and never gets it.
        """
        try:
            stats = await self._activate(ctx)
        except _NotDue:
            raise vault_error("auth.operator_required") from None
        await self._pass(stats)
        return stats

    async def begin_master_rotation(self, ctx: TenantContext) -> RotationProgress:
        """``startMasterKeyRotation``: A112 and A113 under the operator, then the re-wrap pass
        under M3's service login **in the background** (contract M03 section 2, *Who calls which*).

        The answer is the progress at activation: every key row is still on the old key. A process
        that stops mid-pass loses nothing -- the rows stay on the retired key, which stays alive
        because they reference it, and the next scheduled run resumes the pass.
        """
        stats = await self._activate(ctx)
        counts = await self.rotation_counts(None)
        task = asyncio.create_task(self._background_pass(stats))
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return stats.as_progress(rows_left=counts.master_rows_left)

    async def _background_pass(self, stats: RotationStats) -> None:
        try:
            await self._pass(stats)
        except Exception as exc:  # noqa: BLE001 - a background task has nobody else to report to
            # The pass is resumable and the rows it did not reach keep the old key alive; what is
            # lost is only this run's report. The exception's type, never its text or traceback:
            # a database error carries the statement and can carry its parameters, which here are
            # wrapped keys.
            logger.warning(
                "master rotation: the background re-wrap pass stopped (%s); the next scheduled "
                "run resumes it",
                type(exc).__name__,
            )

    async def run_scheduled_master_rotation(self) -> RotationProgress | None:
        """Contract ``MasterKeys.run_scheduled_master_rotation``: daily installation maintenance,
        everything under M3's service login (ADR 0016 point 6). ``None`` when nothing was due.

        Three cases, in this order:

        * **An installation rotation is unfinished** -- secrets are still on an older installation
          key version, because a process stopped between A117 and the end of its pass. A117 would
          refuse every later rotation while that holds, so the pass is finished here.
        * **A master rotation is unfinished** -- key rows are still off the active key. The pass is
          resumed (contract M03 section 2: "resumed by every scheduled run while rows remain on a
          non-active key") and its progress returned. A damaged row stays off the active key by
          design, so an install with one is retried, and reported, every day until it is repaired.
        * **The active key's ``rotation_due_at`` has passed.** Only A112 can say so: no login M3
          holds may read ``master_keys``, and A112 refuses class V with ``42501`` until the key is
          due. So the question is asked of A112 itself in a transaction that is always rolled back
          (``_due``), and a key is created only when the answer is yes -- a daily run that minted a
          key file, or a hosted KMS key, only to be refused would leave one behind per day.
        """
        counts = await self.rotation_counts(None)
        if counts.installation_secrets_off_active and "installation" not in self._running:
            # An installation rotation stopped between A117 and the end of its pass: finish it.
            # Reported only if there is no master rotation to report below.
            resumed = await self._resume_installation(counts)
            if not counts.master_rows_left:
                return resumed.as_progress()
        if counts.master_rows_left:
            running = self._running.get("master")
            if running is not None:
                return running.as_progress(rows_left=counts.master_rows_left)
            stats = self._last.get("master") or RotationStats(
                kind="master", started_at=self._clock(), new_key_id=counts.active_key_id
            )
            stats.damaged_rows, stats.damaged = 0, []
            await self._pass(stats)
            return stats.as_progress()
        if not await self._due():
            return None
        try:
            stats = await self._activate(None)
        except _NotDue:
            return None  # it stopped being due between the dry run and now: not an error
        await self._pass(stats)
        return stats.as_progress()

    async def _due(self) -> bool:
        """Whether A112 would admit M3's service login now, asked without changing anything.

        A112 is run with a throwaway key id and check inside a transaction that ``_Probe`` always
        rolls back, so the pending row it inserts, and the earlier pending key it marks destroyed,
        never commit. ``42501`` is "not due"; ``vault.rotation_in_progress`` is a rotation another
        process started since ``rotation_counts`` was read, which is not this run's to start.
        """
        probe_id = f"mk-{secrets.token_hex(6)}"
        probe_check = None if self._kms else secrets.token_bytes(32)
        try:
            async with maintenance_transaction(self._service) as conn:
                await conn.execute(
                    text("SELECT m03_vault.register_master_key(:k, :c)"),
                    {"k": probe_id, "c": probe_check},
                )
                raise _Probe
        except _Probe:
            return True
        except DBAPIError as exc:
            if _refused_caller(exc) or raised_code(exc) == "vault.rotation_in_progress":
                return False
            raise database_error(exc) from None

    async def _activate(self, ctx: TenantContext | None) -> RotationStats:
        """A112 then A113, under the operator (``ctx``) or M3's service login (``None``).

        A refusal is the caller's error (``_refusal``). A key A112 refused was never registered, so
        its file (or KMS key) is removed at once; a key A112 registered and A113 then refused stays
        ``pending``, and the next A112 marks it destroyed.
        """
        stats = RotationStats(kind="master", started_at=self._clock())
        key_id = self._master.create_key()
        check = None if self._kms else key_check(key_id, self._master.key_material(key_id))
        try:
            async with self._caller(ctx) as conn:
                # A112. The key check is this argument since m03_vault/0013_master_key_check: a
                # local key that brings no check is refused, so a restore could never authenticate
                # it.
                await conn.execute(
                    text("SELECT m03_vault.register_master_key(:k, :c)"),
                    {"k": key_id, "c": check},
                )
        except BaseException as exc:
            self._master.destroy(key_id)
            if isinstance(exc, DBAPIError):
                raise self._refusal(ctx, exc) from None
            raise
        try:
            retired = await self._activation(ctx, key_id)
        except DBAPIError as exc:
            raise self._refusal(ctx, exc) from None
        stats.new_key_id = key_id
        stats.retired_key_id = str(retired) if retired is not None else ""
        return stats

    @staticmethod
    def _refusal(ctx: TenantContext | None, exc: DBAPIError) -> Exception:
        """``42501`` is the operator check failing inside the definer for O, and "not due" for V
        (``_NotDue``, which ``run_scheduled_master_rotation`` answers with ``None``). A section 5
        code is itself; anything else is ``platform.internal`` without its detail."""
        if _refused_caller(exc):
            return _NotDue() if ctx is None else vault_error("auth.operator_required")
        return database_error(exc)

    async def _activation(self, ctx: TenantContext | None, key_id: str) -> object:
        """A113, which takes ``vault_state FOR UPDATE`` and writes both the activation and the
        retirement. Its own transaction: the swap holds a row lock and must not wait behind the
        registration. Its second argument is P, so the new key falls due P from now."""
        async with self._caller(ctx) as conn:
            return (
                await conn.execute(
                    text("SELECT m03_vault.activate_master_key(:k, :p)"),
                    {"k": key_id, "p": self._period},
                )
            ).scalar_one()

    async def _pass(self, stats: RotationStats) -> None:
        """The re-wrap pass, one at a time in this process, and the count left behind it."""
        async with self._pass_lock:
            self._running["master"] = stats
            try:
                active = (await self.rotation_counts(None)).active_key_id
                await self._rewrap_all(active, stats)
                stats.rows_on_old_key = await self._rows_off(active)
            finally:
                self._running.pop("master", None)
                self._last["master"] = stats

    async def _rewrap_all(self, active: str, stats: RotationStats) -> None:
        """Every row not on the active key, one transaction per row, cursor-paged through A114.

        A114 takes **no key id**: it reads the active key from ``vault_state`` itself. Its three
        cursor arguments are ``(scope, tenant, version)`` and are all NULL on the first call or all
        non-NULL afterwards -- anything else is ``request.validation``, which is what the first
        version of this loop produced by passing the key id as the scope.
        """
        cursor: tuple[str, str, int] | None = None
        while True:
            rows = await self._batch(cursor)
            if not rows:
                return
            for row in rows:
                await self._rewrap_one(active, row, stats)
            last = rows[-1]
            cursor = _cursor_after(last)

    async def _batch(self, cursor: tuple[str, str, int] | None) -> list[Any]:
        """One page of rows off the active key, after ``cursor``.

        The installation rows carry ``tenant_id IS NULL``, and A114 refuses a cursor with a NULL
        tenant beside a set scope (``request.validation``): its three parts are all NULL or all set.
        So an installation row's cursor carries the nil uuid, which is what A114 orders it by
        (``_cursor_after``). A NULL there failed the pass whenever a batch ended on an installation
        key -- every rotation of an install with no tenant keys yet -- and passed whenever a tenant
        key came last, which is every test that made a tenant first.
        """
        scope, tenant, version = cursor if cursor is not None else (None, None, None)
        async with maintenance_transaction(self._service) as conn:
            return list(
                await conn.execute(
                    text("SELECT * FROM m03_vault.master_rewrap_batch(:s, :t, :v, :n)"),
                    {"s": scope, "t": tenant, "v": version, "n": BATCH},
                )
            )

    async def _rewrap_one(self, active: str, row: Any, stats: RotationStats) -> None:
        """One row, in its own transaction, verified before it is written.

        A row that will not unwrap, or whose new wrap does not open to the same data key, is
        counted and skipped. It keeps the old master key alive, which is the point: the key cannot
        be destroyed while anything still needs it, so a damaged row costs availability of the
        rotation's completion rather than the secret itself.
        """
        tenant = str(row.tenant_id) if row.tenant_id is not None else None
        where = f"{tenant or 'installation'}/{row.key_version}"
        aad = (
            crypto.tenant_key_aad(tenant, row.key_version)
            if tenant is not None
            else crypto.installation_key_aad(row.key_version)
        )
        old_key_id = str(row.master_key_id)
        try:
            data_key = self._master.unwrap(old_key_id, bytes(row.wrapped_dek), aad)
        except Exception:  # noqa: BLE001 - any failure to open is a damaged row, not a crash
            stats.damaged_rows += 1
            stats.damaged.append(where)
            logger.warning(
                "master rotation: %s will not unwrap, skipped and left on its key", where
            )
            return

        to_wrap = self._wrap_hook(data_key) if self._wrap_hook is not None else data_key
        new_wrap = self._master.wrap(active, to_wrap, aad)

        # The verification. Our own blob, opened with our own key, compared against the data key it
        # is supposed to carry -- before the definer is given it, because the definer cannot.
        try:
            reopened = self._master.unwrap(active, new_wrap, aad)
        except Exception:  # noqa: BLE001 - a blob we just made that will not open is damaged
            stats.damaged_rows += 1
            stats.damaged.append(where)
            logger.warning("master rotation: %s re-wrapped to a blob that will not open", where)
            return
        if not _same_data_key(reopened, data_key):
            stats.damaged_rows += 1
            stats.damaged.append(where)
            logger.warning(
                "master rotation: %s re-wrapped to a different data key, not stored", where
            )
            return

        async with maintenance_transaction(self._service) as conn:
            if tenant is not None:
                # A115. Updates only where master_key_id is still the old id, so a row another
                # pass already moved returns false rather than being written twice.
                moved = (
                    await conn.execute(
                        text("SELECT m03_vault.rewrap_tenant_key(:t, :v, :o, :a, :w)"),
                        {
                            "t": tenant,
                            "v": row.key_version,
                            "o": old_key_id,
                            "a": active,
                            "w": new_wrap,
                        },
                    )
                ).scalar_one()
            else:
                # A116, the same shape for the installation keys.
                moved = (
                    await conn.execute(
                        text("SELECT m03_vault.rewrap_installation_key(:v, :o, :a, :w)"),
                        {"v": row.key_version, "o": old_key_id, "a": active, "w": new_wrap},
                    )
                ).scalar_one()
        if moved:
            stats.rewrapped += 1

    async def _rows_off(self, _active: str) -> int:
        """How many key rows are still on a key other than ``active``.

        Read through A114 rather than by selecting the tables, because the service login is not
        granted SELECT on them -- and because the batch function is the one definition of "off the
        active key" that the rotation and this count can share.
        """
        total = 0
        cursor: tuple[str, str, int] | None = None
        while True:
            rows = await self._batch(cursor)
            if not rows:
                return total
            # Paged rather than one batch: a single call returns at most ``BATCH``, so a field
            # named for a count would have reported 100 for any larger number -- true as "there are
            # some", wrong as the number it claims to be.
            total += len(rows)
            last = rows[-1]
            cursor = _cursor_after(last)

    # -- progress ---------------------------------------------------------------------------------

    async def rotation_counts(self, ctx: TenantContext | None = None) -> RotationCounts:
        """What is still off the active key, read through A122.

        A122 is executable by the operator and by the service login, and it returns counts only --
        no key material, no row contents. ``ctx`` picks which login asks: the operator's for the
        route, ``None`` for the scheduled job and the contract's ``rotation_progress``.
        """
        sql = text("SELECT * FROM m03_vault.rotation_counts()")
        try:
            async with self._caller(ctx) as conn:
                row = (await conn.execute(sql)).one()
        except DBAPIError as exc:
            raise self._refusal(ctx, exc) from None
        return RotationCounts(
            active_key_id=str(row.active_key_id),
            tenant_keys_off_active=int(row.tenant_keys_off_active),
            installation_keys_off_active=int(row.installation_keys_off_active),
            installation_secrets_off_active=int(row.installation_secrets_off_active),
            active_installation_key_version=int(row.active_installation_key_version),
        )

    async def rotation_progress(
        self, ctx: TenantContext | None = None, *, kind: Kind | None = None
    ) -> RotationProgress | None:
        """Contract ``rotation_progress`` (and, with the operator's ``ctx`` and ``kind="master"``,
        ``getMasterKeyRotation``): the rotation in progress, or ``None`` when there is none.

        ``rows_left`` is always A122's count, read now, so it is true across processes and after a
        restart. ``damaged_rows`` and ``started_at`` are what this process knows: the pass it is
        running, or the last one it ran. A process that has run none reports an unfinished
        rotation it found with ``damaged_rows`` 0 and ``started_at`` now -- the database records
        neither, and the count of rows left, which is the number an operator acts on, is exact.
        """
        counts = await self.rotation_counts(ctx)
        kinds: tuple[Kind, ...] = ("master", "installation") if kind is None else (kind,)
        for each in kinds:
            running = self._running.get(each)
            if running is not None:
                return running.as_progress(rows_left=self._rows_left(each, counts))
        for each in kinds:
            left = self._rows_left(each, counts)
            if left:
                known = self._last.get(each)
                if known is not None:
                    return known.as_progress(rows_left=left)
                return RotationProgress(
                    kind=each, rows_left=left, damaged_rows=0, started_at=self._clock()
                )
        return None

    @staticmethod
    def _rows_left(kind: Kind, counts: RotationCounts) -> int:
        if kind == "master":
            return counts.master_rows_left
        return counts.installation_secrets_off_active

    # -- the installation-key rotation ------------------------------------------------------------

    async def rotate_installation_key(self, ctx: TenantContext | None) -> RotationProgress:
        """Contract ``InstallationSecrets.rotate_installation_key``; ``rotateInstallationKey``."""
        return (await self.run_installation_rotation(ctx)).as_progress()

    async def run_installation_rotation(self, ctx: TenantContext | None) -> RotationStats:
        """A new installation data key, then every installation secret re-encrypted under it.

        A117 runs under the operator (``ctx``) or M3's service login (``None``, the master-rotation
        job), and the re-encryption pass (A118, A119) under the service login either way.

        **An unfinished rotation is resumed, not restarted.** If secrets are still on an older
        version -- a process stopped between A117 and the end of its pass -- A117 would refuse
        (``vault.rotation_in_progress``) for ever, so the pass is continued instead and nothing new
        is minted.

        **The version is read from A122 and passed explicitly**, never left for A117 to derive. The
        new key is wrapped with an AAD that binds its version (ADR 0006 rule 7) before A117 runs, so
        two callers can each wrap a key for the same next version; A117's own check (the active one
        + 1, under ``FOR UPDATE``) refuses the second, which re-reads and tries again, at most
        ``INSTALLATION_ATTEMPTS`` times. A derived version would instead have stored the second
        caller's wrap under a number it was not bound to: an active key that opens for nobody.
        """
        for attempt in range(1, INSTALLATION_ATTEMPTS + 1):
            counts = await self.rotation_counts(ctx)
            if counts.installation_secrets_off_active:
                return await self._resume_installation(counts)
            stats = RotationStats(kind="installation", started_at=self._clock())
            master_key_id = counts.active_key_id
            version = counts.active_installation_key_version + 1
            aad = crypto.installation_key_aad(version)
            data_key = crypto.new_data_key()
            wrapped = self._master.wrap(master_key_id, data_key, aad)
            # The same check the master rotation makes, for the same reason: a wrapped key that
            # will not open is a key nothing can ever use, and the definer cannot tell.
            if not _same_data_key(self._master.unwrap(master_key_id, wrapped, aad), data_key):
                raise vault_error("platform.internal")
            try:
                async with self._caller(ctx) as conn:
                    # A117. It takes vault_state FOR UPDATE, refuses unless this is exactly the
                    # next version, and refuses while any secret is still on an older one.
                    await conn.execute(
                        text("SELECT m03_vault.begin_installation_key_rotation(:v, :w, :m)"),
                        {"v": version, "w": wrapped, "m": master_key_id},
                    )
            except DBAPIError as exc:
                # Somebody else moved the version (request.validation) or the master key, or is
                # mid-pass (rotation_in_progress), since the read: read again.
                lost_race = raised_code(exc) in {"request.validation", "vault.rotation_in_progress"}
                if lost_race and attempt < INSTALLATION_ATTEMPTS:
                    continue
                raise self._refusal(ctx, exc) from None
            stats.new_key_id = f"installation/v{version}"
            await self._installation_pass(stats)
            return stats
        raise vault_error("vault.rotation_in_progress")  # pragma: no cover - the loop returns

    async def _resume_installation(self, counts: RotationCounts) -> RotationStats:
        """Continue the re-encryption onto the version already active."""
        known = self._last.get("installation")
        stats = RotationStats(
            kind="installation",
            started_at=known.started_at if known is not None else self._clock(),
            new_key_id=f"installation/v{counts.active_installation_key_version}",
        )
        await self._installation_pass(stats)
        return stats

    async def _installation_pass(self, stats: RotationStats) -> None:
        """The re-encryption pass, and the count it leaves behind."""
        self._running["installation"] = stats
        try:
            await self._reencrypt_all(stats)
            counts = await self.rotation_counts(None)
            stats.rows_on_old_key = counts.installation_secrets_off_active
        finally:
            self._running.pop("installation", None)
            self._last["installation"] = stats

    async def _reencrypt_all(self, stats: RotationStats) -> None:
        """Every installation secret still on an older version, one transaction per secret."""
        cursor: str | None = None
        while True:
            async with maintenance_transaction(self._service) as conn:
                rows = list(
                    await conn.execute(
                        text("SELECT * FROM m03_vault.installation_reencrypt_batch(:c, :n)"),
                        {"c": cursor, "n": BATCH},
                    )
                )
            if not rows:
                return
            for row in rows:
                await self._reencrypt_one(row, stats)
            cursor = str(rows[-1].secret_id)

    async def _reencrypt_one(self, row: Any, stats: RotationStats) -> None:
        """One secret, verified before it is written.

        The failure this guards against is worse than the master rotation's. There, a bad wrap
        loses a data key and the ciphertext is still intact under the old one. Here the *ciphertext*
        is replaced, so a value that re-encrypts to different plaintext is **destroyed** the moment
        A119 commits -- there is nothing left to compare it against afterwards. So the new
        ciphertext is opened again, under the new key, and compared with the plaintext it came from
        before the definer is called.

        Nothing in this function is logged. The plaintext is a secret (repository rule 6) and the
        comparison is ``compare_digest`` rather than ``==`` so neither the value nor how much of it
        matched leaves this frame.
        """
        secret_id = str(row.secret_id)
        where = f"installation-secret/{secret_id}"
        old_aad = crypto.installation_secret_aad(secret_id, row.key_version)
        new_aad = crypto.installation_secret_aad(secret_id, row.active_version)
        try:
            old_dek = self._master.unwrap(
                str(row.row_master_key_id),
                bytes(row.row_wrapped_dek),
                crypto.installation_key_aad(row.key_version),
            )
            plaintext = crypto.open_sealed(
                old_dek, bytes(row.nonce), bytes(row.ciphertext), old_aad
            )
        except Exception:  # noqa: BLE001 - a secret that will not open is damaged, not a crash
            stats.damaged_rows += 1
            stats.damaged.append(where)
            logger.warning("installation rotation: %s will not open, left on its version", where)
            return

        try:
            new_dek = self._master.unwrap(
                str(row.active_master_key_id),
                bytes(row.active_wrapped_dek),
                crypto.installation_key_aad(row.active_version),
            )
            nonce, ciphertext = crypto.seal(new_dek, plaintext, new_aad)
            reopened = crypto.open_sealed(new_dek, nonce, ciphertext, new_aad)
        except Exception:  # noqa: BLE001 - our own blob failing to open is damaged
            stats.damaged_rows += 1
            stats.damaged.append(where)
            logger.warning("installation rotation: %s re-encrypted to an unopenable value", where)
            return
        if not _same_data_key(reopened, plaintext):
            stats.damaged_rows += 1
            stats.damaged.append(where)
            logger.warning("installation rotation: %s re-encrypted to a different value", where)
            return

        async with maintenance_transaction(self._service) as conn:
            # A119 updates only where the version **and** the nonce are still the old ones, so a
            # secret somebody rewrote while this ran returns false rather than losing their write.
            moved = (
                await conn.execute(
                    text(
                        "SELECT m03_vault.reencrypt_installation_secret(:i, :ov, :on, :nv, :nn, :c)"
                    ),
                    {
                        "i": secret_id,
                        "ov": row.key_version,
                        "on": bytes(row.nonce),
                        "nv": row.active_version,
                        "nn": nonce,
                        "c": ciphertext,
                    },
                )
            ).scalar_one()
        if moved:
            stats.rewrapped += 1
