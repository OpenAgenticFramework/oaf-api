# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The scheduled-job loop: one task per schedule, each run under a Postgres advisory lock.

Architecture section 1, *Background work*; owner decision D1 option A (OpenAgenticFramework#42).
A :class:`Schedule` is a name, an interval and an async callable answering how many things it did.
:func:`run_forever` starts one task per schedule; each task runs its job at once, then again every
``every`` after the previous run **finished**, so a slow run delays the next one rather than
overlapping it.

**Two sweepers never run one job at once.** Each run takes ``pg_try_advisory_xact_lock`` on a key
derived from the job's name, in a transaction held open for as long as the job runs. A second
process (a second replica, or a second process holding the same schedule) that finds the lock held
**skips** that run rather than waiting for it: the job is about to be done by the holder, and a
waiter would only do it again straight after. The lock is transaction-scoped, so it cannot outlive
its holder: a crash, a lost connection or a cancelled task ends the transaction and frees it.

**A lost lock ends the run.** The lock lives on its own connection, and a job runs its own
transactions (the key worker runs many), so the lock's connection can be lost while the job goes
on -- and the next process would then take the lock and run the job alongside. So while the job
runs, the lock's connection is asked every :data:`PROBE_EVERY` whether it still holds the lock
(``pg_locks``, for this backend). The probe is also what keeps that connection from sitting idle
in its transaction, so ``idle_in_transaction_session_timeout`` does not end it. A probe that fails
or finds the lock gone cancels the job, and the run is recorded as failed with :class:`LockLost`;
it is asked once more after the job returns, so a loss in the last interval is recorded too. The
job's own transactions cannot see the lock, so an overlap of at most one probe interval remains
possible; every job here is safe to run twice (the sweep deletes by age, the key worker leases its
jobs, the master rotation writes a row only while it is still on the old key), and the lock is
what keeps that from being routine, not what keeps it correct.

**A run has a deadline**, :attr:`Schedule.timeout`: a job that is still running then is cancelled
and the run recorded as failed with ``TimeoutError``. A stuck statement therefore cannot hold its
schedule for ever, and a stop (SIGTERM in ``oaf-sweeper``) is answered within that bound.

**What a run leaves behind** is an :class:`Outcome` and one log line: the job's name, its count, or
the **type** of the exception that ended it. Never the exception's message: a database error carries
its statement's parameters, and that is how a value reaches a log. A failed run does not stop its
task; the next run is ``every`` later, like any other.

Recording each run in ``maintenance_records`` and turning a failure into a platform-health warning
are not built here yet (oaf-api#24, *Rulings* on its pull request): the warning needs a message key
in ``oaf-kernel``, and the record needs an M17 writer this login can execute.
"""

import asyncio
import logging
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from oaf_kernel.db.scope import maintenance_transaction
from oaf_kernel.time import utcnow
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

logger = logging.getLogger(__name__)

# The first half of every scheduled job's advisory-lock key: "oafs" as a signed 32-bit integer. The
# two-integer form keeps these keys apart from every single-``bigint`` key (bootstrap's included):
# Postgres records the two forms under different ``objsubid`` values, so they never collide.
LOCK_CLASS = 0x6F616673

_TRY_LOCK = text("SELECT pg_try_advisory_xact_lock(:cls, :obj)")
# Whether this backend still holds the two-key advisory lock (cls, obj): Postgres lists that form
# with ``classid`` the first key, ``objid`` the second and ``objsubid`` 2.
_HELD = text(
    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' "
    "AND pid = pg_backend_pid() AND granted AND objsubid = 2 "
    "AND classid = CAST(CAST(:cls AS int4) AS oid) AND objid = CAST(CAST(:obj AS int4) AS oid))"
)

# How often a running job's lock is checked (and its connection kept from idling in transaction).
PROBE_EVERY = timedelta(seconds=5)
# How long one run may take before it is cancelled.
DEFAULT_TIMEOUT = timedelta(minutes=5)


class LockLost(Exception):
    """The run's advisory lock was gone (or could not be checked) while its job ran."""


class Lease(Protocol):
    """A held lock: answers whether it is still held, raising when it cannot tell."""

    async def still_held(self) -> bool: ...


# A lock factory: given a job's name, a context manager yielding the lease when this run holds the
# lock, or ``None`` when another process does.
LockFactory = Callable[[str], AbstractAsyncContextManager[Lease | None]]


@dataclass(frozen=True)
class Schedule:
    """One job: its name (the lock key and the log name), its interval, and what it runs.

    ``run`` answers how many things it did (rows removed, keys created) and raises on failure.
    """

    name: str
    every: timedelta
    run: Callable[[], Awaitable[int]]
    # How long one run may take: past it the job is cancelled and the run fails with TimeoutError.
    timeout: timedelta = DEFAULT_TIMEOUT

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("a schedule needs a name")
        if self.every <= timedelta(0):
            raise ValueError(f"schedule {self.name}: the interval must be positive")
        if self.timeout <= timedelta(0):
            raise ValueError(f"schedule {self.name}: the timeout must be positive")


@dataclass(frozen=True)
class Outcome:
    """One run. ``count`` is set when the job finished, ``error`` (an exception type's name) when
    it raised; both are ``None`` when another process held the lock and this run was skipped."""

    name: str
    started_at: datetime
    finished_at: datetime
    count: int | None = None
    error: str | None = None

    @property
    def skipped(self) -> bool:
        return self.count is None and self.error is None


def lock_object(name: str) -> int:
    """The second half of ``name``'s lock key: its CRC-32 as a signed 32-bit integer."""
    crc = zlib.crc32(name.encode())
    return crc - (1 << 32) if crc >= 1 << 31 else crc


@dataclass(frozen=True)
class _XactLease:
    conn: AsyncConnection
    params: dict[str, int]

    async def still_held(self) -> bool:
        return bool((await self.conn.execute(_HELD, self.params)).scalar_one())


def advisory_lock(engine: AsyncEngine) -> LockFactory:
    """The production lock: ``pg_try_advisory_xact_lock`` in a transaction on ``engine``, held
    open while the job runs and ended (lock and all) when the job returns or raises. Its lease
    asks ``pg_locks`` on that same connection.

    ``engine`` is any login of this process: the advisory-lock functions and ``pg_locks`` need no
    privilege beyond ``CONNECT``. The lock is per database, so every process holding a schedule
    must connect to the same one, which they do.
    """

    @asynccontextmanager
    async def lock(name: str) -> AsyncIterator[Lease | None]:
        params = {"cls": LOCK_CLASS, "obj": lock_object(name)}
        async with maintenance_transaction(engine) as conn:
            held = (await conn.execute(_TRY_LOCK, params)).scalar_one()
            yield _XactLease(conn, params) if held else None

    return lock


async def _held(lease: Lease) -> bool:
    try:
        return await lease.still_held()
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 -- a lock nobody can vouch for is a lost one
        return False


async def _run_held(schedule: Schedule, lease: Lease, probe_every: float) -> int:
    """The job, its lease checked every ``probe_every`` seconds; ``LockLost`` when it went."""
    job = asyncio.ensure_future(schedule.run())
    try:
        while not job.done():
            await asyncio.wait({job}, timeout=probe_every)
            if not job.done() and not await _held(lease):
                raise LockLost
        count = int(job.result())
        if not await _held(lease):
            raise LockLost
        return count
    finally:
        if not job.done():
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)


async def run_once(
    schedule: Schedule,
    lock: LockFactory,
    *,
    clock: Callable[[], datetime] = utcnow,
    probe_every: timedelta = PROBE_EVERY,
) -> Outcome:
    """One run of ``schedule`` under its lock; never raises, except for cancellation.

    A failure to take the lock (the database is down) is a failed run like any other: the job did
    not run, and the outcome says why by exception type. So is a lock lost while the job ran
    (``LockLost``, the job cancelled) and a run past ``schedule.timeout`` (``TimeoutError``).
    """
    started = clock()
    count: int | None = None
    try:
        async with asyncio.timeout(schedule.timeout.total_seconds()):
            async with lock(schedule.name) as lease:
                if lease is not None:
                    count = await _run_held(schedule, lease, probe_every.total_seconds())
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 -- recorded by type; the loop goes on
        outcome = Outcome(schedule.name, started, clock(), error=type(exc).__name__)
        logger.error(
            "scheduled job %s failed (%s); next run in %s",
            schedule.name,
            outcome.error,
            schedule.every,
        )
        return outcome
    outcome = Outcome(schedule.name, started, clock(), count=count)
    if outcome.skipped:
        logger.info("scheduled job %s: held by another process; skipped", schedule.name)
    else:
        logger.info("scheduled job %s: %d", schedule.name, count)
    return outcome


async def run_every(
    schedule: Schedule,
    lock: LockFactory,
    stop: asyncio.Event,
    *,
    on_outcome: Callable[[Outcome], None] | None = None,
    clock: Callable[[], datetime] = utcnow,
) -> None:
    """Run ``schedule`` now, then ``every`` after each run finishes, until ``stop`` is set."""
    pause = schedule.every.total_seconds()
    while not stop.is_set():
        outcome = await run_once(schedule, lock, clock=clock)
        if on_outcome is not None:
            on_outcome(outcome)
        try:
            await asyncio.wait_for(stop.wait(), timeout=pause)
        except TimeoutError:
            pass


async def run_forever(
    schedules: Sequence[Schedule],
    lock: LockFactory,
    stop: asyncio.Event,
    *,
    on_outcome: Callable[[Outcome], None] | None = None,
) -> None:
    """One task per schedule, until ``stop`` is set; then each finishes its current run and ends.

    Names must be unique: two schedules with one name would share one lock and starve each other.
    """
    names = [s.name for s in schedules]
    if len(set(names)) != len(names):
        raise ValueError(f"schedule names must be unique: {sorted(names)}")
    async with asyncio.TaskGroup() as group:
        for schedule in schedules:
            group.create_task(
                run_every(schedule, lock, stop, on_outcome=on_outcome),
                name=f"schedule:{schedule.name}",
            )
