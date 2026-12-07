# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The scheduled jobs phase 1 runs today, and the schedules that hold them.

Architecture section 1, *Background work*. Each job is the owning module's function; this file owns
only the name, the interval and the login it runs under.

* **Internal idempotency sweep** (ADR 0020 point 6, ``oaf/0004_internal_idempotency``):
  ``oaf.sweep_internal_idempotency()`` under ``oaf_sweeper``, which holds ``EXECUTE`` on it and no
  privilege on either table it reaps. Hourly: the definer removes rows older than 24 hours, so an
  hour bounds how far past its age a stored response can be kept.
* **Expired service-token sweep** (ADR 0020 point 3; ``m01_identity/0027``, oaf-api#172):
  ``oaf.sweep_expired_service_identities()`` under ``oaf_sweeper``, which holds ``EXECUTE`` on it
  and no privilege on the table. Hourly: a rotation's previous token is already refused once its
  one-hour overlap ends; this removes its row within the hour after.
* **Sign-up key worker** (contract M03 *Sign-up's key*; T13, T15): ``KeyWorker.run_once`` every
  60 s, under M3's own service login ``oaf_vault_service``, which is the only role that may call
  ``m03_vault.dequeue_tenant_key_job()``. This schedule runs **in the API process**, which already
  holds the master key, the vault service login and the installation audit stream the worker files
  into; see :func:`key_worker_schedule` for why it is not in ``oaf-sweeper``.
* **Master-key rotation check** (contract M03 ``run_scheduled_master_rotation``; ADR 0016 point 6):
  every 24 h, **in the API process** under ``oaf_vault_service``, for the key worker's reason; see
  :func:`master_rotation_schedule`. It acts only when something is due: an unfinished installation
  or master pass is resumed, and a new master key is made only once the active one is due.

* **Sealed-link report** (contract M03 OQ 7, ``report_sealed_values`` owner ``m13``;
  oaf-api#137): every hour, **in the API process**, beside M13's delivery pass, which already holds
  the queue and the vault. See :func:`sealed_link_report_schedule`.
* **Sealed-seed report** (contract M03 OQ 7, ``report_sealed_values`` owner ``m01``;
  oaf-api#360): every hour, **in ``oaf-auth``**, the only process holding ``two_factor``. It
  re-seals seeds on older versions and reports through the internal listener. See
  :func:`sealed_seed_report_schedule`.
* **Retired installation-key destroy** (contract M03 ``destroy_retired_installation_key``, "the
  maintenance job"; oaf-api#137): every 24 h, **in the API process** under ``oaf_vault_service``,
  for the key worker's reason. See :func:`retired_installation_key_schedule`.

Not here yet, and why (oaf-api#24): the grace-end tenant purge follows oaf-api#125, and the
rate-limit window sweep needs a definer this login can execute (``sweep_rate_limit_counters`` is a
plain ``DELETE``, and ``oaf_sweeper`` holds no table grant). Each is one more :class:`Schedule` in
:func:`sweeper_schedules` when it lands.
"""

import logging
from collections.abc import Awaitable, Callable
from datetime import timedelta

from oaf_kernel.db.scope import maintenance_transaction
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m03_vault.key_worker import KeyWorker
from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m03_vault.rotation import Rotations
from oaf_api.scheduler.loop import DEFAULT_TIMEOUT, Schedule

logger = logging.getLogger("oaf_api.scheduler")

IDEMPOTENCY_SWEEP = "internal_idempotency_sweep"
IDEMPOTENCY_SWEEP_EVERY = timedelta(hours=1)
SERVICE_TOKEN_SWEEP = "expired_service_token_sweep"
SERVICE_TOKEN_SWEEP_EVERY = timedelta(hours=1)
KEY_WORKER = "signup_key_worker"
EMAIL_DELIVERY = "email_delivery"
# Sign-up waits on this for its verification mail, so it is short; an idle pass is one read.
EMAIL_DELIVERY_EVERY = timedelta(seconds=15)
# DECISIONS.md part (c): the sign-up key worker every 60 s.
KEY_WORKER_EVERY = timedelta(seconds=60)
MASTER_ROTATION = "master_key_rotation"
# DECISIONS.md part (c): the master rotation check every 24 h; it acts only when due.
MASTER_ROTATION_EVERY = timedelta(hours=24)
# A re-wrap pass is one transaction per key row, so an hour covers any install this phase serves.
# A pass cut short here (or by a lost lock, or by shutdown) loses nothing: the rows it did not
# reach stay on the retired key, which they keep alive, and the next run resumes the pass.
MASTER_ROTATION_TIMEOUT = timedelta(hours=1)

SEALED_LINK_REPORT = "sealed_link_report"
# Hourly: a retired version waits on this report, and an idle run is one grouped read.
SEALED_LINK_REPORT_EVERY = timedelta(hours=1)
SEALED_SEED_REPORT = "sealed_seed_report"
# Hourly, as M13's: a retired version waits on both reports.
SEALED_SEED_REPORT_EVERY = timedelta(hours=1)
# A run re-seals up to ``sealed_seeds.RESEAL_BATCH`` seeds, two calls to M3 each.
SEALED_SEED_REPORT_TIMEOUT = timedelta(minutes=15)
RETIRED_INSTALLATION_KEYS = "retired_installation_key_destroy"
RETIRED_INSTALLATION_KEYS_EVERY = timedelta(hours=24)

_SWEEP = text("SELECT oaf.sweep_internal_idempotency()")
_SERVICE_TOKEN_SWEEP = text("SELECT oaf.sweep_expired_service_identities()")
# The sweep's statement is bounded on the server too, at the run's own deadline: a cancelled task
# stops waiting, and this makes sure the statement it was waiting on stops as well.
# SET takes no bind parameter; the value is this module's own constant, never input.
_SWEEP_TIMEOUT = DEFAULT_TIMEOUT
_STATEMENT_TIMEOUT = text(
    f"SET LOCAL statement_timeout = {int(_SWEEP_TIMEOUT.total_seconds() * 1000)}"
)


def idempotency_sweep(sweeper: AsyncEngine) -> Schedule:
    """``oaf.sweep_internal_idempotency()`` under ``sweeper`` (the ``oaf_sweeper`` login)."""

    async def run() -> int:
        async with maintenance_transaction(sweeper) as conn:
            await conn.execute(_STATEMENT_TIMEOUT)
            return int((await conn.execute(_SWEEP)).scalar_one())

    return Schedule(IDEMPOTENCY_SWEEP, IDEMPOTENCY_SWEEP_EVERY, run, timeout=_SWEEP_TIMEOUT)


def service_token_sweep(sweeper: AsyncEngine) -> Schedule:
    """``oaf.sweep_expired_service_identities()`` under ``sweeper`` (the ``oaf_sweeper`` login)."""

    async def run() -> int:
        async with maintenance_transaction(sweeper) as conn:
            await conn.execute(_STATEMENT_TIMEOUT)
            return int((await conn.execute(_SERVICE_TOKEN_SWEEP)).scalar_one())

    return Schedule(SERVICE_TOKEN_SWEEP, SERVICE_TOKEN_SWEEP_EVERY, run, timeout=_SWEEP_TIMEOUT)


def sweeper_schedules(sweeper: AsyncEngine) -> tuple[Schedule, ...]:
    """Every schedule ``oaf-sweeper`` holds, each running under ``oaf_sweeper``.

    The hook for the jobs still to come (the module docstring lists them). The master-key rotation
    check is **not** one of them: it runs in the API process (:func:`master_rotation_schedule`),
    so ``oaf_sweeper`` gains no ``EXECUTE`` on any ``m03_vault`` definer.
    """
    return (idempotency_sweep(sweeper), service_token_sweep(sweeper))


def email_delivery_schedule(deliver: Callable[[], Awaitable[int]]) -> Schedule:
    """M13's delivery pass (``QueuedEmail.deliver_queued``) every 15 s, for the API process.

    **Why the API process and not ``oaf-sweeper``**, for the key worker's reason (below): a pass
    reads the delivery credential from M3 and opens each message's sealed link with the
    installation key, so it needs the vault's ``oaf_notify`` login and the master-key volume. The
    API process holds both; handing them to the sweeper would make a leak of the sweeper a leak of
    the vault. A pass sends at most one batch, so a full queue drains over consecutive runs.
    """
    return Schedule(EMAIL_DELIVERY, EMAIL_DELIVERY_EVERY, deliver)


def key_worker_schedule(worker: KeyWorker) -> Schedule:
    """M3's sign-up key worker every 60 s, for the process that already holds the vault.

    **Why the API process and not ``oaf-sweeper``** (ruling on oaf-api#24's pull request). The
    worker needs three things: M3's service login ``oaf_vault_service`` (T15), the master key that
    wraps the new tenant key, and the installation audit stream a first workspace's key is filed in,
    which this repository writes as ``oaf_app``. The API process holds all three already. Running
    the schedule in ``oaf-sweeper`` would hand that process the master-key volume and two more
    logins' passwords, so a leak of the sweeper would be a leak of the vault -- the opposite of why
    D1 gave scheduled work a login of its own. The worker's own login is unchanged; only which
    process wakes it is.
    """
    return Schedule(KEY_WORKER, KEY_WORKER_EVERY, worker.run_once)


def master_rotation_schedule(rotations: Rotations) -> Schedule:
    """M3's ``run_scheduled_master_rotation`` every 24 h, for the process that holds the vault.

    **Why the API process and not ``oaf-sweeper``**, for the key worker's reason. Every step of the
    run is class V (contract M03 section 2, *Who calls which*): A112 and A113, the re-wrap
    (A114-A116) and the installation re-encryption (A118, A119) are executable by
    ``oaf_vault_service`` and nobody else, and each re-wrap unwraps and wraps a data key with the
    master key. ``oaf_sweeper`` is ``EXECUTE``-only on its own definers and holds no key material;
    giving it this job would give it the master-key volume and M3's login.

    **What a run does** is the vault's: it resumes an unfinished installation pass, then an
    unfinished master pass, and only otherwise asks A112 (in a rolled-back transaction) whether the
    active key is due, making a key only then. So an interrupted pass -- a process stopped, the
    run's deadline, a lost lock -- is finished by the next run, and the API's first run after a
    start is at once.

    The count is 1 when the run rotated or resumed a pass and 0 when nothing was due, or when the
    installation has no master key yet (A122's ``vault.key_not_found``). Rows a pass
    left off the active key (damaged rows, which stay until repaired) are a warning with the two
    counts and the kind; nothing else of the run is logged -- no key id, no row, no error text.
    """

    async def run() -> int:
        try:
            progress = await rotations.run_scheduled_master_rotation()
        except ApiError as exc:
            if exc.code != "vault.key_not_found":
                raise
            # No master key yet: an install whose first admin has not been created (the first
            # key is made then). Nothing to rotate, which is not a failed run.
            return 0
        if progress is None:
            return 0
        if progress.rows_left:
            logger.warning(
                "scheduled %s rotation left %d rows off the active key (%d damaged); "
                "the next run retries them",
                progress.kind,
                progress.rows_left,
                progress.damaged_rows,
            )
        return 1

    return Schedule(MASTER_ROTATION, MASTER_ROTATION_EVERY, run, timeout=MASTER_ROTATION_TIMEOUT)


def sealed_link_report_schedule(report: Callable[[], Awaitable[int]]) -> Schedule:
    """M13's sealed-value report (``QueuedEmail.report_sealed_links``) every hour, beside its
    delivery pass and for the same reason: it reads the queue and asks M3 for the scan version and
    the report, and the API process holds both. The count is the links still sealed in the queue.
    """
    return Schedule(SEALED_LINK_REPORT, SEALED_LINK_REPORT_EVERY, report)


def retired_installation_key_schedule(rotations: Rotations, keys: MasterKeys) -> Schedule:
    """The maintenance job's destroy of retired installation-key versions (contract M03
    ``destroy_retired_installation_key``, class V) every 24 h, in the API process.

    Every version below the active one is offered to A124 under M3's service login. A124 decides:
    it deletes a version only when no installation secret uses it and both owners' reports since
    its retirement are 0, and refuses otherwise, which here is the ordinary answer and not a
    failure. A version already gone is ``vault.key_not_found`` and skipped. The count is the
    versions destroyed. Nothing of a refusal is logged but the version and the code.
    """

    async def run() -> int:
        try:
            counts = await rotations.rotation_counts(None)
        except ApiError as exc:
            if exc.code != "vault.key_not_found":
                raise
            return 0  # no master key yet
        destroyed = 0
        for version in range(1, counts.active_installation_key_version):
            try:
                await keys.destroy_retired_installation_key(None, version)
            except ApiError as exc:
                if exc.code in ("vault.key_not_found", "vault.destroy_condition_not_met"):
                    continue
                raise
            destroyed += 1
        return destroyed

    return Schedule(RETIRED_INSTALLATION_KEYS, RETIRED_INSTALLATION_KEYS_EVERY, run)


def sealed_seed_report_schedule(report: Callable[[], Awaitable[int]]) -> Schedule:
    """M1's sealed-seed report (``m01_identity.sealed_seeds.SeedReport.run``) every hour, in
    ``oaf-auth``: it re-seals TOTP seeds still on an older installation-key version and reports the
    rest. The count is the seeds still on a retired version after the run."""
    return Schedule(
        SEALED_SEED_REPORT, SEALED_SEED_REPORT_EVERY, report, timeout=SEALED_SEED_REPORT_TIMEOUT
    )
