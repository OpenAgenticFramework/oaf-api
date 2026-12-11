# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17's service: the installation's own state, read and written only through A32-A35 and A51-A55.

Contract M17 sections 2a and 3. One instance per process.

**Where each rule lives.** The database owns what it can see: a step exists, only step 5 may be
skipped, no earlier step is pending, nothing is recorded after the finish, an origin is well
formed, and the operator check inside every operator-only definer. This module owns the rules that
need another module -- step 3 is done when M3 reports the master key's backup confirmed, step 4
when M4 reports a provider whose last test was ok -- and the mapping from a definer's refusal to
the error code of contract section 5.

**Why both halves exist for the origin grammar.** ``origins.is_origin`` refuses a bad address with
a 400 before anything is written; A35 refuses it again as the wall. See ``origins.py``.

**The origins on a fresh install.** ``install_settings`` has no row until setup or the operator
records one, and the answer before then cannot be "no origins": M12 needs a UI origin for CORS
before the first admin can be created, and M1 needs the API's origin to decide the refresh
cookie's ``Secure`` (ADR 0009 points 3, 5, 11; contract open question 6). So an unrecorded install
answers from ``Deployment`` -- the process's own configuration, which is the only thing that knows
the layout at that point -- and says so in ``recorded``. Nothing here consults the request's scheme
or ``X-Forwarded-Proto``: a forged header must not be able to downgrade an HTTPS install.

**No secret is read, logged or returned.** A setup link reaches this module as a ``SecretStr`` and
leaves it only as the sha256 ``setup_token_hash`` takes -- one place decides what is hashed, so no
caller can hash it differently. Nothing here logs, returns or raises one: a definer's refusal is
answered as its contract code, and any other database error becomes a 500 **with the original
exception dropped**, because that exception carries the statement's bound parameters and one of
them is the hash (``refusal_or_internal``).
"""

import hashlib
import logging
import re
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m17_setup import InstallCheck, PublicOrigins
from oaf_kernel.db import no_tenant_transaction, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.redaction import REDACTED
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from sqlalchemy.sql.elements import TextClause

from oaf_api.m03_vault.masking import MASK
from oaf_api.m17_setup import origins as origin_rules
from oaf_api.m17_setup.versions import (
    ReleaseVersions,
    RunningReads,
    ask_running,
    images_to_ask,
    release_versions,
)

logger = logging.getLogger(__name__)

__all__ = [
    "DEFINER_CODES",
    "FINISH_NEEDS",
    "MAINTENANCE_KINDS",
    "RUNNER_CHECK_STEP",
    "UPGRADE_CHECK_PROBLEM_CODES",
    "Deployment",
    "DeploymentOrigins",
    "PostgresSetup",
    "SetupTokenPurpose",
    "StepState",
    "refusal_or_internal",
    "setup_token_hash",
    "upgrade_check_problems",
    "upgrade_check_text",
]

StepState = Literal["pending", "done", "skipped"]
SetupTokenPurpose = Literal["first_run", "recovery"]
STEPS = (1, 2, 3, 4, 5, 6, 7)
# The finish rule of contract section 3: steps 1-4 done, step 5 done or skipped, and -- from phase
# 2, as ruled on 2026-10-31 -- step 6, the runner check, done (oaf-api#33). A34 holds the same rule
# under its row lock (``0005_runner_check_step``); this copy picks the refusal before the write.
FINISH_NEEDS = (1, 2, 3, 4, 5, 6)
# Step 6's turn: it comes after steps 1-5 (``runRunnerCheck``'s ``setup.step_out_of_order``).
RUNNER_CHECK_STEP = 6
SKIPPABLE = 5
MAINTENANCE_KINDS = (
    "backup",
    "restore",
    "upgrade_check",
    "upgrade",
    "rollback",
    "restore_drill",
)

# The codes M17's definers raise, with the status contract section 5 gives each. A definer that
# serves a public route raises P0001 carrying the code, and only a code in this set becomes an
# ApiError -- so no other database text can reach a caller and a genuine privilege fault stays a
# 500 rather than being reported as a refusal the caller could act on.
DEFINER_CODES: dict[str, int] = {
    "setup.already_completed": 409,
    "setup.step_out_of_order": 409,
    "setup.step_not_skippable": 409,
    "setup.step_incomplete": 409,
    "setup.origin_invalid": 400,
    "request.validation": 400,
    "request.bad_cursor": 400,
    "auth.operator_required": 403,
}

_CONSUME = text("SELECT oaf.consume_setup_token(:hash, :purpose) AS used")
# A135, not A33. A33 ignores the purpose by design -- M2 and M3 ask it from inside their own
# definers during first run, when the purpose cannot help them -- and the two first-run routes are
# exactly the callers that cannot accept that blindness: a recovery link must not create a first
# admin and a first-run link must not reset a password (contract M17 section 7,
# ``test_recovery_token_cannot_create_first_admin_and_first_run_token_cannot_recover``). So this
# module's service has no purpose-blind check at all, and A33 stays where its callers are, inside
# M2's and M3's bodies.
_CHECK_FOR = text("SELECT oaf.check_setup_token(:hash, :purpose) AS valid")
_RECORD_STEP = text("SELECT oaf.record_setup_step(:hash, :step, :state) AS status")
_RECORD_RUNNER_CHECK = text("SELECT oaf.record_runner_check(:ok, :started_at) AS status")
_WRITE_SETTINGS = text(
    "SELECT api_public_origin, ui_origins "
    "FROM oaf.write_install_settings(:api, CAST(:uis AS text[]), :hash)"
)
_READ_ORIGINS = text("SELECT api_public_origin, ui_origins FROM oaf.read_public_origins()")
_READ_STATUS = text("SELECT oaf.read_setup_status() AS status")
_READ_CHECKS = text("SELECT oaf.read_install_checks() AS checks")

# The transaction a caller has lent this module through ``PostgresSetup.joined`` (contract M17
# section 3's one transaction). Per task, so one request's loan is invisible to every other.
_joined: ContextVar[AsyncConnection | None] = ContextVar("setup_joined_transaction", default=None)
_LIST_MAINTENANCE = text("SELECT oaf.list_maintenance_records(:kind, :lim, :cursor) AS records")
_GET_MAINTENANCE = text("SELECT oaf.get_maintenance_record(:id) AS record")


def setup_token_hash(token: SecretStr) -> str:
    """The sha256 of a setup link, which is the only form of it this installation stores.

    Taken here rather than by the caller so there is one place that decides what is hashed: the
    link exactly as it was printed, with no trimming and no case folding.
    """
    return hashlib.sha256(token.get_secret_value().encode()).hexdigest()


def definer_error(exc: DBAPIError) -> ApiError | None:
    """The refusal a definer raised, or ``None`` for any other database error."""
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    code = getattr(getattr(orig, "diag", None), "message_primary", None)
    if not isinstance(code, str):
        return None
    status = DEFINER_CODES.get(code)
    return None if status is None else ApiError(code, status=status)


def refusal_or_internal(exc: DBAPIError, operation: str) -> ApiError:
    """A definer's declared refusal, or a 500 that carries none of the failed statement.

    **Why the original exception is not chained.** A database error from this module carries the
    statement and its bound parameters, and one of those parameters is the sha256 of a setup link
    (and, on the operator paths, the credential hash the scope was set from). Chaining it would
    put both into whatever formats the traceback -- a log, an error report -- for a fault that
    tells a caller nothing it could act on. So the SQLSTATE is logged, by name, and the error that
    reaches the caller is the kernel's own internal one. Every refusal the contract declares is in
    ``DEFINER_CODES`` and keeps its code and status.
    """
    refusal = definer_error(exc)
    if refusal is not None:
        return refusal
    logger.error(
        "the %s call failed with SQLSTATE %s", operation, getattr(exc.orig, "sqlstate", None)
    )
    return ApiError("platform.internal", status=500)


@dataclass(frozen=True)
class Deployment:
    """What the process was told about its own layout, for an install that has recorded nothing.

    Built from ``Settings`` by ``create_app``. ``cross_site`` is the operator's own recorded
    classification (ADR 0009 point 3): it can add the ``cross_site`` warning and never remove one
    the origins themselves imply.
    """

    api_public_origin: str
    ui_origins: tuple[str, ...]
    cross_site: bool
    version: str
    # The release's pins as the compose generator wrote them (``OAF_RELEASE_PIECES``), and the
    # commit baked into this image (``OAF_BUILD_COMMIT``): the version operation's pieces.
    release_pieces: str | None = None
    build_commit: str | None = None


@dataclass(frozen=True)
class RecordedOrigins:
    """``get_public_origins``'s answer, with whether it came from the database."""

    origins: PublicOrigins
    recorded: bool


class DeploymentOrigins:
    """``get_public_origins`` from this process's configuration alone, with no database.

    The answer an install gives before anything has been recorded, as a reader in its own right.
    Two uses: a process that has no engine to read with, and a test about the gateway's
    auth-origin check, which is about the check rather than about where the origins came from.

    **Not a fallback for a database that is down.** ``PostgresSetup`` does not fall back to this
    when a read fails, and that is deliberate: the recorded origins are the authority (README C13),
    so a failed read must admit nothing rather than admit the set this process was deployed with,
    which may include an origin the operator has since removed. The gateway already treats a
    failed read as "no cross-origin access".
    """

    def __init__(self, deployment: "Deployment") -> None:
        self._deployment = deployment

    async def get_public_origins(self) -> PublicOrigins:
        api = self._deployment.api_public_origin
        uis = list(self._deployment.ui_origins)
        return PublicOrigins(
            api_public_origin=api,
            ui_origins=uis,
            warnings=origin_rules.warnings_for(
                api, uis, cross_site_recorded=self._deployment.cross_site
            ),
        )


class PostgresSetup:
    """M17's ``Setup`` over Postgres, and the first-run and operator reads and writes behind it."""

    def __init__(self, engine: AsyncEngine, deployment: Deployment) -> None:
        self._engine = engine
        self._deployment = deployment

    @staticmethod
    @asynccontextmanager
    async def joined(conn: AsyncConnection) -> AsyncIterator[None]:
        """Run this module's definer calls on ``conn`` instead of opening transactions of their own.

        **What ``createFirstAdmin`` is assembled with** (contract M17 section 3): A131, M2's tenant
        creation, the ``ui_origin`` through A35 and the link's consumption through A32 are one
        transaction, so a failure anywhere rolls all of it back and the link can be used again. M1
        owns that transaction -- A131 is its definer -- and lends it here, exactly as M1's sign-up
        lends its own to M2's ``create_personal_tenant``.

        It is a ``ContextVar``, so it binds the connection for this task alone: a second request
        in the same process is a different task and keeps its own transactions. A call made outside
        a ``joined`` block is unchanged -- its own transaction, as every operator route makes.
        """
        token = _joined.set(conn)
        try:
            yield
        finally:
            _joined.reset(token)

    async def _rows(
        self,
        operation: str,
        statement: TextClause,
        params: Mapping[str, Any] | None = None,
        *,
        ctx: TenantContext | None = None,
    ) -> Sequence[Any]:
        """One definer call in its own transaction, and the one error boundary of this module.

        ``ctx`` given, the transaction carries that credential, which is what the operator-only
        definers read; ``None``, it carries none at all (ADR 0020 point 4) -- so a no-credential
        read must not be made from inside a scoped transaction, and is refused if it is.

        **The error is raised after the ``except`` block, not inside it.** ``raise ... from None``
        clears ``__cause__`` and suppresses the context for the standard traceback, but leaves the
        database exception on ``__context__``, where anything that walks the chain itself can
        still read it -- and that exception carries the statement **and its bound parameters**,
        one of which is the sha256 of a setup link. Raising outside the block leaves nothing
        attached at all.
        """
        failure: ApiError | None = None
        lent = _joined.get()
        try:
            if lent is not None:
                # The caller's transaction (``joined``). ``ctx`` is None on every call made inside
                # one -- the first-run transaction carries no credential -- and a call that wanted
                # a credential bound could not have one here anyway: the scope is the connection's,
                # and this connection is somebody else's.
                return (await lent.execute(statement, params)).all()
            if ctx is None:
                async with no_tenant_transaction(self._engine) as conn:
                    return (await conn.execute(statement, params)).all()
            async with scoped_transaction(self._engine, ctx) as conn:
                return (await conn.execute(statement, params)).all()
        except DBAPIError as exc:
            failure = refusal_or_internal(exc, operation)
        raise failure

    # --- the internal interface (contract section 2a) -----------------------------------------

    async def get_public_origins(self) -> PublicOrigins:
        """The recorded origins and their warnings; no tenant and no credential.

        Must not be called inside a scoped transaction: it carries no credential, and a
        no-credential transaction is refused while one is bound (ADR 0020 point 4).
        """
        return (await self.recorded_origins()).origins

    async def get_install_checks(self) -> list[InstallCheck]:
        """The standing warnings: A53's two, plus the two the recorded origins imply."""
        found = (await self._rows("read_install_checks", _READ_CHECKS))[0][0]
        checks = [InstallCheck(code=row["code"], message_key=row["message_key"]) for row in found]
        for warning in (await self.recorded_origins()).origins.warnings:
            checks.append(InstallCheck(code=warning, message_key=f"install_check.{warning}"))
        return checks

    async def recorded_origins(self) -> RecordedOrigins:
        row = (await self._rows("read_public_origins", _READ_ORIGINS))[0]
        api, uis = row.api_public_origin, list(row.ui_origins)
        recorded = bool(api)
        if not recorded:
            api, uis = self._deployment.api_public_origin, list(self._deployment.ui_origins)
        return RecordedOrigins(
            origins=PublicOrigins(
                api_public_origin=api,
                ui_origins=uis,
                warnings=origin_rules.warnings_for(
                    api, uis, cross_site_recorded=self._deployment.cross_site
                ),
            ),
            recorded=recorded,
        )

    def token_hash(self, token: SecretStr) -> str:
        """The stored form of a setup link, for a caller that composes with A131 or M2.

        Both take the **hash** and never the link: M2's ``create_personal_tenant`` asks A33 about
        it and A131 asks A135. Asked of this module rather than taken by each caller, so one place
        decides what is hashed -- the link exactly as printed -- and a module that composes with
        the first-run transaction never has to decide it again.
        """
        return setup_token_hash(token)

    def deployment_version(self) -> str:
        """The version this installation is running, for the version notice."""
        return self._deployment.version

    async def release_versions(self, runner: RunningReads | None = None) -> ReleaseVersions:
        """The release's pins, the api's own report, and what ``runner`` sees running and on the
        host for every other piece (``None``: no way to ask, and those pieces are not reported)."""
        d = self._deployment
        running = await ask_running(runner, images_to_ask(d.release_pieces))
        return release_versions(
            d.release_pieces, own_version=d.version, own_commit=d.build_commit, running=running
        )

    # --- the setup link -----------------------------------------------------------------------

    async def consume_setup_token(self, token: SecretStr, purpose: SetupTokenPurpose) -> bool:
        """Use up a setup link, once, for the purpose it was printed for (A32)."""
        used = (
            await self._rows(
                "consume_setup_token",
                _CONSUME,
                {"hash": setup_token_hash(token), "purpose": purpose},
            )
        )[0][0]
        return bool(used)

    async def setup_token_is_valid(self, token: SecretStr, purpose: SetupTokenPurpose) -> bool:
        """Whether a setup link is still usable **and was printed for ``purpose``** (A135).

        The early refusal the two first-run routes give a wrong or stale link, before either opens
        a transaction. It is not what admits the writes: A131 asks A135 again, and A35 and A32
        validate the link against the row they have locked, which is what closes the window
        between this read and the write (see M17's own migration).
        """
        valid = (
            await self._rows(
                "check_setup_token",
                _CHECK_FOR,
                {"hash": setup_token_hash(token), "purpose": purpose},
            )
        )[0][0]
        return bool(valid)

    # --- status and steps ---------------------------------------------------------------------

    async def setup_status(self) -> Mapping[str, Any]:
        """A52's answer as it is served: ``open``, ``steps``, ``origins``, ``completed_at``."""
        status = (await self._rows("read_setup_status", _READ_STATUS))[0][0]
        return dict(status)

    async def step_states(self) -> dict[int, StepState]:
        status = await self.setup_status()
        return {int(row["step"]): row["state"] for row in status["steps"]}

    async def record_step(
        self,
        state: StepState,
        step: int,
        *,
        ctx: TenantContext | None = None,
        token: SecretStr | None = None,
    ) -> Mapping[str, Any]:
        """A34, under the operator's session or -- for steps 1 and 2 -- under the setup link.

        Answers the status **A34 itself returned**, so what is served is what this statement
        wrote. Reading the row again afterwards would be a second transaction, which another
        writer can commit into.
        """
        params = {
            "hash": None if token is None else setup_token_hash(token),
            "step": step,
            "state": state,
        }
        status = (await self._rows("record_setup_step", _RECORD_STEP, params, ctx=ctx))[0][0]
        return dict(status)

    async def record_runner_check(
        self, ctx: TenantContext, *, ok: bool, started_at: datetime
    ) -> Mapping[str, Any]:
        """One runner check's outcome for step 6 (m17 ``0005``), and the status it left.

        The definer sets step 6 ``done`` or back to ``pending`` under the row lock, and ignores a
        result whose check started no later than the one already recorded, so of two overlapping
        checks the later-started one decides. ``setup.already_completed`` after the finish,
        ``setup.step_out_of_order`` while steps 1-5 are open.
        """
        params = {"ok": ok, "started_at": started_at}
        status = (await self._rows("record_runner_check", _RECORD_RUNNER_CHECK, params, ctx=ctx))[
            0
        ][0]
        return dict(status)

    # --- origins ------------------------------------------------------------------------------

    async def write_origins(
        self,
        api_public_origin: str,
        ui_origins: Sequence[str],
        *,
        ctx: TenantContext | None = None,
        token: SecretStr | None = None,
    ) -> PublicOrigins:
        """A35, under the operator's session or under a setup link, then the new answer.

        The addresses are checked here first so a typed mistake is a 400 that names the rule, and
        again by A35, which is the wall. Both read the same grammar.
        """
        candidates = [api_public_origin, *ui_origins]
        if len(ui_origins) > origin_rules.MAX_UI_ORIGINS:
            raise ApiError(
                "request.validation",
                status=400,
                details={"field": "ui_origins", "max": origin_rules.MAX_UI_ORIGINS},
            )
        if not all(origin_rules.is_origin(value) for value in candidates):
            raise ApiError("setup.origin_invalid", status=400)
        params = {
            "api": api_public_origin,
            "uis": list(ui_origins),
            "hash": None if token is None else setup_token_hash(token),
        }
        row = (await self._rows("write_install_settings", _WRITE_SETTINGS, params, ctx=ctx))[0]
        # What A35 recorded, from the statement that recorded it. Reading the origins again
        # afterwards would be a second transaction, and could answer another writer's pair.
        api, uis = row.api_public_origin, list(row.ui_origins)
        return PublicOrigins(
            api_public_origin=api,
            ui_origins=uis,
            warnings=origin_rules.warnings_for(
                api, uis, cross_site_recorded=self._deployment.cross_site
            ),
        )

    # --- maintenance records ------------------------------------------------------------------

    async def list_maintenance(
        self, ctx: TenantContext, *, kind: str | None, limit: int, cursor: str | None
    ) -> tuple[list[Mapping[str, Any]], str | None]:
        """A54: one page of command runs, newest first, and the cursor for the next.

        ``limit + 1`` rows are read so "there is more" is an observation rather than a guess.
        """
        if kind is not None and kind not in MAINTENANCE_KINDS:
            raise ApiError("request.validation", status=400, details={"field": "kind"})
        position = _cursor_uuid(cursor)
        found = (
            await self._rows(
                "list_maintenance_records",
                _LIST_MAINTENANCE,
                {"kind": kind, "lim": limit + 1, "cursor": position},
                ctx=ctx,
            )
        )[0][0]
        rows: list[Mapping[str, Any]] = [dict(row) for row in found]
        more = len(rows) > limit
        rows = rows[:limit]
        return rows, (uuid.UUID(str(rows[-1]["id"])).hex if more and rows else None)

    async def last_upgrade_check(self, ctx: TenantContext) -> Mapping[str, Any]:
        """The newest ``upgrade_check`` record, for the operator's read-only view of it (P2-9d).

        **No definer of its own, and no write of any kind.** A54 already answers "the newest
        record of this kind", so this is that call with ``kind='upgrade_check'`` and a limit of
        one: the operator check inside A54 is the wall, the function is ``STABLE``, and there is
        no shape of this request that could start a check. Decision D2, answered on 2026-11-04,
        is what makes the read exist at all; the actions stay commands.

        ``maintenance.not_found`` when no check has ever run, rather than an empty body -- an
        answer whose ``passed`` field a caller could read as a pass.
        """
        found = (
            await self._rows(
                "list_maintenance_records",
                _LIST_MAINTENANCE,
                {"kind": "upgrade_check", "lim": 1, "cursor": None},
                ctx=ctx,
            )
        )[0][0]
        rows = list(found or [])
        if not rows:
            raise ApiError("maintenance.not_found", status=404)
        return dict(rows[0])

    async def get_maintenance(self, ctx: TenantContext, record_id: str) -> Mapping[str, Any]:
        """A55: one command run with its report; ``maintenance.not_found`` when there is none."""
        found = (
            await self._rows(
                "get_maintenance_record",
                _GET_MAINTENANCE,
                {"id": _record_uuid(record_id)},
                ctx=ctx,
            )
        )[0][0]
        if found is None:
            raise ApiError("maintenance.not_found", status=404)
        return dict(found)


# --- what a failed upgrade check would break ---------------------------------------------------
#
# ``upgrade-check`` records a report whose shape is ``commands/upgrade.py``'s (its ``report`` dict
# and ``DryRunReport``), and this is the only place that reads it. The two halves are in different
# modules on purpose -- the API process must not import the commands, which reach for psycopg,
# subprocess and the Docker CLI -- so the names are written twice, and a rename on the writing
# side would leave this side silently naming nothing. The chain is measured end to end, against
# the real command, by
# ``tests/m17/test_upgrade_check_db.py::test_last_upgrade_check_lists_what_would_break``.
#
# **``"failed"`` is the answer whenever nothing more specific fits**, so a record whose result is
# not ``ok`` always names at least one problem. Two kinds of record reach it, and the second is
# not a drift at all: it is routine. ``upgrade_check``'s inner handlers catch
# ``UpgradeCheckRefused``, ``UpgradeCheckError`` and cancellation, and the backup, restore and
# reapply seams raise none of those -- ``BackupError`` and ``RestoreError`` escape the inner
# ``try``, so the row closes ``failed`` with no ``summary`` and no ``failure`` recorded. A failed
# ``pg_dump`` is one of the likeliest ways a real check ends, and this is what it answers as.

#: Every code this read can name, for the UI's catalogue (``upgrade_check.<code>`` in en and es).
UPGRADE_CHECK_PROBLEM_CODES = (
    "not_finished",
    "interrupted",
    "roles_not_this_release",
    "insufficient_space",
    "free_space_unknown",
    "migrate_failed",
    "guard_failed",
    "checks_did_not_run",
    "guard_finding",
    "module_edge_finding",
    "scratch_database_left_behind",
    "failed",
)


def upgrade_check_problems(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What the last check says would break, one named problem per finding.

    Takes a ``maintenance_records`` row as A54 hands it over and reads only its ``result``,
    ``finished_at`` and ``report``. Pure: no database and no clock. The current command writes no
    secret into a report (``tests/m17/test_upgrade_check_db.py`` holds the dry-run program to
    that), but an older or hand-written record is free text the table does not check, so every
    interpolation passes through ``upgrade_check_text`` on its way out.

    ``params`` are catalogue interpolations, so every value is a string: one type keeps the
    document simple and leaves the formatting of a byte count to the UI that renders it.
    """
    report = record.get("report")
    if not isinstance(report, dict):
        report = {}
    problems: list[dict[str, Any]] = []

    def add(code: str, **params: str) -> None:
        # An empty interpolation is dropped rather than passed on: the UI renders these into a
        # sentence, and a blank ``module`` or ``summary`` leaves a hole in it. One missing key is
        # something a catalogue entry can be written for; an empty string is not.
        # Every value is masked, not only the ones that look free-form: which fields a report's
        # writer filled with what is the convention this read cannot check.
        named = {name: upgrade_check_text(value) for name, value in params.items() if value != ""}
        problems.append({"code": code, "message_key": f"upgrade_check.{code}", "params": named})

    result = record.get("result")
    if record.get("finished_at") is None or result is None:
        # The row is open. ``finished_at`` and ``result`` are written by one statement and the
        # table's CHECK ties them together, so this is the only state that reaches here -- and it
        # is **both** a check running right now, which on a real install is minutes of backup,
        # restore and migrate, and one killed outright before the command's shielded closing
        # write. The row cannot tell those apart, so neither does this: the code says what was
        # observed, and ``ran_at`` is what the UI distinguishes them by. What it must not do is
        # stay silent, which would read as a pass.
        add("not_finished")
    elif result == "interrupted":
        add("interrupted")

    for finding in _findings(report.get("role_findings")):
        add("roles_not_this_release", finding=finding)

    space = report.get("space")
    if isinstance(space, dict):
        free, required = space.get("free_bytes"), space.get("required_bytes")
        sizes = _bytes_params(space, "database_bytes", "required_bytes")
        if free is None:
            # ``FreeSpaceUnknown``: a probe that could not answer is a refusal, never "enough".
            add("free_space_unknown", **sizes)
        elif isinstance(free, int) and isinstance(required, int) and free < required:
            add("insufficient_space", **_bytes_params(space, "free_bytes"), **sizes)

    failure = report.get("failure")
    if isinstance(failure, dict) and failure:
        module, step = str(failure.get("module") or ""), str(failure.get("step") or "")
        if step == "guard":
            add("guard_failed", module=module)
        elif step == "checks":
            # Not the guard failing -- the guard and the module-edge check **could not run**, so
            # the dry run proves nothing either way. Its own code, because telling an operator
            # the migrate step failed would send them to the wrong place.
            add("checks_did_not_run")
        else:
            add("migrate_failed", step=step, module=module)
    for finding in _findings(report.get("guard_findings")):
        add("guard_finding", finding=finding)
    for finding in _findings(report.get("module_edge_findings")):
        add("module_edge_finding", finding=finding)

    if report.get("scratch_dropped") is False:
        add("scratch_database_left_behind", database=str(report.get("scratch_database") or ""))

    if not problems and result != "ok":
        add("failed", summary=str(report.get("summary") or ""))
    return problems


# A connection URL's password: ``scheme://user:<password>@``. The password runs to the last ``@``
# before whitespace, because an unencoded password may itself hold an ``@`` or a ``/``.
_URL_PASSWORD = re.compile(r"(?P<head>[A-Za-z][A-Za-z0-9+.\-]*://[^\s/@:]*:)\S*@")
# A secret given as ``name=value`` or ``name: value`` -- libpq's keyword form, an environment
# assignment, a config line. The names are the kernel's secret key names plus libpq's own.
_KEYED_SECRET = re.compile(
    r"(?i)(?P<head>\b[A-Za-z_]*(?:password|passwd|pwd|passphrase|secret|token|api_?key|"
    r"credentials?|authorization)\b[\"']?\s*[=:]\s*)(?P<value>\"[^\"]*\"|'[^']*'|\S+)"
)


def upgrade_check_text(text: str) -> str:
    """``text`` as an operator's read may show it: no credential that a report could carry.

    Two layers. The process's masking filter replaces every value the vault has handled (the
    same filter every log line passes through); the patterns then replace what the vault never
    saw, which is the likelier leak here -- a database password inside a connection URL or a
    ``password=`` pair that a ``pg_dump`` or ``psql`` error quoted into a ``summary`` or a finding.
    """
    text = MASK.mask(text)
    text = _URL_PASSWORD.sub(lambda m: f"{m['head']}{REDACTED}@", text)
    return _KEYED_SECRET.sub(lambda m: f"{m['head']}{REDACTED}", text)


def _findings(value: Any) -> list[str]:
    """A report's list of findings, as text. Anything that is not a list of its own is none."""
    return [str(item) for item in value] if isinstance(value, list) else []


def _bytes_params(space: Mapping[str, Any], *names: str) -> dict[str, str]:
    """The named byte counts as decimal text. One the report does not carry is left out, rather
    than interpolated into the operator's message as the word ``None``."""
    return {name: str(space[name]) for name in names if space.get(name) is not None}


def _cursor_uuid(cursor: str | None) -> str | None:
    """A cursor as A54 takes it: the previous page's last record id, as plain hex."""
    if cursor is None:
        return None
    try:
        return uuid.UUID(hex=cursor).hex
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None


def _record_uuid(record_id: str) -> uuid.UUID:
    """The uuid inside ``mnt_<hex>``; ``request.bad_id`` on anything else (rules 7)."""
    return to_uuid(record_id, "mnt")


def maintenance_id(value: str | uuid.UUID) -> str:
    """A record's id at the boundary: ``mnt_`` and the uuid's hex (rules 7)."""
    return from_uuid(uuid.UUID(str(value)), "mnt")
