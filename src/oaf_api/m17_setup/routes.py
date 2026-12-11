# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17 section 3: the first-run routes and the operator's settings and maintenance reads.

Thirteen operations, and **none of them names a tenant** (rules 1, README C24): the installation is
the subject of every one. The two credentials are the setup link, which is accepted here and
nowhere else (``Authorization: Setup <token>``), and the operator's own session.

**What each route does before it touches a row.**

* The first-run pair reads the link from the ``Authorization`` header and nothing else. A missing
  or malformed header is ``setup.token_invalid``, the same answer as a wrong link: a caller
  guessing links learns nothing from the difference.
* Every other route asks ``require_operator(recent_second_factor=True)`` first, and the
  operator-only definers behind them ask the database the same question again -- the operator check
  at the boundary is M1's and the one inside A34, A35, A54 and A55 is the wall.
  ``getLastUpgradeCheck`` is A54 with one kind and a limit of one, so it is behind that same wall
  and adds no definer of its own.

**The first-run pair writes rows now** (oaf-api#242). ``createFirstAdmin`` and
``recoverOperatorAccess`` call M1's ``SetupHooks``, whose row writers are A131 and A132; the named
503 stand-in they had while those did not exist is gone, and ``SetupHooksNotBuilt`` is kept only
for a process that is built without them (the generated document, and the harnesses that drive the
operator routes alone).

**``createFirstAdmin``'s order of writes** is the one thing that must not be assembled piecemeal:
contract section 3 requires A131 and M2's tenant creation in **one** transaction so a failure rolls
back both and the link can be used again, and the ``ui_origin`` is recorded under the same link in
the same breath. **That transaction is M1's**, where A131 is, and not this route's: a route cannot
hold a transaction across two modules' services without becoming the place that composes them.
What the route does before it is what it must do first -- read the link from the header, refuse a
wrong or wrong-purpose one with ``setup.token_invalid``, and refuse a malformed ``ui_origin`` with
a 400 -- both **before** anything is written and before the link is spent.

**The purpose is checked here, not only inside.** A33 ignores it by design, so the route asks A135
(``setup_token_is_valid(token, purpose)``): a recovery link presented to ``createFirstAdmin``, or a
first-run link presented to ``recoverOperatorAccess``, is ``setup.token_invalid`` before either
reaches M1. A131 asks A135 again and A132 consumes for its own purpose, so this read is the early
answer and never the wall.
"""

import logging
import math
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Protocol

from fastapi import APIRouter, Depends, Header, Path, Query
from fastapi.routing import APIRoute
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import FirstAdmin, OperatorRecovery, serving_operation
from oaf_kernel.contracts.m03_vault import MasterKeyInfo, VaultHealth
from oaf_kernel.contracts.m17_setup import PublicOrigins, RunnerCheckReport
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import MAX_LIMIT, Page, PageParams, page_params
from pydantic import BaseModel, ConfigDict, SecretStr, field_serializer

from oaf_api.m17_setup.origins import is_origin
from oaf_api.m17_setup.runner_check import NoRunnerCheck, RunnerChecks
from oaf_api.m17_setup.service import (
    FINISH_NEEDS,
    MAINTENANCE_KINDS,
    RUNNER_CHECK_STEP,
    PostgresSetup,
    StepState,
    maintenance_id,
    upgrade_check_problems,
    upgrade_check_text,
)
from oaf_api.m17_setup.versions import RunningReads

__all__ = [
    "InstallationVersion",
    "LastUpgradeCheck",
    "MaintenanceRecord",
    "MaintenanceRecordPage",
    "MasterKeyStatus",
    "ReleaseFeed",
    "SetupHooksNotBuilt",
    "SetupStatus",
    "UpgradeCheckProblem",
    "setup_router",
]

logger = logging.getLogger(__name__)

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]


class RequiresOperator(Protocol):
    """M1's ``require_operator`` -- the authorisation of every operator route (ADR 0020 point 4)."""

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class StartsOnboarding(Protocol):
    """M15's ``startAssistantConversation`` as step 7 uses it: the onboarding wizard (contract M17
    section 3, step 7; phase 3)."""

    async def start_conversation(
        self, ctx: TenantContext, mode: Any, target_id: str | None
    ) -> Any: ...


class SetupHooks(Protocol):
    """The two M1 row writers this module calls (M01 section 2, ``SetupHooks``).

    **Wider than the kernel's ``SetupHooks`` by three inputs, and the contract is why.** Contract
    M17 section 3 requires A131, M2's tenant creation and the ``ui_origin`` write to be one
    transaction under one link, so the writer has to know *which* link it is admitted by and
    spending, *which* address to record, and *what* to call the first workspace. The kernel's
    Protocol text for these two operations predates that composition and names none of the three:
    with its signature the writer cannot consume a link it was never handed. So this is M17's
    declaration of what it needs of M1, the gap is flagged for the contract text rather than
    reconciled by weakening the transaction, and ``FirstAdmin`` and ``OperatorRecovery`` are the
    kernel's models unchanged.
    """

    async def create_first_admin(
        self,
        email: str,
        password: SecretStr,
        name: str,
        language: str,
        verifier_hash: str,
        *,
        setup_token: SecretStr,
        ui_origin: str,
        workspace_name: str | None = None,
    ) -> FirstAdmin: ...

    async def reset_operator_access(
        self,
        email: str,
        password: SecretStr,
        verifier_hash: str,
        *,
        setup_token: SecretStr,
    ) -> OperatorRecovery: ...


class MasterKeys(Protocol):
    """What setup needs of M3: the first master key (made by ``createFirstAdmin`` under the setup
    link, ruling of 2026-11-05 on oaf-api#242), the keys that exist, and whether the backup is
    confirmed (step 3)."""

    async def create_initial_master_key(
        self, ctx: TenantContext | None = None, *, setup_token_hash: SecretStr | None = None
    ) -> MasterKeyInfo: ...

    async def master_key_infos(self, ctx: TenantContext) -> list[MasterKeyInfo]: ...

    async def vault_health(self) -> VaultHealth: ...


class ProviderTests(Protocol):
    """What step 4 needs of M4: whether any provider of this workspace last tested ``ok``."""

    async def any_provider_tested_ok(self, ctx: TenantContext) -> bool: ...


class LatestRelease(BaseModel):
    version: str
    changelog: str | None = None


class ReleaseFeed(Protocol):
    """The version notice's source: the release feed the operator turned on, or nothing.

    ``latest`` raises ``installation.version_source_unreachable`` when it is configured and cannot
    be read, and answers ``None`` when no feed is configured -- the default, because an install
    that calls out to check for versions is the operator's decision (contract open question 3,
    chosen 2026-10-29).
    """

    async def latest(self) -> LatestRelease | None: ...


class AuditSink(Protocol):
    """M13's installation stream: every operator change and setup step (ruling R5)."""

    async def record_installation_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


class SetupHooksNotBuilt:
    """``SetupHooks`` for a process wired without M1's row writers: 503 ``platform.unavailable``.

    A131 and A132 exist (oaf-api#242) and ``create_app`` wires the real writers, so nothing in
    production reaches this. It stays because two callers build the router without M1 and M2 at all
    -- the generated OpenAPI document, which is produced from a process with no database, and the
    harnesses that drive the eight operator operations -- and a named stand-in is what makes it
    visible in ``create_app`` which piece a process is missing, instead of a route that fails in a
    way nobody chose. The same shape as ``VaultNotConfigured``.
    """

    async def create_first_admin(
        self,
        email: str,
        password: SecretStr,
        name: str,
        language: str,
        verifier_hash: str,
        *,
        setup_token: SecretStr,
        ui_origin: str,
        workspace_name: str | None = None,
    ) -> FirstAdmin:
        raise ApiError("platform.unavailable", status=503)

    async def reset_operator_access(
        self,
        email: str,
        password: SecretStr,
        verifier_hash: str,
        *,
        setup_token: SecretStr,
    ) -> OperatorRecovery:
        raise ApiError("platform.unavailable", status=503)


class NoProviderTests:
    """``ProviderTests`` for a process with no M4: no provider has tested ok.

    Fails closed, and truthfully -- a process that cannot see providers cannot see a passing test,
    so step 4 is ``setup.step_incomplete`` rather than a step that completes on no evidence.
    """

    async def any_provider_tested_ok(self, ctx: TenantContext) -> bool:
        return False


class NoReleaseFeed:
    """``ReleaseFeed`` with nothing configured: the version notice answers ``latest: null``."""

    async def latest(self) -> LatestRelease | None:
        return None


# --- what the routes answer -------------------------------------------------------------------


class StepStatus(BaseModel):
    step: int
    state: StepState


# Narrower than ``PublicOrigins`` on purpose: a fresh install has recorded nothing, and the
# effective origins -- the ones that fall back to this process's configuration, with their
# warnings -- are ``getPublicOrigins``, which is the operator's. An empty warning list here would
# read as "nothing is wrong with this layout" before anything had been classified.
class StatusOrigins(BaseModel):
    """The origins this installation has recorded. Empty until setup or the operator records
    them; the effective origins and their warnings are `getPublicOrigins`."""

    api_public_origin: str
    ui_origins: list[str]


class SetupStatus(BaseModel):
    """Whether setup is open, where each of the seven steps stands, and the recorded origins.

    Readable without a credential, and it names no user and no workspace.
    """

    open: bool
    steps: list[StepStatus]
    origins: StatusOrigins | None = None
    completed_at: datetime | None = None


class FirstAdminCreated(BaseModel):
    """The login handoff code: one use, 60 seconds, bound to the verifier the caller sent.

    Exchange it with `POST /v1/auth/login/complete` and the verifier itself. Setup sets no cookie.
    """

    handoff_code: SecretStr

    # A ``SecretStr`` serialises to ``**********``, so this emits the value. Without it the
    # response would be well formed and useless, and the only way to notice is for somebody to try
    # to sign in with it -- the fault M2's one-time buyer key has its own test for. The code is in
    # the body because that is the one place it can be, and nowhere else: no log, no audit entry,
    # no cookie set by this route (ADR 0009 point 4).
    @field_serializer("handoff_code", when_used="json")
    def _reveal(self, value: SecretStr) -> str:
        return value.get_secret_value()


class MasterKeyStatus(BaseModel):
    key_id: str
    backup_confirmed: bool


class MaintenanceRecord(BaseModel):
    id: str
    kind: str
    from_version: str | None = None
    to_version: str | None = None
    started_at: datetime
    finished_at: datetime | None = None
    result: str | None = None
    report: dict[str, Any] | None = None


# A named subclass rather than ``Page[MaintenanceRecord]`` in the signature: the generic's own
# schema name is ``Page_MaintenanceRecord_``, which the kernel's document rules refuse.
class MaintenanceRecordPage(Page[MaintenanceRecord]):
    """One page of command runs, newest first, with `next_cursor` when there are more."""

    model_config = ConfigDict(title="MaintenanceRecordPage")


class VersionPiece(BaseModel):
    """One piece of the release: what the release pins, and what is running (contract M17,
    2026-12-10; oaf-api#83). The api reports its own version and commit. Every other piece is
    compared by image digest from what the runner sees: ``reported_digest`` is the digest its
    service runs (``matches``, ``differs``), or the pin's digest held on the host for a piece with
    no running service, a box or engine image (``on_host``; ``missing`` when it is not there).
    ``reported_*`` are null when nothing could say; a pin is never presented as running."""

    name: str
    pinned_version: str
    pinned_image: str
    reported_version: str | None = None
    reported_commit: str | None = None
    reported_digest: str | None = None
    status: Literal["matches", "differs", "not_reported", "on_host", "missing"]


class InstallationVersion(BaseModel):
    current: str
    latest: str | None = None
    changelog: str | None = None
    release: str | None = None
    pieces: list[VersionPiece] = []


class UpgradeCheckProblem(BaseModel):
    """One thing the last upgrade check says would break, named for the UI's catalogue.

    `params` are that catalogue's interpolations, so every value is a string -- a byte count is
    rendered by whatever shows it.
    """

    code: str
    message_key: str
    params: dict[str, str]


class LastUpgradeCheck(BaseModel):
    """The result of the last `oaf-admin upgrade-check`. Read-only: no command runs from here.

    A check that did not pass always names at least one problem, so an empty `problems` beside
    `passed: false` is not a state this answers. The whole report, including the offline SQL and
    the modules it applied, stays behind `getMaintenanceRecord`.
    """

    target_version: str | None = None
    ran_at: datetime
    passed: bool
    problems: list[UpgradeCheckProblem]
    durations: dict[str, float]


# --- what the routes take ---------------------------------------------------------------------


class FirstAdminBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str
    password: SecretStr
    name: str
    language: Literal["en", "es"]
    verifier_hash: str
    ui_origin: str
    workspace_name: str | None = None


class RecoveryBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str
    password: SecretStr
    verifier_hash: str


class StepBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: Literal["done", "skipped"]


class OriginsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_public_origin: str
    ui_origins: list[str]


def _setup_token(authorization: str | None) -> SecretStr:
    """The setup link from ``Authorization: Setup <token>``.

    A header that is absent, another scheme, or empty is ``setup.token_invalid`` -- the same answer
    a wrong link gets, so the shape of a guess tells the caller nothing.
    """
    scheme, _, value = (authorization or "").partition(" ")
    if scheme != "Setup" or not value.strip():
        raise ApiError("setup.token_invalid", status=401)
    return SecretStr(value.strip())


def _status(body: dict[str, Any]) -> SetupStatus:
    return SetupStatus(
        open=bool(body["open"]),
        steps=[StepStatus(step=int(r["step"]), state=r["state"]) for r in body["steps"]],
        origins=StatusOrigins(
            api_public_origin=body["origins"]["api_public_origin"],
            ui_origins=list(body["origins"]["ui_origins"]),
        ),
        completed_at=_time(body["completed_at"]),
    )


def _time(value: Any) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(str(value)) if isinstance(value, str) else value


def _record(row: dict[str, Any]) -> MaintenanceRecord:
    return MaintenanceRecord(
        id=maintenance_id(str(row["id"])),
        kind=row["kind"],
        from_version=row.get("from_version"),
        to_version=row.get("to_version"),
        started_at=_time(row["started_at"]) or datetime.now(UTC),
        finished_at=_time(row.get("finished_at")),
        result=row.get("result"),
        report=row.get("report"),
    )


def _last_upgrade_check(row: dict[str, Any]) -> LastUpgradeCheck:
    """One ``upgrade_check`` record as the operator's read of it.

    The table pins ``report`` to an object or null, and nothing beneath that top level. So the
    keys and the value types are the command's convention rather than a guarantee, and each
    field is read defensively: an old record, or one written by hand, must come back as the
    failure it is rather than as a 500 on the way out of a read an operator ran to find out why
    an upgrade will not go.
    """
    report = row.get("report")
    report = report if isinstance(report, dict) else {}
    version = row.get("to_version") or report.get("to_version")
    problems = [UpgradeCheckProblem(**problem) for problem in upgrade_check_problems(row)]
    return LastUpgradeCheck(
        # The column, which ``upgrade-check`` writes when it opens the row, before anything can
        # fail; the report's copy only as a fallback for a row written without one, and that
        # copy is free text like any other field of the report, so it is masked the same way.
        target_version=upgrade_check_text(str(version)) if version is not None else None,
        ran_at=_time(row["started_at"]) or datetime.now(UTC),
        # Both halves, in the safe direction. ``result`` is the command's own verdict and is
        # normally the whole answer -- it refuses to record ``ok`` with a finding against it, and
        # downgrades a run whose scratch copy would not drop. A record that says ``ok`` and
        # carries a problem anyway is inconsistent, and the one answer that must not come out of
        # it is a pass: this read is what an operator checks before upgrading.
        passed=row.get("result") == "ok" and not problems,
        problems=problems,
        durations=_durations(report.get("durations")),
    )


def _durations(value: Any) -> dict[str, float]:
    """``{step: seconds}`` as the command measured it; anything that is not a number is dropped.

    ``jsonb`` holds a ``numeric``, which is both wider than a double and able to be a magnitude
    no double can name, so the conversion is guarded: an unrepresentable or non-finite duration
    is left out rather than raised, or serialising the body would fail on it (the kernel renders
    JSON with ``allow_nan=False``).
    """
    if not isinstance(value, dict):
        return {}
    measured: dict[str, float] = {}
    for step, seconds in value.items():
        if not isinstance(seconds, int | float) or isinstance(seconds, bool):
            continue
        try:
            as_float = float(seconds)
        except (OverflowError, ValueError):  # pragma: no cover - a hand-written row only
            continue
        if math.isfinite(as_float):
            measured[str(step)] = as_float
    return measured


def setup_router(
    setup: PostgresSetup,
    operators: RequiresOperator,
    hooks: SetupHooks,
    keys: MasterKeys,
    providers: ProviderTests,
    feed: ReleaseFeed,
    audit: AuditSink | None = None,
    key_jobs: Callable[[], Awaitable[None]] | None = None,
    runner: RunnerChecks | None = None,
    onboarding: StartsOnboarding | None = None,
    running: RunningReads | None = None,
) -> APIRouter:
    """M17's thirteen routes. ``audit`` is M13's installation stream (ruling R5); a process without
    one serves the routes and logs each entry it could not record (see ``_audit``).

    ``runner`` is M10's runner check for step 6 (``runner_check.RunnerCheckOverM10``). ``None`` is
    a process that cannot reach it -- no service token, or a harness about other routes -- and
    ``runRunnerCheck`` then answers 503 ``platform.unavailable``, never a report: a check that was
    not made is neither a pass nor a problem with the runner.

    ``key_jobs`` is one best-effort pass of M3's key worker, run after ``createFirstAdmin``
    commits: the first workspace's tenant key is deferred to that worker (coordinator ruling on
    oaf-api#277), and since the master key now exists before the first admin does (ruling of
    2026-11-05 on oaf-api#242), the job can be finished at once. It must not raise.

    ``onboarding`` is M15 (step 7, phase 3): the finish starts the operator's onboarding
    conversation, so setup lands on Home with the wizard under way (``_start_onboarding``).

    ``running`` is M10's ``running_images`` for the version page (oaf-api#83). ``None``, or a
    runner that does not answer, leaves every piece but the api ``not_reported``; the page still
    answers."""
    router = APIRouter(tags=["setup"])
    checks: RunnerChecks = NoRunnerCheck() if runner is None else runner

    async def _audit(ctx: TenantContext, action: str, after: dict[str, Any] | None) -> None:
        """One entry in the installation stream (ruling R5), after the change has committed.

        **A failure here is reported and not raised**, which is M2's shape for the same problem:
        the change is already in the database, so answering an error would tell the caller their
        change did not happen when it did, and a retry of the finish would meet
        ``setup.already_completed``. The log line is the report, and a process with no audit log
        configured writes one for every entry it could not record -- which is noisy on purpose:
        the alternative is an installation stream that is quietly missing its operator changes.
        """
        if audit is None:
            logger.error("no installation audit log: %s was not recorded in the stream", action)
            return
        try:
            await _write_audit(ctx, action, after)
        except Exception:  # noqa: BLE001 -- the change has committed; see the docstring
            logger.error(  # noqa: TRY400 -- this is the report, not a handler for a raised error
                "the installation audit entry for %s was not written", action, exc_info=True
            )

    async def _write_audit(ctx: TenantContext, action: str, after: dict[str, Any] | None) -> None:
        assert audit is not None
        await audit.record_installation_audit(
            ctx,
            AuditEntry(
                scope="installation",
                tenant_id=None,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="installation",
                target_id="installation",
                before=None,
                after=after,
                at=datetime.now(UTC),
                request_id=ctx.request_id,
            ),
        )

    # --- first run ----------------------------------------------------------------------------

    @router.get("/setup", operation_id="getSetupStatus", response_model=SetupStatus)
    async def get_setup_status() -> SetupStatus:
        """Whether setup is open, where each step stands, and the origins recorded so far.

        No credential: the setup screens read this before one exists.
        """
        # It carries only the four fields of the contract's SetupStatus -- no user, no workspace,
        # and nothing a credential could be aged from -- because anyone who can reach the install
        # can read it.
        return _status(dict(await setup.setup_status()))

    @router.post(
        "/setup/admin",
        operation_id="createFirstAdmin",
        response_model=FirstAdminCreated,
        status_code=201,
    )
    async def create_first_admin(
        body: FirstAdminBody, authorization: Annotated[str | None, Header()] = None
    ) -> FirstAdminCreated:
        """Create the first admin of this installation, from the setup link.

        One user, who becomes the installation operator and the owner of their first workspace.
        No email verification: holding the setup link is proof of control of the server. Answers a
        one-time login handoff code and sets no cookie; the UI signs in with
        `POST /v1/auth/login/complete`.
        """
        token = _setup_token(authorization)
        if not await setup.setup_token_is_valid(token, "first_run"):
            raise ApiError("setup.token_invalid", status=401)
        if not is_origin(body.ui_origin):
            raise ApiError("setup.origin_invalid", status=400)
        # **Nothing is written here, and that is the point.** Contract section 3 requires A131,
        # M2's tenant creation and the ``ui_origin`` write to be one transaction, so that a failure
        # rolls back all of it and the link can be used again. Recording the origin here and
        # calling the hook afterwards would be a request that answers an error having already
        # written something, and would leave the link unspent on success. So the address is
        # checked, the link is checked for its purpose, and the one transaction that writes rows is
        # M1's, where A131 is; the link, the address and the workspace name go with it because that
        # transaction is what consumes the first and records the second (see ``SetupHooks``).
        #
        # **The master key and the first installation key come first** (coordinator ruling,
        # 2026-11-05, oaf-api#242). Two-factor enrolment seals the seed with the installation key,
        # and the master-key step needs a recent second factor, so the keys must exist before
        # enrolment can. They are made under the setup link -- the hash, as A111 takes it -- before
        # A131 consumes that link, in M3's own transaction. A failure here fails the call before
        # any admin row is written; an install that already has a key keeps it.
        try:
            await keys.create_initial_master_key(
                setup_token_hash=SecretStr(setup.token_hash(token))
            )
        except ApiError as exc:
            if exc.code != "vault.master_key_exists":
                raise
        first = await hooks.create_first_admin(
            body.email,
            body.password,
            body.name,
            body.language,
            body.verifier_hash,
            setup_token=token,
            ui_origin=body.ui_origin,
            workspace_name=body.workspace_name,
        )
        if key_jobs is not None:
            await key_jobs()
        return FirstAdminCreated(handoff_code=first.handoff_code)

    @router.post(
        "/setup/recovery", operation_id="recoverOperatorAccess", response_model=FirstAdminCreated
    )
    async def recover_operator_access(
        body: RecoveryBody, authorization: Annotated[str | None, Header()] = None
    ) -> FirstAdminCreated:
        """Reset the installation operator's password, from a recovery setup link.

        Every session of theirs is revoked and two-factor has to be enrolled again. Answers a
        one-time login handoff code, as `createFirstAdmin` does.
        """
        token = _setup_token(authorization)
        if not await setup.setup_token_is_valid(token, "recovery"):
            raise ApiError("setup.token_invalid", status=401)
        # The link is spent by A132 and not here (ruled 2026-11-03, security check): the reset and
        # the consumption are one statement's transaction, so a reset that commits has spent its
        # link, and a link spent here could not have been re-checked against the row A132 writes.
        recovery = await hooks.reset_operator_access(
            body.email, body.password, body.verifier_hash, setup_token=token
        )
        return FirstAdminCreated(handoff_code=recovery.handoff_code)

    @router.post(
        "/setup/steps/{step}", operation_id="completeSetupStep", response_model=SetupStatus
    )
    async def complete_setup_step(
        ctx: Ctx, body: StepBody, step: Annotated[int, Path(ge=1, le=7)]
    ) -> SetupStatus:
        """Record a setup step as done, or skip step 5.

        Steps are completed in order, and a step whose own work is not finished -- no confirmed
        master-key backup, no provider whose test passed -- is refused until it is.
        """
        # The order and what may be skipped are A34's; whether the work of a step is done belongs
        # to the module that owns the step, and is checked below.
        await operators.require_operator(ctx, recent_second_factor=True)
        # One read of the status decides **which** refusal a caller gets, in the order contract
        # section 3 gives them: setup already finished, then a step whose turn has not come, then
        # a step whose work another module has not finished. Asking M3 or M4 first would answer
        # ``setup.step_incomplete`` for a step nobody has reached yet, or for an install that is
        # finished (contract section 7's ``test_steps_complete_in_order``).
        #
        # **A34 decides the first three again, under the row lock, and is the wall for them.**
        # These checks pick the code; they cannot admit anything A34 refuses, and where the two
        # could observe different states -- another request completing a step in between -- A34's
        # locked read is the one that decides whether the write happens. The **fourth** check,
        # whether another module has finished the step's work, is only here: it reads M3 and M4,
        # which this schema may not, so there is nothing in the database to re-decide it.
        if body.state == "done":
            await _refuse_before_the_write(ctx, step)
            if step == RUNNER_CHECK_STEP:
                # Done already, by the latest check: nothing to write, and nothing that may.
                return _status(dict(await setup.setup_status()))
        status = await setup.record_step(body.state, step, ctx=ctx)
        await _audit(ctx, "setup.step_recorded", {"step": step, "state": body.state})
        return _status(dict(status))

    async def _refuse_before_the_write(ctx: TenantContext, step: int) -> None:
        """The three refusals of ``completeSetupStep``, in the order section 3 gives them.

        Step 6 is the runner check (oaf-api#33): its state is whatever the latest check said, and
        only ``runRunnerCheck`` records it (A34 refuses step 6 as well). A ``done`` for step 6
        here is ``setup.step_incomplete`` while it is pending -- a status showing step 6 done would
        tell an operator their boxes are isolated when nothing checked -- and once the latest check
        passed it answers the status as it stands, writing nothing.

        Step 2 is the operator check, which has already passed above; step 5 is optional, so a
        ``done`` for it is the operator saying they are finished with its screens (M1's sign-in
        settings). Steps 1 and 7 are not gated here: 1 is the command's, and 7 is the finish,
        whose own prerequisite is below.
        """
        status = dict(await setup.setup_status())
        if not status["open"]:
            raise ApiError("setup.already_completed", status=409)
        states = {int(row["step"]): row["state"] for row in status["steps"]}
        if any(states[n] == "pending" for n in range(1, step)):
            raise ApiError(
                "setup.step_incomplete" if step == 7 else "setup.step_out_of_order", status=409
            )
        if step == RUNNER_CHECK_STEP and states[RUNNER_CHECK_STEP] == "pending":
            raise ApiError("setup.step_incomplete", status=409)
        if step == 3 and not (await keys.vault_health()).backup_confirmed:
            raise ApiError("setup.step_incomplete", status=409)
        if step == 4 and not await providers.any_provider_tested_ok(ctx):
            raise ApiError("setup.step_incomplete", status=409)

    @router.post(
        "/setup/master-key", operation_id="createMasterKey", response_model=MasterKeyStatus
    )
    async def create_master_key(ctx: Ctx) -> MasterKeyStatus:
        """This installation's master key, for step 3's backup.

        `createFirstAdmin` normally made the key already; while step 3 is not done this answers
        that key's status, and creates one (with the first installation key) only if none exists.
        The screen then shows how to back the key up, and the step completes when the sealed backup
        has been uploaded again. Refused with `setup.master_key_exists` once step 3 is done.
        """
        await operators.require_operator(ctx, recent_second_factor=True)
        states = await setup.step_states()
        if any(states[n] == "pending" for n in (1, 2)):
            raise ApiError("setup.step_out_of_order", status=409)
        if states[3] != "pending":
            raise ApiError("setup.master_key_exists", status=409)
        info = await _current_master_key(ctx)
        if info is None:
            try:
                info = await keys.create_initial_master_key(ctx)
            except ApiError as exc:
                # Another caller made it between the read and the create: answer that one.
                if exc.code != "vault.master_key_exists":
                    raise
                info = await _current_master_key(ctx)
                if info is None:
                    raise
        return MasterKeyStatus(
            key_id=info.key_id, backup_confirmed=info.backup_confirmed_at is not None
        )

    async def _current_master_key(ctx: TenantContext) -> MasterKeyInfo | None:
        """The key step 3 backs up: the active one, or one still pending activation."""
        for state in ("active", "pending"):
            for info in await keys.master_key_infos(ctx):
                if info.state == state:
                    return info
        return None

    @router.post(
        "/setup/runner-check", operation_id="runRunnerCheck", response_model=RunnerCheckReport
    )
    async def run_runner_check(ctx: Ctx) -> RunnerCheckReport:
        """Step 6: start a test box and report that isolation works, or exactly what is missing.

        Each problem names its code and a message key (`runner.problem.<code>`), in the order the
        runner found them. During setup the check comes after steps 1-5, and the latest check
        decides step 6: a pass completes it, a failure (or a check that could not be made) puts it
        back to pending. After setup the operator may still run it; it then changes no step. 503
        `platform.unavailable` when the runner could not be asked at all.
        """
        await operators.require_operator(ctx, recent_second_factor=True)
        status = dict(await setup.setup_status())
        states = {int(row["step"]): row["state"] for row in status["steps"]}
        if status["open"] and any(states[n] == "pending" for n in range(1, RUNNER_CHECK_STEP)):
            raise ApiError("setup.step_out_of_order", status=409)
        # The check's start, which orders overlapping checks: the definer keeps the result of the
        # later-started one, whichever finishes last.
        started = datetime.now(UTC)
        try:
            report = await checks.run()
        except ApiError:
            # A check that could not be made is not a pass: after an earlier pass it puts step 6
            # back to pending, so the finish cannot rest on a runner nobody can reach now.
            step_state = await _record_check(ctx, status, ok=False, started=started)
            await _audit(
                ctx,
                "setup.runner_checked",
                {"checked": False, "ok": False, "problems": [], "step": step_state},
            )
            raise
        step_state = await _record_check(ctx, status, ok=report.ok, started=started)
        # Codes only: what the runner found and where step 6 stands, never a message text.
        await _audit(
            ctx,
            "setup.runner_checked",
            {
                "checked": True,
                "ok": report.ok,
                "problems": [p.code for p in report.problems],
                "step": step_state,
            },
        )
        return report

    async def _record_check(
        ctx: TenantContext, status: dict[str, Any], *, ok: bool, started: datetime
    ) -> StepState | None:
        """Step 6 as the latest check leaves it during setup; ``None`` after the finish.

        After the finish nothing is recorded (phase 2 plan ruling G22: the operator's later
        checks change no step), including a finish that committed while this check ran, which
        the definer answers with ``setup.already_completed``.
        """
        if not status["open"]:
            return None
        try:
            after = await setup.record_runner_check(ctx, ok=ok, started_at=started)
        except ApiError as exc:
            if exc.code != "setup.already_completed":
                raise
            return None
        steps: dict[int, StepState] = {int(row["step"]): row["state"] for row in after["steps"]}
        return steps[RUNNER_CHECK_STEP]

    @router.post("/setup/finish", operation_id="finishSetup", response_model=SetupStatus)
    async def finish_setup(ctx: Ctx) -> SetupStatus:
        """Close setup, once steps 1-4 are done, step 5 is done or skipped and step 6 is done.

        The setup link stops working from here on, and the status carries the time it closed.
        """
        # A34 stamps ``completed_at`` and clears an unused link in the same statement, and answers
        # the status it left behind, so what is served is what that statement wrote.
        await operators.require_operator(ctx, recent_second_factor=True)
        status = dict(await setup.setup_status())
        if not status["open"]:
            raise ApiError("setup.already_completed", status=409)
        states = {int(row["step"]): row["state"] for row in status["steps"]}
        if any(states[n] == "pending" for n in FINISH_NEEDS):
            raise ApiError("setup.step_incomplete", status=409)
        finished = await setup.record_step("done", 7, ctx=ctx)
        await _audit(ctx, "setup.finished", None)
        await _start_onboarding(ctx)
        return _status(dict(finished))

    async def _start_onboarding(ctx: TenantContext) -> None:
        """Step 7 hands to M15: the operator's onboarding conversation, started under their own
        session as ``createAssistantConversation`` serves it.

        **Reported and not raised**, as ``_audit`` is: setup is already closed, so an error here
        would tell the operator the finish failed when it did not, and they cannot finish twice.
        M15 refusing (no provider, a default model without tool calling) leaves Home to show the
        assistant's status, which says what to fix; the wizard starts from there once it can."""
        if onboarding is None:
            return
        try:
            with serving_operation("createAssistantConversation"):
                await onboarding.start_conversation(ctx, "onboarding", None)
        except ApiError as exc:
            logger.info("setup finished; the onboarding conversation did not start (%s)", exc.code)
        except Exception as exc:
            logger.error(
                "setup finished; starting the onboarding conversation failed (%s)",
                type(exc).__name__,
            )

    # --- operator settings --------------------------------------------------------------------

    @router.get("/operator/origins", operation_id="getPublicOrigins", response_model=PublicOrigins)
    async def get_public_origins(ctx: Ctx) -> PublicOrigins:
        await operators.require_operator(ctx, recent_second_factor=True)
        return await setup.get_public_origins()

    @router.put("/operator/origins", operation_id="setPublicOrigins", response_model=PublicOrigins)
    async def set_public_origins(ctx: Ctx, body: OriginsBody) -> PublicOrigins:
        await operators.require_operator(ctx, recent_second_factor=True)
        written = await setup.write_origins(body.api_public_origin, body.ui_origins, ctx=ctx)
        await _audit(
            ctx,
            "setup.origins_recorded",
            {"api_public_origin": body.api_public_origin, "ui_origins": list(body.ui_origins)},
        )
        return written

    @router.get(
        "/operator/version",
        operation_id="getInstallationVersion",
        response_model=InstallationVersion,
    )
    async def get_installation_version(ctx: Ctx) -> InstallationVersion:
        await operators.require_operator(ctx, recent_second_factor=True)
        latest = await feed.latest()
        versions = await setup.release_versions(running)
        return InstallationVersion(
            current=setup.deployment_version(),
            latest=None if latest is None else latest.version,
            changelog=None if latest is None else latest.changelog,
            release=versions.release,
            pieces=[VersionPiece(**asdict(piece)) for piece in versions.pieces],
        )

    @router.get(
        "/operator/maintenance",
        operation_id="listMaintenanceRecords",
        response_model=MaintenanceRecordPage,
    )
    async def list_maintenance_records(
        ctx: Ctx,
        params: Params,
        kind: Annotated[
            str | None,
            Query(description=f"One of {', '.join(MAINTENANCE_KINDS)}."),
        ] = None,
    ) -> MaintenanceRecordPage:
        await operators.require_operator(ctx, recent_second_factor=True)
        rows, next_cursor = await setup.list_maintenance(
            ctx, kind=kind, limit=min(params.limit, MAX_LIMIT), cursor=params.cursor
        )
        return MaintenanceRecordPage(
            items=[_record(dict(row)) for row in rows], next_cursor=next_cursor
        )

    @router.get(
        "/operator/maintenance/{record_id}",
        operation_id="getMaintenanceRecord",
        response_model=MaintenanceRecord,
    )
    async def get_maintenance_record(ctx: Ctx, record_id: str) -> MaintenanceRecord:
        await operators.require_operator(ctx, recent_second_factor=True)
        return _record(dict(await setup.get_maintenance(ctx, record_id)))

    @router.get(
        "/operator/upgrade-check",
        operation_id="getLastUpgradeCheck",
        response_model=LastUpgradeCheck,
    )
    async def get_last_upgrade_check(ctx: Ctx) -> LastUpgradeCheck:
        """The last `oaf-admin upgrade-check` result, with each problem it found named.

        Read-only. The upgrade and the rollback stay commands an operator runs on the host
        (owner decision D2, 2026-11-04), so nothing here starts, retries or cancels a check.
        `maintenance.not_found` when none has ever run.
        """
        await operators.require_operator(ctx, recent_second_factor=True)
        return _last_upgrade_check(dict(await setup.last_upgrade_check(ctx)))

    served = {
        route.operation_id or route.path for route in router.routes if isinstance(route, APIRoute)
    }
    if served != set(OPERATIONS):  # pragma: no cover - import-time guard
        raise RuntimeError(f"M17 serves {sorted(served)}, not contract section 3's operations")
    return router


# Declared so a reader can check the set against contract section 3 without reading every
# decorator, and checked against the built router before it is served: a route renamed or dropped
# fails loudly where it happened rather than as a missing operation in the document.
OPERATIONS = (
    "getSetupStatus",
    "createFirstAdmin",
    "recoverOperatorAccess",
    "completeSetupStep",
    "createMasterKey",
    "runRunnerCheck",
    "finishSetup",
    "getPublicOrigins",
    "setPublicOrigins",
    "getInstallationVersion",
    "listMaintenanceRecords",
    "getMaintenanceRecord",
    "getLastUpgradeCheck",
)
