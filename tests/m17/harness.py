# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17 on a real database: the service, the routes, and the doubles the ports stand in for.

What is real here: the ``m17_setup`` schema, all nine definers, ``PostgresSetup``, the router, and
the operator check -- which is the **database's own** ``oaf.current_credential_is_operator()``,
the row Task 22's ``require_operator`` will read, so nothing passes against a weaker rule than the
one that will sit in front of these routes.

What stands in, and why:

* **M1's setup hooks** (A131, A132) are real in ``RealM17Harness`` below, which assembles M1, M2
  and M3 the way the process does (oaf-api#242). ``World``, which the tests in this directory use,
  keeps ``SetupHooksNotBuilt``: those tests are about the eight operator operations and the
  first-run routes' own checks, and they seed two users, which A131 refuses by design.
* **M3** is the kernel's ``FakeVault`` behind a wrapper that gives it the two-argument shape the
  real ``MasterKeys`` has. Step 3 reads ``backup_confirmed`` off it, which is the contract's rule.
* **M4** is a page of providers, so the step 4 gate and ``ProviderTestsOverPages`` are driven over
  the shape ``listProviders`` serves.
* **The release feed** is a double: the live one is an HTTP request to an address the operator
  set, and ``tests/m17/test_sources.py`` drives the real reader over a transport.
* **M10's runner check** is ``RunnerHealthDouble`` behind the real ``RunnerCheckOverM10``: the
  runner is another repository's process, so what stands in is its declared operation's answer,
  a validated ``RunnerCheck``. The wire half -- the path, the service token, no forwarded
  credential and every way a call can fail -- is ``tests/m17/test_runner_check.py``'s.
"""

import asyncio
import hashlib
import io
import os
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx2 as httpx
import psycopg
from fastapi import FastAPI
from oaf_kernel.context import Actor, TenantContext, current_context, set_context_resolver
from oaf_kernel.contracts.m03_vault import MasterKeyInfo, VaultHealth
from oaf_kernel.contracts.m10_runner import RunnerCheck, RunnerProblem
from oaf_kernel.contracts.m17_setup import PublicOrigins, RunnerCheckReport
from oaf_kernel.db import scoped_transaction
from oaf_kernel.db.engine import create_engine
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.ids import from_uuid
from oaf_kernel.pagination import Page, PageParams
from oaf_kernel.runner_problems import RunnerProblemCode
from oaf_kernel.testing.m01_identity import PASSWORD, Cookie, DbRefused, HttpReply, Session
from oaf_kernel.testing.m17_setup import UI_ORIGIN as SUITE_UI_ORIGIN
from oaf_kernel.testing.m17_setup import FirstAdminReply, MasterKey, Status
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.db.guard.manifest import MAINT
from oaf_api.m01_identity.first_admin import PostgresSetupHooks
from oaf_api.m17_setup.commands import first_boot, oaf_admin
from oaf_api.m17_setup.routes import LatestRelease, SetupHooksNotBuilt, setup_router
from oaf_api.m17_setup.runner_check import HealthQuery, RunnerCheckOverM10
from oaf_api.m17_setup.service import Deployment, PostgresSetup, setup_token_hash
from oaf_api.m17_setup.sources import ProviderTestsOverPages
from oaf_api.settings import Settings
from tests.dbsupport import Install, admin, url_for
from tests.m02.harness import RealM02Harness

OPERATOR_USER = uuid.UUID(int=0x171A)
PLAIN_USER = uuid.UUID(int=0x171B)
OPERATOR_WS = uuid.UUID(int=0x171C)
PLAIN_WS = uuid.UUID(int=0x171D)

OPERATOR_SESSION = "d1" * 32
PLAIN_SESSION = "d2" * 32

LINK = SecretStr("planted-setup-link-1")
OTHER_LINK = SecretStr("planted-setup-link-2")

API_ORIGIN = "https://api.example.com"
# The suite's own UI origin, so a default this harness takes and a value the suite asserts cannot
# drift apart: ``test_first_admin_ui_origin_written_under_setup_token`` compares the recorded list
# against the suite's constant.
UI_ORIGIN = SUITE_UI_ORIGIN

DEPLOYMENT = Deployment(
    api_public_origin="http://localhost:8000",
    ui_origins=("http://localhost:5173",),
    cross_site=False,
    version="0.1.0-test",
)


class DefinerOperatorCheck:
    """The identity half of M1's ``require_operator``, read from the database rather than guessed.

    ``oaf.current_credential_is_operator()`` is the same row ``PostgresOperatorCheck`` reads, so a
    test that passes here is not passing against a weaker rule on identity. The second-factor
    window is M1's, and this suite plants no presentation for A129 to find, which is why
    ``recent_second_factor`` is accepted and not answered. The window itself is asserted where it
    lives, in ``tests/m01/test_operator.py``, in both directions.
    """

    def __init__(self, world: "World") -> None:
        self._world = world

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        async with scoped_transaction(self._world.engine, ctx) as conn:
            answer = (
                await conn.execute(text("SELECT oaf.current_credential_is_operator() AS yes"))
            ).scalar()
        if not answer:
            raise ApiError("auth.operator_required", status=403)


class VaultBehindM3:
    """The kernel's ``FakeVault`` in the shape the real ``MasterKeys`` has.

    The fake's ``create_initial_master_key`` takes no arguments; M3's real one takes the caller's
    context or a setup-token hash. The wrapper exists so these tests drive the signature the
    production wiring uses, and so a change to that signature fails here rather than silently
    binding to the fake's.
    """

    def __init__(self) -> None:
        self.vault = FakeVault()

    async def create_initial_master_key(
        self, ctx: TenantContext | None = None, *, setup_token_hash: SecretStr | None = None
    ) -> MasterKeyInfo:
        return await self.vault.create_initial_master_key()

    async def vault_health(self) -> VaultHealth:
        return await self.vault.vault_health()

    async def master_key_infos(self, ctx: TenantContext) -> list[MasterKeyInfo]:
        """The keys the fake holds, as M3's ``master_key_infos`` answers them for step 3."""
        return [key.info() for key in self.vault._masters.values()]  # noqa: SLF001

    async def confirm_the_backup(self, ctx: TenantContext, key_id: str) -> None:
        """What step 3's screen drives: download the sealed backup, upload it back.

        The contract's own path through M3 (``export_sealed_backup`` then ``confirm_backup``),
        rather than reaching inside the fake to set the flag: the flag is what step 3 reads, so
        setting it directly would make the test agree with itself.
        """
        passphrase = SecretStr("planted-backup-passphrase")
        sealed = await self.vault.export_sealed_backup(ctx, key_id, passphrase)
        await self.vault.confirm_backup(ctx, sealed, passphrase)


class _Provider:
    def __init__(self, status: str) -> None:
        self.status = status


class ProviderPagesDouble:
    """``listProviders`` as a page, which is all step 4 reads of M4."""

    def __init__(self, *statuses: str, per_page: int = 200) -> None:
        self.statuses = list(statuses)
        self.per_page = per_page
        self.pages_read = 0

    async def list_providers(self, ctx: TenantContext, params: PageParams) -> Page[Any]:
        self.pages_read += 1
        start = 0 if params.cursor is None else int(params.cursor)
        rows = self.statuses[start : start + self.per_page]
        nxt = start + self.per_page
        return Page(
            items=[_Provider(s) for s in rows],
            next_cursor=str(nxt) if nxt < len(self.statuses) else None,
        )


class FeedDouble:
    """The release feed: what it answers, or the one error it is allowed to raise."""

    def __init__(self, latest: LatestRelease | None = None, *, unreachable: bool = False) -> None:
        self.latest_release = latest
        self.unreachable = unreachable
        self.calls = 0

    async def latest(self) -> LatestRelease | None:
        self.calls += 1
        if self.unreachable:
            raise ApiError("installation.version_source_unreachable", status=502)
        return self.latest_release


class RunnerHealthDouble:
    """``oaf-runner``'s ``runner_check`` operation, answering the problems it was told to find.

    Its answer is built the way the runner builds one -- ``RunnerProblem.of`` per code, so each
    carries the catalogue text the kernel model insists on, and ``RunnerCheck.of`` -- and it counts
    the calls, so a test can tell a refusal made before the runner was asked from one made after.
    """

    def __init__(self) -> None:
        self.problems: list[RunnerProblemCode] = []
        self.calls = 0
        # Queued answers for overlap tests: each call takes the next (problems, release), reads its
        # problems when it starts and answers only once ``release`` is set.
        self.queued: list[tuple[list[RunnerProblemCode], asyncio.Event]] = []
        self.unavailable = False

    async def runner_check(self, request: HealthQuery) -> RunnerCheck:
        self.calls += 1
        if self.unavailable:
            raise ApiError("platform.unavailable", status=503)
        if self.queued:
            problems, release = self.queued.pop(0)
            await release.wait()
            return RunnerCheck.of([RunnerProblem.of(code) for code in problems])
        return RunnerCheck.of([RunnerProblem.of(code) for code in self.problems])


class World:
    """A migrated database with an operator and a plain user, and M17 over it."""

    def __init__(self, install: Install, database: str) -> None:
        self.install = install
        self.database = database
        self.engine = create_engine(install.url("oaf_app", database))
        self.su = admin(database)
        self.setup = PostgresSetup(self.engine, DEPLOYMENT)
        self.keys = VaultBehindM3()
        self.providers = ProviderPagesDouble()
        self.feed = FeedDouble()
        self.runner = RunnerHealthDouble()
        self.operators = DefinerOperatorCheck(self)
        self._seed()

    def _seed(self) -> None:
        self.su.execute(
            "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, 'op@example.test', 'P'),"
            " (%s, 'plain@example.test', 'Q')",
            (str(OPERATOR_USER), str(PLAIN_USER)),
        )
        self.su.execute(
            "INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (str(OPERATOR_USER),)
        )
        for cred, tenant, subject in (
            (OPERATOR_SESSION, OPERATOR_WS, OPERATOR_USER),
            (PLAIN_SESSION, PLAIN_WS, PLAIN_USER),
        ):
            self.su.execute(
                "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_method, "
                "expires_at) VALUES (%s, %s, 'session', %s, 'password', now() + interval '1 hour')",
                (cred, str(tenant), str(subject)),
            )
        self.su.commit()

    async def close(self) -> None:
        await self.engine.dispose()
        self.su.close()

    # --- callers -------------------------------------------------------------------------------

    def operator(self) -> TenantContext:
        return TenantContext(
            tenant_id=from_uuid(OPERATOR_WS, "ten"),
            actor=Actor(kind="user", id=from_uuid(OPERATOR_USER, "usr")),
            credential="session",
            credential_hash=SecretStr(OPERATOR_SESSION),
            source="ui",
            request_id="req-operator",
        )

    def plain(self) -> TenantContext:
        return TenantContext(
            tenant_id=from_uuid(PLAIN_WS, "ten"),
            actor=Actor(kind="user", id=from_uuid(PLAIN_USER, "usr")),
            credential="session",
            credential_hash=SecretStr(PLAIN_SESSION),
            source="ui",
            request_id="req-plain",
        )

    # --- the commands, which are Task 26's ----------------------------------------------------

    def issue_link(self, link: SecretStr = LINK, purpose: str = "first_run") -> SecretStr:
        """``first-boot`` or ``setup-link``: a new link, the old one replaced."""
        # ``setup-link`` prints a recovery link only on a finished install, and A135 holds a
        # recovery link to that (contract M17 section 1), so the row says so too.
        self.su.execute(
            "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
            "token_expires_at = now() + interval '24 hours', token_purpose = %s, "
            "completed_at = CASE WHEN %s THEN COALESCE(completed_at, now()) END WHERE id = 1",
            (setup_token_hash(link), purpose, purpose == "recovery"),
        )
        self.su.commit()
        return link

    def expire_the_link(self) -> None:
        """The database clock cannot be moved, so the link's own times move back instead."""
        self.su.execute(
            "UPDATE m17_setup.setup_state SET token_created_at = now() - interval '25 hours', "
            "token_expires_at = now() - interval '1 hour' WHERE id = 1"
        )
        self.su.commit()

    def record_maintenance(
        self,
        kind: str = "backup",
        result: str = "ok",
        *,
        ago: timedelta = timedelta(0),
        report: str = '{"lines": 1}',
    ) -> uuid.UUID:
        record = uuid.uuid4()
        self.su.execute(
            "INSERT INTO m17_setup.maintenance_records (id, kind, started_at, finished_at, "
            "result, report) VALUES (%s, %s, now() - %s, now() - %s, %s, %s)",
            (str(record), kind, ago, ago, result, report),
        )
        self.su.commit()
        return record

    def app(self, caller: TenantContext | None = None, onboarding: Any = None) -> FastAPI:
        """M17's routes over this world, with ``caller`` as the presenting credential.

        One builder, used by ``test_routes.py`` and by the end-to-end read in
        ``test_upgrade_check_db.py``: a second copy is a second wiring, and a route added to one
        and not the other reads as a route that is not served.
        """
        app = FastAPI()
        install_error_handler(app)
        app.include_router(
            setup_router(
                self.setup,
                self.operators,
                SetupHooksNotBuilt(),
                self.keys,
                ProviderTestsOverPages(self.providers),
                self.feed,
                runner=RunnerCheckOverM10(self.runner),
                onboarding=onboarding,
            ),
            prefix="/v1",
        )
        if caller is not None:
            app.dependency_overrides[current_context] = lambda: caller
        return app

    def open_maintenance(self, kind: str = "upgrade_check") -> uuid.UUID:
        """A record a command has opened and not closed -- a run still going, or one killed before
        its shielded closing write. The table's CHECK ties ``finished_at`` to ``result``, so the
        only way to have one is to have neither, which is what the commands write."""
        record = uuid.uuid4()
        self.su.execute(
            "INSERT INTO m17_setup.maintenance_records (id, kind, from_version, to_version, "
            "started_at, report) VALUES (%s, %s, '0.2.0', '0.3.0', now(), %s)",
            (str(record), kind, '{"scratch_database": "oaf_dryrun_20261115t090000"}'),
        )
        self.su.commit()
        return record

    def maintenance_rows(self) -> dict[uuid.UUID, tuple[str, str | None]]:
        """Every command run the installation has recorded, by id. A read that writes shows up
        here as a row nobody planted, which a status code on its own cannot show."""
        rows = self.su.execute(
            "SELECT id, kind, result FROM m17_setup.maintenance_records"
        ).fetchall()
        return {r[0]: (r[1], r[2]) for r in rows}

    def maintenance_started_at(self, record: uuid.UUID) -> datetime:
        row = self.su.execute(
            "SELECT started_at FROM m17_setup.maintenance_records WHERE id = %s", (str(record),)
        ).fetchone()
        assert row is not None
        started: datetime = row[0]
        return started

    # --- state ---------------------------------------------------------------------------------

    def steps(self) -> dict[str, str]:
        row = self.su.execute("SELECT steps FROM m17_setup.setup_state WHERE id = 1").fetchone()
        assert row is not None
        return {k: v["state"] for k, v in row[0].items()}

    def recorded_origins(self) -> tuple[str | None, Sequence[str] | None]:
        row = self.su.execute(
            "SELECT api_public_origin, ui_origins FROM m17_setup.install_settings WHERE id = 1"
        ).fetchone()
        return (None, None) if row is None else (row[0], row[1])

    def link_is_live(self) -> bool:
        row = self.su.execute(
            "SELECT setup_token_hash IS NOT NULL FROM m17_setup.setup_state WHERE id = 1"
        ).fetchone()
        assert row is not None
        return bool(row[0])

    async def through_step(self, last: int) -> None:
        """Steps 1 to ``last`` recorded as the screens record them, for a test that starts later:
        step 6 by a passing runner check, its only writer."""
        for step in range(1, last + 1):
            if step == 6:
                await self.setup.record_runner_check(
                    self.operator(), ok=True, started_at=datetime.now(UTC)
                )
            else:
                await self.setup.record_step("done", step, ctx=self.operator())


def plain_psycopg(install: Install, database: str, role: str) -> psycopg.Connection:
    return psycopg.connect(install.url(role, database))


class RealM17Harness:
    """``M17SetupSuite`` over the real module, for the names this release can run.

    **The list is the declaration.** ``tests/contract/test_m17_real.py`` names the runnable tests
    in ``BUILT`` and the rest are deselected there, by name, with what each waits on -- nothing is
    skipped, because a skip reads as a suite that passed. Every step below that needs something
    this release does not build raises, naming it, so a name turned on without its dependency
    fails saying what is missing rather than quietly standing in for it.

    **What is real, and it is most of it** (oaf-api#242). The ``m17_setup`` schema and its
    definers, ``PostgresSetup`` and the router; M1's A131 and A132 behind the first-run routes,
    with the real ``PostgresSetupHooks``; M1's accounts, sessions, two-factor and operator check;
    M2's ``PostgresTenancy``, so the first workspace and its owner membership are the real ones;
    M3's key worker and vault; and **``oaf-admin setup-link`` itself**, run as the operator runs it,
    under ``oaf_maint``, with the link read back out of what it prints. All of it on one migrated
    database under the install's own logins, assembled by ``RealM02Harness``, which already joins
    M1, M2 and M3 the way the process does.

    **What stands in, every one of them:**

    * ``self.keys`` -- the master key ``createFirstAdmin`` makes, and step 3's reads -- is
      ``VaultBehindM3``, the kernel's ``FakeVault`` in the real signature's shape. The real
      ``MasterKeys``, the real key worker and M3's real seal are driven end to end by
      ``tests/m17/test_first_admin.py``'s first-boot test.
    * M4 is a page of providers (``ProviderPagesDouble``), which is all step 4 reads of it.
    * The release feed is ``FeedDouble``; the real reader is driven over a transport in
      ``tests/m17/test_sources.py``.
    * ``_issue`` -- the link ``first-boot`` prints, planted by ``start`` -- and
      ``record_maintenance`` are SQL written in this file as those commands write it. Both commands
      are driven for real in ``tests/m17/test_commands.py``.
    * M1's two-factor seal is ``RealM01Harness``'s ``SealingVault``, not M3's
      ``seal_installation_value``, except in the first-boot test, which swaps M3's real seal in.

    **Master key or not.** By default ``RealVaultHarness`` creates one at start, because the vault
    is built once; ``master_key=False`` leaves the install without one, which is how a real first
    boot reaches ``createFirstAdmin``.

    **The first-run steps go over HTTP**, through the router, because the route's own checks are
    part of what the contract names assert -- the ``Authorization: Setup`` header, the address
    check, and the purpose check A33 cannot make. A refusal comes back as a status and a code and
    is re-raised as the ``ApiError`` the suite compares.
    """

    kind: Literal["in_process"] = "in_process"

    def __init__(
        self, install: Install, database: str, key_dir: Any = None, *, master_key: bool = True
    ) -> None:
        self.install = install
        self.database = database
        self.m02 = RealM02Harness(install, database, key_dir, master_key=master_key)
        self.m01 = self.m02.m01
        self.engine = self.m01.engine
        self.su = self.m01.su
        self.setup = PostgresSetup(self.engine, DEPLOYMENT)
        self.keys = VaultBehindM3()
        self.providers = ProviderPagesDouble()
        self.feed = FeedDouble()
        self.runner = RunnerHealthDouble()
        self._link = LINK

    async def start(self) -> None:
        """Build M1, M2 and M3, then M17 over the same engine, and print the first link.

        The hooks are built over ``self.m02.tenancy``, which routes ``create_personal_tenant`` to
        the service on the login the operation really runs under -- ``oaf_app`` when a setup token
        is given, which is this path (A56 reads ``session_user`` to decide the lifecycle row's
        ``by``). A harness that handed M1's writer the oaf-auth service would have the first admin
        recorded as a sign-up.
        """
        await self.m02.start()
        self._empty_the_identity_tables()
        self.hooks = PostgresSetupHooks(self.engine, self.m02.tenancy, self.setup)
        self._issue(self._link, "first_run")
        self._first_boot_records_step_one()

    def _first_boot_records_step_one(self) -> None:
        """Step 1, as ``first-boot`` records it in the statement that mints the link (m17
        ``0004``): the services are up before anybody opens the setup page. Without it A34 refuses
        step 2 and every later one as ``setup.step_out_of_order``, which on a real install never
        happens -- the harness would be testing a first boot that did not run."""
        self.su.execute(
            "UPDATE m17_setup.setup_state SET steps = jsonb_set(steps, ARRAY['1'], "
            "jsonb_build_object('state', 'done', 'at', clock_timestamp())) WHERE id = 1"
        )
        self.su.commit()

    def _empty_the_identity_tables(self) -> None:
        """Leave the install with **no user**, which is how a real first boot starts.

        ``RealVaultHarness.start`` mints an operator -- a user, an ``operators`` row, a membership
        and a session -- because A111 creates the first master key under an operator's session.
        On a real install that is setup **step 3**, which happens after the first admin exists; in
        the harness it has to happen before, because the vault is built once. A131 refuses once
        **any** user exists (ruled 2026-10-31), so leaving that user in place would make every
        first-run name answer ``auth.setup_already_done`` -- a harness artefact that reads exactly
        like a product defect.

        **What it does not undo is the master key**, when ``RealVaultHarness`` made one: it is an
        installation key and references no user. So by default the names here run against an
        install that already has one. Since the first workspace's tenant key is deferred to M3's key
        worker (coordinator ruling on oaf-api#277), nothing on the first-run path reads the master
        key any more, and ``master_key=False`` runs the same path on an install with none -- which
        ``tests/m17/test_first_admin.py`` does end to end.

        The master key survives: it is an installation key and references no user. The read-back
        is the point of the method -- a future harness change that seeds another user fails here,
        naming it, rather than turning into a 409 somebody has to trace back.
        """
        self.su.execute(
            "DELETE FROM oaf.memberships WHERE user_id IN (SELECT id FROM m01_identity.users)"
        )
        self.su.execute(
            "DELETE FROM oaf.credentials WHERE subject_id IN (SELECT id FROM m01_identity.users)"
        )
        self.su.execute("DELETE FROM m01_identity.users")
        self.su.commit()
        left = self.su.execute(
            "SELECT (SELECT count(*) FROM m01_identity.users), "
            "(SELECT count(*) FROM m01_identity.operators), "
            "(SELECT count(*) FROM oaf.memberships)"
        ).fetchone()
        assert left == (0, 0, 0), f"the install is not empty of users: {left}"

    async def close(self) -> None:
        """Nothing of M17's own to dispose: it shares M1's engine, by design (one pool per
        process, oaf-api#123), so an origin recorded by ``createFirstAdmin`` is the one the next
        read sees with nothing cached between them."""
        await self.m02.close()

    # --- the server-side commands (Task 26's), planted as that role writes them ---------------

    def _issue(self, link: SecretStr, purpose: str) -> SecretStr:
        self.su.execute(
            "UPDATE m17_setup.setup_state SET setup_token_hash = %s, token_created_at = now(), "
            "token_expires_at = now() + interval '24 hours', token_purpose = %s, "
            "token_consumed_at = NULL WHERE id = 1",
            (setup_token_hash(link), purpose),
        )
        self.su.commit()
        return link

    def first_run_token(self) -> SecretStr:
        """The link ``first-boot`` printed, planted by ``start``."""
        return self._link

    async def setup_link(self) -> SecretStr:
        """``oaf-admin setup-link`` itself, as the operator runs it: under ``oaf_maint`` from
        ``OAF_MAINT_URL``, with the link read out of the one line it prints.

        Nothing is planted. The command derives the purpose from ``completed_at`` in the statement
        that writes the link, replaces whatever link was there, and prints the new one; the token
        returned here is the one in that printed line, so a command that wrote one link and
        printed another would fail the next step that presents it.
        """
        self.install.ensure()
        password = [ln for ln in self.install.operator_output.splitlines() if ln.strip()][-1]
        settings = Settings(
            env="dev",
            database_url=SecretStr(self.install.url("oaf_app", self.database)),
            database_name=self.database,
        )
        saved = {k: os.environ.get(k) for k in (oaf_admin.MAINT_URL_ENV, first_boot.UI_ORIGIN_ENV)}
        os.environ[oaf_admin.MAINT_URL_ENV] = url_for(MAINT, password.strip(), self.database)
        os.environ[first_boot.UI_ORIGIN_ENV] = UI_ORIGIN
        out = io.StringIO()
        try:
            await oaf_admin.setup_link(settings, prompt=False, out=out)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        lines = [ln for ln in out.getvalue().splitlines() if ln.startswith(first_boot.LINK_PREFIX)]
        # The count and never the output: printing it would put a live link into the test log.
        assert len(lines) == 1, f"setup-link printed {len(lines)} setup links, expected 1"
        self._link = SecretStr(lines[0].rsplit("#", 1)[1])
        return self._link

    async def record_maintenance(self, kind: str, result: str) -> str:
        """One row per command run, as the commands write it (contract M17 section 2c)."""
        record = uuid.uuid4()
        self.su.execute(
            "INSERT INTO m17_setup.maintenance_records (id, kind, started_at, finished_at, "
            "result) VALUES (%s, %s, now(), now(), %s)",
            (str(record), kind, result),
        )
        self.su.commit()
        return str(record)

    # --- ContractHarness ----------------------------------------------------------------------

    def now(self) -> datetime:
        return datetime.now(UTC)

    async def context(self, tenant: str, kind: str, role: str | None = None) -> TenantContext:
        return await self.m02.context(tenant, kind, role)  # type: ignore[no-any-return]

    async def advance(self, delta: timedelta) -> None:
        """The database clock cannot be moved, so what expires moves back instead.

        **Only the setup link moves here**, which is the one deadline the names this release runs
        reach. M1's expiries are ``RealM01Harness.advance``'s and are not moved with it: a name
        that needs both is deselected, and moving one of two clocks silently would be worse than
        not moving either.
        """
        self.su.execute(
            "UPDATE m17_setup.setup_state "
            "SET token_created_at = token_created_at - %s, "
            "    token_expires_at = token_expires_at - %s "
            "WHERE id = 1",
            (delta, delta),
        )
        self.su.commit()

    # --- the first run, over the router -------------------------------------------------------

    def _app(self) -> FastAPI:
        """M17's router behind M1's **real** resolver, so an operator step presents the session's
        bearer exactly as the UI does and passes the same first-admin gate the process applies."""
        app = FastAPI()
        install_error_handler(app)
        set_context_resolver(self.m01.http_resolver)
        app.include_router(
            setup_router(
                self.setup,
                self.m01.operator_check,
                self.hooks,
                self.keys,
                ProviderTestsOverPages(self.providers),
                self.feed,
                runner=RunnerCheckOverM10(self.runner),
            ),
            prefix="/v1",
        )
        return app

    async def _request(
        self,
        operation_id: str,
        *,
        setup_token: SecretStr | None = None,
        body: Mapping[str, Any] | None = None,
        session: Session | None = None,
        step: int | None = None,
    ) -> tuple[int, dict[str, Any], tuple[Cookie, ...]]:
        method, path = _SETUP_OPERATIONS[operation_id]
        if step is not None:
            path = path.replace("{step}", str(step))
        headers: dict[str, str] = {}
        if setup_token is not None:
            headers["Authorization"] = f"Setup {setup_token.get_secret_value()}"
        elif session is not None:
            headers["Authorization"] = f"Bearer {session.access_token.get_secret_value()}"
        transport = httpx.ASGITransport(app=self._app())
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            reply = await client.request(method, path, headers=headers, json=body)
        data = reply.json() if reply.content else {}
        if not isinstance(data, dict):
            data = {}
        # Read from the headers rather than reported as empty: the name this feeds asserts that
        # setup sets **no** cookie, and a harness that always answered "none" would pass it
        # whatever the route did.
        cookies = tuple(
            Cookie(name=raw.split("=", 1)[0].strip(), secure="secure" in raw.lower())
            for raw in reply.headers.get_list("set-cookie")
        )
        return reply.status_code, data, cookies

    @staticmethod
    def _error_code(data: Mapping[str, Any]) -> str | None:
        found = data.get("error")
        code = found.get("code") if isinstance(found, dict) else None
        return None if code is None else str(code)

    @classmethod
    def _raise(cls, status: int, data: Mapping[str, Any]) -> None:
        raise ApiError(cls._error_code(data) or "platform.internal", status=status)

    async def setup_status(self) -> Status:
        status, data, _ = await self._request("getSetupStatus")
        if status >= 400:
            self._raise(status, data)
        return Status(
            open=bool(data["open"]),
            steps={int(row["step"]): row["state"] for row in data["steps"]},
            completed_at=None
            if data.get("completed_at") is None
            else datetime.fromisoformat(str(data["completed_at"])),
            body=data,
        )

    async def create_first_admin(
        self,
        token: SecretStr,
        email: str,
        *,
        verifier: str = "v-1",
        ui_origin: str = UI_ORIGIN,
    ) -> FirstAdminReply:
        body = {
            "email": email,
            "password": PASSWORD,
            "name": "Operator",
            "language": "en",
            "verifier_hash": hashlib.sha256(verifier.encode()).hexdigest(),
            "ui_origin": ui_origin,
        }
        status, data, _ = await self._request("createFirstAdmin", setup_token=token, body=body)
        if status >= 400:
            self._raise(status, data)
        return FirstAdminReply(
            handoff_code=SecretStr(str(data["handoff_code"])), fields=frozenset(data)
        )

    async def recover(
        self, token: SecretStr, email: str, password: str, verifier: str
    ) -> SecretStr:
        body = {
            "email": email,
            "password": password,
            "verifier_hash": hashlib.sha256(verifier.encode()).hexdigest(),
        }
        status, data, _ = await self._request("recoverOperatorAccess", setup_token=token, body=body)
        if status >= 400:
            self._raise(status, data)
        return SecretStr(str(data["handoff_code"]))

    async def public_origins(self) -> PublicOrigins:
        return await self.setup.get_public_origins()

    # --- the operator's steps, over the router with the operator's session ------------------

    async def _as_operator(
        self, operation_id: str, session: Session, *, body: Any = None, step: int | None = None
    ) -> dict[str, Any]:
        status, data, _ = await self._request(operation_id, session=session, body=body, step=step)
        if status >= 400:
            self._raise(status, data)
        return data

    def _status_of(self, data: Mapping[str, Any]) -> Status:
        return Status(
            open=bool(data["open"]),
            steps={int(row["step"]): row["state"] for row in data["steps"]},
            completed_at=None
            if data.get("completed_at") is None
            else datetime.fromisoformat(str(data["completed_at"])),
            body=data,
        )

    async def complete_step(
        self, session: Session, step: int, state: Literal["done", "skipped"] = "done"
    ) -> Status:
        data = await self._as_operator(
            "completeSetupStep", session, body={"state": state}, step=step
        )
        return self._status_of(data)

    async def create_master_key(self, session: Session) -> MasterKey:
        data = await self._as_operator("createMasterKey", session)
        confirmed = bool(data["backup_confirmed"])
        return MasterKey(key_id=str(data["key_id"]), backup_confirmed=confirmed)

    async def confirm_master_key_backup(self, session: Session) -> None:
        """M3's download and upload of the sealed backup, on the key step 3 is backing up.

        ``self.keys`` is what the router's step 3 reads, so the backup is confirmed on the same
        vault the gate asks -- through the contract's export and confirm, never by setting the
        flag (``VaultBehindM3.confirm_the_backup``)."""
        ctx = await self.m01.resolve(session)
        infos = await self.keys.master_key_infos(ctx)
        assert len(infos) == 1, f"step 3 expected one master key, found {len(infos)}"
        await self.keys.confirm_the_backup(ctx, infos[0].key_id)

    async def create_provider(self, session: Session, *, live_test_ok: bool) -> None:
        """M4's ``createProvider`` with its live test: all step 4 reads is the status it left."""
        self.providers.statuses.append("ok" if live_test_ok else "failing")

    async def finish(self, session: Session) -> Status:
        return self._status_of(await self._as_operator("finishSetup", session))

    async def run_runner_check(self, session: Session) -> RunnerCheckReport:
        return RunnerCheckReport.model_validate(await self._as_operator("runRunnerCheck", session))

    async def runner_problems(self, *codes: RunnerProblemCode) -> None:
        """What M10's check finds from now on; none means isolation works."""
        self.runner.problems = list(codes)

    async def http(
        self,
        operation_id: str,
        *,
        setup_token: SecretStr | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> HttpReply:
        status, data, cookies = await self._request(
            operation_id, setup_token=setup_token, body=body
        )
        return HttpReply(status, self._error_code(data), cookies, data)

    # --- M1, to sign the first admin in -------------------------------------------------------

    async def user(self, email: str) -> None:
        """A plain user, not an operator: what ``test_first_admin_refused_once_any_user_exists``
        plants, because A131 refuses once **any** user exists."""
        await self.m01.user(email)

    async def complete_login(self, code: SecretStr, verifier: str) -> Session:
        return await self.m01.complete_login(code, verifier)

    async def login(self, email: str, password: str = PASSWORD) -> Session:
        """``loginWithPassword``: the real password check, so a wrong one is
        ``auth.invalid_credentials`` rather than a session nobody earned."""
        outcome = await self.m01.login_with_password(email, password)
        assert outcome.session is not None, "this user needs a second factor"
        return outcome.session

    async def current_user(self, session: Session) -> Mapping[str, Any]:
        return await self.m01.current_user(session)

    async def enrol_two_factor(self, session: Session) -> None:
        """``startTwoFactorEnrollment`` then ``confirmTwoFactorEnrollment`` (oaf-api#228)."""
        enrollment = await self.m01.start_two_factor(session)
        email = str((await self.m01.current_user(session))["email"])
        await self.m01.confirm_two_factor(session, enrollment, self.m01.totp(email))

    async def memberships(self, session: Session) -> list[tuple[str, str]]:
        return [(m.tenant_id, m.role) for m in await self.m01.memberships(session)]

    async def session_tenant(self, session: Session) -> str:
        return str((await self.m01.resolve(session)).tenant_id)

    async def require_operator(self, session: Session) -> None:
        await self.m01.require_operator(session)

    # --- the two steps the "only through definers" name needs ---------------------------------

    async def db(self, role: str, statement: str, params: Any = None) -> Any:
        """One statement as ``role``, for the suite's "only through definers" name.

        ``privilege`` is read off the message rather than off the SQLSTATE: a table a role holds
        no grant on and a definer body that refuses its caller both raise ``42501``, and the
        suite's distinction is between "may not run it at all" and "ran and was refused".
        """
        try:
            with plain_psycopg(self.install, self.database, role) as conn:
                cursor = conn.execute(statement, params)
                rows = cursor.fetchall() if cursor.description is not None else []
                conn.commit()
        except psycopg.Error as exc:
            message = exc.diag.message_primary or str(exc)
            raise DbRefused(message, privilege=message.startswith("permission denied")) from exc
        return rows

    def operations(self) -> dict[str, list[str]]:
        """Every M17 operation and the names of its inputs, read from the document it serves.

        Path parameters, query parameters and the fields of the request body, which together are
        everything a caller can name. Read from the generated document rather than from the
        handlers' signatures, because the document is what the suite's rule is about: no operation
        of this module may take a tenant's name (rules 1, README C24).
        """
        document = self._app().openapi()
        schemas = document.get("components", {}).get("schemas", {})
        found: dict[str, list[str]] = {}
        for path in document["paths"].values():
            for operation in path.values():
                names = [p["name"] for p in operation.get("parameters", [])]
                reference = (
                    operation.get("requestBody", {})
                    .get("content", {})
                    .get("application/json", {})
                    .get("schema", {})
                    .get("$ref", "")
                    .rsplit("/", 1)[-1]
                )
                names += list(schemas.get(reference, {}).get("properties", {}))
                found[operation["operationId"]] = names
        return found


# The method and path of each operation of contract M17 section 3, for the steps that go over the
# router. Written out rather than read from the router, because a step that found its own path in
# the document it is testing would follow a renamed route instead of failing.
_SETUP_OPERATIONS: dict[str, tuple[str, str]] = {
    "getSetupStatus": ("GET", "/v1/setup"),
    "createFirstAdmin": ("POST", "/v1/setup/admin"),
    "recoverOperatorAccess": ("POST", "/v1/setup/recovery"),
    "completeSetupStep": ("POST", "/v1/setup/steps/{step}"),
    "createMasterKey": ("POST", "/v1/setup/master-key"),
    "finishSetup": ("POST", "/v1/setup/finish"),
    "runRunnerCheck": ("POST", "/v1/setup/runner-check"),
}


_WAITS_ON = (
    "this step is not built in this harness: the contract name that drives it is deselected in "
    "tests/contract/test_m17_real.py, with what it waits on named there"
)


def _not_built(*names: str) -> None:
    """Every other ``M17Harness`` step, raising with a pointer to the deselection that names it.

    Written as a loop rather than a stub each, so that the list reads as a list: these are the
    steps, and the reason is the same one for all of them.
    """

    async def step(*args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError(_WAITS_ON)

    for name in names:
        setattr(RealM17Harness, name, step)


_not_built(
    "tenant_admin",
    "installation_keys",
    "operator_origins",
    "set_origins",
    "installation_version",
    "list_maintenance",
    "get_maintenance",
    "cors_allows",
)
