# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin``: M17's operator commands (contract M17 section 2b).

Two subcommands in this release, and they take **different credentials on purpose**:

* **``first-boot``** runs unattended, as part of the install, under the narrow ``oaf_firstboot``
  login whose password is on the secrets volume. It can register a service identity and mint a
  first-run setup link while setup is open, and nothing at all once it is finished.
* **``setup-link``** is the operator's recovery path and runs under **``oaf_maint``, which the
  operator holds** -- ``OAF_MAINT_URL`` or a prompt, never the secrets volume (ADR 0010 point 7a).
  It replaces any unused link, and after the finish the link it prints is a **recovery** link:
  whoever holds one can reset the operator's password and force two-factor re-enrolment. That is
  the takeover path, which is exactly why it is not available to a credential sitting in a
  container.

* **``backup``** and **``restore``** (oaf-api#134) take ``oaf_maint`` the same way as
  ``setup-link``, through the one ``_maint_conninfo`` below -- so where that credential may come
  from is decided in a single place rather than once per command. ``restore`` additionally needs
  the **passphrase** the operator chose when they sealed the master-key backup (ADR 0016 point 7),
  which is a different secret from the database credential and is read the same way: an
  environment variable of that one command, or a prompt.

* **``upgrade-check``** (oaf-api#135) takes ``oaf_maint`` the same way, and M3's own login for the
  pre-upgrade backup exactly as ``backup`` does. The new release's migrate step runs in a throwaway
  container of the target image, logging in as the migrate step's own ``oaf_owner`` from the
  install's secrets volume -- see ``upgrade.py`` for why not ``oaf_maint``.

* **``upgrade``**, **``rollback``** and **``restore-drill``** (oaf-api#136) take ``oaf_maint`` the
  same way; their command lines are in ``maintenance_cli.py`` and are registered below.

* **``set-origins``** (OpenAgenticFramework#108) takes ``oaf_maint`` the same way and records a new
  address for the install, for example after a restore onto another host.

* **``token-hashes``** (oaf-api#439) takes **no** credential and connects to nothing. ``upgrade``
  runs it inside the first-boot service's container to learn the hash of each mounted service
  token, and registers the ones the install lacks itself, as ``oaf_maint``.

Every command that takes or restores a backup also reads M18's object store at ``OAF_FILES_DIR``
(oaf-api#34): the directory the api's objects are on, as the operator reaches it on the host.
"""

import argparse
import asyncio
import getpass
import hashlib
import json
import os
import re
import sys
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TextIO

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m08_workflows import PlatformRelease
from oaf_kernel.contracts.m17_setup import SETUP_LINK_LIFETIME_HOURS
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError, load_messages
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.login import login_engine
from oaf_api.m01_identity.service_identity import generate_service_token
from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m13_observability.audit import PostgresAuditLog
from oaf_api.m17_setup.commands.backup import BackupError, BackupResult, backup
from oaf_api.m17_setup.commands.compatibility import agent_compatibility
from oaf_api.m17_setup.commands.first_boot import (
    DEFAULT_SECRETS_DIR,
    TOKEN_HASHES_MARKER,
    TOKENS_ROOT,
    FirstBootError,
    first_boot,
    setup_link_text,
    token_hashes,
    ui_origin,
)
from oaf_api.m17_setup.commands.login_refused import LoginRefused, password_refused
from oaf_api.m17_setup.commands.maintenance import ComposeServices
from oaf_api.m17_setup.commands.restore import (
    RestoreError,
    _pg_restore,
    _reapply_database_state,
    restore,
)
from oaf_api.m17_setup.commands.upgrade import (
    DockerMigrate,
    UpgradeCheckError,
    UpgradeCheckRefused,
    default_image,
    docker_df_free_bytes,
    host_free_bytes,
    resolve_image,
    upgrade_check,
)
from oaf_api.m17_setup.commands.workflow_checks import (
    WorkflowsChecked,
    check_published_workflows,
)
from oaf_api.m17_setup.origins import check_origins
from oaf_api.m18_files.purge import FilesMaintenance
from oaf_api.m18_files.store_local import LocalDiskStore
from oaf_api.settings import DatabaseSettingError, Settings

__all__ = ["MAINT_URL_ENV", "PASSPHRASE_ENV", "CommandRefused", "main", "setup_link"]

MAINT_URL_ENV = "OAF_MAINT_URL"
#: The master-key backup passphrase for ``restore``. A different secret from the database
#: credential, and never on the secrets volume either: the whole point of ADR 0016 point 7 is that
#: the operator holds it. Read from this variable or typed at a prompt.
PASSPHRASE_ENV = "OAF_BACKUP_PASSPHRASE"
MAINT_ROLE = "oaf_maint"
CREDENTIAL_REQUIRED = "maintenance.credential_required"
# ``postgresql+psycopg://`` and the like: SQLAlchemy's spelling, which libpq does not parse.
_DRIVER_SUFFIX = re.compile(r"^postgres(?:ql)?\+[A-Za-z0-9_]+://")

# One statement: it replaces whatever link was there and derives the purpose from the install's
# own state, so the two cannot disagree. Contract M17 section 1: ``first_run`` before the finish,
# ``recovery`` after it.
_NEW_LINK = text(
    "UPDATE m17_setup.setup_state "
    "   SET setup_token_hash = :hash, "
    "       token_created_at = clock_timestamp(), "
    "       token_expires_at = clock_timestamp() + make_interval(hours => :hours), "
    "       token_purpose = CASE WHEN completed_at IS NULL THEN 'first_run' ELSE 'recovery' END, "
    "       token_consumed_at = NULL "
    " WHERE id = 1 "
    "RETURNING token_purpose"
)


class CommandRefused(Exception):
    """The command refused. ``code`` is the contract's message key (section 5)."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(code)

    def message(self) -> str:
        """The key and the text behind it, as section 5 declares it for a command."""
        english = load_messages("en").get(self.code, "")
        return " ".join(part for part in (f"{self.code}:", english, self.detail) if part)


def password_refused_text(command: str, login: str) -> str:
    """One line for a refused login: which login, and where its password comes from. Never the
    URL or the password."""
    if login == MAINT_ROLE:
        source = (
            f"it is typed at the prompt or given in {MAINT_URL_ENV}; the install keeps no copy, "
            "so use the one saved when the install was set up"
        )
    else:
        configured = os.environ.get("OAF_DATABASE_PASSWORD_FILE")
        source = (
            f"it is read from {configured}"
            if configured
            else f"it is read from {login}.password in the install's secrets volume"
        )
    return f"oaf-admin {command}: password refused for the {login} login ({source})"


def _checked_maint_url(url: str) -> str:
    """``OAF_MAINT_URL`` as a conninfo libpq takes, or ``DatabaseSettingError`` quoting none of it.

    A SQLAlchemy-style driver suffix (``postgresql+psycopg://``) is accepted and dropped: libpq
    reads only ``postgresql://`` and ``postgres://``. The driver's own parse error quotes the whole
    string, password included, so it is replaced rather than chained -- this message reaches stderr
    and the install's logs. And the URL must name ``oaf_maint``: without a user libpq logs in as the
    operating-system user, and under any other role this command's statement is not the operator's.
    """
    url = _DRIVER_SUFFIX.sub("postgresql://", url, count=1)
    try:
        parts = conninfo_to_dict(url)
    except Exception:
        raise DatabaseSettingError(f"{MAINT_URL_ENV} is not a valid connection URL") from None
    user = parts.get("user")
    if user != MAINT_ROLE:
        named = f"names {user!r}" if user else "names no user"
        raise DatabaseSettingError(f"{MAINT_URL_ENV} {named}; it must log in as {MAINT_ROLE}")
    return url


def _backup_passphrase(*, prompt: bool) -> SecretStr:
    """The passphrase the master-key backup was sealed under, from the environment or a prompt.

    Never from the secrets volume, for the same reason as the database credential: a passphrase a
    service could read is one a compromised service could use to open every sealed backup it can
    reach. ``getpass`` so it is not echoed and does not reach the shell's history.
    """
    value = os.environ.get(PASSPHRASE_ENV)
    if value:
        return SecretStr(value)
    if not (prompt and sys.stdin.isatty()):
        raise CommandRefused(
            CREDENTIAL_REQUIRED,
            f"Set {PASSPHRASE_ENV}, or run this where a passphrase can be typed.",
        )
    typed = getpass.getpass("Passphrase for the master-key backup: ")
    if not typed:
        raise CommandRefused(CREDENTIAL_REQUIRED, "No passphrase was given.")
    return SecretStr(typed)


def _maint_conninfo(settings: Settings, *, prompt: bool) -> str:
    """The operator's ``oaf_maint`` credential, from the environment or a prompt.

    Never from the secrets volume: that is the whole point of ADR 0010 point 7a, and this command
    has no reason to look there. A password typed at a prompt is read with ``getpass``, so it is
    not echoed and does not reach the shell's history.
    """
    url = os.environ.get(MAINT_URL_ENV)
    if url:
        return _checked_maint_url(url)
    if not (prompt and sys.stdin.isatty()):
        raise CommandRefused(
            CREDENTIAL_REQUIRED,
            f"Set {MAINT_URL_ENV}, or run this where a password can be typed.",
        )
    password = getpass.getpass(f"Password for {MAINT_ROLE}: ")
    if not password:
        raise CommandRefused(CREDENTIAL_REQUIRED, "No password was given.")
    # ``make_conninfo`` quotes and escapes each value, which an f-string does not: a password
    # holding a space or a quote would otherwise be truncated into a connection string that still
    # parses -- so the connection fails as "password authentication failed" and the operator is
    # told their correct password is wrong.
    return make_conninfo(
        "",
        host=settings.database_host,
        port=str(settings.database_port),
        dbname=settings.database_name,
        user=MAINT_ROLE,
        password=password,
    )


class _NoAuditReads:
    """The ``Authorizer`` ``PostgresAuditLog`` requires, as a **guard rather than an assumption**.

    ``app.py`` records that the authorizer "is only reached by M13's audit *reads*;
    ``record_installation_audit``, which is all this uses, never calls it". An operator command
    only writes that stream, so building M1's real authorizer here would mean wiring an action
    registry and M2's tenancy into a CLI for something nothing calls.

    Passing one that raises makes the claim checkable: if a read ever does reach it, this fails
    loudly instead of answering. The alternative -- a stub that returns ``None`` -- would authorize
    every read, which is the wrong direction to be wrong in.
    """

    def _refuse(self, what: str) -> AssertionError:
        return AssertionError(
            f"an operator command reached the audit authorizer ({what}); it only writes the "
            "installation stream, so this is a wiring fault, not an authorization decision"
        )

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        raise self._refuse(f"authorize {action!r}")

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]:
        raise self._refuse(f"filter_authorized {action!r}")

    async def forget_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        raise self._refuse("forget_resource")

    async def register_resource(self, ctx: TenantContext, ref: TargetRef) -> None:
        raise self._refuse("register_resource")


def _installation_only(audit: PostgresAuditLog) -> Callable[[AuditEntry], Awaitable[None]]:
    """M3's audit sink for an operator command: the installation stream, under no tenant context.

    M3 decides which stream an entry belongs to from its own ``scope``; an operator command writes
    only installation entries, so one that arrived scoped to a tenant would be a fault rather than
    something to file somewhere. It is refused here instead of being written to the wrong log.
    """

    async def record(entry: AuditEntry) -> None:
        if entry.scope != "installation":
            raise AssertionError(
                f"an operator command produced a {entry.scope!r}-scoped audit entry "
                f"({entry.action!r}); only installation entries belong to this stream"
            )
        await audit.record_installation_audit(None, entry)

    return record


def _vault_service_conninfo(settings: Settings, conninfo: str) -> str | None:
    """M3's service login on the database ``conninfo`` reaches; ``None`` with no password file.

    The operator's connection says which server and database the command works on. On the host that
    is a local port from ``OAF_MAINT_URL``, while the settings' default is the compose name
    ``postgres``, which the host cannot resolve (oaf-api#144). The key states must also come from
    the database that is dumped, not from whichever one the settings name.
    """
    own = settings.vault_service_conninfo()
    if own is None:
        return None
    login = conninfo_to_dict(own)
    return make_conninfo(conninfo, user=login["user"], password=login["password"])


def _operator_vault(settings: Settings, conninfo: str) -> tuple[MasterKeys, list[AsyncEngine]]:
    """M3's ``MasterKeys`` for a command the operator runs **on the host** (ADR 0010 point 7a).

    Two logins, and they are different on purpose. The **operator's** ``oaf_maint`` dumps and
    restores the database and writes ``maintenance_records``; **M3's own service login** reads the
    key states, because M3's own ``master_key_status`` read is executable by ``oaf_app`` and
    ``oaf_vault_service`` and **not** by ``oaf_maint`` -- checked in the manifest, not assumed. (M3
    owns that schema and `oaf-lint` holds this module to not naming it, which is rule 1 doing its
    job: the grant is M3's to state, and a copy of its schema name here is a second place to be
    wrong about it.) So
    the command cannot read key states under the operator's credential however convenient that
    would be, and widening that grant to suit a CLI is a change to the vault's reach.

    The service login comes from its password file, which is where every service login lives
    (``OAF_VAULT_SERVICE_PASSWORD_FILE``). That is not the thing ADR 0010 point 7a keeps off the
    volume: 7a is about ``oaf_maint``, which stays with the operator and is never written there.

    Returns the engines too, so the caller disposes of them.
    """
    service_conninfo = _vault_service_conninfo(settings, conninfo)
    if settings.master_key_dir is None or service_conninfo is None:
        missing = [
            name
            for name, value in (
                ("OAF_MASTER_KEY_DIR", settings.master_key_dir),
                ("OAF_VAULT_SERVICE_PASSWORD_FILE", service_conninfo),
            )
            if value is None
        ]
        raise CommandRefused(
            "maintenance.vault_not_configured",
            "This command reads the master-key volume and M3's own login: "
            f"set {', '.join(missing)}.",
        )
    operator = login_engine(conninfo)
    service = login_engine(service_conninfo)
    keys = MasterKeys(
        app=operator,
        service=service,
        master=LocalFileMasterKey(settings.master_key_dir),
        backup_dir=settings.master_key_dir,
        kms=False,
        rotation_period=timedelta(days=settings.master_key_rotation_days),
        retention=timedelta(days=settings.master_key_retention_days),
        grace=timedelta(hours=settings.master_key_grace_hours),
        # M3's own sink shape: one argument, the entry. The installation stream is the only one
        # an operator command writes, so the context is None -- the same thing `app.py` does for
        # the system's own entries.
        audit=_installation_only(PostgresAuditLog(operator, _NoAuditReads())),
        clock=lambda: datetime.now(UTC),
    )
    return keys, [operator, service]


def _operator_files(settings: Settings, conninfo: str) -> tuple[FilesMaintenance, AsyncEngine]:
    """M18's ``FilesMaintenance`` over the object store at ``OAF_FILES_DIR``, on the operator's
    ``oaf_maint`` -- the login ``oaf-files-maintenance`` runs as. Returns the engine to dispose."""
    engine = login_engine(conninfo)
    store = LocalDiskStore(settings.files_dir)
    return FilesMaintenance(engine, store=store, installation=store.installation()), engine


async def setup_link(
    settings: Settings | None = None, *, prompt: bool = True, out: TextIO | None = None
) -> str:
    """Print a new one-time setup link, replacing any unused one. Answers its purpose."""
    settings = settings or Settings()
    stream = sys.stdout if out is None else out
    # Both of these before the statement runs. A link written and then not printed -- because the
    # origin was unusable, or the operator gave no password -- replaces whatever link was there
    # with one nobody has, and only its expiry or another run of this command clears it.
    origin = ui_origin()
    conninfo = _maint_conninfo(settings, prompt=prompt)
    token = SecretStr(generate_service_token().get_secret_value())
    digest = hashlib.sha256(token.get_secret_value().encode()).hexdigest()
    engine = login_engine(conninfo)
    sqlstate: str | None = None
    refused_login: str | None = None
    try:
        try:
            async with maintenance_transaction(engine) as conn:
                purpose = (
                    await conn.execute(
                        _NEW_LINK, {"hash": digest, "hours": SETUP_LINK_LIFETIME_HOURS}
                    )
                ).scalar_one()
        except DBAPIError as exc:
            # Read here, raised below: an exception raised inside the handler keeps the original
            # on ``__context__`` even with ``from None``, and this statement's parameters include
            # the new link's hash.
            sqlstate = getattr(exc.orig, "sqlstate", None) or "unknown"
            refused_login = password_refused(exc)
    finally:
        await engine.dispose()
    if refused_login is not None:
        raise LoginRefused(refused_login)
    if sqlstate is not None:
        raise CommandRefused(
            "setup.token_invalid", f"The link could not be written (SQLSTATE {sqlstate})."
        )
    print(setup_link_text(origin, token), file=stream)
    if purpose == "recovery":
        print(
            "This is a recovery link: its holder resets the installation operator's password and "
            "forces two-factor re-enrolment. It cannot create a first admin.",
            file=stream,
        )
    return str(purpose)


async def _run_backup(out: Path, *, prompt: bool) -> None:
    """``oaf-admin backup`` on the host: the operator's credential, then M3's own login."""
    settings = Settings()
    conninfo = _maint_conninfo(settings, prompt=prompt)
    keys, engines = _operator_vault(settings, conninfo)
    files, files_engine = _operator_files(settings, conninfo)
    try:
        result = await backup(out=out, conninfo=conninfo, vault=keys, files=files)
    finally:
        for engine in (*engines, files_engine):
            await engine.dispose()
    print(
        f"backup written to {result.out}: {result.object_count} object(s), "
        f"{result.sealed_key_count} sealed master-key backup(s)",
        file=sys.stdout,
    )


async def _run_restore(
    src: Path, *, prompt: bool, project: str, compose_files: Sequence[Path]
) -> None:
    """``oaf-admin restore`` on the host.

    Both secrets are taken **before** any work. A restore that stopped to ask for the passphrase
    after restoring Postgres would leave a half-restored install if the operator had walked away --
    and the passphrase is the one that cannot be recovered by re-running.
    """
    settings = Settings()
    conninfo = _maint_conninfo(settings, prompt=prompt)
    passphrase = _backup_passphrase(prompt=prompt)
    keys, engines = _operator_vault(settings, conninfo)
    files, files_engine = _operator_files(settings, conninfo)
    try:
        result = await restore(
            src=src,
            conninfo=conninfo,
            passphrase=passphrase,
            vault=keys,
            files=files,
            keys_dir=settings.master_key_dir,
            services=ComposeServices(project),
            compose_files=compose_files,
        )
    finally:
        for engine in (*engines, files_engine):
            await engine.dispose()
    print(
        f"restored {src}: {result.sealed_keys_restored} master key(s), "
        f"{result.objects_restored} object(s), guard clean; "
        f"{result.identities_forgotten} restored service identit(ies) forgotten, "
        f"{len(result.tokens_registered)} service token(s) of this install registered",
        file=sys.stdout,
    )


async def _run_upgrade_check(ns: argparse.Namespace) -> None:
    """``oaf-admin upgrade-check`` on the host.

    SIGTERM and SIGINT cancel the check rather than killing the process, so its ``finally`` runs:
    the scratch database is dropped and the record is closed as ``interrupted``. Killing the
    process outright (SIGKILL) cannot be caught; the next check's sweep drops what it left.
    """
    import signal

    settings = Settings()
    conninfo = _maint_conninfo(settings, prompt=not ns.no_prompt)
    if ns.data_path is not None:
        free_bytes = host_free_bytes(ns.data_path)
    else:
        free_bytes = docker_df_free_bytes(ns.postgres_container, ns.postgres_data_dir)
    # Pinned before anything is written: the check runs, and records, one immutable image.
    image = resolve_image(ns.image or default_image(ns.to), ns.to)
    migrate = DockerMigrate(
        image=image["id"],
        network=ns.network,
        secrets_volume=ns.secrets_volume,
        db_host=ns.db_host,
        db_port=ns.db_port,
    )
    keys, engines = _operator_vault(settings, conninfo)
    files, files_engine = _operator_files(settings, conninfo)
    engines.append(files_engine)

    async def take_backup(out: Path) -> BackupResult:
        return await backup(out=out, conninfo=conninfo, vault=keys, files=files)

    async def restore_into(scratch_conninfo: str, dump: Path) -> None:
        await _pg_restore(scratch_conninfo, dump)

    async def check_workflows(
        scratch_conninfo: str, release: dict[str, object]
    ) -> WorkflowsChecked:
        """Step 5a: M08 over the migrated copy, against the **target's** own catalogues.

        The target image reported them (``dryrun_migrate``), because the release being checked is
        not this process's. No test runner is supplied: a workflow test run needs an orchestrator
        attached to the copy and there is none, so the tests are reported as not run.
        """
        # ``engines`` is ``None`` when the target names no engine descriptor (the agents' half
        # reads that as "engines not checked"); M08 pins no engine, so it reads as none here.
        described = {**release, "engines": release.get("engines") or []}
        return await check_published_workflows(
            scratch_conninfo, PlatformRelease.model_validate(described)
        )

    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    assert task is not None
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, task.cancel)
    try:
        result = await upgrade_check(
            to_version=ns.to,
            out=ns.out,
            conninfo=conninfo,
            free_bytes=free_bytes,
            take_backup=take_backup,
            restore_into=restore_into,
            reapply_state=_reapply_database_state,
            migrate=migrate,
            check_workflows=check_workflows,
            image=image,
            # Phase 3: every published agent against the new release (M06).
            compatibility=agent_compatibility,
        )
    except UpgradeCheckRefused as refused:
        # A refusal over a guard finding is still a check that looked at the published workflows,
        # and `main` prints only the refusal. Without this, findings that were gathered are left
        # in a file -- which is the same as not having gathered them.
        _print_workflow_findings(refused.report)
        raise
    finally:
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)
        for engine in engines:
            await engine.dispose()
    print(
        f"upgrade check to {ns.to} passed; report in {ns.out} (record {result.record_id})",
        file=sys.stdout,
    )
    compatibility = result.report.get("compatibility") or {}
    for problem in compatibility.get("agents") or []:
        print(
            f"  agent {problem['agent_id']} v{problem['version']} (tenant {problem['tenant_id']}): "
            f"the new release lacks {problem['kind']} {problem['name']}",
            file=sys.stdout,
        )
    if compatibility.get("checked") is False:
        print("  published agents were not checked: the new release did not say what it provides")
    elif compatibility and not compatibility.get("engines_checked", True):
        print("  agent engines were not checked: the new release names no engine descriptor")
    _print_workflow_findings(result.report)


def _print_workflow_findings(report: dict[str, object]) -> None:
    """List what the published definitions said. **A pass prints this too.**

    The check's verdict is about the migration, so these never change its exit status -- which is
    exactly why they have to be on the screen the operator is already reading. A check that
    "passed" while three published workflows would stop working must not look like one that found
    nothing, and the report they would have to open to see it is the thing nobody opens.
    """
    workflows = report.get("workflows")
    if not isinstance(workflows, dict):
        return
    if workflows.get("ran") is not True:
        why = workflows.get("skipped") or workflows.get("error") or "no reason was recorded"
        print(f"published workflows: not checked ({why})", file=sys.stdout)
        return
    # Each read as a list or as nothing: this command writes the fragment, but it is read back
    # out of a jsonb column, and `len()` of whatever else a row could hold is a crash here.
    listed = workflows.get("problems")
    problems = listed if isinstance(listed, list) else []
    listed = workflows.get("tests_failed")
    failed = listed if isinstance(listed, list) else []
    print(
        f"published workflows: {len(problems)} problem(s), "
        f"{workflows.get('tests_passed', 0)} test(s) passed, {len(failed)} failed, "
        f"{workflows.get('tests_not_run', 0)} not run",
        file=sys.stdout,
    )
    release = workflows.get("release")
    version = release.get("version") if isinstance(release, dict) else "the target"
    for problem in problems:
        if isinstance(problem, dict):
            print(
                f"  {problem.get('workflow_id')} version {problem.get('version')} needs "
                f"{problem.get('ref')}, which release {version} does not provide "
                f"({problem.get('kind')})",
                file=sys.stdout,
            )
    for result in failed:
        if isinstance(result, dict):
            what = "could not be run" if result.get("could_not_run") else "did not pass"
            print(
                f"  {result.get('workflow_id')} version {result.get('version')}: test "
                f"{result.get('test_id')} {what}",
                file=sys.stdout,
            )


def _run_collect_generations(ns: argparse.Namespace) -> int:
    """``oaf-admin collect-generations`` (OpenAgenticFramework#35): 0 when it ran, 1 when a
    module could not answer and nothing was collected."""
    from oaf_api.m05_tools.generation_collection import CollectionRefused
    from oaf_api.m17_setup.commands import collect_generations

    conninfo = _maint_conninfo(Settings(), prompt=not ns.no_prompt)

    async def collect() -> None:
        runs, client = collect_generations.run_generations_from(os.environ)
        try:
            await collect_generations.collect_generations(
                conninfo, yes=ns.yes, out=sys.stdout, runs=runs
            )
        finally:
            if client is not None:
                await client.aclose()

    try:
        asyncio.run(collect())
    except CollectionRefused as refused:
        print(collect_generations.refused_text(refused), file=sys.stderr)
        return 1
    return 0


def _run_set_origins(ns: argparse.Namespace) -> int:
    """``oaf-admin set-origins`` (OpenAgenticFramework#108): 0 when it recorded them, 1 when this
    install has none to replace. A bad address is refused before the password is asked for."""
    from oaf_api.m17_setup.commands import set_origins

    try:
        check_origins(ns.api, ns.ui)
    except ApiError as refused:
        raise CommandRefused(refused.code) from None
    conninfo = _maint_conninfo(Settings(), prompt=not ns.no_prompt)
    try:
        asyncio.run(set_origins.set_origins(conninfo, api=ns.api, uis=ns.ui, out=sys.stdout))
    except set_origins.NothingRecorded as nothing:
        print(f"oaf-admin {set_origins.COMMAND}: {nothing}", file=sys.stderr)
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """``oaf-admin <command>``. Returns 0, or 2 for a refusal and 1 for a failure."""
    parser = argparse.ArgumentParser(
        prog="oaf-admin",
        description=(
            "M17's operator commands. `first-boot` runs as part of the install; `setup-link` "
            "needs the oaf_maint credential the operator holds."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)

    boot = commands.add_parser(
        "first-boot", help="bootstrap if asked, write and register service tokens, print the link"
    )
    boot.add_argument("--tokens-root", type=Path, default=TOKENS_ROOT)
    boot.add_argument("--secrets-dir", type=Path, default=DEFAULT_SECRETS_DIR)

    hashes = commands.add_parser(
        "token-hashes",
        help=(
            "print the sha256 of each mounted service token (run by `upgrade` inside the "
            "first-boot service; writes nothing, needs no credential)"
        ),
    )
    hashes.add_argument("--tokens-root", type=Path, default=TOKENS_ROOT)

    link = commands.add_parser(
        "setup-link", help="print a new one-time setup link, replacing any unused one"
    )
    link.add_argument(
        "--no-prompt",
        action="store_true",
        help=f"refuse rather than ask for the {MAINT_ROLE} password",
    )

    take = commands.add_parser(
        "backup", help="back up Postgres and the sealed master-key backups into a directory"
    )
    take.add_argument("--out", type=Path, required=True, help="directory to write the set into")
    take.add_argument(
        "--no-prompt",
        action="store_true",
        help=f"refuse rather than ask for the {MAINT_ROLE} password",
    )

    put = commands.add_parser("restore", help="restore a backup set onto a fresh install")
    put.add_argument("--from", dest="src", type=Path, required=True, help="the set to restore")
    put.add_argument(
        "--project",
        required=True,
        help="the install's docker compose project name (first boot runs in it, oaf-api#593)",
    )
    put.add_argument(
        "--compose",
        type=Path,
        action="append",
        required=True,
        help="the install's compose file (repeat for each file)",
    )
    put.add_argument(
        "--no-prompt",
        action="store_true",
        help=f"refuse rather than ask for the {MAINT_ROLE} password and the passphrase",
    )

    check = commands.add_parser(
        "upgrade-check",
        help="dry-run the next release's migrations on a scratch copy of a fresh backup",
    )
    check.add_argument("--to", required=True, help="the release version to check")
    check.add_argument(
        "--out", type=Path, required=True, help="directory to create for the backup and report"
    )
    check.add_argument(
        "--image", help="the target release's api image (default: the published image of --to)"
    )
    check.add_argument(
        "--network", required=True, help="the install's docker network, where Postgres is"
    )
    check.add_argument(
        "--secrets-volume",
        required=True,
        help="the install's secrets volume (only oaf_owner.password is mounted from it)",
    )
    check.add_argument("--db-host", default="postgres", help="Postgres as the network names it")
    check.add_argument("--db-port", type=int, default=5432)
    space = check.add_mutually_exclusive_group(required=True)
    space.add_argument(
        "--postgres-container", help="measure free space inside this Postgres container"
    )
    space.add_argument(
        "--data-path", type=Path, help="measure free space on the filesystem holding this path"
    )
    check.add_argument("--postgres-data-dir", default="/var/lib/postgresql/data")
    check.add_argument(
        "--no-prompt",
        action="store_true",
        help=f"refuse rather than ask for the {MAINT_ROLE} password",
    )

    # Imported here: it builds on this module's credential readers, so it imports this module.
    from oaf_api.m17_setup.commands import maintenance_cli

    maintenance_cli.add_parsers(commands)

    from oaf_api.m17_setup.commands import collect_generations, set_origins

    collect_generations.add_parser(commands, MAINT_ROLE)
    set_origins.add_parser(commands, MAINT_ROLE)

    ns = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if ns.command in maintenance_cli.COMMANDS:
            return maintenance_cli.run(ns)
        if ns.command == collect_generations.COMMAND:
            return _run_collect_generations(ns)
        if ns.command == set_origins.COMMAND:
            return _run_set_origins(ns)
        if ns.command == "first-boot":
            asyncio.run(first_boot(tokens_root=ns.tokens_root, secrets_dir=ns.secrets_dir))
        elif ns.command == "token-hashes":
            print(TOKEN_HASHES_MARKER + json.dumps(token_hashes(ns.tokens_root), sort_keys=True))
        elif ns.command == "setup-link":
            asyncio.run(setup_link(prompt=not ns.no_prompt))
        elif ns.command == "backup":
            asyncio.run(_run_backup(ns.out, prompt=not ns.no_prompt))
        elif ns.command == "upgrade-check":
            asyncio.run(_run_upgrade_check(ns))
        else:
            asyncio.run(
                _run_restore(
                    ns.src,
                    prompt=not ns.no_prompt,
                    project=ns.project,
                    compose_files=ns.compose,
                )
            )
    except CommandRefused as refused:
        print(refused.message(), file=sys.stderr)
        return 2
    except UpgradeCheckRefused as refused:
        print(CommandRefused(refused.code, refused.detail).message(), file=sys.stderr)
        print(f"report: {ns.out}", file=sys.stderr)
        return 2
    except (asyncio.CancelledError, KeyboardInterrupt) as stopped:
        print(f"oaf-admin {ns.command}: interrupted", file=sys.stderr)
        for note in getattr(stopped, "__notes__", []):
            print(f"oaf-admin {ns.command}: {note}", file=sys.stderr)
        return 130
    except (
        FirstBootError,
        DatabaseSettingError,
        BackupError,
        RestoreError,
        UpgradeCheckError,
    ) as failed:
        login = password_refused(failed)
        if login is not None:
            print(password_refused_text(ns.command, login), file=sys.stderr)
            return 1
        print(f"oaf-admin {ns.command}: {failed}", file=sys.stderr)
        for note in getattr(failed, "__notes__", []):
            print(f"oaf-admin {ns.command}: {note}", file=sys.stderr)
        return 1
    except ApiError as refused:
        # The vault's own refusals reach here from `restore` -- `vault.backup_invalid` for a wrong
        # passphrase, `vault.key_not_found` for a key the restored database never had. The code
        # and its message, never the exception's arguments: nothing else is safe to print.
        english = load_messages("en").get(refused.code, "")
        print(f"oaf-admin {ns.command}: {refused.code}: {english}".rstrip(), file=sys.stderr)
        for note in getattr(refused, "__notes__", []):
            print(f"oaf-admin {ns.command}: {note}", file=sys.stderr)
        return 1
    except Exception as failed:
        # Last, so every handler above keeps its own: only a refused password is caught here,
        # anything else goes on as it was.
        login = password_refused(failed)
        if login is None:
            raise
        print(password_refused_text(ns.command, login), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - the console script is the entry point
    raise SystemExit(main())
