# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin upgrade``, ``rollback`` and ``restore-drill``: the command lines (oaf-api#136).

Kept out of ``oaf_admin.py`` so that file gains only the lines that register and dispatch these
three. Every credential is read the way the other operator commands read it, through the same
functions: ``oaf_maint`` from ``OAF_MAINT_URL`` or a prompt, the backup passphrase from its
environment variable or a prompt, and M3's own service login from its password file
(``_operator_vault``). All of them are taken **before** any work starts, so a command never stops
half-way to ask.
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys
from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.m17_setup.commands import oaf_admin
from oaf_api.m17_setup.commands.backup import BackupResult, backup
from oaf_api.m17_setup.commands.drill import (
    DrillFailed,
    files_checker,
    m3_keys_opener,
    restore_drill,
)
from oaf_api.m17_setup.commands.login_refused import password_refused
from oaf_api.m17_setup.commands.maintenance import ComposeServices, MaintenanceError
from oaf_api.m17_setup.commands.restore import _pg_restore, _reapply_database_state, _run_guard
from oaf_api.m17_setup.commands.rollback import RollbackRefused, rollback
from oaf_api.m17_setup.commands.upgrade import _from_version
from oaf_api.m17_setup.commands.upgrade_run import UpgradeRefused, upgrade
from oaf_api.m17_setup.commands.workflow_checks import (
    WorkflowsChecked,
    check_published_workflows,
)
from oaf_api.m17_setup.release import platform_release
from oaf_api.settings import Settings

__all__ = ["COMMANDS", "add_parsers", "run"]

COMMANDS = ("upgrade", "rollback", "restore-drill")


def add_parsers(commands: Any) -> None:
    """Register the three subcommands on ``oaf-admin``'s subparsers."""
    up = commands.add_parser(
        "upgrade", help="stop, back up and start the next release (needs a passing upgrade-check)"
    )
    up.add_argument("--to", required=True, help="the release version to upgrade to")
    up.add_argument("--out", type=Path, required=True, help="directory to create for the backup")
    up.add_argument("--project", required=True, help="the install's docker compose project name")
    up.add_argument(
        "--compose",
        type=Path,
        action="append",
        required=True,
        help="the current release's compose file (repeat for each file)",
    )
    up.add_argument(
        "--to-compose",
        type=Path,
        action="append",
        required=True,
        help="the new release's compose file (repeat for each file)",
    )
    up.add_argument(
        "--non-api-service",
        action="append",
        default=[],
        metavar="NAME",
        help="a service of the new release that does not run the api image, as the release's "
        "release.yaml declares it (repeat for each); every other service but the database must "
        "run the checked image by digest",
    )
    _no_prompt(up)

    back = commands.add_parser(
        "rollback", help="restore the pre-upgrade backup as the live database and start it"
    )
    back.add_argument("--project", required=True, help="the install's docker compose project name")
    _no_prompt(back)

    drill = commands.add_parser(
        "restore-drill",
        help="back up, restore into a throwaway copy and check it, never touching the install",
    )
    drill.add_argument(
        "--out", type=Path, required=True, help="directory to create for the drill's backup"
    )
    _no_prompt(drill)


def _no_prompt(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        help=f"refuse rather than ask for the {oaf_admin.MAINT_ROLE} password or a passphrase",
    )


def _cancel_on_signals() -> Callable[[], None]:
    """SIGTERM and SIGINT cancel the command, so its ``finally`` closes the record and drops what
    it made; returns the undo."""
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    assert task is not None
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, task.cancel)

    def undo() -> None:
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)

    return undo


async def _with_vault(
    settings: Settings, conninfo: str, work: Callable[[Any, Any], Awaitable[Any]]
) -> Any:
    """``work(keys, files)``: M3's ``MasterKeys`` and M18's ``FilesMaintenance`` for the command,
    both disposed of afterwards."""
    keys, engines = oaf_admin._operator_vault(settings, conninfo)
    files, files_engine = oaf_admin._operator_files(settings, conninfo)
    undo = _cancel_on_signals()
    try:
        return await work(keys, files)
    finally:
        undo()
        for engine in (*engines, files_engine):
            await engine.dispose()


async def _run_upgrade(ns: argparse.Namespace) -> None:
    settings = Settings()
    conninfo = oaf_admin._maint_conninfo(settings, prompt=not ns.no_prompt)

    async def work(keys: Any, files: Any) -> Any:
        async def take_backup(out: Path) -> BackupResult:
            return await backup(out=out, conninfo=conninfo, vault=keys, files=files)

        return await upgrade(
            to_version=ns.to,
            out=ns.out,
            conninfo=conninfo,
            compose_files=ns.compose,
            to_compose_files=ns.to_compose,
            services=ComposeServices(ns.project),
            take_backup=take_backup,
            non_api_services=ns.non_api_service,
            from_version=_from_version(),
        )

    result = await _with_vault(settings, conninfo, work)
    print(
        f"upgraded to {ns.to}: pre-upgrade backup in {result.backup} (record {result.record_id})",
        file=sys.stdout,
    )


async def _run_rollback(ns: argparse.Namespace) -> None:
    settings = Settings()
    conninfo = oaf_admin._maint_conninfo(settings, prompt=not ns.no_prompt)
    passphrase = oaf_admin._backup_passphrase(prompt=not ns.no_prompt)

    async def work(keys: Any, _files: Any) -> Any:
        async def restore_keys(blobs: list[bytes], phrase: SecretStr) -> int:
            restored = 0
            for index, blob in enumerate(blobs):
                try:
                    await keys.restore_from_backup(blob, phrase)
                except ApiError as refused:
                    raise MaintenanceError(
                        f"sealed master-key backup {index:03d} was refused ({refused.code}); the "
                        f"database is rolled back, the services are not started"
                    ) from None
                except Exception as unexpected:  # noqa: BLE001 - named, never forwarded
                    raise MaintenanceError(
                        f"sealed master-key backup {index:03d} could not be restored "
                        f"({type(unexpected).__name__})"
                    ) from None
                restored += 1
            return restored

        return await rollback(
            conninfo=conninfo,
            passphrase=passphrase,
            services=ComposeServices(ns.project),
            restore_into=_pg_restore,
            reapply_state=_reapply_database_state,
            guard=_run_guard,
            restore_keys=restore_keys,
        )

    result = await _with_vault(settings, conninfo, work)
    print(
        f"rolled back to {result.restored_from}; the replaced database is kept as "
        f"{result.replaced_database} until you drop it",
        file=sys.stdout,
    )


async def _run_drill(ns: argparse.Namespace) -> None:
    settings = Settings()
    conninfo = oaf_admin._maint_conninfo(settings, prompt=not ns.no_prompt)
    passphrase = oaf_admin._backup_passphrase(prompt=not ns.no_prompt)
    service_conninfo = oaf_admin._vault_service_conninfo(settings, conninfo)
    if service_conninfo is None:
        raise oaf_admin.CommandRefused(
            "maintenance.vault_not_configured",
            "The drill opens the restored keys with M3's own login: "
            "set OAF_VAULT_SERVICE_PASSWORD_FILE.",
        )
    open_keys = m3_keys_opener(
        service_conninfo,
        rotation_period=timedelta(days=settings.master_key_rotation_days),
        retention=timedelta(days=settings.master_key_retention_days),
        grace=timedelta(hours=settings.master_key_grace_hours),
    )

    # The release the copy is read by is this one: the drill restores the install onto the
    # release it is already running, so what "still runs" means here is this release's catalogues.
    # Built before the backup, so a release this command cannot describe stops it with nothing
    # written -- and as a refusal with a line to read, not a traceback.
    try:
        release = platform_release(_from_version() or "this release")
    except (OSError, ValueError) as unreadable:
        # Absent, unreadable, not JSON, or not the descriptor shape: one refusal, because they
        # are one mistake. The type only -- a validation error quotes the file it refused.
        raise MaintenanceError(
            f"the release's engine descriptors could not be read "
            f"({type(unreadable).__name__}); OAF_ENGINES_DESCRIPTOR names a file this command "
            f"has to be able to read, or nothing at all"
        ) from None

    async def check_workflows(target_conninfo: str) -> WorkflowsChecked:
        """Design 6.15: every published workflow in the restored copy still runs.

        No test runner: a workflow test run needs an orchestrator attached to the copy, and the
        copy is a throwaway database on the install's own server. The tests are reported as not
        run -- counted and printed, never as passes.
        """
        return await check_published_workflows(target_conninfo, release)

    async def work(keys: Any, files: Any) -> Any:
        async def take_backup(out: Path) -> BackupResult:
            return await backup(out=out, conninfo=conninfo, vault=keys, files=files)

        return await restore_drill(
            out=ns.out,
            conninfo=conninfo,
            passphrase=passphrase,
            take_backup=take_backup,
            restore_into=_pg_restore,
            reapply_state=_reapply_database_state,
            guard=_run_guard,
            open_keys=open_keys,
            check_files=files_checker(),
            check_workflows=check_workflows,
        )

    result = await _with_vault(settings, conninfo, work)
    print(
        f"restore drill passed: {result.tables_compared} table(s) compared, "
        f"{len(result.changed_during_backup)} changed during the backup, "
        f"{result.keys_restored} master key(s) opened, "
        f"{result.files_verified} file(s) restored and decrypted, "
        f"{result.workflow_tests_passed} published workflow test(s) passed and "
        f"{result.workflow_tests_not_run} not run; {result.database} dropped",
        file=sys.stdout,
    )


def run(ns: argparse.Namespace) -> int:
    """Run one of the three. 0, 2 for a refusal, 1 for a failure (``oaf-admin``'s convention)."""
    runner = {"upgrade": _run_upgrade, "rollback": _run_rollback, "restore-drill": _run_drill}
    try:
        asyncio.run(runner[ns.command](ns))
    except (UpgradeRefused, RollbackRefused) as refused:
        print(oaf_admin.CommandRefused(refused.code, refused.detail).message(), file=sys.stderr)
        return 2
    except DrillFailed as failed:
        print(f"oaf-admin restore-drill: {len(failed.failures)} failure(s)", file=sys.stderr)
        for line in failed.failures:
            print(f"  {line}", file=sys.stderr)
        return 1
    except MaintenanceError as failed:
        login = password_refused(failed)
        if login is not None:
            print(oaf_admin.password_refused_text(ns.command, login), file=sys.stderr)
            return 1
        print(f"oaf-admin {ns.command}: {failed}", file=sys.stderr)
        return 1
    return 0
