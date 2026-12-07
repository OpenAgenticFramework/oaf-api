# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-sweeper``: the scheduled-job runner, a fourth entry point of the ``oaf-api`` image.

Owner decision D1 option A (OpenAgenticFramework#42): scheduled work runs under a login of its own,
``oaf_sweeper``, so bulk deletion stays away from the login every run touches. Started as::

    OAF_DATABASE_USER=oaf_sweeper OAF_DATABASE_PASSWORD_FILE=<dir>/oaf_sweeper.password oaf-sweeper

It refuses to start as any other role -- a deployment that reuses another service's login fails
here rather than running the schedules with that login's privileges -- and refuses a session whose
``current_user`` is not ``oaf_sweeper`` (a connection option such as ``-c role=…`` can make a login
act as another role). The session is checked each time the schedules take a connection, not once
at startup, so a database that is unreachable when the process starts, or that comes back after an
outage, is checked when it is reached. It needs no master key, no vault login and no service token:
everything it does is ``EXECUTE`` on the definers
:func:`oaf_api.scheduler.jobs.sweeper_schedules` names.

SIGTERM and SIGINT stop it: each schedule finishes the run it is in, and the process exits 0.
"""

import asyncio
import logging
import signal
import sys
from collections.abc import Sequence
from typing import Any

import psycopg
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.guard.manifest import SWEEPER
from oaf_api.db.login import login_engine
from oaf_api.scheduler.jobs import sweeper_schedules
from oaf_api.scheduler.loop import advisory_lock, run_forever
from oaf_api.settings import DatabaseSettingError, Settings

logger = logging.getLogger("oaf_api.scheduler")


class WrongLogin(Exception):
    """The process is configured, or connected, as a role other than ``oaf_sweeper``."""


def check_role(settings: Settings) -> str:
    """The conninfo to log in with, or ``WrongLogin`` when the configured role is not ours."""
    role = settings.database_role()
    if role != SWEEPER:
        raise WrongLogin(
            f"oaf-sweeper must log in as {SWEEPER!r}, not {role!r}: set "
            f"OAF_DATABASE_USER={SWEEPER} with that role's own password file"
        )
    return settings.database_conninfo()


def _refuse_another_role(current: object) -> None:
    if current != SWEEPER:
        raise WrongLogin(f"the database session acts as {current!r}, not {SWEEPER!r}")


def check_session(conninfo: str) -> None:
    """Refuse a session acting as another role, before any schedule starts. An unreachable
    database is not refused here: :func:`session_engine` checks each connection when it is made."""
    try:
        with psycopg.connect(conninfo, connect_timeout=5) as conn:
            row = conn.execute("SELECT current_user").fetchone()
    except (psycopg.Error, OSError) as exc:
        logger.warning(
            "database unreachable at startup (%s); runs fail until it is", type(exc).__name__
        )
        return
    _refuse_another_role(row[0] if row else None)


def session_engine(conninfo: str) -> AsyncEngine:
    """The schedules' engine: every checkout from its pool is refused unless the session acts as
    ``oaf_sweeper``. A new connection is checked when first handed out, and a pooled one each time
    it is reused, so the check holds after an outage, and after anything that changed the role
    on a pooled connection. A refused connection is invalidated by the pool, and the run fails as
    ``WrongLogin``."""
    engine = login_engine(conninfo)

    @event.listens_for(engine.sync_engine, "checkout")
    def _check(dbapi_connection: Any, _record: Any, _proxy: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("SELECT current_user")
            row = cursor.fetchone()
        finally:
            cursor.close()
        dbapi_connection.rollback()  # the job's transaction starts clean
        _refuse_another_role(row[0] if row else None)

    return engine


async def serve(conninfo: str) -> None:
    engine = session_engine(conninfo)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    try:
        schedules = sweeper_schedules(engine)
        logger.info(
            "oaf-sweeper running: %s",
            ", ".join(f"{s.name} every {s.every}" for s in schedules),
        )
        await run_forever(schedules, advisory_lock(engine), stop)
    finally:
        await engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    del argv  # no options: everything comes from the OAF_* settings
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        conninfo = check_role(Settings())
        check_session(conninfo)
    except (WrongLogin, DatabaseSettingError) as exc:
        print(f"oaf-sweeper: {exc}", file=sys.stderr)
        return 2
    asyncio.run(serve(conninfo))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
