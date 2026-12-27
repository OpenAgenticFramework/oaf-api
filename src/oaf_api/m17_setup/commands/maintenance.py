# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What ``upgrade``, ``rollback`` and ``restore-drill`` share (oaf-api#136, contract M17 2b).

Three things, each kept in one place so the three commands cannot disagree about them:

* **the run's ``maintenance_records`` row**, opened before the work and closed after it, written as
  ``oaf_maint`` (contract M17 section 2b). The engine has **no pool**: a pooled connection left
  idle on the live database is a session that blocks ``ALTER DATABASE … RENAME`` in ``rollback``
  and ``CREATE DATABASE … TEMPLATE`` wherever a copy is taken, and it would be this command's own;
* **database-level operations as ``oaf_maint``** -- create, drop, rename -- whose driver errors
  leave with their SQLSTATE only, because psycopg quotes its whole input connection string in
  some errors (the rule ``backup``, ``restore`` and ``upgrade-check`` already follow);
* **the install's services**, stopped and started through ``docker compose`` on the host. The
  commands run on the host as the operator (ADR 0010 point 7a, ruled on oaf-api#134), and on one
  machine the install *is* a compose project, so the project and its files are what they are given.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import psycopg
from oaf_kernel.db import maintenance_transaction
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from oaf_api.db.login import login_engine
from oaf_api.m17_setup.commands.first_boot import TOKEN_HASHES_MARKER
from oaf_api.m17_setup.commands.login_refused import LoginRefused, password_refused

__all__ = [
    "POSTGRES_DATA",
    "one_shots",
    "parse_ps",
    "readiness",
    "split_services",
    "database_names",
    "hold_lock",
    "sweep_abandoned",
    "ComposeServices",
    "Ownership",
    "create_owned",
    "MaintenanceError",
    "Record",
    "Services",
    "checksums",
    "connect",
    "create_database",
    "database_exists",
    "database_name",
    "drop_database",
    "guarded",
    "parse_token_hashes",
    "register_missing_tokens",
    "rename_database",
    "expected_tokens",
    "token_writer",
    "writer_tokens_root",
]


class MaintenanceError(Exception):
    """A step could not be completed. Carries no connection string and no password."""


def database_name(conninfo: str) -> str:
    """The database ``conninfo`` names. A command that renames or drops refuses an unnamed one."""
    name = conninfo_to_dict(conninfo).get("dbname")
    if not name:
        raise MaintenanceError("the maintenance connection names no database")
    return str(name)


def connect(conninfo: str, database: str | None = None) -> psycopg.Connection[Any]:
    target = conninfo if database is None else make_conninfo(conninfo, dbname=database)
    return psycopg.connect(target, autocommit=True)


def guarded(what: str, action: Callable[[], Any]) -> Any:
    """Run ``action``; a driver error leaves as ``MaintenanceError`` with its SQLSTATE only."""
    failure: str | None = None
    try:
        return action()
    except psycopg.Error as exc:
        failure = getattr(exc, "sqlstate", None) or type(exc).__name__
    if failure is not None:
        raise MaintenanceError(f"{what} failed ({failure})")
    return None  # pragma: no cover


def create_database(conninfo: str, name: str) -> None:
    """``CREATE DATABASE`` as the connected login, which then owns it (ADR 0010 point 7a)."""

    def run() -> None:
        with connect(conninfo) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))

    guarded(f"creating {name}", run)


class Ownership:
    """Whether this run created a database. Only a database it created is ever dropped by it: a
    name that already existed -- a collision, or a database somebody else made -- is not this
    run's to remove, however sure the name looks."""

    def __init__(self) -> None:
        self.created = False


async def create_owned(conninfo: str, name: str, owned: Ownership) -> None:
    """``CREATE DATABASE`` in a shielded worker that sets ``owned.created`` itself on success.

    A cancellation cannot land between the creation and the record of it: the worker sets the
    flag in the same thread, and a cancelled caller waits for the worker before unwinding, so its
    cleanup sees whether the database exists because of it. A creation that fails -- the name was
    taken -- leaves the flag down, and the cleanup leaves the database alone.
    """

    def run() -> None:
        create_database(conninfo, name)
        owned.created = True

    task = asyncio.ensure_future(asyncio.to_thread(run))
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        with contextlib.suppress(Exception):
            await task
        raise


#: How many times ``drop_database`` tries before it gives up, and the first pause between tries
#: (doubled after each): 0.25 + 0.5 + 1 + 2 + 4 seconds, under eight in all. Only a refusal to
#: signal a process attached to the copy (SQLSTATE 42501) is tried again: that is an autovacuum
#: worker, or another role's session, which the dropping login has no privileges over and must not
#: be given any (no ``pg_signal_backend``). Autovacuum leaves within moments once signalled.
DROP_ATTEMPTS = 6
DROP_BACKOFF = 0.25


def drop_database(
    conninfo: str,
    name: str,
    *,
    prefix: str,
    attempts: int = DROP_ATTEMPTS,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """``DROP DATABASE … WITH (FORCE)`` of a database this command made, and of nothing else.

    ``prefix`` is the only name shape the caller ever creates. A drop that took any name would be
    one mistyped variable away from the live database, so the shape is checked here, at the drop.

    ``WITH (FORCE)`` signals every session attached to the database, and Postgres refuses
    (42501) when one of them belongs to a role the login cannot signal: an autovacuum worker that
    picked up the freshly restored copy, typically. So the copy first stops taking connections
    (``ALLOW_CONNECTIONS false``, which its owner may set and which autovacuum respects outside
    wraparound), and a 42501 is retried a bounded number of times. Any other error, or a 42501 on
    the last attempt, leaves as ``MaintenanceError`` with its SQLSTATE only, as before.
    """
    if not name.startswith(prefix) or name == prefix:
        raise MaintenanceError(f"refusing to drop {name!r}: not a {prefix}* database")

    def close_doors() -> None:
        with connect(conninfo) as conn:
            conn.execute(
                sql.SQL("ALTER DATABASE {} WITH ALLOW_CONNECTIONS false").format(
                    sql.Identifier(name)
                )
            )

    def run() -> None:
        with connect(conninfo) as conn:
            conn.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )

    # Best effort: the copy may already be gone, and the drop below is what is checked.
    with contextlib.suppress(psycopg.Error):
        close_doors()

    failure = "not attempted"
    tried = 0
    for attempt in range(max(attempts, 1)):
        if attempt:
            sleep(DROP_BACKOFF * 2 ** (attempt - 1))
        tried += 1
        try:
            run()
            return
        except psycopg.errors.InsufficientPrivilege:
            failure = "42501"
        except psycopg.Error as exc:
            failure = getattr(exc, "sqlstate", None) or type(exc).__name__
            break
    # ``from None`` so neither this driver error nor one the caller is already handling (either can
    # quote the connection string) is chained onto it.
    after = f" after {tried} attempts" if tried > 1 else ""
    raise MaintenanceError(f"dropping {name} failed ({failure}){after}") from None


def database_exists(conninfo: str, name: str) -> bool:
    def run() -> bool:
        with connect(conninfo) as conn:
            row = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
            return row is not None

    result: bool = guarded(f"looking up {name}", run)
    return result


def rename_database(conninfo: str, *, via: str, old: str, new: str) -> None:
    """``ALTER DATABASE old RENAME TO new``, connected to ``via`` (never to ``old`` itself).

    Postgres refuses to rename a database anyone is connected to, the renaming session included,
    so the statement is sent from a third database. A session still attached to ``old`` -- a
    service that was not stopped -- fails it with SQLSTATE 55006, which is the answer wanted: the
    rename is not forced, because forcing it would cut off a writer mid-transaction.
    """

    def run() -> None:
        with connect(conninfo, via) as conn:
            conn.execute(
                sql.SQL("ALTER DATABASE {} RENAME TO {}").format(
                    sql.Identifier(old), sql.Identifier(new)
                )
            )

    guarded(f"renaming {old} to {new}", run)


def hold_lock(conninfo: str, namespace: str, name: str) -> psycopg.Connection[Any]:
    """A connection to the live database holding this run's advisory lock on ``name``.

    Taken **before** the database ``name`` is created and released (by closing the connection)
    only after it is dropped, so another run's ``sweep_abandoned`` can never take a copy in use for
    a leftover. A session lock: a run killed outright loses it with its connection, which is
    exactly when its copy becomes a leftover. The pattern oaf-api#135 uses for its scratch copies.
    """

    def run() -> psycopg.Connection[Any]:
        conn = connect(conninfo)
        try:
            conn.execute("SELECT pg_advisory_lock(hashtext(%s))", (namespace + name,))
        except BaseException:
            conn.close()
            raise
        return conn

    held: psycopg.Connection[Any] = guarded(f"locking the name {name}", run)
    return held


def sweep_abandoned(
    conninfo: str, *, prefix: str, pattern: re.Pattern[str], kind: str, report_key: str,
    namespace: str,
) -> dict[str, list[str]]:  # fmt: skip
    """Drop the copies **interrupted runs** left behind, and nothing else.

    A database is dropped only when every one of these holds, each checked here:

    * this login owns it, and its name is one this command generates (``pattern``);
    * a ``kind`` record names it under ``report_key`` -- so a run of this command made it;
    * this session can take the advisory lock that run held -- so no running run holds it;
    * nothing is connected to it, and the drop is **not** forced: a session that connects after
      the count makes the drop fail, and the copy is left in place and reported as in use.
    """

    def run() -> dict[str, list[str]]:
        dropped: list[str] = []
        in_use: list[str] = []
        with connect(conninfo) as conn:
            names = [
                str(r[0])
                for r in conn.execute(
                    "SELECT d.datname FROM pg_database d WHERE d.datname LIKE %s"
                    " AND d.datdba = (SELECT oid FROM pg_roles WHERE rolname = current_user)"
                    " AND d.datname <> current_database()"
                    " AND EXISTS (SELECT 1 FROM m17_setup.maintenance_records r"
                    "   WHERE r.kind = %s AND r.report ->> %s = d.datname)"
                    " ORDER BY d.datname",
                    (prefix.replace("_", r"\_") + "%", kind, report_key),
                ).fetchall()
            ]
            for name in names:
                if not pattern.fullmatch(name):
                    continue
                key = namespace + name
                row = conn.execute("SELECT pg_try_advisory_lock(hashtext(%s))", (key,)).fetchone()
                if not (row and row[0]):
                    in_use.append(name)
                    continue
                try:
                    busy = conn.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = %s", (name,)
                    ).fetchone()
                    if busy and busy[0]:
                        in_use.append(name)
                        continue
                    try:
                        conn.execute(
                            sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name))
                        )
                    except psycopg.Error:
                        in_use.append(name)
                        continue
                    dropped.append(name)
                finally:
                    conn.execute("SELECT pg_advisory_unlock(hashtext(%s))", (key,))
        return {"dropped": dropped, "in_use": in_use}

    result: dict[str, list[str]] = guarded(f"dropping abandoned {prefix}* databases", run)
    return result


def database_names(conninfo: str, names: Sequence[str]) -> set[str]:
    """Which of ``names`` exist right now: what a recovery decides from, never a flag."""

    def run() -> set[str]:
        with connect(conninfo) as conn:
            rows = conn.execute(
                "SELECT datname FROM pg_database WHERE datname = ANY(%s)", (list(names),)
            ).fetchall()
        return {str(r[0]) for r in rows}

    result: set[str] = guarded("looking up databases", run)
    return result


def checksums(conninfo: str, database: str | None = None) -> dict[str, str]:
    """``{schema.table: "<rows>:<md5 of the rows in a fixed order>"}`` for every table.

    Read as ``oaf_maint``, which holds ``BYPASSRLS`` (ADR 0010 point 7a) for exactly this reason: a
    reader under RLS would count no tenant rows, and a comparison of two empty answers is equal.
    The order is the rows' own text, so two databases holding the same rows give the same digest
    whatever their physical order.
    """

    def run() -> dict[str, str]:
        out: dict[str, str] = {}
        with connect(conninfo, database) as conn:
            tables = conn.execute(
                "SELECT n.nspname, c.relname FROM pg_class c"
                " JOIN pg_namespace n ON n.oid = c.relnamespace"
                " WHERE c.relkind IN ('r', 'p')"
                " AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
                " AND n.nspname NOT LIKE 'pg\\_%' ORDER BY 1, 2"
            ).fetchall()
            for schema, table in tables:
                row = conn.execute(
                    sql.SQL(
                        "SELECT count(*),"
                        " md5(coalesce(string_agg(t::text, chr(10) ORDER BY t::text), ''))"
                        " FROM {}.{} AS t"
                    ).format(sql.Identifier(schema), sql.Identifier(table))
                ).fetchone()
                assert row is not None
                out[f"{schema}.{table}"] = f"{row[0]}:{row[1]}"
        return out

    result: dict[str, str] = guarded("reading the tables", run)
    return result


# --- the run's maintenance record -----------------------------------------------------------------

_OPEN = text(
    "INSERT INTO m17_setup.maintenance_records (id, kind, from_version, to_version, started_at)"
    " VALUES (:id, :kind, :from_version, :to_version, :started_at)"
)
_PROGRESS = text(
    "UPDATE m17_setup.maintenance_records SET report = CAST(:report AS jsonb)"
    " WHERE id = :id AND finished_at IS NULL"
)
_CLOSE = text(
    "UPDATE m17_setup.maintenance_records"
    " SET finished_at = :finished_at, result = :result, report = CAST(:report AS jsonb)"
    " WHERE id = :id"
)
_INSERT_FINISHED = text(
    "INSERT INTO m17_setup.maintenance_records"
    " (id, kind, from_version, to_version, started_at, finished_at, result, report)"
    " VALUES (:id, :kind, :from_version, :to_version, :started_at, :finished_at, :result,"
    " CAST(:report AS jsonb))"
)


@dataclass
class Record:
    """One run's row. ``report`` is written while the row is open, so an interrupted run's row
    still says how far it got -- which is what ``rollback`` reads to find the backup an
    interrupted ``upgrade`` took."""

    kind: str
    from_version: str | None
    to_version: str | None
    started_at: datetime
    id: uuid.UUID
    report: dict[str, Any]

    @classmethod
    def new(
        cls, kind: str, started_at: datetime, from_version: str | None, to_version: str | None
    ) -> Record:
        return cls(kind, from_version, to_version, started_at, uuid.uuid4(), {})

    async def _write(self, conninfo: str, statement: Any, params: dict[str, object]) -> None:
        sqlstate: str | None = None
        refused: str | None = None
        engine = login_engine(conninfo, poolclass=NullPool)
        try:
            async with maintenance_transaction(engine) as conn:
                await conn.execute(statement, params)
        except DBAPIError as exc:
            sqlstate = getattr(exc.orig, "sqlstate", None) or "unknown"
            refused = password_refused(exc)
        finally:
            await engine.dispose()
        if refused is not None:
            raise LoginRefused(refused)
        if sqlstate is not None:
            raise MaintenanceError(
                f"a maintenance record could not be written (SQLSTATE {sqlstate})"
            )

    async def open(self, conninfo: str) -> None:
        await self._write(
            conninfo,
            _OPEN,
            {
                "id": self.id,
                "kind": self.kind,
                "from_version": self.from_version,
                "to_version": self.to_version,
                "started_at": self.started_at,
            },
        )

    async def progress(self, conninfo: str) -> None:
        await self._write(conninfo, _PROGRESS, {"id": self.id, "report": json.dumps(self.report)})

    async def close(self, conninfo: str, result: str, finished_at: datetime) -> None:
        await self._write(
            conninfo,
            _CLOSE,
            {
                "id": self.id,
                "finished_at": max(finished_at, self.started_at),
                "result": result,
                "report": json.dumps(self.report),
            },
        )

    async def insert_finished(self, conninfo: str, result: str, finished_at: datetime) -> None:
        """The whole row at once, into a database that did not exist when the run started."""
        await self._write(
            conninfo,
            _INSERT_FINISHED,
            {
                "id": self.id,
                "kind": self.kind,
                "from_version": self.from_version,
                "to_version": self.to_version,
                "started_at": self.started_at,
                "finished_at": max(finished_at, self.started_at),
                "result": result,
                "report": json.dumps(self.report),
            },
        )


# --- the install's services ----------------------------------------------------------------------

#: Where the database service keeps its data: how it is told from ``secrets-init``, which runs the
#: same image and holds no data directory.
POSTGRES_DATA = "/var/lib/postgresql/data"


class Services(Protocol):
    """The install's services, as ``upgrade`` and ``rollback`` stop and start them."""

    async def stop(self, files: Sequence[Path]) -> list[str]:
        """Stop every service but the database; return the names stopped."""
        ...

    async def start(self, files: Sequence[Path]) -> None:
        """Bring the install up from ``files``. The migrate step runs on start (ADR 0010 4)."""
        ...

    async def images(self, files: Sequence[Path]) -> dict[str, str]:
        """``{service: image reference}`` of the resolved compose ``files``."""
        ...

    async def image_id(self, ref: str) -> str | None:
        """The local image id ``ref`` resolves to, pulling it if absent; ``None`` if it cannot."""
        ...

    async def database_services(self, files: Sequence[Path]) -> list[str]:
        """The service(s) running the database, from the resolved compose ``files``."""
        ...

    async def wait_ready(self, files: Sequence[Path]) -> None:
        """Return once the install started from ``files`` is up: every one-shot step (the migrate
        steps) exited 0 and every long-running service is running, and healthy where it has a
        healthcheck. Raise ``MaintenanceError`` naming what failed, or on the deadline."""
        ...

    async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]:
        """``{service: sha256 of its token}`` for every token volume the release started from
        ``files`` mounts, read inside its first-boot service. Never a token (oaf-api#439)."""
        ...

    async def expected_tokens(self, files: Sequence[Path]) -> set[str]:
        """Every service token the release started from ``files`` declares a volume for, read
        from the compose file and not from the writer, so a writer that cannot be found or read
        cannot shrink the set ``upgrade`` checks the hashes against."""
        ...


@dataclass(frozen=True)
class ComposeServices:
    """``docker compose`` on the host, for one project.

    **The database is never stopped.** ``upgrade`` backs it up and ``rollback`` restores into it
    while the application services are down, so "stop the services" means every service of the
    project except the one that runs Postgres -- discovered from the resolved compose file (a
    ``postgres`` image holding the data directory), never named here, since the service names are
    the glue generator's. Every argument is an argv element; nothing goes through a shell.
    """

    project: str
    timeout: float = 1800.0
    #: How long ``wait_ready`` waits for the migrate steps and the services after ``up``.
    ready_timeout: float = 1800.0
    poll_seconds: float = 2.0

    def base(self, files: Sequence[Path]) -> list[str]:
        if not files:
            raise MaintenanceError("no compose file was named")
        argv = ["docker", "compose", "--project-name", self.project]
        for f in files:
            argv += ["--file", str(f)]
        return argv

    async def _run(self, argv: list[str], what: str) -> str:
        process = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        out, err = await asyncio.wait_for(process.communicate(), timeout=self.timeout)
        if process.returncode != 0:
            # Compose's stderr is about services and files; the database credential is never in
            # its environment or arguments, so there is nothing of it to leak here.
            raise MaintenanceError(
                f"`docker compose {what}` exited {process.returncode}: "
                f"{err.decode(errors='replace')[-500:]}"
            )
        return out.decode(errors="replace")

    async def services(self, files: Sequence[Path]) -> tuple[list[str], list[str]]:
        """``(database services, every other service)`` of the resolved compose file."""
        argv = [*self.base(files), "config", "--format", "json"]
        config = json.loads(await self._run(argv, "config"))
        return split_services(config)

    async def images(self, files: Sequence[Path]) -> dict[str, str]:
        argv = [*self.base(files), "config", "--format", "json"]
        config = json.loads(await self._run(argv, "config"))
        services = config.get("services") or {}
        return {
            name: str(body.get("image", ""))
            for name, body in services.items()
            if isinstance(body, dict)
        }

    async def image_id(self, ref: str) -> str | None:
        for argv in (
            ["docker", "image", "inspect", "--format", "{{.Id}}", ref],
            ["docker", "pull", "--quiet", ref],
            ["docker", "image", "inspect", "--format", "{{.Id}}", ref],
        ):
            process = await asyncio.create_subprocess_exec(
                *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            out, _ = await asyncio.wait_for(process.communicate(), timeout=self.timeout)
            if process.returncode == 0 and argv[1] == "image":
                return out.decode().strip() or None
            if process.returncode != 0 and argv[1] == "pull":
                return None
        return None

    async def database_services(self, files: Sequence[Path]) -> list[str]:
        database, _ = await self.services(files)
        return database

    async def wait_ready(self, files: Sequence[Path]) -> None:
        argv = [*self.base(files), "config", "--format", "json"]
        config = json.loads(await self._run(argv, "config"))
        deadline = time.monotonic() + self.ready_timeout
        while True:
            out = await self._run([*self.base(files), "ps", "--all", "--format", "json"], "ps")
            done, failures, waiting = readiness(config, parse_ps(out))
            if failures:
                raise MaintenanceError("the install did not come up: " + "; ".join(failures))
            if done:
                return
            if time.monotonic() > deadline:
                raise MaintenanceError(
                    f"the install was not up after {int(self.ready_timeout)} s: still waiting "
                    f"for {waiting}"
                )
            await asyncio.sleep(self.poll_seconds)

    async def _config(self, files: Sequence[Path]) -> dict[str, Any]:
        argv = [*self.base(files), "config", "--format", "json"]
        config: dict[str, Any] = json.loads(await self._run(argv, "config"))
        return config

    async def expected_tokens(self, files: Sequence[Path]) -> set[str]:
        return expected_tokens(await self._config(files))

    async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]:
        config = await self._config(files)
        writer = token_writer(config)
        if writer is None:
            if expected_tokens(config):
                raise MaintenanceError(
                    "the new release declares service-token volumes "
                    f"{sorted(expected_tokens(config))} and no first-boot service to read them in"
                )
            return {}
        # The writer's own container: its volumes, its user, its image, and the tokens root it is
        # configured with. ``--no-deps`` so nothing else starts; ``-T`` because nothing reads a
        # terminal. Only hashes come back.
        root = writer_tokens_root(config["services"][writer])
        out = await self._run(
            [
                *self.base(files),
                "run", "--rm", "--no-deps", "-T", "--entrypoint", "oaf-admin",
                writer, "token-hashes", "--tokens-root", root,
            ],
            "run token-hashes",
        )  # fmt: skip
        return parse_token_hashes(out)

    async def run_first_boot(self, files: Sequence[Path]) -> None:
        """The token writer's own command, once, in its own container (``restore``, oaf-api#593).

        ``--no-deps``: a restore holds every module's migrate lock, so a migrate step started here
        would wait on it. The database is already up -- the restore is connected to it."""
        config = await self._config(files)
        writer = token_writer(config)
        if writer is None:
            if expected_tokens(config):
                raise MaintenanceError(
                    "the install declares service-token volumes "
                    f"{sorted(expected_tokens(config))} and no first-boot service to write them"
                )
            return
        await self._run(
            [*self.base(files), "run", "--rm", "--no-deps", "-T", writer], "run first-boot"
        )

    async def stop(self, files: Sequence[Path]) -> list[str]:
        _, others = await self.services(files)
        if others:
            await self._run([*self.base(files), "stop", *others], "stop")
        return others

    async def network_ipam(self, name: str) -> list[dict[str, Any]] | None:
        """``docker network inspect``'s ``IPAM.Config`` for ``name``; ``None`` when no network of
        that name exists. Any other failure is a ``MaintenanceError``: a network whose settings
        could not be read is never taken to match."""
        process = await asyncio.create_subprocess_exec(
            "docker", "network", "inspect", name,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )  # fmt: skip
        out, err = await asyncio.wait_for(process.communicate(), timeout=self.timeout)
        if process.returncode != 0:
            if b"not found" in err.lower() or b"no such network" in err.lower():
                return None
            raise MaintenanceError(
                f"`docker network inspect {name}` exited {process.returncode}: "
                f"{err.decode(errors='replace')[-300:]}"
            )
        return parse_network_ipam(name, out.decode(errors="replace"))

    async def live_ipam(self, config: dict[str, Any]) -> dict[str, list[dict[str, Any]] | None]:
        """The live ``IPAM.Config`` of every network the resolved file gives address settings."""
        live: dict[str, list[dict[str, Any]] | None] = {}
        for name in addressed_networks(config):
            live[name] = await self.network_ipam(name)
        return live

    async def start(self, files: Sequence[Path]) -> None:
        """``up --detach`` from ``files`` -- after moving any network whose address settings those
        files change (oaf-api#450).

        Docker fixes a network's address settings when it creates it, so a file that declares
        other settings (glue#326 gave ``internal`` an ``ip_range``) makes Compose remove and
        recreate that network on ``up``. With the database still running -- which ``upgrade``'s
        restart after a failed backup and ``rollback`` both leave it -- Compose reconnects it to
        the recreated network **without its service name**, and nothing on the network reaches
        it. So when the settings differ, the install is first taken down (this project's
        containers and networks; never a volume), the database alone is started from ``files``
        so the network is recreated with nothing on it, and only then does ``up`` run. When the
        settings match, nothing is taken down. glue#330 does the same in the release gate.
        """
        config = await self._config(files)
        moved = networks_to_move(config, await self.live_ipam(config))
        if moved:
            database, _ = split_services(config)
            # `down` without `-v`: containers and networks of this project only; every volume
            # (the database, the keys, the tokens) stays as it was.
            await self._run([*self.base(files), "down", "--remove-orphans"], "down")
            await self._run(
                [*self.base(files), "up", "--detach", "--no-deps", "--wait", *database],
                "up the database",
            )
            still = networks_to_move(config, await self.live_ipam(config))
            if still:
                raise MaintenanceError(
                    f"{still} still has other address settings than {[str(f) for f in files]} "
                    "after the install was taken down; nothing else was started"
                )
        await self._run([*self.base(files), "up", "--detach"], "up")


def parse_network_ipam(name: str, out: str) -> list[dict[str, Any]]:
    """``IPAM.Config`` from ``docker network inspect <name>``'s answer, read strictly.

    The answer must be a list holding exactly one network, whose ``IPAM.Config`` is a non-empty
    list of objects, each with a string ``Subnet`` and, if present, a string ``IPRange``.
    Anything else -- null, an object, an empty list, two networks, a malformed entry -- is a
    ``MaintenanceError``: settings that could not be read are never taken as "no settings", which
    would make ``start`` take the install down when it should refuse (oaf-api#450)."""

    def unreadable(why: str) -> MaintenanceError:
        return MaintenanceError(
            f"cannot read the live settings of network {name}: {why}; nothing was taken down"
        )

    try:
        found = json.loads(out)
    except ValueError:
        raise unreadable("`docker network inspect` did not answer JSON") from None
    if not isinstance(found, list) or len(found) != 1 or not isinstance(found[0], dict):
        raise unreadable("the answer is not exactly one network")
    ipam = found[0].get("IPAM")
    config = ipam.get("Config") if isinstance(ipam, dict) else None
    if not isinstance(config, list) or not config:
        raise unreadable("it has no IPAM.Config list")
    for entry in config:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("Subnet"), str)
            or not entry["Subnet"]
            or not isinstance(entry.get("IPRange", ""), str)
        ):
            raise unreadable(f"malformed IPAM.Config entry {str(entry)[:120]}")
    return [dict(entry) for entry in config]


def addressed_networks(config: dict[str, Any]) -> list[str]:
    """The Docker names of the networks a resolved compose file creates (not external ones) with
    address settings of its own: the only ones ``networks_to_move`` compares."""
    names = []
    for key, body in sorted((config.get("networks") or {}).items()):
        body = body if isinstance(body, dict) else {}
        if not body.get("external") and (body.get("ipam") or {}).get("config"):
            names.append(str(body.get("name") or key))
    return names


def networks_to_move(
    config: dict[str, Any], live: dict[str, list[dict[str, Any]] | None]
) -> list[str]:
    """The networks of a resolved compose file whose address settings differ from the network of
    the same name that exists now (oaf-api#450, the same comparison as glue#330's gate).

    ``live`` maps a network's name to its ``docker network inspect`` ``IPAM.Config``, or ``None``
    when it does not exist (Compose creates it fresh: nothing to move). Only ``subnet`` and
    ``ip_range`` are compared: the gateway Docker picks is not part of the file, and a network the
    file gives no address settings is left to Compose."""
    moved = []
    for key, body in sorted((config.get("networks") or {}).items()):
        body = body if isinstance(body, dict) else {}
        if body.get("external"):
            continue
        name = str(body.get("name") or key)
        want = {
            (str(c.get("subnet") or ""), str(c.get("ip_range") or ""))
            for c in ((body.get("ipam") or {}).get("config") or [])
            if isinstance(c, dict)
        }
        have = live.get(name)
        if not want or have is None:
            continue
        if want != {(str(c.get("Subnet") or ""), str(c.get("IPRange") or "")) for c in have}:
            moved.append(name)
    return moved


#: The images a database service runs, by repository: Postgres itself, pgvector's build of it, and
#: our own build of that, which the release pins since OpenAgenticFramework#197. Matched on the
#: whole repository path after any registry, never a prefix, so ``postgres-exporter`` or
#: ``pgvector/pgvector-tools`` is not the database.
DATABASE_IMAGES = frozenset(
    {"postgres", "library/postgres", "pgvector/pgvector", "openagenticframework/oaf-postgres"}
)
#: Their last path components. An image with one of these under any other path, such as a mirror's
#: ``host/project/postgres``, may be the database or somebody else's build: refused, not guessed.
_DATABASE_NAMES = frozenset(name.rpartition("/")[2] for name in DATABASE_IMAGES)


def image_repository(image: str) -> str:
    """``image`` without its digest, tag and registry host: ``pgvector/pgvector`` from
    ``registry.local:5000/pgvector/pgvector:0.8.0-pg16@sha256:...``."""
    name = image.split("@", 1)[0]
    head, _, last = name.rpartition("/")
    last = last.split(":", 1)[0]
    parts = [*(head.split("/") if head else []), last]
    # A first component with a dot or a port, or `localhost`, is a registry host (Docker's rule).
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    return "/".join(parts)


def split_services(config: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The database service and the rest, from ``docker compose config --format json``.

    Exactly one database service, or a refusal: stopping "everything but the database" with the
    database misidentified stops the database too, and a backup taken next would find nothing.
    """
    services = config.get("services")
    if not isinstance(services, dict) or not services:
        raise MaintenanceError("the resolved compose file declares no services")
    holds_data = {
        name: str(body.get("image", ""))
        for name, body in sorted(services.items())
        if isinstance(body, dict)
        and any(
            isinstance(mount, dict) and mount.get("target") == POSTGRES_DATA
            for mount in body.get("volumes") or []
        )
    }
    database = [n for n, image in holds_data.items() if image_repository(image) in DATABASE_IMAGES]
    unsure = [
        f"{name} ({image})"
        for name, image in holds_data.items()
        if name not in database and image_repository(image).rpartition("/")[2] in _DATABASE_NAMES
    ]
    if unsure:
        raise MaintenanceError(
            f"cannot tell whether {', '.join(unsure)} is the install's database: it has the "
            "name of a database image under an unknown path, and nothing is stopped on a guess. "
            f"Name the image by one of {', '.join(sorted(DATABASE_IMAGES))}, directly after the "
            "registry host if there is one"
        )
    if len(database) != 1:
        found = ", ".join(f"{name} ({holds_data[name]})" for name in database) or "none"
        raise MaintenanceError(f"expected one database service, the compose file has {found}")
    return database, sorted(n for n in services if n not in database)


#: How the first-boot service is recognised, by role: its compose service name, a label naming the
#: role, or a command that runs ``oaf-admin first-boot`` with any flags. Never by an exact argv: a
#: release that passes ``--tokens-root`` or ``--secrets-dir`` is still the same writer.
FIRST_BOOT_SERVICE = "first-boot"
ROLE_LABEL = "org.openagenticframework.role"
WRITER_ROLE = "token-writer"
FIRST_BOOT_COMMAND = ["oaf-admin", "first-boot"]
#: ``first-boot``'s default, which the writer's own ``--tokens-root`` overrides.
DEFAULT_TOKENS_ROOT = "/run/oaf/tokens"
#: The compose-level name of one service's token volume (the glue generator's ``_token_volume``).
TOKEN_VOLUME_PREFIX = "oaf-token-"
_HASH = re.compile(r"[0-9a-f]{64}")
_SERVICE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,62}")


def _argv(value: Any) -> list[str]:
    if isinstance(value, str):
        return value.split()
    return [str(v) for v in value] if isinstance(value, list) else []


def _is_writer(name: str, body: dict[str, Any]) -> bool:
    labels = body.get("labels")
    if isinstance(labels, dict) and labels.get(ROLE_LABEL) == WRITER_ROLE:
        return True
    if isinstance(labels, list) and f"{ROLE_LABEL}={WRITER_ROLE}" in labels:
        return True
    command = _argv(body.get("entrypoint")) + _argv(body.get("command"))
    runs_first_boot = any(
        command[i : i + 2] == FIRST_BOOT_COMMAND for i in range(max(len(command) - 1, 0))
    )
    return name == FIRST_BOOT_SERVICE or runs_first_boot


def token_writer(config: dict[str, Any]) -> str | None:
    """The service that writes the install's service tokens, recognised by role (see above).

    ``None`` when the release has none; more than one is a refusal, since which one's mounts are
    the release's token volumes would be a guess."""
    services = config.get("services") or {}
    found = sorted(
        str(name)
        for name, body in services.items()
        if isinstance(body, dict) and _is_writer(str(name), body)
    )
    if len(found) > 1:
        raise MaintenanceError(f"more than one service is the token writer: {found}")
    return found[0] if found else None


def writer_tokens_root(body: dict[str, Any]) -> str:
    """The tokens root the writer is configured with: its ``--tokens-root`` (either spelling), or
    ``first-boot``'s default. ``--secrets-dir`` needs no honouring here: reading a token's hash
    touches no password file."""
    command = _argv(body.get("command"))
    for i, arg in enumerate(command):
        if arg == "--tokens-root" and i + 1 < len(command):
            return command[i + 1]
        if arg.startswith("--tokens-root="):
            return arg.split("=", 1)[1]
    return DEFAULT_TOKENS_ROOT


def expected_tokens(config: dict[str, Any]) -> set[str]:
    """Every service token the release declares a volume for (``oaf-token-<service>``), as a
    top-level volume or as any service's mount source. Read from the whole file, so a writer that
    is missing or misread cannot make the set smaller."""
    found: set[str] = set()
    volumes = config.get("volumes")
    if isinstance(volumes, dict):
        found.update(str(k) for k in volumes)
    for body in (config.get("services") or {}).values():
        for mount in (body.get("volumes") or []) if isinstance(body, dict) else []:
            if isinstance(mount, dict) and isinstance(mount.get("source"), str):
                found.add(mount["source"])
    return {
        name[len(TOKEN_VOLUME_PREFIX) :]
        for name in found
        if name.startswith(TOKEN_VOLUME_PREFIX) and len(name) > len(TOKEN_VOLUME_PREFIX)
    }


def parse_token_hashes(out: str) -> dict[str, str]:
    """``oaf-admin token-hashes``' answer, from whatever else the run printed.

    A mounted token volume with no file in it is a failure: first boot ran before this (every
    service waits on it), so an empty one is a token the service it belongs to cannot read, and
    registering the others would report an upgrade as finished that has a service without one.
    """
    lines = [line for line in out.splitlines() if line.startswith(TOKEN_HASHES_MARKER)]
    if not lines:
        raise MaintenanceError("`oaf-admin token-hashes` printed no answer")
    try:
        answer = json.loads(lines[-1][len(TOKEN_HASHES_MARKER) :])
    except ValueError:
        raise MaintenanceError("`oaf-admin token-hashes` printed an unreadable answer") from None
    hashes = answer.get("hashes") if isinstance(answer, dict) else None
    missing = answer.get("missing") if isinstance(answer, dict) else None
    if not isinstance(hashes, dict) or not isinstance(missing, list):
        raise MaintenanceError("`oaf-admin token-hashes` printed an unreadable answer")
    if missing:
        raise MaintenanceError(
            f"these token volumes hold no token after first boot ran: {sorted(map(str, missing))}"
        )
    for service, token_hash in hashes.items():
        if not (
            isinstance(service, str)
            and _SERVICE_NAME.fullmatch(service)
            and isinstance(token_hash, str)
            and _HASH.fullmatch(token_hash)
        ):
            raise MaintenanceError("`oaf-admin token-hashes` printed an unreadable answer")
    return {str(k): str(v) for k, v in hashes.items()}


_UPGRADE_REGISTER = "SELECT oaf.upgrade_register_service(%s, %s)"


def register_missing_tokens(conninfo: str, hashes: dict[str, str]) -> dict[str, list[str]]:
    """Register, as ``oaf_maint``, each token whose service has no identity yet (oaf-api#439).

    ``oaf.upgrade_register_service`` decides under M1's table lock and answers ``registered``,
    ``already_registered`` (so a second run is a no-op) or ``kept``: the service holds another
    hash, and an existing identity is never replaced here -- that is a rotation, and the operator's.
    One statement per service, each its own transaction. Answers ``{answer: [service, ...]}``.
    """

    outcome: dict[str, list[str]] = {"registered": [], "already_registered": [], "kept": []}
    if not hashes:
        return outcome  # a release with no token volume: nothing to ask the database

    def run() -> dict[str, list[str]]:
        with connect(conninfo) as conn:
            for service in sorted(hashes):
                row = conn.execute(_UPGRADE_REGISTER, (service, hashes[service])).fetchone()
                answer = str(row[0]) if row is not None else "none"
                outcome.setdefault(answer, []).append(service)
        return outcome

    result: dict[str, list[str]] = guarded("registering the new release's service tokens", run)
    return result


def one_shots(config: dict[str, Any]) -> set[str]:
    """The services the install runs to completion: those another service waits on with
    ``condition: service_completed_successfully`` (the migrate steps, ADR 0010 point 4). Read from
    the compose file's own declarations, never from a name."""
    found: set[str] = set()
    for body in (config.get("services") or {}).values():
        depends = body.get("depends_on") if isinstance(body, dict) else None
        if isinstance(depends, dict):
            for name, rule in depends.items():
                if isinstance(rule, dict) and rule.get("condition") == (
                    "service_completed_successfully"
                ):
                    found.add(str(name))
    return found


def parse_ps(out: str) -> list[dict[str, Any]]:
    """``docker compose ps --format json``: one array, or one object per line by version."""
    text_out = out.strip()
    if not text_out:
        return []
    if text_out.startswith("["):
        rows = json.loads(text_out)
    else:
        rows = [json.loads(line) for line in text_out.splitlines() if line.strip()]
    return [r for r in rows if isinstance(r, dict)]


def readiness(
    config: dict[str, Any], rows: list[dict[str, Any]]
) -> tuple[bool, list[str], list[str]]:
    """``(up, failures, still waiting)`` for the install ``config`` describes, from ``ps`` rows.

    A one-shot is done when its container exited 0 and failed when it exited anything else. A
    service with no ``always``/``unless-stopped`` restart that exited 0 also ran to completion. A
    long-running service is done when running and, if it has a healthcheck, healthy; it has failed
    when it exited or is unhealthy. A service with no container yet is still waiting -- never done.
    """
    services = config.get("services") or {}
    shots = one_shots(config)
    by_service: dict[str, dict[str, Any]] = {}
    for each in rows:
        by_service[str(each.get("Service", ""))] = each
    failures: list[str] = []
    waiting: list[str] = []
    for name in sorted(services):
        row = by_service.get(name)
        if row is None:
            waiting.append(name)
            continue
        state = str(row.get("State", "")).lower()
        code = row.get("ExitCode")
        health = str(row.get("Health", "") or "").lower()
        if name in shots:
            if state == "exited":
                if code not in (0, "0"):
                    failures.append(f"{name} exited {code}")
            else:
                waiting.append(name)
            continue
        found = services.get(name)
        body: dict[str, Any] = found if isinstance(found, dict) else {}
        restart = str(body.get("restart", "no"))
        if state == "exited" and code in (0, "0") and restart not in ("always", "unless-stopped"):
            continue  # a step that ran to completion without being declared a dependency
        if state in ("exited", "dead"):
            failures.append(f"{name} {state} ({code})")
        elif health == "unhealthy":
            failures.append(f"{name} unhealthy")
        elif state != "running" or (health and health != "healthy"):
            waiting.append(name)
    return (not failures and not waiting), failures, waiting
