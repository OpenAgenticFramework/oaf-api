# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin backup`` on a disposable install, driven from the host (oaf-api#333, #134).

**Where these run, and why it is the host.** ``backup`` and ``restore`` take ``oaf_maint``, which
the operator holds and no service can reach (ADR 0010 point 7a, ruled on oaf-api#134: *"outside
every service's reach"*). So the command here is ``oaf-admin`` run **as a process on the host**,
with the operator's credential in an environment variable of that one command -- exactly the
shape 7a describes -- against the install ``docker compose up`` brought up, unedited.

**What the harness in ``conftest.py`` supplies, each discovered from the resolved compose file:**

* the database service and its address on the install's network (it publishes no port: it is on
  an ``internal: true`` network, and the host reaches it through that network's gateway);
* ``oaf_vault_service``'s password, out of the secrets volume, because ``m03_vault``'s
  ``master_key_status`` is ``EXECUTE`` to ``{oaf_app, oaf_vault_service}`` and **not**
  ``oaf_maint`` -- the command takes two logins by design (oaf-api#134);
* the master-key volume, copied into a host directory, which is what ``OAF_MASTER_KEY_DIR``
  names for a process on the host -- see *The one step that is not the operator's* below;
* ``oaf_maint``'s password, from bootstrap's output, the only place it ever exists.

**``pg_dump`` is the install's own.** ``backup`` runs ``pg_dump`` from ``PATH``, as an operator's
``postgresql-client`` would provide. The runner has none and cannot install one, so ``PATH`` gets a
two-line stand-in that runs the binary from the database service's **pinned image** -- the same
major version as the server by construction, which a host package would only be by luck. The
password reaches it on stdin, never as an argument or a ``docker run -e`` value: the same rule
``pg_env`` holds the command itself to.

**The state the backup is taken of is planted with M3's own code**, under the logins M3's
definers admit: a first master key through ``create_initial_master_key`` and its sealed backup
through ``export_sealed_backup`` and ``confirm_backup``, both under an operator session planted the
way ``tests/m03/harness.py`` plants one. A second key for the retention test is activated the way
that harness does too, because the rotation that would produce it is oaf-api#119's.

**The one step that is not the operator's: the master-key directory is a copy.** The real
volume is ``/var/lib/docker/volumes/<project>_oaf-master-keys/_data``, and on Linux that path is
readable by root only: measured on the runner, a user in the ``docker`` group gets ``Permission
denied`` on ``/var/lib/docker/volumes`` itself. The operator guide (glue repository,
``docs/operations/backup-restore.md``) names the volume and documents no route to it for
``oaf-admin``. So the command reads a copy, made by a one-shot helper container that mounts the
volume **read-only** (``Install.pull_volume``), taken **immediately before each command run** and
never reused across two runs. What that leaves unproven is narrow and stated: that the command
works when ``OAF_MASTER_KEY_DIR`` is the volume's own directory, as a root operator would point
it. Everything the command decides -- what it reads from that directory and what it writes -- is
measured against bytes that were in the real volume a moment earlier.

**Plaintext stays out of anything pytest keeps.** The copied key files and the service login's
password are plaintext, and pytest retains ``tmp_path`` after the run. So every operator file --
the copies, the seeded keys, the stand-ins, the set the backup writes -- lives in one ``0700``
directory from ``tempfile.mkdtemp``, which the ``operator_dir`` fixture (``conftest.py``) deletes
on the way out and then checks is gone -- and
``test_backup_restore.py::test_the_operator_workspace_is_removed_even_when_the_test_fails`` fails if
that removal is ever taken out.

**The restore tests follow the procedure ruled on oaf-api#134**: the install that was backed up is
torn down with its volumes, a database-only install is brought up in its place (the database, its
secrets and bootstrap -- no migrate step), ``oaf-admin restore`` runs from the host, the restored
master keys are put on the new install's volume through the same one-shot helper, and the install
is then started normally. One install at a time: the generated compose file fixes its subnets.

**Nothing secret reaches an argument or an assertion message.** Messages name counts, key ids
(public by contract) and paths; stderr quoted is ``oaf-admin``'s, which carries neither the
credential nor the passphrase by construction (``BackupError``).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import psycopg
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.ids import new_id, to_uuid
from psycopg import sql
from psycopg.conninfo import make_conninfo
from pydantic import SecretStr

from oaf_api.db.login import login_engine
from oaf_api.m03_vault.lifecycle import MasterKeys, key_check, unseal_backup
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m03_vault.vault import PostgresVault
from oaf_api.m17_setup.commands.backup import DUMP_NAME, KEYS_DIR, MANIFEST_NAME
from tests.commands.conftest import Install

pytestmark = pytest.mark.install

#: The service whose environment says where M3's inputs are. Found, not named: the one service
#: that declares both, and every such service must agree (``api`` and ``api-internal`` today).
VAULT_ENV = ("OAF_MASTER_KEY_DIR", "OAF_VAULT_SERVICE_PASSWORD_FILE")
#: R, set explicitly on every run so the test does not depend on a default moving.
RETENTION_DAYS = 35


def _compose_args(install: Install) -> list[str]:
    """The install's compose project and file: ``restore`` runs first boot in it (oaf-api#593)."""
    return ["--project", install.project, "--compose", str(install.compose_file)]


def fresh_keys(install: Install, operator: Operator, name: str) -> Path:
    """A copy of the master-key volume, taken now, for exactly one command run.

    Never reused: a second run against an earlier copy would be reading a volume that no longer
    exists, which is the gap this function keeps as small as it can be made.
    """
    keys = operator.root / name
    install.pull_volume(operator.keys_volume, keys)
    return keys


def _env(body: dict[str, object]) -> dict[str, str]:
    raw = body.get("environment") or {}
    assert isinstance(raw, dict), "a service environment the harness cannot read"
    return {str(k): str(v) for k, v in raw.items()}


@dataclass
class Operator:
    """The operator's position on the host: the install's inputs, found once, and a shell."""

    install: Install
    root: Path
    passphrase: SecretStr = field(default_factory=lambda: SecretStr(secrets.token_urlsafe(24)))
    audit: list[AuditEntry] = field(default_factory=list)
    #: The private directory under ``root``. A restore test has two operators -- one per install,
    #: before and after -- and both must live under the one ``root`` the stand-ins mount, so the
    #: set the first writes is readable by the second's ``pg_restore``.
    name: str = "operator"

    def __post_init__(self) -> None:
        install = self.install
        services = install.config().get("services")
        assert isinstance(services, dict)
        vault = sorted(
            name
            for name, body in services.items()
            if isinstance(body, dict) and all(k in _env(body) for k in VAULT_ENV)
        )
        assert vault, f"no service declares {VAULT_ENV}, so there is no master-key volume to read"
        envs = [_env(install.service_body(name)) for name in vault]
        facts = {
            (
                e["OAF_MASTER_KEY_DIR"],
                e["OAF_VAULT_SERVICE_PASSWORD_FILE"],
                e.get("OAF_DATABASE_NAME"),
                e.get("OAF_DATABASE_PORT"),
            )
            for e in envs
        }
        assert len(facts) == 1, f"the vault services {vault} disagree about M3's inputs: {facts}"
        key_dir, vault_pw, dbname, port = facts.pop()
        assert dbname and port, f"{vault[0]} names no database or port"
        self.dbname = str(dbname)
        self.port = str(port)
        self.keys_volume, rel = install.volume_behind(vault[0], key_dir)
        assert rel == "", f"{vault[0]} mounts part of a volume at {key_dir}, not a whole one"
        secrets_volume, pw_rel = install.volume_behind(vault[0], vault_pw)

        db = install.postgres_service()
        self.host = install.address(db)
        self.pg_image = str(install.service_body(db)["image"])
        su_volume, su_rel = install.volume_behind(
            db, _env(install.service_body(db))["POSTGRES_PASSWORD_FILE"]
        )

        # `root` is the `operator_dir` fixture's 0700 directory, removed after the test: the
        # stand-ins mount it, so every path the command is given -- the set it writes, the dump it
        # reads -- must be under it, and nothing plaintext lands in pytest's retained tmp_path.
        private = self.root / self.name
        private.mkdir(mode=0o700)
        # TMPDIR for the command: `restore` writes its two list files there, and the stand-in
        # `pg_restore` sees only what is under `root`.
        self.tmp = private / "tmp"
        self.tmp.mkdir(mode=0o700)
        # The service login's password as a file, mode 0600, which is how Settings takes it
        # (`OAF_VAULT_SERVICE_PASSWORD_FILE`). Its own value never leaves this directory.
        self.vault_pw_file = private / "vault-service.password"
        self.vault_pw_file.touch(mode=0o600)
        self.vault_pw_file.write_bytes(install.read_volume_file(secrets_volume, pw_rel))
        self._app_pw = install.read_volume_file(secrets_volume, "oaf_app.password").decode()
        self._notify_pw = install.read_volume_file(secrets_volume, "oaf_notify.password").decode()
        self._su_pw = install.read_volume_file(su_volume, su_rel).decode()
        self._maint_pw = install.maint_password()
        self.seed_dir = private / "seed-keys"
        self.shim_label = f"oaf-operator-shim={uuid.uuid4().hex}"
        self.shims = self._pg_shims(private)

    # --- connection strings -------------------------------------------------------------------

    def conninfo(self, user: str, password: str) -> str:
        return make_conninfo(
            "",
            host=self.host,
            port=self.port,
            dbname=self.dbname,
            user=user,
            password=password.strip(),
        )

    def superuser(self) -> psycopg.Connection:
        """The cluster administrator, for the rows a test plants and reads -- never the command."""
        return psycopg.connect(self.conninfo("postgres", self._su_pw), autocommit=True)

    # --- the operator's tools -----------------------------------------------------------------

    def _pg_shims(self, private: Path) -> Path:
        """``pg_dump`` and ``pg_restore`` on ``PATH``, from the database service's pinned image.

        The password arrives on stdin and is exported inside the container, so it is never in
        this shim's argv, ``docker run``'s argv or the container's recorded configuration. Host
        networking because the database is reached at its address on the install's network.
        """
        shims = private / "bin"
        shims.mkdir()
        root = shlex.quote(str(self.root))
        image = shlex.quote(self.pg_image)
        # Every container a stand-in starts carries this label, so a test can ask whether any is
        # still running after the command that started it was killed.
        label = f"--label {shlex.quote(self.shim_label)}"
        # A real `pg_restore` or `psql` is the command's own child and dies with it
        # (`PR_SET_PDEATHSIG`). A container does not die with the `docker run` that started it,
        # so each stand-in also leaves a watcher that removes its container once the command
        # (`$PPID`) is gone -- the nearest a container gets to dying with its parent. The watcher
        # holds none of the command's pipes, or the command would wait on it for EOF.
        head = (
            "#!/bin/sh\n"
            "set -eu\n"
            "name=oaf-shim-$$-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \\n')\n"
            "parent=$PPID\n"
            '( while kill -0 "$parent" 2>/dev/null; do sleep 1; done; '
            'docker rm -f "$name" ) </dev/null >/dev/null 2>&1 &\n'
        )
        run = f'docker run --rm -i --name "$name" --network host {label} '
        run += f'--user "$(id -u):$(id -g)" -v {root}:{root} '
        for tool in ("pg_dump", "pg_restore"):
            script = (
                head
                + f"printf '%s\\n' \"${{PGPASSWORD-}}\" | {run}"
                + "-e PGHOST -e PGPORT -e PGUSER -e PGDATABASE -e PGSERVICEFILE -e PGPASSFILE "
                + f"--entrypoint sh {image} "
                + '-c \'IFS= read -r PGPASSWORD; export PGPASSWORD; exec "$0" "$@"\' '
                + f'{tool} "$@"\n'
            )
            path = shims / tool
            path.write_text(script)
            path.chmod(0o755)
        # `psql` reads the restore's SQL on stdin, so its password cannot travel that way: it goes
        # in a 0600 password file under `root` for the life of the container, never an argument
        # or a `docker run -e` value.
        psql = (
            head
            + f"f=$(mktemp -p {root} .pgpass.XXXXXX)\n"
            + "trap 'rm -f \"$f\"' EXIT\n"
            + 'chmod 600 "$f"\n'
            + 'printf \'%s:%s:%s:%s:%s\\n\' "$PGHOST" "$PGPORT" "$PGDATABASE" "$PGUSER" '
            + '"${PGPASSWORD-}" > "$f"\n'
            + run
            + '-e PGHOST -e PGPORT -e PGUSER -e PGDATABASE -e PGPASSFILE="$f" '
            + f'--entrypoint psql {image} "$@"\n'
        )
        path = shims / "psql"
        path.write_text(psql)
        path.chmod(0o755)
        return shims

    def shim_containers(self) -> list[str]:
        """Containers a stand-in started that are still running."""
        out = subprocess.run(  # noqa: S603 - a fixed program
            ["docker", "ps", "-q", "--filter", f"label={self.shim_label}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        return out.stdout.split()

    def oaf_admin(
        self,
        *argv: str,
        keys_dir: Path,
        retention_days: int = RETENTION_DAYS,
        passphrase: SecretStr | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """``oaf-admin`` as the operator runs it on the host, to completion."""
        program, env = self._admin_command(keys_dir, retention_days, passphrase)
        return subprocess.run(  # noqa: S603 - this repository's own console script
            [str(program), *argv, "--no-prompt"],
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
            stdin=subprocess.DEVNULL,
            check=False,
        )

    def oaf_admin_started(
        self, *argv: str, keys_dir: Path, passphrase: SecretStr | None = None
    ) -> subprocess.Popen[bytes]:
        """``oaf-admin`` started and not waited for: a test that kills it mid-way."""
        program, env = self._admin_command(keys_dir, RETENTION_DAYS, passphrase)
        return subprocess.Popen(  # noqa: S603 - this repository's own console script
            [str(program), *argv, "--no-prompt"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _admin_command(
        self, keys_dir: Path, retention_days: int, passphrase: SecretStr | None
    ) -> tuple[Path, dict[str, str]]:
        """``oaf-admin`` and its environment as the operator gives it: credential in it.

        The environment is built from nothing the runner happened to hold: every inherited
        ``OAF_*`` and ``PG*`` is dropped first, so a stray setting cannot point the command at
        another database or supply a credential this test did not mean to give it.
        """
        program = Path(sys.executable).parent / "oaf-admin"
        assert program.is_file(), f"{program}: the console script is not installed"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("OAF_", "PG"))}
        env["PATH"] = f"{self.shims}{os.pathsep}{env.get('PATH', '')}"
        env.update(
            {
                "OAF_MAINT_URL": self.conninfo("oaf_maint", self._maint_pw),
                "OAF_DATABASE_HOST": self.host,
                "OAF_DATABASE_PORT": self.port,
                "OAF_DATABASE_NAME": self.dbname,
                "OAF_VAULT_SERVICE_PASSWORD_FILE": str(self.vault_pw_file),
                "OAF_MASTER_KEY_DIR": str(keys_dir),
                "OAF_MASTER_KEY_RETENTION_DAYS": str(retention_days),
                "TMPDIR": str(self.tmp),
            }
        )
        if passphrase is not None:
            # An environment variable of that one command, as ADR 0016 point 7 allows; never an
            # argument.
            env["OAF_BACKUP_PASSPHRASE"] = passphrase.get_secret_value()
        return program, env

    def pg_restore_text(self, *argv: str) -> str:
        """``pg_restore`` through the same stand-in, to stdout: it reads a dump, not a database."""
        done = subprocess.run(  # noqa: S603 - the shim written above
            [str(self.shims / "pg_restore"), *argv],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
            env={k: v for k, v in os.environ.items() if not k.startswith("PG")},
        )
        assert done.returncode == 0, f"pg_restore exited {done.returncode}: {done.stderr[:300]}"
        return done.stdout

    # --- planting the state a backup is taken of ------------------------------------------------

    def _vault(self) -> tuple[MasterKeys, list[object]]:
        app = login_engine(self.conninfo("oaf_app", self._app_pw))
        service = login_engine(self.conninfo("oaf_vault_service", self.vault_pw_file.read_text()))

        async def record(entry: AuditEntry) -> None:
            self.audit.append(entry)

        keys = MasterKeys(
            app=app,
            service=service,
            master=LocalFileMasterKey(self.seed_dir),
            backup_dir=self.seed_dir,
            kms=False,
            rotation_period=timedelta(days=365),
            retention=timedelta(days=RETENTION_DAYS),
            audit=record,
        )
        return keys, [app, service]

    def operator_session(self) -> TenantContext:
        """A live session whose user is the installation operator, planted as
        ``tests/m03/harness.py`` plants one: what M3's class-O definers check."""
        tenant, actor = new_id("ten"), new_id("usr")
        bearer = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        user = to_uuid(actor, "usr")
        with self.superuser() as conn:
            conn.execute(
                "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                "VALUES (%s, %s, 'session', %s, now() + interval '1 hour')",
                (bearer, to_uuid(tenant, "ten"), user),
            )
            conn.execute(
                "INSERT INTO oaf.memberships (user_id, tenant_id, role) VALUES (%s, %s, 'owner')",
                (user, to_uuid(tenant, "ten")),
            )
            conn.execute(
                "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, 'Operator')",
                (user, f"{user.hex}@operator.test"),
            )
            conn.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (user,))
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="user", id=actor),
            credential="session",
            credential_hash=SecretStr(bearer),
            source="ui",
            request_id=new_id("req"),
        )

    def seed_first_key(self, ctx: TenantContext) -> str:
        """M17's first-run step 3 through M3: the key, its sealed backup, the confirmation."""

        async def run() -> str:
            keys, engines = self._vault()
            try:
                info = await keys.create_initial_master_key(ctx)
                await self._confirm(keys, ctx, info.key_id)
                return info.key_id
            finally:
                for engine in engines:
                    await engine.dispose()  # type: ignore[attr-defined]

        return asyncio.run(run())

    async def _confirm(self, keys: MasterKeys, ctx: TenantContext, key_id: str) -> None:
        sealed = await keys.export_sealed_backup(ctx, key_id, self.passphrase)
        info = await keys.confirm_backup(ctx, sealed, self.passphrase)
        assert info.backup_confirmed_at is not None, f"{key_id}: the backup was not confirmed"

    def rotate(self, ctx: TenantContext) -> str:
        """A new active key, the old one retired, and the new key's backup confirmed.

        The activation is ``tests/m03/harness.py``'s ``activate_new_master_key``, for the same
        reason it exists there: the rotation that produces a retired key is oaf-api#119's.
        """
        store = LocalFileMasterKey(self.seed_dir)
        new = store.create_key()
        with self.superuser() as conn, conn.transaction():
            (old,) = conn.execute(
                "SELECT active_key_id FROM m03_vault.vault_state WHERE id = 1 FOR UPDATE"
            ).fetchone() or (None,)
            assert old is not None, "there is no active key to retire"
            conn.execute(
                "INSERT INTO m03_vault.master_keys (key_id, state, activated_at, "
                "activation_seq, key_check) "
                "VALUES (%s, 'active', now(), nextval('m03_vault.wrap_seq'), %s)",
                (new, key_check(new, store.key_material(new))),
            )
            conn.execute(
                "UPDATE m03_vault.master_keys SET state = 'retired', retired_at = now() "
                "WHERE key_id = %s",
                (old,),
            )
            conn.execute("UPDATE m03_vault.vault_state SET active_key_id = %s WHERE id = 1", (new,))

        async def confirm() -> None:
            keys, engines = self._vault()
            try:
                await self._confirm(keys, ctx, new)
            finally:
                for engine in engines:
                    await engine.dispose()  # type: ignore[attr-defined]

        asyncio.run(confirm())
        return new

    def retired_days_ago(self, key_id: str, days: int) -> None:
        with self.superuser() as conn:
            moved = conn.execute(
                "UPDATE m03_vault.master_keys SET retired_at = now() - make_interval(days => %s) "
                "WHERE key_id = %s AND state = 'retired'",
                (days, key_id),
            ).rowcount
        assert moved == 1, f"{key_id} is not a retired key"

    # --- a secret, written before the backup and read after the restore ---------------------------

    async def _installation_vault(self, keys: Path) -> tuple[PostgresVault, list[object]]:
        """M3's vault as the api builds it, over ``keys`` -- the seeded keys before the backup, a
        fresh copy of the new install's volume after the restore."""
        app = login_engine(self.conninfo("oaf_app", self._app_pw))
        notify = login_engine(self.conninfo("oaf_notify", self._notify_pw))

        async def record(ctx: TenantContext | None, entry: AuditEntry) -> None:
            self.audit.append(entry)

        vault = PostgresVault(app=app, notify=notify, master=LocalFileMasterKey(keys), audit=record)
        await vault.start()
        return vault, [app, notify]

    def store_secret(self, ctx: TenantContext, value: str) -> str:
        """An installation secret through M3, under the operator's session: its id."""

        async def run() -> str:
            vault, engines = await self._installation_vault(self.seed_dir)
            try:
                stored = await vault.store_installation_secret(
                    ctx,
                    "restore-probe",
                    "email_delivery",
                    SecretValue(kind="api_key", fields={"api_key": SecretStr(value)}),
                )
                return str(stored)
            finally:
                for engine in engines:
                    await engine.dispose()  # type: ignore[attr-defined]

        return asyncio.run(run())

    def read_secret(self, secret_id: str, keys: Path) -> str:
        """The installation secret ``secret_id``, opened through M3 with the keys in ``keys``."""

        async def run() -> str:
            vault, engines = await self._installation_vault(keys)
            try:
                value = await vault.read_installation_secret(secret_id)
                return str(value.fields["api_key"].get_secret_value())
            finally:
                for engine in engines:
                    await engine.dispose()  # type: ignore[attr-defined]

        return asyncio.run(run())

    def module_schemas(self) -> list[str]:
        with self.superuser() as conn:
            rows = conn.execute(
                "SELECT nspname FROM pg_namespace WHERE nspname NOT IN ('public', "
                "'information_schema') AND nspname NOT LIKE 'pg\\_%' ORDER BY 1"
            ).fetchall()
        return [str(r[0]) for r in rows]

    def maintenance_record(self, record_id: str) -> tuple[str, str | None]:
        with self.superuser() as conn:
            row = conn.execute(
                "SELECT kind, result FROM m17_setup.maintenance_records WHERE id = %s",
                (uuid.UUID(record_id),),
            ).fetchone()
        assert row is not None, f"no maintenance record {record_id}"
        return row[0], row[1]


def _sealed_ids(out: Path, passphrase: SecretStr) -> list[str]:
    """The key id inside each sealed file the backup wrote, in the order it wrote them."""
    return [
        unseal_backup(p.read_bytes(), passphrase)[0] for p in sorted((out / KEYS_DIR).iterdir())
    ]


def _volume_names(keys: Path) -> set[str]:
    return {p.name for p in keys.iterdir()}


def test_backup_includes_postgres_and_sealed_master_key_backups(
    install: Install, operator_dir: Path
) -> None:
    """Contract M17 section 2b, 6.15 *backup*: Postgres, then the sealed master-key backups.

    Asserted on **what landed in the output directory**, never on M3's return value, so it
    measures the command and not M3 (see ``test_backup_restore.py``).
    """
    assert install.up().returncode == 0
    operator = Operator(install, operator_dir)
    key_id = operator.seed_first_key(operator.operator_session())
    install.push_volume(operator.seed_dir, operator.keys_volume)

    # The operator's copy of the volume, taken fresh. The premise is measured, not assumed: the
    # volume holds the key and its confirmed sealed backup, so a backup with no sealed file in it
    # could only be the command's doing.
    keys = fresh_keys(install, operator, "keys")
    assert _volume_names(keys) == {f"{key_id}.key", f"{key_id}.sealed"}

    out = operator_dir / "set"
    done = operator.oaf_admin("backup", "--out", str(out), keys_dir=keys)
    assert done.returncode == 0, f"oaf-admin backup exited {done.returncode}: {done.stderr[-500:]}"

    manifest = json.loads((out / MANIFEST_NAME).read_text())
    assert manifest["sealed_key_count"] == 1
    # The sealed file opens under the operator's passphrase and carries exactly the key on the
    # volume -- not a key, that key.
    (sealed,) = sorted((out / KEYS_DIR).iterdir())
    got_id, got_key = unseal_backup(sealed.read_bytes(), operator.passphrase)
    assert got_id == key_id
    assert got_key == (keys / f"{key_id}.key").read_bytes(), "the sealed key is not the volume's"

    # A real dump of this install, and the key's row is in it: a custom-format archive, its
    # table of contents lists m03_vault.master_keys' data, and that data names the key.
    dump = out / DUMP_NAME
    assert dump.read_bytes()[:5] == b"PGDMP", "postgres.dump is not a pg_dump archive"
    toc = operator.pg_restore_text("--list", str(dump))
    assert re.search(r"TABLE DATA m03_vault master_keys\b", toc), "no master_keys data in the dump"
    rows = operator.pg_restore_text(
        "--data-only", "--schema=m03_vault", "--table=master_keys", "--file=-", str(dump)
    )
    assert key_id in rows, "the dump's master_keys data does not hold the key"

    # The window is recorded, under the id the manifest states, as a finished backup.
    assert operator.maintenance_record(manifest["record_id"]) == ("backup", "ok")


def test_backup_excludes_retired_master_key_past_retention(
    install: Install, operator_dir: Path
) -> None:
    """ADR 0016 point 7: a backup set never carries a retired key past R, because a set holding one
    carries the means to undo the crypto-shred of point 6.

    **Its own control is in the same test**: the same volume backed up again under a longer R
    carries both keys. Without it, a backup that dropped every retired key -- or could not read
    the old key's file at all -- would pass the exclusion just as well.
    """
    assert install.up().returncode == 0
    operator = Operator(install, operator_dir)
    ctx = operator.operator_session()
    old = operator.seed_first_key(ctx)
    new = operator.rotate(ctx)
    operator.retired_days_ago(old, RETENTION_DAYS + 5)
    install.push_volume(operator.seed_dir, operator.keys_volume)

    keys = fresh_keys(install, operator, "keys")
    # The premise: the retired key's sealed backup IS on the volume, so leaving it out is a
    # decision and not an absence.
    assert {f"{old}.sealed", f"{new}.sealed"} <= _volume_names(keys)

    out = operator_dir / "set"
    done = operator.oaf_admin("backup", "--out", str(out), keys_dir=keys)
    assert done.returncode == 0, f"oaf-admin backup exited {done.returncode}: {done.stderr[-500:]}"
    assert json.loads((out / MANIFEST_NAME).read_text())["sealed_key_count"] == 1
    assert _sealed_ids(out, operator.passphrase) == [new], "the set carries a key past retention"

    # The control: under an R the old key is still within, the same volume yields both.
    # A fresh copy for the second run: one copy, one command.
    keys_again = fresh_keys(install, operator, "keys-again")
    within = operator_dir / "set-within-r"
    done = operator.oaf_admin(
        "backup", "--out", str(within), keys_dir=keys_again, retention_days=RETENTION_DAYS + 30
    )
    assert done.returncode == 0, f"oaf-admin backup exited {done.returncode}: {done.stderr[-500:]}"
    assert sorted(_sealed_ids(within, operator.passphrase)) == sorted([old, new])


# --- restore (oaf-api#134): onto a database-only install, then the full install ----------------


def _backed_up_install(install: Install, operator_dir: Path) -> tuple[Operator, str, str, Path]:
    """A running install with a master key, its confirmed sealed backup and a secret under it,
    backed up from the host; then **torn down with its volumes**, so nothing of it survives but the
    set. Returns the operator who took it, the key id, the secret id and the set."""
    assert install.up().returncode == 0
    before = Operator(install, operator_dir, name="before")
    ctx = before.operator_session()
    key_id = before.seed_first_key(ctx)
    install.push_volume(before.seed_dir, before.keys_volume)
    secret_id = before.store_secret(ctx, SECRET_VALUE)

    out = operator_dir / "set"
    done = before.oaf_admin("backup", "--out", str(out), keys_dir=fresh_keys(install, before, "k"))
    assert done.returncode == 0, f"oaf-admin backup exited {done.returncode}: {done.stderr[-500:]}"
    assert json.loads((out / MANIFEST_NAME).read_text())["sealed_key_count"] == 1

    install.down()
    assert install.volumes() == [], "the backed-up install's volumes outlived its teardown"
    return before, key_id, secret_id, out


def _database_only(install: Install, operator_dir: Path) -> tuple[Operator, Path]:
    """Step one of the procedure, and its premise measured: no module schema in the database and
    nothing on the master-key volume. Returns the new install's operator and an empty copy of
    that volume, which is the directory ``restore`` writes the keys into."""
    install.database_only_up()
    after = Operator(install, operator_dir, name="after")
    assert after.module_schemas() == [], "a migrate step ran: this is not a database-only install"
    keys = fresh_keys(install, after, "restore-keys")
    assert _volume_names(keys) == set(), "the new install's master-key volume is not empty"
    return after, keys


#: The secret's value. Not a credential of anything; what matters is that the restore brings
#: back these exact bytes.
SECRET_VALUE = "restore-probe-" + "x" * 24


def test_restore_onto_fresh_install_brings_back_rows_files_and_secrets(
    install: Install, operator_dir: Path
) -> None:
    """Contract M17 section 2b and 6.15 *restore*, by the procedure ruled on oaf-api#134.

    oaf-api#134's Done-when, each measured on the restored install as a running whole: the
    command exits 0 (so its own guard run found nothing); the master key comes back on the volume
    byte for byte; ``docker compose up`` then starts **everything** on the restored database --
    every migrate step finds its module at head and the post-migrate guard is clean, and the api's
    vault opens because its active key is there; a secret written before the backup opens with its
    original value; and the rows the backup held are the rows the install has. Files are phase 2
    (P2-9c).
    """
    before, key_id, secret_id, out = _backed_up_install(install, operator_dir)
    original_key = (before.seed_dir / f"{key_id}.key").read_bytes()
    after, keys = _database_only(install, operator_dir)

    done = after.oaf_admin(
        "restore",
        "--from",
        str(out),
        *_compose_args(install),
        keys_dir=keys,
        passphrase=before.passphrase,
    )
    assert done.returncode == 0, f"oaf-admin restore exited {done.returncode}: {done.stderr[-800:]}"
    assert before.passphrase.get_secret_value() not in done.stdout + done.stderr
    # The key, validated by M3 against the restored `key_check` before it was written.
    assert _volume_names(keys) == {f"{key_id}.key"}
    assert (keys / f"{key_id}.key").read_bytes() == original_key

    install.push_volume(keys, after.keys_volume)
    started = install.up()
    assert started.returncode == 0, f"the restored install did not start: {started.stderr[-800:]}"
    assert all(h in ("", "healthy") for h in install.health().values()), install.health()

    # Data written before the backup opens, through M3, with the key read back off the volume.
    assert after.read_secret(secret_id, fresh_keys(install, after, "keys-after-up")) == SECRET_VALUE
    with after.superuser() as conn:
        restored = conn.execute(
            "SELECT kind, result FROM m17_setup.maintenance_records ORDER BY started_at"
        ).fetchall()
        active = conn.execute("SELECT active_key_id FROM m03_vault.vault_state").fetchone()
    # The backup's own row is in the dump **as it was while the dump ran**: opened, not yet
    # closed, because `backup` opens its record before `pg_dump` and closes it after. So a
    # restored install shows that backup as started and never finished, which is true of the
    # copy and is recorded as a follow-up on the pull request rather than papered over here.
    assert [tuple(r) for r in restored] == [("backup", None), ("restore", "ok")]
    assert active == (key_id,)


def test_restore_with_the_wrong_passphrase_leaves_the_key_directory_empty(
    install: Install, operator_dir: Path
) -> None:
    """oaf-api#134's third box: a wrong passphrase fails the restore and leaves the fresh install's
    key directory **empty** -- the directory the command was given, and the volume behind it.

    The round trip above is this test's control: the same set, the same procedure and the right
    passphrase write exactly one key."""
    _, _, _, out = _backed_up_install(install, operator_dir)
    after, keys = _database_only(install, operator_dir)
    wrong = SecretStr(secrets.token_urlsafe(24))

    done = after.oaf_admin(
        "restore", "--from", str(out), *_compose_args(install), keys_dir=keys, passphrase=wrong
    )

    assert done.returncode != 0, "a restore under the wrong passphrase reported success"
    assert "vault.backup_invalid" in done.stderr, done.stderr[-500:]
    assert wrong.get_secret_value() not in done.stdout + done.stderr
    assert _volume_names(keys) == set()
    assert _volume_names(fresh_keys(install, after, "after-refusal")) == set()
    # And the database is still a database-only install: the passphrase is proved before
    # Postgres is touched, so nothing was restored to be left behind.
    assert after.module_schemas() == [], "a refused restore left schemas in the database"


def test_restore_killed_mid_way_leaves_a_database_only_install(
    install: Install, operator_dir: Path
) -> None:
    """The restore is one transaction and every child dies with the command, so killing
    ``oaf-admin restore`` part-way commits nothing.

    Made deterministic rather than raced: the test holds an **uncommitted** ``CREATE SCHEMA`` of
    the **last** schema the dump creates, so the restore passes its emptiness check (an
    uncommitted schema is invisible to it) and then blocks inside its transaction at that name,
    after every other schema has been created -- so a restore that was not one transaction would
    have committed those, and this would find them. The command is SIGKILLed
    there. Its database session must then end on its own -- a ``psql`` that outlived its parent
    would stay blocked, and this waits for it to be gone **before** releasing the plant, so a
    survivor fails here instead of committing later -- and once the plant is rolled back the
    database holds no module schema and no stand-in container is left running.
    """
    before, _, _, out = _backed_up_install(install, operator_dir)
    after, keys = _database_only(install, operator_dir)

    def maint_sessions(conn: psycopg.Connection) -> list[tuple[str, str | None]]:
        rows = conn.execute(
            "SELECT state, wait_event_type FROM pg_stat_activity "
            "WHERE usename = 'oaf_maint' AND datname = current_database()"
        ).fetchall()
        return [(str(r[0]), r[1]) for r in rows]

    schemas = [
        line.split()[5]
        for line in after.pg_restore_text("--list", str(out / DUMP_NAME)).splitlines()
        if re.match(r"^\d+; \d+ \d+ SCHEMA - ", line)
    ]
    assert len(schemas) > 3, f"the dump creates too few schemas to tell: {schemas}"
    with after.superuser() as watch, after.superuser() as plant:
        plant.autocommit = False
        plant.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schemas[-1])))
        started = after.oaf_admin_started(
            "restore",
            "--from",
            str(out),
            *_compose_args(install),
            keys_dir=keys,
            passphrase=before.passphrase,
        )
        try:
            deadline = time.monotonic() + 300
            while ("active", "Lock") not in maint_sessions(watch):
                assert started.poll() is None, f"the restore ended ({started.returncode}) unblocked"
                assert time.monotonic() < deadline, "the restore never reached the planted lock"
                time.sleep(0.2)
            os.kill(started.pid, signal.SIGKILL)
            started.wait(timeout=60)
            deadline = time.monotonic() + 60
            while maint_sessions(watch):
                assert time.monotonic() < deadline, (
                    f"the restore's session outlived the killed command: {maint_sessions(watch)}"
                )
                time.sleep(0.5)
        finally:
            if started.poll() is None:
                started.kill()
            plant.rollback()

    assert after.module_schemas() == [], "a killed restore left schemas behind"
    deadline = time.monotonic() + 60
    while after.shim_containers():
        assert time.monotonic() < deadline, (
            f"stand-ins outlived the restore: {after.shim_containers()}"
        )
        time.sleep(1)
    assert _volume_names(keys) == set()
