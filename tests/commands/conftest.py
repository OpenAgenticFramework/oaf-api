# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The disposable install the ``-m install`` tests run against, and the deselection until it runs.

**These run in one place: `.github/workflows/install.yml`, on a self-hosted runner** (oaf-api#247),
and only when `--install` is passed. Everywhere else they are **deselected** — never skipped: a skip
reads as a suite that passed, while a deselection is reported as a deselection and the count says
so. `docs/operations/install-evidence.md` says what a green install job does and does not
claim.

**Why a flag rather than `-m "not install"` in `addopts`:** a marker expression there can be
replaced. `pytest -m "not slow"` is one `-m`, the last one wins, and the exclusion vanishes — so an
ordinary run would try to bring up a whole install. A flag cannot be switched off by a command
line that was about something else.

**Why they cannot run yet, measured rather than assumed** (the spare host, 2026-11-05):

* the install's `compose.yaml` pins **private GHCR images by digest**, and `docker pull` of the
  pinned `oaf-api` digest answers `unauthorized` on every host in this fleet except the one that
  built it;
* `first-boot` is **new code**, so no published image contains it: the fixture needs an image built
  from the branch, which needs the BuildKit SSH mount that fetches the private `oaf-kernel` — and
  `ssh-add -l` reports "The agent has no identities" on all three hosts. In CI that fetch comes
  from a repository secret scoped to a runner (`image.yml`), which is where #247 puts this job.

**What this fixture does not have behind it.** It is written against `docker compose` as the
install uses it, and it has **never been run**: the two inputs it needs do not exist on a
developer box. So read it as the shape #247 will finish, not as something measured. What *is*
measured is everything these six tests are about that can be reached without an install —
`tests/m17/test_commands.py` drives the command against a real database, and
`tests/db/test_m17_first_boot_writer.py` drives its login and its one definer — and each test below
names the local test that covers its half.

**The project name is `oaf-smoke-<id>`** (the fleet's rule for a throwaway container), one per
test, and the teardown asserts that neither a container nor a volume of that project survives it.

**Two things make `up()` mean "the install as it ships":**

* the image substitution is an **override file**, not an edit. `OAF_SMOKE_IMAGE` would otherwise be
  a variable this fixture demands and never uses -- the base file pins the api image **by digest**,
  so every `up` would pull the published one and the six tests would pass or fail against code that
  does not contain the command under test. The override names only `image:`, and it is generated
  from `docker compose config` rather than from a list written here, so a release that renames or
  adds an api-image service is substituted too instead of being silently missed;
* `--env-file /dev/null`, so a `.env` sitting in the compose file's directory -- a developer's, a
  runner's, a leftover -- cannot supply a value the install is being tested without. "No edits and
  no `.env`" is the claim; this is what makes it true rather than true-on-this-box.
"""

import dataclasses
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest

from oaf_api.entrypoint import EXPECTED_UID

#: The compose file to bring up: the one the glue generator produces. A path rather than a copy in
#: this repository on purpose — a copied 190-line generated file drifts from the install silently,
#: and the whole point of these tests is the install as it ships.
COMPOSE_ENV = "OAF_SMOKE_COMPOSE"
#: The api image to substitute for the pinned digest: one built from this branch, since the
#: command under test is not in any published image.
IMAGE_ENV = "OAF_SMOKE_IMAGE"

TOKEN_SERVICES = ("api", "auth")  # TOKEN_CALLERS, less the ones this release does not emit

#: The compose project prefix for this run's disposable installs. The job sets it to something
#: unique per run, because **the teardown deletes by name** and this host is shared: a prefix of
#: plain `oaf-smoke-` would match another session's live install and `docker rm -f` it. Default
#: kept for a hand run, where there is one of them.
PROJECT_PREFIX = os.environ.get("OAF_SMOKE_PROJECT_PREFIX") or "oaf-smoke-"

#: The files ADR 0010 point 7 puts on the secrets volume: one per login, except the operator's.
#: **Written out rather than derived.** An expectation computed from ``roster()`` -- the code under
#: test -- moves with it, so a login dropped from the roster leaves both sides agreeing and the
#: assertion passing, which is the regression worth catching.
#: ``tests/m17/test_commands.py::test_the_expected_password_files_match_the_roster`` holds this
#: literal against the roster, in the ordinary suite, so it cannot rot while these are deselected.
EXPECTED_PASSWORD_FILES = frozenset(
    {
        "oaf_app.password",
        "oaf_auth.password",
        "oaf_files.password",
        "oaf_firstboot.password",
        "oaf_notify.password",
        "oaf_owner.password",
        "oaf_sweeper.password",
        # The maintenance services' own logins (oaf-api#402).
        "oaf_files_maintenance.password",
        "oaf_orchestrator_consumers.password",
        "oaf_runner_maintenance.password",
        # The trigger service's own logins (oaf-triggers#24).
        "oaf_triggers_maintenance.password",
        "oaf_triggers_worker.password",
        # The admission cache's own login (oaf-api#460).
        "oaf_admission.password",
        "oaf_vault_service.password",
        "oaf_worker.password",
    }
)


def _required(name: str, what: str) -> str:
    value = os.environ.get(name)
    if not value:
        # Not a skip: an install test that cannot find an install has not passed, and the job that
        # provides both is oaf-api#247.
        raise pytest.UsageError(
            f"{name} is not set, so there is no {what} to test against. These tests need a "
            f"compose file from the glue generator and an api image built from this branch, "
            f"which is what .github/workflows/install.yml provides. "
            f"docs/operations/install-evidence.md says how to supply both by hand. "
            f"This is an error and not a skip: a skipped install test reads as a passing one."
        )
    return value


@dataclass
class Install:
    """One disposable compose project, and the few questions these tests ask of it."""

    project: str
    compose_file: Path

    override: Path | None = None
    #: Override files applied after ``override``: a planted control's, never the install's own.
    #: Only containers created through this object see them; the running install does not.
    planted: tuple[Path, ...] = ()
    #: The api image under test; also what the volume probe runs, since it is known to be local.
    image: str = ""

    def _compose(
        self, *argv: str, check: bool = True, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        files = ["-f", str(self.compose_file)]
        if self.override is not None:
            files += ["-f", str(self.override)]
        for extra in self.planted:
            files += ["-f", str(extra)]
        return subprocess.run(  # noqa: S603 - a fixed program and a generated project name
            # ``--env-file /dev/null`` before the files: no .env in the compose file's directory
            # can reach the install under test.
            ["docker", "compose", "--env-file", "/dev/null", "-p", self.project, *files, *argv],
            capture_output=True,
            text=True,
            check=check,
            timeout=600,
            input=stdin,
        )

    def config(self) -> dict[str, object]:
        """The resolved compose file, as compose itself reads it."""
        resolved = self._compose("config", "--format", "json")
        parsed: dict[str, object] = json.loads(resolved.stdout)
        return parsed

    def up(self) -> subprocess.CompletedProcess[str]:
        """``docker compose up`` with no edits and no ``.env``: the install's own claim."""
        return self._compose("up", "-d", "--wait", check=False)

    def logs(self, service: str) -> str:
        return self._compose("logs", "--no-color", service).stdout

    def bootstrap_service(self) -> str:
        """The one service that runs ``oaf-migrate bootstrap``. Found, never named: the service
        names are the glue generator's."""
        services = self.config().get("services")
        assert isinstance(services, dict), "the resolved compose file declares no services"
        found = sorted(
            name
            for name, body in services.items()
            if isinstance(body, dict)
            and "oaf-migrate bootstrap"
            in " ".join(str(x) for x in [body.get("entrypoint"), body.get("command")])
        )
        if len(found) != 1:
            raise AssertionError(f"expected one bootstrap service, the compose file has {found}")
        return found[0]

    def database_only_up(self) -> None:
        """The first step of the restore procedure ruled on oaf-api#134: the database, its secrets
        and bootstrap, and **no migrate step**.

        ``up --no-start`` first, so every container, network and volume of the project exists and
        carries compose's labels -- the master-key volume included, which the restore writes into
        and which no database-only service mounts. Then the bootstrap service, which brings up what
        it depends on, and nothing that depends on it; then its exit code, read back rather than
        assumed from ``up`` returning.
        """
        self._compose("up", "--no-start")
        service = self.bootstrap_service()
        self._compose("up", "-d", service)
        self._compose("wait", service, check=False)
        ids = self._compose("ps", "-a", "-q", service).stdout.split()
        assert len(ids) == 1, f"{self.project}: {len(ids)} containers of {service}"
        code = _docker("inspect", "-f", "{{.State.ExitCode}}", ids[0]).stdout.strip()
        assert code == "0", f"{service} exited {code}: {self.logs(service)[-500:]}"

    def listing_from(self, service: str, path: str) -> set[str]:
        """Every name under ``path`` in a **fresh, dependency-free** container of ``service``.

        This is how a *volume* is listed. ``run_in`` execs in a running service and therefore sees
        that service's own mounts -- and the generated compose file mounts the secrets volume into
        each service **by subpath, one password file at a time**, so `ls` there reports the
        service's three, never the volume's eight. Reading it through a service that mounts the
        volume whole is the only way to ask the question the caller means.

        ``--no-deps`` so nothing else starts, and ``--rm`` so the container does not outlive the
        answer; the entrypoint is replaced, so the service's own command never runs.
        """
        out = self._compose("run", "--rm", "--no-deps", "--entrypoint", "ls", service, "-A", path)
        return set(out.stdout.split())

    def published_port(self, service: str, container_port: int) -> str:
        """The host port compose **actually** published for ``service``'s ``container_port``.

        A runtime lookup, and that is the whole point of it: ``docker compose config`` reports the
        *declared* port, so under an ``OAF_UI_PORT`` of ``0`` the declared port and a link built
        from the same variable would both read ``0`` and agree with each other while the install
        listened somewhere else entirely.
        """
        # `compose port` answers `<addr>:<port>`; the address is the bind address and not the
        # authority an operator types, so only the port is returned.
        mapping = self._compose("port", service, str(container_port)).stdout.strip()
        if ":" not in mapping:
            raise AssertionError(
                f"`compose port {service} {container_port}` answered {mapping!r}, so this install "
                f"published no host port for {service} and nothing can be compared against it"
            )
        return mapping.rsplit(":", 1)[1]

    def health(self) -> dict[str, str]:
        """``{service: health}`` as compose reports it; a service with no health check gives "".

        Read back rather than inferred: ``up --wait`` returning 0 already requires every health
        check to pass, so this is the measurement of that rather than a second opinion -- and it
        is a real property of the install, unlike running an interpreter inside a container.
        """
        out = self._compose("ps", "-a", "--format", "json", check=False).stdout.strip()
        reported: dict[str, str] = {}
        for line in out.splitlines():
            if not line:
                continue
            row = json.loads(line)
            reported[str(row.get("Service") or row.get("Name"))] = str(row.get("Health") or "")
        return reported

    def run_in(
        self, service: str, *argv: str, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """A command in a running service. ``stdin`` for anything secret.

        A value passed as an argument is in the container's process list and in the daemon's
        record of the exec, which for a credential is the thing being tested against.
        """
        return self._compose("exec", "-T", service, *argv, check=False, stdin=stdin)

    # --- the install as its operator reaches it from the host (oaf-api#333) ----------------------
    #
    # `backup` and `restore` run **on the host, as the operator** (ADR 0010 point 7a, ruled on
    # oaf-api#134), so a test of them is a process on the host too. Two of its inputs live inside
    # docker volumes and the database lives on the install's internal network; these are the
    # few questions that reach them, each answered from the resolved compose file and the running
    # project rather than from a name written here.

    def service_body(self, service: str) -> dict[str, object]:
        """``service``'s entry in the resolved compose file."""
        services = self.config().get("services")
        if not isinstance(services, dict) or not isinstance(services.get(service), dict):
            raise AssertionError(f"the resolved compose file declares no service {service!r}")
        body: dict[str, object] = services[service]
        return body

    def postgres_service(self) -> str:
        """The one service that runs the database: a ``postgres`` image holding the data volume.

        Discovered, never named: the service names are the glue generator's. ``secrets-init`` runs
        the same image and holds no data directory, which is why both halves are asked.
        """
        services = self.config().get("services")
        assert isinstance(services, dict), "the resolved compose file declares no services"
        found = sorted(
            name
            for name, body in services.items()
            if isinstance(body, dict)
            and str(body.get("image", "")).split("/")[-1].startswith("postgres:")
            and any(
                isinstance(mount, dict) and mount.get("target") == POSTGRES_DATA
                for mount in body.get("volumes") or []
            )
        )
        if len(found) != 1:
            raise AssertionError(f"expected one database service, the compose file has {found}")
        return found[0]

    def address(self, service: str) -> str:
        """``service``'s address on the install's network, as the host reaches it.

        **Not a published port, because there is none.** The database is on the install's
        ``internal: true`` network, which docker will not publish from, and adding a port for a
        test would test an install nobody ships. The host holds that network's gateway, so a
        process on the host -- the operator, and this test -- reaches the container's own address.
        """
        ids = self._compose("ps", "-q", service).stdout.split()
        if len(ids) != 1:
            raise AssertionError(f"{self.project}: {len(ids)} running containers of {service}")
        raw = _docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", ids[0]
        ).stdout.split()
        if len(raw) != 1:
            raise AssertionError(f"{service}: expected one network address, docker reports {raw}")
        return raw[0]

    def volume_behind(self, service: str, path: str) -> tuple[str, str]:
        """``(volume key, path inside the volume)`` that ``service`` mounts at ``path``.

        A subpath mount (``target`` is the file itself) and a whole-volume mount of a parent
        directory both answer. A path no volume backs raises: the caller is about to read bytes
        out of a volume, and guessing which one is how a harness reads the wrong file green.
        """
        for mount in self.service_body(service).get("volumes") or []:
            if not isinstance(mount, dict) or mount.get("type") != "volume":
                continue
            target, source = str(mount.get("target")), str(mount.get("source"))
            subpath = str((mount.get("volume") or {}).get("subpath") or "")
            if target == path:
                return source, subpath
            if not subpath and path.startswith(target.rstrip("/") + "/"):
                return source, path[len(target.rstrip("/")) + 1 :]
        raise AssertionError(f"{service} mounts no volume at {path}")

    def volume_name(self, key: str) -> str:
        """The docker volume a compose volume key resolves to under this project."""
        volumes = self.config().get("volumes")
        body = volumes.get(key) if isinstance(volumes, dict) else None
        if not isinstance(body, dict) or not body.get("name"):
            raise AssertionError(f"the resolved compose file declares no volume {key!r}")
        return str(body["name"])

    def _volume_probe(
        self,
        key: str,
        *argv: str,
        stdin: bytes | None = None,
        write: bool = False,
        as_root: bool = True,
    ) -> bytes:
        """``argv`` in a throwaway container that mounts volume ``key`` **whole** at ``/oaf-probe``.

        Whole, for the reason ``listing_from`` gives: a service sees only the files its compose
        entry mounts by subpath. No network, removed on exit, and read-only unless ``write``.
        """
        mode = "" if write else ":ro"
        user = ["--user", "0:0"] if as_root else []
        done = subprocess.run(  # noqa: S603 - a fixed program and generated names
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--network",
                "none",
                *user,
                "-v",
                f"{self.volume_name(key)}:/oaf-probe{mode}",
                "--entrypoint",
                argv[0],
                self.image,
                *argv[1:],
            ],
            capture_output=True,
            check=False,
            timeout=600,
            input=stdin,
        )
        if done.returncode != 0:
            # The probe's stderr is tar's or cat's, about paths; never a file's contents.
            raise AssertionError(
                f"{key}: `{argv[0]}` in a volume probe exited {done.returncode}: "
                f"{done.stderr[:300].decode(errors='replace')}"
            )
        return done.stdout

    def read_volume_file(self, key: str, rel: str) -> bytes:
        """One file's bytes out of volume ``key``. Read as root: each file is owned by the one
        service that reads it, and the probe is none of them."""
        if not rel or rel.startswith("/") or ".." in rel.split("/"):
            raise AssertionError(f"not a path inside a volume: {rel!r}")
        return self._volume_probe(key, "cat", f"/oaf-probe/{rel}")

    def pull_volume(self, key: str, dest: Path) -> None:
        """Copy volume ``key``'s regular files into ``dest`` (created, and empty), modes kept.

        This is the host's copy of the volume an operator command reads -- the master-key
        directory, for ``backup``. Through ``tar`` in a probe, and unpacked with the ``data``
        filter, so an entry naming a path outside ``dest`` or a link is refused, not followed.
        """
        dest.mkdir(mode=0o700, parents=True)
        packed = self._volume_probe(key, "tar", "-C", "/oaf-probe", "-cf", "-", ".")
        with tarfile.open(fileobj=io.BytesIO(packed)) as archive:
            entries = archive.getmembers()
            # Flat by contract: M3 writes `<key_id>.key` and `<key_id>.sealed` and nothing else.
            # Anything else is named rather than skipped, since a skipped entry is a missing file.
            other = [m.name for m in entries if not m.isfile() and m.name not in (".", "./")]
            if other:
                raise AssertionError(f"{key}: holds more than a flat directory of files: {other}")
            archive.extractall(dest, members=[m for m in entries if m.isfile()], filter="data")

    def push_volume(self, src: Path, key: str) -> None:
        """Copy ``src``'s regular files into volume ``key``, owned by the api image's own user.

        The reverse of ``pull_volume``: what an operator command wrote on the host -- seeded keys,
        or what ``restore`` brought back -- put where the install's services read it. Each file is
        owned by the image's runtime uid (``oaf_api.entrypoint.EXPECTED_UID``), as the service that
        writes that volume would own it, and keeps the mode the command set (``0600``): the entry
        point refuses key files owned by anyone else.

        Unpacked **as root with that ownership written into the archive**, not as the image user:
        a restore pushes into a volume no service has started on yet, whose directory is still
        root's -- the entry point takes it over on the api's first start -- so the image user
        cannot create a file in it (measured on the restore test, oaf-api#134).
        """
        files = sorted(p for p in src.iterdir())
        if any(not p.is_file() or p.is_symlink() for p in files):
            raise AssertionError(f"{src}: holds more than a flat directory of files")

        def owned(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = EXPECTED_UID
            info.uname = info.gname = ""
            return info

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for path in files:
                archive.add(path, arcname=path.name, recursive=False, filter=owned)
        self._volume_probe(
            key,
            "tar",
            "--same-owner",
            "--numeric-owner",
            "-C",
            "/oaf-probe",
            "-xf",
            "-",
            stdin=buffer.getvalue(),
            write=True,
            as_root=True,
        )

    def maint_password(self) -> str:
        """``oaf_maint``'s password, from the one place it exists: bootstrap's output, once.

        The operator copies it from there (ADR 0010 point 7a). The anchor and the shape check are
        ``test_maint_credential_not_on_secrets_volume``'s, for the same reasons given there.
        """
        lines = self.logs("bootstrap").splitlines()
        labels = [i for i, line in enumerate(lines) if "oaf_maint password (shown once" in line]
        assert len(labels) == 1, f"bootstrap printed the oaf_maint label {len(labels)} times"
        following = [line for line in lines[labels[0] + 1 :] if line.strip()]
        assert following, "the oaf_maint label was the last line; no value followed it"
        secret = following[0].split()[-1]
        # Checked before use: a truncated capture would fail every login and read as a broken
        # command rather than a broken harness.
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", secret), "the oaf_maint password was not parsed"
        return secret

    def with_plant(self, override: Path) -> "Install":
        """The same project with one more override file, for a planted control.

        Only a container created through the result carries the plant; the running install is
        untouched, so a control changes what one container mounts without changing what the
        declaration -- read once, before any plant -- says.
        """
        return dataclasses.replace(self, planted=(*self.planted, override))

    def start_planted(self, service: str, name: str) -> str:
        """A long-lived container of ``service`` under this object's overrides; its id.

        ``sleep`` replaces the entrypoint, so it has the service's mounts and none of its
        behaviour, and it can be measured running and then again after it is killed.
        """
        self._compose(
            "run", "-d", "--no-deps", "--name", name, "--entrypoint", "sleep", service, "600"
        )
        return _docker("inspect", "-f", "{{.Id}}", name).stdout.strip()

    # --- what each container actually mounts from a volume ------------------------------------

    def project_containers(self) -> list[tuple[str, str, str, str]]:
        """``(id, name, state, service)`` for **every** container of this project.

        By the project label rather than by service name, so a service with two containers
        yields both, and a one-off ``compose run`` container is not missed.
        """
        out = _docker(
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={self.project}",
            "--format",
            '{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Label "com.docker.compose.service"}}',
        ).stdout
        rows = [tuple(line.split("\t")) for line in out.splitlines() if line.strip()]
        if any(len(row) != 4 or not row[3] for row in rows):
            raise AssertionError(f"{self.project}: unreadable container listing: {rows}")
        return [(row[0], row[1], row[2], row[3]) for row in rows]

    def volume_facts(self, volume: str) -> "VolumeFacts":
        """Where ``volume`` lives and what it holds, each measured once.

        * ``data``: its ``_data`` directory on the host, as docker reports it;
        * ``device`` and ``data_on_device``: the same directory as a container's mount table
          names it -- the filesystem's ``major:minor`` and the path within that filesystem --
          read from a throwaway container that mounts the volume, so it is the same instrument
          that measures the running services;
        * ``contents``: the names in it.
        """
        data = _docker("volume", "inspect", "-f", "{{.Mountpoint}}", volume).stdout.strip()
        probe = _docker(
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{volume}:/oaf-probe:ro",
            "--entrypoint",
            "sh",
            self.image,
            "-c",
            "cat /proc/self/mountinfo; echo /; ls -A /oaf-probe",
        ).stdout
        table, _, listing = probe.partition("\n/\n")
        refs = [
            row
            for row in (line.split() for line in table.splitlines())
            if len(row) > 4 and _unescape(row[4]) == "/oaf-probe"
        ]
        if len(refs) != 1:
            raise AssertionError(f"{volume}: the probe container's mount table names it {refs}")
        return VolumeFacts(
            name=volume,
            data=data,
            device=refs[0][2],
            data_on_device=_unescape(refs[0][3]),
            contents=frozenset(listing.split()),
        )

    def exposure(self, container: str, state: str, facts: "VolumeFacts") -> frozenset[str]:
        """Every name in the volume that ``container`` has mounted, by whatever route.

        **Two sources, chosen by the container's state, and each is that container's own:**

        * running: the container's ``/proc/self/mountinfo``, through ``docker exec`` -- the
          kernel's table, so a mount counts whatever its target;
        * not running: ``docker inspect`` of that container. Its mount set was fixed when it was
          created, so this is the container that ran, not a new one. ``.Mounts`` reports a
          subpath mount with the volume's whole ``_data`` as its source, so the subpath is read
          from the same container's ``HostConfig.Mounts``, matched by target.

        A mount of an **ancestor** of the volume's ``_data`` -- the volume's directory,
        ``/var/lib/docker/volumes``, ``/var/lib/docker``, ``/`` -- exposes every file in it and
        is reported as ``ancestor-of-volume:<path>``, a name no declaration can hold, so it
        always fails. Exposure, not readability: a file the process cannot open still counts.
        An unreadable source raises; "could not look" must never read as "mounts nothing".
        """
        if state == "running":
            return self._exposure_running(container, facts)
        return self._exposure_inspected(container, facts)

    def _exposure_running(self, container: str, facts: "VolumeFacts") -> frozenset[str]:
        info = _docker("exec", container, "cat", "/proc/self/mountinfo", check=False)
        if info.returncode != 0:
            raise AssertionError(
                f"{container}: reading its mount table exited {info.returncode}: "
                f"{info.stderr[:300]}"
            )
        rows = [line.split() for line in info.stdout.splitlines()]
        if not any(len(row) > 4 and _unescape(row[4]) == "/" for row in rows):
            raise AssertionError(f"{container}: /proc/self/mountinfo has no root mount")
        inside = re.compile(rf"(?:^|/)volumes/{re.escape(facts.name)}/_data(?:/(?P<rel>.+))?$")
        seen: set[str] = set()
        listed: list[tuple[str, str]] = []
        for row in rows:
            if len(row) <= 4:
                continue
            root, point = _unescape(row[3]), _unescape(row[4])
            if found := inside.search(root):
                listed.append((found.group("rel") or "", point))
            elif row[2] == facts.device and _is_ancestor(root, facts.data_on_device):
                seen.add(f"{ANCESTOR}{root}")
        if listed:
            script = (
                'for p; do if [ -d "$p" ]; then echo D; ls -A "$p" || exit 3; '
                "else echo F; fi; echo /; done"
            )
            points = [point for _, point in listed]
            out = _docker("exec", container, "sh", "-c", script, "sh", *points, check=False)
            if out.returncode != 0:
                raise AssertionError(
                    f"{container}: listing its mounts exited {out.returncode}: {out.stderr[:300]}"
                )
            blocks = [block.split() for block in out.stdout.split("\n/\n")]
            blocks = [block for block in blocks if block]
            if len(blocks) != len(listed):
                raise AssertionError(f"{container}: listed {len(blocks)} of {len(listed)} mounts")
            for (rel, _), (kind, *names) in zip(listed, blocks, strict=True):
                if kind == "F" and rel and not names:
                    seen.add(rel)
                elif kind == "D":
                    seen.update(f"{rel}/{name}" if rel else name for name in names)
                else:
                    raise AssertionError(f"{container}: unreadable listing {kind!r} at {rel!r}")
        return frozenset(seen)

    def _exposure_inspected(self, container: str, facts: "VolumeFacts") -> frozenset[str]:
        raw = _docker("inspect", container).stdout
        (body,) = json.loads(raw)
        mounts = body.get("Mounts")
        if not isinstance(mounts, list):
            raise AssertionError(f"{container}: docker inspect reports no Mounts list")
        requested = {
            str(entry.get("Target")): entry
            for entry in (body.get("HostConfig") or {}).get("Mounts") or []
        }
        seen: set[str] = set()
        for mount in mounts:
            kind, source = mount.get("Type"), str(mount.get("Source") or "")
            if kind == "volume" and mount.get("Name") == facts.name:
                request = requested.get(str(mount.get("Destination")))
                subpath = ""
                if request is not None:
                    subpath = str((request.get("VolumeOptions") or {}).get("Subpath") or "")
                seen |= facts.under(subpath, container)
            elif kind == "bind" and source == facts.data:
                seen |= facts.contents
            elif kind == "bind" and source.startswith(facts.data + "/"):
                seen |= facts.under(source[len(facts.data) + 1 :], container)
            elif kind == "bind" and _is_ancestor(source, facts.data):
                seen.add(f"{ANCESTOR}{source}")
        return frozenset(seen)

    def containers(self) -> list[str]:
        out = self._compose("ps", "-a", "--format", "json", check=False).stdout.strip()
        return [json.loads(line)["Name"] for line in out.splitlines() if line]

    def volumes(self) -> list[str]:
        out = subprocess.run(  # noqa: S603 - a fixed program
            ["docker", "volume", "ls", "--format", "{{.Name}}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return [name for name in out.split() if name.startswith(f"{self.project}_")]

    def down(self) -> None:
        self._compose("down", "-v", "--remove-orphans", check=False)


#: Where the database service keeps its data; how ``postgres_service`` tells it from
#: ``secrets-init``, which runs the same image.
POSTGRES_DATA = "/var/lib/postgresql/data"

#: How an ancestor mount is reported: a name no declaration can hold, so it always fails.
ANCESTOR = "ancestor-of-volume:"


@dataclass(frozen=True)
class VolumeFacts:
    """A volume's location, on the host and as a mount table names it, and its contents."""

    name: str
    data: str
    device: str
    data_on_device: str
    contents: frozenset[str]

    def under(self, rel: str, container: str) -> frozenset[str]:
        """The names a mount of ``rel`` inside the volume exposes; ``""`` is the whole volume."""
        if not rel:
            return self.contents
        if rel in self.contents:
            return frozenset({rel})
        raise AssertionError(f"{container}: mounts {rel!r} of {self.name}, which it does not hold")


def _is_ancestor(path: str, of: str) -> bool:
    """``path`` is a strict ancestor directory of ``of``."""
    return path == "/" or of.startswith(path.rstrip("/") + "/")


def _docker(*argv: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - a fixed program
        ["docker", *argv], capture_output=True, text=True, check=check, timeout=600
    )


def _unescape(field: str) -> str:
    """A ``mountinfo`` field as a path: the kernel writes space, tab, newline and backslash as
    three-digit octal escapes."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


#: The image reference in the generated compose file that these tests substitute. Matched as a
#: substring of ``image:``, so the digest pin and any tag both hit.
API_IMAGE_NAME = "oaf-api"


def _override_for(disposable: "Install", image: str, into: Path) -> Path:
    """An override naming ``image:`` for every service that runs the api image, and nothing else.

    Derived from the resolved file rather than from a service list written here: the install's
    service names are the glue generator's, and a release that adds a second api-image service --
    a worker, a one-shot -- would otherwise keep the pinned digest while the rest of the install
    ran the branch, which is the hardest version of this to notice.
    """
    config = disposable.config()
    services = config.get("services")
    if not isinstance(services, dict):
        raise pytest.UsageError(f"{COMPOSE_ENV}: the resolved compose file declares no services")
    running_api = sorted(
        name
        for name, body in services.items()
        if isinstance(body, dict) and API_IMAGE_NAME in str(body.get("image", ""))
    )
    if not running_api:
        raise pytest.UsageError(
            f"{COMPOSE_ENV}: no service runs an image named {API_IMAGE_NAME!r}, so there is "
            f"nothing for {IMAGE_ENV} to substitute and these tests would run the published "
            f"image instead of this branch"
        )
    path = into / "oaf-smoke-override.yaml"
    if '"' in image or "\n" in image:
        raise pytest.UsageError(f"{IMAGE_ENV} is not an image reference")
    body = "services:\n" + "".join(f'  {name}:\n    image: "{image}"\n' for name in running_api)
    path.write_text(body)
    return path


@pytest.fixture
def install(tmp_path: Path) -> Iterator[Install]:
    """A disposable install, torn down with its volumes, and checked to be gone."""
    project = f"{PROJECT_PREFIX}{uuid.uuid4().hex[:8]}"
    compose_file = Path(_required(COMPOSE_ENV, "compose file"))
    image = _required(IMAGE_ENV, "api image")
    if not compose_file.is_file():
        raise pytest.UsageError(f"{COMPOSE_ENV}={compose_file} is not a file")
    disposable = Install(project=project, compose_file=compose_file, image=image)
    disposable.override = _override_for(disposable, image, tmp_path)
    try:
        yield disposable
    finally:
        disposable.down()
        left = disposable.containers()
        volumes = disposable.volumes()
        assert left == [], f"{project}: containers left behind: {left}"
        assert volumes == [], f"{project}: volumes left behind: {volumes}"


@contextmanager
def operator_workspace() -> Iterator[Path]:
    """The operator's working directory for a host-side command: ``0700``, outside ``tmp_path``,
    and removed however the block exits.

    It holds plaintext -- copied master keys, a service login's password -- and pytest keeps
    ``tmp_path`` after a run, so it is never there. The removal is checked rather than trusted: a
    teardown that failed quietly would leave a master key on a shared runner.
    ``test_backup_restore.py`` holds this to removing it when the block raises.
    """
    path = Path(tempfile.mkdtemp(prefix="oaf-operator-"))
    assert (path.stat().st_mode & 0o777) == 0o700, f"{path} is not 0700"
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
        assert not path.exists(), f"{path}: the operator's plaintext files were left behind"


@pytest.fixture
def operator_dir() -> Iterator[Path]:
    """``operator_workspace`` as a fixture, for the install tests."""
    with operator_workspace() as path:
        yield path


# --- what an install run must have selected --------------------------------------------------

#: The install tests, written out. The marker decides **where** they run; this decides that a run
#: which claims to have run them ran **all** of them.
#:
#: Why both: a marker expression cannot answer "how many". `-m install` that selects nothing exits
#: 5 (`no tests ran`), which is a failure — but `-m install` that selects **three of six**, because
#: a merge dropped a test or a rename lost its marker, exits 0 and reads exactly like a passing
#: install suite. That is the failure this list exists for, and it is the whole reason the ticket
#: says *zero selected must be a failure*: zero is the case that announces itself, and a short
#: count is the one that does not.
INSTALL_TESTS = (
    "test_compose_up_starts_everything_with_no_edits_and_prints_link",
    "test_first_boot_writes_one_login_per_service_and_no_superuser_password",
    "test_each_service_reads_only_its_own_service_token",
    "test_first_boot_never_creates_a_master_key",
    "test_commands_refuse_without_maint_credential",
    "test_maint_credential_not_on_secrets_volume",
    "test_each_service_mounts_exactly_the_secrets_its_compose_declares",
    "test_backup_includes_postgres_and_sealed_master_key_backups",
    "test_backup_excludes_retired_master_key_past_retention",
    "test_restore_onto_fresh_install_brings_back_rows_files_and_secrets",
    "test_restore_with_the_wrong_passphrase_leaves_the_key_directory_empty",
    "test_restore_killed_mid_way_leaves_a_database_only_install",
    "test_upgrade_check_refuses_when_disk_short",
    "test_upgrade_check_never_touches_live_database",
    "test_upgrade_check_always_drops_scratch_database",
    "test_upgrade_check_reports_what_would_break",
    "test_upgrade_check_on_the_previous_release",
)


def _install_names(items: list[pytest.Item]) -> list[str]:
    """The install-marked tests among ``items``, by their own name."""
    return sorted(
        {
            getattr(item, "originalname", item.name)
            for item in items
            if item.get_closest_marker("install") is not None
        }
    )


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Deselect the install tests unless ``--install`` was passed; then refuse unless the selection
    is **exactly** the expected set, all of which will actually execute.

    ``trylast`` so pytest's own marker filtering has already happened, and so the item list is the
    one a run would have used.

    A ``UsageError`` rather than a failing test: there is no test to fail when the **selection** is
    the thing that is broken, and it exits 4 before any container is started.
    """
    if not config.getoption("--install"):
        keep = [item for item in items if item.get_closest_marker("install") is None]
        dropped = [item for item in items if item.get_closest_marker("install") is not None]
        if dropped:
            config.hook.pytest_deselected(items=dropped)
            items[:] = keep
        return
    chosen = [item for item in items if item.get_closest_marker("install") is not None]
    selected = _install_names(items)
    if not selected:
        return
    missing = sorted(set(INSTALL_TESTS) - set(selected))
    unexpected = sorted(set(selected) - set(INSTALL_TESTS))
    if missing or unexpected:
        raise pytest.UsageError(
            f"an install run selected {len(selected)} install tests, "
            f"expecting {len(INSTALL_TESTS)} by name. "
            f"Missing: {missing or 'none'}. Not in INSTALL_TESTS: {unexpected or 'none'}. "
            "Either a test lost its marker or was renamed without updating INSTALL_TESTS in "
            "tests/commands/conftest.py -- and a short selection exits 0 and reads exactly like a "
            "passing install suite, which is why this refuses instead."
        )
    # **A skipped install test is collected**, so the check above cannot see one: the name is
    # selected and the body never runs. Found by mutating a `@pytest.mark.skip` onto one of the
    # six, which that check passed with `6 tests collected`. A skip is also the first thing anyone
    # reaches for to make a red install job green, which is exactly when it must not be available.
    not_running = sorted(
        getattr(item, "originalname", item.name)
        for item in chosen
        if any(item.get_closest_marker(mark) is not None for mark in ("skip", "skipif", "xfail"))
    )
    if not_running:
        raise pytest.UsageError(
            f"these install tests carry a skip, skipif or xfail marker: {not_running}. An install "
            "test must execute: every one of those three leaves the name selected, the body "
            "unexecuted, and the run exiting 0 -- `skip` and `xfail(run=False)` never call it at "
            "all, and a plain `xfail` reports `xfailed` and passes. All three therefore read as a "
            "suite that passed. If one cannot run, say so where the reason lives: deselect it by "
            "name with the issue that turns it back on, as this directory did before oaf-api#247, "
            "or do not merge it."
        )


def pytest_addoption(parser: pytest.Parser) -> None:
    """``--install``: run the install tests. Nothing else turns them on.

    Not a marker expression, because one in ``addopts`` is replaceable by any later ``-m`` and
    would then silently stop excluding anything. Not an environment variable, because a flag is
    visible in the command the log records.
    """
    parser.addoption(
        "--install",
        action="store_true",
        default=False,
        help=(
            "run the tests marked `install`: they bring up a disposable install with docker "
            "compose and need OAF_SMOKE_COMPOSE and OAF_SMOKE_IMAGE "
            "(see docs/operations/install-evidence.md)"
        ),
    )


def pytest_report_collectionfinish(
    config: pytest.Config, items: list[pytest.Item]
) -> list[str] | None:
    """Name the count in the run's own output, so a human reading the log sees what ran.

    Both directions: what an install run selected, and -- on an ordinary run -- that these exist
    and how to run them, so "6 deselected" is not a number somebody has to go and look up.
    """
    selected = _install_names(items)
    if selected:
        return [
            f"install tests selected: {len(selected)} of {len(INSTALL_TESTS)} "
            f"({', '.join(selected)})"
        ]
    if not config.getoption("--install"):
        return [
            f"install tests deselected: {len(INSTALL_TESTS)} (pass --install to run them; they "
            "need docker compose -- docs/operations/install-evidence.md)"
        ]
    return None
