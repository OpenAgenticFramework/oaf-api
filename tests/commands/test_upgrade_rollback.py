# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin upgrade``, ``rollback`` and ``restore-drill`` (oaf-api#136, contract M17 2b).

**What is here runs anywhere**: each command's own decisions, with its database calls replaced, and
the boundary with ``docker compose``. The same flows against a real Postgres -- the commands' SQL as
``oaf_maint``, the name swap, the reapplied database-level state, the guard, and M3's own key
restore on the drill's copy -- are ``tests/m17/test_upgrade_rollback_db.py``.

**The four install tests oaf-api#136 names are not here**, and neither is the drill against a real
install. They drive the commands from the host against a compose install, which needs the harness
of oaf-api#333, and every one of them restores a dump as ``oaf_maint`` -- which oaf-api#134 measured
failing on an install today (``must be able to SET ROLE`` on 30 object-owning roles) and which
waits on a ruling there. They are absent rather than stubbed for the reason #134 gave:
``install.yml`` selects ``-m install`` across this directory, and a marked body that raises would
turn the shared install job red for every other lane.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from oaf_api.m03_vault.lifecycle import BackupInvalid
from oaf_api.m17_setup.commands import drill, maintenance, oaf_admin, rollback, upgrade_run
from oaf_api.m17_setup.commands import first_boot as fb
from oaf_api.m17_setup.commands.backup import (
    BACKUP_FORMAT,
    DUMP_NAME,
    KEYS_DIR,
    MANIFEST_NAME,
    BackupResult,
)
from oaf_api.m17_setup.commands.drill import (
    DrillFailed,
    FilesChecked,
    KeysOpened,
    compare,
    restore_drill,
)
from oaf_api.m17_setup.commands.maintenance import (
    ComposeServices,
    MaintenanceError,
    split_services,
)
from oaf_api.m17_setup.commands.rollback import RollbackRefused
from oaf_api.m17_setup.commands.upgrade_run import CHECK_WINDOW, UpgradeRefused, upgrade
from oaf_api.m17_setup.commands.workflow_checks import WorkflowsChecked

#: The checked image id (its configuration digest) and the registry digest it was pulled by.
DIGEST = "sha256:" + "a" * 64
REPO = "ghcr.io/x/oaf-api@sha256:" + "b" * 64
OTHER = "ghcr.io/x/oaf-api@sha256:" + "c" * 64
NOW = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)
CONNINFO = "host=db.example port=5432 dbname=oaf user=oaf_maint password=s3cret"


@pytest.fixture(autouse=True)
def no_records(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    """Every ``maintenance_records`` write, captured instead of sent."""
    written: list[tuple[str, dict[str, Any]]] = []

    async def write(self: maintenance.Record, conninfo: str, statement: Any, params: Any) -> None:
        written.append((conninfo, dict(params)))

    monkeypatch.setattr(maintenance.Record, "_write", write)
    return written


class Services:
    def __init__(self, *, fail_start: Sequence[str] = ()) -> None:
        self.calls: list[tuple[str, list[str]]] = []
        self.fail_start = [str(f) for f in fail_start]
        self.pinned: dict[str, str] = {"api": REPO, "migrate": REPO, "pg": "postgres:16"}
        #: What `docker image inspect` says each reference is.
        self.ids: dict[str, str] = {
            REPO: DIGEST, "ghcr.io/x/oaf-api:0.3.0": DIGEST, OTHER: "sha256:" + "d" * 64,
        }  # fmt: skip

        #: The current release's images: the api and its migrate step, by the api repository.
        self.current: dict[str, str] = {
            "api": "ghcr.io/x/oaf-api:0.2.0", "migrate": "ghcr.io/x/oaf-api:0.2.0",
            "pg": "postgres:16",
        }  # fmt: skip
        self.not_ready: str | None = None
        #: The service tokens the new release declares, and what reading them answered.
        self.expected: set[str] = set()
        self.hashes: dict[str, str] = {}

    async def images(self, files: Sequence[Path]) -> dict[str, str]:
        return dict(self.current if "current" in str(files[0]) else self.pinned)

    async def wait_ready(self, files: Sequence[Path]) -> None:
        self.calls.append(("ready", [str(f) for f in files]))
        if self.not_ready:
            raise MaintenanceError(f"the install did not come up: {self.not_ready}")

    async def database_services(self, files: Sequence[Path]) -> list[str]:
        return ["pg"]

    async def image_id(self, ref: str) -> str | None:
        return self.ids.get(ref)

    async def stop(self, files: Sequence[Path]) -> list[str]:
        self.calls.append(("stop", [str(f) for f in files]))
        return ["api"]

    async def start(self, files: Sequence[Path]) -> None:
        self.calls.append(("start", [str(f) for f in files]))
        if any(str(f) in self.fail_start for f in files):
            raise MaintenanceError("the migrate step exited 1")

    async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]:
        self.calls.append(("token_hashes", [str(f) for f in files]))
        return dict(self.hashes)

    async def expected_tokens(self, files: Sequence[Path]) -> set[str]:
        return set(self.expected)


def _set(out: Path, sealed: int = 0) -> BackupResult:
    out.mkdir(parents=True)
    (out / KEYS_DIR).mkdir()
    for i in range(sealed):
        (out / KEYS_DIR / f"{i:03d}.sealed").write_bytes(b"sealed")
    (out / DUMP_NAME).write_bytes(b"dump")
    (out / "objects").mkdir()
    (out / "objects" / "index.json").write_text("[]")
    (out / MANIFEST_NAME).write_text(
        f'{{"format": {BACKUP_FORMAT}, "sealed_key_count": {sealed}, '
        f'"objects": "objects", "object_count": 0}}'
    )
    return BackupResult(
        out=out, record_id=uuid.uuid4(), sealed_key_count=sealed,
        started_at=NOW, finished_at=NOW,
    )  # fmt: skip


# --- the boundary with docker compose -------------------------------------------------------------


def _config(**services: dict[str, Any]) -> dict[str, Any]:
    return {"services": services}


PG = {"image": "postgres:16", "volumes": [{"type": "volume", "target": maintenance.POSTGRES_DATA}]}


def test_the_database_service_is_told_from_secrets_init_and_never_stopped() -> None:
    config = _config(
        postgres=PG,
        **{"secrets-init": {"image": "postgres:16"}},
        api={"image": "ghcr.io/x/oaf-api@sha256:1"},
    )
    assert split_services(config) == (["postgres"], ["api", "secrets-init"])


#: The database image the release pins (glue compose.yaml since glue#346): pgvector's build of
#: Postgres, by digest. `postgres:16` above is this file's assumption, not the release.
PGVECTOR = (
    "pgvector/pgvector:0.8.0-pg16@sha256:"
    "a132765ec351c65111b5b675928a3a0515a466a40f97277329db8b8209ad8bc9"
)


def test_the_release_s_pgvector_database_is_the_database_service() -> None:
    """glue release gate run 47297849371: on the release's own compose file `oaf-admin upgrade`
    refused with "expected one database service, the compose file has []", since only an image
    named ``postgres:`` counted. secrets-init runs the same image with no data mount."""
    config = _config(
        postgres={
            "image": PGVECTOR,
            "volumes": [
                {"type": "volume", "source": "pgdata", "target": maintenance.POSTGRES_DATA}
            ],
        },
        **{
            "secrets-init": {
                "image": PGVECTOR,
                "volumes": [{"type": "volume", "target": "/run/oaf/secrets"}],
            }
        },
        api={"image": "ghcr.io/x/oaf-api@sha256:1"},
    )
    assert split_services(config) == (["postgres"], ["api", "secrets-init"])


@pytest.mark.parametrize(
    "image",
    [
        "postgres:16",
        "postgres",
        "docker.io/library/postgres:16.4@sha256:" + "a" * 64,
        "pgvector/pgvector:pg16",
        PGVECTOR,
        "registry.local:5000/pgvector/pgvector:0.8.0-pg16",
        # The pin since OpenAgenticFramework#197: our own build, by digest.
        "ghcr.io/openagenticframework/oaf-postgres@sha256:"
        "c1c5fc7691c9135132a841080b8bc109b008293ee3f3af343e6b12f10b776c29",
    ],
)
def test_postgres_and_its_pgvector_build_are_database_images(image: str) -> None:
    config = _config(db={**PG, "image": image}, api={"image": "oaf-api"})
    assert split_services(config) == (["db"], ["api"])


@pytest.mark.parametrize(
    "image",
    [
        "postgres-exporter:1",
        "oaf-api",
        "ghcr.io/x/oaf-api@sha256:1",
        "notpostgres:16",
        "registry.local:5000/oaf-api",
        "pgvector/pgvector-tools:1",
        "ghcr.io/openagenticframework/oaf-postgres-exporter:1",
        "ghcr.io/other/oaf-postgres:16",
    ],
)
def test_an_image_merely_named_like_postgres_is_not_the_database(image: str) -> None:
    """Data mounted at the Postgres path is not enough: misidentifying the database stops it."""
    with pytest.raises(MaintenanceError):
        split_services(_config(db={**PG, "image": image}))


@pytest.mark.parametrize("second", [None, "postgres:16"])
@pytest.mark.parametrize(
    "image",
    [
        "mirror.local/project/postgres:16",
        "mirror.local:5000/hub/library/postgres:16@sha256:" + "a" * 64,
        "mirror.local/project/pgvector/pgvector:0.8.0-pg16",
        "mirror.local/project/openagenticframework/oaf-postgres:1",
        "project/postgres:16",
    ],
)
def test_a_database_image_under_a_nested_path_is_refused_by_name(
    image: str, second: str | None
) -> None:
    """oaf-api#30: a database pulled through a mirror that nests it was not recognised, so with a
    second, plainly named database beside it that one was taken and the real one stopped. Alone or
    beside another, the refusal names the service and its image."""
    services: dict[str, dict[str, Any]] = {"db": {**PG, "image": image}, "api": {"image": "a"}}
    if second is not None:
        services["other"] = {**PG, "image": second}
    with pytest.raises(MaintenanceError) as refused:
        split_services(_config(**services))
    assert f"db ({image})" in str(refused.value)


@pytest.mark.parametrize(
    "image",
    [
        "postgres-exporter:1",
        "mirror.local/project/postgres-exporter:1",
        "pgvector/pgvector-tools:1",
        "mirror.local/project/pgvector/pgvector-tools:1",
    ],
)
def test_a_tool_named_like_the_database_does_not_stand_in_its_way(image: str) -> None:
    config = _config(db=PG, tool={**PG, "image": image})
    assert split_services(config) == (["db"], ["tool"])


def test_a_nested_image_that_holds_no_data_is_not_a_database() -> None:
    """secrets-init runs the database's image without its data directory, mirrored or not."""
    config = _config(db=PG, **{"secrets-init": {"image": "mirror.local/project/postgres:16"}})
    assert split_services(config) == (["db"], ["secrets-init"])


def test_two_databases_are_refused_with_both_named() -> None:
    with pytest.raises(MaintenanceError) as refused:
        split_services(_config(a=PG, b={**PG, "image": PGVECTOR}))
    assert "a (postgres:16)" in str(refused.value)
    assert f"b ({PGVECTOR})" in str(refused.value)


@pytest.mark.parametrize(
    "config",
    [_config(api={"image": "oaf-api"}), _config(a=PG, b=PG), {"services": {}}, {}],
)
def test_no_single_database_service_is_a_refusal(config: dict[str, Any]) -> None:
    """Misidentifying the database would stop it too, and the backup next would find nothing."""
    with pytest.raises(MaintenanceError):
        split_services(config)


async def test_compose_is_driven_by_argv_with_the_project_and_every_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran: list[list[str]] = []
    compose = ComposeServices("oaf-prod")

    async def fake(argv: list[str], what: str) -> str:
        ran.append(argv)
        if what == "config":
            return json.dumps({"services": {"postgres": PG, "api": {"image": "oaf-api"}}})
        return ""

    monkeypatch.setattr(ComposeServices, "_run", lambda _self, argv, what: fake(argv, what))
    files = [Path("/srv/oaf/compose.yaml"), Path("/srv/oaf/override.yaml")]
    assert await compose.stop(files) == ["api"]
    await compose.start(files)
    base = [
        "docker", "compose", "--project-name", "oaf-prod",
        "--file", "/srv/oaf/compose.yaml", "--file", "/srv/oaf/override.yaml",
    ]  # fmt: skip
    assert ran == [
        [*base, "config", "--format", "json"],
        [*base, "stop", "api"],
        # `start` reads the file first: it declares no network with address settings, so
        # nothing is inspected and nothing is taken down (oaf-api#450).
        [*base, "config", "--format", "json"],
        [*base, "up", "--detach"],
    ]


# --- upgrade --------------------------------------------------------------------------------------


@pytest.fixture
def composes(tmp_path: Path) -> tuple[Path, Path]:
    current, nxt = tmp_path / "current.yaml", tmp_path / "next.yaml"
    current.write_text("# current\n")
    nxt.write_text("# next\n")
    return current, nxt


def _check(monkeypatch: pytest.MonkeyPatch, found: tuple[str, datetime, str | None] | None) -> None:
    """The newest check, as ``(result, finished_at, image id)``; the ref is the api's tag."""
    image = None
    if found is not None and found[2] is not None:
        image = upgrade_run.CheckedImage(id=found[2], ref="ghcr.io/x/oaf-api:0.3.0")
    row = None if found is None else (found[0], found[1], image)
    monkeypatch.setattr(upgrade_run, "last_check", lambda _c, _v: row)


async def _run_upgrade(
    tmp_path: Path,
    composes: tuple[Path, Path],
    services: Services,
    take: Any = None,
    non_api: Sequence[str] = (),
) -> Any:
    current, nxt = composes

    async def take_backup(out: Path) -> BackupResult:
        return _set(out)

    return await upgrade(
        to_version="0.3.0",
        out=tmp_path / "upgrade",
        conninfo=CONNINFO,
        compose_files=[current],
        to_compose_files=[nxt],
        services=services,
        take_backup=take or take_backup,
        non_api_services=non_api,
        clock=lambda: NOW,
    )


@pytest.mark.parametrize(
    "found",
    [
        None,
        ("failed", NOW - timedelta(minutes=1), DIGEST),
        ("ok", NOW - CHECK_WINDOW - timedelta(seconds=1), DIGEST),
    ],
)
async def test_upgrade_changes_nothing_without_a_recent_passing_check(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
    found: tuple[str, datetime, str | None] | None,
) -> None:
    _check(monkeypatch, found)
    services = Services()
    with pytest.raises(UpgradeRefused, match="upgrade.dry_run_failed"):
        await _run_upgrade(tmp_path, composes, services)
    assert services.calls == [] and no_records == [] and not (tmp_path / "upgrade").exists()


async def test_the_checked_image_by_its_own_id_is_accepted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, composes: tuple[Path, Path]
) -> None:
    """The positive control for the pin: a local build named by its id, as a test install has."""
    _check(monkeypatch, ("ok", NOW, DIGEST))
    services = Services()
    services.pinned = {"api": DIGEST}
    services.ids[DIGEST] = DIGEST
    await _run_upgrade(tmp_path, composes, services)
    assert [c[0] for c in services.calls] == ["stop", "start", "token_hashes", "ready"]


async def test_exactly_the_window_is_still_recent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, composes: tuple[Path, Path]
) -> None:
    _check(monkeypatch, ("ok", NOW - CHECK_WINDOW, DIGEST))
    await _run_upgrade(tmp_path, composes, Services())


async def test_a_new_release_that_fails_to_start_leaves_the_backup_recorded_for_rollback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
) -> None:
    """The upgrade a rollback exists for: the migrate step failed on start."""
    _check(monkeypatch, ("ok", NOW, DIGEST))
    services = Services(fail_start=[composes[1]])
    with pytest.raises(MaintenanceError):
        await _run_upgrade(tmp_path, composes, services)
    closing = no_records[-1][1]
    assert closing["result"] == "failed"
    report = json.loads(closing["report"])
    assert report["steps"] == ["stopped", "backed_up"]
    assert report["backup"]["out"].endswith("upgrade/backup")


async def test_an_interrupted_upgrade_closes_its_record_as_interrupted(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
) -> None:
    _check(monkeypatch, ("ok", NOW, DIGEST))

    async def cancelled(out: Path) -> BackupResult:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await _run_upgrade(tmp_path, composes, Services(), take=cancelled)
    assert no_records[-1][1]["result"] == "interrupted"


@pytest.mark.parametrize("digest", [None, "latest", "sha256:short"])
async def test_a_pass_that_names_no_digest_is_refused(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
    digest: str | None,
) -> None:
    """Refused for THIS reason, not because the compose pin then fails to match."""
    _check(monkeypatch, ("ok", NOW, digest))
    services = Services()
    with pytest.raises(UpgradeRefused) as refused:
        await _run_upgrade(tmp_path, composes, services)
    assert "recorded no image id" in refused.value.detail
    assert services.calls == [] and no_records == []


@pytest.mark.parametrize(
    "pinned",
    [
        # A tag, even one that resolves to the checked image today: it can be moved.
        {"api": "ghcr.io/x/oaf-api:0.3.0"},
        {"api": REPO, "worker": "ghcr.io/x/oaf-api:0.3.0"},
        # Pinned by digest, but to another build than the one the check migrated with.
        {"api": OTHER},
        # Nothing runs the api image.
        {"ui": "ghcr.io/x/oaf-ui@sha256:" + "a" * 64},
    ],
)
async def test_the_new_release_must_pin_the_checked_digest_never_a_tag(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
    pinned: dict[str, str],
) -> None:
    _check(monkeypatch, ("ok", NOW, DIGEST))
    services = Services()
    services.pinned = pinned
    with pytest.raises(UpgradeRefused, match="upgrade.dry_run_failed") as refused:
        await _run_upgrade(tmp_path, composes, services)
    assert DIGEST in refused.value.detail
    assert services.calls == [] and no_records == [] and not (tmp_path / "upgrade").exists()


async def test_a_renamed_service_with_another_repository_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, composes: tuple[Path, Path]
) -> None:
    """Repository AND name changed: nothing about the image name exempts it. Only the database
    and the declared non-API services are exempt; everything else runs the checked image."""
    _check(monkeypatch, ("ok", NOW, DIGEST))
    services = Services()
    services.pinned = {
        "api": REPO, "migrate-v2": "registry.local/renamed@sha256:" + "f" * 64,
        "pg": "postgres:16",
    }  # fmt: skip
    with pytest.raises(UpgradeRefused) as refused:
        await _run_upgrade(tmp_path, composes, services)
    assert "['migrate-v2']" in refused.value.detail
    assert services.calls == []


async def test_only_declared_non_api_services_and_the_database_are_exempt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, composes: tuple[Path, Path]
) -> None:
    _check(monkeypatch, ("ok", NOW, DIGEST))
    services = Services()
    services.pinned = {
        "api": REPO, "migrate": REPO, "pg": "postgres:16",
        "ui": "ghcr.io/x/oaf-ui@sha256:" + "a" * 64,
    }  # fmt: skip
    # Undeclared, the ui is held to the api image and refused.
    with pytest.raises(UpgradeRefused) as refused:
        await _run_upgrade(tmp_path, composes, services)
    assert "['ui']" in refused.value.detail
    # Declared, it is exempt and the upgrade runs.
    await _run_upgrade(tmp_path / "again", composes, services, non_api=["ui"])
    assert [c[0] for c in services.calls] == ["stop", "start", "token_hashes", "ready"]


def test_api_services_are_everything_but_the_exempt() -> None:
    target = {"api": "a", "migrate": "b", "ui": "c", "pg": "postgres:16"}
    assert upgrade_run.api_services(target, {"pg", "ui"}) == ["api", "migrate"]


async def test_an_upgrade_is_ok_only_once_the_migrate_steps_and_services_are_up(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
) -> None:
    _check(monkeypatch, ("ok", NOW, DIGEST))
    services = Services()
    services.not_ready = "migrate exited 1"
    with pytest.raises(MaintenanceError, match="migrate exited 1"):
        await _run_upgrade(tmp_path, composes, services)
    closing = no_records[-1][1]
    assert closing["result"] == "failed"
    assert json.loads(closing["report"])["steps"] == [
        "stopped", "backed_up", "started_target", "tokens_registered",
    ]  # fmt: skip


ONE_SHOT = {
    "services": {
        "migrate": {"image": "a"},
        "api": {
            "image": "a",
            "restart": "unless-stopped",
            "depends_on": {"migrate": {"condition": "service_completed_successfully"}},
            "healthcheck": {"test": ["CMD", "true"]},
        },
    }
}


@pytest.mark.parametrize(
    ("rows", "up", "failed"),
    [
        ([{"Service": "migrate", "State": "exited", "ExitCode": 0},
          {"Service": "api", "State": "running", "Health": "healthy"}], True, []),
        ([{"Service": "migrate", "State": "exited", "ExitCode": 1},
          {"Service": "api", "State": "running", "Health": "healthy"}], False,
         ["migrate exited 1"]),
        ([{"Service": "migrate", "State": "running", "ExitCode": 0},
          {"Service": "api", "State": "running", "Health": "healthy"}], False, []),
        ([{"Service": "migrate", "State": "exited", "ExitCode": 0},
          {"Service": "api", "State": "running", "Health": "starting"}], False, []),
        ([{"Service": "migrate", "State": "exited", "ExitCode": 0},
          {"Service": "api", "State": "running", "Health": "unhealthy"}], False,
         ["api unhealthy"]),
        ([{"Service": "migrate", "State": "exited", "ExitCode": 0}], False, []),  # api not yet
    ],
)  # fmt: skip
def test_readiness_waits_for_the_migrate_step_to_exit_zero_and_the_api_to_be_healthy(
    rows: list[dict[str, Any]], up: bool, failed: list[str]
) -> None:
    done, failures, _ = maintenance.readiness(ONE_SHOT, rows)
    assert (done, failures) == (up, failed)


def test_ps_output_is_read_as_an_array_or_as_lines() -> None:
    row = {"Service": "api", "State": "running"}
    assert maintenance.parse_ps(json.dumps([row])) == [row]
    assert maintenance.parse_ps(json.dumps(row) + "\n" + json.dumps(row)) == [row, row]
    assert maintenance.parse_ps("") == []


# --- the service tokens a new release adds (oaf-api#439) -----------------------------------------

TOKENS_CONFIG = {
    "services": {
        "secrets-init": {"image": "postgres:16", "volumes": [{"target": "/run/oaf/tokens/api"}]},
        "first-boot": {
            "image": REPO,
            "command": ["oaf-admin", "first-boot"],
            "volumes": [
                {"source": "oaf-token-api", "target": "/run/oaf/tokens/api"},
                {"source": "oaf-token-triggers", "target": "/run/oaf/tokens/triggers"},
            ],
        },
        "api": {"image": REPO},
    },
    "volumes": {"oaf-token-api": {}, "oaf-token-triggers": {}, "oaf-secrets": {}},
}


@pytest.mark.parametrize(
    "body",
    [
        {"command": ["oaf-admin", "first-boot"]},
        {"command": ["oaf-admin", "first-boot", "--tokens-root", "/t", "--secrets-dir", "/s"]},
        {"command": "oaf-admin first-boot --tokens-root=/t"},
        {"entrypoint": ["oaf-admin"], "command": ["first-boot", "--secrets-dir", "/s"]},
        {"labels": {"org.openagenticframework.role": "token-writer"}, "command": ["x"]},
        {"labels": ["org.openagenticframework.role=token-writer"]},
    ],
)
def test_the_token_writer_is_recognised_by_role_with_any_flags(body: dict[str, Any]) -> None:
    config = {"services": {"boot": body, "api": {"command": ["oaf-api"]}}}
    assert maintenance.token_writer(config) == "boot"


def test_the_token_writer_by_name_and_never_two() -> None:
    assert maintenance.token_writer(TOKENS_CONFIG) == "first-boot"
    assert maintenance.token_writer({"services": {"first-boot": {"command": ["x"]}}}) == (
        "first-boot"
    )
    assert maintenance.token_writer({"services": {"api": {"command": ["oaf-api"]}}}) is None
    two = {"services": {"a": {"command": ["oaf-admin", "first-boot"]},
                        "b": {"command": ["oaf-admin", "first-boot"]}}}  # fmt: skip
    with pytest.raises(MaintenanceError, match="more than one"):
        maintenance.token_writer(two)


def test_the_writer_s_tokens_root_is_the_one_it_is_configured_with() -> None:
    root = maintenance.writer_tokens_root
    assert root({"command": ["oaf-admin", "first-boot"]}) == "/run/oaf/tokens"
    assert root({"command": ["oaf-admin", "first-boot", "--tokens-root", "/t"]}) == "/t"
    assert root({"command": "oaf-admin first-boot --tokens-root=/t2 --secrets-dir /s"}) == "/t2"


def test_the_expected_tokens_are_read_from_the_whole_file_not_the_writer() -> None:
    assert maintenance.expected_tokens(TOKENS_CONFIG) == {"api", "triggers"}
    # A reader's mount alone declares one, even with no top-level volume and no writer.
    reader = {"services": {"triggers": {"volumes": [
        {"source": "oaf-token-triggers", "target": "/run/oaf/tokens/service.token"}]}}}  # fmt: skip
    assert maintenance.expected_tokens(reader) == {"triggers"}
    assert maintenance.expected_tokens({"services": {"api": {}}}) == set()


async def test_token_hashes_runs_oaf_admin_inside_the_writer_and_reads_only_hashes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose = ComposeServices("oaf-prod")
    seen: list[list[str]] = []
    hashed = {"api": "1" * 64, "triggers": "2" * 64}

    async def fake(argv: list[str], what: str) -> str:
        seen.append(argv)
        if "config" in argv:
            return json.dumps(TOKENS_CONFIG)
        answer = {"hashes": hashed, "missing": [], "skipped": []}
        return "pulling...\n" + fb.TOKEN_HASHES_MARKER + json.dumps(answer) + "\n"

    monkeypatch.setattr(ComposeServices, "_run", lambda _self, argv, what: fake(argv, what))
    assert await compose.token_hashes([Path("/r/next.yaml")]) == hashed
    run = seen[-1]
    assert run[:6] == ["docker", "compose", "--project-name", "oaf-prod", "--file", "/r/next.yaml"]
    assert run[6:] == [
        "run", "--rm", "--no-deps", "-T", "--entrypoint", "oaf-admin", "first-boot",
        "token-hashes", "--tokens-root", "/run/oaf/tokens",
    ]  # fmt: skip


async def test_token_hashes_passes_on_the_tokens_root_the_writer_is_configured_with(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose = ComposeServices("oaf-prod")
    flagged = json.loads(json.dumps(TOKENS_CONFIG))
    flagged["services"]["first-boot"]["command"] = [
        "oaf-admin", "first-boot", "--tokens-root", "/srv/tokens", "--secrets-dir", "/srv/s",
    ]  # fmt: skip
    seen: list[list[str]] = []

    async def fake(argv: list[str], what: str) -> str:
        seen.append(argv)
        if "config" in argv:
            return json.dumps(flagged)
        return fb.TOKEN_HASHES_MARKER + json.dumps({"hashes": {}, "missing": []})

    monkeypatch.setattr(ComposeServices, "_run", lambda _self, argv, what: fake(argv, what))
    await compose.token_hashes([Path("/r/next.yaml")])
    assert seen[-1][-4:] == ["first-boot", "token-hashes", "--tokens-root", "/srv/tokens"]


async def test_tokens_declared_with_no_writer_to_read_them_is_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose = ComposeServices("oaf-prod")
    no_writer = {"services": {"api": {"image": REPO}}, "volumes": {"oaf-token-triggers": {}}}

    async def fake(argv: list[str], what: str) -> str:
        return json.dumps(no_writer)

    monkeypatch.setattr(ComposeServices, "_run", lambda _self, argv, what: fake(argv, what))
    with pytest.raises(MaintenanceError, match=r"triggers.*no first-boot service"):
        await compose.token_hashes([Path("/r/next.yaml")])


async def test_an_upgrade_that_could_not_hash_an_expected_token_fails_and_registers_nothing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
) -> None:
    """An empty (or short) answer when the release declares tokens is never a success."""
    _check(monkeypatch, ("ok", NOW, DIGEST))
    registered: list[dict[str, str]] = []
    monkeypatch.setattr(
        upgrade_run, "register_missing_tokens", lambda _c, h: registered.append(h) or {}
    )
    for hashes in ({}, {"api": "1" * 64}):
        services = Services()
        services.expected, services.hashes = {"api", "triggers"}, hashes
        with pytest.raises(MaintenanceError, match=r"expects service tokens \['triggers'\]|"
                           r"expects service tokens \['api', 'triggers'\]"):  # fmt: skip
            await _run_upgrade(tmp_path / str(len(hashes)), composes, services)
        closing = json.loads(no_records[-1][1]["report"])
        assert no_records[-1][1]["result"] == "failed"
        assert "triggers" in closing["service_tokens"]["unhashed"]
        assert "tokens_registered" not in closing["steps"]
        assert [c[0] for c in services.calls] == ["stop", "start", "token_hashes"]
    assert registered == []


async def test_a_release_with_no_token_writer_has_no_token_to_register(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compose = ComposeServices("oaf-prod")
    seen: list[list[str]] = []

    async def fake(argv: list[str], what: str) -> str:
        seen.append(argv)
        return json.dumps({"services": {"api": {"image": REPO}}})

    monkeypatch.setattr(ComposeServices, "_run", lambda _self, argv, what: fake(argv, what))
    assert await compose.token_hashes([Path("/r/next.yaml")]) == {}
    assert len(seen) == 1  # nothing was run
    # And nothing is asked of the database either: no connection is opened for an empty set.
    assert maintenance.register_missing_tokens(CONNINFO, {}) == {
        "registered": [], "already_registered": [], "kept": [],
    }  # fmt: skip


@pytest.mark.parametrize(
    ("out", "why"),
    [
        ("", "no answer"),
        (fb.TOKEN_HASHES_MARKER + "{not json", "unreadable"),
        (fb.TOKEN_HASHES_MARKER + json.dumps({"hashes": {"api": "x"}, "missing": []}),
         "unreadable"),
        (fb.TOKEN_HASHES_MARKER + json.dumps({"hashes": {"API": "1" * 64}, "missing": []}),
         "unreadable"),
        (fb.TOKEN_HASHES_MARKER + json.dumps({"hashes": {}, "missing": ["triggers"]}),
         "triggers"),
    ],
)  # fmt: skip
def test_an_answer_that_is_not_hashes_is_a_failure(out: str, why: str) -> None:
    with pytest.raises(MaintenanceError, match=why):
        maintenance.parse_token_hashes(out)


def test_token_hashes_reads_each_file_as_first_boot_does_and_prints_no_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "A" * 43
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / fb.TOKEN_FILE).write_text(token)
    (tmp_path / "triggers").mkdir()  # mounted, and first boot left nothing in it
    answer = fb.token_hashes(tmp_path, require_mounts=False)
    assert answer["hashes"] == {"api": hashlib.sha256(token.encode()).hexdigest()}
    assert answer["missing"] == ["triggers"]
    # The production default skips a directory that is not a mount point, as first boot does.
    assert fb.token_hashes(tmp_path)["hashes"] == {}
    # The command line prints the marker line, the hash and never the token. (Every directory
    # counts as a mount here, so the production path of the command line is the one driven.)
    monkeypatch.setattr(fb.os.path, "ismount", lambda _p: True)
    assert oaf_admin.main(["token-hashes", "--tokens-root", str(tmp_path)]) == 0
    printed = capsys.readouterr().out
    assert printed.startswith(fb.TOKEN_HASHES_MARKER) and token not in printed
    parsed = json.loads(printed[len(fb.TOKEN_HASHES_MARKER) :])
    assert parsed["hashes"] == answer["hashes"] and parsed["missing"] == ["triggers"]
    monkeypatch.undo()
    # A file that is not a token is first boot's failure too, naming the path.
    (tmp_path / "api" / fb.TOKEN_FILE).write_text("short")
    with pytest.raises(fb.FirstBootError, match="not a service token"):
        fb.token_hashes(tmp_path, require_mounts=False)


@pytest.mark.parametrize("bad", ["", "1.0;rm -rf /", "../x", "-flag"])
async def test_a_version_outside_a_tags_alphabet_is_refused_before_anything(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, composes: tuple[Path, Path], bad: str
) -> None:
    _check(monkeypatch, ("ok", NOW, DIGEST))
    with pytest.raises(Exception, match="not a release version"):
        await upgrade(
            to_version=bad,
            out=tmp_path / "u",
            conninfo=CONNINFO,
            compose_files=[composes[0]],
            to_compose_files=[composes[1]],
            services=Services(),
            take_backup=None,  # type: ignore[arg-type]
        )


# --- rollback -------------------------------------------------------------------------------------


@pytest.fixture
def pre_upgrade(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, composes: tuple[Path, Path]
) -> rollback.PreUpgrade:
    backup = _set(tmp_path / "pre", sealed=1).out
    found = rollback.PreUpgrade(
        record_id="u1",
        backup=backup,
        previous_compose=[composes[0]],
        target_compose=[composes[1]],
        from_version="0.2.0",
        to_version="0.3.0",
        sealed=sorted((backup / KEYS_DIR).glob("*.sealed")),
    )
    monkeypatch.setattr(rollback, "find_pre_upgrade", lambda _c: found)
    monkeypatch.setattr(rollback, "unseal_backup", lambda _b, _p: ("mk-000000000000", b"k"))
    return found


RESTORE = "oaf_restore_20261114120000_0badcafe"
REPLACED = "oaf_replaced_20261114120000_0badcafe"


class Db:
    """The database operations rollback makes, against a set of names instead of a server."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *,
        fail_rename: int | None = None,
        on_rename: Any = None,
    ) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.names = {"oaf"}
        self.fail_rename = fail_rename
        self.on_rename = on_rename
        self.renames = 0
        monkeypatch.setattr(maintenance, "create_database", self.create)
        monkeypatch.setattr(rollback, "drop_database", self.drop)
        monkeypatch.setattr(rollback, "database_exists", lambda _c, n: n in self.names)
        monkeypatch.setattr(rollback, "database_names", lambda _c, ns: self.names & set(ns))
        monkeypatch.setattr(rollback, "rename_database", self.rename)
        monkeypatch.setattr(rollback, "_close_upgrade", lambda *a: self.calls.append(("mark",)))
        monkeypatch.setattr(rollback, "_carry_upgrade", lambda *a: self.calls.append(("carry",)))
        monkeypatch.setattr(rollback, "run_suffix", lambda: "0badcafe")

    def create(self, _c: str, name: str) -> None:
        self.calls.append(("create", name))
        if name in self.names:
            raise MaintenanceError(f"creating {name} failed (42P04)")
        self.names.add(name)

    def drop(self, _c: str, name: str, *, prefix: str) -> None:
        self.calls.append(("drop", name))
        self.names.discard(name)

    def rename(self, _c: str, *, via: str, old: str, new: str) -> None:
        self.renames += 1
        if self.on_rename is not None:
            self.on_rename(self.renames)
        if self.renames == self.fail_rename:
            raise MaintenanceError("55006")
        assert via in self.names and via not in (old, new) and old in self.names
        self.calls.append(("rename", old, new, via))
        self.names.remove(old)
        self.names.add(new)


async def _run_rollback(
    services: Services, findings: list[str] | None = None, keys: list[Any] | None = None
) -> Any:
    async def restore_into(_c: str, _d: Path) -> None:
        return None

    async def restore_keys(blobs: list[bytes], _p: SecretStr) -> int:
        if keys is not None:
            keys.append(("keys", len(blobs)))
        return len(blobs)

    return await rollback.rollback(
        conninfo=CONNINFO,
        passphrase=SecretStr("p"),
        services=services,
        restore_into=restore_into,
        reapply_state=lambda _c: None,
        guard=lambda _c: list(findings or []),
        restore_keys=restore_keys,
        clock=lambda: NOW,
    )


async def test_rollback_swaps_names_restores_keys_and_starts_the_previous_release(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade, no_records: list[Any]
) -> None:
    db = Db(monkeypatch)
    services = Services()
    keys: list[Any] = []
    result = await _run_rollback(services, keys=keys)
    assert db.calls == [
        ("create", RESTORE),
        ("carry",),
        ("rename", "oaf", REPLACED, RESTORE),
        ("rename", RESTORE, "oaf", REPLACED),
        ("mark",),  # rolled back only once the swap AND the keys succeeded
    ]
    assert db.names == {"oaf", REPLACED}
    # The set's sealed keys are put back, after the swap and before the previous release starts.
    assert keys == [("keys", 1)]
    previous = str(pre_upgrade.previous_compose[0])
    assert services.calls == [
        ("stop", [str(pre_upgrade.target_compose[0])]),
        ("start", [previous]),
        ("ready", [previous]),
    ]
    assert result.replaced_database == REPLACED
    assert no_records[-1][1]["result"] == "ok"


async def test_a_wrong_passphrase_refuses_before_anything_stops(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade, no_records: list[Any]
) -> None:
    def invalid(_b: bytes, _p: SecretStr) -> Any:
        raise BackupInvalid

    monkeypatch.setattr(rollback, "unseal_backup", invalid)
    db = Db(monkeypatch)
    services = Services()
    with pytest.raises(RollbackRefused) as refused:
        await _run_rollback(services)
    assert refused.value.code == "vault.backup_invalid"
    assert services.calls == [] and db.calls == [] and no_records == []


async def test_a_previous_release_that_does_not_come_up_is_recorded_failed(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade, no_records: list[Any]
) -> None:
    Db(monkeypatch)
    services = Services()
    services.not_ready = "migrate exited 3"
    with pytest.raises(MaintenanceError, match="migrate exited 3"):
        await _run_rollback(services)
    assert no_records[-1][1]["result"] == "failed"


async def test_a_restore_name_that_was_already_taken_is_never_dropped(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade
) -> None:
    db = Db(monkeypatch)
    db.names.add(RESTORE)  # somebody else's database, by an astronomically unlucky name
    with pytest.raises(MaintenanceError, match="42P04"):
        await _run_rollback(Services())
    assert RESTORE in db.names
    assert not [c for c in db.calls if c[0] in ("drop", "rename")]


async def test_a_key_m3_refuses_leaves_the_upgrade_unmarked_so_the_rollback_can_be_retried(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade
) -> None:
    db = Db(monkeypatch)

    async def refused(_blobs: list[bytes], _p: SecretStr) -> int:
        raise MaintenanceError("sealed master-key backup 000 was refused (vault.backup_invalid)")

    with pytest.raises(MaintenanceError, match="refused"):
        await rollback.rollback(
            conninfo=CONNINFO,
            passphrase=SecretStr("p"),
            services=Services(),
            restore_into=lambda _c, _d: asyncio.sleep(0),
            reapply_state=lambda _c: None,
            guard=lambda _c: [],
            restore_keys=refused,
            clock=lambda: NOW,
        )
    assert ("carry",) in db.calls and ("mark",) not in db.calls


async def test_a_guard_finding_refuses_before_the_swap_and_drops_the_copy(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade
) -> None:
    db = Db(monkeypatch)
    services = Services()
    with pytest.raises(RollbackRefused) as refused:
        await _run_rollback(services, findings=["m99.x: no RLS"])
    assert refused.value.code == "upgrade.guard_failed"
    assert not [c for c in db.calls if c[0] == "rename"]
    assert ("drop", RESTORE) in db.calls and db.names == {"oaf"}
    target = str(pre_upgrade.target_compose[0])
    assert services.calls == [("stop", [target]), ("start", [target])]


async def test_a_failed_second_rename_puts_the_live_database_back(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade
) -> None:
    """Never leave the install with no database of its name."""
    db = Db(monkeypatch, fail_rename=2)
    with pytest.raises(MaintenanceError):
        await _run_rollback(Services())
    assert db.names == {"oaf"}, "the live name must exist and the copy must be gone"
    renames = [c for c in db.calls if c[0] == "rename"]
    assert renames[0][1:3] == ("oaf", REPLACED)
    assert renames[-1][1:3] == (REPLACED, "oaf")


async def test_a_cancellation_between_the_renames_cannot_leave_the_live_name_missing(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade, no_records: list[Any]
) -> None:
    """Cancelled while the first rename runs: the swap still finishes, and the record says so."""
    started = threading.Event()
    release = threading.Event()

    def on_rename(n: int) -> None:
        if n == 1:
            started.set()
            release.wait(5)

    db = Db(monkeypatch, on_rename=on_rename)
    task = asyncio.ensure_future(_run_rollback(Services()))
    while not started.is_set():
        await asyncio.sleep(0.01)
    task.cancel()
    # The rename is still running: the run must wait for it rather than unwind around it.
    await asyncio.sleep(0.2)
    assert not task.done(), "the rollback unwound while a rename was still running"
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert db.names == {"oaf", REPLACED}, db.names
    # Read from the names, not a flag: the run is recorded as interrupted AFTER a swap, so its row
    # is closed in the replaced database and a finished copy is written into the live one.
    closes = [c for c, params in no_records if params.get("result") == "interrupted"]
    assert len(closes) == 2
    assert f"dbname={REPLACED}" in closes[0]


def test_the_swap_repairs_its_own_half_way_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """The swap call alone, second rename failing: it puts the live name back itself."""
    db = Db(monkeypatch, fail_rename=2)
    db.names = {"oaf", RESTORE}
    with pytest.raises(MaintenanceError):
        rollback.swap(CONNINFO, live="oaf", target=RESTORE, replaced=REPLACED)
    assert db.names == {"oaf", RESTORE}


@pytest.mark.parametrize(
    ("names", "state", "after"),
    [
        ({"oaf", RESTORE}, "original", {"oaf", RESTORE}),
        ({"oaf", REPLACED}, "swapped", {"oaf", REPLACED}),
        ({REPLACED, RESTORE}, "original", {"oaf", RESTORE}),  # half-way: put back
    ],
)
def test_settling_the_names_reads_what_exists_and_is_idempotent(
    monkeypatch: pytest.MonkeyPatch, names: set[str], state: str, after: set[str]
) -> None:
    db = Db(monkeypatch)
    db.names = set(names)
    kw = {"live": "oaf", "target": RESTORE, "replaced": REPLACED}
    assert rollback.settle_names(CONNINFO, **kw) == state
    assert db.names == after
    assert rollback.settle_names(CONNINFO, **kw) in ("original", "swapped")
    assert db.names == after


def test_rollback_will_not_drop_anything_but_a_restore_copy() -> None:
    for name in ("oaf", "oaf_restore_", "oaf_replaced_1", "t5_x"):
        with pytest.raises(MaintenanceError, match="refusing to drop"):
            maintenance.drop_database(CONNINFO, name, prefix=rollback.RESTORE_PREFIX)


def test_a_replaced_name_longer_than_postgres_allows_is_refused() -> None:
    with pytest.raises(MaintenanceError, match="longer"):
        rollback.replaced_name("x" * 40, NOW, "0badcafe")


# --- restore-drill --------------------------------------------------------------------------------


def test_compare_names_each_kind_of_difference() -> None:
    before = {"a.same": "1:x", "a.moved": "1:x", "a.lost_rows": "2:x", "a.gone": "1:x"}
    after = {"a.same": "1:x", "a.moved": "2:y", "a.lost_rows": "2:x", "a.gone": "1:x"}
    restored = {"a.same": "1:x", "a.moved": "9:z", "a.lost_rows": "1:w", "a.extra": "0:"}
    failures, moved, compared = compare(before, after, restored)
    assert moved == ["a.moved"]
    assert compared == 2
    assert failures == [
        "a.gone: missing from the restored copy",
        "a.extra: in the restored copy but not in the install",
        "a.lost_rows: the restored rows differ from the install's (1 rows, want 2)",
    ]


def test_compare_of_identical_databases_is_clean() -> None:
    same = {"a.t": "3:abc"}
    assert compare(same, same, same) == ([], [], 1)


DRILL_DB = "oaf_drill_20261114120000_0badcafe"


class _Lock:
    def __init__(self, log: list[str], name: str) -> None:
        self.log, self.name = log, name
        log.append(f"lock {name}")

    def close(self) -> None:
        self.log.append(f"unlock {self.name}")


class DrillDb:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, fail_create: bool = False) -> None:
        self.dropped: list[str] = []
        self.log: list[str] = []
        snapshot = {"a.t": "1:x"}
        monkeypatch.setattr(drill.secrets, "token_hex", lambda _n: "0badcafe")
        monkeypatch.setattr(drill, "sweep_abandoned", lambda _c, **_kw: {"dropped": []})
        monkeypatch.setattr(drill, "hold_lock", lambda _c, _ns, n: _Lock(self.log, n))

        def create(_c: str, name: str) -> None:
            self.log.append(f"create {name}")
            if fail_create:
                # Created server-side, then the answer was lost: the copy exists regardless.
                raise MaintenanceError("creating it failed (08006)")

        monkeypatch.setattr(maintenance, "create_database", create)
        monkeypatch.setattr(drill, "checksums", lambda _c, _d=None: dict(snapshot))
        monkeypatch.setattr(drill, "database_exists", lambda _c, n: n not in self.dropped)
        monkeypatch.setattr(drill, "drop_database", lambda _c, n, *, prefix: self.dropped.append(n))


async def _no_workflows(_c: str) -> WorkflowsChecked:
    """The published-workflow check (oaf-api#69) as a copy with nothing published answers it.

    Supplied rather than defaulted: ``restore_drill`` takes the seam as a required argument, so a
    drill that checks no published workflow has to say so here rather than by omission. The real
    one is ``tests/m17/test_workflows_in_checks.py``.
    """
    return WorkflowsChecked(report={"ran": True})


async def _no_files(_c: str, _objects: Path, _keys: Path) -> FilesChecked:
    """The files check of a set that carries no object (see ``tests/m17`` for real files)."""
    return FilesChecked(
        restored=0, missing=0, unreferenced=0, files_verified=0, installation_verified=0,
        failures=(), store_removed=True,
    )  # fmt: skip


async def _run_drill(
    tmp_path: Path, *, restore: Any = None, keys: Any = None, sealed: int = 1
) -> Any:
    seen: dict[str, Path] = {}

    async def take(out: Path) -> BackupResult:
        return _set(out, sealed)

    async def restore_into(_c: str, _d: Path) -> None:
        return None

    async def open_keys(_c: str, blobs: list[bytes], _p: SecretStr, key_dir: Path) -> KeysOpened:
        seen["key_dir"] = key_dir
        (key_dir / "mk-000000000000.key").write_bytes(b"k")
        return KeysOpened(restored=len(blobs), active_key_file_ok=True)

    async def failing_keys(_c: str, blobs: list[bytes], _p: SecretStr, key_dir: Path) -> KeysOpened:
        seen["key_dir"] = key_dir
        (key_dir / "mk-000000000000.key").write_bytes(b"k")
        raise MaintenanceError("sealed backup 000 was refused (vault.backup_invalid)")

    try:
        return await restore_drill(
            out=tmp_path / "drill",
            conninfo=CONNINFO,
            passphrase=SecretStr("p"),
            take_backup=take,
            restore_into=restore or restore_into,
            reapply_state=lambda _c: None,
            guard=lambda _c: [],
            open_keys={"fail": failing_keys}.get(keys, open_keys),
            check_files=_no_files,
            check_workflows=_no_workflows,
            clock=lambda: NOW,
        )
    finally:
        if "key_dir" in seen:
            assert not seen["key_dir"].exists(), "the throwaway key directory survived"


async def test_a_clean_drill_passes_and_drops_its_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = DrillDb(monkeypatch)
    result = await _run_drill(tmp_path)
    assert result.keys_restored == 1 and result.tables_compared == 1
    assert db.dropped == [DRILL_DB]


async def test_a_refused_key_fails_the_drill_and_still_removes_the_key_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    db = DrillDb(monkeypatch)
    with pytest.raises(DrillFailed) as failed:
        await _run_drill(tmp_path, keys="fail")
    assert any("vault.backup_invalid" in f for f in failed.value.failures)
    assert db.dropped == [DRILL_DB]


async def test_a_restore_that_raises_still_drops_the_copy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, no_records: list[Any]
) -> None:
    db = DrillDb(monkeypatch)

    async def broken(_c: str, _d: Path) -> None:
        raise MaintenanceError("pg_restore exited 1")

    with pytest.raises(MaintenanceError):
        await _run_drill(tmp_path, restore=broken)
    assert db.dropped == [DRILL_DB]
    assert no_records[-1][1]["result"] == "failed"


async def test_the_copys_name_is_locked_and_recorded_before_it_exists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, no_records: list[Any]
) -> None:
    """Another drill's sweep drops only copies named in a record whose lock is free."""
    db = DrillDb(monkeypatch)
    await _run_drill(tmp_path)
    assert db.log[:2] == [f"lock {DRILL_DB}", f"create {DRILL_DB}"]
    assert db.log[-1] == f"unlock {DRILL_DB}"
    # The name was written to the run's record (a progress write) before the copy was created.
    progress = [p for _c, p in no_records if "report" in p and "finished_at" not in p]
    assert progress and json.loads(progress[0]["report"])["drill_database"] == DRILL_DB


async def test_a_name_that_was_already_taken_is_never_dropped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, no_records: list[Any]
) -> None:
    """A failed creation leaves the database alone: a collision is somebody else's database.
    (A creation whose answer was lost is the next drill's sweep's: its name is recorded.)"""
    db = DrillDb(monkeypatch, fail_create=True)
    with pytest.raises(MaintenanceError):
        await _run_drill(tmp_path)
    assert db.dropped == []
    assert any(DRILL_DB in str(p.get("report", "")) for _c, p in no_records)


async def test_a_drill_cancelled_while_creating_still_drops_what_it_created(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The creation finishes in its shielded worker, so the cleanup knows the copy is this run's."""
    db = DrillDb(monkeypatch)
    started, release = threading.Event(), threading.Event()

    def slow_create(_c: str, name: str) -> None:
        started.set()
        release.wait(5)
        db.log.append(f"create {name}")

    monkeypatch.setattr(maintenance, "create_database", slow_create)
    task = asyncio.ensure_future(_run_drill(tmp_path))
    while not started.is_set():
        await asyncio.sleep(0.01)
    task.cancel()
    await asyncio.sleep(0.1)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert db.dropped == [DRILL_DB]


async def test_a_set_short_of_its_manifest_fails_the_drill(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    DrillDb(monkeypatch)

    async def take(out: Path) -> BackupResult:
        result = _set(out, 2)
        (out / KEYS_DIR / "001.sealed").unlink()
        return result

    with pytest.raises(DrillFailed) as failed:
        await restore_drill(
            out=tmp_path / "drill",
            conninfo=CONNINFO,
            passphrase=SecretStr("p"),
            take_backup=take,
            restore_into=lambda _c, _d: asyncio.sleep(0),
            reapply_state=lambda _c: None,
            guard=lambda _c: [],
            open_keys=lambda _c, b, _p, _k: asyncio.sleep(0, KeysOpened(len(b), True)),
            check_files=_no_files,
            check_workflows=_no_workflows,
            clock=lambda: NOW,
        )
    assert any("states 2 sealed" in f for f in failed.value.failures)


def test_the_drill_will_not_drop_anything_but_its_own_copy() -> None:
    for name in ("oaf", "oaf_drill_", "oaf_restore_1", "oaf_dryrun_1"):
        with pytest.raises(MaintenanceError, match="refusing to drop"):
            maintenance.drop_database(CONNINFO, name, prefix=drill.DRILL_PREFIX)


class DropServer:
    """``maintenance.connect`` replaced: records each statement, and refuses the first ``refusals``
    drops with ``error`` -- what Postgres answers when ``WITH (FORCE)`` meets an autovacuum worker
    the login may not signal."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, refusals: int, error: type) -> None:
        self.refusals = refusals
        self.error = error
        self.statements: list[str] = []
        self.dropped = False
        monkeypatch.setattr(maintenance, "connect", self.connect)

    def connect(self, _conninfo: str, _database: str | None = None) -> DropServer:
        return self

    def __enter__(self) -> DropServer:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def execute(self, statement: Any, *_args: Any) -> None:
        text = repr(statement)
        self.statements.append(text)
        if "DROP DATABASE" in text:
            if self.refusals:
                self.refusals -= 1
                raise self.error("permission denied to terminate process")
            self.dropped = True


DRILL_COPY = drill.DRILL_PREFIX + "20261114T120000Z_0badcafe"


def test_a_drop_refused_while_autovacuum_holds_the_copy_is_retried_until_it_lands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import psycopg

    server = DropServer(monkeypatch, refusals=3, error=psycopg.errors.InsufficientPrivilege)
    pauses: list[float] = []
    maintenance.drop_database(CONNINFO, DRILL_COPY, prefix=drill.DRILL_PREFIX, sleep=pauses.append)
    assert server.dropped
    # The copy stops taking connections first, so autovacuum does not come back between tries.
    assert "ALLOW_CONNECTIONS false" in server.statements[0]
    assert sum("DROP DATABASE" in s for s in server.statements) == 4
    assert pauses == [0.25, 0.5, 1.0]


def test_a_drop_refused_on_every_attempt_still_fails_clearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import psycopg

    server = DropServer(monkeypatch, refusals=99, error=psycopg.errors.InsufficientPrivilege)
    pauses: list[float] = []
    with pytest.raises(MaintenanceError) as failed:
        maintenance.drop_database(
            CONNINFO, DRILL_COPY, prefix=drill.DRILL_PREFIX, sleep=pauses.append
        )
    assert str(failed.value) == (
        f"dropping {DRILL_COPY} failed (42501) after {maintenance.DROP_ATTEMPTS} attempts"
    )
    assert failed.value.__cause__ is None and failed.value.__context__ is None
    assert "s3cret" not in str(failed.value)
    assert not server.dropped
    assert sum("DROP DATABASE" in s for s in server.statements) == maintenance.DROP_ATTEMPTS
    assert len(pauses) == maintenance.DROP_ATTEMPTS - 1
    assert sum(pauses) < 10


def test_a_drop_failing_for_any_other_reason_is_not_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import psycopg

    server = DropServer(monkeypatch, refusals=99, error=psycopg.errors.ObjectInUse)
    pauses: list[float] = []
    with pytest.raises(MaintenanceError, match=r"failed \(55006\)$"):
        maintenance.drop_database(
            CONNINFO, DRILL_COPY, prefix=drill.DRILL_PREFIX, sleep=pauses.append
        )
    assert sum("DROP DATABASE" in s for s in server.statements) == 1
    assert pauses == []


# --- the command lines ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["upgrade", "--to", "0.3.0", "--out", "/x", "--project", "p", "--compose", "/a",
         "--to-compose", "/b", "--no-prompt"],
        ["rollback", "--project", "p", "--no-prompt"],
        ["restore-drill", "--out", "/x", "--no-prompt"],
    ],
)  # fmt: skip
def test_each_command_refuses_without_the_maint_credential(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    """ADR 0010 point 7a: the operator supplies ``oaf_maint``; no secrets volume is consulted."""
    monkeypatch.delenv(oaf_admin.MAINT_URL_ENV, raising=False)
    assert oaf_admin.main(argv) == 2
    assert oaf_admin.CREDENTIAL_REQUIRED in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["upgrade", "--to", "0.3.0", "--out", "/x", "--project", "p", "--compose", "/a"],
        ["rollback"],
        ["restore-drill"],
    ],
)
def test_the_command_lines_require_their_arguments(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        oaf_admin.main(argv)
    assert exited.value.code == 2


# --- a release that changes the internal network's settings (oaf-api#450) -------------------------

SUBNET = "172.28.0.0/24"
#: glue#326 gave `internal` this range; a release from before it declares the subnet alone.
NEW_RANGE = "172.28.0.128/25"
NETWORK = "oaf-prod_internal"


def _release(ip_range: str | None, api: str) -> dict[str, Any]:
    ipam: dict[str, str] = {"subnet": SUBNET}
    if ip_range is not None:
        ipam["ip_range"] = ip_range
    return {
        "services": {"postgres": PG, "api": {"image": api}},
        "networks": {"internal": {"name": NETWORK, "internal": True, "ipam": {"config": [ipam]}}},
    }


class Docker:
    """``docker compose`` for one project, as far as its network goes: what each file declares,
    the network that exists, and whether the database still answers to its service name on it.

    It behaves as Compose 2.40 was measured to on glue#330: ``up`` from a file whose address
    settings differ from the live network's recreates that network, and a database that was
    running through it is reconnected **without its service name** -- so the api of the release
    started next cannot reach it, and exits. A database started onto a network created with
    nothing on it has its name.
    """

    def __init__(
        self, monkeypatch: pytest.MonkeyPatch, configs: dict[str, dict[str, Any]], live: str | None
    ) -> None:
        self.configs = configs
        self.ran: list[list[str]] = []
        self.inspected: list[str] = []
        self.network: tuple[str, str] | None = (SUBNET, live or "")
        self.db_running = True
        self.db_named = True
        monkeypatch.setattr(ComposeServices, "_run", lambda _s, argv, what: self.run(argv))
        monkeypatch.setattr(ComposeServices, "network_ipam", lambda _s, name: self.ipam(name))
        monkeypatch.setattr(ComposeServices, "image_id", lambda _s, ref: self.image(ref))

    async def image(self, ref: str) -> str | None:
        return DIGEST if ref == REPO else None

    async def ipam(self, name: str) -> list[dict[str, Any]] | None:
        self.inspected.append(name)
        assert name == NETWORK
        if self.network is None:
            return None
        return [{"Subnet": self.network[0], "IPRange": self.network[1], "Gateway": "172.28.0.1"}]

    def wanted(self, config: dict[str, Any]) -> tuple[str, str]:
        ipam = config["networks"]["internal"]["ipam"]["config"][0]
        return str(ipam["subnet"]), str(ipam.get("ip_range") or "")

    async def run(self, argv: list[str]) -> str:
        assert argv[:4] == ["docker", "compose", "--project-name", "oaf-prod"]
        config = self.configs[argv[5]]
        verb = argv[6:]
        self.ran.append(verb)
        if verb[0] == "config":
            return json.dumps(config)
        if verb[0] == "down":
            assert "-v" not in verb and "--volumes" not in verb, "a volume would be deleted"
            self.network, self.db_running = None, False
            return ""
        if verb[0] == "up":
            if self.network != self.wanted(config):
                if self.network is not None and self.db_running:
                    self.db_named = False  # reconnected to the recreated network, nameless
                self.network = self.wanted(config)
            if not self.db_running:
                self.db_running, self.db_named = True, True
            return ""
        if verb[0] == "ps":
            api = (
                {"Service": "api", "State": "running"}
                if self.db_named
                else {"Service": "api", "State": "exited", "ExitCode": 1}
            )
            return json.dumps([{"Service": "postgres", "State": "running"}, api])
        return ""


def _docker(
    monkeypatch: pytest.MonkeyPatch, composes: tuple[Path, Path], live: str | None
) -> Docker:
    """The current release from before glue#326 (no range) and the next one (with it)."""
    current, nxt = composes
    return Docker(
        monkeypatch,
        {
            str(current): _release(None, "ghcr.io/x/oaf-api:0.2.0"),
            str(nxt): _release(NEW_RANGE, REPO),
        },
        live,
    )


def _moved_then_started(ran: list[list[str]]) -> list[list[str]]:
    """The verbs from the first `down` on (none: the network was never moved)."""
    downs = [i for i, v in enumerate(ran) if v[0] == "down"]
    return ran[downs[0] :] if downs else []


async def test_a_failed_backup_restarts_the_current_release_on_a_network_moved_with_nothing_on_it(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    composes: tuple[Path, Path],
    no_records: list[Any],
) -> None:
    """The install's database runs on the next release's network settings (the operator moved it
    before bootstrap, glue#330), so restarting the current release changes them back. That is done
    with the install down, the database started first from the current file -- never beneath it."""
    _check(monkeypatch, ("ok", NOW, DIGEST))
    docker = _docker(monkeypatch, composes, live=NEW_RANGE)

    async def failing_backup(out: Path) -> BackupResult:
        raise MaintenanceError("pg_dump exited 1")

    with pytest.raises(MaintenanceError, match="pg_dump"):
        await _run_upgrade(tmp_path, composes, ComposeServices("oaf-prod"), take=failing_backup)
    assert docker.db_named, "the database lost its service name on the recreated network"
    assert docker.network == (SUBNET, "")  # the current release's settings again
    assert _moved_then_started(docker.ran) == [
        ["down", "--remove-orphans"],
        ["up", "--detach", "--no-deps", "--wait", "postgres"],
        ["up", "--detach"],
    ]
    report = json.loads(no_records[-1][1]["report"])
    assert report["steps"] == ["stopped", "backup_failed", "restarted_previous"]


async def test_a_rollback_starts_the_previous_release_on_a_network_moved_with_nothing_on_it(
    monkeypatch: pytest.MonkeyPatch, pre_upgrade: rollback.PreUpgrade, no_records: list[Any]
) -> None:
    """The upgraded release runs on the new settings; the previous release's file has the old ones.
    Started beneath the restored database, its api could not reach it and the rollback failed."""
    Db(monkeypatch)
    previous, target = pre_upgrade.previous_compose[0], pre_upgrade.target_compose[0]
    docker = _docker(monkeypatch, (previous, target), live=NEW_RANGE)
    await _run_rollback(ComposeServices("oaf-prod", poll_seconds=0))  # type: ignore[arg-type]
    assert no_records[-1][1]["result"] == "ok"
    assert docker.db_named and docker.network == (SUBNET, "")
    assert _moved_then_started(docker.ran)[:3] == [
        ["down", "--remove-orphans"],
        ["up", "--detach", "--no-deps", "--wait", "postgres"],
        ["up", "--detach"],
    ]


async def test_a_start_on_matching_settings_takes_nothing_down(
    monkeypatch: pytest.MonkeyPatch, composes: tuple[Path, Path]
) -> None:
    """The settings are read and compared, and when they match the install keeps running."""
    docker = _docker(monkeypatch, composes, live=NEW_RANGE)
    await ComposeServices("oaf-prod").start([composes[1]])
    assert docker.inspected == [NETWORK]
    assert docker.ran == [["config", "--format", "json"], ["up", "--detach"]]
    assert docker.db_running and docker.db_named


async def test_a_network_that_does_not_exist_yet_is_left_to_compose(
    monkeypatch: pytest.MonkeyPatch, composes: tuple[Path, Path]
) -> None:
    docker = _docker(monkeypatch, composes, live=None)
    docker.network = None
    await ComposeServices("oaf-prod").start([composes[0]])
    assert [v[0] for v in docker.ran] == ["config", "up"]


async def test_a_network_still_unmoved_after_the_down_starts_nothing_else(
    monkeypatch: pytest.MonkeyPatch, composes: tuple[Path, Path]
) -> None:
    docker = _docker(monkeypatch, composes, live=NEW_RANGE)
    original = docker.run

    async def stuck(argv: list[str]) -> str:
        out = await original(argv)
        if argv[6] == "up" and "--no-deps" in argv:
            docker.network = (SUBNET, NEW_RANGE)  # something else put it back
        return out

    monkeypatch.setattr(ComposeServices, "_run", lambda _s, argv, what: stuck(argv))
    with pytest.raises(MaintenanceError, match="still has other address settings"):
        await ComposeServices("oaf-prod").start([composes[0]])
    assert docker.ran[-1][:2] == ["up", "--detach"] and "--no-deps" in docker.ran[-1]


@pytest.mark.parametrize(
    ("live", "moved"),
    [
        # The gateway Docker picked is ignored.
        ([{"Subnet": SUBNET, "IPRange": NEW_RANGE, "Gateway": "172.28.0.1"}], []),
        ([{"Subnet": SUBNET, "IPRange": ""}], [NETWORK]),  # the range alone differs
        ([{"Subnet": "172.28.9.0/24", "IPRange": NEW_RANGE}], [NETWORK]),  # the subnet differs
        ([], [NETWORK]),  # a network with no address settings of its own
        (None, []),  # no such network: Compose creates it
    ],
)  # fmt: skip
def test_networks_to_move_compares_subnet_and_range(
    live: list[dict[str, str]] | None, moved: list[str]
) -> None:
    assert maintenance.networks_to_move(_release(NEW_RANGE, REPO), {NETWORK: live}) == moved


def test_external_networks_and_networks_without_settings_are_never_moved() -> None:
    config = {
        "networks": {
            "edge": {"name": "oaf-prod_edge"},
            "shared": {
                "name": "shared", "external": True, "ipam": {"config": [{"subnet": SUBNET}]},
            },
        }
    }  # fmt: skip
    assert maintenance.addressed_networks(config) == []
    assert maintenance.networks_to_move(config, {"oaf-prod_edge": [], "shared": []}) == []


@pytest.mark.parametrize(
    ("code", "err", "expected"),
    [
        (0, b"", [{"Subnet": SUBNET, "IPRange": ""}]),
        (1, b"Error response from daemon: network oaf-prod_internal not found", None),
        (1, b"Error: No such network: oaf-prod_internal", None),
    ],
)
async def test_the_live_settings_are_read_from_docker_network_inspect(
    monkeypatch: pytest.MonkeyPatch, code: int, err: bytes, expected: Any
) -> None:
    seen: list[tuple[str, ...]] = []

    class Process:
        returncode = code

        async def communicate(self) -> tuple[bytes, bytes]:
            answer = [{"Name": NETWORK, "IPAM": {"Config": [{"Subnet": SUBNET, "IPRange": ""}]}}]
            return (json.dumps(answer).encode() if code == 0 else b""), err

    async def spawn(*argv: str, **_kw: Any) -> Process:
        seen.append(argv)
        return Process()

    monkeypatch.setattr(maintenance.asyncio, "create_subprocess_exec", spawn)
    assert await ComposeServices("oaf-prod").network_ipam(NETWORK) == expected
    assert seen == [("docker", "network", "inspect", NETWORK)]


async def test_settings_that_cannot_be_read_are_never_taken_to_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Process:
        returncode = 1

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b"Cannot connect to the Docker daemon"

    async def spawn(*_a: str, **_kw: Any) -> Process:
        return Process()

    monkeypatch.setattr(maintenance.asyncio, "create_subprocess_exec", spawn)
    with pytest.raises(MaintenanceError, match="Cannot connect"):
        await ComposeServices("oaf-prod").network_ipam(NETWORK)


def _inspect(*config: Any) -> list[dict[str, Any]]:
    return [{"Name": NETWORK, "IPAM": {"Driver": "default", "Config": list(config)}}]


@pytest.mark.parametrize(
    "answer",
    [
        "null",
        json.dumps(_inspect({"Subnet": SUBNET})[0]),  # an object, not a list
        "[]",
        json.dumps(_inspect({"Subnet": SUBNET}) * 2),  # two networks
        json.dumps([{"Name": NETWORK, "IPAM": None}]),
        json.dumps(_inspect()),  # no Config entries
        json.dumps([{"Name": NETWORK, "IPAM": {"Config": {"Subnet": SUBNET}}}]),
        json.dumps(_inspect("172.28.0.0/24")),  # a malformed entry: not an object
        json.dumps(_inspect({"IPRange": NEW_RANGE})),  # no Subnet
        json.dumps(_inspect({"Subnet": 1720})),
        json.dumps(_inspect({"Subnet": SUBNET, "IPRange": None})),
        json.dumps(_inspect({"Subnet": SUBNET}, ["x"])),
        "not json",
    ],
)
async def test_an_unreadable_inspect_answer_refuses_and_takes_nothing_down(
    monkeypatch: pytest.MonkeyPatch, composes: tuple[Path, Path], answer: str
) -> None:
    """Null, an object, an empty list or a malformed entry is "cannot read", never "no settings"."""
    docker = _docker(monkeypatch, composes, live=NEW_RANGE)

    class Process:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return answer.encode(), b""

    async def spawn(*_a: str, **_kw: Any) -> Process:
        return Process()

    monkeypatch.undo()  # the real network_ipam, over a faked `docker network inspect`
    monkeypatch.setattr(ComposeServices, "_run", lambda _s, argv, what: docker.run(argv))
    monkeypatch.setattr(maintenance.asyncio, "create_subprocess_exec", spawn)
    with pytest.raises(MaintenanceError, match="cannot read the live settings"):
        await ComposeServices("oaf-prod").start([composes[0]])
    assert docker.ran == [["config", "--format", "json"]]  # no down, no up
    assert docker.db_running and docker.db_named


def test_a_well_formed_inspect_answer_is_read() -> None:
    assert maintenance.parse_network_ipam(
        NETWORK, json.dumps(_inspect({"Subnet": SUBNET, "IPRange": NEW_RANGE, "Gateway": "x"}))
    ) == [{"Subnet": SUBNET, "IPRange": NEW_RANGE, "Gateway": "x"}]
    assert maintenance.parse_network_ipam(NETWORK, json.dumps(_inspect({"Subnet": SUBNET}))) == [
        {"Subnet": SUBNET}
    ]
