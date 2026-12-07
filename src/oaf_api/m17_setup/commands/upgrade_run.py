# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin upgrade --to <version>``: stop, back up, start the new release (contract M17 2b).

**Where it runs.** On the host, as the operator, with ``oaf_maint`` -- the ruling on oaf-api#134
from ADR 0010 point 7a, which names ``upgrade`` among the commands that take that credential "at
run time", "outside every service's reach". Inherited, not re-derived.

**It refuses without a passing check.** M17 open question 7 asked whether ``upgrade`` refuses
without a passing ``upgrade-check`` for the same target; oaf-api#136 settles it at the default:
**the newest finished ``upgrade_check`` row for ``--to`` must be ``ok`` and must have finished in
the last 24 hours.** The newest, not any: a check that passed on Monday and failed on Tuesday says
the target no longer migrates, and an upgrade that went looking for the Monday pass would ignore
the one result that matters. **And it starts the image the check proved**: the check records the
target image's immutable **id** (the content digest of its configuration, oaf-api#135), and every
service in the new release's compose files -- except the database and the services the operator
declares non-API with ``--non-api-service`` (the release's ``release.yaml`` list) -- must be pinned
by digest (``@sha256:…``, or
the id itself) **and** resolve to exactly that id. A tag can be moved after the check ran, so a tag
is never accepted, even one that resolves to the right image today. A pass that recorded no id is
refused too. The refusal changes nothing --
no service is stopped and no backup is taken -- and it carries the contract's
``upgrade.dry_run_failed`` key.

**What it does, in order** (ADR 0010 point 9, "on one machine, upgrade is stop → backup → migrate →
start"):

1. stops every service of the install **except the database**, which the backup reads;
2. takes the pre-upgrade backup with ``backup()`` -- the same set ``rollback`` restores;
3. starts the new release from its compose files. The migrate step runs on start (ADR 0010 point
   4), so "migrate" is the new release's own first step and not something this command does;
4. registers, as ``oaf_maint``, every service token the new release mounts whose service has no
   identity yet (oaf-api#439). First boot writes those files and, setup being finished, registers
   none -- it answers ``pending_upgrade`` and lets the install start. An existing identity is never
   replaced or re-registered, so a second upgrade registers nothing.

**Why a release is its compose files and not an image tag.** A release is ``compose.yaml``
generated from ``release.yaml`` (ADR 0021): the api image is one of several it pins, by digest. So
``--to-compose`` names the new release's files and the current ones are recorded, which is what
lets ``rollback`` "start the previous image" without guessing which tag that was.

**The record is the rollback's input.** The ``kind='upgrade'`` row is opened before anything stops
and its report is written as each step completes, so an upgrade interrupted after its backup still
leaves a row naming that backup and the compose files to go back to. A backup failure starts the
current release again -- nothing was changed -- and a failure to start the new one leaves the
install stopped with the backup recorded, which is the state ``rollback`` starts from.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from oaf_api.m17_setup.commands.backup import BackupResult
from oaf_api.m17_setup.commands.maintenance import (
    MaintenanceError,
    Record,
    Services,
    connect,
    guarded,
    register_missing_tokens,
)
from oaf_api.m17_setup.commands.upgrade import checked_version

__all__ = ["CHECK_WINDOW", "UpgradeRefused", "UpgradeResult", "upgrade"]

#: How recent the passing ``upgrade-check`` must be (M17 open question 7, oaf-api#136's default).
CHECK_WINDOW = timedelta(hours=24)

BACKUP_SUBDIR = "backup"

TakeBackup = Callable[[Path], Awaitable[BackupResult]]


class UpgradeRefused(Exception):
    """The upgrade did not start. ``code`` is the contract's message key; nothing was changed."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(code)


@dataclass(frozen=True)
class UpgradeResult:
    record_id: str
    backup: Path
    stopped: list[str]


_LAST_CHECK = (
    "SELECT result, finished_at, report -> %s FROM m17_setup.maintenance_records"
    " WHERE kind = 'upgrade_check' AND to_version = %s AND finished_at IS NOT NULL"
    " ORDER BY finished_at DESC, started_at DESC LIMIT 1"
)


#: Where the ``upgrade_check`` report holds the image it proved (oaf-api#135): ``report["image"]``
#: with its immutable ``id`` (the configuration digest), the ``ref`` it was named by and, when it
#: came from a registry, its ``repo_digest``. The upgrade starts that id only.
CHECK_IMAGE_KEY = "image"

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class CheckedImage:
    id: str
    ref: str = ""
    repo_digest: str = ""


LastCheck = tuple[str, datetime, CheckedImage | None]


def _image(raw: Any) -> CheckedImage | None:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
        return None
    return CheckedImage(
        id=raw["id"], ref=str(raw.get("ref") or ""), repo_digest=str(raw.get("repo_digest") or "")
    )


def last_check(conninfo: str, to_version: str) -> LastCheck | None:
    """The newest finished ``upgrade_check`` for ``to_version``: result, finish and image."""

    def run() -> LastCheck | None:
        with connect(conninfo) as conn:
            row = conn.execute(_LAST_CHECK, (CHECK_IMAGE_KEY, to_version)).fetchone()
        return None if row is None else (str(row[0]), row[1], _image(row[2]))

    result: LastCheck | None = guarded("reading the last upgrade check", run)
    return result


def require_passing_check(
    conninfo: str, to_version: str, now: datetime
) -> tuple[datetime, CheckedImage]:
    """``(finished_at, image)`` of a passing check for ``to_version`` within the window, or a
    refusal. A pass that recorded no image id is a refusal too: the check proved an image, and an
    upgrade that cannot name which one would start whatever a tag points at today."""
    found = last_check(conninfo, to_version)
    if found is None:
        raise UpgradeRefused(
            "upgrade.dry_run_failed",
            f"no upgrade-check for {to_version} has been recorded; run "
            f"`oaf-admin upgrade-check --to {to_version}` first",
        )
    result, finished_at, image = found
    if result != "ok":
        raise UpgradeRefused(
            "upgrade.dry_run_failed",
            f"the last upgrade-check for {to_version} ended {result!r} at "
            f"{finished_at.isoformat()}; the upgrade does not start",
        )
    if now - finished_at > CHECK_WINDOW:
        raise UpgradeRefused(
            "upgrade.dry_run_failed",
            f"the last passing upgrade-check for {to_version} finished at "
            f"{finished_at.isoformat()}, more than {int(CHECK_WINDOW.total_seconds() // 3600)} "
            f"hours ago; run it again",
        )
    if image is None or not _DIGEST.fullmatch(image.id):
        raise UpgradeRefused(
            "upgrade.dry_run_failed",
            f"the passing upgrade-check for {to_version} recorded no image id, so which "
            f"image it proved is unknown; run it again with this release of oaf-admin",
        )
    return finished_at, image


def _by_digest(ref: str, image_id: str) -> bool:
    """``name@sha256:<64 hex>``, or the image id itself: a reference nobody can move."""
    if ref == image_id:
        return True
    _, at, digest = ref.partition("@")
    return bool(at) and _DIGEST.fullmatch(digest) is not None


def api_services(target: dict[str, str], excluded: set[str]) -> list[str]:
    """Every service of the new release except the database and the release's declared non-API
    services. **No inference from image or repository names**: a service is exempt only by being
    named in ``excluded``, so a renamed service running some other image cannot slip through."""
    return sorted(name for name in target if name not in excluded)


def require_pinned(
    target: dict[str, str],
    image: CheckedImage,
    resolved: dict[str, str | None],
    excluded: set[str],
) -> list[str]:
    """Every non-exempt service of the new release, each running the image the check proved.

    Two conditions per service, both needed. **Pinned by digest, never a tag**: a tag can be moved
    after the check ran, so even a tag that resolves to the right image today is refused. And
    **resolves to the checked id** (``resolved[ref]``, from ``docker image inspect``): a digest
    pin of some other build -- or of some other image altogether -- is not the image the check
    migrated with. None at all is a refusal, since then nothing the check proved would start.
    """
    unknown = sorted(excluded - set(target))
    api = api_services(target, excluded)
    wrong = [
        name
        for name in api
        if not _by_digest(target[name], image.id) or resolved.get(target[name]) != image.id
    ]
    if not api or wrong:
        raise UpgradeRefused(
            "upgrade.dry_run_failed",
            f"every service of the new release except the database and the declared non-API "
            f"services must run the checked image {image.id} by digest; "
            + (f"these do not: {wrong}" if api else "no service runs it")
            + (f" (declared non-API but absent: {unknown})" if unknown else ""),
        )
    return api


def _paths(files: Sequence[Path]) -> list[str]:
    return [str(Path(f).resolve()) for f in files]


async def upgrade(
    *,
    to_version: str,
    out: Path,
    conninfo: str,
    compose_files: Sequence[Path],
    to_compose_files: Sequence[Path],
    services: Services,
    take_backup: TakeBackup,
    non_api_services: Sequence[str] = (),
    from_version: str | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> UpgradeResult:
    """Run the upgrade. Raises ``UpgradeRefused`` before changing anything when it may not."""
    to_version = checked_version(to_version)
    if not compose_files or not to_compose_files:
        raise MaintenanceError("both the current and the new release's compose files are needed")
    for f in [*compose_files, *to_compose_files]:
        if not Path(f).is_file():
            raise MaintenanceError(f"{f}: no such compose file")
    started_at = clock()
    checked_at, image = require_passing_check(conninfo, to_version, started_at)
    images = await services.images(to_compose_files)
    excluded = set(await services.database_services(to_compose_files)) | set(non_api_services)
    resolved = {
        images[name]: await services.image_id(images[name])
        for name in api_services(images, excluded)
    }
    pinned = require_pinned(images, image, resolved, excluded)
    # A directory this run creates, for the reason `backup` gives: a reused one can mix two runs.
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        raise MaintenanceError(
            f"{out} already exists. The upgrade writes its backup into a directory it creates; "
            f"name one that does not exist yet."
        ) from None

    record = Record.new("upgrade", started_at, from_version, to_version)
    report: dict[str, Any] = record.report
    report.update(
        {
            "check_finished_at": checked_at.isoformat(),
            "image_id": image.id,
            "pinned_services": pinned,
            "non_api_services": sorted(non_api_services),
            "previous_compose": _paths(compose_files),
            "target_compose": _paths(to_compose_files),
            "steps": [],
        }
    )
    await record.open(conninfo)
    result = "failed"
    stopped: list[str] = []
    backup_out: Path | None = None
    try:
        # 1. Stop everything but the database.
        stopped = await services.stop(compose_files)
        report["stopped"] = stopped
        report["steps"].append("stopped")
        await record.progress(conninfo)

        # 2. The pre-upgrade backup. A failure here changed nothing, so the current release is
        #    started again before the failure is reported.
        try:
            taken = await take_backup(out / BACKUP_SUBDIR)
        except BaseException:
            report["steps"].append("backup_failed")
            try:
                await services.start(compose_files)
                report["steps"].append("restarted_previous")
            except MaintenanceError as again:
                report["restart_failed"] = str(again)
            raise
        backup_out = taken.out
        report["backup"] = {"out": str(taken.out.resolve()), "record_id": str(taken.record_id)}
        report["steps"].append("backed_up")
        await record.progress(conninfo)

        # 3. The new release. Its migrate step runs first, on start -- and `up` returning is not
        #    the migrations being done, so the run is `ok` only once every migrate step exited 0
        #    and every service is up (healthy where it has a healthcheck).
        await services.start(to_compose_files)
        report["steps"].append("started_target")
        await record.progress(conninfo)

        # 4. The service tokens the new release added (oaf-api#439). Its first boot wrote each
        #    new token file and, setup being finished, could register none: that login gains
        #    nothing after setup. This command holds oaf_maint, so it registers each token whose
        #    service has no identity yet -- reading the hashes inside the first-boot service, so
        #    the files are read exactly as first boot wrote them -- and never touches one that
        #    has. `up` returned, so first boot has run: every service waits on it.
        #    The set the release declares is read separately from the hashes, so an empty or
        #    short answer when tokens are expected is a failure and never a success.
        expected = await services.expected_tokens(to_compose_files)
        hashes = await services.token_hashes(to_compose_files)
        unhashed = sorted(expected - set(hashes))
        if unhashed:
            report["service_tokens"] = {"unhashed": unhashed}
            raise MaintenanceError(
                f"the new release expects service tokens {unhashed} and none could be hashed; "
                "nothing was registered, so those services cannot authenticate"
            )
        tokens = register_missing_tokens(conninfo, hashes)
        report["service_tokens"] = tokens
        if tokens.get("kept"):
            raise MaintenanceError(
                "these services hold another registered token than the file the new release "
                f"mounts, and an existing identity is never replaced here: {tokens['kept']}"
            )
        report["steps"].append("tokens_registered")
        await record.progress(conninfo)

        await services.wait_ready(to_compose_files)
        report["steps"].append("target_ready")
        result = "ok"
    except MaintenanceError as failed:
        report["failure"] = str(failed)
        raise
    except Exception as failed:
        report["failure"] = type(failed).__name__
        raise
    except BaseException:
        result = "interrupted"
        raise
    finally:
        await record.close(conninfo, result, clock())

    assert backup_out is not None
    return UpgradeResult(record_id=str(record.id), backup=backup_out, stopped=stopped)
