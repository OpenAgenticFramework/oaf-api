# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the release pins and what each running piece reports about itself (contract M17,
*Amendments (2026-12-10, image versions on Platform health)*).

The pins come from ``OAF_RELEASE_PIECES``, written by the compose generator from ``release.yaml``.
They say what the install was generated from, not what is running: an image swapped by hand runs
something else. The ``api`` piece reports itself, from its own package version and the commit
baked into its image.

**Every other piece is compared by digest** (oaf-api#83). The runner holds the container engine
socket and answers ``running_images``: for each running container of its own compose project, the
service name and the digests its image is known by, and for each pin digest asked about whether
the host holds that image. A piece with a running service of its own name is ``matches`` when
every container of that service runs the pin's digest and ``differs`` otherwise. A piece with no
running service (a box or engine image, which runs only during a run, or ``runner-check``) is
``on_host`` or ``missing``. When the runner cannot answer, those rows are ``not_reported``, and the
page still answers: a stopped runner never breaks it, and a pin is never presented as running.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

from oaf_kernel.contracts.m10_runner import MAX_IMAGE_QUERIES, RunningImages, RunningImagesQuery
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import call_deadline

log = logging.getLogger(__name__)

Status = Literal["matches", "differs", "not_reported", "on_host", "missing"]

#: How long the version page waits for the runner. A stopped runner must not hang the page.
RUNNING_DEADLINE_S = 5.0

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

#: The release piece this process is.
SELF = "api"

#: The shortest pin commit that names one commit (git's own short form).
MIN_COMMIT = 7


@dataclass(frozen=True)
class VersionPiece:
    name: str
    pinned_version: str
    pinned_image: str
    reported_version: str | None
    reported_commit: str | None
    reported_digest: str | None
    status: Status


@dataclass(frozen=True)
class ReleaseVersions:
    release: str | None
    pieces: tuple[VersionPiece, ...]


def status_of(
    pinned_version: str, reported_version: str | None, reported_commit: str | None
) -> Status:
    """``matches`` when the pin's commit (after ``+``, at least 7 characters) starts the reported
    commit, or, for a pin with no commit, when the versions are equal; ``differs`` otherwise;
    ``not_reported`` with no report at all. A pin commit shorter than 7 characters names no single
    commit, so nothing matches it."""
    if reported_version is None and reported_commit is None:
        return "not_reported"
    _, plus, pinned_commit = pinned_version.partition("+")
    if plus and pinned_commit:
        if (
            len(pinned_commit) >= MIN_COMMIT
            and reported_commit
            and reported_commit.lower().startswith(pinned_commit.lower())
        ):
            return "matches"
        return "differs"
    return "matches" if reported_version == pinned_version else "differs"


def pinned_digest(image: str) -> str | None:
    """The digest a pin names its image by (``repository@sha256:<hex>``), or ``None``."""
    _, at, digest = image.rpartition("@")
    return digest if at and _DIGEST.match(digest) else None


def _pins(raw: str | None) -> tuple[str | None, list[tuple[str, str, str]]] | None:
    """The release and its ``(name, version, image)`` rows; ``None`` when absent or unreadable."""
    if not raw:
        return None
    try:
        doc = json.loads(raw)
        release = doc.get("release")
        entries = doc["pieces"]
        rows = [(e["name"], e["version"], e["image"]) for e in entries]
        if not all(isinstance(v, str) and v for row in rows for v in row):
            raise ValueError("a piece field is not a non-empty string")
    except (ValueError, KeyError, TypeError, AttributeError):
        log.warning("OAF_RELEASE_PIECES is not readable; the version operation lists no pieces")
        return None
    return (None if release is None else str(release)), rows


def images_to_ask(raw: str | None) -> list[str]:
    """The pin digests to ask the runner about: every piece's but the api's own, once each."""
    pins = _pins(raw)
    if pins is None:
        return []
    asked = [pinned_digest(image) for name, _, image in pins[1] if name != SELF]
    return list(dict.fromkeys(d for d in asked if d is not None))[:MAX_IMAGE_QUERIES]


class RunningReads(Protocol):
    """``M10.running_images`` on ``oaf-runner``'s internal listener (``RunnerHealthInternalV1``)."""

    async def running_images(self, request: RunningImagesQuery) -> RunningImages: ...


async def ask_running(runner: RunningReads | None, images: Sequence[str]) -> RunningImages | None:
    """The runner's answer, or ``None`` when it cannot be had: no client (no service token), no
    answer in time, a refusal, a transport failure, an answer that does not validate, or any other
    failure of the call. Logged in one line by type and status only, never raised."""
    if runner is None:
        return None
    token = call_deadline.set(time.time() + RUNNING_DEADLINE_S)
    failure: str | None = None
    try:
        return await asyncio.wait_for(
            runner.running_images(RunningImagesQuery(images=list(images))),
            timeout=RUNNING_DEADLINE_S,
        )
    except ApiError as exc:
        failure = f"answered {exc.status} {exc.code}"
    except Exception as exc:  # noqa: BLE001 - nothing the runner does may break the page
        failure = f"failed with {type(exc).__name__}"
    finally:
        call_deadline.reset(token)
    log.warning("versions: running images not reported (%s)", failure)
    return None


def _by_digest(name: str, image: str, running: RunningImages | None) -> tuple[Status, str | None]:
    """A piece other than the api, from what the runner sees: its status and the digest shown."""
    digest = pinned_digest(image)
    if running is None or digest is None:
        return "not_reported", None
    containers = [s.digests for s in running.services if s.service == name]
    if containers:
        if all(digest in d for d in containers):
            return "matches", digest
        # The digest shown is one a differing container runs, never the pin's. A container whose
        # image has no digest differs with none shown: unknown is never a match.
        shown = next((x for d in containers if digest not in d for x in d if x != digest), None)
        return "differs", shown
    held = {i.digest: i.present for i in running.images}
    if digest not in held:
        return "not_reported", None
    return ("on_host", digest) if held[digest] else ("missing", None)


def release_versions(
    raw: str | None,
    *,
    own_version: str,
    own_commit: str | None,
    running: RunningImages | None = None,
) -> ReleaseVersions:
    """The answer from the env's raw JSON and the runner's ``running_images`` answer (``None``
    when it could not be had). Absent or unreadable pins are no pieces, never an error."""
    pins = _pins(raw)
    if pins is None:
        return ReleaseVersions(release=None, pieces=())
    release, rows = pins
    commit = own_commit if own_commit and own_commit != "dev" else None
    pieces = []
    for name, version, image in rows:
        if name == SELF:
            status = status_of(version, own_version, commit)
            pieces.append(VersionPiece(name, version, image, own_version, commit, None, status))
        else:
            status, digest = _by_digest(name, image, running)
            pieces.append(VersionPiece(name, version, image, None, None, digest, status))
    return ReleaseVersions(release=release, pieces=tuple(pieces))
