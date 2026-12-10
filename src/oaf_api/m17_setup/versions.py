# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the release pins and what each running piece reports about itself (contract M17,
*Amendments (2026-12-10, image versions on Platform health)*).

The pins come from ``OAF_RELEASE_PIECES``, written by the compose generator from ``release.yaml``.
They say what the install was generated from, not what is running: an image swapped by hand runs
something else. So a piece has a running version only when it reports one itself, and in this
module only the ``api`` piece does, from its own package version and the commit baked into its
image. Every other piece is ``not_reported``; its pin is never presented as running.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Literal

log = logging.getLogger(__name__)

Status = Literal["matches", "differs", "not_reported"]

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


def release_versions(
    raw: str | None, *, own_version: str, own_commit: str | None
) -> ReleaseVersions:
    """The answer from the env's raw JSON. Absent or unreadable is no pieces, never an error."""
    if not raw:
        return ReleaseVersions(release=None, pieces=())
    try:
        doc = json.loads(raw)
        release = doc.get("release")
        entries = doc["pieces"]
        rows = [(e["name"], e["version"], e["image"]) for e in entries]
        if not all(isinstance(v, str) and v for row in rows for v in row):
            raise ValueError("a piece field is not a non-empty string")
    except (ValueError, KeyError, TypeError, AttributeError):
        log.warning("OAF_RELEASE_PIECES is not readable; the version operation lists no pieces")
        return ReleaseVersions(release=None, pieces=())
    commit = own_commit if own_commit and own_commit != "dev" else None
    pieces = []
    for name, version, image in rows:
        if name == SELF:
            rv, rc = own_version, commit
        else:
            rv, rc = None, None
        pieces.append(VersionPiece(name, version, image, rv, rc, status_of(version, rv, rc)))
    return ReleaseVersions(release=None if release is None else str(release), pieces=tuple(pieces))
