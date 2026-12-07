# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""API versions and their deprecation headers (M12 section 2a point 8; ADR 0011 point 8).

Ruled (M12 OQ 3, 2026-10-31): while a version's successor is released, every response of that
version carries exactly ``Deprecation`` (RFC 9745: ``@`` and the unix seconds of the successor's
release) and ``Sunset`` (RFC 8594: the IMF-fixdate twelve months after that release), and no other
deprecation header.
"""

from collections.abc import Sequence
from datetime import UTC, date, datetime, time
from email.utils import format_datetime

from oaf_kernel.contracts.m12_gateway import ApiVersionInfo


def one_year_after(day: date) -> date:
    """The same day twelve months later; 29 February becomes 28 February."""
    try:
        return day.replace(year=day.year + 1)
    except ValueError:
        return day.replace(year=day.year + 1, day=28)


def deprecation_headers(info: ApiVersionInfo) -> dict[str, str]:
    """``Deprecation`` and ``Sunset`` for a version whose successor is released; else empty."""
    if info.successor_released_on is None:
        return {}
    successor = datetime.combine(info.successor_released_on, time(), UTC)
    sunset = datetime.combine(one_year_after(info.successor_released_on), time(), UTC)
    return {
        "Deprecation": f"@{int(successor.timestamp())}",
        "Sunset": format_datetime(sunset, usegmt=True),
    }


class StaticApiVersions:
    """``ApiVersions`` over a list held in memory."""

    def __init__(self, versions: Sequence[ApiVersionInfo]) -> None:
        self._versions = [v.model_copy() for v in versions]

    def set(self, versions: Sequence[ApiVersionInfo]) -> None:
        self._versions = [v.model_copy() for v in versions]

    def served(self) -> list[ApiVersionInfo]:
        return [v.model_copy() for v in self._versions]

    def response_headers(self, version: str) -> dict[str, str]:
        info = next((v for v in self._versions if v.version == version), None)
        return {} if info is None else deprecation_headers(info)


def first_release() -> StaticApiVersions:
    """``v1`` alone, with no successor: what this release serves until the versions file lands."""
    return StaticApiVersions(
        [ApiVersionInfo(version="v1", released_on=date(2026, 1, 1), successor_released_on=None)]
    )


class VersionsFileError(ValueError):
    """The versions file cannot be read; the message names the file and what is wrong."""


def parse_versions(text: str, where: str) -> list[ApiVersionInfo]:
    """``versions.json``: ``[{version, released, successor_released}]``, dates as ISO strings and
    ``successor_released`` ``null`` until the next version is released."""
    import json

    try:
        rows = json.loads(text)
        if not isinstance(rows, list):
            raise ValueError("not a list")
        return [
            ApiVersionInfo(
                version=row["version"],
                released_on=date.fromisoformat(row["released"]),
                successor_released_on=(
                    date.fromisoformat(row["successor_released"])
                    if row.get("successor_released")
                    else None
                ),
            )
            for row in rows
        ]
    except (ValueError, KeyError, TypeError) as exc:
        raise VersionsFileError(f"{where}: not a versions file ({type(exc).__name__})") from None


def versions_json(versions: Sequence[ApiVersionInfo]) -> str:
    """The versions file for ``versions``, in the shape ``parse_versions`` reads."""
    import json

    rows = [
        {
            "version": v.version,
            "released": v.released_on.isoformat(),
            "successor_released": (
                v.successor_released_on.isoformat() if v.successor_released_on else None
            ),
        }
        for v in versions
    ]
    return json.dumps(rows, indent=2) + "\n"


class FileApiVersions(StaticApiVersions):
    """``ApiVersions`` read from a versions file (Task 14). A version not in the file (``v1``
    before its first release) is served with no deprecation header."""

    def __init__(self, text: str, where: str) -> None:
        super().__init__(parse_versions(text, where))
