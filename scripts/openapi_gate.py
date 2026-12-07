# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The CI breaking-change gate (ADR 0011 point 5) over every released API version.

The released versions and their documents are read from the forge's latest ``oaf-api`` release
(assets ``versions.json`` and ``<version>.json``), never from the branch, so a branch cannot drop
a version from the list to skip it. The base is the latest stable release. Fails closed: a release
list or asset that cannot be read, a list holding only drafts or prereleases, or a versions file
listing nothing fails the job. Skips only when the forge answers and lists zero releases (the
first-release bootstrap). A version the code no longer serves is judged by its dates alone (the
version-drop gate): there is no head document to compare.

Environment: ``GITHUB_REPOSITORY`` (owner/name) and ``GH_TOKEN`` for ``gh``.
"""

import datetime
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from oaf_api.m12_outside_doors.openapi_document import checked_in_path, generated
from oaf_api.m12_outside_doors.openapi_gate import oasdiff_gate, version_drop_gate
from oaf_api.m12_outside_doors.versions import parse_versions

IGNORE_FILE = Path(__file__).resolve().parents[1] / ".oasdiff-ignore"


class CouldNotLook(RuntimeError):
    """The forge could not be asked, or did not answer in the expected shape."""


def _gh(*args: str) -> str:
    try:
        run = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CouldNotLook(f"gh could not run ({type(exc).__name__})") from None
    if run.returncode != 0:
        raise CouldNotLook(f"gh {' '.join(args[:2])}: exit {run.returncode}: {run.stderr.strip()}")
    return run.stdout


def latest_release(repo: str) -> dict[str, Any] | None:
    """The latest published release, or None only when the forge lists no release at all.

    Every page is read. The base is the latest stable release (not a draft, not a prerelease). A
    list holding only drafts or prereleases is not "no release": it fails, like a list that cannot
    be read, so the only skip is a successful answer listing nothing.
    """
    # One release per line, every page (``--jq '.[]'`` works on every gh the runners carry).
    out = _gh("api", "--paginate", "--jq", ".[]", f"repos/{repo}/releases?per_page=100")
    listed: list[dict[str, Any]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        try:
            release = json.loads(line)
        except ValueError:
            raise CouldNotLook("the release list is not JSON") from None
        if not isinstance(release, dict):
            raise CouldNotLook("the release list is not a list of releases")
        listed.append(release)
    if not listed:
        return None
    published = [r for r in listed if not r.get("draft") and not r.get("prerelease")]
    if not published:
        raise CouldNotLook(f"{len(listed)} release(s) listed, none a published stable release")
    return max(published, key=lambda r: str(r.get("published_at") or ""))


def asset_text(repo: str, release: dict[str, Any], name: str) -> str:
    for asset in release.get("assets", []):
        if asset.get("name") == name:
            return _gh("api", "-H", "Accept: application/octet-stream", str(asset["url"]))
    raise CouldNotLook(f"release {release.get('tag_name')}: no asset {name}")


def main() -> int:
    repo = os.environ.get("GITHUB_REPOSITORY", "OpenAgenticFramework/oaf-api")
    try:
        release = latest_release(repo)
        if release is None:
            print("no released API versions; breaking-change check skipped")
            return 0
        versions = parse_versions(asset_text(repo, release, "versions.json"), "versions.json")
        if not versions:
            raise CouldNotLook(f"release {release.get('tag_name')}: versions.json lists nothing")
    except (CouldNotLook, ValueError) as exc:
        print(f"openapi gate: could not read the released versions: {exc}", file=sys.stderr)
        return 1
    released = [v.version for v in versions]
    failed = False
    for version in released:
        if not checked_in_path(version).is_file():
            result = version_drop_gate(versions, version, datetime.date.today())
        else:
            try:
                base: dict[str, Any] | None = json.loads(
                    asset_text(repo, release, f"{version}.json")
                )
            except (CouldNotLook, ValueError) as exc:
                print(f"openapi gate: {version}: {exc}", file=sys.stderr)
                base = None
            result = oasdiff_gate(
                released, base, generated(version), version=version, ignore_file=IGNORE_FILE
            )
        print(("PASS " if result.passed else "FAIL ") + result.reason)
        failed = failed or not result.passed
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
