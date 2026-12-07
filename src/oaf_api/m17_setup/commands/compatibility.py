# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The pre-upgrade check's compatibility step (contract M17 section 2b, phase 3; design 6.15).

``oaf-admin upgrade-check`` asks every module whose published things can break on a new release to
check them against it: phase 3 brings M6's published agents (``M06.check_upgrade_compatibility``).

**What the new release provides** is known only inside its image, so the dry-run program
(``dryrun_migrate.py``, running in the target image) reports it as ``release``: the built-in tools
it ships and, when its process is configured with an engine descriptor file, the engines that file
names. **The check itself runs on the host**, over the migrated scratch copy and as ``oaf_maint``
(R6): ``oaf_maint`` is ``BYPASSRLS`` and reads every tenant's agent versions without a definer,
which the dry run's ``oaf_owner`` login cannot do under ``FORCE ROW LEVEL SECURITY``.

**A release that does not name its engines** (no descriptor file configured in the dry run) is not
a release with no engines: reporting every published version as missing its engine would bury the
findings that matter. Engine findings are then left out and the report says the engines were not
checked (``engines_checked: false``), so a gap in what was compared is never read as a clean result.

**The findings are listed, not refused.** Contract M17 section 2b says the check "checks every
published agent ... for compatibility"; its error table names no refusal code for a finding, so the
list goes into the report (and the command's summary line) and the operator decides.
"""

from __future__ import annotations

from typing import Any

from oaf_kernel.contracts.m06_agents import PlatformRelease

from oaf_api.db.login import login_engine
from oaf_api.m06_agents.upgrade import AgentUpgradeCheck

__all__ = ["agent_compatibility", "describe_release", "platform_release"]


def describe_release() -> dict[str, Any]:
    """What this image provides, as the dry-run report carries it (``release``): run **inside the
    target image**. One description for every module's check: built-in tools, engines, node kinds,
    expression language versions (``release.platform_release``), with the box image versions left
    to the install (``images=False``). ``engines`` is ``None`` when no descriptor file is
    configured here: a release that names no engines is not a release with none."""
    import os

    from oaf_api.m17_setup.commands.dryrun_migrate import target_version
    from oaf_api.m17_setup.release import platform_release as described
    from oaf_api.m17_setup.release import release_payload

    payload = release_payload(described(target_version(), images=False))
    if not os.environ.get("OAF_ENGINES_DESCRIPTOR"):
        payload["engines"] = None
    return payload


def platform_release(version: str, release: dict[str, Any]) -> PlatformRelease:
    """The ``PlatformRelease`` the dry run described; ``engines`` empty when it named none."""
    return PlatformRelease(
        version=version,
        tools=frozenset((str(t), int(v)) for t, v in release.get("tools") or []),
        engines=frozenset((str(e), str(v)) for e, v in release.get("engines") or []),
    )


async def agent_compatibility(
    scratch_conninfo: str, version: str, release: dict[str, Any]
) -> dict[str, Any]:
    """M6's check over the scratch copy, as ``oaf_maint``: every published agent version that
    needs a tool or an engine ``release`` lacks."""
    engines_checked = release.get("engines") is not None
    engine = login_engine(scratch_conninfo)
    try:
        problems = await AgentUpgradeCheck(engine).check_upgrade_compatibility(
            platform_release(version, release)
        )
    finally:
        await engine.dispose()
    return {
        "engines_checked": engines_checked,
        "agents": [
            p.model_dump(mode="json") for p in problems if engines_checked or p.kind != "engine"
        ],
    }
