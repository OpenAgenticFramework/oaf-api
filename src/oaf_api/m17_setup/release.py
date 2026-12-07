# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What this release provides, as M17's checks offer it to a module's compatibility check.

``PlatformRelease`` (the kernel's, M06's type) is the question M17 asks each module: *these are the
node kinds, built-in tools, expression language versions and workflow box image versions I ship --
does anything you have published need something that is not in here?* M08 answers it in
``check_upgrade_compatibility`` (oaf-api#61), M06 will answer the same question with the same type.

**It is built from the running code, never written down twice.** The node kinds come from the
kernel's catalogue, the built-in tools from M05's shipped descriptors, the expression language from
the kernel's library and the box image from the setting the publish path records
(``FrozenWorkflow.workflow_image_version``). So a release that drops a node kind, a tool schema
version or a language version answers the question differently without anybody editing a list.

**Which release this describes depends on where it runs.** ``oaf-admin restore-drill`` runs it in
the command's own process, and the answer is the release the install is on -- which is the right
question for a drill, whose copy is restored and read by this release. ``oaf-admin upgrade-check``
cannot call it at all: the release it is checking is the **target's**, whose catalogues exist only
in the target image, so the target's own ``dryrun_migrate`` calls this inside that container and
reports the answer back (``upgrade.py``'s ``DryRunReport.platform_release``).

**Only a process that is the install may answer for the box image** (``images``). The version a
published workflow pins is the one its install was configured with
(``OAF_WORKFLOW_IMAGE_VERSION``), the upgrade does not change that configuration, and so the
question "is this version one the platform has" is the *install's* to answer and nobody else's.
The drill's command runs beside the install and answers it; the pre-upgrade check's half runs in a
throwaway container of the target image, which holds the target's defaults and none of the
install's settings, so it answers ``None`` -- "this release does not say" -- and nothing is
reported for an image pin rather than a finding against every published version at once. An
install running a box image of its own would otherwise collect ``image_missing`` on every
published version of every check, with nothing the operator could do about it, for workflows that
go on running perfectly.

The trap that is left, and it is the drill's: **an install that pins a box image of its own must
give the same value to ``oaf-admin``**, as it already must give it ``OAF_FILES_DIR``. An operator
who does not gets ``image_missing`` on every published version and a red drill on a healthy
install. The drill's report carries the release it checked against, image versions included, so
the line to look at is there. What would close it is reading the install's own setting from the
install rather than from whoever ran the command, which nothing here can do today.

**``engines`` is a release fact this cannot always see.** It comes from the descriptor file the
release ships (``OAF_ENGINES_DESCRIPTOR``), and the pre-upgrade check's container is not given
one, so there it is always empty. The field has no "does not say" state, so an empty one reads as
a release with no engine at all -- harmless while nothing asks (M06's half of the check is not
built), and the first thing to settle when it is, because otherwise every published agent reads as
having lost its engine.
"""

from __future__ import annotations

from typing import Any

from oaf_kernel.contracts.m06_agents import PlatformRelease
from oaf_kernel.expressions.version import LANGUAGE_VERSION
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

from oaf_api.m05_tools.catalogue import BUILTIN_TOOLS
from oaf_api.m06_agents.engines import load_descriptors
from oaf_api.m08_workflows.publish import DEFAULT_WORKFLOW_IMAGE_VERSION
from oaf_api.settings import Settings

__all__ = ["platform_release", "release_payload"]


def platform_release(version: str, *, images: bool = True) -> PlatformRelease:
    """What the release running this code provides. ``version`` only names it in the report.

    ``images`` is for the one answer a process has to *be* the install to give: pass ``False``
    where this code is not the install's own (the target image's container), and the box image
    versions are reported as "the release does not say" rather than guessed from a default the
    install may not use. See the module docstring.

    ``engines`` is filled from the descriptor file the release ships (``OAF_ENGINES_DESCRIPTOR``);
    a path that is configured and unreadable raises, for the reason ``load_descriptors`` gives.
    """
    settings = Settings()
    return PlatformRelease(
        version=version,
        tools=frozenset((t.tool_id, t.schema_version) for t in BUILTIN_TOOLS),
        engines=frozenset(
            (d.engine_id, d.version) for d in load_descriptors(settings.engines_descriptor)
        ),
        node_kinds=frozenset(str(kind.ref) for kind in CATALOGUE_V1),
        expression_language_versions=frozenset({LANGUAGE_VERSION}),
        workflow_image_versions=(
            frozenset({settings.workflow_image_version, DEFAULT_WORKFLOW_IMAGE_VERSION})
            if images
            else None
        ),
    )


def release_payload(release: PlatformRelease) -> dict[str, Any]:
    """``release`` as JSON for a report, with every set **sorted**.

    ``model_dump`` renders a ``frozenset`` in whatever order the set iterates, which is not stable
    across processes. These values are written into ``maintenance_records`` and compared in tests,
    so the order is fixed here rather than left to the set.
    """
    tools = sorted([tool_id, schema_version] for tool_id, schema_version in release.tools)
    payload: dict[str, Any] = {
        "version": release.version,
        "tools": tools,
        "engines": sorted(
            [engine_id, engine_version] for engine_id, engine_version in release.engines
        ),
        "node_kinds": sorted(release.node_kinds),
    }
    for name in ("expression_language_versions", "workflow_image_versions"):
        value = getattr(release, name)
        payload[name] = None if value is None else sorted(value)
    return payload
