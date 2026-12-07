# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The release's engine descriptors, as M6's publish reads them.

Slice amendment S0-7: the descriptors live in the release's ``engines.json``, named by
``OAF_ENGINES_DESCRIPTOR`` and set by the compose generator. ``oaf-orchestrator`` reads the same
file for the same reason, and M7's ``list_engines`` is the one parser for it (M07 section 1), so
nothing here re-implements its shape.

**Read once at start, not per publish.** A descriptor file is part of the release: it cannot change
under a running process, and re-reading it on every publish would make a publish fail for a reason
the operator could not see from the startup log. A process started with no descriptor configured
holds none, and ``publishAgent`` answers ``engine.not_found`` for whatever engine the draft names
-- which is the honest answer for a release that describes no engine at all, and is why this is
not a 500.
"""

import logging
from collections.abc import Sequence
from pathlib import Path

from oaf_kernel.contracts.m07_engines import EngineDescriptor, list_engines

__all__ = ["FileEngines", "load_descriptors"]

logger = logging.getLogger(__name__)


def load_descriptors(path: Path | None) -> tuple[EngineDescriptor, ...]:
    """The descriptors at ``path``, or none when no path is configured.

    A path that is configured and cannot be read **raises**: an operator who set
    ``OAF_ENGINES_DESCRIPTOR`` meant this file, and starting anyway with no engines would turn a
    typo into "nothing can be published", discovered by the first person who tried. Not
    configuring it at all is a different thing and is allowed, because a process that serves no
    publish does not need one.
    """
    if path is None:
        logger.info(
            "no engine descriptors: OAF_ENGINES_DESCRIPTOR is not set; publishing an agent "
            "answers engine.not_found"
        )
        return ()
    descriptors = list_engines(path)
    logger.info(
        "engine descriptors from %s: %s",
        path,
        ", ".join(f"{d.engine_id}@{d.version}" for d in descriptors) or "none",
    )
    return descriptors


class FileEngines:
    """``Engines`` over the descriptors this process read at start."""

    def __init__(self, descriptors: Sequence[EngineDescriptor] = ()) -> None:
        self._descriptors = tuple(descriptors)

    def descriptors(self) -> Sequence[EngineDescriptor]:
        return self._descriptors
