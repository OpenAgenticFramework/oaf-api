# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin collect-generations`` (contract M17 *Amendments (2026-12-10,
OpenAgenticFramework#35)* point 1, ruling U6-12).

An operator command, never run by ``oaf-admin upgrade`` or any release step, under the maintenance
credential like every ``oaf-admin`` command. Without ``--yes`` it only says which generations it
would collect and which it keeps, with the reasons. With ``--yes`` it collects them. Either way it
then prints the image digests no remaining generation names and a ``docker image rm`` line for
each: removing an image is the operator's act, because one still used outside this install cannot
be seen from here.

It first prints each stored generation's engine images, which a host with no registry access must
pre-load: the runner pulls an older generation's image by its digest only when it can reach the
registry. That listing is printed even when the collection cannot run.

Exit 0 when it ran; non-zero when a module could not answer and nothing was collected.

**M09's answer.** The collection asks the orchestrator which generations its unfinished runs name.
Until that call is served (``M09.generations_in_use``), this process has no way to ask, and the
command says so and collects nothing: a missing answer is never read as "no runs".
"""

from __future__ import annotations

from typing import Any, TextIO

from oaf_kernel.contracts.m05_tools import GenerationCollection

from oaf_api.db.login import login_engine
from oaf_api.m05_tools.generation_collection import (
    CollectionRefused,
    GenerationCollector,
    RunGenerations,
    UnavailableRunGenerations,
    stored_generation_images,
)

__all__ = [
    "COMMAND",
    "add_parser",
    "collect_generations",
    "print_collection",
    "print_stored_images",
    "refused_text",
]

COMMAND = "collect-generations"

#: Why M09 cannot answer in this release; the command prints it and collects nothing.
M09_NOT_SERVED = "this release cannot ask the orchestrator which generations its runs use"


def add_parser(commands: Any, maint_role: str) -> None:
    sub = commands.add_parser(
        COMMAND,
        help=(
            "list the release generations nothing uses and the images only they name; "
            "with --yes, delete those generations (images are never removed)"
        ),
    )
    sub.add_argument("--yes", action="store_true", help="collect them, not only list them")
    sub.add_argument(
        "--no-prompt",
        action="store_true",
        help=f"refuse rather than ask for the {maint_role} password",
    )


def print_stored_images(stored: list[tuple[str, bool, list[str]]], *, out: TextIO) -> None:
    """Each stored generation's engine images, for an operator whose host cannot reach the
    registry: the runner pulls a missing one by its digest when a run needs it, so such a host
    must hold every image a generation it keeps names."""
    if not stored:
        return
    print("engine images each stored generation names (pre-load these on a host with no", file=out)
    print("registry access):", file=out)
    for generation, current, images in stored:
        print(f"  {generation}{' (current)' if current else ''}", file=out)
        for image in images:
            print(f"    {image}", file=out)


def print_collection(found: GenerationCollection, *, collected: bool, out: TextIO) -> None:
    verb = "collected" if collected else "would collect"
    for generation in found.collected:
        print(f"{verb}: {generation}", file=out)
    for kept in found.kept:
        print(f"kept: {kept.generation} ({', '.join(kept.reasons)})", file=out)
    if not found.collected:
        print("nothing to collect", file=out)
    if found.unreferenced_images:
        head = "images no remaining generation names" + ("" if collected else " (once collected)")
        print(f"{head}; remove each yourself if nothing else on this host uses it:", file=out)
        for digest in found.unreferenced_images:
            print(f"  docker image rm <repository>@{digest}", file=out)
        print(
            "  (find <repository> with: docker images --digests "
            "--format '{{.Repository}}@{{.Digest}}')",
            file=out,
        )
    if not collected and found.collected:
        print("run again with --yes to collect them", file=out)


async def collect_generations(
    conninfo: str, *, yes: bool, out: TextIO, runs: RunGenerations | None = None
) -> GenerationCollection:
    """Run the collection on the maintenance login ``conninfo`` names. Raises
    ``CollectionRefused`` when a module could not answer (nothing was collected)."""
    engine = login_engine(conninfo)
    try:
        # First, and on its own read: an operator gets the images to pre-load even when the
        # collection below cannot run.
        print_stored_images(await stored_generation_images(engine), out=out)
        collector = GenerationCollector(
            engine, runs if runs is not None else UnavailableRunGenerations(M09_NOT_SERVED)
        )
        found = await collector.collect_release_generations(dry_run=not yes)
    finally:
        await engine.dispose()
    print_collection(found, collected=yes, out=out)
    return found


def refused_text(refused: CollectionRefused) -> str:
    return f"oaf-admin {COMMAND}: nothing collected: {refused}"
