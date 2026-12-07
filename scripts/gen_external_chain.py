# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Generate the published chain artefact for an external module, from that repository's source.

``EXTERNAL_MODULES`` name schemas another repository migrates with its own ``oaf-migrate`` run
(ADR 0010). This release ships none of their migration text, so until now the guard could neither
place their head in a revision graph nor compare a definer's body against anything — see
oaf-api#191, where pinning their first two definers produced a false finding, and oaf-api#192.

This writes, per external module, a small artefact into ``src/oaf_api/db/guard/external/``:

* the **revision graph** — every revision and its parents — so ``ancestors`` works for their chain
  exactly as it does for ours, and a later revision of theirs that touches nothing pinned leaves
  the pins delivered;
* per definer the revision creates, the properties ``parse_functions`` reads and a **digest** of
  the body **exactly as written**, never the body itself.

So oaf-api holds no other repository's SQL, and a change they make to a definer fails loudly here
against the digest instead of drifting silently.

Usage, from an oaf-api checkout, with a checkout of the other repository beside it:

    uv run python scripts/gen_external_chain.py --module m10_runner --source ../oaf-runner
    uv run python scripts/gen_external_chain.py --module m10_runner --source ../oaf-runner --check

``--check`` writes nothing and exits non-zero if the artefact on disk differs **in the graph or any
digest**. It compares the parsed documents with ``generated_from`` removed, so a difference in
provenance alone — or in JSON formatting — is not drift: regenerating from a later commit that
changes nothing else must not fail it.

**It is not wired into this repository's CI, and cannot be:** a drift check needs both checkouts,
and oaf-api's CI has no oaf-runner checkout. So **freshness** -- that these digests still match
their source -- is an obligation on the other repository, stated plainly because the alternative is
a reader inferring that a green run checked it.

Not enforced is narrower than not detected, and the difference matters to whoever is waiting on a
release. The guard **does** refuse a live head the published graph cannot place, so their chain
moving past this artefact stops a migrate run until it is regenerated; what it cannot see is a
digest that is wrong while their head is one this artefact names. Locally the suite checks that the
artefact parses, describes the module it is filed under, carries digests taken under this release's
reduction, and names no parent it cannot place. The follow-up is for oaf-runner to emit the artefact
in its own CI, which turns the obligation into their gate instead of this repository's hope.

**Regenerate whenever that repository changes a migration**: a digest nobody can regenerate becomes
a pin somebody later deletes.
"""

import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from alembic.script import ScriptDirectory

from oaf_api.db.guard.manifest import EXTERNAL_MODULES
from oaf_api.db.guard.migration_text import (
    EXTERNAL_DIR,
    NORMALISATION,
    body_digest,
    parse_functions,
)

# Where each external module's migrations live inside its own repository.
SOURCES = {
    "m10_runner": "src/oaf_runner/migrations",
    "m09_orchestrator": "src/oaf_orchestrator/migrations",
    "m11_triggers": "src/oaf_triggers/migrations",
}


def _is_cache(status_line: str) -> bool:
    """Whether a ``git status --porcelain`` line is about a byte-compiled cache.

    On the **path**, not on the line: a substring test discarded the whole line for an ordinary
    migration named ``0002_remove___pycache__.py``, so editing that file recorded clean provenance.
    A filter that reads the wrong part of its input is a filter that excludes the wrong things.
    """
    path = status_line[3:]
    if " -> " in path:  # a rename; the destination is what exists now
        path = path.split(" -> ", 1)[1]
    return "__pycache__" in path.strip('"').split("/")


def _commit(source: Path, module: str) -> str:
    """What the artefact was generated from: a commit, a commit plus ``-dirty``, or ``"unknown"``.

    ``"unknown"`` when ``git`` cannot answer at all — not a checkout, no ``git`` on the path. The
    snapshot test only asserts this field is non-empty, so ``"unknown"`` passes as provenance: it
    records that nobody could say, which is the honest value and not a reproducible one.

    Recorded so the artefact can be regenerated from the same source, and **not** compared against
    anything at check time: the guard asks whether the live head is in the published graph, not
    whether the artefact was generated at that head. Comparing the two would make every new
    revision of theirs a finding, which is the brittleness oaf-api#192 removes.
    """

    def git(*args: str) -> str:
        out = subprocess.run(
            ["git", "-C", str(source), *args],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        return out.stdout.strip()

    try:
        head = git("rev-parse", "HEAD")
        # A commit alone is a **false** provenance claim when the migrations were edited and not
        # committed: the digests come from the working tree and regenerating at that commit gives
        # a different artefact. Marked rather than refused, because generating from a dirty tree is
        # the normal way to develop the paired change -- it just must not record a commit that
        # cannot reproduce it.
        # Byte-compiled caches are excluded because **this script creates them**: reading the
        # revisions imports them, so a tree that was clean when the command started is dirty by
        # the time provenance is taken. Measured on a synthetic checkout with no ``.gitignore``,
        # where every artefact came out marked dirty. An untracked ``.py`` still counts, because
        # Alembic reads it and its text reaches the digests.
        status = git("status", "--porcelain", "--", str(SOURCES.get(module, ".")))
        dirty = "\n".join(
            line for line in status.splitlines() if line.strip() and not _is_cache(line)
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return "unknown"
    return f"{head}-dirty" if dirty else head


def build(module: str, source: Path) -> dict[str, object]:
    relative = SOURCES.get(module)
    if relative is None:
        raise SystemExit(f"{module}: no migration path known; add it to SOURCES")
    migrations = source / relative
    if not migrations.is_dir():
        raise SystemExit(f"{migrations}: not a directory (is --source a checkout of that repo?)")
    script = ScriptDirectory(str(migrations))
    revisions: dict[str, object] = {}
    for rev in script.walk_revisions():
        # **Both kinds of edge.** ``down_revision`` is the chain; ``dependencies`` is Alembic's
        # ``depends_on``, which is just as much an ancestry edge and was discarded here. A revision
        # with ``down_revision = None`` and ``depends_on = "a"`` then published as a *root*, so
        # once it was the head its ancestry held only itself: a grant pinned to ``a`` stopped being
        # due, revoking it escaped the missing-grant check, and nothing explained the gap because
        # both revision names were described. Exactly the silent-delivery-loss shape this ticket
        # exists to remove, one field away.
        named = {
            parent
            for edge in (rev.down_revision, rev.dependencies)
            for parent in (
                () if edge is None else (edge,) if isinstance(edge, str) else tuple(edge)
            )
        }
        # ``depends_on`` may be written as a **branch label** rather than a revision id, and a
        # label published as a parent names nothing in the graph: ancestry stops there silently.
        # Resolved to the revision it denotes, and the loader refuses any parent it still cannot
        # place, so a label this fails to resolve is named rather than walked past.
        parents = tuple(sorted({script.get_revision(p).revision for p in named}))
        text = Path(rev.path).read_text(encoding="utf-8")
        definers = {}
        parsed = parse_functions(text, f"{module}/{rev.revision}", definers_only=True)
        for signature, fn in sorted(parsed.items()):
            assert fn.body is not None, signature  # parsed from text, so the body is there
            entry = asdict(fn)
            entry.pop("body")
            entry.pop("body_digest")
            # The signature is the mapping key; a second copy inside the entry is data that can
            # disagree with it, and the loader reads the key. Dropped rather than validated, so
            # there is one place it is written.
            entry.pop("signature", None)
            entry["body_digest"] = body_digest(fn.body)
            definers[signature] = entry
        revisions[rev.revision] = {"parents": list(parents), "definers": definers}
    return {
        "module": module,
        "generated_from": _commit(source, module),
        "normalisation": NORMALISATION,
        "revisions": dict(sorted(revisions.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True, choices=sorted(EXTERNAL_MODULES))
    parser.add_argument("--source", required=True, type=Path, help="that repository's checkout")
    parser.add_argument("--check", action="store_true", help="compare, write nothing")
    args = parser.parse_args()

    built = build(args.module, args.source)
    rendered = json.dumps(built, indent=2, sort_keys=False) + "\n"
    target = EXTERNAL_DIR / f"{args.module}.json"

    if args.check:
        if not target.is_file():
            print(f"{target} is missing; run without --check", file=sys.stderr)
            return 1
        on_disk = target.read_text(encoding="utf-8")
        # generated_from is provenance, not a comparison input: a regeneration from a different
        # commit that changes nothing else must not fail the drift check.
        if _without_provenance(on_disk) != _without_provenance(rendered):
            print(f"{target} differs from the source; regenerate it", file=sys.stderr)
            return 1
        print(f"{target.name}: matches {args.source}")
        return 0

    EXTERNAL_DIR.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    print(f"wrote {target} from {args.source} ({built['generated_from']})")
    return 0


def _without_provenance(rendered: str) -> object:
    loaded = json.loads(rendered)
    loaded.pop("generated_from", None)
    return loaded


if __name__ == "__main__":
    raise SystemExit(main())
