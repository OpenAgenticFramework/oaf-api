# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Write one extra revision into the image's last migration chain, on top of its current head.

Run at image build time (see ``Dockerfile`` beside this file), never by the suite itself.

* ``next-good``: a revision the guard accepts -- a comment on an existing table. The upgrade check
  must pass against it and leave the live database exactly as it was.
* ``broken-migration``: a revision that creates a table and then fails. Every earlier module has
  already committed by then, so the scratch database is left half-migrated: the case
  ``test_upgrade_check_always_drops_scratch_database`` exists for.
* ``guard-break``: a revision that applies cleanly and leaves a table the guard manifest does not
  pin, **readable by the application role** -- the guard ignores a table no application role can
  reach, by design, so an unreachable one would be no finding at all. Every statement succeeds,
  so what the check must report is the guard's finding (``upgrade.guard_failed``), not a failed
  migration.
"""

import sys
from pathlib import Path

from alembic.script import ScriptDirectory

from oaf_api.db.guard.coverage import shipped_modules
from oaf_api.db.migrations import MIGRATION_PACKAGES

BODIES = {
    "next-good": (
        "    op.execute(\"COMMENT ON TABLE {module}.alembic_version IS 'oaf-smoke next-good'\")\n"
    ),
    "broken-migration": (
        '    op.execute("CREATE TABLE {module}.oaf_smoke_partial (x int)")\n'
        '    op.execute("SELECT 1 / 0")\n'
    ),
    "guard-break": (
        '    op.execute("CREATE TABLE {module}.oaf_smoke_unpinned (x int)")\n'
        '    op.execute("GRANT SELECT ON {module}.oaf_smoke_unpinned TO oaf_app")\n'
    ),
}


def main(kind: str) -> int:
    if kind not in BODIES:
        print(f"unknown kind {kind!r}; one of {sorted(BODIES)}", file=sys.stderr)
        return 2
    module = shipped_modules()[-1]
    package = __import__(MIGRATION_PACKAGES[module], fromlist=["__path__"])
    location = Path(next(iter(package.__path__)))
    (head,) = ScriptDirectory(str(location)).get_heads()
    name = f"9999_oaf_smoke_{kind.replace('-', '_')}"
    (location / "versions" / f"{name}.py").write_text(
        f'"""oaf-smoke fixture: {kind}."""\n\n'
        "from alembic import op\n\n"
        f'revision = "{name}"\n'
        f'down_revision = "{head}"\n'
        "branch_labels = None\n"
        "depends_on = None\n\n\n"
        "def upgrade() -> None:\n" + BODIES[kind].format(module=module)
    )
    print(f"{module}: {head} -> {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
