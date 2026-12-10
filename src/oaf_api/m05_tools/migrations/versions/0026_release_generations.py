# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Release generations (contract M05 *Amendments (2026-12-09, OpenAgenticFramework#33)* point 1).

``installation_release_generations`` holds one row per release generation: its content-digest
id, the release's whole ``engines.json``, the ``oaf`` packages it ships, when it was recorded, and
``is_current``, true on exactly one row once any row exists (the index allows at most one; the
step keeps one). Installation scope: no tenant column, outside tenant RLS.

* **Created empty.** Only ``oaf-release-record`` fills it, after every migration has run (point
  3), so no migration reads it, this one included.
* **Who writes it.** Its owner, the migrate login, which runs that step. ``oaf_app`` holds SELECT
  alone, for the two reads; no tenant credential can write installation scope.
* **A row never changes** except ``is_current``. That is the step's discipline, not a trigger: the
  migrate login owns the table and could drop any trigger anyway.
"""

from alembic import op

revision = "0026_release_generations"
down_revision = "0025_assignment_writes"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.installation_release_generations (
        generation text PRIMARY KEY CHECK (generation ~ '^sha256:[0-9a-f]{{64}}$'),
        engine_descriptors jsonb NOT NULL CHECK (jsonb_typeof(engine_descriptors) = 'object'),
        platform_packages jsonb NOT NULL CHECK (jsonb_typeof(platform_packages) = 'array'),
        recorded_at timestamptz NOT NULL,
        is_current boolean NOT NULL DEFAULT false
    )
    """,
    f"CREATE UNIQUE INDEX installation_release_generations_one_current "
    f"ON {SCHEMA}.installation_release_generations (is_current) WHERE is_current",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (f"GRANT SELECT ON {SCHEMA}.installation_release_generations TO oaf_app",)


def upgrade() -> None:
    for statement in (*TABLES, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
