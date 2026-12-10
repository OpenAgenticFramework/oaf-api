# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A published workflow's release generation (contract M08 *Amendments (2026-12-09,
OpenAgenticFramework#34)* point 1).

``release_generation`` on ``workflow_versions`` and ``workflow_test_snapshots``: the release
generation the version or snapshot was frozen against, ``sha256:<64 hex>``. Nullable only between
this migration and ``oaf-frozen-generation-backfill``, which runs after ``oaf-release-record`` in
the same ``migrate-api`` and fills every null row. No migration reads a generation (M05, 2026-12-09,
point 3). ``oaf_app``'s table-level SELECT and INSERT already cover the column; the backfill writes
as the migrate login, which owns the tables.

**The one update a frozen row admits.** The immutability trigger refused every update. It now admits
exactly one: ``release_generation`` from null to a value, with every other column, the definition
included, unchanged. That is the backfill. Setting it again, clearing it or changing anything else
is refused as before, by every writer, the owner included. The served object takes the generation
from the column (``get_frozen``), so the definition document is never rewritten.
"""

from alembic import op

revision = "0010_frozen_release_generation"
down_revision = "0009_test_run_output_nodes"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

COLUMNS: tuple[str, ...] = tuple(
    f"ALTER TABLE {SCHEMA}.{table} ADD COLUMN release_generation text "
    f"CHECK (release_generation ~ '^sha256:[0-9a-f]{{64}}$')"
    for table in ("workflow_versions", "workflow_test_snapshots")
)


IMMUTABLE = """CREATE OR REPLACE FUNCTION m08_workflows.frozen_workflow_immutable() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'workflow_versions' THEN
    IF COALESCE(oaf.tenant_purge_claimed(OLD.tenant_id), false) THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'a published workflow version is never deleted' USING ERRCODE = '42501';
  END IF;
  -- OpenAgenticFramework#34: the backfill sets a missing generation once; nothing else changes.
  IF TG_OP = 'UPDATE' AND OLD.release_generation IS NULL AND NEW.release_generation IS NOT NULL
     AND (to_jsonb(NEW) - 'release_generation') = (to_jsonb(OLD) - 'release_generation') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a frozen workflow is immutable' USING ERRCODE = '42501';
END
$$"""


def upgrade() -> None:
    for statement in (*COLUMNS, IMMUTABLE):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
