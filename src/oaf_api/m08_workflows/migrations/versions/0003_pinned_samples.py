# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's pinned samples: the API login's grants and the source run's scope (oaf-api#59).

``pinned_samples`` and its wall came with the module's first revision (``0001_workflows``), which
left the grants to the task that serves the routes. This one does:

* ``oaf_app`` gets ``SELECT, INSERT, DELETE`` on ``pinned_samples``: ``pinSampleData`` inserts,
  ``listSampleData`` and preview read, ``unpinSampleData`` deletes. No ``UPDATE``: a sample is the
  copy of a past run's output and is never rewritten. The wall is unchanged (no ``job``, no
  delegation, no ``file_link``).
* ``source_run_scope``: the ``run`` variable of the source run (id, workflow version,
  ``started_at``, trigger reference), which preview evaluates with (section 3: "``run.started_at``
  of the source run"). Kept on the row because a sample outlives its run's retention. ``NOT NULL``
  with no default is safe: no release before this one granted any login a write on the table, so
  it has no rows.
"""

from alembic import op

revision = "0003_pinned_samples"
down_revision = "0002_workflow_tests"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

COLUMNS = (
    f"ALTER TABLE {SCHEMA}.pinned_samples ADD COLUMN source_run_scope jsonb NOT NULL "
    "CHECK (jsonb_typeof(source_run_scope) = 'object')",
    f"CREATE INDEX pinned_samples_by_workflow ON {SCHEMA}.pinned_samples "
    "(tenant_id, workflow_id, created_at DESC, id DESC)",
)

# At module level, so the guard's attribution test can read them.
GRANTS = (f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.pinned_samples TO oaf_app",)


def upgrade() -> None:
    for statement in (*COLUMNS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
