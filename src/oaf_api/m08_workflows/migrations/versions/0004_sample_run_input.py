# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's pinned samples keep their source run's input (oaf-api#520).

``createWorkflowTestFromSample`` makes a test whose input is the sample's source run's input
(section 3, design 6.8). A sample outlives its run's retention (``0003_pinned_samples``), so the
input is copied onto the row when the sample is pinned, as the run's scope already is; reading it
back from M9 when the test is made would refuse every sample whose run has been swept.

* ``source_run_input``: the run's ``input`` object. Nullable: a sample pinned before this
  revision has none, and ``createWorkflowTestFromSample`` reads that one run's input from M9
  instead. The grants are unchanged: ``oaf_app`` already inserts and reads the table, and the
  wall is the table's.
"""

from alembic import op

revision = "0004_sample_run_input"
down_revision = "0003_pinned_samples"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

COLUMNS = (
    f"ALTER TABLE {SCHEMA}.pinned_samples ADD COLUMN source_run_input jsonb "
    "CHECK (source_run_input IS NULL OR jsonb_typeof(source_run_input) = 'object')",
)


def upgrade() -> None:
    for statement in COLUMNS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
