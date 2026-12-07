# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A passing test reaches an output (OpenAgenticFramework#649; contract M08 *Amendments
(2026-11-28, OpenAgenticFramework#649)* point 2).

``workflow_test_runs.output_nodes`` -- the ids of the frozen draft's output steps (kind group
``output``), written with the row when the test run starts. ``NULL`` on a row written before this
revision, which is finished as before. ``outcome`` gains ``no_output``: the run succeeded without
running any of them, and step 10b refuses it as ``last_test_no_output``.

**Grants.** ``oaf_app`` inserts the new column with the rest of a running row; ``oaf_worker``
reads it, to ask M9 which of those steps ran before finishing the row.
"""

from alembic import op

revision = "0009_test_run_output_nodes"
down_revision = "0008_test_runs_and_build_target"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"
RUNS = f"{SCHEMA}.workflow_test_runs"

OUTCOMES = ("running", "passed", "failed", "no_output", "cancelled")

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {RUNS} ADD COLUMN output_nodes text[] "
    "CHECK (output_nodes IS NULL OR cardinality(output_nodes) <= 500)",
    f"ALTER TABLE {RUNS} DROP CONSTRAINT workflow_test_runs_outcome_check",
    f"ALTER TABLE {RUNS} ADD CONSTRAINT workflow_test_runs_outcome_check CHECK (outcome IN ("
    + ", ".join(f"'{o}'" for o in OUTCOMES)
    + "))",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT INSERT (output_nodes) ON {RUNS} TO oaf_app",
    f"GRANT SELECT (output_nodes) ON {RUNS} TO oaf_worker",
)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
