# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Workflow tests: saved cases, test snapshots, their runs and outcomes (contract M08 section 3
*Pinned samples, tests and test runs*; oaf-api#60, phase 4 Task 7b).

The four tables were created by ``0001_workflows`` with their walls; this revision gives the
application and the event worker what they write, and gives ``workflow_test_results`` the shape a
run's outcome needs from the moment the run is started.

**``workflow_test_results`` holds a test run from its start**, as M6's ``agent_test_results``
(M6's revision 0012). Publish's check needs to know which run is which test's, against which
draft revision, before M9 says the run has ended; and the ``run.run.*`` event job writes only
``workflow_test_results`` and ``outbox`` (section 1, C5) and so cannot read ``workflow_tests``. So
a run's row is written **pending** (``passed`` and ``completed_at`` NULL) in the transaction that
freezes the snapshot, before the run is started, carrying the test case **as it was run**
(``test_case``), the node its assertions read (``node_id``) and the draft revision
(``draft_revision``). The event job evaluates the run against the row and sets ``passed``,
``failures`` and ``completed_at`` once.

**Only the event worker's login can record an outcome.** The application login inserts a pending
row, sets its run id once ``start_run`` answers, and deletes the rows of a start that failed; it
has no ``UPDATE`` of ``passed``, ``failures`` or ``completed_at``. So "a result is written by the
event job only" (section 3) is a grant, not a code path. A row is pending exactly while it has no
completion time, and a row with no run is always pending (both ``CHECK``s): there is no failed
start to record, because its row is gone.

The new columns are ``NOT NULL`` without a default where the outcome needs them: no login held any
privilege on this table before this revision, so it is empty, and a database where it is not
fails this revision rather than inventing a revision or a case for a row.

**Grants**, each for the operation that needs it:

* the application login: ``workflow_test_snapshots`` ``SELECT`` and ``INSERT`` (frozen, never
  rewritten: the trigger of ``0001``); ``workflow_tests`` whole, ``UPDATE`` of the case's columns
  only (the five test routes); ``workflow_test_results`` ``SELECT``, ``INSERT`` of a pending row's
  columns, ``UPDATE (run_id)`` and ``DELETE`` (see above).
* the event worker's login: the schema, the columns of ``workflow_test_results`` the job reads and
  the three it sets, and an event's five columns in ``outbox`` (``workflows.test_run.completed``).
  Nothing else of the schema.
"""

from alembic import op

revision = "0002_workflow_tests"
down_revision = "0001_workflows"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"
RESULTS = f"{SCHEMA}.workflow_test_results"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {RESULTS} ALTER COLUMN passed DROP NOT NULL",
    # The pending row is written before its run exists.
    f"ALTER TABLE {RESULTS} ALTER COLUMN run_id DROP NOT NULL",
    f"ALTER TABLE {RESULTS} ADD COLUMN draft_revision bigint NOT NULL CHECK (draft_revision >= 1)",
    f"ALTER TABLE {RESULTS} ADD COLUMN test_case jsonb NOT NULL "
    "CHECK (jsonb_typeof(test_case) = 'object')",
    f"ALTER TABLE {RESULTS} ADD COLUMN node_id text "
    "CHECK (node_id IS NULL OR node_id ~ '^[a-z][a-z0-9_]{0,63}$')",
    f"ALTER TABLE {RESULTS} ADD COLUMN completed_at timestamptz",
    # Pending exactly while there is no completion time.
    f"ALTER TABLE {RESULTS} ADD CONSTRAINT workflow_test_results_outcome_check "
    "CHECK ((passed IS NULL) = (completed_at IS NULL))",
    # A row with no run is pending: a start that failed deletes its row instead.
    f"ALTER TABLE {RESULTS} ADD CONSTRAINT workflow_test_results_run_check "
    "CHECK (run_id IS NOT NULL OR passed IS NULL)",
    f"ALTER TABLE {RESULTS} ALTER COLUMN test_snapshot_id SET NOT NULL",
    # One row per test per snapshot; the job reads a snapshot's rows together.
    f"CREATE UNIQUE INDEX workflow_test_results_per_snapshot ON {RESULTS} "
    "(tenant_id, test_snapshot_id, test_id)",
    f"CREATE INDEX workflow_tests_by_workflow ON {SCHEMA}.workflow_tests "
    "(tenant_id, workflow_id, created_at, id)",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT ON {SCHEMA}.workflow_test_snapshots TO oaf_app",
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.workflow_tests TO oaf_app",
    f"GRANT UPDATE (name, node_id, test_case, updated_at) ON {SCHEMA}.workflow_tests TO oaf_app",
    f"GRANT SELECT, DELETE ON {RESULTS} TO oaf_app",
    f"GRANT INSERT (tenant_id, workflow_id, test_id, test_snapshot_id, draft_revision, test_case, "
    f"node_id) ON {RESULTS} TO oaf_app",
    f"GRANT UPDATE (run_id) ON {RESULTS} TO oaf_app",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_worker",
    f"GRANT SELECT (tenant_id, id, workflow_id, test_id, test_snapshot_id, run_id, passed, "
    f"test_case, node_id) ON {RESULTS} TO oaf_worker",
    f"GRANT UPDATE (passed, failures, completed_at) ON {RESULTS} TO oaf_worker",
    f"GRANT INSERT (tenant_id, type, actor_kind, actor_id, payload) ON {SCHEMA}.outbox "
    "TO oaf_worker",
)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
