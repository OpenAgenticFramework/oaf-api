# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The publish gate's test-run record and the build target (OpenAgenticFramework#628; contract M08
*Amendments (2026-11-28, OpenAgenticFramework#628)* points 3 and 4).

``workflow_test_runs`` -- one row per test run ``startWorkflowTestRun`` or ``runWorkflowTests``
starts, with the digest of the draft its snapshot froze (``tested_digest``: the sha256 of the
canonical JSON of the draft's ``graph`` and ``settings``, the kernel's ``tested_digest``). The row
is written **before** the run is started (``run_id`` NULL), given its run id once M9 answers, and
deleted if the start fails, as ``workflow_test_results`` rows are (``0002_workflow_tests``). The
``run.run.*`` event job finishes it once: ``passed``, ``failed`` or ``cancelled``, with
``finished_at``. Publish step 10b reads the newest finished row of the draft's digest, ``FOR
SHARE``, inside its write transaction.

Behind the wall of the M08 tables that admit the ``job`` (section 1, as amended): ``ENABLE`` and
``FORCE`` row-level security, one policy refusing a delegation and a ``file_link``. The foreign key
to ``workflows`` carries the tenant and cascades, so **the purge needs no change**: deleting a
tenant's workflows removes their test runs. ``test_snapshot_id`` is a plain column: M9's retention
sweep removes snapshots while the record stays.

**Grants.** ``oaf_app``: ``SELECT``, ``INSERT`` of a running row's columns, ``UPDATE (run_id)``
(which also lets publish read rows ``FOR SHARE``) and ``DELETE`` (a failed start). ``oaf_worker``:
``SELECT`` of the columns the job reads and ``UPDATE (outcome, finished_at)``. Only the event job
can finish a row: "the outcome is written by the event job only" is a grant, not a code path.

``workflows.created_by_run`` -- the run that created the workflow, when a ``run`` credential did
(point 4: a workflow-build conversation creates its own target once). ``workflow_versions
.override_reason`` -- the person's reason for publishing past a failing or missing test (point 3.4).
Both are covered by the table-level grants of ``0001_workflows``.
"""

from alembic import op

revision = "0008_test_runs_and_build_target"
down_revision = "0007_workflows_next_version"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"
RUNS = f"{SCHEMA}.workflow_test_runs"

NO_DELEGATION_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

OUTCOMES = ("running", "passed", "failed", "cancelled")
OPERATIONS = ("startWorkflowTestRun", "runWorkflowTests")

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {RUNS} (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        test_snapshot_id uuid NOT NULL,
        run_id text CHECK (run_id IS NULL OR length(run_id) BETWEEN 1 AND 80),
        tested_digest text NOT NULL CHECK (tested_digest ~ '^[0-9a-f]{{64}}$'),
        started_by_operation text NOT NULL
            CHECK (started_by_operation IN ({", ".join(f"'{o}'" for o in OPERATIONS)})),
        outcome text NOT NULL DEFAULT 'running'
            CHECK (outcome IN ({", ".join(f"'{o}'" for o in OUTCOMES)})),
        started_at timestamptz NOT NULL DEFAULT now(),
        finished_at timestamptz,
        -- Running exactly while there is no finish time; a row with no run is running.
        CHECK ((outcome = 'running') = (finished_at IS NULL)),
        CHECK (run_id IS NOT NULL OR outcome = 'running'),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"CREATE UNIQUE INDEX workflow_test_runs_by_run ON {RUNS} (tenant_id, run_id) "
    "WHERE run_id IS NOT NULL",
    f"CREATE INDEX workflow_test_runs_latest ON {RUNS} "
    "(tenant_id, workflow_id, tested_digest, finished_at DESC)",
    f"ALTER TABLE {SCHEMA}.workflows ADD COLUMN created_by_run text "
    "CHECK (created_by_run IS NULL OR length(created_by_run) BETWEEN 1 AND 80)",
    f"CREATE INDEX workflows_by_creating_run ON {SCHEMA}.workflows (tenant_id, created_by_run) "
    "WHERE created_by_run IS NOT NULL",
    f"ALTER TABLE {SCHEMA}.workflow_versions ADD COLUMN override_reason text "
    "CHECK (override_reason IS NULL OR length(override_reason) BETWEEN 1 AND 500)",
)

WALL: tuple[str, ...] = (
    f"ALTER TABLE {RUNS} ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {RUNS} FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {RUNS} "
    f"USING ({NO_DELEGATION_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_LINK})",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, DELETE ON {RUNS} TO oaf_app",
    f"GRANT INSERT (tenant_id, workflow_id, test_snapshot_id, tested_digest, "
    f"started_by_operation) ON {RUNS} TO oaf_app",
    f"GRANT UPDATE (run_id) ON {RUNS} TO oaf_app",
    f"GRANT SELECT (id, tenant_id, workflow_id, test_snapshot_id, run_id, outcome) ON {RUNS} "
    "TO oaf_worker",
    f"GRANT UPDATE (outcome, finished_at) ON {RUNS} TO oaf_worker",
)


def upgrade() -> None:
    for statement in (*TABLES, *WALL, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
