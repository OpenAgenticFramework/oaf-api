# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Agent tests: saved cases, their runs and outcomes (contract M06 section 3 *Tests*; oaf-api#51,
phase 3 Task 7b).

**``agent_test_results`` holds a test run from its start.** ``runAgentTests`` and publish's checks
need to know which run is which test's, against which draft revision, before M9 says the run has
ended; and the event job that records the outcome writes only ``agent_test_results``,
``knowledge_sets`` and ``outbox`` (C5) and so cannot read ``agent_tests``. So a run's row is
written when the run is started, **pending** (``passed`` and ``completed_at`` NULL), carrying the
test case **as it was run** (``test_case``) and the snapshot it ran (``snapshot_id``). The event
job reads that row by run id, evaluates the run's output against the case it carries, and sets
``passed``, ``details`` and ``completed_at`` once (the
job's update only touches a pending row; a pending row has no completion time, a ``CHECK``).
An outcome is never rewritten.

**Grants**, each for the operation that needs it:

* the application login: ``agent_tests`` whole (the five test routes; ``UPDATE`` of the name and
  the case only) and ``agent_test_results`` ``SELECT`` and ``INSERT`` (``listAgentTestResults``,
  the pending row of a started run, publish's check). No ``UPDATE`` or ``DELETE`` of a result.
* the event worker's login (where the ``run.run.*`` job runs): the columns of
  ``agent_test_results`` it reads and the three it sets, and an event's five columns in ``outbox``
  (``agents.test_run.completed``). Nothing else of the schema.

**A pending row is written before its run is started**, in the transaction that freezes the
snapshot, with no run id yet (``run_id`` is nullable). The run id is set once ``start_run``
answers; a start that failed marks the row failed (``passed = false``, no run id). So the run-end
job always finds the row of a run that ended before its starter came back: a run whose snapshot
still has a row with no run id is retried, never recorded as "no test". The application login
gains ``UPDATE`` of those four columns for it. **A row with no run can never pass** (a ``CHECK``),
so that grant cannot record a pass. ``(tenant_id, snapshot_id, test_id)`` is unique: one row per
test per snapshot.

**``release_test_snapshot_references(uuid)``** (the C5 exception, ruled on oaf-api#491): the
run-end job runs under a ``job`` credential, which ``version_references``' wall refuses, so it
lets go of a test snapshot's retention through this definer and nothing else. It **only
deletes**, and only the snapshot's own ``test_snapshot`` references in the caller's tenant
(``oaf.current_tenant()``, never an argument), and only once no result row of that snapshot is
still pending -- one snapshot serves every test of one ``runAgentTests`` call, so the first run to
end must not release what the others still resolve. An unknown or another tenant's snapshot
releases nothing (0). Executable by the event worker's login alone. Owned by ``oaf_purge``, which
already bypasses the wall and holds ``SELECT, DELETE`` on the three tables the body touches
(``0007``), and ``EXECUTE`` on ``oaf.current_tenant()``; it gains no privilege here.

The definer is one plain string literal, because the guard reads the expected body from this
file's own text.
"""

from alembic import op

revision = "0012_agent_tests"
down_revision = "0011_knowledge"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
RELEASE_SIG = f"{SCHEMA}.release_test_snapshot_references(uuid)"

RELEASE = """CREATE FUNCTION m06_agents.release_test_snapshot_references(p_snapshot uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  referrer text;
  released integer;
BEGIN
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'release_test_snapshot_references: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_snapshot IS NULL OR NOT EXISTS (
       SELECT 1 FROM m06_agents.agent_test_snapshots s
        WHERE s.tenant_id = caller AND s.id = p_snapshot) THEN
    RETURN 0;
  END IF;
  referrer := 'snap_' || replace(p_snapshot::text, '-', '');
  IF EXISTS (SELECT 1 FROM m06_agents.agent_test_results r
              WHERE r.tenant_id = caller AND r.snapshot_id = referrer AND r.passed IS NULL) THEN
    RETURN 0;
  END IF;
  DELETE FROM m06_agents.version_references v
   WHERE v.tenant_id = caller AND v.referrer_kind = 'test_snapshot' AND v.referrer_id = referrer;
  GET DIAGNOSTICS released = ROW_COUNT;
  RETURN released;
END
$$"""

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.agent_test_results ALTER COLUMN passed DROP NOT NULL",
    f"ALTER TABLE {SCHEMA}.agent_test_results ADD COLUMN test_case jsonb NOT NULL "
    "DEFAULT '{}'::jsonb CHECK (jsonb_typeof(test_case) = 'object')",
    f"ALTER TABLE {SCHEMA}.agent_test_results ADD COLUMN snapshot_id text "
    "CHECK (snapshot_id IS NULL OR length(snapshot_id) BETWEEN 1 AND 80)",
    f"ALTER TABLE {SCHEMA}.agent_test_results ADD COLUMN completed_at timestamptz",
    # A pending row has no completion time.
    f"ALTER TABLE {SCHEMA}.agent_test_results ADD CONSTRAINT agent_test_results_outcome_check "
    "CHECK (passed IS NOT NULL OR completed_at IS NULL)",
    f"CREATE INDEX agent_test_results_by_run ON {SCHEMA}.agent_test_results (tenant_id, run_id)",
    # The pending row is written before its run exists (see above).
    f"ALTER TABLE {SCHEMA}.agent_test_results ALTER COLUMN run_id DROP NOT NULL",
    # A row with no run can never pass: a start that failed is recorded as failed, nothing else.
    f"ALTER TABLE {SCHEMA}.agent_test_results ADD CONSTRAINT agent_test_results_run_check "
    "CHECK (run_id IS NOT NULL OR passed IS NOT TRUE)",
    f"CREATE UNIQUE INDEX agent_test_results_per_snapshot ON {SCHEMA}.agent_test_results "
    "(tenant_id, snapshot_id, test_id) WHERE snapshot_id IS NOT NULL",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.agent_tests TO oaf_app",
    f"GRANT UPDATE (name, test_case, updated_at) ON {SCHEMA}.agent_tests TO oaf_app",
    f"GRANT SELECT ON {SCHEMA}.agent_test_results TO oaf_app",
    f"GRANT INSERT (tenant_id, agent_id, test_id, draft_revision, run_id, test_case, "
    f"snapshot_id) ON {SCHEMA}.agent_test_results TO oaf_app",
    # The run id once ``start_run`` answers, or a failed start's outcome (never a pass: the CHECK).
    f"GRANT UPDATE (run_id, passed, details, completed_at) ON {SCHEMA}.agent_test_results "
    "TO oaf_app",
    f"GRANT SELECT (tenant_id, id, agent_id, test_id, draft_revision, run_id, passed, test_case, "
    f"snapshot_id, completed_at) ON {SCHEMA}.agent_test_results TO oaf_worker",
    f"GRANT UPDATE (passed, details, completed_at) ON {SCHEMA}.agent_test_results TO oaf_worker",
    f"GRANT INSERT (tenant_id, type, actor_kind, actor_id, payload) ON {SCHEMA}.outbox "
    "TO oaf_worker",
)

# The definer handed to its owner under the momentary grant (oaf-api#21), taken back at once.
DEFINER: tuple[str, ...] = (
    RELEASE,
    f"REVOKE EXECUTE ON FUNCTION {RELEASE_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {RELEASE_SIG} TO oaf_worker",
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    f"ALTER FUNCTION {RELEASE_SIG} OWNER TO oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS, *DEFINER):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
